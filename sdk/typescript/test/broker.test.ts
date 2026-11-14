import assert from "node:assert/strict";
import { createServer, type IncomingHttpHeaders, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { after, describe, it, mock } from "node:test";
import { Broker, BrokerError, BrokerNotConfigured, BrokerTransportError, PolicyDenied } from "../src/index.ts";
import { DEFAULT_TIMEOUT_MS } from "../src/broker.ts";

type Reply = [status: number, body: string];

const servers: Server[] = [];
after(() => servers.forEach((s) => s.close()));

async function listen(server: Server): Promise<string> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  servers.push(server);
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

/** Answers POSTs from a path table of raw bodies and records what it received. */
async function fakeBroker(responses: Record<string, Reply>) {
  const requests: { path: string; headers: IncomingHttpHeaders; body: string }[] = [];
  const url = await listen(
    createServer(async (req, res) => {
      let body = "";
      for await (const chunk of req) body += chunk;
      requests.push({ path: req.url ?? "", headers: req.headers, body });
      const [status, reply] = responses[req.url ?? ""];
      res.writeHead(status, { "content-type": "application/json" });
      res.end(reply);
    }),
  );
  return { url, requests };
}

async function rejection(promise: Promise<unknown>): Promise<BrokerError> {
  try {
    await promise;
  } catch (e) {
    assert.ok(e instanceof BrokerError, String(e));
    return e;
  }
  assert.fail("expected a rejection");
}

describe("Broker configuration", () => {
  it("reads its URL and token from the environment", () => {
    const broker = Broker.fromEnv({ QONTAIN_BROKER: "http://169.254.169.253/", QONTAIN_BROKER_TOKEN: "t" });
    assert.deepEqual([broker.url, broker.token, broker.timeoutMs], ["http://169.254.169.253", "t", DEFAULT_TIMEOUT_MS]);
    assert.equal(Broker.fromEnv({ QONTAIN_BROKER: "http://b" }, 5).timeoutMs, 5);
  });

  it("throws BrokerNotConfigured without a broker URL", () => {
    for (const env of [{}, { QONTAIN_BROKER: "" }]) {
      assert.throws(() => Broker.fromEnv(env), BrokerNotConfigured);
    }
  });

  it("treats an empty token as none", () => {
    assert.equal(new Broker("http://b", { token: "" }).token, undefined);
  });

  it("joins egress URLs from host and path", () => {
    const broker = new Broker("http://b//");
    for (const [path, expected] of [
      ["/v1/messages", "http://b/egress/api.anthropic.com/v1/messages"],
      ["v1/messages", "http://b/egress/api.anthropic.com/v1/messages"],
      [undefined, "http://b/egress/api.anthropic.com/"],
    ] as const) {
      assert.equal(broker.egressUrl("api.anthropic.com", path), expected, String(path));
    }
  });
});

describe("Broker requests", () => {
  it("posts JSON to tools and channels with the broker token and encoded names", async () => {
    const fake = await fakeBroker({
      "/tools/web%20search": [200, JSON.stringify({ hits: 3 })],
      "/channels/a%2Fb": [200, JSON.stringify({ ack: true })],
    });
    const broker = new Broker(fake.url, { token: "secret" });
    assert.deepEqual(await broker.callTool("web search", { q: "rust" }), { hits: 3 });
    assert.deepEqual(await broker.send("a/b", { n: 1 }), { ack: true });
    const [tool, channel] = fake.requests;
    assert.deepEqual([tool.path, channel.path], ["/tools/web%20search", "/channels/a%2Fb"]);
    assert.deepEqual(JSON.parse(tool.body), { q: "rust" });
    assert.deepEqual([tool.headers["x-qontain-token"], tool.headers["content-type"]], ["secret", "application/json"]);
    assert.equal(tool.headers.authorization, undefined);
  });

  it("sends no token header without a token, and null without arguments", async () => {
    const fake = await fakeBroker({ "/tools/t": [200, ""] });
    assert.equal(await new Broker(fake.url).callTool("t"), undefined);
    assert.equal(fake.requests[0].headers["x-qontain-token"], undefined);
    assert.equal(fake.requests[0].body, "null");
  });

  it("returns a reply that is not JSON as text", async () => {
    const fake = await fakeBroker({ "/tools/t": [200, "plain"] });
    assert.equal(await new Broker(fake.url).callTool("t"), "plain");
  });

  it("throws a broker denial as its typed error", async () => {
    const denial = { error: { type: "qontain_egress_denied", message: "tool not allowed", detail: { tool: "t" } } };
    const fake = await fakeBroker({ "/tools/t": [403, JSON.stringify(denial)] });
    const error = await rejection(new Broker(fake.url).callTool("t"));
    assert.ok(error instanceof PolicyDenied);
    assert.deepEqual([error.status, error.detail], [403, { tool: "t" }]);
  });

  it("throws other error statuses as a plain BrokerError with the message", async () => {
    const cases: [string, string, string][] = [
      ["error object", JSON.stringify({ error: { type: "not_found", message: "nope" } }), "nope"],
      ["error object without a message", JSON.stringify({ error: {} }), ""],
      ["text", "gateway down", "gateway down"],
      ["other JSON", JSON.stringify([1, 2]), "[1,2]"],
    ];
    const fake = await fakeBroker(Object.fromEntries(cases.map(([, body], i) => [`/tools/${i}`, [404, body] as Reply])));
    for (const [i, [name, , message]] of cases.entries()) {
      const error = await rejection(new Broker(fake.url).callTool(String(i)));
      assert.equal(error.constructor, BrokerError, name);
      assert.deepEqual([error.status, error.message], [404, `${message} (HTTP 404)`], name);
    }
  });

  it("throws a transport error with the cause when the broker is unreachable", async () => {
    const server = createServer();
    const url = await listen(server);
    await new Promise<void>((resolve) => server.close(() => resolve()));
    const error = await rejection(new Broker(url).callTool("t"));
    assert.ok(error instanceof BrokerTransportError);
    assert.equal(error.status, undefined);
    assert.match(error.message, /^broker request failed: fetch failed \(.+\)$/);
    assert.ok(error.cause instanceof Error);
  });

  it("throws a transport error when the broker does not answer in time", async () => {
    const server = createServer(() => {});
    const url = await listen(server);
    const error = await rejection(new Broker(url, { timeoutMs: 200 }).callTool("t"));
    assert.ok(error instanceof BrokerTransportError);
    assert.equal(error.message, "broker request failed: timed out");
    server.closeAllConnections();
  });

  it("describes failures that carry no cause, or are not errors at all", async () => {
    for (const [thrown, description] of [
      [new Error("boom"), "boom"],
      ["a string", "a string"],
    ] as const) {
      const fetchMock = mock.method(globalThis, "fetch", () => Promise.reject(thrown));
      try {
        const error = await rejection(new Broker("http://b").callTool("t"));
        assert.equal(error.message, `broker request failed: ${description}`);
      } finally {
        fetchMock.mock.restore();
      }
    }
  });
});
