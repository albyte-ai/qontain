import assert from "node:assert/strict";
import { createServer, type IncomingHttpHeaders, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { after, describe, it } from "node:test";
import {
  Agent,
  Broker,
  BrokerAuthError,
  BrokerError,
  BrokerUnavailable,
  BudgetExceeded,
  PolicyDenied,
  SchemaViolation,
  ToolUnavailable,
} from "../src/index.ts";

type Reply = [status: number, body: unknown];

function denial(status: number, message: string, detail?: unknown): Reply {
  const error: Record<string, unknown> = { type: "qontain_egress_denied", message };
  if (detail !== undefined) error.detail = detail;
  return [status, { error }];
}

const servers: Server[] = [];
after(() => servers.forEach((s) => s.close()));

function urlOf(server: Server): string {
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

/** Answers POSTs from a path table and records what it received. */
async function fakeBroker(responses: Record<string, Reply>) {
  const requests: { path: string; headers: IncomingHttpHeaders; body: string }[] = [];
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    requests.push({ path: req.url ?? "", headers: req.headers, body });
    const [status, reply] = responses[req.url ?? ""];
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(reply));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  servers.push(server);
  return { url: urlOf(server), requests };
}

describe("Broker", () => {
  it("reads its URL and token from the environment", () => {
    const broker = Broker.fromEnv({ QONTAIN_BROKER: "http://169.254.169.253/", QONTAIN_BROKER_TOKEN: "t" });
    assert.equal(broker.url, "http://169.254.169.253");
    assert.equal(broker.token, "t");
  });

  it("explains a missing broker", () => {
    assert.throws(() => Broker.fromEnv({}), /QONTAIN_BROKER is not set/);
  });

  it("builds egress URLs", () => {
    assert.equal(
      new Broker("http://b").egressUrl("api.anthropic.com", "/v1/messages"),
      "http://b/egress/api.anthropic.com/v1/messages",
    );
  });

  it("posts JSON to tools and channels with the bearer token", async () => {
    const fake = await fakeBroker({ "/tools/web-search": [200, { hits: 3 }], "/channels/findings": [200, { ack: true }] });
    const broker = new Broker(fake.url, { token: "secret" });
    assert.deepEqual(await broker.callTool("web-search", { q: "rust" }), { hits: 3 });
    assert.deepEqual(await broker.send("findings", { n: 1 }), { ack: true });
    assert.equal(fake.requests[0].path, "/tools/web-search");
    assert.deepEqual(JSON.parse(fake.requests[0].body), { q: "rust" });
    assert.equal(fake.requests[0].headers.authorization, "Bearer secret");
  });

  it("sends no authorization header without a token", async () => {
    const fake = await fakeBroker({ "/tools/t": [200, null] });
    assert.equal(await new Broker(fake.url).callTool("t"), null);
    assert.equal(fake.requests[0].headers.authorization, undefined);
  });

  it("maps broker denials to typed errors", async () => {
    const cases: Record<string, [Reply, typeof BrokerError]> = {
      a: [denial(401, "missing or invalid bearer token"), BrokerAuthError],
      b: [denial(403, "tool not allowed"), PolicyDenied],
      c: [denial(422, "schema", { path: "/n" }), SchemaViolation],
      d: [denial(429, "max_tool_calls exhausted"), BudgetExceeded],
      e: [denial(501, "no backend"), ToolUnavailable],
      f: [denial(503, "circuit breaker tripped"), BrokerUnavailable],
    };
    const fake = await fakeBroker(
      Object.fromEntries(Object.entries(cases).map(([name, [reply]]) => [`/tools/${name}`, reply])),
    );
    const broker = new Broker(fake.url);
    for (const [name, [[status], ErrorType]] of Object.entries(cases)) {
      await assert.rejects(broker.callTool(name), (e: unknown) => {
        assert.ok(e instanceof ErrorType, `${name}: ${String(e)}`);
        assert.equal((e as BrokerError).status, status);
        return true;
      });
    }
    await assert.rejects(broker.callTool("c"), (e: unknown) => {
      assert.deepEqual((e as BrokerError).detail, { path: "/n" });
      return true;
    });
  });

  it("raises a plain BrokerError for errors that are not broker denials", async () => {
    const fake = await fakeBroker({ "/tools/x": [404, { error: { type: "not_found", message: "nope" } }] });
    await assert.rejects(new Broker(fake.url).callTool("x"), (e: unknown) => {
      assert.equal((e as Error).constructor, BrokerError);
      assert.match((e as Error).message, /nope/);
      return true;
    });
  });
});

describe("Agent", () => {
  async function start(agent: Agent): Promise<string> {
    const server = await agent.listen(0, "127.0.0.1");
    servers.push(server);
    return urlOf(server);
  }

  it("serves health, routes and channels", async () => {
    const agent = new Agent("researcher")
      .route("/run", (body) => ({ echo: body }))
      .route("/text", () => "plain")
      .route("/nothing", () => undefined)
      .route("/boom", () => {
        throw new Error("bad input");
      })
      .channel("findings", async (message, source) => ({ from: source, got: message }));
    const url = await start(agent);

    const health = await fetch(`${url}/health`);
    assert.equal(health.status, 200);
    assert.equal(await health.text(), "ok");

    const run = await fetch(`${url}/run`, { method: "POST", body: JSON.stringify({ a: 1 }) });
    assert.equal(run.headers.get("content-type"), "application/json");
    assert.deepEqual(await run.json(), { echo: { a: 1 } });

    assert.equal(await (await fetch(`${url}/text`, { method: "POST" })).text(), "plain");
    assert.equal((await fetch(`${url}/nothing`, { method: "POST" })).status, 204);

    const boom = await fetch(`${url}/boom`, { method: "POST", body: "{}" });
    assert.equal(boom.status, 500);
    assert.equal(((await boom.json()) as { error: { message: string } }).error.message, "bad input");

    const channel = await fetch(`${url}/channels/findings`, {
      method: "POST",
      headers: { "x-qontain-source-agent": "coder" },
      body: JSON.stringify({ n: 2 }),
    });
    assert.deepEqual(await channel.json(), { from: "coder", got: { n: 2 } });

    assert.equal((await fetch(`${url}/missing`, { method: "POST" })).status, 404);
  });

  it("passes non-JSON bodies through as bytes", async () => {
    const url = await start(new Agent("a").route("/raw", (body) => body));
    const res = await fetch(`${url}/raw`, { method: "POST", body: new Uint8Array([0, 1, 98]) });
    assert.deepEqual(new Uint8Array(await res.arrayBuffer()), new Uint8Array([0, 1, 98]));
  });

  it("rejects invalid handler paths", () => {
    const agent = new Agent("a").route("/x", () => undefined);
    assert.throws(() => agent.route("x", () => undefined), /must start with/);
    assert.throws(() => agent.route("/health", () => undefined), /reserved/);
    assert.throws(() => agent.route("/x", () => undefined), /duplicate/);
  });
});
