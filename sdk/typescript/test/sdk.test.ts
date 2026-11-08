import assert from "node:assert/strict";
import { createServer, type IncomingHttpHeaders, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { after, describe, it } from "node:test";
import { createConnection } from "node:net";
import {
  Agent,
  AgentError,
  Broker,
  BrokerAuthError,
  BrokerDenied,
  BrokerError,
  BrokerNotConfigured,
  BrokerTransportError,
  BrokerUnavailable,
  BudgetExceeded,
  PolicyDenied,
  ReplayDivergence,
  ReplayExhausted,
  SchemaViolation,
  ToolUnavailable,
  UpstreamError,
} from "../src/index.ts";
import { MAX_BODY_BYTES, signDelivery } from "../src/agent.ts";

const WIRE_KEY = "qontain-test-wire-key-0123456789abcdef";

function signedHeaders(
  path: string,
  body: string,
  { key = WIRE_KEY, sender = "coder", channel = "findings", timestamp = Math.floor(Date.now() / 1000), delivery = "d-1" } = {},
): Record<string, string> {
  const ts = String(timestamp);
  return {
    "x-qontain-source-agent": sender,
    "x-qontain-channel": channel,
    "x-qontain-timestamp": ts,
    "x-qontain-delivery": delivery,
    "x-qontain-signature": signDelivery(key, "POST", path, sender, channel, ts, delivery, Buffer.from(body)),
  };
}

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
    assert.throws(() => Broker.fromEnv({}), (e: unknown) => {
      assert.ok(e instanceof BrokerNotConfigured && e instanceof BrokerError);
      assert.match(e.message, /QONTAIN_BROKER is not set/);
      assert.equal(e.isDenial, false);
      return true;
    });
  });

  it("builds egress URLs", () => {
    assert.equal(
      new Broker("http://b").egressUrl("api.anthropic.com", "/v1/messages"),
      "http://b/egress/api.anthropic.com/v1/messages",
    );
  });

  it("posts JSON to tools and channels with the broker token", async () => {
    const fake = await fakeBroker({ "/tools/web-search": [200, { hits: 3 }], "/channels/findings": [200, { ack: true }] });
    const broker = new Broker(fake.url, { token: "secret" });
    assert.deepEqual(await broker.callTool("web-search", { q: "rust" }), { hits: 3 });
    assert.deepEqual(await broker.send("findings", { n: 1 }), { ack: true });
    assert.equal(fake.requests[0].path, "/tools/web-search");
    assert.deepEqual(JSON.parse(fake.requests[0].body), { q: "rust" });
    assert.equal(fake.requests[0].headers["x-qontain-token"], "secret");
    assert.equal(fake.requests[0].headers.authorization, undefined);
  });

  it("sends no token header without a token, and null without arguments", async () => {
    const fake = await fakeBroker({ "/tools/t": [200, null] });
    assert.equal(await new Broker(fake.url).callTool("t"), null);
    assert.equal(fake.requests[0].headers["x-qontain-token"], undefined);
    assert.equal(fake.requests[0].body, "null");
    assert.equal(fake.requests[0].headers["content-type"], "application/json");
  });

  it("raises a transport error when the broker is unreachable", async () => {
    const server = createServer();
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const url = urlOf(server);
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await assert.rejects(new Broker(url).callTool("t"), (e: unknown) => {
      assert.ok(e instanceof BrokerTransportError && e instanceof BrokerError, String(e));
      assert.equal(e.status, undefined);
      assert.equal(e.isDenial, false);
      return true;
    });
  });

  it("raises a transport error when the broker does not answer in time", async () => {
    const server = createServer(() => {});
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    servers.push(server);
    await assert.rejects(new Broker(urlOf(server), { timeoutMs: 200 }).callTool("t"), (e: unknown) => {
      assert.ok(e instanceof BrokerTransportError, String(e));
      assert.match((e as Error).message, /timed out/);
      return true;
    });
    server.closeAllConnections();
  });

  it("maps broker denials to typed errors", async () => {
    const cases: Record<string, [Reply, typeof BrokerError]> = {
      a: [denial(401, "missing or invalid bearer token"), BrokerAuthError],
      b: [denial(403, "tool not allowed"), PolicyDenied],
      c: [denial(422, "schema", { path: "/n" }), SchemaViolation],
      d: [denial(429, "max_tool_calls exhausted"), BudgetExceeded],
      e: [denial(501, "no backend"), ToolUnavailable],
      f: [denial(503, "circuit breaker tripped"), BrokerUnavailable],
      g: [denial(410, "replay exhausted"), ReplayExhausted],
      j: [denial(409, "replay divergence", { differed: "request_body" }), ReplayDivergence],
      h: [denial(502, "backend failed"), UpstreamError],
      i: [denial(418, "unknown"), BrokerDenied],
    };
    const fake = await fakeBroker(
      Object.fromEntries(Object.entries(cases).map(([name, [reply]]) => [`/tools/${name}`, reply])),
    );
    const broker = new Broker(fake.url);
    for (const [name, [[status], ErrorType]] of Object.entries(cases)) {
      await assert.rejects(broker.callTool(name), (e: unknown) => {
        assert.ok(e instanceof ErrorType, `${name}: ${String(e)}`);
        assert.equal((e as BrokerError).status, status);
        assert.equal((e as BrokerError).isDenial, true);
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
      assert.equal((e as BrokerError).isDenial, false);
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
    const agent = new Agent("researcher", 0, WIRE_KEY)
      .route("/run", (body) => ({ echo: body }))
      .route("/text", () => "plain")
      .route("/nothing", () => undefined)
      .route("/boom", () => {
        throw new Error("secret detail");
      })
      .route("/refuse", () => {
        throw new AgentError(422, "need a topic");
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

    const logged: unknown[] = [];
    const original = console.error;
    console.error = (...args: unknown[]) => void logged.push(...args);
    const boom = await fetch(`${url}/boom`, { method: "POST", body: "{}" });
    console.error = original;
    assert.equal(boom.status, 500);
    const boomText = await boom.text();
    assert.equal((JSON.parse(boomText) as { error: { message: string } }).error.message, "internal error");
    assert.ok(!boomText.includes("secret detail"));
    assert.ok(logged.some((x) => x instanceof Error && x.message === "secret detail"));

    const refuse = await fetch(`${url}/refuse`, { method: "POST", body: "{}" });
    assert.equal(refuse.status, 422);
    assert.equal(((await refuse.json()) as { error: { message: string } }).error.message, "need a topic");

    assert.equal((await fetch(`${url}/text?x=1`, { method: "POST" })).status, 200);

    const channel = await fetch(`${url}/channels/findings`, {
      method: "POST",
      headers: signedHeaders("/channels/findings", JSON.stringify({ n: 2 })),
      body: JSON.stringify({ n: 2 }),
    });
    assert.deepEqual(await channel.json(), { from: "coder", got: { n: 2 } });

    assert.equal((await fetch(`${url}/missing`, { method: "POST" })).status, 404);
  });

  it("signs like the broker's shared test vector", () => {
    const body = new TextEncoder().encode('{"topic":"x"}');
    assert.equal(
      signDelivery(WIRE_KEY, "POST", "/channels/findings", "researcher", "findings", "1700000000", "d-1", body),
      "v1=34860db2b4498bdc98fb9bd4cce18c7208ae6e9c03caf35dc5d4e668980a9882",
    );
  });

  it("refuses forged, unsigned, stale and replayed deliveries before the handler", async () => {
    const calls: unknown[] = [];
    const url = await start(
      new Agent("writer", 0, WIRE_KEY).channel("findings", (message, source) => {
        calls.push([message, source]);
        return { ok: true };
      }),
    );
    const path = "/channels/findings";
    const body = JSON.stringify({ n: 1 });
    const warn = console.warn;
    console.warn = () => {};
    const post = async (headers: Record<string, string>, data = body) => {
      const res = await fetch(`${url}${path}`, { method: "POST", headers, body: data });
      const reply = (await res.json()) as { error?: { message: string } };
      return [res.status, reply.error?.message];
    };
    try {
      assert.deepEqual(await post({ "x-qontain-source-agent": "researcher" }), [401, "unsigned wire delivery"]);
      const forged = signedHeaders(path, body, { key: "an-attacker-guess-0123456789abcdef" });
      assert.deepEqual(await post(forged), [401, "invalid wire delivery signature"]);
      const spoofed = { ...signedHeaders(path, body, { delivery: "d-2" }), "x-qontain-source-agent": "boss" };
      assert.deepEqual(await post(spoofed), [401, "invalid wire delivery signature"]);
      const repeated = new Headers(signedHeaders(path, body, { delivery: "d-6" }));
      repeated.append("x-qontain-source-agent", "boss");
      const res0 = await fetch(`${url}${path}`, { method: "POST", headers: repeated, body });
      assert.equal(res0.status, 401);
      await res0.arrayBuffer();
      const tampered = signedHeaders(path, body, { delivery: "d-3" });
      assert.deepEqual(await post(tampered, JSON.stringify({ n: 2 })), [401, "invalid wire delivery signature"]);
      const stale = signedHeaders(path, body, { timestamp: Math.floor(Date.now() / 1000) - 301, delivery: "d-4" });
      assert.deepEqual(await post(stale), [401, "stale wire delivery"]);
      assert.deepEqual(calls, []);

      const good = signedHeaders(path, body, { delivery: "d-5" });
      assert.equal((await post(good))[0], 200);
      assert.deepEqual(await post(good), [401, "replayed wire delivery"]);
      assert.deepEqual(calls, [[{ n: 1 }, "coder"]]);

      const keyless = await start(new Agent("writer", 0, "").channel("findings", () => assert.fail("handler ran")));
      const res = await fetch(`${keyless}${path}`, { method: "POST", headers: signedHeaders(path, body), body });
      assert.equal(res.status, 401);
      assert.match(((await res.json()) as { error: { message: string } }).error.message, /QONTAIN_WIRE_KEY/);
    } finally {
      console.warn = warn;
    }
  });

  it("passes non-JSON bodies through as bytes", async () => {
    const url = await start(new Agent("a").route("/raw", (body) => body));
    const res = await fetch(`${url}/raw`, { method: "POST", body: new Uint8Array([0, 1, 98]) });
    assert.deepEqual(new Uint8Array(await res.arrayBuffer()), new Uint8Array([0, 1, 98]));
  });

  it("refuses oversized bodies", async () => {
    const url = await start(new Agent("a").route("/x", () => ({ ok: true })));
    const big = await fetch(`${url}/x`, { method: "POST", body: new Uint8Array(MAX_BODY_BYTES + 1) });
    assert.equal(big.status, 413);

    const port = Number(new URL(url).port);
    const status = await new Promise<string>((resolve, reject) => {
      const socket = createConnection(port, "127.0.0.1", () => {
        socket.write("POST /x HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\n\r\n");
        const chunk = Buffer.alloc(1 << 20);
        for (let i = 0; i < 9; i++) {
          socket.write(`${chunk.length.toString(16)}\r\n`);
          socket.write(chunk);
          socket.write("\r\n");
        }
      });
      let data = "";
      socket.on("data", (d) => (data += d.toString()));
      socket.on("close", () => resolve(data.split("\r\n")[0]));
      socket.on("error", (e) => (data ? resolve(data.split("\r\n")[0]) : reject(e)));
    });
    assert.match(status, /413/);
  });

  it("rejects invalid handler paths", () => {
    const agent = new Agent("a").route("/x", () => undefined);
    assert.throws(() => agent.route("x", () => undefined), /must start with/);
    assert.throws(() => agent.route("/health", () => undefined), /reserved/);
    assert.throws(() => agent.route("/x", () => undefined), /duplicate/);
  });
});
