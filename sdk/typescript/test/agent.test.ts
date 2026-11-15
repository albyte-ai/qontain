import assert from "node:assert/strict";
import { type OutgoingHttpHeaders, request, type Server } from "node:http";
import { type AddressInfo, createConnection } from "node:net";
import { after, describe, it, mock } from "node:test";
import { Agent, AgentError, signDelivery, type WireHeaders, WireVerifier } from "../src/index.ts";
import { DEFAULT_HOST, DEFAULT_PORT, MAX_BODY_BYTES, MAX_SKEW_SECS, WIRE_KEY_ENV } from "../src/agent.ts";

const WIRE_KEY = "qontain-test-wire-key-0123456789abcdef";
const NOW = 1_700_000_000;
const PATH = "/channels/findings";
const BODY = JSON.stringify({ n: 1 });

function signedHeaders(
  { path = PATH, body = BODY, key = WIRE_KEY, sender = "coder", timestamp = NOW, delivery = "d-1" } = {},
): Record<string, string> {
  const ts = String(timestamp);
  return {
    "x-qontain-source-agent": sender,
    "x-qontain-channel": "findings",
    "x-qontain-timestamp": ts,
    "x-qontain-delivery": delivery,
    "x-qontain-signature": signDelivery(key, "POST", path, sender, "findings", ts, delivery, Buffer.from(body)),
  };
}

function nowSecs(): number {
  return Math.floor(Date.now() / 1000);
}

const servers: Server[] = [];
after(() => servers.forEach((s) => s.close()));

async function start(agent: Agent): Promise<string> {
  const server = await agent.listen(0, "127.0.0.1");
  servers.push(server);
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

/** POST with `node:http`, which sends each value of an array header on its own line; resolves to (status, error message). */
function rawPost(url: string, headers: OutgoingHttpHeaders, body: string): Promise<[number, string]> {
  return new Promise((resolve, reject) => {
    const req = request(url, { method: "POST", headers }, async (res) => {
      let text = "";
      for await (const chunk of res) text += chunk;
      resolve([res.statusCode ?? 0, (JSON.parse(text) as { error: { message: string } }).error.message]);
    });
    req.on("error", reject);
    req.end(body);
  });
}

async function errorMessage(res: Response): Promise<string> {
  return ((await res.json()) as { error: { message: string } }).error.message;
}

/** Runs `fn` with `console[level]` captured; returns what it logged. */
async function captured(level: "warn" | "error", fn: () => Promise<void>): Promise<unknown[]> {
  const logged: unknown[] = [];
  const spy = mock.method(console, level, (...args: unknown[]) => void logged.push(...args));
  try {
    await fn();
  } finally {
    spy.mock.restore();
  }
  return logged;
}

describe("signDelivery", () => {
  it("matches the broker's shared test vector", () => {
    const body = new TextEncoder().encode('{"topic":"x"}');
    assert.equal(
      signDelivery(WIRE_KEY, "POST", PATH, "researcher", "findings", "1700000000", "d-1", body),
      "v1=34860db2b4498bdc98fb9bd4cce18c7208ae6e9c03caf35dc5d4e668980a9882",
    );
  });
});

describe("WireVerifier", () => {
  const check = (headers: WireHeaders, { body = BODY, path = PATH, now = NOW, key = WIRE_KEY } = {}) =>
    new WireVerifier(key).check("POST", path, headers, Buffer.from(body), now);

  it("accepts an authentic delivery once", () => {
    const verifier = new WireVerifier(WIRE_KEY);
    assert.equal(verifier.check("POST", PATH, signedHeaders(), Buffer.from(BODY), NOW), undefined);
    assert.equal(verifier.check("POST", PATH, signedHeaders(), Buffer.from(BODY), NOW), "replayed wire delivery");
  });

  it("accepts deliveries within the skew, judged against the clock by default", () => {
    for (const skew of [-MAX_SKEW_SECS, MAX_SKEW_SECS]) {
      assert.equal(check(signedHeaders({ timestamp: NOW + skew })), undefined, `skew ${skew}`);
    }
    const verifier = new WireVerifier(WIRE_KEY);
    assert.equal(verifier.check("POST", PATH, signedHeaders({ timestamp: nowSecs() }), Buffer.from(BODY)), undefined);
  });

  it("refuses inauthentic deliveries with the reason", () => {
    const good = signedHeaders();
    const signature = good["x-qontain-signature"];
    const without = (name: string) => Object.fromEntries(Object.entries(good).filter(([k]) => k !== name));
    const cases: [string, WireHeaders, Parameters<typeof check>[1], string][] = [
      ["no key", good, { key: "" }, "QONTAIN_WIRE_KEY is not set: wire deliveries cannot be verified"],
      ["missing header", without("x-qontain-delivery"), {}, "unsigned wire delivery"],
      ["empty header", { ...good, "x-qontain-channel": "" }, {}, "unsigned wire delivery"],
      ["repeated header", { ...good, "x-qontain-source-agent": ["coder", "boss"] }, {}, "unsigned wire delivery"],
      ["non-ASCII digit timestamp", { ...good, "x-qontain-timestamp": "²" }, {}, "invalid wire delivery timestamp"],
      ["signed timestamp", { ...good, "x-qontain-timestamp": "-5" }, {}, "invalid wire delivery timestamp"],
      ["stale", signedHeaders({ timestamp: NOW - MAX_SKEW_SECS - 1 }), {}, "stale wire delivery"],
      ["from the future", signedHeaders({ timestamp: NOW + MAX_SKEW_SECS + 1 }), {}, "stale wire delivery"],
      ["wrong key", signedHeaders({ key: "an-attacker-guess-0123456789abcdef" }), {}, "invalid wire delivery signature"],
      ["uppercase hex", { ...good, "x-qontain-signature": `v1=${signature.slice(3).toUpperCase()}` }, {}, "invalid wire delivery signature"],
      ["no version", { ...good, "x-qontain-signature": signature.slice(3) }, {}, "invalid wire delivery signature"],
      ["spoofed sender", { ...good, "x-qontain-source-agent": "boss" }, {}, "invalid wire delivery signature"],
      ["tampered body", good, { body: JSON.stringify({ n: 2 }) }, "invalid wire delivery signature"],
      ["another path", good, { path: "/channels/other" }, "invalid wire delivery signature"],
    ];
    for (const [name, headers, overrides, reason] of cases) {
      assert.equal(check(headers, overrides), reason, name);
    }
  });

  it("accepts a header given once as an array", () => {
    const headers = Object.fromEntries(Object.entries(signedHeaders()).map(([k, v]) => [k, [v]]));
    assert.equal(check(headers), undefined);
  });

  it("forgets delivery ids after twice the skew", () => {
    const verifier = new WireVerifier(WIRE_KEY);
    const at = (now: number) => verifier.check("POST", PATH, signedHeaders({ timestamp: now }), Buffer.from(BODY), now);
    assert.equal(at(NOW), undefined);
    assert.equal(at(NOW + 2 * MAX_SKEW_SECS), "replayed wire delivery");
    assert.equal(at(NOW + 2 * MAX_SKEW_SECS + 1), undefined);
  });
});

describe("Agent registration", () => {
  it("rejects invalid handler paths", () => {
    const agent = new Agent("a").route("/x", () => undefined);
    for (const [path, message] of [
      ["x", /must start with/],
      ["/health", /reserved/],
      ["/x", /duplicate/],
    ] as const) {
      assert.throws(() => agent.route(path, () => undefined), message, path);
    }
  });

  it("defaults its port to DEFAULT_PORT, its host to all interfaces and its key to the environment", async () => {
    assert.equal(new Agent("a").port, DEFAULT_PORT);
    assert.equal(DEFAULT_HOST, "0.0.0.0");
    process.env[WIRE_KEY_ENV] = WIRE_KEY;
    let agent: Agent;
    try {
      agent = new Agent("writer", 0).channel("findings", (_message, source) => ({ from: source }));
    } finally {
      delete process.env[WIRE_KEY_ENV];
    }
    const url = await start(agent);
    const res = await fetch(`${url}${PATH}`, { method: "POST", headers: signedHeaders({ timestamp: nowSecs() }), body: BODY });
    assert.deepEqual(await res.json(), { from: "coder" });
  });

  it("rejects listening on a port already in use", async () => {
    const url = await start(new Agent("a"));
    await assert.rejects(new Agent("b").listen(Number(new URL(url).port), "127.0.0.1"), /EADDRINUSE/);
  });
});

describe("Agent server", () => {
  it("answers health checks with or without a query, and nothing else on GET", async () => {
    const url = await start(new Agent("a").route("/x", () => "x"));
    for (const path of ["/health", "/health?probe=1"]) {
      const res = await fetch(`${url}${path}`);
      assert.deepEqual([res.status, await res.text()], [200, "ok"], path);
    }
    assert.equal((await fetch(`${url}/x`)).status, 404);
  });

  it("turns handler results into replies by type", async () => {
    const url = await start(
      new Agent("a")
        .route("/echo", (body) => ({ echo: body }))
        .route("/text", () => "plain")
        .route("/bytes", (body) => body)
        .route("/nothing", () => undefined)
        .route("/null", () => null),
    );
    const cases: [string, BodyInit | undefined, number, string, string][] = [
      ["/echo?x=1", JSON.stringify({ a: 1 }), 200, '{"echo":{"a":1}}', "application/json"],
      ["/text", undefined, 200, "plain", "text/plain; charset=utf-8"],
      ["/bytes", new Uint8Array([0, 1, 98]), 200, "\u0000\u0001b", "application/octet-stream"],
      ["/nothing", undefined, 204, "", "text/plain"],
      ["/null", undefined, 204, "", "text/plain"],
    ];
    for (const [path, body, status, text, contentType] of cases) {
      const res = await fetch(`${url}${path}`, { method: "POST", body });
      assert.deepEqual([res.status, await res.text(), res.headers.get("content-type")], [status, text, contentType], path);
    }
  });

  it("answers unknown routes with 404", async () => {
    const url = await start(new Agent("a"));
    assert.equal((await fetch(`${url}/missing`, { method: "POST" })).status, 404);
  });

  it("replies with an AgentError's status, and 500 for a status HTTP cannot carry", async () => {
    const url = await start(
      new Agent("a").route("/refuse", (body) => {
        throw new AgentError((body as { status: number }).status, "need a topic");
      }),
    );
    for (const [status, expected] of [[422, 422], [999, 999], [99, 500], [1000, 500], [0, 500], [422.5, 500]]) {
      const res = await fetch(`${url}/refuse`, { method: "POST", body: JSON.stringify({ status }) });
      assert.deepEqual([res.status, await errorMessage(res)], [expected, "need a topic"], `status ${status}`);
    }
  });

  it("logs handler failures and answers them with a generic 500", async () => {
    const url = await start(
      new Agent("a")
        .route("/boom", () => {
          throw new Error("secret detail");
        })
        .route("/unserializable", () => ({ value: 1n })),
    );
    for (const path of ["/boom", "/unserializable"]) {
      let res: Response | undefined;
      const logged = await captured("error", async () => {
        res = await fetch(`${url}${path}`, { method: "POST", body: "{}" });
      });
      const text = await res!.text();
      assert.equal(res!.status, 500, path);
      assert.equal((JSON.parse(text) as { error: { message: string } }).error.message, "internal error");
      assert.ok(!text.includes("secret detail"));
      assert.ok(logged.some((x) => typeof x === "string" && x.includes(path)), path);
    }
  });

  it("refuses bodies over MAX_BODY_BYTES whether declared or streamed", async () => {
    const url = await start(new Agent("a").route("/x", () => ({ ok: true })));
    const declared = await fetch(`${url}/x`, { method: "POST", body: new Uint8Array(MAX_BODY_BYTES + 1) });
    assert.equal(declared.status, 413);

    const statusLine = await new Promise<string>((resolve, reject) => {
      const socket = createConnection(Number(new URL(url).port), "127.0.0.1", () => {
        socket.write("POST /x HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\n\r\n");
        const chunk = Buffer.alloc(1 << 20);
        for (let i = 0; i < 9; i++) socket.write(`${chunk.length.toString(16)}\r\n${chunk.toString()}\r\n`);
      });
      let data = "";
      socket.on("data", (d) => (data += d.toString()));
      socket.on("close", () => resolve(data.split("\r\n")[0]));
      socket.on("error", (e) => (data ? resolve(data.split("\r\n")[0]) : reject(e)));
    });
    assert.match(statusLine, /413/);
  });

  it("delivers a signed message to its channel with the sender", async () => {
    const url = await start(new Agent("writer", 0, WIRE_KEY).channel("findings", async (message, source) => ({ from: source, got: message })));
    const res = await fetch(`${url}${PATH}`, { method: "POST", headers: signedHeaders({ timestamp: nowSecs() }), body: BODY });
    assert.deepEqual(await res.json(), { from: "coder", got: { n: 1 } });
  });

  it("refuses a delivery with a repeated header before the handler runs", async () => {
    const calls: unknown[] = [];
    const url = await start(new Agent("writer", 0, WIRE_KEY).channel("findings", (message) => void calls.push(message)));
    const signed = signedHeaders({ timestamp: nowSecs() });
    const headers = { ...signed, "x-qontain-source-agent": [signed["x-qontain-source-agent"], "boss"] };
    let reply: [number, string] | undefined;
    const logged = await captured("warn", async () => {
      reply = await rawPost(`${url}${PATH}`, headers, BODY);
    });
    assert.deepEqual(reply, [401, "unsigned wire delivery"]);
    assert.equal(logged.length, 1);
    assert.deepEqual(calls, []);
  });

  it("refuses every delivery without a wire key but still serves routes", async () => {
    const url = await start(
      new Agent("writer", 0, "").channel("findings", () => assert.fail("handler ran")).route("/run", () => ({ ok: true })),
    );
    let res: Response | undefined;
    await captured("warn", async () => {
      res = await fetch(`${url}${PATH}`, { method: "POST", headers: signedHeaders({ timestamp: nowSecs() }), body: BODY });
    });
    assert.equal(res!.status, 401);
    assert.match(await errorMessage(res!), /QONTAIN_WIRE_KEY/);
    assert.equal((await fetch(`${url}/run`, { method: "POST", body: "{}" })).status, 200);
  });
});
