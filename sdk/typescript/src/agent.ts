import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingHttpHeaders, type IncomingMessage, type Server, type ServerResponse } from "node:http";

export const HEALTH_PATH = "/health";
export const SOURCE_HEADER = "x-qontain-source-agent";
export const CHANNEL_HEADER = "x-qontain-channel";
export const TIMESTAMP_HEADER = "x-qontain-timestamp";
export const DELIVERY_HEADER = "x-qontain-delivery";
export const SIGNATURE_HEADER = "x-qontain-signature";
export const WIRE_KEY_ENV = "QONTAIN_WIRE_KEY";
export const MAX_SKEW_SECS = 300;
export const MAX_BODY_BYTES = 8 << 20;
export const DEFAULT_PORT = 8080;
/** All interfaces: the broker reaches the agent from outside its sandbox. */
export const DEFAULT_HOST = "0.0.0.0";

const SIGNED_HEADERS = [SOURCE_HEADER, CHANNEL_HEADER, TIMESTAMP_HEADER, DELIVERY_HEADER, SIGNATURE_HEADER];
const SIGNATURE_DOMAIN = "qontain-wire-v1";
const SIGNATURE_VERSION = "v1=";
const SEEN_RETENTION_SECS = 2 * MAX_SKEW_SECS;
const MIN_STATUS = 100;
const MAX_STATUS = 999;
const INTERNAL_ERROR = 500;

/** Request headers as `node:http` gives them, or `req.headersDistinct`. */
export type WireHeaders = IncomingHttpHeaders | NodeJS.Dict<string | string[]>;

export type Handler = (body: unknown) => unknown | Promise<unknown>;
export type ChannelHandler = (message: unknown, sourceAgent: string | undefined) => unknown | Promise<unknown>;

type Route = {
  signed: boolean;
  fn: (body: unknown, source: string | undefined) => unknown | Promise<unknown>;
};

/** The signature the broker sends with a wire delivery. */
export function signDelivery(
  key: string,
  method: string,
  path: string,
  sender: string,
  channel: string,
  timestamp: string,
  delivery: string,
  body: Uint8Array,
): string {
  const bodyHash = createHash("sha256").update(body).digest("hex");
  const canonical = [SIGNATURE_DOMAIN, method, path, sender, channel, timestamp, delivery, bodyHash].join("\n");
  return `${SIGNATURE_VERSION}${createHmac("sha256", key).update(canonical).digest("hex")}`;
}

/**
 * Checks that a delivery was signed by the broker with this agent's wire
 * key, recently, and not seen before.
 */
export class WireVerifier {
  readonly #key: string | undefined;
  readonly #seen = new Map<string, number>();

  constructor(key: string | undefined) {
    this.#key = key || undefined;
  }

  /** undefined if the delivery is authentic, else why it is refused. */
  check(
    method: string,
    path: string,
    headers: WireHeaders,
    body: Uint8Array,
    nowSecs = Date.now() / 1000,
  ): string | undefined {
    if (this.#key === undefined) return `${WIRE_KEY_ENV} is not set: wire deliveries cannot be verified`;
    const [sender, channel, timestamp, delivery, signature] = SIGNED_HEADERS.map((h) => single(headers[h]));
    if (!sender || !channel || !timestamp || !delivery || !signature) return "unsigned wire delivery";
    if (!/^[0-9]+$/.test(timestamp)) return "invalid wire delivery timestamp";
    if (Math.abs(nowSecs - Number(timestamp)) > MAX_SKEW_SECS) return "stale wire delivery";
    const expected = Buffer.from(signDelivery(this.#key, method, path, sender, channel, timestamp, delivery, body));
    const given = Buffer.from(signature);
    if (expected.length !== given.length || !timingSafeEqual(expected, given)) {
      return "invalid wire delivery signature";
    }
    return this.#remember(delivery, nowSecs);
  }

  #remember(delivery: string, nowSecs: number): string | undefined {
    for (const [id, at] of this.#seen) if (nowSecs - at > SEEN_RETENTION_SECS) this.#seen.delete(id);
    if (this.#seen.has(delivery)) return "replayed wire delivery";
    this.#seen.set(delivery, nowSecs);
    return undefined;
  }
}

/**
 * The header's value, or undefined if it is missing, empty or repeated (a
 * repeated header would leave it open which value was signed).
 */
function single(value: string | string[] | undefined): string | undefined {
  const values = Array.isArray(value) ? value : [value];
  return values.length === 1 && values[0] ? values[0] : undefined;
}

/** Throw from a handler to reply `status` with `message` to the caller; a status outside 100-999 is replied as 500. */
export class AgentError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "AgentError";
    this.status = status;
  }
}

/**
 * HTTP server for an agent's declared ports: request handlers, wire
 * (channel) receivers, and the `/health` endpoint qontain probes.
 *
 * Channel deliveries are verified with `wireKey` (default: the
 * `QONTAIN_WIRE_KEY` qontain sets) before the handler runs; without a key
 * every delivery is refused.
 */
export class Agent {
  readonly name: string;
  readonly port: number;
  private readonly routes = new Map<string, Route>();
  readonly #verifier: WireVerifier;

  constructor(name: string, port = DEFAULT_PORT, wireKey: string | undefined = process.env[WIRE_KEY_ENV]) {
    this.name = name;
    this.port = port;
    this.#verifier = new WireVerifier(wireKey);
  }

  /** Register `fn(body) -> reply` for POST `path`. */
  route(path: string, fn: Handler): this {
    this.add(path, { signed: false, fn: (body) => fn(body) });
    return this;
  }

  /** Register `fn(message, sourceAgent) -> reply` for wire channel `name`. */
  channel(name: string, fn: ChannelHandler): this {
    this.add(`/channels/${name}`, { signed: true, fn });
    return this;
  }

  private add(path: string, route: Route): void {
    if (!path.startsWith("/")) throw new Error(`handler path "${path}" must start with '/'`);
    if (path === HEALTH_PATH) throw new Error(`handler path "${HEALTH_PATH}" is reserved for the health check`);
    if (this.routes.has(path)) throw new Error(`duplicate handler path "${path}"`);
    this.routes.set(path, route);
  }

  /** Start listening; resolves once bound (port 0 picks a free port). */
  listen(port = this.port, host = DEFAULT_HOST): Promise<Server> {
    const routes = new Map(this.routes);
    const verifier = this.#verifier;
    const server = createServer((req, res) => {
      handle(routes, verifier, req, res).catch((e: unknown) => {
        if (e instanceof AgentError) return replyError(res, e.status, e.message);
        console.error(`qontain agent: handler for ${req.url} failed:`, e);
        replyError(res, INTERNAL_ERROR, "internal error");
      });
    });
    return new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(port, host, () => resolve(server));
    });
  }
}

async function handle(
  routes: Map<string, Route>,
  verifier: WireVerifier,
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> {
  const path = req.url!.split("?")[0];
  if (req.method === "GET" && path === HEALTH_PATH) return reply(res, 200, "ok", "text/plain");
  const route = req.method === "POST" ? routes.get(path) : undefined;
  if (!route) return reply(res, 404, "", "text/plain");

  const raw = await readBody(req);
  if (raw === undefined) {
    res.setHeader("connection", "close");
    res.on("finish", () => req.socket.destroy());
    return replyError(res, 413, `request body over ${MAX_BODY_BYTES} bytes`);
  }
  let source: string | undefined;
  if (route.signed) {
    const refused = verifier.check("POST", path, req.headersDistinct, raw);
    if (refused !== undefined) {
      console.warn(`qontain agent: refused a wire delivery to ${path}: ${refused}`);
      return replyError(res, 401, refused);
    }
    source = single(req.headersDistinct[SOURCE_HEADER]);
  }
  const result = await route.fn(decode(raw), source);

  if (result === undefined || result === null) return reply(res, 204, "", "text/plain");
  if (result instanceof Uint8Array) return reply(res, 200, result, "application/octet-stream");
  if (typeof result === "string") return reply(res, 200, result, "text/plain; charset=utf-8");
  return reply(res, 200, JSON.stringify(result), "application/json");
}

/** The request body, or undefined once it passes MAX_BODY_BYTES. */
function readBody(req: IncomingMessage): Promise<Buffer | undefined> {
  return new Promise((resolve, reject) => {
    if (Number(req.headers["content-length"]) > MAX_BODY_BYTES) return resolve(undefined);
    const chunks: Buffer[] = [];
    let size = 0;
    const onData = (chunk: Buffer) => {
      size += chunk.length;
      if (size <= MAX_BODY_BYTES) return void chunks.push(chunk);
      req.off("data", onData);
      resolve(undefined);
    };
    req.on("data", onData);
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function reply(res: ServerResponse, status: number, body: string | Uint8Array, contentType: string): void {
  res.writeHead(status, { "content-type": contentType, "content-length": Buffer.byteLength(body) });
  res.end(body);
}

function replyError(res: ServerResponse, status: number, message: string): void {
  reply(res, replyStatus(status), JSON.stringify({ error: { type: "agent_error", message } }), "application/json");
}

function replyStatus(status: number): number {
  return Number.isInteger(status) && status >= MIN_STATUS && status <= MAX_STATUS ? status : INTERNAL_ERROR;
}

function decode(raw: Buffer): unknown {
  if (raw.length === 0) return undefined;
  try {
    return JSON.parse(raw.toString("utf8"));
  } catch {
    return new Uint8Array(raw);
  }
}
