import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";

export const HEALTH_PATH = "/health";
export const SOURCE_HEADER = "x-qontain-source-agent";

export type Handler = (body: unknown) => unknown | Promise<unknown>;
export type ChannelHandler = (message: unknown, sourceAgent: string | undefined) => unknown | Promise<unknown>;

type Route = (body: unknown, source: string | undefined) => unknown | Promise<unknown>;

/**
 * HTTP server for an agent's declared ports: request handlers, wire
 * (channel) receivers, and the `/health` endpoint qontain probes.
 */
export class Agent {
  readonly name: string;
  readonly port: number;
  private readonly routes = new Map<string, Route>();

  constructor(name: string, port = 8080) {
    this.name = name;
    this.port = port;
  }

  /** Register `fn(body) -> reply` for POST `path`. */
  route(path: string, fn: Handler): this {
    this.add(path, (body) => fn(body));
    return this;
  }

  /** Register `fn(message, sourceAgent) -> reply` for wire channel `name`. */
  channel(name: string, fn: ChannelHandler): this {
    this.add(`/channels/${name}`, fn);
    return this;
  }

  private add(path: string, fn: Route): void {
    if (!path.startsWith("/")) throw new Error(`handler path "${path}" must start with '/'`);
    if (path === HEALTH_PATH) throw new Error(`handler path "${HEALTH_PATH}" is reserved for the health check`);
    if (this.routes.has(path)) throw new Error(`duplicate handler path "${path}"`);
    this.routes.set(path, fn);
  }

  /** Start listening; resolves once bound (port 0 picks a free port). */
  listen(port = this.port, host = "0.0.0.0"): Promise<Server> {
    const routes = new Map(this.routes);
    const server = createServer((req, res) => {
      handle(routes, req, res).catch((e: unknown) => reply(res, 500, errorBody(e), "application/json"));
    });
    return new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(port, host, () => resolve(server));
    });
  }
}

async function handle(routes: Map<string, Route>, req: IncomingMessage, res: ServerResponse): Promise<void> {
  const path = (req.url ?? "/").split("?")[0];
  if (req.method === "GET" && path === HEALTH_PATH) return reply(res, 200, "ok", "text/plain");
  const route = req.method === "POST" ? routes.get(path) : undefined;
  if (!route) return reply(res, 404, "", "text/plain");

  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  const source = req.headers[SOURCE_HEADER];
  const result = await route(decode(Buffer.concat(chunks)), Array.isArray(source) ? source[0] : source);

  if (result === undefined || result === null) return reply(res, 204, "", "text/plain");
  if (result instanceof Uint8Array) return reply(res, 200, result, "application/octet-stream");
  if (typeof result === "string") return reply(res, 200, result, "text/plain; charset=utf-8");
  return reply(res, 200, JSON.stringify(result), "application/json");
}

function reply(res: ServerResponse, status: number, body: string | Uint8Array, contentType: string): void {
  res.writeHead(status, { "content-type": contentType, "content-length": Buffer.byteLength(body) });
  res.end(body);
}

function errorBody(e: unknown): string {
  return JSON.stringify({ error: { type: "agent_error", message: e instanceof Error ? e.message : String(e) } });
}

function decode(raw: Buffer): unknown {
  if (raw.length === 0) return undefined;
  try {
    return JSON.parse(raw.toString("utf8"));
  } catch {
    return new Uint8Array(raw);
  }
}
