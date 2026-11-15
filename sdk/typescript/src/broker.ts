import { BROKER_ENV, BrokerError, BrokerNotConfigured, BrokerTransportError, errorFor, isRecord } from "./errors.ts";

export { BROKER_ENV };
export const TOKEN_ENV = "QONTAIN_BROKER_TOKEN";
export const TOKEN_HEADER = "x-qontain-token";
export const DEFAULT_TIMEOUT_MS = 60_000;

/** How a {@link Broker} authenticates and how long it waits for a reply. */
export interface BrokerOptions {
  /** Sent as `x-qontain-token`; empty means none. */
  token?: string;
  /** Default {@link DEFAULT_TIMEOUT_MS}. */
  timeoutMs?: number;
}

/** Client for the qontain egress broker an agent runs behind. */
export class Broker {
  readonly url: string;
  readonly token: string | undefined;
  readonly timeoutMs: number;

  constructor(url: string, options: BrokerOptions = {}) {
    this.url = url.replace(/\/+$/, "");
    this.token = options.token || undefined;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  /** A client for the broker in `QONTAIN_BROKER`, with `QONTAIN_BROKER_TOKEN`. */
  static fromEnv(env: Record<string, string | undefined> = process.env, timeoutMs?: number): Broker {
    const url = env[BROKER_ENV];
    if (!url) throw new BrokerNotConfigured();
    return new Broker(url, { token: env[TOKEN_ENV], timeoutMs });
  }

  /** URL that reaches `https://{host}/{path}` through the broker. */
  egressUrl(host: string, path = ""): string {
    return `${this.url}/egress/${host}/${path.replace(/^\/+/, "")}`;
  }

  /** Invoke a host-side tool; counts against the agent's max_tool_calls. */
  callTool(name: string, args?: unknown): Promise<unknown> {
    return this.post(`/tools/${encodeURIComponent(name)}`, args);
  }

  /** Send a message on a declared wire; resolves to the receiving agent's reply. */
  send(channel: string, message: unknown): Promise<unknown> {
    return this.post(`/channels/${encodeURIComponent(channel)}`, message);
  }

  private async post(path: string, payload: unknown): Promise<unknown> {
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (this.token) headers[TOKEN_HEADER] = this.token;
    let status: number;
    let text: string;
    try {
      const response = await fetch(this.url + path, {
        method: "POST",
        headers,
        body: JSON.stringify(payload ?? null),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      status = response.status;
      text = await response.text();
    } catch (e) {
      throw new BrokerTransportError(`broker request failed: ${describe(e)}`, e);
    }
    const body = decode(text);
    if (status < 200 || status >= 300) {
      throw errorFor(status, body) ?? new BrokerError(status, message(body));
    }
    return body;
  }
}

function describe(e: unknown): string {
  if (!(e instanceof Error)) return String(e);
  if (e.name === "TimeoutError") return "timed out";
  return e.cause instanceof Error ? `${e.message} (${e.cause.message})` : e.message;
}

function decode(text: string): unknown {
  if (!text) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

function message(body: unknown): string {
  if (isRecord(body) && isRecord(body.error)) return String(body.error.message ?? "");
  return typeof body === "string" ? body : JSON.stringify(body);
}
