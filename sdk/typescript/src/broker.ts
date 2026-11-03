import { BrokerError, errorFor, isRecord } from "./errors.ts";

export const BROKER_ENV = "QONTAIN_BROKER";
export const TOKEN_ENV = "QONTAIN_BROKER_TOKEN";

export interface BrokerOptions {
  token?: string;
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
    this.timeoutMs = options.timeoutMs ?? 60_000;
  }

  static fromEnv(env: Record<string, string | undefined> = process.env, timeoutMs?: number): Broker {
    const url = env[BROKER_ENV];
    if (!url) {
      throw new Error(`${BROKER_ENV} is not set; is this agent running under qontain with a broker?`);
    }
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
    if (this.token) headers.authorization = `Bearer ${this.token}`;
    const response = await fetch(this.url + path, {
      method: "POST",
      headers,
      body: payload === undefined ? "" : JSON.stringify(payload),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const body = decode(await response.text());
    if (!response.ok) {
      throw errorFor(response.status, body) ?? new BrokerError(response.status, message(body));
    }
    return body;
  }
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
