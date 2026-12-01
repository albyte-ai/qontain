export const BROKER_ENV = "QONTAIN_BROKER";

/**
 * The qontain broker refused or could not complete a request. `status` is
 * the HTTP status, or undefined when no response arrived.
 */
export class BrokerError extends Error {
  readonly status: number | undefined;
  readonly detail: unknown;

  constructor(status: number | undefined, message: string, detail?: unknown, options?: ErrorOptions) {
    super(status === undefined ? message : `${message} (HTTP ${status})`, options);
    this.name = new.target.name;
    this.status = status;
    this.detail = detail;
  }

  /** True when the broker's policy refused the request. */
  get isDenial(): boolean {
    return false;
  }
}

/** The broker's policy refused the request. */
export class BrokerDenied extends BrokerError {
  override get isDenial(): boolean {
    return true;
  }
}

/** Missing or wrong QONTAIN_BROKER_TOKEN. */
export class BrokerAuthError extends BrokerDenied {}
/** Destination, tool or channel not allowed for this agent. */
export class PolicyDenied extends BrokerDenied {}
/** Replay mode has no more recorded responses for this agent. */
export class ReplayExhausted extends BrokerDenied {}
/** Strict replay has no recorded response to this request (`detail.differed` says why), or only a truncated one. */
export class ReplayDivergence extends BrokerDenied {}
/** The channel message does not match the wire's JSON schema. */
export class SchemaViolation extends BrokerDenied {}
/** Token, cost or tool-call budget is used up. */
export class BudgetExceeded extends BrokerDenied {}
/** No backend is registered on the host for this tool. */
export class ToolUnavailable extends BrokerDenied {}
/** The upstream API, tool backend or receiving agent failed. */
export class UpstreamError extends BrokerDenied {}
/** The broker's circuit breaker is tripped (fleet spend ceiling or kill switch). */
export class BrokerUnavailable extends BrokerDenied {}

/** The request could not be sent or the reply not read, including timeouts. */
export class BrokerTransportError extends BrokerError {
  constructor(message: string, cause?: unknown) {
    super(undefined, message, undefined, { cause });
  }
}

/** QONTAIN_BROKER, or the QONTAIN_MCP_<SERVER> asked for, is not set. */
export class BrokerNotConfigured extends BrokerError {
  constructor(variable = BROKER_ENV, hint = "is this agent running under qontain with a broker?") {
    super(undefined, `${variable} is not set; ${hint}`);
  }
}

const BY_STATUS: Record<number, typeof BrokerDenied> = {
  401: BrokerAuthError,
  403: PolicyDenied,
  409: ReplayDivergence,
  410: ReplayExhausted,
  422: SchemaViolation,
  429: BudgetExceeded,
  501: ToolUnavailable,
  502: UpstreamError,
  503: BrokerUnavailable,
};

export const DENIAL_TYPE = "qontain_egress_denied";

/** The BrokerDenied a broker response represents, or undefined if it is not a broker denial. */
export function errorFor(status: number, body: unknown): BrokerDenied | undefined {
  const error = isRecord(body) ? body.error : undefined;
  if (!isRecord(error)) return undefined;
  return denialFor(status, error, String(error.message ?? ""), error.detail);
}

/** The BrokerDenied for `status`, or undefined if `denial` is not of the broker's denial type. */
export function denialFor(
  status: number,
  denial: Record<string, unknown>,
  message: string,
  detail: unknown,
): BrokerDenied | undefined {
  if (denial.type !== DENIAL_TYPE) return undefined;
  const ErrorType = BY_STATUS[status] ?? BrokerDenied;
  return new ErrorType(status, message, detail);
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
