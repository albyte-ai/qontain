/** The qontain broker refused or could not complete a request. */
export class BrokerError extends Error {
  readonly status: number;
  readonly detail: unknown;

  constructor(status: number, message: string, detail?: unknown) {
    super(`${message} (HTTP ${status})`);
    this.name = new.target.name;
    this.status = status;
    this.detail = detail;
  }
}

/** Missing or wrong QONTAIN_BROKER_TOKEN. */
export class BrokerAuthError extends BrokerError {}
/** Destination, tool or channel not allowed for this agent. */
export class PolicyDenied extends BrokerError {}
/** Replay mode has no more recorded responses for this agent. */
export class ReplayExhausted extends BrokerError {}
/** The channel message does not match the wire's JSON schema. */
export class SchemaViolation extends BrokerError {}
/** Token, cost or tool-call budget is used up. */
export class BudgetExceeded extends BrokerError {}
/** No backend is registered on the host for this tool. */
export class ToolUnavailable extends BrokerError {}
/** The upstream API, tool backend or receiving agent failed. */
export class UpstreamError extends BrokerError {}
/** The broker's circuit breaker is tripped (fleet spend ceiling or kill switch). */
export class BrokerUnavailable extends BrokerError {}

const BY_STATUS: Record<number, typeof BrokerError> = {
  401: BrokerAuthError,
  403: PolicyDenied,
  410: ReplayExhausted,
  422: SchemaViolation,
  429: BudgetExceeded,
  501: ToolUnavailable,
  502: UpstreamError,
  503: BrokerUnavailable,
};

export const DENIAL_TYPE = "qontain_egress_denied";

/** The BrokerError a broker response represents, or undefined if it is not a broker denial. */
export function errorFor(status: number, body: unknown): BrokerError | undefined {
  const error = isRecord(body) ? body.error : undefined;
  if (!isRecord(error) || error.type !== DENIAL_TYPE) return undefined;
  const ErrorType = BY_STATUS[status] ?? BrokerError;
  return new ErrorType(status, String(error.message ?? ""), error.detail);
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
