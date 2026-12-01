import { type BrokerDenied, BrokerNotConfigured, denialFor, isRecord } from "./errors.ts";

export const MCP_ENV_PREFIX = "QONTAIN_MCP_";
export const MCP_DENIAL_KEY = "qontain";

/** The variable qontain sets to the broker's URL for MCP server `server`. */
export function mcpEnvVar(server: string): string {
  return MCP_ENV_PREFIX + server.toUpperCase().replaceAll("-", "_");
}

/**
 * The broker URL to point an MCP client at for `server`, from
 * `QONTAIN_MCP_<SERVER>`. Throws BrokerNotConfigured when the agent was not
 * granted `server`.
 */
export function mcpUrl(server: string, env: Record<string, string | undefined> = process.env): string {
  const variable = mcpEnvVar(server);
  const url = env[variable];
  if (!url) throw new BrokerNotConfigured(variable, `is MCP server "${server}" in the agent's permissions.mcp?`);
  return url;
}

/**
 * The BrokerDenied a JSON-RPC response from the broker's MCP route
 * represents, or undefined if it is not a broker refusal (a result, or the
 * server's own JSON-RPC error).
 */
export function mcpErrorFor(response: unknown): BrokerDenied | undefined {
  const error = isRecord(response) ? response.error : undefined;
  const data = isRecord(error) ? error.data : undefined;
  const denial = isRecord(data) ? data[MCP_DENIAL_KEY] : undefined;
  if (!isRecord(error) || !isRecord(denial) || typeof denial.status !== "number") return undefined;
  return denialFor(denial.status, denial, String(error.message ?? ""), denial);
}
