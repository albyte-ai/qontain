import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  BrokerDenied,
  type BrokerError,
  BrokerNotConfigured,
  BudgetExceeded,
  mcpErrorFor,
  mcpUrl,
  PolicyDenied,
  ReplayDivergence,
  SchemaViolation,
  UpstreamError,
} from "../src/index.ts";
import { DENIAL_TYPE } from "../src/errors.ts";
import { mcpEnvVar } from "../src/mcp.ts";

function refusal(reason: string, status: number, message = "refused", extra: Record<string, unknown> = {}) {
  const qontain = { type: DENIAL_TYPE, reason, status, server: "issues", ...extra };
  return { jsonrpc: "2.0", id: 7, error: { code: -32602, message, data: { qontain } } };
}

function serverError(data?: unknown) {
  return { jsonrpc: "2.0", id: 1, error: { code: -32602, message: "unknown tool", ...(data === undefined ? {} : { data }) } };
}

describe("mcpUrl", () => {
  it("names the variable after the uppercased server with dashes as underscores", () => {
    assert.equal(mcpEnvVar("issues"), "QONTAIN_MCP_ISSUES");
    assert.equal(mcpEnvVar("code-search"), "QONTAIN_MCP_CODE_SEARCH");
  });

  it("reads the server's variable", () => {
    const env = { QONTAIN_MCP_CODE_SEARCH: "http://169.254.169.253/mcp/code-search" };
    assert.equal(mcpUrl("code-search", env), "http://169.254.169.253/mcp/code-search");
  });

  it("throws BrokerNotConfigured naming the variable for a server the agent was not granted", () => {
    for (const env of [{}, { QONTAIN_MCP_ISSUES: "" }, { QONTAIN_MCP_OTHER: "http://b/mcp/other" }]) {
      assert.throws(
        () => mcpUrl("issues", env),
        (e: unknown) => e instanceof BrokerNotConfigured && /QONTAIN_MCP_ISSUES is not set; is MCP server "issues"/.test(e.message),
        JSON.stringify(env),
      );
    }
  });
});

describe("mcpErrorFor", () => {
  it("maps a broker refusal to the error its status names", () => {
    const cases: [string, number, typeof BrokerError][] = [
      ["mcp_tool_not_allowed", 403, PolicyDenied],
      ["mcp_arguments_invalid", 422, SchemaViolation],
      ["max_tool_calls_exhausted", 429, BudgetExceeded],
      ["mcp_upstream_failed", 502, UpstreamError],
      ["replay_divergence", 409, ReplayDivergence],
      ["mcp_header_mismatch", 400, BrokerDenied],
    ];
    for (const [reason, status, ErrorType] of cases) {
      const response = refusal(reason, status, `${reason} refused`);
      const error = mcpErrorFor(response);
      assert.equal(error?.constructor, ErrorType, reason);
      assert.deepEqual([error?.status, error?.message, error?.detail, error?.isDenial], [
        status,
        `${reason} refused (HTTP ${status})`,
        response.error.data.qontain,
        true,
      ]);
    }
  });

  it("keeps the refusal's extra fields in the detail", () => {
    const error = mcpErrorFor(refusal("replay_divergence", 409, "refused", { differed: "request_sha256" }));
    assert.deepEqual(error?.detail, {
      type: DENIAL_TYPE,
      reason: "replay_divergence",
      status: 409,
      server: "issues",
      differed: "request_sha256",
    });
  });

  it("leaves responses that are not broker refusals unmapped", () => {
    const cases: [string, unknown][] = [
      ["result", { jsonrpc: "2.0", id: 1, result: { content: [] } }],
      ["server's own error", serverError()],
      ["other data", serverError({ line: 3 })],
      ["qontain not an object", serverError({ qontain: "x" })],
      ["other denial type", serverError({ qontain: { type: "other", status: 403 } })],
      ["no status", serverError({ qontain: { type: DENIAL_TYPE } })],
      ["flat error", { error: "flat" }],
      ["not an object", [1]],
      ["nothing", undefined],
    ];
    for (const [name, response] of cases) {
      assert.equal(mcpErrorFor(response), undefined, name);
    }
  });
});
