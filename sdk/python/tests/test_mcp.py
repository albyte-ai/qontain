import unittest

from qontain import (
    BrokerDenied,
    BrokerNotConfigured,
    BudgetExceeded,
    PolicyDenied,
    ReplayDivergence,
    SchemaViolation,
    UpstreamError,
    mcp_error_for,
    mcp_url,
)
from qontain.errors import DENIAL_TYPE
from qontain.mcp import mcp_env_var


def refusal(reason, status, message="refused", **extra):
    qontain = {"type": DENIAL_TYPE, "reason": reason, "status": status, "server": "issues", **extra}
    return {"jsonrpc": "2.0", "id": 7, "error": {"code": -32602, "message": message, "data": {"qontain": qontain}}}


def server_error(data=None):
    error = {"code": -32602, "message": "unknown tool"}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": 1, "error": error}


class McpUrlTest(unittest.TestCase):
    def test_the_variable_name_is_the_uppercased_server_with_dashes_as_underscores(self):
        for server, expected in [("issues", "QONTAIN_MCP_ISSUES"), ("code-search", "QONTAIN_MCP_CODE_SEARCH")]:
            with self.subTest(server=server):
                self.assertEqual(mcp_env_var(server), expected)

    def test_mcp_url_reads_the_servers_variable(self):
        env = {"QONTAIN_MCP_CODE_SEARCH": "http://169.254.169.253/mcp/code-search"}
        self.assertEqual(mcp_url("code-search", env), "http://169.254.169.253/mcp/code-search")

    def test_a_server_the_agent_was_not_granted_raises_not_configured_naming_its_variable(self):
        for env in ({}, {"QONTAIN_MCP_ISSUES": ""}, {"QONTAIN_MCP_OTHER": "http://b/mcp/other"}):
            with self.subTest(env=env):
                with self.assertRaisesRegex(BrokerNotConfigured, "QONTAIN_MCP_ISSUES is not set; is MCP server 'issues'"):
                    mcp_url("issues", env)


class McpErrorForTest(unittest.TestCase):
    def test_a_broker_refusal_maps_to_the_error_its_status_names(self):
        cases = [
            ("mcp_tool_not_allowed", 403, PolicyDenied),
            ("mcp_arguments_invalid", 422, SchemaViolation),
            ("max_tool_calls_exhausted", 429, BudgetExceeded),
            ("mcp_upstream_failed", 502, UpstreamError),
            ("replay_divergence", 409, ReplayDivergence),
            ("mcp_header_mismatch", 400, BrokerDenied),
        ]
        for reason, status, error_type in cases:
            with self.subTest(reason=reason):
                response = refusal(reason, status, message=f"{reason} refused")
                error = mcp_error_for(response)
                self.assertIs(type(error), error_type)
                self.assertEqual((error.status, error.message), (status, f"{reason} refused"))
                self.assertEqual(error.detail, response["error"]["data"]["qontain"])
                self.assertTrue(error.is_denial)

    def test_the_refusals_extra_fields_are_in_the_detail(self):
        error = mcp_error_for(refusal("replay_divergence", 409, differed="request_sha256"))
        self.assertEqual((error.detail["reason"], error.detail["differed"]), ("replay_divergence", "request_sha256"))

    def test_responses_that_are_not_broker_refusals_are_not_mapped(self):
        cases = [
            ("result", {"jsonrpc": "2.0", "id": 1, "result": {"content": []}}),
            ("server's own error", server_error()),
            ("other data", server_error({"line": 3})),
            ("qontain not an object", server_error({"qontain": "x"})),
            ("other denial type", server_error({"qontain": {"type": "other", "status": 403}})),
            ("no status", server_error({"qontain": {"type": DENIAL_TYPE}})),
            ("flat error", {"error": "flat"}),
            ("not an object", [1]),
            ("nothing", None),
        ]
        for name, response in cases:
            with self.subTest(name):
                self.assertIsNone(mcp_error_for(response))


if __name__ == "__main__":
    unittest.main()
