import unittest

from qontain import (
    BrokerAuthError,
    BrokerDenied,
    BrokerError,
    BrokerNotConfigured,
    BrokerTransportError,
    BrokerUnavailable,
    BudgetExceeded,
    PolicyDenied,
    ReplayDivergence,
    ReplayExhausted,
    SchemaViolation,
    ToolUnavailable,
    UpstreamError,
)
from qontain.errors import DENIAL_TYPE, error_for


def denial(message, detail=None):
    error = {"type": DENIAL_TYPE, "message": message}
    if detail is not None:
        error["detail"] = detail
    return {"error": error}


class ErrorForTest(unittest.TestCase):
    def test_broker_denials_map_to_one_class_per_status(self):
        cases = [
            (401, BrokerAuthError),
            (403, PolicyDenied),
            (409, ReplayDivergence),
            (410, ReplayExhausted),
            (422, SchemaViolation),
            (429, BudgetExceeded),
            (501, ToolUnavailable),
            (502, UpstreamError),
            (503, BrokerUnavailable),
            (418, BrokerDenied),
        ]
        for status, error_type in cases:
            with self.subTest(status=status):
                error = error_for(status, denial("refused", {"why": status}))
                self.assertIs(type(error), error_type)
                self.assertEqual((error.status, error.message, error.detail), (status, "refused", {"why": status}))
                self.assertTrue(error.is_denial)
                self.assertEqual(str(error), f"refused (HTTP {status})")

    def test_bodies_that_are_not_broker_denials_are_not_mapped(self):
        cases = [
            {"error": {"type": "not_found", "message": "nope"}},
            {"error": "flat"},
            {"other": 1},
            "text",
            None,
        ]
        for body in cases:
            with self.subTest(body=body):
                self.assertIsNone(error_for(403, body))

    def test_a_denial_without_message_or_detail_has_empty_ones(self):
        error = error_for(403, {"error": {"type": DENIAL_TYPE}})
        self.assertEqual((error.message, error.detail), ("", None))


class ErrorClassesTest(unittest.TestCase):
    def test_errors_without_a_response_have_no_status_and_are_not_denials(self):
        for error in (BrokerTransportError("broker request failed: refused"), BrokerNotConfigured()):
            with self.subTest(error=type(error).__name__):
                self.assertIsInstance(error, BrokerError)
                self.assertIsNone(error.status)
                self.assertFalse(error.is_denial)
                self.assertEqual(str(error), error.message)

    def test_not_configured_explains_the_missing_variable(self):
        error = BrokerNotConfigured()
        self.assertIsInstance(error, RuntimeError)
        self.assertIn("QONTAIN_BROKER is not set", str(error))


if __name__ == "__main__":
    unittest.main()
