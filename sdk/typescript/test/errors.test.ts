import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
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
} from "../src/index.ts";
import { DENIAL_TYPE, errorFor, isRecord } from "../src/errors.ts";

describe("errorFor", () => {
  it("maps broker denials to one class per status", () => {
    const cases: [number, typeof BrokerError][] = [
      [401, BrokerAuthError],
      [403, PolicyDenied],
      [409, ReplayDivergence],
      [410, ReplayExhausted],
      [422, SchemaViolation],
      [429, BudgetExceeded],
      [501, ToolUnavailable],
      [502, UpstreamError],
      [503, BrokerUnavailable],
      [418, BrokerDenied],
    ];
    for (const [status, ErrorType] of cases) {
      const error = errorFor(status, { error: { type: DENIAL_TYPE, message: "refused", detail: { why: status } } });
      assert.ok(error instanceof ErrorType, String(status));
      assert.equal(error.constructor, ErrorType);
      assert.equal(error.name, ErrorType.name);
      assert.deepEqual([error.status, error.message, error.detail, error.isDenial], [
        status,
        `refused (HTTP ${status})`,
        { why: status },
        true,
      ]);
    }
  });

  it("leaves bodies that are not broker denials unmapped", () => {
    for (const body of [{ error: { type: "not_found", message: "nope" } }, { error: "flat" }, { other: 1 }, [1], "text", null, undefined]) {
      assert.equal(errorFor(403, body), undefined, JSON.stringify(body));
    }
  });

  it("gives a denial without message or detail empty ones", () => {
    const error = errorFor(403, { error: { type: DENIAL_TYPE } });
    assert.deepEqual([error?.message, error?.detail], [" (HTTP 403)", undefined]);
  });
});

describe("error classes", () => {
  it("have no status and are not denials when no response arrived", () => {
    const cause = new Error("refused");
    const transport = new BrokerTransportError("broker request failed: refused", cause);
    assert.equal(transport.cause, cause);
    for (const error of [transport, new BrokerNotConfigured()]) {
      assert.ok(error instanceof BrokerError);
      assert.deepEqual([error.status, error.isDenial], [undefined, false], error.name);
    }
  });

  it("explain a missing broker", () => {
    assert.match(new BrokerNotConfigured().message, /QONTAIN_BROKER is not set/);
  });

  it("isRecord accepts only plain objects", () => {
    for (const [value, expected] of [[{}, true], [[], false], [null, false], ["x", false]] as const) {
      assert.equal(isRecord(value), expected, JSON.stringify(value));
    }
  });
});
