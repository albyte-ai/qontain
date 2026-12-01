use super::*;
use rstest::rstest;
use serde_json::json;

#[rstest]
#[case(Reason::ParseError, "mcp_parse_error", -32700, 400, Outcome::RejectedNotJson)]
#[case(Reason::InvalidRequest, "mcp_invalid_request", -32600, 400, Outcome::RejectedNotJson)]
#[case(Reason::HeaderMismatch, "mcp_header_mismatch", -32020, 400, Outcome::RejectedHeaderMismatch)]
#[case(
    Reason::UnsupportedProtocolVersion,
    "mcp_protocol_version_unsupported",
    -32022,
    400,
    Outcome::DeniedNotAllowed
)]
#[case(Reason::MethodNotAllowed, "mcp_method_not_allowed", -32601, 403, Outcome::DeniedNotAllowed)]
#[case(Reason::ToolNotAllowed, "mcp_tool_not_allowed", -32602, 403, Outcome::DeniedNotAllowed)]
#[case(Reason::ArgumentsInvalid, "mcp_arguments_invalid", -32602, 422, Outcome::RejectedSchema)]
#[case(
    Reason::ServerRequestDenied,
    "mcp_server_request_denied",
    -32001,
    403,
    Outcome::DeniedNotAllowed
)]
#[case(Reason::ToolCallsExhausted, "max_tool_calls_exhausted", -32002, 429, Outcome::DeniedBudget)]
#[case(Reason::ConcurrencyLimit, "concurrency_limit", -32002, 429, Outcome::DeniedBudget)]
#[case(
    Reason::BudgetStoreUnavailable,
    "budget_store_unavailable",
    -32003,
    503,
    Outcome::DeniedBudget
)]
#[case(Reason::UpstreamFailed, "mcp_upstream_failed", -32004, 502, Outcome::BackendFailed)]
#[case(
    Reason::UpstreamUnauthorized,
    "mcp_upstream_unauthorized",
    -32005,
    502,
    Outcome::BackendFailed
)]
#[case(Reason::ReplayDivergence, "replay_divergence", -32006, 409, Outcome::ReplayDiverged)]
#[case(Reason::ReplayExhausted, "replay_exhausted", -32006, 410, Outcome::ReplayDiverged)]
fn each_reason_has_its_code_sdk_status_and_outcome(
    #[case] reason: Reason,
    #[case] name: &str,
    #[case] code: i64,
    #[case] status: u16,
    #[case] outcome: Outcome,
) {
    assert_eq!(reason.as_str(), name);
    assert_eq!(reason.code(), code);
    assert_eq!(reason.status().as_u16(), status);
    assert_eq!(reason.outcome(), outcome);
}

async fn body_of(response: Response<Body>) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn a_refused_request_gets_http_200_with_the_denial_under_data_qontain() {
    let refusal = Refusal::new(Reason::ToolNotAllowed, "Unknown tool: rm").with("name", "rm");

    let response = refusal.response(Some(&json!(7)), "issues");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert_eq!(
        body_of(response).await,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "error": {
                "code": -32602,
                "message": "Unknown tool: rm",
                "data": {"qontain": {
                    "type": "qontain_egress_denied",
                    "reason": "mcp_tool_not_allowed",
                    "status": 403,
                    "server": "issues",
                    "name": "rm",
                }},
            },
        })
    );
}

#[rstest]
#[case::transport_refusal(Reason::HeaderMismatch, Some(json!(1)))]
#[case::notification(Reason::MethodNotAllowed, None)]
#[tokio::test]
async fn a_refused_transport_or_notification_gets_http_400(
    #[case] reason: Reason,
    #[case] id: Option<Value>,
) {
    let response = Refusal::new(reason, "no").response(id.as_ref(), "issues");

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_of(response).await;
    assert_eq!(body["id"], id.unwrap_or(Value::Null));
    assert_eq!(body["error"]["data"]["qontain"]["reason"], reason.as_str());
}
