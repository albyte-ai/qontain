//! The broker's Prometheus metrics: every surface counts what it admitted
//! and what it refused, whatever refused it, and metered tokens add up.

mod common {
    pub mod network;
    pub mod provider_broker;
}

use common::network::{AGENT, RunningBroker, loopback_policy, upstream_host};
use common::provider_broker::{Answer, scripted_upstream};
use qontain::network::broker::AgentPolicy;

const TOOL_TOKEN: &str = "tok";

async fn metrics(broker: &RunningBroker) -> String {
    let response = reqwest::get(broker.url("/metrics"))
        .await
        .expect("read the metrics");
    assert_eq!(response.status(), 200);
    response.text().await.expect("a metrics body")
}

fn assert_lines(body: &str, lines: &[&str]) {
    for line in lines {
        assert!(body.lines().any(|l| l == *line), "missing {line:?}: {body}");
    }
}

#[tokio::test]
async fn egress_admissions_refusals_and_metered_tokens_are_counted() {
    let upstream = scripted_upstream(|_: &str| {
        Answer::json(
            r#"{"model":"claude-sonnet-4-5","usage":{"input_tokens":600,"output_tokens":400}}"#,
        )
    })
    .await;
    let broker = RunningBroker::start(
        vec![loopback_policy(AGENT, &[upstream_host(upstream.addr)])],
        |b| b,
    )
    .await;
    let client = reqwest::Client::new();

    let allowed = client
        .post(broker.egress_url(&upstream_host(upstream.addr), "v1/messages"))
        .body("{}")
        .send()
        .await
        .expect("send through the broker");
    assert_eq!(allowed.status(), 200);
    allowed.bytes().await.expect("read the response");
    let denied = client
        .post(broker.egress_url("evil.com", "x"))
        .body("{}")
        .send()
        .await
        .expect("send through the broker");
    assert_eq!(denied.status(), 403);
    assert_eq!(upstream.hits(), 1);

    let body = metrics(&broker).await;
    assert_lines(
        &body,
        &[
            "qontain_egress_requests_total 1",
            "qontain_egress_denied_total 1",
            "qontain_prompt_tokens_total 600",
            "qontain_completion_tokens_total 400",
            "# TYPE qontain_cost_usd_total counter",
            "qontain_cost_usd_total 0.007800",
        ],
    );
}

#[tokio::test]
async fn channel_and_tool_refusals_are_counted_like_egress_whatever_refused_them() {
    let policy = AgentPolicy {
        tools_allowed: vec!["missing".into()],
        ..loopback_policy(AGENT, &[])
    };
    let broker =
        RunningBroker::start(vec![policy], |b| b.with_auth_token(Some(TOOL_TOKEN.into()))).await;
    let client = reqwest::Client::new();
    let post = |path: &str, token: Option<&str>| {
        let mut request = client.post(broker.url(path)).body("{}");
        if let Some(token) = token {
            request = request.header("x-qontain-token", token);
        }
        request.send()
    };
    let status = |r: reqwest::Result<reqwest::Response>| r.expect("send to the broker").status();

    // Auth, policy, no wire, no backend.
    assert_eq!(status(post("/tools/missing", None).await), 401);
    assert_eq!(status(post("/tools/other", Some(TOOL_TOKEN)).await), 403);
    assert_eq!(status(post("/tools/missing", Some(TOOL_TOKEN)).await), 501);
    assert_eq!(status(post("/channels/none", None).await), 401);
    assert_eq!(status(post("/channels/none", Some(TOOL_TOKEN)).await), 403);
    assert_eq!(status(post("/egress/x.com/y", None).await), 401);

    let body = metrics(&broker).await;
    assert_lines(
        &body,
        &[
            "qontain_tool_denied_total 3",
            "qontain_tool_calls_total 0",
            "qontain_channel_denied_total 2",
            "qontain_egress_denied_total 1",
        ],
    );
}
