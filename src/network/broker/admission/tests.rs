use super::*;
use crate::state::budget_store::Reserve;
use rstest::rstest;
use std::sync::Mutex;
use std::time::Duration;

const AGENT: &str = "a";
const ID: ReservationId = ReservationId(7);
const FORCED_ID: ReservationId = ReservationId(8);
/// Builtin prices per million tokens.
const HAIKU: (f64, f64) = (1.0, 5.0);
const GEMINI_FLASH: (f64, f64) = (0.30, 2.50);

fn generic(body: &[u8]) -> Estimate {
    estimate(body, &Endpoint::NotProvider, Prices::builtin())
}

fn metered(model: Option<&str>) -> Endpoint {
    Endpoint::Metered {
        provider: "gemini",
        model: model.map(String::from),
    }
}

fn priced(input_tokens: u64, output_tokens: u64, (input, output): (f64, f64)) -> f64 {
    (input_tokens as f64 * input + output_tokens as f64 * output) / TOKENS_PER_PRICE_UNIT
}

#[rstest]
#[case::anthropic_and_openai(br#"{"max_tokens":100}"#.to_vec(), 100)]
#[case::openai_completion(br#"{"max_completion_tokens":7}"#.to_vec(), 7)]
#[case::openai_responses(br#"{"max_output_tokens":8}"#.to_vec(), 8)]
#[case::bedrock_converse(br#"{"inferenceConfig":{"maxTokens":9}}"#.to_vec(), 9)]
#[case::gemini(br#"{"generationConfig":{"maxOutputTokens":50}}"#.to_vec(), 50)]
#[case::the_first_known_place_wins(br#"{"max_completion_tokens":7,"max_tokens":5}"#.to_vec(), 5)]
#[case::the_largest_kept(format!(r#"{{"max_tokens":{MAX_OUTPUT_ESTIMATE}}}"#).into_bytes(), MAX_OUTPUT_ESTIMATE)]
#[case::clamped(format!(r#"{{"max_tokens":{}}}"#, MAX_OUTPUT_ESTIMATE + 1).into_bytes(), MAX_OUTPUT_ESTIMATE)]
#[case::absurd(format!(r#"{{"max_tokens":{}}}"#, u64::MAX).into_bytes(), MAX_OUTPUT_ESTIMATE)]
#[case::not_a_number(br#"{"max_tokens":"100"}"#.to_vec(), DEFAULT_MAX_OUTPUT)]
#[case::no_limit(br#"{"model":"m"}"#.to_vec(), DEFAULT_MAX_OUTPUT)]
#[case::not_json(b"not json".to_vec(), DEFAULT_MAX_OUTPUT)]
fn the_output_estimate_is_the_requests_limit_clamped(#[case] body: Vec<u8>, #[case] output: u64) {
    let e = generic(&body);
    assert_eq!(e.output_tokens, output);
    assert!(e.tokens() < u64::MAX);
}

#[test]
fn the_input_estimate_is_four_bytes_per_token() {
    let body = br#"{"model":"claude-haiku-4-5","max_tokens":100}"#;
    let e = generic(body);
    assert_eq!(e.input_tokens, body.len() as u64 / 4);
    assert_eq!(e.tokens(), e.input_tokens + 100);
}

#[test]
fn a_request_naming_a_known_model_is_priced_at_its_rate() {
    let e = generic(br#"{"model":"claude-haiku-4-5","max_tokens":100}"#);
    assert!(e.generation);
    assert_eq!(e.model.as_deref(), Some("claude-haiku-4-5"));
    assert_eq!(e.price_source, PriceSource::Builtin);
    assert!((e.cost - priced(e.input_tokens, 100, HAIKU)).abs() < 1e-12);
}

#[test]
fn a_request_naming_no_model_is_priced_at_the_highest_rate() {
    let e = generic(br#"{"max_tokens":100}"#);
    assert_eq!(e.model, None);
    assert_eq!(e.price_source, PriceSource::Fallback);
    let fallback = Prices::builtin().rates(None, e.input_tokens);
    let expected = priced(e.input_tokens, 100, (fallback.input, fallback.output));
    assert!((e.cost - expected).abs() < 1e-12);
    assert!(e.cost > priced(e.input_tokens, 100, HAIKU));
}

#[test]
fn the_model_in_the_url_is_priced_over_the_one_in_the_body() {
    let e = estimate(
        br#"{"model":"claude-haiku-4-5","generationConfig":{"maxOutputTokens":50}}"#,
        &metered(Some("gemini-2.5-flash")),
        Prices::builtin(),
    );
    assert_eq!(e.model.as_deref(), Some("gemini-2.5-flash"));
    assert!((e.cost - priced(e.input_tokens, 50, GEMINI_FLASH)).abs() < 1e-12);
}

#[test]
fn a_metered_endpoint_without_a_url_model_uses_the_body_model() {
    let e = estimate(
        br#"{"model":"claude-haiku-4-5"}"#,
        &metered(None),
        Prices::builtin(),
    );
    assert_eq!(e.model.as_deref(), Some("claude-haiku-4-5"));
}

#[rstest]
#[case::metered_without_a_body_model(metered(Some("gemini-2.5-flash")), b"{}".as_slice(), true)]
#[case::safe_with_a_body_model(Endpoint::Safe { provider: "anthropic" }, br#"{"model":"claude-haiku-4-5"}"#.as_slice(), false)]
#[case::other_host_with_a_body_model(Endpoint::NotProvider, br#"{"model":"m"}"#.as_slice(), true)]
#[case::other_host_without_a_body_model(Endpoint::NotProvider, b"{}".as_slice(), false)]
#[case::unmetered_with_a_body_model(Endpoint::Unmetered { provider: "openai", what: "files" }, br#"{"model":"m"}"#.as_slice(), true)]
#[case::unmetered_without_a_body_model(Endpoint::Unmetered { provider: "openai", what: "files" }, b"{}".as_slice(), false)]
#[case::a_model_that_is_not_text(Endpoint::NotProvider, br#"{"model":1}"#.as_slice(), false)]
fn the_endpoint_decides_whether_a_request_is_billed(
    #[case] endpoint: Endpoint,
    #[case] body: &[u8],
    #[case] billed: bool,
) {
    assert_eq!(
        estimate(body, &endpoint, Prices::builtin()).generation,
        billed
    );
}

/// A budget store that answers reservations from a script and records
/// what it was asked.
#[derive(Default)]
struct ScriptedStore {
    ceiling: bool,
    reserve: Option<Reserve>,
    force: Option<Reserve>,
    fail_force: bool,
    asked: Mutex<Vec<String>>,
}

impl ScriptedStore {
    fn answering(reserve: Reserve) -> Self {
        Self {
            reserve: Some(reserve),
            ..Self::default()
        }
    }

    fn forcing(mut self, force: Reserve) -> Self {
        self.force = Some(force);
        self
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl BudgetStore for ScriptedStore {
    fn try_reserve_egress(
        &self,
        agent: &str,
        budget: Option<&Budget>,
        est_tokens: u64,
        est_cost: f64,
    ) -> anyhow::Result<Reserve> {
        self.asked.lock().unwrap().push(format!(
            "reserve {agent} budget={} {est_tokens} {est_cost}",
            budget.is_some()
        ));
        self.reserve
            .ok_or_else(|| anyhow::anyhow!("store unreachable"))
    }

    fn force_reserve_egress(
        &self,
        agent: &str,
        est_tokens: u64,
        est_cost: f64,
    ) -> anyhow::Result<Reserve> {
        self.asked
            .lock()
            .unwrap()
            .push(format!("force {agent} {est_tokens} {est_cost}"));
        if self.fail_force {
            anyhow::bail!("store unreachable");
        }
        Ok(self.force.expect("force_reserve_egress was not scripted"))
    }

    fn has_ceiling(&self) -> bool {
        self.ceiling
    }

    fn refresh_egress(&self, _agent: &str, _id: ReservationId) -> bool {
        unreachable!("admission never refreshes")
    }

    fn release_egress(&self, _agent: &str, _id: ReservationId) {
        unreachable!("admission never releases")
    }

    fn try_reserve_tool_call(
        &self,
        _agent: &str,
        _max_calls: Option<u64>,
    ) -> anyhow::Result<Reserve> {
        unreachable!("admission never reserves tool calls")
    }

    fn commit_tool_call(&self, _agent: &str, _id: ReservationId) {
        unreachable!("admission never commits tool calls")
    }

    fn release_tool_call(&self, _agent: &str, _id: ReservationId) {
        unreachable!("admission never releases tool calls")
    }

    fn reservation_ttl(&self) -> Duration {
        Duration::from_secs(60)
    }
}

/// An admission as something to compare: its kind, reservation and
/// whether it is over budget.
fn outcome(admission: Admission) -> (&'static str, Option<ReservationId>, bool) {
    match admission {
        Admission::Admitted {
            reservation,
            over_budget,
        } => ("admitted", reservation, over_budget),
        Admission::Denied => ("denied", None, false),
        Admission::StoreUnavailable => ("store_unavailable", None, false),
        Admission::CeilingReached => ("ceiling_reached", None, false),
    }
}

fn request_estimate() -> Estimate {
    Estimate {
        input_tokens: 10,
        output_tokens: 90,
        cost: 0.5,
        generation: true,
        model: None,
        price_source: PriceSource::Fallback,
    }
}

fn budget(on_exceed: BudgetAction) -> Budget {
    Budget {
        on_exceed,
        ..Budget::default()
    }
}

async fn admitted(
    store: &ScriptedStore,
    budget: Option<&Budget>,
    billed: bool,
) -> (&'static str, Option<ReservationId>, bool) {
    outcome(
        admit(store, AGENT, budget, &request_estimate(), billed)
            .await
            .unwrap(),
    )
}

#[rstest]
#[case::no_budget_and_no_ceiling(None, false, true)]
#[case::budget_on_a_free_endpoint(Some(budget(BudgetAction::Stop)), false, false)]
#[case::ceiling_on_a_free_endpoint(None, true, false)]
#[tokio::test]
async fn a_request_with_nothing_to_check_is_admitted_without_a_reservation(
    #[case] agent_budget: Option<Budget>,
    #[case] ceiling: bool,
    #[case] billed: bool,
) {
    let store = ScriptedStore {
        ceiling,
        ..ScriptedStore::default()
    };
    assert_eq!(
        admitted(&store, agent_budget.as_ref(), billed).await,
        ("admitted", None, false)
    );
    assert!(store.asked().is_empty(), "{:?}", store.asked());
}

#[tokio::test]
async fn a_request_is_reserved_at_its_estimate_against_the_agents_budget() {
    let store = ScriptedStore::answering(Reserve::Admitted(ID));
    assert_eq!(
        admitted(&store, Some(&budget(BudgetAction::Stop)), true).await,
        ("admitted", Some(ID), false)
    );
    assert_eq!(store.asked(), ["reserve a budget=true 100 0.5"]);
}

#[tokio::test]
async fn an_agent_without_a_budget_is_reserved_against_the_ceiling() {
    let store = ScriptedStore {
        ceiling: true,
        ..ScriptedStore::answering(Reserve::Exhausted)
    };
    assert_eq!(admitted(&store, None, true).await, ("denied", None, false));
    assert_eq!(store.asked(), ["reserve a budget=false 100 0.5"]);
}

#[rstest]
#[case::ceiling_with_stop(Reserve::CeilingReached, BudgetAction::Stop, "ceiling_reached")]
#[case::ceiling_with_warn(Reserve::CeilingReached, BudgetAction::Warn, "ceiling_reached")]
#[case::exhausted_with_stop(Reserve::Exhausted, BudgetAction::Stop, "denied")]
#[case::exhausted_with_pause(Reserve::Exhausted, BudgetAction::Pause, "denied")]
#[case::unavailable_with_stop(Reserve::Unavailable, BudgetAction::Stop, "store_unavailable")]
#[tokio::test]
async fn a_refused_reservation_refuses_the_request_without_forcing_one(
    #[case] reserved: Reserve,
    #[case] on_exceed: BudgetAction,
    #[case] refusal: &str,
) {
    let store = ScriptedStore::answering(reserved);
    assert_eq!(
        admitted(&store, Some(&budget(on_exceed)), true).await,
        (refusal, None, false)
    );
    assert_eq!(store.asked().len(), 1, "{:?}", store.asked());
}

#[rstest]
#[case::exhausted(Reserve::Exhausted)]
#[case::unavailable(Reserve::Unavailable)]
#[tokio::test]
async fn a_warn_budget_forces_a_reservation_and_marks_the_request_over_budget(
    #[case] reserved: Reserve,
) {
    let store = ScriptedStore::answering(reserved).forcing(Reserve::Admitted(FORCED_ID));
    assert_eq!(
        admitted(&store, Some(&budget(BudgetAction::Warn)), true).await,
        ("admitted", Some(FORCED_ID), true)
    );
    assert_eq!(
        store.asked(),
        ["reserve a budget=true 100 0.5", "force a 100 0.5"]
    );
}

#[rstest]
#[case::ceiling(Reserve::CeilingReached, "ceiling_reached")]
#[case::exhausted(Reserve::Exhausted, "store_unavailable")]
#[case::unavailable(Reserve::Unavailable, "store_unavailable")]
#[tokio::test]
async fn a_warn_budget_whose_forced_reservation_fails_refuses_the_request(
    #[case] forced: Reserve,
    #[case] refusal: &str,
) {
    let store = ScriptedStore::answering(Reserve::Exhausted).forcing(forced);
    assert_eq!(
        admitted(&store, Some(&budget(BudgetAction::Warn)), true).await,
        (refusal, None, false)
    );
}

#[tokio::test]
async fn a_store_error_is_an_admission_error() {
    let store = ScriptedStore::default();
    assert!(
        admit(
            &store,
            AGENT,
            Some(&budget(BudgetAction::Stop)),
            &request_estimate(),
            true
        )
        .await
        .is_err()
    );
    let store = ScriptedStore {
        fail_force: true,
        ..ScriptedStore::answering(Reserve::Exhausted)
    };
    assert!(
        admit(
            &store,
            AGENT,
            Some(&budget(BudgetAction::Warn)),
            &request_estimate(),
            true
        )
        .await
        .is_err()
    );
}
