//! Budget admission for egress: estimate a request's footprint, reserve it
//! against the agent's budget before sending, and apply `on_exceed`.

use crate::network::provider::endpoints::Endpoint;
use crate::network::provider::prices::{PriceSource, Prices};
use crate::spec::{Budget, BudgetAction};
use crate::state::budget_store::{BudgetStore, Reserve, reserve_waiting};
use crate::state::usage::ReservationId;
use serde_json::Value;

/// Output tokens assumed when a request does not set a limit.
const DEFAULT_MAX_OUTPUT: u64 = 4096;
/// No model produces more output than this in one response; larger limits
/// are clamped so they cannot overflow the estimate.
const MAX_OUTPUT_ESTIMATE: u64 = 1_000_000;
/// Rough bytes per input token.
const BYTES_PER_TOKEN: u64 = 4;

/// A pessimistic pre-flight estimate of one request.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Estimate {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost: f64,
    /// A request a provider bills for: a metered endpoint of a known
    /// provider, or elsewhere a body naming a model. A response that
    /// cannot be metered is charged this estimate rather than nothing.
    pub generation: bool,
    /// The model the request names (in its URL or body), used to price a
    /// response that does not name one.
    pub model: Option<String>,
    /// Where the estimate's price came from.
    pub price_source: PriceSource,
}

impl Estimate {
    pub fn tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }
}

/// Where requests put their output limit: Anthropic and OpenAI at the top
/// level, Bedrock Converse in `inferenceConfig`, Gemini in
/// `generationConfig`.
const OUTPUT_LIMITS: &[&str] = &[
    "/max_tokens",
    "/max_completion_tokens",
    "/max_output_tokens",
    "/inferenceConfig/maxTokens",
    "/generationConfig/maxOutputTokens",
];

/// Input tokens from the body size, output tokens from the request's limit
/// (see [`OUTPUT_LIMITS`]), priced at the requested model's rate (or the
/// highest known rate). The model comes from the URL for providers that put
/// it there, else from the body. Whether the request is billed comes from
/// `endpoint`: a metered endpoint always is, a known-free one never is, and
/// elsewhere a body naming a model is.
pub(super) fn estimate(body: &[u8], endpoint: &Endpoint, prices: &Prices) -> Estimate {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let body_model = parsed
        .as_ref()
        .and_then(|v| v.get("model"))
        .and_then(Value::as_str);
    let url_model = match endpoint {
        Endpoint::Metered { model, .. } => model.as_deref(),
        _ => None,
    };
    let model = url_model.or(body_model);
    let output_tokens = parsed
        .as_ref()
        .and_then(|v| {
            OUTPUT_LIMITS
                .iter()
                .find_map(|k| v.pointer(k).and_then(Value::as_u64))
        })
        .unwrap_or(DEFAULT_MAX_OUTPUT)
        .min(MAX_OUTPUT_ESTIMATE);
    let input_tokens = body.len() as u64 / BYTES_PER_TOKEN;
    let rates = prices.rates(model, input_tokens);
    let (in_price, out_price) = (rates.input, rates.output);
    Estimate {
        input_tokens,
        output_tokens,
        cost: (input_tokens as f64 * in_price + output_tokens as f64 * out_price) / 1_000_000.0,
        generation: match endpoint {
            Endpoint::Metered { .. } => true,
            Endpoint::Safe { .. } => false,
            Endpoint::NotProvider | Endpoint::Unmetered { .. } => body_model.is_some(),
        },
        model: model.map(str::to_string),
        price_source: rates.source,
    }
}

pub(super) enum Admission {
    /// Send the request; `reservation` is held until it is metered.
    Admitted {
        reservation: Option<ReservationId>,
        over_budget: bool,
    },
    /// Refuse it: a hard limit would be exceeded.
    Denied,
    /// Refuse it: the shared budget cannot be reached.
    StoreUnavailable,
    /// Refuse it and trip the circuit breaker: the aggregate cost ceiling
    /// would be exceeded.
    CeilingReached,
}

/// Admit a request against the agent's `budget` and, when `billed` (not a
/// known-free endpoint), the aggregate cost ceiling the store may have.
pub(super) async fn admit(
    budgets: &dyn BudgetStore,
    agent: &str,
    budget: Option<&Budget>,
    estimate: &Estimate,
    billed: bool,
) -> anyhow::Result<Admission> {
    let budget = budget.filter(|_| billed);
    if budget.is_none() && !(billed && budgets.has_ceiling()) {
        return Ok(Admission::Admitted {
            reservation: None,
            over_budget: false,
        });
    }
    let reserved = reserve_waiting(budgets, agent, || {
        budgets.try_reserve_egress(agent, budget, estimate.tokens(), estimate.cost)
    })
    .await?;
    let warn = budget.is_some_and(|b| b.on_exceed == BudgetAction::Warn);
    Ok(match reserved {
        Reserve::Admitted(id) => Admission::Admitted {
            reservation: Some(id),
            over_budget: false,
        },
        Reserve::CeilingReached => Admission::CeilingReached,
        Reserve::Exhausted | Reserve::Unavailable if warn => {
            match budgets.force_reserve_egress(agent, estimate.tokens(), estimate.cost)? {
                Reserve::Admitted(id) => Admission::Admitted {
                    reservation: Some(id),
                    over_budget: true,
                },
                Reserve::CeilingReached => Admission::CeilingReached,
                Reserve::Exhausted | Reserve::Unavailable => Admission::StoreUnavailable,
            }
        }
        Reserve::Exhausted => Admission::Denied,
        Reserve::Unavailable => Admission::StoreUnavailable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generic(body: &[u8]) -> Estimate {
        estimate(body, &Endpoint::NotProvider, Prices::builtin())
    }

    #[test]
    fn estimate_reads_the_output_limit_and_clamps_absurd_values() {
        let e = generic(br#"{"model":"claude-haiku-4-5","max_tokens":100}"#);
        assert_eq!(e.output_tokens, 100);
        assert!(e.generation);
        assert_eq!(e.model.as_deref(), Some("claude-haiku-4-5"));
        let expected = (e.input_tokens as f64 * 1.0 + 100.0 * 5.0) / 1e6;
        assert!((e.cost - expected).abs() < 1e-12);

        let e = generic(br#"{"max_completion_tokens":7}"#);
        assert_eq!(e.output_tokens, 7);
        assert!(!e.generation);

        let e = generic(format!(r#"{{"max_tokens":{}}}"#, u64::MAX).as_bytes());
        assert_eq!(e.output_tokens, MAX_OUTPUT_ESTIMATE);
        assert!(e.tokens() < u64::MAX);

        assert_eq!(generic(b"not json").output_tokens, DEFAULT_MAX_OUTPUT);
    }

    #[test]
    fn the_endpoint_decides_whether_a_request_is_billed() {
        let gemini = Endpoint::Metered {
            provider: "gemini",
            model: Some("gemini-2.5-flash".into()),
        };
        let e = estimate(
            br#"{"generationConfig":{"maxOutputTokens":50}}"#,
            &gemini,
            Prices::builtin(),
        );
        assert!(
            e.generation,
            "a metered endpoint is billed without a body model"
        );
        assert_eq!(e.output_tokens, 50);
        assert_eq!(e.model.as_deref(), Some("gemini-2.5-flash"));
        let expected = (e.input_tokens as f64 * 0.30 + 50.0 * 2.50) / 1e6;
        assert!((e.cost - expected).abs() < 1e-12);

        let bedrock = Endpoint::Metered {
            provider: "bedrock",
            model: Some("m".into()),
        };
        assert_eq!(
            estimate(
                br#"{"inferenceConfig":{"maxTokens":9}}"#,
                &bedrock,
                Prices::builtin()
            )
            .output_tokens,
            9
        );
        let safe = Endpoint::Safe {
            provider: "anthropic",
        };
        assert!(!estimate(br#"{"model":"claude-haiku-4-5"}"#, &safe, Prices::builtin()).generation);
    }
}
