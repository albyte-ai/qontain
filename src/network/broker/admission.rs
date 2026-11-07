//! Budget admission for egress: estimate a request's footprint, reserve it
//! against the agent's budget before sending, and apply `on_exceed`.

use crate::network::provider;
use crate::spec::{Budget, BudgetAction};
use crate::state::usage::{ReservationId, UsageStore};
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
    /// The body names a model: this is a generation request a provider
    /// bills for, so a response that cannot be metered is charged this
    /// estimate rather than nothing.
    pub generation: bool,
}

impl Estimate {
    pub fn tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }
}

/// Input tokens from the body size, output tokens from the request's limit
/// (`max_tokens`, `max_completion_tokens` or `max_output_tokens`), priced at
/// the requested model's rate (or the highest known rate).
pub(super) fn estimate(body: &[u8]) -> Estimate {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let model = parsed
        .as_ref()
        .and_then(|v| v.get("model"))
        .and_then(Value::as_str);
    let output_tokens = parsed
        .as_ref()
        .and_then(|v| {
            ["max_tokens", "max_completion_tokens", "max_output_tokens"]
                .iter()
                .find_map(|k| v.get(*k).and_then(Value::as_u64))
        })
        .unwrap_or(DEFAULT_MAX_OUTPUT)
        .min(MAX_OUTPUT_ESTIMATE);
    let input_tokens = body.len() as u64 / BYTES_PER_TOKEN;
    let (in_price, out_price) = provider::price_for(model, input_tokens);
    Estimate {
        input_tokens,
        output_tokens,
        cost: (input_tokens as f64 * in_price + output_tokens as f64 * out_price) / 1_000_000.0,
        generation: model.is_some(),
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
}

pub(super) fn admit(
    usage: &UsageStore,
    agent: &str,
    budget: Option<&Budget>,
    estimate: &Estimate,
) -> anyhow::Result<Admission> {
    let Some(budget) = budget else {
        return Ok(Admission::Admitted {
            reservation: None,
            over_budget: false,
        });
    };
    let reserved = usage.try_reserve_egress(
        agent,
        budget.max_tokens,
        budget.max_cost_usd,
        estimate.tokens(),
        estimate.cost,
    )?;
    Ok(match (reserved, &budget.on_exceed) {
        (Some(id), _) => Admission::Admitted {
            reservation: Some(id),
            over_budget: false,
        },
        (None, BudgetAction::Warn) => Admission::Admitted {
            reservation: Some(usage.force_reserve_egress(agent, estimate.tokens(), estimate.cost)),
            over_budget: true,
        },
        (None, BudgetAction::Stop | BudgetAction::Pause) => Admission::Denied,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimate_reads_the_output_limit_and_clamps_absurd_values() {
        let e = estimate(br#"{"model":"claude-haiku-4-5","max_tokens":100}"#);
        assert_eq!(e.output_tokens, 100);
        assert!(e.generation);
        let expected = (e.input_tokens as f64 * 1.0 + 100.0 * 5.0) / 1e6;
        assert!((e.cost - expected).abs() < 1e-12);

        let e = estimate(br#"{"max_completion_tokens":7}"#);
        assert_eq!(e.output_tokens, 7);
        assert!(!e.generation);

        let e = estimate(format!(r#"{{"max_tokens":{}}}"#, u64::MAX).as_bytes());
        assert_eq!(e.output_tokens, MAX_OUTPUT_ESTIMATE);
        assert!(e.tokens() < u64::MAX);

        assert_eq!(estimate(b"not json").output_tokens, DEFAULT_MAX_OUTPUT);
    }
}
