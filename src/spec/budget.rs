use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    #[serde(default)]
    pub max_tokens: Option<u64>,
    #[serde(default)]
    pub max_cost_usd: Option<f64>,
    #[serde(default)]
    pub max_duration_secs: Option<u64>,
    #[serde(default)]
    pub max_tool_calls: Option<u64>,
    /// Egress requests the agent may have in flight at once (default
    /// [`DEFAULT_MAX_CONCURRENT_REQUESTS`]). Each is admitted on its
    /// estimate, so this bounds how far a burst can overshoot the budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_requests: Option<u32>,
    #[serde(default = "default_action")]
    pub on_exceed: BudgetAction,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum BudgetAction {
    #[default]
    Stop,
    Warn,
    Pause,
}

/// In-flight egress requests allowed per budgeted agent when the budget
/// does not set `max_concurrent_requests`.
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: u32 = 16;

fn default_action() -> BudgetAction {
    BudgetAction::Stop
}

impl Budget {
    /// The limits that are set, for showing to an operator:
    /// `max_tokens=1000, on_exceed=stop`.
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = [
            ("max_tokens", self.max_tokens.map(|v| v.to_string())),
            ("max_cost_usd", self.max_cost_usd.map(|v| v.to_string())),
            (
                "max_duration_secs",
                self.max_duration_secs.map(|v| v.to_string()),
            ),
            ("max_tool_calls", self.max_tool_calls.map(|v| v.to_string())),
            (
                "max_concurrent_requests",
                self.max_concurrent_requests.map(|v| v.to_string()),
            ),
        ]
        .into_iter()
        .filter_map(|(field, value)| Some(format!("{field}={}", value?)))
        .collect();
        parts.push(format!("on_exceed={:?}", self.on_exceed).to_lowercase());
        parts.join(", ")
    }

    /// Whether the budget limits tokens or cost: what egress metering
    /// counts against.
    pub fn limits_spend(&self) -> bool {
        self.max_tokens.is_some() || self.max_cost_usd.is_some()
    }

    /// The cap on in-flight egress requests.
    pub fn concurrency_limit(&self) -> u32 {
        self.max_concurrent_requests
            .unwrap_or(DEFAULT_MAX_CONCURRENT_REQUESTS)
    }

    /// Every limit that is set must be usable: costs finite and above zero,
    /// counts and durations above zero. A NaN limit never trips and a zero
    /// one denies everything.
    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(cost) = self.max_cost_usd
            && !(cost.is_finite() && cost > 0.0)
        {
            anyhow::bail!("budget max_cost_usd must be positive and finite, got {cost}");
        }
        for (field, value) in [
            ("max_tokens", self.max_tokens),
            ("max_duration_secs", self.max_duration_secs),
            ("max_tool_calls", self.max_tool_calls),
            (
                "max_concurrent_requests",
                self.max_concurrent_requests.map(u64::from),
            ),
        ] {
            if value == Some(0) {
                anyhow::bail!("budget {field} must be greater than 0");
            }
        }
        Ok(())
    }

    /// What is left of each limit given what has been used. `elapsed_secs`
    /// is `None` when the start time is unknown.
    pub fn remaining(
        &self,
        tokens_used: u64,
        cost_used: f64,
        tool_calls_used: u64,
        elapsed_secs: Option<u64>,
    ) -> BudgetRemaining {
        BudgetRemaining {
            tokens: self.max_tokens.map(|max| max.saturating_sub(tokens_used)),
            cost_usd: self.max_cost_usd.map(|max| (max - cost_used).max(0.0)),
            tool_calls: self
                .max_tool_calls
                .map(|max| max.saturating_sub(tool_calls_used)),
            duration_secs: self
                .max_duration_secs
                .and_then(|max| elapsed_secs.map(|e| max.saturating_sub(e))),
        }
    }
}

/// The unused part of each budget limit: `None` for limits that are not set
/// and, for duration, when the start time is unknown.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct BudgetRemaining {
    pub tokens: Option<u64>,
    pub cost_usd: Option<f64>,
    pub tool_calls: Option<u64>,
    pub duration_secs: Option<u64>,
}

impl std::fmt::Display for BudgetRemaining {
    /// `4000tok $0.75 6tc 120s`, or `unlimited` when no limit applies.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut parts = Vec::new();
        if let Some(tokens) = self.tokens {
            parts.push(format!("{tokens}tok"));
        }
        if let Some(cost) = self.cost_usd {
            parts.push(format!("${cost:.2}"));
        }
        if let Some(calls) = self.tool_calls {
            parts.push(format!("{calls}tc"));
        }
        if let Some(secs) = self.duration_secs {
            parts.push(format!("{secs}s"));
        }
        if parts.is_empty() {
            f.write_str("unlimited")
        } else {
            f.write_str(&parts.join(" "))
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct UsageTracker {
    pub tokens_used: u64,
    pub cost_usd: f64,
    pub tool_calls: u64,
    pub started_at: Option<u64>,
}

impl UsageTracker {
    pub fn check_budget(&self, budget: &Budget) -> Option<BudgetViolation> {
        if let Some(max_tokens) = budget.max_tokens
            && self.tokens_used >= max_tokens
        {
            return Some(BudgetViolation::TokensExceeded {
                used: self.tokens_used,
                limit: max_tokens,
            });
        }
        if let Some(max_cost) = budget.max_cost_usd
            && self.cost_usd >= max_cost
        {
            return Some(BudgetViolation::CostExceeded {
                used: self.cost_usd,
                limit: max_cost,
            });
        }
        if let Some(max_calls) = budget.max_tool_calls
            && self.tool_calls >= max_calls
        {
            return Some(BudgetViolation::ToolCallsExceeded {
                used: self.tool_calls,
                limit: max_calls,
            });
        }
        if let Some(max_duration) = budget.max_duration_secs
            && let Some(started) = self.started_at
        {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let elapsed = now.saturating_sub(started);
            if elapsed >= max_duration {
                return Some(BudgetViolation::DurationExceeded {
                    elapsed_secs: elapsed,
                    limit: max_duration,
                });
            }
        }
        None
    }

    pub fn record_tokens(&mut self, prompt: u64, completion: u64) {
        self.tokens_used += prompt + completion;
    }

    pub fn record_cost(&mut self, cost: f64) {
        self.cost_usd += cost;
    }

    pub fn record_tool_call(&mut self) {
        self.tool_calls += 1;
    }
}

#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::enum_variant_names)]
pub enum BudgetViolation {
    TokensExceeded { used: u64, limit: u64 },
    CostExceeded { used: f64, limit: f64 },
    ToolCallsExceeded { used: u64, limit: u64 },
    DurationExceeded { elapsed_secs: u64, limit: u64 },
}

impl std::fmt::Display for BudgetViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TokensExceeded { used, limit } => {
                write!(f, "Token budget exceeded: {used}/{limit}")
            }
            Self::CostExceeded { used, limit } => {
                write!(f, "Cost budget exceeded: ${used:.4}/${limit:.4}")
            }
            Self::ToolCallsExceeded { used, limit } => {
                write!(f, "Tool call budget exceeded: {used}/{limit}")
            }
            Self::DurationExceeded {
                elapsed_secs,
                limit,
            } => {
                write!(f, "Duration exceeded: {elapsed_secs}s/{limit}s")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget(yaml: &str) -> anyhow::Result<Budget> {
        let budget: Budget = serde_yaml::from_str(yaml)?;
        budget.validate()?;
        Ok(budget)
    }

    #[test]
    fn non_finite_and_non_positive_limits_are_rejected() {
        for yaml in [
            "max_cost_usd: .nan",
            "max_cost_usd: .inf",
            "max_cost_usd: -.inf",
            "max_cost_usd: 0",
            "max_cost_usd: -1",
            "max_tokens: 0",
            "max_duration_secs: 0",
            "max_tool_calls: 0",
            "max_concurrent_requests: 0",
        ] {
            assert!(budget(yaml).is_err(), "{yaml} accepted");
        }
        budget("max_cost_usd: 0.01\nmax_tokens: 1\nmax_duration_secs: 1\nmax_tool_calls: 1")
            .unwrap();
    }

    #[test]
    fn concurrency_defaults_and_spend_limits() {
        let b = budget("max_tool_calls: 3").unwrap();
        assert_eq!(b.concurrency_limit(), DEFAULT_MAX_CONCURRENT_REQUESTS);
        assert!(!b.limits_spend());
        let b = budget("max_cost_usd: 1\nmax_concurrent_requests: 2").unwrap();
        assert_eq!(b.concurrency_limit(), 2);
        assert!(b.limits_spend());
        assert!(budget("max_tokens: 1").unwrap().limits_spend());
    }

    #[test]
    fn unknown_budget_keys_are_rejected() {
        let err = budget("max_token: 5").unwrap_err().to_string();
        assert!(err.contains("max_token"), "{err}");
    }

    #[test]
    fn remaining_displays_each_limit() {
        let b = budget(
            "max_tokens: 5000\nmax_cost_usd: 1.0\nmax_tool_calls: 10\nmax_duration_secs: 60",
        )
        .unwrap();
        assert_eq!(
            b.remaining(1000, 0.25, 4, Some(20)).to_string(),
            "4000tok $0.75 6tc 40s"
        );
        assert_eq!(
            b.remaining(9999, 5.0, 99, None).to_string(),
            "0tok $0.00 0tc"
        );
        assert_eq!(
            budget("{}")
                .unwrap()
                .remaining(1, 1.0, 1, Some(1))
                .to_string(),
            "unlimited"
        );
    }
}
