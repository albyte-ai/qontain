use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Budget {
    #[serde(default)]
    pub max_tokens: Option<u64>,
    #[serde(default)]
    pub max_cost_usd: Option<f64>,
    #[serde(default)]
    pub max_duration_secs: Option<u64>,
    #[serde(default)]
    pub max_tool_calls: Option<u64>,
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

fn default_action() -> BudgetAction {
    BudgetAction::Stop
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
