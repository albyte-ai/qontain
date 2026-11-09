//! A tap on a relayed response: keeps a bounded head (for the flight
//! recorder and replay) and tail (where streamed usage ends up) of the
//! body, and turns them into what the request is charged.

use super::MAX_RECORDED_BODY;
use super::admission::Estimate;
use crate::network::metering::{self, MeteredUsage};
use crate::network::provider::prices::{PriceSource, Prices};
use std::collections::VecDeque;

/// Bytes of the response tail retained for usage extraction.
const METER_TAIL: usize = 64 * 1024;

pub(super) struct Tap {
    head: Vec<u8>,
    tail: VecDeque<u8>,
    total: u64,
    event_stream: bool,
}

/// How a response was charged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Metering {
    /// The response reported its usage.
    Metered,
    /// A billable response whose usage could not be read: charged at the
    /// request's estimate.
    Failed,
    /// Not an LLM generation: nothing to charge.
    NotLlm,
}

impl Metering {
    pub fn as_str(self) -> &'static str {
        match self {
            Metering::Metered => "metered",
            Metering::Failed => "failed",
            Metering::NotLlm => "not_llm",
        }
    }
}

pub(super) struct Charge {
    pub usage: MeteredUsage,
    pub metering: Metering,
    /// Where the price charged came from; none when nothing was charged.
    pub price_source: Option<PriceSource>,
}

impl Tap {
    pub fn new(event_stream: bool) -> Self {
        Self {
            head: Vec::new(),
            tail: VecDeque::new(),
            total: 0,
            event_stream,
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.total = self.total.saturating_add(bytes.len() as u64);
        if self.head.len() < MAX_RECORDED_BODY {
            let take = (MAX_RECORDED_BODY - self.head.len()).min(bytes.len());
            self.head.extend_from_slice(&bytes[..take]);
        }
        let keep = bytes.len().min(METER_TAIL);
        let overflow = (self.tail.len() + keep).saturating_sub(METER_TAIL);
        self.tail.drain(..overflow);
        self.tail.extend(&bytes[bytes.len() - keep..]);
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    pub fn head(&self) -> &[u8] {
        &self.head
    }

    pub fn truncated(&self) -> bool {
        self.total > self.head.len() as u64
    }

    /// What to charge for the response. `billable` says whether the
    /// provider bills for it if it reports no usage: a generation request
    /// that succeeded or was cut off mid-stream.
    pub fn charge(&mut self, estimate: &Estimate, billable: bool, prices: &Prices) -> Charge {
        let complete = !self.truncated();
        let tail = self.tail.make_contiguous();
        let metered = metering::extract_usage_from_parts_with_model(
            &self.head,
            tail,
            complete,
            self.event_stream,
            estimate.model.as_deref(),
        );
        match metered {
            Some(mut usage) => {
                let (cost, source) = prices.cost(&usage.counts, usage.model.as_deref());
                usage.cost_usd = cost;
                Charge {
                    usage,
                    metering: Metering::Metered,
                    price_source: Some(source),
                }
            }
            None if estimate.generation && billable => Charge {
                usage: MeteredUsage {
                    prompt_tokens: estimate.input_tokens,
                    completion_tokens: estimate.output_tokens,
                    cost_usd: estimate.cost,
                    ..MeteredUsage::default()
                },
                metering: Metering::Failed,
                price_source: Some(estimate.price_source),
            },
            None => Charge {
                usage: MeteredUsage::default(),
                metering: Metering::NotLlm,
                price_source: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn estimate(generation: bool) -> Estimate {
        Estimate {
            input_tokens: 10,
            output_tokens: 90,
            cost: 0.5,
            generation,
            model: None,
            price_source: PriceSource::Fallback,
        }
    }

    #[test]
    fn head_and_tail_stay_bounded() {
        let mut tap = Tap::new(false);
        let chunk = vec![b'x'; 100 * 1024];
        for _ in 0..5 {
            tap.push(&chunk);
        }
        assert_eq!(tap.total(), 500 * 1024);
        assert_eq!(tap.head().len(), MAX_RECORDED_BODY);
        assert_eq!(tap.tail.len(), METER_TAIL);
        assert!(tap.truncated());
    }

    #[test]
    fn unmetered_generations_are_charged_their_estimate() {
        let mut tap = Tap::new(false);
        tap.push(b"{\"no\":\"usage\"}");
        let charge = tap.charge(&estimate(true), true, Prices::builtin());
        assert_eq!(charge.metering, Metering::Failed);
        assert_eq!(charge.usage.total_tokens(), 100);
        assert_eq!(charge.usage.cost_usd, 0.5);

        assert_eq!(
            tap.charge(&estimate(false), true, Prices::builtin())
                .metering,
            Metering::NotLlm
        );
        assert_eq!(
            tap.charge(&estimate(true), false, Prices::builtin())
                .metering,
            Metering::NotLlm
        );
    }
}
