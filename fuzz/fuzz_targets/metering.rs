//! Usage extraction from provider responses: whole JSON bodies, SSE
//! streams, Gemini arrays, binary frames, and bodies cut into a head and a
//! tail the way the broker's meter tap keeps them. Never panics, and
//! whatever a response claims, the charge is a finite, non-negative cost.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qontain::network::metering::{
    MeteredUsage, extract_usage, extract_usage_from_parts_with_model, extract_usage_from_sse,
    extract_usage_with_model,
};

const MODELS: &[Option<&str>] = &[
    None,
    Some("claude-sonnet-4-5"),
    Some("us.anthropic.claude-haiku-4-5-20251001-v1:0"),
    Some("gemini-2.5-pro"),
    Some("unknown-model"),
];

fn check(usage: Option<MeteredUsage>) {
    if let Some(u) = usage {
        assert!(u.cost_usd.is_finite() && u.cost_usd >= 0.0, "{u:?}");
        assert!(u.total_tokens() > 0, "{u:?}");
        assert!(u.cache_read_tokens <= u.prompt_tokens || u.prompt_tokens == u64::MAX);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&control, body)) = data.split_first() else {
        return;
    };
    let model = MODELS[usize::from(control) % MODELS.len()];
    check(extract_usage(body));
    check(extract_usage_with_model(body, model));
    check(extract_usage_from_sse(&String::from_utf8_lossy(body)));
    let event_stream = control & 0x80 != 0;
    check(extract_usage_from_parts_with_model(
        body,
        body,
        true,
        event_stream,
        model,
    ));
    // A head and a tail of a longer body, overlapping or not.
    let cut = usize::from(control & 0x7f) * body.len() / 127;
    let (head, tail) = body.split_at(cut);
    check(extract_usage_from_parts_with_model(
        head,
        tail,
        false,
        event_stream,
        model,
    ));
});
