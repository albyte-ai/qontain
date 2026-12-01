//! MCP JSON-RPC parsing and policy. Line 1: the allowed tools, separated by
//! commas; line 2: a tool's `inputSchema`; line 3: a message from the
//! agent; the rest: a server's `tools/list` result. Nothing panics, a
//! verdict is deterministic, a call only ever names an allowed tool, and
//! a filtered listing holds only allowed tools and filters to itself.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qontain::network::broker::mcp_fuzzing::{Verdict, agent_message, list_tools};
use serde_json::Value;

fuzz_target!(|data: &str| {
    let mut lines = data.splitn(4, '\n');
    let allowed: Vec<String> = lines
        .next()
        .unwrap_or_default()
        .split(',')
        .filter(|t| !t.is_empty())
        .map(String::from)
        .collect();
    let schema = serde_json::from_str::<Value>(lines.next().unwrap_or_default()).ok();
    let body = lines.next().unwrap_or_default();
    let listing = lines.next().unwrap_or_default();

    let verdict = agent_message(body.as_bytes(), &allowed, schema.as_ref());
    assert_eq!(verdict, agent_message(body.as_bytes(), &allowed, schema.as_ref()));
    match &verdict {
        Verdict::Called { tool, .. } => assert!(allowed.contains(tool), "called {tool}"),
        Verdict::Refused { code, .. } => assert!(*code < 0, "code {code}"),
        Verdict::Relayed { method, .. } => assert_ne!(method, "tools/call"),
    }

    let Ok(mut result) = serde_json::from_str::<Value>(listing) else {
        return;
    };
    let tools_before = result
        .get("tools")
        .and_then(Value::as_array)
        .map(Vec::len);
    let (kept, removed) = list_tools(&mut result, &allowed);
    assert!(kept.iter().all(|t| allowed.contains(t)));
    if let Some(before) = tools_before {
        assert_eq!(kept.len() + removed.len(), before);
    }
    let filtered = result.clone();
    let (again, none) = list_tools(&mut result, &allowed);
    assert_eq!((again, none.len()), (kept, 0));
    assert_eq!(result, filtered);
});
