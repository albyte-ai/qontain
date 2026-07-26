use qontain::state::usage::UsageStore;

fn store() -> (UsageStore, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    (store, dir)
}

#[test]
fn unknown_agent_has_zero_usage() {
    let (store, _dir) = store();
    let usage = store.get("nobody").unwrap();
    assert_eq!(usage.total_tokens(), 0);
    assert_eq!(usage.requests, 0);
    assert_eq!(usage.cost_usd, 0.0);
}

#[test]
fn record_accumulates_across_calls() {
    let (store, _dir) = store();
    store.record("agent-a", 100, 50, 0.01, 1024, 256).unwrap();
    store.record("agent-a", 200, 100, 0.02, 2048, 512).unwrap();

    let usage = store.get("agent-a").unwrap();
    assert_eq!(usage.prompt_tokens, 300);
    assert_eq!(usage.completion_tokens, 150);
    assert_eq!(usage.total_tokens(), 450);
    assert!((usage.cost_usd - 0.03).abs() < 1e-9);
    assert_eq!(usage.requests, 2);
    assert_eq!(usage.bytes_in, 3072);
    assert_eq!(usage.bytes_out, 768);
}

#[test]
fn agents_are_isolated() {
    let (store, _dir) = store();
    store.record("agent-a", 100, 0, 0.0, 0, 0).unwrap();
    store.record("agent-b", 999, 0, 0.0, 0, 0).unwrap();

    assert_eq!(store.get("agent-a").unwrap().prompt_tokens, 100);
    assert_eq!(store.get("agent-b").unwrap().prompt_tokens, 999);
}

#[test]
fn reset_clears_one_agent_only() {
    let (store, _dir) = store();
    store.record("agent-a", 100, 0, 0.0, 0, 0).unwrap();
    store.record("agent-b", 200, 0, 0.0, 0, 0).unwrap();

    store.reset("agent-a").unwrap();
    assert_eq!(store.get("agent-a").unwrap().total_tokens(), 0);
    assert_eq!(store.get("agent-b").unwrap().prompt_tokens, 200);
}

#[test]
fn usage_persists_across_store_instances() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("usage.json");

    UsageStore::with_path(path.clone())
        .unwrap()
        .record("survivor", 42, 8, 0.001, 10, 20)
        .unwrap();

    let reopened = UsageStore::with_path(path).unwrap();
    let usage = reopened.get("survivor").unwrap();
    assert_eq!(usage.total_tokens(), 50);
    assert_eq!(usage.requests, 1);
}

#[test]
fn corrupt_usage_file_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("usage.json");
    std::fs::write(&path, "not json {{{").unwrap();

    let store = UsageStore::with_path(path).unwrap();
    assert!(store.get("anyone").is_err());
}
