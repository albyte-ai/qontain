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

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_records_do_not_lose_updates() {
    // Reproduces the race found in aggressive e2e testing: 50 concurrent
    // read-modify-write increments previously recorded only ~20.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("usage.json");

    let n = 50;
    let mut handles = Vec::new();
    for _ in 0..n {
        let p = path.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            let store = UsageStore::with_path(p).unwrap();
            store.record("agent", 10, 5, 0.01, 100, 50).unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let usage = UsageStore::with_path(path).unwrap().get("agent").unwrap();
    assert_eq!(usage.requests, n, "lost updates under concurrency");
    assert_eq!(usage.prompt_tokens, n * 10);
    assert_eq!(usage.completion_tokens, n * 5);
    assert_eq!(usage.bytes_in, n * 100);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_tool_calls_do_not_lose_updates() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("usage.json");

    let n = 40;
    let mut handles = Vec::new();
    for _ in 0..n {
        let p = path.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            UsageStore::with_path(p)
                .unwrap()
                .record_tool_call("w")
                .unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    assert_eq!(
        UsageStore::with_path(path)
            .unwrap()
            .get("w")
            .unwrap()
            .tool_calls,
        n
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_tool_reservations_never_exceed_budget() {
    // The budget-admission race found in aggressive e2e testing: 20 parallel
    // tool calls against max_tool_calls=3 admitted 12 (check-then-increment
    // was not atomic). try_reserve_tool_call must admit at most `max`.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("usage.json");

    let max = 3u64;
    let attempts = 20;
    let admitted = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));

    let mut handles = Vec::new();
    for _ in 0..attempts {
        let p = path.clone();
        let a = admitted.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            let store = UsageStore::with_path(p).unwrap();
            if store.try_reserve_tool_call("agent", Some(max)).unwrap() {
                a.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    assert_eq!(
        admitted.load(std::sync::atomic::Ordering::SeqCst),
        max,
        "admitted more calls than the budget allows"
    );
    assert_eq!(
        UsageStore::with_path(path)
            .unwrap()
            .get("agent")
            .unwrap()
            .tool_calls,
        max
    );
}

#[test]
fn reserve_with_no_max_always_admits() {
    let dir = tempfile::tempdir().unwrap();
    let store = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    for _ in 0..5 {
        assert!(store.try_reserve_tool_call("a", None).unwrap());
    }
    assert_eq!(store.get("a").unwrap().tool_calls, 5);
}
