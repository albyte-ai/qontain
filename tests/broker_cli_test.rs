//! `qontain broker` standalone sidecar command.
use std::io::Read;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_qontain"))
}

#[test]
fn broker_missing_config_errors() {
    let out = bin()
        .args(["broker", "--config", "/nonexistent/x.yaml"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("Failed to read broker config"),
        "stderr: {err}"
    );
}

#[test]
fn broker_starts_serves_metrics_and_health_then_stops() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("b.yaml");
    std::fs::write(
        &cfg,
        r#"
agents:
  - name: a
    source_ips: ["127.0.0.1"]
    outbound: ["api.anthropic.com"]
  - name: b
    source_ips: ["127.0.0.2"]
wires:
  - from: a.findings
    to: b
    to_addr: "127.0.0.1:18099"
    key: {from_env: QONTAIN_TEST_WIRE_KEY}
"#,
    )
    .unwrap();

    // Pick an ephemeral-ish fixed port unlikely to collide.
    let port = 19733;
    let mut child = bin()
        .env("HOME", dir.path())
        .env("QONTAIN_TEST_WIRE_KEY", "k".repeat(32))
        .args([
            "broker",
            "--config",
            cfg.to_str().unwrap(),
            "--bind",
            &format!("127.0.0.1:{port}"),
        ])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    // Wait for it to bind.
    let base = format!("http://127.0.0.1:{port}");
    let mut healthy = false;
    for _ in 0..50 {
        if ureq_get(&format!("{base}/healthz")).is_ok_and(|r| r == 200) {
            healthy = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(healthy, "broker never became healthy");

    // /metrics returns Prometheus text.
    let (code, body) = ureq_get_body(&format!("{base}/metrics")).unwrap();
    assert_eq!(code, 200);
    assert!(
        body.contains("qontain_egress_requests_total"),
        "metrics: {body}"
    );

    // Clean shutdown on SIGTERM.
    let _ = child.kill();
    let _ = child.wait();
    let _ = &mut child;
}

// Tiny blocking HTTP GET without adding a client dep to dev-deps: use the
// std TcpStream. Returns status code.
fn ureq_get(url: &str) -> Result<u16, ()> {
    ureq_get_body(url).map(|(c, _)| c)
}

fn ureq_get_body(url: &str) -> Result<(u16, String), ()> {
    let addr = url.strip_prefix("http://").ok_or(())?;
    let (host_port, path) = match addr.find('/') {
        Some(i) => (&addr[..i], &addr[i..]),
        None => (addr, "/"),
    };
    let mut stream = std::net::TcpStream::connect(host_port).map_err(|_| ())?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .ok();
    use std::io::Write;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).map_err(|_| ())?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp).map_err(|_| ())?;
    let code = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or(())?;
    let body = resp.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    Ok((code, body))
}

#[test]
fn kill_all_with_no_state_reports_nothing() {
    let home = tempfile::tempdir().unwrap();
    let out = bin()
        .env("HOME", home.path())
        .args(["kill-all", "--yes"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Nothing to kill"), "stdout: {stdout}");
}

#[test]
fn kill_all_signals_recorded_supervisor_and_clears_dead_state() {
    let home = tempfile::tempdir().unwrap();
    // Plant a supervisor state file with a dead pid (99999999) so kill-all
    // treats it as stale and removes it (no live process to signal).
    let dir = home.path().join(".qontain").join("supervisors");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("deadbeefdeadbeef.json"),
        r#"{"pid":99999999,"broker_port":null,"compose_file":"/tmp/x/compose.yaml","started_at":0}"#,
    )
    .unwrap();

    let out = bin()
        .env("HOME", home.path())
        .args(["kill-all", "--yes"])
        .output()
        .unwrap();
    assert!(out.status.success());
    // Stale state file should be gone after the sweep.
    let remaining = std::fs::read_dir(&dir).map(|d| d.count()).unwrap_or(0);
    assert_eq!(remaining, 0, "stale supervisor state not cleaned");
}
