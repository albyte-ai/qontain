use super::*;
use crate::spec::RecordMode;
use crate::state::events::{EventKind, EventLog, Outcome};
use crate::state::usage::UsageStore;
use rstest::rstest;
use std::sync::Mutex;
use tokio::io::{AsyncBufReadExt, DuplexStream};

const AGENT: &str = "researcher";
const PIPE_BYTES: usize = 1 << 16;

fn agent_spec(yaml: &str) -> AgentSpec {
    let mut spec: AgentSpec = serde_yaml::from_str(&format!(
        "name: {AGENT}\nversion: 0.1.0\nruntime: {{base: python:3.12-slim}}\nmodel: m\nentrypoint: /app/agent\n{yaml}"
    ))
    .unwrap();
    spec.record = RecordMode::Metadata;
    spec
}

fn files_spec() -> AgentSpec {
    agent_spec(
        "permissions:\n  mcp:\n    files:\n      command: /usr/bin/files-mcp\n      args: [--root, /data]\n      env: {MODE: ro}\n      outbound: [api.example.com]\n      tools: [read]\n    issues:\n      url: https://mcp.example.com/mcp\n",
    )
}

const STDIO: &str = "permissions: {mcp: {f: {command: /bin/f}}}\n";

#[rstest]
#[case::no_stdio_server_needs_nothing(
    "permissions: {mcp: {i: {url: \"https://x.example/mcp\"}}}\n",
    IsolationType::Container,
    false,
    false,
    None
)]
#[case::without_the_native_sandbox(
    STDIO,
    IsolationType::Container,
    false,
    true,
    Some("which needs Linux")
)]
#[case::a_container_agent(STDIO, IsolationType::Container, true, false, None)]
#[case::a_microvm_agent(
    STDIO,
    IsolationType::MicroVM,
    true,
    false,
    Some("QONTAIN_ALLOW_ISOLATION_DOWNGRADE=1")
)]
#[case::a_microvm_agent_that_allows_less(STDIO, IsolationType::MicroVM, true, true, None)]
fn a_stdio_server_runs_only_where_its_sandbox_is_as_strict_as_its_agents(
    #[case] yaml: &str,
    #[case] isolation: IsolationType,
    #[case] has_native: bool,
    #[case] allow_downgrade: bool,
    #[case] refused: Option<&str>,
) {
    let mut spec = agent_spec(yaml);
    spec.runtime.isolation = isolation;
    let checked = check_isolation(&spec, has_native, allow_downgrade);
    match refused {
        None => checked.unwrap(),
        Some(says) => {
            let err = checked.unwrap_err().to_string();
            assert!(err.contains(says) && err.contains("MCP server f"), "{err}");
        }
    }
}

#[test]
fn a_plan_runs_the_operators_command_in_the_agents_image_unless_it_names_one() {
    let spec = files_spec();
    let plan = plan(AGENT, &spec, "files", &spec.permissions.mcp["files"]).unwrap();
    assert_eq!(
        plan,
        ServerPlan {
            agent: AGENT.into(),
            server: "files".into(),
            principal: "researcher.mcp.files".into(),
            command: "/usr/bin/files-mcp".into(),
            args: vec!["--root".into(), "/data".into()],
            env: vec!["MODE=ro".into()],
            image: "python:3.12-slim".into(),
        }
    );
    let mut own = spec.permissions.mcp["files"].clone();
    own.image = Some("node:22-slim".into());
    assert_eq!(plan_image(&spec, &own), "node:22-slim");
}

fn plan_image(spec: &AgentSpec, mcp: &McpServerSpec) -> String {
    plan(AGENT, spec, "files", mcp).unwrap().image
}

#[test]
fn a_plan_whose_secret_cannot_be_read_names_the_server() {
    let spec = agent_spec(
        "permissions: {mcp: {files: {command: /bin/f, env: {T: {from_env: QONTAIN_TEST_MCP_SERVERS_UNSET}}}}}\n",
    );
    let err = format!(
        "{:#}",
        plan(AGENT, &spec, "files", &spec.permissions.mcp["files"]).unwrap_err()
    );
    assert!(err.starts_with("MCP server files: env T"), "{err}");
}

#[test]
fn a_servers_egress_goes_through_the_broker_whatever_its_own_variables_say() {
    let plan = ServerPlan {
        env: vec![
            "MODE=ro".into(),
            "HTTPS_PROXY=http://elsewhere".into(),
            "QONTAIN_BROKER=http://elsewhere".into(),
        ],
        ..plan(
            AGENT,
            &files_spec(),
            "files",
            &files_spec().permissions.mcp["files"],
        )
        .unwrap()
    };

    let env = server_env(&plan, "http://169.254.169.253", Some("tok"));

    assert!(env.contains(&"MODE=ro".to_string()), "{env:?}");
    assert!(
        env.contains(&"QONTAIN_BROKER=http://169.254.169.253".to_string()),
        "{env:?}"
    );
    assert!(
        env.contains(&"QONTAIN_BROKER_TOKEN=tok".to_string()),
        "{env:?}"
    );
    assert_eq!(
        env.iter()
            .filter(|e| e.starts_with("QONTAIN_BROKER="))
            .count(),
        1
    );
}

#[test]
fn a_principal_may_reach_its_own_outbound_with_its_own_credentials_and_budget_only() {
    let spec = agent_spec(
        "permissions:\n  mcp:\n    files:\n      command: /bin/f\n      outbound: [api.example.com, {host: =up.example.com, methods: [GET]}]\n      credentials: {api.example.com: {header: x-api-key, from_env: QONTAIN_TEST_MCP_SERVERS_KEY}}\n      budget: {max_tokens: 10}\n",
    );
    // SAFETY: the variable is this test's own; no other test reads it.
    unsafe { std::env::set_var("QONTAIN_TEST_MCP_SERVERS_KEY", "k-123") };

    let policy = principal_policy(
        AGENT,
        "files",
        &spec.permissions.mcp["files"],
        RecordMode::Metadata,
    )
    .unwrap();

    assert_eq!(policy.agent_name, "researcher.mcp.files");
    assert_eq!(policy.allowed_hosts, ["api.example.com"]);
    assert_eq!(policy.outbound_rules[0].host, "=up.example.com");
    assert_eq!(policy.credentials[0].host(), "api.example.com");
    assert_eq!(policy.budget.unwrap().max_tokens, Some(10));
    assert_eq!(policy.record, RecordMode::Metadata);
    assert!(policy.mcp.is_empty() && policy.tools_allowed.is_empty());
    assert!(policy.source_ips.is_empty());
}

#[test]
fn a_principals_unreadable_credential_names_the_principal() {
    let spec = agent_spec(
        "permissions:\n  mcp:\n    files:\n      command: /bin/f\n      outbound: [api.example.com]\n      credentials: {api.example.com: {header: x-api-key, from_env: QONTAIN_TEST_MCP_SERVERS_UNSET}}\n",
    );
    let err = format!(
        "{:#}",
        principal_policy(
            AGENT,
            "files",
            &spec.permissions.mcp["files"],
            RecordMode::Full
        )
        .unwrap_err()
    );
    assert!(err.starts_with("MCP server researcher.mcp.files"), "{err}");
}

#[rstest]
#[case::variable(
    "{command: /bin/f, env: {T: {from_env: QONTAIN_TEST_MCP_SERVERS_UNSET}}}",
    "MCP server files of agent researcher"
)]
#[case::credential(
    "{command: /bin/f, outbound: [a.example.com], credentials: {a.example.com: {header: x-k, from_env: QONTAIN_TEST_MCP_SERVERS_UNSET}}}",
    "MCP server researcher.mcp.files"
)]
fn a_missing_stdio_secret_is_found_before_anything_starts(
    #[case] server: &str,
    #[case] says: &str,
) {
    let servers: McpMap = serde_yaml::from_str(&format!(
        "files: {server}\nissues: {{url: \"https://mcp.example.com/mcp\"}}\n"
    ))
    .unwrap();
    let err = format!("{:#}", check_secrets(AGENT, &servers).unwrap_err());
    assert!(err.starts_with(says), "{err}");
    let readable: McpMap = serde_yaml::from_str("files: {command: /bin/f, env: {A: b}}\n").unwrap();
    check_secrets(AGENT, &readable).unwrap();
}

#[test]
fn an_agent_given_a_servers_secret_variable_is_found() {
    let servers: McpMap = serde_yaml::from_str(
        "files: {command: /bin/f, env: {A: plain, T: {from_env: FILES_TOKEN}, F: {from_file: /k}}, outbound: [a.example.com], credentials: {a.example.com: {header: x-k, from_env: FILES_KEY}}}\n\
         issues: {url: \"https://mcp.example.com/mcp\", credential: {header: authorization, from_env: ISSUES_TOKEN}}\n",
    )
    .unwrap();

    let conflicts = secret_env_conflicts(
        &servers,
        [
            "FILES_KEY",
            "PATH",
            "ISSUES_TOKEN",
            "FILES_TOKEN",
            "A",
            "FILES_KEY",
        ],
    );

    assert_eq!(conflicts, ["FILES_KEY", "FILES_TOKEN"]);
}

#[tokio::test]
async fn a_servers_stderr_reaches_the_log_line_by_line_under_its_name() {
    let mut log = Vec::new();
    forward_stderr(
        "researcher.mcp.files".into(),
        &b"starting\nready\nno newline"[..],
        &mut log,
    )
    .await;
    assert_eq!(
        String::from_utf8(log).unwrap(),
        "[researcher.mcp.files] starting\n[researcher.mcp.files] ready\n[researcher.mcp.files] no newline\n"
    );
}

/// A process the test exits and stops by hand.
struct FakeProcess {
    exit: tokio::sync::watch::Sender<Option<i32>>,
    stops: Mutex<Vec<Duration>>,
}

impl FakeProcess {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            exit: tokio::sync::watch::channel(None).0,
            stops: Mutex::new(Vec::new()),
        })
    }

    fn stops(&self) -> Vec<Duration> {
        self.stops.lock().unwrap().clone()
    }
}

#[async_trait]
impl ServerProcess for FakeProcess {
    async fn exited(&self) -> Option<i32> {
        let mut rx = self.exit.subscribe();
        *rx.wait_for(Option::is_some).await.unwrap()
    }

    async fn stop(&self, grace: Duration) {
        self.stops.lock().unwrap().push(grace);
        self.exit.send_replace(Some(0));
    }
}

/// The server's side of a launched server's stdout and stderr.
struct ServerEnd {
    _stdout: DuplexStream,
    _stderr: DuplexStream,
}

/// Read the server's stdin until it closes, then exit with status 0, as a
/// stdio server does.
async fn exit_when_stdin_closes(stdin: DuplexStream, process: Arc<FakeProcess>) {
    let mut lines = tokio::io::BufReader::new(stdin).lines();
    while let Ok(Some(_)) = lines.next_line().await {}
    process
        .exit
        .send_if_modified(|exit| exit.replace(exit.unwrap_or(0)).is_none());
}

/// Launches fake servers, each at the next address, and fails on the
/// names in `failing`.
#[derive(Default)]
struct FakeLauncher {
    failing: Vec<String>,
    launched: Mutex<Vec<(ServerPlan, Arc<FakeProcess>, ServerEnd)>>,
    addresses: Mutex<Vec<String>>,
}

impl FakeLauncher {
    fn failing_on(server: &str) -> Self {
        Self {
            failing: vec![server.into()],
            ..Default::default()
        }
    }

    fn at(address: &str) -> Self {
        Self {
            addresses: Mutex::new(vec![address.into()]),
            ..Default::default()
        }
    }

    fn process(&self, index: usize) -> Arc<FakeProcess> {
        self.launched.lock().unwrap()[index].1.clone()
    }

    fn plans(&self) -> Vec<ServerPlan> {
        self.launched
            .lock()
            .unwrap()
            .iter()
            .map(|l| l.0.clone())
            .collect()
    }
}

#[async_trait]
impl Launcher for FakeLauncher {
    async fn launch(&self, plan: &ServerPlan, _: &BrokerHandle) -> Result<LaunchedServer> {
        if self.failing.contains(&plan.server) {
            anyhow::bail!("cannot launch {}", plan.server);
        }
        let (stdin, server_stdin) = tokio::io::duplex(PIPE_BYTES);
        let (server_stdout, stdout) = tokio::io::duplex(PIPE_BYTES);
        let (server_stderr, stderr) = tokio::io::duplex(PIPE_BYTES);
        let process = FakeProcess::new();
        let mut launched = self.launched.lock().unwrap();
        let source_ip = self
            .addresses
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| format!("10.9.0.{}", launched.len() + 1));
        tokio::spawn(exit_when_stdin_closes(server_stdin, process.clone()));
        launched.push((
            plan.clone(),
            process.clone(),
            ServerEnd {
                _stdout: server_stdout,
                _stderr: server_stderr,
            },
        ));
        Ok(LaunchedServer {
            stdin: Box::new(stdin),
            stdout: Box::new(stdout),
            stderr: Box::new(stderr),
            source_ip,
            process,
        })
    }
}

/// A broker recording to a file of the test's own.
struct Session {
    _dir: tempfile::TempDir,
    events: std::path::PathBuf,
    handle: BrokerHandle,
}

async fn session() -> Session {
    let dir = tempfile::tempdir().unwrap();
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = Arc::new(EgressBroker::new_insecure_for_tests(usage));
    let events = dir.path().join("events.jsonl");
    broker
        .attach_event_log(Arc::new(
            EventLog::create_at("run-test", events.clone()).unwrap(),
        ))
        .await;
    Session {
        _dir: dir,
        events,
        handle: BrokerHandle {
            broker,
            port: 0,
            token: None,
        },
    }
}

fn agent_policy(spec: &AgentSpec) -> AgentPolicy {
    crate::runtime::broker_session::agent_policy(AGENT, spec, &[]).unwrap()
}

/// Whether some agent other than `principal` could take `ip`: registering
/// one there fails while `principal` holds it.
async fn is_held_by(session: &Session, ip: &str, principal: &str) -> bool {
    let probe = AgentPolicy {
        agent_name: "probe".into(),
        source_ips: vec![ip.into()],
        ..Default::default()
    };
    match session.handle.broker.try_register(probe).await {
        Ok(()) => {
            session.handle.broker.unregister("probe").await;
            false
        }
        Err(e) => e.to_string().contains(principal),
    }
}

#[tokio::test]
async fn a_started_server_is_its_own_principal_at_its_own_address_and_its_agent_reaches_it() {
    let session = session().await;
    let launcher = Arc::new(FakeLauncher::default());
    let servers = McpServers::new(launcher.clone());
    let spec = files_spec();
    let mut policy = agent_policy(&spec);

    servers
        .start(&session.handle, AGENT, &spec, &mut policy)
        .await
        .unwrap();

    assert_eq!(
        launcher.plans().len(),
        1,
        "only the stdio server is launched"
    );
    assert!(is_held_by(&session, "10.9.0.1", "researcher.mcp.files").await);
    let files = policy.mcp.iter().find(|s| s.name() == "files").unwrap();
    assert!(
        format!("{files:?}").contains("researcher.mcp.files"),
        "{files:?}"
    );
    let issues = policy.mcp.iter().find(|s| s.name() == "issues").unwrap();
    assert!(!issues.is_stdio());
}

#[tokio::test]
async fn stopping_closes_stdin_then_stops_the_process_and_frees_its_address_without_reporting_an_exit()
 {
    let session = session().await;
    let launcher = Arc::new(FakeLauncher::default());
    let servers = McpServers::new(launcher.clone());
    let spec = files_spec();
    servers
        .start(&session.handle, AGENT, &spec, &mut agent_policy(&spec))
        .await
        .unwrap();
    let started = std::time::Instant::now();

    servers.stop(&session.handle.broker, None).await;

    assert!(
        started.elapsed() < STOP_GRACE,
        "it exited once its stdin closed"
    );
    assert_eq!(*launcher.process(0).exit.borrow(), Some(0));
    assert_eq!(launcher.process(0).stops(), [STOP_GRACE]);
    assert!(!is_held_by(&session, "10.9.0.1", "researcher.mcp.files").await);
    let events = EventLog::read_at(&session.events).unwrap_or_default();
    assert!(
        events.iter().all(|e| e.kind != EventKind::McpServerExited),
        "{events:?}"
    );
}

#[tokio::test]
async fn a_server_starts_its_run_with_none_of_its_budget_spent() {
    let session = session().await;
    let usage = session.handle.broker.usage();
    usage.record_tool_call("researcher.mcp.files").unwrap();
    let servers = McpServers::new(Arc::new(FakeLauncher::default()));
    let spec = files_spec();

    servers
        .start(&session.handle, AGENT, &spec, &mut agent_policy(&spec))
        .await
        .unwrap();

    assert_eq!(usage.current("researcher.mcp.files").tool_calls, 0);
}

#[tokio::test]
async fn stopping_one_agents_servers_leaves_the_others_running() {
    let session = session().await;
    let launcher = Arc::new(FakeLauncher::default());
    let servers = McpServers::new(launcher.clone());
    let spec = files_spec();
    servers
        .start(&session.handle, AGENT, &spec, &mut agent_policy(&spec))
        .await
        .unwrap();
    let other = agent_spec("permissions: {mcp: {notes: {command: /bin/notes}}}\n");
    servers
        .start(&session.handle, "writer", &other, &mut agent_policy(&other))
        .await
        .unwrap();

    servers.stop(&session.handle.broker, Some("writer")).await;

    assert!(launcher.process(0).stops().is_empty());
    assert_eq!(launcher.process(1).stops(), [STOP_GRACE]);
    assert!(is_held_by(&session, "10.9.0.1", "researcher.mcp.files").await);
}

#[tokio::test]
async fn a_server_that_exits_on_its_own_is_reported_once_and_not_restarted() {
    let session = session().await;
    let launcher = Arc::new(FakeLauncher::default());
    let servers = McpServers::new(launcher.clone());
    let spec = files_spec();
    servers
        .start(&session.handle, AGENT, &spec, &mut agent_policy(&spec))
        .await
        .unwrap();

    launcher.process(0).exit.send_replace(Some(3));

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let exited = loop {
        let events = EventLog::read_at(&session.events).unwrap_or_default();
        if let Some(event) = events
            .into_iter()
            .find(|e| e.kind == EventKind::McpServerExited)
        {
            break event;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the exit was never reported"
        );
        tokio::task::yield_now().await;
    };
    assert_eq!(exited.agent, AGENT);
    assert_eq!(exited.outcome(), Some(Outcome::BackendFailed));
    assert_eq!(exited.detail["principal"], "researcher.mcp.files");
    assert_eq!(exited.detail["server"], "files");
    assert_eq!(exited.detail["exit_code"], 3);
    assert_eq!(launcher.plans().len(), 1, "not restarted");
}

#[tokio::test]
async fn when_a_server_fails_to_start_the_agents_others_are_stopped() {
    let session = session().await;
    let launcher = Arc::new(FakeLauncher::failing_on("zeta"));
    let servers = McpServers::new(launcher.clone());
    let spec =
        agent_spec("permissions: {mcp: {alpha: {command: /bin/a}, zeta: {command: /bin/z}}}\n");

    let err = format!(
        "{:#}",
        servers
            .start(&session.handle, AGENT, &spec, &mut agent_policy(&spec))
            .await
            .unwrap_err()
    );

    assert!(
        err.contains("cannot start MCP server zeta of researcher"),
        "{err}"
    );
    assert!(err.contains("cannot launch zeta"), "{err}");
    assert_eq!(launcher.process(0).stops(), [STOP_GRACE]);
    assert!(!is_held_by(&session, "10.9.0.1", "researcher.mcp.alpha").await);
}

#[tokio::test]
async fn a_server_whose_address_is_taken_is_stopped_at_once() {
    let session = session().await;
    session
        .handle
        .broker
        .try_register(AgentPolicy {
            agent_name: "squatter".into(),
            source_ips: vec!["10.9.9.9".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let launcher = Arc::new(FakeLauncher::at("10.9.9.9"));
    let servers = McpServers::new(launcher.clone());
    let spec = files_spec();

    let err = format!(
        "{:#}",
        servers
            .start(&session.handle, AGENT, &spec, &mut agent_policy(&spec))
            .await
            .unwrap_err()
    );

    assert!(
        err.contains("already attributed to agent 'squatter'"),
        "{err}"
    );
    assert_eq!(launcher.process(0).stops(), [Duration::ZERO]);
}

#[tokio::test]
async fn a_server_whose_secret_cannot_be_read_is_never_launched() {
    let session = session().await;
    let launcher = Arc::new(FakeLauncher::default());
    let servers = McpServers::new(launcher.clone());
    let spec = agent_spec(
        "permissions: {mcp: {files: {command: /bin/f, env: {T: {from_env: QONTAIN_TEST_MCP_SERVERS_UNSET}}}}}\n",
    );
    let mut policy = agent_policy(&spec);

    let started = servers
        .start(&session.handle, AGENT, &spec, &mut policy)
        .await;

    assert!(started.is_err());
    assert!(launcher.plans().is_empty());
}

#[tokio::test]
async fn the_default_launcher_is_the_native_sandbox_or_none() {
    let launcher = default_launcher();
    let session = session().await;
    let spec = files_spec();
    let plan = plan(AGENT, &spec, "files", &spec.permissions.mcp["files"]).unwrap();
    // Without root (or on a build without the native sandbox) nothing
    // starts; as root this would pull an image, which the e2e covers.
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let err = launcher.launch(&plan, &session.handle).await.err().unwrap();
    assert!(err.to_string().contains("researcher.mcp.files"), "{err}");
}

#[test]
fn preflight_refuses_a_stdio_server_weaker_than_its_microvm_agent() {
    let mut spec = agent_spec(STDIO);
    spec.runtime.isolation = IsolationType::MicroVM;
    if downgrade_allowed() {
        return;
    }
    let err = preflight(&spec).unwrap_err().to_string();
    assert!(err.starts_with("MCP server f: "), "{err}");
    spec.permissions.mcp.clear();
    preflight(&spec).unwrap();
}
