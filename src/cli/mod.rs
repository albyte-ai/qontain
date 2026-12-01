mod background;
mod broker;
mod build;
mod compose;
mod dashboard;
mod doctor;
mod events;
mod inspect;
mod kill_all;
mod logs;
mod ps;
mod registry;
mod run;
mod stop;
mod supervisors;
mod text;
mod top;

use clap::{Parser, Subcommand};
use qontain::runtime::testing::MockRuntime;
use qontain::runtime::{AgentInspectInfo, AgentInstance, ContainerRuntime, PortInfo, Runtime};
use qontain::state::{AgentGrants, McpGrant};

#[derive(Parser)]
#[command(
    name = "qontain",
    about = "Run AI agents like untrusted code: own kernel, no network, a broker for every request",
    version
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Build an agent image from a Qontainfile
    Build(build::BuildArgs),
    /// Push an agent image to an OCI registry
    Push(registry::PushArgs),
    /// Pull an agent image from an OCI registry
    Pull(registry::PullArgs),
    /// List local agent images
    Images(registry::ImagesArgs),
    /// Run an agent in its sandbox (microVM, namespace sandbox or docker)
    Run(run::RunArgs),
    /// Start a multi-agent topology from a compose file
    Compose(compose::ComposeArgs),
    /// List running agents
    Ps(ps::PsArgs),
    /// Show the output of a detached agent
    Logs(logs::LogsArgs),
    /// Inspect an agent's ports, grants, metered usage, budget and tool calls
    Inspect(inspect::InspectArgs),
    /// Stop a running agent
    Stop(stop::StopArgs),
    /// Show the flight recorder for a run (egress, tool calls, channel messages)
    Events(events::EventsArgs),
    /// Show live per-agent usage: tokens, cost, requests, tool calls and budget left
    Top(top::TopArgs),
    /// Run the egress broker standalone from a config file, as a sidecar (ECS, Kubernetes, EC2)
    Broker(broker::BrokerArgs),
    /// Stop every agent and supervisor on this host (the global kill switch)
    KillAll(kill_all::KillAllArgs),
    /// Serve a read-only web dashboard on a loopback address
    Dashboard(dashboard::DashboardArgs),
    /// Check that this host and build can run agents, and say what to fix
    Doctor(doctor::DoctorArgs),
    /// Create a Qontainfile.yaml in the current directory
    Init,
}

pub async fn execute(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Command::Build(args) => build::execute(args).await,
        Command::Push(args) => registry::push(args).await,
        Command::Pull(args) => registry::pull(args).await,
        Command::Images(args) => registry::images(args),
        Command::Run(args) => run::execute(args).await,
        Command::Compose(args) => compose::execute(args).await,
        Command::Ps(args) => ps::execute(args, runtime().await?.as_ref()).await,
        Command::Logs(args) => logs::execute(args).await,
        Command::Inspect(args) => inspect::execute(args, runtime().await?.as_ref()).await,
        Command::Stop(args) => stop::execute(args, runtime().await?.as_ref()).await,
        Command::Events(args) => events::execute(args).await,
        Command::Top(args) => top::execute(args).await,
        Command::Broker(args) => broker::execute(args).await,
        Command::KillAll(args) => kill_all::execute(args).await,
        Command::Dashboard(args) => dashboard::execute(args).await,
        Command::Init => init_project().await,
        Command::Doctor(args) => doctor::execute(args).await,
    }
}

/// The agent runtime, for the commands that manage agents. Constructing it
/// connects to docker (with the docker feature) and prepares state, so
/// commands that only read files do not.
async fn runtime() -> anyhow::Result<Box<dyn Runtime>> {
    if qontain::mode::mock_runtime() {
        Ok(Box::new(create_mock_runtime()))
    } else {
        Ok(Box::new(ContainerRuntime::new().await?))
    }
}

fn create_mock_runtime() -> MockRuntime {
    let ports = vec![PortInfo {
        host_port: 8080,
        container_port: 8080,
        protocol: "tcp".into(),
    }];
    MockRuntime {
        agents: vec![AgentInstance {
            id: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6".into(),
            name: "mock-researcher".into(),
            image: "researcher:v1".into(),
            status: "running".into(),
            ports: ports.clone(),
            started_at: "2026-01-01T00:00:00Z".into(),
        }],
        inspect_result: Some(AgentInspectInfo {
            id: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6".into(),
            name: "mock-researcher".into(),
            image: "researcher:v1".into(),
            status: "running".into(),
            started_at: "2026-01-01T00:00:00Z".into(),
            ports,
            // `inspect` reads usage and tool calls from qontain's own
            // records.
            budget: None,
            grants: Some(AgentGrants {
                outbound: vec![
                    "api.anthropic.com".into(),
                    "api.github.com (restricted)".into(),
                ],
                tools: vec!["web-search".into()],
                mcp: vec![McpGrant {
                    name: "issues".into(),
                    host: "mcp.example.com".into(),
                    tools: vec!["search_issues".into(), "get_issue".into()],
                }],
            }),
        }),
    }
}

/// The Qontainfile `qontain init` writes.
const QONTAINFILE_TEMPLATE: &str = include_str!("../../examples/Qontainfile.yaml");

/// The file `qontain init` creates, in the current directory.
const INIT_FILE: &str = "Qontainfile.yaml";

async fn init_project() -> anyhow::Result<()> {
    use std::io::Write;
    // create_new: never overwrite a file, or write through a symlink, that
    // appeared after any check.
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(INIT_FILE)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            anyhow::bail!("{INIT_FILE} already exists in this directory")
        }
        Err(e) => anyhow::bail!("cannot create {INIT_FILE}: {e}"),
    };
    file.write_all(QONTAINFILE_TEMPLATE.as_bytes())
        .map_err(|e| anyhow::anyhow!("cannot write {INIT_FILE}: {e}"))?;
    println!("Created {INIT_FILE}");
    println!("Edit it to configure your agent, then run: qontain build");
    Ok(())
}
