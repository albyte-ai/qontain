mod background;
mod broker;
mod build;
mod compose;
mod dashboard;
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
use qontain::runtime::container::{
    AgentInspectInfo, AgentInstance, ContainerRuntime, MockRuntime, NetworkStats, PortInfo,
    Runtime, TokenUsage,
};

#[derive(Parser)]
#[command(
    name = "qontain",
    about = "Container runtime for AI agents. Isolate agents in microVMs with port-based communication.",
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
    /// Run an agent in an isolated container
    Run(run::RunArgs),
    /// Start a multi-agent topology from a compose file
    Compose(compose::ComposeArgs),
    /// List running agents
    Ps(ps::PsArgs),
    /// Show the output of a detached agent
    Logs(logs::LogsArgs),
    /// Inspect an agent's ports, metered usage, budget and tool calls
    Inspect(inspect::InspectArgs),
    /// Stop a running agent
    Stop(stop::StopArgs),
    /// Show the flight recorder for a run (egress, tool calls, channel messages)
    Events(events::EventsArgs),
    /// Live per-agent usage: tokens, cost, requests, tool calls, budget left
    Top(top::TopArgs),
    /// Run the egress broker standalone as a sidecar (ECS/k8s/EC2), config-driven
    Broker(broker::BrokerArgs),
    /// Global kill switch: stop every agent and supervisor on this host
    KillAll(kill_all::KillAllArgs),
    /// Read-only web dashboard on a loopback address
    Dashboard(dashboard::DashboardArgs),
    /// Initialize a new Qontainfile in the current directory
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
            // `inspect` reads usage, budgets and tool calls from qontain's
            // own records, not from these.
            network_stats: NetworkStats {
                bytes_in: 0,
                bytes_out: 0,
                active_connections: 0,
            },
            token_usage: TokenUsage {
                total_tokens: 0,
                prompt_tokens: 0,
                completion_tokens: 0,
                total_cost: 0.0,
            },
            recent_tool_calls: vec![],
            budget: None,
        }),
    }
}

async fn init_project() -> anyhow::Result<()> {
    let template = include_str!("../../examples/Qontainfile.yaml");
    let path = std::path::Path::new("Qontainfile.yaml");
    if path.exists() {
        anyhow::bail!("Qontainfile.yaml already exists in this directory");
    }
    std::fs::write(path, template)?;
    println!("Created Qontainfile.yaml");
    println!("Edit it to configure your agent, then run: qontain build");
    Ok(())
}
