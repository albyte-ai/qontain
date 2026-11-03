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
mod top;

use clap::{Parser, Subcommand};
use qontain::runtime::container::{
    AgentInspectInfo, AgentInstance, ContainerRuntime, MockRuntime, NetworkStats, PortInfo,
    Runtime, TokenUsage, ToolCallRecord,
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
    Images,
    /// Run an agent in an isolated container
    Run(run::RunArgs),
    /// Start a multi-agent topology from a compose file
    Compose(compose::ComposeArgs),
    /// List running agents
    Ps(ps::PsArgs),
    /// View agent logs and communication
    Logs(logs::LogsArgs),
    /// Inspect agent network traffic, token usage, and tool calls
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
    let runtime: Box<dyn Runtime> = if std::env::var("QONTAIN_MOCK_RUNTIME").is_ok_and(|v| v == "1")
    {
        Box::new(create_mock_runtime())
    } else {
        Box::new(ContainerRuntime::new().await?)
    };

    match cli.command {
        Command::Build(args) => build::execute(args).await,
        Command::Push(args) => registry::push(args).await,
        Command::Pull(args) => registry::pull(args).await,
        Command::Images => registry::images(),
        Command::Run(args) => run::execute(args, runtime.as_ref()).await,
        Command::Compose(args) => compose::execute(args).await,
        Command::Ps(args) => ps::execute(args, runtime.as_ref()).await,
        Command::Logs(args) => logs::execute(args, runtime.as_ref()).await,
        Command::Inspect(args) => inspect::execute(args, runtime.as_ref()).await,
        Command::Stop(args) => stop::execute(args, runtime.as_ref()).await,
        Command::Events(args) => events::execute(args).await,
        Command::Top(args) => top::execute(args).await,
        Command::Broker(args) => broker::execute(args).await,
        Command::KillAll(args) => kill_all::execute(args).await,
        Command::Dashboard(args) => dashboard::execute(args).await,
        Command::Init => init_project().await,
    }
}

fn create_mock_runtime() -> MockRuntime {
    MockRuntime {
        agents: vec![AgentInstance {
            id: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6".into(),
            name: "mock-researcher".into(),
            image: "researcher:v1".into(),
            status: "running".into(),
            ports: vec![PortInfo {
                host_port: 8080,
                container_port: 8080,
                protocol: "http".into(),
            }],
            started_at: "2026-01-01T00:00:00Z".into(),
        }],
        inspect_result: Some(AgentInspectInfo {
            id: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6".into(),
            name: "mock-researcher".into(),
            image: "researcher:v1".into(),
            status: "running".into(),
            started_at: "2026-01-01T00:00:00Z".into(),
            ports: vec![PortInfo {
                host_port: 8080,
                container_port: 8080,
                protocol: "http".into(),
            }],
            network_stats: NetworkStats {
                bytes_in: 4096,
                bytes_out: 2048,
                active_connections: 2,
            },
            token_usage: TokenUsage {
                total_tokens: 5000,
                prompt_tokens: 3000,
                completion_tokens: 2000,
                total_cost: 0.25,
            },
            recent_tool_calls: vec![ToolCallRecord {
                timestamp: "2026-01-01T00:01:00Z".into(),
                tool_name: "web-search".into(),
                status: "success".into(),
            }],
            budget: Some(qontain::spec::Budget {
                max_tokens: Some(10000),
                max_cost_usd: Some(1.0),
                max_duration_secs: None,
                max_tool_calls: None,
                on_exceed: qontain::spec::BudgetAction::Stop,
            }),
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
