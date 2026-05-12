use crate::runtime::container::{ContainerRuntime, Runtime, StartConfig};
use crate::spec::ComposeSpec;
use anyhow::Result;

pub struct Orchestrator {
    runtime: ContainerRuntime,
}

impl Orchestrator {
    pub async fn new() -> Result<Self> {
        let runtime = ContainerRuntime::new().await?;
        Ok(Self { runtime })
    }

    pub async fn up(&self, compose: &ComposeSpec, detach: bool) -> Result<()> {
        let order = compose.startup_order()?;

        for agent_name in &order {
            let service = &compose.agents[agent_name];
            println!("  Starting {} ...", agent_name);

            let image = service.image.as_deref().unwrap_or("(build from source)");

            let spec_yaml = format!(
                r#"
name: {}
version: "1.0"
runtime:
  base: {}
  isolation: container
model: none
entrypoint: /entrypoint.sh
"#,
                agent_name, image
            );

            let spec = crate::spec::AgentSpec::parse(&spec_yaml)?;
            let config = StartConfig {
                name: agent_name.clone(),
                ports: service.ports.clone(),
                env: service
                    .env
                    .iter()
                    .map(|(k, v)| format!("{}={}", k, v))
                    .collect(),
                network: None,
                detach: true,
            };

            self.runtime.start_agent(&spec, &config).await?;

            tracing::info!(
                "Agent '{}' started (ports={:?}, depends_on={:?})",
                agent_name,
                service.ports,
                service.depends_on
            );

            println!("  {} started", agent_name);
        }

        if !detach {
            println!("\nAll agents running. Press Ctrl+C to stop.");
            tokio::signal::ctrl_c().await?;
            self.down(compose).await?;
        }

        Ok(())
    }

    pub async fn down(&self, compose: &ComposeSpec) -> Result<()> {
        let order = compose.startup_order()?;

        for agent_name in order.iter().rev() {
            println!("  Stopping {} ...", agent_name);
            let _ = self.runtime.stop_agent(agent_name, false, 10).await;
            tracing::info!(agent = %agent_name, "Agent stopped");
        }

        Ok(())
    }

    pub async fn status(&self, compose: &ComposeSpec) -> Result<()> {
        println!(
            "{:<20} {:<10} {:<15} {:<20}",
            "AGENT", "STATUS", "PORTS", "IMAGE"
        );

        let running = self.runtime.list_agents(false).await?;

        for (name, service) in &compose.agents {
            let image = service.image.as_deref().unwrap_or("(local build)");
            let ports = service.ports.join(", ");
            let status = if running.iter().any(|a| a.name == *name) {
                "running"
            } else {
                "stopped"
            };
            println!("{:<20} {:<10} {:<15} {:<20}", name, status, ports, image);
        }

        Ok(())
    }
}
