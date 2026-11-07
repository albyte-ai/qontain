use super::supervisors::{self, Stopped};
use clap::Args;
use std::time::Duration;

/// Global kill switch: stop EVERY qontain agent and supervisor on this host,
/// across all runs/compose files. For incident response when a per-run
/// `compose down` isn't enough (or you don't know which runs are live).
#[derive(Args)]
pub struct KillAllArgs {
    /// Skip the confirmation prompt (required when stdin is not a terminal)
    #[arg(short, long, default_value_t = false)]
    pub yes: bool,

    /// Seconds to wait for supervisors to stop before SIGKILLing them
    #[arg(long, default_value_t = 30)]
    pub timeout: u64,
}

pub async fn execute(args: KillAllArgs) -> anyhow::Result<()> {
    use qontain::runtime::process::ProcessIdentity;
    use qontain::runtime::{ContainerRuntime, Runtime};
    use qontain::state::{StateStore, supervisor};

    let supervisors = supervisor::list_all()?;
    let store = StateStore::new()?;
    let agents = store.list_agents()?;

    if supervisors.is_empty() && agents.is_empty() {
        println!("Nothing to kill: no supervisors or agents recorded.");
        return Ok(());
    }

    println!(
        "About to kill {} supervisor(s) and {} agent(s) across ALL runs.",
        supervisors.len(),
        agents.len()
    );
    if !args.yes {
        confirm()?;
    }

    // Supervisors first, so a live one tears down its own agents and
    // networks; then every agent is force-stopped through the runtime,
    // which removes docker containers and their networks too.
    let pids: Vec<u32> = supervisors.iter().map(|s| s.pid).collect();
    let outcomes = supervisors::stop_all(&pids, Duration::from_secs(args.timeout)).await;
    let mut report = Report::default();
    for (sup, (_, outcome)) in supervisors.iter().zip(&outcomes) {
        match outcome {
            Stopped::Survived => report
                .survivors
                .push(format!("supervisor pid {} ({})", sup.pid, sup.compose_file)),
            Stopped::Killed => {
                report.killed += 1;
                let _ = supervisor::remove_stale(sup);
            }
            Stopped::Exited => {
                report.stopped += 1;
                let _ = supervisor::remove_stale(sup);
            }
            Stopped::NotRunning => {
                let _ = supervisor::remove_stale(sup);
            }
        }
    }

    let runtime = ContainerRuntime::new().await?;
    for agent in &agents {
        if let Err(e) = runtime.stop_agent(&agent.id, true, 0).await {
            report
                .failures
                .push(format!("agent {} ({}): {e:#}", agent.name, agent.id));
        }
    }
    for agent in store.list_agents()? {
        if agent.pid != 0 && !ProcessIdentity::from_state(&agent).is_alive() {
            let _ = store.remove_agent(&agent.id);
        } else {
            report
                .survivors
                .push(format!("agent {} ({})", agent.name, agent.id));
        }
    }

    println!(
        "Stopped {} supervisor(s) ({} with SIGKILL) and {} agent(s).",
        report.stopped + report.killed,
        report.killed,
        agents.len() - report.failures.len()
    );
    report.into_result()
}

/// Ask for `yes` on the terminal. Without a terminal there is nobody to
/// ask, which must not be mistaken for consent or silently do nothing.
fn confirm() -> anyhow::Result<()> {
    use std::io::{IsTerminal, Write};
    if !std::io::stdin().is_terminal() {
        anyhow::bail!("stdin is not a terminal, so kill-all cannot ask for confirmation; pass -y");
    }
    print!("Type 'yes' to proceed: ");
    std::io::stdout().flush().ok();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    if line.trim() != "yes" {
        anyhow::bail!("aborted; nothing was stopped");
    }
    Ok(())
}

#[derive(Default)]
struct Report {
    stopped: usize,
    killed: usize,
    failures: Vec<String>,
    survivors: Vec<String>,
}

impl Report {
    fn into_result(self) -> anyhow::Result<()> {
        if self.failures.is_empty() && self.survivors.is_empty() {
            return Ok(());
        }
        let mut lines = Vec::new();
        for failure in &self.failures {
            lines.push(format!("  failed to stop {failure}"));
        }
        for survivor in &self.survivors {
            lines.push(format!("  still running: {survivor}"));
        }
        anyhow::bail!("kill-all did not stop everything:\n{}", lines.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::Report;

    #[test]
    fn any_failure_or_survivor_is_an_error() {
        assert!(Report::default().into_result().is_ok());
        let err = Report {
            survivors: vec!["agent a (1)".into()],
            ..Default::default()
        }
        .into_result()
        .unwrap_err()
        .to_string();
        assert!(err.contains("still running: agent a (1)"), "{err}");
        assert!(
            Report {
                failures: vec!["agent b".into()],
                ..Default::default()
            }
            .into_result()
            .is_err()
        );
    }
}
