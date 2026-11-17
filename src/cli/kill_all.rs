use super::supervisors::{self, Stopped};
use clap::Args;
use std::time::Duration;

/// What the user types to confirm.
const CONSENT: &str = "yes";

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
        println!("Nothing to kill: no supervisors or agents recorded");
        return Ok(());
    }

    println!(
        "About to kill {} supervisor(s) and {} agent(s) across all runs",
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
            Stopped::NotPermitted => report.survivors.push(format!(
                "supervisor pid {} ({}), which runs as another user",
                sup.pid, sup.compose_file
            )),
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
    let mut remaining = 0;
    for agent in store.list_agents()? {
        if agent.pid != 0 && !ProcessIdentity::from_state(&agent).is_alive() {
            let _ = store.remove_agent(&agent.id);
        } else {
            remaining += 1;
            report
                .survivors
                .push(format!("agent {} ({})", agent.name, agent.id));
        }
    }

    println!(
        "Stopped {} supervisor(s) ({} with SIGKILL) and {} agent(s)",
        report.stopped + report.killed,
        report.killed,
        agents.len().saturating_sub(remaining)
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
    print!("Type '{CONSENT}' to proceed: ");
    std::io::stdout().flush().ok();
    read_consent(&mut std::io::stdin().lock())
}

/// Succeed only if the next line of `input` is [`CONSENT`].
fn read_consent(input: &mut impl std::io::BufRead) -> anyhow::Result<()> {
    let mut line = String::new();
    input.read_line(&mut line)?;
    if line.trim() != CONSENT {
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
            lines.push(format!("  cannot stop {failure}"));
        }
        for survivor in &self.survivors {
            lines.push(format!("  still running: {survivor}"));
        }
        anyhow::bail!("kill-all did not stop everything:\n{}", lines.join("\n"))
    }
}

#[cfg(test)]
mod tests;
