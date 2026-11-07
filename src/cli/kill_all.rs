use clap::Args;

/// Global kill switch: stop EVERY qontain agent and supervisor on this host,
/// across all runs/compose files. For incident response when a per-run
/// `compose down` isn't enough (or you don't know which runs are live).
#[derive(Args)]
pub struct KillAllArgs {
    /// Skip the confirmation prompt (for scripts / automation).
    #[arg(short, long, default_value_t = false)]
    pub yes: bool,
}

pub async fn execute(args: KillAllArgs) -> anyhow::Result<()> {
    use qontain::runtime::container::{ContainerRuntime, Runtime};
    use qontain::state::{StateStore, supervisor};

    let supervisors = supervisor::list_all().unwrap_or_default();
    let store = StateStore::new()?;
    let agents = store.list_agents().unwrap_or_default();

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
        // High-impact, irreversible: require explicit confirmation unless -y.
        use std::io::Write;
        print!("Type 'yes' to proceed: ");
        std::io::stdout().flush().ok();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).ok();
        if line.trim() != "yes" {
            println!("Aborted.");
            return Ok(());
        }
    }

    // Signal supervisors first so any live one begins tearing down its own
    // agents/networks gracefully; then we force-stop everything ourselves
    // (idempotent — a second stop of an already-gone agent is a no-op).
    let sup_signalled = signal_supervisors(&supervisors);

    // Route EVERY agent through the docker-aware runtime stop (force). This
    // is what makes kill-all actually stop docker CONTAINERS and remove their
    // per-agent networks — not just delete the state entry (the old bug that
    // left containers running and networks orphaned). Native agents get
    // SIGKILL via the same path. Idempotent w.r.t. a racing supervisor.
    let runtime = ContainerRuntime::new().await?;
    let mut agents_killed = 0;
    for agent in &agents {
        if runtime.stop_agent(&agent.id, true, 0).await.is_ok() {
            agents_killed += 1;
        }
    }

    println!("Kill switch complete ({sup_signalled} supervisors, {agents_killed} agents).");
    Ok(())
}

/// SIGTERM every live supervisor; reap the state file of any dead one.
/// Returns how many live supervisors were signalled.
fn signal_supervisors(supervisors: &[qontain::state::supervisor::SupervisorState]) -> usize {
    use qontain::state::supervisor;
    let mut n = 0;
    for sup in supervisors {
        if let Some(pid) = qontain::state::signal_target(sup.pid)
            && nix::sys::signal::kill(pid, None).is_ok()
        {
            let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
            n += 1;
        } else {
            let _ = supervisor::remove_stale(sup);
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use qontain::state::supervisor::{self, SupervisorState};
    use qontain::state::{AgentState, StateStore};

    #[test]
    fn signal_supervisors_reaps_dead_supervisor_state() {
        let home = tempfile::tempdir().unwrap();
        unsafe {
            std::env::set_var("HOME", home.path());
        }

        // A dead supervisor (pid that doesn't exist) with a known state file.
        let sup_dir = home.path().join(".qontain").join("supervisors");
        std::fs::create_dir_all(&sup_dir).unwrap();
        let sup_path = sup_dir.join("abc123.json");
        std::fs::write(&sup_path, "{}").unwrap();
        let sup = SupervisorState {
            pid: 99_999_999,
            broker_port: None,
            compose_file: "/tmp/x/compose.yaml".into(),
            started_at: 0,
            state_file: Some(sup_path.clone()),
        };

        // Dead supervisor -> not counted as signalled, and its stale state
        // file is reaped.
        let n = signal_supervisors(&[sup]);
        assert_eq!(n, 0, "dead supervisor should not count as signalled");
        assert!(!sup_path.exists(), "stale supervisor state not reaped");
        // No live supervisors remain.
        assert!(supervisor::list_all().unwrap().is_empty());
    }

    // Retained: this documents the pid-0 (docker) invariant — such an agent
    // must never be signalled by the sync path (kill(0) would hit our own
    // group); its container/network teardown goes through the docker-aware
    // runtime in `execute`. We assert the state entry is what gets touched.
    #[test]
    fn pid_zero_docker_agent_state_is_managed_not_signalled() {
        let home = tempfile::tempdir().unwrap();
        unsafe {
            std::env::set_var("HOME", home.path());
        }
        let store = StateStore::with_path(home.path().join("state.json")).unwrap();
        store
            .register_agent(AgentState {
                id: "id0".into(),
                name: "dockerish".into(),
                image: "img".into(),
                pid: 0,
                ports: vec![],
                started_at: "0".into(),
                isolation: "docker".into(),
                cgroup_path: None,
                container_ip: None,
                ..Default::default()
            })
            .unwrap();

        // The agent has pid 0 — the invariant is that nothing in the kill
        // path ever signals pid 0 (kill(0) would hit qontain's own group).
        // Its real container/network teardown goes through the docker-aware
        // runtime (covered live in docker_integration_test). Here we just
        // confirm the state entry is present and can be cleared.
        let agents = store.list_agents().unwrap();
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].pid, 0);
        store.remove_agent("id0").unwrap();
        assert!(store.list_agents().unwrap().is_empty());
    }
}
