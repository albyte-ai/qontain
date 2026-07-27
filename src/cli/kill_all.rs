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

    let (sup_signalled, agents_killed) = kill_all(&store, &supervisors, &agents);
    println!("Kill switch complete ({sup_signalled} supervisors, {agents_killed} agents).");
    Ok(())
}

/// Signal all supervisors and kill all tracked agents. Returns
/// (supervisors_signalled, agents_killed). Pulled out of `execute` so the
/// core kill logic is unit-testable without spawning a process; safe to call
/// with dead pids (they're just cleaned from state).
pub fn kill_all(
    store: &qontain::state::StateStore,
    supervisors: &[qontain::state::supervisor::SupervisorState],
    agents: &[qontain::state::AgentState],
) -> (usize, usize) {
    use qontain::state::supervisor;

    let mut sup_signalled = 0;
    // 1. Signal supervisors first (they gracefully tear down their own
    //    agents/networks). SIGTERM; they clean up their state file on exit.
    for sup in supervisors {
        let pid = nix::unistd::Pid::from_raw(sup.pid as i32);
        if sup.pid > 0 && nix::sys::signal::kill(pid, None).is_ok() {
            let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
            sup_signalled += 1;
        } else {
            // Dead supervisor: clean its stale state file (by the path it was
            // actually discovered at, which may not match a re-hash).
            let _ = supervisor::remove_stale(sup);
        }
    }

    // 2. Directly kill any remaining tracked agents (native runs, or agents
    //    whose supervisor is already gone). Docker agents (pid 0) are never
    //    signalled — kill(0) would hit our own group; they're the manager's.
    let mut agents_killed = 0;
    for agent in agents {
        if agent.pid > 0 {
            let pid = nix::unistd::Pid::from_raw(agent.pid as i32);
            let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL);
            agents_killed += 1;
        }
        let _ = store.remove_agent(&agent.id);
    }

    (sup_signalled, agents_killed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qontain::state::supervisor::SupervisorState;
    use qontain::state::{AgentState, StateStore};

    #[test]
    fn kill_all_reaps_dead_supervisor_state_and_removes_agents() {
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

        // A "docker" agent (pid 0 — must NOT be signalled) registered in state.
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
            })
            .unwrap();

        let (sup_signalled, agents_killed) =
            kill_all(&store, &[sup], &store.list_agents().unwrap());

        // Dead supervisor -> not "signalled", its stale state file removed.
        assert_eq!(sup_signalled, 0);
        assert!(!sup_path.exists(), "stale supervisor state not reaped");
        // pid-0 agent -> not signalled but removed from state.
        assert_eq!(agents_killed, 0);
        assert!(store.list_agents().unwrap().is_empty(), "agent not removed");
    }
}
