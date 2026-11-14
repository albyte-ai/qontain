//! The thread that keeps a live agent's firewall installed.

use crate::item::{Family, Item};
use crate::listing::{Listing, Listings};
use crate::repair::repair_plan;
use crate::tables::{System, Tables};
use anyhow::{Result, anyhow, bail};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// How often a live agent's firewall is checked for rules removed behind
/// qontain's back (`iptables -F`, `firewall-cmd --reload`).
pub const FIREWALL_CHECK_INTERVAL: Duration = Duration::from_secs(2);
/// Restore attempts before a damaged firewall stops the agent.
const RESTORE_ATTEMPTS: u32 = 3;

/// Keeps an agent's firewall as installed while it lives; see [`guard`].
/// Dropping it stops the checks.
pub struct FirewallGuard {
    stop: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for FirewallGuard {
    fn drop(&mut self) {
        let (stopped, wake) = &*self.stop;
        *stopped.lock().unwrap_or_else(|e| e.into_inner()) = true;
        wake.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Check `items` (an agent's installed firewall, in installation order, on
/// `interface`) every [`FIREWALL_CHECK_INTERVAL`] from a thread of its own
/// until the guard is dropped (before the firewall is removed): a missing
/// rule or chain is logged at error and put back, and if that fails
/// `fail_closed` is called to stop the agent, and checking ends.
pub fn guard(
    interface: &str,
    items: Vec<Item>,
    fail_closed: impl FnOnce() + Send + 'static,
) -> Result<FirewallGuard> {
    watch(
        System,
        FIREWALL_CHECK_INTERVAL,
        interface,
        items,
        fail_closed,
    )
}

/// [`guard`] on `tables`, checking every `interval`.
pub(crate) fn watch(
    tables: impl Tables,
    interval: Duration,
    interface: &str,
    items: Vec<Item>,
    fail_closed: impl FnOnce() + Send + 'static,
) -> Result<FirewallGuard> {
    let interface = interface.to_string();
    let stop = Arc::new((Mutex::new(false), Condvar::new()));
    let signal = stop.clone();
    let thread = std::thread::Builder::new()
        .name(format!("fw-{interface}"))
        .spawn(move || {
            while wait_unless_stopped(&signal, interval) {
                if let Err(e) = enforce(&tables, &interface, &items) {
                    tracing::error!(interface = %interface, error = %e, "Cannot restore the agent's firewall; stopping the agent");
                    fail_closed();
                    return;
                }
            }
        })
        .map_err(|e| anyhow!("Failed to start the firewall check: {e}"))?;
    Ok(FirewallGuard {
        stop,
        thread: Some(thread),
    })
}

/// Wait `interval`; false once the guard has been dropped.
fn wait_unless_stopped(stop: &(Mutex<bool>, Condvar), interval: Duration) -> bool {
    let (stopped, wake) = stop;
    let guard = stopped.lock().unwrap_or_else(|e| e.into_inner());
    let (guard, _) = wake
        .wait_timeout_while(guard, interval, |stop| !*stop)
        .unwrap_or_else(|e| e.into_inner());
    !*guard
}

/// The live listing of every table `items` use. A table whose listing
/// fails is left out (and so not judged).
fn list_tables(tables: &impl Tables, items: &[Item]) -> Listings {
    let mut listings = Listings::new();
    for (family, table) in items.iter().map(Item::table) {
        if listings.contains_key(&(family, table)) {
            continue;
        }
        match tables.list(family, table) {
            Ok(text) => {
                listings.insert((family, table), Listing::parse(&text));
            }
            Err(e) => tracing::warn!(
                table,
                error = %e,
                "Cannot list {} rules to check agent firewalls",
                family.tool()
            ),
        }
    }
    listings
}

/// Put back whatever of `items` the live tables lost. Fails if it is still
/// missing after [`RESTORE_ATTEMPTS`] tries.
fn enforce(tables: &impl Tables, interface: &str, items: &[Item]) -> Result<()> {
    let mut plan = repair_plan(items, &list_tables(tables, items));
    if plan.is_empty() {
        return Ok(());
    }
    tracing::error!(
        interface,
        missing = %describe(&plan),
        "Agent firewall rules were removed outside qontain; restoring them"
    );
    for _ in 0..RESTORE_ATTEMPTS {
        for (family, args) in &plan {
            if let Err(e) = tables.apply(*family, args) {
                tracing::error!(interface, rule = %args.join(" "), error = %e, "Failed to restore a firewall rule");
            }
        }
        plan = repair_plan(items, &list_tables(tables, items));
        if plan.is_empty() {
            tracing::warn!(interface, "Agent firewall restored");
            return Ok(());
        }
    }
    bail!(
        "still missing after {RESTORE_ATTEMPTS} attempts to restore it: {}",
        describe(&plan)
    )
}

/// The commands of `plan` as one line for a log.
fn describe(plan: &[(Family, Vec<String>)]) -> String {
    plan.iter()
        .map(|(family, args)| format!("{} {}", family.tool(), args.join(" ")))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests;
