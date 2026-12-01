//! Running iptables and ip6tables.

use crate::item::Family;
use anyhow::{Result, anyhow, bail};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

/// Wait for the xtables lock instead of failing at once when another
/// process holds it (legacy iptables fails without it).
const WAIT_FOR_LOCK: &str = "-w";
/// How long to wait for the lock where iptables can bound the wait, so a
/// process that never releases it cannot stall the guard for good.
const LOCK_WAIT: Duration = Duration::from_secs(10);
/// The first iptables release whose `-w` takes a number of seconds; older
/// ones read the number as the next argument.
const BOUNDED_WAIT_SINCE: (u32, u32) = (1, 6);
const VERSION_FLAG: &str = "--version";

/// Run `iptables` or `ip6tables` with `args` (after the tool name),
/// waiting for the xtables lock (at most [`LOCK_WAIT`] where the installed
/// iptables can bound the wait).
pub fn apply<S: AsRef<str>>(family: Family, args: &[S]) -> Result<()> {
    output(family, args).map(|_| ())
}

/// The `-S` listing of `table`, waiting for the xtables lock.
pub fn list(family: Family, table: &str) -> Result<String> {
    output(family, &["-t", table, "-S"])
}

/// The lock-wait arguments for `family`'s tool, detected on first use.
fn lock_wait(family: Family) -> &'static [String] {
    static V4: OnceLock<Vec<String>> = OnceLock::new();
    static V6: OnceLock<Vec<String>> = OnceLock::new();
    let detected = match family {
        Family::V4 => &V4,
        Family::V6 => &V6,
    };
    detected.get_or_init(|| detect_lock_wait(family.tool()))
}

/// `-w <seconds>` if `tool --version` names a release that takes it, else
/// a bare `-w`, which waits without a bound.
fn detect_lock_wait(tool: &str) -> Vec<String> {
    let version = Command::new(tool)
        .arg(VERSION_FLAG)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    lock_wait_for(&version)
}

/// The lock-wait arguments for the release `version` (`iptables --version`
/// output, e.g. `iptables v1.8.7 (nf_tables)`) names.
fn lock_wait_for(version: &str) -> Vec<String> {
    let release = version
        .split_whitespace()
        .find_map(|word| word.strip_prefix('v'))
        .and_then(|number| {
            let mut parts = number.split('.').map(str::parse::<u32>);
            Some((parts.next()?.ok()?, parts.next()?.ok()?))
        });
    match release {
        Some(release) if release >= BOUNDED_WAIT_SINCE => {
            vec![WAIT_FOR_LOCK.to_string(), LOCK_WAIT.as_secs().to_string()]
        }
        _ => vec![WAIT_FOR_LOCK.to_string()],
    }
}

fn output<S: AsRef<str>>(family: Family, args: &[S]) -> Result<String> {
    let tool = family.tool();
    let output = Command::new(tool)
        .args(lock_wait(family))
        .args(args.iter().map(AsRef::as_ref))
        .output()
        .map_err(|e| anyhow!("Failed to run '{tool}': {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("'{tool}' failed: {}", stderr.trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The tables a guard reads and repairs; [`System`] is the host's.
pub(crate) trait Tables: Send + 'static {
    fn list(&self, family: Family, table: &str) -> Result<String>;
    fn apply(&self, family: Family, args: &[String]) -> Result<()>;
}

/// The host's tables, through [`list`] and [`apply`].
pub(crate) struct System;

impl Tables for System {
    fn list(&self, family: Family, table: &str) -> Result<String> {
        list(family, table)
    }

    fn apply(&self, family: Family, args: &[String]) -> Result<()> {
        apply(family, args)
    }
}

#[cfg(test)]
mod tests;
