//! Running iptables and ip6tables.

use crate::item::Family;
use anyhow::{Result, anyhow, bail};
use std::process::Command;

/// Wait for the xtables lock instead of failing at once when another
/// process holds it (legacy iptables fails without it).
const WAIT_FOR_LOCK: &str = "-w";

/// Run `iptables` or `ip6tables` with `args` (after the tool name),
/// waiting for the xtables lock.
pub fn apply<S: AsRef<str>>(family: Family, args: &[S]) -> Result<()> {
    output(family, args).map(|_| ())
}

/// The `-S` listing of `table`, waiting for the xtables lock.
pub fn list(family: Family, table: &str) -> Result<String> {
    output(family, &["-t", table, "-S"])
}

fn output<S: AsRef<str>>(family: Family, args: &[S]) -> Result<String> {
    let tool = family.tool();
    let output = Command::new(tool)
        .arg(WAIT_FOR_LOCK)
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
