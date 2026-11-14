//! Keeps an agent's iptables rules as installed while the agent lives.
//!
//! A backend describes its firewall as [`Item`]s in installation order and
//! hands them to [`guard`]: a thread checks the live tables every
//! [`FIREWALL_CHECK_INTERVAL`], puts back what was removed behind
//! qontain's back (`iptables -F`, `firewall-cmd --reload`), and stops the
//! agent when that fails.

use anyhow::{Result, anyhow, bail};
use std::collections::{HashMap, HashSet};
use std::process::Command;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// How often a live agent's firewall is checked for rules removed behind
/// qontain's back (`iptables -F`, `firewall-cmd --reload`).
pub const FIREWALL_CHECK_INTERVAL: Duration = Duration::from_secs(2);
/// Restore attempts before a damaged firewall stops the agent.
const RESTORE_ATTEMPTS: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn tool(self) -> &'static str {
        match self {
            Family::V4 => "iptables",
            Family::V6 => "ip6tables",
        }
    }
}

/// Where a rule goes in its chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// Inserted at the top.
    Top,
    /// Appended.
    End,
    /// Inserted at the top, after the chain's earlier `Stack` rules, so
    /// the first one installed ends up last; their order is kept on repair.
    Stack,
}

/// A chain or rule the firewall adds, and knows how to take away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Chain {
        family: Family,
        table: &'static str,
        name: String,
    },
    Rule {
        family: Family,
        table: &'static str,
        chain: String,
        at: Place,
        args: Vec<String>,
    },
}

impl Item {
    pub fn family(&self) -> Family {
        match self {
            Item::Chain { family, .. } | Item::Rule { family, .. } => *family,
        }
    }

    pub fn install_args(&self) -> Vec<String> {
        match self {
            Item::Chain { table, name, .. } => strings(&["-t", table, "-N", name]),
            Item::Rule {
                table,
                chain,
                at,
                args,
                ..
            } => {
                let mut cmd = strings(&["-t", table]);
                cmd.extend(match at {
                    Place::Top | Place::Stack => strings(&["-I", chain, "1"]),
                    Place::End => strings(&["-A", chain]),
                });
                cmd.extend(args.iter().cloned());
                cmd
            }
        }
    }

    pub fn table(&self) -> (Family, &'static str) {
        match self {
            Item::Chain { family, table, .. } | Item::Rule { family, table, .. } => {
                (*family, table)
            }
        }
    }

    /// Whether `listings` hold this item. A table that could not be listed
    /// counts as holding it: only a listing proves a rule gone.
    pub fn present(&self, listings: &Listings) -> bool {
        let Some(listing) = listings.get(&self.table()) else {
            return true;
        };
        match self {
            Item::Chain { name, .. } => listing.chains.contains(name),
            Item::Rule { chain, args, .. } => {
                listing.rules.contains(&(chain.clone(), normalize(args)))
            }
        }
    }

    pub fn remove_args(&self) -> Vec<Vec<String>> {
        match self {
            Item::Chain { table, name, .. } => vec![
                strings(&["-t", table, "-F", name]),
                strings(&["-t", table, "-X", name]),
            ],
            Item::Rule {
                table, chain, args, ..
            } => {
                let mut cmd = strings(&["-t", table, "-D", chain]);
                cmd.extend(args.iter().cloned());
                vec![cmd]
            }
        }
    }
}

pub fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// One table's `iptables -S` listing: the chains it defines and its rules
/// by chain, normalised with [`normalize`].
#[derive(Debug, Default)]
pub struct Listing {
    pub chains: HashSet<String>,
    pub rules: HashSet<(String, Vec<String>)>,
}

pub type Listings = HashMap<(Family, &'static str), Listing>;

impl Listing {
    pub fn parse(text: &str) -> Self {
        let mut listing = Self::default();
        for line in text.lines() {
            let mut tokens = line.split_whitespace();
            match (tokens.next(), tokens.next()) {
                (Some("-N"), Some(chain)) => {
                    listing.chains.insert(chain.to_string());
                }
                (Some("-A"), Some(chain)) => {
                    let args: Vec<String> = tokens.map(String::from).collect();
                    listing.rules.insert((chain.to_string(), normalize(&args)));
                }
                _ => {}
            }
        }
        listing
    }
}

/// Rule arguments as `iptables -S` prints them back, so that a rule as
/// installed and as listed compare equal: the basic matches (`-s`, `-d`,
/// `-i`, `-o`, `-p`, possibly negated) sorted, since iptables prints them in
/// its own order, addresses with their prefix length, without the `-m tcp`
/// that `--dport` implies and the default `--reject-with`, with conntrack
/// states sorted and comments unquoted.
pub fn normalize(args: &[String]) -> Vec<String> {
    const BASIC: [&str; 5] = ["-s", "-d", "-i", "-o", "-p"];
    let mut basic: Vec<Vec<String>> = Vec::new();
    let mut out: Vec<String> = Vec::with_capacity(args.len());
    let mut tokens = args.iter().peekable();
    while let Some(token) = tokens.next() {
        let negated = token == "!" && tokens.peek().is_some_and(|t| BASIC.contains(&t.as_str()));
        let flag = if negated { tokens.next() } else { Some(token) };
        if let Some(flag) = flag
            && BASIC.contains(&flag.as_str())
        {
            let Some(value) = tokens.next() else {
                out.push(flag.clone());
                continue;
            };
            let value = match flag.as_str() {
                "-s" | "-d" if !value.contains('/') => {
                    format!("{value}/{}", if value.contains(':') { 128 } else { 32 })
                }
                _ => value.clone(),
            };
            let mut pair = Vec::with_capacity(3);
            if negated {
                pair.push("!".to_string());
            }
            pair.push(flag.clone());
            pair.push(value);
            basic.push(pair);
            continue;
        }
        let implied = match token.as_str() {
            "-m" => tokens.peek().is_some_and(|t| *t == "tcp"),
            "--reject-with" => tokens
                .peek()
                .is_some_and(|t| *t == "icmp-port-unreachable" || *t == "icmp6-port-unreachable"),
            _ => false,
        };
        if implied {
            tokens.next();
            continue;
        }
        out.push(token.clone());
        if token == "--ctstate"
            && let Some(states) = tokens.next()
        {
            let mut states: Vec<&str> = states.split(',').collect();
            states.sort_unstable();
            out.push(states.join(","));
        }
        if token == "--comment"
            && let Some(comment) = tokens.next()
        {
            out.push(comment.trim_matches('"').to_string());
        }
    }
    basic.sort_by(|a, b| a[a.len() - 2].cmp(&b[b.len() - 2]));
    basic.into_iter().flatten().chain(out).collect()
}

/// The commands that put `items` (an agent's installed firewall, in
/// installation order) back as installed, given what the tables hold now;
/// empty when nothing is missing. A chain of the agent's own that lost
/// anything is refilled from scratch, so its rules keep their order (a
/// REJECT appended in front of an ACCEPT, or an ACCEPT after the final
/// REJECT, would change what it lets through); a missing rule in a shared
/// chain goes back where it was installed, the top or the end. Of a shared
/// chain's [`Place::Stack`] rules, the first missing one and every one
/// installed after it go back, the present ones taken out first, so they
/// end up in their installed order above those still in place.
pub fn repair_plan(items: &[Item], listings: &Listings) -> Vec<(Family, Vec<String>)> {
    // A chain is its family, table and name: one of the same name in
    // another table or family is another chain.
    let own: HashSet<(Family, &str, &str)> = items
        .iter()
        .filter_map(|item| match item {
            Item::Chain {
                family,
                table,
                name,
            } => Some((*family, *table, name.as_str())),
            Item::Rule { .. } => None,
        })
        .collect();
    let damaged: HashSet<(Family, &str, &str)> = items
        .iter()
        .filter(|item| !item.present(listings))
        .filter_map(|item| match item {
            Item::Chain {
                family,
                table,
                name,
            } => Some((*family, *table, name.as_str())),
            Item::Rule {
                family,
                table,
                chain,
                ..
            } => {
                let id = (*family, *table, chain.as_str());
                own.contains(&id).then_some(id)
            }
        })
        .collect();
    let mut restack: HashSet<(Family, &str, &str)> = HashSet::new();
    let mut plan = Vec::new();
    for item in items {
        match item {
            Item::Chain {
                family,
                table,
                name,
            } if damaged.contains(&(*family, *table, name.as_str())) => {
                let action = if item.present(listings) { "-F" } else { "-N" };
                plan.push((*family, strings(&["-t", table, action, name])));
            }
            Item::Rule {
                family,
                table,
                chain,
                ..
            } if damaged.contains(&(*family, *table, chain.as_str())) => {
                plan.push((*family, item.install_args()));
            }
            Item::Rule {
                family,
                table,
                chain,
                at: Place::Stack,
                ..
            } if !own.contains(&(*family, *table, chain.as_str())) => {
                let stack = (*family, *table, chain.as_str());
                if item.present(listings) {
                    if !restack.contains(&stack) {
                        continue;
                    }
                    plan.extend(item.remove_args().into_iter().map(|args| (*family, args)));
                }
                restack.insert(stack);
                plan.push((*family, item.install_args()));
            }
            Item::Rule {
                family,
                table,
                chain,
                ..
            } if !own.contains(&(*family, *table, chain.as_str())) && !item.present(listings) => {
                plan.push((*family, item.install_args()));
            }
            _ => {}
        }
    }
    plan
}

/// The live listing of every table `items` use. A table whose listing
/// fails is left out (and so not judged).
fn list_tables(items: &[Item]) -> Listings {
    let mut listings = Listings::new();
    for (family, table) in items.iter().map(Item::table) {
        if listings.contains_key(&(family, table)) {
            continue;
        }
        match Command::new(family.tool())
            .args(["-w", "-t", table, "-S"])
            .output()
        {
            Ok(output) if output.status.success() => {
                let text = String::from_utf8_lossy(&output.stdout);
                listings.insert((family, table), Listing::parse(&text));
            }
            Ok(output) => tracing::warn!(
                table,
                error = %String::from_utf8_lossy(&output.stderr).trim(),
                "Cannot list {} rules to check agent firewalls",
                family.tool()
            ),
            Err(e) => {
                tracing::warn!(table, error = %e, "Cannot list {} rules to check agent firewalls", family.tool())
            }
        }
    }
    listings
}

/// Put back whatever of `items` the live tables lost. Fails if it is still
/// missing after [`RESTORE_ATTEMPTS`] tries.
fn enforce(interface: &str, items: &[Item]) -> Result<()> {
    let mut plan = repair_plan(items, &list_tables(items));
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
            let mut cmd = vec!["-w".to_string()];
            cmd.extend(args.iter().cloned());
            if let Err(e) = run_cmd(family.tool(), &cmd) {
                tracing::error!(interface, rule = %args.join(" "), error = %e, "Failed to restore a firewall rule");
            }
        }
        plan = repair_plan(items, &list_tables(items));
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

fn describe(plan: &[(Family, Vec<String>)]) -> String {
    plan.iter()
        .map(|(family, args)| format!("{} {}", family.tool(), args.join(" ")))
        .collect::<Vec<_>>()
        .join("; ")
}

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
    let interface = interface.to_string();
    let stop = Arc::new((Mutex::new(false), Condvar::new()));
    let signal = stop.clone();
    let thread = std::thread::Builder::new()
        .name(format!("fw-{interface}"))
        .spawn(move || {
            let (stopped, wake) = &*signal;
            loop {
                let guard = stopped.lock().unwrap_or_else(|e| e.into_inner());
                let (guard, _) = wake
                    .wait_timeout_while(guard, FIREWALL_CHECK_INTERVAL, |stop| !*stop)
                    .unwrap_or_else(|e| e.into_inner());
                if *guard {
                    return;
                }
                drop(guard);
                if let Err(e) = enforce(&interface, &items) {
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

fn run_cmd<S: AsRef<str>>(cmd: &str, args: &[S]) -> Result<()> {
    let output = Command::new(cmd)
        .args(args.iter().map(AsRef::as_ref))
        .output()
        .map_err(|e| anyhow!("Failed to run '{cmd}': {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("'{cmd}' failed: {}", stderr.trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_match_whatever_order_iptables_prints_the_basic_options_in() {
        let installed = strings(&[
            "-i",
            "qvh-b8222c2403e",
            "-s",
            "10.200.1.0/24",
            "-d",
            "169.254.169.253",
            "-p",
            "tcp",
            "-j",
            "DNAT",
            "--to-destination",
            "10.200.0.1:39635",
        ]);
        let listed = Listing::parse(
            "-A PREROUTING -s 10.200.1.0/24 -d 169.254.169.253/32 -i qvh-b8222c2403e -p tcp -j DNAT --to-destination 10.200.0.1:39635\n",
        );
        assert!(
            listed
                .rules
                .contains(&("PREROUTING".to_string(), normalize(&installed)))
        );
        assert_eq!(
            normalize(&strings(&[
                "!",
                "-d",
                "10.0.0.0/8",
                "-i",
                "x",
                "-j",
                "REJECT"
            ])),
            normalize(&strings(&[
                "-i",
                "x",
                "!",
                "-d",
                "10.0.0.0/8",
                "-j",
                "REJECT",
                "--reject-with",
                "icmp-port-unreachable"
            ])),
        );
        assert_ne!(
            normalize(&strings(&["!", "-d", "10.0.0.0/8", "-j", "DROP"])),
            normalize(&strings(&["-d", "10.0.0.0/8", "-j", "DROP"])),
        );
    }

    #[test]
    fn listed_rules_compare_as_installed() {
        let listed = Listing::parse(
            "-A QONTAIN-IN-x -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n\
             -A QONTAIN-IN-x -s 10.200.7.2/32 -d 10.200.0.1/32 -p tcp -m tcp --dport 4000 -j ACCEPT\n",
        );
        for args in [
            "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            "-s 10.200.7.2/32 -d 10.200.0.1/32 -p tcp --dport 4000 -j ACCEPT",
        ] {
            let args: Vec<String> = args.split(' ').map(String::from).collect();
            assert!(
                listed
                    .rules
                    .contains(&("QONTAIN-IN-x".to_string(), normalize(&args))),
                "{args:?}"
            );
        }
        // A different reject is a different rule.
        let other = Listing::parse("-A C -j REJECT --reject-with tcp-reset\n");
        assert!(
            !other
                .rules
                .contains(&("C".to_string(), normalize(&strings(&["-j", "REJECT"]))))
        );
    }

    #[test]
    fn comments_compare_quoted_or_not() {
        let installed = strings(&["-m", "comment", "--comment", "qontain:abc", "-j", "ACCEPT"]);
        for listed in [
            "-A INPUT -m comment --comment qontain:abc -j ACCEPT\n",
            "-A INPUT -m comment --comment \"qontain:abc\" -j ACCEPT\n",
        ] {
            assert!(
                Listing::parse(listed)
                    .rules
                    .contains(&("INPUT".to_string(), normalize(&installed))),
                "{listed}"
            );
        }
        assert_ne!(
            normalize(&installed),
            normalize(&strings(&[
                "-m",
                "comment",
                "--comment",
                "qontain:abd",
                "-j",
                "ACCEPT"
            ]))
        );
    }

    fn stack() -> Vec<Item> {
        ["-j REJECT", "-p tcp --dport 9 -j ACCEPT", "-j ACCEPT"]
            .iter()
            .map(|args| Item::Rule {
                family: Family::V4,
                table: "filter",
                chain: "INPUT".into(),
                at: Place::Stack,
                args: args.split(' ').map(String::from).collect(),
            })
            .collect()
    }

    fn listings(text: &str) -> Listings {
        Listings::from([((Family::V4, "filter"), Listing::parse(text))])
    }

    #[test]
    fn a_stack_is_rebuilt_from_its_first_missing_rule_up() {
        let items = stack();
        let plan = |text: &str| -> Vec<String> {
            repair_plan(&items, &listings(text))
                .iter()
                .map(|(_, args)| args.join(" "))
                .collect()
        };
        let top = "-A INPUT -j ACCEPT\n";
        let port = "-A INPUT -p tcp -m tcp --dport 9 -j ACCEPT\n";
        let reject = "-A INPUT -j REJECT --reject-with icmp-port-unreachable\n";
        assert!(plan(&format!("{top}{port}{reject}")).is_empty());
        assert_eq!(
            plan(&format!("{port}{reject}")),
            ["-t filter -I INPUT 1 -j ACCEPT"]
        );
        assert_eq!(
            plan(&format!("{top}{reject}")),
            [
                "-t filter -I INPUT 1 -p tcp --dport 9 -j ACCEPT",
                "-t filter -D INPUT -j ACCEPT",
                "-t filter -I INPUT 1 -j ACCEPT"
            ]
        );
        assert_eq!(
            plan(&format!("{top}{port}")),
            [
                "-t filter -I INPUT 1 -j REJECT",
                "-t filter -D INPUT -p tcp --dport 9 -j ACCEPT",
                "-t filter -I INPUT 1 -p tcp --dport 9 -j ACCEPT",
                "-t filter -D INPUT -j ACCEPT",
                "-t filter -I INPUT 1 -j ACCEPT"
            ]
        );
        assert_eq!(plan("").len(), 3);
    }

    #[test]
    fn a_chain_is_told_apart_from_one_of_the_same_name_elsewhere() {
        let items = vec![
            Item::Chain {
                family: Family::V4,
                table: "filter",
                name: "QONTAIN-X".into(),
            },
            Item::Rule {
                family: Family::V4,
                table: "filter",
                chain: "QONTAIN-X".into(),
                at: Place::End,
                args: strings(&["-j", "ACCEPT"]),
            },
            Item::Rule {
                family: Family::V6,
                table: "filter",
                chain: "QONTAIN-X".into(),
                at: Place::End,
                args: strings(&["-j", "DROP"]),
            },
        ];
        let listings = Listings::from([
            (
                (Family::V4, "filter"),
                Listing::parse("-N QONTAIN-X\n-A QONTAIN-X -j ACCEPT\n"),
            ),
            ((Family::V6, "filter"), Listing::parse("-N QONTAIN-X\n")),
        ]);
        // The ip6tables chain is not ours: its rule goes back on its own,
        // and our intact iptables chain is not flushed.
        let plan: Vec<String> = repair_plan(&items, &listings)
            .iter()
            .map(|(family, args)| format!("{} {}", family.tool(), args.join(" ")))
            .collect();
        assert_eq!(plan, ["ip6tables -t filter -A QONTAIN-X -j DROP"]);
    }
}
