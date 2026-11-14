use super::*;
use crate::item::{Place, strings};
use crate::listing::normalize;
use rstest::rstest;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Instant;

const BUILTIN_CHAINS: [&str; 5] = ["INPUT", "FORWARD", "OUTPUT", "PREROUTING", "POSTROUTING"];
const QUICK: Duration = Duration::from_millis(1);
const DEADLINE: Duration = Duration::from_secs(10);

/// Chains of one table in creation order, each with its rules in order.
type Table = Vec<(String, Vec<Vec<String>>)>;

/// iptables and ip6tables in memory.
#[derive(Default)]
struct Model {
    tables: HashMap<(Family, String), Table>,
    unlistable: Vec<(Family, &'static str)>,
    rejects_changes: bool,
    lists: usize,
    applies: usize,
}

impl Model {
    fn chain(&mut self, family: Family, table: &str, name: &str) -> Result<&mut Vec<Vec<String>>> {
        let chains = self.tables.entry((family, table.to_string())).or_default();
        if BUILTIN_CHAINS.contains(&name) && !chains.iter().any(|(n, _)| n == name) {
            chains.push((name.to_string(), Vec::new()));
        }
        chains
            .iter_mut()
            .find(|(n, _)| n == name)
            .map(|(_, rules)| rules)
            .ok_or_else(|| anyhow!("No chain/target/match by that name: {name}"))
    }

    fn run(&mut self, family: Family, args: &[String]) -> Result<()> {
        let [t, table, op, chain, rest @ ..] = args else {
            bail!("unexpected command {args:?}");
        };
        assert_eq!(t, "-t");
        match op.as_str() {
            "-N" => {
                if self.chain(family, table, chain).is_ok() {
                    bail!("Chain already exists");
                }
                let chains = self.tables.entry((family, table.clone())).or_default();
                chains.push((chain.clone(), Vec::new()));
            }
            "-F" => self.chain(family, table, chain)?.clear(),
            "-X" => {
                let empty = self.chain(family, table, chain)?.is_empty();
                let jump = ["-j".to_string(), chain.clone()];
                let referenced = self.tables[&(family, table.clone())]
                    .iter()
                    .any(|(_, rules)| rules.iter().any(|r| r.ends_with(&jump)));
                if !empty || referenced {
                    bail!("Directory not empty");
                }
                self.tables
                    .get_mut(&(family, table.clone()))
                    .expect("listed above")
                    .retain(|(name, _)| name != chain);
            }
            "-I" => {
                assert_eq!(rest[0], "1");
                self.chain(family, table, chain)?
                    .insert(0, rest[1..].to_vec());
            }
            "-A" => self.chain(family, table, chain)?.push(rest.to_vec()),
            "-D" => {
                let rules = self.chain(family, table, chain)?;
                let wanted = normalize(rest);
                let at = rules
                    .iter()
                    .position(|r| normalize(r) == wanted)
                    .ok_or_else(|| {
                        anyhow!("Bad rule (does a matching rule exist in that chain?)")
                    })?;
                rules.remove(at);
            }
            other => bail!("unexpected operation {other}"),
        }
        Ok(())
    }

    /// The table as `iptables -S` prints it: chains first, then the rules,
    /// in iptables' own form (its order of basic matches, `-m tcp`, the
    /// default reject).
    fn listing(&self, family: Family, table: &str) -> String {
        let Some(chains) = self.tables.get(&(family, table.to_string())) else {
            return String::new();
        };
        let mut text = String::new();
        for (name, _) in chains {
            let line = if BUILTIN_CHAINS.contains(&name.as_str()) {
                format!("-P {name} ACCEPT\n")
            } else {
                format!("-N {name}\n")
            };
            text.push_str(&line);
        }
        for (name, rules) in chains {
            for rule in rules {
                let mut shown = normalize(rule).join(" ");
                if shown.contains("--dport") {
                    shown = shown.replace("-p tcp", "-p tcp -m tcp");
                }
                if shown.ends_with("-j REJECT") {
                    shown.push_str(" --reject-with icmp-port-unreachable");
                }
                text.push_str(&format!("-A {name} {shown}\n"));
            }
        }
        text
    }
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Model>>);

impl Fake {
    fn model(&self) -> std::sync::MutexGuard<'_, Model> {
        self.0.lock().unwrap()
    }

    /// What the host prints for every table `items` use.
    fn snapshot(&self, items: &[Item]) -> Vec<String> {
        let mut tables: Vec<(Family, &str)> = Vec::new();
        for table in items.iter().map(Item::table) {
            if !tables.contains(&table) {
                tables.push(table);
            }
        }
        tables
            .iter()
            .map(|(family, table)| self.model().listing(*family, table))
            .collect()
    }

    /// Run `command` (`-t table -X chain ...`) the way an administrator would.
    fn damage(&self, family: Family, command: &str) {
        let args: Vec<String> = command.split_whitespace().map(String::from).collect();
        self.model().run(family, &args).unwrap();
    }

    fn install(&self, items: &[Item]) {
        for item in items {
            self.model()
                .run(item.family(), &item.install_args())
                .unwrap();
        }
    }
}

impl Tables for Fake {
    fn list(&self, family: Family, table: &str) -> Result<String> {
        let mut model = self.model();
        model.lists += 1;
        if model.unlistable.contains(&(family, table)) {
            bail!("cannot list {table}");
        }
        Ok(model.listing(family, table))
    }

    fn apply(&self, family: Family, args: &[String]) -> Result<()> {
        let mut model = self.model();
        model.applies += 1;
        if model.rejects_changes {
            bail!("Permission denied");
        }
        model.run(family, args)
    }
}

fn rule(family: Family, table: &'static str, chain: &str, at: Place, args: &str) -> Item {
    Item::Rule {
        family,
        table,
        chain: chain.into(),
        at,
        args: args.split_whitespace().map(String::from).collect(),
    }
}

/// A native agent's kind of firewall: an own chain, jumps at the top of
/// shared chains, a NAT rule and an ip6tables rule.
fn agent_firewall() -> Vec<Item> {
    vec![
        Item::Chain {
            family: Family::V4,
            table: "filter",
            name: "QONTAIN-IN-x".into(),
        },
        rule(
            Family::V4,
            "filter",
            "QONTAIN-IN-x",
            Place::End,
            "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        ),
        rule(
            Family::V4,
            "filter",
            "QONTAIN-IN-x",
            Place::End,
            "-s 10.200.7.2/32 -d 10.200.0.1/32 -p tcp --dport 4000 -j ACCEPT",
        ),
        rule(
            Family::V4,
            "filter",
            "QONTAIN-IN-x",
            Place::End,
            "-j REJECT",
        ),
        rule(
            Family::V4,
            "nat",
            "PREROUTING",
            Place::Top,
            "-i qvh-x -s 10.200.7.0/24 -d 169.254.169.253/32 -p tcp -j DNAT --to-destination 10.200.0.1:4000",
        ),
        rule(
            Family::V4,
            "filter",
            "INPUT",
            Place::Top,
            "-i qvh-x -j QONTAIN-IN-x",
        ),
        rule(
            Family::V6,
            "filter",
            "INPUT",
            Place::Top,
            "-i qvh-x -j DROP",
        ),
    ]
}

/// A docker agent's kind of firewall: rules stacked at the top of INPUT.
fn docker_firewall() -> Vec<Item> {
    [
        "-i br-x -j REJECT",
        "-i br-x -p tcp --dport 9 -j ACCEPT",
        "-i br-x -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    ]
    .iter()
    .map(|args| rule(Family::V4, "filter", "INPUT", Place::Stack, args))
    .collect()
}

/// `items` installed on a host that already has rules of its own.
fn host_with(items: &[Item]) -> Fake {
    let fake = Fake::default();
    fake.damage(Family::V4, "-t filter -A INPUT -i docker0 -j ACCEPT");
    fake.damage(Family::V4, "-t filter -I INPUT 1 -i lo -j ACCEPT");
    fake.damage(Family::V4, "-t nat -A PREROUTING -i docker0 -j RETURN");
    fake.install(items);
    fake
}

#[rstest]
#[case::jump_deleted(agent_firewall(), &[(Family::V4, "-t filter -D INPUT -i qvh-x -j QONTAIN-IN-x")])]
#[case::own_chain_flushed(agent_firewall(), &[(Family::V4, "-t filter -F QONTAIN-IN-x")])]
#[case::one_own_rule_deleted(
    agent_firewall(),
    &[(Family::V4, "-t filter -D QONTAIN-IN-x -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")]
)]
#[case::everything_flushed_and_deleted(
    agent_firewall(),
    &[
        (Family::V4, "-t filter -F INPUT"),
        (Family::V4, "-t filter -F QONTAIN-IN-x"),
        (Family::V4, "-t filter -X QONTAIN-IN-x"),
        (Family::V4, "-t nat -F PREROUTING"),
        (Family::V6, "-t filter -F INPUT"),
    ]
)]
#[case::nat_rule_deleted(
    agent_firewall(),
    &[(Family::V4, "-t nat -D PREROUTING -i qvh-x -s 10.200.7.0/24 -d 169.254.169.253/32 -p tcp -j DNAT --to-destination 10.200.0.1:4000")]
)]
#[case::ip6tables_rule_deleted(agent_firewall(), &[(Family::V6, "-t filter -D INPUT -i qvh-x -j DROP")])]
#[case::stacked_reject_deleted(docker_firewall(), &[(Family::V4, "-t filter -D INPUT -i br-x -j REJECT")])]
#[case::stacked_accept_deleted(
    docker_firewall(),
    &[(Family::V4, "-t filter -D INPUT -i br-x -p tcp --dport 9 -j ACCEPT")]
)]
#[case::stack_flushed(docker_firewall(), &[(Family::V4, "-t filter -F INPUT")])]
fn a_damaged_firewall_is_put_back_exactly_as_installed(
    #[case] items: Vec<Item>,
    #[case] damage: &[(Family, &str)],
) {
    let fake = host_with(&items);
    let installed = fake.snapshot(&items);
    for (family, command) in damage {
        fake.damage(*family, command);
    }
    assert_ne!(
        fake.snapshot(&items),
        installed,
        "the damage changed nothing"
    );
    enforce(&fake, "qvh-x", &items).unwrap();
    // Foreign rules that a flush took stay gone; ours are back in order.
    let restored = fake.snapshot(&items);
    for (before, after) in installed.iter().zip(&restored) {
        let ours = |text: &str| -> Vec<String> {
            text.lines()
                .filter(|l| !l.contains("docker0") && !l.contains("-i lo"))
                .map(String::from)
                .collect()
        };
        assert_eq!(ours(after), ours(before));
    }
}

#[test]
fn an_intact_firewall_is_listed_once_per_table_and_left_alone() {
    let items = agent_firewall();
    let fake = host_with(&items);
    enforce(&fake, "qvh-x", &items).unwrap();
    let model = fake.model();
    assert_eq!(model.lists, 3, "filter, nat and the ip6tables filter table");
    assert_eq!(model.applies, 0);
}

#[test]
fn a_firewall_that_cannot_be_restored_fails_after_every_attempt() {
    let items = docker_firewall();
    let fake = host_with(&items);
    fake.damage(Family::V4, "-t filter -F INPUT");
    fake.model().rejects_changes = true;
    let error = enforce(&fake, "br-x", &items).unwrap_err().to_string();
    assert!(
        error.contains(&format!("still missing after {RESTORE_ATTEMPTS} attempts")),
        "{error}"
    );
    assert!(
        error.contains("iptables -t filter -I INPUT 1 -i br-x -j REJECT"),
        "{error}"
    );
    let model = fake.model();
    assert_eq!(model.applies, RESTORE_ATTEMPTS as usize * items.len());
    assert_eq!(model.lists, 1 + RESTORE_ATTEMPTS as usize);
}

#[test]
fn a_restore_that_takes_on_a_later_attempt_succeeds() {
    /// Refuses the first change, as a briefly held lock would.
    struct Flaky {
        fake: Fake,
        refused: AtomicBool,
    }
    impl Tables for Flaky {
        fn list(&self, family: Family, table: &str) -> Result<String> {
            self.fake.list(family, table)
        }
        fn apply(&self, family: Family, args: &[String]) -> Result<()> {
            if !self.refused.swap(true, Ordering::SeqCst) {
                bail!("Resource temporarily unavailable");
            }
            self.fake.apply(family, args)
        }
    }
    let items = agent_firewall();
    let fake = host_with(&items);
    let installed = fake.snapshot(&items);
    fake.damage(Family::V4, "-t filter -D INPUT -i qvh-x -j QONTAIN-IN-x");
    let flaky = Flaky {
        fake: fake.clone(),
        refused: AtomicBool::new(false),
    };
    enforce(&flaky, "qvh-x", &items).unwrap();
    assert_eq!(fake.snapshot(&items), installed);
}

#[test]
fn a_table_that_cannot_be_listed_is_not_judged() {
    let items = agent_firewall();
    let fake = host_with(&items);
    fake.damage(Family::V4, "-t nat -F PREROUTING");
    fake.model().unlistable.push((Family::V4, "nat"));
    enforce(&fake, "qvh-x", &items).unwrap();
    assert_eq!(fake.model().applies, 0);
}

#[test]
fn a_plan_is_described_one_command_after_another() {
    let plan = vec![
        (Family::V4, strings(&["-t", "filter", "-N", "C"])),
        (
            Family::V6,
            strings(&["-t", "filter", "-A", "C", "-j", "DROP"]),
        ),
    ];
    assert_eq!(
        describe(&plan),
        "iptables -t filter -N C; ip6tables -t filter -A C -j DROP"
    );
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + DEADLINE;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::yield_now();
    }
}

#[test]
fn the_guard_restores_damage_until_it_is_dropped() {
    let items = agent_firewall();
    let fake = host_with(&items);
    let installed = fake.snapshot(&items);
    let stopped = Arc::new(AtomicBool::new(false));
    let flag = stopped.clone();
    let guard = watch(fake.clone(), QUICK, "qvh-x", items.clone(), move || {
        flag.store(true, Ordering::SeqCst)
    })
    .unwrap();
    fake.damage(Family::V4, "-t filter -D INPUT -i qvh-x -j QONTAIN-IN-x");
    wait_until("the jump is back", || fake.snapshot(&items) == installed);
    drop(guard);
    assert!(
        !stopped.load(Ordering::SeqCst),
        "a restored agent was stopped"
    );
    // The thread is gone, and with it its handle on the tables.
    assert_eq!(Arc::strong_count(&fake.0), 1);
}

#[test]
fn the_guard_stops_the_agent_when_the_firewall_cannot_be_restored() {
    let items = docker_firewall();
    let fake = host_with(&items);
    fake.model().rejects_changes = true;
    let (stopping, stopped) = mpsc::channel();
    let _guard = watch(fake.clone(), QUICK, "br-x", items, move || {
        stopping.send(()).unwrap()
    })
    .unwrap();
    fake.damage(Family::V4, "-t filter -F INPUT");
    stopped
        .recv_timeout(DEADLINE)
        .expect("the agent was never stopped");
    // Checking ends with the agent.
    wait_until("the guard's thread ends", || {
        Arc::strong_count(&fake.0) == 1
    });
}

#[test]
fn dropping_a_guard_stops_it_without_waiting_for_the_next_check() {
    let started = Instant::now();
    let guard = guard("qvh-x", agent_firewall(), || panic!("checked")).unwrap();
    drop(guard);
    assert!(started.elapsed() < FIREWALL_CHECK_INTERVAL);
}
