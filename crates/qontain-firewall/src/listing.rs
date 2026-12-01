//! Tables as `iptables -S` lists them, and rules in the form it prints.

use crate::item::Family;
use std::collections::{HashMap, HashSet};

/// Matches iptables prints in an order of its own, whatever the order
/// they were given in.
const BASIC_MATCHES: [&str; 5] = ["-s", "-d", "-i", "-o", "-p"];
const NEGATION: &str = "!";
/// The `--reject-with` iptables and ip6tables print when none was given.
const DEFAULT_REJECTS: [&str; 2] = ["icmp-port-unreachable", "icmp6-port-unreachable"];
/// The flag naming a rule's protocol, whose match module (`-m tcp`,
/// `-m udp`) iptables loads by itself and prints.
const PROTOCOL: &str = "-p";
const IPV4_HOST_PREFIX: u8 = 32;
const IPV6_HOST_PREFIX: u8 = 128;

/// One table's `iptables -S` listing: the chains it defines and its rules
/// by chain, normalised with [`normalize`].
#[derive(Debug, Default)]
pub struct Listing {
    pub chains: HashSet<String>,
    pub rules: HashSet<(String, Vec<String>)>,
}

/// The listings of the tables that could be listed, by family and table.
pub type Listings = HashMap<(Family, &'static str), Listing>;

impl Listing {
    /// Read `iptables -S` output: `-N` lines name chains, `-A` lines are
    /// rules; anything else (policies) is ignored.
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

/// A basic match, possibly negated, with its value as iptables prints it.
struct BasicMatch<'a> {
    negated: bool,
    flag: &'a str,
    value: String,
}

/// Rule arguments as `iptables -S` prints them back, so that a rule as
/// installed and as listed compare equal: the basic matches (`-s`, `-d`,
/// `-i`, `-o`, `-p`, possibly negated) sorted, since iptables prints them in
/// its own order, addresses with their prefix length, without the match
/// module of the rule's own protocol (`-p udp` implies `-m udp`) and the
/// default `--reject-with`, with conntrack states sorted and comments
/// unquoted.
pub fn normalize(args: &[String]) -> Vec<String> {
    let protocol = protocol(args);
    let mut basic: Vec<BasicMatch> = Vec::new();
    let mut rest: Vec<String> = Vec::with_capacity(args.len());
    let mut tokens = args.iter().peekable();
    while let Some(token) = tokens.next() {
        let negated = token == NEGATION && tokens.peek().is_some_and(|t| is_basic(t));
        let flag = if negated {
            tokens.next().expect("a basic match was peeked")
        } else {
            token
        };
        if is_basic(flag) {
            match tokens.next() {
                Some(value) => basic.push(BasicMatch {
                    negated,
                    flag,
                    value: listed_value(flag, value),
                }),
                None => rest.push(flag.clone()),
            }
            continue;
        }
        if tokens
            .peek()
            .is_some_and(|next| is_printed_default(token, next, protocol))
        {
            tokens.next();
            continue;
        }
        rest.push(token.clone());
        let listed = match token.as_str() {
            "--ctstate" => tokens.next().map(|states| sorted_states(states)),
            "--comment" => tokens.next().map(|c| c.trim_matches('"').to_string()),
            _ => None,
        };
        rest.extend(listed);
    }
    basic.sort_by(|a, b| a.flag.cmp(b.flag));
    basic
        .into_iter()
        .flat_map(|m| {
            let negation = m.negated.then(|| NEGATION.to_string());
            negation.into_iter().chain([m.flag.to_string(), m.value])
        })
        .chain(rest)
        .collect()
}

fn is_basic(token: &str) -> bool {
    BASIC_MATCHES.contains(&token)
}

/// The value of the rule's `-p`, if it has one.
fn protocol(args: &[String]) -> Option<&str> {
    args.windows(2)
        .find(|pair| pair[0] == PROTOCOL)
        .map(|pair| pair[1].as_str())
}

/// Whether `token` followed by `next` is what iptables adds or leaves out
/// of its listing by itself, in a rule for `protocol`.
fn is_printed_default(token: &str, next: &str, protocol: Option<&str>) -> bool {
    match token {
        "-m" => protocol == Some(next),
        "--reject-with" => DEFAULT_REJECTS.contains(&next),
        _ => false,
    }
}

/// An address gets its prefix length; other values stay as they are.
fn listed_value(flag: &str, value: &str) -> String {
    let is_address = matches!(flag, "-s" | "-d");
    if !is_address || value.contains('/') {
        return value.to_string();
    }
    let prefix = if value.contains(':') {
        IPV6_HOST_PREFIX
    } else {
        IPV4_HOST_PREFIX
    };
    format!("{value}/{prefix}")
}

fn sorted_states(states: &str) -> String {
    let mut states: Vec<&str> = states.split(',').collect();
    states.sort_unstable();
    states.join(",")
}

#[cfg(test)]
mod tests;
