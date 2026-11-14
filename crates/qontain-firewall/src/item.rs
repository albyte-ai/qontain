//! The chains and rules a firewall is made of.

use crate::listing::{Listings, normalize};

/// The address family a rule filters, and so the tool that manages it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    /// `iptables` or `ip6tables`.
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
    /// The family the item belongs to.
    pub fn family(&self) -> Family {
        self.table().0
    }

    /// The family and table the item lives in.
    pub fn table(&self) -> (Family, &'static str) {
        match self {
            Item::Chain { family, table, .. } | Item::Rule { family, table, .. } => {
                (*family, table)
            }
        }
    }

    /// The arguments (after the tool name) that add the item.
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

    /// The commands (arguments after the tool name) that take the item
    /// away: a chain is flushed, then deleted.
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
}

/// Owned copies of `items`.
pub fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

#[cfg(test)]
mod tests;
