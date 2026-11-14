//! What to run to put a damaged firewall back as it was installed.

use crate::item::{Family, Item, Place, strings};
use crate::listing::Listings;
use std::collections::HashSet;

/// A chain by family, table and name: chains of the same name in another
/// table or family are other chains.
type ChainId<'a> = (Family, &'static str, &'a str);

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
    let own = own_chains(items);
    let damaged = damaged_chains(items, listings, &own);
    let mut restacked: HashSet<ChainId> = HashSet::new();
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
            // The rules of an own chain that is not damaged are all present,
            // so only shared chains' rules can need putting back from here.
            Item::Rule {
                family,
                table,
                chain,
                at: Place::Stack,
                ..
            } => {
                let stack = (*family, *table, chain.as_str());
                if item.present(listings) {
                    if !restacked.contains(&stack) {
                        continue;
                    }
                    plan.extend(item.remove_args().into_iter().map(|args| (*family, args)));
                }
                restacked.insert(stack);
                plan.push((*family, item.install_args()));
            }
            Item::Rule { family, .. } if !item.present(listings) => {
                plan.push((*family, item.install_args()));
            }
            _ => {}
        }
    }
    plan
}

/// The chains `items` create.
fn own_chains(items: &[Item]) -> HashSet<ChainId<'_>> {
    items
        .iter()
        .filter_map(|item| match item {
            Item::Chain {
                family,
                table,
                name,
            } => Some((*family, *table, name.as_str())),
            Item::Rule { .. } => None,
        })
        .collect()
}

/// The chains of `own` that are missing or lost a rule.
fn damaged_chains<'a>(
    items: &'a [Item],
    listings: &Listings,
    own: &HashSet<ChainId<'a>>,
) -> HashSet<ChainId<'a>> {
    items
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
        .collect()
}

#[cfg(test)]
mod tests;
