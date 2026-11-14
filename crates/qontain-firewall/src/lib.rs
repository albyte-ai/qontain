//! Keeps an agent's iptables rules as installed while the agent lives.
//!
//! A backend describes its firewall as [`Item`]s in installation order and
//! hands them to [`guard`]: a thread checks the live tables every
//! [`FIREWALL_CHECK_INTERVAL`], puts back what was removed behind
//! qontain's back (`iptables -F`, `firewall-cmd --reload`), and stops the
//! agent when that fails.

mod guard;
mod item;
mod listing;
mod repair;
mod tables;

pub use guard::{FIREWALL_CHECK_INTERVAL, FirewallGuard, guard};
pub use item::{Family, Item, Place, strings};
pub use listing::{Listing, Listings, normalize};
pub use repair::repair_plan;
pub use tables::{apply, list};
