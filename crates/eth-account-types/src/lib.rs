//! The four Ethereum account types of Johann Barbie's
//! [ethereum-account-types](https://github.com/johba37/ethereum-account-types) registry
//! (commit d863362), and wallet restore under two SLIP-0028 layouts:
//!
//! - [`Layout::Default`]: the script type level is `"default"`, so an account has one key
//!   per scheme and every account type computes its address from that key.
//! - [`Layout::PerType`]: the script type level is the account type label (the registry
//!   as published), so an account has one key per (account type, scheme) pair.
//!
//! The addresses are CREATE2 predictions only. Nothing here talks to a network.

mod eth;
mod restore;
mod types;

pub use eth::{bip39_seed, create2, eip55, keccak256, owner_address};
pub use restore::{Layout, Restored, Root, restore};
pub use types::{AccountType, Formula, Scheme, registry, synthetic_lean_type};
