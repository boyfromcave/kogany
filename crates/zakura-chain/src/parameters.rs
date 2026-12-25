//! Consensus parameters for each Zcash network.
//!
//! This module contains the consensus parameters which are required for
//! parsing.
//!
//! Some consensus parameters change based on network upgrades. Each network
//! upgrade happens at a particular block height. Some parameters have a value
//! (or function) before the upgrade height, at the upgrade height, and after
//! the upgrade height. (For example, the value of the reserved field in the
//! block header during the Heartwood upgrade.)
//!
//! Typically, consensus parameters are accessed via a function that takes a
//! `Network` and `block::Height`.

pub mod checkpoint;
pub mod constants;
mod genesis;
mod network;
mod network_upgrade;
mod transaction;
#[cfg(feature = "ycash")]
pub mod ycash;
pub mod yugen_pool_cap;

#[cfg(any(test, feature = "proptest-impl"))]
pub mod arbitrary;

pub use genesis::*;
pub use network::{magic::Magic, subsidy, testnet, Network, NetworkKind};
pub use network_upgrade::*;
pub use transaction::*;

pub use constants::MAX_NON_FINALIZED_CHAIN_FORKS;

#[cfg(test)]
mod pq_coinbase_tests;
#[cfg(all(test, feature = "ycash"))]
mod pq_features_tests;
#[cfg(test)]
mod pqready_tests;
#[cfg(test)]
mod sapling_no_deposit_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vault_tests;
#[cfg(all(test, not(feature = "ycash")))]
mod ycash_dormancy_tests;
#[cfg(test)]
mod yugen_tests;
