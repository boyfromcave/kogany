//! Tests for state contextual validation checks.

#![allow(clippy::unwrap_in_result)]

mod anchors;
mod nullifier;
// kogany: the PQ coinbase steps' spend exemption (pqready plan PQ-D4, PQ-D5).
#[cfg(feature = "ycash")]
mod pq_coinbase;
// kogany (W3-d): BIP68 relative lock-times.
mod sequence_locks;
mod utxo;
// kogany (W4-d): the Vault upgrade's sequential act and template rules.
mod vault;
mod vectors;
