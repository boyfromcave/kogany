//! Implementation of Zcash consensus checks.
//!
//! More specifically, this crate implements *semantic* validity checks,
//! as defined below.
//!
//! ## Verification levels.
//!
//! Zebra's implementation of the Zcash consensus rules is oriented
//! around three telescoping notions of validity:
//!
//! 1. *Structural Validity*, or whether the format and structure of the
//!    object are valid.  For instance, Sprout-on-BCTV14 proofs are not
//!    allowed in version 4 transactions, and a transaction with a spend
//!    or output description must include a binding signature.
//!
//! 2. *Semantic Validity*, or whether the object could potentially be
//!    valid, depending on the chain state.  For instance, a transaction
//!    that spends a UTXO must supply a valid unlock script; a shielded
//!    transaction must have valid proofs, etc.
//!
//! 3. *Contextual Validity*, or whether a semantically valid
//!    transaction is actually valid in the context of a particular
//!    chain state.  For instance, a transaction that spends a
//!    UTXO is only valid if the UTXO remains unspent; a
//!    shielded transaction spending some note must reveal a nullifier
//!    not already in the nullifier set, etc.
//!
//! *Structural validity* is enforced by the definitions of data
//! structures in `zakura-chain`.  *Semantic validity* is enforced by the
//! code in this crate.  *Contextual validity* is enforced in
//! `zakura-state` when objects are committed to the chain state.

#![doc(html_favicon_url = "https://zakura.com/assets/rustdoc/zakura-favicon-128.png")]
#![doc(html_logo_url = "https://zakura.com/assets/rustdoc/zakura-icon.png")]
#![doc(html_root_url = "https://docs.rs/zakura_consensus")]
// Long Tower service and future types are routine in this crate, and factoring
// them into type aliases would not make the code clearer.
#![allow(clippy::type_complexity)]

// kogany: Ycash's Sprout pool is open. Without `sprout` a block with a valid JoinSplit is refused
// (`SproutVerifierNotBuilt`).
#[cfg(all(feature = "ycash", not(feature = "sprout")))]
compile_error!("the `ycash` feature needs the `sprout` feature");

mod block;
mod checkpoint;
mod primitives;
mod script;

pub mod config;
pub mod error;
pub mod router;
pub mod transaction;

pub use block::check::proof_of_work_is_valid;

#[cfg(any(test, feature = "proptest-impl"))]
pub use block::check::difficulty_is_valid;
#[cfg(any(test, feature = "proptest-impl"))]
pub use checkpoint::CheckpointVerifier;

/// kogany (Yugen M5, plan §2.12): the node's `[yugen]` configuration section.
#[cfg(feature = "yugen")]
pub use block::yugen::{
    check_cheap_rate as yugen_check_cheap_rate, check_workers as yugen_check_workers,
    configure as configure_yugen, leaf_pool_bytes as yugen_leaf_pool_bytes,
    mempool_verify_timeout as yugen_mempool_verify_timeout,
    peer_verify_rate as yugen_peer_verify_rate, YugenConfig,
};
pub use block::{
    subsidy::funding_stream_address, PreparedCandidateSource, Request, VerifyBlockError,
    MAX_BLOCK_SIGOPS,
};
pub use checkpoint::{VerifyCheckpointError, MAX_CHECKPOINT_BYTE_COUNT, MAX_CHECKPOINT_HEIGHT_GAP};
pub use config::Config;
pub use error::BlockError;
pub use primitives::{halo2, redjubjub, redpallas};

#[cfg(feature = "sprout")]
pub use primitives::{ed25519, groth16};

// Benchmarks only: hidden from the documentation, exported so a bench target can reach it.
#[cfg(any(test, feature = "internal-bench"))]
#[doc(hidden)]
pub use primitives::clear_shielded_verification_caches;
pub use router::RouterError;

/// A boxed [`std::error::Error`].
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;
