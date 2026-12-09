//! The Yugen network upgrade (the post-quantum shielded pool) for kogany.
//!
//! Workspace plan `docs/plans/kogany/kogany-yugen-m5-plan.md` (milestone M5). The reference is
//! ycash6 `upgrade/yugen` (`src/yugen/`, `doc/yugen-node.md`); the rules are those of
//! `yugen-spec` 0.5.5 and its `yugen-ref` crate, which this crate links at the revisions ycash6
//! `contrib/yugen-leafverify/PINS` names (M5-D1). Package Y0 creates the skeleton only: each
//! module below names the package that fills it.
//!
//! - [`params`]: the upgrade's identity (branch ID, version group) and the pinned revisions.
//! - [`kind`]: leaf or bundle, from the committed bytes (Y3).
//! - [`leaf`], [`envelope`]: the structural leaf and envelope rules (Y3).
//! - [`reject`]: a refusal's reason and class (verdict or corruption possible, M5-D7).
//! - [`weight`]: W3 (Y4) and W5 (Y8); W2 is the stock block size limit.
//! - [`caps`]: the pool cap and the block's running debit (Y7; spec 0.6.0).
//! - [`bundle`]: bundle decoding and the B0 – B9 decisions (Y8).
//! - [`tree`]: the incremental note-tree frontier (Y6, M5-D6).
//! - [`state`]: the pool state, its stored forms and a block's transition (Y6, M5-D5).
//! - [`cache`]: the verified-proof cache shared by the mempool and block verifiers (Y5).
//! - [`verify`]: the linked verifiers, System B's root through a child process (Y5, M5-D2).
//! - [`relay`]: the mempool relay policy: verify budget, back-off, judged refusals (Y9).

#![deny(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::float_arithmetic,
    clippy::panic,
    clippy::disallowed_types
)]

// The System B verifiers need the carry-less multiply path (`.cargo/config.toml`). An environment
// RUSTFLAGS replaces that table; refuse to build rather than fall back silently.
#[cfg(all(
    target_arch = "x86_64",
    not(all(target_feature = "pclmulqdq", target_feature = "sse4.1"))
))]
compile_error!(
    "kogany-yugen needs -C target-feature=+pclmulqdq,+sse4.1 on x86-64 (.cargo/config.toml); \
     an environment RUSTFLAGS replaces it, so add the flags there"
);
#[cfg(all(
    target_arch = "aarch64",
    target_os = "linux",
    not(target_feature = "aes")
))]
compile_error!(
    "kogany-yugen needs -C target-feature=+aes on aarch64 Linux (.cargo/config.toml); \
     an environment RUSTFLAGS replaces it, so add the flags there"
);

pub mod bundle;
pub mod cache;
pub mod caps;
pub mod envelope;
pub mod kind;
pub mod leaf;
pub mod params;
pub mod reject;
pub mod relay;
pub mod state;
pub mod tree;
pub mod verify;
pub mod weight;

// The linked proof and reference crates, named once so the skeleton proves they resolve and
// build at the pinned revisions (Y0 acceptance); Y3 – Y8 use them through these paths.
pub use binius_core;
pub use verifier_e2;
pub use yugen_proof_a;
pub use yugen_proof_b2;
pub use yugen_ref;
