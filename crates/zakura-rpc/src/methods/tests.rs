//! Test code for RPC methods

#![allow(clippy::unwrap_in_result)]

mod mining;
mod prop;
mod snapshot;
pub mod utils;
mod vectors;
// kogany: block templates across the Vault activation (W2-b).
mod vault;
// kogany (Yugen M5, Y11): the `yugen` entry of `valuePools`.
mod value_pools_yugen;
// kogany: decisions an upstream sync must not change (qa/UPSTREAM_DECISIONS.md).
#[cfg(feature = "ycash")]
mod sync_guard;
