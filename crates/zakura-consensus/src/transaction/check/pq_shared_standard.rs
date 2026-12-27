// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Ycash (kogany): relay policy of shared post-quantum signatures (ycash6
//! `src/policy/pqsharedpolicy.{h,cpp}`).

use zakura_chain::{parameters::PqFeature, transaction::Transaction, transparent};

/// `tx` has a shared signature group (ycash6 `HasPQSharedGroup`). No height is asked. `false`
/// while the feature is not built.
///
/// It asks the consensus rule's own roles, so no spend can hide a group. `spent` has the coin
/// of each input, in input order.
pub fn has_pq_shared_group(tx: &Transaction, spent: &[transparent::Output]) -> bool {
    has_pq_shared_group_if(tx, spent, PqFeature::is_built)
}

/// [`has_pq_shared_group`] with `built` in place of [`PqFeature::is_built`], for tests.
pub(super) fn has_pq_shared_group_if(
    tx: &Transaction,
    spent: &[transparent::Output],
    built: fn(PqFeature) -> bool,
) -> bool {
    let group = zakura_script::pq_share_roles(tx, spent).is_some();
    #[cfg(test)]
    let group = group || FORCED_GROUP.with(std::cell::Cell::get);
    built(PqFeature::Shared) && group
}

#[cfg(test)]
mod tests;

#[cfg(test)]
thread_local! {
    /// A test's "this transaction has a group" on this thread, while the consensus rule finds none.
    pub(super) static FORCED_GROUP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
