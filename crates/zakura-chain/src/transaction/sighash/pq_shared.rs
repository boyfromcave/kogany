// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Ycash (kogany): the message of a shared post-quantum signature (ycash6
//! `src/script/pqshared.cpp`, `PQSharedDigest`).
//!
//! Not implemented yet: no transaction has a group, so [`PqSharedSighash::new`] is `None`.

use super::SigHash;
use crate::{parameters::ConsensusBranchId, transaction::Transaction, transparent};

/// What the shared message of one transaction needs, under one branch id.
#[derive(Debug)]
pub(super) struct PqSharedSighash {}

impl PqSharedSighash {
    /// `None` if `transaction` has no group. `all_previous_outputs` has the coin of each input,
    /// in input order. Must not hash: it runs where the script cache is built.
    pub(super) fn new(
        _transaction: &Transaction,
        _branch_id: ConsensusBranchId,
        _all_previous_outputs: &[transparent::Output],
    ) -> Option<Self> {
        None
    }

    /// The message the leader of the group of `group_script` signs, `None` for no such group.
    pub(super) fn digest(&self, _group_script: &[u8]) -> Option<SigHash> {
        None
    }
}
