// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Ycash (kogany): shared post-quantum signatures, the consensus rule (ycash6
//! `src/script/pqshared.{h,cpp}`). One signature, the leader's, for all inputs of a transaction
//! that spend the same post-quantum script; the other inputs of the group, the members, have an
//! empty scriptSig.
//!
//! Not implemented yet: no transaction has a group ([`pq_share_roles`] is `None`) and
//! [`precheck`] lets every input run as before.

use zakura_chain::{transaction::Transaction, transparent};
use zcash_script::interpreter::Flags;

use crate::Error;

/// The byte after a leader's signature, where an ordinary signature has its hash type (ycash6
/// `SIGHASH_PQ_SHARED`).
pub const SIGHASH_PQ_SHARED: u8 = 0x11;

/// The part an input has in a shared signature (ycash6 `PQShareRole`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PqShareRole {
    /// Not in a group.
    None,
    /// Carries the group's one signature.
    Leader,
    /// Empty scriptSig: authorized by its leader.
    Member,
}

/// The answer of [`precheck`] (ycash6 `PQPrecheck`).
// Only the ycash tests give the last two answers until the rule is implemented.
#[cfg_attr(not(all(test, feature = "ycash")), allow(dead_code))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PqPrecheck {
    /// Run the scripts.
    Continue,
    /// The input is valid without running a script. Sound only if every input of the transaction
    /// is checked: a member says nothing about its leader.
    Accept,
    /// The input is invalid, with this error.
    Refuse(Error),
}

/// The role of each input, `None` if `transaction` has no group (ycash6 `ComputePQShared`).
/// `spent` has the coin of each input, in input order. Does not hash.
pub fn pq_share_roles(
    _transaction: &Transaction,
    _spent: &[transparent::Output],
) -> Option<Vec<PqShareRole>> {
    #[cfg(test)]
    if let Some(forced) = tests::FORCED_ROLES.with(|forced| forced.borrow().clone()) {
        return Some(forced);
    }
    None
}

/// The first step of verifying an input, before any script runs (ycash6 `PQSharedPrecheck`).
pub(crate) fn precheck(
    _script_sig: &[u8],
    _script_pub_key: &[u8],
    _flags: Flags,
    _role: PqShareRole,
) -> PqPrecheck {
    #[cfg(test)]
    if let Some(forced) = tests::FORCED_PRECHECK.with(|forced| forced.borrow().clone()) {
        return forced;
    }
    PqPrecheck::Continue
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;

    use super::{PqPrecheck, PqShareRole};

    thread_local! {
        /// A test's answer for [`super::precheck`] on this thread, to show the hook is reached.
        pub(crate) static FORCED_PRECHECK: RefCell<Option<PqPrecheck>> = const { RefCell::new(None) };
        /// A test's answer for [`super::pq_share_roles`] on this thread, to show who keeps it.
        pub(crate) static FORCED_ROLES: RefCell<Option<Vec<PqShareRole>>> = const { RefCell::new(None) };
    }
}
