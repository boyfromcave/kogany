// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Ycash (kogany): shared post-quantum signatures, the consensus rule (ycash6
//! `src/script/pqshared.{h,cpp}`). One signature, the leader's, for all inputs of a transaction
//! that spend the same post-quantum script; the other inputs of the group, the members, have an
//! empty scriptSig.
//!
//! The rule acts only where [`PqFeature::Shared`] is built.

use std::collections::HashMap;

use kogany_vault::script::op::{OP_1, OP_CHECKPQSIG};
use zakura_chain::{parameters::PqFeature, transaction::Transaction, transparent};
use zcash_script::{
    interpreter::Flags,
    script::{self, Evaluable as _},
};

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

/// Whether the rule acts: [`PqFeature::is_built`] for shared signatures.
fn is_built() -> bool {
    #[cfg(test)]
    let built = tests::PQ_FEATURE_BUILT.get()(PqFeature::Shared);
    #[cfg(not(test))]
    let built = PqFeature::Shared.is_built();
    built
}

/// The role of each input, `None` if `transaction` has no group (ycash6 `ComputePQShared`).
/// `spent` has the coin of each input, in input order. Does not hash. `None` while shared
/// signatures are not built.
pub fn pq_share_roles(
    transaction: &Transaction,
    spent: &[transparent::Output],
) -> Option<Vec<PqShareRole>> {
    #[cfg(test)]
    if let Some(forced) = tests::FORCED_ROLES.with(|forced| forced.borrow().clone()) {
        return Some(forced);
    }
    if !is_built() {
        return None;
    }
    let inputs = transaction.inputs();
    // `Transaction::V4` is a v4 transaction of the Sapling or the Yugen version group.
    if !matches!(transaction, Transaction::V4 { .. })
        || inputs.iter().any(is_coinbase)
        || !inputs.iter().any(has_empty_script_sig)
        || spent.len() != inputs.len()
    {
        return None;
    }

    /// The inputs of one script: the lowest, how many, and how many have an empty scriptSig.
    struct Inputs {
        first: usize,
        count: usize,
        empty: usize,
    }
    let mut by_script: HashMap<&[u8], Inputs> = HashMap::new();
    for (index, coin) in spent.iter().enumerate() {
        let script = coin.lock_script.as_raw_bytes();
        if !is_pq_coin(script) {
            continue;
        }
        let of_script = by_script.entry(script).or_insert(Inputs {
            first: index,
            count: 0,
            empty: 0,
        });
        of_script.count += 1;
        if has_empty_script_sig(&inputs[index]) {
            of_script.empty += 1;
        }
    }

    let mut roles = vec![PqShareRole::None; inputs.len()];
    let mut any = false;
    for (index, coin) in spent.iter().enumerate() {
        let Some(of_script) = by_script.get(coin.lock_script.as_raw_bytes()) else {
            continue;
        };
        // A group: the lowest input signs, every other input of the script is empty.
        if of_script.empty == 0
            || of_script.empty + 1 != of_script.count
            || has_empty_script_sig(&inputs[of_script.first])
        {
            continue;
        }
        roles[index] = if index == of_script.first {
            PqShareRole::Leader
        } else {
            PqShareRole::Member
        };
        any = true;
    }
    any.then_some(roles)
}

fn is_coinbase(input: &transparent::Input) -> bool {
    matches!(input, transparent::Input::Coinbase { .. })
}

/// A scriptSig of length 0. `OP_0` is not empty.
fn has_empty_script_sig(input: &transparent::Input) -> bool {
    match input {
        transparent::Input::PrevOut { unlock_script, .. } => {
            unlock_script.as_raw_bytes().is_empty()
        }
        transparent::Input::Coinbase { .. } => false,
    }
}

/// TX_PQPKH, `0x20 <keyHash:32> OP_n OP_CHECKPQSIG`: the only script that can be in a group,
/// whether its scheme is active or not.
fn is_pq_coin(script: &[u8]) -> bool {
    script.len() == 35
        && script[0] == 0x20
        && script[33]
            .checked_sub(OP_1 - 1)
            .is_some_and(kogany_pq::is_plain_scheme)
        && script[34] == OP_CHECKPQSIG
}

/// The first step of verifying an input, before any script runs (ycash6 `PQSharedPrecheck`).
/// [`PqPrecheck::Continue`] while shared signatures are not built.
pub(crate) fn precheck(
    script_sig: &[u8],
    script_pub_key: &[u8],
    flags: Flags,
    role: PqShareRole,
) -> PqPrecheck {
    #[cfg(test)]
    if let Some(forced) = tests::FORCED_PRECHECK.with(|forced| forced.borrow().clone()) {
        return forced;
    }
    if !is_built() || !flags.contains(Flags::Pq) {
        return PqPrecheck::Continue;
    }
    // While a wallet signs, the scriptSig is newer than the transaction the role was computed
    // from: a member that has one is checked as an ordinary input.
    if script_sig.is_empty() {
        if !is_pq_coin(script_pub_key) {
            return PqPrecheck::Continue;
        }
        return if role == PqShareRole::Member {
            PqPrecheck::Accept
        } else {
            PqPrecheck::Refuse(Error::PqShared)
        };
    }
    if role == PqShareRole::Leader && !script::Code(script_sig.to_vec()).is_push_only() {
        return PqPrecheck::Refuse(Error::Interpreter {
            component: script::ComponentType::Sig,
            error: script::Error::SigPushOnly,
        });
    }
    PqPrecheck::Continue
}

#[cfg(all(test, feature = "ycash"))]
#[path = "pq_shared_tests.rs"]
mod rule_tests;

#[cfg(all(test, feature = "ycash"))]
#[path = "pq_combined_tests.rs"]
mod combined_tests;

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::{Cell, RefCell};

    use zakura_chain::parameters::PqFeature;

    use super::{PqPrecheck, PqShareRole};

    thread_local! {
        /// A test's answer for [`super::precheck`] on this thread, to show the hook is reached.
        pub(crate) static FORCED_PRECHECK: RefCell<Option<PqPrecheck>> = const { RefCell::new(None) };
        /// A test's answer for [`super::pq_share_roles`] on this thread, to show who keeps it.
        pub(crate) static FORCED_ROLES: RefCell<Option<Vec<PqShareRole>>> = const { RefCell::new(None) };

        /// What [`super::is_built`] asks in this thread: a test replaces it.
        pub(crate) static PQ_FEATURE_BUILT: Cell<fn(PqFeature) -> bool> =
            const { Cell::new(PqFeature::is_built) };
    }
}
