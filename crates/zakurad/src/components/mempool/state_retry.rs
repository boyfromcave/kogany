//! kogany (W9-a finding F-6): tip-state-dependent mempool failures are retried, never left
//! cached as "did not pass consensus".
//!
//! ycashd keeps a transaction whose inputs are missing in its orphan pool and tries it again when a
//! parent arrives (`mapOrphanTransactions`, `AcceptToMemoryPool`'s `fMissingInputs`); every other
//! state rejection (the vault and YED checks, sequence locks: DoS 0) holds only for the tip it ran
//! at (`recentRejects` is reset when the tip moves). Zakura caches every verification failure as an
//! [`ExactTipRejectionError::FailedVerification`](super::ExactTipRejectionError) until the next
//! block, with two gaps a lagging node falls into:
//!
//! - a failure computed at an old tip (the verification waited, up to
//!   `MEMPOOL_OUTPUT_LOOKUP_TIMEOUT`, for a parent that then arrived in a block) is cached for the
//!   new tip, so the transaction is refused until the block after;
//! - a transaction relayed before this node has the parent it spends is dropped: the relaying peer
//!   never announces it again.
//!
//! So, for the errors [`is_tip_state_dependent`] names:
//!
//! - a verdict from an old tip is not cached: the transaction is verified again at the current tip
//!   (as upstream already does for a success from an old tip);
//! - a missing-input failure keeps the transaction here, as ycashd's orphan pool does, and it is
//!   verified again when a transaction it spends from enters the mempool, and when the tip grows or
//!   resets, at most [`MAX_RETRIES`] times; at most [`MAX_ORPHANS`] are kept (ycashd's
//!   `DEFAULT_MAX_ORPHAN_TRANSACTIONS`).
//!
//! A failure that does not depend on the tip is cached as upstream does.

use std::collections::{HashMap, HashSet, VecDeque};

use zakura_chain::{
    block::Height,
    transaction::{self, UnminedTx, UnminedTxId},
    transparent,
};
use zakura_consensus::error::TransactionError;
use zakura_node_services::mempool::QueueSource;
use zakura_state::ValidateContextError as ContextError;

/// ycashd's `DEFAULT_MAX_ORPHAN_TRANSACTIONS`.
pub const MAX_ORPHANS: usize = 100;

/// How many times one transaction is verified again before it is dropped.
pub const MAX_RETRIES: u8 = 10;

/// kogany (Yugen M5, Y9): ycashd asks a peer again for a deferred Yugen transaction two
/// minutes after the last request (`CNode::AskFor`, "Each retry is 2 minutes after the last",
/// ycash6 `src/net.cpp:2317-2318`; `src/main.cpp:9028-9033` for the deferral).
pub const YUGEN_DEFERRAL_RETRY: std::time::Duration = std::time::Duration::from_secs(120);

/// Returns true if `error` depends on this node's tip (or mempool) state rather than on the
/// transaction: the verdict can change when a block or a parent transaction arrives.
pub fn is_tip_state_dependent(error: &TransactionError) -> bool {
    use TransactionError::*;
    match error {
        VaultRejected { byte_level, .. } => !byte_level,
        VaultTemplateSetState { .. } => true,
        // A failed evaluation (`yellowback-check-error`) is refused once, as ycashd's.
        YellowbackRejected { .. } => !error.is_yellowback_check_error(),
        // kogany (Yugen M5, Y9): a deferral (no token, the peer's back-off) and a node-local
        // fault of the pool state say nothing about the transaction.
        YugenRejected { reason, .. } => is_yugen_retry(reason),
        ValidateContextError(error) => matches!(
            **error,
            ContextError::UnsatisfiedSequenceLock { .. }
                | ContextError::MissingTransparentOutput { .. }
        ),
        _ => is_missing_input(error) || is_tip_moved(error),
    }
}

/// Returns true if `error` is the verifier's "the chain tip moved, retry": the vault set state or
/// the YED state it read was not at the parent of the height it verified for, because a block was
/// committed between the two reads (`zakura-consensus` `transaction.rs`, the vault snapshot;
/// `transaction/vault_mempool.rs`, the YED check). It says nothing about the transaction, so it is
/// never cached: the transaction is kept and verified again (ycashd checks against one locked tip
/// and has no such answer).
pub fn is_tip_moved(error: &TransactionError) -> bool {
    error.is_tip_moved()
}

/// kogany (Yugen M5, Y9): returns true if `error` is a Yugen deferral (no verification token,
/// the peer's back-off), which ycashd asks for again on its two-minute schedule rather than
/// at the next block.
pub fn is_yugen_deferral(error: &TransactionError) -> bool {
    matches!(error, TransactionError::YugenRejected { reason, .. } if *reason == "yugen-verify-deferred")
}

/// Returns true if `error` is a missing input: a parent this node does not have yet (ycashd's
/// orphan, `fMissingInputs`).
pub fn is_missing_input(error: &TransactionError) -> bool {
    match error {
        TransactionError::TransparentInputNotFound => true,
        TransactionError::ValidateContextError(error) => {
            matches!(**error, ContextError::MissingTransparentOutput { .. })
        }
        _ => false,
    }
}

/// Returns true if a failure with `error`, verified with the best tip at `verified_tip`, is a
/// verdict from an old tip that must be verified again at `best_tip`.
pub fn is_stale(
    error: &TransactionError,
    verified_tip: Option<Height>,
    best_tip: Option<Height>,
) -> bool {
    verified_tip != best_tip && is_tip_state_dependent(error)
}

/// Returns true if a failure with `error` keeps the transaction for another verification when
/// a parent arrives or the tip changes: a missing input (ycashd's orphan), or a tip that moved
/// during the verification (the best tip this node reports can still be the one it verified at).
pub fn is_kept(error: &TransactionError) -> bool {
    is_missing_input(error)
        || is_tip_moved(error)
        || matches!(error, TransactionError::YugenRejected { reason, .. } if is_yugen_retry(reason))
}

#[cfg(test)]
mod deferral_tests {
    use super::*;

    #[test]
    fn a_yugen_deferral_is_due_two_minutes_later_and_not_before() {
        let deferred = TransactionError::YugenRejected {
            reason: "yugen-verify-deferred",
            score: 0,
            corruption_possible: true,
        };
        assert!(is_yugen_deferral(&deferred) && is_kept(&deferred));
        let unavailable = TransactionError::YugenRejected {
            reason: "yugen-state-unavailable",
            score: 0,
            corruption_possible: true,
        };
        assert!(!is_yugen_deferral(&unavailable));

        let tx: UnminedTx = zakura_chain::transaction::Transaction::V4 {
            inputs: Vec::new(),
            outputs: Vec::new(),
            lock_time: zakura_chain::transaction::LockTime::unlocked(),
            expiry_height: Height(0),
            joinsplit_data: None,
            sapling_shielded_data: None,
            yugen: None,
        }
        .into();
        let mut retries = StateRetries::default();
        let t0 = std::time::Instant::now();
        retries.keep_deferred((tx.clone(), None), t0);
        // A second deferral of the same transaction moves it, as ycashd's AskFor does.
        retries.keep_deferred((tx.clone(), None), t0 + std::time::Duration::from_secs(10));
        assert!(retries
            .take_due_deferred(t0 + YUGEN_DEFERRAL_RETRY)
            .is_empty());
        let due = retries
            .take_due_deferred(t0 + YUGEN_DEFERRAL_RETRY + std::time::Duration::from_secs(10));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].0.id(), tx.id());
        assert!(retries
            .take_due_deferred(t0 + 10 * YUGEN_DEFERRAL_RETRY)
            .is_empty());
    }
}

/// kogany (Yugen M5, Y9): the Yugen mempool answers that are asked again later (ycashd's
/// `AskFor` after `yugen-verify-deferred`; a pool state that could not answer).
fn is_yugen_retry(reason: &str) -> bool {
    reason == "yugen-verify-deferred" || reason == "yugen-state-unavailable"
}

/// kogany (Yugen M5, Y9): ycashd keeps no Yugen orphan (`src/main.cpp:9084-9090`): a Yugen
/// transaction missing an input is dropped, never kept for its parent, so its proofs are never
/// verified outside a peer's budget.
pub fn keeps_orphan(tx: &UnminedTx, error: &TransactionError) -> bool {
    !(tx.transaction().is_yugen() && is_missing_input(error))
}

/// A transaction to verify again, and the peer that relayed it.
pub type Retry = (UnminedTx, Option<QueueSource>);

/// The transactions kept for another verification.
#[derive(Debug, Default)]
pub struct StateRetries {
    /// The bytes of each recent tip-state-dependent failure, delivered by the downloader before its
    /// result. Taken by [`Self::take_failed`] when the failure is handled.
    failed: HashMap<UnminedTxId, Retry>,

    /// The kept missing-input transactions (ycashd's orphans), oldest first.
    orphans: VecDeque<UnminedTxId>,

    /// The orphans' transactions and the parents they spend from.
    orphan_entries: HashMap<UnminedTxId, (Retry, HashSet<transaction::Hash>)>,

    /// How many times each transaction was verified again.
    attempts: HashMap<UnminedTxId, u8>,

    /// kogany (Yugen M5, Y9): deferred Yugen transactions and when each is due again, oldest first.
    deferred: VecDeque<(std::time::Instant, Retry)>,
}

impl StateRetries {
    /// Records the bytes of a tip-state-dependent failure (from the downloader).
    pub fn record_failed(&mut self, failures: impl IntoIterator<Item = Retry>) {
        for (tx, source) in failures {
            self.failed.insert(tx.id(), (tx, source));
        }
        // Bounded like the orphans: a failure whose result never arrives (cancelled) is dropped.
        if self.failed.len() > MAX_ORPHANS {
            self.failed.clear();
        }
    }

    /// Takes the bytes of the failure of `txid`, if recorded.
    pub fn take_failed(&mut self, txid: &UnminedTxId) -> Option<Retry> {
        self.failed.remove(txid)
    }

    /// Counts one more verification of `txid`. Returns false if it was verified again too often.
    pub fn count_attempt(&mut self, txid: UnminedTxId) -> bool {
        if self.attempts.len() > MAX_ORPHANS * usize::from(MAX_RETRIES) {
            self.attempts.clear();
        }
        let attempts = self.attempts.entry(txid).or_insert(0);
        *attempts = attempts.saturating_add(1);
        *attempts <= MAX_RETRIES
    }

    /// Keeps `retry` as an orphan, dropping the oldest orphan beyond [`MAX_ORPHANS`].
    pub fn keep_orphan(&mut self, retry: Retry) {
        let txid = retry.0.id();
        let parents = retry
            .0
            .transaction()
            .inputs()
            .iter()
            .filter_map(transparent::Input::outpoint)
            .map(|outpoint| outpoint.hash)
            .collect();
        if self.orphan_entries.insert(txid, (retry, parents)).is_none() {
            self.orphans.push_back(txid);
        }
        while self.orphans.len() > MAX_ORPHANS {
            if let Some(oldest) = self.orphans.pop_front() {
                self.orphan_entries.remove(&oldest);
                self.attempts.remove(&oldest);
            }
        }
    }

    /// Takes every orphan (the tip grew or reset).
    pub fn take_orphans(&mut self) -> Vec<Retry> {
        self.orphans
            .drain(..)
            .filter_map(|txid| self.orphan_entries.remove(&txid))
            .map(|(retry, _parents)| retry)
            .collect()
    }

    /// Takes the orphans that spend from one of `parents` (they entered the mempool).
    pub fn take_children_of(&mut self, parents: &HashSet<transaction::Hash>) -> Vec<Retry> {
        if parents.is_empty() || self.orphans.is_empty() {
            return Vec::new();
        }
        let children: Vec<UnminedTxId> = self
            .orphans
            .iter()
            .filter(|txid| {
                self.orphan_entries
                    .get(txid)
                    .is_some_and(|(_retry, spends)| !spends.is_disjoint(parents))
            })
            .copied()
            .collect();
        self.orphans.retain(|txid| !children.contains(txid));
        children
            .iter()
            .filter_map(|txid| self.orphan_entries.remove(txid))
            .map(|(retry, _parents)| retry)
            .collect()
    }

    /// kogany (Yugen M5, Y9): keeps a deferred Yugen transaction until [`YUGEN_DEFERRAL_RETRY`]
    /// after `now`, at most [`MAX_ORPHANS`] (the oldest dropped).
    pub fn keep_deferred(&mut self, retry: Retry, now: std::time::Instant) {
        let txid = retry.0.id();
        self.deferred.retain(|(_, (tx, _))| tx.id() != txid);
        self.deferred.push_back((now + YUGEN_DEFERRAL_RETRY, retry));
        while self.deferred.len() > MAX_ORPHANS {
            self.deferred.pop_front();
        }
    }

    /// kogany (Yugen M5, Y9): takes the deferred Yugen transactions due at `now`.
    pub fn take_due_deferred(&mut self, now: std::time::Instant) -> Vec<Retry> {
        let mut due = Vec::new();
        while self.deferred.front().is_some_and(|(at, _)| *at <= now) {
            if let Some((_, retry)) = self.deferred.pop_front() {
                due.push(retry);
            }
        }
        due
    }

    /// Forgets `txid`: it entered the mempool.
    pub fn accepted(&mut self, txid: &UnminedTxId) {
        self.attempts.remove(txid);
        self.failed.remove(txid);
    }

    /// The number of kept orphans.
    #[cfg(test)]
    pub fn orphan_count(&self) -> usize {
        self.orphans.len()
    }
}

#[cfg(test)]
mod tests {
    use zakura_chain::block::Height;
    use zakura_consensus::error::TransactionError;

    use super::*;

    #[test]
    fn the_tip_state_errors_are_named() {
        // `ValidateContextError::MissingTransparentOutput` is non-exhaustive outside its crate; it
        // is matched like `TransparentInputNotFound`.
        let error = TransactionError::TransparentInputNotFound;
        assert!(is_tip_state_dependent(&error), "{error}");
        assert!(is_missing_input(&error), "{error}");
        for error in [
            TransactionError::VaultRejected {
                reason: "set-unknown".into(),
                height: Height(10),
                byte_level: false,
            },
            TransactionError::YellowbackRejected {
                reason: "mint".into(),
            },
            TransactionError::VaultTemplateSetState {
                input_index: 0,
                script_error: "SetSig".into(),
            },
        ] {
            assert!(is_tip_state_dependent(&error), "{error}");
            assert!(!is_missing_input(&error), "{error}");
        }
        // A malformed act, a bad balance, a failing script: the transaction's own fault.
        // A YED evaluation failure (`yellowback-check-error`): refused once, never retried.
        for error in [
            TransactionError::YellowbackRejected {
                reason: "yellowback-check-error".into(),
            },
            TransactionError::VaultRejected {
                reason: "bad-act".into(),
                height: Height(10),
                byte_level: true,
            },
            TransactionError::BadBalance,
            TransactionError::Script(zakura_script::Error::ScriptInvalid),
        ] {
            assert!(!is_tip_state_dependent(&error), "{error}");
        }

        // The verifier's "the chain tip moved, retry" (vault set state or YED state read at another
        // tip): kept and verified again, never cached; any other `Other` is cached. Built with
        // `TransactionError::tip_moved`, the constructor both producers call (the vault snapshot in
        // `transaction.rs`, the YED check in `transaction/vault_mempool.rs`), so a change of its
        // wording cannot unlink the retry. The texts stay what the RPC reported before.
        for (state, message) in [
            (
                "the vault set state",
                "the vault set state is not at the parent of height Height(201): the chain tip moved, retry",
            ),
            (
                "the YED state",
                "the YED state is not at the parent of height Height(201): the chain tip moved, retry",
            ),
        ] {
            let error = TransactionError::tip_moved(state, Height(201));
            assert_eq!(error, TransactionError::Other(message.into()));
            assert!(is_tip_moved(&error), "{message}");
            assert!(is_tip_state_dependent(&error), "{message}");
            assert!(is_kept(&error), "{message}");
            assert!(!is_missing_input(&error), "{message}");
        }
        let other = TransactionError::Other("transaction has Orchard actions".into());
        assert!(!is_tip_state_dependent(&other) && !is_kept(&other));

        // Stale: verified at another tip than the best one.
        let missing = TransactionError::TransparentInputNotFound;
        assert!(is_stale(&missing, Some(Height(5)), Some(Height(6))));
        assert!(!is_stale(&missing, Some(Height(6)), Some(Height(6))));
        assert!(!is_stale(
            &TransactionError::BadBalance,
            Some(Height(5)),
            Some(Height(6))
        ));

        // A YED evaluation failure is not verified again at a new tip and is not kept, while
        // the module's verdicts still are.
        let check_error = TransactionError::YellowbackRejected {
            reason: "yellowback-check-error".into(),
        };
        assert!(check_error.is_yellowback_check_error());
        assert!(!is_stale(&check_error, Some(Height(5)), Some(Height(6))));
        assert!(!is_kept(&check_error));
        let verdict = TransactionError::YellowbackRejected {
            reason: "bad-mint-amount".into(),
        };
        assert!(!verdict.is_yellowback_check_error());
        assert!(is_stale(&verdict, Some(Height(5)), Some(Height(6))));
    }

    /// The vectors' non-coinbase transactions.
    fn transactions() -> impl Iterator<Item = UnminedTx> {
        zakura_chain::parameters::Network::Mainnet
            .unmined_transactions_in_blocks(..)
            .map(|tx| tx.transaction)
            .filter(|tx| !tx.transaction().is_coinbase())
    }

    /// `transaction` with its first input spending output 0 of `parent`.
    fn spending(transaction: &UnminedTx, parent: &UnminedTx) -> UnminedTx {
        let mut transaction = (**transaction.transaction()).clone();
        if let Some(transparent::Input::PrevOut { outpoint, .. }) = transaction
            .inputs_mut()
            .iter_mut()
            .find(|input| input.outpoint().is_some())
        {
            *outpoint = transparent::OutPoint::from_usize(parent.id().mined_id(), 0);
        }
        transaction.into()
    }

    /// ycashd's orphan processing: an orphan is verified again when a transaction it spends from
    /// enters the mempool, and only then; every orphan when the tip changes.
    #[test]
    fn orphans_follow_their_parents() {
        let mut txs = transactions();
        let (parent, a, b) = (
            txs.next().unwrap(),
            txs.next().unwrap(),
            txs.next().unwrap(),
        );
        let child = spending(&a, &parent);
        let mut retries = StateRetries::default();
        retries.keep_orphan((child.clone(), None));
        retries.keep_orphan((b.clone(), None));
        assert_eq!(retries.orphan_count(), 2);

        let unrelated: HashSet<_> = [b.id().mined_id()].into();
        assert!(retries.take_children_of(&unrelated).is_empty());
        let parents: HashSet<_> = [parent.id().mined_id()].into();
        let children = retries.take_children_of(&parents);
        assert_eq!(
            children.iter().map(|(tx, _)| tx.id()).collect::<Vec<_>>(),
            [child.id()]
        );
        assert_eq!(retries.orphan_count(), 1);

        assert_eq!(
            retries
                .take_orphans()
                .iter()
                .map(|(tx, _)| tx.id())
                .collect::<Vec<_>>(),
            [b.id()]
        );
        assert_eq!(retries.orphan_count(), 0);
    }

    #[test]
    fn attempts_and_orphans_are_bounded() {
        let mut retries = StateRetries::default();
        let txid = UnminedTxId::Legacy(transaction::Hash([7; 32]));
        for _ in 0..MAX_RETRIES {
            assert!(retries.count_attempt(txid));
        }
        assert!(!retries.count_attempt(txid));
        retries.accepted(&txid);
        assert!(retries.count_attempt(txid));

        // At most MAX_ORPHANS, the oldest dropped first.
        let tx = transactions().next().unwrap();
        for index in 0..=MAX_ORPHANS {
            let parent = transactions().next().unwrap();
            let mut orphan = (**tx.transaction()).clone();
            if let Some(transparent::Input::PrevOut { outpoint, .. }) =
                orphan.inputs_mut().first_mut()
            {
                *outpoint = transparent::OutPoint::from_usize(parent.id().mined_id(), index);
            }
            retries.keep_orphan((orphan.into(), None));
        }
        assert_eq!(retries.orphan_count(), MAX_ORPHANS);
    }
}
