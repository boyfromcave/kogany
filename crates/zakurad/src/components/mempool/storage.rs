//! Mempool transaction storage.
//!
//! The main struct [`Storage`] holds verified and rejected transactions.
//! [`Storage`] is effectively the data structure of the mempool. Convenient methods to
//! manage it are included.
//!
//! [`Storage`] does not expose a service so it can only be used by other code directly.
//! Only code inside the [`crate::components::mempool`] module has access to it.

use std::{
    collections::{HashMap, HashSet},
    mem::size_of,
    time::Duration,
};

use thiserror::Error;

use zakura_chain::{
    block::Height,
    transaction::{self, zip317, Hash, Transaction, UnminedTx, UnminedTxId, VerifiedUnminedTx},
    transparent,
};
use zakura_node_services::mempool::TransactionDependencies;
use zcash_script::solver;

#[cfg(feature = "ycash")]
use self::verified_set::{
    YCASHD_ANCESTOR_SIZE_LIMIT, YCASHD_DESCENDANT_LIMIT, YCASHD_DESCENDANT_SIZE_LIMIT,
};
use self::{
    eviction_list::EvictionList,
    verified_set::{VerifiedSet, MAX_MEMPOOL_ANCESTORS, MAX_MEMPOOL_PACKAGE_TRANSACTIONS},
};
use super::{
    config, downloads::TransactionDownloadVerifyError, pending_outputs::PendingOutputs,
    MempoolError,
};

#[cfg(any(test, feature = "proptest-impl"))]
use proptest_derive::Arbitrary;

#[cfg(test)]
pub mod tests;

mod eviction_cost;
mod eviction_list;
#[cfg(any(test, feature = "mempool-bench"))]
mod fixtures;
mod policy;
mod verified_set;
#[cfg(feature = "ycash")]
mod ycash_policy;
#[cfg(feature = "yugen")]
pub mod yugen_pool;

#[cfg(feature = "mempool-bench")]
pub(super) use verified_set::benchmarks::mempool_eviction_benchmarks;

/// The size limit for mempool transaction rejection lists per [ZIP-401].
///
/// > The size of RecentlyEvicted SHOULD never exceed `eviction_memory_entries`
/// > entries, which is the constant 40000.
///
/// We use the specified value for all lists for consistency.
///
/// [ZIP-401]: https://zips.z.cash/zip-0401#specification
pub(crate) const MAX_EVICTION_MEMORY_ENTRIES: usize = 40_000;

/// Transactions rejected based on transaction authorizing data (scripts, proofs, signatures),
/// lock times, or the fee per unit of cost. These rejections are only valid for the current tip.
///
/// Each committed block clears these rejections, because new blocks can supply missing inputs,
/// and free mempool space.
#[derive(Error, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "proptest-impl"), derive(Arbitrary))]
#[allow(dead_code)]
pub enum ExactTipRejectionError {
    /// Skip this variant in proptest because `TransactionError` is a large enum
    /// that causes stack overflow during arbitrary value generation.
    #[error("transaction did not pass consensus validation: {0}")]
    #[cfg_attr(any(test, feature = "proptest-impl"), proptest(skip))]
    FailedVerification(#[from] zakura_consensus::error::TransactionError),
    #[error("transaction did not pass standard validation: {0}")]
    FailedStandard(#[from] NonStandardTransactionError),

    /// A transaction that paid more per unit of cost evicted this transaction from the full
    /// mempool.
    ///
    /// The cost depends on the transaction size, which includes the authorizing data, so the
    /// rejection covers only the exact transaction. A smaller transaction with the same effects
    /// pays more per unit of cost.
    #[error("transaction evicted from the full mempool by a transaction that pays a higher fee")]
    Evicted,

    /// The mempool is full, and the transaction does not pay enough to evict other
    /// transactions.
    ///
    /// Like [`ExactTipRejectionError::Evicted`], this rejection covers only the exact
    /// transaction.
    #[error("transaction rejected because the mempool is full and it pays too low a fee")]
    BelowEvictionCost,
}

/// Transactions rejected based only on their effects (spends, outputs, transaction header).
/// These rejections are only valid for the current tip.
///
/// Each committed block clears these rejections, because new blocks can remove other
/// transactions from the mempool, and free mempool space.
#[derive(Error, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "proptest-impl"), derive(Arbitrary))]
#[allow(dead_code)]
pub enum SameEffectsTipRejectionError {
    #[error(
        "transaction rejected because another transaction in the mempool has already spent some of \
        its inputs"
    )]
    SpendConflict,

    /// kogany (Yugen M5, Y9): a Yugen nullifier or a bundle's deposit coin already spent in the
    /// mempool (ycashd `REJECT_DUPLICATE`, no score).
    #[cfg(feature = "yugen")]
    #[error("transaction rejected: {}", .0.reason())]
    YugenConflict(yugen_pool::YugenPoolConflict),

    #[error(
        "transaction rejected because it spends missing outputs from \
        another transaction in the mempool"
    )]
    MissingOutput,

    /// The transaction spends outputs of more than [`MAX_MEMPOOL_ANCESTORS`] mempool
    /// transactions, directly or indirectly.
    #[error(
        "transaction rejected because it depends on more than {MAX_MEMPOOL_ANCESTORS} \
        unconfirmed transactions in the mempool"
    )]
    TooManyAncestors,

    /// Adding the transaction would exceed the limit for a connected group of
    /// unconfirmed parents and children.
    #[error(
        "transaction rejected because its connected unconfirmed dependency group \
        would exceed {MAX_MEMPOOL_PACKAGE_TRANSACTIONS} transactions"
    )]
    TooManyPackageTransactions,

    /// Ycash: an in-mempool ancestor would have more than ycashd's `DEFAULT_DESCENDANT_LIMIT`
    /// transactions with its descendants (ycashd "too many descendants").
    #[cfg(feature = "ycash")]
    #[error(
        "transaction rejected because it would exceed the descendant limit of unconfirmed \
        transactions in the mempool [limit: {YCASHD_DESCENDANT_LIMIT}]"
    )]
    TooManyDescendants,

    /// Ycash: the transaction and its in-mempool ancestors would be larger than ycashd's
    /// `DEFAULT_ANCESTOR_SIZE_LIMIT` (ycashd "exceeds ancestor size limit").
    #[cfg(feature = "ycash")]
    #[error(
        "transaction rejected because it would exceed the ancestor size limit of unconfirmed \
        transactions in the mempool [limit: {YCASHD_ANCESTOR_SIZE_LIMIT}]"
    )]
    AncestorsTooLarge,

    /// Ycash: an in-mempool ancestor with its descendants would be larger than ycashd's
    /// `DEFAULT_DESCENDANT_SIZE_LIMIT` (ycashd "exceeds descendant size limit").
    #[cfg(feature = "ycash")]
    #[error(
        "transaction rejected because it would exceed the descendant size limit of unconfirmed \
        transactions in the mempool [limit: {YCASHD_DESCENDANT_SIZE_LIMIT}]"
    )]
    DescendantsTooLarge,
}

/// Transactions rejected based only on their effects (spends, outputs, transaction header).
/// These rejections are valid while the current chain continues to grow.
///
/// Rollbacks and network upgrades clear these rejections, because they can lower the tip height,
/// or change the consensus rules.
#[derive(Error, Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(any(test, feature = "proptest-impl"), derive(Arbitrary))]
#[allow(dead_code)]
pub enum SameEffectsChainRejectionError {
    #[error("best chain tip has reached transaction expiry height")]
    Expired,

    #[error("transaction inputs were spent, or nullifiers were revealed, in the best chain")]
    DuplicateSpend,

    #[error("transaction was committed to the best chain")]
    Mined,
}

/// Storage error that combines all other specific error types.
#[derive(Error, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "proptest-impl"), derive(Arbitrary))]
#[allow(dead_code)]
pub enum RejectionError {
    #[error(transparent)]
    ExactTip(#[from] ExactTipRejectionError),
    #[error(transparent)]
    SameEffectsTip(#[from] SameEffectsTipRejectionError),
    #[error(transparent)]
    SameEffectsChain(#[from] SameEffectsChainRejectionError),
    #[error(transparent)]
    NonStandardTransaction(#[from] NonStandardTransactionError),
}

/// Non-standard transaction error.
#[derive(Error, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "proptest-impl"), derive(Arbitrary))]
pub enum NonStandardTransactionError {
    /// Sprout is retired from the mempool, including on pre-NU7 networks.
    #[error("Sprout JoinSplits are not accepted in the mempool")]
    SproutJoinSplit,

    #[error(
        "transaction is {actual_bytes} bytes, exceeding the configured mempool maximum of {max_bytes} bytes"
    )]
    TransactionTooLarge { actual_bytes: usize, max_bytes: u64 },
    #[error("transaction is dust")]
    IsDust,
    #[error("transaction scriptSig is too large")]
    ScriptSigTooLarge,
    #[error("transaction scriptSig is not push-only")]
    ScriptSigNotPushOnly,
    #[error("transaction scriptPubKey is non-standard")]
    ScriptPubKeyNonStandard,
    #[error("transaction has a bare multisig output")]
    BareMultiSig,
    #[error("transaction has multiple OP_RETURN outputs")]
    MultiOpReturn,
    #[error("transaction has an OP_RETURN output that exceeds the size limit")]
    DataCarrierTooLarge,
    #[error("transaction has too many signature operations")]
    TooManySigops,
    #[error("transaction has non-standard inputs")]
    NonStandardInputs,
    /// Ycash `tx-expiring-soon` (kogany W1-Y9).
    #[cfg(feature = "ycash")]
    #[error("transaction is expiring soon")]
    ExpiringSoon,
    /// Ycash `-txunpaidactionlimit` (kogany W1-Y9).
    #[cfg(feature = "ycash")]
    #[error("transaction has more unpaid actions than the configured limit")]
    UnpaidActionLimit,
    /// Ycash `non-mandatory-script-verify-flag`: the scripts pass the consensus flags but not
    /// `STANDARD_SCRIPT_VERIFY_FLAGS` (kogany W6-a).
    #[cfg(feature = "ycash")]
    #[error("transaction scripts fail a standard script verification flag (non-mandatory-script-verify-flag): {0}")]
    NonMandatoryScriptVerifyFlag(String),
    /// Ycash: a beta7 post-quantum feature below its first-use height, with ycashd's reason
    /// (`pq-shared-signature-not-yet`, `pq-multisig-not-yet` or `pq-bonsai-not-yet`).
    #[cfg(feature = "ycash")]
    #[error("transaction uses a post-quantum feature that is not in use yet: {0}")]
    PqFeatureNotYet(String),
}

/// Represents a set of transactions that have been removed from the mempool, either because
/// they were mined, or because they were invalidated by another transaction that was mined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovedTransactionIds {
    /// A list of ids for transactions that were removed mined onto the best chain.
    pub mined: HashSet<UnminedTxId>,
    /// A list of ids for transactions that were invalidated by other transactions
    /// that were mined onto the best chain.
    pub invalidated: HashSet<UnminedTxId>,
}

impl RemovedTransactionIds {
    /// Returns the total number of transactions that were removed from the mempool.
    #[cfg(test)]
    pub fn total_len(&self) -> usize {
        self.mined.len() + self.invalidated.len()
    }
}

/// Hold mempool verified and rejected mempool transactions.
pub struct Storage {
    /// The set of verified transactions in the mempool.
    verified: VerifiedSet,

    /// The set of outpoints with pending requests for their associated transparent::Output.
    pub(super) pending_outputs: PendingOutputs,

    /// The set of transactions rejected due to bad authorizations, or for other
    /// reasons, and their rejection reasons. These rejections only apply to the
    /// current tip.
    ///
    /// Only transactions with the exact [`UnminedTxId`] are invalid.
    tip_rejected_exact: HashMap<UnminedTxId, ExactTipRejectionError>,

    /// A set of transactions rejected for their effects, and their rejection
    /// reasons. These rejections only apply to the current tip.
    ///
    /// Any transaction with the same [`transaction::Hash`] is invalid.
    tip_rejected_same_effects: HashMap<transaction::Hash, SameEffectsTipRejectionError>,

    /// Sets of transactions rejected for their effects, keyed by rejection reason.
    /// These rejections apply until a rollback or network upgrade.
    ///
    /// Any transaction with the same [`transaction::Hash`] is invalid.
    ///
    /// Each [`EvictionList`] bounds its list by size and age.
    chain_rejected_same_effects: HashMap<SameEffectsChainRejectionError, EvictionList>,

    /// The mempool transaction eviction age limit.
    /// Same as [`config::Config::eviction_memory_time`].
    eviction_memory_time: Duration,

    /// Maximum entries retained in each rejection list.
    rejection_list_capacity: usize,

    /// Max total cost of the verified mempool set. A full mempool evicts its cheapest
    /// transactions to make room for a transaction that pays more.
    tx_cost_limit: u64,

    /// Maximum allowed size of OP_RETURN scripts, in bytes.
    max_datacarrier_bytes: u32,

    /// The Ycash policy that depends on the configuration and the network (kogany W1-Y9).
    #[cfg(feature = "ycash")]
    ycash: ycash_policy::Policy,

    /// kogany (Yugen, mempool policy): the leaf byte cap (`yugen.leaf_pool_bytes`, ycashd
    /// `-yugenleafpoolbytes`; 0: no cap).
    #[cfg(feature = "yugen")]
    yugen_leaf_pool_bytes: u64,
}

impl Drop for Storage {
    fn drop(&mut self) {
        self.clear();
    }
}

impl Storage {
    #[allow(clippy::field_reassign_with_default)]
    pub(crate) fn new(config: &config::Config) -> Self {
        Self::new_with_rejection_list_capacity(config, MAX_EVICTION_MEMORY_ENTRIES)
    }

    /// Constructs storage with a configurable rejection-list capacity.
    ///
    /// Production always uses [`MAX_EVICTION_MEMORY_ENTRIES`]. Unit tests use
    /// smaller capacities to exercise boundary behavior without tens of
    /// thousands of insertions per property-test case.
    fn new_with_rejection_list_capacity(
        config: &config::Config,
        rejection_list_capacity: usize,
    ) -> Self {
        assert!(
            rejection_list_capacity > 0,
            "rejection lists must retain at least one entry"
        );

        Self {
            tx_cost_limit: config.tx_cost_limit,
            eviction_memory_time: config.eviction_memory_time,
            rejection_list_capacity,
            max_datacarrier_bytes: config
                .max_datacarrier_bytes
                .unwrap_or(config::DEFAULT_MAX_DATACARRIER_BYTES),
            #[cfg(feature = "ycash")]
            ycash: ycash_policy::Policy::new(config, None),
            #[cfg(feature = "yugen")]
            yugen_leaf_pool_bytes: zakura_consensus::yugen_leaf_pool_bytes(),
            verified: Default::default(),
            pending_outputs: Default::default(),
            tip_rejected_exact: Default::default(),
            tip_rejected_same_effects: Default::default(),
            chain_rejected_same_effects: Default::default(),
        }
    }

    /// The Ycash storage for `network`: as [`Storage::new`], with the policy `network` selects
    /// (regtest accepts non-standard transactions unless configured otherwise). (kogany W1-Y9)
    #[cfg(feature = "ycash")]
    pub(crate) fn new_for_network(
        config: &config::Config,
        network: &zakura_chain::parameters::Network,
    ) -> Self {
        let mut storage = Self::new(config);
        storage.ycash = ycash_policy::Policy::new(config, Some(network));
        storage
    }

    /// Check and reject non-standard transaction.
    ///
    /// Zcashd defines non-consensus standard transaction checks in
    /// <https://github.com/zcash/zcash/blob/v6.11.0/src/policy/policy.cpp#L58-L135>
    ///
    /// This checks are applied before inserting a transaction in `AcceptToMemoryPool`:
    /// <https://github.com/zcash/zcash/blob/v6.11.0/src/main.cpp#L1819>
    ///
    /// Currently, we implement: per-transaction sigops limit, standard input script checks,
    /// input scriptSig size/push-only checks, standard output script checks (including OP_RETURN
    /// limits), and dust checks.
    fn reject_if_non_standard_tx(&mut self, tx: &VerifiedUnminedTx) -> Result<(), MempoolError> {
        use zcash_script::script::{self, Evaluable as _};

        // Ycash: `RequireStandard()` is false (regtest), kogany W1-Y9; with a network, the
        // Ycash rules in `ycash_policy::Policy::check` replace these (kogany W6-a).
        #[cfg(feature = "ycash")]
        if self.ycash.accept_non_standard || self.ycash.replaces_standardness() {
            return Ok(());
        }

        let transaction = tx.transaction.transaction().as_ref();
        let spent_outputs = &tx.spent_outputs;

        // NU7 excludes versions 1-4. Keep Sprout out of storage even on custom
        // pre-NU7 networks, so conflict tracking needs no Sprout index.
        // Ycash keeps Sprout spends: `VerifiedSet` has an index of their nullifiers.
        #[cfg(not(feature = "ycash"))]
        if transaction.has_sprout_joinsplit_data() {
            return self.reject_non_standard(tx, NonStandardTransactionError::SproutJoinSplit);
        }

        for input in transaction.inputs() {
            let unlock_script = match input {
                transparent::Input::PrevOut { unlock_script, .. } => unlock_script,
                transparent::Input::Coinbase { .. } => continue,
            };

            // Rule: scriptSig size must be within the standard limit.
            if unlock_script.as_raw_bytes().len() > policy::MAX_STANDARD_SCRIPTSIG_SIZE {
                return self
                    .reject_non_standard(tx, NonStandardTransactionError::ScriptSigTooLarge);
            }

            let code = script::Code(unlock_script.as_raw_bytes().to_vec());
            // Rule: scriptSig must be push-only.
            if !code.is_push_only() {
                return self
                    .reject_non_standard(tx, NonStandardTransactionError::ScriptSigNotPushOnly);
            }
        }

        if !spent_outputs.is_empty() {
            // Validate that spent_outputs aligns with transparent inputs.
            if transaction.inputs().len() != spent_outputs.len() {
                tracing::warn!(
                    inputs = transaction.inputs().len(),
                    spent_outputs = spent_outputs.len(),
                    "spent_outputs length mismatch, rejecting as non-standard"
                );
                return self
                    .reject_non_standard(tx, NonStandardTransactionError::NonStandardInputs);
            }

            // Rule: all transparent inputs must pass `AreInputsStandard()` checks:
            // https://github.com/zcash/zcash/blob/v6.11.0/src/policy/policy.cpp#L137
            if !policy::are_inputs_standard(transaction, spent_outputs) {
                return self
                    .reject_non_standard(tx, NonStandardTransactionError::NonStandardInputs);
            }

            // Rule: per-transaction sigops (legacy + P2SH) must not exceed the limit.
            // zcashd sums GetLegacySigOpCount + GetP2SHSigOpCount for AcceptToMemoryPool:
            // https://github.com/zcash/zcash/blob/v6.11.0/src/main.cpp#L1819
            let total_sigops = tx.block_sigop_count();
            if total_sigops > policy::MAX_STANDARD_TX_SIGOPS {
                return self.reject_non_standard(tx, NonStandardTransactionError::TooManySigops);
            }
        } else {
            // No spent outputs available (e.g. shielded-only transaction).
            // Only check legacy sigops.
            if tx.legacy_sigop_count > policy::MAX_STANDARD_TX_SIGOPS {
                return self.reject_non_standard(tx, NonStandardTransactionError::TooManySigops);
            }
        }

        // Rule: outputs must be standard script kinds, with special handling for OP_RETURN.
        let mut data_out_count = 0u32;

        for output in transaction.outputs() {
            let lock_script = &output.lock_script;
            let script_len = lock_script.as_raw_bytes().len();
            let script_kind = policy::standard_script_kind(lock_script);

            match script_kind {
                None => {
                    // Rule: output script must be standard (P2PKH/P2SH/P2PK/multisig/OP_RETURN).
                    return self.reject_non_standard(
                        tx,
                        NonStandardTransactionError::ScriptPubKeyNonStandard,
                    );
                }
                Some(solver::ScriptKind::NullData { .. }) => {
                    // Rule: OP_RETURN script size is limited.
                    // Cast is safe: u32 always fits in usize on 32-bit and 64-bit platforms.
                    if script_len > self.max_datacarrier_bytes as usize {
                        return self.reject_non_standard(
                            tx,
                            NonStandardTransactionError::DataCarrierTooLarge,
                        );
                    }
                    // Rule: count OP_RETURN outputs to enforce the one-output limit.
                    data_out_count += 1;
                }
                Some(solver::ScriptKind::MultiSig { pubkeys, .. }) => {
                    // Rule: multisig must be at most 3-of-3 for standardness.
                    // Note: This check is technically subsumed by the unconditional BareMultiSig
                    // rejection below, but we keep it to distinguish the two error reasons
                    // (ScriptPubKeyNonStandard for >3 keys vs BareMultiSig for valid multisig).
                    if pubkeys.len() > policy::MAX_STANDARD_MULTISIG_PUBKEYS {
                        return self.reject_non_standard(
                            tx,
                            NonStandardTransactionError::ScriptPubKeyNonStandard,
                        );
                    }
                    // Rule: bare multisig outputs are non-standard (fIsBareMultisigStd = false).
                    return self.reject_non_standard(tx, NonStandardTransactionError::BareMultiSig);
                }
                Some(_) => {
                    // Rule: non-OP_RETURN outputs must not be dust.
                    if output.is_dust() {
                        return self.reject_non_standard(tx, NonStandardTransactionError::IsDust);
                    }
                }
            }
        }

        // Rule: only one OP_RETURN output is permitted.
        if data_out_count > 1 {
            return self.reject_non_standard(tx, NonStandardTransactionError::MultiOpReturn);
        }

        Ok(())
    }

    /// Rejects a transaction as non-standard, caches the rejection, and returns the mempool error.
    ///
    /// Note: The returned error is `MempoolError::NonStandardTransaction`, while the cached
    /// rejection (via `reject()`) is stored as
    /// `ExactTipRejectionError::FailedStandard`. Callers that later check
    /// `rejection_error()` will get `MempoolError::StorageExactTip(FailedStandard(...))`.
    fn reject_non_standard(
        &mut self,
        tx: &VerifiedUnminedTx,
        rejection_error: NonStandardTransactionError,
    ) -> Result<(), MempoolError> {
        self.reject(tx.transaction.id(), rejection_error.clone().into());
        Err(MempoolError::NonStandardTransaction(rejection_error))
    }

    /// Insert a [`VerifiedUnminedTx`] into the mempool, caching any rejections.
    ///
    /// Accepts the [`VerifiedUnminedTx`] being inserted and `spent_mempool_outpoints`,
    /// a list of transparent inputs of the provided [`VerifiedUnminedTx`] that were found
    /// as newly created transparent outputs in the mempool during transaction verification.
    ///
    /// Returns an error if the mempool's verified transactions or rejection caches
    /// prevent this transaction from being inserted.
    /// These errors should not be propagated to peers, because the transactions are valid.
    ///
    /// If the mempool is full, this transaction can only evict transactions that pay less. See
    /// [`Storage::insert_with_evicted_ids`].
    #[allow(clippy::unwrap_in_result)]
    pub fn insert(
        &mut self,
        tx: VerifiedUnminedTx,
        spent_mempool_outpoints: Vec<transparent::OutPoint>,
        height: Option<Height>,
    ) -> Result<UnminedTxId, MempoolError> {
        self.insert_with_evicted_ids(tx, spent_mempool_outpoints, height)
            .0
    }

    /// Insert a transaction and return the IDs of the transactions it evicted.
    ///
    /// If the transaction does not fit under the mempool cost limit, the mempool evicts its
    /// cheapest packages first. See [`VerifiedSet::select_eviction_victims`]. The mempool admits
    /// the transaction only if its own eviction cost is at least the highest victim's plus an
    /// increment. See [`exceeds_by_increment`](eviction_cost::EvictionCost::exceeds_by_increment).
    /// Otherwise it rejects the transaction as
    /// [`ExactTipRejectionError::BelowEvictionCost`], and the mempool does not change.
    ///
    /// The mempool rejects each evicted transaction as [`ExactTipRejectionError::Evicted`].
    /// The returned IDs include the victims and their descendants.
    ///
    /// # Fee floor
    ///
    /// While the mempool is full, both the incoming transaction's own fee rate
    /// and its rate combined with all unconfirmed ancestors must exceed every
    /// selected victim's score by the increment. The node does not store a floor.
    /// Events that free space, such as a committed block, expiry, or reorg, can
    /// lower the admission threshold immediately.
    ///
    /// This departs from [ZIP-401], which evicts at random. ZIP-401 chose random eviction when
    /// every transaction paid the same fee. [ZIP-317] fees vary with transaction size, so
    /// ranking by fee protects transactions that pay more. Eviction is relay policy, not
    /// consensus.
    ///
    /// [ZIP-401]: https://zips.z.cash/zip-0401
    /// [ZIP-317]: https://zips.z.cash/zip-0317
    #[allow(clippy::unwrap_in_result)]
    pub(super) fn insert_with_evicted_ids(
        &mut self,
        tx: VerifiedUnminedTx,
        spent_mempool_outpoints: Vec<transparent::OutPoint>,
        height: Option<Height>,
    ) -> (Result<UnminedTxId, MempoolError>, HashSet<UnminedTxId>) {
        // # Security
        //
        // This method must call `reject`, rather than modifying the rejection lists directly.
        let unmined_tx_id = tx.transaction.id();
        let tx_id = unmined_tx_id.mined_id();

        // First, check if we have a cached rejection for this transaction.
        if let Some(error) = self.rejection_error(&unmined_tx_id) {
            tracing::trace!(
                ?tx_id,
                ?error,
                stored_transaction_count = ?self.verified.transaction_count(),
                "returning cached error for transaction",
            );

            return (Err(error), HashSet::new());
        }

        // If `tx` is already in the mempool, we don't change anything.
        //
        // Security: transactions must not get refreshed by new queries,
        // because that allows malicious peers to keep transactions live forever.
        if self.verified.contains(&tx_id) {
            tracing::trace!(
                ?tx_id,
                stored_transaction_count = ?self.verified.transaction_count(),
                "returning InMempool error for transaction that is already in the mempool",
            );

            return (Err(MempoolError::InMempool), HashSet::new());
        }

        // Ycash: the standardness rules where required, the expiring-soon rule, the sigop limit,
        // `-txunpaidactionlimit` and the standard script flags (kogany W1-Y9, W6-a).
        #[cfg(feature = "ycash")]
        if let Err(rejection_error) = self.ycash.check(&tx, height) {
            if let Err(error) = self.reject_non_standard(&tx, rejection_error) {
                return (Err(error), HashSet::new());
            }
        }

        // Check that the transaction is standard.
        if let Err(error) = self.reject_if_non_standard_tx(&tx) {
            return (Err(error), HashSet::new());
        }

        // kogany (Yugen, mempool policy, lead architect 2026-12-04): the pooled leaves' bytes are
        // capped (ycashd `CheckLeafPoolCap`); bundles are not counted. A capacity refusal is not
        // cached, so the leaf is taken when sent again once there is room.
        #[cfg(feature = "yugen")]
        if verified_set::is_yugen_leaf(&tx)
            && kogany_yugen::relay::leaf_pool_full(
                self.verified.yugen_leaf_bytes(),
                tx.transaction.size() as u64,
                self.yugen_leaf_pool_bytes,
            )
        {
            tracing::debug!(
                ?tx_id,
                leaf_bytes = self.verified.yugen_leaf_bytes(),
                cap = self.yugen_leaf_pool_bytes,
                "Yugen leaf refused: leaf pool full",
            );
            return (Err(MempoolError::YugenLeafPoolFull), HashSet::new());
        }

        // kogany (Yugen M5, Y9): the Yugen conflicts, and the pooled leaves a bundle supersedes.
        #[cfg(feature = "yugen")]
        let superseded = match yugen_pool::admit(
            tx.transaction.transaction(),
            self.verified
                .transactions()
                .values()
                .map(|t| t.transaction.transaction().as_ref()),
        ) {
            Ok(superseded) => superseded,
            Err(conflict) => {
                return (
                    Err(self.reject_insert(
                        unmined_tx_id,
                        SameEffectsTipRejectionError::YugenConflict(conflict),
                    )),
                    HashSet::new(),
                );
            }
        };
        // ycashd `removeConflicts` before the bundle is added: the superseded leaves and their
        // descendants leave the pool, unrejected.
        #[cfg(feature = "yugen")]
        let superseded_ids: HashSet<UnminedTxId> = superseded
            .iter()
            .flat_map(|id| self.verified.remove(id))
            .map(|removed| removed.transaction.id())
            .collect();

        // Check for conflicts before evicting anything, so a rejected transaction leaves the
        // mempool unchanged.
        let ancestors = match self
            .verified
            .check_insert(&tx.transaction, &spent_mempool_outpoints)
        {
            Ok(ancestors) => ancestors,
            Err(rejection_error) => {
                return (
                    Err(self.reject_insert(unmined_tx_id, rejection_error)),
                    HashSet::new(),
                );
            }
        };

        let evicted_ids = match self.make_room(&tx, &ancestors) {
            Ok(evicted_ids) => evicted_ids,
            Err(rejection_error) => {
                return (
                    Err(self.reject_insert(unmined_tx_id, rejection_error)),
                    HashSet::new(),
                );
            }
        };

        // Eviction only removes transactions, and it never removes the transaction's mempool
        // ancestors, so the checks above still hold.
        let result = match self.verified.insert(
            tx,
            spent_mempool_outpoints,
            &mut self.pending_outputs,
            height,
        ) {
            Ok(()) => Ok(unmined_tx_id),
            Err(rejection_error) => Err(self.reject_insert(unmined_tx_id, rejection_error)),
        };

        #[cfg(feature = "yugen")]
        let evicted_ids: HashSet<UnminedTxId> =
            evicted_ids.into_iter().chain(superseded_ids).collect();
        (result, evicted_ids)
    }

    /// Evicts the packages that `tx` must replace to fit under the mempool cost limit.
    ///
    /// `ancestors` are the mempool ancestors of `tx`, which the mempool never evicts for it.
    ///
    /// Returns the IDs of the evicted transactions. Returns an error, and evicts nothing, if
    /// `tx` does not pay enough to evict them.
    #[cfg_attr(feature = "ycash", allow(unreachable_code))]
    fn make_room(
        &mut self,
        tx: &VerifiedUnminedTx,
        ancestors: &HashSet<transaction::Hash>,
    ) -> Result<HashSet<UnminedTxId>, ExactTipRejectionError> {
        if self.verified.total_cost().saturating_add(tx.cost()) <= self.tx_cost_limit {
            metrics::gauge!("zcash.mempool.eviction_cost.floor").set(0.0);
            return Ok(HashSet::new());
        }

        // Ycash: ycashd's ZIP-401 limiter (`src/mempool_limit.cpp`, `CTxMemPool::EnsureSizeLimit`)
        // admits the newcomer and evicts at random by eviction weight.
        #[cfg(feature = "ycash")]
        return self.make_room_zip401(tx, ancestors);

        let victims = self
            .verified
            .select_eviction_victims(tx, ancestors, self.tx_cost_limit);

        if let Some(cheapest) = victims.cheapest {
            // In zatoshis per `MEMPOOL_TRANSACTION_COST_THRESHOLD` of cost, the increment is
            // one `MARGINAL_FEE`. Metrics tolerate the precision loss of converting to `f64`.
            metrics::gauge!("zcash.mempool.eviction_cost.floor")
                .set(cheapest.zat_per_threshold_cost() + zip317::MARGINAL_FEE as f64);
        }

        let roots = victims.roots.ok_or_else(|| {
            metrics::counter!("zcash.mempool.rejected.below_eviction_cost").increment(1);
            ExactTipRejectionError::BelowEvictionCost
        })?;

        let mut evicted_ids = HashSet::new();
        for root in roots {
            for evicted_tx in self.verified.remove(&root) {
                let evicted_id = evicted_tx.transaction.id();
                self.reject(evicted_id, ExactTipRejectionError::Evicted.into());
                evicted_ids.insert(evicted_id);
            }
        }
        // A `usize` always fits in a `u64` on supported platforms.
        metrics::counter!("zcash.mempool.evicted").increment(evicted_ids.len() as u64);

        Ok(evicted_ids)
    }

    /// Ycash (kogany S5): ycashd's ZIP-401 eviction (`src/mempool_limit.{h,cpp}`). Each stored
    /// transaction weighs its cost (`max(size, MIN_TX_COST)`) plus `LOW_FEE_PENALTY` when it pays
    /// less than its conventional fee; while the mempool with `tx` is over the cost limit, one
    /// stored transaction is drawn at random by weight and removed with its descendants. The
    /// newcomer's mempool ancestors are never drawn (removing them would invalidate it); ycashd
    /// may draw the newcomer itself, kogany keeps it, so each round still evicts exactly one.
    #[cfg(feature = "ycash")]
    fn make_room_zip401(
        &mut self,
        tx: &VerifiedUnminedTx,
        ancestors: &HashSet<transaction::Hash>,
    ) -> Result<HashSet<UnminedTxId>, ExactTipRejectionError> {
        use rand_10::RngExt;

        /// ycashd `LOW_FEE_PENALTY` (`src/mempool_limit.h`).
        const LOW_FEE_PENALTY: u64 = 40_000;

        let mut rng = rand_10::rng();
        let mut evicted_ids = HashSet::new();
        while self.verified.total_cost().saturating_add(tx.cost()) > self.tx_cost_limit {
            let candidates: Vec<(transaction::Hash, u64, u64)> = self
                .verified
                .transactions()
                .iter()
                .filter(|(hash, _)| !ancestors.contains(*hash))
                .map(|(hash, stored)| {
                    let cost = stored.cost();
                    let penalty = if !stored.pays_conventional_fee() {
                        LOW_FEE_PENALTY
                    } else {
                        0
                    };
                    (*hash, cost, cost.saturating_add(penalty))
                })
                .collect();
            let total: u64 = candidates.iter().map(|c| c.2).sum();
            if total == 0 {
                metrics::counter!("zcash.mempool.rejected.below_eviction_cost").increment(1);
                return Err(ExactTipRejectionError::BelowEvictionCost);
            }
            let mut pick = rng.random_range(0..total);
            let &(victim, cost, weight) = candidates
                .iter()
                .find(|c| {
                    if pick < c.2 {
                        true
                    } else {
                        pick -= c.2;
                        false
                    }
                })
                .expect("pick is below the total weight");
            tracing::info!("Evicting transaction (txid={victim}, cost={cost}, weight={weight})");
            for evicted_tx in self.verified.remove(&victim) {
                let evicted_id = evicted_tx.transaction.id();
                self.reject(evicted_id, ExactTipRejectionError::Evicted.into());
                evicted_ids.insert(evicted_id);
            }
        }
        // A `usize` always fits in a `u64` on supported platforms.
        metrics::counter!("zcash.mempool.evicted").increment(evicted_ids.len() as u64);
        Ok(evicted_ids)
    }

    /// Rejects a transaction that failed to insert, and returns the error for the caller.
    fn reject_insert<E>(&mut self, unmined_tx_id: UnminedTxId, rejection_error: E) -> MempoolError
    where
        E: Clone + std::fmt::Debug + Into<RejectionError> + Into<MempoolError>,
    {
        tracing::debug!(
            tx_id = ?unmined_tx_id.mined_id(),
            ?rejection_error,
            stored_transaction_count = ?self.verified.transaction_count(),
            "insertion error for transaction",
        );

        self.reject(unmined_tx_id, rejection_error.clone().into());
        rejection_error.into()
    }

    /// Remove transactions from the mempool via exact [`UnminedTxId`].
    ///
    /// For v5 transactions, transactions are matched by WTXID, using both the:
    /// - non-malleable transaction ID, and
    /// - authorizing data hash.
    ///
    /// This matches the exact transaction, with identical blockchain effects, signatures, and proofs.
    ///
    /// Returns the number of transactions which were removed.
    ///
    /// Removes from the 'verified' set, if present.
    /// Maintains the order in which the other unmined transactions have been inserted into the mempool.
    ///
    /// Does not add or remove from the 'rejected' tracking set.
    #[cfg(test)]
    pub fn remove_exact(&mut self, exact_wtxids: &HashSet<UnminedTxId>) -> usize {
        let tx_ids: Vec<_> = exact_wtxids
            .iter()
            .filter(|id| {
                self.transactions()
                    .get(&id.mined_id())
                    .is_some_and(|tx| tx.transaction.id() == **id)
            })
            .map(UnminedTxId::mined_id)
            .collect();
        self.verified.remove_all(tx_ids).len()
    }

    /// Reject and remove transactions from the mempool via non-malleable [`transaction::Hash`].
    /// - For v5 transactions, transactions are matched by TXID,
    ///   using only the non-malleable transaction ID.
    ///   This matches any transaction with the same effect on the blockchain state,
    ///   even if its signatures and proofs are different.
    /// - Returns the number of transactions which were removed.
    /// - Removes from the 'verified' set, if present.
    ///   Maintains the order in which the other unmined transactions have been inserted into the mempool.
    /// - Prunes `pending_outputs` of any closed channels.
    ///
    /// Reject and remove transactions from the mempool that contain any spent outpoints or revealed
    /// nullifiers from the passed in `transactions`.
    ///
    /// Returns the number of transactions that were removed.
    pub fn reject_and_remove_same_effects(
        &mut self,
        mined_ids: &HashSet<transaction::Hash>,
        transactions: Vec<impl AsRef<Transaction>>,
    ) -> RemovedTransactionIds {
        let removed_mined = self.verified.remove_mined(mined_ids);

        let duplicate_spend_ids: HashSet<_> = transactions
            .iter()
            .flat_map(|tx| self.verified.conflicting_ids(tx.as_ref()))
            .collect();

        let removed_duplicate_spend = self
            .verified
            .remove_all(duplicate_spend_ids.iter().map(UnminedTxId::mined_id));

        for &mined_id in mined_ids {
            self.reject(
                // the reject and rejection_error fns that store and check `SameEffectsChainRejectionError`s
                // only use the mined id, so using `Legacy` ids will apply to v5 transactions as well.
                UnminedTxId::Legacy(mined_id),
                SameEffectsChainRejectionError::Mined.into(),
            );
        }

        for duplicate_spend_id in duplicate_spend_ids {
            self.reject(
                duplicate_spend_id,
                SameEffectsChainRejectionError::DuplicateSpend.into(),
            );
        }

        self.pending_outputs.prune();

        RemovedTransactionIds {
            mined: removed_mined,
            invalidated: removed_duplicate_spend,
        }
    }

    /// Clears the whole mempool storage.
    pub fn clear(&mut self) {
        self.verified.clear();
        self.tip_rejected_exact.clear();
        self.pending_outputs.clear();
        self.tip_rejected_same_effects.clear();
        self.chain_rejected_same_effects.clear();
        self.update_rejected_metrics();
    }

    /// Clears rejections that only apply to the current tip.
    pub fn clear_tip_rejections(&mut self) {
        self.tip_rejected_exact.clear();
        self.tip_rejected_same_effects.clear();
        self.update_rejected_metrics();
    }

    /// Clears rejections that only apply to the current tip.
    ///
    /// # Security
    ///
    /// This method must be called at the end of every method that adds rejections.
    /// Otherwise, peers could make our reject lists use a lot of RAM.
    fn limit_rejection_list_memory(&mut self) {
        // These lists are an optimisation - it's ok to totally clear them as needed.
        if self.tip_rejected_exact.len() > self.rejection_list_capacity {
            self.tip_rejected_exact.clear();
        }
        if self.tip_rejected_same_effects.len() > self.rejection_list_capacity {
            self.tip_rejected_same_effects.clear();
        }
        // `chain_rejected_same_effects` limits its size by itself
        self.update_rejected_metrics();
    }

    /// Returns the set of [`UnminedTxId`]s in the mempool.
    pub fn tx_ids(&self) -> impl Iterator<Item = UnminedTxId> + '_ {
        self.transactions().values().map(|tx| tx.transaction.id())
    }

    /// Returns a reference to the [`HashMap`] of [`VerifiedUnminedTx`]s in the verified set.
    ///
    /// Each [`VerifiedUnminedTx`] contains an [`UnminedTx`],
    /// and adds extra fields from the transaction verifier result.
    pub fn transactions(&self) -> &HashMap<transaction::Hash, VerifiedUnminedTx> {
        self.verified.transactions()
    }

    /// kogany (Yugen, mempool policy): the serialized size of the pooled Yugen leaves.
    #[cfg(feature = "yugen")]
    pub fn yugen_leaf_bytes(&self) -> u64 {
        self.verified.yugen_leaf_bytes()
    }

    /// kogany (Yugen, mempool policy): a handle on [`Self::yugen_leaf_bytes`] for the download
    /// task's early check, valid for this storage's life.
    #[cfg(feature = "yugen")]
    pub fn yugen_leaf_bytes_handle(&self) -> std::sync::Arc<std::sync::atomic::AtomicU64> {
        self.verified.yugen_leaf_bytes_handle()
    }

    /// kogany (Yugen M5, Y9): ycashd's `YugenRelayDepth` of a verified transaction.
    #[cfg(feature = "yugen")]
    pub fn yugen_relay_depth(&self, id: &transaction::Hash) -> u64 {
        self.verified.yugen_relay_depth(id)
    }

    /// Returns transactions by descending ancestor-package fee per cost, with
    /// older insertion times and then TXIDs breaking ties.
    ///
    /// Scores include all unconfirmed ancestors. Template selection must account
    /// for parents it has already selected and emit them before their children.
    pub(super) fn mining_transactions(&self) -> impl Iterator<Item = &VerifiedUnminedTx> {
        self.verified.mining_transactions()
    }

    /// Returns a reference to the [`TransactionDependencies`] in the verified set.
    pub fn transaction_dependencies(&self) -> &TransactionDependencies {
        self.verified.transaction_dependencies()
    }

    /// Returns a [`transparent::Output`] created by a mempool transaction for the provided
    /// [`transparent::OutPoint`] if one exists, or None otherwise.
    pub fn created_output(&self, outpoint: &transparent::OutPoint) -> Option<transparent::Output> {
        self.verified.created_output(outpoint)
    }

    /// Returns true if a tx in the set has spent the output at the provided outpoint.
    pub fn has_spent_outpoint(&self, outpoint: &transparent::OutPoint) -> bool {
        self.verified.has_spent_outpoint(outpoint)
    }

    /// Returns the number of transactions in the mempool.
    pub fn transaction_count(&self) -> usize {
        self.verified.transaction_count()
    }

    /// Returns the cost of the transactions in the mempool, according to ZIP-401.
    #[cfg(any(test, feature = "mempool-bench"))]
    pub fn total_cost(&self) -> u64 {
        self.verified.total_cost()
    }

    /// Returns the total serialized size of the verified transactions in the set.
    ///
    /// See [`VerifiedSet::total_serialized_size()`] for details.
    pub fn total_serialized_size(&self) -> usize {
        self.verified.total_serialized_size()
    }

    /// Returns the set of [`UnminedTx`]es with exactly matching `tx_ids` in the
    /// mempool.
    ///
    /// This matches the exact transaction, with identical blockchain effects,
    /// signatures, and proofs.
    pub fn transactions_exact(
        &self,
        tx_ids: HashSet<UnminedTxId>,
    ) -> impl Iterator<Item = &UnminedTx> {
        tx_ids.into_iter().filter_map(|tx_id| {
            self.transactions()
                .get(&tx_id.mined_id())
                .map(|tx| &tx.transaction)
                // The verified set is keyed by mined ID, so check the auth digest too.
                .filter(|tx| tx.id() == tx_id)
        })
    }

    /// Returns the set of [`UnminedTx`]es with matching [`transaction::Hash`]es
    /// in the mempool.
    ///
    /// This matches transactions with the same effects, regardless of
    /// [`transaction::AuthDigest`].
    pub fn transactions_same_effects(
        &self,
        tx_ids: HashSet<Hash>,
    ) -> impl Iterator<Item = &UnminedTx> {
        tx_ids
            .into_iter()
            .filter_map(|tx_id| self.transactions().get(&tx_id).map(|tx| &tx.transaction))
    }

    /// Returns a transaction and the transaction ids of its dependencies, if it is in the verified set.
    pub fn transaction_with_deps(
        &self,
        tx_id: transaction::Hash,
    ) -> Option<(VerifiedUnminedTx, HashSet<transaction::Hash>)> {
        let tx = self.verified.transactions().get(&tx_id).cloned()?;
        let deps = self
            .verified
            .transaction_dependencies()
            .dependencies()
            .get(&tx_id)
            .cloned()
            .unwrap_or_default();

        Some((tx, deps))
    }

    /// Returns `true` if a transaction exactly matching an [`UnminedTxId`] is in
    /// the mempool.
    ///
    /// This matches the exact transaction, with identical blockchain effects,
    /// signatures, and proofs.
    pub fn contains_transaction_exact(&self, tx_id: &transaction::Hash) -> bool {
        self.verified.contains(tx_id)
    }

    /// Returns the number of rejected [`UnminedTxId`]s or [`transaction::Hash`]es.
    ///
    /// Transactions on multiple rejected lists are counted multiple times.
    pub fn rejected_transaction_count(&mut self) -> usize {
        self.tip_rejected_exact.len()
            + self.tip_rejected_same_effects.len()
            + self
                .chain_rejected_same_effects
                .iter_mut()
                .map(|(_, map)| map.len())
                .sum::<usize>()
    }

    /// Add a transaction to the rejected list for the given reason.
    pub fn reject(&mut self, tx_id: UnminedTxId, reason: RejectionError) {
        match reason {
            RejectionError::ExactTip(e) => {
                self.tip_rejected_exact.insert(tx_id, e);
            }
            RejectionError::SameEffectsTip(e) => {
                self.tip_rejected_same_effects.insert(tx_id.mined_id(), e);
            }
            RejectionError::SameEffectsChain(e) => {
                let eviction_memory_time = self.eviction_memory_time;
                let rejection_list_capacity = self.rejection_list_capacity;
                self.chain_rejected_same_effects
                    .entry(e)
                    .or_insert_with(|| {
                        EvictionList::new(rejection_list_capacity, eviction_memory_time)
                    })
                    .insert(tx_id.mined_id());
            }
            RejectionError::NonStandardTransaction(e) => {
                // Non-standard transactions are rejected based on their exact
                // transaction data.
                self.tip_rejected_exact
                    .insert(tx_id, ExactTipRejectionError::from(e));
            }
        }
        self.limit_rejection_list_memory();
    }

    /// Returns the rejection error if a transaction matching an [`UnminedTxId`]
    /// is in any mempool rejected list.
    ///
    /// This matches transactions based on each rejection list's matching rule.
    ///
    /// Returns an arbitrary error if the transaction is in multiple lists.
    pub fn rejection_error(&self, txid: &UnminedTxId) -> Option<MempoolError> {
        if let Some(error) = self.tip_rejected_exact.get(txid) {
            return Some(error.clone().into());
        }

        if let Some(error) = self.tip_rejected_same_effects.get(&txid.mined_id()) {
            return Some(error.clone().into());
        }

        for (error, set) in self.chain_rejected_same_effects.iter() {
            if set.contains_key(&txid.mined_id()) {
                return Some(error.clone().into());
            }
        }

        None
    }

    /// kogany (W9-a/F-6): forgets the exact-tip rejection of `txid`, which is about to be verified
    /// again ([`super::state_retry`]).
    #[cfg(feature = "ycash")]
    pub fn forget_tip_rejection(&mut self, txid: &UnminedTxId) {
        if self.tip_rejected_exact.remove(txid).is_some() {
            self.update_rejected_metrics();
        }
    }

    /// kogany (Y13 review M-1, KY-25): the node's own submission (`sendrawtransaction`,
    /// `yugen_submitbundle`) of a bundle a peer's copy got refused
    /// `bad-yugen-bundle-proofs-missing`: that refusal is about this node's proof store, which
    /// `yugen_submitbundle` has just filled, so it is forgotten and the transaction judged again,
    /// as ycashd's `sendrawtransaction` judges it without `recentRejects`. Any other kept refusal
    /// stands.
    #[cfg(feature = "yugen")]
    pub fn forget_local_resubmission_rejection(&mut self, txid: &UnminedTxId) {
        if matches!(
            self.tip_rejected_exact.get(txid),
            Some(ExactTipRejectionError::FailedVerification(
                zakura_consensus::error::TransactionError::YugenRejected {
                    reason: "bad-yugen-bundle-proofs-missing",
                    ..
                }
            ))
        ) {
            self.tip_rejected_exact.remove(txid);
            self.update_rejected_metrics();
        }
    }

    /// Returns the set of [`UnminedTxId`]s matching `tx_ids` in the rejected list.
    ///
    /// This matches transactions based on each rejection list's matching rule.
    pub fn rejected_transactions(
        &self,
        tx_ids: HashSet<UnminedTxId>,
    ) -> impl Iterator<Item = UnminedTxId> + '_ {
        tx_ids
            .into_iter()
            .filter(move |txid| self.contains_rejected(txid))
    }

    /// Returns `true` if a transaction matching the supplied [`UnminedTxId`] is in
    /// the mempool rejected list.
    ///
    /// This matches transactions based on each rejection list's matching rule.
    pub fn contains_rejected(&self, txid: &UnminedTxId) -> bool {
        self.rejection_error(txid).is_some()
    }

    /// Add a transaction that failed download and verification to the rejected list
    /// if needed, depending on the reason for the failure.
    pub fn reject_if_needed(&mut self, tx_id: UnminedTxId, e: TransactionDownloadVerifyError) {
        match e {
            // Rejecting a transaction already in state would speed up further
            // download attempts without checking the state. However it would
            // make the reject list grow forever.
            //
            // TODO: revisit after reviewing the rejected list cleanup criteria?
            // TODO: if we decide to reject it, then we need to pass the block hash
            // to State::Confirmed. This would require the zs::Response::Transaction
            // to include the hash, which would need to be implemented.
            TransactionDownloadVerifyError::InState |
            // An unknown error in the state service, better do nothing
            TransactionDownloadVerifyError::StateError(_) |
            // If download failed, do nothing; the crawler will end up trying to
            // download it again.
            TransactionDownloadVerifyError::DownloadFailed(_) |
            // If it was cancelled then a block was mined, or there was a network
            // upgrade, etc. No reason to reject it.
            TransactionDownloadVerifyError::Cancelled |
            // The transaction was not verified. Another peer can still relay it.
            TransactionDownloadVerifyError::PeerCoolingDown => {}

            TransactionDownloadVerifyError::PolicyRejected(error) => self.reject(
                tx_id,
                ExactTipRejectionError::FailedStandard(error).into(),
            ),

            // Consensus verification failed. Reject transaction to avoid
            // having to download and verify it again just for it to fail again.
            // kogany (Yugen M5, M5-D8): a Yugen refusal that may follow from the proofs (a leaf's
            // are outside its txid) or a deferral never keeps another copy out (ycashd keeps it
            // out of `recentRejects`, N-D7); the Yugen refusal cache, keyed by the proofs, holds it.
            TransactionDownloadVerifyError::Invalid {
                error: zakura_consensus::error::TransactionError::YugenRejected {
                    corruption_possible: true,
                    ..
                },
                ..
            } => {}
            // kogany (Yugen M5, review L-a): a node-local fault (the Yugen state or the mempool
            // could not answer) says nothing about the transaction and is not kept; ycashd's
            // `yugen-state-unavailable` is not a verdict either.
            TransactionDownloadVerifyError::Invalid {
                error: zakura_consensus::error::TransactionError::YugenRejected {
                    reason: "yugen-state-unavailable",
                    ..
                },
                ..
            } => {}
            // kogany (Y13 review M-1): a bundle refused `bad-yugen-bundle-proofs-missing` (a
            // peer relayed it, this node holds no proofs for it) is kept until the next tip like
            // any refusal, as ycashd's `recentRejects` keeps it (ycash6 `src/main.cpp:9125`), so a
            // peer's re-announcement is not verified again. The node's own submission does not
            // read it (ycashd's `sendrawtransaction` never reads `recentRejects`): see
            // [`Self::forget_local_resubmission_rejection`] (KY-25).
            TransactionDownloadVerifyError::Invalid { error, .. }  => {
                self.reject(tx_id, ExactTipRejectionError::FailedVerification(error).into())
            }
        }
    }

    /// Remove transactions from the mempool if they have not been mined after a
    /// specified height, per [ZIP-203].
    ///
    /// > Transactions will have a new field, nExpiryHeight, which will set the
    /// > block height after which transactions will be removed from the mempool
    /// > if they have not been mined.
    ///
    ///
    /// [ZIP-203]: https://zips.z.cash/zip-0203#specification
    pub fn remove_expired_transactions(
        &mut self,
        tip_height: zakura_chain::block::Height,
    ) -> HashSet<UnminedTxId> {
        // Ycash: ycashd's `removeExpired(tip)` drops a transaction only once the tip is
        // past its expiry height (`IsExpiredTx`: `height > nExpiryHeight`), so one whose
        // expiry is the tip stays for one more block; no template includes it (kogany
        // W6-c, mapping W1-Y9 open row).
        #[cfg(feature = "ycash")]
        let tx_ids: HashSet<_> = tip_height
            .previous()
            .map(|height| self.verified.expired_transaction_ids(height).collect())
            .unwrap_or_default();
        #[cfg(not(feature = "ycash"))]
        let tx_ids: HashSet<_> = self.verified.expired_transaction_ids(tip_height).collect();

        // Expiry height is effecting data, so match by non-malleable TXID.
        let removed_tx_ids = self.verified.remove_all(tx_ids.iter().copied());

        // also reject it
        for id in tx_ids {
            self.reject(
                // It's okay to omit the auth digest here as we know that `reject()` will always
                // use mined ids for `SameEffectsChainRejectionError`s.
                UnminedTxId::Legacy(id),
                SameEffectsChainRejectionError::Expired.into(),
            );
        }

        removed_tx_ids
    }

    /// Ycash (kogany W6-c): evicts the transactions the tip re-check refused at the new tip,
    /// with their descendants (ycashd `pool.remove(tx, removed, true)`), and rejects each
    /// refused one until the next tip block. Returns every removed id.
    #[cfg(feature = "ycash")]
    pub(super) fn evict_after_tip_recheck(
        &mut self,
        evictions: Vec<super::tip_recheck::Eviction>,
    ) -> HashSet<UnminedTxId> {
        let mut removed = HashSet::new();
        for eviction in evictions {
            let Some(tx_id) = self
                .verified
                .transactions()
                .get(&eviction.mined_id)
                .map(|tx| tx.transaction.id())
            else {
                continue;
            };
            tracing::debug!(?tx_id, error = %eviction.error, "evicting a mempool transaction at the new tip");
            // ycashd's MP-1 sweep line (`src/yellowback/index.cpp` RemoveInvalidVaultSpends).
            tracing::info!(
                "yellowback: dropping {} from the mempool at the new tip: {}",
                eviction.mined_id,
                eviction.error
            );
            removed.extend(self.verified.remove_all([eviction.mined_id]));
            self.reject(
                tx_id,
                ExactTipRejectionError::FailedVerification(eviction.error).into(),
            );
        }
        self.pending_outputs.prune();
        removed
    }

    /// Ycash, Sapling no-deposit (PQREADY plan PQ-D8; cross-line contract rule 6, ycashd
    /// `CTxMemPool::removeSaplingDeposits`): where the next block, at `next`, is at or above the
    /// no-deposit height, removes every transaction whose Sapling value balance is negative,
    /// with its descendants. Nothing removed is kept aside: such a transaction is accepted again
    /// only if it is sent again below the height. Each removal is logged at `info` with its id.
    /// Returns every removed id.
    ///
    /// ycashd sweeps when the block before the height connects and after a reorganisation whose
    /// next height is at or above it. Here it runs on every tip growth from that block on: the
    /// mempool refuses such a transaction at the next block's height, so above the boundary the
    /// sweep finds nothing, and the result is the same. A reset (a reorganisation) re-verifies
    /// every transaction at the new tip, where the transaction verifier refuses them.
    #[cfg(feature = "ycash")]
    pub(super) fn remove_sapling_deposits(
        &mut self,
        network: &zakura_chain::parameters::Network,
        next: zakura_chain::block::Height,
    ) -> HashSet<UnminedTxId> {
        if !network.is_sapling_no_deposit_active(next) {
            return HashSet::new();
        }
        let deposits: Vec<transaction::Hash> = self
            .verified
            .transactions()
            .iter()
            .filter(|(_, tx)| is_sapling_deposit(tx.transaction.transaction()))
            .map(|(id, _)| *id)
            .collect();
        let mut removed = HashSet::new();
        for mined_id in deposits {
            let with_descendants = self.verified.remove_all([mined_id]);
            if with_descendants.is_empty() {
                // Already removed as a descendant of an earlier one.
                continue;
            }
            tracing::info!(
                "Sapling no-deposit: removed from the mempool a transaction that adds value to \
                 Sapling (txid {}, {} with its descendants); it stays unmined, and its sender's \
                 coins are spendable again once it expires or is abandoned",
                mined_id,
                with_descendants.len()
            );
            removed.extend(with_descendants);
        }
        if !removed.is_empty() {
            self.pending_outputs.prune();
        }
        removed
    }

    /// Ycash (Yugen): removes, with their descendants, the Yugen bundles that the PQ coinbase
    /// rule's payee policy refuses for a block at `next`
    /// (`zakura_consensus::transaction::yugen_mempool::payee_policy_refusal`): the tip crossed
    /// step 2 with a bundle that pays a script that is not post-quantum, or step 1 or a reorg left
    /// a payee's scheme inactive. No block can carry such a bundle, and in the mempool it would
    /// hold its nullifiers until it expires and refuse a corrected bundle over the same transfers
    /// (ycashd `yugen::StaleInPool`, swept in `ConnectTip`). Returns every removed id.
    #[cfg(feature = "yugen")]
    pub(super) fn remove_payee_refused_bundles(
        &mut self,
        network: &zakura_chain::parameters::Network,
        next: zakura_chain::block::Height,
    ) -> HashSet<UnminedTxId> {
        use zakura_consensus::transaction::yugen_mempool::payee_policy_refusal;
        if network.pq_coinbase_step(next) < 1 {
            return HashSet::new();
        }
        let refused: Vec<(transaction::Hash, &'static str)> = self
            .verified
            .transactions()
            .iter()
            .filter_map(|(id, tx)| {
                payee_policy_refusal(&tx.transaction, network, next).map(|reason| (*id, reason))
            })
            .collect();
        let mut removed = HashSet::new();
        for (mined_id, reason) in refused {
            tracing::info!(
                "yugen: removing bundle {} from the mempool: {} at height {}",
                mined_id,
                reason,
                next.0
            );
            removed.extend(self.verified.remove_all([mined_id]));
        }
        if !removed.is_empty() {
            self.pending_outputs.prune();
        }
        removed
    }

    /// Check if transaction should be downloaded and/or verified.
    ///
    /// If it is already in the mempool (or in its rejected list)
    /// then it shouldn't be downloaded/verified.
    pub fn should_download_or_verify(&mut self, txid: UnminedTxId) -> Result<(), MempoolError> {
        // Check if the transaction is already in the mempool.
        if self.contains_transaction_exact(&txid.mined_id()) {
            return Err(MempoolError::InMempool);
        }
        if let Some(error) = self.rejection_error(&txid) {
            return Err(error);
        }
        Ok(())
    }

    /// Update metrics related to the rejected lists.
    ///
    /// Must be called every time the rejected lists change.
    fn update_rejected_metrics(&mut self) {
        let rejected_count = self.rejected_transaction_count();
        metrics::gauge!("mempool.rejected.transaction.ids",).set(rejected_count as f64);
        // This is just an approximation.
        // TODO: make it more accurate #2869
        let item_size = size_of::<(transaction::Hash, SameEffectsTipRejectionError)>();
        metrics::gauge!("mempool.rejected.transaction.ids.bytes",)
            .set((rejected_count * item_size) as f64);
    }
}

/// Ycash, Sapling no-deposit: does `tx` add value to the Sapling pool, that is, is its
/// `valueBalanceSapling` negative (cross-line contract rule 1)?
#[cfg(feature = "ycash")]
fn is_sapling_deposit(tx: &zakura_chain::transaction::Transaction) -> bool {
    tx.sapling_value_balance().sapling_amount()
        < zakura_chain::amount::Amount::<zakura_chain::amount::NegativeAllowed>::zero()
}
