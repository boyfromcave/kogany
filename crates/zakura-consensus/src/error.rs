//! Errors that can occur when checking consensus rules.
//!
//! Each error variant corresponds to a consensus rule, so enumerating
//! all possible verification failures enumerates the consensus rules we
//! implement, and ensures that we don't reject blocks or transactions
//! for a non-enumerated reason.

use std::{array::TryFromSliceError, convert::Infallible};

use chrono::{DateTime, Utc};
use thiserror::Error;

use zakura_chain::{
    amount, block, ironwood, orchard,
    parameters::subsidy::SubsidyError,
    sapling, sprout,
    transparent::{self, MIN_TRANSPARENT_COINBASE_MATURITY},
};
use zakura_state::ValidateContextError;
use zcash_protocol::value::BalanceError;

use crate::{block::MAX_BLOCK_SIGOPS, transaction::check::MAX_STANDARD_SCRIPTSIG_SIZE, BoxError};

#[cfg(any(test, feature = "proptest-impl"))]
use proptest_derive::Arbitrary;

/// Workaround for format string identifier rules.
const MAX_EXPIRY_HEIGHT: block::Height = block::Height::MAX_EXPIRY_HEIGHT;

/// Errors for semantic transaction validation.
#[derive(Error, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "proptest-impl"), derive(Arbitrary))]
#[allow(missing_docs)]
pub enum TransactionError {
    #[error("first transaction must be coinbase")]
    CoinbasePosition,

    #[error("coinbase input found in non-coinbase transaction")]
    CoinbaseAfterFirst,

    #[error("coinbase transaction MUST NOT have any JoinSplit descriptions")]
    CoinbaseHasJoinSplit,

    #[error("coinbase transaction MUST NOT have any Spend descriptions")]
    CoinbaseHasSpend,

    #[error("coinbase transaction MUST NOT have any Output descriptions pre-Heartwood")]
    CoinbaseHasOutputPreHeartwood,

    #[error("coinbase transaction MUST NOT have the EnableSpendsOrchard flag set")]
    CoinbaseHasEnableSpendsOrchard,

    #[error("coinbase transaction MUST NOT have the EnableSpendsIronwood flag set")]
    CoinbaseHasEnableSpendsIronwood,

    #[error("coinbase transaction MUST NOT have an Orchard shielded bundle")]
    CoinbaseHasOrchardShieldedData,

    #[error("coinbase transaction Sapling or Orchard outputs MUST be decryptable with an all-zero outgoing viewing key")]
    CoinbaseOutputsNotDecryptable,

    /// Ycash (kogany), PQ coinbase step 2 (pqready plan PQ-D5, PQ-D11, PQ-D12).
    #[error("coinbase transaction output {index} has a non-zero value and does not pay a coinbase-eligible post-quantum script (PQ coinbase step 2)")]
    CoinbaseOutputNotPq {
        /// The index of the first such output.
        index: usize,
    },

    /// Ycash (kogany), PQ coinbase step 2 (pqready plan PQ-D5).
    #[error("coinbase transaction MUST NOT have any shielded outputs from PQ coinbase step 2")]
    CoinbaseHasShieldedOutputPqStep2,

    /// Ycash (kogany), the PQ coinbase rule from step 1: a coinbase output with a value pays a
    /// coinbase-eligible post-quantum script whose signature scheme is not active at the
    /// block's height (ycashd `bad-cb-pq-scheme-inactive`).
    #[error("coinbase transaction output {index} has a non-zero value and pays a post-quantum script whose signature scheme is not active at this height (PQ coinbase step 1)")]
    CoinbaseOutputSchemeInactive {
        /// The index of the first such output.
        index: usize,
    },

    #[error("coinbase inputs MUST NOT exist in mempool")]
    CoinbaseInMempool,

    #[error("non-coinbase transactions MUST NOT have coinbase inputs")]
    NonCoinbaseHasCoinbaseInput,

    #[error("the tx is not coinbase, but it should be")]
    NotCoinbase,

    #[error("transaction is locked until after block height {}", _0.0)]
    LockedUntilAfterBlockHeight(block::Height),

    #[error("transaction is locked until after block time {0}")]
    #[cfg_attr(any(test, feature = "proptest-impl"), proptest(skip))]
    LockedUntilAfterBlockTime(DateTime<Utc>),

    #[error(
        "coinbase expiry {expiry_height:?} must be the same as the block {block_height:?} \
         after NU5 activation, failing transaction: {transaction_hash:?}"
    )]
    CoinbaseExpiryBlockHeight {
        expiry_height: Option<zakura_chain::block::Height>,
        block_height: zakura_chain::block::Height,
        transaction_hash: zakura_chain::transaction::Hash,
    },

    #[error("could not construct coinbase tx: {0}")]
    CoinbaseConstruction(String),

    #[error(
        "expiry {expiry_height:?} must be less than the maximum {MAX_EXPIRY_HEIGHT:?} \
         coinbase: {is_coinbase}, block: {block_height:?}, failing transaction: {transaction_hash:?}"
    )]
    MaximumExpiryHeight {
        expiry_height: zakura_chain::block::Height,
        is_coinbase: bool,
        block_height: zakura_chain::block::Height,
        transaction_hash: zakura_chain::transaction::Hash,
    },

    #[error(
        "transaction must not be mined at a block {block_height:?} \
         greater than its expiry {expiry_height:?}, failing transaction {transaction_hash:?}"
    )]
    ExpiredTransaction {
        expiry_height: zakura_chain::block::Height,
        block_height: zakura_chain::block::Height,
        transaction_hash: zakura_chain::transaction::Hash,
    },

    #[error("coinbase transaction failed subsidy validation: {0}")]
    #[cfg_attr(any(test, feature = "proptest-impl"), proptest(skip))]
    Subsidy(#[from] SubsidyError),

    #[error("transaction version number MUST be >= 4")]
    WrongVersion,

    #[error("transaction version {0} not supported by the network upgrade {1:?}")]
    UnsupportedByNetworkUpgrade(u32, zakura_chain::parameters::NetworkUpgrade),

    #[error("must have at least one input: transparent, shielded spend, or joinsplit")]
    NoInputs,

    #[error("must have at least one output: transparent, shielded output, or joinsplit")]
    NoOutputs,

    #[error("if there are no Spends or Outputs, the value balance MUST be 0.")]
    BadBalance,

    #[error("could not verify a transparent script: {0}")]
    #[cfg_attr(any(test, feature = "proptest-impl"), proptest(skip))]
    Script(#[from] zakura_script::Error),

    #[error("Sapling proof or signature verification failed")]
    SaplingVerificationFailed,

    #[error("Orchard or Ironwood Halo2 proof verification failed")]
    Halo2VerificationFailed,

    #[error("spend description cv and rk MUST NOT be of small order")]
    SmallOrder,

    // TODO: the underlying error is bellman::VerificationError, but it does not implement
    // Arbitrary as required here.
    #[error("spend proof MUST be valid given a primary input formed from the other fields except spendAuthSig: {0}")]
    Groth16(String),

    // TODO: the underlying error is io::Error, but it does not implement Clone as required here.
    #[error("Groth16 proof is malformed: {0}")]
    MalformedGroth16(String),

    /// This build cannot verify Sprout JoinSplit proofs or signatures, because it was compiled
    /// without the `sprout` feature.
    ///
    /// This is a local capability limit, not a consensus verdict: the transaction may be
    /// valid. ZIP 218 disallows JoinSplits from NU7 onward, so only pre-NU7 transactions
    /// above the last checkpoint can reach it.
    #[error("Sprout JoinSplit verification is not built: rebuild with the `sprout` feature")]
    SproutVerifierNotBuilt,

    #[error(
        "Sprout joinSplitSig MUST represent a valid signature under joinSplitPubKey of dataToBeSigned: {0}"
    )]
    // The message of an `ed25519_zebra::Error`, which only builds with the `sprout` feature
    // have.
    #[cfg_attr(any(test, feature = "proptest-impl"), proptest(skip))]
    Ed25519(String),

    #[error("Sapling bindingSig MUST represent a valid signature under the transaction binding validating key bvk of SigHash: {0}")]
    #[cfg_attr(any(test, feature = "proptest-impl"), proptest(skip))]
    RedJubjub(zakura_chain::primitives::redjubjub::Error),

    #[error("Orchard bindingSig MUST represent a valid signature under the transaction binding validating key bvk of SigHash: {0}")]
    #[cfg_attr(any(test, feature = "proptest-impl"), proptest(skip))]
    RedPallas(zakura_chain::primitives::reddsa::Error),

    #[error("could not convert an asynchronous verification error: {0}")]
    InternalDowncastError(String),

    /// The state service could not answer an input lookup. This says nothing about the
    /// transaction, so callers retry it instead of rejecting it.
    #[error("the state service could not answer an input lookup: {0}")]
    StateUnavailable(String),

    #[error("either vpub_old or vpub_new must be zero")]
    BothVPubsNonZero,

    #[error("adding to the sprout pool is disabled after Canopy")]
    DisabledAddToSproutPool,

    #[error("adding to the orchard pool is disabled after NU6.3")]
    DisabledAddToOrchardPool,

    /// Ycash (kogany), Sapling no-deposit (PQREADY plan PQ-D8, PQ-D13): from the
    /// no-deposit height a transaction's Sapling value balance must not be negative
    /// (ycashd `bad-txns-sapling-no-deposit`).
    #[error(
        "transaction adds value to the Sapling pool at or above the Sapling no-deposit height"
    )]
    SaplingNoDeposit,

    #[error("could not calculate the transaction fee")]
    IncorrectFee,

    #[error("transparent double-spend: {_0:?} is spent twice")]
    DuplicateTransparentSpend(transparent::OutPoint),

    #[error("sprout double-spend: duplicate nullifier: {_0:?}")]
    DuplicateSproutNullifier(sprout::Nullifier),

    #[error("sapling double-spend: duplicate nullifier: {_0:?}")]
    DuplicateSaplingNullifier(sapling::Nullifier),

    #[error("orchard double-spend: duplicate nullifier: {_0:?}")]
    DuplicateOrchardNullifier(orchard::Nullifier),

    #[error("ironwood double-spend: duplicate nullifier: {_0:?}")]
    DuplicateIronwoodNullifier(ironwood::Nullifier),

    #[error("must have at least one active orchard flag")]
    NotEnoughFlags,

    #[error("must have at least enable spend or enable output flag set")]
    NotEnoughIronwoodFlags,

    #[error("Orchard transactions MUST NOT have the EnableCrossAddress flag set")]
    OrchardHasEnableCrossAddress,

    #[error("could not find transparent input UTXO in the best chain or mempool")]
    TransparentInputNotFound,

    #[error("could not contextually validate transaction on best chain: {0}")]
    #[cfg_attr(any(test, feature = "proptest-impl"), proptest(skip))]
    // This error variant is at least 128 bytes
    ValidateContextError(Box<ValidateContextError>),

    /// kogany (W4-d): the mempool's vault check failed against the best chain tip's set state
    /// (ycash6 `vault::CheckTx` in `AcceptToMemoryPool`, DoS 0: it depends on the tip).
    #[error("vault rule violation in the mempool at {height:?}: {reason}")]
    VaultRejected {
        /// The C++ reject reason.
        reason: String,
        /// The next block's height, which the check ran at.
        height: zakura_chain::block::Height,
        /// kogany (W6-c): ycashd's `IsByteLevelActFailure` (`src/vault/node.cpp:517`): a
        /// malformed act no honest relay produces, scored 10; every other reason depends on the
        /// set state at this node's tip and scores 0.
        byte_level: bool,
    },

    #[error("could not validate mempool transaction lock time on best chain: {0}")]
    #[cfg_attr(any(test, feature = "proptest-impl"), proptest(skip))]
    // TODO: turn this into a typed error
    ValidateMempoolLockTimeError(String),

    #[error(
        "immature transparent coinbase spend: \
        attempt to spend {outpoint:?} at {spend_height:?}, \
        but spends are invalid before {min_spend_height:?}, \
        which is {MIN_TRANSPARENT_COINBASE_MATURITY:?} blocks \
        after it was created at {created_height:?}"
    )]
    #[non_exhaustive]
    ImmatureTransparentCoinbaseSpend {
        outpoint: transparent::OutPoint,
        spend_height: block::Height,
        min_spend_height: block::Height,
        created_height: block::Height,
    },

    #[error(
        "unshielded transparent coinbase spend: {outpoint:?} \
         must be spent in a transaction which only has shielded outputs"
    )]
    #[non_exhaustive]
    UnshieldedTransparentCoinbaseSpend {
        outpoint: transparent::OutPoint,
        min_spend_height: block::Height,
    },

    #[error(
        "failed to verify ZIP-317 transaction rules, transaction was not inserted to mempool: {0}"
    )]
    #[cfg_attr(any(test, feature = "proptest-impl"), proptest(skip))]
    Zip317(#[from] zakura_chain::transaction::zip317::Error),

    // Mempool standardness (policy) rejections, applied before script verification.
    // These are not consensus rules: the same input scripts are valid in blocks.
    #[error(
        "mempool transaction input {input_index} has a {size} byte scriptSig, \
         above the {MAX_STANDARD_SCRIPTSIG_SIZE} byte standardness limit"
    )]
    NonStandardScriptSigSize { input_index: usize, size: usize },

    #[error("mempool transaction input {input_index} has a non-push-only scriptSig")]
    NonStandardScriptSigNotPushOnly { input_index: usize },

    #[error("mempool transaction has non-standard transparent inputs")]
    NonStandardInputs,

    #[error("transaction uses an incorrect consensus branch id")]
    WrongConsensusBranchId,

    #[error(
        "mempool transaction uses the NU6.2 consensus branch id during the NU6.3 grace period"
    )]
    WrongConsensusBranchIdNu6_3GracePeriod,

    #[error("wrong tx format: tx version is ≥ 5, but `nConsensusBranchId` is missing")]
    MissingConsensusBranchId,

    #[error("Orchard action count {actions} exceeds the per-block limit of {limit}")]
    OrchardActionsExceedBlockLimit { actions: u32, limit: u32 },

    #[error("Ironwood action count {actions} exceeds the per-block limit of {limit}")]
    IronwoodActionsExceedBlockLimit { actions: u32, limit: u32 },

    #[error("Sapling spends + outputs count {ios} exceeds the per-block limit of {limit}")]
    SaplingIOsExceedBlockLimit { ios: u32, limit: u32 },

    #[error("Sprout JoinSplit count {joinsplits} exceeds the per-block limit of {limit}")]
    SproutJoinSplitsExceedBlockLimit { joinsplits: u32, limit: u32 },

    #[error(
        "shielded cost {cost} \
         (Orchard actions + Ironwood actions + Sapling spends + Sapling outputs \
         + 2 * Sprout JoinSplits) \
         exceeds the per-block global shielded budget of {limit}"
    )]
    ShieldedCostExceedsBlockBudget { cost: u32, limit: u32 },

    #[error("input/output error")]
    Io(String),

    #[error("failed to convert a slice")]
    TryFromSlice(String),

    #[error("invalid amount")]
    Amount(String),

    #[error("invalid balance")]
    Balance(String),

    #[error("Orchard proof has a non-canonical size")]
    OrchardProofSize,

    #[error("Ironwood proof has a non-canonical size")]
    IronwoodProofSize,

    #[error("unexpected error")]
    Other(String),

    /// kogany (W6-c): a vault template (V/I) input's script fails on the set state at this node's
    /// tip (`OP_CHECKSETSIG`, `OP_CHECKSETDORMANT`), which the relaying peer's tip need not share
    /// (ycash6 `AcceptToMemoryPool`'s template-input check, `src/main.cpp:2215-2234`, DoS 0,
    /// `mandatory-script-verify-flag-failed (...)`; audit 07/F-1).
    #[cfg(feature = "ycash")]
    #[error(
        "vault template input {input_index} fails on the set state at this node's tip \
         (mandatory-script-verify-flag-failed ({script_error}))"
    )]
    VaultTemplateSetState {
        input_index: usize,
        script_error: String,
    },

    /// kogany (W6-c): an input's script fails the mempool's flags but passes ycashd's mempool
    /// retry with `flags & ~STANDARD_NOT_MANDATORY_VERIFY_FLAGS` (the policy flags and
    /// `CHECKLOCKTIMEVERIFY`; W6-a finding F-4), or a vault template input fails the standard
    /// flags only: ycash6 `non-mandatory-script-verify-flag`, `REJECT_NONSTANDARD`, DoS 0.
    #[cfg(feature = "ycash")]
    #[error(
        "transaction input {input_index} did not pass standard validation \
         (non-mandatory-script-verify-flag ({script_error}))"
    )]
    NonMandatoryScriptFlag {
        input_index: usize,
        script_error: String,
    },

    /// kogany (S5): an input's script fails under the current consensus branch ID but passes
    /// under the previous epoch's (ycash6 `ContextualCheckInputs`' retry, `src/main.cpp:3060-3075`,
    /// DoS 10): the signatures were made for the old branch. Reported by the mempool only.
    #[cfg(feature = "ycash")]
    #[error("old-consensus-branch-id (Expected {expected:#010x}, found {found:#010x})")]
    OldConsensusBranchId { expected: u32, found: u32 },

    /// kogany (W6-c): a transaction the Vault rules refuse is non-standard as well, which ycashd
    /// reports first (`IsStandardTx`, outputs included, runs before `vault::CheckTx`;
    /// `REJECT_NONSTANDARD`, DoS 0). `reason` is ycashd's (`scriptpubkey`, `dust`, ...).
    #[cfg(feature = "ycash")]
    #[error("mempool transaction is non-standard: {reason}")]
    NonStandardTransaction { reason: String },

    /// kogany (W6-c): the Yellowback (YED) rule module refuses the transaction for the next
    /// block (ycash6 `MempoolCheckReason` in `AcceptToMemoryPool`, `src/main.cpp:2255-2261`):
    /// the module's state moves with the tip, so DoS 0. `reason` is the module's verdict
    /// (ycashd's reject reason is `bad-yellowback-<reason>`).
    #[cfg(feature = "ycash")]
    #[error(
        "yellowback module refuses the transaction for the next block: bad-yellowback-{reason}"
    )]
    YellowbackRejected { reason: String },

    /// kogany (Yugen M5, packages Y3, Y4): a Yugen rule refuses the transaction (ycash6
    /// `ContextualCheckTransaction`, `src/yugen/leaf.cpp`). `reason` is ycashd's reject reason
    /// verbatim; `score` its DoS score. A refusal that depends on proof bytes, which neither the
    /// txid nor the block hash covers, has `corruption_possible` (ycashd
    /// `BodyCorruption::Possible`, decision M5-D7): it is never a verdict on the block, never
    /// scored, and the body is fetched again.
    #[error("yugen rule violation: {reason}")]
    #[cfg_attr(any(test, feature = "proptest-impl"), proptest(skip))]
    YugenRejected {
        /// ycashd's reject reason (`bad-yugen-…`).
        reason: &'static str,
        /// ycashd's DoS score (0 when `corruption_possible`).
        score: u32,
        /// The refusal depends on bytes no hash covers (M5-D7).
        corruption_possible: bool,
    },
}

impl From<ValidateContextError> for TransactionError {
    fn from(err: ValidateContextError) -> Self {
        TransactionError::ValidateContextError(Box::new(err))
    }
}

impl From<zcash_transparent::builder::Error> for TransactionError {
    fn from(err: zcash_transparent::builder::Error) -> Self {
        TransactionError::CoinbaseConstruction(err.to_string())
    }
}

impl From<zcash_primitives::transaction::builder::Error<Infallible>> for TransactionError {
    fn from(err: zcash_primitives::transaction::builder::Error<Infallible>) -> Self {
        TransactionError::CoinbaseConstruction(err.to_string())
    }
}

impl From<BalanceError> for TransactionError {
    fn from(err: BalanceError) -> Self {
        TransactionError::Balance(err.to_string())
    }
}

impl From<std::io::Error> for TransactionError {
    fn from(err: std::io::Error) -> Self {
        TransactionError::Io(err.to_string())
    }
}

impl From<TryFromSliceError> for TransactionError {
    fn from(err: TryFromSliceError) -> Self {
        TransactionError::TryFromSlice(err.to_string())
    }
}

impl From<amount::Error> for TransactionError {
    fn from(err: amount::Error) -> Self {
        TransactionError::Amount(err.to_string())
    }
}

impl From<BoxError> for TransactionError {
    fn from(mut err: BoxError) -> Self {
        match err.downcast::<zakura_script::Error>() {
            Ok(e) => return TransactionError::Script(*e),
            Err(e) => err = e,
        }

        #[cfg(feature = "sprout")]
        match err.downcast::<ed25519_zebra::Error>() {
            Ok(e) => return TransactionError::Ed25519(e.to_string()),
            Err(e) => err = e,
        }
        match err.downcast::<zakura_chain::primitives::redjubjub::Error>() {
            Ok(e) => return TransactionError::RedJubjub(*e),
            Err(e) => err = e,
        }

        match err.downcast::<zakura_chain::primitives::reddsa::Error>() {
            Ok(e) => return TransactionError::RedPallas(*e),
            Err(e) => err = e,
        }

        match err.downcast::<ValidateContextError>() {
            Ok(e) => return (*e).into(),
            Err(e) => err = e,
        }

        // buffered transaction verifier service error
        match err.downcast::<TransactionError>() {
            Ok(e) => return *e,
            Err(e) => err = e,
        }

        TransactionError::InternalDowncastError(format!(
            "downcast to known transaction error type failed, original error: {err:?}",
        ))
    }
}

/// kogany (beta3 review): the ending of the mempool verifier's "the chain tip moved, retry"
/// answer. [`TransactionError::tip_moved`] writes it and [`TransactionError::is_tip_moved`] reads
/// it, so the mempool's retry (`zakurad` `mempool/state_retry.rs`) cannot lose the answer to a
/// wording change.
pub const TIP_MOVED_RETRY: &str = "the chain tip moved, retry";

impl TransactionError {
    /// kogany: the mempool verifier's answer when `state` (the vault set state, the YED state)
    /// was read at another tip than the parent of `height`: a block was committed between the
    /// two reads. It says nothing about the transaction.
    pub fn tip_moved(state: &str, height: block::Height) -> Self {
        Self::Other(format!(
            "{state} is not at the parent of height {height:?}: {TIP_MOVED_RETRY}"
        ))
    }

    /// kogany: returns true if `self` is a [`Self::tip_moved`] answer.
    pub fn is_tip_moved(&self) -> bool {
        matches!(self, Self::Other(message) if message.ends_with(TIP_MOVED_RETRY))
    }

    /// kogany: returns true if `self` is the YED module's refusal of a transaction whose
    /// evaluation failed other than by a storage failure (`yellowback-check-error`, ycash6
    /// `MempoolCheckLocked`). It says nothing about the tip, so it is refused once, never retried.
    #[cfg(feature = "ycash")]
    pub fn is_yellowback_check_error(&self) -> bool {
        matches!(
            self,
            Self::YellowbackRejected { reason } if reason == kogany_yellowback::state::CHECK_ERROR
        )
    }
}

impl TransactionError {
    /// Classify a transaction-verification failure for the body-evidence boundary.
    pub fn body_verification_class(&self) -> zakura_header_chain::BodyVerificationClass {
        use zakura_header_chain::{BodyRuleId, BodyVerificationClass, TransientBodyFailureKind};

        let consensus = |rule| BodyVerificationClass::ConsensusInvalid(BodyRuleId::new(rule));
        match self {
            Self::CoinbasePosition => consensus("transaction.coinbase_position"),
            Self::CoinbaseAfterFirst => consensus("transaction.coinbase_after_first"),
            Self::CoinbaseHasJoinSplit => consensus("transaction.coinbase_has_joinsplit"),
            Self::CoinbaseHasSpend => consensus("transaction.coinbase_has_spend"),
            Self::CoinbaseHasOutputPreHeartwood => {
                consensus("transaction.coinbase_has_output_pre_heartwood")
            }
            Self::CoinbaseHasEnableSpendsOrchard => {
                consensus("transaction.coinbase_enables_orchard_spends")
            }
            Self::CoinbaseHasEnableSpendsIronwood => {
                consensus("transaction.coinbase_enables_ironwood_spends")
            }
            Self::CoinbaseHasOrchardShieldedData => {
                consensus("transaction.coinbase_has_orchard_shielded_data")
            }
            Self::CoinbaseOutputNotPq { .. } => consensus("transaction.coinbase_output_not_pq"),
            Self::CoinbaseHasShieldedOutputPqStep2 => {
                consensus("transaction.coinbase_has_shielded_output_pq_step2")
            }
            Self::CoinbaseOutputSchemeInactive { .. } => {
                consensus("transaction.coinbase_output_scheme_inactive")
            }
            Self::CoinbaseOutputsNotDecryptable => {
                consensus("transaction.coinbase_outputs_not_decryptable")
            }
            Self::CoinbaseInMempool => {
                BodyVerificationClass::Retryable(TransientBodyFailureKind::VerifierUnavailable)
            }
            Self::NonCoinbaseHasCoinbaseInput => {
                consensus("transaction.non_coinbase_has_coinbase_input")
            }
            Self::NotCoinbase => consensus("transaction.not_coinbase"),
            Self::LockedUntilAfterBlockHeight(_) => {
                consensus("transaction.locked_until_after_block_height")
            }
            Self::LockedUntilAfterBlockTime(_) => {
                consensus("transaction.locked_until_after_block_time")
            }
            Self::CoinbaseExpiryBlockHeight { .. } => {
                consensus("transaction.coinbase_expiry_block_height")
            }
            Self::CoinbaseConstruction(_) => {
                BodyVerificationClass::Retryable(TransientBodyFailureKind::VerifierUnavailable)
            }
            Self::MaximumExpiryHeight { .. } => consensus("transaction.maximum_expiry_height"),
            Self::ExpiredTransaction { .. } => consensus("transaction.expired"),
            Self::Subsidy(_) => consensus("transaction.subsidy"),
            Self::WrongVersion => consensus("transaction.wrong_version"),
            Self::UnsupportedByNetworkUpgrade(_, _) => {
                consensus("transaction.unsupported_by_network_upgrade")
            }
            Self::NoInputs => consensus("transaction.no_inputs"),
            Self::NoOutputs => consensus("transaction.no_outputs"),
            Self::BadBalance => consensus("transaction.bad_balance"),
            Self::Script(_) => consensus("transaction.script"),
            Self::SaplingVerificationFailed => consensus("transaction.sapling_verification"),
            Self::Halo2VerificationFailed => consensus("transaction.halo2_verification"),
            Self::SmallOrder => consensus("transaction.small_order"),
            Self::Groth16(_) => consensus("transaction.groth16"),
            Self::MalformedGroth16(_) => consensus("transaction.malformed_groth16"),
            // Retryable so a build without Sprout stalls on a valid pre-NU7 JoinSplit
            // block instead of durably recording that block as invalid.
            Self::SproutVerifierNotBuilt => {
                BodyVerificationClass::Retryable(TransientBodyFailureKind::VerifierUnavailable)
            }
            Self::Ed25519(_) => consensus("transaction.ed25519"),
            Self::RedJubjub(_) => consensus("transaction.redjubjub"),
            Self::RedPallas(_) => consensus("transaction.redpallas"),
            Self::InternalDowncastError(_) | Self::StateUnavailable(_) => {
                BodyVerificationClass::Retryable(TransientBodyFailureKind::VerifierUnavailable)
            }
            Self::BothVPubsNonZero => consensus("transaction.both_vpubs_nonzero"),
            Self::DisabledAddToSproutPool => consensus("transaction.disabled_sprout_pool_add"),
            Self::DisabledAddToOrchardPool => consensus("transaction.disabled_orchard_pool_add"),
            Self::SaplingNoDeposit => consensus("transaction.sapling_no_deposit"),
            Self::IncorrectFee => consensus("transaction.incorrect_fee"),
            Self::DuplicateTransparentSpend(_) => {
                consensus("transaction.duplicate_transparent_spend")
            }
            Self::DuplicateSproutNullifier(_) => {
                consensus("transaction.duplicate_sprout_nullifier")
            }
            Self::DuplicateSaplingNullifier(_) => {
                consensus("transaction.duplicate_sapling_nullifier")
            }
            Self::DuplicateOrchardNullifier(_) => {
                consensus("transaction.duplicate_orchard_nullifier")
            }
            Self::DuplicateIronwoodNullifier(_) => {
                consensus("transaction.duplicate_ironwood_nullifier")
            }
            Self::NotEnoughFlags => consensus("transaction.orchard_flags"),
            Self::NotEnoughIronwoodFlags => consensus("transaction.ironwood_flags"),
            Self::OrchardHasEnableCrossAddress => {
                consensus("transaction.orchard_enable_cross_address")
            }
            Self::TransparentInputNotFound => {
                BodyVerificationClass::Retryable(TransientBodyFailureKind::MissingContext)
            }
            Self::ValidateContextError(error) => error.body_verification_class(),
            Self::VaultRejected { .. } => {
                BodyVerificationClass::Retryable(TransientBodyFailureKind::VerifierUnavailable)
            }
            Self::ValidateMempoolLockTimeError(_)
            | Self::Zip317(_)
            | Self::NonStandardScriptSigSize { .. }
            | Self::NonStandardScriptSigNotPushOnly { .. }
            | Self::NonStandardInputs
            | Self::WrongConsensusBranchIdNu6_3GracePeriod => {
                BodyVerificationClass::Retryable(TransientBodyFailureKind::VerifierUnavailable)
            }
            Self::WrongConsensusBranchId => consensus("transaction.wrong_consensus_branch_id"),
            Self::MissingConsensusBranchId => consensus("transaction.missing_consensus_branch_id"),
            Self::OrchardActionsExceedBlockLimit { .. } => {
                consensus("transaction.orchard_actions_exceed_block_limit")
            }
            Self::IronwoodActionsExceedBlockLimit { .. } => {
                consensus("transaction.ironwood_actions_exceed_block_limit")
            }
            Self::SaplingIOsExceedBlockLimit { .. } => {
                consensus("transaction.sapling_ios_exceed_block_limit")
            }
            Self::SproutJoinSplitsExceedBlockLimit { .. } => {
                consensus("transaction.sprout_joinsplits_exceed_block_limit")
            }
            Self::ShieldedCostExceedsBlockBudget { .. } => {
                consensus("transaction.shielded_cost_exceeds_block_budget")
            }
            Self::Io(_) | Self::TryFromSlice(_) | Self::Other(_) => {
                BodyVerificationClass::Retryable(TransientBodyFailureKind::VerifierUnavailable)
            }
            // kogany (W6-c): mempool-only verdicts at this node's tip; a block's vault and YED
            // rules fail in contextual validation instead.
            #[cfg(feature = "ycash")]
            Self::VaultTemplateSetState { .. }
            | Self::NonMandatoryScriptFlag { .. }
            | Self::OldConsensusBranchId { .. }
            | Self::NonStandardTransaction { .. }
            | Self::YellowbackRejected { .. } => {
                BodyVerificationClass::Retryable(TransientBodyFailureKind::VerifierUnavailable)
            }
            // kogany (M5-D7): a proof-dependent Yugen refusal is bad delivery, never a verdict:
            // the proofs are outside every commitment, so it proves no tampering and no score.
            Self::YugenRejected {
                corruption_possible: true,
                ..
            } => BodyVerificationClass::PayloadMismatch(
                zakura_header_chain::BodyCommitmentKind::Other("yugen_proofs"),
            ),
            Self::YugenRejected { reason, .. } => consensus(reason),
            Self::Amount(_) => consensus("transaction.amount"),
            Self::Balance(_) => consensus("transaction.balance"),
            Self::OrchardProofSize => consensus("transaction.orchard_proof_size"),
            Self::IronwoodProofSize => consensus("transaction.ironwood_proof_size"),
            Self::ImmatureTransparentCoinbaseSpend { .. } => {
                consensus("transaction.immature_transparent_coinbase_spend")
            }
            Self::UnshieldedTransparentCoinbaseSpend { .. } => {
                consensus("transaction.unshielded_transparent_coinbase_spend")
            }
        }
    }

    /// Returns a suggested misbehaviour score increment for a certain error when
    /// verifying a mempool transaction.
    pub fn mempool_misbehavior_score(&self) -> u32 {
        use TransactionError::*;

        // TODO: Adjust these values based on zcashd (#9258).
        match self {
            ImmatureTransparentCoinbaseSpend { .. }
            | UnshieldedTransparentCoinbaseSpend { .. }
            | CoinbasePosition
            | CoinbaseAfterFirst
            | CoinbaseHasJoinSplit
            | CoinbaseHasSpend
            | CoinbaseHasOutputPreHeartwood
            | CoinbaseHasEnableSpendsOrchard
            | CoinbaseHasEnableSpendsIronwood
            | CoinbaseHasOrchardShieldedData
            | CoinbaseOutputsNotDecryptable
            | CoinbaseOutputNotPq { .. }
            | CoinbaseHasShieldedOutputPqStep2
            | CoinbaseOutputSchemeInactive { .. }
            | CoinbaseInMempool
            | NonCoinbaseHasCoinbaseInput
            | CoinbaseExpiryBlockHeight { .. }
            | IncorrectFee
            | Subsidy(_)
            | WrongVersion
            | NoInputs
            | NoOutputs
            | BadBalance
            | Script(_)
            | SaplingVerificationFailed
            | Halo2VerificationFailed
            | SmallOrder
            | Groth16(_)
            | MalformedGroth16(_)
            | Ed25519(_)
            | RedJubjub(_)
            | RedPallas(_)
            | BothVPubsNonZero
            | DisabledAddToSproutPool
            | DisabledAddToOrchardPool
            | NotEnoughFlags
            | NotEnoughIronwoodFlags
            | OrchardHasEnableCrossAddress
            | OrchardProofSize
            | IronwoodProofSize
            | WrongConsensusBranchId
            | MissingConsensusBranchId
            // ZIP 218 does not specify a mempool rejection. The transaction
            // verifier rejects a transaction that exceeds a per-block limit on
            // its own, because no block can include it. The peer that sent it
            // gets the full score.
            | OrchardActionsExceedBlockLimit { .. }
            | IronwoodActionsExceedBlockLimit { .. }
            | SaplingIOsExceedBlockLimit { .. }
            | SproutJoinSplitsExceedBlockLimit { .. }
            | ShieldedCostExceedsBlockBudget { .. }
            | LockedUntilAfterBlockHeight(_)
            | LockedUntilAfterBlockTime(_) => 100,

            // NU6.2 mempool transactions are invalid under NU6.3 rules, but
            // honest peers can relay them briefly while their chain tips converge.
            WrongConsensusBranchIdNu6_3GracePeriod => 0,

            // kogany (W6-c): ycashd scores a byte-level act failure 10 and every other vault
            // or YED mempool refusal 0 (`src/main.cpp:2202,2229,2260`).
            VaultRejected {
                byte_level: true, ..
            } => 10,
            // ycashd's Sapling no-deposit refusal: DoS 0 in the mempool, because the height has
            // no branch ID and an honest peer one block behind it relays such a transaction
            // (ycash6 `src/main.cpp:1314-1320`). In a block it is DoS 100, see
            // [`Self::block_misbehavior_score`].
            SaplingNoDeposit => 0,

            // ycashd's `old-consensus-branch-id` is DoS 10 (`main.cpp:3070`).
            #[cfg(feature = "ycash")]
            OldConsensusBranchId { .. } => 10,
            #[cfg(feature = "ycash")]
            VaultTemplateSetState { .. }
            | NonMandatoryScriptFlag { .. }
            | NonStandardTransaction { .. }
            | YellowbackRejected { .. } => 0,

            // kogany (Yugen M5): ycashd's DoS score; 0 for a proof-dependent refusal (M5-D7).
            YugenRejected { score, .. } => *score,

            // TODO: Consider add peer penalty 1 if these are very old
            DuplicateTransparentSpend(_)
            | DuplicateSproutNullifier(_)
            | DuplicateSaplingNullifier(_)
            | DuplicateOrchardNullifier(_)
            | DuplicateIronwoodNullifier(_) => 0,

            // Standardness (policy) rejections must not be punished: non-standard
            // transactions are consensus-valid, and zcashd relays a reject message
            // without a DoS score for them.
            _other => 0,
        }
    }

    /// Returns a suggested misbehaviour score increment for a block that contains a transaction
    /// that fails with this error: the mempool score, except where ycashd scores the block higher.
    pub(crate) fn block_misbehavior_score(&self) -> u32 {
        match self {
            // ycashd `dosLevelConstricting` in a block (ycash6 `src/main.cpp:1321-1324`).
            Self::SaplingNoDeposit => 100,
            _other => self.mempool_misbehavior_score(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boxed_signature_errors_are_preserved() {
        let script_error: BoxError = Box::new(zakura_script::Error::ScriptInvalid);
        assert_eq!(
            TransactionError::from(script_error),
            TransactionError::Script(zakura_script::Error::ScriptInvalid)
        );

        #[cfg(feature = "sprout")]
        {
            let ed25519_error: BoxError = Box::new(ed25519_zebra::Error::InvalidSignature);
            assert_eq!(
                TransactionError::from(ed25519_error),
                TransactionError::Ed25519(ed25519_zebra::Error::InvalidSignature.to_string())
            );
        }

        let redjubjub_error: BoxError =
            Box::new(zakura_chain::primitives::redjubjub::Error::InvalidSignature);
        assert_eq!(
            TransactionError::from(redjubjub_error),
            TransactionError::RedJubjub(
                zakura_chain::primitives::redjubjub::Error::InvalidSignature
            )
        );

        let redpallas_error: BoxError =
            Box::new(zakura_chain::primitives::reddsa::Error::InvalidSignature);
        assert_eq!(
            TransactionError::from(redpallas_error),
            TransactionError::RedPallas(zakura_chain::primitives::reddsa::Error::InvalidSignature)
        );
    }

    #[test]
    fn verification_errors_have_high_misbehavior_score() {
        for error in [
            TransactionError::Script(zakura_script::Error::ScriptInvalid),
            TransactionError::SaplingVerificationFailed,
            TransactionError::Halo2VerificationFailed,
            TransactionError::Ed25519("invalid signature".to_owned()),
            TransactionError::RedJubjub(
                zakura_chain::primitives::redjubjub::Error::InvalidSignature,
            ),
            TransactionError::RedPallas(zakura_chain::primitives::reddsa::Error::InvalidSignature),
        ] {
            assert_eq!(error.mempool_misbehavior_score(), 100);
        }
    }

    #[test]
    fn duplicate_spend_errors_have_no_misbehavior_score() {
        let orchard_nullifier = orchard::Nullifier::try_from([0; 32])
            .expect("zero is a valid Pallas base-field encoding");

        for error in [
            TransactionError::DuplicateTransparentSpend(transparent::OutPoint {
                hash: [0; 32].into(),
                index: 0,
            }),
            TransactionError::DuplicateSproutNullifier([0; 32].into()),
            TransactionError::DuplicateSaplingNullifier([0; 32].into()),
            TransactionError::DuplicateOrchardNullifier(orchard_nullifier),
            TransactionError::DuplicateIronwoodNullifier(orchard_nullifier),
        ] {
            assert_eq!(error.mempool_misbehavior_score(), 0);
        }
    }
}

#[derive(Error, Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum BlockError {
    #[error(transparent)]
    InvalidHeaderEncoding(#[from] zakura_header_chain::HeaderEncodingError),

    #[error("block contains invalid transactions")]
    Transaction(#[from] TransactionError),

    #[error("block has no transactions")]
    NoTransactions,

    #[error("block has mismatched merkle root")]
    BadMerkleRoot {
        actual: zakura_chain::block::merkle::Root,
        expected: zakura_chain::block::merkle::Root,
    },

    #[error("block contains duplicate transactions")]
    DuplicateTransaction,

    /// kogany: the transaction Merkle tree pairs two equal nodes (CVE-2012-2459), so another
    /// transaction list has the same root and the same block hash. The body is at fault, never
    /// the block hash (ycashd `bad-txns-duplicate`, `BodyCorruption::Possible`).
    #[cfg(feature = "ycash")]
    #[error("block's transaction Merkle tree pairs two equal nodes")]
    MutatedMerkleTree,

    #[error("block {0:?} is already in present in the state {1:?}")]
    AlreadyInChain(zakura_chain::block::Hash, zakura_state::KnownBlock),

    #[error("invalid block {0:?}: missing block height")]
    MissingHeight(zakura_chain::block::Hash),

    #[error("invalid block height {0:?} in {1:?}: greater than the maximum height {2:?}")]
    MaxHeight(
        zakura_chain::block::Height,
        zakura_chain::block::Hash,
        zakura_chain::block::Height,
    ),

    #[error("invalid difficulty threshold in block header {0:?} {1:?}")]
    InvalidDifficulty(zakura_chain::block::Height, zakura_chain::block::Hash),

    #[error("block {0:?} has a difficulty threshold {2:?} that is easier than the {3:?} difficulty limit {4:?}, hash: {1:?}")]
    TargetDifficultyLimit(
        zakura_chain::block::Height,
        zakura_chain::block::Hash,
        zakura_chain::work::difficulty::ExpandedDifficulty,
        zakura_chain::parameters::Network,
        zakura_chain::work::difficulty::ExpandedDifficulty,
    ),

    #[error(
        "block {0:?} on {3:?} has a hash {1:?} that is easier than its difficulty threshold {2:?}"
    )]
    DifficultyFilter(
        zakura_chain::block::Height,
        zakura_chain::block::Hash,
        zakura_chain::work::difficulty::ExpandedDifficulty,
        zakura_chain::parameters::Network,
    ),

    #[error("transaction has wrong consensus branch id for block network upgrade")]
    WrongTransactionConsensusBranchId,

    #[error(
        "block {height:?} {hash:?} has {sigops} legacy transparent signature operations, \
         but the limit is {MAX_BLOCK_SIGOPS}"
    )]
    TooManyTransparentSignatureOperations {
        height: zakura_chain::block::Height,
        hash: zakura_chain::block::Hash,
        sigops: u32,
    },

    #[error("summing miner fees for block {height:?} {hash:?} failed: {source:?}")]
    SummingMinerFees {
        height: zakura_chain::block::Height,
        hash: zakura_chain::block::Hash,
        source: amount::Error,
    },

    #[error("unexpected error occurred: {0}")]
    Other(String),
}

impl From<SubsidyError> for BlockError {
    fn from(err: SubsidyError) -> BlockError {
        BlockError::Transaction(TransactionError::Subsidy(err))
    }
}

impl From<amount::Error> for BlockError {
    fn from(e: amount::Error) -> Self {
        Self::from(SubsidyError::from(e))
    }
}

impl BlockError {
    /// Returns `true` if this is definitely a duplicate request.
    /// Some duplicate requests might not be detected, and therefore return `false`.
    pub fn is_duplicate_request(&self) -> bool {
        matches!(self, BlockError::AlreadyInChain(..))
    }

    /// Returns a suggested misbehaviour score increment for a certain error.
    pub(crate) fn misbehavior_score(&self) -> u32 {
        use BlockError::*;

        match self {
            InvalidHeaderEncoding(_)
            | MissingHeight(_)
            | MaxHeight(_, _, _)
            | InvalidDifficulty(_, _)
            | TargetDifficultyLimit(_, _, _, _, _)
            | DifficultyFilter(_, _, _, _)
            | NoTransactions
            | BadMerkleRoot { .. }
            | WrongTransactionConsensusBranchId
            | TooManyTransparentSignatureOperations { .. } => 100,
            Transaction(err) => err.block_misbehavior_score(),
            // kogany: a mutated body is its supplier's, as a body off its Merkle root.
            #[cfg(feature = "ycash")]
            MutatedMerkleTree => 100,
            _other => 0,
        }
    }
}
