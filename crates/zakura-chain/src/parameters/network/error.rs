//! Error types for `ParametersBuilder`.

use std::{ops::Range, path::PathBuf};

use thiserror::Error;

use crate::{
    block::Height,
    parameters::subsidy::{FundingStreamReceiver, SubsidyError},
};

/// An error that can occur when building `Parameters` using `ParametersBuilder`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ParametersBuilderError {
    #[error("cannot use reserved network name '{network_name}' as configured Testnet name, reserved names: {reserved_names:?}")]
    #[non_exhaustive]
    ReservedNetworkName {
        network_name: String,
        reserved_names: Vec<&'static str>,
    },

    #[error("network name {network_name} is too long, must be {max_length} characters or less")]
    #[non_exhaustive]
    NetworkNameTooLong {
        network_name: String,
        max_length: usize,
    },

    #[error("network name must include only alphanumeric characters or '_'")]
    #[non_exhaustive]
    InvalidCharacter,

    #[error("network magic should be distinct from reserved network magics")]
    #[non_exhaustive]
    ReservedNetworkMagic,

    #[error("configured genesis hash must parse")]
    #[non_exhaustive]
    InvalidGenesisHash,

    #[error(
        "activation heights on ParametersBuilder must not be set after setting funding streams"
    )]
    #[non_exhaustive]
    LockFundingStreams,

    #[error("activation height must be valid")]
    #[non_exhaustive]
    InvalidActivationHeight,

    #[error("Height(0) is reserved for the `Genesis` upgrade")]
    #[non_exhaustive]
    InvalidHeightZero,

    #[error("network upgrades must be activated in order specified by the protocol")]
    #[non_exhaustive]
    OutOfOrderUpgrades,

    #[error("the Ycash network upgrade can only be scheduled in a `ycash` build")]
    #[non_exhaustive]
    YcashUpgradeNeedsYcashBuild,

    #[error("The Vault upgrade requires Sapling active at or below its height (quantum spec R-A3: the vault opcodes are defined for v4 transactions only)")]
    #[non_exhaustive]
    VaultWithoutSapling,

    #[error("NU5..NU6.2 cannot be scheduled together with the Vault upgrade (quantum spec R-A3; this node builds V1 history-tree leaves in the Vault epoch)")]
    #[non_exhaustive]
    VaultWithNu5OrLater,

    #[error("The PQREADY upgrade requires Sapling active at or below its height (quantum spec R-A3: OP_CHECKPQSIG is defined for v4 transactions only)")]
    #[non_exhaustive]
    PqReadyWithoutSapling,

    #[error("NU5..NU6.2 cannot be scheduled together with the PQREADY upgrade (quantum spec R-A3; this node builds V1 history-tree leaves in the PQREADY epoch)")]
    #[non_exhaustive]
    PqReadyWithNu5OrLater,

    #[error("The Vault upgrade requires PQREADY active at or below its height (vault owners are post-quantum keys)")]
    #[non_exhaustive]
    VaultWithoutPqReady,

    #[error("The post-quantum coinbase height (step 1) requires PQREADY active at or below it")]
    #[non_exhaustive]
    PqCoinbaseStep1BelowPqReady,

    #[error("The post-quantum-only coinbase height (step 2) requires a post-quantum coinbase height (step 1)")]
    #[non_exhaustive]
    PqCoinbaseStep2WithoutStep1,

    #[error("The post-quantum-only coinbase height (step 2) must be above the post-quantum coinbase height (step 1)")]
    #[non_exhaustive]
    PqCoinbaseStep2NotAboveStep1,

    #[error("The post-quantum-only coinbase height (step 2) must not be below the end of the development-fund mandate")]
    #[non_exhaustive]
    PqCoinbaseStep2BelowYdfMandateEnd,

    #[error("The post-quantum-only coinbase height (step 2) must not be at a height that still requires the founders' reward (before the Ycash upgrade)")]
    #[non_exhaustive]
    PqCoinbaseStep2UnderFoundersReward,

    #[error("The Sapling no-deposit height requires a post-quantum-only coinbase height (step 2)")]
    #[non_exhaustive]
    SaplingNoDepositWithoutStep2,

    #[error("The Sapling no-deposit height must not be below the post-quantum-only coinbase height (step 2)")]
    #[non_exhaustive]
    SaplingNoDepositBelowStep2,

    #[error("The Sapling no-deposit height requires Yugen active at or below it")]
    #[non_exhaustive]
    SaplingNoDepositWithoutYugen,

    #[error("The Bonsai height requires PQREADY active at or below it")]
    #[non_exhaustive]
    PqBonsaiWithoutPqReady,

    #[error(
        "The first-use height of the post-quantum features requires PQREADY active at or below it"
    )]
    #[non_exhaustive]
    PqFeaturesUseWithoutPqReady,

    #[error("pq_bonsai_height, pq_features_use_height and pq_features_protocol_version must be at most 2147483647")]
    #[non_exhaustive]
    PqFeaturesOutOfRange,

    #[error("the Yugen network upgrade can only be scheduled in a `yugen` build")]
    #[non_exhaustive]
    YugenUpgradeNeedsYugenBuild,

    #[error("The Yugen upgrade requires Vault active at or below its height")]
    #[non_exhaustive]
    YugenWithoutVault,

    #[error("The Yugen activation height must be a multiple of 16 (spec 0.5.1 §2)")]
    #[non_exhaustive]
    YugenHeightOffGrid,

    #[error("The Yugen pool cap schedule of this network is malformed")]
    #[non_exhaustive]
    YugenPoolCapMalformed,

    #[error("difficulty limits are valid expanded values")]
    #[non_exhaustive]
    InvaildDifficultyLimits,

    #[error("halving interval on ParametersBuilder must not be set after setting funding streams")]
    #[non_exhaustive]
    HalvingIntervalAfterFundingStreams,

    #[error("halving interval must be positive and fit in i64 as both target seconds and post-Blossom blocks")]
    #[non_exhaustive]
    InvalidHalvingInterval,

    #[error("NU7 halving interval must produce a positive reissuance fraction")]
    #[non_exhaustive]
    InvalidReissuanceFraction,

    #[error(
        "cannot derive the NSM seed at {seed_height:?}, because its scheduled issuance is invalid: {source}"
    )]
    #[non_exhaustive]
    InvalidDerivedNsmSeedSchedule {
        seed_height: Height,
        #[source]
        source: SubsidyError,
    },

    #[error(
        "cannot derive the NSM seed at {seed_height:?}: scheduled issuance \
         {scheduled_issuance} exceeds MAX_MONEY; configure an explicit \
         initial_nsm_value_balance or change the subsidy schedule"
    )]
    #[non_exhaustive]
    DerivedNsmSeedExceedsMaxMoney {
        seed_height: Height,
        scheduled_issuance: u128,
    },

    #[error("checkpoints file format must be valid")]
    #[non_exhaustive]
    InvalidCheckpointsFormat,

    #[error("must parse checkpoints")]
    #[non_exhaustive]
    FailedToParseDefaultCheckpoint,

    #[error("could not read file at configured checkpoints file path: {path_buf:?}")]
    #[non_exhaustive]
    FailedToReadCheckpointFile { path_buf: PathBuf },

    #[error("could not parse checkpoints at the provided path: {path_buf:?}, err: {err}")]
    #[non_exhaustive]
    FailedToParseCheckpointFile { path_buf: PathBuf, err: String },

    #[error("configured checkpoints must be valid")]
    #[non_exhaustive]
    InvalidCustomCheckpoints,

    #[error("first checkpoint hash must match genesis hash")]
    #[non_exhaustive]
    CheckpointGenesisMismatch,

    #[error(
        "checkpoints must be provided for block heights below the mandatory checkpoint height"
    )]
    #[non_exhaustive]
    InsufficientCheckpointCoverage,

    #[error(
        "funding stream address {address} for receiver {receiver:?} must be a P2SH address, \
         because the funding stream consensus rule only accepts P2SH outputs"
    )]
    #[non_exhaustive]
    FundingStreamAddressNotP2SH {
        receiver: FundingStreamReceiver,
        address: String,
    },

    #[error(
        "configured funding stream ranges must not overlap: stream {first_index} {first_range:?} \
         overlaps stream {second_index} {second_range:?}"
    )]
    #[non_exhaustive]
    OverlappingFundingStreams {
        first_index: usize,
        first_range: Range<Height>,
        second_index: usize,
        second_range: Range<Height>,
    },

    #[error(
        "slow start interval {slow_start_interval:?} must divide the block subsidy limit into \
         a rate that is a multiple of five, because the founders reward is an exact fifth of \
         the block subsidy"
    )]
    #[non_exhaustive]
    IndivisibleFoundersReward { slow_start_interval: Height },

    #[error("lockbox disbursement address {address} must parse as a transparent address: {err}")]
    #[non_exhaustive]
    InvalidLockboxDisbursementAddress { address: String, err: String },

    #[error(
        "lockbox disbursement address {address} must be a P2SH address, because the lockbox \
         disbursement consensus rule only accepts P2SH outputs"
    )]
    #[non_exhaustive]
    LockboxDisbursementAddressNotP2SH { address: String },

    #[error(
        "the configured lockbox disbursement amounts must sum to a valid amount, because the \
         deferred pool balance is calculated from their total"
    )]
    #[non_exhaustive]
    InvalidLockboxDisbursementTotal,
}
