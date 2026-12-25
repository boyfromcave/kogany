//! Types and implementation for Testnet consensus parameters

use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    sync::{Arc, OnceLock},
};

// kogany: the `ycash` profile reads neither the Zcash mainnet funding streams nor its founders.
#[cfg_attr(feature = "ycash", allow(unused_imports))]
use crate::{
    amount::{Amount, NonNegative, MAX_MONEY},
    block::{self, Height, HeightDiff},
    parameters::{
        checkpoint::list::{CheckpointList, TESTNET_CHECKPOINT_LIST},
        constants::{magics, SLOW_START_INTERVAL, SLOW_START_SHIFT},
        network::error::ParametersBuilderError,
        network_upgrade::{TESTNET_ACTIVATION_HEIGHTS, TESTNET_MAX_TIME_START_HEIGHT},
        subsidy::{
            constants::mainnet,
            constants::testnet,
            constants::{
                BLOSSOM_POW_TARGET_SPACING_RATIO, FUNDING_STREAM_RECEIVER_DENOMINATOR,
                MAX_BLOCK_SUBSIDY, POST_BLOSSOM_HALVING_INTERVAL, PRE_BLOSSOM_HALVING_INTERVAL,
                REVISION_2_FUNDING_STREAMS_INDEX,
            },
            funding_stream_address_period, scheduled_issuance_zatoshis, FundingStreamReceiver,
            FundingStreamRecipient, FundingStreams, ParameterSubsidy,
        },
        Network, NetworkKind, NetworkUpgrade,
    },
    serialization::SerializationError,
    transparent,
    work::difficulty::{ExpandedDifficulty, U256},
};

use super::magic::Magic;

/// Reserved network names that should not be allowed for configured Testnets.
pub const RESERVED_NETWORK_NAMES: [&str; 6] = [
    "Mainnet",
    "Testnet",
    "Regtest",
    "MainnetKind",
    "TestnetKind",
    "RegtestKind",
];

/// Maximum length for a configured network name.
pub const MAX_NETWORK_NAME_LENGTH: usize = 30;

/// The block hash of the Regtest genesis block, `zcash-cli -regtest getblockhash 0`
const REGTEST_GENESIS_HASH: &str =
    "029f11d80ef9765602235e1bc9727e3eb6ba20839319f761fee920d63401e327";

/// The block hash of the Testnet genesis block, `zcash-cli -testnet getblockhash 0`
const TESTNET_GENESIS_HASH: &str =
    "05a60a92d99d85997cce3b87616c089f6124d7342af37106edc76126334a2c38";

/// The halving height interval in the regtest is 6 hours.
/// [zcashd regtest halving interval](https://github.com/zcash/zcash/blob/v5.10.0/src/consensus/params.h#L252)
const PRE_BLOSSOM_REGTEST_HALVING_INTERVAL: HeightDiff = 144;

/// Configurable funding stream recipient for configured Testnets.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct ConfiguredFundingStreamRecipient {
    /// Funding stream receiver, see [`FundingStreams::recipients`] for more details.
    pub receiver: FundingStreamReceiver,
    /// The numerator for each funding stream receiver category, see [`FundingStreamRecipient::numerator`] for more details.
    pub numerator: u64,
    /// Addresses for the funding stream recipient, see [`FundingStreamRecipient::addresses`] for more details.
    pub addresses: Option<Vec<String>>,
}

impl ConfiguredFundingStreamRecipient {
    /// Creates a new [`ConfiguredFundingStreamRecipient`] with the provided receiver and default
    /// values for other fields.
    #[cfg(any(test, feature = "proptest-impl"))]
    pub fn new_for(receiver: FundingStreamReceiver) -> Self {
        use FundingStreamReceiver::*;
        match receiver {
            Ecc => Self {
                receiver: Ecc,
                numerator: 7,
                addresses: Some(
                    testnet::FUNDING_STREAM_ECC_ADDRESSES
                        .map(ToString::to_string)
                        .to_vec(),
                ),
            },
            ZcashFoundation => Self {
                receiver: ZcashFoundation,
                numerator: 5,
                addresses: Some(
                    testnet::FUNDING_STREAM_ZF_ADDRESSES
                        .map(ToString::to_string)
                        .to_vec(),
                ),
            },
            MajorGrants => Self {
                receiver: MajorGrants,
                numerator: 8,
                addresses: Some(
                    testnet::FUNDING_STREAM_MG_ADDRESSES
                        .map(ToString::to_string)
                        .to_vec(),
                ),
            },
            Deferred => Self {
                receiver,
                numerator: 0,
                addresses: None,
            },
        }
    }

    /// Converts a [`ConfiguredFundingStreamRecipient`] to a [`FundingStreamReceiver`] and [`FundingStreamRecipient`].
    pub fn into_recipient(self) -> (FundingStreamReceiver, FundingStreamRecipient) {
        (
            self.receiver,
            FundingStreamRecipient::new(self.numerator, self.addresses.unwrap_or_default()),
        )
    }
}

/// Configurable one-time lockbox disbursement recipients for configured Testnets.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct ConfiguredLockboxDisbursement {
    /// The expected address for the lockbox disbursement output
    pub address: String,
    /// The expected disbursement amount
    pub amount: Amount<NonNegative>,
}

/// Configurable funding streams for configured Testnets.
#[derive(Serialize, Deserialize, Clone, Default, Debug)]
#[serde(deny_unknown_fields)]
pub struct ConfiguredFundingStreams {
    /// Start and end height for funding streams see [`FundingStreams::height_range`] for more details.
    pub height_range: Option<std::ops::Range<Height>>,
    /// Funding stream recipients, see [`FundingStreams::recipients`] for more details.
    pub recipients: Option<Vec<ConfiguredFundingStreamRecipient>>,
}

impl From<&FundingStreams> for ConfiguredFundingStreams {
    fn from(value: &FundingStreams) -> Self {
        Self {
            height_range: Some(value.height_range().clone()),
            recipients: Some(
                value
                    .recipients()
                    .iter()
                    .map(|(receiver, recipient)| ConfiguredFundingStreamRecipient {
                        receiver: *receiver,
                        numerator: recipient.numerator(),
                        addresses: Some(
                            recipient
                                .addresses()
                                .iter()
                                .map(ToString::to_string)
                                .collect(),
                        ),
                    })
                    .collect(),
            ),
        }
    }
}

impl From<(transparent::Address, Amount<NonNegative>)> for ConfiguredLockboxDisbursement {
    fn from((address, amount): (transparent::Address, Amount<NonNegative>)) -> Self {
        Self {
            address: address.to_string(),
            amount,
        }
    }
}

impl From<&BTreeMap<Height, NetworkUpgrade>> for ConfiguredActivationHeights {
    fn from(activation_heights: &BTreeMap<Height, NetworkUpgrade>) -> Self {
        let mut configured_activation_heights = ConfiguredActivationHeights::default();

        for (height, network_upgrade) in activation_heights {
            let field = match network_upgrade {
                NetworkUpgrade::BeforeOverwinter => {
                    &mut configured_activation_heights.before_overwinter
                }
                NetworkUpgrade::Overwinter => &mut configured_activation_heights.overwinter,
                NetworkUpgrade::Sapling => &mut configured_activation_heights.sapling,
                NetworkUpgrade::Ycash => &mut configured_activation_heights.ycash,
                NetworkUpgrade::Blossom => &mut configured_activation_heights.blossom,
                NetworkUpgrade::Heartwood => &mut configured_activation_heights.heartwood,
                NetworkUpgrade::Canopy => &mut configured_activation_heights.canopy,
                NetworkUpgrade::Shadow => &mut configured_activation_heights.shadow,
                NetworkUpgrade::PqReady => &mut configured_activation_heights.pqready,
                NetworkUpgrade::Vault => &mut configured_activation_heights.vault,
                NetworkUpgrade::Yugen => &mut configured_activation_heights.yugen,
                NetworkUpgrade::Nu5 => &mut configured_activation_heights.nu5,
                NetworkUpgrade::Nu6 => &mut configured_activation_heights.nu6,
                NetworkUpgrade::Nu6_1 => &mut configured_activation_heights.nu6_1,
                NetworkUpgrade::Nu6_2 => &mut configured_activation_heights.nu6_2,
                NetworkUpgrade::Nu6_3 => &mut configured_activation_heights.nu6_3,
                NetworkUpgrade::Nu7 => &mut configured_activation_heights.nu7,
                #[cfg(zcash_unstable = "zfuture")]
                NetworkUpgrade::ZFuture => &mut configured_activation_heights.zfuture,
                NetworkUpgrade::Genesis => continue,
            };

            *field = Some(height.0)
        }

        // kogany (Yugen M5 Y2): a Vault collapsed into Yugen's height has no key of its own;
        // it is active there (`Network::vault_activation_height`), so it is configured there.
        if configured_activation_heights.vault.is_none() {
            configured_activation_heights.vault = configured_activation_heights.yugen;
        }
        // kogany: likewise a PQREADY collapsed into Vault's height: it is active there
        // (`Network::pqready_activation_height`), and the builder refuses a Vault without a
        // PQREADY height, so it is configured there.
        if configured_activation_heights.pqready.is_none() {
            configured_activation_heights.pqready = configured_activation_heights.vault;
        }

        configured_activation_heights
    }
}

impl From<BTreeMap<Height, NetworkUpgrade>> for ConfiguredActivationHeights {
    fn from(value: BTreeMap<Height, NetworkUpgrade>) -> Self {
        Self::from(&value)
    }
}

impl ConfiguredFundingStreams {
    /// Converts a [`ConfiguredFundingStreams`] to a [`FundingStreams`], using the provided default values
    /// if `height_range` or `recipients` are None.
    ///
    /// # Panics
    ///
    /// If a default is required but was not passed
    fn convert_with_default(
        self,
        default_funding_streams: Option<FundingStreams>,
    ) -> FundingStreams {
        let height_range = self.height_range.unwrap_or_else(|| {
            default_funding_streams
                .as_ref()
                .expect("default required")
                .height_range()
                .clone()
        });

        let recipients = self
            .recipients
            .map(|recipients| {
                // Recipients are keyed by receiver, so a repeated receiver would silently
                // replace the earlier entry, and the numerator check below would only see
                // the last one. Reject the ambiguous configuration instead.
                let mut seen_receivers = HashSet::new();
                for recipient in &recipients {
                    assert!(
                        seen_receivers.insert(recipient.receiver),
                        "funding stream receiver {:?} must not be configured more than once \
                         in the same funding stream",
                        recipient.receiver
                    );
                }

                recipients
                    .into_iter()
                    .map(ConfiguredFundingStreamRecipient::into_recipient)
                    .collect()
            })
            .unwrap_or_else(|| {
                default_funding_streams
                    .as_ref()
                    .expect("default required")
                    .recipients()
                    .clone()
            });

        assert!(
            height_range.start <= height_range.end,
            "funding stream end height must be above start height"
        );

        let funding_streams = FundingStreams::new(height_range.clone(), recipients);

        // check that sum of receiver numerators is valid.
        //
        // The numerators are operator-supplied, so sum them with checked arithmetic: a
        // wrapping sum can land back inside the valid range, and the check below would
        // then accept numerators that make every block subsidy calculation fail.
        let sum_numerators: u64 = funding_streams
            .recipients()
            .values()
            .try_fold(0u64, |sum, recipient| {
                sum.checked_add(recipient.numerator())
            })
            .expect("sum of funding stream numerators must not overflow");

        assert!(
            sum_numerators <= FUNDING_STREAM_RECEIVER_DENOMINATOR,
            "sum of funding stream numerators must not be \
         greater than denominator of {FUNDING_STREAM_RECEIVER_DENOMINATOR}"
        );

        funding_streams
    }

    /// Converts the [`ConfiguredFundingStreams`] to a [`FundingStreams`].
    ///
    /// # Panics
    ///
    /// If `height_range` is None.
    #[cfg(test)]
    pub fn into_funding_streams_unchecked(self) -> FundingStreams {
        let height_range = self.height_range.expect("must have height range");
        let recipients = self
            .recipients
            .into_iter()
            .flat_map(|recipients| {
                recipients
                    .into_iter()
                    .map(ConfiguredFundingStreamRecipient::into_recipient)
            })
            .collect();

        FundingStreams::new(height_range, recipients)
    }
}

/// Returns the number of funding stream address periods there are for the provided network and height range.
fn num_funding_stream_addresses_required_for_height_range(
    height_range: &std::ops::Range<Height>,
    network: &Network,
) -> usize {
    1i64.checked_add(funding_stream_address_period(
        height_range
            .end
            .previous()
            .expect("end height must be above start height and genesis height"),
        network,
    ))
    .expect("no overflow should happen in this sum")
    .checked_sub(funding_stream_address_period(height_range.start, network))
    .expect("no overflow should happen in this sub")
    .try_into()
    .expect("a funding stream height range must not have a negative number of periods")
}

/// Checks that the provided [`FundingStreams`] has sufficient recipient addresses for the
/// funding stream address period of the provided [`Network`].
fn check_funding_stream_address_period(funding_streams: &FundingStreams, network: &Network) {
    let expected_min_num_addresses = num_funding_stream_addresses_required_for_height_range(
        funding_streams.height_range(),
        network,
    );

    for (&receiver, recipient) in funding_streams.recipients() {
        if receiver == FundingStreamReceiver::Deferred {
            // The `Deferred` receiver doesn't need any addresses.
            continue;
        }

        let num_addresses = recipient.addresses().len();
        assert!(
            num_addresses >= expected_min_num_addresses,
            "recipients must have a sufficient number of addresses for height range, \
             minimum num addresses required: {expected_min_num_addresses}, only {num_addresses} were provided.\
             receiver: {receiver:?}, recipient: {recipient:?}"
        );

        for address in recipient.addresses() {
            assert_eq!(
                address.network_kind(),
                NetworkKind::Testnet,
                "configured funding stream addresses must be for Testnet"
            );
        }
    }
}

/// Rejects overlapping funding stream ranges, because [`Network::funding_streams`] returns only
/// the first matching stream and would silently ignore every later match.
fn check_funding_stream_ranges_do_not_overlap(
    funding_streams: &[FundingStreams],
) -> Result<(), ParametersBuilderError> {
    for (first_index, first) in funding_streams.iter().enumerate() {
        for (second_index, second) in funding_streams.iter().enumerate().skip(first_index + 1) {
            let first_range = first.height_range();
            let second_range = second.height_range();

            if first_range.start < second_range.end && second_range.start < first_range.end {
                return Err(ParametersBuilderError::OverlappingFundingStreams {
                    first_index,
                    first_range: first_range.clone(),
                    second_index,
                    second_range: second_range.clone(),
                });
            }
        }
    }

    Ok(())
}

/// Checks that every funding stream recipient address in the provided [`FundingStreams`]
/// is a P2SH address.
///
/// The funding stream consensus rule only accepts P2SH outputs, so block validation
/// panics when an expected funding stream address is any other type. Rejecting those
/// addresses here surfaces the problem when the network is configured, rather than at
/// the activation height of the stream.
fn check_funding_stream_address_types(
    funding_streams: &FundingStreams,
) -> Result<(), ParametersBuilderError> {
    for (&receiver, recipient) in funding_streams.recipients() {
        if receiver == FundingStreamReceiver::Deferred {
            // The `Deferred` receiver has no addresses, and pays no outputs.
            continue;
        }

        for address in recipient.addresses() {
            if !address.is_script_hash() {
                return Err(ParametersBuilderError::FundingStreamAddressNotP2SH {
                    receiver,
                    address: address.to_string(),
                });
            }
        }
    }

    Ok(())
}

/// Checks that every configured NU6.1 one-time lockbox disbursement can be paid: each address
/// parses and is a P2SH address, and the amounts sum to a valid amount.
///
/// [`Parameters::lockbox_disbursements()`] parses these addresses with an `expect`, and the
/// disbursement consensus rule only accepts P2SH outputs, so an address that does not parse
/// or is not P2SH crashes block validation at the NU6.1 activation height.
/// [`Parameters::lockbox_disbursement_total_amount()`] sums the amounts with an `expect`, so
/// a total above the money supply crashes the deferred pool balance calculation. Checking
/// both here surfaces the problem when the network is configured.
///
/// The address network kind is deliberately not checked: a P2SH script is the address hash
/// alone, so a Mainnet P2SH address and a Testnet one with the same hash pay the same script.
fn check_lockbox_disbursements(
    lockbox_disbursements: &[(String, Amount<NonNegative>)],
) -> Result<(), ParametersBuilderError> {
    let mut total = Amount::<NonNegative>::zero();

    for (address, amount) in lockbox_disbursements {
        let parsed: transparent::Address = address.parse().map_err(|err: SerializationError| {
            ParametersBuilderError::InvalidLockboxDisbursementAddress {
                address: address.clone(),
                err: err.to_string(),
            }
        })?;

        if !parsed.is_script_hash() {
            return Err(ParametersBuilderError::LockboxDisbursementAddressNotP2SH {
                address: address.clone(),
            });
        }

        total = (total + *amount)
            .map_err(|_| ParametersBuilderError::InvalidLockboxDisbursementTotal)?;
    }

    Ok(())
}

/// Checks that an omitted NSM seed is bounded for every possible valid monetary-pool total.
///
/// The derived seed subtracts the issued supply, which is non-negative, from the cumulative
/// schedule. Bounding the schedule at the seed height therefore guarantees that the result
/// cannot exceed the existing `Amount` representation.
fn check_derived_nsm_seed_schedule(network: &Network) -> Result<(), ParametersBuilderError> {
    let Network::Testnet(params) = network else {
        return Ok(());
    };
    if params.configured_initial_nsm_value_balance().is_some() {
        return Ok(());
    }
    let Some(seed_height) = NetworkUpgrade::Nu7
        .activation_height(network)
        .and_then(|activation| activation.previous().ok())
    else {
        return Ok(());
    };

    let scheduled_issuance =
        scheduled_issuance_zatoshis(seed_height, network).map_err(|source| {
            ParametersBuilderError::InvalidDerivedNsmSeedSchedule {
                seed_height,
                source,
            }
        })?;
    if scheduled_issuance > u128::from(MAX_MONEY.unsigned_abs()) {
        return Err(ParametersBuilderError::DerivedNsmSeedExceedsMaxMoney {
            seed_height,
            scheduled_issuance,
        });
    }

    Ok(())
}

/// The divisor used to calculate the founders reward from the block subsidy.
///
/// The founders reward is 20% of the block subsidy, calculated with exact division.
const FOUNDERS_REWARD_DIVISOR: u64 = 5;

/// Checks that the founders reward is an exact fifth of the block subsidy at every height
/// that pays it.
///
/// `founders_reward()` divides the block subsidy by five and panics on a remainder, and the
/// slow start rate is the block subsidy limit divided by the configured slow start interval,
/// truncated. An interval that leaves a remainder modulo five therefore crashes block
/// validation at the first block that pays a founders reward.
fn check_founders_reward_is_exact(network: &Network) -> Result<(), ParametersBuilderError> {
    let slow_start_interval = network.slow_start_interval();

    // The founders reward is paid below both the first halving and Canopy, and the genesis
    // block does not pay one. If either boundary is at or below the first block, or the slow
    // start ends there, no block uses a slow start subsidy to pay a founders reward.
    let canopy_height = NetworkUpgrade::Canopy
        .activation_height(network)
        .unwrap_or(Height::MAX);
    if slow_start_interval <= Height(1) || canopy_height <= Height(1) {
        return Ok(());
    }

    // For a configured Testnet, `height_for_first_halving()` derives the height from the
    // Blossom activation height and panics when the network has none, so check for Blossom
    // first. `activation_height()` falls back to the next configured upgrade, so Blossom is
    // only absent when every configured upgrade precedes it, which also leaves Canopy absent.
    // `mandatory_checkpoint_height()` already panics on such a network later in
    // `to_network()`, so this guard is unreachable today; it keeps this check from being the
    // one that panics if that height ever becomes fallible.
    if NetworkUpgrade::Blossom.activation_height(network).is_none()
        || network.height_for_first_halving() <= Height(1)
    {
        return Ok(());
    }

    // Every slow start subsidy is a multiple of this rate, and the first block pays exactly
    // one or two of them, so the rate itself must divide evenly by five.
    //
    // Subsidies above the slow start interval are the block subsidy limit, optionally divided
    // by the Blossom spacing ratio, and both of those constants divide evenly by five.
    let slow_start_rate = MAX_BLOCK_SUBSIDY / u64::from(slow_start_interval);

    if !slow_start_rate.is_multiple_of(FOUNDERS_REWARD_DIVISOR) {
        return Err(ParametersBuilderError::IndivisibleFoundersReward {
            slow_start_interval,
        });
    }

    Ok(())
}

/// kogany: the Vault upgrade's schedule refusals, ycashd's start-up check
/// (`ycash6 src/init.cpp:1541-1565`, upgrade plan U-26 / quantum spec R-A3).
///
/// With Vault scheduled, Sapling must be active at or below it (the vault opcodes are defined
/// over the ZIP-243 sighash of v4 transactions), and no upgrade from NU5 on may be scheduled at
/// all (v5 is invalid under Vault, and Vault's history-tree leaves are V1). The second rule also
/// means Vault can never be collapsed into a later upgrade at the same height (kogany plan §2.2).
///
/// Sapling's height is its own, else the first of the upgrades from Sapling to Canopy that is
/// scheduled: Zakura's implicit activation, and ycashd's `-nuparams` back-fill, which fills
/// Sapling from any higher upgrade except Vault (`ycash6 src/init.cpp:1529-1537`).
fn check_vault_schedule(
    vault: Option<u32>,
    sapling_to_canopy: &[Option<u32>],
    nu5_and_later: &[Option<u32>],
) -> Result<(), ParametersBuilderError> {
    let Some(vault) = vault else {
        return Ok(());
    };
    let sapling = sapling_to_canopy.iter().find_map(|&height| height);
    if !sapling.is_some_and(|sapling| sapling <= vault) {
        return Err(ParametersBuilderError::VaultWithoutSapling);
    }
    if nu5_and_later.iter().any(Option::is_some) {
        return Err(ParametersBuilderError::VaultWithNu5OrLater);
    }
    Ok(())
}

/// kogany: the PQREADY upgrade's schedule refusals, ycashd's start-up check for
/// `UPGRADE_PQREADY` (`ycash6 src/init.cpp`, after the Vault check).
///
/// PQREADY carries what Vault's two refusals protect: `OP_CHECKPQSIG` is defined over the
/// ZIP-243 sighash of v4 transactions, and the epoch's history-tree leaves are V1. So with
/// PQREADY scheduled, Sapling must be active at or below it and no upgrade from NU5 on may be
/// scheduled. And Vault needs PQREADY at or below its height (vault owners are post-quantum
/// keys): a Vault with no PQREADY height, or with a PQREADY above it, is refused, as ycashd
/// refuses it. Equal heights are a schedule (the epoch is then Vault's, and PQREADY has no key of
/// its own). Only Regtest reads a Vault without a PQREADY height as PQREADY at the same height
/// ([`ConfiguredActivationHeights::for_regtest`], ycashd's `-nuparams` rule); the heights reach
/// this check after that.
fn check_pqready_schedule(
    pqready: Option<u32>,
    vault: Option<u32>,
    sapling_to_canopy: &[Option<u32>],
    nu5_and_later: &[Option<u32>],
) -> Result<(), ParametersBuilderError> {
    if let Some(pqready) = pqready {
        let sapling = sapling_to_canopy.iter().find_map(|&height| height);
        if !sapling.is_some_and(|sapling| sapling <= pqready) {
            return Err(ParametersBuilderError::PqReadyWithoutSapling);
        }
        if nu5_and_later.iter().any(Option::is_some) {
            return Err(ParametersBuilderError::PqReadyWithNu5OrLater);
        }
    }
    if vault.is_some_and(|vault| !pqready.is_some_and(|pqready| pqready <= vault)) {
        return Err(ParametersBuilderError::VaultWithoutPqReady);
    }
    Ok(())
}

/// kogany: the PQ coinbase steps' schedule refusals (pqready plan PQ-D22, decision record
/// "mining rewards move to post-quantum transparent addresses", section 1):
///
/// - a step 1 height needs PQREADY at or below it (the exemption names a script that only
///   PQREADY makes spendable);
/// - a step 2 height needs a step 1 height, strictly below it (the span between them is the
///   grace period, and it is never empty).
///
/// `pqready` is the PQREADY height as [`check_pqready_schedule`] accepted it. On Regtest an
/// unset step 1 has already been read as the PQREADY height
/// ([`Parameters::new_regtest`]). The texts are ycashd's `InitError` texts
/// (`ycash6 src/init.cpp`). Two more refusals need the network:
/// [`check_pq_coinbase_schedule_of`].
fn check_pq_coinbase_schedule(
    step1: Option<u32>,
    step2: Option<u32>,
    pqready: Option<u32>,
) -> Result<(), ParametersBuilderError> {
    if let Some(step1) = step1 {
        if !pqready.is_some_and(|pqready| pqready <= step1) {
            return Err(ParametersBuilderError::PqCoinbaseStep1BelowPqReady);
        }
    }
    if let Some(step2) = step2 {
        let Some(step1) = step1 else {
            return Err(ParametersBuilderError::PqCoinbaseStep2WithoutStep1);
        };
        if step2 <= step1 {
            return Err(ParametersBuilderError::PqCoinbaseStep2NotAboveStep1);
        }
    }
    Ok(())
}

/// kogany: Regtest only (pqready plan PQ-D22, ycashd `init.cpp`): an unset PQ coinbase step 1
/// height is the PQREADY height. Step 2 has no default on any network. A Zcash build has no step
/// heights and gets none here.
fn with_regtest_pq_coinbase_step1(
    heights: ConfiguredActivationHeights,
) -> ConfiguredActivationHeights {
    #[cfg(feature = "ycash")]
    {
        ConfiguredActivationHeights {
            pq_coinbase_step1: heights.pq_coinbase_step1.or(heights.pqready),
            ..heights
        }
    }
    #[cfg(not(feature = "ycash"))]
    {
        heights
    }
}

/// kogany: every PQ coinbase schedule refusal, on a network's final parameters (ycashd
/// `InitError`, `ycash6 src/init.cpp`, which asks them "on every network's final parameters").
/// Asked by the Testnet and Regtest builders once the network exists, and for the compiled
/// Mainnet parameters by a test and, at build time, by
/// `ycash::compiled_pq_coinbase_schedule_is_valid`. In ycashd's order:
///
/// 1. the three order refusals of [`check_pq_coinbase_schedule`], with the network's PQREADY
///    height ([`Network::pqready_activation_height`]);
/// 2. a step 2 height is not below the end of the development-fund mandate. Below it the
///    consensus rules ask every coinbase for a fund output that pays a P2SH or P2PKH script
///    (`ydf_reward_is_valid`), which step 2 refuses, so no coinbase would be valid at such a
///    height. Every public network's mandate has ended;
/// 3. a step 2 height is not one where the founders' reward of before the Ycash upgrade is
///    still required (ycashd: Ycash not active at the height, and the height at or below the
///    last founders' reward height, the block before the first halving). Its output pays a
///    P2SH script, so no coinbase would be valid there either. Reachable only on a Regtest or
///    a configured Testnet without the Ycash upgrade.
///
/// A Zcash build has no fund and no step heights, and nothing is asked.
pub(crate) fn check_pq_coinbase_schedule_of(
    network: &Network,
) -> Result<(), ParametersBuilderError> {
    #[cfg(feature = "ycash")]
    {
        use crate::parameters::{subsidy::height_for_halving, ycash::ydf};
        let height = |height: Option<Height>| height.map(|height| height.0);
        check_pq_coinbase_schedule(
            height(network.pq_coinbase_step1_height()),
            height(network.pq_coinbase_step2_height()),
            height(network.pqready_activation_height()),
        )?;
        if let Some(step2) = network.pq_coinbase_step2_height() {
            if step2 < ydf::ydf_mandate_end_height(network) {
                return Err(ParametersBuilderError::PqCoinbaseStep2BelowYdfMandateEnd);
            }
            // ycashd: `!NetworkUpgradeActive(step2, UPGRADE_YCASH) && step2 <=
            // GetLastFoundersRewardBlockHeight(step2)`. A network with no first halving has no
            // last founders' reward height below any step 2.
            if !ydf::is_ycash_active(network, step2)
                && height_for_halving(1, network).is_none_or(|halving| step2 < halving)
            {
                return Err(ParametersBuilderError::PqCoinbaseStep2UnderFoundersReward);
            }
        }
    }
    #[cfg(not(feature = "ycash"))]
    let _ = network;
    Ok(())
}

/// kogany: the Sapling no-deposit height's schedule refusals (PQREADY plan PQ-D8, PQ-D13;
/// cross-line contract rule 5, doc/yugen-node.md "Sapling no-deposit" in ycash6), on a
/// network's final parameters, as ycashd's `InitError`s (`ycash6 src/init.cpp`) in its order:
///
/// 1. a no-deposit height with no step 2 height of the PQ coinbase rule (until step 2 a
///    legacy coinbase coin can only be spent into Sapling, so closing Sapling would strand it);
/// 2. a no-deposit height below step 2;
/// 3. a no-deposit height with no Yugen height, or below it (below Yugen, Sapling is the
///    only shielded pool to move to).
///
/// Equal heights are allowed (`W = B`, `W = Y`). Node-local schedule validation, not
/// consensus. A Zcash build has no such height and nothing is asked.
pub(crate) fn check_sapling_no_deposit_schedule_of(
    network: &Network,
) -> Result<(), ParametersBuilderError> {
    check_sapling_no_deposit_schedule(
        network.sapling_no_deposit_height(),
        network.pq_coinbase_step2_height(),
        network.yugen_activation_height(),
    )
}

/// kogany: the three refusals of [`check_sapling_no_deposit_schedule_of`], on the heights
/// alone: `no_deposit` (W), `step2` (B) and `yugen` (Y).
pub(crate) fn check_sapling_no_deposit_schedule(
    no_deposit: Option<Height>,
    step2: Option<Height>,
    yugen: Option<Height>,
) -> Result<(), ParametersBuilderError> {
    let Some(no_deposit) = no_deposit else {
        return Ok(());
    };
    let Some(step2) = step2 else {
        return Err(ParametersBuilderError::SaplingNoDepositWithoutStep2);
    };
    if no_deposit < step2 {
        return Err(ParametersBuilderError::SaplingNoDepositBelowStep2);
    }
    if !yugen.is_some_and(|yugen| yugen <= no_deposit) {
        return Err(ParametersBuilderError::SaplingNoDepositWithoutYugen);
    }
    Ok(())
}

/// kogany: the schedule refusals of the post-quantum features of beta7 (shared signatures, Falcon
/// multisig, Bonsai), on a network's final parameters, as ycashd's `InitError`s in its order
/// (`ycash6 src/main.cpp` `PQFeatureParamsError`): the Bonsai height, then the first-use height,
/// needs PQREADY active at or below it.
///
/// ycashd's third refusal, a peer minimum above the version the node advertises, cannot arise from
/// a configuration on either line; here `Version::min_remote_for_height` (`zakura-network`)
/// asserts it. A Zcash build has none of these heights and nothing is asked.
pub(crate) fn check_pq_features_schedule_of(
    network: &Network,
) -> Result<(), ParametersBuilderError> {
    let has_pqready = |from: Height| network.is_pqready_active(from);
    if network.pq_bonsai_height().is_some_and(|h| !has_pqready(h)) {
        return Err(ParametersBuilderError::PqBonsaiWithoutPqReady);
    }
    if network
        .pq_features_use_height()
        .is_some_and(|h| !has_pqready(h))
    {
        return Err(ParametersBuilderError::PqFeaturesUseWithoutPqReady);
    }
    Ok(())
}

/// kogany (Yugen M5 Y2): Yugen's anchor grid (yugen-spec 0.5.1 section 2, ycash6
/// `yugen::ANCHOR_GRID`); the activation height must lie on it.
const YUGEN_ANCHOR_GRID: u32 = 16;

/// kogany (Yugen M5 Y2): the Yugen upgrade's schedule refusals, ycashd's start-up checks
/// (`ycash6 src/init.cpp`, "Yugen (doc/yugen-node.md, activation)"):
///
/// - Yugen requires Vault active at or below its height (an explicit Vault height: Vault is
///   never back-filled);
/// - its height is a multiple of 16, the anchor grid.
///
/// With Vault's own refusals this also keeps NU5..NU7 off any Yugen schedule. Vault and Yugen at
/// one height collapse into Yugen's key (one upgrade per height), and
/// [`Network::vault_activation_height`](crate::parameters::Network::vault_activation_height)
/// reads Vault as active there.
fn check_yugen_schedule(
    yugen: Option<u32>,
    vault: Option<u32>,
) -> Result<(), ParametersBuilderError> {
    let Some(yugen) = yugen else {
        return Ok(());
    };
    if !vault.is_some_and(|vault| vault <= yugen) {
        return Err(ParametersBuilderError::YugenWithoutVault);
    }
    if yugen % YUGEN_ANCHOR_GRID != 0 {
        return Err(ParametersBuilderError::YugenHeightOffGrid);
    }
    Ok(())
}

/// Configurable activation heights for Regtest and configured Testnets.
#[derive(Serialize, Deserialize, Default, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct ConfiguredActivationHeights {
    /// Activation height for `BeforeOverwinter` network upgrade.
    pub before_overwinter: Option<u32>,
    /// Activation height for `Overwinter` network upgrade.
    pub overwinter: Option<u32>,
    /// Activation height for `Sapling` network upgrade.
    pub sapling: Option<u32>,
    /// Activation height for the `Ycash` network upgrade. Only a `ycash` build accepts one.
    #[serde(rename = "Ycash", default, skip_serializing_if = "Option::is_none")]
    pub ycash: Option<u32>,
    /// Activation height for `Blossom` network upgrade.
    pub blossom: Option<u32>,
    /// Activation height for `Heartwood` network upgrade.
    pub heartwood: Option<u32>,
    /// Activation height for `Canopy` network upgrade.
    pub canopy: Option<u32>,
    /// Activation height for the testnet shadow fork (`UPGRADE_SHADOW`, H_S + 1).
    ///
    /// Only testnet-yb-slow and testnet-legacy set it. The branch id is per network, not this height.
    #[serde(rename = "Shadow", default, skip_serializing_if = "Option::is_none")]
    pub shadow: Option<u32>,
    /// Activation height for the Ycash `PQREADY` network upgrade (branch ID `0x50515231`,
    /// ycashd's `-nuparams=50515231:<h>`). Default `None`: Regtest never back-fills it. Where
    /// Vault is configured and this is not, Regtest reads PQREADY at Vault's height and every
    /// other network is refused, as by ycashd.
    #[serde(rename = "PQReady", default, skip_serializing_if = "Option::is_none")]
    pub pqready: Option<u32>,
    /// Activation height for the Ycash `Vault` network upgrade (branch ID `0x6d5b7a31`, ycashd's
    /// `-nuparams=6d5b7a31:<h>`). Default `None`: Regtest never back-fills it.
    #[serde(rename = "Vault", default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<u32>,
    /// Activation height for the Ycash `Yugen` network upgrade (branch ID `0x59474e30`, ycashd's
    /// `-nuparams=59474e30:<h>`). Default `None`: Regtest never back-fills it. Only a `yugen`
    /// build accepts one; it needs Vault at or below it and a multiple of 16.
    #[serde(rename = "Yugen", default, skip_serializing_if = "Option::is_none")]
    pub yugen: Option<u32>,
    /// kogany: the post-quantum Falcon height (ycashd `-pqfalconheight=<h>`, `-pqfalcon=1` = 0;
    /// ycash6 `Consensus::Params::pqFalconHeight`), from which `OP_CHECKPQSIG` admits scheme 0x02
    /// (FN-DSA-512) where PQREADY is active. Not a network upgrade: no branch ID, no place in the
    /// upgrade order, and 0 is a valid value. The toml key is the harness's
    /// (`activation_heights.pq_falcon_height`). `None` keeps the network's default: 0 on a
    /// configured Testnet (a `ycash` build), never on Regtest. Only a `ycash` build accepts one.
    #[serde(
        rename = "pq_falcon_height",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub pq_falcon: Option<u32>,
    /// kogany: the PQ coinbase step 1 height (pqready plan PQ-D4, PQ-D22), from which a
    /// transaction that spends a coinbase output paying a coinbase-eligible post-quantum script
    /// is exempt from the forced-shielding rule. Not a network upgrade: no branch ID, no place in
    /// the upgrade order. Never below the PQREADY height. `None` on Regtest reads as the PQREADY
    /// height; `None` on any other network is never. Only a `ycash` build accepts one.
    #[serde(
        rename = "pq_coinbase_step1_height",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub pq_coinbase_step1: Option<u32>,
    /// kogany: the PQ coinbase step 2 height (pqready plan PQ-D5, PQ-D22), from which every
    /// coinbase output with a non-zero value pays a coinbase-eligible post-quantum script, a
    /// coinbase has no Sapling output, and no coinbase output is under the forced-shielding rule.
    /// Not a network upgrade. Strictly above the step 1 height, and refused without one. `None`
    /// is never, on every network. Only a `ycash` build accepts one.
    #[serde(
        rename = "pq_coinbase_step2_height",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub pq_coinbase_step2: Option<u32>,
    /// kogany: the Sapling no-deposit height (PQREADY plan PQ-D8, PQ-D13; ycash6
    /// `nSaplingNoDepositHeight`, doc/yugen-node.md "Sapling no-deposit"), from which a
    /// transaction whose Sapling value balance is negative is invalid. Not a network upgrade: no
    /// branch ID, no epoch. Refused without a step 2 height or below it, and without a Yugen
    /// height or below it. `None` is never, on every network. Regtest only (ycashd's
    /// `-saplingnodepositheight`); only a `ycash` build accepts one.
    #[serde(
        rename = "sapling_no_deposit_height",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub sapling_no_deposit: Option<u32>,
    /// kogany: the Bonsai height (ycash6 `Consensus::Params::pqBonsaiHeight`,
    /// `-pqbonsaiheight`), from which `OP_CHECKPQSIG` admits scheme 0x03. Not a network upgrade.
    /// Refused below the PQREADY height or without one. `None` is never. Regtest only; only a
    /// `ycash` build accepts one.
    #[serde(
        rename = "pq_bonsai_height",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub pq_bonsai: Option<u32>,
    /// kogany: the first-use height of shared post-quantum signatures, Falcon multisig and Bonsai
    /// (ycash6 `nPQFeaturesUseHeight`, `-pqfeaturesuseheight`). Policy, never part of a block's
    /// verdict. Refused below the PQREADY height or without one. `None` and 0: none, and no peer
    /// minimum. Regtest only; only a `ycash` build accepts one.
    #[serde(
        rename = "pq_features_use_height",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub pq_features_use: Option<u32>,
    /// kogany: the peer protocol version of those features (ycash6 `nPQFeaturesProtocolVersion`,
    /// `-pqfeaturesprotocolversion`): advertised at once if above the node's own, and asked of
    /// peers from the tip below the first-use height. `None` and 0: none. Regtest only; only a
    /// `ycash` build accepts one.
    #[serde(
        rename = "pq_features_protocol_version",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub pq_features_protocol_version: Option<u32>,
    /// Activation height for `NU5` network upgrade.
    #[serde(rename = "NU5")]
    pub nu5: Option<u32>,
    /// Activation height for `NU6` network upgrade.
    #[serde(rename = "NU6")]
    pub nu6: Option<u32>,
    /// Activation height for `NU6.1` network upgrade.
    #[serde(rename = "NU6.1")]
    pub nu6_1: Option<u32>,
    /// Activation height for `NU6.2` network upgrade.
    #[serde(rename = "NU6.2")]
    pub nu6_2: Option<u32>,
    /// Activation height for `NU6.3` network upgrade.
    #[serde(rename = "NU6.3")]
    pub nu6_3: Option<u32>,
    /// Activation height for `NU7` network upgrade.
    #[serde(rename = "NU7")]
    pub nu7: Option<u32>,
    /// Activation height for `ZFuture` network upgrade.
    #[serde(rename = "ZFuture")]
    #[cfg(zcash_unstable = "zfuture")]
    pub zfuture: Option<u32>,
}

impl ConfiguredActivationHeights {
    /// Converts a [`ConfiguredActivationHeights`] to one that uses the default values for Regtest where
    /// no activation heights are specified.
    fn for_regtest(self) -> Self {
        let Self {
            before_overwinter,
            overwinter,
            sapling,
            ycash,
            blossom,
            heartwood,
            canopy,
            shadow,
            pqready,
            vault,
            yugen,
            pq_falcon,
            pq_coinbase_step1,
            pq_coinbase_step2,
            sapling_no_deposit,
            pq_bonsai,
            pq_features_use,
            pq_features_protocol_version,
            nu5,
            nu6,
            nu6_1,
            nu6_2,
            nu6_3,
            nu7,
            #[cfg(zcash_unstable = "zfuture")]
            zfuture,
        } = self;

        #[cfg(not(feature = "ycash"))]
        let (overwinter, sapling, ycash, blossom, heartwood, canopy, shadow, pqready, vault, yugen) = {
            let overwinter = overwinter.or(before_overwinter).or(Some(1));
            let sapling = sapling.or(overwinter);
            let blossom = blossom.or(sapling);
            let heartwood = heartwood.or(blossom);
            let canopy = canopy.or(heartwood);
            (
                overwinter, sapling, ycash, blossom, heartwood, canopy, shadow, pqready, vault,
                yugen,
            )
        };

        // kogany (Y13, KY-34, lead architect 2026-11-29): ycash6's regtest rule (`init.cpp`
        // after `-nuparams`). With at least one height configured, every unset upgrade takes the
        // height of the next upgrade above it, walking down from the last; PQREADY, Vault, Shadow
        // and Yugen are filled the same way but never lend their height to the upgrades below them
        // (Vault activates without NU5 .. NU6.2, Yugen needs an explicit Vault; a Vault without a
        // PQREADY height implies PQREADY at Vault's height, below).
        // ycash6's order is Canopy, NU5, NU6, NU6.1, NU6.2, Shadow, PQREADY, Vault, Yugen,
        // ZFuture; kogany's NU6.3 and NU7
        // sit above NU6.2. A list ycash6 cannot express (nothing configured, or a Zcash-only
        // upgrade: NU6.3, NU7, ZFuture, BeforeOverwinter) keeps Zakura's rule (Overwinter at 1,
        // then each of Sapling .. Canopy from the one below); with nothing configured ycash6
        // would activate nothing.
        #[cfg(feature = "ycash")]
        #[allow(unused_mut)]
        let (
            mut overwinter,
            mut sapling,
            mut ycash,
            mut blossom,
            mut heartwood,
            mut canopy,
            mut shadow,
            mut pqready,
            mut vault,
            mut yugen,
            mut nu5,
            mut nu6,
            mut nu6_1,
            mut nu6_2,
            mut nu6_3,
            mut nu7,
        ) = (
            overwinter, sapling, ycash, blossom, heartwood, canopy, shadow, pqready, vault, yugen,
            nu5, nu6, nu6_1, nu6_2, nu6_3, nu7,
        );
        #[cfg(all(feature = "ycash", zcash_unstable = "zfuture"))]
        let mut zfuture = zfuture;
        #[cfg(feature = "ycash")]
        {
            // A list ycash6's `-nuparams` can express: at least one of its upgrades, none of
            // kogany's Zcash-only ones (NU6.3, NU7, ZFuture, BeforeOverwinter).
            let ycash6_list = [
                overwinter, sapling, ycash, blossom, heartwood, canopy, shadow, pqready, vault,
                yugen, nu5, nu6, nu6_1, nu6_2,
            ]
            .iter()
            .any(Option::is_some);
            #[cfg(zcash_unstable = "zfuture")]
            let zcash_only = zfuture.is_some();
            #[cfg(not(zcash_unstable = "zfuture"))]
            let zcash_only = false;
            let configured = ycash6_list
                && !zcash_only
                && before_overwinter.is_none()
                && nu6_3.is_none()
                && nu7.is_none();
            if configured {
                // Highest upgrade first; `true` marks an upgrade that lends its height below.
                let order: Vec<(&mut Option<u32>, bool)> = vec![
                    #[cfg(zcash_unstable = "zfuture")]
                    (&mut zfuture, true),
                    (&mut yugen, false),
                    (&mut vault, false),
                    (&mut pqready, false),
                    (&mut shadow, false),
                    (&mut nu7, true),
                    (&mut nu6_3, true),
                    (&mut nu6_2, true),
                    (&mut nu6_1, true),
                    (&mut nu6, true),
                    (&mut nu5, true),
                    (&mut canopy, true),
                    (&mut heartwood, true),
                    (&mut blossom, true),
                    (&mut ycash, true),
                    (&mut sapling, true),
                    (&mut overwinter, true),
                ];
                let mut carry = None;
                for (height, lends) in order {
                    if height.is_none() {
                        *height = carry;
                    }
                    if lends {
                        carry = *height;
                    }
                }
            } else {
                overwinter = overwinter.or(before_overwinter).or(Some(1));
                sapling = sapling.or(overwinter);
                blossom = blossom.or(sapling);
                heartwood = heartwood.or(blossom);
                canopy = canopy.or(heartwood);
            }
        }

        // kogany: Regtest only, ycash6's rule after the `-nuparams` walk (`init.cpp`): a Vault
        // height with no PQREADY height implies PQREADY at the same height, so a list that names
        // only Vault keeps meaning what it meant before the split (the epoch there is Vault's).
        // Every other network is refused by `check_pqready_schedule`.
        let pqready = pqready.or(vault);

        Self {
            before_overwinter,
            overwinter,
            sapling,
            ycash,
            blossom,
            heartwood,
            canopy,
            shadow,
            pqready,
            vault,
            yugen,
            pq_falcon,
            pq_coinbase_step1,
            pq_coinbase_step2,
            sapling_no_deposit,
            pq_bonsai,
            pq_features_use,
            pq_features_protocol_version,
            nu5,
            nu6,
            nu6_1,
            nu6_2,
            nu6_3,
            nu7,
            #[cfg(zcash_unstable = "zfuture")]
            zfuture,
        }
    }

    /// Returns every configured activation height, in upgrade order.
    fn heights(&self) -> Vec<u32> {
        [
            self.before_overwinter,
            self.overwinter,
            self.sapling,
            self.ycash,
            self.blossom,
            self.heartwood,
            self.canopy,
            self.shadow,
            self.pqready,
            self.vault,
            self.yugen,
            self.nu5,
            self.nu6,
            self.nu6_1,
            self.nu6_2,
            self.nu6_3,
            self.nu7,
            #[cfg(zcash_unstable = "zfuture")]
            self.zfuture,
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// Returns these activation heights, with any upgrade they omit taken from `base`.
    fn or(self, base: Self) -> Self {
        Self {
            before_overwinter: self.before_overwinter.or(base.before_overwinter),
            overwinter: self.overwinter.or(base.overwinter),
            sapling: self.sapling.or(base.sapling),
            ycash: self.ycash.or(base.ycash),
            blossom: self.blossom.or(base.blossom),
            heartwood: self.heartwood.or(base.heartwood),
            canopy: self.canopy.or(base.canopy),
            shadow: self.shadow.or(base.shadow),
            pqready: self.pqready.or(base.pqready),
            vault: self.vault.or(base.vault),
            yugen: self.yugen.or(base.yugen),
            pq_falcon: self.pq_falcon.or(base.pq_falcon),
            pq_coinbase_step1: self.pq_coinbase_step1.or(base.pq_coinbase_step1),
            pq_coinbase_step2: self.pq_coinbase_step2.or(base.pq_coinbase_step2),
            sapling_no_deposit: self.sapling_no_deposit.or(base.sapling_no_deposit),
            pq_bonsai: self.pq_bonsai.or(base.pq_bonsai),
            pq_features_use: self.pq_features_use.or(base.pq_features_use),
            pq_features_protocol_version: self
                .pq_features_protocol_version
                .or(base.pq_features_protocol_version),
            nu5: self.nu5.or(base.nu5),
            nu6: self.nu6.or(base.nu6),
            nu6_1: self.nu6_1.or(base.nu6_1),
            nu6_2: self.nu6_2.or(base.nu6_2),
            nu6_3: self.nu6_3.or(base.nu6_3),
            nu7: self.nu7.or(base.nu7),
            #[cfg(zcash_unstable = "zfuture")]
            zfuture: self.zfuture.or(base.zfuture),
        }
    }
}

/// Configurable checkpoints, either a path to a checkpoints file, a "default" keyword to indicate
/// that Zebra should use the default Testnet checkpoints, or a list of block heights and hashes.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(untagged)]
pub enum ConfiguredCheckpoints {
    /// A boolean indicating whether Zebra should use the default Testnet checkpoints.
    Default(bool),
    /// A path to a checkpoints file to be used as Zebra's checkpoints.
    Path(std::path::PathBuf),
    /// Directly configured block heights and hashes to be used as Zebra's checkpoints.
    HeightsAndHashes(Vec<(block::Height, block::Hash)>),
}

impl<'de> serde::Deserialize<'de> for ConfiguredCheckpoints {
    /// Dispatches on the value's type instead of buffering it like `#[serde(untagged)]`.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct CheckpointsVisitor;

        impl<'de> serde::de::Visitor<'de> for CheckpointsVisitor {
            type Value = ConfiguredCheckpoints;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a boolean, a checkpoints file path, or heights and hashes")
            }

            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(ConfiguredCheckpoints::Default(value))
            }

            fn visit_str<E: serde::de::Error>(self, path: &str) -> Result<Self::Value, E> {
                Ok(ConfiguredCheckpoints::Path(path.into()))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                seq: A,
            ) -> Result<Self::Value, A::Error> {
                serde::Deserialize::deserialize(serde::de::value::SeqAccessDeserializer::new(seq))
                    .map(ConfiguredCheckpoints::HeightsAndHashes)
            }
        }

        deserializer.deserialize_any(CheckpointsVisitor)
    }
}

impl Default for ConfiguredCheckpoints {
    fn default() -> Self {
        Self::Default(false)
    }
}

impl From<Arc<CheckpointList>> for ConfiguredCheckpoints {
    fn from(value: Arc<CheckpointList>) -> Self {
        Self::HeightsAndHashes(value.iter_cloned().collect())
    }
}

impl From<bool> for ConfiguredCheckpoints {
    fn from(value: bool) -> Self {
        Self::Default(value)
    }
}

/// Builder for the [`Parameters`] struct.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParametersBuilder {
    /// The name of this network to be used by the `Display` trait impl.
    network_name: String,
    /// The network magic, acts as an identifier for the network.
    network_magic: Magic,
    /// The genesis block hash
    genesis_hash: block::Hash,
    /// The network upgrade activation heights for this network, see [`Parameters::activation_heights`] for more details.
    activation_heights: BTreeMap<Height, NetworkUpgrade>,
    /// Slow start interval for this network
    slow_start_interval: Height,
    /// Funding streams for this network
    funding_streams: Vec<FundingStreams>,
    /// Whether each funding stream in `funding_streams` inherited its height range from the
    /// built-in Testnet funding streams. Only an inherited Revision 2 range moves with NU7,
    /// see [`FundingStreams::with_nu7_adjusted_end_height`].
    inherited_funding_stream_ranges: Vec<bool>,
    /// A flag indicating whether to allow changes to fields that affect
    /// the funding stream address period.
    should_lock_funding_stream_address_period: bool,
    /// Target difficulty limit for this network
    target_difficulty_limit: ExpandedDifficulty,
    /// A flag for disabling proof-of-work checks when Zebra is validating blocks
    disable_pow: bool,
    /// Optional local activation height for the MTP-plus-90-minutes rule.
    max_block_time_start_height: Option<Height>,
    /// Whether to allow transactions with transparent outputs to spend coinbase outputs,
    /// similar to `fCoinbaseMustBeShielded` in zcashd.
    should_allow_unshielded_coinbase_spends: bool,
    /// The pre-Blossom halving interval for this network
    pre_blossom_halving_interval: HeightDiff,
    /// The post-Blossom halving interval for this network
    post_blossom_halving_interval: HeightDiff,
    /// Expected one-time lockbox disbursement outputs in NU6.1 activation block coinbase for this network
    lockbox_disbursements: Vec<(String, Amount<NonNegative>)>,
    /// Checkpointed block hashes and heights for this network.
    checkpoints: Arc<CheckpointList>,
    /// Height at which the soft-fork to temporarily disable Orchard in transactions activates
    temporary_orchard_disabling_soft_fork_height: Option<Height>,
    /// The configured NSM reissuance start height, see [`Parameters::test_nsm_reissuance_height`].
    #[cfg(any(test, feature = "proptest-impl"))]
    test_nsm_reissuance_height: Option<Height>,
    /// The NSM value balance immediately before NU7, see
    /// [`Parameters::initial_nsm_value_balance`].
    initial_nsm_value_balance: Option<Amount<NonNegative>>,
    /// kogany: the Falcon height, see [`Parameters::pq_falcon_height`].
    pq_falcon_height: Option<Height>,
    /// kogany: the PQ coinbase step 1 height, see [`Parameters::pq_coinbase_step1_height`].
    pq_coinbase_step1_height: Option<Height>,
    /// kogany: the PQ coinbase step 2 height, see [`Parameters::pq_coinbase_step2_height`].
    pq_coinbase_step2_height: Option<Height>,
    /// kogany: the Sapling no-deposit height, see
    /// [`Parameters::sapling_no_deposit_height`].
    sapling_no_deposit_height: Option<Height>,
    /// kogany: the Bonsai height, see [`Parameters::pq_bonsai_height`].
    pq_bonsai_height: Option<Height>,
    /// kogany: the first-use height, see [`Parameters::pq_features_use_height`].
    pq_features_use_height: Option<Height>,
    /// kogany: the peer version, see [`Parameters::pq_features_protocol_version`].
    pq_features_protocol_version: u32,
    /// kogany: the Yugen pool cap schedule, see [`Parameters::yugen_pool_cap_schedule`].
    yugen_pool_cap: Vec<crate::parameters::yugen_pool_cap::PoolCapEntry>,
}

impl Default for ParametersBuilder {
    /// Creates a [`ParametersBuilder`] with all of the default Testnet parameters except `network_name`.
    fn default() -> Self {
        Self {
            network_name: "UnknownTestnet".to_string(),
            #[cfg(not(feature = "ycash"))]
            network_magic: magics::TESTNET,
            // The `ycash` profile's default testnet is the re-forked testnet's `fast` profile.
            #[cfg(feature = "ycash")]
            network_magic: crate::parameters::ycash::magics::TESTNET_FAST,
            // # Correctness
            //
            // `Genesis` network upgrade activation height must always be 0
            activation_heights: TESTNET_ACTIVATION_HEIGHTS.iter().cloned().collect(),
            genesis_hash: TESTNET_GENESIS_HASH
                .parse()
                .expect("hard-coded hash parses"),
            slow_start_interval: SLOW_START_INTERVAL,
            // Testnet PoWLimit is defined as `2^251 - 1` on page 73 of the protocol specification:
            // <https://zips.z.cash/protocol/protocol.pdf>
            //
            // The PoWLimit must be converted into a compact representation before using it
            // to perform difficulty filter checks (see https://github.com/zcash/zips/pull/417).
            target_difficulty_limit: ExpandedDifficulty::from((U256::one() << 251) - 1)
                .to_compact()
                .to_expanded()
                .expect("difficulty limits are valid expanded values"),
            disable_pow: false,
            max_block_time_start_height: None,
            // Ycash has no ZIP 207/214 funding streams (lane B §1 row 6).
            #[cfg(not(feature = "ycash"))]
            funding_streams: testnet::FUNDING_STREAMS.clone(),
            #[cfg(not(feature = "ycash"))]
            inherited_funding_stream_ranges: vec![true; testnet::FUNDING_STREAMS.len()],
            #[cfg(feature = "ycash")]
            funding_streams: Vec::new(),
            #[cfg(feature = "ycash")]
            inherited_funding_stream_ranges: Vec::new(),
            should_lock_funding_stream_address_period: false,
            pre_blossom_halving_interval: PRE_BLOSSOM_HALVING_INTERVAL,
            post_blossom_halving_interval: POST_BLOSSOM_HALVING_INTERVAL,
            should_allow_unshielded_coinbase_spends: false,
            #[cfg(not(feature = "ycash"))]
            lockbox_disbursements: testnet::NU6_1_LOCKBOX_DISBURSEMENTS
                .iter()
                .map(|(addr, amount)| (addr.to_string(), *amount))
                .collect(),
            // Ycash has no NU6.1 lockbox.
            #[cfg(feature = "ycash")]
            lockbox_disbursements: Vec::new(),
            checkpoints: TESTNET_CHECKPOINT_LIST.clone(),
            #[cfg(not(feature = "ycash"))]
            temporary_orchard_disabling_soft_fork_height: Some(
                super::TESTNET_TEMPORARY_ORCHARD_DISABLING_SOFT_FORK_HEIGHT,
            ),
            // The Ycash testnet never had this Zcash soft fork.
            #[cfg(feature = "ycash")]
            temporary_orchard_disabling_soft_fork_height: None,
            #[cfg(any(test, feature = "proptest-impl"))]
            test_nsm_reissuance_height: None,
            // Configured networks derive their seed unless an override is supplied.
            initial_nsm_value_balance: None,
            // ycash6 testnet `pqFalconHeight = 0` (quantum plan D-Q-2); a Zcash build has none.
            #[cfg(feature = "ycash")]
            pq_falcon_height: Some(Height(0)),
            #[cfg(not(feature = "ycash"))]
            pq_falcon_height: None,
            // kogany: no builder carries a PQ coinbase step height unless one is configured
            // (pqready plan PQ-D22): `with_activation_heights` sets the configured ones, and
            // Regtest reads an unset step 1 as the PQREADY height. Only the default (`fast`)
            // testnet compiles its step heights, and it adds them in `Parameters::default()`
            // (PQ-D29), so a configured Testnet built here never inherits them, with or without
            // an activation-height map, overlaid or not.
            pq_coinbase_step1_height: None,
            pq_coinbase_step2_height: None,
            // kogany: nor a Sapling no-deposit height (the default testnet adds its own in
            // `Parameters::default()`, as the step heights).
            sapling_no_deposit_height: None,
            // kogany: nor a parameter of the post-quantum features of beta7, likewise.
            pq_bonsai_height: None,
            pq_features_use_height: None,
            pq_features_protocol_version: 0,
            // ycash6 `vYugenPoolCap`: 1,000,000 YEC from the activation on every network.
            yugen_pool_cap: crate::parameters::yugen_pool_cap::DEFAULT_SCHEDULE.to_vec(),
        }
    }
}

impl ParametersBuilder {
    /// Sets the network name to be used in the [`Parameters`] being built.
    pub fn with_network_name(
        mut self,
        network_name: impl fmt::Display,
    ) -> Result<Self, ParametersBuilderError> {
        let network_name = network_name.to_string();

        if RESERVED_NETWORK_NAMES.contains(&network_name.as_str()) {
            return Err(ParametersBuilderError::ReservedNetworkName {
                network_name,
                reserved_names: RESERVED_NETWORK_NAMES.to_vec(),
            });
        }

        if network_name.len() > MAX_NETWORK_NAME_LENGTH {
            return Err(ParametersBuilderError::NetworkNameTooLong {
                network_name,
                max_length: MAX_NETWORK_NAME_LENGTH,
            });
        }

        if !network_name
            .chars()
            .all(|x| x.is_alphanumeric() || x == '_')
        {
            return Err(ParametersBuilderError::InvalidCharacter);
        }

        self.network_name = network_name;
        Ok(self)
    }

    /// Sets the network magic to be used in the [`Parameters`] being built.
    pub fn with_network_magic(
        mut self,
        network_magic: Magic,
    ) -> Result<Self, ParametersBuilderError> {
        if [magics::MAINNET, magics::REGTEST]
            .into_iter()
            .any(|reserved_magic| network_magic == reserved_magic)
        {
            return Err(ParametersBuilderError::ReservedNetworkMagic);
        }

        self.network_magic = network_magic;

        Ok(self)
    }

    /// Parses the hex-encoded block hash and sets it as the genesis hash in the [`Parameters`] being built.
    pub fn with_genesis_hash(
        mut self,
        genesis_hash: impl fmt::Display,
    ) -> Result<Self, ParametersBuilderError> {
        self.genesis_hash = genesis_hash
            .to_string()
            .parse()
            .map_err(|_| ParametersBuilderError::InvalidGenesisHash)?;
        Ok(self)
    }

    /// Checks that the provided network upgrade activation heights are in the correct order, then
    /// sets them as the new network upgrade activation heights.
    pub fn with_activation_heights(
        mut self,
        ConfiguredActivationHeights {
            before_overwinter,
            overwinter,
            sapling,
            ycash,
            blossom,
            heartwood,
            canopy,
            shadow,
            pqready,
            vault,
            yugen,
            pq_falcon,
            pq_coinbase_step1,
            pq_coinbase_step2,
            sapling_no_deposit,
            pq_bonsai,
            pq_features_use,
            pq_features_protocol_version,
            nu5,
            nu6,
            nu6_1,
            nu6_2,
            nu6_3,
            nu7,
            #[cfg(zcash_unstable = "zfuture")]
            zfuture,
        }: ConfiguredActivationHeights,
    ) -> Result<Self, ParametersBuilderError> {
        use NetworkUpgrade::*;

        if self.should_lock_funding_stream_address_period {
            return Err(ParametersBuilderError::LockFundingStreams);
        }

        // A Zcash build never schedules the Ycash upgrade (kogany plan §2.3).
        #[cfg(not(feature = "ycash"))]
        if ycash.is_some() {
            return Err(ParametersBuilderError::YcashUpgradeNeedsYcashBuild);
        }

        // kogany: the Falcon height is a Ycash parameter (W3-c finding F-1).
        #[cfg(not(feature = "ycash"))]
        if pq_falcon.is_some() {
            return Err(ParametersBuilderError::YcashUpgradeNeedsYcashBuild);
        }

        // kogany: so are the PQ coinbase step heights (pqready plan PQ-D22).
        #[cfg(not(feature = "ycash"))]
        if pq_coinbase_step1.is_some() || pq_coinbase_step2.is_some() {
            return Err(ParametersBuilderError::YcashUpgradeNeedsYcashBuild);
        }

        // kogany: and the Sapling no-deposit height (PQ-D8).
        #[cfg(not(feature = "ycash"))]
        if sapling_no_deposit.is_some() {
            return Err(ParametersBuilderError::YcashUpgradeNeedsYcashBuild);
        }

        // kogany: and the parameters of the post-quantum features of beta7.
        #[cfg(not(feature = "ycash"))]
        if pq_bonsai.is_some()
            || pq_features_use.is_some()
            || pq_features_protocol_version.is_some()
        {
            return Err(ParametersBuilderError::YcashUpgradeNeedsYcashBuild);
        }

        // kogany (Yugen M5 Y2): only a `yugen` build schedules Yugen.
        #[cfg(not(feature = "yugen"))]
        if yugen.is_some() {
            return Err(ParametersBuilderError::YugenUpgradeNeedsYugenBuild);
        }

        // kogany: Vault's start-up refusals (U-26), before any upgrade can be collapsed away.
        // The three checks run in ycashd's order (Vault, PQREADY, Yugen), so a schedule that breaks
        // two rules is refused with the same text on both lines.
        check_vault_schedule(
            vault,
            &[sapling, ycash, blossom, heartwood, canopy],
            &[
                nu5,
                nu6,
                nu6_1,
                nu6_2,
                nu6_3,
                nu7,
                #[cfg(zcash_unstable = "zfuture")]
                zfuture,
            ],
        )?;

        // kogany: PQREADY's start-up refusals, before any upgrade can be collapsed away.
        check_pqready_schedule(
            pqready,
            vault,
            &[sapling, ycash, blossom, heartwood, canopy],
            &[
                nu5,
                nu6,
                nu6_1,
                nu6_2,
                nu6_3,
                nu7,
                #[cfg(zcash_unstable = "zfuture")]
                zfuture,
            ],
        )?;

        // kogany: Yugen's start-up refusals (ycashd init.cpp), before any upgrade can be
        // collapsed away.
        check_yugen_schedule(yugen, vault)?;

        // kogany: the PQ coinbase steps' start-up refusals (pqready plan PQ-D22).
        check_pq_coinbase_schedule(pq_coinbase_step1, pq_coinbase_step2, pqready)?;

        // # Correctness
        //
        // These must be in order so that later network upgrades overwrite prior ones
        // if multiple network upgrades are configured with the same activation height.
        let activation_heights: BTreeMap<_, _> = {
            let activation_heights = before_overwinter
                .into_iter()
                .map(|h| (h, BeforeOverwinter))
                .chain(overwinter.into_iter().map(|h| (h, Overwinter)))
                .chain(sapling.into_iter().map(|h| (h, Sapling)))
                .chain(ycash.into_iter().map(|h| (h, Ycash)))
                .chain(blossom.into_iter().map(|h| (h, Blossom)))
                .chain(heartwood.into_iter().map(|h| (h, Heartwood)))
                .chain(canopy.into_iter().map(|h| (h, Canopy)))
                .chain(shadow.into_iter().map(|h| (h, Shadow)))
                .chain(pqready.into_iter().map(|h| (h, PqReady)))
                .chain(vault.into_iter().map(|h| (h, Vault)))
                .chain(yugen.into_iter().map(|h| (h, Yugen)))
                .chain(nu5.into_iter().map(|h| (h, Nu5)))
                .chain(nu6.into_iter().map(|h| (h, Nu6)))
                .chain(nu6_1.into_iter().map(|h| (h, Nu6_1)))
                .chain(nu6_2.into_iter().map(|h| (h, Nu6_2)))
                .chain(nu6_3.into_iter().map(|h| (h, Nu6_3)))
                .chain(nu7.into_iter().map(|h| (h, Nu7)));

            #[cfg(zcash_unstable = "zfuture")]
            let activation_heights =
                activation_heights.chain(zfuture.into_iter().map(|h| (h, ZFuture)));

            activation_heights
                .map(|(h, nu)| {
                    let height = h
                        .try_into()
                        .map_err(|_| ParametersBuilderError::InvalidActivationHeight)?;
                    Ok((height, nu))
                })
                .collect::<Result<BTreeMap<_, _>, _>>()?
        };

        let network_upgrades: Vec<_> = activation_heights.iter().map(|(_h, &nu)| nu).collect();

        // Check that the provided network upgrade activation heights are in the same order by height as the default testnet activation heights
        let mut activation_heights_iter = activation_heights.iter();
        for expected_network_upgrade in NetworkUpgrade::iter() {
            if !network_upgrades.contains(&expected_network_upgrade) {
                continue;
            } else if let Some((&height, &network_upgrade)) = activation_heights_iter.next() {
                if height == Height(0) {
                    return Err(ParametersBuilderError::InvalidHeightZero);
                }

                if network_upgrade != expected_network_upgrade {
                    return Err(ParametersBuilderError::OutOfOrderUpgrades);
                }
            }
        }

        // # Correctness
        //
        // Height(0) must be reserved for the `NetworkUpgrade::Genesis`.
        self.activation_heights.split_off(&Height(1));
        self.activation_heights.extend(activation_heights);
        if let Some(pq_falcon) = pq_falcon {
            self.pq_falcon_height = Some(Height(pq_falcon));
        }
        // kogany: the step heights and the Sapling no-deposit height go with the activation
        // list they are replaced with: a network that names its own heights (Regtest, a configured
        // Testnet, the shadow forks) has the heights it names, never the default `fast` testnet's
        // compiled ones (PQ-D29).
        self.pq_coinbase_step1_height = pq_coinbase_step1.map(Height);
        self.pq_coinbase_step2_height = pq_coinbase_step2.map(Height);
        self.sapling_no_deposit_height = sapling_no_deposit.map(Height);
        // kogany: and the parameters of the post-quantum features. ycashd reads them as int32.
        let in_range = |value: u32| {
            Height::try_from(value).map_err(|_| ParametersBuilderError::PqFeaturesOutOfRange)
        };
        self.pq_bonsai_height = pq_bonsai.map(in_range).transpose()?;
        self.pq_features_use_height = pq_features_use
            .map(in_range)
            .transpose()?
            .filter(|&height| height != Height(0));
        self.pq_features_protocol_version = in_range(pq_features_protocol_version.unwrap_or(0))?.0;

        Ok(self)
    }

    /// Overlays `overlay` on the activation heights already being built, then checks and
    /// sets the result like [`Self::with_activation_heights`].
    ///
    /// Upgrades that `overlay` omits keep their current heights. Starting from
    /// [`Parameters::build()`], a configured Testnet can therefore set only `NU7` and
    /// inherit every public Testnet upgrade below it.
    ///
    /// Returns [`ParametersBuilderError::InvalidActivationHeight`] if an overlaid height
    /// equals another upgrade's height, which would silently drop that upgrade.
    pub fn with_activation_height_overlay(
        self,
        overlay: ConfiguredActivationHeights,
    ) -> Result<Self, ParametersBuilderError> {
        let current = ConfiguredActivationHeights::from(&self.activation_heights);
        let combined = overlay.or(current);
        // kogany: a PQREADY collapsed into Vault's height that the overlay leaves alone is one
        // entry of the inherited schedule, not an overlaid height that drops an upgrade.
        let inherited_collapse = overlay.pqready.is_none()
            && overlay.vault.is_none()
            && combined.pqready == combined.vault;
        let heights = ConfiguredActivationHeights {
            pqready: combined.pqready.filter(|_| !inherited_collapse),
            ..combined
        }
        .heights();
        if heights.iter().collect::<HashSet<_>>().len() != heights.len() {
            return Err(ParametersBuilderError::InvalidActivationHeight);
        }
        self.with_activation_heights(combined)
    }

    /// Sets the slow start interval to be used in the [`Parameters`] being built.
    pub fn with_slow_start_interval(mut self, slow_start_interval: Height) -> Self {
        self.slow_start_interval = slow_start_interval;
        self
    }

    /// Sets funding streams to be used in the [`Parameters`] being built.
    ///
    /// # Panics
    ///
    /// If `funding_streams` is longer than `testnet::FUNDING_STREAMS`, and one
    /// of the extra streams requires a default value.
    pub fn with_funding_streams(mut self, funding_streams: Vec<ConfiguredFundingStreams>) -> Self {
        (self.funding_streams, self.inherited_funding_stream_ranges) = funding_streams
            .into_iter()
            .enumerate()
            .map(|(idx, streams)| {
                let is_range_inherited = streams.height_range.is_none();
                let default_streams = testnet::FUNDING_STREAMS.get(idx).cloned();
                (
                    streams.convert_with_default(default_streams),
                    is_range_inherited,
                )
            })
            .unzip();
        self.should_lock_funding_stream_address_period = true;
        self
    }

    /// Clears funding streams from the [`Parameters`] being built.
    pub fn clear_funding_streams(mut self) -> Self {
        self.funding_streams = vec![];
        self.inherited_funding_stream_ranges = vec![];
        self
    }

    /// Extends the configured funding streams to have as many recipients as are required for their
    /// height ranges by repeating the recipients that have been configured.
    ///
    /// This should be called after configuring the desired network upgrade activation heights.
    pub fn extend_funding_streams(mut self) -> Self {
        let network = self.to_network_unchecked();

        // The network holds the height ranges after NU7 moves the inherited ones.
        for (funding_streams, network_funding_streams) in self
            .funding_streams
            .iter_mut()
            .zip(network.all_funding_streams())
        {
            funding_streams.extend_recipient_addresses(
                num_funding_stream_addresses_required_for_height_range(
                    network_funding_streams.height_range(),
                    &network,
                ),
            );
        }

        self
    }

    /// Sets the target difficulty limit to be used in the [`Parameters`] being built.
    // TODO: Accept a hex-encoded String instead?
    pub fn with_target_difficulty_limit(
        mut self,
        target_difficulty_limit: impl Into<ExpandedDifficulty>,
    ) -> Result<Self, ParametersBuilderError> {
        self.target_difficulty_limit = target_difficulty_limit
            .into()
            .to_compact()
            .to_expanded()
            .ok_or(ParametersBuilderError::InvaildDifficultyLimits)?;
        Ok(self)
    }

    /// Sets the `disable_pow` flag to be used in the [`Parameters`] being built.
    pub fn with_disable_pow(mut self, disable_pow: bool) -> Self {
        self.disable_pow = disable_pow;
        self
    }

    /// Sets the local activation height for the MTP-plus-90-minutes rule.
    pub fn with_max_block_time_start_height(mut self, height: Height) -> Self {
        self.max_block_time_start_height = Some(height);
        self
    }

    /// Sets the `disable_pow` flag to be used in the [`Parameters`] being built.
    pub fn with_unshielded_coinbase_spends(
        mut self,
        should_allow_unshielded_coinbase_spends: bool,
    ) -> Self {
        self.should_allow_unshielded_coinbase_spends = should_allow_unshielded_coinbase_spends;
        self
    }

    /// Sets the pre- and post-Blossom halving intervals in the [`Parameters`] being built.
    ///
    /// Returns an error if funding streams are already configured, or if the interval is not
    /// positive or cannot be represented as a [`HeightDiff`] in pre-Blossom target seconds.
    pub fn with_halving_interval(
        mut self,
        pre_blossom_halving_interval: HeightDiff,
    ) -> Result<Self, ParametersBuilderError> {
        if self.should_lock_funding_stream_address_period {
            return Err(ParametersBuilderError::HalvingIntervalAfterFundingStreams);
        }

        pre_blossom_halving_interval
            .checked_mul(NetworkUpgrade::Genesis.target_spacing().num_seconds())
            .filter(|seconds| *seconds > 0)
            .ok_or(ParametersBuilderError::InvalidHalvingInterval)?;
        let post_blossom_halving_interval = pre_blossom_halving_interval
            .checked_mul(HeightDiff::from(BLOSSOM_POW_TARGET_SPACING_RATIO))
            .ok_or(ParametersBuilderError::InvalidHalvingInterval)?;

        self.pre_blossom_halving_interval = pre_blossom_halving_interval;
        self.post_blossom_halving_interval = post_blossom_halving_interval;
        Ok(self)
    }

    /// Sets the expected one-time lockbox disbursement outputs for this network
    pub fn with_lockbox_disbursements(
        mut self,
        lockbox_disbursements: Vec<ConfiguredLockboxDisbursement>,
    ) -> Self {
        self.lockbox_disbursements = lockbox_disbursements
            .into_iter()
            .map(|ConfiguredLockboxDisbursement { address, amount }| (address, amount))
            .collect();
        self
    }

    /// Sets the checkpoints for the network as the provided [`ConfiguredCheckpoints`].
    pub fn with_checkpoints(
        mut self,
        checkpoints: impl Into<ConfiguredCheckpoints>,
    ) -> Result<Self, ParametersBuilderError> {
        self.checkpoints = match checkpoints.into() {
            ConfiguredCheckpoints::Default(true) => TESTNET_CHECKPOINT_LIST.clone(),
            ConfiguredCheckpoints::Default(false) => Arc::new(
                CheckpointList::from_list([(block::Height(0), self.genesis_hash)])
                    .map_err(|_| ParametersBuilderError::FailedToParseDefaultCheckpoint)?,
            ),
            ConfiguredCheckpoints::Path(path_buf) => {
                let Ok(raw_checkpoints_str) = std::fs::read_to_string(&path_buf) else {
                    return Err(ParametersBuilderError::FailedToReadCheckpointFile {
                        path_buf: path_buf.clone(),
                    });
                };

                Arc::new(
                    raw_checkpoints_str
                        .parse::<CheckpointList>()
                        .map_err(|err| ParametersBuilderError::FailedToParseCheckpointFile {
                            path_buf: path_buf.clone(),
                            err: err.to_string(),
                        })?,
                )
            }
            ConfiguredCheckpoints::HeightsAndHashes(items) => Arc::new(
                CheckpointList::from_list(items)
                    .map_err(|_| ParametersBuilderError::InvalidCustomCheckpoints)?,
            ),
        };

        Ok(self)
    }

    /// Clears checkpoints from the [`Parameters`] being built, keeping the genesis checkpoint.
    pub fn clear_checkpoints(self) -> Result<Self, ParametersBuilderError> {
        self.with_checkpoints(ConfiguredCheckpoints::Default(false))
    }

    /// Sets the height for this network at which the soft fork that temporarily disables
    /// Orchard transactions will activate.
    pub fn with_temporary_orchard_disabling_soft_fork_height(mut self, height: Height) -> Self {
        self.temporary_orchard_disabling_soft_fork_height = Some(height);
        self
    }

    /// kogany: sets the Falcon height (`None`: Falcon never activates), see
    /// [`Parameters::pq_falcon_height`].
    pub fn with_pq_falcon_height(mut self, height: Option<Height>) -> Self {
        self.pq_falcon_height = height;
        self
    }

    /// kogany: replaces the Yugen pool cap schedule, see
    /// [`Parameters::yugen_pool_cap_schedule`]. TEST ONLY: [`Parameters::new_regtest`] alone
    /// calls it (ycashd's `-yugentestvaluecap`, refused off regtest); a malformed schedule is
    /// refused (ycashd does not start).
    fn with_yugen_pool_cap(
        mut self,
        schedule: Vec<crate::parameters::yugen_pool_cap::PoolCapEntry>,
    ) -> Result<Self, ParametersBuilderError> {
        if !crate::parameters::yugen_pool_cap::schedule_valid(&schedule) {
            return Err(ParametersBuilderError::YugenPoolCapMalformed);
        }
        self.yugen_pool_cap = schedule;
        Ok(self)
    }

    /// Disables the soft fork that would temporarily disable Orchard transactions.
    pub fn disable_temporary_orchard_disabling_soft_fork(mut self) -> Self {
        self.temporary_orchard_disabling_soft_fork_height = None;
        self
    }

    /// Sets an artificial reissuance height for short-chain test fixtures only.
    /// This hook is unavailable in production builds and cannot be configured by a node.
    #[cfg(any(test, feature = "proptest-impl"))]
    pub fn with_test_nsm_reissuance_height(mut self, height: Height) -> Self {
        self.test_nsm_reissuance_height = Some(height);
        self
    }

    /// Sets zips#1354's `INITIAL_NSM_VALUE_BALANCE`, the value the NSM value balance holds
    /// immediately before NU7 activates.
    ///
    /// Configured networks derive their seed from chain state unless this override is set.
    /// Derivation requires cumulative scheduled issuance through the block before NU7 to fit
    /// in `MAX_MONEY`.
    pub fn with_initial_nsm_value_balance(mut self, balance: Amount<NonNegative>) -> Self {
        self.initial_nsm_value_balance = Some(balance);
        self
    }

    /// Converts the builder to a [`Parameters`] struct
    fn finish(self) -> Parameters {
        // The builder defaults to public Testnet consensus parameters, so an unset
        // activation height must inherit the public Testnet soft-fork height. Regtest
        // and other networks that want Height(2) must set it explicitly.
        let max_block_time_start_height = self
            .max_block_time_start_height
            .unwrap_or(TESTNET_MAX_TIME_START_HEIGHT);
        let Self {
            network_name,
            network_magic,
            genesis_hash,
            activation_heights,
            slow_start_interval,
            funding_streams,
            inherited_funding_stream_ranges,
            should_lock_funding_stream_address_period: _,
            target_difficulty_limit,
            disable_pow,
            max_block_time_start_height: _,
            should_allow_unshielded_coinbase_spends,
            pre_blossom_halving_interval,
            post_blossom_halving_interval,
            lockbox_disbursements,
            checkpoints,
            temporary_orchard_disabling_soft_fork_height,
            #[cfg(any(test, feature = "proptest-impl"))]
            test_nsm_reissuance_height,
            initial_nsm_value_balance,
            pq_falcon_height,
            pq_coinbase_step1_height,
            pq_coinbase_step2_height,
            sapling_no_deposit_height,
            pq_bonsai_height,
            pq_features_use_height,
            pq_features_protocol_version,
            yugen_pool_cap,
        } = self;
        let mut parameters = Parameters {
            network_name,
            network_magic,
            genesis_hash,
            activation_heights,
            slow_start_interval,
            slow_start_shift: Height(slow_start_interval.0 / 2),
            funding_streams,
            target_difficulty_limit,
            disable_pow,
            max_block_time_start_height,
            should_allow_unshielded_coinbase_spends,
            pre_blossom_halving_interval,
            post_blossom_halving_interval,
            lockbox_disbursements,
            checkpoints,
            temporary_orchard_disabling_soft_fork_height,
            #[cfg(any(test, feature = "proptest-impl"))]
            test_nsm_reissuance_height,
            nsm_reissuance_crossing_height: DerivedHeight::default(),
            initial_nsm_value_balance,
            pq_falcon_height,
            pq_coinbase_step1_height,
            pq_coinbase_step2_height,
            sapling_no_deposit_height,
            pq_bonsai_height,
            pq_features_use_height,
            pq_features_protocol_version,
            yugen_pool_cap,
        };

        // ZIP 218 moves the third halving, and ZIP 214 Revision 3 moves the end of the
        // Revision 2 streams there. Explicitly configured height ranges stay as configured.
        let nu7_activation = NetworkUpgrade::Nu7
            .activation_height(&Network::new_configured_testnet(parameters.clone()));
        if let Some(funding_streams) = parameters
            .funding_streams
            .get_mut(REVISION_2_FUNDING_STREAMS_INDEX)
            .filter(|_| {
                inherited_funding_stream_ranges
                    .get(REVISION_2_FUNDING_STREAMS_INDEX)
                    .is_some_and(|is_range_inherited| *is_range_inherited)
            })
        {
            *funding_streams = funding_streams
                .clone()
                .with_nu7_adjusted_end_height(nu7_activation);
        }

        parameters
    }

    /// Converts the builder to a configured [`Network::Testnet`]
    fn to_network_unchecked(&self) -> Network {
        Network::new_configured_testnet(self.clone().finish())
    }

    /// Checks that funding stream ranges do not overlap, validates each stream, and converts the
    /// builder to a configured [`Network::Testnet`].
    pub fn to_network(self) -> Result<Network, ParametersBuilderError> {
        let network = self.to_network_unchecked();
        if NetworkUpgrade::Nu7.activation_height(&network).is_some() {
            super::subsidy::block_subsidy_fraction_numerator(&network)
                .map_err(|_| ParametersBuilderError::InvalidReissuanceFraction)?;
        }

        // Final check that the configured funding streams will be valid for these Testnet parameters.
        // The network holds the height ranges after NU7 moves the inherited ones.
        check_funding_stream_ranges_do_not_overlap(network.all_funding_streams())?;
        for fs in network.all_funding_streams() {
            // Check that the funding streams are valid for the configured Testnet parameters.
            check_funding_stream_address_period(fs, &network);
            check_funding_stream_address_types(fs)?;
        }

        check_founders_reward_is_exact(&network)?;
        // kogany: the PQ coinbase schedule refusals, on the final parameters.
        check_pq_coinbase_schedule_of(&network)?;
        // kogany: then the Sapling no-deposit height's (ycashd's order).
        check_sapling_no_deposit_schedule_of(&network)?;
        // kogany: then the post-quantum features'.
        check_pq_features_schedule_of(&network)?;
        check_lockbox_disbursements(&self.lockbox_disbursements)?;
        check_derived_nsm_seed_schedule(&network)?;

        check_checkpoint_coverage(&network)?;

        Ok(network)
    }

    /// Returns true if these [`Parameters`] should be compatible with the default Testnet parameters.
    pub fn is_compatible_with_default_parameters(&self) -> bool {
        #[cfg(any(test, feature = "proptest-impl"))]
        if self.test_nsm_reissuance_height.is_some() {
            return false;
        }

        let max_block_time_start_height = self
            .max_block_time_start_height
            .unwrap_or(TESTNET_MAX_TIME_START_HEIGHT);
        let Self {
            network_name: _,
            network_magic,
            genesis_hash,
            activation_heights,
            slow_start_interval,
            funding_streams: _,
            inherited_funding_stream_ranges: _,
            should_lock_funding_stream_address_period: _,
            target_difficulty_limit,
            disable_pow,
            max_block_time_start_height: _,
            should_allow_unshielded_coinbase_spends,
            pre_blossom_halving_interval,
            post_blossom_halving_interval,
            lockbox_disbursements,
            checkpoints: _,
            temporary_orchard_disabling_soft_fork_height: _,
            // Artificial activation heights are only used by test fixtures.
            #[cfg(any(test, feature = "proptest-impl"))]
                test_nsm_reissuance_height: _,
            initial_nsm_value_balance: _,
            pq_falcon_height,
            // kogany: compared with the default Testnet's below, not the builder's (none).
            pq_coinbase_step1_height: _,
            pq_coinbase_step2_height: _,
            sapling_no_deposit_height: _,
            // kogany: a configured Testnet has none of these; the step heights compared below
            // already tell it from the default one.
            pq_bonsai_height: _,
            pq_features_use_height: _,
            pq_features_protocol_version: _,
            // Only Regtest can replace the schedule, and Regtest is never the default Testnet.
            yugen_pool_cap: _,
        } = Self::default();
        // kogany: the default Testnet's step and no-deposit heights (PQ-D29). A configured
        // Testnet has none, so it is not compatible with the `fast` testnet's peers (it would
        // fork at step 2, and at the no-deposit height).
        let default_testnet = Parameters::default();

        // Compare the height ranges after NU7 moves the inherited ones, so an explicit copy
        // of the built-in ranges is compatible exactly when it matches them.
        self.activation_heights == activation_heights
            && self.network_magic == network_magic
            && self.genesis_hash == genesis_hash
            && self.slow_start_interval == slow_start_interval
            && self.clone().finish().funding_streams == Self::default().finish().funding_streams
            && self.target_difficulty_limit == target_difficulty_limit
            && self.disable_pow == disable_pow
            && max_block_time_start_height == TESTNET_MAX_TIME_START_HEIGHT
            && self.should_allow_unshielded_coinbase_spends
                == should_allow_unshielded_coinbase_spends
            && self.pre_blossom_halving_interval == pre_blossom_halving_interval
            && self.post_blossom_halving_interval == post_blossom_halving_interval
            && self.lockbox_disbursements == lockbox_disbursements
            && self.initial_nsm_value_balance == Some(testnet::INITIAL_NSM_VALUE_BALANCE)
            && self.pq_falcon_height == pq_falcon_height
            && self.pq_coinbase_step1_height == default_testnet.pq_coinbase_step1_height
            && self.pq_coinbase_step2_height == default_testnet.pq_coinbase_step2_height
            && self.sapling_no_deposit_height == default_testnet.sapling_no_deposit_height
    }
}

/// Checks that the trusted checkpoint list starts at genesis and covers blocks that
/// cannot be verified semantically.
fn check_checkpoint_coverage(network: &Network) -> Result<(), ParametersBuilderError> {
    let checkpoints = network.checkpoint_list();
    if checkpoints.hash(Height(0)) != Some(network.genesis_hash()) {
        return Err(ParametersBuilderError::CheckpointGenesisMismatch);
    }
    // kogany: a `# PARTIAL` hard-coded Ycash list may stop short; the verifier rejects the
    // uncovered pre-Canopy blocks instead (W1-Y4, `checkpoint/list.rs`).
    #[cfg(feature = "ycash")]
    let partial = network.ycash_checkpoint_list_is_partial();
    #[cfg(not(feature = "ycash"))]
    let partial = false;
    if checkpoints.max_height() < network.mandatory_checkpoint_height() && !partial {
        return Err(ParametersBuilderError::InsufficientCheckpointCoverage);
    }
    Ok(())
}

/// A struct of parameters for configuring Regtest in Zebra.
#[derive(Debug, Default, Clone)]
pub struct RegtestParameters {
    /// The configured network upgrade activation heights to use on Regtest
    pub activation_heights: ConfiguredActivationHeights,
    /// Configured funding streams
    pub funding_streams: Option<Vec<ConfiguredFundingStreams>>,
    /// Expected one-time lockbox disbursement outputs in NU6.1 activation block coinbase for Regtest
    pub lockbox_disbursements: Option<Vec<ConfiguredLockboxDisbursement>>,
    /// Configured checkpointed block heights and hashes, covering the mandatory checkpoint
    /// before Canopy activation. Omitting this list is valid when Canopy activates at height 1.
    pub checkpoints: Option<ConfiguredCheckpoints>,
    /// Local activation height for the MTP-plus-90-minutes rule.
    pub max_block_time_start_height: Option<Height>,
    /// Whether funding stream addresses should be repeated to fill all required funding stream periods.
    pub extend_funding_stream_addresses_as_required: Option<bool>,
    /// Artificial reissuance height for short-chain test fixtures, see
    /// [`ParametersBuilder::with_test_nsm_reissuance_height`].
    #[cfg(any(test, feature = "proptest-impl"))]
    pub test_nsm_reissuance_height: Option<Height>,
    /// The NSM value balance immediately before NU7, see
    /// [`ParametersBuilder::with_initial_nsm_value_balance`].
    pub initial_nsm_value_balance: Option<Amount<NonNegative>>,
    /// kogany, TEST ONLY: replaces the Yugen pool cap schedule (ycashd's regtest-only
    /// `-yugentestvaluecap`; Regtest's supply cannot reach 1,000,000 YEC). A malformed schedule
    /// is refused. No other network can set it.
    pub yugen_test_value_cap: Option<Vec<crate::parameters::yugen_pool_cap::PoolCapEntry>>,
    /// kogany, Regtest only: turns the forced-shielding rule for coinbase outputs on, as
    /// ycashd's `-regtestshieldcoinbase` (`fCoinbaseMustBeShielded`). Off by default: Regtest
    /// lets a transaction with transparent outputs spend a coinbase output. Read in a `ycash`
    /// build only: a Zcash build's Regtest is upstream's, whatever this says.
    pub shield_coinbase: bool,
}

impl From<ConfiguredActivationHeights> for RegtestParameters {
    fn from(value: ConfiguredActivationHeights) -> Self {
        Self {
            activation_heights: value,
            ..Default::default()
        }
    }
}

/// Network consensus parameters for test networks such as Regtest and the default Testnet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Parameters {
    /// The name of this network to be used by the `Display` trait impl.
    network_name: String,
    /// The network magic, acts as an identifier for the network.
    network_magic: Magic,
    /// The genesis block hash
    genesis_hash: block::Hash,
    /// The network upgrade activation heights for this network.
    activation_heights: BTreeMap<Height, NetworkUpgrade>,
    /// Slow start interval for this network
    slow_start_interval: Height,
    /// Slow start shift for this network, always half the slow start interval
    slow_start_shift: Height,
    /// Funding streams for this network
    funding_streams: Vec<FundingStreams>,
    /// Target difficulty limit for this network
    target_difficulty_limit: ExpandedDifficulty,
    /// A flag for disabling proof-of-work checks when Zebra is validating blocks
    disable_pow: bool,
    /// Activation height for the MTP-plus-90-minutes rule.
    max_block_time_start_height: Height,
    /// Whether to allow transactions with transparent outputs to spend coinbase outputs,
    /// similar to `fCoinbaseMustBeShielded` in zcashd.
    should_allow_unshielded_coinbase_spends: bool,
    /// Pre-Blossom halving interval for this network
    pre_blossom_halving_interval: HeightDiff,
    /// Post-Blossom halving interval for this network
    post_blossom_halving_interval: HeightDiff,
    /// Expected one-time lockbox disbursement outputs in NU6.1 activation block coinbase for this network
    lockbox_disbursements: Vec<(String, Amount<NonNegative>)>,
    /// List of checkpointed block heights and hashes
    checkpoints: Arc<CheckpointList>,
    /// Height at which the soft-fork to temporarily disable Orchard in transactions activates
    temporary_orchard_disabling_soft_fork_height: Option<Height>,
    /// Artificial reissuance height for short-chain test fixtures only.
    #[cfg(any(test, feature = "proptest-impl"))]
    test_nsm_reissuance_height: Option<Height>,
    /// Cached reference crossing derived from the immutable network parameters.
    nsm_reissuance_crossing_height: DerivedHeight,
    /// The NSM value balance immediately before NU7 activates.
    initial_nsm_value_balance: Option<Amount<NonNegative>>,
    /// kogany: the Falcon height (ycash6 `Consensus::Params::pqFalconHeight`), `None` when
    /// Falcon never activates.
    pq_falcon_height: Option<Height>,
    /// kogany: the PQ coinbase step 1 height (pqready plan PQ-D4, PQ-D22), `None` when the
    /// exemption never applies.
    pq_coinbase_step1_height: Option<Height>,
    /// kogany: the PQ coinbase step 2 height (pqready plan PQ-D5, PQ-D22), `None` when step 2 is
    /// never enforced.
    pq_coinbase_step2_height: Option<Height>,
    /// kogany: the Sapling no-deposit height (PQREADY plan PQ-D8, PQ-D13), `None` when the
    /// rule never applies.
    sapling_no_deposit_height: Option<Height>,
    /// kogany: the Bonsai height (ycash6 `pqBonsaiHeight`), `None` when never.
    pq_bonsai_height: Option<Height>,
    /// kogany: the first-use height of the post-quantum features (ycash6
    /// `nPQFeaturesUseHeight`), `None` for ycashd's 0. Policy.
    pq_features_use_height: Option<Height>,
    /// kogany: their peer protocol version (ycash6 `nPQFeaturesProtocolVersion`), 0: none.
    pq_features_protocol_version: u32,
    /// kogany: the Yugen pool cap schedule (ycash6 `Consensus::Params::vYugenPoolCap`), well
    /// formed by construction.
    yugen_pool_cap: Vec<crate::parameters::yugen_pool_cap::PoolCapEntry>,
}

/// A height derived from the other [`Parameters`] fields and computed on first use.
///
/// Equality ignores it, because equal parameters derive equal heights.
#[derive(Clone, Debug, Default)]
pub(crate) struct DerivedHeight(OnceLock<Option<Height>>);

impl DerivedHeight {
    /// Returns the height, computing it with `derive` on first use.
    pub(crate) fn get_or_init(&self, derive: impl FnOnce() -> Option<Height>) -> Option<Height> {
        *self.0.get_or_init(derive)
    }
}

impl PartialEq for DerivedHeight {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for DerivedHeight {}

impl Default for Parameters {
    /// Returns an instance of the default public testnet [`Parameters`].
    fn default() -> Self {
        Self {
            network_name: "Testnet".to_string(),
            max_block_time_start_height: TESTNET_MAX_TIME_START_HEIGHT,
            #[cfg(any(test, feature = "proptest-impl"))]
            test_nsm_reissuance_height: None,
            initial_nsm_value_balance: Some(testnet::INITIAL_NSM_VALUE_BALANCE),
            // kogany: the `fast` testnet's compiled PQ coinbase step heights (pqready plan
            // PQ-D29; ycash6 `CTestNetFastParams`). They belong to this network alone, not to
            // the builder: a configured Testnet (one that is not `is_default_testnet()`) has no
            // step heights, so it neither enforces them nor advertises the step 2 peer protocol
            // version, as ycashd refuses `-pqcoinbaseheight` off regtest.
            #[cfg(feature = "ycash")]
            pq_coinbase_step1_height: Some(
                crate::parameters::ycash::testnet::PQ_COINBASE_STEP1_FAST,
            ),
            #[cfg(feature = "ycash")]
            pq_coinbase_step2_height: Some(
                crate::parameters::ycash::testnet::PQ_COINBASE_STEP2_FAST,
            ),
            // kogany: and its Sapling no-deposit height (PQ-D8, PQ-D13; ycash6
            // `CTestNetFastParams` `nSaplingNoDepositHeight`), on this network alone too.
            #[cfg(feature = "ycash")]
            sapling_no_deposit_height: Some(
                crate::parameters::ycash::testnet::SAPLING_NO_DEPOSIT_FAST,
            ),
            // kogany: and the parameters of the post-quantum features of beta7.
            #[cfg(feature = "ycash")]
            pq_bonsai_height: crate::parameters::ycash::testnet::PQ_BONSAI_FAST,
            #[cfg(feature = "ycash")]
            pq_features_use_height: crate::parameters::ycash::testnet::PQ_FEATURES_USE_HEIGHT_FAST,
            #[cfg(feature = "ycash")]
            pq_features_protocol_version:
                crate::parameters::ycash::testnet::PQ_FEATURES_PROTOCOL_VERSION_FAST,
            ..Self::build().finish()
        }
    }
}

/// The default Regtest parameters, which `is_regtest` compares against.
///
/// Built once: network-kind checks run on hot paths such as address encoding.
fn default_regtest() -> &'static Parameters {
    static DEFAULT_REGTEST: OnceLock<Parameters> = OnceLock::new();
    DEFAULT_REGTEST.get_or_init(|| {
        Parameters::new_regtest(Default::default()).expect("default regtest parameters are valid")
    })
}

impl Parameters {
    /// Creates a new [`ParametersBuilder`].
    pub fn build() -> ParametersBuilder {
        ParametersBuilder::default()
    }

    /// Accepts a [`ConfiguredActivationHeights`].
    ///
    /// Creates an instance of [`Parameters`] with `Regtest` values.
    ///
    /// Returns an error if the checkpoints do not match genesis or cover the mandatory
    /// checkpoint before Canopy activation, or if another parameter is invalid.
    pub fn new_regtest(
        RegtestParameters {
            activation_heights,
            funding_streams,
            lockbox_disbursements,
            checkpoints,
            extend_funding_stream_addresses_as_required,
            max_block_time_start_height,
            #[cfg(any(test, feature = "proptest-impl"))]
            test_nsm_reissuance_height,
            initial_nsm_value_balance,
            yugen_test_value_cap,
            shield_coinbase,
        }: RegtestParameters,
    ) -> Result<Self, ParametersBuilderError> {
        // kogany: the switch is a Ycash one (ycashd's -regtestshieldcoinbase).
        let shield_coinbase = cfg!(feature = "ycash") && shield_coinbase;
        let mut parameters = Self::build()
            .with_genesis_hash(REGTEST_GENESIS_HASH)?
            // This value is chosen to match zcashd, see: <https://github.com/zcash/zcash/blob/master/src/chainparams.cpp#L654>
            .with_target_difficulty_limit(U256::from_big_endian(&[0x0f; 32]))?
            .with_disable_pow(true)
            // kogany: unless `shield_coinbase` (ycashd's -regtestshieldcoinbase) turns the
            // forced-shielding rule on.
            .with_unshielded_coinbase_spends(!shield_coinbase)
            .with_slow_start_interval(Height::MIN)
            // Like the default Testnet activation heights stripped below, the default Testnet's
            // temporary Orchard-disabling soft fork does not apply to Regtest.
            .disable_temporary_orchard_disabling_soft_fork()
            // kogany: ycash6 regtest has no Falcon height unless `-pqfalcon`/`-pqfalconheight`
            // (`activation_heights.pq_falcon_height`) sets one (W3-c finding F-1).
            .with_pq_falcon_height(None)
            // Removes default Testnet activation heights if not configured,
            // most network upgrades are disabled by default for Regtest in zcashd
            // kogany: and an unset PQ coinbase step 1 height is the PQREADY height.
            .with_activation_heights(with_regtest_pq_coinbase_step1(
                activation_heights.for_regtest(),
            ))?
            .with_halving_interval(PRE_BLOSSOM_REGTEST_HALVING_INTERVAL)?
            .with_funding_streams(funding_streams.unwrap_or_default())
            .with_lockbox_disbursements(lockbox_disbursements.unwrap_or_default())
            .with_checkpoints(checkpoints.unwrap_or_default())?;

        // Regtest's local default is Height(2), matching zcashd-style private chains.
        // Do not inherit the public Testnet soft-fork height from ParametersBuilder::finish().
        parameters = parameters
            .with_max_block_time_start_height(max_block_time_start_height.unwrap_or(Height(2)));

        if Some(true) == extend_funding_stream_addresses_as_required {
            parameters = parameters.extend_funding_streams();
        }

        #[cfg(any(test, feature = "proptest-impl"))]
        if let Some(height) = test_nsm_reissuance_height {
            parameters = parameters.with_test_nsm_reissuance_height(height);
        }

        if let Some(balance) = initial_nsm_value_balance {
            parameters = parameters.with_initial_nsm_value_balance(balance);
        }

        // kogany, TEST ONLY: ycashd's regtest-only -yugentestvaluecap.
        if let Some(schedule) = yugen_test_value_cap {
            parameters = parameters.with_yugen_pool_cap(schedule)?;
        }

        // Regtest does not run the `to_network()` checks, so run them here: block validation
        // panics on a funding stream or lockbox disbursement address that is not P2SH.
        for funding_stream in &parameters.funding_streams {
            check_funding_stream_address_types(funding_stream)?;
        }
        check_lockbox_disbursements(&parameters.lockbox_disbursements)?;

        let parameters = Self {
            network_name: "Regtest".to_string(),
            network_magic: magics::REGTEST,
            ..parameters.finish()
        };
        check_derived_nsm_seed_schedule(&Network::new_configured_testnet(parameters.clone()))?;
        check_checkpoint_coverage(&Network::new_configured_testnet(parameters.clone()))?;
        // kogany: the PQ coinbase schedule refusals, on the final parameters.
        check_pq_coinbase_schedule_of(&Network::new_configured_testnet(parameters.clone()))?;
        // kogany: then the Sapling no-deposit height's (ycashd's order).
        check_sapling_no_deposit_schedule_of(&Network::new_configured_testnet(parameters.clone()))?;
        // kogany: then the post-quantum features'.
        check_pq_features_schedule_of(&Network::new_configured_testnet(parameters.clone()))?;
        Ok(parameters)
    }

    /// Returns true if the instance of [`Parameters`] represents the default public Testnet.
    pub fn is_default_testnet(&self) -> bool {
        self == &Self::default()
    }

    /// Returns true if the instance of [`Parameters`] represents Regtest.
    pub fn is_regtest(&self) -> bool {
        if self.network_magic != magics::REGTEST {
            return false;
        }

        let Self {
            network_name,
            // Already checked network magic above
            network_magic: _,
            genesis_hash,
            // Activation heights are configurable on Regtest
            activation_heights: _,
            slow_start_interval,
            slow_start_shift,
            funding_streams: _,
            target_difficulty_limit,
            disable_pow,
            // Maximum-time activation is a configurable local Regtest policy, not network
            // identity.
            max_block_time_start_height: _,
            // kogany: Regtest can turn the forced-shielding rule on, as ycashd's
            // -regtestshieldcoinbase ([`RegtestParameters::shield_coinbase`]).
            should_allow_unshielded_coinbase_spends: _,
            pre_blossom_halving_interval,
            post_blossom_halving_interval,
            lockbox_disbursements: _,
            checkpoints: _,
            temporary_orchard_disabling_soft_fork_height: _,
            // Artificial reissuance heights are only used by test fixtures
            #[cfg(any(test, feature = "proptest-impl"))]
                test_nsm_reissuance_height: _,
            nsm_reissuance_crossing_height: _,
            // Regtest chains start empty, so the seed is always zero. It stays out of the
            // identity check for the same reason the halving interval stays in: it is
            // derived from the defaults above, not chosen.
            initial_nsm_value_balance: _,
            // kogany: the Falcon height is configurable on Regtest, as ycashd's -pqfalconheight.
            pq_falcon_height: _,
            // kogany: so are the PQ coinbase step heights.
            pq_coinbase_step1_height: _,
            pq_coinbase_step2_height: _,
            // kogany: and the Sapling no-deposit height (ycashd's -saplingnodepositheight).
            sapling_no_deposit_height: _,
            // kogany: and the parameters of the post-quantum features.
            pq_bonsai_height: _,
            pq_features_use_height: _,
            pq_features_protocol_version: _,
            // kogany: so is the Yugen pool cap schedule, as ycashd's -yugentestvaluecap.
            yugen_pool_cap: _,
        } = default_regtest();

        self.network_name == *network_name
            && self.genesis_hash == *genesis_hash
            && self.slow_start_interval == *slow_start_interval
            && self.slow_start_shift == *slow_start_shift
            && self.target_difficulty_limit == *target_difficulty_limit
            && self.disable_pow == *disable_pow
            && self.pre_blossom_halving_interval == *pre_blossom_halving_interval
            && self.post_blossom_halving_interval == *post_blossom_halving_interval
    }

    /// Returns the network name
    pub fn network_name(&self) -> &str {
        &self.network_name
    }

    /// Returns the network magic
    pub fn network_magic(&self) -> Magic {
        self.network_magic
    }

    /// Returns the genesis hash
    pub fn genesis_hash(&self) -> block::Hash {
        self.genesis_hash
    }

    /// Returns the network upgrade activation heights
    pub fn activation_heights(&self) -> &BTreeMap<Height, NetworkUpgrade> {
        &self.activation_heights
    }

    /// Returns slow start interval for this network
    pub fn slow_start_interval(&self) -> Height {
        self.slow_start_interval
    }

    /// Returns slow start shift for this network
    pub fn slow_start_shift(&self) -> Height {
        self.slow_start_shift
    }

    /// Returns funding streams for this network.
    pub fn funding_streams(&self) -> &Vec<FundingStreams> {
        &self.funding_streams
    }

    /// Returns the target difficulty limit for this network
    pub fn target_difficulty_limit(&self) -> ExpandedDifficulty {
        self.target_difficulty_limit
    }

    /// Returns true if proof-of-work validation should be disabled for this network
    pub fn disable_pow(&self) -> bool {
        self.disable_pow
    }

    /// Returns the local activation height for the MTP-plus-90-minutes rule.
    pub fn max_block_time_start_height(&self) -> Height {
        self.max_block_time_start_height
    }

    /// Returns true if this network should allow transactions with transparent outputs
    /// that spend coinbase outputs.
    pub fn should_allow_unshielded_coinbase_spends(&self) -> bool {
        self.should_allow_unshielded_coinbase_spends
    }

    /// Returns the pre-Blossom halving interval for this network
    pub fn pre_blossom_halving_interval(&self) -> HeightDiff {
        self.pre_blossom_halving_interval
    }

    /// Returns the post-Blossom halving interval for this network
    pub fn post_blossom_halving_interval(&self) -> HeightDiff {
        self.post_blossom_halving_interval
    }

    /// Returns the expected total value of the sum of all NU6.1 one-time lockbox disbursement output values for this network.
    pub fn lockbox_disbursement_total_amount(&self) -> Amount<NonNegative> {
        self.lockbox_disbursements()
            .into_iter()
            .map(|(_addr, amount)| amount)
            .reduce(|a, b| (a + b).expect("sum of configured amounts should be valid"))
            .unwrap_or_default()
    }

    /// Returns the expected NU6.1 lockbox disbursement outputs for this network.
    pub fn lockbox_disbursements(&self) -> Vec<(transparent::Address, Amount<NonNegative>)> {
        self.lockbox_disbursements
            .iter()
            .map(|(addr, amount)| {
                (
                    addr.parse().expect("hard-coded address must deserialize"),
                    *amount,
                )
            })
            .collect()
    }

    /// Returns the checkpoints for this network.
    pub fn checkpoints(&self) -> Arc<CheckpointList> {
        self.checkpoints.clone()
    }

    /// kogany: the height from which `OP_CHECKPQSIG` admits scheme 0x02 (FN-DSA-512) where
    /// Vault is active (ycash6 `Consensus::Params::pqFalconHeight`), `None` when it never does.
    pub fn pq_falcon_height(&self) -> Option<Height> {
        self.pq_falcon_height
    }

    /// kogany: the PQ coinbase step 1 height (pqready plan PQ-D4, PQ-D22): from it, a
    /// transaction that spends a coinbase output paying a coinbase-eligible post-quantum script
    /// is exempt from the forced-shielding rule. `None`: never. Regtest's is the PQREADY height
    /// unless `activation_heights.pq_coinbase_step1_height` sets another.
    pub fn pq_coinbase_step1_height(&self) -> Option<Height> {
        self.pq_coinbase_step1_height
    }

    /// kogany: the PQ coinbase step 2 height (pqready plan PQ-D5, PQ-D22): from it, a coinbase
    /// pays value only to coinbase-eligible post-quantum scripts and has no Sapling output, and
    /// no coinbase output is under the forced-shielding rule. `None`: never enforced.
    pub fn pq_coinbase_step2_height(&self) -> Option<Height> {
        self.pq_coinbase_step2_height
    }

    /// kogany: the Sapling no-deposit height (PQREADY plan PQ-D8, PQ-D13; ycash6
    /// `nSaplingNoDepositHeight`): from it, a transaction whose Sapling value balance is
    /// negative is invalid. `None`: never. The default (fast) Testnet of a `ycash` build has
    /// 536,224 compiled in; only Regtest configures one
    /// (`activation_heights.sapling_no_deposit_height`).
    pub fn sapling_no_deposit_height(&self) -> Option<Height> {
        self.sapling_no_deposit_height
    }

    /// kogany: the height from which `OP_CHECKPQSIG` admits scheme 0x03 (Bonsai), given PQREADY
    /// is active (ycash6 `Consensus::Params::pqBonsaiHeight`). `None`: never. Only Regtest
    /// configures one (`activation_heights.pq_bonsai_height`).
    pub fn pq_bonsai_height(&self) -> Option<Height> {
        self.pq_bonsai_height
    }

    /// kogany: the first-use height of the post-quantum features (ycash6
    /// `nPQFeaturesUseHeight`; `None` is ycashd's 0). Policy, never part of a block's verdict.
    /// Only Regtest configures one (`activation_heights.pq_features_use_height`).
    pub fn pq_features_use_height(&self) -> Option<Height> {
        self.pq_features_use_height
    }

    /// kogany: the peer protocol version of the post-quantum features (ycash6
    /// `nPQFeaturesProtocolVersion`), 0 for none. Only Regtest configures one
    /// (`activation_heights.pq_features_protocol_version`).
    pub fn pq_features_protocol_version(&self) -> u32 {
        self.pq_features_protocol_version
    }

    /// kogany: the Yugen pool cap schedule (yugen-spec 0.6.0 §13.3.6; ycash6
    /// `Consensus::Params::vYugenPoolCap`): `(height, cap in zatoshi)` entries, well formed.
    /// 1,000,000 YEC from the activation on every network; only Regtest can replace it
    /// ([`RegtestParameters::yugen_test_value_cap`], TEST ONLY).
    pub fn yugen_pool_cap_schedule(&self) -> &[crate::parameters::yugen_pool_cap::PoolCapEntry] {
        &self.yugen_pool_cap
    }

    /// Returns the height at which the soft-fork to temporarily disable Orchard in
    /// transactions activates.
    pub fn temporary_orchard_disabling_soft_fork_height(&self) -> Option<Height> {
        self.temporary_orchard_disabling_soft_fork_height
    }

    /// Returns the artificial height used only by short-chain test fixtures.
    #[cfg(any(test, feature = "proptest-impl"))]
    pub fn test_nsm_reissuance_height(&self) -> Option<Height> {
        self.test_nsm_reissuance_height
    }

    /// Returns the cached crossing derived from this network's subsidy schedule.
    pub(crate) fn nsm_reissuance_crossing_height(&self) -> &DerivedHeight {
        &self.nsm_reissuance_crossing_height
    }

    /// Returns the expected public seed or configured override, or zero when unset.
    /// Use [`Self::configured_initial_nsm_value_balance`] to distinguish derivation from zero.
    ///
    /// See [`ParametersBuilder::with_initial_nsm_value_balance`].
    pub fn initial_nsm_value_balance(&self) -> Amount<NonNegative> {
        self.initial_nsm_value_balance.unwrap_or_default()
    }

    /// Returns an explicit seed override, or `None` to derive it from chain state.
    pub fn configured_initial_nsm_value_balance(&self) -> Option<Amount<NonNegative>> {
        self.initial_nsm_value_balance
    }
}

impl Network {
    /// Returns the parameters of this network if it is a Testnet.
    pub fn parameters(&self) -> Option<Arc<Parameters>> {
        if let Self::Testnet(parameters) = self {
            Some(parameters.clone())
        } else {
            None
        }
    }

    /// Returns true if proof-of-work validation should be disabled for this network
    pub fn disable_pow(&self) -> bool {
        if let Self::Testnet(params) = self {
            params.disable_pow()
        } else {
            false
        }
    }

    /// Returns slow start interval for this network
    pub fn slow_start_interval(&self) -> Height {
        if let Self::Testnet(params) = self {
            params.slow_start_interval()
        } else {
            SLOW_START_INTERVAL
        }
    }

    /// Returns slow start shift for this network
    pub fn slow_start_shift(&self) -> Height {
        if let Self::Testnet(params) = self {
            params.slow_start_shift()
        } else {
            SLOW_START_SHIFT
        }
    }

    /// Returns post-Canopy funding streams for this network at the provided height
    pub fn funding_streams(&self, height: Height) -> Option<&FundingStreams> {
        self.all_funding_streams()
            .iter()
            .find(|&streams| streams.height_range().contains(&height))
    }

    /// Returns post-Canopy funding streams for this network at the provided height
    pub fn all_funding_streams(&self) -> &Vec<FundingStreams> {
        if let Self::Testnet(params) = self {
            params.funding_streams()
        } else {
            // Ycash mainnet has no ZIP 207/214 funding streams (lane B §1 row 6).
            #[cfg(feature = "ycash")]
            {
                static YCASH_MAINNET_FUNDING_STREAMS: Vec<FundingStreams> = Vec::new();
                &YCASH_MAINNET_FUNDING_STREAMS
            }
            #[cfg(not(feature = "ycash"))]
            &mainnet::FUNDING_STREAMS
        }
    }

    /// Returns true if this network should allow transactions with transparent outputs
    /// that spend coinbase outputs.
    pub fn should_allow_unshielded_coinbase_spends(&self) -> bool {
        if let Self::Testnet(params) = self {
            params.should_allow_unshielded_coinbase_spends()
        } else {
            false
        }
    }

    /// Returns the list of founders' reward addresses for this network.
    pub fn founder_address_list(&self) -> &[&str] {
        match self {
            // The same founders' scripts, encoded under the Ycash prefixes the `ycash` profile
            // parses (`KeyIO::ZecToYec`, `ycash6 src/chainparams.cpp:1009-1024`).
            #[cfg(feature = "ycash")]
            Network::Mainnet => &crate::parameters::ycash::ydf::MAINNET_FOUNDER_ADDRESSES,
            #[cfg(feature = "ycash")]
            Network::Testnet(_) if crate::parameters::ycash::is_shadow_network(self) => {
                &crate::parameters::ycash::ydf::MAINNET_FOUNDER_ADDRESSES
            }
            #[cfg(feature = "ycash")]
            Network::Testnet(_) => &crate::parameters::ycash::ydf::TESTNET_FOUNDER_ADDRESSES,
            #[cfg(not(feature = "ycash"))]
            Network::Mainnet => &mainnet::FOUNDER_ADDRESS_LIST,
            #[cfg(not(feature = "ycash"))]
            Network::Testnet(_) => &testnet::FOUNDER_ADDRESS_LIST,
        }
    }
}

/// kogany (Y13, KY-34): Regtest fills unset upgrade heights as ycash6 does after `-nuparams`.
#[cfg(all(test, feature = "ycash"))]
mod regtest_back_fill_tests {
    use super::ConfiguredActivationHeights as H;

    /// Each partial list and the schedule ycashd (ycash6 `fix/ky20-history-v1`) reports in
    /// `getblockchaininfo.upgrades` for the same `-nuparams` (read 2026-11-29).
    #[test]
    fn partial_lists_fill_as_on_ycash6() {
        let cases = [
            (
                H {
                    sapling: Some(1),
                    vault: Some(10),
                    yugen: Some(16),
                    ..H::default()
                },
                H {
                    overwinter: Some(1),
                    sapling: Some(1),
                    pqready: Some(10),
                    vault: Some(10),
                    yugen: Some(16),
                    ..H::default()
                },
            ),
            (
                H {
                    canopy: Some(5),
                    ..H::default()
                },
                H {
                    overwinter: Some(5),
                    sapling: Some(5),
                    ycash: Some(5),
                    blossom: Some(5),
                    heartwood: Some(5),
                    canopy: Some(5),
                    ..H::default()
                },
            ),
            (
                H {
                    sapling: Some(3),
                    canopy: Some(8),
                    nu5: Some(20),
                    ..H::default()
                },
                H {
                    overwinter: Some(3),
                    sapling: Some(3),
                    ycash: Some(8),
                    blossom: Some(8),
                    heartwood: Some(8),
                    canopy: Some(8),
                    nu5: Some(20),
                    ..H::default()
                },
            ),
            (
                H {
                    blossom: Some(4),
                    vault: Some(10),
                    yugen: Some(32),
                    ..H::default()
                },
                H {
                    overwinter: Some(4),
                    sapling: Some(4),
                    ycash: Some(4),
                    blossom: Some(4),
                    pqready: Some(10),
                    vault: Some(10),
                    yugen: Some(32),
                    ..H::default()
                },
            ),
            (
                H {
                    nu6: Some(30),
                    ..H::default()
                },
                H {
                    overwinter: Some(30),
                    sapling: Some(30),
                    ycash: Some(30),
                    blossom: Some(30),
                    heartwood: Some(30),
                    canopy: Some(30),
                    nu5: Some(30),
                    nu6: Some(30),
                    ..H::default()
                },
            ),
            // Vault alone lends nothing below it (ycashd then refuses the schedule, R-A3); it
            // implies PQREADY at its height, as on every list here that names Vault.
            (
                H {
                    vault: Some(10),
                    ..H::default()
                },
                H {
                    pqready: Some(10),
                    vault: Some(10),
                    ..H::default()
                },
            ),
            // The mixed rig's explicit list is kept as it is.
            (
                H {
                    overwinter: Some(1),
                    sapling: Some(1),
                    ycash: Some(1),
                    blossom: Some(1),
                    heartwood: Some(1),
                    canopy: Some(1),
                    vault: Some(105),
                    yugen: Some(112),
                    ..H::default()
                },
                H {
                    overwinter: Some(1),
                    sapling: Some(1),
                    ycash: Some(1),
                    blossom: Some(1),
                    heartwood: Some(1),
                    canopy: Some(1),
                    pqready: Some(105),
                    vault: Some(105),
                    yugen: Some(112),
                    ..H::default()
                },
            ),
        ];
        for (configured, expected) in cases {
            assert_eq!(configured.for_regtest(), expected, "{configured:?}");
        }
        // Nothing configured: kogany's default (Overwinter .. Canopy at 1), not ycash6's none.
        let empty = H::default().for_regtest();
        assert_eq!(
            (
                empty.overwinter,
                empty.sapling,
                empty.blossom,
                empty.heartwood,
                empty.canopy
            ),
            (Some(1), Some(1), Some(1), Some(1), Some(1))
        );
        assert_eq!((empty.ycash, empty.vault, empty.nu5), (None, None, None));
    }
}
