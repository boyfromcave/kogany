//! Transaction-related types.

#[cfg(test)]
use std::sync::Arc;

use crate::methods::arrayhex;
use chrono::{DateTime, Utc};
use derive_new::new;
use getset::{CopyGetters, Getters};
use hex::ToHex;
use zcash_script::script::Asm;

use zakura_chain::{
    amount::{self, Amount, NegativeAllowed, NegativeOrZero, NonNegative},
    block::{self, merkle::AUTH_DIGEST_PLACEHOLDER, Height},
    orchard,
    parameters::{
        subsidy::{block_subsidy, funding_stream_values, miner_fee_share, miner_subsidy},
        Network, NetworkUpgrade,
    },
    sapling::ValueCommitment,
    serialization::{CompactSizeMessage, ZcashSerialize},
    transaction::{
        self, SerializedTransaction, ShieldedActionCounts, Transaction, VerifiedUnminedTx,
    },
    transparent::Script,
};
use zakura_consensus::{error::TransactionError, funding_stream_address};
use zakura_script::Sigops;
use zakura_state::IntoDisk;
use zcash_primitives::transaction::{
    builder::{cached_orchard_proving_key, BuildConfig, Builder},
    components::orchard::{bundle_version_for_branch, ACTION_SIZE},
    TxVersion,
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    memo::MemoBytes,
    value::Zatoshis,
};
use zcash_transparent::{
    address::TransparentAddress, bundle::TxOut, coinbase::MAX_COINBASE_SCRIPT_LEN,
};

mod no_sapling;
#[cfg(feature = "ycash")]
pub mod sapling_coinbase;

use super::zec::Zec;
use super::{
    super::opthex,
    get_block_template::{MinerAddress, MinerParams},
};
use no_sapling::NoSaplingProver;

/// Transaction data and fields needed to generate blocks using the `getblocktemplate` RPC.
#[derive(
    Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize, Getters, CopyGetters, new,
)]
#[serde(bound = "FeeConstraint: amount::Constraint + Clone")]
pub struct TransactionTemplate<FeeConstraint>
where
    FeeConstraint: amount::Constraint + Clone + Copy,
{
    /// The hex-encoded serialized data for this transaction.
    #[serde(with = "crate::methods::hex_data")]
    #[getset(get = "pub")]
    pub(crate) data: SerializedTransaction,

    /// kogany (Yugen M5, Y10): a bundle's sidecar proofs and its weight (ycash6
    /// `getblocktemplate`: `"proofs": [a, b]`, `"weight"`, `src/rpc/mining.cpp:760-768`).
    #[cfg(feature = "yugen")]
    #[serde(flatten, default)]
    #[new(default)]
    pub(crate) yugen_bundle: Option<YugenBundleTemplate>,

    /// The transaction ID of this transaction.
    #[serde(with = "hex")]
    #[getset(get_copy = "pub")]
    pub(crate) hash: transaction::Hash,

    /// The authorizing data digest of a v5 transaction, or a placeholder for older versions.
    #[serde(rename = "authdigest")]
    #[serde(with = "hex")]
    #[getset(get_copy = "pub")]
    pub(crate) auth_digest: transaction::AuthDigest,

    /// The transactions in this block template that this transaction depends upon.
    /// These are 1-based indexes in the `transactions` list.
    ///
    /// Zebra's mempool does not support transaction dependencies, so this list is always empty.
    ///
    /// We use `u16` because 2 MB blocks are limited to around 39,000 transactions.
    #[getset(get = "pub")]
    pub(crate) depends: Vec<u16>,

    /// The fee for this transaction.
    ///
    /// Non-coinbase transactions must be `NonNegative`.
    /// A coinbase reports the negative fees it collects, excluding the block subsidy
    /// and the NU7 NSM contribution. Its fee must be `NegativeOrZero`.
    /// Non-coinbase entries report the full fee before the aggregate NSM split.
    #[getset(get_copy = "pub")]
    pub(crate) fee: Amount<FeeConstraint>,

    /// The number of transparent signature operations in this transaction.
    #[getset(get_copy = "pub")]
    pub(crate) sigops: u32,

    /// Ycash (W1-Y6): the founders' reward or mandatory YDF payment in zatoshis that the coinbase
    /// must carry, sent on the coinbase only (`ycash6 src/rpc/mining.cpp:773-783`).
    #[cfg(feature = "ycash")]
    #[serde(
        rename = "foundersreward",
        skip_serializing_if = "Option::is_none",
        default
    )]
    #[new(default)]
    pub(crate) founders_reward: Option<Amount<NonNegative>>,

    /// Is this transaction required in the block?
    ///
    /// Coinbase transactions are required, all other transactions are not.
    #[getset(get_copy = "pub")]
    pub(crate) required: bool,
}

/// kogany (Yugen M5, Y10): the Yugen fields of a bundle's template entry.
#[cfg(feature = "yugen")]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct YugenBundleTemplate {
    /// The bundle's proofs, hex, in sidecar order.
    pub proofs: Vec<String>,
    /// The transaction's bytes plus its proofs' bytes.
    pub weight: i64,
}

// Convert from a mempool transaction to a non-coinbase transaction template.
impl From<&VerifiedUnminedTx> for TransactionTemplate<NonNegative> {
    fn from(tx: &VerifiedUnminedTx) -> Self {
        assert!(
            !tx.transaction.transaction().is_coinbase(),
            "unexpected coinbase transaction in mempool"
        );

        Self {
            data: tx.transaction.transaction().as_ref().into(),
            hash: tx.transaction.id().mined_id(),
            auth_digest: tx
                .transaction
                .id()
                .auth_digest()
                .unwrap_or(AUTH_DIGEST_PLACEHOLDER),

            // Always empty, not supported by Zebra's mempool.
            depends: Vec::new(),

            fee: tx.miner_fee,

            // Report the full block-level sigop count (legacy + P2SH) so the template `sigops`
            // field matches what the block verifier charges against `MAX_BLOCK_SIGOPS`.
            #[cfg(not(feature = "ycash"))]
            sigops: tx.block_sigop_count(),
            // Ycash (W8-b): plus 20 per OP_CHECKPQSIG, as ycashd's mempool entry counts them.
            #[cfg(feature = "ycash")]
            sigops: tx
                .block_sigop_count()
                .saturating_add(super::get_block_template::ycash::pq_sigops(tx)),

            #[cfg(feature = "ycash")]
            founders_reward: None,

            #[cfg(feature = "yugen")]
            yugen_bundle: None,

            // Zebra does not require any transactions except the coinbase transaction.
            required: false,
        }
    }
}

impl From<VerifiedUnminedTx> for TransactionTemplate<NonNegative> {
    fn from(tx: VerifiedUnminedTx) -> Self {
        Self::from(&tx)
    }
}

/// Resources reserved for the coinbase transaction during transaction selection.
#[derive(Clone, Copy)]
pub(super) struct CoinbaseResourceUsage {
    pub(super) max_serialized_size: usize,
    pub(super) sigops: u32,
    pub(super) shielded_action_counts: ShieldedActionCounts,
}

/// Where the miner's share of a coinbase is paid.
#[derive(Clone, Copy)]
enum MinerRewardAddress {
    /// A shielded output, which the coinbase needs a proof for.
    Ironwood(::orchard::Address),
    Transparent(TransparentAddress),
    /// Ycash (beta3 item 3): a Sapling miner address, paid with one Sapling output as ycashd's
    /// miner pays `-mineraddress=<Sapling>` (`ycash6 src/miner.cpp`).
    #[cfg(feature = "ycash")]
    Sapling(sapling_crypto::PaymentAddress),
    /// Ycash (pqready plan PQ-D4, PQ-D5): a post-quantum miner address, paid with one TX_PQPKH
    /// output (a post-quantum `mining.miner_address`).
    #[cfg(feature = "ycash")]
    Pq(zakura_chain::transparent::PqKeyId),
}

/// The TX_PQPKH output script of a post-quantum miner key.
#[cfg(feature = "ycash")]
fn pq_miner_script(
    key: &zakura_chain::transparent::PqKeyId,
) -> Result<zakura_chain::transparent::Script, TransactionError> {
    super::get_block_template::ycash::pq_miner_script(key).ok_or_else(|| {
        TransactionError::CoinbaseConstruction(
            "the post-quantum miner address has no registered signature scheme".to_string(),
        )
    })
}

/// Ycash, the PQ coinbase rule's miner payout (pqready plan PQ-D4, PQ-D5): why no template is
/// built for the miner address at `height`, `None` when one is. ycashd's
/// `PQCoinbaseMinerAddressRefusal` (`ycash6 src/miner.cpp`), its texts with
/// `mining.miner_address` where ycashd names `-mineraddress`:
///
/// - Step 2 in force: the coinbase must pay a post-quantum address, so any other miner address
///   is refused, with the step 2 height in the text. ycashd's text goes on to its wallet
///   (`getnewaddress pq`, `minetolocalwallet`); kogany has none and names its own setting.
/// - A post-quantum miner address is paid from the PQREADY upgrade and not before (consensus
///   has taken such a coinbase output since then; before step 1 its reward is under the
///   forced-shielding rule like any coinbase output): below it the refusal names the PQREADY
///   height, or says the network has none.
/// - A post-quantum miner address is paid only where its signature scheme is active at
///   `height`: from step 1 consensus refuses the output (`bad-cb-pq-scheme-inactive`), and
///   before it the coin could not be spent until the scheme is admitted. ycashd's text names
///   its wallet's `getnewaddress pqslh`; kogany names the scheme.
///
/// Asked for every template at the template's own height, so a miner address is never judged
/// by a height other than its block's.
#[cfg(feature = "ycash")]
pub(crate) fn pq_miner_address_refusal(
    net: &Network,
    height: Height,
    miner_params: &MinerParams,
) -> Option<String> {
    let pq = miner_params.pq_addr();
    if net.pq_coinbase_step(height) >= 2 && pq.is_none() {
        return Some(format!(
            "from height {} a coinbase pays post-quantum addresses only (the post-quantum-only \
             coinbase height, step 2), and mining.miner_address is not a post-quantum address. \
             Put miner_address = \"<post-quantum address>\" in the [mining] section of the \
             configuration file and restart the node",
            net.pq_coinbase_step2_height().map_or(0, |h| h.0)
        ));
    }
    let key = pq?;
    if !net.is_pqready_active(height) {
        return Some(match net.pqready_activation_height() {
            None => "the post-quantum mining.miner_address cannot be used: this network has no \
                     PQREADY upgrade"
                .to_string(),
            Some(pqready) => format!(
                "the post-quantum mining.miner_address is paid from height {} (the PQREADY \
                 upgrade); the next block is {}",
                pqready.0, height.0
            ),
        });
    }
    let inactive = super::get_block_template::ycash::pq_miner_script(&key)
        .is_none_or(|script| net.is_pq_coinbase_scheme_inactive(height, &script));
    if inactive {
        return Some(format!(
            "the signature scheme of the post-quantum mining.miner_address is not active at \
             height {}, so its reward could not be spent; use an address of an active scheme \
             (an SLH-DSA-SHA2-128s address)",
            height.0
        ));
    }
    None
}

/// ycashd's prefix of a template refused by [`pq_miner_address_refusal`].
#[cfg(feature = "ycash")]
pub(crate) const PQ_COINBASE_MINER_ADDRESS: &str = "pq-coinbase-miner-address: ";

impl MinerRewardAddress {
    /// Returns the address that the coinbase at `height` pays the miner's reward to.
    fn new(
        net: &Network,
        height: Height,
        miner_params: &MinerParams,
    ) -> Result<Self, TransactionError> {
        // Ycash: the PQ coinbase rule refuses a height where the miner address is not payable.
        #[cfg(feature = "ycash")]
        if let Some(refusal) = pq_miner_address_refusal(net, height, miner_params) {
            return Err(TransactionError::CoinbaseConstruction(format!(
                "{PQ_COINBASE_MINER_ADDRESS}{refusal}"
            )));
        }
        match miner_params.addr() {
            MinerAddress::Unified {
                orchard,
                transparent,
                ..
            } => {
                let fallback = || transparent.map(Self::Transparent);
                // Orchard receivers are payable through Ironwood after NU6.3.
                // Earlier templates use the transparent receiver, if present.
                let reward_address =
                    if NetworkUpgrade::current(net, height) >= NetworkUpgrade::Nu6_3 {
                        orchard.map(Self::Ironwood).or_else(fallback)
                    } else {
                        fallback()
                    };

                reward_address.ok_or_else(|| {
                    TransactionError::CoinbaseConstruction(
                        "Miner address needs an Ironwood-compatible or transparent receiver; \
                         Sapling coinbase construction is not supported"
                            .to_string(),
                    )
                })
            }
            // Ycash (beta3 item 3): payable from Heartwood on (ZIP 213), with the node's Sapling
            // output parameters; `new_coinbase` refuses without them.
            #[cfg(feature = "ycash")]
            MinerAddress::Sapling(addr)
                if NetworkUpgrade::current(net, height) >= NetworkUpgrade::Heartwood =>
            {
                Ok(Self::Sapling(*addr))
            }
            MinerAddress::Sapling(_) => Err(TransactionError::CoinbaseConstruction(
                "Sapling coinbase construction is not supported; use a unified or \
                 transparent miner address"
                    .to_string(),
            )),
            MinerAddress::Transparent(addr) => Ok(Self::Transparent(*addr)),
            MinerAddress::Tex(_) => Err(TransactionError::CoinbaseConstruction(
                "Address not supported for miner rewards".to_string(),
            )),
            // A post-quantum miner address: `pq_miner_address_refusal` has already refused a
            // height where it is not payable.
            #[cfg(feature = "ycash")]
            MinerAddress::Pq(key) => Ok(Self::Pq(*key)),
        }
    }
}

/// Returns whether building the coinbase at `height` for this miner creates a proof.
///
/// A proof takes seconds and several cores. Without one, the coinbase is built in well under
/// a millisecond. A miner address that no coinbase can pay needs no proof either: building
/// for it fails at once.
pub(crate) fn coinbase_needs_proof(
    net: &Network,
    height: Height,
    miner_params: &MinerParams,
) -> bool {
    match MinerRewardAddress::new(net, height, miner_params) {
        Ok(MinerRewardAddress::Ironwood(_)) => true,
        // Ycash: a Sapling output needs a proof too.
        #[cfg(feature = "ycash")]
        Ok(MinerRewardAddress::Sapling(_)) => true,
        _ => false,
    }
}

/// Fee-independent outputs that determine a coinbase transaction's shape.
struct CoinbasePlan {
    miner_reward_address: MinerRewardAddress,
    funding_stream_outputs: Vec<(Zatoshis, TransparentAddress)>,
}

impl CoinbasePlan {
    fn new(
        net: &Network,
        height: Height,
        miner_params: &MinerParams,
        block_subsidy: Amount<NonNegative>,
    ) -> Result<Self, TransactionError> {
        let miner_reward_address = MinerRewardAddress::new(net, height, miner_params)?;

        let mut funding_stream_outputs = funding_stream_values(height, net, block_subsidy)?
            .into_iter()
            .filter_map(|(receiver, amount)| {
                Some((*funding_stream_address(height, net, receiver)?, amount))
            })
            .chain(net.lockbox_disbursements(height))
            .filter_map(|(addr, amount)| {
                Some((Zatoshis::try_from(amount).ok()?, addr.try_into().ok()?))
            })
            .collect::<Vec<_>>();

        // Ycash (W1-Y6): the YDF output ycashd's miner adds (required until the mandate ends,
        // then the node's `mining.ydf` share, none by default); Ycash has no funding streams or
        // lockbox, so it is the only one.
        #[cfg(feature = "ycash")]
        funding_stream_outputs.extend(
            super::ycash::ydf_output(net, height, block_subsidy, miner_params.ydf_percentage())
                .and_then(|(amount, addr)| {
                    Some((Zatoshis::try_from(amount).ok()?, addr.try_into().ok()?))
                }),
        );

        funding_stream_outputs.sort_unstable();

        Ok(Self {
            miner_reward_address,
            funding_stream_outputs,
        })
    }

    /// Returns exact sigops and a serialized-size upper bound that reserves the
    /// maximum coinbase input script.
    #[allow(clippy::unwrap_in_result)]
    fn resource_usage(
        &self,
        version: TxVersion,
    ) -> Result<CoinbaseResourceUsage, TransactionError> {
        const V4_FIXED_FIELDS_BYTES: usize = 16;
        const V5_AND_V6_FIXED_FIELDS_BYTES: usize = 20;
        const OUTPOINT_BYTES: usize = 36;
        const SEQUENCE_BYTES: usize = 4;
        const VALUE_BALANCE_BYTES: usize = 8;
        const ANCHOR_BYTES: usize = 32;
        const SIGNATURE_BYTES: usize = 64;

        let compact_size_bytes = |value| {
            CompactSizeMessage::try_from(value)
                .expect("coinbase component length fits in a network message")
                .zcash_serialized_size()
        };

        let max_coinbase_input_bytes = OUTPOINT_BYTES
            + compact_size_bytes(MAX_COINBASE_SCRIPT_LEN)
            + MAX_COINBASE_SCRIPT_LEN
            + SEQUENCE_BYTES;

        let mut transparent_outputs = self.funding_stream_outputs.clone();
        if let MinerRewardAddress::Transparent(addr) = self.miner_reward_address {
            transparent_outputs.push((Zatoshis::ZERO, addr));
        }

        let transparent_output_bytes = transparent_outputs
            .iter()
            .map(|(amount, addr)| {
                let output = TxOut::new(*amount, addr.script().into());
                let mut bytes = Vec::new();
                output
                    .write(&mut bytes)
                    .expect("serializing a transparent output to memory cannot fail");
                bytes.len()
            })
            .sum::<usize>();

        // Ycash: a post-quantum reward output is one more transparent output, of a script the
        // builder has no address for: 8 bytes of value, the script's length and the script.
        #[cfg(feature = "ycash")]
        let (pq_outputs, pq_output_bytes) = match self.miner_reward_address {
            MinerRewardAddress::Pq(key) => {
                let script = pq_miner_script(&key)?;
                let len = script.as_raw_bytes().len();
                (1, 8 + compact_size_bytes(len) + len)
            }
            _ => (0, 0),
        };
        #[cfg(not(feature = "ycash"))]
        let (pq_outputs, pq_output_bytes) = (0, 0);

        let transparent_bytes = compact_size_bytes(1)
            + max_coinbase_input_bytes
            + compact_size_bytes(transparent_outputs.len() + pq_outputs)
            + transparent_output_bytes
            + pq_output_bytes;

        let orchard_proof_bytes = ::orchard::Proof::expected_proof_size(1);
        let orchard_bundle_bytes = compact_size_bytes(1)
            + ACTION_SIZE
            + 1
            + VALUE_BALANCE_BYTES
            + ANCHOR_BYTES
            + compact_size_bytes(orchard_proof_bytes)
            + orchard_proof_bytes
            + SIGNATURE_BYTES
            + SIGNATURE_BYTES;
        let (fixed_fields_bytes, shielded_bytes) = match version {
            TxVersion::V6 => {
                let sapling = compact_size_bytes(0) + compact_size_bytes(0);
                let orchard = compact_size_bytes(0);
                let ironwood = match self.miner_reward_address {
                    MinerRewardAddress::Ironwood(_) => orchard_bundle_bytes,
                    _ => compact_size_bytes(0),
                };

                (V5_AND_V6_FIXED_FIELDS_BYTES, sapling + orchard + ironwood)
            }
            TxVersion::V5 => {
                let sapling = compact_size_bytes(0) + compact_size_bytes(0);
                let orchard = compact_size_bytes(0);

                (V5_AND_V6_FIXED_FIELDS_BYTES, sapling + orchard)
            }
            TxVersion::V4 => {
                let sapling = VALUE_BALANCE_BYTES + compact_size_bytes(0) + compact_size_bytes(0);
                let joinsplit_count = compact_size_bytes(0);
                // Ycash: one v4 output description (948 bytes) and the binding signature.
                #[cfg(feature = "ycash")]
                let sapling = match self.miner_reward_address {
                    MinerRewardAddress::Sapling(_) => sapling + 948 + SIGNATURE_BYTES,
                    _ => sapling,
                };

                (V4_FIXED_FIELDS_BYTES, sapling + joinsplit_count)
            }
            _ => {
                return Err(TransactionError::CoinbaseConstruction(format!(
                    "Block production does not support the {version:?} transaction format"
                )));
            }
        };

        let sigops = transparent_outputs
            .iter()
            .filter(|(_, addr)| matches!(addr, TransparentAddress::PublicKeyHash(_)))
            .count()
            .try_into()
            .expect("coinbase transparent output count fits in u32");
        let shielded_action_counts = match self.miner_reward_address {
            MinerRewardAddress::Ironwood(_) => ShieldedActionCounts {
                ironwood_actions: 1,
                ..Default::default()
            },
            MinerRewardAddress::Transparent(_) => ShieldedActionCounts::default(),
            #[cfg(feature = "ycash")]
            MinerRewardAddress::Pq(_) => ShieldedActionCounts::default(),
            #[cfg(feature = "ycash")]
            MinerRewardAddress::Sapling(_) => ShieldedActionCounts {
                sapling_ios: 1,
                ..Default::default()
            },
        };

        Ok(CoinbaseResourceUsage {
            max_serialized_size: fixed_fields_bytes + transparent_bytes + shielded_bytes,
            sigops,
            shielded_action_counts,
        })
    }
}

impl TransactionTemplate<NegativeOrZero> {
    /// Returns the fee-independent [`CoinbaseResourceUsage`] without generating
    /// proofs.
    pub(super) fn coinbase_resource_usage(
        net: &Network,
        height: Height,
        miner_params: &MinerParams,
        issuance_deficit: Option<Amount<NonNegative>>,
    ) -> Result<CoinbaseResourceUsage, TransactionError> {
        let block_subsidy = block_subsidy(height, net, issuance_deficit)?;
        let plan = CoinbasePlan::new(net, height, miner_params, block_subsidy)?;
        let branch = BranchId::for_height(net, BlockHeight::from(height));
        let version = TxVersion::suggested_for_branch(branch);

        plan.resource_usage(version)
    }

    /// Constructs a transaction template for a coinbase transaction.
    ///
    /// `txs_fee` is the sum of all non-coinbase fees before the NSM contribution.
    pub fn new_coinbase(
        net: &Network,
        height: Height,
        miner_params: &MinerParams,
        txs_fee: Amount<NonNegative>,
        nsm_value_balance: Option<Amount<NonNegative>>,
    ) -> Result<Self, TransactionError> {
        Self::new_coinbase_with_yugen_run(
            net,
            height,
            miner_params,
            txs_fee,
            nsm_value_balance,
            &[],
        )
    }

    /// kogany (Yugen M5, Y10): [`Self::new_coinbase`] whose last outputs are the Yugen record
    /// run `run` (script, value), paid out of the miner's reward (ycash6 `AddOutputsToCoinbaseTxAndSign`:
    /// "the record run is the last transparent outputs (§13.3.12), paid out of the fees",
    /// `src/miner.cpp:160-164` at `upgrade/yugen`).
    ///
    /// A run output whose script is P2PKH or P2SH is added through the builder (so a Sapling
    /// reward's binding signature covers it); any other script (post-quantum, empty) is appended
    /// to the built transaction, which only a coinbase without a shielded output allows.
    pub fn new_coinbase_with_yugen_run(
        net: &Network,
        height: Height,
        miner_params: &MinerParams,
        txs_fee: Amount<NonNegative>,
        nsm_value_balance: Option<Amount<NonNegative>>,
        run: &[(Vec<u8>, u64)],
    ) -> Result<Self, TransactionError> {
        let run_total = run
            .iter()
            .try_fold(0u64, |acc, (_, v)| acc.checked_add(*v))
            .and_then(|t| i64::try_from(t).ok())
            .ok_or_else(|| {
                TransactionError::CoinbaseConstruction("the record run overflows".to_string())
            })?;
        let block_subsidy = block_subsidy(height, net, nsm_value_balance)?;
        let plan = CoinbasePlan::new(net, height, miner_params, block_subsidy)?;
        let miner_fees = miner_fee_share(height, net, txs_fee);
        let miner_reward = miner_subsidy(height, net, block_subsidy)? + miner_fees;
        // Ycash (W1-Y6): the optional post-mandate YDF output also comes out of the miner's share.
        #[cfg(feature = "ycash")]
        let miner_reward = miner_reward?
            - super::ycash::optional_ydf_share(
                net,
                height,
                block_subsidy,
                miner_params.ydf_percentage(),
            );
        let miner_reward = (miner_reward?
            - Amount::<NonNegative>::try_from(run_total).map_err(|error| {
                TransactionError::CoinbaseConstruction(format!("the record run: {error}"))
            })?)
        .map_err(|error| {
            TransactionError::CoinbaseConstruction(format!(
                "the record run exceeds the miner's reward: {error}"
            ))
        })?;
        let miner_reward = Zatoshis::try_from(miner_reward)?;

        // Ycash (pqready plan PQ-D4, PQ-D5): a post-quantum reward is a script the builder has
        // no address for, so the coinbase is built as `getcoinbasetemplatefor` builds a `pq`
        // payout: the reward output, then the fund output and the record run.
        #[cfg(feature = "ycash")]
        if let MinerRewardAddress::Pq(key) = plan.miner_reward_address {
            return Self::pq_coinbase_with_run(
                net,
                height,
                &key,
                miner_reward,
                super::ycash::ydf_output(net, height, block_subsidy, miner_params.ydf_percentage()),
                run,
                miner_fees,
                super::ycash::template_founders_reward(net, height, block_subsidy),
                miner_params,
            );
        }

        let mut builder = Builder::new(
            net,
            BlockHeight::from(height),
            BuildConfig::Coinbase {
                miner_data: miner_params.data().clone(),
            },
        );

        let default_memo = MemoBytes::empty();
        let memo = miner_params.memo().unwrap_or(&default_memo);

        // Arms halo2's prepared commitment tables on the process-wide proving key
        // that `Builder::build_coinbase` below proves a shielded reward output with. The
        // prepared state is cached inside the key's params for the process
        // lifetime and repeat arming is free, so the first shielded coinbase pays
        // it once; without halo2's opt-in `orbits` feature it is a documented
        // no-op. Called only when a shielded reward output was actually added, so
        // transparent miners never force the expensive
        // proving-key build.
        let arm_shielded_reward_proving_key = || -> Result<(), TransactionError> {
            let branch = BranchId::for_height(net, BlockHeight::from(height));
            // Both pools share the circuit at every branch that supports them, so
            // the Orchard-pool mapping covers Ironwood rewards too (this mirrors
            // the derivation in `Builder::build_coinbase`).
            if let Some(version) = bundle_version_for_branch(branch, ::orchard::ValuePool::Orchard)
            {
                let prepared = cached_orchard_proving_key(version.circuit_version())
                    .map_err(|error| {
                        TransactionError::CoinbaseConstruction(format!(
                            "Failed to prepare shielded reward proving key: {error}"
                        ))
                    })?
                    .prepare_proving();
                tracing::debug!(
                    ?height,
                    prepared,
                    "armed the coinbase proving key's prepared commitment tables",
                );
            }
            Ok(())
        };

        match plan.miner_reward_address {
            MinerRewardAddress::Ironwood(addr) => {
                builder
                    .add_ironwood_output::<String>(
                        Some(::orchard::keys::OutgoingViewingKey::from([0u8; 32])),
                        addr,
                        miner_reward,
                        memo.clone(),
                    )
                    .map_err(|error| {
                        TransactionError::CoinbaseConstruction(format!(
                            "Failed to add Ironwood output: {error}"
                        ))
                    })?;
                arm_shielded_reward_proving_key()?;
            }
            MinerRewardAddress::Transparent(addr) => {
                builder.add_transparent_output(&addr, miner_reward)?;
            }
            #[cfg(feature = "ycash")]
            MinerRewardAddress::Pq(_) => {
                return Err(TransactionError::CoinbaseConstruction(
                    "a post-quantum reward is built by pq_coinbase_with_run".to_string(),
                ));
            }
            #[cfg(feature = "ycash")]
            MinerRewardAddress::Sapling(addr) => {
                builder
                    .add_sapling_output::<String>(
                        Some(sapling_crypto::keys::OutgoingViewingKey([0u8; 32])),
                        addr,
                        miner_reward,
                        memo.clone(),
                    )
                    .map_err(|error| {
                        TransactionError::CoinbaseConstruction(format!(
                            "Failed to add Sapling output: {error}"
                        ))
                    })?;
            }
        }

        for (fs_amount, fs_addr) in plan.funding_stream_outputs {
            builder.add_transparent_output(&fs_addr, fs_amount)?;
        }

        // kogany (Yugen M5, KY-19): a Sapling reward with a run output the builder has no
        // address for (post-quantum, empty) is built and signed after the run, as ycashd signs
        // its coinbase after appending the run and as `getcoinbasetemplatefor` builds a Sapling
        // coinbase; the Ycash fund output is the plan's only funding stream output.
        #[cfg(feature = "ycash")]
        if let MinerRewardAddress::Sapling(to) = plan.miner_reward_address {
            if run.iter().any(|(script, _)| !is_p2pkh_or_p2sh(script)) {
                return Self::sapling_coinbase_with_run(
                    net,
                    height,
                    to,
                    miner_reward,
                    super::ycash::ydf_output(
                        net,
                        height,
                        block_subsidy,
                        miner_params.ydf_percentage(),
                    ),
                    run,
                    miner_fees,
                    super::ycash::template_founders_reward(net, height, block_subsidy),
                    miner_params,
                );
            }
        }

        // kogany (Yugen M5, Y10): the record run, last, in order.
        let mut appended_run: Vec<(Vec<u8>, u64)> = Vec::new();
        for (script, value) in run {
            let address = match script.as_slice() {
                [0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] => <[u8; 20]>::try_from(hash)
                    .ok()
                    .map(TransparentAddress::PublicKeyHash),
                [0xa9, 0x14, hash @ .., 0x87] => <[u8; 20]>::try_from(hash)
                    .ok()
                    .map(TransparentAddress::ScriptHash),
                _ => None,
            };
            match (address, appended_run.is_empty()) {
                (Some(address), true) => {
                    builder.add_transparent_output(&address, Zatoshis::from_u64(*value)?)?
                }
                _ => appended_run.push((script.clone(), *value)),
            }
        }
        if !appended_run.is_empty()
            && !matches!(
                plan.miner_reward_address,
                MinerRewardAddress::Transparent(_)
            )
        {
            return Err(TransactionError::CoinbaseConstruction(
                "a Yugen record run output with a script other than P2PKH or P2SH needs a transparent miner address".to_string(),
            ));
        }

        // Ycash (beta3 item 3): a Sapling reward output is proved with the node's Sapling output
        // parameters (`sapling_coinbase`); every other coinbase asks for no Sapling proof.
        #[cfg(feature = "ycash")]
        let build_result = match plan.miner_reward_address {
            MinerRewardAddress::Sapling(_) => {
                let prover = sapling_coinbase::installed_output_prover().ok_or_else(|| {
                    TransactionError::CoinbaseConstruction(sapling_coinbase::NOT_LOADED.to_string())
                })?;
                builder.build_coinbase(rand_10::rng(), &NoSaplingProver, prover.parameters())?
            }
            _ => builder.build_coinbase(rand_10::rng(), &NoSaplingProver, &NoSaplingProver)?,
        };
        #[cfg(not(feature = "ycash"))]
        let build_result =
            builder.build_coinbase(rand_10::rng(), &NoSaplingProver, &NoSaplingProver)?;

        let tx = build_result.transaction();
        let mut data = vec![];
        tx.write(&mut data)?;
        if !appended_run.is_empty() {
            return Self::coinbase_with_appended_run(
                data,
                &appended_run,
                miner_fees,
                tx.sigops(),
                #[cfg(feature = "ycash")]
                super::ycash::template_founders_reward(net, height, block_subsidy),
                miner_params,
            );
        }

        let auth_digest = tx.auth_commitment().as_ref().try_into()?;
        // Ycash (W1-Y6): a v4 coinbase has no authorizing data digest; report the placeholder,
        // as the mempool templates above and ycashd do.
        #[cfg(feature = "ycash")]
        let auth_digest = if matches!(tx.version(), TxVersion::V4) {
            AUTH_DIGEST_PLACEHOLDER
        } else {
            auth_digest
        };

        let coinbase = Self {
            data: data.into(),
            hash: tx.txid().as_ref().into(),
            auth_digest,
            depends: Vec::new(),
            fee: (-miner_fees).constrain()?,
            sigops: tx.sigops(),
            #[cfg(feature = "ycash")]
            founders_reward: super::ycash::template_founders_reward(net, height, block_subsidy),
            #[cfg(feature = "yugen")]
            yugen_bundle: None,
            required: true,
        };
        // Ycash (W8-b): the Yellowback tag after the coinbase data (ycashd's COINBASE_FLAGS).
        #[cfg(feature = "ycash")]
        let coinbase = super::get_block_template::ycash::append_coinbase_flags(
            coinbase,
            &miner_params
                .yellowback()
                .map(super::get_block_template::ycash::YellowbackMiner::flags)
                .unwrap_or_default(),
        )?;
        Ok(coinbase)
    }
}

/// Is `script` a P2PKH or P2SH script (one the coinbase builder has an address for)?
#[cfg(feature = "ycash")]
fn is_p2pkh_or_p2sh(script: &[u8]) -> bool {
    matches!(script, [0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] if hash.len() == 20)
        || matches!(script, [0xa9, 0x14, hash @ .., 0x87] if hash.len() == 20)
}

impl TransactionTemplate<NegativeOrZero> {
    /// kogany (Yugen M5, KY-19): the coinbase paying `miner_reward` to the Sapling address `to`,
    /// then the fund output `fund` and the record run `run`, its binding signature made over the
    /// whole transaction (`get_block_template::coinbase_for::build_coinbase`).
    #[cfg(feature = "ycash")]
    #[allow(clippy::too_many_arguments)]
    fn sapling_coinbase_with_run(
        net: &Network,
        height: Height,
        to: sapling_crypto::PaymentAddress,
        miner_reward: Zatoshis,
        fund: Option<(Amount<NonNegative>, zakura_chain::transparent::Address)>,
        run: &[(Vec<u8>, u64)],
        miner_fees: Amount<NonNegative>,
        founders_reward: Option<Amount<NonNegative>>,
        miner_params: &MinerParams,
    ) -> Result<Self, TransactionError> {
        use super::get_block_template::coinbase_for::{build_coinbase, CoinbaseAmounts, Payout};
        let construction = |error: String| TransactionError::CoinbaseConstruction(error);
        let amount = Amount::<NonNegative>::try_from(miner_reward.into_u64())
            .map_err(|error| construction(error.to_string()))?;
        let amounts = CoinbaseAmounts {
            subsidy: Amount::zero(),
            fund: fund.map(|(value, address)| (value, address.script())),
            fund_rule: "none",
            fees: miner_fees,
            amount,
            run: run.to_vec(),
            // The reward this builds from is already net of the withheld Yugen fees.
            withheld: Amount::zero(),
        };
        let prover = sapling_coinbase::installed_output_prover()
            .ok_or_else(|| construction(sapling_coinbase::NOT_LOADED.to_string()))?;
        let tx = build_coinbase(
            net,
            height,
            &Payout::Sapling(to),
            &amounts,
            &[],
            Some(&prover),
        )
        .map_err(construction)?;
        let sigops = tx.sigops();
        Self::coinbase_with_appended_run(
            tx.zcash_serialize_to_vec()?,
            &[],
            miner_fees,
            sigops,
            founders_reward,
            miner_params,
        )
    }

    /// Ycash (pqready plan PQ-D4, PQ-D5): the coinbase paying `miner_reward` to the post-quantum
    /// key `key` (one TX_PQPKH output), then the fund output `fund` and the record run `run`
    /// (`get_block_template::coinbase_for::build_coinbase`, the `pq` payout). Nothing signs a
    /// transparent coinbase's outputs. Its input script is the stock coinbase's: `<height>`,
    /// then the miner data push (`OP_0` without `mining.extra_coinbase_data`, which makes it
    /// ycashd's `<height> OP_0 <flags>`; the marker and the configured text with it), then the
    /// Yellowback tag, as ycashd writes its coinbase flags whatever the miner address is.
    #[cfg(feature = "ycash")]
    #[allow(clippy::too_many_arguments)]
    fn pq_coinbase_with_run(
        net: &Network,
        height: Height,
        key: &zakura_chain::transparent::PqKeyId,
        miner_reward: Zatoshis,
        fund: Option<(Amount<NonNegative>, zakura_chain::transparent::Address)>,
        run: &[(Vec<u8>, u64)],
        miner_fees: Amount<NonNegative>,
        founders_reward: Option<Amount<NonNegative>>,
        miner_params: &MinerParams,
    ) -> Result<Self, TransactionError> {
        use super::get_block_template::coinbase_for::{build_coinbase, CoinbaseAmounts, Payout};
        let construction = |error: String| TransactionError::CoinbaseConstruction(error);
        let amount = Amount::<NonNegative>::try_from(miner_reward.into_u64())
            .map_err(|error| construction(error.to_string()))?;
        let amounts = CoinbaseAmounts {
            subsidy: Amount::zero(),
            fund: fund.map(|(value, address)| (value, address.script())),
            fund_rule: "none",
            fees: miner_fees,
            amount,
            run: run.to_vec(),
            // The reward this builds from is already net of the withheld Yugen fees.
            withheld: Amount::zero(),
        };
        let mut tx = build_coinbase(
            net,
            height,
            &Payout::Pq(pq_miner_script(key)?),
            &amounts,
            &[],
            None,
        )
        .map_err(construction)?;
        // `build_coinbase` writes ycashd's `OP_0` after the height. The stock coinbase writes
        // the miner data push there (`BuildConfig::Coinbase::miner_data`), and so does this
        // one: `mining.extra_coinbase_data` is not dropped for a post-quantum miner address.
        if let (Some(miner_data), Some(zakura_chain::transparent::Input::Coinbase { data, .. })) = (
            miner_params.data().as_ref(),
            match &mut tx {
                zakura_chain::transaction::Transaction::V4 { inputs, .. } => inputs.first_mut(),
                _ => None,
            },
        ) {
            *data = Vec::<u8>::from(miner_data);
        }
        let sigops = tx.sigops();
        Self::coinbase_with_appended_run(
            tx.zcash_serialize_to_vec()?,
            &[],
            miner_fees,
            sigops,
            founders_reward,
            miner_params,
        )
    }

    /// kogany (Yugen M5, Y10): the coinbase `data` with the record run outputs `run` appended
    /// (a transparent coinbase: nothing signs its outputs).
    fn coinbase_with_appended_run(
        data: Vec<u8>,
        run: &[(Vec<u8>, u64)],
        miner_fees: Amount<NonNegative>,
        sigops: u32,
        #[cfg(feature = "ycash")] founders_reward: Option<Amount<NonNegative>>,
        miner_params: &MinerParams,
    ) -> Result<Self, TransactionError> {
        use zakura_chain::serialization::ZcashDeserializeInto;
        let mut tx: zakura_chain::transaction::Transaction = data
            .as_slice()
            .zcash_deserialize_into()
            .map_err(|error| TransactionError::CoinbaseConstruction(error.to_string()))?;
        for (script, value) in run {
            let value = Amount::<NonNegative>::try_from(*value).map_err(|error| {
                TransactionError::CoinbaseConstruction(format!("the record run: {error}"))
            })?;
            use zakura_chain::transaction::Transaction as T;
            let outputs = match &mut tx {
                T::V1 { outputs, .. }
                | T::V2 { outputs, .. }
                | T::V3 { outputs, .. }
                | T::V4 { outputs, .. }
                | T::V5 { outputs, .. }
                | T::V6 { outputs, .. } => outputs,
            };
            outputs.push(zakura_chain::transparent::Output {
                value,
                lock_script: zakura_chain::transparent::Script::new(script),
            });
        }
        let coinbase = Self {
            data: (&tx).into(),
            hash: tx.hash(),
            auth_digest: AUTH_DIGEST_PLACEHOLDER,
            depends: Vec::new(),
            fee: (-miner_fees).constrain()?,
            sigops,
            #[cfg(feature = "ycash")]
            founders_reward,
            #[cfg(feature = "yugen")]
            yugen_bundle: None,
            required: true,
        };
        #[cfg(feature = "ycash")]
        let coinbase = super::get_block_template::ycash::append_coinbase_flags(
            coinbase,
            &miner_params
                .yellowback()
                .map(super::get_block_template::ycash::YellowbackMiner::flags)
                .unwrap_or_default(),
        )?;
        #[cfg(not(feature = "ycash"))]
        let _ = miner_params;
        Ok(coinbase)
    }
}

/// A Transaction object as returned by `getrawtransaction` and `getblock` RPC
/// requests.
#[allow(clippy::too_many_arguments)]
#[derive(
    Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, Getters, CopyGetters, new,
)]
pub struct TransactionObject {
    /// Whether specified block is in the active chain or not (only present with
    /// explicit "blockhash" argument)
    #[serde(skip_serializing_if = "Option::is_none")]
    #[getset(get_copy = "pub")]
    pub(crate) in_active_chain: Option<bool>,
    /// The raw transaction, encoded as hex bytes.
    #[serde(with = "crate::methods::hex_data")]
    #[getset(get = "pub")]
    pub(crate) hex: SerializedTransaction,
    /// The height of the block in the best chain that contains the tx, -1 if
    /// it's in a side chain block, or `None` if the tx is in the mempool.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[getset(get_copy = "pub")]
    pub(crate) height: Option<i32>,
    /// The height diff between the block containing the tx and the best chain
    /// tip + 1, 0 if it's in a side chain, or `None` if the tx is in the
    /// mempool.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[getset(get_copy = "pub")]
    pub(crate) confirmations: Option<i64>,

    /// Transparent inputs of the transaction.
    #[serde(rename = "vin")]
    #[getset(get = "pub")]
    pub(crate) inputs: Vec<Input>,

    /// Transparent outputs of the transaction.
    #[serde(rename = "vout")]
    #[getset(get = "pub")]
    pub(crate) outputs: Vec<Output>,

    /// Sapling spends of the transaction.
    #[serde(rename = "vShieldedSpend")]
    #[getset(get = "pub")]
    pub(crate) shielded_spends: Vec<ShieldedSpend>,

    /// Sapling outputs of the transaction.
    #[serde(rename = "vShieldedOutput")]
    #[getset(get = "pub")]
    pub(crate) shielded_outputs: Vec<ShieldedOutput>,

    /// Transparent outputs of the transaction.
    #[serde(rename = "vjoinsplit")]
    #[getset(get = "pub")]
    pub(crate) joinsplits: Vec<JoinSplit>,

    /// Sapling binding signature of the transaction.
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "opthex",
        default,
        rename = "bindingSig"
    )]
    #[getset(get_copy = "pub")]
    pub(crate) binding_sig: Option<[u8; 64]>,

    /// JoinSplit public key of the transaction.
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "opthex",
        default,
        rename = "joinSplitPubKey"
    )]
    #[getset(get_copy = "pub")]
    pub(crate) joinsplit_pub_key: Option<[u8; 32]>,

    /// JoinSplit signature of the transaction.
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "opthex",
        default,
        rename = "joinSplitSig"
    )]
    #[getset(get_copy = "pub")]
    pub(crate) joinsplit_sig: Option<[u8; transaction::JoinSplitSig::BYTE_SIZE]>,

    /// Orchard actions of the transaction.
    #[serde(rename = "orchard", skip_serializing_if = "Option::is_none")]
    #[getset(get = "pub")]
    pub(crate) orchard: Option<Orchard>,

    /// Ironwood actions of the transaction, omitted when the transaction has no
    /// Ironwood shielded data.
    #[serde(rename = "ironwood", skip_serializing_if = "Option::is_none")]
    #[new(default)]
    #[getset(get = "pub")]
    pub(crate) ironwood: Option<Orchard>,

    /// The net value of Sapling Spends minus Outputs in ZEC
    #[serde(rename = "valueBalance", skip_serializing_if = "Option::is_none")]
    #[getset(get_copy = "pub")]
    pub(crate) value_balance: Option<f64>,

    /// The net value of Sapling Spends minus Outputs in zatoshis
    #[serde(rename = "valueBalanceZat", skip_serializing_if = "Option::is_none")]
    #[getset(get_copy = "pub")]
    pub(crate) value_balance_zat: Option<i64>,

    /// The size of the transaction in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[getset(get_copy = "pub")]
    pub(crate) size: Option<i64>,

    /// The time the transaction was included in a block.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[getset(get_copy = "pub")]
    pub(crate) time: Option<i64>,

    /// The transaction identifier, encoded as hex bytes.
    #[serde(with = "hex")]
    #[getset(get_copy = "pub")]
    pub txid: transaction::Hash,

    /// The transaction's auth digest. For pre-v5 transactions this will be
    /// ffff..ffff
    #[serde(
        rename = "authdigest",
        with = "opthex",
        skip_serializing_if = "Option::is_none",
        default
    )]
    #[getset(get_copy = "pub")]
    pub(crate) auth_digest: Option<transaction::AuthDigest>,

    /// Whether the overwintered flag is set
    #[getset(get_copy = "pub")]
    pub(crate) overwintered: bool,

    /// The version of the transaction.
    #[getset(get_copy = "pub")]
    pub(crate) version: u32,

    /// The version group ID.
    #[serde(
        rename = "versiongroupid",
        with = "opthex",
        skip_serializing_if = "Option::is_none",
        default
    )]
    #[getset(get = "pub")]
    pub(crate) version_group_id: Option<Vec<u8>>,

    /// The lock time
    #[serde(rename = "locktime")]
    #[getset(get_copy = "pub")]
    pub(crate) lock_time: u32,

    /// The block height after which the transaction expires.
    /// Included for Overwinter+ transactions (matching zcashd), omitted for V1/V2.
    /// See: <https://github.com/zcash/zcash/blob/v6.11.0/src/rpc/rawtransaction.cpp#L224-L226>
    #[serde(rename = "expiryheight", skip_serializing_if = "Option::is_none")]
    #[getset(get_copy = "pub")]
    pub(crate) expiry_height: Option<Height>,

    /// The block hash
    #[serde(
        rename = "blockhash",
        with = "opthex",
        skip_serializing_if = "Option::is_none",
        default
    )]
    #[getset(get_copy = "pub")]
    pub(crate) block_hash: Option<block::Hash>,

    /// The block height after which the transaction expires
    #[serde(rename = "blocktime", skip_serializing_if = "Option::is_none")]
    #[getset(get_copy = "pub")]
    pub(crate) block_time: Option<i64>,

    /// kogany (Yugen, beta6): the read-only `yugen` object of a Yugen transaction, as ycashd
    /// writes it (`super::ycash_yugen`); absent for any other transaction.
    #[cfg(feature = "yugen")]
    #[serde(rename = "yugen", skip_serializing_if = "Option::is_none", default)]
    #[new(default)]
    #[getset(get = "pub")]
    pub(crate) yugen: Option<serde_json::Value>,
}

/// The transparent input of a transaction.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum Input {
    /// A coinbase input.
    Coinbase {
        /// The coinbase scriptSig as hex.
        #[serde(with = "crate::methods::hex_data")]
        coinbase: Vec<u8>,
        /// The script sequence number.
        sequence: u32,
    },
    /// A non-coinbase input.
    NonCoinbase {
        /// The transaction id.
        txid: String,
        /// The vout index.
        vout: u32,
        /// The script.
        #[serde(rename = "scriptSig")]
        script_sig: ScriptSig,
        /// The script sequence number.
        sequence: u32,
        /// The value of the output being spent in ZEC.
        #[serde(skip_serializing_if = "Option::is_none")]
        value: Option<f64>,
        /// The value of the output being spent, in zats, named to match zcashd.
        #[serde(rename = "valueSat", skip_serializing_if = "Option::is_none")]
        value_zat: Option<i64>,
        /// The address of the output being spent.
        #[serde(skip_serializing_if = "Option::is_none")]
        address: Option<String>,
    },
}

/// The transparent output of a transaction.
#[derive(
    Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, Getters, CopyGetters, new,
)]
pub struct Output {
    /// The value in ZEC.
    #[getset(get_copy = "pub")]
    value: f64,
    /// The value in zats.
    #[serde(rename = "valueZat")]
    #[getset(get_copy = "pub")]
    value_zat: i64,
    /// Ycash (beta3 item 6): ycashd's `valueSat`, the value in zats under its insight name
    /// (`ycash6 src/rpc/rawtransaction.cpp` `TxToJSON`).
    #[cfg(feature = "ycash")]
    #[serde(rename = "valueSat", skip_serializing_if = "Option::is_none", default)]
    #[getset(get_copy = "pub")]
    #[new(value = "Some(value_zat)")]
    value_sat: Option<i64>,
    /// index.
    #[getset(get_copy = "pub")]
    n: u32,
    /// The scriptPubKey.
    #[serde(rename = "scriptPubKey")]
    #[getset(get = "pub")]
    script_pub_key: ScriptPubKey,
}

/// The output object returned by `gettxout` RPC requests.
#[derive(
    Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, Getters, CopyGetters, new,
)]
pub struct OutputObject {
    /// The best chain tip hash, hex-encoded.
    #[serde(rename = "bestblock")]
    #[getset(get = "pub")]
    best_block: String,
    /// The number of confirmations for this output.
    #[getset(get_copy = "pub")]
    confirmations: u32,
    /// The value of this output in ZEC.
    #[getset(get_copy = "pub")]
    value: f64,
    /// The locking script for this output.
    #[serde(rename = "scriptPubKey")]
    #[getset(get = "pub")]
    script_pub_key: ScriptPubKey,
    /// The version of the transaction containing this output.
    #[getset(get_copy = "pub")]
    version: u32,
    /// Whether the output was created by a coinbase transaction.
    #[getset(get_copy = "pub")]
    coinbase: bool,
}
impl OutputObject {
    pub fn from_output(
        output: &zakura_chain::transparent::Output,
        best_block: String,
        confirmations: u32,
        version: u32,
        coinbase: bool,
        network: &Network,
    ) -> Self {
        let lock_script = &output.lock_script;
        let addresses = output.address(network).map(|addr| vec![addr.to_string()]);
        let req_sigs = addresses.as_ref().map(|a| a.len() as u32);

        let script_pub_key = ScriptPubKey::new(
            zcash_script::script::Code(lock_script.as_raw_bytes().to_vec()).to_asm(false),
            lock_script.clone(),
            req_sigs,
            zcash_script::script::Code(lock_script.as_raw_bytes().to_vec())
                .to_component()
                .ok()
                .and_then(|c| c.refine().ok())
                .and_then(|component| zcash_script::solver::standard(&component))
                .map(|kind| match kind {
                    zcash_script::solver::ScriptKind::PubKeyHash { .. } => "pubkeyhash",
                    zcash_script::solver::ScriptKind::ScriptHash { .. } => "scripthash",
                    zcash_script::solver::ScriptKind::MultiSig { .. } => "multisig",
                    zcash_script::solver::ScriptKind::NullData { .. } => "nulldata",
                    zcash_script::solver::ScriptKind::PubKey { .. } => "pubkey",
                })
                .unwrap_or("nonstandard")
                .to_string(),
            addresses,
        )
        .with_network_fields(network);

        Self {
            best_block,
            confirmations,
            value: crate::methods::types::zec::Zec::from(output.value()).lossy_zec(),
            script_pub_key,
            version,
            coinbase,
        }
    }
}

/// The scriptPubKey of a transaction output.
#[derive(
    Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, Getters, CopyGetters, new,
)]
pub struct ScriptPubKey {
    /// the asm.
    #[getset(get = "pub")]
    asm: String,
    /// the hex.
    #[serde(with = "hex")]
    #[getset(get = "pub")]
    hex: Script,
    /// The required sigs.
    #[serde(rename = "reqSigs")]
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    #[getset(get_copy = "pub")]
    req_sigs: Option<u32>,
    /// The type, eg 'pubkeyhash'.
    #[getset(get = "pub")]
    r#type: String,
    /// The addresses.
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    #[getset(get = "pub")]
    addresses: Option<Vec<String>>,
}

impl ScriptPubKey {
    /// The fields the node's network describes differently: under `ycash` (kogany W7-e),
    /// ycashd's `type`, `reqSigs` and `addresses` (`super::ycash_script`); otherwise unchanged.
    fn with_network_fields(self, _network: &Network) -> Self {
        #[cfg(feature = "ycash")]
        {
            let (req_sigs, r#type, addresses) =
                super::ycash_script::script_pub_key_fields(&self.hex, self.r#type, _network);
            // Zakura's disassembler stops at the Ycash opcodes (`[error]`).
            let asm = if self.asm.contains("[error]") {
                super::ycash_script::script_to_asm(self.hex.as_raw_bytes())
            } else {
                self.asm
            };
            Self {
                asm,
                req_sigs,
                r#type,
                addresses,
                ..self
            }
        }
        #[cfg(not(feature = "ycash"))]
        self
    }
}

/// The scriptSig of a transaction input.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, Getters, new)]
pub struct ScriptSig {
    /// The asm.
    #[getset(get = "pub")]
    asm: String,
    /// The hex.
    #[getset(get = "pub")]
    hex: Script,
}

/// A Sprout JoinSplit of a transaction.
#[allow(clippy::too_many_arguments)]
#[derive(
    Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, Getters, CopyGetters, new,
)]
pub struct JoinSplit {
    /// Public input value in ZEC.
    #[serde(rename = "vpub_old")]
    #[getset(get_copy = "pub")]
    old_public_value: f64,
    /// Public input value in zatoshis.
    #[serde(rename = "vpub_oldZat")]
    #[getset(get_copy = "pub")]
    old_public_value_zat: i64,
    /// Public input value in ZEC.
    #[serde(rename = "vpub_new")]
    #[getset(get_copy = "pub")]
    new_public_value: f64,
    /// Public input value in zatoshis.
    #[serde(rename = "vpub_newZat")]
    #[getset(get_copy = "pub")]
    new_public_value_zat: i64,
    /// Merkle root of the Sprout note commitment tree.
    #[serde(
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    anchor: [u8; 32],
    /// The nullifier of the input notes.
    #[serde(
        serialize_with = "crate::methods::hex_serde::serialize_vec",
        deserialize_with = "crate::methods::hex_serde::deserialize_vec"
    )]
    #[getset(get = "pub")]
    nullifiers: Vec<[u8; 32]>,
    /// The commitments of the output notes.
    #[serde(
        serialize_with = "crate::methods::hex_serde::serialize_vec",
        deserialize_with = "crate::methods::hex_serde::deserialize_vec"
    )]
    #[getset(get = "pub")]
    commitments: Vec<[u8; 32]>,
    /// The onetime public key used to encrypt the ciphertexts
    #[serde(rename = "onetimePubKey")]
    #[serde(
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    one_time_pubkey: [u8; 32],
    /// The random seed
    #[serde(rename = "randomSeed")]
    #[serde(
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    random_seed: [u8; 32],
    /// The input notes MACs.
    #[serde(
        serialize_with = "crate::methods::hex_serde::serialize_vec",
        deserialize_with = "crate::methods::hex_serde::deserialize_vec"
    )]
    #[getset(get = "pub")]
    macs: Vec<[u8; 32]>,
    /// A zero-knowledge proof using the Sprout circuit.
    #[serde(
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get = "pub")]
    proof: Vec<u8>,
    /// The output notes ciphertexts.
    #[serde(
        serialize_with = "crate::methods::hex_serde::serialize_vec",
        deserialize_with = "crate::methods::hex_serde::deserialize_vec"
    )]
    #[getset(get = "pub")]
    ciphertexts: Vec<Vec<u8>>,
}

/// A Sapling spend of a transaction.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize, CopyGetters, new)]
pub struct ShieldedSpend {
    /// Value commitment to the input note.
    #[serde(with = "hex")]
    #[getset(get_copy = "pub")]
    cv: ValueCommitment,
    /// Merkle root of the Sapling note commitment tree.
    #[serde(
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    anchor: [u8; 32],
    /// The nullifier of the input note.
    #[serde(
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    nullifier: [u8; 32],
    /// The randomized public key for spendAuthSig.
    #[serde(
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    rk: [u8; 32],
    /// A zero-knowledge proof using the Sapling Spend circuit.
    #[serde(
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    proof: [u8; 192],
    /// A signature authorizing this Spend.
    #[serde(
        rename = "spendAuthSig",
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    spend_auth_sig: [u8; 64],
}

/// A Sapling output of a transaction.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize, CopyGetters, new)]
pub struct ShieldedOutput {
    /// Value commitment to the input note.
    #[serde(with = "hex")]
    #[getset(get_copy = "pub")]
    cv: ValueCommitment,
    /// The u-coordinate of the note commitment for the output note.
    #[serde(
        rename = "cmu",
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    cm_u: [u8; 32],
    /// A Jubjub public key.
    #[serde(
        rename = "ephemeralKey",
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    ephemeral_key: [u8; 32],
    /// The output note encrypted to the recipient.
    #[serde(rename = "encCiphertext", with = "arrayhex")]
    #[getset(get_copy = "pub")]
    enc_ciphertext: [u8; 580],
    /// A ciphertext enabling the sender to recover the output note.
    #[serde(
        rename = "outCiphertext",
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    out_ciphertext: [u8; 80],
    /// A zero-knowledge proof using the Sapling Output circuit.
    #[serde(
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    proof: [u8; 192],
}

/// Object with Orchard or Ironwood action information.
#[derive(
    Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, Getters, CopyGetters, new,
)]
pub struct Orchard {
    /// Array of Orchard or Ironwood actions.
    #[getset(get = "pub")]
    actions: Vec<OrchardAction>,
    /// The net value of Orchard or Ironwood actions in ZEC.
    #[serde(rename = "valueBalance")]
    #[getset(get_copy = "pub")]
    value_balance: f64,
    /// The net value of Orchard or Ironwood actions in zatoshis.
    #[serde(rename = "valueBalanceZat")]
    #[getset(get_copy = "pub")]
    value_balance_zat: i64,
    /// The flags.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[getset(get = "pub")]
    flags: Option<OrchardFlags>,
    /// A root of the Orchard or Ironwood note commitment tree at some block height in the past.
    #[serde(
        default,
        serialize_with = "crate::methods::hex_serde::serialize_option",
        deserialize_with = "crate::methods::hex_serde::deserialize_option"
    )]
    #[serde(skip_serializing_if = "Option::is_none")]
    #[getset(get_copy = "pub")]
    anchor: Option<[u8; 32]>,
    /// Encoding of aggregated zk-SNARK proofs for Orchard or Ironwood actions.
    #[serde(
        default,
        serialize_with = "crate::methods::hex_serde::serialize_option",
        deserialize_with = "crate::methods::hex_serde::deserialize_option"
    )]
    #[serde(skip_serializing_if = "Option::is_none")]
    #[getset(get = "pub")]
    proof: Option<Vec<u8>>,
    /// An Orchard or Ironwood binding signature on the SIGHASH transaction hash.
    #[serde(rename = "bindingSig")]
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        serialize_with = "crate::methods::hex_serde::serialize_option",
        deserialize_with = "crate::methods::hex_serde::deserialize_option"
    )]
    #[getset(get_copy = "pub")]
    binding_sig: Option<[u8; 64]>,
}

/// Object with Orchard or Ironwood flag information.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, CopyGetters, new)]
pub struct OrchardFlags {
    /// Whether Orchard or Ironwood outputs are enabled.
    #[serde(rename = "enableOutputs")]
    #[getset(get_copy = "pub")]
    enable_outputs: bool,
    /// Whether Orchard or Ironwood spends are enabled.
    #[serde(rename = "enableSpends")]
    #[getset(get_copy = "pub")]
    enable_spends: bool,
    /// Whether Ironwood cross-address transfers are enabled.
    ///
    /// This field is only serialized for Ironwood bundles.
    #[serde(
        rename = "enableCrossAddress",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[getset(get_copy = "pub")]
    #[new(default)]
    enable_cross_address: Option<bool>,
}

impl OrchardFlags {
    /// Returns a copy of these flags with the Ironwood cross-address flag set.
    pub fn with_cross_address(mut self, enable_cross_address: bool) -> Self {
        self.enable_cross_address = Some(enable_cross_address);
        self
    }
}

/// The Orchard or Ironwood action of a transaction.
#[allow(clippy::too_many_arguments)]
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize, CopyGetters, new)]
pub struct OrchardAction {
    /// A value commitment to the net value of the input note minus the output note.
    #[serde(
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    cv: [u8; 32],
    /// The nullifier of the input note.
    #[serde(
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    nullifier: [u8; 32],
    /// The randomized validating key for spendAuthSig.
    #[serde(
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    rk: [u8; 32],
    /// The x-coordinate of the note commitment for the output note.
    #[serde(
        rename = "cmx",
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    cm_x: [u8; 32],
    /// An encoding of an ephemeral Pallas public key.
    #[serde(
        rename = "ephemeralKey",
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    ephemeral_key: [u8; 32],
    /// The output note encrypted to the recipient.
    #[serde(rename = "encCiphertext", with = "arrayhex")]
    #[getset(get_copy = "pub")]
    enc_ciphertext: [u8; 580],
    /// A ciphertext enabling the sender to recover the output note.
    #[serde(
        rename = "spendAuthSig",
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    spend_auth_sig: [u8; 64],
    /// A signature authorizing the spend in this Action.
    #[serde(
        rename = "outCiphertext",
        serialize_with = "crate::methods::hex_data::serialize",
        deserialize_with = "hex::deserialize"
    )]
    #[getset(get_copy = "pub")]
    out_ciphertext: [u8; 80],
}

impl Orchard {
    fn from_orchard_shielded_data(
        shielded_data: Option<&orchard::ShieldedData>,
        value_balance: Amount<NegativeAllowed>,
    ) -> Self {
        Self::from_shielded_data(shielded_data, value_balance, false)
    }

    fn from_ironwood_shielded_data(
        shielded_data: &orchard::ShieldedData,
        value_balance: Amount<NegativeAllowed>,
    ) -> Self {
        Self::from_shielded_data(Some(shielded_data), value_balance, true)
    }

    fn from_shielded_data(
        shielded_data: Option<&orchard::ShieldedData>,
        value_balance: Amount<NegativeAllowed>,
        include_cross_address_flag: bool,
    ) -> Self {
        Self {
            actions: shielded_data.map_or_else(Vec::new, |data| {
                data.actions
                    .iter()
                    .map(|authorized_action| {
                        OrchardAction::from_authorized_action(
                            &authorized_action.action,
                            authorized_action.spend_auth_sig.into(),
                        )
                    })
                    .collect()
            }),
            value_balance: Zec::from(value_balance).lossy_zec(),
            value_balance_zat: value_balance.zatoshis(),
            flags: shielded_data.map(|data| {
                let flags = OrchardFlags::new(
                    data.flags.contains(orchard::Flags::ENABLE_OUTPUTS),
                    data.flags.contains(orchard::Flags::ENABLE_SPENDS),
                );

                if include_cross_address_flag {
                    flags.with_cross_address(
                        data.flags.contains(orchard::Flags::ENABLE_CROSS_ADDRESS),
                    )
                } else {
                    flags
                }
            }),
            anchor: shielded_data.map(|data| data.shared_anchor.bytes_in_display_order()),
            proof: shielded_data.map(|data| data.proof.bytes_in_display_order()),
            binding_sig: shielded_data.map(|data| data.binding_sig.into()),
        }
    }
}

impl OrchardAction {
    fn from_authorized_action(action: &orchard::Action, spend_auth_sig: [u8; 64]) -> Self {
        let cv: [u8; 32] = action.cv.into();
        let nullifier: [u8; 32] = action.nullifier.into();
        let rk: [u8; 32] = action.rk.into();
        let cm_x: [u8; 32] = action.cm_x.into();
        let ephemeral_key: [u8; 32] = action.ephemeral_key.into();
        let enc_ciphertext: [u8; 580] = action.enc_ciphertext.into();
        let out_ciphertext: [u8; 80] = action.out_ciphertext.into();

        OrchardAction {
            cv,
            nullifier,
            rk,
            cm_x,
            ephemeral_key,
            enc_ciphertext,
            spend_auth_sig,
            out_ciphertext,
        }
    }
}

impl Default for TransactionObject {
    fn default() -> Self {
        Self {
            hex: SerializedTransaction::from(
                [0u8; zakura_chain::transaction::MIN_TRANSPARENT_TX_SIZE as usize].to_vec(),
            ),
            height: Option::default(),
            confirmations: Option::default(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            shielded_spends: Vec::new(),
            shielded_outputs: Vec::new(),
            joinsplits: Vec::new(),
            orchard: None,
            ironwood: None,
            binding_sig: None,
            joinsplit_pub_key: None,
            joinsplit_sig: None,
            value_balance: None,
            value_balance_zat: None,
            size: None,
            time: None,
            txid: transaction::Hash::from([0u8; 32]),
            in_active_chain: None,
            auth_digest: None,
            overwintered: false,
            version: 4,
            version_group_id: None,
            lock_time: 0,
            expiry_height: None,
            block_hash: None,
            block_time: None,
            #[cfg(feature = "yugen")]
            yugen: None,
        }
    }
}

impl TransactionObject {
    /// Converts `tx` and `height` into a verbose
    /// [`GetRawTransactionResponse`](crate::methods::GetRawTransactionResponse).
    #[allow(clippy::too_many_arguments)]
    pub fn from_transaction(
        tx: impl AsRef<Transaction>,
        height: Option<block::Height>,
        confirmations: Option<i64>,
        network: &Network,
        block_time: Option<DateTime<Utc>>,
        block_hash: Option<block::Hash>,
        in_active_chain: Option<bool>,
        txid: transaction::Hash,
    ) -> Self {
        let tx = tx.as_ref();
        Self::from_serialized_transaction(
            tx,
            tx.into(),
            height,
            confirmations,
            network,
            block_time,
            block_hash,
            in_active_chain,
            txid,
        )
    }

    /// Converts `tx` like [`Self::from_transaction`], using `hex` as its Zcash
    /// consensus serialization instead of serializing it again.
    ///
    /// `hex` must be the serialization of `tx`.
    #[allow(clippy::unwrap_in_result)]
    #[allow(clippy::too_many_arguments)]
    pub fn from_serialized_transaction(
        tx: impl AsRef<Transaction>,
        hex: SerializedTransaction,
        height: Option<block::Height>,
        confirmations: Option<i64>,
        network: &Network,
        block_time: Option<DateTime<Utc>>,
        block_hash: Option<block::Hash>,
        in_active_chain: Option<bool>,
        txid: transaction::Hash,
    ) -> Self {
        let tx = tx.as_ref();
        let block_time = block_time.map(|bt| bt.timestamp());
        #[cfg(feature = "yugen")]
        let yugen = super::ycash_yugen::yugen_object(
            &tx,
            network,
            &super::ycash_yugen::YugenContext::default(),
        );
        Self {
            hex,
            height: if in_active_chain.unwrap_or_default() {
                height.map(|height| height.0 as i32)
            } else if block_hash.is_some() {
                // Side chain
                Some(-1)
            } else {
                // Mempool
                None
            },
            confirmations: if in_active_chain.unwrap_or_default() {
                confirmations
            } else if block_hash.is_some() {
                // Side chain
                Some(0)
            } else {
                // Mempool
                None
            },
            inputs: tx
                .inputs()
                .iter()
                .map(|input| match input {
                    zakura_chain::transparent::Input::Coinbase { sequence, .. } => {
                        Input::Coinbase {
                            coinbase: input
                                .coinbase_script()
                                .expect("we know it is a valid coinbase script"),
                            sequence: *sequence,
                        }
                    }
                    zakura_chain::transparent::Input::PrevOut {
                        sequence,
                        unlock_script,
                        outpoint,
                    } => Input::NonCoinbase {
                        txid: outpoint.hash.encode_hex(),
                        vout: outpoint.index,
                        script_sig: ScriptSig {
                            // https://github.com/zcash/zcash/blob/v6.11.0/src/rpc/rawtransaction.cpp#L240
                            asm: zcash_script::script::Code(unlock_script.as_raw_bytes().to_vec())
                                .to_asm(true),
                            hex: unlock_script.clone(),
                        },
                        sequence: *sequence,
                        value: None,
                        value_zat: None,
                        address: None,
                    },
                })
                .collect(),
            outputs: tx
                .outputs()
                .iter()
                .enumerate()
                .map(|output| {
                    // Parse the scriptPubKey to find destination addresses.
                    let (addresses, req_sigs) = output
                        .1
                        .address(network)
                        .map(|address| (vec![address.to_string()], 1))
                        .unzip();

                    Output {
                        value: Zec::from(output.1.value).lossy_zec(),
                        value_zat: output.1.value.zatoshis(),
                        #[cfg(feature = "ycash")]
                        value_sat: Some(output.1.value.zatoshis()),
                        n: output.0 as u32,
                        script_pub_key: ScriptPubKey {
                            // https://github.com/zcash/zcash/blob/v6.11.0/src/rpc/rawtransaction.cpp#L271
                            // https://github.com/zcash/zcash/blob/v6.11.0/src/rpc/rawtransaction.cpp#L45
                            asm: zcash_script::script::Code(
                                output.1.lock_script.as_raw_bytes().to_vec(),
                            )
                            .to_asm(false),
                            hex: output.1.lock_script.clone(),
                            req_sigs,
                            r#type: zcash_script::script::Code(
                                output.1.lock_script.as_raw_bytes().to_vec(),
                            )
                            .to_component()
                            .ok()
                            .and_then(|c| c.refine().ok())
                            .and_then(|component| zcash_script::solver::standard(&component))
                            .map(|kind| match kind {
                                zcash_script::solver::ScriptKind::PubKeyHash { .. } => "pubkeyhash",
                                zcash_script::solver::ScriptKind::ScriptHash { .. } => "scripthash",
                                zcash_script::solver::ScriptKind::MultiSig { .. } => "multisig",
                                zcash_script::solver::ScriptKind::NullData { .. } => "nulldata",
                                zcash_script::solver::ScriptKind::PubKey { .. } => "pubkey",
                            })
                            .unwrap_or("nonstandard")
                            .to_string(),
                            addresses,
                        }
                        .with_network_fields(network),
                    }
                })
                .collect(),
            shielded_spends: tx
                .sapling_spends_per_anchor()
                .map(|spend| {
                    let mut anchor = spend.per_spend_anchor.as_bytes();
                    anchor.reverse();

                    let mut nullifier = spend.nullifier.as_bytes();
                    nullifier.reverse();

                    let mut rk: [u8; 32] = spend.clone().rk.into();
                    rk.reverse();

                    let spend_auth_sig: [u8; 64] = spend.spend_auth_sig.into();

                    ShieldedSpend {
                        cv: spend.cv,
                        anchor,
                        nullifier,
                        rk,
                        proof: spend.zkproof.0,
                        spend_auth_sig,
                    }
                })
                .collect(),
            shielded_outputs: tx
                .sapling_outputs()
                .map(|output| {
                    let mut cm_u: [u8; 32] = output.cm_u.to_bytes();
                    cm_u.reverse();
                    let mut ephemeral_key: [u8; 32] = output.ephemeral_key.into();
                    ephemeral_key.reverse();
                    let enc_ciphertext: [u8; 580] = output.enc_ciphertext.into();
                    let out_ciphertext: [u8; 80] = output.out_ciphertext.into();

                    ShieldedOutput {
                        cv: output.cv,
                        cm_u,
                        ephemeral_key,
                        enc_ciphertext,
                        out_ciphertext,
                        proof: output.zkproof.0,
                    }
                })
                .collect(),
            joinsplits: tx
                .sprout_joinsplits()
                .map(|joinsplit| {
                    let mut ephemeral_key_bytes: [u8; 32] = joinsplit.ephemeral_key.to_bytes();
                    ephemeral_key_bytes.reverse();

                    JoinSplit {
                        old_public_value: Zec::from(joinsplit.vpub_old).lossy_zec(),
                        old_public_value_zat: joinsplit.vpub_old.zatoshis(),
                        new_public_value: Zec::from(joinsplit.vpub_new).lossy_zec(),
                        new_public_value_zat: joinsplit.vpub_new.zatoshis(),
                        anchor: joinsplit.anchor.bytes_in_display_order(),
                        nullifiers: joinsplit
                            .nullifiers
                            .iter()
                            .map(|n| n.bytes_in_display_order())
                            .collect(),
                        commitments: joinsplit
                            .commitments
                            .iter()
                            .map(|c| c.bytes_in_display_order())
                            .collect(),
                        one_time_pubkey: ephemeral_key_bytes,
                        random_seed: joinsplit.random_seed.bytes_in_display_order(),
                        macs: joinsplit
                            .vmacs
                            .iter()
                            .map(|m| m.bytes_in_display_order())
                            .collect(),
                        proof: joinsplit.zkproof.unwrap_or_default(),
                        ciphertexts: joinsplit
                            .enc_ciphertexts
                            .iter()
                            .map(|c| c.zcash_serialize_to_vec().unwrap_or_default())
                            .collect(),
                    }
                })
                .collect(),
            value_balance: Some(Zec::from(tx.sapling_value_balance().sapling_amount()).lossy_zec()),
            value_balance_zat: Some(tx.sapling_value_balance().sapling_amount().zatoshis()),
            orchard: Some(Orchard::from_orchard_shielded_data(
                tx.orchard_shielded_data(),
                tx.orchard_value_balance().orchard_amount(),
            )),
            ironwood: tx.ironwood_shielded_data().map(|ironwood_shielded_data| {
                Orchard::from_ironwood_shielded_data(
                    ironwood_shielded_data,
                    tx.ironwood_value_balance().ironwood_amount(),
                )
            }),
            binding_sig: tx.sapling_binding_sig().map(|raw_sig| raw_sig.into()),
            joinsplit_pub_key: tx.joinsplit_pub_key().map(|raw_key| {
                // Display order is reversed in the RPC output.
                let mut key: [u8; 32] = raw_key.into();
                key.reverse();
                key
            }),
            joinsplit_sig: tx.joinsplit_sig().map(|raw_sig| raw_sig.into()),
            size: tx.as_bytes().len().try_into().ok(),
            time: block_time,
            txid,
            in_active_chain,
            #[cfg(not(feature = "ycash"))]
            auth_digest: tx.auth_digest(),
            // Ycash (beta3 item 6): ycashd prints ffff..ffff for a pre-v5 transaction
            // (`ycash6 src/rpc/rawtransaction.cpp` `TxToJSON`, `GetAuthDigest`).
            #[cfg(feature = "ycash")]
            auth_digest: tx
                .auth_digest()
                .or(Some(transaction::AuthDigest([0xff; 32]))),
            overwintered: tx.is_overwintered(),
            version: tx.version(),
            version_group_id: tx.version_group_id().map(|id| id.to_be_bytes().to_vec()),
            lock_time: tx.raw_lock_time(),
            // zcashd includes expiryheight only for Overwinter+ transactions.
            // For those, expiry_height of 0 means "no expiry" per ZIP-203.
            expiry_height: if tx.is_overwintered() {
                Some(tx.expiry_height().unwrap_or(Height(0)))
            } else {
                None
            },
            block_hash,
            block_time,
            // The bytes-only reading; the RPCs add what the node knows (`ycash_yugen_enrich`).
            #[cfg(feature = "yugen")]
            yugen,
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::{
        prelude::any,
        strategy::{Strategy, ValueTree},
        test_runner::TestRunner,
    };
    use zakura_chain::{
        at_least_one,
        block::Height,
        ironwood::{self, tree},
        parameters::NetworkUpgrade,
        primitives::Halo2Proof,
        transaction::LockTime,
    };

    use super::*;

    #[test]
    fn orchard_flags_only_serialize_cross_address_when_set() {
        let orchard_flags = OrchardFlags::new(true, false);
        let orchard_flags_json =
            serde_json::to_value(orchard_flags).expect("Orchard flags should serialize to JSON");

        assert_eq!(orchard_flags_json["enableOutputs"], true);
        assert_eq!(orchard_flags_json["enableSpends"], false);
        assert!(
            orchard_flags_json.get("enableCrossAddress").is_none(),
            "Orchard flags should not include the Ironwood cross-address flag"
        );

        let ironwood_flags = OrchardFlags::new(false, true).with_cross_address(false);
        let ironwood_flags_json =
            serde_json::to_value(ironwood_flags).expect("Ironwood flags should serialize to JSON");

        assert_eq!(ironwood_flags_json["enableOutputs"], false);
        assert_eq!(ironwood_flags_json["enableSpends"], true);
        assert_eq!(ironwood_flags_json["enableCrossAddress"], false);
    }

    #[test]
    fn transaction_object_exposes_ironwood_actions_like_orchard() {
        let _init_guard = zakura_test::init();

        let mut runner = TestRunner::default();
        let action = any::<ironwood::Action>()
            .new_tree(&mut runner)
            .expect("test action strategy creates a value")
            .current();

        let value_balance: Amount = 123i64.try_into().expect("test amount is valid");
        let proof = Halo2Proof(vec![1; ::orchard::Proof::expected_proof_size(1)]);
        let ironwood_shielded_data = ironwood::ShieldedData {
            flags: ironwood::Flags::ENABLE_SPENDS
                | ironwood::Flags::ENABLE_OUTPUTS
                | ironwood::Flags::ENABLE_CROSS_ADDRESS,
            value_balance,
            shared_anchor: tree::Root::default(),
            proof: proof.clone(),
            actions: at_least_one![ironwood::AuthorizedAction {
                action,
                spend_auth_sig: [7u8; 64].into(),
            }],
            binding_sig: [9u8; 64].into(),
        };

        let tx = Arc::new(Transaction::V6 {
            network_upgrade: NetworkUpgrade::Nu6_3,
            lock_time: LockTime::unlocked(),
            expiry_height: Height(1),
            inputs: Vec::new(),
            outputs: Vec::new(),
            sapling_shielded_data: None,
            orchard_shielded_data: None,
            ironwood_shielded_data: Some(ironwood_shielded_data.clone()),
        });

        let transaction_object = TransactionObject::from_transaction(
            tx.clone(),
            None,
            None,
            &Network::Mainnet,
            None,
            None,
            None,
            tx.hash(),
        );

        let ironwood = transaction_object
            .ironwood
            .expect("Ironwood should be present in verbose RPC output");
        assert_eq!(ironwood.actions.len(), 1);
        assert_eq!(ironwood.value_balance_zat, value_balance.zatoshis());
        assert_eq!(ironwood.value_balance, Zec::from(value_balance).lossy_zec());
        let expected_flags = OrchardFlags::new(true, true).with_cross_address(true);
        assert_eq!(
            ironwood.flags.as_ref(),
            Some(&expected_flags),
            "Ironwood should include its cross-address flag"
        );
        assert_eq!(expected_flags.enable_cross_address(), Some(true));
        let flags_json = serde_json::to_value(ironwood.flags.as_ref().expect("Ironwood flags"))
            .expect("Ironwood flags should serialize to JSON");
        assert_eq!(flags_json["enableCrossAddress"], true);
        assert_eq!(
            ironwood.anchor,
            Some(
                ironwood_shielded_data
                    .shared_anchor
                    .bytes_in_display_order()
            )
        );
        assert_eq!(ironwood.proof, Some(proof.bytes_in_display_order()));
        assert_eq!(ironwood.binding_sig, Some([9u8; 64]));
        assert_eq!(ironwood.actions[0].spend_auth_sig, [7u8; 64]);
    }

    #[test]
    fn transaction_object_omits_absent_ironwood_actions() {
        let _init_guard = zakura_test::init();

        let tx = Arc::new(Transaction::V6 {
            network_upgrade: NetworkUpgrade::Nu6_3,
            lock_time: LockTime::unlocked(),
            expiry_height: Height(1),
            inputs: Vec::new(),
            outputs: Vec::new(),
            sapling_shielded_data: None,
            orchard_shielded_data: None,
            ironwood_shielded_data: None,
        });

        let transaction_object = TransactionObject::from_transaction(
            tx.clone(),
            None,
            None,
            &Network::Mainnet,
            None,
            None,
            None,
            tx.hash(),
        );

        assert!(
            transaction_object.ironwood.is_none(),
            "Ironwood should be omitted when the transaction has no Ironwood actions"
        );

        let transaction_json = serde_json::to_value(transaction_object)
            .expect("verbose transaction object serializes to JSON");
        assert!(
            transaction_json.get("ironwood").is_none(),
            "serialized verbose transaction output should not contain an empty Ironwood object"
        );
    }
}
