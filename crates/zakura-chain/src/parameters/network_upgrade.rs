//! Network upgrade consensus parameters for Zcash.

use NetworkUpgrade::*;

use crate::block;
use crate::parameters::{Network, Network::*};
use crate::serialization::BytesInDisplayOrder;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::LazyLock;

use chrono::{DateTime, Duration, Utc};
use hex::{FromHex, ToHex};

#[cfg(any(test, feature = "proptest-impl"))]
use proptest_derive::Arbitrary;

/// A Zcash network upgrade.
///
/// Network upgrades change the Zcash network protocol or consensus rules. Note that they have no
/// designated codenames from NU5 onwards.
///
/// Enum variants must be ordered by activation height, and listed in the same order in
/// [`NETWORK_UPGRADES`].
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize, Ord, PartialOrd)]
#[cfg_attr(any(test, feature = "proptest-impl"), derive(Arbitrary))]
pub enum NetworkUpgrade {
    /// The Zcash protocol for a Genesis block.
    ///
    /// Zcash genesis blocks use a different set of consensus rules from
    /// other BeforeOverwinter blocks, so we treat them like a separate network
    /// upgrade.
    Genesis,
    /// The Zcash protocol before the Overwinter upgrade.
    ///
    /// We avoid using `Sprout`, because the specification says that Sprout
    /// is the name of the pre-Sapling protocol, before and after Overwinter.
    BeforeOverwinter,
    /// The Zcash protocol after the Overwinter upgrade.
    Overwinter,
    /// The Zcash protocol after the Sapling upgrade.
    Sapling,
    /// The Ycash protocol after the Ycash fork from Zcash (branch ID `0x374d694f`).
    ///
    /// Present in every build so the exhaustive matches compile identically; only the `ycash`
    /// profile schedules it. Ycash-era rules gate on `current >= Ycash` inside that profile only.
    Ycash,
    /// The Zcash protocol after the Blossom upgrade.
    Blossom,
    /// The Zcash protocol after the Heartwood upgrade.
    Heartwood,
    /// The Zcash protocol after the Canopy upgrade.
    Canopy,
    /// The testnet shadow-fork epoch (`UPGRADE_SHADOW`): Canopy's rules under a per-network
    /// branch id (`ycash6` `SLOW_SHADOW_BRANCH_ID` / `LEGACY_SHADOW_BRANCH_ID`).
    ///
    /// Scheduled only on testnet-yb-slow and testnet-legacy, at H_S + 1. It has no single
    /// branch id in [`CONSENSUS_BRANCH_IDS`]; [`ConsensusBranchId::current`] supplies the
    /// network's id. A new epoch, so the history tree restarts here.
    Shadow,
    /// The Ycash PQREADY upgrade (branch ID `0x50515231`): post-quantum signatures
    /// (`OP_CHECKPQSIG`), the post-quantum templates and addresses, on a Canopy-era (v4-only)
    /// chain.
    ///
    /// Present in every build, right before Vault (ycash6 `UPGRADE_PQREADY` before
    /// `UPGRADE_VAULT`), so every ordinal gate reads it as Canopy-era, as Vault. Only explicit
    /// membership activates it: ask [`Network::is_pqready_active`], never
    /// `current(..) >= PqReady` or `PqReady.activation_height(..)`. A network that schedules
    /// Vault (or Yugen) without a PQREADY key has PQREADY collapsed into it at the same height
    /// (one upgrade per height); the id in force there is the later upgrade's.
    ///
    /// Serialized under ycashd's name for it (`NetworkUpgradeInfo.strName`).
    #[serde(rename = "PQReady")]
    PqReady,
    /// The Ycash vault upgrade (branch ID `0x6d5b7a31`): the vault lock/unlock primitive and the
    /// YED rule module, on a PQREADY (v4-only) chain.
    ///
    /// Present in every build, between Canopy and NU5 (kogany plan K-1), so every ordinal gate
    /// reads it as Canopy-era. Only explicit membership activates it: ask
    /// [`Network::is_vault_active`], never `current(..) >= Vault` or `Vault.activation_height(..)`
    /// (the fallback would read it as active from NU5's height on Zcash networks).
    Vault,
    /// The Ycash Yugen upgrade (branch ID `0x59474e30`): the post-quantum shielded pool, on a
    /// Vault chain (v4 transactions, the Yugen ones under their own version group).
    ///
    /// Present in every build, right after Vault and before NU5 (ycash6 `UPGRADE_YUGEN` after
    /// `UPGRADE_VAULT`), so every ordinal gate reads it as Canopy-era, as Vault. Only explicit
    /// membership activates it, and only a `yugen` build accepts a height: ask
    /// [`Network::is_yugen_active`], never `current(..) >= Yugen` or
    /// `Yugen.activation_height(..)` (the fallback would read NU5's height on Zcash networks).
    Yugen,
    /// The Zcash protocol after the NU5 upgrade.
    #[serde(rename = "NU5")]
    Nu5,
    /// The Zcash protocol after the NU6 upgrade.
    #[serde(rename = "NU6")]
    Nu6,
    /// The Zcash protocol after the NU6.1 upgrade.
    #[serde(rename = "NU6.1")]
    Nu6_1,
    /// The Zcash protocol after the NU6.2 upgrade.
    #[serde(rename = "NU6.2")]
    Nu6_2,
    /// The Zcash protocol after the NU6.3 upgrade.
    #[serde(rename = "NU6.3")]
    Nu6_3,
    /// The Zcash protocol after the NU7 upgrade.
    #[serde(rename = "NU7")]
    Nu7,

    #[cfg(zcash_unstable = "zfuture")]
    ZFuture,
}

/// Every [`NetworkUpgrade`], in activation order.
const NETWORK_UPGRADES: &[NetworkUpgrade] = &[
    Genesis,
    BeforeOverwinter,
    Overwinter,
    Sapling,
    Ycash,
    Blossom,
    Heartwood,
    Canopy,
    Shadow,
    PqReady,
    Vault,
    Yugen,
    Nu5,
    Nu6,
    Nu6_1,
    Nu6_2,
    Nu6_3,
    Nu7,
    #[cfg(zcash_unstable = "zfuture")]
    ZFuture,
];

// Each variant's discriminant is its declaration position, so this rejects a list with
// missing, repeated, or reordered variants before the last one.
const _: () = {
    let mut position = 0;
    while position < NETWORK_UPGRADES.len() {
        // `NetworkUpgrade` is a fieldless enum with fewer than 256 variants.
        assert!(NETWORK_UPGRADES[position] as usize == position);
        position += 1;
    }
};

impl TryFrom<u32> for NetworkUpgrade {
    type Error = crate::Error;

    fn try_from(branch_id: u32) -> Result<Self, Self::Error> {
        CONSENSUS_BRANCH_IDS
            .iter()
            .find(|id| id.1 == ConsensusBranchId(branch_id))
            .map(|nu| nu.0)
            .ok_or(Self::Error::InvalidConsensusBranchId)
    }
}

impl fmt::Display for NetworkUpgrade {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        // Same as the debug representation for now
        fmt::Debug::fmt(self, f)
    }
}

/// Mainnet network upgrade activation heights.
///
/// This is actually a bijective map, but it is const, so we use a vector, and
/// do the uniqueness check in the unit tests.
///
/// # Correctness
///
/// Don't use this directly; use NetworkUpgrade::activation_list() so that
/// we can switch to fake activation heights for some tests.
#[cfg(not(feature = "ycash"))]
pub(super) const MAINNET_ACTIVATION_HEIGHTS: &[(block::Height, NetworkUpgrade)] = {
    use super::constants::activation_heights::mainnet::*;
    &[
        (block::Height(0), Genesis),
        (BEFORE_OVERWINTER, BeforeOverwinter),
        (OVERWINTER, Overwinter),
        (SAPLING, Sapling),
        (BLOSSOM, Blossom),
        (HEARTWOOD, Heartwood),
        (CANOPY, Canopy),
        (NU5, Nu5),
        (NU6, Nu6),
        (NU6_1, Nu6_1),
        (NU6_2, Nu6_2),
        (NU6_3, Nu6_3),
        (NU7, Nu7),
    ]
};
/// Ycash mainnet network upgrade activation heights (the `ycash` profile).
#[cfg(feature = "ycash")]
pub(super) const MAINNET_ACTIVATION_HEIGHTS: &[(block::Height, NetworkUpgrade)] =
    super::ycash::MAINNET_ACTIVATION_HEIGHTS;
/// Testnet network upgrade activation heights.
///
/// This is actually a bijective map, but it is const, so we use a vector, and
/// do the uniqueness check in the unit tests.
///
/// # Correctness
///
/// Don't use this directly; use NetworkUpgrade::activation_list() so that
/// we can switch to fake activation heights for some tests.
#[cfg(not(feature = "ycash"))]
pub(super) const TESTNET_ACTIVATION_HEIGHTS: &[(block::Height, NetworkUpgrade)] = {
    use super::constants::activation_heights::testnet::*;
    &[
        (block::Height(0), Genesis),
        (BEFORE_OVERWINTER, BeforeOverwinter),
        (OVERWINTER, Overwinter),
        (SAPLING, Sapling),
        (BLOSSOM, Blossom),
        (HEARTWOOD, Heartwood),
        (CANOPY, Canopy),
        (NU5, Nu5),
        (NU6, Nu6),
        (NU6_1, Nu6_1),
        (NU6_2, Nu6_2),
        (NU6_3, Nu6_3),
        (NU7, Nu7),
    ]
};
/// Ycash testnet network upgrade activation heights (the `ycash` profile, both testnet profiles).
#[cfg(feature = "ycash")]
pub(super) const TESTNET_ACTIVATION_HEIGHTS: &[(block::Height, NetworkUpgrade)] =
    super::ycash::TESTNET_ACTIVATION_HEIGHTS;

/// The Consensus Branch Id, used to bind transactions and blocks to a
/// particular network upgrade.
#[derive(Copy, Clone, Debug, Default, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct ConsensusBranchId(pub(crate) u32);

impl BytesInDisplayOrder<false, 4> for ConsensusBranchId {
    fn bytes_in_serialized_order(&self) -> [u8; 4] {
        self.0.to_be_bytes()
    }

    fn from_bytes_in_serialized_order(bytes: [u8; 4]) -> Self {
        ConsensusBranchId(u32::from_be_bytes(bytes))
    }
}

impl From<ConsensusBranchId> for u32 {
    fn from(branch: ConsensusBranchId) -> u32 {
        branch.0
    }
}

impl From<u32> for ConsensusBranchId {
    fn from(branch: u32) -> Self {
        ConsensusBranchId(branch)
    }
}

impl ToHex for &ConsensusBranchId {
    fn encode_hex<T: FromIterator<char>>(&self) -> T {
        self.bytes_in_display_order().encode_hex()
    }

    fn encode_hex_upper<T: FromIterator<char>>(&self) -> T {
        self.bytes_in_display_order().encode_hex_upper()
    }
}

impl ToHex for ConsensusBranchId {
    fn encode_hex<T: FromIterator<char>>(&self) -> T {
        self.bytes_in_display_order().encode_hex()
    }

    fn encode_hex_upper<T: FromIterator<char>>(&self) -> T {
        self.bytes_in_display_order().encode_hex_upper()
    }
}

impl FromHex for ConsensusBranchId {
    type Error = <[u8; 4] as FromHex>::Error;

    fn from_hex<T: AsRef<[u8]>>(hex: T) -> Result<Self, Self::Error> {
        let branch = <[u8; 4]>::from_hex(hex)?;
        Ok(ConsensusBranchId(u32::from_be_bytes(branch)))
    }
}

impl fmt::Display for ConsensusBranchId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.encode_hex::<String>())
    }
}

impl TryFrom<ConsensusBranchId> for zcash_protocol::consensus::BranchId {
    type Error = crate::Error;

    fn try_from(id: ConsensusBranchId) -> Result<Self, Self::Error> {
        zcash_protocol::consensus::BranchId::try_from(u32::from(id))
            .map_err(|_| Self::Error::InvalidConsensusBranchId)
    }
}

/// Network Upgrade Consensus Branch Ids.
///
/// Branch ids are the same for mainnet and testnet. If there is a testnet
/// rollback after a bug, the branch id changes.
///
/// Branch ids were introduced in the Overwinter upgrade, so there are no
/// Genesis or BeforeOverwinter branch ids.
///
/// This is actually a bijective map, but it is const, so we use a vector, and
/// do the uniqueness check in the unit tests.
#[cfg(not(feature = "ycash"))]
pub(crate) const CONSENSUS_BRANCH_IDS: &[(NetworkUpgrade, ConsensusBranchId)] = &[
    (Overwinter, ConsensusBranchId(0x5ba81b19)),
    (Sapling, ConsensusBranchId(0x76b809bb)),
    // Inert in this build: no Zcash network schedules the Ycash upgrade.
    (Ycash, ConsensusBranchId(0x374d694f)),
    (Blossom, ConsensusBranchId(0x2bb40e60)),
    (Heartwood, ConsensusBranchId(0xf5b9230b)),
    (Canopy, ConsensusBranchId(0xe9ff75a6)),
    // Inert in this build: no Zcash network schedules the PQREADY upgrade.
    (PqReady, ConsensusBranchId(0x50515231)),
    // Inert in this build: no Zcash network schedules the Vault upgrade.
    (Vault, ConsensusBranchId(0x6d5b7a31)),
    // Inert in this build: no Zcash network schedules the Yugen upgrade.
    (Yugen, ConsensusBranchId(0x59474e30)),
    (Nu5, ConsensusBranchId(0xc2d6d0b4)),
    (Nu6, ConsensusBranchId(0xc8e71055)),
    (Nu6_1, ConsensusBranchId(0x4dec4df0)),
    (Nu6_2, ConsensusBranchId(0x5437f330)),
    (Nu6_3, ConsensusBranchId(0x37a5165b)),
    // The NU7 consensus branch ID from ZIP 259, matching zcash_protocol's `BranchId::Nu7`.
    (Nu7, ConsensusBranchId(0x77190ad9)),
    #[cfg(zcash_unstable = "zfuture")]
    (ZFuture, ConsensusBranchId(0xfffffffd)),
];

/// Ycash consensus branch IDs (the `ycash` profile), the same on every Ycash network, `NetworkUpgradeInfo` (`ycash6 src/consensus/upgrades.cpp:12-99`).
///
/// Overwinter and Sapling are Zcash's (shared history). Ycash, Blossom, Heartwood, Canopy and NU5
/// are Ycash's own; NU5's `0xf919a198` is reserved for a Ycash NU5 (decision K-7) and has no
/// height. NU6, NU6.1 and NU6.2 keep Zcash's values, as ycashd does, and stay inactive. NU6.3 and
/// NU7 do not exist on ycashd; they keep Zakura's values and have no height. These must equal the
/// common fork's `BranchId` values under its `ycash` feature, or the conversion to
/// `zcash_protocol` rejects Ycash transactions (lane B trap T1).
#[cfg(feature = "ycash")]
pub(crate) const CONSENSUS_BRANCH_IDS: &[(NetworkUpgrade, ConsensusBranchId)] = &[
    (Overwinter, ConsensusBranchId(0x5ba81b19)),
    (Sapling, ConsensusBranchId(0x76b809bb)),
    (Ycash, ConsensusBranchId(0x374d694f)),
    (Blossom, ConsensusBranchId(0x8e471bd6)),
    (Heartwood, ConsensusBranchId(0x66314da3)),
    (Canopy, ConsensusBranchId(0x19bd2d2f)),
    // ycash6 `UPGRADE_PQREADY` (ASCII "PQR1"); the common fork's `BranchId::PqReady`.
    (PqReady, ConsensusBranchId(0x50515231)),
    (Vault, ConsensusBranchId(0x6d5b7a31)),
    // ycash6 `UPGRADE_YUGEN` (ASCII "YGN0"); the common fork's `BranchId::Yugen`.
    (Yugen, ConsensusBranchId(0x59474e30)),
    (Nu5, ConsensusBranchId(0xf919a198)),
    (Nu6, ConsensusBranchId(0xc8e71055)),
    (Nu6_1, ConsensusBranchId(0x4dec4df0)),
    (Nu6_2, ConsensusBranchId(0x5437f330)),
    (Nu6_3, ConsensusBranchId(0x37a5165b)),
    (Nu7, ConsensusBranchId(0x77190ad9)),
    #[cfg(zcash_unstable = "zfuture")]
    (ZFuture, ConsensusBranchId(0xfffffffd)),
];

/// Mainnet activation heights as a map, built once instead of on every lookup.
static MAINNET_ACTIVATION_MAP: LazyLock<BTreeMap<block::Height, NetworkUpgrade>> =
    LazyLock::new(|| MAINNET_ACTIVATION_HEIGHTS.iter().cloned().collect());

/// The target block spacing before Blossom.
const PRE_BLOSSOM_POW_TARGET_SPACING: i64 = 150;

/// The target block spacing after Blossom activation.
pub const POST_BLOSSOM_POW_TARGET_SPACING: u32 = 75;

/// The target block spacing after NU7 activation, in seconds.
///
/// `PostNU7PoWTargetSpacing` in ZIP 218.
pub const POST_NU7_POW_TARGET_SPACING: u32 = 25;

/// The ratio between the post-Blossom and post-NU7 block target spacings.
///
/// `NU7PoWTargetSpacingRatio` in ZIP 218:
/// `PostBlossomPoWTargetSpacing / PostNU7PoWTargetSpacing = 75 / 25 = 3`.
pub const NU7_POW_TARGET_SPACING_RATIO: u32 =
    POST_BLOSSOM_POW_TARGET_SPACING / POST_NU7_POW_TARGET_SPACING;

/// The averaging window for difficulty threshold arithmetic mean calculations.
///
/// `PoWAveragingWindow` in the Zcash specification. ZIP 218 makes this window
/// height-dependent, so prefer [`NetworkUpgrade::averaging_window`] or
/// [`NetworkUpgrade::averaging_window_for_height`] over this constant.
pub const POW_AVERAGING_WINDOW: usize = PRE_NU7_POW_AVERAGING_WINDOW;

/// The averaging window for difficulty threshold arithmetic mean calculations
/// before NU7.
///
/// `PoWAveragingWindow` in the Zcash specification.
pub const PRE_NU7_POW_AVERAGING_WINDOW: usize = 17;

/// The averaging window for difficulty threshold arithmetic mean calculations
/// from NU7 onwards.
///
/// `PostNU7PoWAveragingWindow` in ZIP 218. The window covers the same wall-clock
/// timespan at 25 second spacing that 17 blocks covered at the launch 150 second
/// spacing: `17 * (150 / 25) = 102` blocks.
pub const POST_NU7_POW_AVERAGING_WINDOW: usize = 102;

/// The largest consensus averaging window, which bounds the number of relevant
/// blocks a difficulty adjustment can read.
///
/// Every build retains enough validation context for this window. The active
/// window remains height-dependent; see [`NetworkUpgrade::averaging_window`].
pub const MAX_POW_AVERAGING_WINDOW: usize = POST_NU7_POW_AVERAGING_WINDOW;

/// Per-block limit on the total number of actions in each Orchard-protocol
/// pool, applied from NU7 activation onwards.
///
/// `OrchardProtocolBlockActionLimit` in ZIP 218. It applies separately to
/// Orchard actions and to Ironwood actions. Both pools share the single
/// [`GLOBAL_SHIELDED_BUDGET`], so a block cannot spend the per-pool limit
/// twice.
pub const ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT: u32 = 330;

/// Per-block limit on the total number of Sapling spends plus outputs, applied
/// from NU7 activation onwards.
///
/// `SaplingBlockIOLimit` in ZIP 218.
pub const SAPLING_BLOCK_IO_LIMIT: u32 = 300;

/// Per-block limit on the total number of Sprout JoinSplits, applied from NU7
/// activation onwards.
///
/// `SproutBlockJoinSplitLimit` in ZIP 218, which sets it to zero. ZIP 2003
/// disallows version 4 transactions from NU7 activation, and only version 2, 3,
/// and 4 transactions can contain JoinSplits. So no block at or after NU7 can
/// contain a JoinSplit.
pub const SPROUT_BLOCK_JOINSPLIT_LIMIT: u32 = 0;

/// Per-block budget for the total shielded cost across all pools, applied from
/// NU7 activation onwards.
///
/// `GlobalShieldedBudget` in ZIP 218. It bounds the worst-case shielded sync
/// bandwidth per block whichever combination of pools a block uses. Orchard and
/// Ironwood actions draw on this one budget, so they do not get a separate 330
/// units each. Sprout JoinSplits count twice because each produces two shielded
/// outputs.
pub const GLOBAL_SHIELDED_BUDGET: u32 = 330;

/// The multiplier used to derive the Testnet minimum difficulty time gap before
/// NU7.
///
/// Based on <https://zips.z.cash/zip-0208#minimum-difficulty-blocks-on-the-test-network>
const PRE_NU7_TESTNET_MINIMUM_DIFFICULTY_GAP_MULTIPLIER: i32 = 6;

/// The multiplier used to derive the Testnet minimum difficulty time gap from
/// NU7 onwards, preserving the pre-NU7 gap of 450 seconds.
const POST_NU7_TESTNET_MINIMUM_DIFFICULTY_GAP_MULTIPLIER: i32 = 18;

/// The start height for the testnet minimum difficulty consensus rule.
///
/// Based on <https://zips.z.cash/zip-0208#minimum-difficulty-blocks-on-the-test-network>
const TESTNET_MINIMUM_DIFFICULTY_START_HEIGHT: block::Height = block::Height(299_188);

/// The activation height for the block maximum time rule on Testnet.
///
/// Part of the block header consensus rules in the Zcash specification at
/// <https://zips.z.cash/protocol/protocol.pdf#blockheader>
#[cfg(not(feature = "ycash"))]
pub const TESTNET_MAX_TIME_START_HEIGHT: block::Height = block::Height(653_606);

/// The activation height for the block maximum time rule on the Ycash testnet (the `ycash`
/// profile).
#[cfg(feature = "ycash")]
pub const TESTNET_MAX_TIME_START_HEIGHT: block::Height =
    super::ycash::testnet::MAX_TIME_START_HEIGHT;

impl Network {
    /// Returns a map between activation heights and network upgrades for `network`,
    /// in ascending height order.
    ///
    /// If the activation height of a future upgrade is not known, that
    /// network upgrade does not appear in the list.
    ///
    /// This is actually a bijective map.
    ///
    /// Note: This skips implicit network upgrade activations, use [`Network::full_activation_list`]
    ///       to get an explicit list of all network upgrade activations.
    pub fn activation_list(&self) -> BTreeMap<block::Height, NetworkUpgrade> {
        self.activation_map().clone()
    }

    /// Returns the map behind [`Network::activation_list`] without copying it.
    fn activation_map(&self) -> &BTreeMap<block::Height, NetworkUpgrade> {
        match self {
            Mainnet => &MAINNET_ACTIVATION_MAP,
            Testnet(params) => params.activation_heights(),
        }
    }

    /// Returns a vector of all implicit and explicit network upgrades for `network`,
    /// in ascending height order.
    pub fn full_activation_list(&self) -> Vec<(block::Height, NetworkUpgrade)> {
        NetworkUpgrade::iter()
            // kogany: Ycash's upgrades appear only where the network schedules them, never
            // through the fallback to the next upgrade's height.
            .filter(|&nu| self.is_kogany_upgrade_scheduled(nu))
            .filter_map(|nu| Some((NetworkUpgrade::activation_height(&nu, self)?, nu)))
            .collect()
    }

    /// kogany: whether `nu`, if it is one of Ycash's own upgrades, is scheduled on this network.
    /// Zcash's upgrades are always `true` (upstream's implicit activations are unchanged).
    ///
    /// `PqReady`, `Vault` and `Yugen` need explicit membership
    /// ([`Network::pqready_activation_height`], [`Network::vault_activation_height`],
    /// [`Network::yugen_activation_height`]); `Ycash` is
    /// implicit in a `ycash` build (Regtest may collapse it into a later upgrade at one height,
    /// kogany plan §2.2) and never scheduled in a Zcash build.
    pub(crate) fn is_kogany_upgrade_scheduled(&self, nu: NetworkUpgrade) -> bool {
        match nu {
            PqReady => self.pqready_activation_height().is_some(),
            Vault => self.vault_activation_height().is_some(),
            Yugen => self.yugen_activation_height().is_some(),
            // Only where the activation map lists it. The fallback in `activation_height`
            // would otherwise read the next upgrade's height.
            Shadow => self
                .activation_map()
                .values()
                .any(|scheduled| *scheduled == Shadow),
            Ycash => cfg!(feature = "ycash"),
            _ => true,
        }
    }

    /// Returns the activation height of the PQREADY upgrade on this network, if this network
    /// schedules it.
    ///
    /// Its own key where the activation list has one. Otherwise Vault's height
    /// ([`Network::vault_activation_height`], which itself falls back to Yugen's): Vault
    /// requires PQREADY at or below it (vault owners are post-quantum keys), and the builder
    /// refuses a Vault without a PQREADY height on every network but Regtest, where it implies
    /// PQREADY at the same height (ycashd's rule). So a Vault key without a PQREADY key in the
    /// list is a PQREADY that was scheduled at Vault's height and collapsed into it (one upgrade
    /// per height, M24-6), never a PQREADY that was left out. The compiled lists are held to the
    /// same rule at build time (`ycash::compiled_vault_has_pqready`). Never a fallback to NU5 or
    /// later: an unscheduled PQREADY has no height.
    pub fn pqready_activation_height(&self) -> Option<block::Height> {
        self.activation_list()
            .into_iter()
            .find(|&(_, nu)| nu == PqReady)
            .map(|(height, _)| height)
            .or_else(|| self.vault_activation_height())
    }

    /// Returns `true` if the PQREADY upgrade's rules apply at `height` on this network: PQREADY
    /// is scheduled ([`Network::pqready_activation_height`]) and `height` is at or above it.
    ///
    /// This is the only way kogany asks "is PQREADY on" (the grep guard in
    /// `parameters::pqready_tests`), as [`Network::is_vault_active`] is for Vault. It is `false`
    /// on every Zcash network at every height, and `true` wherever Vault is active.
    pub fn is_pqready_active(&self, height: block::Height) -> bool {
        self.pqready_activation_height()
            .is_some_and(|activation| height >= activation)
    }

    /// Returns the activation height of the Vault upgrade on this network, if this network
    /// schedules it explicitly.
    ///
    /// Unlike [`NetworkUpgrade::activation_height`], this never falls back to a later upgrade's
    /// height: an unscheduled Vault has no height, even where NU5 or later is active (kogany plan
    /// §2.2, mapping M24-2).
    pub fn vault_activation_height(&self) -> Option<block::Height> {
        self.activation_list()
            .into_iter()
            .find(|&(_, nu)| nu == Vault)
            .map(|(height, _)| height)
            // kogany (Yugen M5 Y2): Yugen requires Vault at or below it (the builder refuses
            // anything else), so a Yugen without a Vault key is a Vault collapsed into Yugen at
            // the same height (one upgrade per height, M24-6): Vault is active from there, as
            // ycashd's -nuparams with equal heights makes it.
            .or_else(|| self.yugen_activation_height())
    }

    /// Returns the activation height of the Yugen upgrade on this network, if this network
    /// schedules it explicitly (only a `yugen` build can).
    ///
    /// As [`Network::vault_activation_height`], this never falls back to a later upgrade's
    /// height: an unscheduled Yugen has no height.
    pub fn yugen_activation_height(&self) -> Option<block::Height> {
        self.activation_list()
            .into_iter()
            .find(|&(_, nu)| nu == Yugen)
            .map(|(height, _)| height)
    }

    /// Returns `true` if the Yugen upgrade's rules apply at `height` on this network: Yugen is
    /// **present** in [`Network::activation_list`] and `height` is at or above its key.
    ///
    /// This is the only way kogany asks "is Yugen on" (kogany Yugen M5 plan section 2.1, the grep
    /// guard in `parameters::yugen_tests`), as [`Network::is_vault_active`] is for Vault. It is
    /// `false` on every network at every height unless a `yugen` build configured a height.
    pub fn is_yugen_active(&self, height: block::Height) -> bool {
        self.yugen_activation_height()
            .is_some_and(|activation| height >= activation)
    }

    /// kogany: the height from which `OP_CHECKPQSIG` admits scheme 0x02 (FN-DSA-512), given
    /// PQREADY is active (ycash6 `Consensus::Params::pqFalconHeight`; W3-c finding F-1).
    ///
    /// Mainnet: 0 in a `ycash` build (quantum plan D-Q-2), none in a Zcash build. Testnet and
    /// Regtest: their parameters' ([`Parameters::pq_falcon_height`](crate::parameters::testnet::Parameters::pq_falcon_height)): 0 on a Ycash
    /// testnet unless configured, none on Regtest unless configured
    /// (`activation_heights.pq_falcon_height`, ycashd's `-pqfalconheight` / `-pqfalcon=1`).
    pub fn pq_falcon_height(&self) -> Option<block::Height> {
        match self {
            Network::Mainnet => cfg!(feature = "ycash").then_some(block::Height(0)),
            Network::Testnet(params) => params.pq_falcon_height(),
        }
    }

    /// kogany: the PQ coinbase step 1 height on this network (pqready plan PQ-D4, PQ-D22;
    /// ycash6 `Consensus::Params::nPQCoinbaseHeight`), `None` when step 1 never applies.
    ///
    /// Not a network upgrade. Mainnet and the shadow-fork testnets (`slow`, `legacy`) return
    /// `None`. The default (`fast`) testnet returns 527,008
    /// ([`ycash::testnet::PQ_COINBASE_STEP1_FAST`](super::ycash::testnet::PQ_COINBASE_STEP1_FAST),
    /// pqready plan PQ-D29; ycash6 `CTestNetFastParams`). A configured Testnet (one that is not
    /// [`is_default_testnet`](Self::is_default_testnet)) returns `None`: it refuses the height,
    /// as ycashd does, and never inherits the `fast` one, whether it omits the activation-height
    /// map, replaces it or overlays it (`inherit_activation_heights`). Regtest sets it with
    /// `activation_heights.pq_coinbase_step1_height`; Regtest reads an unset one as the PQREADY
    /// height.
    pub fn pq_coinbase_step1_height(&self) -> Option<block::Height> {
        match self {
            #[cfg(feature = "ycash")]
            Network::Mainnet => super::ycash::mainnet::PQ_COINBASE_STEP1,
            #[cfg(not(feature = "ycash"))]
            Network::Mainnet => None,
            Network::Testnet(params) => params.pq_coinbase_step1_height(),
        }
    }

    /// kogany: the PQ coinbase step 2 height on this network (pqready plan PQ-D5, PQ-D22;
    /// ycash6 `Consensus::Params::nPQCoinbaseOnlyHeight`), `None` when step 2 is never enforced.
    ///
    /// Not a network upgrade. Mainnet and the shadow-fork testnets return `None`. The default
    /// (`fast`) testnet returns 535,072
    /// ([`ycash::testnet::PQ_COINBASE_STEP2_FAST`](super::ycash::testnet::PQ_COINBASE_STEP2_FAST),
    /// pqready plan PQ-D29). A configured Testnet returns `None`, as for step 1. Regtest sets it
    /// with `activation_heights.pq_coinbase_step2_height`; it has no default there.
    pub fn pq_coinbase_step2_height(&self) -> Option<block::Height> {
        match self {
            #[cfg(feature = "ycash")]
            Network::Mainnet => super::ycash::mainnet::PQ_COINBASE_STEP2,
            #[cfg(not(feature = "ycash"))]
            Network::Mainnet => None,
            Network::Testnet(params) => params.pq_coinbase_step2_height(),
        }
    }

    /// kogany: the Sapling no-deposit height on this network (PQREADY plan PQ-D8, PQ-D13;
    /// ycash6 `Consensus::Params::nSaplingNoDepositHeight`), `None` when the rule never
    /// applies.
    ///
    /// Not a network upgrade: no branch ID, no epoch. The public networks' are compiled:
    /// Mainnet's is [`super::ycash::mainnet::SAPLING_NO_DEPOSIT`] (none), the default (fast)
    /// Testnet's `SAPLING_NO_DEPOSIT_FAST` (536,224). Only Regtest configures one, with
    /// `activation_heights.sapling_no_deposit_height` (a configured Testnet refuses it, as
    /// ycashd refuses `-saplingnodepositheight` off regtest).
    pub fn sapling_no_deposit_height(&self) -> Option<block::Height> {
        match self {
            #[cfg(feature = "ycash")]
            Network::Mainnet => super::ycash::mainnet::SAPLING_NO_DEPOSIT,
            #[cfg(not(feature = "ycash"))]
            Network::Mainnet => None,
            Network::Testnet(params) => params.sapling_no_deposit_height(),
        }
    }

    /// kogany: whether the Sapling no-deposit rule applies at `height` (ycash6
    /// `IsSaplingNoDepositActive`): the network has a no-deposit height and `height` is at
    /// or above it. Keyed on that height alone, never on a network upgrade, branch ID or epoch
    /// (cross-line contract rule 1).
    pub fn is_sapling_no_deposit_active(&self, height: block::Height) -> bool {
        self.sapling_no_deposit_height()
            .is_some_and(|no_deposit| height >= no_deposit)
    }

    /// kogany: the height from which `OP_CHECKPQSIG` admits scheme 0x03 (Bonsai), given PQREADY
    /// is active (ycash6 `Consensus::Params::pqBonsaiHeight`), `None` when it never does. Not a
    /// network upgrade, and not recorded in the state. Only Regtest configures one.
    pub fn pq_bonsai_height(&self) -> Option<block::Height> {
        match self {
            #[cfg(feature = "ycash")]
            Network::Mainnet => super::ycash::mainnet::PQ_BONSAI,
            #[cfg(not(feature = "ycash"))]
            Network::Mainnet => None,
            Network::Testnet(params) => params.pq_bonsai_height(),
        }
    }

    /// kogany: the first-use height of the post-quantum features (ycash6 `nPQFeaturesUseHeight`),
    /// `None` for ycashd's 0: each feature is used from its own height, with no peer minimum.
    /// **Policy, never part of a block's verdict.** Only Regtest configures one.
    pub fn pq_features_use_height(&self) -> Option<block::Height> {
        match self {
            #[cfg(feature = "ycash")]
            Network::Mainnet => super::ycash::mainnet::PQ_FEATURES_USE_HEIGHT,
            #[cfg(not(feature = "ycash"))]
            Network::Mainnet => None,
            Network::Testnet(params) => params.pq_features_use_height(),
        }
    }

    /// kogany: the peer protocol version of the post-quantum features (ycash6
    /// `nPQFeaturesProtocolVersion`), 0 for none: advertised at once, asked of peers from the
    /// tip below the first-use height. Only Regtest configures one.
    pub fn pq_features_protocol_version(&self) -> u32 {
        match self {
            #[cfg(feature = "ycash")]
            Network::Mainnet => super::ycash::mainnet::PQ_FEATURES_PROTOCOL_VERSION,
            #[cfg(not(feature = "ycash"))]
            Network::Mainnet => 0,
            Network::Testnet(params) => params.pq_features_protocol_version(),
        }
    }

    /// kogany, consensus: whether `OP_CHECKPQSIG` admits scheme 0x03 (Bonsai) at `height`
    /// (ycash6 `IsPQBonsaiActive`): PQREADY is active and `height` is at or above
    /// [`Network::pq_bonsai_height`]. The one test for Bonsai activation.
    pub fn is_pq_bonsai_active(&self, height: block::Height) -> bool {
        self.is_pqready_active(height) && self.pq_bonsai_height().is_some_and(|from| height >= from)
    }

    /// kogany: the first height at which the network's consensus parameters admit `feature`,
    /// built or not (ycash6 `PQFeatureHeight`): PQREADY's for shared signatures, the later of
    /// PQREADY's and Falcon's for multisig, of PQREADY's and Bonsai's for Bonsai. `None` where the
    /// network has no such height.
    pub fn pq_feature_height(&self, feature: PqFeature) -> Option<block::Height> {
        let pqready = self.pqready_activation_height()?;
        let own = match feature {
            PqFeature::Shared => pqready,
            PqFeature::Multisig => self.pq_falcon_height()?,
            PqFeature::Bonsai => self.pq_bonsai_height()?,
        };
        Some(pqready.max(own))
    }

    /// kogany, consensus: `feature` is built and its height is reached at `height` (ycash6
    /// `IsPQFeatureActive`). Block verdicts ask this, never [`Network::is_pq_feature_usable`].
    pub fn is_pq_feature_active(&self, feature: PqFeature, height: block::Height) -> bool {
        self.is_pq_feature_active_if(feature, height, PqFeature::is_built)
    }

    /// [`Network::is_pq_feature_active`] with `built` in place of [`PqFeature::is_built`], for
    /// tests.
    pub fn is_pq_feature_active_if(
        &self,
        feature: PqFeature,
        height: block::Height,
        built: fn(PqFeature) -> bool,
    ) -> bool {
        built(feature)
            && self
                .pq_feature_height(feature)
                .is_some_and(|from| height >= from)
    }

    /// kogany, **policy, never consensus**: relay, block templates and wallets may use `feature` in
    /// a block at `next_height` (ycash6 `IsPQFeatureUsable`): it is active there and `next_height`
    /// is not below [`Network::pq_features_use_height`].
    pub fn is_pq_feature_usable(&self, feature: PqFeature, next_height: block::Height) -> bool {
        self.is_pq_feature_usable_if(feature, next_height, PqFeature::is_built)
    }

    /// [`Network::is_pq_feature_usable`] with `built` in place of [`PqFeature::is_built`], for
    /// tests.
    pub fn is_pq_feature_usable_if(
        &self,
        feature: PqFeature,
        next_height: block::Height,
        built: fn(PqFeature) -> bool,
    ) -> bool {
        self.is_pq_feature_active_if(feature, next_height, built)
            && self
                .pq_features_use_height()
                .is_none_or(|from| next_height >= from)
    }

    /// kogany: the PQ coinbase step in force at `height`: 0 before the step 1 height (or with
    /// none), 1 from the step 1 height (the grace period), 2 from the step 2 height.
    ///
    /// - Step 1: a transaction that spends a coinbase output paying a coinbase-eligible
    ///   post-quantum script ([`transparent::Script::is_pq_coinbase_eligible`]) is exempt from
    ///   the forced-shielding rule.
    /// - Step 2: every coinbase output with a non-zero value pays such a script, a coinbase has
    ///   no Sapling output, and no coinbase output is under the forced-shielding rule.
    ///
    ///
    /// The two answers are ycashd's own predicates, each on its own terms
    /// (`ycash6 src/main.cpp`): step 1 asks that PQREADY is active at `height` as well
    /// (`IsPQCoinbaseStep1Active`), step 2 asks its height alone (`IsPQCoinbaseStep2Active`).
    /// The schedule refusals put step 1 at or above PQREADY on every network
    /// (`check_pq_coinbase_schedule_of`, and at build time for Mainnet), so asking PQREADY
    /// changes no answer on a network that passed them; it keeps the step at 0 on parameters
    /// that did not.
    ///
    /// [`transparent::Script::is_pq_coinbase_eligible`]: crate::transparent::Script::is_pq_coinbase_eligible
    pub fn pq_coinbase_step(&self, height: block::Height) -> u8 {
        let from = |step: Option<block::Height>| step.is_some_and(|step| height >= step);
        if from(self.pq_coinbase_step2_height()) {
            2
        } else if self.is_pqready_active(height) && from(self.pq_coinbase_step1_height()) {
            1
        } else {
            0
        }
    }

    /// Returns `true` if the Vault upgrade's rules apply at `height` on this network: Vault is
    /// **present** in [`Network::activation_list`] and `height` is at or above its key.
    ///
    /// This is the only way kogany asks "is Vault on" (kogany plan §2.2, the grep guard in
    /// `parameters::vault_tests`): never `NetworkUpgrade::current(..) >= Vault`, which a future
    /// Ycash NU5 would turn off, and never `Vault.activation_height(..)`, which on Zcash networks
    /// falls back to NU5's height. It is `false` on every Zcash network at every height.
    pub fn is_vault_active(&self, height: block::Height) -> bool {
        self.vault_activation_height()
            .is_some_and(|activation| height >= activation)
    }
}

/// kogany: the post-quantum features of beta7 (ycash6 `PQFeature`; its doc/pqready.md, "The
/// post-quantum features of 6.25.0-beta7").
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PqFeature {
    /// One signature for all inputs of one post-quantum address.
    Shared,
    /// `OP_CHECKPQMULTISIG`: k of n Falcon keys.
    Multisig,
    /// `OP_CHECKPQSIG` scheme 0x03.
    Bonsai,
}

impl PqFeature {
    /// Every feature, in ycashd's order.
    pub const ALL: [Self; 3] = [Self::Shared, Self::Multisig, Self::Bonsai];

    /// Whether this build implements the feature (ycash6 `IsPQFeatureBuilt`): the one switch of
    /// what kogany's own code does.
    ///
    /// It does not gate the interpreter of the common fork. `Multisig`: `OP_CHECKPQMULTISIG`
    /// (0xc3) verifies as soon as the pinned `zcash_script::pq_multisig::eval` evaluates it,
    /// whatever this answers. So `Multisig => true` and the pin of that fork revision
    /// (`[patch.crates-io]` of the root `Cargo.toml`) land in one commit, never one without the
    /// other: see "Switching on" in `zakura-consensus`
    /// `transaction/check/pq_multisig_standard.rs`.
    pub fn is_built(self) -> bool {
        match self {
            Self::Shared => true,
            Self::Multisig => true,
            // ycash6 `pq::BonsaiBuilt()` is false on upgrade/pqready (src/crypto/pq/bonsai.cpp):
            // the two lines switch scheme 3 on together.
            Self::Bonsai => false,
        }
    }

    /// Whether this build also has what is not consensus for Falcon multisig (ycash6
    /// `PQMultisigFormsBuilt`, `src/script/pqmultisig.h`): the kind `pqmultisig` in the relay
    /// solver, its dust, input shape and policy sigops. While false such an output is an unknown
    /// script to relay, and `0xc3` costs no policy sigops, as on ycash6 without
    /// `-pqmultisigforms`. Only with [`PqFeature::Multisig`] built.
    pub fn multisig_forms_built() -> bool {
        // ycash6 `fPQMultisigForms` is false on upgrade/pqready (src/script/pqmultisig.cpp).
        false
    }
}

impl NetworkUpgrade {
    /// Returns the current network upgrade and its activation height for `network` and `height`.
    pub fn current_with_activation_height(
        network: &Network,
        height: block::Height,
    ) -> (NetworkUpgrade, block::Height) {
        network
            .activation_map()
            .range(..=height)
            .map(|(&h, &nu)| (nu, h))
            .next_back()
            .expect("every height has a current network upgrade")
    }

    /// Returns the current network upgrade for `network` and `height`.
    pub fn current(network: &Network, height: block::Height) -> NetworkUpgrade {
        network
            .activation_map()
            .range(..=height)
            .map(|(_, nu)| *nu)
            .next_back()
            .expect("every height has a current network upgrade")
    }

    /// Returns the next expected network upgrade after this network upgrade.
    pub fn next_upgrade(self) -> Option<Self> {
        Self::iter().skip_while(|&nu| self != nu).nth(1)
    }

    /// Returns the next network upgrade for `network` and `height`.
    ///
    /// Returns None if the next upgrade has not been implemented in Zebra
    /// yet.
    #[cfg(test)]
    pub fn next(network: &Network, height: block::Height) -> Option<NetworkUpgrade> {
        use std::ops::Bound::*;

        network
            .activation_map()
            .range((Excluded(height), Unbounded))
            .map(|(_, nu)| *nu)
            .next()
    }

    /// Returns the activation height for this network upgrade on `network`, or
    ///
    /// Returns the activation height of the first network upgrade that follows
    /// this network upgrade if there is no activation height for this network upgrade
    /// such as on Regtest or a configured Testnet where multiple network upgrades have the
    /// same activation height, or if one is omitted when others that follow it are included.
    ///
    /// Returns None if this network upgrade is a future upgrade, and its
    /// activation height has not been set yet.
    ///
    /// Returns None if this network upgrade has not been configured on a Testnet or Regtest.
    pub fn activation_height(&self, network: &Network) -> Option<block::Height> {
        network
            .activation_map()
            .iter()
            .find(|(_, nu)| nu == &self)
            .map(|(height, _)| *height)
            .or_else(|| {
                self.next_upgrade()
                    .and_then(|next_nu| next_nu.activation_height(network))
            })
    }

    /// Returns `true` if `height` is the activation height of any network upgrade
    /// on `network`.
    ///
    /// Use [`NetworkUpgrade::activation_height`] to get the specific network
    /// upgrade.
    pub fn is_activation_height(network: &Network, height: block::Height) -> bool {
        network.activation_map().contains_key(&height)
    }

    /// Returns an unordered mapping between NetworkUpgrades and their ConsensusBranchIds.
    ///
    /// Branch ids are the same for mainnet and testnet.
    ///
    /// If network upgrade does not have a branch id, that network upgrade does
    /// not appear in the list.
    ///
    /// This is actually a bijective map.
    #[cfg(test)]
    pub(crate) fn branch_id_list() -> std::collections::HashMap<NetworkUpgrade, ConsensusBranchId> {
        CONSENSUS_BRANCH_IDS.iter().cloned().collect()
    }

    /// Returns the consensus branch id for this network upgrade.
    ///
    /// Returns None if this network upgrade has no consensus branch id.
    pub fn branch_id(&self) -> Option<ConsensusBranchId> {
        CONSENSUS_BRANCH_IDS
            .iter()
            .find(|(network_upgrade, _)| network_upgrade == self)
            .map(|&(_, branch_id)| branch_id)
    }

    /// The branch id of this upgrade on `network`.
    ///
    /// Shadow and slow's PQREADY and Vault are per network (`ycash6` `NetworkBranchId`). Every other
    /// upgrade uses [`Self::branch_id`].
    #[cfg_attr(not(feature = "ycash"), allow(unused_variables))]
    pub fn branch_id_on(&self, network: &Network) -> Option<ConsensusBranchId> {
        #[cfg(feature = "ycash")]
        if let Some(id) = crate::parameters::ycash::profile_branch_id(network, *self) {
            return Some(id);
        }
        self.branch_id()
    }

    /// Returns the target block spacing for the network upgrade.
    ///
    /// Based on [`PRE_BLOSSOM_POW_TARGET_SPACING`] and
    /// [`POST_BLOSSOM_POW_TARGET_SPACING`] from the Zcash specification.
    pub fn target_spacing(&self) -> Duration {
        let spacing_seconds = match self {
            Genesis | BeforeOverwinter | Overwinter | Sapling | Ycash => {
                PRE_BLOSSOM_POW_TARGET_SPACING
            }
            Blossom | Heartwood | Canopy | Shadow | PqReady | Vault | Yugen | Nu5 | Nu6 | Nu6_1
            | Nu6_2 | Nu6_3 => POST_BLOSSOM_POW_TARGET_SPACING.into(),
            Nu7 => POST_NU7_POW_TARGET_SPACING.into(),

            #[cfg(zcash_unstable = "zfuture")]
            ZFuture => POST_NU7_POW_TARGET_SPACING.into(),
        };

        Duration::seconds(spacing_seconds)
    }

    /// Returns the target block spacing for `network` and `height`.
    ///
    /// See [`NetworkUpgrade::target_spacing`] for details.
    pub fn target_spacing_for_height(network: &Network, height: block::Height) -> Duration {
        NetworkUpgrade::current(network, height).target_spacing()
    }

    /// Returns all the target block spacings for `network` and the heights where they start.
    pub fn target_spacings(
        network: &Network,
    ) -> impl Iterator<Item = (block::Height, Duration)> + '_ {
        [
            (NetworkUpgrade::Genesis, PRE_BLOSSOM_POW_TARGET_SPACING),
            (
                NetworkUpgrade::Blossom,
                POST_BLOSSOM_POW_TARGET_SPACING.into(),
            ),
            (NetworkUpgrade::Nu7, POST_NU7_POW_TARGET_SPACING.into()),
        ]
        .into_iter()
        .filter_map(move |(upgrade, spacing_seconds)| {
            let activation_height = upgrade.activation_height(network)?;
            let target_spacing = Duration::seconds(spacing_seconds);
            Some((activation_height, target_spacing))
        })
    }

    /// Returns the minimum difficulty block spacing for `network` and `height`.
    /// Returns `None` if the testnet minimum difficulty consensus rule is not active.
    ///
    /// Uses six target spacings before NU7, as specified by ZIP 208, and 18
    /// target spacings from NU7 onwards on Testnet.
    pub fn minimum_difficulty_spacing_for_height(
        network: &Network,
        height: block::Height,
    ) -> Option<Duration> {
        match (network, height) {
            // TODO: Move `TESTNET_MINIMUM_DIFFICULTY_START_HEIGHT` to a field on testnet::Parameters (#8364)
            (Network::Testnet(_params), height)
                if {
                    #[cfg(feature = "ycash")]
                    {
                        crate::parameters::ycash::is_shadow_network(network)
                            && height.0 < crate::parameters::ycash::SHADOW_ACTIVATION_HEIGHT.0
                    }
                    #[cfg(not(feature = "ycash"))]
                    {
                        let _ = (network, height);
                        false
                    }
                } =>
            {
                None
            }
            (Network::Testnet(_params), height)
                if height < TESTNET_MINIMUM_DIFFICULTY_START_HEIGHT =>
            {
                None
            }
            (Network::Mainnet, _) => None,
            (Network::Testnet(_params), _) => {
                let network_upgrade = NetworkUpgrade::current(network, height);
                let multiplier = if network_upgrade >= NetworkUpgrade::Nu7 {
                    POST_NU7_TESTNET_MINIMUM_DIFFICULTY_GAP_MULTIPLIER
                } else {
                    PRE_NU7_TESTNET_MINIMUM_DIFFICULTY_GAP_MULTIPLIER
                };
                Some(network_upgrade.target_spacing() * multiplier)
            }
        }
    }

    /// Returns true if the gap between `block_time` and `previous_block_time` is
    /// greater than the Testnet minimum difficulty time gap. This time gap
    /// depends on the `network` and `block_height`.
    ///
    /// Returns false on Mainnet, when `block_height` is less than the minimum
    /// difficulty start height, and when the time gap is too small.
    ///
    /// `block_time` can be less than, equal to, or greater than
    /// `previous_block_time`, because block times are provided by miners.
    ///
    /// Implements the Testnet minimum difficulty adjustment from ZIPs 205 and 208.
    ///
    /// Spec Note: Some parts of ZIPs 205 and 208 previously specified an incorrect
    /// check for the time gap. This function implements the correct "greater than"
    /// check.
    pub fn is_testnet_min_difficulty_block(
        network: &Network,
        block_height: block::Height,
        block_time: DateTime<Utc>,
        previous_block_time: DateTime<Utc>,
    ) -> bool {
        let block_time_gap = block_time - previous_block_time;
        if let Some(min_difficulty_gap) =
            NetworkUpgrade::minimum_difficulty_spacing_for_height(network, block_height)
        {
            block_time_gap > min_difficulty_gap
        } else {
            false
        }
    }

    /// Returns the averaging window for difficulty threshold arithmetic mean
    /// calculations.
    ///
    /// `PoWAveragingWindow` in ZIP 218, which widens the window at NU7.
    pub fn averaging_window(&self) -> usize {
        match self {
            Genesis | BeforeOverwinter | Overwinter | Sapling | Ycash | Blossom | Heartwood
            | Canopy | Shadow | PqReady | Vault | Yugen | Nu5 | Nu6 | Nu6_1 | Nu6_2 | Nu6_3 => {
                PRE_NU7_POW_AVERAGING_WINDOW
            }
            Nu7 => POST_NU7_POW_AVERAGING_WINDOW,

            #[cfg(zcash_unstable = "zfuture")]
            ZFuture => POST_NU7_POW_AVERAGING_WINDOW,
        }
    }

    /// Returns the difficulty averaging window at the selected network height.
    ///
    /// See [`NetworkUpgrade::averaging_window`] for details.
    pub fn averaging_window_for_height(network: &Network, height: block::Height) -> usize {
        NetworkUpgrade::current(network, height).averaging_window()
    }

    /// Returns the averaging window timespan for the network upgrade.
    ///
    /// `AveragingWindowTimespan` from the Zcash specification.
    pub fn averaging_window_timespan(&self) -> Duration {
        self.target_spacing() * self.averaging_window().try_into().expect("fits in i32")
    }

    /// Returns `true` if NU7's consensus rules apply at `height` on `network`.
    ///
    /// This is `IsNU7Activated(height)` from ZIP 218. It treats every upgrade
    /// after NU7 as NU7-active, including upgrades that share or replace NU7's
    /// activation height. Networks that configure neither NU7 nor a later
    /// upgrade never activate it.
    pub fn is_nu7_active(network: &Network, height: block::Height) -> bool {
        NetworkUpgrade::current(network, height) >= NetworkUpgrade::Nu7
    }

    /// Returns the averaging window timespan for `network` and `height`.
    ///
    /// See [`NetworkUpgrade::averaging_window_timespan`] for details.
    pub fn averaging_window_timespan_for_height(
        network: &Network,
        height: block::Height,
    ) -> Duration {
        NetworkUpgrade::current(network, height).averaging_window_timespan()
    }

    /// Returns an iterator over [`NetworkUpgrade`] variants.
    pub fn iter() -> impl DoubleEndedIterator<Item = NetworkUpgrade> {
        NETWORK_UPGRADES.iter().copied()
    }
}

impl From<zcash_protocol::consensus::NetworkUpgrade> for NetworkUpgrade {
    fn from(nu: zcash_protocol::consensus::NetworkUpgrade) -> Self {
        match nu {
            zcash_protocol::consensus::NetworkUpgrade::Overwinter => Self::Overwinter,
            zcash_protocol::consensus::NetworkUpgrade::Sapling => Self::Sapling,
            zcash_protocol::consensus::NetworkUpgrade::Ycash => Self::Ycash,
            zcash_protocol::consensus::NetworkUpgrade::PqReady => Self::PqReady,
            zcash_protocol::consensus::NetworkUpgrade::Vault => Self::Vault,
            zcash_protocol::consensus::NetworkUpgrade::Yugen => Self::Yugen,
            zcash_protocol::consensus::NetworkUpgrade::Blossom => Self::Blossom,
            zcash_protocol::consensus::NetworkUpgrade::Heartwood => Self::Heartwood,
            zcash_protocol::consensus::NetworkUpgrade::Canopy => Self::Canopy,
            zcash_protocol::consensus::NetworkUpgrade::Nu5 => Self::Nu5,
            zcash_protocol::consensus::NetworkUpgrade::Nu6 => Self::Nu6,
            zcash_protocol::consensus::NetworkUpgrade::Nu6_1 => Self::Nu6_1,
            zcash_protocol::consensus::NetworkUpgrade::Nu6_2 => Self::Nu6_2,
            zcash_protocol::consensus::NetworkUpgrade::Nu6_3 => Self::Nu6_3,
            zcash_protocol::consensus::NetworkUpgrade::Nu7 => Self::Nu7,
            #[cfg(zcash_unstable = "zfuture")]
            zcash_protocol::consensus::NetworkUpgrade::ZFuture => Self::ZFuture,
        }
    }
}

impl ConsensusBranchId {
    /// The value used by `zcashd` RPCs for missing consensus branch IDs.
    ///
    /// # Consensus
    ///
    /// This value must only be used in RPCs.
    ///
    /// The consensus rules handle missing branch IDs by rejecting blocks and transactions,
    /// so this substitute value must not be used in consensus-critical code.
    pub const RPC_MISSING_ID: ConsensusBranchId = ConsensusBranchId(0);

    /// Returns the current consensus branch id for `network` and `height`.
    ///
    /// Returns None if the network has no branch id at this height.
    pub fn current(network: &Network, height: block::Height) -> Option<ConsensusBranchId> {
        NetworkUpgrade::current(network, height).branch_id_on(network)
    }
}
