//! The Ycash network profile (kogany), compiled under the `ycash` cargo feature.
//!
//! In a `ycash` build every network is a Ycash network: [`Network::Mainnet`] is Ycash mainnet,
//! the default [`Network::Testnet`] is the re-forked Ycash testnet's `fast` profile, and Regtest is
//! Ycash regtest. The values here replace Zakura's Zcash tables in place, the way ycashd rewrites
//! zcashd's `CMainParams` (kogany plan §2.3, decision K-5). Every value cites the C++ line it
//! mirrors: `ycash6` at `65cb4ae0f` (`vaults/kogany-compat` = `upgrade/vault`).
//!
//! The Vault upgrade is runtime-gated by its height ([`Network::is_vault_active`], W2-b): this
//! module only carries the heights ycashd compiles in. Ycash mainnet has none (set by the
//! gate-passing release, upgrade plan P8), the `fast` testnet profile has 510,400, the shadow
//! profiles (`slow`, `legacy`) have none until an rc sets slow's, and Regtest takes `Vault`
//! from its configured activation heights.
//!
//! [`Network::is_vault_active`]: super::Network::is_vault_active
//!
//! [`Network::Mainnet`]: super::Network::Mainnet
//! [`Network::Testnet`]: super::Network::Testnet

use crate::block::Height;

use super::{
    network::magic::Magic,
    network_upgrade::{NetworkUpgrade, NetworkUpgrade::*},
    Network,
};

/// Network upgrade activation heights on Ycash mainnet.
///
/// `ycash6 src/chainparams.cpp:114-160` (`CMainParams`): the shared Zcash history up to
/// Sapling, the Ycash fork at 570,000, then Blossom, Heartwood and Canopy three blocks apart.
/// NU5, NU6, NU6.1, NU6.2 (and NU6.3, NU7, which ycashd does not define) have no height.
pub mod mainnet {
    use crate::block::Height;

    /// The block height at which `BeforeOverwinter` activates on Ycash mainnet.
    pub const BEFORE_OVERWINTER: Height = Height(1);
    /// The block height at which `Overwinter` activates on Ycash mainnet (shared with Zcash).
    pub const OVERWINTER: Height = Height(347_500);
    /// The block height at which `Sapling` activates on Ycash mainnet (shared with Zcash).
    pub const SAPLING: Height = Height(419_200);
    /// The block height of the Ycash fork, `UPGRADE_YCASH` (`ycash6 src/chainparams.cpp:130`).
    pub const YCASH: Height = Height(570_000);
    /// The block height at which `Blossom` activates on Ycash mainnet.
    pub const BLOSSOM: Height = Height(1_100_000);
    /// The block height at which `Heartwood` activates on Ycash mainnet.
    pub const HEARTWOOD: Height = Height(1_100_003);
    /// The block height at which `Canopy` activates on Ycash mainnet.
    pub const CANOPY: Height = Height(1_100_006);

    /// The hash of the Ycash fork block, `UPGRADE_YCASH.hashActivationBlock`
    /// (`ycash6 src/chainparams.cpp:131-132`). Zakura enforces it through the checkpoint list.
    pub const YCASH_ACTIVATION_BLOCK_HASH: &str =
        "0000014fbc5917ba8bcacf3336faf588d86b32443aa3a490a587af5750c77ec5";

    /// The PQ coinbase step 1 height on Ycash mainnet (pqready plan PQ-D4, PQ-D22; ycash6
    /// `nPQCoinbaseHeight`): none is set. A height written here is held to the schedule
    /// refusals at build time (`compiled_pq_coinbase_schedule_is_valid`).
    pub const PQ_COINBASE_STEP1: Option<Height> = None;
    /// The PQ coinbase step 2 height on Ycash mainnet (pqready plan PQ-D5, PQ-D22; ycash6
    /// `nPQCoinbaseOnlyHeight`): none is set.
    pub const PQ_COINBASE_STEP2: Option<Height> = None;
    /// The Sapling no-deposit height on Ycash mainnet (PQREADY plan PQ-D8, PQ-D13; ycash6
    /// `nSaplingNoDepositHeight`): none is set. A height written here is held to the schedule
    /// refusals at build time (`compiled_sapling_no_deposit_schedule_is_valid`).
    pub const SAPLING_NO_DEPOSIT: Option<Height> = None;
    /// The Bonsai height on Ycash mainnet (ycash6 `pqBonsaiHeight`): none is set.
    pub const PQ_BONSAI: Option<Height> = None;
    /// The first-use height of the post-quantum features on Ycash mainnet (ycash6
    /// `nPQFeaturesUseHeight` 0): none is set.
    pub const PQ_FEATURES_USE_HEIGHT: Option<Height> = None;
    /// Their peer protocol version on Ycash mainnet (ycash6 `nPQFeaturesProtocolVersion`): none.
    pub const PQ_FEATURES_PROTOCOL_VERSION: u32 = 0;
}

/// Network upgrade activation heights on the re-forked Ycash testnet, the `fast` profile.
///
/// testnet-yb-slow and testnet-legacy are shadow forks of mainnet (`new_ycash_testnet_slow`,
/// `new_ycash_testnet_legacy`), not this table.
///
/// `ycash6 src/chainparams.cpp:429-459` (`CTestNetParams`): Zcash testnet history through
/// 510,247, the new fork block at 510,248, then Blossom, Heartwood and Canopy two blocks apart.
/// The `fast` profile adds Vault at [`testnet::VAULT_FAST`]; the `slow` profile has no Vault height.
pub mod testnet {
    use crate::block::Height;

    /// The block height at which `BeforeOverwinter` activates on the Ycash testnet.
    pub const BEFORE_OVERWINTER: Height = Height(1);
    /// The block height at which `Overwinter` activates on the Ycash testnet (Zcash testnet's).
    pub const OVERWINTER: Height = Height(207_500);
    /// The block height at which `Sapling` activates on the Ycash testnet (Zcash testnet's).
    pub const SAPLING: Height = Height(280_000);
    /// The block height of the re-forked Ycash testnet's fork block.
    pub const YCASH: Height = Height(510_248);
    /// The block height at which `Blossom` activates on the Ycash testnet.
    pub const BLOSSOM: Height = Height(510_250);
    /// The block height at which `Heartwood` activates on the Ycash testnet.
    pub const HEARTWOOD: Height = Height(510_252);
    /// The block height at which `Canopy` activates on the Ycash testnet.
    pub const CANOPY: Height = Height(510_254);
    /// The block height at which `PQREADY` activates on the `fast` testnet profile only
    /// (`CTestNetFastParams`, `ycash6 src/chainparams.cpp:683`): [`VAULT_FAST`], the recorded
    /// height (a lower one would restart the history tree and change the branch id of blocks
    /// already mined). At one height with Vault it has no key of its own in
    /// `TESTNET_ACTIVATION_HEIGHTS` (one upgrade per height; the epoch is Vault's), so it is
    /// declared here and checked at build time (`compiled_vault_has_pqready`).
    pub const PQREADY_FAST: Height = Height(510_400);
    /// The block height at which `Vault` activates on the `fast` testnet profile only
    /// (`CTestNetFastParams`, `ycash6 src/chainparams.cpp:640`; H_V, a placeholder until the
    /// testnet's launch ceremony fixes it). The `slow` profile has none until its first rc.
    pub const VAULT_FAST: Height = Height(510_400);
    /// The block height at which `Yugen` activates on the `fast` testnet profile only
    /// (`CTestNetFastParams` in ycashd 6.23.0-beta5; a multiple of 16, above `VAULT_FAST`).
    /// Scheduled only in a `yugen` build.
    pub const YUGEN_FAST: Height = Height(513_488);
    /// The PQ coinbase step 1 height on the `fast` testnet profile only (pqready plan PQ-D29,
    /// the lead architect 2026-12-13; ycash6 `CTestNetFastParams` `nPQCoinbaseHeight`): the
    /// deployment height (2026-12-15 16:00 UTC at 75 s blocks) plus one day (1,152 blocks),
    /// rounded up to a multiple of 16. Above the tip at the cut, so no mined block changes.
    pub const PQ_COINBASE_STEP1_FAST: Height = Height(527_008);
    /// The PQ coinbase step 2 height on the `fast` testnet profile only (pqready plan PQ-D29;
    /// ycash6 `CTestNetFastParams` `nPQCoinbaseOnlyHeight`): step 1 plus one week (8,064 blocks).
    pub const PQ_COINBASE_STEP2_FAST: Height = Height(535_072);
    /// The protocol version a node of this release advertises on the `fast` testnet profile, and
    /// the minimum it asks of every peer from [`PQ_COINBASE_STEP1_FAST`] on (pqready plan PQ-D26,
    /// RC-3; the lead architect 2026-12-13: at step 1, so a node that cannot follow the rule drops
    /// off before an unshielded post-quantum coinbase spend could split it off). ycash6
    /// `PQ_COINBASE_PROTOCOL_VERSION`, `Consensus::Params::nPQCoinbaseProtocolVersion`.
    pub const PQ_COINBASE_PROTOCOL_VERSION_FAST: u32 = 270_300;
    /// The Sapling no-deposit height on the `fast` testnet profile only (PQREADY plan PQ-D8,
    /// PQ-D13; ycash6 `CTestNetFastParams` `nSaplingNoDepositHeight`): step 2 plus 1,152 blocks
    /// (one day at 75 s), a multiple of 16. Not below step 2 nor [`YUGEN_FAST`], and above every
    /// checkpoint of the network (cross-line contract rule 1). Carried by the default Testnet
    /// only (`Parameters::default()`), like the step heights.
    pub const SAPLING_NO_DEPOSIT_FAST: Height = Height(536_224);
    /// The Bonsai height on the `fast` testnet profile (ycash6 `CTestNetFastParams`
    /// `pqBonsaiHeight`, beta7 BZ-3): the Vault height of the profile. Mainnet and the slow
    /// testnet have none.
    pub const PQ_BONSAI_FAST: Option<Height> = Some(Height(510_400));
    /// The first-use height of the post-quantum features on the `fast` testnet profile (ycash6
    /// `CTestNetFastParams` `nPQFeaturesUseHeight`; policy): 543,210, set at the v1.9.0-ycash.beta7
    /// cut (the Yellowback lead architect, 2026-12-26), above [`SAPLING_NO_DEPOSIT_FAST`]; the release
    /// guard (`qa/kogany_vault_params.py`, R12) refuses a tree without it.
    pub const PQ_FEATURES_USE_HEIGHT_FAST: Option<Height> = Some(Height(543_210));
    /// The peer protocol version of those features on the `fast` testnet profile (ycash6
    /// `PQ_FEATURES_PROTOCOL_VERSION`): advertised at once, asked of peers from tip
    /// [`PQ_FEATURES_USE_HEIGHT_FAST`] - 1. The wire format is that of 270200.
    pub const PQ_FEATURES_PROTOCOL_VERSION_FAST: u32 = 270_400;

    /// The first height of the maximum block time rule on the Ycash testnet:
    /// `nFutureTimestampSoftForkHeight = Blossom + 6` (`ycash6 src/chainparams.cpp:538`).
    pub const MAX_TIME_START_HEIGHT: Height = Height(510_256);

    /// The highest Zcash testnet height whose checkpoint the Ycash testnet shares: the last block
    /// before the re-fork (`ycash6 src/chainparams.cpp:581-583`, testnet-prefix-v1 manifest).
    pub const LAST_SHARED_HEIGHT: Height = Height(510_247);
}

/// A protocol version a node advertises at once and asks of its peers from a tip on.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PeerMinimum {
    /// The protocol version.
    pub version: u32,
    /// The first tip height at which a peer below it is refused; `None`: never.
    pub from_tip: Option<Height>,
}

/// The peer minimums of `network` beside its upgrades' own versions (ycash6 `src/main.cpp`
/// `MinPeerProtoVersionAt`, `src/net.cpp` `AdvertisedProtocolVersion`):
///
/// - the PQ coinbase rule's, from tip step 1 ([`pq_coinbase_peer_min_version`]);
/// - the post-quantum features', from tip `H_U - 1`, where the next block may hold what
///   [`Network::is_pq_feature_usable`] admits to the mempool; never without a first-use height.
pub fn peer_minimums(network: &Network) -> impl Iterator<Item = PeerMinimum> {
    let step1 = pq_coinbase_peer_min_version(network).map(|(version, step1)| PeerMinimum {
        version,
        from_tip: Some(step1),
    });
    let features = match network.pq_features_protocol_version() {
        0 => None,
        version => Some(PeerMinimum {
            version,
            from_tip: network
                .pq_features_use_height()
                .map(|height| Height(height.0.saturating_sub(1))),
        }),
    };
    [step1, features].into_iter().flatten()
}

/// The PQ coinbase peer minimum on `network`: the protocol version a node advertises there (or a
/// larger one, [`peer_minimums`]) and asks of every peer from the returned height (the step 1
/// height) on, or `None` where there is none. Only the default (`fast`) testnet has one
/// ([`testnet::PQ_COINBASE_PROTOCOL_VERSION_FAST`]); Mainnet, the shadow-fork testnets, configured
/// testnets and Regtest have none (ycash6 `nPQCoinbaseProtocolVersion` 0).
pub fn pq_coinbase_peer_min_version(network: &Network) -> Option<(u32, Height)> {
    if !network.is_default_testnet() {
        return None;
    }
    Some((
        testnet::PQ_COINBASE_PROTOCOL_VERSION_FAST,
        network.pq_coinbase_step1_height()?,
    ))
}

/// Ycash mainnet activation list, in height order.
pub(super) const MAINNET_ACTIVATION_HEIGHTS: &[(Height, NetworkUpgrade)] = &[
    (Height(0), Genesis),
    (mainnet::BEFORE_OVERWINTER, BeforeOverwinter),
    (mainnet::OVERWINTER, Overwinter),
    (mainnet::SAPLING, Sapling),
    (mainnet::YCASH, Ycash),
    (mainnet::BLOSSOM, Blossom),
    (mainnet::HEARTWOOD, Heartwood),
    (mainnet::CANOPY, Canopy),
];

/// Ycash testnet activation list, in height order: the default (`fast`) profile's.
pub(super) const TESTNET_ACTIVATION_HEIGHTS: &[(Height, NetworkUpgrade)] = &[
    (Height(0), Genesis),
    (testnet::BEFORE_OVERWINTER, BeforeOverwinter),
    (testnet::OVERWINTER, Overwinter),
    (testnet::SAPLING, Sapling),
    (testnet::YCASH, Ycash),
    (testnet::BLOSSOM, Blossom),
    (testnet::HEARTWOOD, Heartwood),
    (testnet::CANOPY, Canopy),
    (testnet::VAULT_FAST, Vault),
    #[cfg(feature = "yugen")]
    (testnet::YUGEN_FAST, Yugen),
];

/// Whether a compiled activation list meets ycashd's start-up rule for compiled chain parameters
/// (`ycash6 src/init.cpp`: "The Vault upgrade requires PQREADY active at or below its height"),
/// given the PQREADY height the network declares.
///
/// A list without Vault passes. A list with Vault needs a declared PQREADY height at or below
/// Vault's, and the list must read the same height: a `PqReady` key at the declared height, or,
/// where the two heights are equal, no `PqReady` key (it is collapsed into Vault's;
/// `Network::pqready_activation_height` then reads Vault's height). A compiled Vault without a
/// PQREADY height is not read as PQREADY at Vault's height: only Regtest's configured heights are.
pub(super) const fn compiled_vault_has_pqready(
    list: &[(Height, NetworkUpgrade)],
    pqready: Option<Height>,
) -> bool {
    let mut vault = None;
    let mut key = None;
    let mut i = 0;
    while i < list.len() {
        match list[i].1 {
            Vault => vault = Some(list[i].0 .0),
            PqReady => key = Some(list[i].0 .0),
            _ => {}
        }
        i += 1;
    }
    let Some(vault) = vault else {
        return true;
    };
    let Some(Height(pqready)) = pqready else {
        return false;
    };
    match key {
        Some(key) => key == pqready && pqready < vault,
        None => pqready == vault,
    }
}

// The compiled networks are refused at build time, where ycashd refuses them at start-up.
const _: () = assert!(
    compiled_vault_has_pqready(MAINNET_ACTIVATION_HEIGHTS, None),
    "The Vault upgrade requires PQREADY active at or below its height (vault owners are post-quantum keys)"
);
const _: () = assert!(
    compiled_vault_has_pqready(TESTNET_ACTIVATION_HEIGHTS, Some(testnet::PQREADY_FAST)),
    "The Vault upgrade requires PQREADY active at or below its height (vault owners are post-quantum keys)"
);

/// Whether compiled PQ coinbase step heights meet ycashd's start-up rules for a network's final
/// parameters (`ycash6 src/init.cpp`, the five refusals of
/// `testnet::check_pq_coinbase_schedule_of`), given the network's compiled activation list and
/// the end of its development-fund mandate:
///
/// - step 1 needs PQREADY at or below it (the list's `PqReady` key, or its `Vault` key where
///   PQREADY has none: `compiled_vault_has_pqready`);
/// - step 2 needs step 1, strictly below it;
/// - step 2 is not below the end of the mandate;
/// - step 2 is not a height that still requires the founders' reward of before the Ycash
///   upgrade. Asked here in a stronger form a compiled Ycash network always meets: the Ycash
///   upgrade is in the list at or below step 2.
///
/// The builders ask the same of a Testnet or Regtest at run time; Mainnet has no builder, so
/// its compiled heights are asked here.
pub(super) const fn compiled_pq_coinbase_schedule_is_valid(
    list: &[(Height, NetworkUpgrade)],
    step1: Option<Height>,
    step2: Option<Height>,
    mandate_end: Height,
) -> bool {
    let mut pqready = None;
    let mut vault = None;
    let mut ycash = None;
    let mut i = 0;
    while i < list.len() {
        match list[i].1 {
            PqReady => pqready = Some(list[i].0 .0),
            Vault => vault = Some(list[i].0 .0),
            Ycash => ycash = Some(list[i].0 .0),
            _ => {}
        }
        i += 1;
    }
    let pqready = match (pqready, vault) {
        (Some(height), _) | (None, Some(height)) => Some(height),
        (None, None) => None,
    };
    if let Some(Height(step1)) = step1 {
        match pqready {
            Some(pqready) if pqready <= step1 => {}
            _ => return false,
        }
    }
    if let Some(Height(step2)) = step2 {
        let Some(Height(step1)) = step1 else {
            return false;
        };
        if step2 <= step1 || step2 < mandate_end.0 {
            return false;
        }
        match ycash {
            Some(ycash) if ycash <= step2 => {}
            _ => return false,
        }
    }
    true
}

// Mainnet's compiled step heights are refused at build time, where ycashd refuses them at
// start-up and the Testnet and Regtest builders refuse theirs.
const _: () = assert!(
    compiled_pq_coinbase_schedule_is_valid(
        MAINNET_ACTIVATION_HEIGHTS,
        mainnet::PQ_COINBASE_STEP1,
        mainnet::PQ_COINBASE_STEP2,
        ydf::mandate_end::MAINNET,
    ),
    "The PQ coinbase step heights of Mainnet break a schedule refusal: step 1 at or above PQREADY, step 2 above step 1, not below the end of the development-fund mandate and not before the Ycash upgrade"
);
const _: () = assert!(
    compiled_pq_coinbase_schedule_is_valid(
        TESTNET_ACTIVATION_HEIGHTS,
        Some(testnet::PQ_COINBASE_STEP1_FAST),
        Some(testnet::PQ_COINBASE_STEP2_FAST),
        ydf::mandate_end::TESTNET_FAST,
    ),
    "The PQ coinbase step heights of the fast testnet break a schedule refusal: step 1 at or above PQREADY, step 2 above step 1, not below the end of the development-fund mandate and not before the Ycash upgrade"
);

/// Whether a compiled Sapling no-deposit height meets ycashd's start-up rules (`ycash6
/// src/init.cpp`, the refusals of `testnet::check_sapling_no_deposit_schedule_of`), given the
/// network's compiled activation list and step 2 height: none, or one at or above step 2 and at
/// or above the list's `Yugen` key. Mainnet has no builder, so its compiled height is asked here.
pub(super) const fn compiled_sapling_no_deposit_schedule_is_valid(
    list: &[(Height, NetworkUpgrade)],
    step2: Option<Height>,
    no_deposit: Option<Height>,
) -> bool {
    let Some(Height(no_deposit)) = no_deposit else {
        return true;
    };
    let Some(Height(step2)) = step2 else {
        return false;
    };
    if no_deposit < step2 {
        return false;
    }
    let mut i = 0;
    while i < list.len() {
        if matches!(list[i].1, Yugen) && list[i].0 .0 <= no_deposit {
            return true;
        }
        i += 1;
    }
    false
}

// Mainnet's compiled no-deposit height is refused at build time, where ycashd refuses it at
// start-up.
const _: () = assert!(
    compiled_sapling_no_deposit_schedule_is_valid(
        MAINNET_ACTIVATION_HEIGHTS,
        mainnet::PQ_COINBASE_STEP2,
        mainnet::SAPLING_NO_DEPOSIT,
    ),
    "The Sapling no-deposit height of Mainnet breaks a schedule refusal: it needs a step 2 height at or below it and Yugen at or below it"
);

// The fast testnet's compiled no-deposit height, held to the same refusals at build time: not
// below step 2 and not below Yugen. In a `yugen` build the compiled list carries Yugen's key and is
// asked as Mainnet's is; every build asks the heights directly (a build without `yugen` schedules
// no Yugen, so its list has no key to ask).
const _: () = assert!(
    testnet::SAPLING_NO_DEPOSIT_FAST.0 >= testnet::PQ_COINBASE_STEP2_FAST.0
        && testnet::SAPLING_NO_DEPOSIT_FAST.0 >= testnet::YUGEN_FAST.0,
    "The Sapling no-deposit height of the fast testnet must not be below its step 2 height nor its Yugen height"
);
#[cfg(feature = "yugen")]
const _: () = assert!(
    compiled_sapling_no_deposit_schedule_is_valid(
        TESTNET_ACTIVATION_HEIGHTS,
        Some(testnet::PQ_COINBASE_STEP2_FAST),
        Some(testnet::SAPLING_NO_DEPOSIT_FAST),
    ),
    "The Sapling no-deposit height of the fast testnet breaks a schedule refusal: it needs a step 2 height at or below it and Yugen at or below it"
);

/// Whether a compiled Bonsai or first-use height meets ycashd's start-up rule
/// (`testnet::check_pq_features_schedule_of`): none, or PQREADY at or below it.
pub(super) const fn compiled_pq_features_height_is_valid(
    pqready: Option<Height>,
    height: Option<Height>,
) -> bool {
    match (pqready, height) {
        (_, None) => true,
        (Some(Height(pqready)), Some(Height(height))) => pqready <= height,
        (None, Some(_)) => false,
    }
}

const _: () = assert!(
    compiled_pq_features_height_is_valid(None, mainnet::PQ_BONSAI)
        && compiled_pq_features_height_is_valid(
            Some(testnet::PQREADY_FAST),
            testnet::PQ_BONSAI_FAST
        ),
    "The Bonsai height requires PQREADY active at or below it"
);
const _: () = assert!(
    compiled_pq_features_height_is_valid(None, mainnet::PQ_FEATURES_USE_HEIGHT)
        && compiled_pq_features_height_is_valid(
            Some(testnet::PQREADY_FAST),
            testnet::PQ_FEATURES_USE_HEIGHT_FAST
        ),
    "The first-use height of the post-quantum features requires PQREADY active at or below it"
);

/// Ycash network magics. Mainnet and Regtest share Zcash's (`ycash6 src/chainparams.cpp:224-227,
/// 820-823`), so Zakura's [`magics::MAINNET`](super::constants::magics::MAINNET) and
/// [`magics::REGTEST`](super::constants::magics::REGTEST) are used unchanged. The re-forked
/// testnet profiles have their own (`ycash6 src/chainparams.cpp:644-647,665-668`).
pub mod magics {
    use super::Magic;

    /// The re-forked Ycash testnet, `fast` profile (`testnet-yb-fast`).
    pub const TESTNET_FAST: Magic = Magic([0xf7, 0x79, 0x62, 0xd3]);
    /// testnet-yb-slow, the shadow fork of mainnet.
    pub const TESTNET_SLOW: Magic = Magic([0xf7, 0x79, 0x62, 0xd4]);
    /// testnet-legacy, the shadow fork of mainnet with no Vault activation.
    pub const TESTNET_LEGACY: Magic = Magic([0xf7, 0x79, 0x62, 0xd5]);
}

/// Default P2P ports (`nDefaultPort`, `ycash6 src/chainparams.cpp:228,648,669,824`).
pub mod ports {
    /// Ycash mainnet.
    pub const MAINNET: u16 = 8833;
    /// Ycash testnet, `fast` profile.
    pub const TESTNET_FAST: u16 = 18833;
    /// Ycash testnet, `slow` profile.
    pub const TESTNET_SLOW: u16 = 18933;
    /// Ycash testnet, `legacy` profile.
    pub const TESTNET_LEGACY: u16 = 19033;
    /// Ycash regtest.
    pub const REGTEST: u16 = 18344;

    /// Default RPC ports (`ycash6 src/chainparamsbase.cpp`), for the RPC configuration (W1-Y6).
    pub mod rpc {
        /// Ycash mainnet.
        pub const MAINNET: u16 = 8832;
        /// Ycash testnet, `fast` profile.
        pub const TESTNET_FAST: u16 = 18832;
        /// Ycash testnet, `slow` profile.
        pub const TESTNET_SLOW: u16 = 18932;
        /// Ycash testnet, `legacy` profile.
        pub const TESTNET_LEGACY: u16 = 19032;
        /// Ycash regtest: the same as the `fast` testnet's, as in ycashd
        /// (`ycash6 src/chainparamsbase.cpp:62,73`; `ref/ycash src/chainparamsbase.cpp:48,62`).
        /// Two such nodes on one host need an explicit `rpc.listen_addr`, as two ycashd do.
        pub const REGTEST: u16 = 18832;
    }
}

/// Seeds, for the network configuration (W1-Y5).
///
/// Mainnet has one DNS seeder (`ycash6 src/chainparams.cpp:241-242`) and no fixed seeds yet
/// (`pnSeed6_main` is empty, `src/chainparamsseeds.h`). The re-forked testnet profiles have fixed
/// seeds only, all empty until the testnet's rc1 (`ycash6 src/chainparams.cpp:560-562`).
pub mod seeds {
    /// Ycash mainnet DNS seeders, with the mainnet port.
    pub const MAINNET_DNS: &[&str] = &["seed.ycash.xyz:8833"];
    /// Ycash testnet DNS seeders: none (fixed seeds only).
    pub const TESTNET_DNS: &[&str] = &[];
}

/// Network names. The names Zakura displays stay `Mainnet`, `Testnet` and `Regtest`, and the
/// BIP70 names `main` / `test` match ycashd's `strNetworkID`. The `slow` testnet profile is a
/// configured testnet with this name (`strTestnetProfile`, `ycash6 src/chainparams.cpp:661`).
pub mod names {
    /// The `slow` Ycash testnet profile.
    pub const TESTNET_SLOW: &str = "TestnetSlow";
    /// The `legacy` Ycash testnet profile.
    pub const TESTNET_LEGACY: &str = "TestnetLegacy";
}

/// The maximum number of seconds a block's `time` may be ahead of the median-time-past of its
/// predecessors, on every Ycash network: three hours, twice zcashd's 90 minutes.
///
/// ycashd `MAX_FUTURE_BLOCK_TIME_MTP = 90 * 60 * 2` (`ycash6 src/chain.h:32`, v4.5.0
/// `src/chain.h:26`), enforced from `nFutureTimestampSoftForkHeight` on
/// (`ycash6 src/main.cpp:6149-6153`, `time > MTP + limit` rejects) and clamping the miner's
/// template time (`ycash6 src/miner.cpp:76-77`).
pub const MAX_FUTURE_BLOCK_TIME_MTP: u32 = 90 * 60 * 2;

/// The maximum number of seconds a block's `time` may be ahead of the local clock, on every
/// Ycash network: four hours, twice zcashd's two hours.
///
/// ycashd `MAX_FUTURE_BLOCK_TIME_LOCAL = 2 * 60 * 60 * 2` (`ycash6 src/chain.h:38`, v4.5.0
/// `src/chain.h:32`), enforced at every height (`ycash6 src/main.cpp:6157-6161`,
/// `time > now + limit` rejects).
pub const MAX_FUTURE_BLOCK_TIME_LOCAL: u32 = 2 * 60 * 60 * 2;

/// Last Ycash mainnet block copied into testnet-yb-slow and testnet-legacy
/// (`ycash6` `TESTNET_SHADOW_SPLIT_HEIGHT`).
pub const SHADOW_SPLIT_HEIGHT: u32 = 3_079_999;

/// `UPGRADE_SHADOW` activates at H_S + 1 on both shadow profiles.
pub const SHADOW_ACTIVATION_HEIGHT: Height = Height(SHADOW_SPLIT_HEIGHT + 1);

/// Block hash of H_S (`ycash6` `TESTNET_SHADOW_SPLIT_HASH`).
pub const SHADOW_SPLIT_HASH: &str =
    "000005030be4763e433447000ef6b98c7ce310a8b0b7bb50f1a6aca3d31e4bef";

/// Ycash mainnet genesis, also the shadow forks' genesis (`ycash6` `CMainParams`).
pub const MAINNET_GENESIS_HASH: &str =
    "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08";

/// testnet-yb-slow shadow branch id (`SLOW_SHADOW_BRANCH_ID`).
pub const SLOW_SHADOW_BRANCH_ID: u32 = 0x57a2_4d5d;
/// testnet-yb-slow PQREADY branch id (`SLOW_PQREADY_BRANCH_ID`).
pub const SLOW_PQREADY_BRANCH_ID: u32 = 0xca64_035f;
/// testnet-yb-slow Vault branch id (`SLOW_VAULT_BRANCH_ID`).
pub const SLOW_VAULT_BRANCH_ID: u32 = 0xe1f1_cc08;
/// testnet-legacy shadow branch id (`LEGACY_SHADOW_BRANCH_ID`).
pub const LEGACY_SHADOW_BRANCH_ID: u32 = 0x3570_6728;

/// Whether `network` is testnet-yb-slow or testnet-legacy.
pub fn is_shadow_network(network: &super::Network) -> bool {
    let magic = network.magic();
    magic == magics::TESTNET_SLOW || magic == magics::TESTNET_LEGACY
}

/// Whether `network` is the fast re-fork (`f77962d3`).
pub fn is_fast_network(network: &super::Network) -> bool {
    network.magic() == magics::TESTNET_FAST
}

/// Branch id override for this profile. `None` means the global [`NetworkUpgrade::branch_id`] table.
pub fn profile_branch_id(
    network: &super::Network,
    upgrade: super::NetworkUpgrade,
) -> Option<super::ConsensusBranchId> {
    use super::NetworkUpgrade::*;
    let magic = network.magic();
    if magic == magics::TESTNET_SLOW {
        return match upgrade {
            Shadow => Some(super::ConsensusBranchId(SLOW_SHADOW_BRANCH_ID)),
            PqReady => Some(super::ConsensusBranchId(SLOW_PQREADY_BRANCH_ID)),
            Vault => Some(super::ConsensusBranchId(SLOW_VAULT_BRANCH_ID)),
            _ => None,
        };
    }
    if magic == magics::TESTNET_LEGACY {
        return match upgrade {
            Shadow => Some(super::ConsensusBranchId(LEGACY_SHADOW_BRANCH_ID)),
            _ => None,
        };
    }
    None
}

/// Mainnet checkpoints at heights below the shadow activation, plus the H_S pin.
pub fn shadow_checkpoint_pairs() -> Vec<(Height, crate::block::Hash)> {
    let mut items: Vec<(Height, crate::block::Hash)> = super::Network::Mainnet
        .checkpoint_list()
        .iter_cloned()
        .filter(|(height, _)| height.0 < SHADOW_ACTIVATION_HEIGHT.0)
        .collect();
    let split_hash = SHADOW_SPLIT_HASH
        .parse()
        .expect("the H_S checkpoint hash parses");
    if let Some(existing) = items
        .iter_mut()
        .find(|(height, _)| height.0 == SHADOW_SPLIT_HEIGHT)
    {
        existing.1 = split_hash;
    } else {
        items.push((Height(SHADOW_SPLIT_HEIGHT), split_hash));
    }
    items.sort_by_key(|(height, _)| height.0);
    items
}

/// kogany's default file-system names (the identity table: `parameters/ycash/identity_tests.rs`).
///
/// A `ycash` build never uses Zakura's: a kogany node and a Zcash `zakurad` on one host would
/// otherwise share the state database, the peer cache (`network/mainnet.peers`, which would mix
/// Zcash and Ycash peers), the RPC cookie and the config file. ycashd itself uses `~/.ycash`
/// (`Ycash` on macOS and Windows) and `ycash.conf` (`ycash6 src/util/system.cpp:83,234-257`);
/// kogany's state is a different database, so it takes names of its own rather than ycashd's.
pub mod dirs {
    /// The node's directory in the platform cache directory (`~/.cache/kogany` on Linux,
    /// `~/Library/Caches/kogany` on macOS): state, peer cache and RPC cookie.
    pub const CACHE_DIR_NAME: &str = "kogany";
    /// The config file in the platform preference directory (`~/.config/kogany.toml` on Linux,
    /// `~/Library/Preferences/kogany.toml` on macOS).
    pub const CONFIG_FILE: &str = "kogany.toml";
    /// The directory, relative to the home directory, of the long-term network identity secrets
    /// (the Zakura P2P v2 key; v2 is off on Ycash, decision K-11, but the path stays separate).
    pub const NETWORK_IDENTITY_DIR: &str = ".kogany";
}

/// The default P2P port of a Ycash testnet or regtest network: Regtest's, then the `slow`
/// profile's for its magic, and the `fast` profile's otherwise (configured testnets included).
pub(super) fn testnet_default_port(params: &super::testnet::Parameters) -> u16 {
    if params.is_regtest() {
        ports::REGTEST
    } else if params.network_magic() == magics::TESTNET_SLOW {
        ports::TESTNET_SLOW
    } else if params.network_magic() == magics::TESTNET_LEGACY {
        ports::TESTNET_LEGACY
    } else {
        ports::TESTNET_FAST
    }
}

impl super::Network {
    /// testnet-yb-slow: mainnet through H_S, then `UPGRADE_SHADOW` under `0x57a24d5d`.
    /// Vault has no height until slow's rc (`CTestNetSlowParams`).
    pub fn new_ycash_testnet_slow() -> Self {
        Self::new_ycash_shadow(names::TESTNET_SLOW, magics::TESTNET_SLOW)
    }

    /// testnet-legacy: the same shadow fork under `0x35706728`, Vault never scheduled
    /// (`CTestNetLegacyParams`).
    pub fn new_ycash_testnet_legacy() -> Self {
        Self::new_ycash_shadow(names::TESTNET_LEGACY, magics::TESTNET_LEGACY)
    }

    fn new_ycash_shadow(name: &str, magic: super::network::magic::Magic) -> Self {
        use super::testnet::ConfiguredCheckpoints;
        use super::NetworkUpgrade::*;
        use crate::work::difficulty::ParameterDifficulty as _;
        let mut heights: std::collections::BTreeMap<_, _> =
            MAINNET_ACTIVATION_HEIGHTS.iter().copied().collect();
        heights.insert(SHADOW_ACTIVATION_HEIGHT, Shadow);
        let configured = super::testnet::ConfiguredActivationHeights::from(heights);
        let limit = Self::Mainnet.target_difficulty_limit();
        super::testnet::Parameters::build()
            .with_network_name(name)
            .and_then(|builder| builder.with_network_magic(magic))
            .and_then(|builder| builder.with_genesis_hash(MAINNET_GENESIS_HASH))
            .and_then(|builder| builder.with_activation_heights(configured))
            .and_then(|builder| builder.with_target_difficulty_limit(limit))
            .map(|builder| builder.with_max_block_time_start_height(Height(2)))
            .and_then(|builder| {
                builder.with_checkpoints(ConfiguredCheckpoints::HeightsAndHashes(
                    shadow_checkpoint_pairs(),
                ))
            })
            .and_then(|builder| builder.to_network())
            .expect("the hard-coded shadow testnet profile is a valid configured testnet")
    }
}

pub mod ydf;

#[cfg(test)]
mod identity_tests;
#[cfg(test)]
mod tests;
