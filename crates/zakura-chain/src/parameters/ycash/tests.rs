//! Tests of the Ycash network profile: the activation tables and branch IDs against ycashd's.

use crate::{
    block::Height,
    parameters::{ConsensusBranchId, Network, NetworkKind, NetworkUpgrade, NetworkUpgrade::*},
};

use super::{magics, mainnet, ports, testnet};

/// What ycashd's `getblockchaininfo` reports as `consensus.chaintip` (`CurrentEpochBranchId`,
/// `ycash6 src/consensus/upgrades.cpp:141-143`) at the height bands of kogany survey B §3, as
/// `(first height of the band, branch ID)`. `0` is Sprout, which Zakura has no branch ID for.
const MAINNET_BANDS: &[(u32, u32)] = &[
    (0, 0),
    (347_500, 0x5ba81b19),
    (419_200, 0x76b809bb),
    (570_000, 0x374d694f),
    (1_100_000, 0x8e471bd6),
    (1_100_003, 0x66314da3),
    (1_100_006, 0x19bd2d2f),
];

/// testnet-yb-slow and testnet-legacy follow mainnet's bands through H_S, then their own
/// shadow id (`ycash6` `NetworkBranchId` of `UPGRADE_SHADOW`).
const SHADOW_SLOW_BANDS: &[(u32, u32)] = &[
    (0, 0),
    (347_500, 0x5ba81b19),
    (419_200, 0x76b809bb),
    (570_000, 0x374d694f),
    (1_100_000, 0x8e471bd6),
    (1_100_003, 0x66314da3),
    (1_100_006, 0x19bd2d2f),
    (3_080_000, super::SLOW_SHADOW_BRANCH_ID),
];
const SHADOW_LEGACY_BANDS: &[(u32, u32)] = &[
    (0, 0),
    (347_500, 0x5ba81b19),
    (419_200, 0x76b809bb),
    (570_000, 0x374d694f),
    (1_100_000, 0x8e471bd6),
    (1_100_003, 0x66314da3),
    (1_100_006, 0x19bd2d2f),
    (3_080_000, super::LEGACY_SHADOW_BRANCH_ID),
];

fn branch_id_or_sprout(network: &Network, height: u32) -> u32 {
    ConsensusBranchId::current(network, Height(height)).map_or(0, u32::from)
}

/// Checks every band's first and last height, and a height inside it.
fn assert_bands(network: &Network, bands: &[(u32, u32)], tip: u32) {
    for (index, &(start, expected)) in bands.iter().enumerate() {
        let end = bands.get(index + 1).map_or(tip, |&(next, _)| next - 1);
        for height in [start, start + (end - start) / 2, end] {
            assert_eq!(
                branch_id_or_sprout(network, height),
                expected,
                "{network} branch ID at height {height}"
            );
        }
    }
}

#[test]
fn mainnet_branch_ids_match_ycashd_bands() {
    // The tip at the time of writing reported `chaintip: 19bd2d2f` (yecblockexplorer.com
    // Blockbook backend, height 3,086,793, 2026-11-02).
    assert_bands(&Network::Mainnet, MAINNET_BANDS, 3_086_793);
    assert_eq!(
        branch_id_or_sprout(&Network::Mainnet, Height::MAX.0),
        0x19bd2d2f
    );
}

/// The `fast` profile adds the Vault band at 510,400 and the Yugen band at 513,488 (`CTestNetFastParams`,
/// `ycash6 src/chainparams.cpp:640`); the `slow` profile has none (W2-b).
#[cfg_attr(feature = "yugen", allow(dead_code))]
const TESTNET_FAST_BANDS: &[(u32, u32)] = &[
    (0, 0),
    (207_500, 0x5ba81b19),
    (280_000, 0x76b809bb),
    (510_248, 0x374d694f),
    (510_250, 0x8e471bd6),
    (510_252, 0x66314da3),
    (510_254, 0x19bd2d2f),
    (510_400, 0x6d5b7a31),
];
/// A `yugen` build's `fast` profile: the Vault bands plus Yugen at 513,488.
#[cfg(feature = "yugen")]
const TESTNET_FAST_YUGEN_BANDS: &[(u32, u32)] = &[
    (0, 0),
    (207_500, 0x5ba81b19),
    (280_000, 0x76b809bb),
    (510_248, 0x374d694f),
    (510_250, 0x8e471bd6),
    (510_252, 0x66314da3),
    (510_254, 0x19bd2d2f),
    (510_400, 0x6d5b7a31),
    (513_488, 0x59474e30),
];

#[cfg(feature = "yugen")]
const FAST_BANDS: &[(u32, u32)] = TESTNET_FAST_YUGEN_BANDS;
#[cfg(not(feature = "yugen"))]
const FAST_BANDS: &[(u32, u32)] = TESTNET_FAST_BANDS;

#[test]
fn testnet_profiles_branch_ids_match_ycashd_bands() {
    assert_bands(&Network::new_default_testnet(), FAST_BANDS, 2_000_000);
    assert_bands(
        &Network::new_ycash_testnet_slow(),
        SHADOW_SLOW_BANDS,
        4_000_000,
    );
    assert_bands(
        &Network::new_ycash_testnet_legacy(),
        SHADOW_LEGACY_BANDS,
        4_000_000,
    );
    assert_eq!(
        Network::new_ycash_testnet_slow().vault_activation_height(),
        None
    );
    assert_eq!(
        Network::new_ycash_testnet_legacy().vault_activation_height(),
        None
    );
}

#[test]
fn ycash_heights_and_upgrade_order() {
    let expected = [
        (Height(0), Genesis),
        (mainnet::BEFORE_OVERWINTER, BeforeOverwinter),
        (mainnet::OVERWINTER, Overwinter),
        (mainnet::SAPLING, Sapling),
        (mainnet::YCASH, Ycash),
        (mainnet::BLOSSOM, Blossom),
        (mainnet::HEARTWOOD, Heartwood),
        (mainnet::CANOPY, Canopy),
    ];
    assert_eq!(
        Network::Mainnet
            .activation_list()
            .into_iter()
            .collect::<Vec<_>>(),
        expected
    );
    assert_eq!(
        Ycash.activation_height(&Network::Mainnet),
        Some(Height(570_000))
    );
    assert_eq!(
        Ycash.activation_height(&Network::new_default_testnet()),
        Some(testnet::YCASH)
    );

    // NU5 and later have no height on any Ycash network; `activation_height` falls back to the
    // next upgrade, which has none either.
    for network in [Network::Mainnet, Network::new_default_testnet()] {
        for nu in [Nu5, Nu6, Nu6_1, Nu6_2, Nu6_3, Nu7] {
            assert_eq!(nu.activation_height(&network), None, "{nu:?} on {network}");
        }
        assert!(!NetworkUpgrade::is_nu7_active(&network, Height::MAX));
        assert_eq!(network.temporary_orchard_disabling_soft_fork_height(), None);
        assert!(network.all_funding_streams().is_empty() || network.is_regtest());
        assert!(network.lockbox_disbursements(Height(1_100_006)).is_empty());
    }

    // The mandatory checkpoint is the block before Canopy (Zakura's rule) on each network.
    assert_eq!(
        Network::Mainnet.mandatory_checkpoint_height(),
        Height(1_100_005)
    );
    assert_eq!(
        Network::new_default_testnet().mandatory_checkpoint_height(),
        Height(510_253)
    );
}

#[test]
fn branch_id_table_is_ycashd_network_upgrade_info() {
    // `NetworkUpgradeInfo`, `ycash6 src/consensus/upgrades.cpp:12-99`.
    let expected = [
        (Overwinter, 0x5ba81b19),
        (Sapling, 0x76b809bb),
        (Ycash, 0x374d694f),
        (Blossom, 0x8e471bd6),
        (Heartwood, 0x66314da3),
        (Canopy, 0x19bd2d2f),
        (Nu5, 0xf919a198),
        (Nu6, 0xc8e71055),
        (Nu6_1, 0x4dec4df0),
        (Nu6_2, 0x5437f330),
    ];
    for (nu, id) in expected {
        assert_eq!(nu.branch_id().map(u32::from), Some(id), "{nu:?}");
        assert_eq!(NetworkUpgrade::try_from(id).ok(), Some(nu));
    }
    assert_eq!(Genesis.branch_id(), None);
    assert_eq!(BeforeOverwinter.branch_id(), None);
    // Zcash's post-fork IDs are not Ycash's.
    for zcash_id in [0x2bb40e60_u32, 0xf5b9230b, 0xe9ff75a6, 0xc2d6d0b4] {
        assert!(NetworkUpgrade::try_from(zcash_id).is_err(), "{zcash_id:#x}");
    }
}

#[test]
fn ycash_identity_ports_magics_names() {
    let fast = Network::new_default_testnet();
    let slow = Network::new_ycash_testnet_slow();
    let regtest = Network::new_regtest(Default::default());

    assert_eq!(Network::Mainnet.default_port(), ports::MAINNET);
    assert_eq!(fast.default_port(), ports::TESTNET_FAST);
    assert_eq!(slow.default_port(), ports::TESTNET_SLOW);
    assert_eq!(regtest.default_port(), ports::REGTEST);

    let params = |network: &Network| network.parameters().expect("a testnet");
    assert_eq!(params(&fast).network_magic(), magics::TESTNET_FAST);
    assert_eq!(params(&slow).network_magic(), magics::TESTNET_SLOW);
    assert_eq!(
        params(&regtest).network_magic(),
        crate::parameters::constants::magics::REGTEST
    );

    assert!(fast.is_default_testnet());
    assert!(!slow.is_default_testnet());
    let legacy = Network::new_ycash_testnet_legacy();
    assert_eq!(legacy.default_port(), ports::TESTNET_LEGACY);
    assert_eq!(params(&legacy).network_magic(), magics::TESTNET_LEGACY);
    assert_eq!(legacy.genesis_hash(), Network::Mainnet.genesis_hash());
    assert_eq!(slow.genesis_hash(), Network::Mainnet.genesis_hash());
    assert_eq!(
        "testnetslow".parse::<Network>().expect("slow").to_string(),
        "TestnetSlow"
    );
    assert_eq!(
        "legacy".parse::<Network>().expect("legacy").to_string(),
        "TestnetLegacy"
    );
    assert_eq!(slow.to_string(), "TestnetSlow");
    assert_eq!(slow.kind(), NetworkKind::Testnet);
    assert_eq!(Network::Mainnet.bip70_network_name(), "main");
    assert_eq!(fast.bip70_network_name(), "test");

    // ZIP 200 maximum block time rule from Blossom + 6 on the testnet (`ycash6
    // src/chainparams.cpp:538`).
    assert!(!fast.is_max_block_time_enforced(Height(510_255)));
    assert!(fast.is_max_block_time_enforced(Height(510_256)));
}

#[test]
fn ycash_spacing_and_window_are_pre_blossom() {
    assert_eq!(Ycash.target_spacing(), Sapling.target_spacing());
    assert_eq!(Ycash.averaging_window(), Sapling.averaging_window());
    assert_eq!(
        NetworkUpgrade::target_spacing_for_height(&Network::Mainnet, Height(1_099_999))
            .num_seconds(),
        150
    );
    assert_eq!(
        NetworkUpgrade::target_spacing_for_height(&Network::Mainnet, Height(1_100_000))
            .num_seconds(),
        75
    );
}

#[test]
fn ycash_branch_ids_convert_to_the_common_fork() {
    // Lane B trap T1: every scheduled Ycash epoch's branch ID must be one the forked
    // `zcash_protocol` (feature `ycash`) accepts, with the same meaning.
    for nu in [Overwinter, Sapling, Ycash, Blossom, Heartwood, Canopy, Nu5] {
        let id = nu.branch_id().expect("these upgrades have branch IDs");
        let converted = zcash_protocol::consensus::BranchId::try_from(id)
            .unwrap_or_else(|_| panic!("the common fork rejects {nu:?} {id}"));
        assert_eq!(u32::from(converted), u32::from(id), "{nu:?}");
    }
    assert_eq!(
        NetworkUpgrade::from(zcash_protocol::consensus::NetworkUpgrade::Ycash),
        Ycash
    );

    // The library's view of the network heights, through `Parameters for Network`.
    use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade as Lib, Parameters};
    assert_eq!(
        Network::Mainnet.activation_height(Lib::Ycash),
        Some(BlockHeight::from_u32(570_000))
    );
    assert_eq!(
        Network::new_default_testnet().activation_height(Lib::Canopy),
        Some(BlockHeight::from_u32(510_254))
    );
    assert_eq!(Network::Mainnet.activation_height(Lib::Nu5), None);
}

/// The version 4 signature hash (ZIP 243) commits to the network's own branch ID: Canopy's on
/// mainnet, and the shadow IDs of testnet-yb-slow and testnet-legacy, which have no ID without a
/// network. The hashes were computed outside this repository's code (Python `hashlib.blake2b`).
#[test]
fn sync_guard_the_v4_signature_hash_commits_to_the_networks_branch_id() {
    use crate::{
        transaction::{HashType, LockTime, Transaction},
        transparent,
    };

    let tx = Transaction::V4 {
        inputs: vec![],
        outputs: vec![transparent::Output::new(
            900_000.try_into().expect("an amount"),
            transparent::Address::from_script_hash(NetworkKind::Mainnet, [0x42; 20]).script(),
        )],
        lock_time: LockTime::unlocked(),
        expiry_height: Height(0),
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: None,
    };
    for (network, upgrade, expected) in [
        (
            Network::Mainnet,
            Canopy,
            "2c0fa844a6211cb8821a51f8350f2b09e48aca255c7791c0f13a1148cc7d0f0e",
        ),
        (
            Network::new_ycash_testnet_slow(),
            Shadow,
            "d937aa7476fd4b37591c6b11265ae5b57ddcd9b2792639cae2b2f125fdf2212a",
        ),
        (
            Network::new_ycash_testnet_legacy(),
            Shadow,
            "c50812bf72df093f4973a2616366f4901dac65a3ffdc02de0594baaee84698f4",
        ),
    ] {
        assert_eq!(
            NetworkUpgrade::current(&network, super::SHADOW_ACTIVATION_HEIGHT),
            upgrade
        );
        let sighash = tx
            .sighasher_on(&network, upgrade, Default::default())
            .expect("the network has a branch ID")
            .sighash(HashType::ALL, None);
        assert_eq!(
            hex::encode(<[u8; 32]>::from(sighash)),
            expected,
            "{network}"
        );
    }
}

/// The same for a Yugen transaction, whose hash `zcash_primitives` computes: ycash6's vector
/// `leaf-plain` under its own branch ID and, computed as above, under testnet-yb-slow's.
#[test]
fn sync_guard_the_yugen_signature_hash_commits_to_the_networks_branch_id() {
    use crate::{
        serialization::ZcashDeserializeInto,
        transaction::{HashType, Transaction},
    };

    let doc: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/yugen/yv/transactions.json"
    )))
    .expect("JSON");
    let vector = &doc["transactions"][0];
    assert_eq!(vector["name"], "leaf-plain");
    let tx: Transaction = hex::decode(vector["encoding"].as_str().expect("a string"))
        .expect("hex")
        .zcash_deserialize_into()
        .expect("a transaction");
    let ycash6 = vector["sighashes"][0]["sighash"]
        .as_str()
        .expect("a string");
    let slow = Network::new_ycash_testnet_slow();
    for (network, upgrade, expected) in [
        (&Network::Mainnet, Yugen, ycash6),
        (
            &slow,
            Shadow,
            "b825c52002b3305c13f3468fa80a3b8a8c742a5b2810c7309142d72a35521135",
        ),
        (
            &slow,
            Vault,
            "f520b708e2d6db170c23414c5dcacd572bdac2b15f5646a810de1d696fd9de34",
        ),
    ] {
        let sighash = tx
            .sighasher_on(network, upgrade, Default::default())
            .expect("the network has a branch ID")
            .sighash(HashType::ALL, None);
        assert_eq!(
            hex::encode(<[u8; 32]>::from(sighash)),
            expected,
            "{upgrade:?}"
        );
    }
}
