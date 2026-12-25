//! Tests for the Ycash peer-to-peer profile: the version table, the user agent, the inventory
//! filter, the seeds and the P2P stack.

use bytes::BytesMut;
use tokio_util::codec::{Decoder, Encoder};

use zakura_chain::{
    block::{self, Height},
    parameters::{
        testnet::{ConfiguredActivationHeights, RegtestParameters},
        Network, NetworkUpgrade,
    },
    transaction::{self, AuthDigest, WtxId},
};

use crate::{
    constants::CURRENT_NETWORK_PROTOCOL_VERSION,
    protocol::external::{Codec, InventoryHash, Message, Version},
    Config, P2pStack,
};

use super::*;

/// ycashd's `nProtocolVersion` per upgrade, `ycash6 src/chainparams.cpp` at `65cb4ae0f`:
/// (upgrade, mainnet `:115-154`, testnet `:422-463`, regtest `:727-766`).
const YCASHD_PROTOCOL_VERSIONS: &[(NetworkUpgrade, u32, u32, u32)] = &[
    (NetworkUpgrade::Genesis, 170_002, 170_002, 170_002),
    (NetworkUpgrade::BeforeOverwinter, 170_002, 170_002, 170_002),
    (NetworkUpgrade::Overwinter, 170_005, 170_003, 170_003),
    (NetworkUpgrade::Sapling, 170_007, 170_007, 170_006),
    (NetworkUpgrade::Ycash, 270_007, 270_007, 270_007),
    (NetworkUpgrade::Blossom, 270_009, 270_008, 170_008),
    (NetworkUpgrade::Heartwood, 270_011, 270_010, 170_010),
    (NetworkUpgrade::Canopy, 270_013, 270_012, 170_012),
    (NetworkUpgrade::Vault, 270_200, 270_200, 270_200),
    // `UPGRADE_YUGEN.nProtocolVersion` (ycash6 upgrade/yugen `src/chainparams.cpp`), Vault's.
    (NetworkUpgrade::Yugen, 270_200, 270_200, 270_200),
    (NetworkUpgrade::Nu5, 270_015, 270_014, 170_050),
    (NetworkUpgrade::Nu6, 270_120, 270_110, 270_110),
    (NetworkUpgrade::Nu6_1, 270_140, 270_130, 270_130),
    (NetworkUpgrade::Nu6_2, 270_150, 270_150, 270_150),
];

/// The protocol versions Zcash nodes advertise: zcashd and Zebra from Overwinter to NU7. Each is
/// below the Ycash floor, so none can complete a handshake with kogany.
const ZCASH_PROTOCOL_VERSIONS: &[u32] = &[
    170_002, 170_005, 170_007, 170_009, 170_011, 170_013, 170_100, 170_120, 170_140, 170_150,
    170_160, 170_180, 170_190,
];

fn regtest() -> Network {
    Network::new_regtest(RegtestParameters {
        // KY-34: Canopy names the upgrades below it (Ycash included) at 1, as on ycashd.
        activation_heights: ConfiguredActivationHeights {
            ycash: Some(1),
            canopy: Some(1),
            ..Default::default()
        },
        ..Default::default()
    })
}

#[test]
fn version_table_is_ycashd_n_protocol_version() {
    let networks = [Network::Mainnet, Network::new_default_testnet(), regtest()];

    for &(upgrade, mainnet, testnet, regtest) in YCASHD_PROTOCOL_VERSIONS {
        for (network, expected) in networks.iter().zip([mainnet, testnet, regtest]) {
            assert_eq!(
                min_specified_for_upgrade(network, upgrade),
                Version(expected),
                "{upgrade:?} on {network:?}",
            );
            assert_eq!(
                Version::min_specified_for_upgrade(network, upgrade),
                Version(expected),
                "the upstream table defers to the Ycash one for {upgrade:?} on {network:?}",
            );
        }
    }

    // Shadow forks use mainnet's Canopy version. The shadow upgrade itself is 270013.
    assert_eq!(
        min_specified_for_upgrade(&Network::new_ycash_testnet_slow(), NetworkUpgrade::Canopy),
        Version(270_013),
    );
    assert_eq!(
        min_specified_for_upgrade(&Network::new_ycash_testnet_slow(), NetworkUpgrade::Shadow),
        Version(270_013),
    );
    assert_eq!(
        min_specified_for_upgrade(&Network::new_ycash_testnet_legacy(), NetworkUpgrade::Shadow),
        Version(270_013),
    );
}

#[test]
fn upgrades_ycashd_never_schedules_are_unreachable() {
    for upgrade in [NetworkUpgrade::Nu6_3, NetworkUpgrade::Nu7] {
        assert_eq!(
            min_specified_for_upgrade(&Network::Mainnet, upgrade),
            Version(UNREACHABLE_PROTOCOL_VERSION),
        );
        assert!(
            min_specified_for_upgrade(&Network::Mainnet, upgrade)
                > CURRENT_NETWORK_PROTOCOL_VERSION
        );
    }
}

#[test]
fn kogany_advertises_ycash6s_vault_era_version() {
    assert_eq!(CURRENT_NETWORK_PROTOCOL_VERSION, Version(270_200));
    assert_eq!(
        CURRENT_NETWORK_PROTOCOL_VERSION,
        Version(CURRENT_PROTOCOL_VERSION)
    );
    assert!(CURRENT_NETWORK_PROTOCOL_VERSION >= MIN_PEER_PROTO_VERSION);
}

fn vault_regtest(vault: u32) -> Network {
    Network::new_regtest(RegtestParameters {
        activation_heights: ConfiguredActivationHeights {
            overwinter: Some(1),
            sapling: Some(1),
            ycash: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            vault: Some(vault),
            ..Default::default()
        },
        ..Default::default()
    })
}

/// `Version::min_remote_for_height` panics if kogany's own version is below the minimum it
/// demands, so the advertised version must cover every scheduled upgrade on every Ycash network.
#[test]
fn minimum_peer_version_never_exceeds_the_advertised_version() {
    let networks = [
        Network::Mainnet,
        Network::new_default_testnet(),
        Network::new_ycash_testnet_slow(),
        regtest(),
        vault_regtest(1),
        vault_regtest(103),
        features_regtest(Some(400), Some(270_400)),
        features_regtest(Some(400), Some(i32::MAX as u32)),
    ];
    for network in networks {
        let mut heights: Vec<u32> = (0..1_200).collect();
        heights.extend(
            [
                347_500, 419_200, 510_248, 510_254, 570_000, 1_100_000, 1_100_006, 2_275_000,
                3_000_000,
            ]
            .iter()
            .flat_map(|&h| [h - 1, h, h + 1]),
        );
        heights.push(Height::MAX.0);
        for height in heights {
            let minimum = Version::min_remote_for_height(&network, Height(height));
            assert!(
                minimum <= advertised_version(&network),
                "{minimum:?} above the advertised version at {height} on {network:?}",
            );
            assert!(minimum >= MIN_PEER_PROTO_VERSION);
        }
    }

    // From Vault on, a ycashd 4.5.0-era peer (270013) is refused and ycash6 (270200) is not.
    let network = vault_regtest(103);
    assert_eq!(
        Version::min_remote_for_height(&network, Height(102)),
        MIN_PEER_PROTO_VERSION
    );
    assert_eq!(
        Version::min_remote_for_height(&network, Height(103)),
        Version(270_200)
    );
}

/// The PQ coinbase rule raises the minimum peer version from step 1 on the default (`fast`)
/// testnet only (pqready plan PQ-D26, RC-3; the lead architect 2026-12-13), and only there does
/// kogany advertise a raised version: Mainnet, the shadow-fork testnets and Regtest advertise
/// and ask exactly what they did.
#[test]
fn pq_coinbase_raises_the_minimum_from_step_1_on_the_fast_testnet_only() {
    let raised = Version(PQ_COINBASE_PROTOCOL_VERSION);
    assert_eq!(raised, Version(270_300));

    let fast = Network::new_default_testnet();
    let step1 = fast
        .pq_coinbase_step1_height()
        .expect("the fast testnet has a step 1 height");
    assert_eq!(step1, Height(527_008));
    // The larger of the network's two versions (`pq_features_raise_the_minimum_...`).
    assert_eq!(advertised_version(&fast), Version(270_400));
    assert_eq!(
        Version::min_remote_for_height(&fast, Height(step1.0 - 1)),
        Version(270_200)
    );
    assert_eq!(Version::min_remote_for_height(&fast, step1), raised);
    assert_eq!(
        Version::min_remote_for_height(&fast, Height(535_072)),
        raised
    );
    assert!(Version::min_remote_for_height(&fast, Height::MAX) >= raised);

    for network in [
        Network::Mainnet,
        Network::new_ycash_testnet_slow(),
        Network::new_ycash_testnet_legacy(),
        regtest(),
        vault_regtest(103),
    ] {
        assert_eq!(
            advertised_version(&network),
            CURRENT_NETWORK_PROTOCOL_VERSION
        );
        for height in [0, 103, 527_007, 527_008, 535_072, 3_000_000, Height::MAX.0] {
            assert_eq!(
                pq_min_version_at(&network, Height(height)),
                None,
                "{network:?} at {height}"
            );
        }
    }
}

/// Regtest with PQREADY at 104 and the post-quantum features' first-use height and peer version.
fn features_regtest(first_use: Option<u32>, version: Option<u32>) -> Network {
    Network::new_regtest(RegtestParameters {
        activation_heights: ConfiguredActivationHeights {
            canopy: Some(1),
            pqready: Some(104),
            pq_features_use: first_use,
            pq_features_protocol_version: version,
            ..Default::default()
        },
        ..Default::default()
    })
}

/// ycash6 `MinPeerProtoVersionAt` and `AdvertisedProtocolVersion`: the features' version is
/// advertised at once and asked from the tip below the first-use height, by a node that
/// was running then, by one started then, and no longer after a reorganisation below it.
#[test]
fn pq_features_raise_the_minimum_from_the_tip_below_first_use() {
    let _init_guard = zakura_test::init();
    assert_eq!(PQ_FEATURES_PROTOCOL_VERSION, 270_400);

    let network = features_regtest(Some(400), Some(270_400));
    assert_eq!(advertised_version(&network), Version(270_400));
    let (mut running, tip) = crate::peer::MinimumPeerVersion::with_mock_chain_tip(&network);
    for (height, minimum) in [
        (103, 270_013),
        (104, 270_200),
        (398, 270_200),
        (399, 270_400),
        (400, 270_400),
        (398, 270_200),
        (399, 270_400),
    ] {
        tip.send_best_tip_height(Some(Height(height)));
        assert_eq!(running.current(), Version(minimum), "tip {height}");
        let mut started =
            crate::peer::MinimumPeerVersion::new(running.chain_tip().clone(), &network);
        assert_eq!(started.current(), Version(minimum), "tip {height}");
    }

    // Without a first-use height the version is advertised and asked of nobody.
    let network = features_regtest(None, Some(270_400));
    assert_eq!(advertised_version(&network), Version(270_400));
    assert_eq!(
        Version::min_remote_for_height(&network, Height::MAX),
        Version(270_200)
    );
    // Without a version, or with one below the node's own, nothing changes.
    for version in [None, Some(270_100)] {
        let network = features_regtest(Some(400), version);
        assert_eq!(
            advertised_version(&network),
            CURRENT_NETWORK_PROTOCOL_VERSION
        );
        assert_eq!(
            Version::min_remote_for_height(&network, Height(399)),
            Version(270_200)
        );
    }
}

/// With step 1's minimum and the features' both in force the larger one is asked, whichever comes
/// first; before that the one in force. No network has both yet.
#[test]
fn of_two_minimums_in_force_the_larger_is_asked() {
    let minimum = |version, from_tip| zakura_chain::parameters::ycash::PeerMinimum {
        version,
        from_tip: Some(Height(from_tip)),
    };
    let step1 = minimum(270_300, 100);
    let features = minimum(270_400, 200);
    for minimums in [[step1, features], [features, step1]] {
        for (tip, asked) in [
            (99, None),
            (100, Some(270_300)),
            (199, Some(270_300)),
            (200, Some(270_400)),
            (201, Some(270_400)),
        ] {
            assert_eq!(
                largest_in_force(minimums.into_iter(), Height(tip)),
                asked.map(Version),
                "tip {tip}"
            );
        }
    }
    // A first use below step 1: the features' minimum stays when step 1's joins it.
    let early = [step1, minimum(270_400, 50)];
    for tip in [50, 99, 100, 101] {
        assert_eq!(
            largest_in_force(early.into_iter(), Height(tip)),
            Some(Version(270_400)),
            "tip {tip}"
        );
    }
}

/// A configured Testnet is not the default one, so it neither enforces the `fast` step heights
/// nor advertises or asks the raised version, whether it has a magic of its own or keeps the
/// `fast` magic and changes another key (one predicate, `is_default_testnet()`).
#[test]
fn a_configured_testnet_has_no_pq_coinbase_peer_minimum() {
    use zakura_chain::parameters::{testnet::Parameters, Magic};

    let configured = [
        Parameters::build()
            .with_network_magic(Magic([9, 8, 7, 6]))
            .expect("a free magic"),
        Parameters::build()
            .with_network_name("Renamed")
            .expect("a valid network name"),
        Parameters::build().with_disable_pow(true),
        Parameters::build().with_slow_start_interval(Height(1)),
    ];
    for builder in configured {
        let network = builder.to_network().expect("valid parameters");
        assert!(!network.is_default_testnet());
        assert_eq!(network.pq_coinbase_step1_height(), None);
        assert_eq!(network.pq_coinbase_step2_height(), None);
        assert_eq!(
            advertised_version(&network),
            CURRENT_NETWORK_PROTOCOL_VERSION
        );
        for height in [527_007, 527_008, 535_072, Height::MAX.0] {
            assert_eq!(pq_min_version_at(&network, Height(height)), None);
            assert!(
                Version::min_remote_for_height(&network, Height(height))
                    < Version(PQ_COINBASE_PROTOCOL_VERSION)
            );
        }
    }
}

#[test]
fn minimum_peer_version_is_the_ycash_floor_in_every_band() {
    let mainnet_band_starts = [
        0, 1, 347_500, 419_200, 570_000, 1_100_000, 1_100_003, 1_100_006, 3_000_000,
    ];
    for height in mainnet_band_starts {
        assert_eq!(
            Version::min_remote_for_height(&Network::Mainnet, Height(height)),
            MIN_PEER_PROTO_VERSION,
            "mainnet height {height}",
        );
    }

    // Before Vault both testnet profiles hold peers to the floor; the `fast` profile schedules
    // Vault at 510,400 (`zakura_chain::parameters::ycash::testnet::VAULT_FAST`), the `slow` one
    // has no Vault height.
    let testnet_band_starts = [
        0, 207_500, 280_000, 510_248, 510_250, 510_252, 510_254, 510_399,
    ];
    for height in testnet_band_starts.into_iter().chain([510_400, 2_000_000]) {
        assert_eq!(
            Version::min_remote_for_height(&Network::new_ycash_testnet_slow(), Height(height)),
            MIN_PEER_PROTO_VERSION,
            "slow testnet height {height}",
        );
    }
    for height in testnet_band_starts {
        assert_eq!(
            Version::min_remote_for_height(&Network::new_default_testnet(), Height(height)),
            MIN_PEER_PROTO_VERSION,
            "testnet height {height}",
        );
    }
    // From Vault to PQ coinbase step 1 (527,008) the minimum is Vault's; from step 1 it is raised
    // (`pq_coinbase_raises_the_minimum_from_step_1_on_the_fast_testnet_only`).
    for height in [510_400, 527_007] {
        assert_eq!(
            Version::min_remote_for_height(&Network::new_default_testnet(), Height(height)),
            Version(270_200),
            "testnet height {height}, Vault active",
        );
    }

    for height in [0, 1, 200] {
        assert_eq!(
            Version::min_remote_for_height(&regtest(), Height(height)),
            MIN_PEER_PROTO_VERSION,
            "regtest height {height}",
        );
    }

    assert_eq!(
        Version::min_remote_for_height(&Network::Mainnet, None),
        MIN_PEER_PROTO_VERSION,
        "before the tip is known",
    );
}

#[test]
fn zcash_versions_are_below_the_floor() {
    for &zcash in ZCASH_PROTOCOL_VERSIONS {
        for network in [Network::Mainnet, Network::new_default_testnet(), regtest()] {
            assert!(
                Version(zcash) < Version::min_remote_for_height(&network, None),
                "a Zcash peer advertising {zcash} must be refused on {network:?}",
            );
        }
    }
    // ycashd 4.5.0 and Yolk advertise exactly the floor; ycash6 advertises 270200.
    for ycash in [270_013, 270_200] {
        assert!(
            Version(ycash) >= Version::min_remote_for_height(&Network::Mainnet, Height(3_000_000))
        );
    }
}

#[test]
fn user_agent_is_kogany() {
    assert_eq!(user_agent("1.8.0-rc0"), "/koganyd:1.8.0-rc0/");
    // `MAX_SUBVERSION_LENGTH` (ycashd) and `MAX_USER_AGENT_LENGTH` (Zakura) are both 256.
    assert!(user_agent("1.8.0-rc0").len() <= 256);
}

fn wtx() -> InventoryHash {
    InventoryHash::Wtx(WtxId {
        id: transaction::Hash([7; 32]),
        auth_digest: AuthDigest([8; 32]),
    })
}

fn legacy_inventory() -> Vec<InventoryHash> {
    vec![
        InventoryHash::Tx(transaction::Hash([1; 32])),
        InventoryHash::Block(block::Hash([2; 32])),
    ]
}

#[test]
fn inventory_filter_keeps_everything_but_msg_wtx() {
    for inventory in legacy_inventory() {
        assert!(is_ycash_inventory(&inventory));
    }
    assert!(is_ycash_inventory(&InventoryHash::Error));
    assert!(is_ycash_inventory(&InventoryHash::FilteredBlock(
        block::Hash([3; 32])
    )));
    assert!(!is_ycash_inventory(&wtx()));

    let mut mixed = legacy_inventory();
    mixed.insert(1, wtx());
    assert_eq!(outbound_inventory(&mixed), legacy_inventory());
}

fn encode(message: Message) -> BytesMut {
    let mut bytes = BytesMut::new();
    Codec::builder()
        .for_network(&Network::Mainnet)
        .finish()
        .encode(message, &mut bytes)
        .expect("an inventory message within the size limit encodes");
    bytes
}

fn decode(mut bytes: BytesMut) -> Result<Option<Message>, crate::BoxError> {
    Codec::builder()
        .for_network(&Network::Mainnet)
        .finish()
        .decode(&mut bytes)
        .map_err(Into::into)
}

#[test]
fn msg_wtx_is_never_sent() {
    for message in [Message::Inv, Message::GetData, Message::NotFound] {
        let mut with_wtx = legacy_inventory();
        with_wtx.push(wtx());

        let decoded = decode(encode(message(with_wtx)))
            .expect("the filtered message decodes")
            .expect("the whole message was encoded");

        assert_eq!(decoded, message(legacy_inventory()));
    }
}

#[test]
fn msg_wtx_is_refused_on_receipt() {
    // Encode a `MSG_WTX` entry by hand, the way a Zcash NU5 peer would send it.
    let mut entry = Vec::new();
    zakura_chain::serialization::ZcashSerialize::zcash_serialize(
        &vec![InventoryHash::Tx(transaction::Hash([0; 32]))],
        &mut entry,
    )
    .expect("serializing to a Vec does not fail");
    // A one-entry list: the count, then code 1 and 32 bytes. Rewrite it as code 5 with 64 bytes.
    entry[1] = 5;
    entry.extend_from_slice(&[9; 32]);

    let mut ycash_message = encode(Message::Inv(vec![InventoryHash::Tx(transaction::Hash(
        [0; 32],
    ))]));
    // Splice the hand-made body into a correctly framed message: header length and checksum.
    let header_len = 24;
    ycash_message.truncate(header_len);
    ycash_message[16..20].copy_from_slice(&(entry.len() as u32).to_le_bytes()); // a 69-byte body fits u32
    let checksum = zakura_chain::serialization::sha256d::Checksum::from(&entry[..]);
    ycash_message[20..24].copy_from_slice(&checksum.0);
    ycash_message.extend_from_slice(&entry);

    let error = decode(ycash_message).expect_err("MSG_WTX inventory is refused");
    assert!(
        error.to_string().contains(MSG_WTX_REFUSED),
        "unexpected error: {error}",
    );
}

#[test]
fn default_seeds_and_port_are_ycash() {
    let config = Config::default();

    assert_eq!(
        config.initial_mainnet_peers.iter().collect::<Vec<_>>(),
        vec!["seed.ycash.xyz:8833"],
    );
    assert!(config.initial_testnet_peers.is_empty());
    assert_eq!(config.listen_addr.port(), 8833);
    for peer in &config.initial_mainnet_peers {
        assert!(!peer.contains("z.cash") && !peer.contains("zfnd") && !peer.contains(":8233"));
    }
}

#[test]
fn p2p_v2_is_off_on_every_network() {
    for network in [
        Network::Mainnet,
        Network::new_default_testnet(),
        Network::new_ycash_testnet_slow(),
        regtest(),
    ] {
        for stack in [
            P2pStack::Default,
            P2pStack::Legacy,
            P2pStack::Zakura,
            P2pStack::Dual,
        ] {
            assert_eq!(
                stack.resolve(&network),
                P2pStack::Legacy,
                "{stack:?} on {network:?}"
            );

            let config = Config {
                network: network.clone(),
                p2p_stack: stack,
                ..Config::default()
            };
            assert!(config.legacy_p2p());
            assert!(!config.v2_p2p());
        }
    }
}

#[test]
fn configuring_p2p_v2_is_refused() {
    for stack in ["zakura", "dual"] {
        let error = toml::from_str::<Config>(&format!("p2p_stack = \"{stack}\""))
            .expect_err("a v2 stack is refused on Ycash");
        assert!(
            error.to_string().contains("K-11"),
            "unexpected error: {error}"
        );
    }
    for setting in ["v2_p2p = true", "legacy_p2p = false"] {
        let error = toml::from_str::<Config>(setting).expect_err("a v2 stack is refused on Ycash");
        assert!(
            error.to_string().contains("K-11"),
            "unexpected error: {error}"
        );
    }

    for stack in [
        "p2p_stack = \"legacy\"",
        "p2p_stack = \"default\"",
        "v2_p2p = false",
        "",
    ] {
        let config = toml::from_str::<Config>(stack).expect("a legacy stack is accepted");
        assert!(config.legacy_p2p() && !config.v2_p2p());
    }
}

/// The kogany identity table's network leg (`zakura-chain` `parameters::ycash::identity_tests`):
/// a kogany node's peer cache, network identity and v2 bootstrap defaults never name Zakura's
/// directories or Zcash's nodes, and its peer filter refuses Zcash's ports and the other Ycash
/// networks' ports, as Zakura's refuses the other Zcash network's.
#[test]
fn kogany_network_defaults_never_name_zakura_or_zcash() {
    let config = Config::default();

    let peers = config
        .cache_dir
        .peer_cache_file_path(&Network::Mainnet)
        .expect("the peer cache is on by default");
    assert!(
        peers.ends_with("kogany/network/mainnet.peers"),
        "{}",
        peers.display()
    );
    assert!(config.identity_dir.ends_with(".kogany"));
    assert_eq!(
        crate::config::default_network_identity_dir().file_name(),
        Some(std::ffi::OsStr::new(".kogany"))
    );

    assert!(config.zakura.bootstrap_peers.is_empty());
    for network in [
        Network::Mainnet,
        Network::new_default_testnet(),
        Network::new_regtest(Default::default()),
    ] {
        assert!(
            crate::zakura::ZakuraConfig::default_bootstrap_peers_for_network(&network).is_empty()
        );
    }
}

#[test]
fn peer_ports_of_zcash_and_other_ycash_networks_are_refused() {
    use crate::peer::address_is_valid_for_inbound_listeners as valid;
    use std::net::{Ipv4Addr, SocketAddr};

    let addr = |port| SocketAddr::from((Ipv4Addr::new(203, 0, 113, 7), port));
    let fast = Network::new_default_testnet();
    let regtest = Network::new_regtest(Default::default());

    for (network, own) in [
        (Network::Mainnet, 8833),
        (fast.clone(), 18833),
        (Network::new_ycash_testnet_slow(), 18933),
        (Network::new_ycash_testnet_legacy(), 19033),
        (regtest.clone(), 18344),
    ] {
        assert_eq!(valid(addr(own), network.clone()), Ok(()));
        for other in P2P_PORTS.into_iter().filter(|port| *port != own) {
            assert!(
                valid(addr(other), network.clone()).is_err(),
                "{own}: {other}"
            );
        }
        for zcash in ZCASH_PORTS {
            assert!(
                valid(addr(zcash), network.clone()).is_err(),
                "{own}: {zcash}"
            );
        }
    }
    // Without a network, Zcash's ports are still refused; any other port is not.
    assert!(valid(addr(8233), None).is_err());
    assert_eq!(valid(addr(8833), None), Ok(()));
    assert_eq!(valid(addr(46_000), regtest), Ok(()));
}

/// A loopback or private peer (only the operator can name one) is dialled on any port, so a
/// ycashd on the same host on a non-default port can be a peer; a routable peer on a Zcash or
/// other-network port is still refused, and so is the same port for a listener.
#[test]
fn operator_local_peer_is_accepted_on_any_port() {
    use crate::peer::{
        address_is_valid_for_inbound_listeners as listener_valid,
        address_is_valid_for_outbound_connections as outbound_valid, PeerPreference,
    };

    let mainnet = Network::Mainnet;
    for local in ["127.0.0.1", "10.1.2.3", "192.168.1.20", "::1", "fd12::1"] {
        for port in ZCASH_PORTS
            .into_iter()
            .chain(P2P_PORTS)
            .chain([8033, 46_000])
        {
            let addr: std::net::SocketAddr =
                (local.parse::<std::net::IpAddr>().expect("ip"), port).into();
            assert_eq!(
                outbound_valid(addr.into(), mainnet.clone()),
                Ok(()),
                "{addr}"
            );
            assert!(PeerPreference::new(addr, mainnet.clone()).is_ok(), "{addr}");
        }
    }
    // The finding: a ycashd at 127.0.0.1:18233 named in `initial_mainnet_peers`.
    let local_ycashd: std::net::SocketAddr = "127.0.0.1:18233".parse().expect("parses");
    assert_eq!(outbound_valid(local_ycashd.into(), mainnet.clone()), Ok(()));
    // A listener on that port is still refused: the exemption is for dialling only.
    assert!(listener_valid(local_ycashd, mainnet.clone()).is_err());

    for port in ZCASH_PORTS.into_iter().chain([18833, 8033]) {
        let public: std::net::SocketAddr = ([1, 2, 3, 4], port).into();
        assert!(
            outbound_valid(public.into(), mainnet.clone()).is_err(),
            "{public}"
        );
    }
    let unspecified: std::net::SocketAddr = "0.0.0.0:18233".parse().expect("parses");
    assert!(outbound_valid(unspecified.into(), mainnet.clone()).is_err());
    let port_zero: std::net::SocketAddr = "127.0.0.1:0".parse().expect("parses");
    assert!(outbound_valid(port_zero.into(), mainnet).is_err());
}

/// The address book keeps an operator's loopback peer on a Zcash port, and still drops a gossiped
/// address on that port, loopback or public.
#[test]
fn operator_local_peer_on_zcash_port_is_kept_gossip_is_not() {
    use crate::{
        address_book_peers::AddressBookPeers, meta_addr::MetaAddr, protocol::types::PeerServices,
        AddressBook,
    };
    use zakura_chain::serialization::DateTime32;

    let mut book = AddressBook::new(
        "0.0.0.0:8833".parse().expect("listener parses"),
        &Network::Mainnet,
        16,
        tracing::Span::none(),
    );
    let gossip = |addr: crate::PeerSocketAddr| {
        MetaAddr::new_gossiped_meta_addr(addr, PeerServices::NODE_NETWORK, DateTime32::now())
            .new_gossiped_change()
            .expect("a gossiped address makes a change")
    };

    let local: crate::PeerSocketAddr = "127.0.0.1:18233".parse().expect("parses");
    assert!(book.update(gossip(local)).is_none());
    assert!(book.get(local).is_none());

    let public: crate::PeerSocketAddr = "1.2.3.4:18233".parse().expect("parses");
    assert!(book.update(gossip(public)).is_none());
    assert!(book.get(public).is_none());

    assert!(book.update(MetaAddr::new_initial_peer(local)).is_some());
    assert!(
        book.get(local).is_some(),
        "a configured initial peer is kept"
    );

    let other_local: crate::PeerSocketAddr = "192.168.1.20:8233".parse().expect("parses");
    assert!(
        book.add_peer(other_local),
        "addnode keeps a private address on any port"
    );
    assert!(book.get(other_local).is_some());

    assert!(book.update(MetaAddr::new_initial_peer(public)).is_none());
    assert!(
        book.get(public).is_none(),
        "a public address keeps the port rule"
    );
}

/// An operator's loopback or private peer that has responded is never handed out in a `getaddr`
/// answer, on a Ycash port or any other; a routable peer that has responded still is.
#[test]
fn operator_local_peer_is_not_gossiped() {
    use crate::{meta_addr::MetaAddr, AddressBook};

    let mut book = AddressBook::new(
        "0.0.0.0:8833".parse().expect("listener parses"),
        &Network::Mainnet,
        16,
        tracing::Span::none(),
    );
    let local: crate::PeerSocketAddr = "127.0.0.1:18233".parse().expect("parses");
    let private: crate::PeerSocketAddr = "10.1.2.3:8833".parse().expect("parses");
    let public: crate::PeerSocketAddr = "1.2.3.4:8833".parse().expect("parses");
    for addr in [local, private, public] {
        assert!(book.update(MetaAddr::new_initial_peer(addr)).is_some());
        book.update(MetaAddr::new_reconnect(addr));
        book.update(MetaAddr::new_responded(addr, None));
        assert!(book.get(addr).is_some(), "{addr} is in the book");
    }

    let advertised: Vec<_> = book
        .sanitized(chrono::Utc::now())
        .into_iter()
        .map(|meta_addr| meta_addr.addr)
        .collect();
    assert!(advertised.contains(&public), "{advertised:?}");
    assert!(!advertised.contains(&local), "{advertised:?}");
    assert!(!advertised.contains(&private), "{advertised:?}");
}

/// ycashd's `CNetAddr::IsRoutable` (`ycash6 src/netbase.cpp:854-857`): loopback, `0/8` and the
/// private and reserved ranges are not routable; a public address is.
#[test]
fn routable_matches_ycashd() {
    use std::net::IpAddr;

    for unroutable in [
        "127.0.0.1",
        "0.1.2.3",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "198.18.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.7",
        "255.255.255.255",
        "::1",
        "::",
        "::ffff:127.0.0.1",
        "fc00::1",
        "fd12::1",
        "fe80::1",
        "2001:db8::1",
        "2001:10::1",
    ] {
        let ip: IpAddr = unroutable.parse().expect("test address parses");
        assert!(!is_routable(ip), "{unroutable} is not routable on ycashd");
    }
    for routable in [
        "1.2.3.4",
        "172.32.0.1",
        "8.8.8.8",
        "2600::1",
        "::ffff:1.2.3.4",
    ] {
        let ip: IpAddr = routable.parse().expect("test address parses");
        assert!(is_routable(ip), "{routable} is routable on ycashd");
    }
}

/// A gossiped loopback address never enters the address book (ycashd `CAddrMan::Add_`), while an
/// operator's (`addnode`) does (finding F-S5-6).
#[test]
fn gossiped_loopback_address_is_not_kept() {
    use crate::{meta_addr::MetaAddr, protocol::types::PeerServices, AddressBook};
    use zakura_chain::serialization::DateTime32;

    let regtest = Network::new_regtest(Default::default());
    let mut book = AddressBook::new(
        "127.0.0.1:0".parse().expect("listener parses"),
        &regtest,
        16,
        tracing::Span::none(),
    );
    let gossiped: crate::PeerSocketAddr = "127.0.0.1:18344".parse().expect("parses");
    let change =
        MetaAddr::new_gossiped_meta_addr(gossiped, PeerServices::NODE_NETWORK, DateTime32::now())
            .new_gossiped_change()
            .expect("a gossiped address makes a change");
    assert!(book.update(change).is_none());
    assert!(book.get(gossiped).is_none());

    let public: crate::PeerSocketAddr = "1.2.3.4:18344".parse().expect("parses");
    let change =
        MetaAddr::new_gossiped_meta_addr(public, PeerServices::NODE_NETWORK, DateTime32::now())
            .new_gossiped_change()
            .expect("a gossiped address makes a change");
    assert!(book.update(change).is_some());

    use crate::address_book_peers::AddressBookPeers;
    assert!(book.add_peer(gossiped), "addnode keeps a loopback address");
    assert!(book.get(gossiped).is_some());
}

/// `disconnectnode` (finding F-S5-6): the connection's task is aborted, the address leaves the
/// book and no change brings it back until `addnode` adds it again; an address with no open
/// connection is refused.
#[tokio::test]
async fn disconnect_peer_closes_the_connection_and_keeps_the_address_out() {
    use crate::{
        address_book_peers::AddressBookPeers, meta_addr::MetaAddr, peer_registry::PeerRegistry,
        AddressBook, ConnectedPeer,
    };

    let regtest = Network::new_regtest(Default::default());
    let registry = PeerRegistry::default();
    let mut book = AddressBook::new(
        "127.0.0.1:0".parse().expect("listener parses"),
        &regtest,
        16,
        tracing::Span::none(),
    )
    .with_peer_registry(registry.clone());
    let peer: crate::PeerSocketAddr = "127.0.0.1:18344".parse().expect("parses");
    assert!(book.add_peer(peer));
    assert!(!book.disconnect_peer(peer), "no connection is open yet");
    assert!(
        book.get(peer).is_none(),
        "the address leaves the book anyway, so it is not dialled"
    );
    assert!(book.add_peer(peer), "addnode adds it again");

    let (guard, updater) = registry.register_legacy(ConnectedPeer {
        addr: peer,
        user_agent: "/koganyd:test/".into(),
        version: Version(270_200),
        start_height: Height(0),
        is_inbound: false,
        rtt: None,
        ping_sent_at: None,
    });
    let task = tokio::spawn(async move {
        let _guard = guard;
        std::future::pending::<()>().await
    });
    updater.attach_connection_task(task.abort_handle());

    assert!(book.disconnect_peer(peer));
    assert!(task.await.expect_err("the task was aborted").is_cancelled());
    assert!(
        registry.connected_peers().is_empty(),
        "the guard left the registry"
    );
    assert!(book.get(peer).is_none(), "the address left the book");
    assert!(
        book.update(MetaAddr::new_initial_peer(peer)).is_none(),
        "no change brings a disconnected address back"
    );
    assert!(book.add_peer(peer), "addnode adds it again");
    assert!(book.get(peer).is_some());
}

/// A node with no open connection dials an outbound address again after
/// `ISOLATED_PEER_RECONNECTION_DELAY`, not after upstream's two minutes: a koganyd following one
/// ycashd stopped at its height for 100 to 119 seconds after its only connection closed, while the
/// peer mined on. With a connection open, or without a registry to know, upstream's rule stands.
#[tokio::test]
async fn an_isolated_node_redials_its_peer_without_the_two_minute_wait() {
    use std::time::{Duration, Instant};

    use crate::{
        address_book_peers::AddressBookPeers, constants::MIN_PEER_RECONNECTION_DELAY,
        meta_addr::MetaAddr, peer_registry::PeerRegistry, protocol::external::types::PeerServices,
        AddressBook, ConnectedPeer,
    };

    let regtest = Network::new_regtest(Default::default());
    let listener = "127.0.0.1:0".parse().expect("listener parses");
    let peer: crate::PeerSocketAddr = "127.0.0.1:18344".parse().expect("parses");
    let other: crate::PeerSocketAddr = "127.0.0.2:18344".parse().expect("parses");
    let connection = |addr| ConnectedPeer {
        addr,
        user_agent: "/YcashCpp:test/".into(),
        version: Version(270_200),
        start_height: Height(0),
        is_inbound: false,
        rtt: None,
        ping_sent_at: None,
    };
    // The dial, then the peer's answer: what the book holds for a connected outbound peer.
    let connect = |book: &mut AddressBook| {
        assert!(book.add_peer(peer));
        assert!(book.update(MetaAddr::new_reconnect(peer)).is_some());
        assert!(book.update(MetaAddr::new_responded(peer, None)).is_some());
    };
    let due = |book: &AddressBook, after: Duration| {
        let after_chrono = chrono::Duration::from_std(after).expect("a short duration");
        book.reconnection_peers(Instant::now() + after, chrono::Utc::now() + after_chrono)
            .map(|meta| meta.addr())
            .collect::<Vec<_>>()
    };
    let before = ISOLATED_PEER_RECONNECTION_DELAY / 2;
    let after = ISOLATED_PEER_RECONNECTION_DELAY + Duration::from_secs(1);
    assert!(after < MIN_PEER_RECONNECTION_DELAY);

    let registry = PeerRegistry::default();
    let mut book = AddressBook::new(listener, &regtest, 1, tracing::Span::none())
        .with_peer_registry(registry.clone());
    connect(&mut book);

    // The connection is open: the address is live, nothing is dialled.
    let (guard, _updater) = registry.register_legacy(connection(peer));
    assert_eq!(due(&book, after), vec![]);

    // Another peer's connection is open: the node is not alone, upstream's wait stands.
    let (other_guard, _other_updater) = registry.register_legacy(connection(other));
    drop(guard);
    assert_eq!(due(&book, after), vec![]);

    // The last connection closed: the address is dialled again, after the short wait.
    drop(other_guard);
    assert!(registry.connected_peers().is_empty());
    assert_eq!(due(&book, before), vec![]);
    assert_eq!(due(&book, after), vec![peer]);

    // A failed dial waits the short wait again, and no longer.
    assert!(book
        .update(MetaAddr::new_errored(peer, PeerServices::NODE_NETWORK))
        .is_some());
    assert_eq!(due(&book, before), vec![]);
    assert_eq!(due(&book, after), vec![peer]);

    // A book that cannot know whether a connection is open keeps upstream's rule.
    let mut blind = AddressBook::new(listener, &regtest, 1, tracing::Span::none());
    connect(&mut blind);
    assert_eq!(due(&blind, after), vec![]);
    assert_eq!(
        due(&blind, MIN_PEER_RECONNECTION_DELAY + Duration::from_secs(1)),
        vec![peer]
    );
}

/// The wait of a node with no open connection doubles with each failed dial in a row at an address,
/// up to upstream's two minutes, so a peer that stays down (or a network-wide outage) is not
/// dialled every 10 seconds for ever: 10, 20, 40, 80, 119, 119 seconds. A response from the
/// address starts the sequence again. With a connection open the count changes nothing.
#[tokio::test]
async fn an_isolated_node_backs_off_from_a_peer_that_keeps_failing() {
    use std::time::{Duration, Instant};

    use crate::{
        address_book_peers::AddressBookPeers, constants::MIN_PEER_RECONNECTION_DELAY,
        meta_addr::MetaAddr, peer_registry::PeerRegistry, protocol::external::types::PeerServices,
        AddressBook, ConnectedPeer,
    };

    let expected = [10, 20, 40, 80, 119, 119].map(Duration::from_secs);
    assert_eq!(isolated_peer_reconnection_delay(0), expected[0]);
    for (failures, wait) in (1..).zip(expected) {
        assert_eq!(isolated_peer_reconnection_delay(failures), wait);
    }
    assert_eq!(
        isolated_peer_reconnection_delay(u32::MAX),
        MIN_PEER_RECONNECTION_DELAY
    );

    let regtest = Network::new_regtest(Default::default());
    let listener = "127.0.0.1:0".parse().expect("listener parses");
    let peer: crate::PeerSocketAddr = "127.0.0.1:18344".parse().expect("parses");
    let other: crate::PeerSocketAddr = "127.0.0.2:18344".parse().expect("parses");

    // The test's own clock: every change and every question carries its time.
    let start = (Instant::now(), chrono::Utc::now());
    let at = |elapsed: Duration| {
        let elapsed_chrono = chrono::Duration::from_std(elapsed).expect("a short duration");
        (start.0 + elapsed, start.1 + elapsed_chrono)
    };
    let due = |book: &AddressBook, elapsed: Duration| {
        let (instant, chrono) = at(elapsed);
        book.reconnection_peers(instant, chrono)
            .any(|meta| meta.addr() == peer)
    };
    let change = |book: &mut AddressBook, change, elapsed: Duration| {
        let (instant, chrono) = at(elapsed);
        assert!(book.update_inner_at(change, instant, chrono).is_some());
    };
    let second = Duration::from_secs(1);
    let errored = || MetaAddr::new_errored(peer, PeerServices::NODE_NETWORK);

    let registry = PeerRegistry::default();
    let mut book = AddressBook::new(listener, &regtest, 1, tracing::Span::none())
        .with_peer_registry(registry.clone());
    assert!(book.add_peer(peer));

    let mut now = Duration::ZERO;
    for round in 0..2 {
        // The peer answers a dial, which clears the count of the round before.
        change(&mut book, MetaAddr::new_reconnect(peer), now);
        now += second;
        change(&mut book, MetaAddr::new_responded(peer, None), now);

        // With another connection open the node is not alone: upstream's wait.
        let (guard, _updater) = registry.register_legacy(ConnectedPeer {
            addr: other,
            user_agent: "/YcashCpp:test/".into(),
            version: Version(270_200),
            start_height: Height(0),
            is_inbound: false,
            rtt: None,
            ping_sent_at: None,
        });
        assert!(!due(&book, now + MIN_PEER_RECONNECTION_DELAY - second));
        drop(guard);
        now += MIN_PEER_RECONNECTION_DELAY;

        for (failure, wait) in expected.into_iter().enumerate() {
            // The first failure is the connection's close; each later one a dial and its
            // failure a second later.
            if failure > 0 {
                change(&mut book, MetaAddr::new_reconnect(peer), now);
                now += second;
            }
            change(&mut book, errored(), now);
            assert!(
                !due(&book, now + wait - second),
                "round {round}: dialled before {wait:?}"
            );
            assert!(
                due(&book, now + wait + second),
                "round {round}: not dialled after {wait:?}"
            );
            now += wait + second;
        }

        // A second report of the same failure is not another failed dial: the wait starts
        // again, at the same length.
        change(&mut book, errored(), now);
        assert!(!due(&book, now + MIN_PEER_RECONNECTION_DELAY - second));
        assert!(due(&book, now + MIN_PEER_RECONNECTION_DELAY + second));
        now += MIN_PEER_RECONNECTION_DELAY + second;
    }
}

/// kogany (S5): the transaction `reject` is ycashd's bytes (`ycash6 src/main.cpp:8943-8945`):
/// `varstr "tx"`, the code byte, `varstr` reason cut to `MAX_REJECT_MESSAGE_LENGTH`, the txid.
#[test]
fn transaction_reject_is_ycashd_encoding() {
    let txid = [0xab; 32];
    let long = "x".repeat(200);
    let message = transaction_reject_message(0x40, &long, txid).expect("a P2P code");
    let mut bytes = BytesMut::new();
    Codec::builder()
        .for_network(&Network::Mainnet)
        .finish()
        .encode(message, &mut bytes)
        .expect("a reject encodes");
    assert_eq!(&bytes[4..16], b"reject\0\0\0\0\0\0");
    let mut payload = vec![2, b't', b'x', 0x40, 111];
    payload.extend_from_slice(&[b'x'; 111]);
    payload.extend_from_slice(&txid);
    assert_eq!(&bytes[24..], &payload[..]);

    // The round trip reads the same message back.
    let decoded = Codec::builder()
        .for_network(&Network::Mainnet)
        .finish()
        .decode(&mut bytes)
        .expect("a reject decodes")
        .expect("a whole message");
    assert_eq!(
        decoded,
        transaction_reject_message(0x40, &long, txid).expect("a P2P code")
    );

    // AcceptToMemoryPool's internal codes never go over P2P.
    assert!(transaction_reject_message(REJECT_INTERNAL, "absurdly-high-fee", txid).is_none());
    assert!(transaction_reject_message(0x102, "mempool conflict", txid).is_none());
}
