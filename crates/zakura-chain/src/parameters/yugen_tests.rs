//! The Yugen epoch (kogany Yugen M5 plan, package Y2): the `is_yugen_active` predicate, ycashd's
//! Yugen schedule refusals, Vault's (Canopy-era) behaviour in every exhaustive match, and the grep
//! guard.
//!
//! Runs in every build. Without the `yugen` feature no network can schedule Yugen; with it, a
//! regtest or configured testnet can, as ycashd's `-nuparams=59474e30:<h>` does. No public network
//! has a Yugen height in either build.

use std::{fs, path::Path};

use crate::{
    block::Height,
    parameters::{
        testnet::{self, ConfiguredActivationHeights, RegtestParameters},
        ConsensusBranchId, Network, NetworkUpgrade,
        NetworkUpgrade::*,
    },
    serialization::{ZcashDeserializeInto, ZcashSerialize},
    transaction::{LockTime, Transaction},
};

/// ycashd's Yugen branch ID (ASCII "YGN0"), as `-nuparams=59474e30:<h>` spells it.
const YUGEN_BRANCH_ID: u32 = 0x5947_4e30;
/// ycashd's Vault branch ID.
#[cfg(feature = "yugen")]
const VAULT_BRANCH_ID: u32 = 0x6d5b_7a31;

/// `ParametersBuilderError::YugenWithoutVault`: ycashd's `InitError` text
/// (`ycash6 src/init.cpp`, "Yugen (doc/yugen-node.md, activation)"), byte for byte.
#[cfg(feature = "yugen")]
const WITHOUT_VAULT: &str = "The Yugen upgrade requires Vault active at or below its height";
/// `ParametersBuilderError::YugenHeightOffGrid`: ycashd's `InitError` text, byte for byte.
#[cfg(feature = "yugen")]
const OFF_GRID: &str = "The Yugen activation height must be a multiple of 16 (spec 0.5.1 §2)";
/// `ParametersBuilderError::VaultWithNu5OrLater`.
#[cfg(feature = "yugen")]
const WITH_NU5_OR_LATER: &str = "NU5..NU6.2 cannot be scheduled together with the Vault upgrade (quantum spec R-A3; this node builds V1 history-tree leaves in the Vault epoch)";
/// `ParametersBuilderError::YugenUpgradeNeedsYugenBuild`.
#[cfg(not(feature = "yugen"))]
const NEEDS_YUGEN_BUILD: &str =
    "the Yugen network upgrade can only be scheduled in a `yugen` build";

/// The ycash6 `yugen_activation.py` schedule: Vault at 16, Yugen at 32.
const VAULT_H: u32 = 16;
const YUGEN_H: u32 = 32;

/// Regtest activation heights with Vault at `vault` and Yugen at `yugen`.
/// Overwinter .. Canopy at 1 are named: Vault and Yugen lend no height below them (KY-34).
fn heights(vault: Option<u32>, yugen: Option<u32>) -> ConfiguredActivationHeights {
    ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        vault,
        yugen,
        ..Default::default()
    }
}

/// The networks with no Yugen height: every network of a build without `yugen`, and in every
/// build the public ones (the `fast` testnet schedules Yugen in a `yugen` build), the default
/// Regtest and a Regtest with Vault only.
fn networks_without_yugen() -> Vec<Network> {
    #[cfg_attr(not(feature = "ycash"), allow(unused_mut))]
    let mut networks = vec![
        Network::Mainnet,
        #[cfg(not(feature = "yugen"))]
        Network::new_default_testnet(),
        Network::new_regtest(Default::default()),
        Network::new_regtest(RegtestParameters::from(heights(Some(VAULT_H), None))),
    ];
    #[cfg(feature = "ycash")]
    networks.push(Network::new_ycash_testnet_slow());
    networks
}

#[test]
fn is_yugen_active_is_false_where_yugen_is_not_scheduled() {
    for network in networks_without_yugen() {
        assert_eq!(network.yugen_activation_height(), None, "{network}");
        assert!(!network.is_kogany_upgrade_scheduled(Yugen), "{network}");
        assert!(!network.activation_list().values().any(|nu| *nu == Yugen));
        let mut boundaries = vec![Height(0), Height(1), Height::MAX];
        for (height, _) in network.full_activation_list() {
            boundaries.extend(
                [height.previous().ok(), Some(height), height.next().ok()]
                    .into_iter()
                    .flatten(),
            );
        }
        for height in boundaries {
            assert!(!network.is_yugen_active(height), "{network} {height:?}");
            assert_ne!(NetworkUpgrade::current(&network, height), Yugen);
            assert_ne!(
                ConsensusBranchId::current(&network, height).map(u32::from),
                Some(YUGEN_BRANCH_ID)
            );
        }
        // Not in getblockchaininfo's upgrades, and librustzcash sees no height either.
        assert!(!network
            .full_activation_list()
            .iter()
            .any(|(_, nu)| *nu == Yugen || nu.branch_id() == Yugen.branch_id()));
        assert_eq!(
            zcash_protocol::consensus::Parameters::activation_height(
                &network,
                zcash_protocol::consensus::NetworkUpgrade::Yugen
            ),
            None,
            "{network}"
        );
    }
}

/// The fallback the predicate exists for (mapping M24-2): `activation_height` falls back to the
/// next upgrade's height, NU5's on a Zcash network.
#[cfg(not(feature = "ycash"))]
#[test]
fn yugen_activation_height_fallback_is_never_the_predicate() {
    let network = Network::Mainnet;
    assert_eq!(
        Yugen.activation_height(&network),
        Nu5.activation_height(&network)
    );
    assert_eq!(network.yugen_activation_height(), None);
    assert!(!network.is_yugen_active(Height::MAX));
}

/// Without the `yugen` feature no network schedules Yugen: a configured height is refused, so the
/// build behaves as the vault line's.
#[cfg(not(feature = "yugen"))]
#[test]
fn yugen_height_needs_a_yugen_build() {
    for yugen in [
        heights(Some(VAULT_H), Some(YUGEN_H)),
        heights(None, Some(YUGEN_H)),
    ] {
        assert_eq!(
            testnet::Parameters::build()
                .with_activation_heights(ConfiguredActivationHeights {
                    before_overwinter: Some(1),
                    overwinter: Some(1),
                    sapling: Some(1),
                    blossom: Some(1),
                    heartwood: Some(1),
                    canopy: Some(1),
                    ..yugen
                })
                .err()
                .map(|error| error.to_string()),
            Some(NEEDS_YUGEN_BUILD.to_string())
        );
        assert!(testnet::Parameters::new_regtest(RegtestParameters::from(yugen)).is_err());
    }
}

/// ycash6 `yugen_activation.py`: Vault at 16, Yugen at 32. The upgrade list getblockchaininfo
/// reports (`zakura-rpc` builds `upgrades` from `full_activation_list` and `branch_id_on`, and
/// `consensus` from `ConsensusBranchId::current`): "59474e30" named Yugen at 32, pending before
/// 32 and active from it; `nextblock` is 6d5b7a31 at tip 30 and 59474e30 at tip 31; `chaintip` is
/// 59474e30 from 32.
#[cfg(feature = "yugen")]
#[test]
fn yugen_follows_explicit_membership_as_ycashd_reports_it() {
    let network = Network::new_regtest(RegtestParameters::from(heights(
        Some(VAULT_H),
        Some(YUGEN_H),
    )));
    assert_eq!(network.yugen_activation_height(), Some(Height(YUGEN_H)));
    assert_eq!(network.vault_activation_height(), Some(Height(VAULT_H)));
    assert!(!network.is_yugen_active(Height(YUGEN_H - 1)));
    assert!(network.is_yugen_active(Height(YUGEN_H)));
    assert!(network.is_yugen_active(Height(YUGEN_H + 1)));
    assert!(network.is_yugen_active(Height::MAX));
    // Vault's rules stay on under Yugen.
    assert!(network.is_vault_active(Height(YUGEN_H)));
    assert!(network.is_vault_active(Height::MAX));

    assert_eq!(
        NetworkUpgrade::current(&network, Height(YUGEN_H - 1)),
        Vault
    );
    assert_eq!(NetworkUpgrade::current(&network, Height(YUGEN_H)), Yugen);

    let branch = |h| ConsensusBranchId::current(&network, Height(h)).map(u32::from);
    // tip 30: next block 31 is Vault's; tip 31: next block 32 is Yugen's.
    assert_eq!(branch(31), Some(VAULT_BRANCH_ID));
    assert_eq!(branch(32), Some(YUGEN_BRANCH_ID));
    assert_eq!(branch(33), Some(YUGEN_BRANCH_ID));

    let listed: Vec<_> = network
        .full_activation_list()
        .into_iter()
        .filter(|(_, nu)| matches!(nu, Vault | Yugen))
        .collect();
    assert_eq!(
        listed,
        vec![(Height(VAULT_H), Vault), (Height(YUGEN_H), Yugen)]
    );
    let (height, nu) = *network.full_activation_list().last().expect("listed");
    assert_eq!((height, nu), (Height(YUGEN_H), Yugen));
    assert_eq!(
        nu.branch_id_on(&network).map(u32::from),
        Some(YUGEN_BRANCH_ID)
    );
    assert_eq!(
        serde_json::to_value(nu).expect("serializes"),
        serde_json::json!("Yugen")
    );

    // librustzcash (the common fork) sees the same height: Yugen sighashes and the coinbase
    // builder use BranchId::Yugen from 32 and BranchId::Vault below it.
    let zp_height = zcash_protocol::consensus::BlockHeight::from_u32;
    assert_eq!(
        zcash_protocol::consensus::Parameters::activation_height(
            &network,
            zcash_protocol::consensus::NetworkUpgrade::Yugen
        ),
        Some(zp_height(YUGEN_H))
    );
    for (h, want) in [
        (YUGEN_H - 1, zcash_protocol::consensus::BranchId::Vault),
        (YUGEN_H, zcash_protocol::consensus::BranchId::Yugen),
    ] {
        assert_eq!(
            zcash_protocol::consensus::BranchId::for_height(&network, zp_height(h)),
            want
        );
    }
}

/// Vault and Yugen at one height (ycashd accepts it: Vault at or below Yugen) collapse into
/// Yugen's key; Vault is active from that height all the same, for kogany and for librustzcash.
#[cfg(feature = "yugen")]
#[test]
fn vault_collapsed_into_yugen_is_active() {
    let network = Network::new_regtest(RegtestParameters::from(heights(
        Some(YUGEN_H),
        Some(YUGEN_H),
    )));
    assert!(!network.activation_list().values().any(|nu| *nu == Vault));
    assert_eq!(network.vault_activation_height(), Some(Height(YUGEN_H)));
    assert!(!network.is_vault_active(Height(YUGEN_H - 1)));
    assert!(network.is_vault_active(Height(YUGEN_H)));
    assert!(network.is_yugen_active(Height(YUGEN_H)));
    assert_eq!(NetworkUpgrade::current(&network, Height(YUGEN_H)), Yugen);
    assert_eq!(
        zcash_protocol::consensus::Parameters::activation_height(
            &network,
            zcash_protocol::consensus::NetworkUpgrade::Vault
        ),
        Some(zcash_protocol::consensus::BlockHeight::from_u32(YUGEN_H))
    );
    // getblockchaininfo lists Vault there too, as ycashd does.
    assert!(network
        .full_activation_list()
        .contains(&(Height(YUGEN_H), Vault)));
    // Rebuilt from its activation list, the network is the same (Vault configured at Yugen's
    // height, so the builder accepts it).
    let back = ConfiguredActivationHeights::from(network.activation_list());
    assert_eq!((back.vault, back.yugen), (Some(YUGEN_H), Some(YUGEN_H)));
    assert!(testnet::Parameters::new_regtest(RegtestParameters::from(back)).is_ok());
}

/// ycashd's start-up checks (`ycash6 src/init.cpp`, Yugen activation; `yugen_activation.py`'s
/// refused start): the accept/refuse table.
#[cfg(feature = "yugen")]
#[test]
fn yugen_schedule_accept_refuse_table_equals_ycashd() {
    #[derive(Debug, PartialEq)]
    enum Want {
        Accept,
        WithoutVault,
        OffGrid,
        WithNu5OrLater,
    }
    use Want::*;
    let rows: Vec<(&str, ConfiguredActivationHeights, Want)> = vec![
        ("Vault 16, Yugen 32", heights(Some(16), Some(32)), Accept),
        ("Vault and Yugen at 32", heights(Some(32), Some(32)), Accept),
        ("Vault 1, Yugen 16", heights(Some(1), Some(16)), Accept),
        ("Yugen without Vault", heights(None, Some(32)), WithoutVault),
        (
            "Vault above Yugen",
            heights(Some(48), Some(32)),
            WithoutVault,
        ),
        ("Yugen off the grid", heights(Some(16), Some(33)), OffGrid),
        ("Yugen at 8", heights(Some(1), Some(8)), OffGrid),
        (
            "Yugen with NU5",
            ConfiguredActivationHeights {
                nu5: Some(64),
                ..heights(Some(16), Some(32))
            },
            WithNu5OrLater,
        ),
    ];
    for (name, heights, want) in rows {
        let got = match testnet::Parameters::new_regtest(RegtestParameters::from(heights)) {
            Ok(_) => Accept,
            Err(error) if error.to_string() == WITHOUT_VAULT => WithoutVault,
            Err(error) if error.to_string() == OFF_GRID => OffGrid,
            Err(error) if error.to_string() == WITH_NU5_OR_LATER => WithNu5OrLater,
            Err(other) => panic!("{name}: unexpected refusal {other}"),
        };
        assert_eq!(got, want, "{name}");
    }
}

#[cfg(feature = "yugen")]
#[test]
fn configured_yugen_height_round_trips() {
    let heights: ConfiguredActivationHeights =
        serde_json::from_str(r#"{"Canopy": 1, "Vault": 16, "Yugen": 32}"#)
            .expect("Yugen is a configured key");
    assert_eq!(heights.yugen, Some(32));
    let network = Network::new_regtest(RegtestParameters::from(heights));
    assert_eq!(network.yugen_activation_height(), Some(Height(32)));
    let back = ConfiguredActivationHeights::from(network.activation_list());
    assert_eq!((back.vault, back.yugen), (Some(16), Some(32)));
}

/// An unset Yugen is not serialized, so upstream's and the vault line's configuration files are
/// unchanged.
#[test]
fn unset_yugen_is_not_serialized() {
    let json = serde_json::to_string(&ConfiguredActivationHeights::default()).expect("serializes");
    assert!(!json.contains("Yugen"), "{json}");
}

/// Vault's (Canopy-era) behaviour in every exhaustive match, and the `_ =>` audit: one assertion
/// per arm a Yugen height can reach.
#[test]
fn yugen_takes_vault_behaviour_in_every_match() {
    // network_upgrade.rs: spacing, averaging window, order.
    assert_eq!(Yugen.target_spacing(), Vault.target_spacing());
    assert_eq!(Yugen.averaging_window(), Vault.averaging_window());
    assert_eq!(Vault.next_upgrade(), Some(Yugen));
    assert_eq!(Yugen.next_upgrade(), Some(Nu5));
    assert_eq!(
        NetworkUpgrade::from(zcash_protocol::consensus::NetworkUpgrade::Yugen),
        Yugen
    );

    // history_tree.rs `_ if branch_id().is_none()` (both trees) and header-chain
    // `preparation.rs` `_ => u32::MAX`: Yugen has a branch ID, so neither wildcard is reached.
    assert_eq!(Yugen.branch_id().map(u32::from), Some(YUGEN_BRANCH_ID));
    assert_eq!(NetworkUpgrade::try_from(YUGEN_BRANCH_ID).ok(), Some(Yugen));
    assert_eq!(
        zcash_protocol::consensus::BranchId::try_from(Yugen.branch_id().expect("has one")).ok(),
        Some(zcash_protocol::consensus::BranchId::Yugen)
    );
    // The per-network override (the slow testnet's own Vault ID) does not touch Yugen.
    for network in networks_without_yugen() {
        assert_eq!(Yugen.branch_id_on(&network), Yugen.branch_id());
    }
}

/// Yugen on regtest: the header commits to the ZIP-221 chain history root, as under Vault
/// (block/commitment.rs), and NU7's rules stay off.
#[cfg(feature = "yugen")]
#[test]
fn yugen_header_commits_to_the_chain_history_root() {
    let block: crate::block::Block = zakura_test::vectors::BLOCK_MAINNET_1_BYTES
        .zcash_deserialize_into()
        .expect("block 1 is a valid test vector");
    let mut header = *block.header;
    header.commitment_bytes = [7; 32].into();
    let network = Network::new_regtest(RegtestParameters::from(heights(
        Some(VAULT_H),
        Some(YUGEN_H),
    )));
    for height in [YUGEN_H - 1, YUGEN_H, YUGEN_H + 1] {
        assert!(matches!(
            header.commitment(&network, Height(height)),
            Ok(crate::block::Commitment::ChainHistoryRoot(_))
        ));
    }
    assert!(!NetworkUpgrade::is_nu7_active(&network, Height::MAX));
}

/// A v5 transaction with the Yugen branch ID does not parse (the `< Nu5` gate in
/// `transaction/serialize.rs`), and the common fork suggests v4 for Yugen.
#[test]
fn v5_with_the_yugen_branch_id_is_refused() {
    let v5 = Transaction::V5 {
        network_upgrade: Nu5,
        lock_time: LockTime::min_lock_time_timestamp(),
        expiry_height: Height(0),
        inputs: Vec::new(),
        outputs: Vec::new(),
        sapling_shielded_data: None,
        orchard_shielded_data: None,
    };
    let mut bytes = v5
        .zcash_serialize_to_vec()
        .expect("an empty v5 transaction serializes");
    bytes[8..12].copy_from_slice(&YUGEN_BRANCH_ID.to_le_bytes());
    let parsed: Result<Transaction, _> = bytes.zcash_deserialize_into();
    let error = parsed.expect_err("v5 under Yugen is refused");
    assert!(
        error
            .to_string()
            .contains("NU5 or later consensus branch ID"),
        "{error}"
    );
    assert_eq!(
        zcash_primitives::transaction::TxVersion::suggested_for_branch(
            zcash_protocol::consensus::BranchId::Yugen
        ),
        zcash_primitives::transaction::TxVersion::V4
    );
}

/// The grep guard (kogany Yugen M5 plan section 2.1, acceptance of Y2): the only way code asks "is
/// Yugen on" is `Network::is_yugen_active`. Rejects an ordinal comparison with `Yugen` and
/// `Yugen.activation_height(..)` outside the predicate's own module.
#[test]
fn only_is_yugen_active_asks_whether_yugen_is_on() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates directory");
    let forbidden = |code: &str| {
        let code = code.replace("NetworkUpgrade::Yugen", "Yugen");
        code.match_indices("Yugen").any(|(at, _)| {
            let before = &code[..at];
            let after = &code[at + "Yugen".len()..];
            let is_word = !before.ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == ':')
                && !after.starts_with(|c: char| c.is_alphanumeric() || c == '_');
            is_word
                && ((before.ends_with(char::is_whitespace)
                    && super::vault_tests::is_ordinal_operator(before.trim_end(), true))
                    || (after.starts_with(char::is_whitespace)
                        && super::vault_tests::is_ordinal_operator(after.trim_start(), false))
                    || after
                        .trim_start()
                        .trim_start_matches(')')
                        .starts_with(".activation_height"))
        })
    };
    let allowed = [
        crates.join("zakura-chain/src/parameters/network_upgrade.rs"),
        crates.join("zakura-chain/src/parameters/yugen_tests.rs"),
    ];
    let mut hits = Vec::new();
    let mut stack = vec![crates.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("readable directory") {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                if path.file_name().is_some_and(|name| name == "target") {
                    continue;
                }
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") && !allowed.contains(&path) {
                let text = fs::read_to_string(&path).expect("utf-8 source");
                for (index, line) in text.lines().enumerate() {
                    let code = line.split("//").next().unwrap_or_default();
                    if forbidden(code) {
                        hits.push(format!("{}:{}: {}", path.display(), index + 1, line.trim()));
                    }
                }
            }
        }
    }
    assert!(
        hits.is_empty(),
        "ask Network::is_yugen_active instead:\n{}",
        hits.join("\n")
    );
}
