//! The PQREADY epoch: the `is_pqready_active` predicate and its fallback, the schedule refusals,
//! the branch id at every height (PQREADY below Vault, at Vault's height, alone), the history
//! tree across a new and a one-block epoch, and the grep guard.
//!
//! Runs in both builds. In a Zcash (feature-off) build every network is a Zcash network and
//! PQREADY is dormant; in a `ycash` build the default Testnet is the `fast` profile, where
//! PQREADY has no key of its own and is read as active from Vault's height, 510,400.

use std::{fs, path::Path};

use crate::{
    block::{Block, ChainHistoryMmrRootHash, Height},
    history_tree::{HistoryTreeBlockParts, NonEmptyHistoryTree},
    ironwood, orchard,
    parameters::{
        testnet::{self, ConfiguredActivationHeights, RegtestParameters},
        ConsensusBranchId, Network, NetworkUpgrade,
        NetworkUpgrade::*,
    },
    sapling,
    serialization::ZcashDeserializeInto,
};

/// ycashd's PQREADY branch ID, as `-nuparams=50515231:<h>` spells it (ASCII "PQR1").
const PQREADY_BRANCH_ID: u32 = 0x5051_5231;
/// ycashd's Vault branch ID.
const VAULT_BRANCH_ID: u32 = 0x6d5b_7a31;

/// `ParametersBuilderError::PqReadyWithoutSapling` (the error type is private to the crate's
/// `network` module, so the tests compare its message). The three texts are ycashd's `InitError`
/// texts (`ycash6 src/init.cpp`), byte for byte.
const WITHOUT_SAPLING: &str = "The PQREADY upgrade requires Sapling active at or below its height (quantum spec R-A3: OP_CHECKPQSIG is defined for v4 transactions only)";
/// `ParametersBuilderError::PqReadyWithNu5OrLater`.
const WITH_NU5_OR_LATER: &str = "NU5..NU6.2 cannot be scheduled together with the PQREADY upgrade (quantum spec R-A3; this node builds V1 history-tree leaves in the PQREADY epoch)";
/// `ParametersBuilderError::VaultWithoutPqReady`.
const VAULT_WITHOUT_PQREADY: &str = "The Vault upgrade requires PQREADY active at or below its height (vault owners are post-quantum keys)";

/// Overwinter .. Canopy at 1.
fn canopy_era() -> ConfiguredActivationHeights {
    ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        ..Default::default()
    }
}

/// A regtest network over a Canopy-era chain with the given PQREADY and Vault heights.
fn regtest(pqready: Option<u32>, vault: Option<u32>) -> Network {
    Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        pqready,
        vault,
        ..canopy_era()
    }))
}

/// A configured (non-regtest) testnet with the same schedule, or the builder's refusal.
fn configured_testnet(heights: ConfiguredActivationHeights) -> Result<Network, String> {
    testnet::Parameters::build()
        .with_activation_heights(heights)
        .map_err(|error| error.to_string())?
        .clear_funding_streams()
        .to_network()
        .map_err(|error| error.to_string())
}

fn branch_id(network: &Network, height: u32) -> Option<u32> {
    ConsensusBranchId::current(network, Height(height)).map(u32::from)
}

/// The id librustzcash signs under at `height`: `BranchId::for_height` over the same network.
fn librustzcash_branch_id(network: &Network, height: u32) -> u32 {
    u32::from(zcash_protocol::consensus::BranchId::for_height(
        network,
        zcash_protocol::consensus::BlockHeight::from_u32(height),
    ))
}

/// The constants: the id, its place in the order, and the Canopy-era answers of the arms.
#[test]
fn pqready_sits_between_shadow_and_vault() {
    assert_eq!(
        PqReady.branch_id(),
        Some(ConsensusBranchId(PQREADY_BRANCH_ID))
    );
    assert_eq!(&PQREADY_BRANCH_ID.to_be_bytes(), b"PQR1");
    assert_eq!(Shadow.next_upgrade(), Some(PqReady));
    assert_eq!(PqReady.next_upgrade(), Some(Vault));
    assert_eq!(PqReady.target_spacing(), Canopy.target_spacing());
    assert_eq!(PqReady.averaging_window(), Canopy.averaging_window());
    assert_eq!(
        NetworkUpgrade::from(zcash_protocol::consensus::NetworkUpgrade::PqReady),
        PqReady
    );
    assert_eq!(
        u32::from(zcash_protocol::consensus::BranchId::PqReady),
        PQREADY_BRANCH_ID,
        "the common fork and kogany agree on the id"
    );
    // getblockchaininfo's `upgrades[..].name` and the config key: ycashd's name.
    assert_eq!(
        serde_json::to_value(PqReady).expect("serializes"),
        serde_json::json!("PQReady")
    );
    let configured: ConfiguredActivationHeights =
        serde_json::from_value(serde_json::json!({ "PQReady": 7, "Vault": 9 }))
            .expect("the config keys parse");
    assert_eq!((configured.pqready, configured.vault), (Some(7), Some(9)));
}

/// No built-in network has a PQREADY key. Mainnet and the networks without Vault have no
/// PQREADY at any height.
#[test]
fn networks_without_vault_have_no_pqready() {
    let mut networks = vec![Network::Mainnet, Network::new_regtest(Default::default())];
    #[cfg(feature = "ycash")]
    networks.push(Network::new_ycash_testnet_slow());
    #[cfg(not(feature = "ycash"))]
    networks.push(Network::new_default_testnet());
    for network in networks {
        assert_eq!(network.pqready_activation_height(), None, "{network}");
        for height in [0, 1, 510_400, 3_000_000, Height::MAX.0] {
            assert!(!network.is_pqready_active(Height(height)), "{network}");
        }
        assert!(!network
            .full_activation_list()
            .iter()
            .any(|(_, nu)| *nu == PqReady));
        assert_eq!(
            zcash_protocol::consensus::Parameters::activation_height(
                &network,
                zcash_protocol::consensus::NetworkUpgrade::PqReady
            ),
            None,
            "{network}"
        );
    }
}

/// The fast testnet: PQREADY is collapsed into Vault at the recorded height 510,400. The
/// activation list has no PQREADY key, so the upgrade, the branch id and the history-tree epochs
/// of every existing block are what they were.
#[cfg(feature = "ycash")]
#[test]
fn fast_testnet_reads_pqready_from_the_vault_height() {
    use crate::parameters::ycash::testnet::VAULT_FAST;

    let fast = Network::new_default_testnet();
    assert_eq!(VAULT_FAST, Height(510_400));
    assert_eq!(fast.pqready_activation_height(), Some(VAULT_FAST));
    assert!(!fast.is_pqready_active(Height(510_399)));
    assert!(fast.is_pqready_active(Height(510_400)));
    assert!(!fast
        .activation_list()
        .values()
        .any(|upgrade| *upgrade == PqReady));
    // The id in force from the Ycash fork block to past the Vault height is today's.
    let canopy = Canopy.branch_id().map(u32::from);
    for height in 510_254..510_400 {
        assert_eq!(branch_id(&fast, height), canopy, "{height}");
        assert_eq!(NetworkUpgrade::current(&fast, Height(height)), Canopy);
    }
    for height in [510_400, 510_401, 513_487] {
        assert_eq!(branch_id(&fast, height), Some(VAULT_BRANCH_ID), "{height}");
        assert_eq!(librustzcash_branch_id(&fast, height), VAULT_BRANCH_ID);
        assert_eq!(NetworkUpgrade::current(&fast, Height(height)), Vault);
    }
    for height in 0..=u32::from(u16::MAX) {
        // No height anywhere reads PQREADY's id on this network.
        let height = 510_248 + height;
        assert_ne!(branch_id(&fast, height), Some(PQREADY_BRANCH_ID));
    }
}

/// What `getblockchaininfo.upgrades` lists where Vault is scheduled and PQREADY has no key: the
/// RPC prints one entry per `full_activation_list` item, keyed by `branch_id_on`. A collapsed
/// PQREADY is scheduled (at Vault's height), so it is listed: on the fast testnet an entry
/// `50515231` at 510,400 directly before Vault's `6d5b7a31` at the same height, as ycashd lists
/// its compiled `UPGRADE_PQREADY` height there. Mainnet, without Vault, lists neither.
#[cfg(feature = "ycash")]
#[test]
fn a_collapsed_pqready_is_listed_at_the_vault_height() {
    let listed = |network: &Network| -> Vec<(u32, NetworkUpgrade, Option<u32>)> {
        network
            .full_activation_list()
            .into_iter()
            .filter(|(_, upgrade)| matches!(upgrade, PqReady | Vault))
            .map(|(height, upgrade)| {
                (
                    height.0,
                    upgrade,
                    upgrade.branch_id_on(network).map(u32::from),
                )
            })
            .collect()
    };

    let fast = Network::new_default_testnet();
    assert_eq!(
        listed(&fast),
        [
            (510_400, PqReady, Some(PQREADY_BRANCH_ID)),
            (510_400, Vault, Some(VAULT_BRANCH_ID)),
        ]
    );
    // PQREADY sits directly before Vault in the list, and the list stays in height order.
    let all = fast.full_activation_list();
    let at = all
        .iter()
        .position(|(_, upgrade)| *upgrade == PqReady)
        .expect("PQREADY is listed");
    assert_eq!(all.get(at + 1).map(|(_, upgrade)| *upgrade), Some(Vault));
    assert!(all.windows(2).all(|pair| pair[0].0 <= pair[1].0));

    // A regtest that names only Vault: the same two entries at Vault's height.
    let regtest = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        vault: Some(105),
        ..Default::default()
    }));
    assert_eq!(
        listed(&regtest),
        [
            (105, PqReady, Some(PQREADY_BRANCH_ID)),
            (105, Vault, Some(VAULT_BRANCH_ID)),
        ]
    );
    assert_eq!(listed(&Network::Mainnet), []);
}

/// testnet-yb-slow has its own PQREADY id, as it has its own Vault id; the common fork knows it
/// and reads PQREADY's rules under it.
#[cfg(feature = "ycash")]
#[test]
fn slow_testnet_has_its_own_pqready_id() {
    use crate::parameters::ycash::{profile_branch_id, SLOW_PQREADY_BRANCH_ID};

    let slow = Network::new_ycash_testnet_slow();
    assert_eq!(SLOW_PQREADY_BRANCH_ID, 0xca64_035f);
    assert_eq!(
        PqReady.branch_id_on(&slow),
        Some(ConsensusBranchId(SLOW_PQREADY_BRANCH_ID))
    );
    assert_eq!(
        profile_branch_id(&Network::new_ycash_testnet_legacy(), PqReady),
        None
    );
    assert_eq!(
        profile_branch_id(&Network::new_default_testnet(), PqReady),
        None
    );
    let id = zcash_protocol::consensus::BranchId::try_from(SLOW_PQREADY_BRANCH_ID)
        .expect("the common fork knows the slow PQREADY id");
    assert_eq!(id.rules(), zcash_protocol::consensus::BranchId::PqReady);
    // Distinct from every id of the global table and from slow's other ids.
    for (upgrade, other) in NetworkUpgrade::branch_id_list() {
        assert_ne!(u32::from(other), SLOW_PQREADY_BRANCH_ID, "{upgrade:?}");
    }
    for upgrade in [Shadow, Vault] {
        assert_ne!(
            upgrade.branch_id_on(&slow),
            Some(ConsensusBranchId(SLOW_PQREADY_BRANCH_ID))
        );
    }
}

/// PQREADY at h with Vault at h + 1 and at h + 10: each epoch has its own key, its own id and
/// its own predicate, on regtest and on a configured testnet.
#[test]
fn pqready_below_vault_is_an_epoch_of_its_own() {
    let canopy = Canopy.branch_id().map(u32::from);
    for gap in [1, 10] {
        let (h, v) = (20, 20 + gap);
        let networks = [
            regtest(Some(h), Some(v)),
            configured_testnet(ConfiguredActivationHeights {
                before_overwinter: Some(1),
                pqready: Some(h),
                vault: Some(v),
                ..canopy_era()
            })
            .expect("a valid schedule"),
        ];
        for network in networks {
            assert_eq!(network.pqready_activation_height(), Some(Height(h)));
            assert_eq!(network.vault_activation_height(), Some(Height(v)));
            assert_eq!(network.activation_list().get(&Height(h)), Some(&PqReady));
            assert_eq!(network.activation_list().get(&Height(v)), Some(&Vault));

            assert!(!network.is_pqready_active(Height(h - 1)));
            assert_eq!(branch_id(&network, h - 1), canopy);
            for height in h..v {
                assert!(network.is_pqready_active(Height(height)));
                assert!(!network.is_vault_active(Height(height)), "gap {gap}");
                assert_eq!(NetworkUpgrade::current(&network, Height(height)), PqReady);
                assert_eq!(branch_id(&network, height), Some(PQREADY_BRANCH_ID));
                assert_eq!(librustzcash_branch_id(&network, height), PQREADY_BRANCH_ID);
            }
            for height in [v, v + 1, v + 1_000] {
                assert!(network.is_pqready_active(Height(height)));
                assert!(network.is_vault_active(Height(height)));
                assert_eq!(NetworkUpgrade::current(&network, Height(height)), Vault);
                assert_eq!(branch_id(&network, height), Some(VAULT_BRANCH_ID));
                assert_eq!(librustzcash_branch_id(&network, height), VAULT_BRANCH_ID);
            }
            // The upgrade before Vault's epoch is PQREADY, with its own height.
            assert_eq!(
                NetworkUpgrade::current_with_activation_height(&network, Height(v - 1)),
                (PqReady, Height(h))
            );
            // Both are listed for getblockchaininfo, each at its own height.
            let listed = network.full_activation_list();
            assert!(listed.contains(&(Height(h), PqReady)));
            assert!(listed.contains(&(Height(v), Vault)));
        }
    }
}

/// PQREADY and Vault at one height: one upgrade per height, the later one wins, so Vault's id is
/// in force and PQREADY has no key; it is read as active through the fallback. A Regtest that
/// names only Vault is the same network (ycashd's `-nuparams` rule).
#[test]
fn pqready_at_the_vault_height_collapses_into_vault() {
    let canopy = Canopy.branch_id().map(u32::from);
    let both = regtest(Some(20), Some(20));
    let vault_only = regtest(None, Some(20));
    assert_eq!(both, vault_only, "naming only Vault implies PQREADY there");
    let configured = configured_testnet(ConfiguredActivationHeights {
        before_overwinter: Some(1),
        pqready: Some(20),
        vault: Some(20),
        ..canopy_era()
    })
    .expect("a configured testnet may name both at one height");

    for network in [both, vault_only, configured] {
        assert!(!network
            .activation_list()
            .values()
            .any(|upgrade| *upgrade == PqReady));
        assert_eq!(network.pqready_activation_height(), Some(Height(20)));
        assert_eq!(network.vault_activation_height(), Some(Height(20)));
        assert!(!network.is_pqready_active(Height(19)));
        assert!(!network.is_vault_active(Height(19)));
        assert_eq!(branch_id(&network, 19), canopy);
        for height in [20, 21, 1_000] {
            assert!(network.is_pqready_active(Height(height)));
            assert!(network.is_vault_active(Height(height)));
            assert_eq!(NetworkUpgrade::current(&network, Height(height)), Vault);
            assert_eq!(branch_id(&network, height), Some(VAULT_BRANCH_ID));
            assert_eq!(librustzcash_branch_id(&network, height), VAULT_BRANCH_ID);
            assert_ne!(branch_id(&network, height), Some(PQREADY_BRANCH_ID));
        }
        // The epoch before Vault's is Canopy's: PQREADY's never existed on this chain.
        assert_eq!(NetworkUpgrade::current(&network, Height(19)), Canopy);
        // librustzcash sees PQREADY active from the shared height, with no epoch of its own.
        assert_eq!(
            zcash_protocol::consensus::Parameters::activation_height(
                &network,
                zcash_protocol::consensus::NetworkUpgrade::PqReady
            ),
            Some(zcash_protocol::consensus::BlockHeight::from_u32(20))
        );
        assert_eq!(
            zcash_protocol::consensus::BranchId::PqReady.height_bounds(&network),
            None
        );
    }
}

/// PQREADY alone: active from its height, Vault never.
#[test]
fn pqready_without_vault_activates_alone() {
    let network = regtest(Some(20), None);
    assert_eq!(network.pqready_activation_height(), Some(Height(20)));
    assert_eq!(network.vault_activation_height(), None);
    for height in [20, 21, 1_000_000] {
        assert!(network.is_pqready_active(Height(height)));
        assert!(!network.is_vault_active(Height(height)));
        assert_eq!(branch_id(&network, height), Some(PQREADY_BRANCH_ID));
        assert_eq!(librustzcash_branch_id(&network, height), PQREADY_BRANCH_ID);
    }
    assert!(!network.is_pqready_active(Height(19)));
}

/// Vault collapsed into Yugen with no PQREADY key: all three are read as active from Yugen's
/// height; with PQREADY below, it keeps its own epoch.
#[cfg(feature = "yugen")]
#[test]
fn pqready_follows_a_vault_collapsed_into_yugen() {
    let three = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        vault: Some(32),
        yugen: Some(32),
        ..canopy_era()
    }));
    assert_eq!(three.pqready_activation_height(), Some(Height(32)));
    assert!(!three.is_pqready_active(Height(31)));
    assert!(three.is_pqready_active(Height(32)));
    assert!(three.is_vault_active(Height(32)));
    assert!(three.is_yugen_active(Height(32)));
    assert_eq!(
        branch_id(&three, 32),
        Yugen.branch_id().map(u32::from),
        "the last upgrade's id is in force"
    );

    let apart = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        pqready: Some(8),
        vault: Some(16),
        yugen: Some(32),
        ..canopy_era()
    }));
    assert_eq!(branch_id(&apart, 8), Some(PQREADY_BRANCH_ID));
    assert_eq!(branch_id(&apart, 15), Some(PQREADY_BRANCH_ID));
    assert_eq!(branch_id(&apart, 16), Some(VAULT_BRANCH_ID));
    assert_eq!(branch_id(&apart, 32), Yugen.branch_id().map(u32::from));
    assert!(apart.is_pqready_active(Height(8)) && !apart.is_vault_active(Height(8)));
}

/// The schedule refusals: PQREADY above Vault (Vault would run without PQREADY), PQREADY without
/// Sapling at or below it, PQREADY with NU5 or later.
#[test]
fn pqready_schedule_refusals() {
    let refused = |heights: ConfiguredActivationHeights| {
        configured_testnet(heights).expect_err("the schedule is refused")
    };

    // Vault needs PQREADY at or below its height.
    assert_eq!(
        refused(ConfiguredActivationHeights {
            before_overwinter: Some(1),
            pqready: Some(21),
            vault: Some(20),
            ..canopy_era()
        }),
        VAULT_WITHOUT_PQREADY
    );
    assert_eq!(
        refused(ConfiguredActivationHeights {
            before_overwinter: Some(1),
            pqready: Some(30),
            vault: Some(20),
            ..canopy_era()
        }),
        VAULT_WITHOUT_PQREADY
    );
    // Sapling at or below PQREADY.
    assert_eq!(
        refused(ConfiguredActivationHeights {
            pqready: Some(10),
            ..Default::default()
        }),
        WITHOUT_SAPLING
    );
    assert_eq!(
        refused(ConfiguredActivationHeights {
            before_overwinter: Some(1),
            overwinter: Some(5),
            sapling: Some(20),
            pqready: Some(10),
            ..Default::default()
        }),
        WITHOUT_SAPLING
    );
    // No NU5 or later, below or above.
    for heights in [
        ConfiguredActivationHeights {
            before_overwinter: Some(1),
            nu5: Some(5),
            pqready: Some(10),
            ..canopy_era()
        },
        ConfiguredActivationHeights {
            before_overwinter: Some(1),
            nu6_2: Some(12),
            pqready: Some(10),
            ..canopy_era()
        },
    ] {
        assert_eq!(refused(heights), WITH_NU5_OR_LATER);
    }
    // Accepted: at or below Vault, at Canopy's height, alone.
    for heights in [
        ConfiguredActivationHeights {
            before_overwinter: Some(1),
            pqready: Some(10),
            vault: Some(10),
            ..canopy_era()
        },
        ConfiguredActivationHeights {
            before_overwinter: Some(1),
            pqready: Some(10),
            vault: Some(11),
            ..canopy_era()
        },
        ConfiguredActivationHeights {
            before_overwinter: Some(1),
            pqready: Some(10),
            ..canopy_era()
        },
    ] {
        configured_testnet(heights).expect("a valid PQREADY schedule");
    }
}

/// Every ordering of the two heights, on Regtest and on a configured testnet, against what
/// ycashd does with the same schedule (`ycash6 src/init.cpp`: the `-nuparams` path implies a
/// missing PQREADY at Vault's height on regtest only; the check after it refuses a Vault whose
/// PQREADY height is missing or higher, on every network). A network of one line that the other
/// refuses could later be given a PQREADY height on one line only, which is a chain split.
#[test]
fn every_ordering_of_pqready_and_vault_starts_or_is_refused_as_on_ycashd() {
    #[derive(Debug, PartialEq)]
    enum Outcome {
        /// Starts, with PQREADY's rules from this height (none: PQREADY never active).
        Starts(Option<u32>),
        Refused,
    }
    use Outcome::*;
    let outcome = |network: Result<Network, String>| match network {
        Ok(network) => Starts(network.pqready_activation_height().map(|height| height.0)),
        Err(error) if error == VAULT_WITHOUT_PQREADY => Refused,
        Err(other) => panic!("unexpected refusal {other}"),
    };
    // (PQREADY, Vault, ycashd on regtest, ycashd with compiled parameters)
    let rows = [
        (
            "PQREADY below Vault",
            Some(10),
            Some(20),
            Starts(Some(10)),
            Starts(Some(10)),
        ),
        (
            "PQREADY one below Vault",
            Some(19),
            Some(20),
            Starts(Some(19)),
            Starts(Some(19)),
        ),
        (
            "PQREADY at Vault",
            Some(20),
            Some(20),
            Starts(Some(20)),
            Starts(Some(20)),
        ),
        ("PQREADY above Vault", Some(21), Some(20), Refused, Refused),
        (
            "Vault without PQREADY",
            None,
            Some(20),
            Starts(Some(20)),
            Refused,
        ),
        (
            "PQREADY without Vault",
            Some(10),
            None,
            Starts(Some(10)),
            Starts(Some(10)),
        ),
        ("neither", None, None, Starts(None), Starts(None)),
    ];
    for (name, pqready, vault, on_regtest, elsewhere) in rows {
        let heights = ConfiguredActivationHeights {
            pqready,
            vault,
            ..canopy_era()
        };
        let regtest = testnet::Parameters::new_regtest(RegtestParameters::from(heights))
            .map(Network::new_configured_testnet)
            .map_err(|error| error.to_string());
        if let Ok(network) = &regtest {
            assert!(network.is_regtest(), "{name}");
        }
        assert_eq!(outcome(regtest), on_regtest, "{name}, regtest");

        let configured = configured_testnet(ConfiguredActivationHeights {
            before_overwinter: Some(1),
            ..heights
        });
        if let Ok(network) = &configured {
            assert!(!network.is_regtest(), "{name}");
            assert_eq!(
                network.vault_activation_height().map(|height| height.0),
                vault,
                "{name}"
            );
        }
        assert_eq!(outcome(configured), elsewhere, "{name}, configured testnet");
    }
    // The refusal names both upgrades.
    assert!(VAULT_WITHOUT_PQREADY.contains("Vault") && VAULT_WITHOUT_PQREADY.contains("PQREADY"));
}

/// A schedule that breaks two rules is refused with the text ycashd prints: its checks run
/// Vault's first, then PQREADY's, then "Vault requires PQREADY".
#[test]
fn two_broken_rules_are_refused_in_ycashd_order() {
    const VAULT_WITH_NU5_OR_LATER: &str = "NU5..NU6.2 cannot be scheduled together with the Vault upgrade (quantum spec R-A3; this node builds V1 history-tree leaves in the Vault epoch)";
    let refused = |heights| configured_testnet(heights).expect_err("the schedule is refused");
    // Vault without PQREADY, and NU5: Vault's NU5 rule first.
    assert_eq!(
        refused(ConfiguredActivationHeights {
            before_overwinter: Some(1),
            vault: Some(20),
            nu5: Some(30),
            ..canopy_era()
        }),
        VAULT_WITH_NU5_OR_LATER
    );
    // PQREADY above Vault, and no Sapling at all: Vault's Sapling rule first.
    assert_eq!(
        refused(ConfiguredActivationHeights {
            pqready: Some(21),
            vault: Some(20),
            ..Default::default()
        }),
        "The Vault upgrade requires Sapling active at or below its height (quantum spec R-A3: the vault opcodes are defined for v4 transactions only)"
    );
    // Sapling at 15: Vault (20) has it, PQREADY (10) does not: PQREADY's Sapling rule.
    assert_eq!(
        refused(ConfiguredActivationHeights {
            before_overwinter: Some(1),
            overwinter: Some(5),
            sapling: Some(15),
            pqready: Some(10),
            vault: Some(20),
            ..Default::default()
        }),
        WITHOUT_SAPLING
    );
}

/// The compiled networks: ycashd refuses compiled chain parameters that give Vault a height and
/// PQREADY none (or a higher one) at start-up; kogany's compiled lists are held to the same rule
/// when the crate is built. The `fast` testnet declares PQREADY at Vault's height, as
/// `CTestNetFastParams` does, and the node reads that height.
#[cfg(feature = "ycash")]
#[test]
fn compiled_parameters_need_a_declared_pqready_height() {
    use crate::parameters::ycash::{compiled_vault_has_pqready as accepted, testnet as fast};

    let canopy = (Height(1), Canopy);
    let h = |height| Some(Height(height));
    // No Vault: nothing to declare; a PQREADY alone is not this rule's business.
    assert!(accepted(&[canopy], None));
    assert!(accepted(&[canopy, (Height(10), PqReady)], h(10)));
    // Vault without a PQREADY height: refused, not read as PQREADY at Vault's height.
    assert!(!accepted(&[canopy, (Height(20), Vault)], None));
    // At Vault's height: declared, no key of its own.
    assert!(accepted(&[canopy, (Height(20), Vault)], h(20)));
    // Below Vault: declared and a key at that height.
    assert!(accepted(
        &[canopy, (Height(10), PqReady), (Height(20), Vault)],
        h(10)
    ));
    assert!(accepted(
        &[canopy, (Height(19), PqReady), (Height(20), Vault)],
        h(19)
    ));
    // Declared below Vault but the list would read Vault's height; or the other way round.
    assert!(!accepted(&[canopy, (Height(20), Vault)], h(10)));
    assert!(!accepted(
        &[canopy, (Height(10), PqReady), (Height(20), Vault)],
        h(20)
    ));
    assert!(!accepted(
        &[canopy, (Height(10), PqReady), (Height(20), Vault)],
        h(11)
    ));
    // Above Vault.
    assert!(!accepted(&[canopy, (Height(20), Vault)], h(21)));
    assert!(!accepted(
        &[canopy, (Height(20), Vault), (Height(21), PqReady)],
        h(21)
    ));

    assert_eq!(fast::PQREADY_FAST, fast::VAULT_FAST);
    assert_eq!(
        Network::new_default_testnet().pqready_activation_height(),
        Some(fast::PQREADY_FAST)
    );
    assert_eq!(Network::Mainnet.pqready_activation_height(), None);
    assert_eq!(Network::Mainnet.vault_activation_height(), None);
    // The shadow profiles have no Vault and no PQREADY height.
    for shadow in [
        Network::new_ycash_testnet_slow(),
        Network::new_ycash_testnet_legacy(),
    ] {
        assert_eq!(shadow.pqready_activation_height(), None);
        assert_eq!(shadow.vault_activation_height(), None);
    }
}

/// A network's heights read back from its activation list name the collapsed PQREADY, so a
/// serialized configuration loads again (the builder would refuse a Vault without it), and a
/// configured testnet that inherits the `fast` schedule keeps PQREADY where it is.
#[cfg(feature = "ycash")]
#[test]
fn a_collapsed_pqready_survives_a_round_trip_and_an_overlay() {
    use crate::parameters::ycash::testnet::VAULT_FAST;

    let fast = Network::new_default_testnet();
    let heights = ConfiguredActivationHeights::from(fast.activation_list());
    assert_eq!(heights.pqready, Some(VAULT_FAST.0));
    assert_eq!(heights.vault, Some(VAULT_FAST.0));
    let rebuilt = testnet::Parameters::build()
        .with_activation_heights(heights)
        .expect("the fast testnet's own heights are a valid schedule")
        .to_network()
        .expect("valid parameters");
    assert_eq!(rebuilt.activation_list(), fast.activation_list());

    let overlay = |overlay: ConfiguredActivationHeights| {
        testnet::Parameters::build()
            .with_activation_height_overlay(overlay)
            .map_err(|error| error.to_string())?
            .to_network()
            .map_err(|error| error.to_string())
    };
    // Nothing about the two upgrades: the inherited pair stays one entry.
    let inherited = overlay(ConfiguredActivationHeights {
        pq_falcon: Some(600_000),
        ..Default::default()
    })
    .expect("an overlay that leaves both upgrades alone");
    assert_eq!(inherited.activation_list(), fast.activation_list());
    assert_eq!(inherited.pqready_activation_height(), Some(VAULT_FAST));
    // A later Vault leaves PQREADY at the inherited height, as moving only `UPGRADE_VAULT`
    // would on ycashd: PQREADY gets its own epoch.
    let later_vault = overlay(ConfiguredActivationHeights {
        vault: Some(510_500),
        ..Default::default()
    })
    .expect("Vault above the inherited PQREADY height");
    assert_eq!(later_vault.pqready_activation_height(), Some(VAULT_FAST));
    assert_eq!(later_vault.vault_activation_height(), Some(Height(510_500)));
    assert_eq!(branch_id(&later_vault, 510_400), Some(PQREADY_BRANCH_ID));
    // An earlier Vault would run without PQREADY.
    assert_eq!(
        overlay(ConfiguredActivationHeights {
            vault: Some(510_300),
            ..Default::default()
        })
        .expect_err("Vault below the inherited PQREADY height"),
        VAULT_WITHOUT_PQREADY
    );
}

/// The regtest back-fill (ycash6's `-nuparams` rule): PQREADY takes no height from the upgrades
/// above it and lends none to the upgrades below it.
#[cfg(feature = "ycash")]
#[test]
fn regtest_never_back_fills_pqready() {
    // Vault alone above Canopy: PQREADY is implied at Vault's height and has no key there.
    let vault_only = regtest(None, Some(30));
    assert!(!vault_only
        .activation_list()
        .values()
        .any(|upgrade| *upgrade == PqReady));
    assert_eq!(vault_only.pqready_activation_height(), Some(Height(30)));

    // PQREADY alone lends nothing below: Canopy keeps the height the list gave it.
    let pqready_only = regtest(Some(30), None);
    assert_eq!(Canopy.activation_height(&pqready_only), Some(Height(1)));
    assert_eq!(NetworkUpgrade::current(&pqready_only, Height(29)), Canopy);
}

/// The synthetic header and roots a history-tree leaf is built from in these tests.
fn leaf_block() -> Block {
    let (blocks, _) = Network::Mainnet.block_sapling_roots_map();
    blocks
        .get(&1)
        .expect("test vector exists")
        .zcash_deserialize_into::<Block>()
        .expect("block is structurally valid")
}

/// Builds the history tree of `network` from `start` to `end`, returning after each block the
/// tree's upgrade, its size and its root.
fn history_roots(
    network: &Network,
    start: u32,
    end: u32,
) -> Vec<(u32, NetworkUpgrade, u32, ChainHistoryMmrRootHash)> {
    let block = leaf_block();
    let sapling_root = sapling::tree::Root::default();
    let orchard_root = orchard::tree::Root::default();
    let ironwood_root = ironwood::tree::Root::default();
    let parts = |height: u32| HistoryTreeBlockParts {
        header: &block.header,
        height: Height(height),
        sapling_root: &sapling_root,
        orchard_root: &orchard_root,
        ironwood_root: &ironwood_root,
        sapling_tx: 1,
        orchard_tx: 0,
        ironwood_tx: 0,
    };
    let mut tree = NonEmptyHistoryTree::from_parts(network, parts(start)).expect("a first leaf");
    let mut roots = vec![(
        start,
        NetworkUpgrade::current(network, tree.current_height()),
        tree.size(),
        tree.hash(),
    )];
    for height in start + 1..=end {
        tree.push_from_parts(parts(height)).expect("a pushed leaf");
        assert_eq!(tree.current_height(), Height(height));
        // The tree is the one a node restores from its cache.
        let restored = NonEmptyHistoryTree::from_cache(
            network,
            tree.size(),
            tree.peaks().clone(),
            tree.current_height(),
        )
        .expect("the cached tree restores");
        assert_eq!(restored.hash(), tree.hash(), "height {height}");
        roots.push((
            height,
            NetworkUpgrade::current(network, Height(height)),
            tree.size(),
            tree.hash(),
        ));
    }
    roots
}

/// The history tree across PQREADY: a new epoch starts a one-leaf tree at the PQREADY height
/// and again at the Vault height, also when the PQREADY epoch is ONE block long (Vault at
/// h + 1). The leaves commit to the epoch's branch id, so the one-block epoch's root differs
/// from the collapsed schedule's root at the same height.
#[test]
fn history_tree_restarts_at_pqready_and_at_vault() {
    let (start, h) = (15, 20);
    for gap in [1, 10] {
        let v = h + gap;
        let network = regtest(Some(h), Some(v));
        let roots = history_roots(&network, start, v + 3);
        let at = |height: u32| {
            roots
                .iter()
                .find(|(at, ..)| *at == height)
                .copied()
                .expect("the height was built")
        };

        // The Canopy tree grows up to h - 1.
        assert_eq!((at(h - 1).1, at(h - 1).2 > 1), (Canopy, true));
        // Block h starts PQREADY's tree: one leaf.
        assert_eq!((at(h).1, at(h).2), (PqReady, 1), "gap {gap}");
        // It grows for the length of the epoch.
        for height in h + 1..v {
            assert_eq!(at(height).1, PqReady);
            assert!(at(height).2 > at(height - 1).2, "gap {gap} height {height}");
        }
        // Block v starts Vault's tree: one leaf again, whatever the length of PQREADY's.
        assert_eq!((at(v).1, at(v).2), (Vault, 1), "gap {gap}");
        assert!(at(v + 1).2 > 1);

        // A tree started at the activation block alone is the same tree: nothing of the
        // previous epoch carries over.
        for activation in [h, v] {
            let fresh = history_roots(&network, activation, activation);
            assert_eq!(fresh[0].3, at(activation).3);
        }
    }

    // The collapsed schedule: one restart, under Vault's id.
    let collapsed = regtest(Some(h), Some(h));
    let vault_only = regtest(None, Some(h));
    let collapsed_roots = history_roots(&collapsed, start, h + 3);
    assert_eq!(collapsed_roots, history_roots(&vault_only, start, h + 3));
    let collapsed_at_h = collapsed_roots[(h - start) as usize];
    assert_eq!((collapsed_at_h.1, collapsed_at_h.2), (Vault, 1));

    // The one-block epoch's leaf at h commits to PQREADY's id, not Vault's.
    let one_block = history_roots(&regtest(Some(h), Some(h + 1)), start, h + 3);
    assert_ne!(one_block[(h - start) as usize].3, collapsed_at_h.3);
    // Below h the two chains have the same tree.
    assert_eq!(
        one_block[..(h - start) as usize],
        collapsed_roots[..(h - start) as usize]
    );
}

/// A chain that already has Vault cannot take PQREADY at a lower height: from that height on
/// the history tree (and so every later block's commitment) differs. Only the collapsed
/// schedule keeps an existing chain.
#[test]
fn a_lower_pqready_height_changes_an_existing_vault_chain() {
    let (start, h, v) = (15, 20, 30);
    let recorded = history_roots(&regtest(None, Some(v)), start, v + 2);
    let lowered = history_roots(&regtest(Some(h), Some(v)), start, v + 2);
    let same_height = history_roots(&regtest(Some(v), Some(v)), start, v + 2);

    assert_eq!(recorded, same_height);
    let split = (h - start) as usize;
    assert_eq!(recorded[..split], lowered[..split]);
    // From h to v - 1 the lowered schedule has another upgrade and another root. From v both
    // run Vault's tree, started at v, so the roots agree again: the chain is cut in between.
    for index in split..(v - start) as usize {
        assert_ne!(recorded[index].1, lowered[index].1, "index {index}");
        assert_ne!(recorded[index].3, lowered[index].3, "index {index}");
    }
    assert_eq!(
        recorded[(v - start) as usize],
        lowered[(v - start) as usize]
    );
}

/// The grep guard: the only way code asks "is PQREADY on" is `Network::is_pqready_active`.
/// Rejects an ordinal comparison with `PqReady` and `PqReady.activation_height(..)` outside the
/// predicate's own module.
#[test]
fn only_is_pqready_active_asks_whether_pqready_is_on() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates directory");
    let forbidden = |code: &str| {
        let code = code.replace("NetworkUpgrade::PqReady", "PqReady");
        code.match_indices("PqReady").any(|(at, _)| {
            let before = &code[..at];
            let after = &code[at + "PqReady".len()..];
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
        crates.join("zakura-chain/src/parameters/pqready_tests.rs"),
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
        "ask Network::is_pqready_active instead:\n{}",
        hits.join("\n")
    );
}
