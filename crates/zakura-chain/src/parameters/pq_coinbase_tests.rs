// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! The PQ coinbase step heights (pqready plan PQ-D4, PQ-D5, PQ-D22): two per-network
//! parameters that are not network upgrades, their defaults, their schedule refusals, the step
//! in force at a height, and the spend restriction a transaction gets from them.

#![cfg(feature = "ycash")]

use crate::{
    amount::Amount,
    block::Height,
    parameters::{
        testnet::{self, ConfiguredActivationHeights, RegtestParameters},
        Network,
    },
    transaction::{LockTime, Transaction},
    transparent::{self, CoinbaseSpendRestriction},
};

/// `ParametersBuilderError::PqCoinbaseStep1BelowPqReady` (the error type is private to the
/// crate's `network` module, so the tests compare its message).
const STEP1_BELOW_PQREADY: &str =
    "The post-quantum coinbase height (step 1) requires PQREADY active at or below it";
/// `ParametersBuilderError::PqCoinbaseStep2WithoutStep1`.
const STEP2_WITHOUT_STEP1: &str = "The post-quantum-only coinbase height (step 2) requires a post-quantum coinbase height (step 1)";
/// `ParametersBuilderError::PqCoinbaseStep2NotAboveStep1`.
const STEP2_NOT_ABOVE_STEP1: &str = "The post-quantum-only coinbase height (step 2) must be above the post-quantum coinbase height (step 1)";
/// `ParametersBuilderError::PqCoinbaseStep2BelowYdfMandateEnd`.
const STEP2_BELOW_MANDATE_END: &str = "The post-quantum-only coinbase height (step 2) must not be below the end of the development-fund mandate";

/// Overwinter .. Canopy at 1, PQREADY at `pqready`, the two step heights as given.
fn heights(
    pqready: Option<u32>,
    step1: Option<u32>,
    step2: Option<u32>,
) -> ConfiguredActivationHeights {
    ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        pqready,
        pq_coinbase_step1: step1,
        pq_coinbase_step2: step2,
        ..Default::default()
    }
}

fn regtest_with(
    heights: ConfiguredActivationHeights,
    shield_coinbase: bool,
) -> Result<Network, String> {
    testnet::Parameters::new_regtest(RegtestParameters {
        activation_heights: heights,
        shield_coinbase,
        ..Default::default()
    })
    .map(Network::new_configured_testnet)
    .map_err(|error| error.to_string())
}

fn regtest(
    pqready: Option<u32>,
    step1: Option<u32>,
    step2: Option<u32>,
) -> Result<Network, String> {
    regtest_with(heights(pqready, step1, step2), true)
}

/// A configured (non-regtest) testnet with the same schedule, or the builder's refusal.
fn configured_testnet(
    pqready: Option<u32>,
    step1: Option<u32>,
    step2: Option<u32>,
) -> Result<Network, String> {
    testnet::Parameters::build()
        .with_activation_heights(heights(pqready, step1, step2))
        .map_err(|error| error.to_string())?
        .clear_funding_streams()
        .to_network()
        .map_err(|error| error.to_string())
}

fn steps(network: &Network) -> (Option<u32>, Option<u32>) {
    (
        network.pq_coinbase_step1_height().map(|h| h.0),
        network.pq_coinbase_step2_height().map(|h| h.0),
    )
}

/// Only the default (`fast`) testnet compiles step heights (pqready plan PQ-D29): Mainnet, the
/// shadow-fork testnets and default Regtest enforce neither step at any height.
#[test]
fn only_the_fast_testnet_has_step_heights() {
    let networks = [
        Network::Mainnet,
        Network::new_ycash_testnet_slow(),
        Network::new_ycash_testnet_legacy(),
        Network::new_regtest(Default::default()),
    ];
    for network in networks {
        assert_eq!(steps(&network), (None, None), "{network}");
        for height in [0, 1, 510_400, 527_008, 535_072, 3_200_000, u32::MAX / 2] {
            assert_eq!(network.pq_coinbase_step(Height(height)), 0, "{network}");
        }
    }

    let fast = Network::new_default_testnet();
    assert_eq!(steps(&fast), (Some(527_008), Some(535_072)));
    assert_eq!(
        (
            super::ycash::testnet::PQ_COINBASE_STEP1_FAST,
            super::ycash::testnet::PQ_COINBASE_STEP2_FAST
        ),
        (Height(527_008), Height(535_072))
    );
    for (height, step) in [
        (510_400, 0),
        (527_007, 0),
        (527_008, 1),
        (535_071, 1),
        (535_072, 2),
        (3_200_000, 2),
    ] {
        assert_eq!(fast.pq_coinbase_step(Height(height)), step, "{height}");
    }
}

/// A configured Testnet never carries the `fast` testnet's compiled step heights (PQ-D29): not
/// with no activation-height map (it inherits every other `fast` parameter), not with a map
/// that replaces the schedule and not with one overlaid on it (`inherit_activation_heights`).
/// So no configured Testnet enforces a step height it does not advertise: none is
/// `is_default_testnet()`, and none is compatible with the default Testnet's peers.
#[test]
fn a_configured_testnet_never_inherits_the_fast_step_heights() {
    let builder = || {
        testnet::Parameters::build()
            .with_network_name("ConfiguredTestnet")
            .expect("a valid network name")
    };
    // The builder itself carries none; only the default Testnet's parameters add them.
    assert!(!builder().is_compatible_with_default_parameters());
    assert!(!testnet::Parameters::build().is_compatible_with_default_parameters());

    let fast = Network::new_default_testnet();
    let no_map = builder().to_network().expect("the fast schedule, renamed");
    let overlaid = builder()
        .with_activation_height_overlay(ConfiguredActivationHeights {
            pq_falcon: Some(600_000),
            ..Default::default()
        })
        .expect("an overlay that leaves the schedule alone")
        .to_network()
        .expect("valid parameters");
    let replaced = builder()
        .with_activation_heights(ConfiguredActivationHeights::from(fast.activation_list()))
        .expect("the fast testnet's own heights")
        .to_network()
        .expect("valid parameters");
    for network in [no_map, overlaid, replaced] {
        assert_eq!(network.activation_list(), fast.activation_list());
        assert!(!network.is_default_testnet());
        assert_eq!(steps(&network), (None, None));
        for height in [527_008, 535_072, 3_200_000] {
            assert_eq!(network.pq_coinbase_step(Height(height)), 0);
        }
    }

    // The default Testnet keeps them, however it is reached.
    assert!(fast.is_default_testnet());
    assert_eq!(steps(&fast), (Some(527_008), Some(535_072)));
}

/// One predicate keys both the compiled step heights and the peer minimum (PQ-D26, PQ-D29):
/// `is_default_testnet()`. A configured Testnet that keeps the `fast` magic but changes any
/// other key, or takes a magic of its own, has no step heights and no peer minimum; the default
/// Testnet has both, from 527,008; no other network has either.
#[test]
fn the_step_heights_and_the_peer_minimum_share_one_predicate() {
    use super::ycash::{magics, pq_coinbase_peer_min_version};
    use crate::parameters::Magic;

    let build = testnet::Parameters::build;
    let configured = [
        (
            "its own magic",
            build()
                .with_network_magic(Magic([9, 8, 7, 6]))
                .expect("a free magic"),
        ),
        (
            "its own magic and name",
            build()
                .with_network_name("OwnMagic")
                .expect("a valid network name")
                .with_network_magic(Magic([9, 8, 7, 7]))
                .expect("a free magic"),
        ),
        (
            "the fast magic, set",
            build()
                .with_network_magic(magics::TESTNET_FAST)
                .expect("the fast magic"),
        ),
        (
            "name",
            build()
                .with_network_name("Renamed")
                .expect("a valid network name"),
        ),
        ("disable_pow", build().with_disable_pow(true)),
        (
            "slow start interval",
            build().with_slow_start_interval(Height(1)),
        ),
        (
            "max block time start height",
            build().with_max_block_time_start_height(Height(1)),
        ),
    ];
    for (key, builder) in configured {
        // The default magic stays the default magic: only the changed key differs.
        let network = builder
            .to_network()
            .unwrap_or_else(|error| panic!("{key}: {error}"));
        assert_eq!(steps(&network), (None, None), "{key}");
        assert_eq!(pq_coinbase_peer_min_version(&network), None, "{key}");
        for height in [527_007, 527_008, 535_072, 3_200_000] {
            assert_eq!(network.pq_coinbase_step(Height(height)), 0, "{key}");
        }
        // A builder that changes nothing is the default Testnet's value without its compiled
        // step heights, so it is not the default Testnet either.
        assert!(!network.is_default_testnet(), "{key}");
    }

    // A magic set after the heights leaves the configured step heights alone.
    let ordered = build()
        .with_activation_heights(heights(Some(8), Some(8), Some(1_000_000)))
        .expect("a valid schedule")
        .with_network_magic(Magic([9, 8, 7, 6]))
        .expect("a free magic")
        .clear_funding_streams()
        .to_network()
        .expect("valid parameters");
    assert_eq!(steps(&ordered), (Some(8), Some(1_000_000)));
    assert_eq!(pq_coinbase_peer_min_version(&ordered), None);

    let fast = Network::new_default_testnet();
    assert!(fast.is_default_testnet());
    assert_eq!(steps(&fast), (Some(527_008), Some(535_072)));
    assert_eq!(
        pq_coinbase_peer_min_version(&fast),
        Some((270_300, Height(527_008)))
    );

    for network in [
        Network::Mainnet,
        Network::new_ycash_testnet_slow(),
        Network::new_ycash_testnet_legacy(),
        Network::new_regtest(Default::default()),
        regtest(Some(8), Some(9), Some(20)).expect("a valid Regtest schedule"),
    ] {
        assert!(!network.is_default_testnet(), "{network}");
        assert_eq!(pq_coinbase_peer_min_version(&network), None, "{network}");
    }
}

/// The schedule refusals are asked of every network kind's final parameters, the compiled
/// Mainnet parameters included (ycashd asks them "on every network's final parameters"): the
/// Testnet and Regtest builders ask at run time, and Mainnet, which has no builder, is asked
/// here and at build time.
#[test]
fn the_schedule_refusals_hold_on_every_compiled_network() {
    for network in [
        Network::Mainnet,
        Network::new_default_testnet(),
        Network::new_ycash_testnet_slow(),
        Network::new_ycash_testnet_legacy(),
        Network::new_regtest(Default::default()),
    ] {
        assert!(
            testnet::check_pq_coinbase_schedule_of(&network).is_ok(),
            "{network}"
        );
    }
}

/// The build-time check of compiled step heights (`const _` in `parameters::ycash`): each of
/// the refusals fails the build of a Mainnet that breaks it, and Mainnet's own list, with no
/// PQREADY height, admits no step height at all.
#[test]
fn compiled_step_heights_are_held_to_the_schedule_refusals() {
    use crate::parameters::{
        ycash::{compiled_pq_coinbase_schedule_is_valid as valid, MAINNET_ACTIVATION_HEIGHTS},
        NetworkUpgrade::*,
    };
    let mandate_end = Height(2_275_000);
    let h = |height: u32| Some(Height(height));

    // Mainnet as compiled: no PQREADY, so no step 1 and no step 2.
    assert!(valid(MAINNET_ACTIVATION_HEIGHTS, None, None, mandate_end));
    assert!(!valid(
        MAINNET_ACTIVATION_HEIGHTS,
        h(3_300_000),
        None,
        mandate_end
    ));

    // A Mainnet with PQREADY at 3,300,000 and Vault above it, and one with PQREADY collapsed
    // into Vault's height.
    let with_pqready: Vec<_> = MAINNET_ACTIVATION_HEIGHTS
        .iter()
        .copied()
        .chain([(Height(3_300_000), PqReady), (Height(3_400_000), Vault)])
        .collect();
    let collapsed: Vec<_> = MAINNET_ACTIVATION_HEIGHTS
        .iter()
        .copied()
        .chain([(Height(3_300_000), Vault)])
        .collect();
    for list in [&with_pqready, &collapsed] {
        assert!(valid(list, None, None, mandate_end));
        // Step 1 at or above PQREADY.
        assert!(valid(list, h(3_300_000), None, mandate_end));
        assert!(!valid(list, h(3_299_999), None, mandate_end));
        // Step 2 needs step 1, strictly below it.
        assert!(!valid(list, None, h(3_500_000), mandate_end));
        assert!(!valid(list, h(3_300_000), h(3_300_000), mandate_end));
        assert!(valid(list, h(3_300_000), h(3_300_001), mandate_end));
        // Step 2 not below the end of the mandate.
        assert!(!valid(list, h(3_300_000), h(3_300_001), Height(3_300_002)));
        assert!(valid(list, h(3_300_000), h(3_300_001), Height(3_300_001)));
    }

    // Step 2 before the Ycash upgrade (the founders' reward era): refused, and so is a list
    // with no Ycash upgrade.
    let early = [
        (Height(0), Genesis),
        (Height(1), Sapling),
        (Height(2), PqReady),
        (Height(100), Ycash),
    ];
    assert!(!valid(&early, h(2), h(50), Height(5)));
    assert!(valid(&early, h(2), h(100), Height(5)));
    assert!(!valid(&early[..3], h(2), h(100), Height(5)));
}

/// ycashd refuses a step 2 height that still requires the founders' reward of before the Ycash
/// upgrade (`-nuparams` can leave the Ycash upgrade out). kogany cannot reach that state: it
/// reads "Ycash is active" from the upgrade order (`ydf::is_ycash_active`), PQREADY is above
/// Ycash in it, and step 2 is above PQREADY, so the block rule never asks the founders' reward
/// at a step 2 height. The same list is therefore a schedule here; the refusal is carried with
/// ycashd's text for a network whose order would ever differ.
#[test]
fn step2_is_never_under_the_founders_reward() {
    use crate::parameters::ycash::ydf::is_ycash_active;
    // No Ycash upgrade of its own, PQREADY at 2, step 2 well below the first halving.
    let network = regtest_with(heights(Some(2), None, Some(40)), false).expect("a schedule");
    assert!(!network
        .activation_list()
        .values()
        .any(|&upgrade| upgrade == crate::parameters::NetworkUpgrade::Ycash));
    assert_eq!(steps(&network), (Some(2), Some(40)));
    assert!(is_ycash_active(&network, Height(40)));
    assert!(testnet::check_pq_coinbase_schedule_of(&network).is_ok());
}

/// Which scheme is active where (ycashd `IsPQCoinbaseSchemeInactive`): SLH-DSA-SHA2-128s from
/// PQREADY, FN-DSA-512 from the Falcon height with PQREADY active, and never on a network
/// with no Falcon height. A script that is not coinbase-eligible is not "inactive".
#[test]
fn a_scheme_is_inactive_until_its_height() {
    let script = |scheme_op: u8| {
        let mut bytes = vec![0x20];
        bytes.extend([0x11; 32]);
        bytes.extend([scheme_op, 0xc2]);
        transparent::Script::new(&bytes)
    };
    let (slh, falcon, unregistered) = (script(0x51), script(0x52), script(0x53));
    let p2pkh =
        transparent::Address::from_pub_key_hash(crate::parameters::NetworkKind::Regtest, [7; 20])
            .script();
    let with_falcon = |pq_falcon: Option<u32>| {
        regtest_with(
            ConfiguredActivationHeights {
                pq_falcon,
                ..heights(Some(8), None, None)
            },
            false,
        )
        .expect("a schedule")
    };

    // Regtest has no Falcon height unless one is configured.
    let never = with_falcon(None);
    let at_12 = with_falcon(Some(12));
    let at_0 = with_falcon(Some(0));
    for height in [0, 7, 8, 11, 12, 13, 10_000] {
        let pqready = height >= 8;
        let at = Height(height);
        for network in [&never, &at_12, &at_0] {
            assert_eq!(
                network.is_pq_coinbase_scheme_inactive(at, &slh),
                !pqready,
                "{height}"
            );
            // Not coinbase-eligible at all: another rule's business.
            assert!(!network.is_pq_coinbase_scheme_inactive(at, &unregistered));
            assert!(!network.is_pq_coinbase_scheme_inactive(at, &p2pkh));
        }
        assert!(
            never.is_pq_coinbase_scheme_inactive(at, &falcon),
            "{height}"
        );
        assert_eq!(
            at_12.is_pq_coinbase_scheme_inactive(at, &falcon),
            height < 12,
            "{height}"
        );
        // A Falcon height below PQREADY: Falcon follows PQREADY.
        assert_eq!(
            at_0.is_pq_coinbase_scheme_inactive(at, &falcon),
            !pqready,
            "{height}"
        );
    }
    // Mainnet's Falcon height is 0, and it has no PQREADY: both schemes inactive everywhere.
    for script in [&slh, &falcon] {
        assert!(Network::Mainnet.is_pq_coinbase_scheme_inactive(Height(3_200_000), script));
    }
}

/// Regtest reads an unset step 1 as the PQREADY height, a PQREADY collapsed into Vault's height
/// included. Step 2 has no default.
#[test]
fn regtest_step1_defaults_to_the_pqready_height() {
    let network = regtest(Some(8), None, None).expect("valid");
    assert_eq!(steps(&network), (Some(8), None));
    assert_eq!(network.pq_coinbase_step(Height(7)), 0);
    assert_eq!(network.pq_coinbase_step(Height(8)), 1);
    assert_eq!(
        network.pq_coinbase_step(Height(1_000_000)),
        1,
        "step 2 is unset: never"
    );

    // Vault alone: Regtest reads PQREADY at Vault's height, and step 1 with it.
    let vault_only = regtest_with(
        ConfiguredActivationHeights {
            vault: Some(12),
            ..heights(None, None, None)
        },
        true,
    )
    .expect("valid");
    assert_eq!(steps(&vault_only), (Some(12), None));

    // No PQREADY: no step 1.
    assert_eq!(
        steps(&regtest(None, None, None).expect("valid")),
        (None, None)
    );

    // An explicit step 1 above PQREADY wins over the default.
    let later = regtest(Some(8), Some(20), Some(30)).expect("valid");
    assert_eq!(steps(&later), (Some(20), Some(30)));
    for (height, step) in [(8, 0), (19, 0), (20, 1), (29, 1), (30, 2), (31, 2)] {
        assert_eq!(
            later.pq_coinbase_step(Height(height)),
            step,
            "height {height}"
        );
    }

    // The default does not depend on the forced-shielding switch.
    let unshielded = regtest_with(heights(Some(8), None, None), false).expect("valid");
    assert_eq!(steps(&unshielded), (Some(8), None));
    assert!(unshielded.is_regtest());
    assert!(
        network.is_regtest(),
        "turning the shielding rule on leaves Regtest Regtest"
    );
}

/// A configured testnet has no default: an unset step 1 is never, at any height.
#[test]
fn a_configured_testnet_has_no_default_step1() {
    let network = configured_testnet(Some(8), None, None).expect("valid");
    assert_eq!(steps(&network), (None, None));
    assert_eq!(network.pq_coinbase_step(Height(1_000)), 0);

    // A configured testnet with the default magic is the fast profile: its fund mandate ends at
    // 512,417, and a step 2 height is not below it.
    let set = configured_testnet(Some(8), Some(8), Some(600_000)).expect("valid");
    assert_eq!(steps(&set), (Some(8), Some(600_000)));
}

/// The schedule refusals, the same on Regtest and on a configured testnet, with ycashd's texts:
/// step 1 at or above PQREADY; step 2 strictly above step 1; step 2 never without step 1; step 2
/// not below the end of the development-fund mandate.
#[test]
fn schedule_refusals() {
    type Build = fn(Option<u32>, Option<u32>, Option<u32>) -> Result<Network, String>;
    // The end of the fund mandate: 5 on Regtest, 512,417 on the fast profile.
    let builds: [(&str, Build, u32); 2] = [
        ("regtest", regtest, 5),
        ("testnet", configured_testnet, 512_417),
    ];
    for (name, build, mandate_end) in builds {
        let refused = |pqready, step1, step2| {
            build(pqready, step1, step2).expect_err("the schedule is refused")
        };
        // Step 1 below PQREADY, and step 1 without PQREADY.
        assert_eq!(
            refused(Some(8), Some(7), None),
            STEP1_BELOW_PQREADY,
            "{name}"
        );
        assert_eq!(refused(None, Some(7), None), STEP1_BELOW_PQREADY, "{name}");
        // Step 1 at PQREADY's height is the earliest schedule.
        assert!(build(Some(8), Some(8), None).is_ok(), "{name}");
        // Step 2 at or below step 1.
        let high = mandate_end + 100;
        assert_eq!(
            refused(Some(8), Some(high), Some(high)),
            STEP2_NOT_ABOVE_STEP1,
            "{name}"
        );
        assert_eq!(
            refused(Some(8), Some(high), Some(high - 1)),
            STEP2_NOT_ABOVE_STEP1,
            "{name}"
        );
        assert!(build(Some(8), Some(high), Some(high + 1)).is_ok(), "{name}");
        // Step 2 without PQREADY has no step 1 on any network.
        assert_eq!(
            refused(None, None, Some(high)),
            STEP2_WITHOUT_STEP1,
            "{name}"
        );
        // Step 2 below the end of the fund mandate; at it is the earliest schedule.
        assert_eq!(
            refused(Some(2), Some(2), Some(mandate_end - 1)),
            STEP2_BELOW_MANDATE_END,
            "{name}"
        );
        assert!(build(Some(2), Some(2), Some(mandate_end)).is_ok(), "{name}");
    }

    // Step 2 without step 1: refused on a configured testnet. On Regtest the unset step 1 is
    // PQREADY's height, so the same list is a schedule there, unless step 2 is not above it.
    assert_eq!(
        configured_testnet(Some(8), None, Some(600_000)).expect_err("refused"),
        STEP2_WITHOUT_STEP1
    );
    assert_eq!(
        steps(&regtest(Some(8), None, Some(9)).expect("valid")),
        (Some(8), Some(9))
    );
    assert_eq!(
        regtest(Some(8), None, Some(8)).expect_err("refused"),
        STEP2_NOT_ABOVE_STEP1
    );
}

/// The config keys, and that they are written back only when set.
#[test]
fn the_step_heights_are_configured_keys() {
    let configured: ConfiguredActivationHeights = serde_json::from_str(
        r#"{"Canopy": 1, "PQReady": 7, "pq_coinbase_step1_height": 9, "pq_coinbase_step2_height": 20}"#,
    )
    .expect("the keys parse");
    assert_eq!(
        (configured.pq_coinbase_step1, configured.pq_coinbase_step2),
        (Some(9), Some(20))
    );
    let written = serde_json::to_string(&ConfiguredActivationHeights::default()).expect("writes");
    assert!(!written.contains("pq_coinbase"), "{written}");
}

/// A v4 transaction with one transparent output (so the forced-shielding rule would refuse a
/// coinbase spend) or none.
fn spender(transparent_output: bool) -> Transaction {
    Transaction::V4 {
        inputs: Vec::new(),
        outputs: transparent_output
            .then(|| transparent::Output {
                value: Amount::try_from(1).expect("valid"),
                lock_script: transparent::Script::new(&[0x51]),
            })
            .into_iter()
            .collect(),
        lock_time: LockTime::unlocked(),
        expiry_height: Height(0),
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: None,
    }
}

/// The restriction a spending transaction gets: unchanged before step 1, the per-output
/// exemption in the grace period, maturity only from step 2; and maturity only at every height
/// for a transaction without transparent outputs or on a network without the shielding rule.
#[test]
fn the_spend_restriction_follows_the_step() {
    use CoinbaseSpendRestriction::*;

    let network = regtest(Some(8), Some(20), Some(30)).expect("valid");
    for (height, expected) in [
        (8, DisallowCoinbaseSpend),
        (19, DisallowCoinbaseSpend),
        (
            20,
            DisallowCoinbaseSpendUnlessPq {
                spend_height: Height(20),
            },
        ),
        (
            29,
            DisallowCoinbaseSpendUnlessPq {
                spend_height: Height(29),
            },
        ),
        (
            30,
            CheckCoinbaseMaturity {
                spend_height: Height(30),
            },
        ),
        (
            500,
            CheckCoinbaseMaturity {
                spend_height: Height(500),
            },
        ),
    ] {
        assert_eq!(
            spender(true).coinbase_spend_restriction(&network, Height(height)),
            expected,
            "height {height}"
        );
        assert_eq!(
            spender(false).coinbase_spend_restriction(&network, Height(height)),
            CheckCoinbaseMaturity {
                spend_height: Height(height)
            },
            "no transparent output, height {height}"
        );
    }

    // Step 2 unset: the grace period never ends.
    let grace = regtest(Some(8), None, None).expect("valid");
    assert_eq!(
        spender(true).coinbase_spend_restriction(&grace, Height(1_000_000)),
        DisallowCoinbaseSpendUnlessPq {
            spend_height: Height(1_000_000)
        }
    );

    // Regtest without -regtestshieldcoinbase, and Mainnet: unchanged at every height.
    let unshielded = regtest_with(heights(Some(8), Some(20), Some(30)), false).expect("valid");
    for height in [8, 25, 40] {
        assert_eq!(
            spender(true).coinbase_spend_restriction(&unshielded, Height(height)),
            CheckCoinbaseMaturity {
                spend_height: Height(height)
            }
        );
        assert_eq!(
            spender(true).coinbase_spend_restriction(&Network::Mainnet, Height(height)),
            DisallowCoinbaseSpend
        );
    }
}
