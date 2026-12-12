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

/// No public network has a step height: Mainnet and every built-in testnet enforce neither
/// step at any height.
#[test]
fn no_public_network_has_a_step_height() {
    let networks = [
        Network::Mainnet,
        Network::new_default_testnet(),
        Network::new_ycash_testnet_slow(),
        Network::new_regtest(Default::default()),
    ];
    for network in networks {
        assert_eq!(steps(&network), (None, None), "{network}");
        for height in [0, 1, 510_400, 3_200_000, u32::MAX / 2] {
            assert_eq!(network.pq_coinbase_step(Height(height)), 0, "{network}");
        }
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
