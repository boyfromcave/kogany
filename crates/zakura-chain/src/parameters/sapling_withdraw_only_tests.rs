// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! The Sapling withdraw-only height (PQREADY plan PQ-D8, PQ-D13; ycash6 doc/yugen-node.md
//! "Sapling withdraw-only", cross-line contract rule 5): the four schedule refusals, the
//! compiled Mainnet height, and the height-only predicate.

use crate::{
    block::Height,
    parameters::{testnet, Network},
};

/// The refusals' texts, ycashd's `InitError`s (`ParametersBuilderError` is private to the
/// crate's `network` module, so the tests compare its message).
const WITHOUT_STEP2: &str =
    "The Sapling withdraw-only height requires a post-quantum-only coinbase height (step 2)";
const BELOW_STEP2: &str = "The Sapling withdraw-only height must not be below the post-quantum-only coinbase height (step 2)";
const WITHOUT_YUGEN: &str = "The Sapling withdraw-only height requires Yugen active at or below it";

#[cfg(feature = "ycash")]
use crate::parameters::{network_upgrade::NetworkUpgrade::*, ycash};

fn h(height: u32) -> Option<Height> {
    Some(Height(height))
}

/// Rule 5 on the heights alone: W set and B not; W < B; W set and Y not; W < Y. W = B and
/// W = Y are allowed; no W asks nothing.
#[test]
fn the_four_refusals() {
    let check = |w, b, y| {
        testnet::check_sapling_withdraw_only_schedule(w, b, y).map_err(|error| error.to_string())
    };
    // No W: nothing is asked, whatever the other heights.
    assert_eq!(check(None, None, None), Ok(()));
    assert_eq!(check(None, h(40), None), Ok(()));
    assert_eq!(check(None, None, h(32)), Ok(()));
    // W set and B not.
    assert_eq!(check(h(50), None, h(32)), Err(WITHOUT_STEP2.to_string()));
    // W < B.
    assert_eq!(check(h(39), h(40), h(32)), Err(BELOW_STEP2.to_string()));
    // W set and Y not.
    assert_eq!(check(h(50), h(40), None), Err(WITHOUT_YUGEN.to_string()));
    // W < Y.
    assert_eq!(check(h(47), h(40), h(48)), Err(WITHOUT_YUGEN.to_string()));
    // W = B, W = Y, W above both.
    assert_eq!(check(h(40), h(40), h(32)), Ok(()));
    assert_eq!(check(h(48), h(40), h(48)), Ok(()));
    assert_eq!(check(h(48), h(48), h(48)), Ok(()));
    assert_eq!(check(h(1_000), h(40), h(32)), Ok(()));
}

/// No built-in network but the default (`fast`) Testnet has a withdraw-only height, so the rule
/// is never active there, and the final-parameters check passes.
#[test]
fn no_built_in_network_has_a_height() {
    let _init_guard = zakura_test::init();
    #[cfg(not(feature = "ycash"))]
    let networks = [
        Network::Mainnet,
        Network::new_default_testnet(),
        Network::new_regtest(Default::default()),
    ];
    #[cfg(feature = "ycash")]
    let networks = [
        Network::Mainnet,
        Network::new_ycash_testnet_slow(),
        Network::new_ycash_testnet_legacy(),
        Network::new_regtest(Default::default()),
    ];
    for network in networks {
        assert_eq!(network.sapling_withdraw_only_height(), None, "{network}");
        assert!(!network.is_sapling_withdraw_only_active(Height::MAX));
        assert_eq!(
            testnet::check_sapling_withdraw_only_schedule_of(&network),
            Ok(())
        );
    }
}

/// The compiled-height check Mainnet is held to at build time asks the same refusals.
#[cfg(feature = "ycash")]
#[test]
fn the_compiled_check_asks_the_same_refusals() {
    let valid = ycash::compiled_sapling_withdraw_only_schedule_is_valid;
    let with_yugen = &[
        (Height(0), Genesis),
        (Height(16), Vault),
        (Height(32), Yugen),
    ];
    let without_yugen = &[(Height(0), Genesis), (Height(16), Vault)];
    assert!(valid(without_yugen, None, None));
    assert!(valid(with_yugen, h(40), None));
    assert!(valid(with_yugen, h(40), h(40)));
    assert!(valid(with_yugen, h(32), h(32)));
    assert!(!valid(with_yugen, None, h(50)));
    assert!(!valid(with_yugen, h(40), h(39)));
    assert!(!valid(without_yugen, h(40), h(50)));
    assert!(!valid(with_yugen, h(20), h(31)));
    // Mainnet's compiled height: none.
    assert_eq!(ycash::mainnet::SAPLING_WITHDRAW_ONLY, None);
}

/// On Regtest the height is configured with the step 2 and Yugen heights; the predicate is
/// keyed on it alone (the block at `W - 1` is not under the rule, the block at `W` is).
#[cfg(feature = "yugen")]
#[test]
fn regtest_configures_the_height_and_the_predicate_reads_it_alone() {
    use crate::parameters::testnet::{ConfiguredActivationHeights, Parameters, RegtestParameters};
    let _init_guard = zakura_test::init();
    let regtest = |yugen: Option<u32>, step2: Option<u32>, w: Option<u32>| {
        Parameters::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            vault: Some(16),
            yugen,
            pq_coinbase_step2: step2,
            sapling_withdraw_only: w,
            ..Default::default()
        }))
    };
    let network =
        Network::new_configured_testnet(regtest(Some(32), Some(40), Some(50)).expect("accepted"));
    assert_eq!(network.sapling_withdraw_only_height(), h(50));
    assert!(!network.is_sapling_withdraw_only_active(Height(49)));
    assert!(network.is_sapling_withdraw_only_active(Height(50)));
    assert!(network.is_sapling_withdraw_only_active(Height(51)));

    assert_eq!(
        regtest(Some(32), None, Some(50))
            .map(|_| ())
            .map_err(|error| error.to_string()),
        Err(WITHOUT_STEP2.to_string())
    );
    assert_eq!(
        regtest(Some(32), Some(40), Some(39))
            .map(|_| ())
            .map_err(|error| error.to_string()),
        Err(BELOW_STEP2.to_string())
    );
    assert_eq!(
        regtest(None, Some(40), Some(50))
            .map(|_| ())
            .map_err(|error| error.to_string()),
        Err(WITHOUT_YUGEN.to_string())
    );
    assert_eq!(
        regtest(Some(64), Some(40), Some(50))
            .map(|_| ())
            .map_err(|error| error.to_string()),
        Err(WITHOUT_YUGEN.to_string())
    );
    assert!(regtest(Some(48), Some(40), Some(48)).is_ok());
    assert!(regtest(Some(32), Some(40), Some(40)).is_ok());
}

/// A Zcash build has no such height and refuses one.
#[cfg(not(feature = "ycash"))]
#[test]
fn a_zcash_build_refuses_a_height() {
    use crate::parameters::testnet::{ConfiguredActivationHeights, Parameters};
    let result = Parameters::build().with_activation_heights(ConfiguredActivationHeights {
        sapling_withdraw_only: Some(50),
        ..Default::default()
    });
    assert!(result.is_err());
}

/// The default (`fast`) Testnet compiles W = 536,224 (ycash6 `CTestNetFastParams`
/// `nSaplingWithdrawOnlyHeight`); the predicate turns on at W, not at W - 1. A configured Testnet
/// never inherits it (PQ-D29), with no activation-height map, overlaid or replaced, and so is
/// not compatible with the default Testnet's peers.
#[cfg(feature = "ycash")]
#[test]
fn only_the_fast_testnet_has_a_height() {
    use crate::parameters::testnet::{ConfiguredActivationHeights, Parameters};
    let _init_guard = zakura_test::init();
    assert_eq!(ycash::testnet::SAPLING_WITHDRAW_ONLY_FAST, Height(536_224));
    let fast = Network::new_default_testnet();
    assert_eq!(fast.sapling_withdraw_only_height(), h(536_224));
    assert!(!fast.is_sapling_withdraw_only_active(Height(536_223)));
    assert!(fast.is_sapling_withdraw_only_active(Height(536_224)));
    // At or above step 2 and Yugen (rule 5), and above the network's highest checkpoint
    // (cross-line contract rule 1).
    assert!(fast.checkpoint_list().max_height() < Height(536_224));
    assert!(fast.sapling_withdraw_only_height() >= fast.pq_coinbase_step2_height());
    assert!(ycash::testnet::SAPLING_WITHDRAW_ONLY_FAST >= ycash::testnet::YUGEN_FAST);

    let builder = || {
        Parameters::build()
            .with_network_name("ConfiguredTestnet")
            .expect("a valid network name")
    };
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
        assert!(!network.is_default_testnet());
        assert_eq!(network.sapling_withdraw_only_height(), None);
    }
}

/// In a `yugen` build the default Testnet's final parameters pass the four refusals (its
/// compiled list schedules Yugen at 513,488, below W).
#[cfg(feature = "yugen")]
#[test]
fn the_fast_testnet_schedule_passes_the_refusals() {
    let _init_guard = zakura_test::init();
    assert_eq!(
        testnet::check_sapling_withdraw_only_schedule_of(&Network::new_default_testnet()),
        Ok(())
    );
}

/// Cross-line contract rule 1: a checkpoint-verified block is not examined by any transaction
/// rule, so on every network with a withdraw-only height the highest checkpoint is below it
/// (neither line adds a checkpoint at or above W unless the other adds the same one). The
/// default (`fast`) Testnet is the one built-in network that sets W (536,224).
#[test]
fn checkpoints_stay_below_the_withdraw_only_height() {
    let _init_guard = zakura_test::init();
    #[allow(unused_mut)]
    let mut networks = vec![
        Network::Mainnet,
        Network::new_default_testnet(),
        Network::new_regtest(Default::default()),
    ];
    #[cfg(feature = "ycash")]
    networks.extend([
        Network::new_ycash_testnet_slow(),
        Network::new_ycash_testnet_legacy(),
    ]);
    #[cfg(feature = "yugen")]
    networks.push(Network::new_regtest(
        crate::parameters::testnet::RegtestParameters::from(
            crate::parameters::testnet::ConfiguredActivationHeights {
                overwinter: Some(1),
                sapling: Some(1),
                blossom: Some(1),
                heartwood: Some(1),
                canopy: Some(1),
                vault: Some(16),
                yugen: Some(32),
                pq_coinbase_step2: Some(40),
                sapling_withdraw_only: Some(50),
                ..Default::default()
            },
        ),
    ));
    for network in networks {
        if let Some(withdraw_only) = network.sapling_withdraw_only_height() {
            let highest = network.checkpoint_list().max_height();
            assert!(
                highest < withdraw_only,
                "{network}: checkpoint at {highest:?}, withdraw-only height {withdraw_only:?}"
            );
        }
    }
}
