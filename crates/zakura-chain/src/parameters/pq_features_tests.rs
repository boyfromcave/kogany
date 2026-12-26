// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! The post-quantum features of beta7: their heights, consensus against first use, the refusals
//! and the peer minimum (ycash6 `src/test/pq_features_tests.cpp`).

use crate::{
    block::Height,
    parameters::{
        testnet::{self, ConfiguredActivationHeights, Parameters, RegtestParameters},
        ycash::{self, compiled_pq_features_height_is_valid, peer_minimums, PeerMinimum},
        Network, PqFeature,
    },
};

const BONSAI_WITHOUT_PQREADY: &str = "The Bonsai height requires PQREADY active at or below it";
const USE_WITHOUT_PQREADY: &str =
    "The first-use height of the post-quantum features requires PQREADY active at or below it";
const OUT_OF_RANGE: &str = "pq_bonsai_height, pq_features_use_height and pq_features_protocol_version must be at most 2147483647";

fn all(_: PqFeature) -> bool {
    true
}
fn none(_: PqFeature) -> bool {
    false
}
fn h(height: u32) -> Option<Height> {
    Some(Height(height))
}

fn schedule(
    pqready: Option<u32>,
    falcon: Option<u32>,
    bonsai: Option<u32>,
    first_use: Option<u32>,
    version: Option<u32>,
) -> ConfiguredActivationHeights {
    ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        pqready,
        pq_falcon: falcon,
        pq_bonsai: bonsai,
        pq_features_use: first_use,
        pq_features_protocol_version: version,
        ..Default::default()
    }
}

fn regtest(heights: ConfiguredActivationHeights) -> Result<Network, String> {
    Parameters::new_regtest(RegtestParameters::from(heights))
        .map(Network::new_configured_testnet)
        .map_err(|error| error.to_string())
}

#[test]
fn each_feature_has_its_height_and_first_use_moves_usable_alone() {
    let _init_guard = zakura_test::init();
    let network = |falcon, bonsai, first_use| {
        regtest(schedule(
            Some(200),
            falcon,
            bonsai,
            first_use,
            Some(270_400),
        ))
        .expect("a valid schedule")
    };
    let scheduled = network(Some(210), Some(220), None);
    assert_eq!(scheduled.pq_feature_height(PqFeature::Shared), h(200));
    assert_eq!(scheduled.pq_feature_height(PqFeature::Multisig), h(210));
    assert_eq!(scheduled.pq_feature_height(PqFeature::Bonsai), h(220));
    // Falcon from height 0, as on the public networks: multisig has PQREADY's height.
    let public_like = network(Some(0), None, None);
    assert_eq!(public_like.pq_feature_height(PqFeature::Multisig), h(200));
    assert_eq!(public_like.pq_feature_height(PqFeature::Bonsai), None);
    let no_falcon = network(None, Some(200), None);
    assert_eq!(no_falcon.pq_feature_height(PqFeature::Multisig), None);
    let no_pqready = regtest(schedule(None, Some(0), None, None, None)).expect("valid");
    for feature in PqFeature::ALL {
        assert_eq!(no_pqready.pq_feature_height(feature), None);
        assert!(!no_pqready.is_pq_feature_active_if(feature, Height::MAX, all));
    }

    for first_use in [None, Some(215), Some(500)] {
        let network = network(Some(210), Some(220), first_use);
        assert_eq!(network.pq_features_use_height(), first_use.map(Height));
        for feature in PqFeature::ALL {
            let from = network.pq_feature_height(feature).expect("scheduled").0;
            for height in [from - 1, from, from + 1, 214, 215, 499, 500] {
                let at = Height(height);
                let active = height >= from;
                let usable = active && first_use.is_none_or(|first_use| height >= first_use);
                let what = format!("{feature:?} at {height}, first use {first_use:?}");
                assert_eq!(
                    network.is_pq_feature_active_if(feature, at, all),
                    active,
                    "{what}"
                );
                assert_eq!(
                    network.is_pq_feature_usable_if(feature, at, all),
                    usable,
                    "{what}"
                );
                assert!(
                    !network.is_pq_feature_active_if(feature, at, none),
                    "{what}"
                );
                assert!(
                    !network.is_pq_feature_usable_if(feature, at, none),
                    "{what}"
                );
                assert_eq!(
                    network.is_pq_feature_active(feature, at),
                    feature.is_built() && active,
                    "{what}"
                );
                assert_eq!(
                    network.is_pq_feature_usable(feature, at),
                    feature.is_built() && usable,
                    "{what}"
                );
            }
        }
        for height in [199, 200, 219, 220, 499, 500] {
            assert_eq!(network.is_pq_bonsai_active(Height(height)), height >= 220);
        }
    }
}

/// The switches are ycash6 `upgrade/pqready`'s (beta7 BZ-3, MS-3): shared signatures, Falcon
/// multisig with its relay forms, and Bonsai are built; Bonsai is active on the fast testnet from
/// 510400 (ycash6 `CTestNetFastParams` `pqBonsaiHeight`).
#[test]
fn the_switches_are_ycash6s() {
    let _init_guard = zakura_test::init();
    assert!(PqFeature::Shared.is_built());
    assert!(PqFeature::Multisig.is_built());
    assert!(PqFeature::Bonsai.is_built());
    assert!(PqFeature::multisig_forms_built());
    let fast = Network::new_default_testnet();
    let from = fast
        .pq_feature_height(PqFeature::Shared)
        .expect("shared signatures have a height on the fast testnet");
    assert!(fast.is_pq_feature_active(PqFeature::Shared, from));
    assert!(!fast.is_pq_feature_active(PqFeature::Shared, (from - 1).expect("above genesis")));
    assert!(fast.is_pq_feature_usable(PqFeature::Shared, Height::MAX));
}

/// Bonsai on the fast testnet from 510400, as ycash6; never on mainnet or the slow testnet.
#[test]
fn bonsai_heights_are_ycash6s() {
    let _init_guard = zakura_test::init();
    let fast = Network::new_default_testnet();
    assert_eq!(fast.pq_bonsai_height(), Some(Height(510_400)));
    assert_eq!(
        fast.pq_feature_height(PqFeature::Bonsai),
        Some(Height(510_400))
    );
    assert!(fast.is_pq_feature_active(PqFeature::Bonsai, Height(510_400)));
    assert!(!fast.is_pq_feature_active(PqFeature::Bonsai, Height(510_399)));
    for network in [Network::Mainnet, Network::new_ycash_testnet_slow()] {
        assert_eq!(network.pq_bonsai_height(), None);
        assert_eq!(network.pq_feature_height(PqFeature::Bonsai), None);
        assert!(!network.is_pq_feature_active(PqFeature::Bonsai, Height::MAX));
    }
}

/// The fast testnet has its compiled values, 270400 among them; no other network has any of the
/// three.
#[test]
fn only_the_fast_testnet_has_compiled_parameters() {
    let _init_guard = zakura_test::init();
    let values = |network: &Network| {
        (
            network.pq_bonsai_height(),
            network.pq_features_use_height(),
            network.pq_features_protocol_version(),
        )
    };
    let fast = Network::new_default_testnet();
    assert_eq!(
        values(&fast),
        (
            ycash::testnet::PQ_BONSAI_FAST,
            ycash::testnet::PQ_FEATURES_USE_HEIGHT_FAST,
            270_400
        )
    );
    assert_eq!(testnet::check_pq_features_schedule_of(&fast), Ok(()));
    for network in [
        Network::Mainnet,
        Network::new_ycash_testnet_slow(),
        Network::new_ycash_testnet_legacy(),
        Network::new_regtest(Default::default()),
        // A configured Testnet never inherits the fast testnet's.
        Parameters::build()
            .with_disable_pow(true)
            .to_network()
            .expect("valid parameters"),
    ] {
        assert_eq!(values(&network), (None, None, 0), "{network}");
        assert_eq!(peer_minimums(&network).count(), 0, "{network}");
        assert!(!network.is_pq_bonsai_active(Height::MAX), "{network}");
        assert_eq!(testnet::check_pq_features_schedule_of(&network), Ok(()));
    }
}

#[test]
fn schedule_refusals() {
    let _init_guard = zakura_test::init();
    let refusal = |heights| regtest(heights).expect_err("refused");
    for accepted in [
        schedule(Some(200), None, Some(200), Some(200), Some(270_400)),
        schedule(Some(200), None, Some(200), Some(0), Some(270_400)),
        schedule(None, None, None, Some(0), Some(0)),
        // PQREADY with Vault, or implied by it, has no height of its own.
        ConfiguredActivationHeights {
            vault: Some(200),
            ..schedule(None, None, Some(200), Some(200), None)
        },
    ] {
        regtest(accepted).unwrap_or_else(|error| panic!("{accepted:?}: {error}"));
    }
    for (pqready, bonsai) in [(Some(200), 199), (Some(200), 0), (None, 200)] {
        // Bonsai is asked first.
        for first_use in [None, Some(1)] {
            assert_eq!(
                refusal(schedule(pqready, None, Some(bonsai), first_use, None)),
                BONSAI_WITHOUT_PQREADY
            );
        }
    }
    for (pqready, first_use) in [(Some(200), 199), (Some(200), 1), (None, 200)] {
        assert_eq!(
            refusal(schedule(pqready, None, None, Some(first_use), None)),
            USE_WITHOUT_PQREADY
        );
    }
    // ycashd reads the three as int32.
    let max = Height::MAX.0;
    regtest(schedule(Some(200), None, Some(max), Some(max), Some(max))).expect("in range");
    for (bonsai, first_use, version) in [
        (Some(max + 1), None, None),
        (None, Some(max + 1), None),
        (None, None, Some(max + 1)),
    ] {
        assert_eq!(
            refusal(schedule(Some(200), None, bonsai, first_use, version)),
            OUT_OF_RANGE
        );
    }

    // The compiled heights are asked the same at build time.
    let valid = compiled_pq_features_height_is_valid;
    assert!(valid(None, None) && valid(h(200), None));
    assert!(valid(h(200), h(200)) && valid(h(200), h(201)));
    assert!(!valid(h(200), h(199)) && !valid(None, h(200)));
}

/// The builder of a configured Testnet asks the refusals too (its config refuses the keys before).
#[test]
fn a_testnet_builder_asks_the_refusals() {
    let _init_guard = zakura_test::init();
    let build = |first_use| {
        Parameters::build()
            .with_activation_heights(schedule(Some(200), None, None, first_use, None))
            .expect("in range")
            .clear_funding_streams()
            .to_network()
            .map_err(|error| error.to_string())
    };
    build(Some(200)).expect("a valid schedule");
    assert_eq!(build(Some(199)).expect_err("refused"), USE_WITHOUT_PQREADY);
}

/// The features' minimum starts at the tip below the first-use height, step 1's at its own tip;
/// without a first-use height the version is advertised and asked of nobody.
#[test]
fn peer_minimums_are_a_version_and_a_first_tip() {
    let _init_guard = zakura_test::init();
    let minimums = |network: &Network| peer_minimums(network).collect::<Vec<_>>();
    let features = |version, from_tip| PeerMinimum { version, from_tip };
    assert_eq!(
        minimums(&Network::new_default_testnet()),
        [
            features(270_300, h(ycash::testnet::PQ_COINBASE_STEP1_FAST.0)),
            features(
                270_400,
                ycash::testnet::PQ_FEATURES_USE_HEIGHT_FAST.map(|height| Height(height.0 - 1))
            )
        ]
    );
    let network = |first_use, version| {
        regtest(schedule(Some(1), None, None, first_use, version)).expect("a valid schedule")
    };
    assert_eq!(
        minimums(&network(Some(400), Some(270_400))),
        [features(270_400, h(399))]
    );
    assert_eq!(
        minimums(&network(Some(1), Some(270_400))),
        [features(270_400, h(0))]
    );
    assert_eq!(
        minimums(&network(None, Some(270_400))),
        [features(270_400, None)]
    );
    assert_eq!(minimums(&network(Some(400), None)), []);
}
