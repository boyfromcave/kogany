// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! The coinbase-eligible script predicate: each registered scheme, an unregistered one, wrong
//! lengths, the legacy shapes, a scheme registered by the test, and agreement with the registry.

use super::{eligible_scheme, is_registered_scheme, OP_CHECKPQSIG};
#[cfg(feature = "ycash")]
use super::{is_plain_scheme_if, SCHEME_BONSAI};
#[cfg(feature = "ycash")]
use crate::parameters::{
    testnet::{ConfiguredActivationHeights, RegtestParameters},
    PqFeature,
};
#[cfg(feature = "ycash")]
use crate::transparent::CoinbaseSpendRestriction;
use crate::{block::Height, parameters::Network, transparent::Script};

/// The PQREADY and Bonsai heights of `bonsai_regtest`.
const PQREADY: u32 = 10;
const BONSAI: u32 = 20;

/// A regtest with PQREADY at [`PQREADY`] and a Bonsai height at [`BONSAI`]. Only a `ycash` build
/// accepts these heights.
#[cfg(feature = "ycash")]
fn bonsai_regtest() -> Network {
    Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        pqready: Some(PQREADY),
        pq_bonsai: Some(BONSAI),
        // Policy only: eligibility must not wait for it.
        pq_features_use: Some(BONSAI + 20),
        ..Default::default()
    }))
}

/// `0x20 <hash:32> <scheme_op> OP_CHECKPQSIG` with a hash of `hash_len` bytes of 0x11.
fn pqpkh(hash_len: u8, scheme_op: u8) -> Vec<u8> {
    let mut script = vec![hash_len];
    script.extend(std::iter::repeat_n(0x11, usize::from(hash_len)));
    script.extend([scheme_op, OP_CHECKPQSIG]);
    script
}

/// The predicate's answer, which for a registry scheme no network and no height changes.
fn eligible(script: &[u8]) -> bool {
    #[cfg(feature = "ycash")]
    let networks = [Network::Mainnet, bonsai_regtest()];
    #[cfg(not(feature = "ycash"))]
    let networks = [Network::Mainnet];
    let answers: Vec<bool> = networks
        .iter()
        .flat_map(|network| {
            [0, PQREADY, BONSAI - 1, BONSAI, u32::MAX]
                .map(|height| Script::new(script).is_pq_coinbase_eligible(network, Height(height)))
        })
        .collect();
    assert!(
        answers.iter().all(|answer| *answer == answers[0]),
        "{answers:?}"
    );
    answers[0]
}

/// Every scheme number a TX_PQPKH can push is eligible exactly when the registry knows it, and
/// the registry is the node's (`kogany_vault::template::is_known_pq_scheme`): the rule lists no
/// scheme of its own.
#[test]
fn the_predicate_agrees_with_the_registry_for_every_scheme_number() {
    for scheme in 1u8..=16 {
        let script = pqpkh(32, 0x50 + scheme);
        // Bonsai (3) depends on the height: `bonsai_is_eligible_from_its_height`.
        if cfg!(feature = "ycash") && scheme == 3 {
            continue;
        }
        assert_eq!(
            eligible(&script),
            is_registered_scheme(scheme),
            "scheme {scheme}"
        );
        assert_eq!(
            eligible_scheme(&script, is_registered_scheme),
            is_registered_scheme(scheme).then_some(scheme)
        );
    }
}

/// SLH-DSA-SHA2-128s (1) and FN-DSA-512 (2) are the registered schemes of a `ycash` build; a
/// Zcash build registers none, so nothing is eligible there.
#[test]
fn each_registered_scheme_is_eligible() {
    for scheme_op in [0x51, 0x52] {
        assert_eq!(eligible(&pqpkh(32, scheme_op)), cfg!(feature = "ycash"));
    }
}

/// In a `ycash` build the shape is the one the rest of the node calls TX_PQPKH: the script
/// `pq_key_script` builds, the one `Script::pq_key_id` matches.
#[cfg(feature = "ycash")]
#[test]
fn the_shape_is_the_nodes_tx_pqpkh() {
    use kogany_vault::{
        bytes::{Hash32, PqOwner},
        template::{PQ_SCHEME_FN_DSA_512, PQ_SCHEME_SLH_DSA_SHA2_128S},
    };
    use kogany_yellowback::codecs::script::pq_key_script;

    for scheme in [PQ_SCHEME_SLH_DSA_SHA2_128S, PQ_SCHEME_FN_DSA_512] {
        let owner = PqOwner {
            scheme,
            hash: Hash32([0x11; 32]),
        };
        let script = pq_key_script(&owner).expect("a registered scheme has a script");
        assert_eq!(script, pqpkh(32, 0x50 + scheme));
        assert!(eligible(&script));
        assert!(Script::new(&script).pq_key_id().is_some());
    }
}

#[test]
fn an_unregistered_scheme_is_not_eligible() {
    // Scheme numbers 4..16: a shape match, no registered scheme (3 is Bonsai in a `ycash`
    // build, eligible from its height).
    let first = if cfg!(feature = "ycash") { 0x54 } else { 0x53 };
    for scheme_op in first..=0x60 {
        assert!(!eligible(&pqpkh(32, scheme_op)), "opcode {scheme_op:#x}");
    }
    // Not a small-integer opcode 1..16 at all: OP_0, OP_1NEGATE, OP_RESERVED, OP_NOP, a one-byte
    // push length.
    for scheme_op in [0x00, 0x4f, 0x50, 0x61, 0x01] {
        assert!(!eligible(&pqpkh(32, scheme_op)), "opcode {scheme_op:#x}");
        assert_eq!(eligible_scheme(&pqpkh(32, scheme_op), |_| true), None);
    }
}

#[test]
fn a_wrong_length_is_not_eligible() {
    // A 31- or 33-byte key hash, under an honest push length.
    assert!(!eligible(&pqpkh(31, 0x51)));
    assert!(!eligible(&pqpkh(33, 0x51)));
    // A push length that disagrees with the bytes that follow.
    let mut lying = pqpkh(32, 0x51);
    lying[0] = 0x21;
    assert!(!eligible(&lying));
    // A byte more, a byte less, at either end.
    let good = pqpkh(32, 0x51);
    let mut longer = good.clone();
    longer.push(0x61);
    assert!(!eligible(&longer));
    let mut prefixed = vec![0x61];
    prefixed.extend(&good);
    assert!(!eligible(&prefixed));
    assert!(!eligible(&good[..good.len() - 1]));
    assert!(!eligible(&good[1..]));
    // Another opcode where OP_CHECKPQSIG stands.
    let mut checksig = good.clone();
    *checksig.last_mut().expect("non-empty") = 0xac;
    assert!(!eligible(&checksig));
    assert!(!eligible(&[]));
    for script in [&good, &lying, &longer, &prefixed, &checksig] {
        // The shape, not the registry, refuses the malformed ones.
        assert_eq!(eligible_scheme(script, |_| true).is_some(), script == &good,);
    }
}

#[test]
fn the_legacy_shapes_are_not_eligible() {
    let mut p2pkh = vec![0x76, 0xa9, 0x14];
    p2pkh.extend([0x22; 20]);
    p2pkh.extend([0x88, 0xac]);
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend([0x22; 20]);
    p2sh.push(0x87);
    let mut p2pk = vec![33, 0x02];
    p2pk.extend([0x22; 32]);
    p2pk.push(0xac);
    let op_return = vec![0x6a, 0x04, 1, 2, 3, 4];
    for script in [p2pkh, p2sh, p2pk, op_return] {
        assert!(!eligible(&script));
        assert_eq!(eligible_scheme(&script, |_| true), None);
    }
}

/// A scheme registered after this rule was written qualifies with no change to the rule: the
/// test registers scheme 3 and the same predicate accepts it.
#[test]
fn a_newly_registered_scheme_qualifies_without_a_rule_change() {
    let with_scheme_3 = |scheme: u8| is_registered_scheme(scheme) || scheme == 3;
    let script = pqpkh(32, 0x53);
    assert_eq!(eligible_scheme(&script, is_registered_scheme), None);
    assert_eq!(eligible_scheme(&script, with_scheme_3), Some(3));
    assert_eq!(eligible_scheme(&pqpkh(32, 0x54), with_scheme_3), None);
}

/// Bonsai is built (ycash6 `pq::BonsaiBuilt()`): scheme 3 is eligible from the network's Bonsai
/// height, never on a network without one (mainnet), and an eligible Bonsai script is no
/// "inactive scheme".
#[cfg(feature = "ycash")]
#[test]
fn bonsai_is_eligible_from_its_height() {
    assert!(PqFeature::Bonsai.is_built());
    let script = Script::new(&pqpkh(32, 0x50 + SCHEME_BONSAI));
    for height in [0, PQREADY, BONSAI - 1, BONSAI, BONSAI + 1, u32::MAX] {
        assert!(!script.is_pq_coinbase_eligible(&Network::Mainnet, Height(height)));
        assert_eq!(
            script.is_pq_coinbase_eligible(&bonsai_regtest(), Height(height)),
            height >= BONSAI,
            "{height}"
        );
        assert!(!bonsai_regtest().is_pq_coinbase_scheme_inactive(Height(height), &script));
    }
}

/// With Bonsai built, scheme 3 is eligible exactly from the network's Bonsai height (ycash6
/// `IsPQCoinbaseScript`), and an eligible Bonsai script is never an inactive one (ycash6
/// `IsPQCoinbaseSchemeInactive`). A network without the height never has it; the registry
/// schemes do not depend on the switch.
#[cfg(feature = "ycash")]
#[test]
fn bonsai_is_eligible_from_its_height_once_built() {
    let all: fn(PqFeature) -> bool = |_| true;
    let none: fn(PqFeature) -> bool = |_| false;
    let network = bonsai_regtest();
    let script = Script::new(&pqpkh(32, 0x50 + SCHEME_BONSAI));
    for height in [0, PQREADY, BONSAI - 1, BONSAI, BONSAI + 1, u32::MAX] {
        let at = Height(height);
        assert_eq!(
            is_plain_scheme_if(&network, at, SCHEME_BONSAI, all),
            height >= BONSAI,
            "{height}"
        );
        assert!(!is_plain_scheme_if(&network, at, SCHEME_BONSAI, none));
        assert!(!is_plain_scheme_if(
            &Network::Mainnet,
            at,
            SCHEME_BONSAI,
            all
        ));
        assert!(!network.is_pq_coinbase_scheme_inactive_if(at, &script, all));
        for scheme in [1, 2] {
            assert_eq!(
                is_plain_scheme_if(&network, at, scheme, all),
                is_plain_scheme_if(&network, at, scheme, none)
            );
        }
    }
}

/// The grace period's exemption is judged at the spending height (ycash6 `main.cpp`,
/// `IsPQCoinbaseScript(params, nSpendHeight, script)`): a Bonsai coinbase coin is exempt from
/// the Bonsai height and refused below it; a registry scheme at every height.
#[cfg(feature = "ycash")]
#[test]
fn the_exemption_is_judged_at_the_spending_height() {
    let all: fn(PqFeature) -> bool = |_| true;
    let none: fn(PqFeature) -> bool = |_| false;
    let network = bonsai_regtest();
    let bonsai = Script::new(&pqpkh(32, 0x50 + SCHEME_BONSAI));
    let registered = Script::new(&pqpkh(32, 0x51));
    for height in [BONSAI - 1, BONSAI, BONSAI + 5] {
        let spend_height = Height(height);
        let undecided = CoinbaseSpendRestriction::DisallowCoinbaseSpendUnlessPq { spend_height };
        let exempt = CoinbaseSpendRestriction::CheckCoinbaseMaturity { spend_height };
        let refused = CoinbaseSpendRestriction::DisallowCoinbaseSpend;
        assert_eq!(
            network.pq_coinbase_spend_restriction_if(undecided, &bonsai, all),
            if height >= BONSAI { exempt } else { refused },
            "{height}"
        );
        assert_eq!(
            network.pq_coinbase_spend_restriction_if(undecided, &bonsai, none),
            refused
        );
        assert_eq!(
            network.pq_coinbase_spend_restriction(undecided, &bonsai),
            if height >= BONSAI { exempt } else { refused }
        );
        for built in [all, none] {
            assert_eq!(
                network.pq_coinbase_spend_restriction_if(undecided, &registered, built),
                exempt
            );
        }
    }
}

/// ycash6 `pq_hooks_tests.cpp`, `bonsai_coinbase_list`, the "unusable" lines: PQREADY 10, a
/// Falcon height of 0, Bonsai 16, first use 18. A Bonsai script is unusable below the first-use
/// height, and at every height on a network with no Bonsai height; a registry scheme and any
/// other script do not depend on Bonsai.
#[cfg(feature = "ycash")]
#[test]
fn a_bonsai_script_is_unusable_until_the_first_use_height() {
    let all: fn(PqFeature) -> bool = |_| true;
    let none: fn(PqFeature) -> bool = |_| false;
    let schedule = |pq_bonsai: Option<u32>| {
        Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            pqready: Some(10),
            pq_falcon: Some(0),
            pq_bonsai,
            pq_features_use: Some(18),
            ..Default::default()
        }))
    };
    let (p, q) = (schedule(Some(16)), schedule(None));
    let bonsai = Script::new(&pqpkh(32, 0x50 + SCHEME_BONSAI));
    let falcon = Script::new(&pqpkh(32, 0x52));
    let mut longer = pqpkh(32, 0x50 + SCHEME_BONSAI);
    longer.push(0x61);
    for height in 9..=20 {
        let at = Height(height);
        assert!(!p.is_pq_coinbase_scheme_inactive_if(at, &bonsai, all));
        assert_eq!(
            p.is_pq_coinbase_scheme_unusable_if(at, &bonsai, all),
            height < 18,
            "{height}"
        );
        assert!(!p.is_pq_coinbase_scheme_unusable_if(at, &Script::new(&longer), all));
        assert!(!p.is_pq_coinbase_scheme_unusable_if(at, &Script::new(&[0x51]), all));
        assert!(q.is_pq_coinbase_scheme_unusable_if(at, &bonsai, all));
        for built in [all, none] {
            assert_eq!(
                p.is_pq_coinbase_scheme_unusable_if(at, &falcon, built),
                height < 10
            );
        }
        // Not built: an ordinary script, as "inactive" says. Built (this build): unusable
        // below the first-use height.
        assert!(!p.is_pq_coinbase_scheme_unusable_if(at, &bonsai, none));
        assert_eq!(p.is_pq_coinbase_scheme_unusable(at, &bonsai), height < 18);
    }
}
