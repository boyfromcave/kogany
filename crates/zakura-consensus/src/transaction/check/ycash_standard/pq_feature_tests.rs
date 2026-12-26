// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! The relay refusal of the beta7 post-quantum features below the first-use height (ycash6
//! `PQFeatureRelayRefusal`, `src/test/pq_hooks_tests.cpp`).

use zakura_chain::{
    amount::Amount,
    block::Height,
    parameters::{
        testnet::{self, ConfiguredActivationHeights, RegtestParameters},
        Network, PqFeature,
    },
    transaction::{self, LockTime, Transaction},
    transparent,
};

use super::{
    any_input_opcode, has_pq_bonsai_input_if, mempool_pq_feature_check,
    mempool_pq_feature_check_if, mempool_standard_checks, pq_feature_relay_refusal,
    pq_feature_relay_refusal_if,
};
use crate::transaction::check::{
    pq_multisig_standard::has_pq_multisig_input_if, pq_shared_standard::FORCED_GROUP,
};

const PQREADY: u32 = 8;
const BONSAI: u32 = 12;
const USE: u32 = 30;

const SHARED_NOT_YET: Option<&str> = Some("pq-shared-signature-not-yet");
const MULTISIG_NOT_YET: Option<&str> = Some("pq-multisig-not-yet");
const BONSAI_NOT_YET: Option<&str> = Some("pq-bonsai-not-yet");

thread_local! {
    /// A stand-in for `PqFeature::is_built` in `mempool_pq_feature_check`, on this thread.
    pub(super) static FORCED_BUILT: std::cell::Cell<Option<fn(PqFeature) -> bool>> =
        const { std::cell::Cell::new(None) };
    /// A stand-in for "the forms of Falcon multisig are built" in the relay rules, on this thread.
    pub(super) static FORCED_FORMS: std::cell::Cell<Option<bool>> =
        const { std::cell::Cell::new(None) };
}

fn all(_: PqFeature) -> bool {
    true
}

fn only_bonsai(feature: PqFeature) -> bool {
    feature == PqFeature::Bonsai
}

/// Regtest with PQREADY at 8, Falcon with it, Bonsai at 12 and the first-use height `first_use`.
fn network(first_use: Option<u32>) -> Network {
    Network::new_configured_testnet(
        testnet::Parameters::new_regtest(RegtestParameters {
            activation_heights: ConfiguredActivationHeights {
                overwinter: Some(1),
                sapling: Some(1),
                blossom: Some(1),
                heartwood: Some(1),
                canopy: Some(1),
                pqready: Some(PQREADY),
                pq_falcon: Some(0),
                pq_bonsai: Some(BONSAI),
                pq_features_use: first_use,
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("a valid schedule"),
    )
}

/// `0x20 <keyHash:32> OP_<scheme> OP_CHECKPQSIG`.
fn pqpkh(scheme: u8) -> Vec<u8> {
    let mut script = vec![0x20];
    script.extend([0x11; 32]);
    script.extend([0x50 + scheme, 0xc2]);
    script
}

fn p2pkh() -> Vec<u8> {
    let mut script = vec![0x76, 0xa9, 0x14];
    script.extend([0x22; 20]);
    script.extend([0x88, 0xac]);
    script
}

fn p2sh() -> Vec<u8> {
    let mut script = vec![0xa9, 0x14];
    script.extend([0x22; 20]);
    script.push(0x87);
    script
}

/// A script with `OP_CHECKPQMULTISIG` in it.
fn multisig() -> Vec<u8> {
    vec![0x51, 0xc3]
}

fn push(data: &[u8]) -> Vec<u8> {
    let mut script = vec![u8::try_from(data.len()).expect("a short push")];
    script.extend(data);
    script
}

fn output(script: &[u8]) -> transparent::Output {
    transparent::Output {
        value: Amount::try_from(1_000).expect("valid"),
        lock_script: transparent::Script::new(script),
    }
}

/// A v4 transaction with one input per scriptSig.
fn tx(script_sigs: &[&[u8]]) -> Transaction {
    Transaction::V4 {
        inputs: script_sigs
            .iter()
            .zip(0..)
            .map(|(script_sig, index)| transparent::Input::PrevOut {
                outpoint: transparent::OutPoint {
                    hash: transaction::Hash([7u8; 32]),
                    index,
                },
                unlock_script: transparent::Script::new(script_sig),
                sequence: u32::MAX,
            })
            .collect(),
        outputs: vec![output(&p2pkh())],
        lock_time: LockTime::unlocked(),
        expiry_height: Height(0),
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: None,
    }
}

/// The refusal for a one-input spend of `coin` with `script_sig` in the block at `next`, every
/// feature built.
fn refusal(network: &Network, script_sig: &[u8], coin: &[u8], next: u32) -> Option<&'static str> {
    pq_feature_relay_refusal_if(
        &tx(&[script_sig]),
        &[output(coin)],
        network,
        Height(next),
        all,
    )
}

#[test]
fn a_feature_waits_for_the_first_use_height() {
    let network = network(Some(USE));
    for next in [1, PQREADY, BONSAI, USE - 1] {
        assert_eq!(
            refusal(&network, &[], &pqpkh(3), next),
            BONSAI_NOT_YET,
            "{next}"
        );
        assert_eq!(
            refusal(&network, &[], &multisig(), next),
            MULTISIG_NOT_YET,
            "{next}"
        );
        // The two schemes of PQREADY and a legacy spend are no feature.
        for coin in [pqpkh(1), pqpkh(2), p2pkh(), p2sh()] {
            assert_eq!(refusal(&network, &[], &coin, next), None, "{next}");
        }
    }
    for next in [USE, USE + 1] {
        assert_eq!(refusal(&network, &[], &pqpkh(3), next), None, "{next}");
        assert_eq!(refusal(&network, &[], &multisig(), next), None, "{next}");
    }
}

#[test]
fn without_a_first_use_height_a_feature_waits_for_its_own() {
    let network = network(None);
    assert_eq!(
        refusal(&network, &[], &pqpkh(3), BONSAI - 1),
        BONSAI_NOT_YET
    );
    assert_eq!(refusal(&network, &[], &pqpkh(3), BONSAI), None);
    assert_eq!(
        refusal(&network, &[], &multisig(), PQREADY - 1),
        MULTISIG_NOT_YET
    );
    assert_eq!(refusal(&network, &[], &multisig(), PQREADY), None);
}

#[test]
fn the_reasons_are_asked_in_ycashds_order() {
    let network = network(Some(USE));
    // Both opcodes in one transaction: multisig is named.
    let both = tx(&[&[], &[]]);
    let coins = [output(&pqpkh(3)), output(&multisig())];
    assert_eq!(
        pq_feature_relay_refusal_if(&both, &coins, &network, Height(USE - 1), all),
        MULTISIG_NOT_YET
    );
    // A feature that is not built is not asked.
    assert_eq!(
        pq_feature_relay_refusal_if(&both, &coins, &network, Height(USE - 1), only_bonsai),
        BONSAI_NOT_YET
    );
}

#[test]
fn nothing_is_refused_while_no_feature_is_built() {
    let network = network(Some(USE));
    let both = tx(&[&[], &[]]);
    let coins = [output(&pqpkh(3)), output(&multisig())];
    if !PqFeature::Multisig.is_built() && !PqFeature::Bonsai.is_built() {
        assert_eq!(
            pq_feature_relay_refusal(&both, &coins, &network, Height(USE - 1)),
            None
        );
        assert_eq!(
            mempool_pq_feature_check(&both, &coins, &network, Height(USE - 1)),
            Ok(())
        );
    }
}

#[test]
fn every_script_an_input_runs_is_read() {
    let hit = |op: u8, _: Option<u8>| op == 0xc3;
    let found =
        |script_sig: &[u8], coin: &[u8]| any_input_opcode(&tx(&[script_sig]), &[output(coin)], hit);
    // The scriptSig, the coin's script, and the redeem script of a P2SH coin only.
    assert!(found(&multisig(), &p2pkh()));
    assert!(found(&[], &multisig()));
    assert!(found(&push(&multisig()), &p2sh()));
    assert!(!found(&push(&multisig()), &p2pkh()));
    // The redeem script is the scriptSig's last opcode's data, not an earlier push.
    let mut earlier = push(&multisig());
    earlier.extend(push(&[0x51]));
    assert!(!found(&earlier, &p2sh()));
    earlier.push(0x51);
    assert!(!found(&earlier, &p2sh()));
    // A rest that does not parse counts if it holds either opcode byte.
    assert!(found(&[0x05, 0xc2], &p2pkh()));
    assert!(found(&[], &[0x4c, 0xc3]));
    assert!(!found(&[0x05, 0xac], &p2pkh()));
    assert!(found(&push(&[0x05, 0xc2]), &p2sh()));
    // An input without its coin is not looked at.
    assert!(!any_input_opcode(&tx(&[&multisig()]), &[], hit));
    assert!(any_input_opcode(
        &tx(&[&[], &multisig()]),
        &[output(&p2pkh()), output(&p2pkh())],
        hit
    ));
    assert!(!any_input_opcode(
        &tx(&[&[], &multisig()]),
        &[output(&p2pkh())],
        hit
    ));
}

#[test]
fn bonsai_is_an_op_checkpqsig_not_after_op_1_or_op_2() {
    let bonsai = |coin: &[u8]| has_pq_bonsai_input_if(&tx(&[&[]]), &[output(coin)], all);
    assert!(!bonsai(&pqpkh(1)));
    assert!(!bonsai(&pqpkh(2)));
    assert!(bonsai(&pqpkh(3)));
    assert!(bonsai(&[0xc2]));
    assert!(bonsai(&[0x51, 0x51, 0xc2, 0xc2]));
    assert!(!bonsai(&p2pkh()));
    // Not built: never.
    let none = |_: PqFeature| false;
    assert!(!has_pq_bonsai_input_if(
        &tx(&[&[]]),
        &[output(&pqpkh(3))],
        none
    ));
    assert!(!has_pq_multisig_input_if(
        &tx(&[&[]]),
        &[output(&multisig())],
        none
    ));
    assert!(has_pq_multisig_input_if(
        &tx(&[&[]]),
        &[output(&multisig())],
        all
    ));
}

/// The verifier's error: ycashd's reason under reject code 64, and no score for the peer.
#[test]
fn the_verifiers_error_carries_the_reason_and_no_score() {
    let network = network(Some(USE));
    let check = |coin: &[u8], next: u32| {
        mempool_pq_feature_check_if(&tx(&[&[]]), &[output(coin)], &network, Height(next), all)
    };
    for (coin, reason) in [(pqpkh(3), BONSAI_NOT_YET), (multisig(), MULTISIG_NOT_YET)] {
        let error = check(&coin, USE - 1).expect_err("refused below the first-use height");
        assert_eq!(
            error,
            crate::error::TransactionError::NonStandardTransaction {
                reason: reason.expect("a reason").into()
            }
        );
        assert_eq!(error.mempool_misbehavior_score(), 0);
        assert_eq!(check(&coin, USE), Ok(()));
    }
    assert_eq!(check(&pqpkh(1), USE - 1), Ok(()));
}

/// The verifier's standardness pre-check asks the first use before `AreInputsStandard`: a coin
/// with a script that is not standard is refused for the feature first, as on ycashd.
#[test]
fn the_standardness_precheck_asks_the_first_use_before_the_inputs() {
    use crate::error::TransactionError;

    let network = network(Some(USE));
    let check = |next: u32| {
        mempool_standard_checks(&tx(&[&[]]), &[output(&multisig())], &network, Height(next))
    };
    // This build: no feature, so the input rules answer.
    if !PqFeature::Multisig.is_built() {
        assert_eq!(check(USE - 1), Err(TransactionError::NonStandardInputs));
    }
    FORCED_BUILT.with(|forced| forced.set(Some(all)));
    assert_eq!(
        check(USE - 1),
        Err(TransactionError::NonStandardTransaction {
            reason: "pq-multisig-not-yet".into()
        })
    );
    assert_eq!(check(USE), Err(TransactionError::NonStandardInputs));
    FORCED_BUILT.with(|forced| forced.set(None));
}

/// A shared spend (ycash6 `HasPQSharedGroup`, `policy/pqfeatures.cpp:50`): refused while the
/// feature is not usable for the next block, named before the other two, reject code 64 and no
/// score. The group is a test's stand-in: the consensus rule finds none in this build.
#[test]
fn a_shared_spend_waits_for_the_first_use_height() {
    use crate::error::TransactionError;

    let with_use = network(Some(USE));
    let spend = tx(&[&[], &[]]);
    let coins = [output(&pqpkh(1)), output(&pqpkh(1))];
    let refusal = |network: &Network, next: u32, built: fn(PqFeature) -> bool| {
        pq_feature_relay_refusal_if(&spend, &coins, network, Height(next), built)
    };
    // No group: two coins of a PQREADY scheme are no feature.
    assert_eq!(refusal(&with_use, USE - 1, all), None);

    FORCED_GROUP.with(|forced| forced.set(true));
    for next in [1, PQREADY, BONSAI, USE - 1] {
        assert_eq!(refusal(&with_use, next, all), SHARED_NOT_YET, "{next}");
    }
    for next in [USE, USE + 1] {
        assert_eq!(refusal(&with_use, next, all), None, "{next}");
    }
    // Without a first-use height it waits for PQREADY.
    let without = network(None);
    assert_eq!(refusal(&without, PQREADY - 1, all), SHARED_NOT_YET);
    assert_eq!(refusal(&without, PQREADY, all), None);
    // Not built: not asked. This build's own switch answers the same.
    assert_eq!(refusal(&with_use, USE - 1, only_bonsai), None);
    if !PqFeature::Shared.is_built() {
        assert_eq!(refusal(&with_use, USE - 1, PqFeature::is_built), None);
        assert_eq!(
            mempool_pq_feature_check(&spend, &coins, &with_use, Height(USE - 1)),
            Ok(())
        );
    }
    // Named before multisig and Bonsai.
    let others = [output(&pqpkh(3)), output(&multisig())];
    assert_eq!(
        pq_feature_relay_refusal_if(&spend, &others, &with_use, Height(USE - 1), all),
        SHARED_NOT_YET
    );

    // The verifier's error, alone and before the input rules of the standardness pre-check.
    let shared = TransactionError::NonStandardTransaction {
        reason: "pq-shared-signature-not-yet".into(),
    };
    assert_eq!(shared.mempool_misbehavior_score(), 0);
    assert_eq!(
        mempool_pq_feature_check_if(&spend, &coins, &with_use, Height(USE - 1), all),
        Err(shared.clone())
    );
    assert_eq!(
        mempool_pq_feature_check_if(&spend, &coins, &with_use, Height(USE), all),
        Ok(())
    );
    FORCED_BUILT.with(|forced| forced.set(Some(all)));
    assert_eq!(
        mempool_standard_checks(&spend, &coins, &with_use, Height(USE - 1)),
        Err(shared.clone())
    );
    assert_ne!(
        mempool_standard_checks(&spend, &coins, &with_use, Height(USE)),
        Err(shared)
    );
    FORCED_BUILT.with(|forced| forced.set(None));
    FORCED_GROUP.with(|forced| forced.set(false));
}

/// `f` with the forms of Falcon multisig set to `forms`, on this thread.
fn with_forms<T>(forms: bool, f: impl FnOnce() -> T) -> T {
    FORCED_FORMS.with(|forced| forced.set(Some(forms)));
    let out = f();
    FORCED_FORMS.with(|forced| forced.set(None));
    out
}

/// The forms of Falcon multisig in the relay rules (ycash6 `-pqmultisigforms`): on in this
/// build, as ycash6 `upgrade/pqready` (`PQMultisigFormsBuilt()`, beta7 MS-3). Off, a multisig
/// output is an unknown script, its spend non-standard and `0xc3` no policy sigops; on, the output is
/// `pqmultisig` from the first-use height with the dust of the largest standard spend, a spend
/// with `4k + 1` pushes is standard and costs `20k`.
#[test]
fn the_multisig_forms_follow_their_switch() {
    use super::{are_inputs_standard, is_standard_tx, pq_sig_op_count, solver, RelayPolicy};
    use crate::transaction::check::pq_multisig_standard::{
        dust_threshold_at, PQ_MULTISIG_SIGOP_COST,
    };

    assert!(PqFeature::Multisig.is_built());
    assert!(PqFeature::multisig_forms_built());
    let network = network(Some(USE));
    let mut policy = vec![2u8, 3];
    for b in 1..=3u8 {
        policy.extend([b; 32]);
    }
    let script = [
        &[0x20][..],
        &zakura_chain::transparent::pq_multisig::pq_multisig_policy_hash(&policy),
        &[0x52, 0xc3],
    ]
    .concat();
    let paying = |value: u64| {
        let mut tx = tx(&[&[]]);
        if let Transaction::V4 { outputs, .. } = &mut tx {
            outputs.push(transparent::Output {
                value: Amount::try_from(value).expect("valid"),
                lock_script: transparent::Script::new(&script),
            });
        }
        tx
    };
    let mut script_sig = Vec::new();
    for _ in 0..2 {
        for len in [520usize, 147, 520, 377] {
            let mut item = vec![0x4d];
            item.extend(u16::try_from(len).expect("short").to_le_bytes());
            item.extend(vec![0x5a; len]);
            script_sig.extend(item);
        }
    }
    script_sig.extend([0x4c, u8::try_from(policy.len()).expect("short")]);
    script_sig.extend(&policy);
    let spend = tx(&[&script_sig]);
    let coin = [transparent::Output {
        value: Amount::try_from(100_000).expect("valid"),
        lock_script: transparent::Script::new(&script),
    }];
    let relay = RelayPolicy::default();
    let dust = dust_threshold_at(super::ONE_THIRD_DUST_THRESHOLD_RATE);
    assert_eq!(dust, 2541);

    with_forms(false, || {
        assert!(solver(&coin[0].lock_script).is_none());
        assert!(is_standard_tx(&paying(dust), &network, Height(USE), &relay).is_err());
        assert!(!are_inputs_standard(&spend, &coin, None));
        assert_eq!(pq_sig_op_count(&spend, &coin), 0);
        assert_eq!(super::pq_sig_op_count_script(&[0xc3]), 0);
    });
    with_forms(true, || {
        assert_eq!(
            solver(&coin[0].lock_script).map(|kind| kind.as_str()),
            Some("pqmultisig")
        );
        assert_eq!(
            is_standard_tx(&paying(dust), &network, Height(USE), &relay),
            Ok(())
        );
        assert_eq!(
            is_standard_tx(&paying(dust), &network, Height(USE - 1), &relay),
            Err(super::NonStandardReason::ScriptPubKey)
        );
        assert_eq!(
            is_standard_tx(&paying(dust - 1), &network, Height(USE), &relay),
            Err(super::NonStandardReason::Dust)
        );
        assert!(are_inputs_standard(&spend, &coin, None));
        let mut extra = script_sig.clone();
        extra.push(0x51);
        assert!(!are_inputs_standard(&tx(&[&extra]), &coin, None));
        assert_eq!(pq_sig_op_count(&spend, &coin), 40);
        assert_eq!(
            super::pq_sig_op_count_script(&[0xc3]),
            PQ_MULTISIG_SIGOP_COST
        );
    });
}
