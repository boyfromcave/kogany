// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! PQ coinbase step 2 (pqready plan PQ-D5, PQ-D11, PQ-D12, R-16): what a coinbase may pay from
//! the step 2 height, and that nothing changes below it or on a network without one.

use proptest::{
    prelude::*,
    strategy::ValueTree,
    test_runner::{Config, TestRunner},
};

use zakura_chain::{
    amount::Amount,
    block::Height,
    parameters::{
        testnet::{self, ConfiguredActivationHeights, RegtestParameters},
        Network, PqFeature,
    },
    sapling,
    transaction::{LockTime, Transaction},
    transparent,
};

use super::{pq_coinbase_outputs, pq_coinbase_outputs_after_decryption, pq_coinbase_outputs_if};
use crate::error::TransactionError;

const PQREADY: u32 = 8;
const STEP1: u32 = 20;
const STEP2: u32 = 40;

/// Regtest with PQREADY at 8, step 1 at 20, step 2 at `step2`, and FN-DSA-512 active wherever
/// PQREADY is (a Falcon height of 0, as on Mainnet and the testnets).
fn network(step2: Option<u32>) -> Network {
    network_with_falcon(step2, Some(0))
}

/// The same with the Falcon height `falcon`; Regtest's default is none.
fn network_with_falcon(step2: Option<u32>, falcon: Option<u32>) -> Network {
    Network::new_configured_testnet(
        testnet::Parameters::new_regtest(RegtestParameters {
            activation_heights: ConfiguredActivationHeights {
                overwinter: Some(1),
                sapling: Some(1),
                blossom: Some(1),
                heartwood: Some(1),
                canopy: Some(1),
                pqready: Some(PQREADY),
                pq_coinbase_step1: Some(STEP1),
                pq_coinbase_step2: step2,
                pq_falcon: falcon,
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("a valid schedule"),
    )
}

/// TX_PQPKH `0x20 <keyHash:32> OP_<scheme> OP_CHECKPQSIG`.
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

fn p2pk() -> Vec<u8> {
    let mut script = vec![33, 0x02];
    script.extend([0x22; 32]);
    script.push(0xac);
    script
}

/// A data output's script: `OP_RETURN <4 bytes>`.
fn op_return() -> Vec<u8> {
    vec![0x6a, 0x04, 1, 2, 3, 4]
}

/// One Sapling output description (arbitrary bytes: the rule only counts it).
fn sapling_output() -> sapling::Output {
    any::<sapling::Output>()
        .new_tree(&mut TestRunner::new_with_rng(
            Config::default(),
            proptest::test_runner::TestRng::deterministic_rng(
                proptest::test_runner::RngAlgorithm::ChaCha,
            ),
        ))
        .expect("a value")
        .current()
}

/// A v4 coinbase at `height` with the transparent outputs `(value, script)` and, with
/// `shielded`, one Sapling output.
fn coinbase(height: u32, outputs: &[(i64, Vec<u8>)], shielded: bool) -> Transaction {
    Transaction::V4 {
        inputs: vec![transparent::Input::Coinbase {
            height: Height(height),
            data: Vec::new(),
            sequence: u32::MAX,
        }],
        outputs: outputs
            .iter()
            .map(|(value, script)| transparent::Output {
                value: Amount::try_from(*value).expect("valid"),
                lock_script: transparent::Script::new(script),
            })
            .collect(),
        lock_time: LockTime::unlocked(),
        expiry_height: Height(height),
        joinsplit_data: None,
        sapling_shielded_data: shielded.then(|| {
            Box::new(sapling::ShieldedData {
                value_balance: Amount::try_from(-1_000).expect("valid"),
                transfers: sapling::TransferData::JustOutputs {
                    outputs: vec![sapling_output()].try_into().expect("one output"),
                },
                binding_sig: [0u8; 64].into(),
            })
        }),
        yugen: None,
    }
}

fn check(
    network: &Network,
    height: u32,
    outputs: &[(i64, Vec<u8>)],
) -> Result<(), TransactionError> {
    pq_coinbase_outputs(&coinbase(height, outputs, false), network, Height(height))
}

fn not_pq(index: usize) -> Result<(), TransactionError> {
    Err(TransactionError::CoinbaseOutputNotPq { index })
}

/// From step 2 a coinbase paying a post-quantum output, either scheme, is valid; several of
/// them are; and the step 2 height itself is the first height examined.
#[test]
fn post_quantum_outputs_are_valid_from_step2() {
    let network = network(Some(STEP2));
    for height in [STEP2, STEP2 + 1, STEP2 + 100_000] {
        assert_eq!(check(&network, height, &[(1_000, pqpkh(1))]), Ok(()));
        assert_eq!(check(&network, height, &[(1_000, pqpkh(2))]), Ok(()));
        assert_eq!(
            check(
                &network,
                height,
                &[(700, pqpkh(1)), (200, pqpkh(2)), (100, pqpkh(1))]
            ),
            Ok(())
        );
    }
}

/// From step 2 a value output to any other script is refused: P2PKH, P2SH, P2PK, a bare
/// data-shaped script, an empty script, a TX_PQPKH with a scheme the registry does not know or
/// of the wrong length.
#[test]
fn a_value_output_to_another_script_is_refused_from_step2() {
    let network = network(Some(STEP2));
    let mut short = pqpkh(1);
    short.remove(1);
    short[0] = 31;
    for script in [
        p2pkh(),
        p2sh(),
        p2pk(),
        op_return(),
        Vec::new(),
        pqpkh(3),
        pqpkh(16),
        short,
    ] {
        assert_eq!(
            check(&network, STEP2, &[(1, script.clone())]),
            not_pq(0),
            "{script:02x?}"
        );
        // The block before step 2: not examined.
        assert_eq!(check(&network, STEP2 - 1, &[(1, script)]), Ok(()));
    }
}

/// A zero-value output is not examined, whatever its script: a data output stays allowed.
#[test]
fn a_zero_value_data_output_stays_allowed() {
    let network = network(Some(STEP2));
    for script in [op_return(), p2pkh(), p2sh(), Vec::new(), pqpkh(3)] {
        assert_eq!(
            check(&network, STEP2, &[(1_000, pqpkh(1)), (0, script.clone())]),
            Ok(())
        );
        // Alone, too: the rule does not ask for a post-quantum output, it refuses the others.
        assert_eq!(check(&network, STEP2, &[(0, script)]), Ok(()));
    }
    assert_eq!(check(&network, STEP2, &[]), Ok(()));
}

/// Mixed outputs: one legacy value output among post-quantum ones refuses the coinbase, and the
/// error names the first one. No exceptions: a miner payout, a fund output (P2SH or P2PKH) and
/// a Yugen record run's prover payout are all plain coinbase outputs here.
#[test]
fn mixed_outputs_are_refused_at_the_first_legacy_value_output() {
    let network = network(Some(STEP2));
    // miner (PQ), fund (P2SH), record run (P2PKH)
    let outputs = [(900, pqpkh(1)), (50, p2sh()), (50, p2pkh())];
    assert_eq!(check(&network, STEP2, &outputs), not_pq(1));
    // miner (legacy), the rest post-quantum
    let outputs = [(900, p2pkh()), (50, pqpkh(2)), (50, pqpkh(1))];
    assert_eq!(check(&network, STEP2, &outputs), not_pq(0));
    // a data output first, then the legacy prover payout last
    let outputs = [(0, op_return()), (900, pqpkh(1)), (100, p2pkh())];
    assert_eq!(check(&network, STEP2, &outputs), not_pq(2));
    // In the grace period every one of them is valid.
    for outputs in [
        vec![(900, pqpkh(1)), (50, p2sh()), (50, p2pkh())],
        vec![(900, p2pkh()), (100, pqpkh(2))],
    ] {
        assert_eq!(check(&network, STEP1, &outputs), Ok(()));
        assert_eq!(check(&network, STEP2 - 1, &outputs), Ok(()));
    }
}

/// From step 2 a coinbase with a Sapling output is refused, with its own error, and that error
/// comes first when a legacy value output stands beside it (ycashd's order). In the grace period
/// a Sapling coinbase stays valid here.
#[test]
fn a_shielded_coinbase_output_is_refused_from_step2() {
    let network = network(Some(STEP2));
    let run = |height: u32, outputs: &[(i64, Vec<u8>)]| {
        pq_coinbase_outputs(&coinbase(height, outputs, true), &network, Height(height))
    };
    assert_eq!(
        run(STEP2, &[]),
        Err(TransactionError::CoinbaseHasShieldedOutputPqStep2)
    );
    assert_eq!(
        run(STEP2, &[(100, pqpkh(1))]),
        Err(TransactionError::CoinbaseHasShieldedOutputPqStep2)
    );
    assert_eq!(
        run(STEP2, &[(100, p2pkh())]),
        Err(TransactionError::CoinbaseHasShieldedOutputPqStep2)
    );
    assert_eq!(run(STEP2 - 1, &[]), Ok(()));
    assert_eq!(run(STEP1, &[(100, p2sh())]), Ok(()));
}

fn scheme_inactive(index: usize) -> Result<(), TransactionError> {
    Err(TransactionError::CoinbaseOutputSchemeInactive { index })
}

/// From step 1 a coinbase output with a value may not pay a post-quantum script whose scheme
/// is not active at the block's height (ycashd `bad-cb-pq-scheme-inactive`): FN-DSA-512 on a
/// network with no Falcon height, at every height from step 1, in the grace period and under
/// step 2. Below step 1 the output is not examined; a zero-value one never is; SLH-DSA-SHA2-128s
/// is active wherever step 1 is.
#[test]
fn a_value_output_to_an_inactive_scheme_is_refused_from_step1() {
    for step2 in [None, Some(STEP2)] {
        let network = network_with_falcon(step2, None);
        for height in [STEP1, STEP1 + 1, STEP2 - 1, STEP2, STEP2 + 1_000] {
            assert_eq!(
                check(&network, height, &[(1, pqpkh(2))]),
                scheme_inactive(0),
                "{height}"
            );
            // The first such output is named, whatever stands before it.
            assert_eq!(
                check(
                    &network,
                    height,
                    &[(900, pqpkh(1)), (0, pqpkh(2)), (100, pqpkh(2))]
                ),
                scheme_inactive(2),
                "{height}"
            );
            // A zero-value output is not examined, and the active scheme is paid.
            assert_eq!(
                check(&network, height, &[(900, pqpkh(1)), (0, pqpkh(2))]),
                Ok(()),
                "{height}"
            );
        }
        // Below step 1 (PQREADY active or not) the rule examines nothing.
        for height in [1, PQREADY, STEP1 - 1] {
            assert_eq!(
                check(&network, height, &[(1, pqpkh(2))]),
                Ok(()),
                "{height}"
            );
        }
    }
}

/// The Falcon height decides, at the block's own height: with one at 30 (inside the grace
/// period) an FN-DSA-512 coinbase output is refused at 29 and valid from 30, under step 2 too.
#[test]
fn the_scheme_is_judged_at_the_blocks_height() {
    let network = network_with_falcon(Some(STEP2), Some(30));
    for height in [STEP1, 29] {
        assert_eq!(
            check(&network, height, &[(1, pqpkh(2))]),
            scheme_inactive(0)
        );
    }
    for height in [30, 31, STEP2 - 1, STEP2, STEP2 + 1] {
        assert_eq!(
            check(&network, height, &[(1, pqpkh(2))]),
            Ok(()),
            "{height}"
        );
    }
    // A Falcon height above step 2: refused under step 2 as well, until it is reached.
    let network = network_with_falcon(Some(STEP2), Some(STEP2 + 10));
    assert_eq!(check(&network, STEP2, &[(1, pqpkh(2))]), scheme_inactive(0));
    assert_eq!(check(&network, STEP2 + 10, &[(1, pqpkh(2))]), Ok(()));
}

/// A coinbase that breaks two of the rule's tests is refused under the one ycashd names
/// (`ContextualCheckTransaction`): a shielded output first, then an inactive scheme over every
/// output, then a value output that is not post-quantum, whatever the order of the outputs.
#[test]
fn two_broken_tests_are_refused_in_ycashd_order() {
    let network = network_with_falcon(Some(STEP2), None);
    let with = |outputs: &[(i64, Vec<u8>)], shielded: bool| {
        pq_coinbase_outputs(&coinbase(STEP2, outputs, shielded), &network, Height(STEP2))
    };
    // Legacy first, inactive scheme second: the inactive scheme is named.
    assert_eq!(
        with(&[(1, p2pkh()), (1, pqpkh(2))], false),
        scheme_inactive(1)
    );
    assert_eq!(
        with(&[(1, pqpkh(2)), (1, p2pkh())], false),
        scheme_inactive(0)
    );
    // A shielded output beside either: the shielded output is named.
    for outputs in [
        vec![(1, pqpkh(2))],
        vec![(1, p2pkh())],
        vec![(1, p2pkh()), (1, pqpkh(2))],
    ] {
        assert_eq!(
            with(&outputs, true),
            Err(TransactionError::CoinbaseHasShieldedOutputPqStep2)
        );
    }
    // In the grace period a shielded output and a legacy output are valid; only the inactive
    // scheme is refused.
    let grace = |outputs: &[(i64, Vec<u8>)]| {
        pq_coinbase_outputs(&coinbase(STEP1, outputs, true), &network, Height(STEP1))
    };
    assert_eq!(grace(&[(1, p2pkh())]), Ok(()));
    assert_eq!(grace(&[(1, p2pkh()), (1, pqpkh(2))]), scheme_inactive(1));
}

/// The Heartwood decryption rule is asked before the PQ coinbase rule wherever the PQ rule can
/// refuse, as ycashd's `ContextualCheckTransaction` does (review S-1): in the grace period and
/// from step 2 a coinbase with an undecryptable Sapling output and a value output to an inactive
/// scheme is refused with `bad-cb-output-desc-invalid-ct` (`CoinbaseOutputsNotDecryptable`),
/// not under the scheme rule. (The Sapling output here is arbitrary bytes, which no null
/// outgoing viewing key decrypts.) Below step 1 the PQ rule refuses nothing.
#[test]
fn an_undecryptable_output_is_refused_before_the_scheme_rule() {
    let network = network_with_falcon(Some(STEP2), None);
    let ordered = |height: u32, outputs: &[(i64, Vec<u8>)]| {
        pq_coinbase_outputs_after_decryption(
            &coinbase(height, outputs, true),
            &network,
            Height(height),
        )
    };
    for height in [STEP1, STEP1 + 1, STEP2 - 1, STEP2, STEP2 + 1] {
        for outputs in [
            vec![(1, pqpkh(2))],
            vec![(1, p2pkh()), (1, pqpkh(2))],
            vec![(1, pqpkh(2)), (1, p2pkh())],
        ] {
            assert_eq!(
                ordered(height, &outputs),
                Err(TransactionError::CoinbaseOutputsNotDecryptable),
                "{height}"
            );
        }
    }
    // Below step 1: no PQ refusal, and the decryption rule is the block verifier's elsewhere.
    assert_eq!(ordered(STEP1 - 1, &[(1, pqpkh(2))]), Ok(()));
    // Without the Sapling output the scheme rule answers as before.
    assert_eq!(
        pq_coinbase_outputs_after_decryption(
            &coinbase(STEP1, &[(1, pqpkh(2))], false),
            &network,
            Height(STEP1)
        ),
        scheme_inactive(0)
    );
}

/// A network with no step 2 height never enforces step 2, at any height; nor does Mainnet.
#[test]
fn without_a_step2_height_nothing_is_refused() {
    let unset = network(None);
    for network in [unset, Network::Mainnet] {
        for height in [STEP2, 1_000_000, 400_000_000] {
            assert_eq!(
                check(&network, height, &[(1, p2pkh()), (1, p2sh())]),
                Ok(())
            );
            assert_eq!(
                pq_coinbase_outputs(
                    &coinbase(height, &[(1, p2pk())], true),
                    &network,
                    Height(height)
                ),
                Ok(())
            );
        }
    }
}

/// The rule is a coinbase rule: another transaction is not a coinbase.
#[test]
fn only_a_coinbase_is_examined() {
    let network = network(Some(STEP2));
    let mut tx = coinbase(STEP2, &[(1, pqpkh(1))], false);
    if let Transaction::V4 { inputs, .. } = &mut tx {
        inputs.clear();
    }
    assert_eq!(
        pq_coinbase_outputs(&tx, &network, Height(STEP2)),
        Err(TransactionError::NotCoinbase)
    );
}

/// The Yugen record run under the PQ coinbase rule, at the level of a block's coinbase
/// (pqready plan PQ-D11: no exception for prover payouts; review A, S-4).
///
/// The run is what the block rule derives from the block's bundles
/// (`kogany_yugen::bundle::record_run` over the claimed records, as
/// `zakura_state::check::yugen` does) and asks the coinbase to carry as its last outputs
/// (`kogany_yugen::bundle::check_coinbase`). Here the bundle is ycash6's shared vector
/// `bundle-records` with its payee table rewritten, each record paid. The coinbase that carries
/// that run passes the Yugen rule in every case; the PQ coinbase rule then decides:
///
/// - step 2, post-quantum payees: valid;
/// - step 2, a legacy (P2PKH) payee: refused, `bad-cb-pq-only-output-not-pq`, at the run's
///   output, the miner's own post-quantum output before it notwithstanding;
/// - step 2, a legacy payee whose pay is zero: no output in the run, valid;
/// - from step 1, an FN-DSA-512 payee where Falcon is not active: refused,
///   `bad-cb-pq-scheme-inactive`;
/// - below step 2 the legacy payee is paid, and below step 1 the FN-DSA-512 one.
#[cfg(feature = "yugen")]
#[test]
fn the_yugen_record_run_is_under_the_rule() {
    use kogany_yugen::yugen_ref::bundle::Node;
    use zakura_chain::serialization::ZcashDeserializeInto;

    // Vault (and so PQREADY and step 1, Regtest's default) at 16, Yugen at 32, step 2 at 40,
    // no Falcon height.
    let network = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        vault: Some(16),
        yugen: Some(32),
        pq_coinbase_step2: Some(40),
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        ..Default::default()
    }));
    assert_eq!(network.pq_coinbase_step(Height(16)), 1);
    assert_eq!(network.pq_coinbase_step(Height(40)), 2);

    // The payee table of the vector bundle with every record claimed by `payee`.
    let payees_of = |payee: &[u8]| -> Vec<Vec<u8>> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/yugen/yv/transactions.json");
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
        let vector = doc["transactions"]
            .as_array()
            .expect("transactions")
            .iter()
            .find(|v| v["name"] == "bundle-records")
            .expect("the vector exists");
        let tx: Transaction = hex::decode(vector["encoding"].as_str().expect("hex"))
            .expect("hex")
            .zcash_deserialize_into()
            .expect("the vector parses");
        let field = tx.yugen().expect("a Yugen transaction");
        assert!(field.is_bundle());
        let mut bundle = kogany_yugen::bundle::decode(&field.transfer).expect("decodes");
        let (Node::Sub { recs, .. } | Node::Merge { recs, .. }) = &mut bundle.tree;
        assert!(!recs.is_empty(), "the vector has a payee table");
        for rec in recs.iter_mut() {
            *rec = payee.to_vec();
        }
        // Through the encoding, as a block carries it.
        kogany_yugen::bundle::decode(&bundle.encode())
            .expect("decodes")
            .tree
            .payees()
            .to_vec()
    };
    // The coinbase at `height`: the miner's post-quantum output, then the record run of the
    // bundle whose records pay `pay` each to `payee`. `None` if the Yugen rule would not take
    // the coinbase as carrying the run.
    let judged = |height: u32, payee: &[u8], pay: u64| {
        let payees = payees_of(payee);
        let run =
            kogany_yugen::bundle::record_run(payees.iter().map(|script| (script.as_slice(), pay)))
                .expect("a run");
        let mut outputs = vec![(625_000_000, pqpkh(1))];
        outputs.extend(
            run.iter()
                .map(|(script, value)| (i64::try_from(*value).expect("fits"), script.clone())),
        );
        let coinbase = coinbase(height, &outputs, false);
        kogany_yugen::bundle::check_coinbase(
            coinbase
                .outputs()
                .iter()
                .map(|o| (i64::from(o.value), o.lock_script.as_raw_bytes())),
            &run,
        )
        .expect("the coinbase carries the run");
        (
            run.len(),
            pq_coinbase_outputs(&coinbase, &network, Height(height)),
        )
    };

    // Step 2.
    assert_eq!(judged(40, &pqpkh(1), 300), (1, Ok(())));
    assert_eq!(judged(40, &p2pkh(), 300), (1, not_pq(1)));
    assert_eq!(judged(40, &p2pkh(), 0), (0, Ok(())));
    assert_eq!(judged(40, &pqpkh(2), 300), (1, scheme_inactive(1)));
    // The grace period: a legacy payee is paid, an inactive scheme is not.
    for height in [32, 39] {
        assert_eq!(judged(height, &p2pkh(), 300), (1, Ok(())), "{height}");
        assert_eq!(
            judged(height, &pqpkh(2), 300),
            (1, scheme_inactive(1)),
            "{height}"
        );
        assert_eq!(judged(height, &pqpkh(1), 300), (1, Ok(())), "{height}");
    }
    // Below step 1 nothing is examined.
    assert_eq!(judged(15, &pqpkh(2), 300), (1, Ok(())));
}

/// The grace period's exemption as the transaction verifier asks it: a post-quantum coinbase
/// output goes on to the maturity check, any other is under the forced-shielding rule.
#[test]
fn the_verifier_exempts_a_post_quantum_coinbase_output_in_the_grace_period() {
    use std::{collections::HashMap, sync::Arc};
    use zakura_state::ValidateContextError::{
        ImmatureTransparentCoinbaseSpend, UnshieldedTransparentCoinbaseSpend,
    };

    let network = Network::new_configured_testnet(
        testnet::Parameters::new_regtest(RegtestParameters {
            activation_heights: ConfiguredActivationHeights {
                overwinter: Some(1),
                sapling: Some(1),
                blossom: Some(1),
                heartwood: Some(1),
                canopy: Some(1),
                pqready: Some(PQREADY),
                pq_coinbase_step1: Some(STEP1),
                pq_coinbase_step2: Some(STEP2),
                pq_falcon: Some(0),
                ..Default::default()
            },
            shield_coinbase: true,
            ..Default::default()
        })
        .expect("a valid schedule"),
    );
    let outpoint = transparent::OutPoint {
        hash: zakura_chain::transaction::Hash([7u8; 32]),
        index: 0,
    };
    let spender = Transaction::V4 {
        inputs: vec![transparent::Input::PrevOut {
            outpoint,
            unlock_script: transparent::Script::new(&[]),
            sequence: u32::MAX,
        }],
        outputs: vec![transparent::Output {
            value: Amount::try_from(1).expect("valid"),
            lock_script: transparent::Script::new(&p2pkh()),
        }],
        lock_time: LockTime::unlocked(),
        expiry_height: Height(0),
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: None,
    };
    // A coinbase output created at height 1: immature at every height tried here.
    let judged = |script: Vec<u8>, height: u32| {
        let utxo = transparent::Utxo::new(
            transparent::Output {
                value: Amount::try_from(1_000).expect("valid"),
                lock_script: transparent::Script::new(&script),
            },
            Height(1),
            true,
        );
        super::tx_transparent_coinbase_spends_maturity(
            &network,
            &spender,
            Height(height),
            Arc::new(HashMap::new()),
            &HashMap::from([(outpoint, utxo)]),
        )
        .map_err(|error| match error {
            TransactionError::ValidateContextError(error) => *error,
            other => panic!("unexpected {other:?}"),
        })
    };
    let immature = |result: Result<(), zakura_state::ValidateContextError>| {
        matches!(result, Err(ImmatureTransparentCoinbaseSpend { .. }))
    };
    let unshielded = |result: Result<(), zakura_state::ValidateContextError>| {
        matches!(result, Err(UnshieldedTransparentCoinbaseSpend { .. }))
    };

    // Before step 1 the rule is on for every script.
    assert!(unshielded(judged(pqpkh(1), STEP1 - 1)));
    // The grace period.
    for height in [STEP1, STEP2 - 1] {
        assert!(immature(judged(pqpkh(1), height)), "{height}");
        assert!(unshielded(judged(p2pkh(), height)), "{height}");
        assert!(unshielded(judged(p2sh(), height)), "{height}");
    }
    // From step 2 only maturity is checked.
    assert!(immature(judged(p2pkh(), STEP2)));
}

/// Step 2 judges eligibility at the block's height (ycash6 `main.cpp`,
/// `IsPQCoinbaseScript(consensus, nHeight, out.scriptPubKey)`): with Bonsai built, a coinbase
/// paying a scheme 3 script is refused below the Bonsai height and valid from it.
#[test]
fn step2_judges_eligibility_at_the_blocks_height() {
    const BONSAI: u32 = STEP2 + 10;
    let all: fn(PqFeature) -> bool = |_| true;
    let none: fn(PqFeature) -> bool = |_| false;
    let network = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        pqready: Some(PQREADY),
        pq_coinbase_step1: Some(STEP1),
        pq_coinbase_step2: Some(STEP2),
        pq_bonsai: Some(BONSAI),
        ..Default::default()
    }));
    let outputs = [(1_000, pqpkh(3))];
    let check = |height: u32, built| {
        pq_coinbase_outputs_if(
            &coinbase(height, &outputs, false),
            &network,
            Height(height),
            built,
        )
    };
    for height in [STEP2, BONSAI - 1] {
        assert_eq!(check(height, all), not_pq(0), "{height}");
    }
    for height in [BONSAI, BONSAI + 5] {
        assert_eq!(check(height, all), Ok(()), "{height}");
        assert_eq!(check(height, none), not_pq(0), "{height}");
        assert_eq!(
            pq_coinbase_outputs(&coinbase(height, &outputs, false), &network, Height(height)),
            not_pq(0)
        );
    }
}
