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
        Network,
    },
    sapling,
    transaction::{LockTime, Transaction},
    transparent,
};

use super::pq_coinbase_step2_outputs;
use crate::error::TransactionError;

const PQREADY: u32 = 8;
const STEP1: u32 = 20;
const STEP2: u32 = 40;

/// Regtest with PQREADY at 8, step 1 at 20 and step 2 at `step2`.
fn network(step2: Option<u32>) -> Network {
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
    pq_coinbase_step2_outputs(&coinbase(height, outputs, false), network, Height(height))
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
        pq_coinbase_step2_outputs(&coinbase(height, outputs, true), &network, Height(height))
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
                pq_coinbase_step2_outputs(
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
        pq_coinbase_step2_outputs(&tx, &network, Height(STEP2)),
        Err(TransactionError::NotCoinbase)
    );
}
