// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! The PQ coinbase steps on the spend side (pqready plan PQ-D4, PQ-D5 as amended, PQ-D13):
//! what the state's contextual check answers for a transaction with a transparent output that
//! spends a coinbase output, before step 1, in the grace period and from step 2, on a network
//! with the forced-shielding rule on.
//!
//! Each case runs the two calls the state runs per spent output
//! (`Transaction::coinbase_spend_restriction`, then `transparent_coinbase_spend`).

use zakura_chain::{
    amount::Amount,
    block::Height,
    parameters::{
        testnet::{self, ConfiguredActivationHeights, RegtestParameters},
        Network,
    },
    transaction::{self, LockTime, Transaction},
    transparent,
};

use crate::{
    constants::MIN_TRANSPARENT_COINBASE_MATURITY,
    service::check,
    ValidateContextError::{
        self, ImmatureTransparentCoinbaseSpend, UnshieldedTransparentCoinbaseSpend,
    },
};

/// PQREADY's height on the test network.
const PQREADY: u32 = 8;
/// The step 1 height.
const STEP1: u32 = 200;
/// The step 2 height.
const STEP2: u32 = 400;

/// Regtest with PQREADY at 8, step 1 at 200, step 2 at `step2`, and the forced-shielding rule
/// on or off.
fn network(step2: Option<u32>, shield_coinbase: bool) -> Network {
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
            shield_coinbase,
            ..Default::default()
        })
        .expect("a valid schedule"),
    )
}

/// TX_PQPKH `0x20 <keyHash:32> OP_<scheme> OP_CHECKPQSIG`.
fn pqpkh(scheme: u8) -> transparent::Script {
    let mut script = vec![0x20];
    script.extend([0x11; 32]);
    script.extend([0x50 + scheme, 0xc2]);
    transparent::Script::new(&script)
}

fn p2pkh() -> transparent::Script {
    let mut script = vec![0x76, 0xa9, 0x14];
    script.extend([0x22; 20]);
    script.extend([0x88, 0xac]);
    transparent::Script::new(&script)
}

fn p2sh() -> transparent::Script {
    let mut script = vec![0xa9, 0x14];
    script.extend([0x22; 20]);
    script.push(0x87);
    transparent::Script::new(&script)
}

fn p2pk() -> transparent::Script {
    let mut script = vec![33, 0x02];
    script.extend([0x22; 32]);
    script.push(0xac);
    transparent::Script::new(&script)
}

fn outpoint(index: u32) -> transparent::OutPoint {
    transparent::OutPoint {
        hash: transaction::Hash([7u8; 32]),
        index,
    }
}

/// A coinbase output of `script` created at `created`.
fn coinbase_utxo(script: transparent::Script, created: u32) -> transparent::Utxo {
    transparent::Utxo::new(
        transparent::Output {
            value: Amount::try_from(1_000).expect("valid"),
            lock_script: script,
        },
        Height(created),
        true,
    )
}

/// A v4 transaction that spends `inputs` outputs and has one transparent output (or none).
fn spender(inputs: u32, transparent_output: bool) -> Transaction {
    Transaction::V4 {
        inputs: (0..inputs)
            .map(|index| transparent::Input::PrevOut {
                outpoint: outpoint(index),
                unlock_script: transparent::Script::new(&[]),
                sequence: u32::MAX,
            })
            .collect(),
        outputs: transparent_output
            .then(|| transparent::Output {
                value: Amount::try_from(1).expect("valid"),
                lock_script: p2pkh(),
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

/// The state's answer for input 0 of a transaction with a transparent output that spends
/// `utxo` at `spend_height` on `network`.
fn spend(
    network: &Network,
    utxo: &transparent::Utxo,
    spend_height: u32,
) -> Result<(), ValidateContextError> {
    let restriction = spender(1, true).coinbase_spend_restriction(network, Height(spend_height));
    checked(network, outpoint(0), restriction, utxo)
}

/// The state's check as its verifier runs it: the grace period's exemption decided for `utxo`
/// on `network` first.
fn checked(
    network: &Network,
    spend: transparent::OutPoint,
    restriction: transparent::CoinbaseSpendRestriction,
    utxo: &transparent::Utxo,
) -> Result<(), ValidateContextError> {
    check::utxo::transparent_coinbase_spend(
        spend,
        network.pq_coinbase_spend_restriction(restriction, &utxo.output.lock_script),
        utxo,
    )
}

fn unshielded() -> Result<(), ValidateContextError> {
    Err(UnshieldedTransparentCoinbaseSpend {
        outpoint: outpoint(0),
    })
}

/// Before step 1 nothing changes: a mature post-quantum coinbase output, either scheme, cannot
/// be spent to a transparent output, and neither can a legacy one, although PQREADY is active.
#[test]
fn before_step1_every_coinbase_output_must_be_shielded() {
    let network = network(Some(STEP2), true);
    for script in [pqpkh(1), pqpkh(2), p2pkh(), p2sh(), p2pk()] {
        let utxo = coinbase_utxo(script, PQREADY + 1);
        for height in [PQREADY + 1 + 100, STEP1 - 1] {
            assert_eq!(
                spend(&network, &utxo, height),
                unshielded(),
                "height {height}"
            );
        }
    }
}

/// In the grace period a mature post-quantum coinbase output, either scheme, is spent to a
/// transparent output, from the step 1 height exactly, whenever it was created. A legacy one
/// still is not.
#[test]
fn in_the_grace_period_only_post_quantum_coinbase_is_exempt() {
    let network = network(Some(STEP2), true);
    for scheme in [1, 2] {
        // Created below step 1 (below PQREADY even) and inside the grace period.
        for created in [1, PQREADY + 1, STEP1 + 5] {
            let utxo = coinbase_utxo(pqpkh(scheme), created);
            let mature = created + MIN_TRANSPARENT_COINBASE_MATURITY;
            for height in [STEP1.max(mature), STEP2 - 1] {
                assert_eq!(spend(&network, &utxo, height), Ok(()), "scheme {scheme}");
            }
        }
        // The block before step 1.
        let utxo = coinbase_utxo(pqpkh(scheme), PQREADY + 1);
        assert_eq!(spend(&network, &utxo, STEP1 - 1), unshielded());
        assert_eq!(spend(&network, &utxo, STEP1), Ok(()));
    }

    for script in [p2pkh(), p2sh(), p2pk(), transparent::Script::new(&[])] {
        let utxo = coinbase_utxo(script, PQREADY + 1);
        for height in [STEP1, STEP2 - 1] {
            assert_eq!(
                spend(&network, &utxo, height),
                unshielded(),
                "height {height}"
            );
        }
    }

    // A scheme the registry does not know is not exempt.
    let utxo = coinbase_utxo(pqpkh(3), PQREADY + 1);
    assert_eq!(spend(&network, &utxo, STEP1), unshielded());
}

/// Maturity is unchanged: 100 blocks, for an exempt output as for any other.
#[test]
fn an_exempt_output_still_needs_maturity() {
    let network = network(Some(STEP2), true);
    let created = STEP1 + 5;
    let min_spend_height = Height(created + MIN_TRANSPARENT_COINBASE_MATURITY);
    for scheme in [1, 2] {
        let utxo = coinbase_utxo(pqpkh(scheme), created);
        assert_eq!(
            spend(&network, &utxo, min_spend_height.0 - 1),
            Err(ImmatureTransparentCoinbaseSpend {
                outpoint: outpoint(0),
                spend_height: Height(min_spend_height.0 - 1),
                min_spend_height,
                created_height: Height(created),
            })
        );
        assert_eq!(spend(&network, &utxo, min_spend_height.0), Ok(()));
    }

    // From step 2 too, for a legacy output.
    let created = STEP2 - 10;
    let utxo = coinbase_utxo(p2pkh(), created);
    assert!(matches!(
        spend(&network, &utxo, STEP2 + 50),
        Err(ImmatureTransparentCoinbaseSpend { .. })
    ));
    assert_eq!(
        spend(&network, &utxo, created + MIN_TRANSPARENT_COINBASE_MATURITY),
        Ok(())
    );
}

/// A transaction with a transparent output, one post-quantum coinbase input and one legacy
/// coinbase input is refused in the grace period: the exemption is per spent output, and the
/// state checks every input.
#[test]
fn a_mixed_input_transaction_is_refused_in_the_grace_period() {
    let network = network(Some(STEP2), true);
    let tx = spender(2, true);
    let utxos = [
        coinbase_utxo(pqpkh(1), PQREADY + 1),
        coinbase_utxo(p2pkh(), PQREADY + 1),
    ];
    let check_all = |height: u32| {
        let restriction = tx.coinbase_spend_restriction(&network, Height(height));
        tx.spent_outpoints()
            .zip(&utxos)
            .try_for_each(|(spend, utxo)| checked(&network, spend, restriction, utxo))
    };
    assert_eq!(
        check_all(STEP1),
        Err(UnshieldedTransparentCoinbaseSpend {
            outpoint: outpoint(1)
        })
    );
    // From step 2 the same transaction is valid.
    assert_eq!(check_all(STEP2), Ok(()));
    // Without a transparent output it always was.
    let shielding = spender(2, false);
    let restriction = shielding.coinbase_spend_restriction(&network, Height(STEP1 - 1));
    for (spend, utxo) in shielding.spent_outpoints().zip(&utxos) {
        assert_eq!(checked(&network, spend, restriction, utxo), Ok(()));
    }
}

/// From step 2 no coinbase output is under the forced-shielding rule: a mature legacy output
/// created below the height is refused at the block before it and spent from it on.
#[test]
fn from_step2_earlier_coinbase_is_released() {
    let network = network(Some(STEP2), true);
    for script in [p2pkh(), p2sh(), p2pk(), pqpkh(1), pqpkh(2), pqpkh(3)] {
        let legacy = !script.is_pq_coinbase_eligible(&network, Height(STEP2 - 1));
        let utxo = coinbase_utxo(script, PQREADY + 1);
        assert_eq!(
            spend(&network, &utxo, STEP2 - 1),
            if legacy { unshielded() } else { Ok(()) }
        );
        for height in [STEP2, STEP2 + 1, STEP2 + 10_000] {
            assert_eq!(spend(&network, &utxo, height), Ok(()), "height {height}");
        }
    }
}

/// A network with no step 2 height never releases legacy coinbase, at any height.
#[test]
fn without_a_step2_height_legacy_coinbase_is_never_released() {
    let network = network(None, true);
    let legacy = coinbase_utxo(p2pkh(), PQREADY + 1);
    let pq = coinbase_utxo(pqpkh(2), PQREADY + 1);
    for height in [STEP2, 1_000_000, 400_000_000] {
        assert_eq!(spend(&network, &legacy, height), unshielded());
        assert_eq!(spend(&network, &pq, height), Ok(()));
    }
}

/// On a network without the forced-shielding rule (Regtest's default) the steps change nothing
/// on the spend side, and an output that is not from a coinbase is never looked at.
#[test]
fn the_steps_only_matter_where_coinbase_must_be_shielded() {
    let open = network(Some(STEP2), false);
    let utxo = coinbase_utxo(p2pkh(), PQREADY + 1);
    for height in [STEP1 - 1, STEP1, STEP2] {
        assert_eq!(spend(&open, &utxo, height), Ok(()));
    }

    let shielded = network(Some(STEP2), true);
    let mut ordinary = coinbase_utxo(p2pkh(), PQREADY + 1);
    ordinary.from_coinbase = false;
    for height in [PQREADY + 2, STEP1, STEP2] {
        assert_eq!(spend(&shielded, &ordinary, height), Ok(()));
    }
}

/// The same decision through the state's verifier (`check::utxo::transparent_spend`): a block
/// in the grace period whose second transaction spends its own coinbase output to a transparent
/// output. A post-quantum coinbase output is exempt and fails on maturity; any other fails on
/// the forced-shielding rule.
#[test]
fn the_state_verifier_decides_the_exemption_per_spent_output() {
    use std::sync::Arc;
    use zakura_chain::{block::Block, serialization::ZcashDeserializeInto};

    use crate::{
        config::Config, service::finalized_state::FinalizedState, SemanticallyVerifiedBlock,
    };

    let _init_guard = zakura_test::init();
    let network = network(Some(STEP2), true);
    let finalized = FinalizedState::new_with_debug(&Config::ephemeral(), &network, true, false)
        .expect("opening an ephemeral database should succeed");

    let judged = |script: transparent::Script, height: u32| {
        let coinbase = Transaction::V4 {
            inputs: vec![transparent::Input::Coinbase {
                height: Height(height),
                data: vec![0],
                sequence: u32::MAX,
            }],
            outputs: vec![transparent::Output {
                value: Amount::try_from(1_000).expect("valid"),
                lock_script: script,
            }],
            lock_time: LockTime::unlocked(),
            expiry_height: Height(0),
            joinsplit_data: None,
            sapling_shielded_data: None,
            yugen: None,
        };
        let mut spender = spender(1, true);
        if let Transaction::V4 { inputs, .. } = &mut spender {
            inputs[0] = transparent::Input::PrevOut {
                outpoint: transparent::OutPoint {
                    hash: coinbase.hash(),
                    index: 0,
                },
                unlock_script: transparent::Script::new(&[]),
                sequence: u32::MAX,
            };
        }
        let mut block = zakura_test::vectors::BLOCK_MAINNET_1_BYTES
            .zcash_deserialize_into::<Block>()
            .expect("block should deserialize");
        block.transactions = vec![Arc::new(coinbase), Arc::new(spender)];
        let block: SemanticallyVerifiedBlock = Arc::new(block).into();
        assert_eq!(block.height, Height(height));
        check::utxo::transparent_spend(&block, None, &finalized.db).map(|_| ())
    };

    for height in [STEP1, STEP2 - 1] {
        for scheme in [1, 2] {
            assert!(
                matches!(
                    judged(pqpkh(scheme), height),
                    Err(ImmatureTransparentCoinbaseSpend { .. })
                ),
                "scheme {scheme} at {height}"
            );
        }
        for script in [p2pkh(), p2sh()] {
            assert!(
                matches!(
                    judged(script, height),
                    Err(UnshieldedTransparentCoinbaseSpend { .. })
                ),
                "height {height}"
            );
        }
    }
    // Before step 1 the rule is on for a post-quantum output too.
    assert!(matches!(
        judged(pqpkh(1), STEP1 - 1),
        Err(UnshieldedTransparentCoinbaseSpend { .. })
    ));
}

/// The check exempts nothing by itself: a grace-period restriction that no caller decided for
/// the spent output is refused, whatever the output's script.
#[test]
fn an_undecided_restriction_is_refused() {
    let undecided = || transparent::CoinbaseSpendRestriction::DisallowCoinbaseSpendUnlessPq {
        spend_height: Height(STEP1 + MIN_TRANSPARENT_COINBASE_MATURITY),
    };
    for script in [pqpkh(1), pqpkh(2), p2pkh()] {
        let utxo = coinbase_utxo(script, 1);
        assert_eq!(
            check::utxo::transparent_coinbase_spend(outpoint(0), undecided(), &utxo),
            unshielded()
        );
    }
}
