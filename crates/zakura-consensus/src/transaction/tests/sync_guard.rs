//! Guards for decisions an upstream sync must not change (`qa/UPSTREAM_DECISIONS.md`): on Ycash a
//! Sprout spend is valid in a block at every height and in the mempool, and its Groth16 proof and
//! Ed25519 signature are verified in every `ycash` build.
//!
//! The fixture's proof does not depend on the height or the branch ID: each test signs for its own.
//!
//! Also here: the branch ID a signature commits to on a network with IDs of its own, the vault rules
//! of the mempool, and the balance of a Yugen deposit.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use chrono::{DateTime, Utc};
use ed25519_zebra as ed25519;
use tower::{service_fn, ServiceExt};
use zakura_chain::{
    amount::Amount,
    block::Height,
    parameters::{
        testnet::{ConfiguredActivationHeights, RegtestParameters},
        ycash::SHADOW_ACTIVATION_HEIGHT,
        Network, NetworkUpgrade,
    },
    primitives::Groth16Proof,
    serialization::ZcashDeserializeInto,
    sprout::JoinSplit,
    transaction::{HashType, JoinSplitData, LockTime, Transaction},
    transparent,
};

use crate::error::TransactionError;

use super::{Request, Verifier};

/// The fixture's JoinSplit, which pays 1,000,000 zatoshis out of Sprout, and its signing key.
fn joinsplit() -> (JoinSplit<Groth16Proof>, ed25519::SigningKey) {
    let doc: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/sprout/joinsplit_spend.json"
    )))
    .expect("the fixture is JSON");
    let bytes = |key: &str| hex::decode(doc[key].as_str().expect("a string")).expect("hex");
    let joinsplit: JoinSplit<Groth16Proof> = bytes("joinSplit")
        .zcash_deserialize_into()
        .expect("the JoinSplit parses");
    assert_eq!(Some(i64::from(joinsplit.vpub_new)), doc["vpubNew"].as_i64());
    let key: [u8; 32] = bytes("signingKey").try_into().expect("32 bytes");
    (joinsplit, ed25519::SigningKey::from(key))
}

/// A v4 transaction that moves the JoinSplits' value, less the fee, to a P2SH output, signed for
/// `height` on `network`.
fn sprout_spend(
    network: &Network,
    height: Height,
    joinsplits: Vec<JoinSplit<Groth16Proof>>,
) -> Transaction {
    let (_, key) = joinsplit();
    let mut joinsplits = joinsplits.into_iter();
    let mut data = JoinSplitData {
        first: joinsplits.next().expect("a JoinSplit"),
        rest: joinsplits.collect(),
        pub_key: <[u8; 32]>::from(ed25519::VerificationKeyBytes::from(&key)).into(),
        sig: [0; 64].into(),
    };
    let unsigned = |data: &JoinSplitData<Groth16Proof>| Transaction::V4 {
        inputs: vec![],
        outputs: vec![transparent::Output::new(
            Amount::try_from(900_000).expect("an amount"),
            transparent::Address::from_script_hash(network.kind(), [0x42; 20]).script(),
        )],
        lock_time: LockTime::unlocked(),
        expiry_height: Height(0),
        joinsplit_data: Some(Box::new(data.clone())),
        sapling_shielded_data: None,
        yugen: None,
    };
    let sighash = unsigned(&data)
        .sighasher_on(
            network,
            NetworkUpgrade::current(network, height),
            Arc::default(),
        )
        .expect("a v4 sighash")
        .sighash(HashType::ALL, None);
    data.sig = <[u8; 64]>::from(key.sign(sighash.as_ref())).into();
    unsigned(&data)
}

/// The verifier's answer for `tx` in a block at `height`. The state is never asked.
async fn verify_in_block(
    network: &Network,
    tx: Transaction,
    height: Height,
) -> Result<(), TransactionError> {
    let state = service_fn(|_| async { unreachable!("the transaction spends no output") });
    Verifier::new_for_tests(network, state)
        .oneshot(Request::Block {
            transaction_id: tx.unmined_id(),
            transaction: Arc::new(tx).into(),
            parent_utxos: Arc::new(HashMap::new()),
            known_utxos: Arc::new(HashMap::new()),
            known_outpoint_hashes: Arc::new(HashSet::new()),
            height,
            time: DateTime::<Utc>::MAX_UTC,
            vault_snapshot: None,
        })
        .await
        .map(|_| ())
}

/// A height in each era a v4 transaction can be mined in.
fn heights() -> Vec<(Network, Height, NetworkUpgrade)> {
    let regtest = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        pqready: Some(10),
        vault: Some(20),
        ..Default::default()
    }));
    vec![
        (Network::Mainnet, Height(500_000), NetworkUpgrade::Sapling),
        (Network::Mainnet, Height(600_000), NetworkUpgrade::Ycash),
        (Network::Mainnet, Height(3_100_000), NetworkUpgrade::Canopy),
        (regtest.clone(), Height(10), NetworkUpgrade::PqReady),
        (regtest, Height(20), NetworkUpgrade::Vault),
    ]
}

#[test]
fn sync_guard_a_block_may_spend_from_sprout_at_every_height() {
    let _init_guard = zakura_test::init();
    zakura_test::MULTI_THREADED_RUNTIME.block_on(async {
        let (js, _) = joinsplit();
        for (network, height, upgrade) in heights() {
            assert_eq!(NetworkUpgrade::current(&network, height), upgrade);
            let tx = sprout_spend(&network, height, vec![js.clone()]);
            assert_eq!(
                verify_in_block(&network, tx, height).await,
                Ok(()),
                "{network} at {height:?}"
            );

            // The same nullifiers twice in one transaction.
            let twice = sprout_spend(&network, height, vec![js.clone(), js.clone()]);
            assert_eq!(
                verify_in_block(&network, twice, height).await,
                Err(TransactionError::DuplicateSproutNullifier(js.nullifiers[0])),
                "{network} at {height:?}"
            );
        }
    })
}

/// `verify_sprout_groth16` and the JoinSplit signature check run: a changed proof and a changed
/// signature are each refused for that reason, not for a missing verifier.
#[test]
fn sync_guard_sprout_proofs_and_signatures_are_verified() {
    let _init_guard = zakura_test::init();
    zakura_test::MULTI_THREADED_RUNTIME.block_on(async {
        let (js, _) = joinsplit();
        let (network, height) = (Network::Mainnet, Height(3_100_000));

        // Another vpub_new is another statement; the transaction is signed over it.
        let mut other_value = js.clone();
        other_value.vpub_new = Amount::try_from(1_000_001).expect("an amount");
        assert_eq!(
            verify_in_block(
                &network,
                sprout_spend(&network, height, vec![other_value]),
                height
            )
            .await,
            Err(TransactionError::Groth16(
                "proof verification failed".to_string()
            ))
        );

        // Signed for the branch of another height.
        let other_branch = sprout_spend(&network, Height(600_000), vec![js]);
        assert_eq!(
            verify_in_block(&network, other_branch, height).await,
            Err(TransactionError::Ed25519(
                ed25519::Error::InvalidSignature.to_string()
            ))
        );
    })
}

#[test]
fn sync_guard_the_mempool_verifier_accepts_a_sprout_spend() {
    let _init_guard = zakura_test::init();
    zakura_test::MULTI_THREADED_RUNTIME.block_on(async {
        let (js, _) = joinsplit();
        let (network, height) = (Network::Mainnet, Height(3_100_000));
        let tx = sprout_spend(&network, height, vec![js]);

        // The state is asked once, for the nullifiers and the anchor.
        let state = service_fn(|request| async move {
            match request {
                zakura_state::Request::CheckBestChainTipNullifiersAndAnchors(tx) => {
                    assert_eq!(tx.transaction().sprout_nullifiers().count(), 2);
                    Ok(zakura_state::Response::ValidBestChainTipNullifiersAndAnchors)
                }
                request => unreachable!("{request:?}"),
            }
        });
        let response = Verifier::new_for_tests(&network, state)
            .oneshot(Request::Mempool {
                transaction: tx.into(),
                height,
            })
            .await
            .expect("a Sprout spend is accepted");
        assert!(matches!(
            response,
            crate::transaction::Response::Mempool { .. }
        ));
    })
}

/// `e159ef55b`: a refusal by the chain context, or no answer, ends the verification before a proof
/// is checked. The transaction's proof is wrong, so a verifier that checks it first says so.
#[test]
fn sync_guard_the_chain_context_is_checked_before_the_proofs() {
    use zakura_state::{BoxError, DuplicateNullifierError};

    let _init_guard = zakura_test::init();
    zakura_test::MULTI_THREADED_RUNTIME.block_on(async {
        let (mut js, _) = joinsplit();
        js.vpub_new = Amount::try_from(1_000_001).expect("an amount");
        let spent = js.nullifiers[0].duplicate_nullifier_error(true);
        let (network, height) = (Network::Mainnet, Height(3_100_000));
        let tx = sprout_spend(&network, height, vec![js]);

        let verify = |answer: Option<fn(&zakura_state::ValidateContextError) -> BoxError>| {
            let spent = spent.clone();
            let state = service_fn(move |request| {
                let answer = answer.map(|answer| answer(&spent));
                async move {
                    assert!(matches!(
                        request,
                        zakura_state::Request::CheckBestChainTipNullifiersAndAnchors(_)
                    ));
                    match answer {
                        Some(error) => Err(error),
                        None => Ok(zakura_state::Response::ValidBestChainTipNullifiersAndAnchors),
                    }
                }
            });
            Verifier::new_for_tests(&network, state).oneshot(Request::Mempool {
                transaction: tx.clone().into(),
                height,
            })
        };

        assert_eq!(
            verify(Some(|spent| spent.clone().into())).await,
            Err(spent.clone().into())
        );
        assert_eq!(
            verify(Some(|_| "no answer".into())).await,
            Err(TransactionError::from(BoxError::from("no answer")))
        );
        assert_eq!(
            verify(None).await,
            Err(TransactionError::Groth16(
                "proof verification failed".to_string()
            ))
        );
    })
}

/// The ZIP 243 hash of the test's transaction under testnet-yb-slow's shadow branch ID
/// `0x57a24d5d`, computed outside this repository's code (Python `hashlib.blake2b`).
const SLOW_SHADOW_SIGHASH: &str =
    "6e92000a1e1324973ebccf8755abc2d4c01e1d52a6579333bc78ab72d2bde67e";

/// testnet-yb-slow has a branch ID of its own from its first block on: a signature commits to that
/// ID, and one made for another network is refused.
#[test]
fn sync_guard_a_signature_commits_to_the_networks_own_branch_id() {
    let _init_guard = zakura_test::init();
    zakura_test::MULTI_THREADED_RUNTIME.block_on(async {
        let slow = Network::new_ycash_testnet_slow();
        let height = SHADOW_ACTIVATION_HEIGHT;
        assert_eq!(
            NetworkUpgrade::current(&slow, height),
            NetworkUpgrade::Shadow
        );
        let (js, key) = joinsplit();

        let mut tx = sprout_spend(&slow, height, vec![js.clone()]);
        let Transaction::V4 {
            joinsplit_data: Some(data),
            ..
        } = &mut tx
        else {
            unreachable!("a version 4 Sprout spend")
        };
        let sighash = hex::decode(SLOW_SHADOW_SIGHASH).expect("hex");
        data.sig = <[u8; 64]>::from(key.sign(&sighash)).into();
        assert_eq!(verify_in_block(&slow, tx, height).await, Ok(()));

        let for_mainnet = sprout_spend(&Network::Mainnet, Height(3_100_000), vec![js]);
        let error = verify_in_block(&slow, for_mainnet, height)
            .await
            .expect_err("signed for mainnet");
        assert!(matches!(error, TransactionError::Ed25519(_)), "{error:?}");
        assert_eq!(error.block_misbehavior_score(), 100);
    })
}

/// The vault rules of the mempool, at the next block's height over the tip's set state: an act
/// of no known type is refused from Vault on with ycashd's reason, scored only when the output
/// is larger than ycashd relays (`IsByteLevelActFailure`).
#[test]
fn sync_guard_the_mempool_verifier_asks_the_vault_rules() {
    use zakura_chain::block::Hash;
    use zakura_state::{Request as State, Response as Answer};

    const VAULT: Height = Height(20);

    let _init_guard = zakura_test::init();
    let network = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        vault: Some(VAULT.0),
        ..Default::default()
    }));
    let anyone = transparent::Script::new(&[0x51]);
    let coin = transparent::Utxo {
        output: transparent::Output::new(Amount::try_from(100_000).expect("an amount"), anyone),
        height: Height(5),
        from_coinbase: false,
    };
    // `OP_RETURN OP_PUSHDATA1 <n> <marker> 00…`, `len` bytes long: after `YV` and its version,
    // 0 is no act's type.
    let data_output = |marker: &[u8; 3], len: usize| {
        let mut script = vec![0x6a, 0x4c, (len - 3) as u8];
        script.extend(marker);
        script.resize(len, 0);
        script
    };
    let verify = |script: Vec<u8>, height: Height| {
        let tx = Transaction::V4 {
            inputs: vec![transparent::Input::PrevOut {
                outpoint: transparent::OutPoint {
                    hash: zakura_chain::transaction::Hash([1; 32]),
                    index: 0,
                },
                unlock_script: transparent::Script::new(&[]),
                sequence: u32::MAX,
            }],
            outputs: vec![
                transparent::Output::new(
                    Amount::try_from(50_000).expect("an amount"),
                    coin.output.lock_script.clone(),
                ),
                transparent::Output::new(Amount::zero(), transparent::Script::new(&script)),
            ],
            lock_time: LockTime::unlocked(),
            expiry_height: Height(0),
            joinsplit_data: None,
            sapling_shielded_data: None,
            yugen: None,
        };
        let coin = coin.clone();
        let tip = Some((height.previous().expect("above genesis"), Hash([0; 32])));
        let state = service_fn(move |request| {
            let coin = coin.clone();
            async move {
                Ok(match request {
                    State::UnspentBestChainUtxo(_) => Answer::UnspentBestChainUtxo(Some(coin)),
                    State::CheckBestChainTipNullifiersAndAnchors(_) => {
                        Answer::ValidBestChainTipNullifiersAndAnchors
                    }
                    State::BestChainVaultSnapshot => {
                        Answer::VaultSnapshot(Some(zakura_state::vault::VaultSnapshot {
                            tip,
                            state: Default::default(),
                            yed_params: None,
                        }))
                    }
                    State::BestChainYedMempoolCheck(_) => Answer::YedMempoolCheck {
                        tip,
                        reasons: vec![None],
                    },
                    request => unreachable!("{request:?}"),
                })
            }
        });
        Verifier::new_for_tests(&network, state).oneshot(Request::Mempool {
            transaction: tx.into(),
            height,
        })
    };

    zakura_test::MULTI_THREADED_RUNTIME.block_on(async {
        let before = Height(VAULT.0 - 1);
        for (marker, height) in [(b"YV\x01", before), (b"XX\x01", VAULT)] {
            verify(data_output(marker, 120), height)
                .await
                .unwrap_or_else(|error| panic!("no act at {height:?}: {error:?}"));
        }
        for (len, score) in [(83, 0), (84, 10)] {
            let error = verify(data_output(b"YV\x01", len), VAULT)
                .await
                .expect_err("no such act");
            assert_eq!(
                error,
                TransactionError::VaultRejected {
                    reason: "bad-vault-act-type".to_string(),
                    height: VAULT,
                    byte_level: score > 0,
                }
            );
            assert_eq!(error.mempool_misbehavior_score(), score);
        }
    })
}

/// §7.9 rule 1c (SPEC-220): the inputs of a Yugen deposit in a block are exactly its outputs and
/// the deposit (ycashd `bad-yugen-leaf-deposit-balance`, DoS 100). The proofs are checked by the
/// block verifier.
#[cfg(feature = "yugen")]
#[test]
fn sync_guard_yugen_an_unbalanced_deposit_in_a_block_is_refused() {
    let _init_guard = zakura_test::init();
    let network = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        vault: Some(16),
        yugen: Some(32),
        ..Default::default()
    }));
    let doc: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/yugen/yv/transactions.json"
    )))
    .expect("JSON");
    let vector = doc["transactions"]
        .as_array()
        .expect("transactions")
        .iter()
        .find(|vector| vector["name"] == "leaf-deposit")
        .expect("the vector exists");
    let tx: Transaction = hex::decode(vector["encoding"].as_str().expect("a string"))
        .expect("hex")
        .zcash_deserialize_into()
        .expect("a transaction");
    let deposit = -vector["value_balance"].as_i64().expect("a number");
    let paid: i64 = tx.outputs().iter().map(|o| i64::from(o.value())).sum();
    let outpoints: Vec<_> = tx.spent_outpoints().collect();

    // The first coin has the whole value but one zatoshi for each other coin. Anyone can spend
    // them.
    let verify = |inputs: i64| {
        let coins = outpoints.iter().enumerate().map(|(i, outpoint)| {
            let value = if i == 0 {
                inputs - (outpoints.len() as i64 - 1)
            } else {
                1
            };
            let utxo = transparent::Utxo {
                output: transparent::Output::new(
                    Amount::try_from(value).expect("an amount"),
                    transparent::Script::new(&[0x51]),
                ),
                height: Height(10),
                from_coinbase: false,
            };
            (*outpoint, utxo)
        });
        let state = service_fn(|_| async { unreachable!("the block verifier read the coins") });
        Verifier::new_for_tests(&network, state).oneshot(Request::Block {
            transaction_id: tx.unmined_id(),
            transaction: Arc::new(tx.clone()).into(),
            parent_utxos: Arc::new(coins.collect()),
            known_utxos: Arc::new(HashMap::new()),
            known_outpoint_hashes: Arc::new(HashSet::new()),
            height: Height(40),
            time: DateTime::<Utc>::MAX_UTC,
            vault_snapshot: None,
        })
    };

    zakura_test::MULTI_THREADED_RUNTIME.block_on(async {
        verify(paid + deposit).await.expect("a balanced deposit");
        for off in [-1, 1] {
            let error = verify(paid + deposit + off).await.expect_err("unbalanced");
            assert_eq!(
                error,
                TransactionError::YugenRejected {
                    reason: "bad-yugen-leaf-deposit-balance",
                    score: 100,
                    corruption_possible: false,
                }
            );
            assert_eq!(error.block_misbehavior_score(), 100);
        }
    })
}
