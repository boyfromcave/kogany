//! Guards for decisions an upstream sync must not change (`qa/UPSTREAM_DECISIONS.md`): on Ycash a
//! Sprout spend is valid in a block at every height and in the mempool, and its Groth16 proof and
//! Ed25519 signature are verified in every `ycash` build.
//!
//! The fixture's proof does not depend on the height or the branch ID: each test signs for its own.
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
