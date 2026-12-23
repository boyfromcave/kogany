// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Sapling withdraw-only (PQREADY plan PQ-D8, PQ-D13; ycash6 doc/yugen-node.md "Sapling
//! withdraw-only", cross-line contract rules 1 to 3): the shared vectors replayed byte for byte,
//! the sign's boundary, and that nothing changes below the height or without one.

use std::sync::Arc;

use serde_json::Value;
use sha2::{Digest, Sha256};

use zakura_chain::{
    amount::{Amount, NegativeAllowed},
    block::Height,
    parameters::Network,
    serialization::ZcashDeserializeInto,
    transaction::Transaction,
};

use super::{sapling_withdraw_only, sapling_withdraw_only_at};
use crate::error::TransactionError;

const VECTORS: &str = "sapling_withdraw_only_vectors.json";

/// The shared vector file, after checking it against `testdata/yellowback/PIN` (the bytes the
/// ycash6 line tests, audit leg (c)).
fn load_pinned() -> Value {
    let dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yellowback");
    let bytes = std::fs::read(dir.join(VECTORS)).expect("the vector file is present");
    let pin = std::fs::read_to_string(dir.join("PIN")).expect("PIN is present");
    let want = pin
        .lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let sha = fields.next()?;
            (fields.next()? == format!("testdata/yellowback/{VECTORS}")).then(|| sha.to_owned())
        })
        .expect("the vector file is pinned in PIN");
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        want,
        "{VECTORS} differs from its PIN"
    );
    serde_json::from_slice(&bytes).expect("the vector file is JSON")
}

fn vb(tx: &Transaction) -> i64 {
    tx.sapling_value_balance().sapling_amount().into()
}

/// Every case of the shared vectors: the transaction parses, its `valueBalanceSapling` and its
/// Sapling spend and output counts are the file's, and the rule's verdict at `W - 1`, `W` and
/// `W + 1` is the file's, with ycashd's reject reason; with no height every case is valid.
#[test]
fn shared_vectors_replay() {
    let _init_guard = zakura_test::init();
    let vectors = load_pinned();
    assert_eq!(
        vectors["format"].as_str(),
        Some("ycash-sapling-withdraw-only-vectors-1")
    );
    assert_eq!(vectors["network"].as_str(), Some("regtest"));
    let withdraw_only = Height(
        vectors["withdrawOnlyHeight"]
            .as_u64()
            .expect("withdrawOnlyHeight")
            .try_into()
            .expect("a height"),
    );
    let cases = vectors["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 7, "the contract's seven cases");
    let mut names = Vec::new();
    for case in cases {
        let name = case["name"].as_str().expect("name");
        names.push(name);
        let bytes = hex::decode(case["hex"].as_str().expect("hex")).expect("hex decodes");
        let tx: Arc<Transaction> = Arc::new(
            bytes
                .zcash_deserialize_into()
                .unwrap_or_else(|error| panic!("{name}: the transaction parses: {error}")),
        );
        assert!(
            matches!(*tx, Transaction::V4 { .. }),
            "{name}: a v4 transaction"
        );
        assert_eq!(
            Some(vb(&tx)),
            case["valueBalanceSapling"].as_i64(),
            "{name}: valueBalanceSapling"
        );
        assert_eq!(
            Some(tx.sapling_spends_per_anchor().count() as u64),
            case["saplingSpends"].as_u64(),
            "{name}: Sapling spends"
        );
        assert_eq!(
            Some(tx.sapling_outputs().count() as u64),
            case["saplingOutputs"].as_u64(),
            "{name}: Sapling outputs"
        );
        let checks = case["checks"].as_array().expect("checks");
        assert_eq!(checks.len(), 3, "{name}: W - 1, W and W + 1");
        for check in checks {
            let height = Height(
                check["height"]
                    .as_u64()
                    .expect("height")
                    .try_into()
                    .expect("a height"),
            );
            let valid = check["valid"].as_bool().expect("valid");
            let verdict = sapling_withdraw_only_at(&tx, height, Some(withdraw_only));
            if valid {
                assert_eq!(verdict, Ok(()), "{name} at {height:?}");
            } else {
                assert_eq!(
                    check["reason"].as_str(),
                    Some("bad-txns-sapling-withdraw-only"),
                    "{name} at {height:?}"
                );
                assert_eq!(
                    verdict,
                    Err(TransactionError::SaplingWithdrawOnly),
                    "{name} at {height:?}"
                );
            }
            // No withdraw-only height: every case is valid at every height.
            assert_eq!(
                sapling_withdraw_only_at(&tx, height, None),
                Ok(()),
                "{name}"
            );
        }
    }
    assert_eq!(
        names,
        [
            "deposit",
            "vb-minus-one",
            "vb-zero-sapling-outputs",
            "vb-plus-one",
            "withdraw-with-sapling-change",
            "sapling-to-sapling",
            "transparent-only",
        ]
    );
}

/// Rule 1's sign: the vectors' transactions with their value balance moved one zatoshi either
/// way around zero. Negative is refused from the height, zero and positive never; the field as
/// serialized is read, not the chain value pool change (which has the opposite sign).
#[test]
fn the_sign_boundary_is_the_serialized_field() {
    let _init_guard = zakura_test::init();
    let vectors = load_pinned();
    let case = vectors["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|case| case["name"] == "vb-zero-sapling-outputs")
        .expect("the zero case");
    let bytes = hex::decode(case["hex"].as_str().expect("hex")).expect("hex decodes");
    let tx: Transaction = bytes.zcash_deserialize_into().expect("parses");
    let w = Some(Height(20));
    for (value, valid) in [
        (-1, false),
        (0, true),
        (1, true),
        (-2_100_000_000_000_000, false),
    ] {
        let mut changed = tx.clone();
        *changed
            .sapling_value_balance_mut()
            .expect("a Sapling bundle") =
            Amount::<NegativeAllowed>::try_from(value).expect("an amount");
        assert_eq!(vb(&changed), value);
        for height in [Height(20), Height(21), Height(1_000_000)] {
            let verdict = sapling_withdraw_only_at(&changed, height, w);
            assert_eq!(
                verdict.is_ok(),
                valid,
                "vb {value} at {height:?}: {verdict:?}"
            );
        }
        // Below the height, and without one, nothing changes (rule 3).
        assert_eq!(sapling_withdraw_only_at(&changed, Height(19), w), Ok(()));
        assert_eq!(sapling_withdraw_only_at(&changed, Height(0), w), Ok(()));
        assert_eq!(
            sapling_withdraw_only_at(&changed, Height(1_000_000), None),
            Ok(())
        );
    }
}

/// The refusal is scored as ycashd scores it: 0 in the mempool (an honest peer a block behind the
/// height relays such a transaction), 100 for a block that holds one, in every form a block's
/// failure reaches the peer scoring.
#[test]
fn the_score_is_zero_in_the_mempool_and_100_in_a_block() {
    use crate::{error::BlockError, router::RouterError, VerifyBlockError};

    let error = TransactionError::SaplingWithdrawOnly;
    assert_eq!(error.mempool_misbehavior_score(), 0);
    for block_error in [
        VerifyBlockError::Transaction(error.clone()),
        VerifyBlockError::from(BlockError::Transaction(error)),
    ] {
        assert_eq!(block_error.misbehavior_score(), 100);
        assert_eq!(RouterError::from(block_error).misbehavior_score(), 100);
    }
}

/// On a network without a withdraw-only height (every built-in network but the default `fast`
/// Testnet in a `ycash` build, and Regtest by default) the network form of the rule never refuses.
#[test]
fn no_height_on_the_built_in_networks() {
    let _init_guard = zakura_test::init();
    let vectors = load_pinned();
    let deposit = vectors["cases"][0]["hex"].as_str().expect("hex");
    let tx: Transaction = hex::decode(deposit)
        .expect("hex")
        .zcash_deserialize_into()
        .expect("parses");
    assert!(vb(&tx) < 0);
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
        for height in [Height(1), Height(3_000_000), Height::MAX] {
            assert!(!network.is_sapling_withdraw_only_active(height));
            assert_eq!(sapling_withdraw_only(&tx, height, &network), Ok(()));
        }
    }
}

/// The default (`fast`) Testnet compiles W = 536,224: a Sapling deposit is accepted below W and
/// refused from W.
#[cfg(feature = "ycash")]
#[test]
fn the_fast_testnet_refuses_from_its_height() {
    let _init_guard = zakura_test::init();
    let vectors = load_pinned();
    let deposit = vectors["cases"][0]["hex"].as_str().expect("hex");
    let tx: Transaction = hex::decode(deposit)
        .expect("hex")
        .zcash_deserialize_into()
        .expect("parses");
    assert!(vb(&tx) < 0);
    let fast = Network::new_default_testnet();
    assert_eq!(fast.sapling_withdraw_only_height(), Some(Height(536_224)));
    assert_eq!(sapling_withdraw_only(&tx, Height(536_223), &fast), Ok(()));
    assert!(sapling_withdraw_only(&tx, Height(536_224), &fast).is_err());
}

/// With a schedule the start-up refusals accept (step 2 at or below the height, Yugen at or
/// below it), the network form of the rule is keyed on the height alone: refused from it, never
/// below it, whatever upgrade or branch is in force.
#[cfg(feature = "yugen")]
#[test]
fn the_network_form_is_keyed_on_the_height_alone() {
    use zakura_chain::parameters::testnet::{ConfiguredActivationHeights, RegtestParameters};
    let _init_guard = zakura_test::init();
    let vectors = load_pinned();
    let tx_of = |name: &str| -> Transaction {
        let case = vectors["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .find(|case| case["name"] == name)
            .expect("the case");
        hex::decode(case["hex"].as_str().expect("hex"))
            .expect("hex")
            .zcash_deserialize_into()
            .expect("parses")
    };
    let deposit = tx_of("deposit");
    let change = tx_of("withdraw-with-sapling-change");
    // W = 48 equal to Yugen; W = 60 above it; W = step 2 (48) is allowed too.
    for (yugen, step2, w) in [(48, 40, 48), (32, 40, 60), (32, 48, 48)] {
        let network = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            vault: Some(16),
            yugen: Some(yugen),
            pq_coinbase_step2: Some(step2),
            sapling_withdraw_only: Some(w),
            ..Default::default()
        }));
        assert_eq!(network.sapling_withdraw_only_height(), Some(Height(w)));
        for height in [1, 16, yugen.min(w - 1), w - 1] {
            assert_eq!(
                sapling_withdraw_only(&deposit, Height(height), &network),
                Ok(())
            );
        }
        for height in [w, w + 1, w + 1_000] {
            assert_eq!(
                sapling_withdraw_only(&deposit, Height(height), &network),
                Err(TransactionError::SaplingWithdrawOnly)
            );
            assert_eq!(
                sapling_withdraw_only(&change, Height(height), &network),
                Ok(())
            );
        }
    }
}

/// The shared vectors through the transaction verifier service itself, as a block's transaction
/// and as a mempool candidate: from W every case the file marks invalid is refused with the rule
/// (before any state is asked), and no case is refused with it below W or where the file marks
/// it valid (those requests go on to the state, which this test does not serve, so they fail
/// for another reason). This exercises the rule's call in `Verifier::call`. The network has the
/// file's W with step 2 and Yugen at or below it (rule 5).
#[cfg(feature = "yugen")]
#[tokio::test]
async fn shared_vectors_through_the_transaction_verifier() {
    use std::collections::{HashMap, HashSet};

    use chrono::Utc;
    use tower::ServiceExt;
    use zakura_chain::{
        parameters::testnet::{ConfiguredActivationHeights, RegtestParameters},
        transaction::UnminedTx,
    };
    use zakura_state as zs;

    use crate::transaction::{Request, Verifier};

    let _init_guard = zakura_test::init();
    let vectors = load_pinned();
    let w = u32::try_from(vectors["withdrawOnlyHeight"].as_u64().expect("W")).expect("a height");
    let network = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        vault: Some(16),
        yugen: Some(16),
        pq_coinbase_step2: Some(w),
        sapling_withdraw_only: Some(w),
        ..Default::default()
    }));
    assert_eq!(network.sapling_withdraw_only_height(), Some(Height(w)));
    let state = tower::service_fn(|_: zs::Request| async {
        Err::<zs::Response, zs::BoxError>("this test serves no state".into())
    });

    let mut asked = 0;
    for case in vectors["cases"].as_array().expect("cases") {
        let name = case["name"].as_str().expect("name");
        let tx: Arc<Transaction> = Arc::new(
            hex::decode(case["hex"].as_str().expect("hex"))
                .expect("hex")
                .zcash_deserialize_into()
                .expect("the vector parses"),
        );
        for check in case["checks"].as_array().expect("checks") {
            let height =
                Height(u32::try_from(check["height"].as_u64().expect("height")).expect("a height"));
            let valid = check["valid"].as_bool().expect("valid");
            let block = Request::Block {
                transaction_hash: tx.hash(),
                transaction: tx.clone(),
                known_outpoint_hashes: Arc::new(HashSet::new()),
                known_utxos: Arc::new(HashMap::new()),
                height,
                time: Utc::now(),
                vault_snapshot: None,
            };
            let mempool = Request::Mempool {
                transaction: UnminedTx::from(tx.clone()),
                height,
            };
            for (kind, request) in [("block", block), ("mempool", mempool)] {
                let verdict = Verifier::new_for_tests(&network, state)
                    .oneshot(request)
                    .await
                    .map(|_| ());
                let refused = verdict == Err(TransactionError::SaplingWithdrawOnly);
                assert_eq!(
                    refused, !valid,
                    "{name} as a {kind} transaction at {height:?}: {verdict:?}"
                );
                asked += 1;
            }
        }
    }
    assert_eq!(asked, 7 * 3 * 2);
}
