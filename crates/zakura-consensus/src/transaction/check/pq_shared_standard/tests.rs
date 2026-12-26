// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! The relay policy of shared post-quantum signatures against the policy columns of
//! `testdata/yellowback/pq_shared_vectors.json` (checked against `PIN` first): `standardInputs`
//! is ycash6 `AreInputsStandard` and `pqSigOps` is `GetPQSigOpCount(tx, view)`, both of which
//! skip a member of a group (`PQSharedPolicyRoles`, `src/policy/pqsharedpolicy.cpp`). The
//! consensus columns are replayed in `zakura-script` (`pq_shared_tests.rs`).
//!
//! `pq_combined_vectors.json` (TR-5b) the same way, with its two transaction rows: a duplicate
//! input (`spend_conflicts`, ycashd `bad-txns-inputs-duplicate`) and more out than in (the
//! remaining value, ycashd `bad-txns-in-belowout`). Its script columns are in `zakura-script`
//! (`pq_combined_tests.rs`).

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

use zakura_chain::{
    amount::Amount, block::Height, parameters::PqFeature, serialization::ZcashDeserializeInto,
    transaction::Transaction, transparent,
};

use super::has_pq_shared_group;
use crate::transaction::check::{
    spend_conflicts,
    ycash_standard::{
        are_inputs_standard, mempool_sig_op_count, pq_sig_op_count, MAX_STANDARD_TX_SIGOPS,
    },
};

/// The vector file, after checking its SHA-256 against `PIN`.
fn vectors() -> Value {
    pinned("pq_shared_vectors.json", "ycash-pq-shared-vectors-1")
}

/// A vector file of `testdata/yellowback`, after checking its SHA-256 against `PIN`.
fn pinned(name: &str, format: &str) -> Value {
    let dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yellowback");
    let bytes = std::fs::read(dir.join(name)).expect("the vector file");
    let pin = std::fs::read_to_string(dir.join("PIN")).expect("PIN");
    let want = pin
        .lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let sha = fields.next()?;
            (fields.next()? == format!("testdata/yellowback/{name}")).then_some(sha)
        })
        .expect("the vector file is pinned");
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        want,
        "differs from its PIN"
    );
    let doc: Value = serde_json::from_slice(&bytes).expect("JSON");
    assert_eq!(doc["format"], format);
    doc
}

fn hx(value: &Value, key: &str) -> Vec<u8> {
    hex::decode(value[key].as_str().unwrap_or_else(|| panic!("{key}: hex"))).expect("hex")
}

/// Every case: kogany's input standardness and policy sigops are ycash6's.
#[test]
fn policy_columns_are_ycash6s() {
    let _init_guard = zakura_test::init();
    assert!(PqFeature::Shared.is_built());
    let doc = vectors();
    let cases = doc["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 207);
    let (mut replayed, mut skipped_yugen, mut groups) = (0, 0, 0);
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let tx: Transaction = match hx(case, "tx").zcash_deserialize_into() {
            Ok(tx) => tx,
            // A build without the Yugen version group cannot parse those rows; no other.
            Err(_) if case["branchId"] == "59474e30" => {
                skipped_yugen += 1;
                continue;
            }
            Err(error) => panic!("{name}: {error}"),
        };
        let spent: Vec<transparent::Output> = case["spent"]
            .as_array()
            .expect("spent")
            .iter()
            .map(|coin| transparent::Output {
                value: Amount::try_from(coin["value"].as_u64().expect("value")).expect("amount"),
                lock_script: transparent::Script::new(&hx(coin, "script")),
            })
            .collect();
        assert_eq!(
            are_inputs_standard(&tx, &spent, None),
            case["standardInputs"].as_bool().expect("standardInputs"),
            "{name}: standardInputs"
        );
        assert_eq!(
            u64::from(pq_sig_op_count(&tx, &spent)),
            case["pqSigOps"].as_u64().expect("pqSigOps"),
            "{name}: pqSigOps"
        );
        let has_group = case["roles"]
            .as_array()
            .expect("roles")
            .iter()
            .any(|role| role != "NONE");
        assert_eq!(has_pq_shared_group(&tx, &spent), has_group, "{name}");
        groups += usize::from(has_group);
        replayed += 1;
    }
    assert_eq!(replayed + skipped_yugen, 207);
    assert!(skipped_yugen <= 6, "{skipped_yugen}");
    assert!(groups > 0);
}

/// Every case of the combined file: input standardness, policy sigops, the mempool's total
/// sigops (`sigOps`), the policy refusal of every row valid in a block (ycash6
/// `AreInputsStandard`, then `MAX_STANDARD_TX_SIGOPS`, as `AcceptToMemoryPool` asks them), and
/// the transaction rules that refuse its two transaction rows, as ycash6 gives them. Every row is
/// replayed, the Yugen rows included.
#[test]
fn combined_policy_and_transaction_rows() {
    let _init_guard = zakura_test::init();
    assert!(PqFeature::Shared.is_built());
    let doc = pinned("pq_combined_vectors.json", "ycash-pq-combined-vectors-1");
    let cases = doc["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 124);
    let (mut replayed, mut refused, mut policy) = (0, 0, 0);
    let mut wrong = Vec::new();
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let tx: Transaction = match hx(case, "tx").zcash_deserialize_into() {
            Ok(tx) => tx,
            Err(error) => panic!("{name}: {error}"),
        };
        let spent: Vec<transparent::Output> = case["spent"]
            .as_array()
            .expect("spent")
            .iter()
            .map(|coin| transparent::Output {
                value: Amount::try_from(coin["value"].as_u64().expect("value")).expect("amount"),
                lock_script: transparent::Script::new(&hx(coin, "script")),
            })
            .collect();
        let standard = are_inputs_standard(&tx, &spent, None);
        if standard != case["standardInputs"].as_bool().expect("standardInputs") {
            wrong.push(format!("{name}: standardInputs"));
        }
        if u64::from(pq_sig_op_count(&tx, &spent)) != case["pqSigOps"].as_u64().expect("pqSigOps") {
            wrong.push(format!("{name}: pqSigOps"));
        }
        let sig_ops = mempool_sig_op_count(&tx, &spent);
        if u64::from(sig_ops) != case["sigOps"].as_u64().expect("sigOps") {
            wrong.push(format!("{name}: sigOps {sig_ops}"));
        }

        // The policy refusal, for a row valid in a block (reasonClass empty or policy).
        let reason_class = case["reasonClass"].as_str().expect("reasonClass");
        if reason_class.is_empty() || reason_class == "policy" {
            let refusal = if !standard {
                "bad-txns-nonstandard-inputs"
            } else if sig_ops > MAX_STANDARD_TX_SIGOPS {
                "bad-txns-too-many-sigops"
            } else {
                ""
            };
            let reason = case["reason"].as_str().expect("reason");
            if refusal != reason {
                wrong.push(format!("{name}: policy {refusal:?}, want {reason:?}"));
            }
            policy += usize::from(reason_class == "policy");
        }

        // The transaction rules: the duplicate input first, as CheckTransaction comes first.
        let refusal = if spend_conflicts(&tx).is_err() {
            "bad-txns-inputs-duplicate"
        } else if case["branchId"] != "59474e30" {
            let utxos: HashMap<_, _> = tx
                .inputs()
                .iter()
                .zip(&spent)
                .filter_map(|(input, output)| {
                    Some((
                        input.outpoint()?,
                        transparent::Utxo::new(output.clone(), Height(1), false),
                    ))
                })
                .collect();
            match tx
                .value_balance(&utxos)
                .map(|vb| vb.remaining_transaction_value())
            {
                Ok(Ok(_)) => "",
                _ => "bad-txns-in-belowout",
            }
        } else {
            // A Yugen transfer moves value that the transparent balance does not hold.
            ""
        };
        let want = if case["reasonClass"] == "transaction" {
            case["reason"].as_str().expect("reason")
        } else {
            ""
        };
        if refusal != want {
            wrong.push(format!(
                "{name}: transaction rule {refusal:?}, want {want:?}"
            ));
        }
        refused += usize::from(!refusal.is_empty());
        replayed += 1;
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert_eq!(replayed, 124);
    assert_eq!(refused, 2);
    assert_eq!(policy, 6);
}
