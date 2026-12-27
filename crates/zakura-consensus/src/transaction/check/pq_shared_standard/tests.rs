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

use kogany_vault::{
    act::SetCreateBody,
    state::{MemberRecord, MemberStatus, SetRecord, SetState, StateRead},
    Hash32, PubKeyBytes,
};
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

/// The row's signer sets, current and live, as `zakura-script` (`pq_combined_tests.rs`) builds
/// them; `None` for a row without them.
#[allow(clippy::unwrap_in_result)]
fn signer_sets(case: &Value) -> Option<SetState> {
    let sets = case.get("sets")?.as_array().expect("sets");
    let mut state = SetState::new();
    for set in sets {
        let id: [u8; 32] = hx(set, "setId").try_into().expect("32 bytes");
        let threshold = |key: &str| u8::try_from(set[key].as_u64().expect(key)).expect(key);
        let members = set["members"].as_array().expect("members");
        let params = SetCreateBody {
            seats: u8::try_from(members.len()).expect("seats"),
            unlock_threshold: threshold("unlockThreshold"),
            cancel_threshold: threshold("cancelThreshold"),
            slash_threshold: 1,
            flags: 0,
            rate_limit_bps: 0,
            rate_window: 1,
            liveness_window: 1000,
            bond_min: 1,
            bond_lock_min: 0,
            maturity: 0,
            admit_key: PubKeyBytes([2; 33]),
        };
        state.sets.insert(Hash32(id), SetRecord::new(params, 0));
        for member in members {
            let key: [u8; 33] = hex::decode(member.as_str().expect("a key"))
                .expect("hex")
                .try_into()
                .expect("33 bytes");
            let record = MemberRecord {
                // Live at the script runner's `HEIGHT`.
                last_act: 10,
                status: MemberStatus::Active,
                ..Default::default()
            };
            state.members.insert((Hash32(id), PubKeyBytes(key)), record);
        }
    }
    Some(state)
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
    let (mut replayed, mut groups) = (0, 0);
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
    assert_eq!(replayed, 207);
    assert!(groups > 0);
}

/// Every case of the combined file: input standardness, policy sigops, the mempool's total
/// sigops (`sigOps`), the policy refusal of every row valid in a block (ycash6
/// `AreInputsStandard`, then `MAX_STANDARD_TX_SIGOPS`, as `AcceptToMemoryPool` asks them), and
/// the transaction rules that refuse its two transaction rows, as ycash6 gives them. Every row is
/// replayed: a row with `sets` is judged over its signer sets, and a Yugen row (seven, three of
/// them Yugen transactions) by the same balance rule as the rest, against the vector's reason.
#[test]
fn combined_policy_and_transaction_rows() {
    let _init_guard = zakura_test::init();
    assert!(PqFeature::Shared.is_built());
    let doc = pinned("pq_combined_vectors.json", "ycash-pq-combined-vectors-1");
    let cases = doc["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 124);
    let (mut replayed, mut refused, mut policy, mut with_sets) = (0, 0, 0, 0);
    let (mut yugen_rows, mut yugen_leaves) = (0, 0);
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
        yugen_rows += usize::from(case["branchId"] == "59474e30");
        yugen_leaves += usize::from(tx.yugen().is_some());
        let sets = signer_sets(case);
        with_sets += usize::from(sets.is_some());
        let standard = are_inputs_standard(&tx, &spent, sets.as_ref().map(|s| s as &dyn StateRead));
        if standard != case["standardInputs"].as_bool().expect("standardInputs") {
            wrong.push(format!("{name}: standardInputs"));
        }
        // The sets reach the verdict: with no signature allowed, the set-signed input is not
        // standard (with no sets, only the signatures' size would be checked).
        if let Some(mut sets) = sets {
            for set in sets.sets.values_mut() {
                set.params.unlock_threshold = 0;
                set.params.cancel_threshold = 0;
            }
            if are_inputs_standard(&tx, &spent, Some(&sets)) {
                wrong.push(format!(
                    "{name}: standard over sets that allow no signature"
                ));
            }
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
        } else {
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
            // A Yugen row is judged by the same rule: its leaf's transfer adds to the value in
            // (ycash6 `GetValueIn`), which only the `yugen` build can decode; without it the
            // transparent value alone must cover the outputs, as it does in every Yugen row.
            let balance = tx.value_balance(&utxos);
            #[cfg(feature = "yugen")]
            let balance =
                balance.and_then(|vb| zakura_state::check::yugen::with_leaf_value(&tx, vb));
            match balance.map(|vb| vb.remaining_transaction_value()) {
                Ok(Ok(_)) => "",
                _ => "bad-txns-in-belowout",
            }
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
    assert_eq!(with_sets, 4);
    assert_eq!((yugen_rows, yugen_leaves), (7, 3));
}
