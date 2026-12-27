// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! The relay policy of shared post-quantum signatures against the policy columns of
//! `testdata/yellowback/pq_shared_vectors.json` (checked against `PIN` first): `standardInputs`
//! is ycash6 `AreInputsStandard` and `pqSigOps` is `GetPQSigOpCount(tx, view)`, both of which
//! skip a member of a group (`PQSharedPolicyRoles`, `src/policy/pqsharedpolicy.cpp`). The
//! consensus columns are replayed in `zakura-script` (`pq_shared_tests.rs`).
//!
//! The rows of `pq_combined_vectors.json` that have them give `isStandardTx` (ycash6
//! `IsStandardTx`) and `saplingNoDeposit` (the no-deposit rule from its height on): both are
//! checked here, where those rules live; the script verdicts are in `zakura-script`
//! (`pq_combined_tests.rs`).

use serde_json::Value;
use sha2::{Digest, Sha256};
use zakura_chain::{
    amount::Amount,
    block::Height,
    parameters::{
        testnet::{self, ConfiguredActivationHeights},
        Network, PqFeature,
    },
    serialization::ZcashDeserializeInto,
    transaction::Transaction,
    transparent,
};

use super::has_pq_shared_group;
use crate::{
    error::TransactionError,
    transaction::check::{
        sapling_no_deposit_at,
        ycash_standard::{are_inputs_standard, is_standard_tx, pq_sig_op_count, RelayPolicy},
    },
};

/// The vector file, after checking its SHA-256 against `PIN`.
fn vectors() -> Value {
    let doc = pinned("pq_shared_vectors.json");
    assert_eq!(doc["format"], "ycash-pq-shared-vectors-1");
    doc
}

/// A vector file of `testdata/yellowback`, after checking its SHA-256 against `PIN`.
fn pinned(name: &str) -> Value {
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
        .unwrap_or_else(|| panic!("{name} is pinned"));
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        want,
        "{name} differs from its PIN"
    );
    serde_json::from_slice(&bytes).expect("JSON")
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

/// The height of the combined rows: PQREADY, Falcon and Vault from here, and the next block's.
const HEIGHT: u32 = 10;

/// A configured testnet with PQREADY, Falcon and Vault at [`HEIGHT`].
fn combined_testnet() -> Network {
    testnet::Parameters::build()
        .with_activation_heights(ConfiguredActivationHeights {
            before_overwinter: Some(1),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            pqready: Some(HEIGHT),
            vault: Some(HEIGHT),
            ..Default::default()
        })
        .expect("a valid schedule")
        .clear_funding_streams()
        .to_network()
        .expect("a valid configured testnet")
}

/// The combined rows' `isStandardTx` (ycash6 `IsStandardTx`'s reason) and `saplingNoDeposit`
/// (the no-deposit rule's reject text from its height on, empty for a pass), on every row that
/// has them; below the height a valid row passes the rule, and `IsStandardTx` has no objection
/// to a valid row without `isStandardTx`.
#[test]
fn combined_policy_fields_are_ycash6s() {
    let _init_guard = zakura_test::init();
    let doc = pinned("pq_combined_vectors.json");
    assert_eq!(doc["format"], "ycash-pq-combined-vectors-1");
    let cases = doc["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 124);
    let network = combined_testnet();
    let height = Height(HEIGHT);
    let (mut standard_tx, mut no_deposit, mut standard_valid) = (0, 0, 0);
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let valid = case["valid"].as_bool().expect("valid");
        let tx: Transaction = match hx(case, "tx").zcash_deserialize_into() {
            Ok(tx) => tx,
            // A build without the Yugen version group cannot parse those rows; no other.
            Err(_) if case["branchId"] == "59474e30" => continue,
            Err(error) => panic!("{name}: {error}"),
        };
        let standard = is_standard_tx(&tx, &network, height, &RelayPolicy::default())
            .err()
            .map(|reason| reason.as_str());
        if let Some(want) = case.get("isStandardTx") {
            assert_eq!(
                standard,
                Some(want.as_str().expect("isStandardTx: a reason")),
                "{name}: isStandardTx"
            );
            standard_tx += 1;
        } else if valid {
            assert_eq!(
                standard, None,
                "{name}: IsStandardTx objects to a valid row"
            );
            standard_valid += 1;
        }
        if let Some(want) = case.get("saplingNoDeposit") {
            let text = |verdict: Result<(), TransactionError>| match verdict {
                Ok(()) => "",
                Err(TransactionError::SaplingNoDeposit) => "bad-txns-sapling-no-deposit",
                Err(error) => panic!("{name}: {error}"),
            };
            assert_eq!(
                text(sapling_no_deposit_at(&tx, height, Some(height))),
                want.as_str().expect("saplingNoDeposit: a reason"),
                "{name}: saplingNoDeposit"
            );
            if valid {
                assert_eq!(
                    text(sapling_no_deposit_at(&tx, Height(HEIGHT - 1), Some(height))),
                    "",
                    "{name}: below the no-deposit height"
                );
            }
            no_deposit += 1;
        }
    }
    assert_eq!((standard_tx, no_deposit), (1, 8));
    assert!(standard_valid > 0);
}
