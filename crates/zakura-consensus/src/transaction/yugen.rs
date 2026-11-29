//! kogany (Yugen M5, package Y3): the Yugen transaction rules of ycash6
//! `ContextualCheckTransaction` that need no chain state: the Yugen group only from Yugen's
//! activation, the structural leaf and bundle rules and the envelope (`src/yugen/leaf.cpp`).
//! The rules themselves live in `kogany-yugen` (plan §0.2 rule 2); this is the hook.
//!
//! Four-part check (AGENTS.md rule 4): ycashd refuses a Yugen-group transaction before
//! `UPGRADE_YUGEN` and runs `CheckLeafTransferStructure` and `CheckLeafEnvelope` on it in
//! `ContextualCheckTransaction` (ycash6 `src/main.cpp:1384-1401` at `upgrade/yugen`
//! `2e17f797b`). Zakura's v4 verifier admits a v4 transaction at any post-Sapling upgrade and
//! knows no Yugen field. So the adaptation is this check in the semantic v4 verifier, with
//! the height the request carries (the next block's for the mempool), proof-dependent refusals
//! classed as corruption possible (M5-D7). Rung: no new rule, the reference node's own.

use zakura_chain::{block, parameters::Network, transaction::Transaction};

use crate::error::TransactionError;

/// Refuses a Yugen transaction as ycashd does for a block at `height` (`mempool`: the next
/// block's height for a mempool request). Any other transaction passes.
pub fn check(
    tx: &Transaction,
    network: &Network,
    height: block::Height,
    mempool: bool,
) -> Result<(), TransactionError> {
    if !tx.is_yugen() {
        return Ok(());
    }
    if !network.is_yugen_active(height) {
        // ycashd's `dosLevelPotentiallyRelaxing`: 100 in a block, 10 in the mempool.
        return Err(TransactionError::YugenRejected {
            reason: "bad-yugen-tx-before-activation",
            score: if mempool { 10 } else { 100 },
            corruption_possible: false,
        });
    }
    check_active(tx, network, height, mempool)
}

#[cfg(feature = "yugen")]
fn check_active(
    tx: &Transaction,
    network: &Network,
    height: block::Height,
    mempool: bool,
) -> Result<(), TransactionError> {
    use kogany_yugen::{
        envelope::{self, Envelope},
        leaf::{self, Fields},
        reject::Reject,
    };
    use zakura_chain::serialization::ZcashSerialize;

    let Transaction::V4 {
        inputs,
        outputs,
        expiry_height,
        joinsplit_data,
        sapling_shielded_data,
        yugen: Some(field),
        ..
    } = tx
    else {
        return Ok(());
    };
    let to_error = |reject: Reject| TransactionError::YugenRejected {
        reason: reject.reason,
        score: reject.misbehavior_score(),
        corruption_possible: !reject.is_verdict(),
    };
    let output_values: Vec<i64> = outputs.iter().map(|o| i64::from(o.value())).collect();
    leaf::check_structure(&Fields {
        transfer: &field.transfer,
        proof_a_len: field.proof_a.len(),
        proof_b_len: field.proof_b.len(),
        has_transparent: !inputs.is_empty() || !outputs.is_empty(),
        has_inputs: !inputs.is_empty(),
        output_values: &output_values,
        serialized_size: tx.zcash_serialized_size(),
    })
    .map_err(to_error)?;
    let activation = network
        .yugen_activation_height()
        .expect("Yugen is active, so it has an activation height");
    envelope::check(
        &field.transfer,
        &Envelope {
            has_inputs: !inputs.is_empty(),
            has_outputs: !outputs.is_empty(),
            has_shielded_parts: sapling_shielded_data.is_some() || joinsplit_data.is_some(),
            lock_time: tx.raw_lock_time(),
            expiry_height: expiry_height.0,
        },
        height.0,
        activation.0,
    )
    .map_err(to_error)?;
    // Package Y8: a block's bundles are checked by the bundle rules (decisions and coins in the
    // state, B5 in the block verifier, the masked rules in contextual validation). The mempool
    // has no bundle decisions at the tip until package Y9, so a bundle that passes the
    // structural rules and the envelope is refused there without a score.
    if mempool && field.is_bundle() {
        return Err(TransactionError::YugenRejected {
            reason: "bad-yugen-bundle-unsupported",
            score: 0,
            corruption_possible: false,
        });
    }
    Ok(())
}

/// kogany (Yugen M5, package Y8): the legacy sigops of a bundle's record outputs, every
/// record's, applied or not; their script signatures are push-only (B6) and count 0.
///
/// Four-part check (AGENTS.md rule 4): ycashd's `GetLegacySigOpCount` adds every record output
/// script of a bundle to the transaction's count (ycash6 `src/main.cpp:955` at `upgrade/yugen`
/// `2e17f797b`). Zakura counts `tx.inputs()` and `tx.outputs()` only, and a record output is in
/// neither. So the adaptation is this count added to the transaction verifier's. Rung: no new
/// rule.
#[cfg(feature = "yugen")]
pub fn record_output_sigops(tx: &Transaction) -> u32 {
    let Some(field) = tx.yugen() else { return 0 };
    if !field.is_bundle() {
        return 0;
    }
    let Ok(bundle) = kogany_yugen::bundle::decode(&field.transfer) else {
        return 0;
    };
    bundle
        .records
        .iter()
        .flat_map(kogany_yugen::bundle::record_vout)
        .fold(0u32, |acc, (_, script)| {
            acc.saturating_add(zakura_script::legacy_sigop_count(&script))
        })
}

/// Without the `yugen` feature no network schedules Yugen (package Y2), so this is not reached;
/// it refuses rather than accept a transaction this build cannot check.
#[cfg(not(feature = "yugen"))]
fn check_active(
    _tx: &Transaction,
    _network: &Network,
    _height: block::Height,
    _mempool: bool,
) -> Result<(), TransactionError> {
    Err(TransactionError::YugenRejected {
        reason: "bad-yugen-tx-before-activation",
        score: 0,
        corruption_possible: false,
    })
}

#[cfg(all(test, feature = "yugen"))]
mod tests {
    use zakura_chain::{
        parameters::testnet::{ConfiguredActivationHeights, RegtestParameters},
        serialization::ZcashDeserializeInto,
        transaction::LockTime,
    };
    use zakura_header_chain::{BodyCommitmentKind, BodyVerificationClass};

    use super::*;

    /// ycash6 `yugen_activation.py`'s schedule: Vault at 16, Yugen at 32.
    fn network() -> Network {
        Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
            vault: Some(16),
            yugen: Some(32),
            ..Default::default()
        }))
    }

    /// A transaction of ycash6's shared vectors (`testdata/yugen/yv/transactions.json`).
    fn vector(name: &str) -> Transaction {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/yugen/yv/transactions.json");
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
        let v = doc["transactions"]
            .as_array()
            .expect("transactions")
            .iter()
            .find(|v| v["name"] == name)
            .expect("the vector exists");
        hex::decode(v["encoding"].as_str().expect("hex"))
            .expect("hex")
            .zcash_deserialize_into()
            .expect("the vector parses")
    }

    /// The vector's JSON entry.
    fn entry(name: &str) -> serde_json::Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/yugen/yv/transactions.json");
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
        doc["transactions"]
            .as_array()
            .expect("transactions")
            .iter()
            .find(|v| v["name"] == name)
            .expect("the vector exists")
            .clone()
    }

    /// Package Y7: every leaf of ycash6's shared vectors passes the structural rules with
    /// §7.9 rule 1b (SPEC-219), is a source and a sink of funds (ycash6's
    /// `bad-txns-no-source-of-funds` exemption), and gives its transaction `vb + fee`; a leaf
    /// without transparent inputs pays exactly the transfer's declared fee.
    #[test]
    fn leaf_vectors_pay_their_declared_fee() {
        use kogany_yugen::leaf::{self, Fields};
        use zakura_chain::serialization::ZcashSerialize;

        for name in [
            "leaf-plain",
            "leaf-packages",
            "leaf-deposit",
            "leaf-withdrawal",
        ] {
            let tx = vector(name);
            let v = entry(name);
            let fee = v["fee"].as_i64().expect("fee");
            let vb = v["value_balance"].as_i64().expect("value balance");
            assert_eq!(
                crate::transaction::check::has_inputs_and_outputs(&tx),
                Ok(())
            );
            let field = tx.yugen().expect("a Yugen leaf");
            let output_values: Vec<i64> =
                tx.outputs().iter().map(|o| i64::from(o.value())).collect();
            leaf::check_structure(&Fields {
                transfer: &field.transfer,
                proof_a_len: field.proof_a.len(),
                proof_b_len: field.proof_b.len(),
                has_transparent: !tx.inputs().is_empty() || !tx.outputs().is_empty(),
                has_inputs: !tx.inputs().is_empty(),
                output_values: &output_values,
                serialized_size: tx.zcash_serialized_size(),
            })
            .unwrap_or_else(|r| panic!("{name}: {r}"));
            assert_eq!(
                i64::from(zakura_state::check::yugen::leaf_value_contribution(&tx)),
                vb + fee,
                "{name}"
            );
            if tx.inputs().is_empty() {
                let paid = zakura_state::check::yugen::with_leaf_value(
                    &tx,
                    tx.value_balance(&Default::default())
                        .expect("no inputs to look up"),
                )
                .expect("in range")
                .remaining_transaction_value()
                .expect("not negative");
                assert_eq!(i64::from(paid), fee, "{name} pays its declared fee");
            }
        }
    }

    /// Package Y7, SPEC-219: a leaf withdrawal whose outputs do not sum to its value balance is
    /// refused as a verdict, before the envelope rules (ycashd's order).
    #[test]
    fn a_leaf_withdrawal_paying_other_than_its_value_balance_is_refused() {
        use zakura_chain::amount::Amount;
        let network = network();
        let mut tx = vector("leaf-withdrawal");
        if let Transaction::V4 { outputs, .. } = &mut tx {
            let first = outputs.first_mut().expect("a withdrawal has outputs");
            let value = i64::from(first.value);
            first.value = Amount::try_from(value + 1).expect("in range");
        }
        assert_eq!(
            reason(check(&tx, &network, block::Height(40), false)),
            Some(("bad-yugen-leaf-withdrawal-outputs", 100, false))
        );
    }

    fn reason(result: Result<(), TransactionError>) -> Option<(&'static str, u32, bool)> {
        match result {
            Ok(()) => None,
            Err(TransactionError::YugenRejected {
                reason,
                score,
                corruption_possible,
            }) => Some((reason, score, corruption_possible)),
            Err(other) => panic!("not a Yugen refusal: {other}"),
        }
    }

    #[test]
    fn before_activation_the_yugen_group_is_refused_as_ycashd() {
        let network = network();
        let leaf = vector("leaf-plain");
        assert_eq!(
            reason(check(&leaf, &network, block::Height(31), false)),
            Some(("bad-yugen-tx-before-activation", 100, false))
        );
        assert_eq!(
            reason(check(&leaf, &network, block::Height(31), true)),
            Some(("bad-yugen-tx-before-activation", 10, false))
        );
        assert_eq!(
            reason(check(
                &leaf,
                &Network::Mainnet,
                block::Height(3_000_000),
                false
            )),
            Some(("bad-yugen-tx-before-activation", 100, false))
        );
        let refused = check(&leaf, &network, block::Height(31), false).unwrap_err();
        assert_eq!(refused.mempool_misbehavior_score(), 100);
    }

    #[test]
    fn active_yugen_runs_the_structure_and_envelope_rules() {
        let network = network();
        let height = block::Height(40);
        let leaf = vector("leaf-plain");
        let first = reason(check(&leaf, &network, height, false));
        assert_ne!(
            first.map(|r| r.0),
            Some("bad-yugen-tx-before-activation"),
            "Yugen is active at 40"
        );

        // A stripped leaf: corruption possible, no score, bad delivery only.
        let mut stripped = leaf.clone();
        if let Transaction::V4 {
            yugen: Some(field), ..
        } = &mut stripped
        {
            field.proof_a.clear();
        }
        let error = check(&stripped, &network, height, false).unwrap_err();
        assert_eq!(
            reason(Err(error.clone())),
            Some(("bad-yugen-proof-missing", 0, true))
        );
        assert_eq!(error.mempool_misbehavior_score(), 0);
        assert_eq!(
            error.body_verification_class(),
            BodyVerificationClass::PayloadMismatch(BodyCommitmentKind::Other("yugen_proofs"))
        );

        // The envelope fixes the lock time of a leaf without inputs.
        let mut locked = leaf;
        if let Transaction::V4 { lock_time, .. } = &mut locked {
            *lock_time = LockTime::Height(block::Height(1));
        }
        assert_eq!(
            reason(check(&locked, &network, height, false)),
            Some(("bad-yugen-leaf-locktime", 100, false))
        );

        // A well-formed bundle passes in a block (the bundle rules follow, Y8) and waits for
        // the mempool's bundle decisions (Y9).
        assert_eq!(
            reason(check(&vector("bundle-plain"), &network, height, false)),
            None
        );
        assert_eq!(
            reason(check(&vector("bundle-plain"), &network, height, true)),
            Some(("bad-yugen-bundle-unsupported", 0, false))
        );
    }
}
