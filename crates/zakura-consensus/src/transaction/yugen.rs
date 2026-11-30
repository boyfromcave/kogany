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
    // SPEC-221 (yugen-spec 0.6.0 rule CB-2; ycash6 `b5/free-movement` `3e5d81c23`,
    // `ContextualCheckTransaction` after the activation check, before the version check): a coinbase is never a Yugen transaction (a leaf or a bundle). The record run is
    // plain outputs of an ordinary coinbase and is not affected. A verdict: the group and the
    // field are in the txid.
    if tx.is_coinbase() {
        return Err(TransactionError::YugenRejected {
            reason: "bad-yugen-coinbase",
            score: 100,
            corruption_possible: false,
        });
    }
    check_active(tx, network, height, mempool)
}

/// kogany (Yugen): §7.9 rule 1c (SPEC-220) for a leaf deposit, over its spent outputs.
///
/// Four-part check (AGENTS.md rule 4): ycashd checks a leaf deposit's input values against its
/// outputs plus the deposit in `Consensus::CheckTxInputs`, after the input loop and before the
/// shielded value is added, for blocks, the pool and its consistency check (ycash6
/// `src/main.cpp` `CheckTxInputs`, `src/yugen/leaf.cpp` `CheckLeafDepositBalance` at
/// `9fddd036b`). Zakura's transaction verifier knows the spent outputs once it has loaded them,
/// and has no `CheckTxInputs`. So the adaptation is this check where the verifier has them, before
/// the scripts and the fee (a block's) and after the relay fee rules (the mempool's, where
/// ycashd's `ContextualCheckInputs` runs `CheckTxInputs` after them). Rung: no new rule, the
/// reference node's own.
#[cfg(feature = "yugen")]
pub fn check_deposit_balance(
    tx: &Transaction,
    spent_utxos: &std::collections::HashMap<
        zakura_chain::transparent::OutPoint,
        zakura_chain::transparent::Utxo,
    >,
) -> Result<(), TransactionError> {
    let Some(field) = tx.yugen().filter(|f| !f.is_bundle()) else {
        return Ok(());
    };
    let Ok(t) = kogany_yugen::leaf::decode_transfer(&field.transfer) else {
        return Ok(());
    };
    if t.value_balance >= 0 {
        return Ok(());
    }
    let mut transparent_in: i64 = 0;
    for outpoint in tx.inputs().iter().filter_map(|i| i.outpoint()) {
        let Some(utxo) = spent_utxos.get(&outpoint) else {
            return Ok(());
        };
        transparent_in = transparent_in.saturating_add(i64::from(utxo.output.value));
    }
    let outputs: Vec<i64> = tx.outputs().iter().map(|o| i64::from(o.value())).collect();
    kogany_yugen::leaf::check_deposit_balance(&t, transparent_in, &outputs).map_err(|r| {
        TransactionError::YugenRejected {
            reason: r.reason,
            score: r.misbehavior_score(),
            corruption_possible: !r.is_verdict(),
        }
    })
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
    // Package Y9: a bundle's pool rules, proofs and masked rules at the tip are the mempool's
    // Yugen check (`yugen_mempool`), after this verifier.
    let _ = mempool;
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
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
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

    /// SPEC-221 (ycash6 `Yugen.CoinbaseIsNeverYugen`): a leaf or a bundle as a coinbase
    /// is refused, DoS 100, a verdict, right after the activation check.
    #[test]
    fn a_coinbase_is_never_a_yugen_transaction() {
        let network = network();
        for name in ["leaf-deposit", "leaf-withdrawal", "bundle-plain"] {
            let mut tx = vector(name);
            if let Transaction::V4 { inputs, .. } = &mut tx {
                *inputs = vec![zakura_chain::transparent::Input::Coinbase {
                    height: block::Height(40),
                    data: vec![0x51],
                    sequence: u32::MAX,
                }];
            }
            assert!(tx.is_coinbase(), "{name}");
            assert_eq!(
                reason(check(&tx, &network, block::Height(40), false)),
                Some(("bad-yugen-coinbase", 100, false)),
                "{name}"
            );
            // Before activation the group's own refusal stands.
            assert_eq!(
                reason(check(&tx, &network, block::Height(20), false)),
                Some(("bad-yugen-tx-before-activation", 100, false))
            );
        }
    }

    /// The record run's outputs are coinbase outputs and count their legacy sigops against the
    /// block's 20,000 as any output does (ycash6 `GetLegacySigOpCount` over every transaction
    /// of the block, `src/main.cpp:3927, 6281`): 1 a P2PKH payee, 0 a P2SH or a post-quantum
    /// one. A coinbase with a run of 150 P2PKH payees counts 150 more than without it, so a
    /// block whose other transactions count 19,850 is at the limit and one more is over.
    #[test]
    fn the_coinbase_record_run_counts_its_sigops() {
        use zakura_chain::transparent::{Input, Output, Script};
        use zakura_script::Sigops;
        let p2pkh = |i: u8| {
            let mut s = vec![0x76, 0xa9, 0x14];
            s.extend_from_slice(&[i; 20]);
            s.extend_from_slice(&[0x88, 0xac]);
            s
        };
        let mut p2sh = vec![0xa9, 0x14];
        p2sh.extend_from_slice(&[7; 20]);
        p2sh.push(0x87);
        let mut pqpkh = vec![0x20];
        pqpkh.extend_from_slice(&[7; 32]);
        pqpkh.extend_from_slice(&[0x51, 0xc2]);
        for (script, sigops) in [(p2pkh(1), 1), (p2sh.clone(), 0), (pqpkh.clone(), 0)] {
            assert!(kogany_yugen::yugen_ref::bundle::payout_template_ok(&script));
            assert_eq!(zakura_script::legacy_sigop_count(&script), sigops);
        }
        let coinbase = |run: &[Vec<u8>]| {
            let output = |script: &[u8]| Output {
                value: 1_000i64.try_into().expect("an amount"),
                lock_script: Script::new(script),
            };
            let mut outputs = vec![output(&p2pkh(0))];
            outputs.extend(run.iter().map(|s| output(s)));
            Transaction::V4 {
                inputs: vec![Input::Coinbase {
                    height: block::Height(40),
                    data: vec![0x51],
                    sequence: u32::MAX,
                }],
                outputs,
                lock_time: zakura_chain::transaction::LockTime::unlocked(),
                expiry_height: block::Height(0),
                joinsplit_data: None,
                sapling_shielded_data: None,
                yugen: None,
            }
        };
        let mut run: Vec<_> = (1..=150).map(p2pkh).collect();
        run.push(p2sh);
        run.push(pqpkh);
        let (plain, with_run) = (coinbase(&[]).sigops(), coinbase(&run).sigops());
        assert_eq!((plain, with_run), (1, 151));
        // The coinbase is no bundle: nothing is counted twice.
        assert_eq!(record_output_sigops(&coinbase(&run)), 0);
        let filler = crate::block::MAX_BLOCK_SIGOPS - with_run;
        assert_eq!(filler, 19_849);
        assert!(with_run + filler <= crate::block::MAX_BLOCK_SIGOPS);
        assert!(with_run + filler + 1 > crate::block::MAX_BLOCK_SIGOPS);
    }

    /// A leaf deposit naming one outpoint twice in its inputs is refused by the stock
    /// duplicate-input rule (ycashd `CheckTransactionWithoutProofVerification`,
    /// `bad-txns-inputs-duplicate`, `src/main.cpp:1832-1838`), which both nodes run before
    /// any Yugen rule; it never reaches SPEC-220's input sum.
    #[test]
    fn a_leaf_deposit_naming_an_outpoint_twice_is_a_duplicate_input() {
        let mut tx = vector("leaf-deposit");
        if let Transaction::V4 { inputs, .. } = &mut tx {
            let first = inputs.first().expect("an input").clone();
            inputs.push(first);
        }
        assert!(matches!(
            crate::transaction::check::spend_conflicts(&tx),
            Err(TransactionError::DuplicateTransparentSpend(_))
        ));
        assert!(crate::transaction::check::spend_conflicts(&vector("leaf-deposit")).is_ok());
    }

    /// SPEC-220 (ycash6 `Yugen.LeafDepositInputsAreOutputsPlusDeposit`): a leaf deposit's
    /// inputs are exactly its outputs plus the deposit; one zatoshi either way is refused, DoS
    /// 100, a verdict. A withdrawal and a bundle are not this rule's.
    #[test]
    fn a_leaf_deposit_inputs_are_its_outputs_plus_the_deposit() {
        use std::collections::HashMap;
        use zakura_chain::{amount::Amount, transparent};
        let tx = vector("leaf-deposit");
        let field = tx.yugen().expect("a Yugen transaction");
        let t = kogany_yugen::leaf::decode_transfer(&field.transfer).expect("decodes");
        assert!(t.value_balance < 0);
        let outputs: i64 = tx.outputs().iter().map(|o| i64::from(o.value())).sum();
        let need = outputs - t.value_balance;
        let inputs: Vec<_> = tx.inputs().iter().filter_map(|i| i.outpoint()).collect();
        assert!(!inputs.is_empty(), "the vector's deposit has inputs");
        let utxos = |total: i64| -> HashMap<transparent::OutPoint, transparent::Utxo> {
            let n = inputs.len() as i64; // a handful of inputs
            inputs
                .iter()
                .enumerate()
                .map(|(i, o)| {
                    let v = if i == 0 { total - (n - 1) } else { 1 };
                    let output = transparent::Output::new(
                        Amount::try_from(v).expect("in range"),
                        transparent::Script::new(&[0x51]),
                    );
                    (
                        *o,
                        transparent::Utxo {
                            output,
                            height: block::Height(35),
                            from_coinbase: false,
                        },
                    )
                })
                .collect()
        };
        assert_eq!(reason(check_deposit_balance(&tx, &utxos(need))), None);
        for off in [-1, 1] {
            assert_eq!(
                reason(check_deposit_balance(&tx, &utxos(need + off))),
                Some(("bad-yugen-leaf-deposit-balance", 100, false))
            );
        }
        assert_eq!(
            reason(check_deposit_balance(
                &vector("leaf-withdrawal"),
                &HashMap::new()
            )),
            None
        );
        assert_eq!(
            reason(check_deposit_balance(
                &vector("bundle-plain"),
                &HashMap::new()
            )),
            None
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

        // A well-formed bundle passes the structural rules in a block and in the mempool (the
        // bundle rules follow: Y8 in a block, the mempool's Yugen check, Y9).
        for mempool in [false, true] {
            assert_eq!(
                reason(check(&vector("bundle-plain"), &network, height, mempool)),
                None
            );
        }
    }
}
