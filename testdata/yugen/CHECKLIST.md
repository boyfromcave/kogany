# Yugen cross-line checklist (kogany)

Every ycash6 Yugen gtest (`src/gtest/test_yugen.cpp`, ycash6 `upgrade/yugen` at `2e17f797b`) and the kogany
package that gives it a Rust counterpart (workspace plan `docs/plans/kogany/kogany-yugen-m5-plan.md`, §0.2
rule 4 (i)). A row closes when the Rust test exists, asserts every schema key the gtest asserts, and passes.
Verdicts are compared by class, not by reason string.

The vector files beside this file are byte-identical copies of `yugen-spec` `e93f977` `vectors/`
(`PIN` lists their SHA-256; `crates/kogany-yugen/tests/vectors_pin.rs` checks them). Vectors exported by
ycash6 (package YV: `transactions.json`, `blocks.json`, `verifier.json`) are copied byte for byte into `yv/` with
their own `yv/PIN` and ycash6's own `SHA256SUMS` (checked by the same test file and by
`crates/kogany-yugen/tests/verifier_corpus.rs`, which replays `verifier.json`; `crates/zakura-chain/tests/yugen_vectors.rs`
replays the transactions and blocks).

| ycash6 gtest | kogany package | Rust test | State |
|---|---|---|---|
| `Yugen.TransferVectors` | Y3 | `kogany-yugen` `tests/structure.rs` `transfer_vectors_decode_or_refuse_as_the_reference` | done |
| `Yugen.TransactionRoundTrip` | Y3 | `zakura-chain` `tests/yugen_vectors.rs` `yugen_transactions_replay_byte_for_byte` | done |
| `Yugen.ResolveAnchor` | Y6 | `kogany-yugen` `state::tests::resolve_anchor_matches_ycash6` | done |
| `Yugen.TxidExcludesProofs` | Y3 | `zakura-chain` `tests/yugen_vectors.rs` `yugen_transactions_replay_byte_for_byte` | done |
| `Yugen.ValueBalanceRange` | Y3, Y7 | `kogany-yugen` `tests/structure.rs` `value_balance_and_fee_stay_within_max_money`; `zakura-consensus` `transaction::yugen::tests::leaf_vectors_pay_their_declared_fee` (the value contributions to fees) | done |
| `Yugen.PQRecheckAcceptsYugenGroup` | Y3 | — | pending |
| `Yugen.KindFromCommittedBytes` | Y3 | `kogany-yugen` `tests/structure.rs` `kind_from_committed_bytes` (bundle half after Y8) | partial |
| `Yugen.KindMarkerIsFirstByte` | Y3 | `kogany-yugen` `tests/structure.rs` `kind_marker_is_the_first_byte` (bundle decoding after Y8) | partial |
| `Yugen.KindOfSpecVectors` | Y3 | `kogany-yugen` `tests/structure.rs` `kind_of_spec_vectors` | done |
| `Yugen.SighashVector` | Y1, Y3 | — | pending |
| `Yugen.LeafEnvelopeIsFixed` | Y3 | `kogany-yugen` `tests/structure.rs` `leaf_envelope_is_fixed` | done |
| `Yugen.LeafWeightClass` | Y7 | `kogany-yugen` `tests/structure.rs` `leaf_weight_class` | done |
| `Yugen.PeerVerifyBudget` | Y9 | — | pending |
| `Yugen.PeerVerifyBudgetFairShare` | Y9 | — | pending |
| `Yugen.RefusalBackoffDoubles` | Y9 | — | pending |
| `Yugen.BlockSizeExcludesSidecar` | Y4, Y7 | — | pending |
| `Yugen.DoubleSpendBlockIsAVerdict` | Y7 | `kogany-yugen` `tests/leaf_rules.rs` `double_spend_block_is_a_verdict`; `zakura-state` `chain::yugen::tests::a_spent_nullifier_refuses_the_block_and_the_write_path_skips_it` | done |
| `Yugen.HelperFailureRetriesAreBounded` | Y4, Y5 | — | pending |
| `Yugen.BundleTrialWritesNoProofFile` | Y4 (no proof files: the counterpart asserts a trial verification writes no state) | — | pending |
| `Yugen.BundleMalformedAcceptIsAHelperFailure` | Y5 (in-process there is no ACCEPT document to parse; the counterpart: a panic in a linked crate is a failure, never a verdict) | `kogany-yugen` `verify::tests::a_panic_is_a_failure_never_a_verdict` | done |
| `Yugen.BundleCacheKeyHasVerifierOptions` | Y5 | `kogany-yugen` `cache::tests::bundle_cache_key_has_verifier_options` | done |
| `Yugen.BundleEnvelopeIsFixed` | Y3 | `kogany-yugen` `tests/structure.rs` `bundle_envelope_is_fixed` | done |
| `Yugen.BundleVectors` | Y8 | — | pending |
| `Yugen.BundleVbRecordsConnect` | Y8 | — | pending |
| `Yugen.BundleRecordInputTrackedByModule` | Y8 | — | pending |
| `Yugen.BundlePreScanStopsAtFailingTransfer` | Y8 | — | pending |
| `Yugen.MempoolHelperFailureIsRemembered` | Y9 | — | pending |
| `Yugen.MempoolModuleFaultIsNotJudged` | Y9 | — | pending |
| `Yugen.MempoolLocalHelperFaultIsNotRemembered` | Y9 | — | pending |
| `Yugen.MempoolOwnTxSkipsRefusalCache` | Y9 | — | pending |
| `Yugen.MempoolBundleSkipsIsRemembered` | Y9 | — | pending |
| `Yugen.BundleDepositSpentNullifier` | Y8 | — | pending |
| `Yugen.BundleImmatureCoinbaseDeposit` | Y8 | — | pending |
| `Yugen.BundleCoinbaseDepositSkipped` | Y8 | — | pending |
| `Yugen.BundleUnknownModuleTakesRecordedMask` | Y8 (M5-D9: the module's answer is always known; recorded as not applicable or as the known-answer case) | — | pending |
| `Yugen.BundleDecisionsMatchAskEveryCoin` | Y8 | — | pending |
| `Yugen.LeafValueCapAndGrossCap` | Y7 | `kogany-yugen` `tests/leaf_rules.rs` `leaf_value_cap_and_gross_cap` | done |
| `Yugen.RatchetAndOutflowCapVectors` | Y7 | `kogany-yugen` `tests/leaf_rules.rs` `ratchet_and_outflow_cap_vectors` | done |
| `Yugen.DecodeRecordManyInputsIsFast` | Y8 | — | pending |

## Leaf refusal reasons: parity with ycash6 (package Y7)

Every reason ycash6 gives a leaf (`upgrade/yugen` `2e17f797b`, plus §7.9 rule 1b, SPEC-219, from
`fix/k1-withdrawal-class`), where kogany decides it and with which class. "CP" is ycashd's
`BodyCorruption::Possible`: kogany's non-verdict class (score 0, body fetched again, M5-D7). The order
within each layer is ycashd's; the layers run in ycashd's order except as finding KY-13 says.

| Reason | ycash6 (place, DoS/class) | kogany (place, score/class) | Test |
|---|---|---|---|
| `bad-yugen-tx-before-activation` | `ContextualCheckTransaction`, 100 (10 in the mempool) | `transaction/yugen.rs` `check`, same | `before_activation_the_yugen_group_is_refused_as_ycashd` |
| `bad-txns-no-source-of-funds` / `-no-sink-of-funds` | `CheckTransaction`: a Yugen transfer is both | `check::has_inputs_and_outputs`: same exemption | `leaf_vectors_pay_their_declared_fee` |
| `bad-yugen-transfer-<why>` | `CheckLeafTransferStructure`, 100 | `leaf::check_leaf`, 100 | `transfer_vectors_decode_or_refuse_as_the_reference` |
| `bad-yugen-vb-range` | same, 100 | same, 100 | `value_balance_and_fee_stay_within_max_money` |
| `bad-yugen-leaf-without-leaffee` | same, 100 | same, 100 | `leaf_structure_rules_in_ycashd_order` |
| `bad-yugen-canary-unsupported` | same, 0 | same, 0 | same |
| `bad-yugen-proof-missing`, `-proof-too-long` | same, CP | same, CP | `kind_from_committed_bytes`, `leaf_structure_rules_in_ycashd_order` |
| `bad-yugen-leaf-weight` | same, 100 (committed bytes) / CP (proofs) | same | `leaf_weight_class` |
| `bad-yugen-leaf-withdrawal-inputs`, `-outputs` (SPEC-219) | same, 100, after W4 | same, 100, after W4 | `leaf_withdrawal_outputs_sum_to_its_value_balance`, `a_leaf_withdrawal_paying_other_than_its_value_balance_is_refused` |
| `bad-yugen-leaf-transparent-without-vb`, `-tx-shielded-parts`, `-leaf-locktime`, `-leaf-expiry` | `CheckLeafEnvelope`, 100 | `envelope::check`, 100 | `leaf_envelope_is_fixed` |
| `bad-yugen-anchor` | `yugen::ConnectBlock`, 100 | contextual `Transition::apply_leaf`, 100 | `the_anchor_must_resolve_on_this_chain`, `an_anchor_off_the_chain_refuses_the_block` |
| `bad-yugen-nullifier-spent` | same, 100 | same, 100 | `double_spend_block_is_a_verdict` |
| `bad-yugen-withdrawal-above-k` | same, 100 | same, 100 | `leaf_value_cap_and_gross_cap` |
| `bad-yugen-turnstile` | same, 100 | same, 100 | `the_turnstile_pays_every_fee_from_b` |
| `bad-yugen-value-cap` | same, 100 | same, 100 | `leaf_value_cap_and_gross_cap` |
| `bad-yugen-proof` | same, after the rules above, CP | semantic block verifier `verify_leaf_proofs`, CP | `leaf_proofs_are_verified_against_the_parents_anchor` |
| `yugen-verifier-failed` | same, an error (never a verdict) | same stage, CP (never a verdict) | same |
| `bad-yugen-block-weight` | same, CP | semantic `check_weight` (Y4), CP | `w3_bounds_the_block_with_its_sidecar_from_yugen_on` |
