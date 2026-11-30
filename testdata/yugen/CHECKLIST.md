# Yugen cross-line checklist (kogany)

Every ycash6 Yugen gtest (`src/gtest/test_yugen.cpp`, ycash6 `upgrade/yugen` at `2e17f797b`) and the kogany
package that gives it a Rust counterpart (workspace plan `docs/plans/kogany/kogany-yugen-m5-plan.md`, §0.2
rule 4 (i)). A row closes when the Rust test exists, asserts every schema key the gtest asserts, and passes.
Verdicts are compared by class, not by reason string.

The vector files beside this file are byte-identical copies of `yugen-spec` `vectors/` at the revisions `PIN` names (0.6.0 for the rule vectors)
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
| `Yugen.KindFromCommittedBytes` | Y3, Y8 | `kogany-yugen` `tests/structure.rs` `kind_from_committed_bytes` | done |
| `Yugen.KindMarkerIsFirstByte` | Y3 | `kogany-yugen` `tests/structure.rs` `kind_marker_is_the_first_byte` (bundle decoding after Y8) | partial |
| `Yugen.KindOfSpecVectors` | Y3 | `kogany-yugen` `tests/structure.rs` `kind_of_spec_vectors` | done |
| `Yugen.SighashVector` | Y1, Y3 | — | pending |
| `Yugen.LeafEnvelopeIsFixed` | Y3 | `kogany-yugen` `tests/structure.rs` `leaf_envelope_is_fixed` | done |
| `Yugen.LeafWeightClass` | Y7 | `kogany-yugen` `tests/structure.rs` `leaf_weight_class` | done |
| `Yugen.PeerVerifyBudget` | Y9 | `kogany-yugen` `relay::tests::peer_verify_budget`; `zakura-consensus` `transaction::yugen_mempool::tests::no_token_defers` | done |
| `Yugen.PeerVerifyBudgetFairShare` | Y9 | `kogany-yugen` `relay::tests::peer_verify_budget_fair_share` | done |
| `Yugen.RefusalBackoffDoubles` | Y9 | `kogany-yugen` `relay::tests::refusal_backoff_doubles`, `backoff_table_defers_until_the_end` | done |
| `Yugen.BlockSizeExcludesSidecar` | Y4, Y7 | — | pending |
| `Yugen.DoubleSpendBlockIsAVerdict` | Y7 | `kogany-yugen` `tests/leaf_rules.rs` `double_spend_block_is_a_verdict`; `zakura-state` `chain::yugen::tests::a_spent_nullifier_refuses_the_block_and_the_write_path_skips_it` | done |
| `Yugen.HelperFailureRetriesAreBounded` | Y4, Y5 | — | pending |
| `Yugen.BundleTrialWritesNoProofFile` | Y4 (no proof files: the counterpart asserts a trial verification writes no state) | — | pending |
| `Yugen.BundleMalformedAcceptIsAHelperFailure` | Y5 (in-process there is no ACCEPT document to parse; the counterpart: a panic in a linked crate is a failure, never a verdict) | `kogany-yugen` `verify::tests::a_panic_is_a_failure_never_a_verdict` | done |
| `Yugen.BundleCacheKeyHasVerifierOptions` | Y5 | `kogany-yugen` `cache::tests::bundle_cache_key_has_verifier_options` | done |
| `Yugen.BundleEnvelopeIsFixed` | Y3 | `kogany-yugen` `tests/structure.rs` `bundle_envelope_is_fixed` | done |
| `Yugen.BundleVectors` | Y8 | `kogany-yugen` `tests/bundle_rules.rs` `bundle_vectors` (all 52 decode rejects with the spec's exact error: kogany decodes in full, see the bundle table) | done |
| `Yugen.BundleVbRecordsConnect` | Y8 | — | pending |
| `Yugen.BundleRecordInputTrackedByModule` | Y8 | `tests/bundle_rules.rs` `a_coin_the_module_tracks_is_skipped` (the decision; the YED state read with the node wiring) | partial |
| `Yugen.BundlePreScanStopsAtFailingTransfer` | Y8 | `tests/bundle_rules.rs` `the_pre_scan_stops_at_a_failing_transfer` (the decision; the block counterpart with the node wiring) | partial |
| `Yugen.MempoolHelperFailureIsRemembered` | Y9 | `kogany-yugen` `relay::tests::judgement_follows_ycashd` (the policy; the helper run in the mixed topology, Y13) | partial |
| `Yugen.MempoolModuleFaultIsNotJudged` | Y9 | `zakura-consensus` `transaction::yugen_mempool::tests::a_node_fault_is_not_judged` | done |
| `Yugen.MempoolLocalHelperFaultIsNotRemembered` | Y9 | `kogany-yugen` `relay::tests::judgement_follows_ycashd` (`HELPER_NOT_RUN`, timeout) | partial |
| `Yugen.MempoolOwnTxSkipsRefusalCache` | Y9 | — | pending |
| `Yugen.MempoolBundleSkipsIsRemembered` | Y9 | `zakura-consensus` `transaction::yugen_mempool::tests::a_refusal_is_remembered_at_its_tip_for_peers_only` (the skip from the state trial: `zakura-state` `service::yugen::mempool_trial`) | done |
| `Yugen.BundleDepositSpentNullifier` | Y8 | `tests/bundle_rules.rs` `spent_nullifiers_and_spent_coins_skip` (the decision) | partial |
| `Yugen.BundleImmatureCoinbaseDeposit` | Y8 | `tests/bundle_rules.rs` `coinbase_and_same_block_coins_are_skipped` (the decision) | partial |
| `Yugen.BundleCoinbaseDepositSkipped` | Y8 | `tests/bundle_rules.rs` `coinbase_and_same_block_coins_are_skipped` (the decision) | partial |
| `Yugen.BundleUnknownModuleTakesRecordedMask` | Y8 (kogany re-verifies no block, so there is no recorded mask to take: an unknown answer is a node fault, M5-D9) | `tests/bundle_rules.rs` `an_unknown_module_answer_is_a_fault_unless_the_deposit_is_skipped` | done |
| `Yugen.BundleDecisionsMatchAskEveryCoin` | Y8 | `tests/bundle_rules.rs` `decisions_match_asking_every_coin` | done |
| `Yugen.LeafValueCapAndFreeWithdrawal` (ycash6 `b5/free-movement`) | Y7 | `kogany-yugen` `tests/leaf_rules.rs` `leaf_value_cap_and_free_withdrawal`; `tests/pool_cap.rs` `a_deposit_of_100_000_yec_and_a_whole_balance_withdrawal`, `a_cap_of_21_000_000_yec`, `a_deposit_across_a_raise_height` | done |
| `Yugen.PoolCapSchedule`, `Yugen.PoolCapVectors` (ycash6 `b5/free-movement`; they replace `Yugen.RatchetAndOutflowCapVectors`) | Y7 | `zakura-chain` `parameters::yugen_pool_cap::tests` (`pool_cap_schedule_vectors`, `every_network_has_the_flat_cap`); `kogany-yugen` `tests/pool_cap.rs` `pool_cap_block_vectors` | done |
| `Yugen.LeafDepositInputsAreOutputsPlusDeposit`, `Yugen.CoinbaseIsNeverYugen` (ycash6 `b5/free-movement`; SPEC-220, SPEC-221) | Y7 | `zakura-consensus` `transaction::yugen::tests::a_leaf_deposit_inputs_are_its_outputs_plus_the_deposit`, `a_coinbase_is_never_a_yugen_transaction`; `kogany-yugen` `tests/leaf_rules.rs` `leaf_connect_vectors` (SPEC-219, SPEC-220) | done |
| `Yugen.BundleMinedOnce`, `Yugen.BundleOnceVectors` (ycash6 `b5/free-movement` addendum A-1; SPEC-234) | Y8 | `kogany-yugen` `tests/bundle_rules.rs` `bundle_once_vectors`; `zakura-state` `chain::yugen::tests::a_bundle_is_mined_at_most_once` | done |
| `Yugen.BundledDepositAtTheCapAndRunningDebit` (ycash6 `b5/free-movement`) | Y8 | `kogany-yugen` `tests/pool_cap.rs` `bundled_deposits_at_the_cap_and_the_running_debit` | done |
| `Yugen.DecodeRecordManyInputsIsFast` | Y8 | `tests/bundle_rules.rs` `decode_record_many_inputs_is_fast` | done |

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
| `bad-yugen-turnstile` | same, 100 | same, 100 | `the_turnstile_pays_every_fee_from_b` |
| `bad-yugen-value-cap` | same, 100 | same, 100 | `leaf_value_cap_and_gross_cap` |
| `bad-yugen-proof` | same, after the rules above, CP | semantic block verifier `verify_leaf_proofs`, CP | `leaf_proofs_are_verified_against_the_parents_anchor` |
| `yugen-verifier-failed` | same, an error (never a verdict) | same stage, CP (never a verdict) | same |
| `bad-yugen-block-weight` | same, CP | semantic `check_weight` (Y4), CP | `w3_bounds_the_block_with_its_sidecar_from_yugen_on` |

## Bundle refusal reasons: parity with ycash6 (package Y8)

The bundle rules' decisions are `kogany_yugen::bundle` (decode, `failure`, `decide`, the record run, W5),
replayed against `bundle.json` and `bundle_rules.json` (`connect`, `weight`). The node wiring (package Y8,
part 3): the coins in `zakura-state` (`block_transition`), B5 in the semantic block verifier
(`block::yugen::verify_bundle_proofs`), the masked rules in contextual validation
(`check::yugen::bundle_block_rules`: the masked pay, the deposit scripts through `zakura_script::
verify_deposit_input`, the record run and coinbase, W5, the coinbase bound without the skipped fees),
record-output sigops, the transparent pools index, a later spend of a record output in the same block. A
block's bundles are no longer refused. Since package Y9 the mempool checks a bundle as ycashd does (its
proofs from the mempool's proof store, filled by `yugen_submitbundle` in Y11b; without them
`bad-yugen-bundle-proofs-missing`, score 0). "Decision" in the kogany
column names where the decision is made; the "node" column says where it will be enforced.

| Reason | ycash6 (place, DoS/class) | kogany (decision, score/class) | Test |
|---|---|---|---|
| `bad-yugen-bundle-truncated`, `-vout`, `-vin`, `-withdrawal-sum`, `-canary`, `-transfer-<why>` | `CheckLeafTransferStructure` (`DecodeBundleTransfers`), 100 | `bundle::decode` in `leaf::check_bundle`, 100 | `bundle_vectors` |
| `bad-yugen-bundle-encoding` | same, 100, for the 17 errors its own reading finds | same, 100, for every other B1 error | `bundle_vectors`, `kind_from_committed_bytes` |
| B1 errors only ycashd's helper finds (anchor order and use, payee table, host scripts, funded canary, scheme mix: 20 vectors) | `yugen::ConnectBlock` helper, `bad-yugen-bundle-proof`, 100 (`proofs_bound`, review P-1) | structural, `bad-yugen-bundle-encoding`, 100: same class, earlier stage. A block that also lacks its sidecar is CP on ycash6 (`-proofs-missing` first) and a verdict on kogany; after the refetch both say verdict | `bundle_vectors` |
| `bad-yugen-bundle-transparent`, `-inline-proofs` (CP), `-weight` | `CheckLeafTransferStructure`, 100 / CP / 100 | `leaf::check_bundle`, same | `kind_from_committed_bytes`, `bundle_vectors` |
| `bad-yugen-bundle-locktime`, `-expiry`, `-tx-shielded-parts` | `CheckLeafEnvelope`, 100 | `envelope::check`, 100 | `bundle_envelope_is_fixed`, `bundle_vectors` |
| `bad-yugen-bundle-record-output` | `ConnectBundleCoins` (`BundleFailure`), 100 | `bundle::failure` / `decide`, 100; node: contextual | `the_pre_scan_stops_at_a_failing_transfer` |
| `bad-yugen-bundle-deposit-coin`, `-deposit-balance` | `ConnectBundleCoins`, 100 | `bundle::decide`, 100; node: contextual | `deposit_coins_balance_and_have_template_scripts`, `bundle_rules_connect_vectors` |
| S1, S2 (missing, spent, coinbase N-D13, this block's, tracked N-D12; locked: YK1), S3 | `ConnectBundleCoins`, a skip | `bundle::decide`, a skip (the K-1 lock is the `locked` hook, `false` until YK1) | `bundle_rules_connect_vectors` and the decision tests |
| `yugen-module-unknown` | `ConnectBundleCoins`, a state error (a re-verified block takes its recorded mask) | `DecideError::ModuleUnknown`: the node stops (M5-D9, M24-18) | `an_unknown_module_answer_is_a_fault_unless_the_deposit_is_skipped` |
| `bad-yugen-bundle-none-applied` | `ApplyBlockInner`, 100 | `Decision::none_applied`; node: contextual | `bundle_rules_connect_vectors` |
| `bad-yugen-record-run-count`, `-coinbase-records-missing`, `-coinbase-record-output` | `ApplyBlockInner`, 100 | `bundle::record_run`, `check_coinbase`, 100; node: contextual `bundle_block_rules` | `deposit_scripts_the_sidecar_and_the_record_run_are_checked_with_the_mask` (the vector claims no record: the run is empty) |
| `bad-yugen-bundle-weight-w5` | `ApplyBlockInner`, 100 | `weight::check_w5`, 100; node: contextual | `bundle_rules_weight_vectors` |
| `bad-yugen-bundle-anchor`, `-anchor-root` | `ApplyBlockInner` (B2), 100 | `Transition::apply_bundle`, 100; node: contextual | `state::tests::a_bundle_applies_its_decided_transfers` |
| `yugen-bundle-coins: …` (mask length, S1 or S3 differs) | `ApplyBlockInner`, a state error | `BundleApplyError::State`, a node fault | same |
| `bad-yugen-bundle-proofs-missing` (CP), `-proof-count` (CP), `-proof-unbound` (CP), `-proof`, `-deposit-script`, `-sidecar-entry` (CP) | `ApplyBlockInner`, as listed | B5 semantic (`verify_bundle_proofs`: `-proofs-missing` 10 CP, `-proof-count`/`-proof-too-long`/`-proof-unbound`/`-sidecar-entry` CP, `-proof` 100 when bound); `-deposit-script` contextual, 100 | `bundle_proofs_come_from_the_sidecar`, `deposit_scripts_the_sidecar_and_the_record_run_are_checked_with_the_mask`, `deposit_inputs_sign_the_deposit_sighash_under_sighash_all_only` |

