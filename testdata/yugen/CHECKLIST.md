# Yugen cross-line checklist (kogany)

Every ycash6 Yugen gtest (`src/gtest/test_yugen.cpp`, ycash6 `upgrade/yugen` at `2e17f797b`) and the kogany
package that gives it a Rust counterpart (workspace plan `docs/plans/kogany/kogany-yugen-m5-plan.md`, §0.2
rule 4 (i)). A row closes when the Rust test exists, asserts every schema key the gtest asserts, and passes.
Verdicts are compared by class, not by reason string.

The vector files beside this file are byte-identical copies of `yugen-spec` `e93f977` `vectors/`
(`PIN` lists their SHA-256; `crates/kogany-yugen/tests/vectors_pin.rs` checks them). Vectors exported by
ycash6 (package YV, `transactions.json` and `blocks.json`) are copied byte for byte into `yv/` with their own
`yv/PIN` (checked by the same test file; `crates/zakura-chain/tests/yugen_vectors.rs` replays them).

| ycash6 gtest | kogany package | Rust test | State |
|---|---|---|---|
| `Yugen.TransferVectors` | Y3 | `kogany-yugen` `tests/structure.rs` `transfer_vectors_decode_or_refuse_as_the_reference` | done |
| `Yugen.TransactionRoundTrip` | Y3 | `zakura-chain` `tests/yugen_vectors.rs` `yugen_transactions_replay_byte_for_byte` | done |
| `Yugen.ResolveAnchor` | Y6 | — | pending |
| `Yugen.TxidExcludesProofs` | Y3 | `zakura-chain` `tests/yugen_vectors.rs` `yugen_transactions_replay_byte_for_byte` | done |
| `Yugen.ValueBalanceRange` | Y3 | `kogany-yugen` `tests/structure.rs` `value_balance_and_fee_stay_within_max_money` (the value contributions to fees: Y7) | partial |
| `Yugen.PQRecheckAcceptsYugenGroup` | Y3 | — | pending |
| `Yugen.KindFromCommittedBytes` | Y3 | `kogany-yugen` `tests/structure.rs` `kind_from_committed_bytes` (bundle half after Y8) | partial |
| `Yugen.KindMarkerIsFirstByte` | Y3 | `kogany-yugen` `tests/structure.rs` `kind_marker_is_the_first_byte` (bundle decoding after Y8) | partial |
| `Yugen.KindOfSpecVectors` | Y3 | `kogany-yugen` `tests/structure.rs` `kind_of_spec_vectors` | done |
| `Yugen.SighashVector` | Y1, Y3 | — | pending |
| `Yugen.LeafEnvelopeIsFixed` | Y3 | `kogany-yugen` `tests/structure.rs` `leaf_envelope_is_fixed` | done |
| `Yugen.LeafWeightClass` | Y7 | — | pending |
| `Yugen.PeerVerifyBudget` | Y9 | — | pending |
| `Yugen.PeerVerifyBudgetFairShare` | Y9 | — | pending |
| `Yugen.RefusalBackoffDoubles` | Y9 | — | pending |
| `Yugen.BlockSizeExcludesSidecar` | Y4, Y7 | — | pending |
| `Yugen.DoubleSpendBlockIsAVerdict` | Y7 | — | pending |
| `Yugen.HelperFailureRetriesAreBounded` | Y4, Y5 | — | pending |
| `Yugen.BundleTrialWritesNoProofFile` | Y4 (no proof files: the counterpart asserts a trial verification writes no state) | — | pending |
| `Yugen.BundleMalformedAcceptIsAHelperFailure` | Y5 | — | pending |
| `Yugen.BundleCacheKeyHasVerifierOptions` | Y5 | — | pending |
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
| `Yugen.LeafValueCapAndGrossCap` | Y7 | — | pending |
| `Yugen.RatchetAndOutflowCapVectors` | Y7 | — | pending |
| `Yugen.DecodeRecordManyInputsIsFast` | Y8 | — | pending |
