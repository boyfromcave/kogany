7432fd65a9608da255cc49e75d01399f33c09813

# Fix round: b7/ms-kogany (Falcon multisig outside consensus)

Rebase (step 1): old head `dcc9e7ff565160f2f0e7ea16fd034523c03d1226`, new head after the rebase
`c2b0d26550f2762472155a1c463640c7d1ff167b`, onto `3a2e6e3ad53efbed517db7f0cd09bad4c00bc8de`. One force-push with
`--force-with-lease`. No conflict. `cargo test -p zakura-script --features ycash --no-run` built alone: exit 0.
Seven commits follow, all fast-forward. Final code head: line 1.

ycash6 heads read: `upgrade/pqready` `0f32cd264`, `b7/in-hooks-policy` `f325d2580`, `b7/ms-policy`
`b0e8fda17de4b5f8d5c6b54384054d0fcefdb19b` (2026-12-25 11:50 UTC; it may still move).

`ms` = `crates/zakura-consensus/src/transaction/check/pq_multisig_standard`, `ch` =
`crates/zakura-chain/src/transparent/pq_multisig`.

## Findings

| Finding | Fix | Test | Fault caught |
|---|---|---|---|
| B1 input rule | `is_standard_input` uses `ycash_standard::push_only_stack`; the policy is the last stack item; `4k + 1` stack items (`a932db8`) | `standard_input_edges`: 521-byte push, `OP_RESERVED` first and mid-way, `OP_1NEGATE`, 17-key policy, `OP_n` last; 9,000 / 9,001 bytes with no push above 520. Differential check, below | Old rule planted: `ms/tests.rs:336` fails. Differential: 2,211 differences of 300,000 with the old rule, 0 with the fix |
| B2 opcode alive by the pin alone | The one-commit rule, not a gate (Deviations). Written at `PqFeature::is_built`, at the pin in `Cargo.toml`, under "Switching on" in `ms.rs`, in the `#[ignore]` text (`5491356`) | `no_multisig_spend_verifies_while_not_built`: the 16 rows ycash6 accepts by the opcode are `BAD_OPCODE` while not built | A scratch copy of the fork with a live `eval`, all 25 fork crates pointed at it: the test fails at "1-of-1, signers 1" (`spend_rows_decided_without_the_opcode` too). Manifest and lock restored |
| A1, B6 comments | `ch.rs` and `ms.rs` cite the multisig spec sections 3, 3.4, 3.6. ycash6 is named only where `upgrade/pqready` has the code (parser, policy hash, form test) | none: comments | none |
| A2 rows not replayed | `ch/tests.rs`: `key_rows_replay`, `policy_address_rows_replay`, `invalid_address_rows_are_refused` rewritten, `constants.versions`. `ms/tests.rs`: `constants_are_the_files` (`maxstandardscriptsig`, `maxstandardk`, `hashtype`, `branchids`). Both headers say what stays out and why (`4a244f8`, `6ddac5c`) | the four tests | Scheme byte 1: `key_rows_replay` and 4 more fail. Output id one byte off: `policy_address_rows_replay` and 2 more. Test decoder accepts any version: `invalid_address_rows_are_refused` (`:601`), `policy_address_rows_replay`. Any length: `invalid_address_rows_are_refused` (`:597`) |
| A3 points a to d | "Switching on" in `ms.rs`, items 1 to 4; the `#[ignore]` text points there | B2's test holds (d) | as B2 |
| B3 gate asks the wrong feature | `built` is `f == Multisig`, `not_built` is `f != Multisig` | `multisig_input_form`, `multisig_input_form_waits_for_the_switch` | Gate asks `Shared`: both fail (`:651`, `:730`) |
| B4 redeem script of an unparsable scriptSig | test only | `multisig_input_form`: P2SH coin, scriptSig `01 c3 05 00`, false | Last good push kept: `:697` fails |
| B5 P2SH without its length | test only | `multisig_input_form`: 22- and 24-byte `a9 14 .. 87`, form test and sigops | Length test removed: `:704` fails |
| B7 two notes | "Switching on" items 5 (a coin for every input) and 6 (the P2SH redeem count of `ycash_standard`) | none: notes | none |
| A4 coinbase | comment at `has_pq_multisig_input` | none: comment | none |
| A5 two copies | `OP_CHECKPQSIG`, `OP_16`, `get_op`, `is_pay_to_script_hash`, `last_push_if_push_only` are `pub(super)` in `ycash_standard`; the copies and the second tokenizer are gone from `ms.rs` (`29ce479`) | every `pq_multisig` test; differential repeated after it | P12 above is now planted in the shared function |
| A6 file parsed on every call | `vector_txs` parses once (`OnceLock`) | the `ms` tests take 0.1 s, were 14 to 22 s | none: speed |

## Differential check (not committed)

Oracle: ycash6 `b0e8fda17`. Linked whole: `script/script.cpp`, `script/pqmultisig.cpp`,
`policy/pqmultisigpolicy.cpp`, `crypto/sha256.cpp`, `uint256.cpp`. Cut verbatim by a script: `AnyOpcode`,
`AnyInputOpcode`, both `GetPQSigOpCount`, `MatchPQMultisig`, the `TX_PQMULTISIG` branch of `AreInputsStandard`, and of
`EvalScript` the part a push-only script runs. Stand-ins: `script/interpreter.h`, `hash.h`, `rust/ed25519.h`, the
sizes and the key hash of `crypto/pq/scheme.cpp`, `CTransaction`, `CTxOut`, `CFeeRate::GetFee`. The forms switch is
set with `SetPQMultisigFormsBuiltForTest(true)`.

500,000 generated cases (5 seeds): `k`, `n` 0 to 18 and 255, short, long, swapped and duplicate hashes, `OP_RESERVED`,
521-byte pushes, `OP_n`, `OP_1NEGATE`, non-push opcodes, PUSHDATA4, truncation, 8,999 to 9,002 bytes, mutated outputs,
P2SH near misses, random scripts.

| Rule | Differences |
|---|---|
| Input rule (with `IsStandardTx`'s push-only test before it) | 0 (41,915 cases standard) |
| Sigops of an input | 0 (347,813 cases above 0) |
| Form test | 0 (348,526 cases true) |
| Output kind, dust (2,541) | 0 (166,523 multisig outputs) |

## What ran, on line 1's head

- `cargo fmt --all -- --check`: clean.
- `cargo clippy -p zakura-chain -p zakura-consensus -p zakura-script --features .../ycash --all-targets -- -D warnings`: clean.
- `cargo test` of the three crates with `ycash`:
  - zakura-chain: 551 passed, 2 ignored; its three integration files 5 passed.
  - zakura-consensus lib: 283 passed, 4 ignored (one is `spend_rows_interpreter_replay`).
  - zakura-consensus `vault_chain` 2, `vault_fuzz_verdicts` 2 passed; `nu7_diff_dump` 1 ignored.
  - zakura-consensus `mixed_shapes_chain`: 1 passed, **1 failed** (`mixed_shape_chain2_commits_through_the_pipeline`,
    `JoinError::Cancelled`). Intermittent: 2 of 6 runs here. On the base `3a2e6e3` alone: 4 of 12 runs. Not from this branch.
  - zakura-script: 54 and 9 passed.
- The `pq_multisig` tests: 11 in zakura-chain, 13 in zakura-consensus, 1 ignored.

## Deviations

- **The sentence the spec needs (3.6, input).** "The node first runs the scriptSig as a script with no flags
  (`EvalScript`, `SCRIPT_VERIFY_NONE`). If that fails (a push above 520 bytes, an `OP_RESERVED`, more than 1,000
  items) the input is `bad-txns-nonstandard-inputs`. The `4k + 1` pushes and the policy of this rule are the items
  of the stack it leaves." The model `pq_multisig.py standard_input` needs the same step.
- B2: the rule, not a gate. The fork has no flag for `0xc3`; a gate in kogany means a change in the fork or a
  scan of scripts in consensus code. Neither is a smallest change, and no switch is to be flipped.
- B2 added a comment at the pin in the root `Cargo.toml` and a doc comment at `PqFeature::is_built`
  (`network_upgrade.rs`). No code there changed. The pin did not move. `Multisig` is not built.
- A1, B6: `CPQMultisigID`, `GetScriptForPQMultisig`, `TX_PQMULTISIG`, `PQMultisigSpendInputSize` and the multisig
  lines of `policy.cpp` now exist on `b7/ms-policy` `b0e8fda17`, not merged. The comments cite the spec, as asked.
- Existing tests changed: `standard_input_edges` (the 9,000-byte case; B1 reverses it), `built` / `not_built` (B3),
  `invalid_address_rows_are_refused` (A2, rewritten).
- A5 changes `ycash_standard.rs`: five items become `pub(super)`. No rule changes there.
- A2: the address rows are read by a decoder in the test file. The tree has no multisig address type.
  `policy_address_rows_replay` asserts that `Address` refuses the valid texts, so it fails when the type arrives.
- `qa/kogany-own-tests.txt`: the four new tests were added by hand, sorted. `pin-tests` needs nextest.
- Spec section "3.7" (review A) is not cited: the reviews and ycash6 name 3, 3.3, 3.4 and 3.6 only.

## Limits

- `is_standard_input` refuses a scriptSig with a non-push opcode. ycash6's `AreInputsStandard` branch alone would
  run an `OP_NOP`; its `IsStandardTx` refuses the transaction before (`scriptsig-not-pushonly`), kogany's
  `is_standard_tx` too. Same verdict for the transaction, another reason. The oracle has the push-only test first.
- ycash6 has two switches (`PQMultisigBuilt` true, `PQMultisigFormsBuilt` false); kogany has one. With the forms
  switch off ycash6's input rule answers false and its `0xc3` costs 0. The comparison is with the switch set.
- The oracle's `EvalScript` is the push part, cut, not the whole function. It is complete for push-only scripts.
- B2's test cannot fail on this tree's pin. It was seen to fail only against the scratch fork.
- The address decoder of A2 is test code. No production code decodes a multisig address.

## Not verified

- The specification itself: it is in the workspace repository, not read here.
- `qa/kogany_audit.py`: `guards` and `pin-tests` (no nextest here); `greps`, `dormancy`, `decisions` (the upstream
  pin is not in this checkout). Commit messages were searched for attribution by hand: none.
- The `yugen` feature, the feature-off build, every other crate, a release build.
- ycash6 built as a node; its tests; `b7/ms-policy` after `b0e8fda17`.
- Any accepted multisig spend through an interpreter: `spend_rows_interpreter_replay` stays ignored.
- The cause of the intermittent `mixed_shapes_chain` failure.
