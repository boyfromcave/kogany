CHANGES NEEDED

Reviewer C. Head `7432fd65a9608da255cc49e75d01399f33c09813`, diff `3a2e6e3ad..7432fd65a`. Authority: ycash6 `b7/ms-policy` at `29891564b22d1723078c7ae977b998dfafe66b1d`.
No blocker. Two should findings, both small. No answer of today's node changes.
`ms` = `crates/zakura-consensus/src/transaction/check/pq_multisig_standard`, `ch` = `crates/zakura-chain/src/transparent/pq_multisig`, `pol` = ycash6 `src/policy`.

## Findings

1. **should** `ch.rs:201` (`pq_multisig_spend_input_size`), `ch.rs:190`. ycash6 `PQMultisigSpendInputSize` answers 0 unless `1 <= k <= n <= 16` (`pol/pqmultisigpolicy.cpp:27`, tested at `src/test/pq_multisig_policy_tests.cpp:183-184`). The Rust function has no such test and prices every pair. Inputs (k, n): (0, 0) 44 here, 0 there; (0, 1) 76 / 0; (2, 1) nonzero / 0; (6, 5) 9,657 / 0; (1, 17) 2,167 / 0; (17, 17) 27,367 / 0. All 305 pairs outside the range in 0..=20 differ; all 136 inside are equal. The dust rule passes (5, 16) only, so no relay answer differs. It is a public function and no kogany test names the rule. Return 0 outside the range and add ycash6's five pairs.
2. **should** `ms.rs:223`, `ch.rs:149`. No test defends that the `20k` sigops of a multisig input do not depend on the size of a push. ycash6 `PQMultisigInputSigOps` reads any push-only scriptSig (`pol/pqmultisigpolicy.cpp:57-68`, "The scriptSig may have any form"). Planted fault F8 (a push above 520 bytes gives the flat 320) survived every test. The code is right today. Input: scriptSig `4d0902 ‖ 00 x 521 ‖ 00 00 00 ‖ 22 0101 6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d` on a `20 <hash> 52 c3` coin: 20 in ycash6 and here, 320 with the fault. Add that case to `sig_op_count_of_inputs` or `spend_parse`.
3. **nit** `ms.rs:166`. `is_standard_input` alone refuses a scriptSig with a non-push opcode that ycash6's `AreInputsStandard` branch alone accepts. Input: `00 00 00 00 22 0101 6e34…a01d 61` (`OP_NOP` last): `EvalScript` leaves 5 items, the last a policy, so the branch answers true (`pol/policy.cpp:322-328`); Rust answers false. The transaction's verdict is equal: ycash6 `IsStandardTx` refuses it first (`scriptsig-not-pushonly`), and so does kogany (`ycash_standard.rs:544`). Only the reason could differ if a caller skips that test. The author lists it under Limits. Read, not run: my oracle has no `EvalScript` for non-push opcodes.
4. **nit** `ms.rs:7-11`, `ch.rs:7-9`. The comments say only the form test and the parser have ycash6 code to equal. True for `upgrade/pqready`. `b7/ms-policy` now has all four rules; cite them when it merges ("Switching on", item 7).
5. **nit** The task names "two later commits" after `b0e8fda1`. There is one: `29891564b`. See below.

## 1. Rust and C++ side by side

ycash6 forms switch set (`SetPQMultisigFormsBuiltForTest(true)`); with it off ycash6 answers false / 0 and kogany calls nothing.

| Rule | ycash6 | kogany | Differences in answer |
|---|---|---|---|
| Input | `policy.cpp:298-329`: size <= 9,000; `EvalScript(scriptSig, NONE)`; `IsStandardPQMultisigInput(stack)`: not empty, last item a policy, `4k + 1` items | `ms.rs:166`: size <= 9,000; `push_only_stack`; last item a policy; `4k + 1` items | None for push-only scriptSigs. Non-push opcode: finding 3 |
| Policy | `ParsePQMultisigPolicy` (`script/pqmultisig.cpp`) | `ch.rs:67` | None |
| Dust input size | `PQMultisigDustInputSize()` = `PQMultisigSpendInputSize(5, 16)` = 8,435 | `ms.rs:181-184`: 8,435; output 44; limit 2,541 at rate 100 | None. The helper outside its range: finding 1 |
| Opcode sigops | `GetPQSigOpCount(script)` `policy.cpp:468-480`: 20 per `0xc2`, 320 per `0xc3`, stops at the first opcode that does not parse | `ms.rs:201` | None |
| Input sigops | `policy.cpp:494-511`: scriptSig's count + (`MatchPQMultisig(prev)` ? `PQMultisigInputSigOps(scriptSig)` : count(prev)) + P2SH redeem count | `ms.rs:220-246` | None. Shared-group members are skipped in ycash6; `PQSharedPolicyRoles` returns `{}` there today |

Named inputs, both sides run, all 25 equal. Columns: standard, input sigops on a multisig coin.

| Input (scriptSig) | ycash6 | kogany |
|---|---|---|
| `00000000 22 0101<h>` (1-of-1) | 1, 20 | 1, 20 |
| `00 50 00 00 22 0101<h>` (OP_RESERVED among the pushes) | 0, 20 | 0, 20 |
| `4d0902 <521 bytes> 000000 22 0101<h>` (push above 520) | 0, 20 | 0, 20 |
| `000000 22 0101<h>` (4k pushes) | 0, 20 | 0, 20 |
| `0000000000 22 0101<h>` (4k + 2) | 0, 20 | 0, 20 |
| `00000000 22 0001<h>` (k = 0) | 0, 320 | 0, 320 |
| `00 x 24, 4cc2 0606<6 h>` (k = 6, small pushes) | 1, 120 | 1, 120 |
| `00 x 64, 4d0202 1010<16 h>` (k = 16) | 1, 320 | 1, 320 |
| `00000000 4d2202 0111<17 h>` (n = 17) | 0, 320 | 0, 320 |
| k above n; policy a byte short; two equal hashes; hashes descending | 0, 320 | 0, 320 |
| `61` first or last (OP_NOP), `51` after the policy, cut-off push, empty | 0, 320 | 0, 320 |
| `c3` first | 0, 640 | 0, 640 |
| P2SH coin, scriptSig `02 51c3` | input sigops 320 | 320 |
| 24-byte `a9 14 .. 87`, scriptSig `01 c3` | 0 | 0 |
| 36-byte and `OP_1` near misses of the output, policy pushed | 320 (flat) | 320 |

k above 5 is not refused by either side as such: 6 real signers are 9,450 bytes and fail the size test.

Differential run (not committed). Oracle: ycash6 at `29891564b`, compiled whole: `policy/pqmultisigpolicy.cpp`, `script/pqmultisig.cpp`, `crypto/sha256.cpp`, `uint256.cpp`, with the real `script/script.h`. Cut verbatim by `sed`: `MatchPQMultisig`, `GetPQSigOpCount(script)`, `IsPushOnly`, `IsPayToScriptHash`. Transcribed by hand: the push part of `EvalScript`, the per-input lines of `GetPQSigOpCount(tx, view)`, the `TX_PQMULTISIG` branch with `IsPushOnly` before it. Stand-ins: `interpreter.h`, `rust/ed25519.h`, the Falcon sizes (666, 897), `AnyInputOpcode`.
300,000 generated pairs (scriptSig, spent script), 3 seeds: k and n 0 to 18 and 255, wrong hash counts, equal, swapped and reversed hashes, short and long policies, `OP_RESERVED`, 521 to 600-byte pushes, `OP_n`, `OP_1NEGATE`, non-push opcodes, PUSHDATA1/2/4, truncation, 8,999 to 9,002 bytes, near-miss outputs, P2SH and near misses, random scripts.

| Answer | Differences |
|---|---|
| Input standard | 0 of 300,000 (seed 1: 11,895 standard) |
| Opcode sigops of the scriptSig and of the spent script | 0 |
| `PQMultisigInputSigOps` | 0 (seed 1: 31,197 with `20k`) |
| Sigops of the input, P2SH included | 0 (seed 1: 69,156 above 0) |
| Output match | 0 |
| Dust input size, opcode cost | 8,435 and 320 on both |
| Spend input size, k and n 0..=20 | 305 of 441 (finding 1) |

The check has teeth: the same run with faults F1, F2, F3, F7, F8, F9 planted shows 1,914 to 16,169 differences on seed 1.

ycash6 after `b0e8fda1`: `git log b0e8fda1..29891564b` is one commit; `git diff --name-only` is `qa/rpc-tests/pq_multisig_policy.py` only (+6 -2, ports of a test). `src/policy/*`, `src/script/*` and the C++ tests are byte-identical. Nothing that matters changed.

## 2. Findings of reviews A and B

| Finding | State | Evidence |
|---|---|---|
| A1 comments cite ycash6 code that did not exist | closed | `ms.rs:7-11`, `ch.rs:5-9` cite spec 3, 3.4, 3.6; "Switching on" item 7 asks for the replay. See nit 4 |
| A2 rows not replayed | closed | `ch/tests.rs:200` `key_rows_replay`, `:242` `policy_address_rows_replay`, `:575` `invalid_address_rows_are_refused`, `:124` and `ms/tests.rs:235` `constants_are_the_files`; header `ch/tests.rs:20-28` lists what stays out. All pass |
| A3 the ignored test and points a to d | closed | `ms.rs:21-56` items 1 to 4; ignore text `ms/tests.rs:1137`. Run with `--run-ignored only`: fails at `:1058` with `BAD_OPCODE`, as it says |
| A4 coinbase and the form test | closed | comment `ms.rs:131-134`; `multisig_input_form` `ms/tests.rs:722` (fault F6) |
| A5 two copies of the helpers | closed | `ycash_standard.rs:111,113,173,279,285` are `pub(super)`; `ms.rs:70-73` imports them. No rule changed there (5 visibility lines) |
| A6 file parsed on every call | closed | `ms/tests.rs:181-182` `OnceLock`; the 25 tests take 10 s in all |
| B1 input rule without `EvalScript` | closed | `ms.rs:166-175` uses `push_only_stack`; `standard_input_edges` `ms/tests.rs:377-394`; 0 differences of 300,000 |
| B2 the pin alone turns `0xc3` on | closed by rule, not by gate | `network_upgrade.rs:857-865`, `Cargo.toml:216-220`, `ms.rs:26-31`; `no_multisig_spend_verifies_while_not_built` `ms/tests.rs:1108` passes on the stub. Its failure on a live `eval` is the author's claim: not re-run here |
| B3 gate asks the wrong feature | closed | `ms/tests.rs:631-637` (`==` and `!=` `Multisig`) |
| B4 redeem script of an unparsable scriptSig | closed | `ms/tests.rs:697` (`01 c3 05 00`) |
| B5 P2SH without its length | closed | `ms/tests.rs:700-705` (22 and 24 bytes), form test and sigops |
| B6 names ycash6 did not have | closed | as A1 |
| B7 two notes for the hook-up | closed | `ms.rs:47-54` items 5 and 6 |

## 3. Planted faults

One at a time on the clean head, each reverted (`git checkout`). Run: `cargo nextest run --profile kogany-ycash -p zakura-chain -p zakura-consensus --features zakura-chain/ycash,zakura-consensus/ycash -E 'test(~pq_multisig)'` (25 tests).

| # | Fault | Result |
|---|---|---|
| F1 | input: `4k + 1` or more items (`ms.rs:173`) | caught: `standard_input_edges` `ms/tests.rs:347`, `spend_rows_static_replay` `:903` |
| F2 | input: items counted with n, not k | caught: `standard_input_edges` `:344`, `policy_rows_relay_rules` `:297`, `spend_rows_static_replay` `:890` |
| F3 | input sigops: `20k` only with exactly `4k + 1` pushes (`ms.rs:223`) | caught: `sig_op_count_of_inputs` `:474`, `sigops_rows_replay` `:271` |
| F4 | dust: 3 x the size, then the fee (`ms.rs:183`) | caught: `dust_rows_replay` `:316`, `policy_rows_relay_rules` `:304` |
| F5 | form test: `0xc2` also hits (`ms.rs:116`) | caught: `multisig_input_form` `:682` |
| F6 | a coinbase input is read (`ms.rs:98`) | caught: `sig_op_count_of_inputs` `:557`, `multisig_input_form` `:722` |
| F7 | input sigops: `OP_RESERVED` is no push (`ch.rs:152`) | caught: `spend_parse` `ch/tests.rs:514` |
| F8 | input sigops: a push above 520 bytes gives the flat 320 (`ch.rs:152`) | **SURVIVED** (finding 2). The oracle sees it: 1,914 differences |
| F9 | opcode sigops: the count goes on after an opcode that does not parse (`ms.rs:204`) | caught: `sig_op_count_of_a_script` `:457`, `sig_op_count_is_todays_without_0xc3` `:612` |
| F10 | input sigops: flat 320 for a scriptSig above 9,000 bytes | caught: `sig_op_count_of_inputs` `:479`, `policy_rows_relay_rules` `:299`, `spend_rows_static_replay` |
| F11 | input: the 9,000 bytes are counted on the stack items, not the scriptSig (`ms.rs:167`) | caught: `standard_input_edges` `:414` |
| F12 | P2SH: the redeem count is dropped when the scriptSig is one push (`ms.rs:229`) | caught: `sig_op_count_of_inputs`, `sigops_rows_replay` `:271`, `multisig_input_form`, `sig_op_count_is_todays_without_0xc3` |

11 caught, 1 survived.

## 4. Nothing is built or switched on

- `PqFeature::Multisig.is_built()` is `false` (`network_upgrade.rs:866-872`). The diff changes only its doc comment.
- No caller. `grep -rn pq_multisig crates Cargo.toml` outside the two modules: the two `mod` lines (`transparent.rs:10`, `check.rs:902`, both `#[cfg(feature = "ycash")]`) and three comments. No name of the two modules (`is_standard_input`, `dust_threshold_at`, `has_pq_multisig_input`, `PQ_MULTISIG_SIGOP_COST`, `PqMultisig*`, `pq_multisig_id`) is used outside them and their tests.
- `has_pq_multisig_input` answers false while not built (`ms.rs:145-147`; `multisig_input_form_waits_for_the_switch`).
- `ycash_standard.rs`: five items become `pub(super)`. No other line. Its rules are today's.
- `Cargo.toml`: 6 comment lines. `Cargo.lock`, `.github`, `.config`: no change. The fork pin is still `8da60c95`.
- The interpreter: at the pinned `8da60c95` `zcash_script/src/pq_multisig.rs` `eval` returns `Err(Error::BadOpcode)` and `SIGOP_COST` is 0 (read in the cargo checkout). `no_multisig_spend_verifies_while_not_built`: the 16 rows ycash6 accepts by the opcode are `BAD_OPCODE`.
- The feature-off build compiles neither module (`cfg`).
- The rest of the diff is tests, two vector files, `PIN` and `qa/kogany-own-tests.txt`.

## What ran, on the clean head

- `cargo nextest run --locked --profile kogany-ycash -p zakura-chain --features zakura-chain/ycash`: 556 passed, 2 skipped.
- The same for `zakura-consensus`: 287 passed, 5 skipped (one is `spend_rows_interpreter_replay`). `mixed_shapes_chain` passed in this run.
- `qa/kogany_audit.py guards` on the nextest list of each crate: "All are built and run."
- `cargo fmt --all -- --check`: clean.
- `cargo clippy --locked -p zakura-chain -p zakura-consensus --features …/ycash --all-targets -- -D warnings`: clean.
- nextest 0.9.154, toolchain 1.100.0, dev profile.
- The differential run and the 12 faults above. The temporary test and every fault are removed; the commit holds this file only.

## Not verified

- ycash6 was read and linked in parts, not built as a node. Its own tests were not run. Real `EvalScript` on non-push opcodes was not run (finding 3 is by reading).
- The form test (`has_pq_multisig_input` against `AnyInputOpcode`) was read, not run against the oracle. Faults F5 and F6 only.
- B2's test against a fork with a live `eval`. The fork was not changed here.
- The multisig specification (workspace repository): not read.
- The vector files against ycash6 byte for byte: only that `PIN` matches (the tests check it).
- The `yugen` feature, the feature-off suite, the release and `ci-tests` profiles, every other crate.
- A shared-signature group together with a multisig input: ycash6 has no roles yet.
