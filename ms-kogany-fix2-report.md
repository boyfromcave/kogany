44207b96624cbd3f4d484062fef162dcc789ff2a

# Fix round 2: b7/ms-kogany (Falcon multisig outside consensus)

Start head `7432fd65a9608da255cc49e75d01399f33c09813`. Three commits, fast-forward, no rebase:
`fdac601` (qa, the pin), `fbd2c71` (zakura-chain), `44207b9` (zakura-consensus). Final code head: line 1.
The base `b7/in-hooks-kogany` moved to `e068f181` meanwhile; ignored, as told.
Authority: ycash6 `b7/ms-policy` `29891564b22d1723078c7ae977b998dfafe66b1d`, read over https.

`ch` = `crates/zakura-chain/src/transparent/pq_multisig`, `ms` =
`crates/zakura-consensus/src/transaction/check/pq_multisig_standard`, `ys` = `.../check/ycash_standard.rs`.

## Findings

| # | Review | Finding | Fix or answer | Test | Fault planted, and where it was caught |
|---|---|---|---|---|---|
| F1 | D1 blocker | `test_the_real_pin_parses` wants 13 rows | It expects 15. Its comment names the four files. It also asserts that the last two rows are `pq_multisig_static.json` and `pq_multisig_spends.json` (`qa/test_kogany_cross_line.py:74`) | the test itself; `qa/test_kogany_*.py` 88 of 88 | Last row of `PIN` removed: `AssertionError: 14 != 15`. The old value 13 is review D's failure |
| F2 | D2 blocker | `PIN:2` and `YCASH6_REV` name a commit without the two files | Both name ycash6 `0f32cd2641011a920376472f6535000c8a22278c` (`upgrade/pqready`). See "The pin" | cross-line script at that commit: `15 pinned, 0 difference(s)`. The workflow's step "PIN names YCASH6_REV", run by hand: agrees. Parameter comparison at the new commit: identical | The script at the old commit `5a6d771f`: fails, `pq_multisig_spends.json` "unreadable on the other line" (D saw 2 differences) |
| F3 | C1 should | `pq_multisig_spend_input_size` prices every pair | 0 unless `1 <= k <= n <= 16` (`ch.rs:208`), the line of ycash6 `PQMultisigSpendInputSize` | `sizes_are_the_specifications`: ycash6's five sizes (2,3) (3,5) (5,9) (5,16) (6,16), its five zero pairs (0,1) (0,0) (2,1) (1,17) (17,17), all 441 pairs of 0..=20 (nonzero only in range), `usize::MAX` | Five faults: no range test; `k = 0` priced; `k > n` priced; `n > 16` priced: each fails `ch/tests.rs:593`. `n = 16` refused: `ch/tests.rs:573`, `:323`, `ms/tests.rs:304`, `:316` |
| F4 | C2 should | No test that the `20k` does not depend on a push's size | Code unchanged, it was right. Doc of `PqMultisigSpend::parse` and of `spent_script_sig_op_count` say so | `spend_parse` (`ch/tests.rs:537`): pushes of 521, 65,535 (PUSHDATA2) and 521, 65,536 bytes (PUSHDATA4) before a 1-of-1 policy parse. `sig_op_count_of_inputs` (`ms/tests.rs:544`): C's input gives 20 and is not standard; a PUSHDATA4 one gives 60 | C's F8 (a push above 520 bytes is no push for the reader, `ch.rs:158`): `spend_parse` `:537` and `sig_op_count_of_inputs` `:544` fail. It survived before |
| F5 | D3 should (a) | `ys.rs:208`: a truncated push after a good spend | Test only | `standard_input_edges` `ms/tests.rs:377`: `<good 2-of-3> 05 00`, `.. 4c`, `.. 4e 01 00 00` are not standard | D's fault 15 (a truncated push ends the stack without an error): fails at `:377` |
| F6 | D3 should (b) | `ys.rs:290`: `OP_16` is a push | Test only | `sig_op_count_of_inputs` `ms/tests.rs:585`: P2SH coin, scriptSig `60 02 51 c3` counts 320; `50 ..` 320; `61 ..` 0 | D's fault 10 (`op >= OP_16` refused): fails at `:585` |
| F7 | D3 should (c) | `ys.rs:173`: PUSHDATA4 parses | Test only | `sig_op_count_of_a_script` `ms/tests.rs:473`: `4e 01 00 00 00 00 c3` is 320, `.. c2` is 20 | D's fault 16 (PUSHDATA4 does not parse): fails at `:473` |
| F8 | C3 nit | `is_standard_input` refuses a non-push opcode that ycash6's branch alone would run | Answer: kept. No verdict differs. The difference is written at `is_standard_input` (`ms.rs:190`) | `standard_input_edges` `ms/tests.rs:386-393`: `<good> 61` is refused by the function, and `standard_script_sigs` refuses the transaction with `ScriptSigNotPushOnly` | Non-push opcodes skipped in `push_only_stack`: fails at `:386`. Push-only test dropped in `standard_script_sigs`: fails at `:387` |
| F9 | C4 nit | Comments say ycash6 has no code for four rules | Both module headers name the twin package (`b7/ms-policy`, not on `upgrade/pqready`) and its functions. "Switching on" item 7 asks to cite them as merged | none: comments | none |
| F10 | C5 nit | "Two later commits" after `b0e8fda1`; there is one | Answer: agreed. This round used `29891564b` only. No change | none | none |
| F11 | D4 nit | "Switching on" leaves out display and addresses | New item 9 (`ms.rs:69`): the output kind (`pqmultisig`), the `sqk`/`tqk`/`rqk` address, the opcode name (`OP_UNKNOWN` here, `OP_CHECKPQMULTISIG` in ycash6) | none: a note. `policy_address_rows_replay` already fails when the address type arrives | none |
| F12 | D5 nit | ycash6 skips members of a shared signature group | New item 8 (`ms.rs:63`) | none: a note. ycash6 `PQSharedPolicyRoles` gives no roles today | none |

11 faults planted, one at a time, each reverted with `git checkout`. 11 caught, 0 survived.
Run for each: the `pq_multisig` tests of both crates under nextest, profile `kogany-ycash`.

## The pin (F2)

| File | `upgrade/pqready` `0f32cd264` | `b7/ms-policy` `29891564b` | old pin `5a6d771fd` |
|---|---|---|---|
| `src/test/data/pq_multisig_static.json` | equal (`cmp`), sha256 `d027bf3c..` | equal | not in the commit |
| `src/test/data/pq_multisig_spends.json` | equal (`cmp`), sha256 `e6e8ed1b..` | equal | not in the commit |

Both files equal both commits. They do not differ from `upgrade/pqready`, so the pin is `0f32cd264`, not `29891564b`.
All 15 pinned files are identical at `0f32cd264`.
ycash6's `qa/yellowback-vault-params.py extract` gives byte-equal output at `5a6d771fd` and `0f32cd264`.
`qa/kogany_vault_params.py compare` of kogany's extractor with it: "Vault chain parameters identical".
`.github/workflows/kogany-mixed.yml` and `kogany-client-legs.yml` have a `YCASH6_REV` of their own (`05174689`). Not touched.

## Before merge

The pin must move to the merged `upgrade/pqready` commit of ycash6 before this branch merges.
`0f32cd264` is `upgrade/pqready` of 2026-12-25; it has the vector files but not the policy code of `b7/ms-policy`.
When `b7/ms-policy` is merged there: put that commit in `testdata/yellowback/PIN` line 2 and in `YCASH6_REV` of `kogany-audit.yml`, together. Then run the cross-line and the parameter jobs again.

## C1 against ycash6 (not committed)

`PQMultisigSpendInputSize` and `PushSize` cut verbatim by `sed` from `29891564b:src/policy/pqmultisigpolicy.cpp`, compiled with stand-in constants (666, 897, 520, 32, 16).
441 pairs, k and n 0..=20: 0 differences with the Rust function. 305 are 0 on both sides.

## Remaining differences from ycash6 `29891564b`

1. Switches. ycash6 has two (`PQMultisigBuilt`, `PQMultisigFormsBuilt`). With the forms switch off its input rule answers false, its dust size and its `0xc3` cost are 0. kogany has one (`PqFeature::Multisig`, false). Only `has_pq_multisig_input` asks it. The other functions do not ask; nothing calls them.
2. `is_standard_input` refuses a non-push opcode (F8). No verdict differs.
3. Shared signature groups: ycash6 skips a member input in the input rule and the sigops. kogany has no roles (F12).
4. An input without its coin: ycash6 reads its scriptSig against an empty `CTxOut`; kogany skips it ("Switching on" 5).
5. A coinbase: ycash6 `AnyInputOpcode` would read its scriptSig; kogany does not. Neither line passes one.
6. Display and addresses (F11): output kind, address type, opcode name. The opcode name differs from merged ycash6 today, in `zakura-rpc`. Older than this branch. Not changed.
7. `pq_multisig_script_sig_size` has no ycash6 twin. It is the bare formula and prices any pair; its doc says so. Tests use it in range.
8. The opcode itself: ycash6 evaluates `0xc3`; kogany's pinned fork answers `BAD_OPCODE`. Not built, as told.

## What ran, on line 1's head

- zakura-script alone, as CI: `cargo nextest run --locked --profile kogany-ycash -p zakura-script --features zakura-script/ycash`: 54 passed, 0 skipped. Its first build of the session was alone, in an empty `target`: exit 0.
- kogany-pq: `cargo nextest run --locked --no-fail-fast -p kogany-pq`: 18 passed.
- zakura-chain with `ycash` (profile `kogany-ycash`): 556 passed, 2 skipped.
- zakura-consensus with `ycash`: 287 passed, 5 skipped (one is `spend_rows_interpreter_replay`). `mixed_shapes_chain` passed.
- `cargo test --test vault_fuzz_verdicts` (zakura-consensus, `ycash`): 2 passed.
- zakura-chain, feature off (profile `all-tests`): 595 passed, 1 skipped.
- zakura-consensus, feature off: 334 passed, 3 skipped.
- The `pq_multisig` tests: 24 run, 24 passed, 1 ignored.
- `cargo clippy --locked --all-targets -- -D warnings`, zakura-chain, zakura-consensus, zakura-script: clean with `ycash`, clean with the feature off.
- `cargo fmt --all -- --check`: clean.
- `python3 -m unittest discover -s qa -p 'test_kogany_*.py'`: 88 run, OK.
- `qa/yellowback-cross-line.py --this-line kogany` against ycash6 `0f32cd264`: 15 pinned, 0 differences.
- `qa/kogany_audit.py guards` on the nextest list of the three crates: "All are built and run."
- nextest 0.9.154, toolchain 1.100.0, dev profile.

## Deviations

- No existing test was reversed. `test_the_real_pin_parses` changed its number (F1). Five tests got new cases: `sizes_are_the_specifications`, `spend_parse`, `standard_input_edges`, `sig_op_count_of_a_script`, `sig_op_count_of_inputs`. No new test function, so `qa/kogany-own-tests.txt` is unchanged.
- F8 (C3): not changed to run non-push opcodes. That needs an interpreter in a relay helper for a case the transaction test refuses first. The difference is documented and tested.
- F9 (C4): the reviewer says "cite them when it merges". I cite the twin package now, marked as not merged, because the task makes it the authority and F3's rule comes from it, not from the specification.
- F11: the opcode name in `zakura-rpc` is not fixed. That crate is not of this branch, and the difference is older.
- F1 has one assertion more than asked (the names of the last two rows).
- `.github/workflows/kogany-audit.yml` changed: one value, F2 needs it. No dependency, no lock file, no height, no switch changed.
- nextest was fetched as the release binary from GitHub into a scratch directory. Nothing of it is in the tree.

## Limits

- The pin is today's `upgrade/pqready`. It moves again before merge (above).
- F3's oracle is two functions cut out, not ycash6 built. The reviews' 300,000-case differential was not repeated.
- F4, F5, F6, F7 change no code. They defend rules that were right.
- The other functions of the modules do not ask the switch (difference 1). Safe only while nothing calls them.

## Not verified

- CI itself: no workflow ran. The jobs' commands were run by hand here.
- `qa/kogany_audit.py` legs `consensus-diff`, `frozen`, `greps`, `dormancy`, `workflows`, `decisions`: the upstream pin is not in this checkout. Commit messages were searched for attribution: none.
- ycash6 built as a node; its own tests; `b7/ms-policy` after `29891564b`.
- The multisig specification (workspace repository): not read.
- `yugen`, release and `ci-tests` profiles, every other crate (zakura-rpc, zakura-state, kogany).
- Any accepted multisig spend through an interpreter: `spend_rows_interpreter_replay` stays ignored.
- The branch on the moved base `e068f181`.
