CHANGES NEEDED

# Review D: b7/ms-kogany, 3a2e6e3ad..7432fd65a9608da255cc49e75d01399f33c09813

The Rust code is right. I found no input that panics, no wrong answer and no changed verdict.
Two CI checks that pass on the base fail on this head. Both come from the two new rows of `PIN`.

`ms` = `crates/zakura-consensus/src/transaction/check/pq_multisig_standard`, `ys` = `.../check/ycash_standard`,
`ch` = `crates/zakura-chain/src/transparent/pq_multisig`.

## Findings

1. **blocker** `qa/test_kogany_cross_line.py:77`. `test_the_real_pin_parses` wants 13 rows in `PIN`; the branch makes
   it 15 (`testdata/yellowback/PIN:17-18`). `python3 -m unittest discover -s qa -p 'test_kogany_*.py'`: 88 run, 1
   failed, `AssertionError: 15 != 13`. The file's tests pass on the base `3a2e6e3ad`. The job `audit self-test`
   (`.github/workflows/kogany-audit.yml:59`) runs this command, so it goes red. Fix: 15.
2. **blocker** `testdata/yellowback/PIN:2` and `YCASH6_REV` in `.github/workflows/kogany-audit.yml`. Both still name
   ycash6 `5a6d771fdc`. That commit has no `src/test/data/pq_multisig_static.json` and no `pq_multisig_spends.json`.
   I ran the command of the blocking job `cross-line` against that commit: `15 pinned, 2 difference(s)`, both
   "does not exist in 5a6d771f...". Fix: move the two names together. At ycash6 `upgrade/pqready`
   `0f32cd2641011a920376472f6535000c8a22278c` the same command gives `15 pinned, 0 difference(s)`. The parameter
   comparison job uses the same `YCASH6_REV`; I did not run it at the new commit.
3. **should** Three rules of the shared helpers have no test (faults 10, 15, 16). They survive the whole lib suite of
   zakura-consensus. The bodies are older than this branch, but `a932db8` and `29ce479` made the multisig rules
   depend on them. Cases to add:
   - `ys.rs:208`, a truncated push after a good spend: `<good 2-of-3 scriptSig> 05 00` must not be standard.
     `standard_input_edges` only cuts the policy push itself, which fails for another reason.
   - `ys.rs:290`, `OP_16` is a push: P2SH coin, scriptSig `60 02 51 c3` must count 320.
   - `ys.rs:173`, PUSHDATA4 parses: script `4e 01 00 00 00 00 c3` must count 320. The present case
     (`4e 01 00 00 00 c3`, want 0) gives 0 also when PUSHDATA4 is not parsed at all.
4. **nit** `ms.rs:19-60`, "Switching on", leaves out display and addresses, though the package names them. Missing:
   the output kind in `ycash_standard::solver` (type `pqmultisig`), the `sqk`/`tqk`/`rqk` address type, and the opcode
   name. Today `crates/zakura-rpc/src/methods/types/ycash_script.rs:332` writes `0xc3` as `OP_UNKNOWN`; ycash6
   `0f32cd264` writes `OP_CHECKPQMULTISIG` (`src/script/script.cpp:151`). That difference is older than this branch.
5. **nit** For the hook-up: ycash6 `b7/ms-policy` `29891564b` skips the members of a shared signature group in the
   sigop count and the input rule. The list does not say so.

## Hostile inputs (scratch tests, not committed)

All passed. No panic.

- 3,422 named scriptSigs. All refused by `is_standard_input` and by a second implementation I wrote from the rule.
  They cover: empty; 4k and 4k+2 pushes; k 0, 6 and 255; n 0, 17 and 255; `50`, `61`, `6a`, `ac`, `c2`, `c3`, `ff` at
  each of 8 places; a 521-byte push; an empty last push; the policy cut at every byte; the scriptSig cut at every
  byte; 1 and 32 trailing bytes; a truncated push after the policy; PUSHDATA4 of 4,294,967,295; cut length fields.
- Each one also went through the sigop, form and dust functions with four coins.
- 200,000 random scriptSigs against the second implementation: 0 differences, 62,313 standard.
- Scripts of 250,000 to 2,000,000 bytes, six fillings: time grows about in line with length. Worst 1.1 s for nine calls
  on 2 MB in a debug build. `is_standard_input` stops at 9,000 bytes first. Sigop sums and dust at rate `u64::MAX` saturate.
- Not a fault: k above 5 is standard if the pushes are small enough (6-of-6 with 24 empty pushes). ycash6
  `IsStandardPQMultisigInput` says the same, and the script check refuses it.

I read ycash6 `b7/ms-policy` `29891564b` for the input rule, dust and sigops. With its forms switch on, it is the same
rule, except finding 5.

## Findings of reviews A and B

| Finding | State | Evidence |
|---|---|---|
| A1, B6 comments cite missing ycash6 code | closed | The comments cite the specification; ycash6 is named for the parser, the hash and the form test |
| A2 rows not replayed | closed | `key_rows_replay`, `policy_address_rows_replay`, `invalid_address_rows_are_refused`, `constants_are_the_files` run and pass; both headers list what stays out. The address rows meet a decoder that is test code |
| A3 what the ignored test needs | closed | "Switching on", items 1 to 4 |
| A4 coinbase | closed | Comment at `has_pq_multisig_input` |
| A5 two copies | closed | The copies are gone from `ms.rs`. `ch.rs` keeps the tokenizer of kogany-vault: zakura-chain cannot reach zakura-consensus |
| A6 slow tests | closed | `OnceLock`; the module's tests take 0.1 s |
| B1 `EvalScript` step | closed | `push_only_stack`; faults 1, 12, 13 caught; 0 differences above |
| B2 opcode alive by the pin alone | closed | Written in three places. I pointed all 25 fork crates at a copy whose `eval` returns `Ok`: `no_multisig_spend_verifies_while_not_built` fails at "1-of-1, signers 1" |
| B3 gate asks another feature | closed | Fault 8 caught |
| B4 redeem script of an unparsable scriptSig | closed | Fault 7 caught |
| B5 P2SH without its length | closed | Fault 9 caught |
| B7 two notes for the hook-up | closed | "Switching on", items 5 and 6 |

## Planted faults

One active at a time, `pq_multisig` tests of both crates. With none active, 13 and 11 pass.
Lines are of `ms/tests.rs`, or of `ch/tests.rs` where marked.

| # | Fault | Result |
|---|---|---|
| 1 | input rule counts opcodes (the old rule) | caught `standard_input_edges` :381 |
| 2 | 9,000 bytes refused | caught :411 |
| 3 | size test dropped | caught :414, :297, :890 |
| 4 | policy read from the first item | caught :344, :297, :890 |
| 5 | more than 4k + 1 items pass | caught :347, :903 |
| 6 | fewer than 4k + 1 items pass | caught :349 |
| 7 | last good push kept as redeem script | caught `multisig_input_form` :697 |
| 8 | gate asks `Shared` | caught :651, :730 |
| 9 | P2SH without its length | caught :704 |
| 10 | `OP_16` is no push in `last_push_if_push_only` | **SURVIVED**, finding 3 |
| 11 | push-only test dropped there | caught `sig_op_count_of_inputs` :530 |
| 12 | push limit 521 | caught :381 |
| 13 | `OP_RESERVED` pushes an item | caught :386 |
| 14 | `OP_1NEGATE` refused | caught :382 |
| 15 | truncated push ends the stack without an error | **SURVIVED**, finding 3 |
| 16 | PUSHDATA4 does not parse | **SURVIVED**, finding 3 |
| 17 | `0xc2` costs 0 | caught :271, :442, :510, :612 |
| 18 | unparsable tail looks for `0xc3` only | caught :688 |
| 19 | `Multisig` is built | caught :732 |
| 20 | policy hash with scheme byte 1 | caught `ch` :252, :311, :417 and `ms` :916 |
| 21 | output id with scheme 1 | caught `ch` :318, :437 |
| 22 | fork `eval` returns `Ok`, switch off | caught :1097, :1126 |

## Addresses and display

No production code of this diff shows or reads a multisig address. What a user sees today, by scratch test in zakura-rpc:

- A multisig output: type `nonstandard`, no `addresses`, no `reqSigs`, asm `<hash> 2 OP_UNKNOWN`.
- 65 texts on 3 networks: the 39 valid multisig addresses, the 18 invalid rows and 8 malformed texts.
  `validateaddress` and `z_validateaddress` answer `{"isvalid":false}` to every one. The address-index lookup finds none
  of them, which its callers report as `-5 "Invalid address"`. The parse errors are "bad t-addr length" and "invalid Bech32 encoding".
- So a valid multisig address is refused like a wrong one, on its own network too. Right while the feature is not built.
- Script errors name `OP_CHECKPQMULTISIG` in four plain texts (`crates/zakura-script/src/script_error_text.rs:94-99`).
- Older than this branch: base58 decoding is quadratic, 0.15 s for 10,000 characters in a debug build.

## No verdict changed

Outside the two modules the diff touches comments, two `mod` lines and five `pub(super)`. Nothing calls the modules.
`PqFeature::Multisig.is_built()` is false.

## What ran, on the reviewed head

- `cargo nextest run --locked --profile kogany-ycash`, each crate alone with `ycash`: zakura-chain 556 passed, 2
  skipped; zakura-consensus 287 passed, 5 skipped; zakura-script 54 passed. zakura-script was built alone, first.
- `cargo test --test vault_fuzz_verdicts` (zakura-consensus, `ycash`): 2 passed.
- `cargo clippy --all-targets -- -D warnings`, the three crates with `ycash`: clean. `cargo fmt --all -- --check`: clean.
- `qa/test_kogany_*.py`: 88 run, 87 passed, **1 failed** (finding 1).
- `qa/kogany_audit.py guards`, the three crates: every listed test is built and run.
- `qa/yellowback-cross-line.py` against ycash6: 2 differences at the pinned commit (finding 2), 0 at `0f32cd264`.
- No test of these crates failed for IPv6.
- `mixed_shape_chain2_commits_through_the_pipeline` fails now and then under `cargo test`: 5 of 8 runs here and 5 of 8
  on the base. Alone in its process it passed 10 of 10, and CI runs it that way (nextest). Not from this branch.

## Not verified

- Any accepted multisig spend through a real `eval`: `spend_rows_interpreter_replay` stays ignored.
- The specification itself; it is in another repository.
- The feature-off build, `yugen`, a release build, and the test suites of the other crates.
- The other legs of `kogany_audit.py` (`consensus-diff`, `frozen`, `greps`, `dormancy`, `workflows`, `decisions`).
- The author's differential check against linked ycash6 code: read as a claim, not repeated.
