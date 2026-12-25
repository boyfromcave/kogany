APPROVE dcc9e7ff565160f2f0e7ea16fd034523c03d1226

# Review A: b7/ms-kogany (MS-9 step 1), 7dd97d4ce...dcc9e7ff5

## Summary

The diff adds two modules that nothing calls, their tests, the two vector files and their PIN rows. No existing
function is changed: `transparent.rs` and `check.rs` gain one `mod` line each, both behind `ycash`.

- **Bar 1.** The policy parser and the policy hash give ycash6's answer for every input: read condition by condition
  against `ParsePQMultisigPolicy` and `PQMultisigPolicyHash` (ycash6 `0f32cd2`, `src/script/pqmultisig.cpp`), and the
  form test against `AnyOpcode` / `AnyInputOpcode` / `HasPQMultisigInput` (`src/policy/pqfeatures.cpp`,
  `pqmultisigpolicy.cpp`). I found no input on which they differ. **ycash6 `upgrade/pqready` has no output kind, no
  input rule, no multisig dust and no `0xc3` sigops yet** (finding 1), so for those the comparison was with spec 3.4
  and 3.6, the static file and the reference model `scripts/pq_multisig.py`: 6,000 generated inputs (non-minimal
  pushes, PUSHDATA4, cut-off pushes, k and n at and past the limits, duplicate and swapped hashes, trailing bytes,
  empty policy, near-miss outputs with scheme byte 0x51/0x53 and a pushed scheme, P2SH) gave the model's sigops,
  input verdict, output kind, policy verdict and hash on every row.
- **Bar 2.** Both files are byte for byte ycash6's (`0a72f5302` and `0f32cd2`) and, for the static file, the
  workspace master: sha256 `d027bf3c…b211d7` and `e6e8ed1b…1d2594`, equal to PIN. Not every row is replayed
  (finding 2). One test is ignored; its reason is true (finding 3).
- **Bar 3.** Met. No caller outside the two modules (`grep pq_multisig crates` finds only the two `mod` lines).
  `PqFeature::Multisig.is_built()` is still `false` (`network_upgrade.rs:861`), `has_pq_multisig_input` returns false
  under it, `ycash_standard` is untouched, and `spend_rows_decided_without_the_opcode` shows every spend row that
  executes `0xc3` is still a bad opcode. The new sigop count equals today's on 4,000 scripts without `0xc3`.
- **Bar 4.** The description exists only as the `#[ignore]` text and one sentence of commit `f743aaf`. It is right
  but it is not a description of a diff (finding 3).

Clean head: `cargo fmt --all -- --check` clean; `cargo clippy -p zakura-chain -p zakura-consensus --features
zakura-chain/ycash,zakura-consensus/ycash --all-targets -- -D warnings` clean; `cargo nextest run --profile
kogany-ycash -p zakura-chain --features zakura-chain/ycash` 554 passed, 2 skipped; the same for `zakura-consensus`
285 passed, 5 skipped; `qa/kogany_audit.py guards` passes for both crates.

## Findings

1. **should** — `crates/zakura-chain/src/transparent/pq_multisig.rs:98,109,120` and
   `crates/zakura-consensus/src/transaction/check/pq_multisig_standard.rs:5-6` cite ycash6 code that does not exist:
   `CPQMultisigID`, `GetScriptForPQMultisig`, `Solver`'s `TX_PQMULTISIG`, and multisig rules in `policy.cpp`. At
   ycash6 `0f32cd2` `GetPQSigOpCount` counts `0xc2` only (`src/policy/policy.cpp:439-475`), `GetPQDustThreshold` and
   `Solver` know no multisig output. So today the two lines answer differently by design of the plan, e.g. scriptSig
   `4c62 0203 <3 hashes>` on a `20 <hash> 52 c3` coin: 40 here, 0 in ycash6. Harmless while nothing calls the module,
   but the comments should name spec 3.6 / 3.7 as the source, and the twin ycash6 package must be replayed against the
   same `sigops`, `dust` and `policies.standard` rows before the switch is set.
2. **should** — Rows not replayed. Static file: `keys` (16), `derivations` (6), `creates` (26), `records` (18),
   `containers` (103), `large_containers` (4), `combines` (24), `signs` (9); of `policies` the fields `addresses`,
   `record`, `create_error`; of `constants` `hashtype`, `maxstandardscriptsig`, `versions`, `branchids`
   (`pq_multisig/tests.rs:102`). The wallet and container rows have no home in kogany and may stay out; say so in the
   commit or the test header. `keys` (key hash = SHA256(0x02 ‖ pk)) and the addresses belong here once the address
   type exists. `invalid_address_rows_are_refused` (`pq_multisig/tests.rs:419`) proves nothing today: every `sqk…`
   text fails to parse, the valid ones of `policies.addresses` too, and the `other-network` rows are skipped.
3. **should** — `pq_multisig_standard/tests.rs:1018-1020`, the one ignored test `spend_rows_interpreter_replay`.
   The reason is correct: at the pinned `8da60c95`, `crates/zcash_script/src/pq_multisig.rs` `eval` returns
   `Error::BadOpcode`, and run with `--run-ignored only` the test fails at the first row. Until it runs, 47 rows are
   decided by this tree's own parser and sizes, 8 by today's interpreter, 22 are checked for the class of their
   result only, and no accepted multisig spend is verified. What the text leaves out, measured against ycash6
   `interpreter.cpp:1171-1179` and `EvalPQMultisig`: (a) `eval` must first raise the shared counter
   (`state.pq_sig_count`, as `vault.rs:317-318`) and fail with `PqCount`, then steps 2 to 11; nothing else in the
   interpreter needs to change, the dispatch (`vault.rs:239`) and the four errors are there; (b)
   `pq_multisig::SIGOP_COST` is 0 and feeds `vault::pq_sig_op_count` (`vault.rs:180`): it becomes 320 or that function
   stays a second, different count beside the one of this branch; (c) the fork's own tests pin the stub
   (`vault/tests.rs:979-1012`) and change with it; (d) kogany's pin and `PqFeature::Multisig => true` must land
   together with removing this `#[ignore]`. With (a) alone the diff is minimal and matches ycash6; please write (a)
   to (d) where MS-4 / IN-10 will read them.
4. **nit** — `pq_multisig_standard.rs:67`: a coinbase input is skipped by the form test; ycash6 `AnyInputOpcode`
   reads `vin[0].scriptSig` of any transaction it is given. Input: coinbase data `c3` with one coin passed. Not
   reachable (mempool and template never pass a coinbase); the comment at `:100` could say so.
5. **nit** — `pq_multisig_standard.rs:36,48,177` repeat `OP_CHECKPQSIG`, `is_pay_to_script_hash` and
   `last_push_if_push_only` of `ycash_standard.rs:278-296`, and walk scripts with another tokenizer
   (`kogany_vault::script::get_op`). Two copies of one rule until this module takes over; make the private ones
   `pub(super)` and share them.
6. **nit** — `pq_multisig_standard/tests.rs:174,205,519`: `spend_of` reloads and hashes `pq_multisig_spends.json`
   on every call, so `sig_op_count_is_todays_without_0xc3` takes 22 s. Parse the transaction once.

## Fault table

Scratch copy of `dcc9e7ff5`, one fault at a time, `cargo nextest run -p zakura-chain -p zakura-consensus --features
…/ycash -E 'test(~pq_multisig)'` (20 tests). `c:` is `pq_multisig/tests.rs`, `s:` is `pq_multisig_standard/tests.rs`.

| # | Fault | Result |
|---|---|---|
| 1 | parser accepts k = 0 | caught: `invalid_policy_rows_replay` c:186 "k is 0", `policy_bounds` c:200, 4 more |
| 2 | parser accepts n = 17 | caught: `invalid_policy_rows_replay` c:186 "n is 17, 17 hashes", `policy_bounds` c:210 |
| 3 | equal neighbouring hashes accepted | caught: c:186 "one hash twice", `policy_bounds` c:240, `spend_rows_static_replay` s:835 |
| 4 | trailing bytes (< 32) accepted | caught: c:186 "one byte too long", `policy_bounds` c:218, s:835 |
| 5 | more hashes than n accepted | caught: c:186 "n is one less than the hashes", `policy_bounds` c:223 |
| 6 | k > n accepted | caught: c:186 "k is above n", `policy_bounds` c:200, s:829, s:427 |
| 7 | scheme byte left out of the policy hash | caught: `policy_rows_replay` c:156, `policy_hash_is_tagged` c:262, s:829 |
| 8 | output kind: first byte not tested | caught: `output_kind_is_exact` c:309 (`1f…52c3`) |
| 9 | spend parse: push-only test dropped | caught: `spend_parse` c:349, `sigops_rows_replay` s:226, s:435 |
| 10 | spend parse: OP_16 not a push | caught: `spend_parse` c:360 |
| 11 | `push_size`: 76 bytes with a 1-byte header | equivalent: no chunk or policy is 76 bytes (policies are 34, 66, 98, …) |
| 12 | input size: 3-byte length only above 253 | equivalent: every scriptSig is 1,610 bytes or more |
| 13 | policy size 32n + 1 | caught: `sizes_are_the_specifications` c:387, c:167, `dust_rows_replay` s:271, s:798 |
| 14 | input size limit `<` 9,000 | caught: `standard_input_edges` s:342 |
| 15 | input: push count not tested | caught: `standard_input_edges` s:302, `spend_rows_static_replay` s:816 |
| 16 | dust: output size 43 | caught: `dust_rows_replay` s:271 at rate 1,000 only (2,541 at rate 100 is unchanged) |
| 17 | dust priced as 5-of-15 | caught: `policy_rows_relay_rules` s:259, `dust_rows_replay` s:271 |
| 18 | sigops: 20k added to 320 | caught: `sigops_rows_replay` s:226 "2-of-3", s:254, s:403, s:808 |
| 19 | sigops: P2SH redeem count replaces the flat count | equivalent: a 23-byte P2SH script holds no opcode `0xc2`/`0xc3` |
| 20 | `0xc3` costs 300 | caught: `sig_op_count_of_a_script` s:368, s:226, s:427 |
| 21 | form test: built gate dropped | caught: `multisig_input_form_waits_for_the_switch` s:644 |
| 22 | form test: unparsable tail looks for `0xc3` only | caught: `multisig_input_form` s:615 |
| 23 | form test: redeem script read for any coin | caught: `multisig_input_form` s:601 |
| 24 | form test: input without coin still looked at | caught: `multisig_input_form` s:629 |
| 25 | sigops: 20k rule also for a longer script | caught: `sigops_rows_replay` s:226 "another script with 0xc3", s:450 |
| 26 | form test: redeem = last data push, not last opcode | caught: `multisig_input_form` s:602 |

23 caught, 3 equivalent, 0 missed.

## Not verified

- ycash6's answers for the output kind, the input rule, dust and `0xc3` sigops: the code is not on
  `upgrade/pqready`. Equality there rests on the spec, the static file and the model.
- Any accepted or key-decided spend row through an interpreter (49 rows wait for the ignored test).
- ycash6 was read, not built; its tests were not run here.
- Pre-existing and not changed by this diff: ycash6 `PQMultisigBuilt()` is `true`, kogany's interpreter refuses an
  executed `0xc3`. Where PQREADY and Falcon are active the two lines already disagree on a block with a multisig
  spend until MS-4 and the pin land.
- The feature-off build (`all-tests` profile) and every crate other than `zakura-chain` and `zakura-consensus`.
- Addresses (`sqk`/`tqk`/`rqk`), RPC display, disk variants, the block template's second sigop path: not in this step.
