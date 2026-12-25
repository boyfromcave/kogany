CHANGES NEEDED

Review of 765e06fe3..7dd97d4ce (IN-7a part A) against ycash6 0a72f5302 and the common fork 8da60c95.
The consensus logic is right in both parts of the bar. One blocker is a test that does not compile in CI; one error text differs.

## Blocker

1. `crates/zakura-script/src/pq_hooks_tests.rs:71`: zakura-script's own tests do not compile. `Transaction::inputs_mut` exists only
   under `any(test, feature = "proptest-impl")` of zakura-chain (`transaction.rs:2021`), and zakura-script does not enable that.
   Failing input: `cargo nextest run --locked --profile kogany-ycash -p zakura-script --features zakura-script/ycash`, the command of
   the CI job `zakura-script (ycash)` (`.github/workflows/kogany-tests.yml:191`): E0599 at line 71, E0614 at line 76. The parent
   builds. It is hidden when zakura-state or zakura-consensus is built in the same command. Fix in the test: match `Transaction::V4`.

## Should

2. `crates/zakura-script/src/script_error_text.rs:69`: with every feature off, one error text differs from the parent. `OP_IF` or
   `OP_NOTIF` executed on an empty stack: parent "Operation not valid with the current stack size", now "Invalid OP_IF construction".
   It reaches `sendrawtransaction` through `ycash_reject.rs:183`. The new text is ycash6's (`src/script/interpreter.cpp:474`,
   `SCRIPT_ERR_UNBALANCED_CONDITIONAL`), the commit message names it, and no verdict changes. But part 1 of the bar does not hold to
   the letter. Accept it explicitly as a defect fix, or move it to its own change.
3. `crates/zakura-script/src/ycash.rs:164` and `crates/zakura-chain/src/transparent/pq_coinbase.rs:90`: no test separates "active"
   (consensus) from "usable" (policy). With `is_pq_feature_usable_if` in either place all tests pass (faults 6 and 24), because no
   test network has a first-use height. Scenario once Bonsai is built: PQREADY 10, Bonsai 15, first use 40, a scheme 3 spend in block
   20: ycash6 accepts (`main.cpp:972`, `:908`), such a node refuses and splits. The code is right today; add the first-use height
   to `bonsai_regtest` in both test files.
4. Before Bonsai is switched on: ycash6 asks `IsPQCoinbaseSchemeUnusable` (`main.cpp:928`) where kogany still asks
   `is_pq_coinbase_scheme_inactive`: `yugen_mempool.rs:191` (ycash6 `yugen/state.cpp:596`), `get_block_template/ycash.rs:364` (`:609`)
   and `:791` (`miner.cpp:735`), `coinbase_for.rs:356` (`rpc/mining.cpp:1211`). Same schedule, step 2 at 20, height 25, a payee
   `0x20 <hash> OP_3 0xc2`: ycash6 refuses it as `yugen-bundle-payee-scheme-inactive`, kogany relays and mines it. Policy only, and no
   difference while Bonsai is off. Do it here or name the package that does.

## Nit

5. `crates/zakura-script/src/lib.rs:264`: `StrictEnc` is cleared for a leader even without `Flags::Pq`. ycash6 skips only the one
   check inside `OP_CHECKPQSIG` (`interpreter.cpp:1155`), and below PQREADY its precheck does not require a push-only scriptSig
   (`pqshared.cpp:78`). Scenario (run, role forced): height below PQREADY, relay flags, a leader whose scriptSig is
   `<DER signature, hash type 0x11> <key> OP_CHECKSIG`: ycash6 gives "Signature hash type missing or not understood", kogany
   "Opcode missing or not understood". Both refuse. Fix: also require `flags.contains(Flags::Pq)`.
6. `crates/zakura-state/src/service/check/utxo.rs:229`: the new contract "an undecided restriction is refused" has no test (fault 19).
7. `crates/zakura-script/src/pq_hooks_tests.rs:182`: a member keeps `StrictEnc`, as the test's comment says, but the member is
   only checked under the consensus flags, which do not have it (fault 9).
8. Commit da5d0b8 says nothing else moves in `Cargo.lock`; `digest` 0.10.7 also gains `subtle` (its `mac` feature, from blake2).

## Part 1: every feature off

- `pq_share_roles` and `PqSharedSighash::new` are `None`, `precheck` is `Continue`, so `verify_input` keeps its flags and checker.
- `PqBonsai` is never set; scheme 3 is `PqScheme` as before; 0xc3 is `BadOpcode` with the same operation count and 0 sigops.
- `verify_plain` equals `verify` for every scheme (scheme 3 is false in both). Deposits still call `verify`.
- `is_plain_scheme` equals the registry, so eligibility, scheme-inactive, the step 2 refusal, the template and the payee checks reduce.
- The exemption moved from `transparent_coinbase_spend` to its two callers with the same match. The other users pass it to test
  strategies on Mainnet, where the grace period does not exist.
- Without `ycash` the registry is empty and `is_built` is false. `yugen` implies `ycash` and adds no other path.
- Differential run, parent against head: 60,000 generated spends, 2 inputs, heights 5, 11, 13, 16, 25 (before and after PQREADY, Falcon,
  Bonsai, Vault), consensus and relay flags, and no context: 1,320,000 results, plus the flags at 39 heights on 2 networks. Verdict,
  error and flags are equal in all; the text differs in 41,805, all finding 2.

## Part 2: a feature built

- Precheck: before any script runs, as `VerifyScript` (`interpreter.cpp:1810`). The leader: byte 0x11 only, the group's message under
  the hasher's branch id, no StrictEnc (`interpreter.cpp:1155`, `:1724`). Same, but for finding 5.
- ycash6 also runs the precheck for bundle deposits (`yugen/state.cpp:1231`); kogany's `verify_deposit_input` does not. No
  difference: an empty scriptSig fails either way with `bad-yugen-bundle-deposit-script`, and kogany does not report the inner text.
- `PqBonsai`: built, PQREADY active and height reached, as `GetVaultScriptFlags`; ycash6 asks "built" in the opcode instead.
- Scheme 3 coinbase: eligible from its height, never inactive when eligible, an ordinary script below it. Same as `main.cpp:902-926`.
- The deviation (no network parameter in `transparent_coinbase_spend`) is sound: both callers pass the spending height to one function,
  which equals `IsCoinbaseShieldingWaived` (`main.cpp:948`), and a caller that forgets it refuses, it does not accept.

## Dependencies

All 25 patched crates are at 8da60c95. `zpq-blake2-160` is `=0.4.0` without default features: no `sign`, `std` or `zeroize` in the
tree. `cargo deny` 0.18.3 (bans, licenses, sources): ok. `cargo vet`: no failure for the two new crates; 8 others fail, the same 8 as in the parent.

## Faults

29 faults (number 17 not used), each switched on alone at run time in a scratch copy, so that two builds served all. Each ran against
237 selected tests (all of kogany-pq and zakura-script, the coinbase, post-quantum, script and UTXO tests of the other three). The 9 not
caught ran again against the full suites of the five crates (1,795 tests) and were still not caught. "Off" means that no answer can
change while no feature is built. zakura-script's tests were built together with the other crates, because of finding 1.

| # | Fault | Caught by |
|---|---|---|
| 1 | state verifier does not decide the exemption | `the_state_verifier_decides_the_exemption_per_spent_output` |
| 2 | transaction verifier does not decide it | `the_verifier_exempts_a_post_quantum_coinbase_output_in_the_grace_period` |
| 3 | exemption judged at height 0, not the spending height | **no** (off) |
| 4 | scheme 3 eligible at every height once built | `bonsai_is_eligible_from_its_height_once_built` |
| 5 | eligible scheme 3 counts as inactive | `bonsai_is_eligible_from_its_height_once_built` |
| 6 | `PqBonsai` flag from "usable", not "active" | **no** (off), finding 3 |
| 7 | precheck answer ignored | `the_precheck_is_asked_first` |
| 8 | `StrictEnc` kept for a leader | `a_leader_is_checked_over_the_shared_message_only` |
| 9 | `StrictEnc` cleared for a member too | **no** (off), finding 7 |
| 10 | a leader's hash type byte not checked | **no** (off): the stub has no message, so nothing verifies |
| 11 | leader checked over the ordinary sighash | `a_leader_is_checked_over_the_shared_message_only` |
| 12 | group message asked for the scriptSig, not the script | **no** (off): the stub ignores it |
| 13 | member treated as a leader | `a_leader_is_checked_over_the_shared_message_only` |
| 14 | `PqShared` is no script failure | `the_precheck_is_asked_first` |
| 15 | scheme 3 verifies any signature in the checker | `scheme_3_is_refused_and_reaches_the_stub_only_with_its_flag` |
| 16 | step 2 judges eligibility at height 0 | **no** (off) |
| 18 | `new_on` drops the roles | **no** (off): the roles are always `None` |
| 19 | an undecided restriction is accepted | **no**: no caller passes one, finding 6 |
| 20 | `PqFeature::Bonsai` built | 5 tests, `bonsai_is_not_eligible_while_it_is_not_built` among them |
| 21 | the old `OP_IF` text | `multisig_and_empty_if_are_ycashds_texts` |
| 22 | scheme 3 eligible although not built | 4 tests, the same one among them |
| 23 | the exemption covers every script | 6 tests, `in_the_grace_period_only_post_quantum_coinbase_is_exempt` among them |
| 24 | scheme 3 eligible from "usable", not "active" | **no** (off), finding 3 |
| 25 | `PqBonsai` flag at every height once built | `the_bonsai_flag_follows_the_switch_and_the_height` |
| 26 | `PqBonsai` flag although not built | `the_bonsai_flag_follows_the_switch_and_the_height` and one more |
| 27 | precheck `Accept` runs the scripts | `the_precheck_is_asked_first` |
| 28 | `StrictEnc` cleared for every input | `a_leader_is_checked_over_the_shared_message_only` |
| 29 | precheck refuses every empty scriptSig | `the_stubs_change_no_verdict` and 2 older tests |
| 30 | the Bonsai stub accepts | `the_stub_refuses_and_plain_is_not_known` and one more |

The author's new tests do fail without their rule. Faults 3, 10, 12, 16 and 18 need a test in the packages that fill the stubs.

## Runs on the unmodified commit

- Feature ycash: zakura-chain, zakura-state, zakura-consensus, 1,726 tests pass. Feature yugen: the five crates, 1,873 pass.
  No feature: 115 selected tests of the five crates pass. 13 tests are ignored by default with ycash and with yugen.
- clippy with `-D warnings`, all targets, the five crates: clean with ycash, yugen and no feature; zakura-rpc clean with yugen.
  `cargo fmt --check`: clean.

## Not verified

- The rules behind the stubs: grouping, the shared message, Bonsai verification, multisig. They are not in this package.
- A leader that verifies: the stub has no message, so only refusals can be run. The accepting path was read, not run.
- The tests of zakura-rpc, kogany-rpc and zakurad, a running node, the mixed run with ycash6, and the fuzz corpus.
- The C++ side was read, not built. The answers given for ycash6 in the scenarios come from its source.
- The sources of `zpq-blake2-160` and `blake2`, beyond the manifest and features; the audit notes were taken as written.
- `cargo vet` was 0.10.5, not CI's 0.10.2.
