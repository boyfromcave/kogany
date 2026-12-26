# kog-lane report (beta7: MS-4, the kogany pin and the switches)

BLOCKED (part of step b): **Bonsai stays switched off, and so do the relay forms of Falcon
multisig.** The run's goal says kogany must "accept and refuse exactly what ycash6
upgrade/pqready does". ycash6 `upgrade/pqready` (e25b450) has neither switched on:
`pq::BonsaiBuilt()` returns false (`src/crypto/pq/bonsai.cpp:18`), and `fPQMultisigForms` is
false (`src/script/pqmultisig.cpp:20`, set only by the regtest option `-pqmultisigforms`). No ycash6
branch switches either one on (`git ls-remote` of `b7/*`, 2026-12-26). Setting
`PqFeature::Bonsai => true` in kogany alone makes kogany accept scheme-3 spends that ycash6 refuses
(a consensus split on any network with a Bonsai height; regtest today). It also fails the
cross-line fuzz verdicts recorded from ycash6: `vault_fuzz_verdicts_match_ycash6` found 5 rows
(`20 <32> 53 c2` is `pqpubkeyhash` in kogany and `nonstandard` in ycash6). The parity goal wins
over the list of switches, so:

- `PqFeature::Bonsai.is_built()` is false. Everything below it is in place and tested with the
  switch forced on: the registry sizes 40 and 7,812, the relay solver for `OP_3`, the input
  shape (19 pushes) and the spend size 7,945. Turning it on is a one-line change, to be made in
  the same change set as ycash6's `BonsaiBuilt()` (rule: one shared rule change on every line).
- `PqFeature::multisig_forms_built()` (new, ycash6 `PQMultisigFormsBuilt`) is false. With it
  on (forced in a test), the relay rules give the kind `pqmultisig`, the first-use wait, 2,541
  zat dust, the `4k + 1` input shape and 20k/320 policy sigops.
- Not started, because both depend on these two switches and on IN-7b, which has not landed in
  kogany: the Bonsai address versions in the codec (`sqb`/`tqb`/`rqb`; ycash6 encodes them only
  while Bonsai is built, `src/key_io.cpp:64-68`), `Address::PayToPqMultisig`, the disk variants 8
  and 9, the value-pool record version 2, RPC display and refusals (IN-7b). **IN-11** (the index
  rows for coins made before the update) is also not started: while `Script::pq_key_id` and the
  index treat both forms as beta6 does, it would have nothing to do. It belongs with the
  forms/Bonsai switch-on, and the plan orders it before that switch-on (BZ-5, MS-9 "wait for
  IN-11").

What is switched on is exactly what ycash6 `upgrade/pqready` builds: **shared signatures** and
**Falcon multisig in consensus**. Before this branch kogany refused both where ycash6 accepts
them in blocks: shared groups with `PqFeature::Shared` false, and `0xc3` as a bad opcode at the
old pin.

## Done

### (a) zakura-common-ycash `b7/ms-eval` @ `a79ebb12`, off `upgrade/pqready` (`44962a9`)

- `crates/zcash_script/src/pq_multisig.rs`: `OP_CHECKPQMULTISIG` is section 3.3 of the multisig
  specification, step by step as ycash6 `EvalPQMultisig`. The steps are: the counter shared with
  `OP_CHECKPQSIG`, at least 3 items, scheme `0x02` with `PqFalcon`, a 32-byte hash, the policy and
  its hash, `3 + 4k` items, the chunk sizes, `SIGHASH_ALL`, then one signer at a time (key in the
  policy after the previous signer's, then `check_pq_sig`), and finally push `0x01`. There is no
  new flag; without `Pq` the byte stays a bad opcode.
- `parse_policy` and `policy_hash` are public. `SIGOP_COST` becomes 320 (ycash6
  `PQMultisigOpcodeSigOps`), so `vault::pq_sig_op_count` counts `0xc3`. kogany does not call that
  function; it has its own count.
- `testdata/yellowback/`: `pq_multisig_static.json` and `pq_multisig_spends.json`, byte-identical
  to ycash6 `src/test/data/` (SHA-256 `d027bf3c…`, `e6e8ed1b…`), in `PIN`.
- `pq_multisig/tests.rs`: the static file (constants, keys, 13 policies, 16 invalid policies). All
  104 spend rows give ycash6's result name. ycash6's counting-checker cases also hold: one
  verification for a bad first signature, none for a policy or hash error. The stub-pinning tests
  in `vault/tests.rs` now pin the flag rule.

### (b) kogany `b7/switch-on` @ `7ab9b50`

- Cut from `origin/b7/bz-kogany`, with `b7/ss-kogany` and `b7/ms-kogany` merged in. The one
  conflict, `testdata/yellowback/CHECKLIST.md`, keeps both sides: the Bonsai sections, then the
  shared section.
- `0cbdd62`:
  - All 25 `[patch.crates-io]` lines point at `a79ebb127a2b…`. The lock file changes in those
    revisions only, and `sync_guard_the_common_fork_has_one_revision` passes.
  - `Shared => true`, `Multisig => true`, `Bonsai => false` (see BLOCKED).
  - `spend_rows_interpreter_replay` is no longer ignored: all 104 rows go through kogany's
    verifier with real Falcon and give ycash6's result and text.
  - Relay: `are_inputs_standard` and `pq_sig_op_count` skip shared-group members (ycash6
    `PQSharedPolicyRoles`). The multisig forms and Bonsai are wired behind their switches. The asm
    names `0xc3` as `OP_CHECKPQMULTISIG`.
  - New tests: `pq_shared_standard::tests::policy_columns_are_ycash6s` (`standardInputs` and
    `pqSigOps` of all 207 shared cases), `the_multisig_forms_follow_their_switch`,
    `scheme_3_has_the_relay_shape_of_ycash6`, `multisig_is_built_with_the_opcode`.
  - The tests that pinned "not built" now pin the switches of ycash6 `upgrade/pqready`.
  - `qa/kogany-own-tests.txt` is updated (4 renamed, 3 added).
- `7ab9b50`: the checklist row for the shared policy columns.
- No mainnet height is set anywhere.

## Tests run (all on this machine, Rust 1.100.0, `cargo test`; cargo-nextest is not installed)

| What | Result |
|---|---|
| common fork `cargo test -p zakura-zcash-script --all-features` | 47 passed |
| common fork `cargo test -p zakura-transparent` | 9 passed |
| common fork: two mutations of `eval` (no order rule; key chunks swapped) | both caught by `spend_vectors` |
| kogany `zakura-chain`, `zakura-script`, `zakura-consensus` (lib and integration targets), `kogany-pq` with `ycash` | all pass, 0 failed (chain lib 557, script lib 66, consensus lib and tests, incl. `pq_bonsai_vectors`, `vault_fuzz_verdicts`, `vault_chain`) |
| kogany `zakura-rpc --features ycash` | 444 passed, 0 failed, 7 ignored (existing) |
| kogany `kogany-vault`, `kogany-yellowback` | 332 passed |
| kogany `kogany-rpc --features ycash` | 50 passed |
| kogany `zakura-state --features ycash --lib` filtered `transparent_pools`, `yed` | 42 passed |
| kogany `kogany --features ycash --lib` filtered `mempool::storage` (vectors, `ycash_policy` incl. its `pq_feature_tests`) | 61 passed |
| kogany `kogany --features ycash --test sync_guard` | 6 passed |
| `cargo fmt --all -- --check` | clean in both repositories |
| `cargo clippy -D warnings --all-targets`: zakura-chain, zakura-script, zakura-consensus, kogany-pq, zakura-rpc (ycash) | clean |
| common fork clippy on `zakura-zcash-script` | clean in the changed files; two existing `collapsible_if` errors in untouched upstream files (`num.rs:119`, `opcode/push_value.rs:231`) |

Every cross-line vector file with a kogany consumer was replayed by the runs above.

## Deviations

- Bonsai and the multisig relay forms are not switched on (BLOCKED above). The task's own
  list said to switch all three on; its goal, parity with ycash6 `upgrade/pqready`, rules that out
  today.
- The common fork's spend replay uses a checker that accepts a Falcon pair where an accepted row
  (or one of five rows ycash6's writer signs over its own script, named in the test with the
  citation) carries it on the same message inputs. The real Falcon verification and the real
  ZIP-243 hash are in kogany's `spend_rows_interpreter_replay`, which passes. The common fork has
  no Falcon verifier.
- One combined commit for the pin and the switches (`0cbdd62`) rather than one per feature: the
  relay changes share `ycash_standard.rs` and would not compile apart.
- The crate has no `ycash` cargo feature, so `cargo test -p zakura-zcash-script --features ycash`
  (MS-4's wording) runs as `--all-features`.

## Not verified

- `pq_combined_vectors.json` (TR-5a) has no consumer on any line yet. ycash6's
  `pq_combined_tests.cpp` is an empty suite, and none was written here (TR-5b).
- The mixed regtest (`kogany-mixed`, ycashd and koganyd on one chain) and the RPC parity
  scripts were not run: no ycashd build here.
- The full `zakura-state`, `zakura-network`, `zakura-header-chain` and `kogany` suites were not
  run, only the filtered parts above. Nothing in them was changed except through
  `PqFeature::Shared`/`Multisig`, which they read only via the relay functions.
- nextest profiles (`kogany-ycash`) and `qa/kogany_audit.py guards` were not run (no
  cargo-nextest). The own-tests list was edited by hand in its sort order.
- The two independent consensus reviews that MS-4 and the pin require.
