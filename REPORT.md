APPROVE 3688b289770657f8dab07e234aa971c3ee73c919

# Review of kogany PR 108: Bonsai (scheme 3) verification and tests, not switched on

Head 3688b289770657f8dab07e234aa971c3ee73c919, target upgrade/pqready (8 commits, 11 files,
+1392/-25). Compared with ycash6 upgrade/pqready at e25b4502d, which holds d207de8c5 (#257,
the Bonsai primitive) and 6248d8057 (#267, the Bonsai rule tests).

## Findings

No blockers. Nothing reachable behaves wrongly, and no claim checked was false.

- crates/kogany-pq/src/bonsai.rs:35,51: `verify` = `verify_with_context(.., CONTEXT = "YcashT", ..)`,
  which returns false unless the key is 40 bytes and the signature 7,812 bytes, and otherwise
  calls `zpq_blake2_160::verify`. That matches ycash6 `pq::BonsaiVerify` (src/crypto/pq/bonsai.cpp:
  the size checks, then `bonsai::verify` with CONTEXT `YcashT` in src/rust/src/bonsai.rs). Parity holds.
- Library pin: Cargo.toml:73 `zpq-blake2-160 = "=0.4.0"`, and Cargo.lock has checksum
  07ca987b8fa532bd7443a30e8fd5043617cf4ccbb2111ecf0e9137f13d100308, the same as ycash6 Cargo.lock:3268-3271.
  kogany uses `default-features = false` (no `std`/`sign`), where ycash6 uses the defaults. In
  the 0.4.0 source only `sign` and `trace` are behind features, so `verify` is the same code
  on both lines. The guard in crates/kogany-pq/tests/bonsai_kat.rs:359 holds.
- Panics: ycash6 catches a panic only in unwinding builds (`guard`); its release build aborts.
  kogany catches none, and the Rayon pool aborts. Neither line gives "invalid" for a panic.
  This is documented at bonsai.rs:43-50 and tested (zakura-consensus src/script/tests.rs:168 checks
  for SIGABRT; bonsai_kat.rs:406 checks that no catch_unwind or Rayon panic handler is on the path). True as claimed.
- Switch off: `PqFeature::Bonsai.is_built()` is still `false`
  (crates/zakura-chain/src/parameters/network_upgrade.rs:862). `Flags::PqBonsai` is set only through
  `is_pq_feature_active_if` (crates/zakura-script/src/ycash.rs:163-165). Activation code,
  interpreter (git dependency zakura-zcash-script, same rev) and Cargo.lock are unchanged by the
  PR. Without the flag a scheme 3 spend still gives `PqScheme` ("OP_CHECKPQSIG scheme unknown
  or not active"), which is tested. No consensus change while the switch is off.
- Refusal reasons: pq_bonsai_vectors.rs replays every spend row of ycash6's vectors and checks
  the `ScriptErrorString` text ycash6 recorded. The PR adds no RPC or relay reject codes.
- Vector files: byte-equal to ycash6 src/test/data (sha256):
  pq_bonsai_vectors.json 3559a452..0a75, pq_bonsai_kat.json fa06fb28..0dbb,
  pq_combined_vectors.json 966c326a..2bcd. The tests also check the files against testdata/yellowback/PIN.
- Four-part check in the PR body: true. The path is Bonsai verify in kogany-pq and the
  consensus verifier. ycash6 reaches the crate through cxx, and kogany calls the same crate at
  the same version directly, with the same sizes and context. No new opcode or field (the diff
  has none). The code is reachable only when the feature is built and active.
- No tidying of upstream Zakura code: the only upstream files touched are
  zakura-chain/src/transparent/address.rs (one test added, `cfg(feature = "ycash")`) and
  zakura-consensus/src/script/tests.rs (one test added). Both are additions only.
- Nit: crates/zakura-consensus/src/script/tests.rs:168 is not `cfg(feature = "ycash")`, so it
  also runs in an upstream build. It does no harm and is listed as ycash+yugen in qa/kogany-own-tests.txt.
- Known divergence, documented and tested (ycash_standard/tests.rs:737, bonsai.rs:81): the
  kogany registry gives sizes 0/0 for scheme 3, where ycash6 gives 40/7,812, so the relay
  shapes differ. No verdict differs while the scheme is not active. This is owed at switch-on.

## Runs (this box: 4 CPUs, 15 GB)

- `cargo fmt --all -- --check`: pass.
- `cargo clippy --features ycash -p zakura-chain -p zakura-consensus -p zakura-rpc -p zakura-script -p kogany-pq --all-targets -- -D warnings`: pass, 0 warnings.
- `cargo nextest run --features ycash -p zakura-chain -p zakura-consensus -p zakura-rpc -p zakura-script -p kogany-pq --no-fail-fast`:
  1373 run, 1373 passed, 13 skipped. The skipped tests are the pre-existing `#[ignore]` tests,
  none of them from this PR. All 35 Bonsai, scheme 3 and panic tests from the PR passed.
  ("kogany" was taken to mean kogany-pq, the crate the PR changes. zakura-script was added
  because the PR changes its tests.)

## Planted faults (one at a time in crates/kogany-pq/src/bonsai.rs, each reverted with git checkout)

1. `verify` uses the context `ZcashT`. Caught by 8 tests, among them honest_vector_signatures_verify,
   the_context_is_ycasht, every_spend_has_the_result_of_ycash6, scheme_3_follows_the_bonsai_height
   and a_scheme_3_signature_verifies_in_both_branches_of_the_checker.
2. The size check accepts a longer signature and verifies its first 7,812 bytes. Caught by
   other_lengths_are_refused and library_known_answers.
3. Every message whose first byte is 0 verifies. Caught by 6 tests, among them no_length_panics,
   bytes_that_are_no_signature_are_refused, scheme_3_is_refused_and_reaches_the_verifier_only_with_its_flag
   and library_known_answers.
After each revert the tree was clean at the head.

## Follow-ups (not blocking)

- At switch-on, on both lines together: the Bonsai height, `is_built`, sizes 40/7,812 for
  scheme 3 in the registry (relay shapes, `PQStackPushes(3)` = 19), and Bonsai address versions
  in the codec.
- ycash6 #267 also adds a fuzz target (src/fuzzing/PQBonsai) and a fuzz budget script. The PR
  has no kogany counterpart, and it does not claim one.
- Merge order with the shared-signature PR: both edit testdata/yellowback/CHECKLIST.md, a text conflict only.

## Not verified

- The full nextest profile (`--profile all-tests --release --run-ignored=all`), the other
  workspace crates, and builds without `ycash`.
- ycash6 itself was not built and its tests were not run. Its behaviour was compared from source and from its recorded vectors.
- The wording of the testdata/yellowback/CHECKLIST.md rows was not checked against ycash6, line by line.
- The interpreter's scheme gating in zakura-zcash-script (git dependency) was not reread. It is
  unchanged here, and the tests cover it.
