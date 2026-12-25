CHANGES NEEDED

Review B of `b7/bz-kogany` at 3d3790c3ca2b9057134a373ed9fb9f320497ad2d, base 7dd97d4ce55f166e02f30809b0b63dba5c7faf62.
Authority: ycash6 0a72f5302. No consensus defect and no possible chain split was found. The one change needed is finding 1:
a one-line fix in a blocking CI job.

## Findings

1. **should (must be fixed before merge)**, `qa/test_kogany_cross_line.py:77`. `test_the_real_pin_parses` asserts 13 rows in
   `testdata/yellowback/PIN`. This branch adds two (`PIN:17-18`) and does not touch the test: `AssertionError: 15 != 13`. It
   passes on the base. The blocking job `audit self-test` (`.github/workflows/kogany-audit.yml`, `python3 -m unittest
   discover -s qa -p 'test_kogany_*.py'`) is red: 88 tests, 1 failure. Fix: 15, and name the two Bonsai files in the comment.
2. **nit**, `crates/zakura-script/src/pq_hooks_tests.rs:252,254`. "the checker, whose stub verifies nothing" and the name
   `scheme_3_is_refused_and_reaches_the_stub_only_with_its_flag` are out of date: the stub is gone. The test still passes,
   now because its key hash or signature is not good.
3. **nit**, `crates/kogany-pq/src/lib.rs:8-16` and `crates/kogany-pq/Cargo.toml` (`description`). They still say that the
   verifiers are the C++ lines' vendored C, and the table has no row for 0x03. Bonsai is the `zpq-blake2-160` crate.
4. **note, inherited from the base, not this branch**, `crates/zakura-script/src/pq_hooks_tests.rs:71,76`. `cargo test -p
   zakura-script --features ycash` does not compile (`inputs_mut` not found, E0599; E0614), here and at 7dd97d4c. It needs
   zakura-chain's `proptest-impl`. The `zakura-script` job of `kogany-tests.yml` builds with these same features, so it should
   fail too. With `--features ycash,zakura-chain/proptest-impl` all 51 tests pass.

## Checked against ycash6

- **Vector files**: `pq_bonsai_kat.json` (fa06fb28...) and `pq_bonsai_vectors.json` (3559a452...) are byte for byte ycash6's.
  All 15 PIN rows match 0a72f5302. PIN and `YCASH6_REV` name the same commit. At that commit the Vault parameter comparison
  (kogany's extractor against ycash6's) reports them identical.
- **Library**: the same crate, 0.4.0, checksum 07ca987b..., in both lock files. kogany builds it without `sign` and `std`,
  also with the release features; ycash6 builds it with them. The features change no code on the verify path.
- **Canonical form**: ycash6 enforces it only in its signer's `release()`, never in `bonsai_verify`. kogany is the same: a
  second qualifying counter verifies, in every layer. `is_canonical` is used in tests only.
- **Errors**: an unknown or inactive scheme, wrong chunking, a wrong size and a second check give ycash6's `ScriptErrorString`
  text. A signature that does not verify pushes false, as in ycash6. All 46 rows of `spends` agree in digest and result.
- **Off while not built**: `is_built()` is false for Bonsai and `PqBonsai` is never in the consensus flags, so a good spend is
  the scheme error at every height from PQREADY and the bad opcode below it. The branch changes no file of `zakura-chain`
  or `zakura-script`, and no manifest or lock file. `kogany_pq::verify` (vault owners, tags, deposits) still refuses scheme 3.
- **Panic**: kogany has no `catch_unwind` where ycash6 has one. The verifier reads fixed offsets after its length checks and has
  no `unsafe`; no panic in the runs below, made with overflow checks and debug assertions on.

## Differential (not committed)

kogany's `bonsai::verify`, `verify_plain(3)` and `verify(3)` against ycash6's own `src/rust/src/bonsai.rs`, included unchanged,
behind the C++ length check, over a second build of the crate with ycash6's features.

| Input | Count | Accepted | Disagreements |
|---|---|---|---|
| library cases, own context; those with a 32-byte message also under `YcashT` | 65 | 11 | 0 |
| `spends` with a key and signature, the primitive alone (`not-executed` has none) | 45 | 28 | 0 |
| on the 28 accepted: each key and digest bit; every signature region zeroed, filled and bit-flipped; short, long and shifted keys and signatures; 8 other contexts | 27,132 | 0 | 0 |
| each byte of one signature flipped | 7,812 | 0 | 0 |
| counters 0 to 19,999 in each of the 3 layers, only the counter replaced | 60,000 | 3 (the original ones) | 0 |
| 60 fresh regular keys: signed under `YcashT`, the empty context and `ZcashT` | 180 | 60 | 0 |
| random: all random, random lengths, 1 to 4 bytes replaced, a random run replaced, root changed | 400,000 | 88 (each equal to the original) | 0 |

**Disagreements: 0. Panics: 0.** Custody mode is covered by the vectors (`all-custody`, `custody-key-for-regular`, 3 library cases).
440 of these inputs, all vectors included, were also given to ycash6's independent Python verifier
(`bonsai_verify.py`): 0 disagreements, 99 accepted.

## Planted faults

One at a time. Tests run for F1 to F21: `kogany-pq` (`--lib`, `bonsai_kat`, `pq_vectors`), `zakura-consensus`
`pq_bonsai_vectors`, `zakura-script --lib`. For C1 to C3 (planted in a copy of the crate): `bonsai_kat`. KAT =
`crates/kogany-pq/tests/bonsai_kat.rs`, VEC = `crates/zakura-consensus/tests/pq_bonsai_vectors.rs`. First or clearest failure:

| # | Fault | Failing assertion |
|---|---|---|
| F1 | `CONTEXT` is `ZcashT` | `bonsai.rs:67`; KAT:130, 154, 201; VEC:291 `all-regular` |
| F2 | `verify` passes the empty context | KAT:201, 293; VEC:291 `all-regular` |
| F3 | node demands the canonical form | KAT:92 `second-counter-in-layer-0`, 315; VEC:291 `second-counter` |
| F4 | the wrapper's length check removed | not caught: equivalent, the crate makes the same check |
| F5 | over-long signature cut and accepted | KAT:92 `signature-one-byte-long`, 232 |
| F6 | over-long key cut and accepted | KAT:236 |
| F7 | always true for good lengths | `bonsai.rs:73`; KAT:92, 255; VEC:291 `key-bit-committed` |
| F8 | the old stub, always false | KAT:92, 201; VEC:291 `all-regular` |
| F9 | accepts any key whose last byte is even | `bonsai.rs:72`; KAT:92, 255; VEC:291 `signature-bit-first` |
| F10 | digest bytes reversed | KAT:201; VEC:291 `all-regular` |
| F11 | `kogany_pq::verify` (vault owners, tags) admits scheme 3 | KAT:206 |
| F12 | `verify_plain` does not route scheme 3 | KAT:202; VEC:291, 437 |
| F13 | script checker calls `verify`, not `verify_plain` | VEC:291, 437 |
| F14 | `ANYONECANPAY` dropped from the hash type for scheme 3 | VEC:291 `hash-type-all-anyonecanpay` |
| F15 | `PqBonsai` set wherever `Pq` is | VEC:140, 385; `pq_hooks_tests.rs:234` |
| F16 | `PqBonsai` set by height although not built | VEC:140, 385; `pq_hooks_tests.rs:234` |
| F17 | feature active one block late | VEC:142, 437; `pq_hooks_tests.rs:235` |
| F18 | Bonsai `is_built()` true | VEC:140, 369; `pq_hooks_tests.rs:225` |
| F19 | `verify_plain` takes scheme 4 as Bonsai | KAT:213 |
| F20 | one hex digit of the library file changed | `tests/common/mod.rs:29`, the PIN hash |
| F21 | Yugen deposit checker admits scheme 3 | not caught, but not reachable: `deposit_script_ok` refuses the coin first (`kogany-yugen/src/bundle.rs:375`; ycash6 `yugen/state.cpp:925`). Not code of this branch |
| C1 | crate: root compared on 19 of 20 bytes | KAT:274, a named row |
| C2 | crate: digit sum not checked in the top layer | KAT:92, 274 |
| C3 | crate: leading zero bit not checked | KAT:92 |

22 of 24 caught. The other two change no verdict.

## Commands

- `cargo fmt --all -- --check`: clean.
- `cargo clippy --locked --all-targets -p kogany-pq -p zakura-consensus --features zakura-consensus/ycash -- -D warnings`: clean.
- `cargo test --locked -p kogany-pq`: all pass (28). `cargo test --locked -p zakura-consensus --features ycash`: 281 pass, 4 ignored.
- `python3 -m unittest discover -s qa -p 'test_kogany_*.py'`: 1 failure (finding 1).

## Not verified

- ycashd itself was not built. Its verify path was run through its Rust file, its script path was read (`interpreter.cpp`,
  `CheckPQSig`) and compared through the vectors' recorded results.
- The audit legs that need the upstream Zakura commit (consensus-diff, frozen, greps, dormancy, workflows, decisions) and the
  `guards` leg. The `yugen` feature build. No GitHub run was looked at.
- BZ-5 step 2 (the height) and step 4 (the history chain): not in this branch.
- The cryptography of the scheme, and the crate against its specification beyond the Python verifier.
