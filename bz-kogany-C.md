APPROVE f431c1695a29861e6e55a119514e4c09484fad97

Review C of `b7/bz-kogany`. Head f431c1695a29861e6e55a119514e4c09484fad97. Base `b7/in-hooks-kogany` 3a2e6e3ad53efbed517db7f0cd09bad4c00bc8de. Diff: 7 commits, 15 files.
Authority: ycash6 `upgrade/pqready` at 0f32cd26, and at the pinned 0a72f5302. The Bonsai files, the interpreter, `Cargo.toml` and `Cargo.lock` do not differ between the two.
No blocker. No should. Four nits. The tests pass.

## Findings

1. **nit**, `crates/kogany-pq/tests/bonsai_kat.rs:225-240` (`other_lengths_are_refused`). No test gives the wrapper a good signature with one extra byte in front. Input: `0x00 ‖ sig` (7,813 bytes) of the row `all-regular`, with its key and digest. ycash6: false (`bonsai.cpp:22`). kogany at the head: false. With my fault P3 (`bonsai.rs:46`, the leading byte dropped) kogany says true and all tests pass. No script reaches this: the interpreter demands 7,812 bytes first (common fork `vault.rs:372-381`), and the rows `signature-short` and `signature-long` hold that. The test has the trailing byte and the two cut ends; add the leading byte for key and signature.
2. **nit**, `crates/kogany-pq/src/bonsai.rs:42-44`. The comment says a panic is not caught. True in the crate. What the node then does is not written and not tested. Read: consensus script checks run in `rayon::spawn_fifo` (`crates/zakura-consensus/src/primitives.rs:84`); the global pool has no panic handler (`crates/zakurad/src/application.rs:449`); rayon then aborts the process. That equals ycash6's release build (`panic = 'abort'`). If a rayon panic handler is ever set, the dropped channel becomes an error (`primitives.rs:70`) and the spend is refused: the verdict "invalid" the comment wants to avoid. No input can panic today (below), so no verdict differs. One sentence in the comment would hold the dependency.
3. **nit**, `crates/kogany-pq/tests/bonsai_kat.rs:342` (`the_library_is_pinned_exactly`). The guard reads text lines. A `[patch.crates-io]` entry leaves the workspace line as it is. The lock-file part catches a path or git patch (no `source`, no `checksum`). The fix report names this limit. Acceptable.
4. **nit**, carried from A8. The four-part check exists only in the fix report. It must be in the pull request body. No pull request exists yet.

## Earlier findings

Each claim checked against the code and by a run, not by the report.

| finding | state | evidence |
|---|---|---|
| A1, B4: `zakura-script` tests do not build alone | closed | `cargo test --locked -p zakura-script --features zakura-script/ycash`: builds, 55 passed. The head is on base 3a2e6e3ad (`git merge-base --is-ancestor`). |
| B1: PIN row count 13 | closed | `qa/test_kogany_cross_line.py:79` asserts 15. `python3 -m unittest discover -s qa -p 'test_kogany_*.py'`: 88 run, OK. `PIN` has 15 rows. |
| A2: address rows replayed nowhere | closed as far as possible | `crates/zakura-chain/src/transparent/address.rs:719`: 24 invalid rows refused by every table, 18 addresses are `version ‖ keyhash` and refused. Ran, passes. The file is checked against `PIN` first. The positive decode is owed at the switch-on; ycash6 `src/key_io.cpp` has no Bonsai version either. |
| A3: no scheme 3 signature through the leader path | closed | `crates/zakura-script/src/pq_hooks_tests.rs:526`. My faults P1, P2 and P8 fail there, at lines 558, 559 and 561. |
| A4: exact pin has no guard | closed | `bonsai_kat.rs:342`. Fault P6 fails at line 356. Limit: finding 3. |
| A5, B2: stale "stub" text and test name | closed | Test renamed at `pq_hooks_tests.rs:413`; `qa/kogany-own-tests.txt` has the new name. Comments say "verifier". |
| A5, B3: crate doc and description name two schemes | closed | `crates/kogany-pq/src/lib.rs:8-22` has the `0x03` row; `Cargo.toml` description names Bonsai. |
| A6: `pubkey_size(3)`, `sig_size(3)` are 0 | recorded, not fixed | Pinned by `bonsai.rs:75` and `ycash_standard/tests.rs:737`; both ran. Consensus reads the common fork's own table (40, 7,812; all 46 spends agree). Relay only, and only when the scheme is active. Owed at the switch-on. I accept this. |
| A7, B "Panic": no `catch_unwind` | closed by decision | I agree with the decision. See finding 2 and "Panic" below. `no_length_panics` (`bonsai.rs:86`) ran. |
| A8: four-part check in no commit message | open as a nit | Finding 4. |
| A, not settled: STRICTENC for a leader | not examined | Code of the base, not of this diff. |

## Same verdict as ycash6

- **Call.** ycash6: lengths 40 and 7,812 in C++ (`bonsai.cpp:22`), then `zpq_blake2_160::verify(pk, msg, "YcashT", sig)` (`bonsai.rs:134-138`). kogany: the same gate (`bonsai.rs:46`), the same call, `CONTEXT` is `YcashT` (`bonsai.rs:23`).
- **Library.** `=0.4.0`, checksum `07ca987b…0308` in both lock files; the downloaded `.crate` has that sha256. `blake2` 0.10.6 and `digest` 0.10.7 in both. ycash6 builds with `sign` and `std`, kogany without. Read `verify.rs`, `hash.rs`, `fors.rs`, `wots.rs`: no `cfg(feature = "sign")` or `"std"` on the verify path. `cargo tree`: the library depends on `blake2` only.
- **Lengths.** Other key or signature lengths: false on both, twice (wrapper, library). The interpreter refuses them earlier with the size error; its code equals `interpreter.cpp:1091-1150` step for step.
- **Encodings.** The message is the sighash in memory order on both (`msg.GetRawBytes()`). `every_spend_has_the_result_of_ycash6` compares kogany's digest and result with all 46 rows. Fault P8 (digest reversed for scheme 3) fails there.
- **Counters.** A larger qualifying counter verifies on both. Neither consensus path calls `is_canonical`. `a_second_counter_verifies` covers all three layers.
- **Malformed input.** Own probe, release build, not committed: 27 accepted spends, 40,716 changed inputs (one bit of key, signature or digest; a counter replaced; a leading or trailing byte; cut ends). kogany's `verify` against the ycash6 call: 0 differences, 0 panics. Limit: one build of the library, so this tests the wrapper, not the feature difference.
- **Files and pins.** All 15 `PIN` rows: kogany's file, ycash6's blob at 0a72f5302 and ycash6's working file at 0f32cd26 have the pinned sha256. `qa/yellowback-cross-line.py --other-dir ycash6 --other-rev 0a72f5302…`: 15 pinned, 0 differences. `pq_bonsai_kat.json` equals the crate's own `vectors/kat.json` (`fa06fb28…0dbb`). `YCASH6_REV` in `kogany-audit.yml:45` equals the commit in `PIN`.
- **Panic.** Read every indexing and slice site on the verify path. All sizes are fixed after `try_into` to `[u8; 40]` and `[u8; 7812]`. `bits` reads at most bit 211 of 512 and bit 159 of 256. `Reader::take` consumes exactly 7,812 bytes. Digits are at most 7, so `chain(from..7)` is bounded. A context over 255 bytes returns false. No `unsafe`. I found no input that panics. If one did: abort, as ycash6's release build (finding 2).

## Nothing changes while not built

- `PqFeature::Bonsai.is_built()` is `false` (`crates/zakura-chain/src/parameters/network_upgrade.rs:858-864`).
- `Flags::PqBonsai` is set in one place, `crates/zakura-script/src/ycash.rs:164-166`, behind `is_pq_feature_active_if(Bonsai, height, built)`.
- Without the flag the interpreter returns the scheme error before any key or signature is read (common fork 8da60c95 `vault.rs:333`). The fork is not changed by this diff.
- `kogany_pq::verify_plain` has two callers, `ycash.rs:324` and `:329`, both behind that gate. `kogany_pq::verify` (vault owners, tags) refuses scheme 3 (`lib.rs:164`).
- Mainnet and the `fast` testnet have no Bonsai height (`ycash.rs:68`, `:138`). A build without `ycash` refuses the parameter (`testnet.rs:1556`).
- `Network::is_pq_bonsai_active` ignores `is_built`, but nothing outside tests calls it.
- The diff's only non-test code is the body of `bonsai::verify` and `verify_with_context`. Tests `this_build_refuses_scheme_3_at_every_height` and `the_bonsai_flag_follows_the_switch_and_the_height` ran and pass.

## Rules

- Production lines: `crates/kogany-pq/src/bonsai.rs` only (the verifier, 91 lines with its tests). The rest: docs, the description, tests, test data, `PIN`, the audit pin, the test list. All inside the package.
- No consensus code tidied. `zakura-script`, `zakura-chain` and `zakura-consensus` change in test code only. No manifest dependency, no lock line.
- All 7 commits: author and committer `boyfromcave <57612331+boyfromcave@users.noreply.github.com>`.
- No AI attribution in any commit message or added line (grep).

## Planted faults

One at a time, each reverted with `git checkout`. Tree clean at the end.

| # | file:line | fault | result |
|---|---|---|---|
| P1 | `crates/zakura-script/src/ycash.rs:322` | a leader of scheme 3 need not carry the byte `SIGHASH_PQ_SHARED` | caught: `a_scheme_3_signature_verifies_in_both_branches_of_the_checker`, `pq_hooks_tests.rs:558` |
| P2 | `crates/zakura-script/src/ycash.rs:323` | a leader without a group message falls back to its own sighash | caught: the same test, `pq_hooks_tests.rs:559` |
| P3 | `crates/kogany-pq/src/bonsai.rs:46` | a signature of 7,813 bytes loses its first byte and is verified | **survived** in `kogany-pq` (14 tests) and `pq_bonsai_vectors` (5). Finding 1 |
| P4 | `crates/kogany-pq/src/bonsai.rs:49` | the context is cut to 6 bytes | caught: `library_known_answers` (`bonsai_kat.rs:92`), `the_context_is_ycasht` (`:297`) |
| P5 | `crates/zakura-chain/src/parameters/network_upgrade.rs:752` | the Bonsai feature height reads Falcon's | caught: `the_bonsai_flag_follows_the_switch_and_the_height` (`pq_hooks_tests.rs:402`), `scheme_3_follows_the_bonsai_height` (`pq_bonsai_vectors.rs:435`) |
| P6 | `crates/kogany-pq/Cargo.toml:16` | `features = ["sign"]`: the signer is built | caught: `--locked` refuses; without it `the_library_is_pinned_exactly` (`bonsai_kat.rs:356`) |
| P8 | `crates/zakura-script/src/ycash.rs:329` | the sighash is reversed for scheme 3 | caught: `pq_hooks_tests.rs:561`; `every_spend_has_the_result_of_ycash6` (`pq_bonsai_vectors.rs:291`), `scheme_3_follows_the_bonsai_height` (`:437`) |

6 of 7 caught. P7 was not run; the number is unused.

## What ran

Toolchain 1.100.0. `cargo-nextest` is not installed here; `cargo test` was used with CI's features.

| command | result |
|---|---|
| `cargo test --locked -p kogany-pq` | 31 passed, 0 failed (lib 4, `bonsai_kat` 10, the rest 17) |
| `cargo test --locked -p zakura-script --features zakura-script/ycash` | 55 passed, 0 failed |
| `cargo test --locked -p zakura-consensus --features zakura-consensus/ycash --test pq_bonsai_vectors` | 5 passed, 0 failed |
| `cargo test --locked -p zakura-consensus --features zakura-consensus/ycash --lib ycash_standard` | 15 passed, 0 failed |
| `cargo test --locked -p zakura-chain --features zakura-chain/ycash --lib transparent::address` | 5 passed, 0 failed |
| `python3 -m unittest discover -s qa -p 'test_kogany_*.py'` | 88 run, OK |
| `python3 qa/yellowback-cross-line.py --this-line kogany --other-dir ycash6 --other-rev 0a72f5302…` | 15 pinned, 0 differences |
| `cargo fmt --all -- --check` | clean |
| own probe, `--release`, removed after | 40,716 inputs, 0 differences, 0 panics |

## Not verified

- ycash6 was not built or run. Equality rests on the same library bytes, the same call, the pinned vectors and the reading.
- The full suites of `zakura-chain` and `zakura-consensus`: only the selections above ran. The `yugen` feature. The release profile, but for the probe.
- `cargo clippy`, `cargo deny`, `cargo vet`. The audit legs of `qa/kogany_audit.py` (`dormancy`, `guards`, `pin-tests`); the fix report's count of 766 own tests is its claim.
- No CI run was looked at.
- The library built with `sign` and `std` against the build without: read, not run. Review B ran it.
- The STRICTENC hash-type rule for a shared leader (base code).
- The cryptography of the scheme and the library against its specification.
- 32-bit, big-endian and ARM targets.
