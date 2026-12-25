CHANGES NEEDED

Reviewed head: 3d3790c3ca2b9057134a373ed9fb9f320497ad2d (b7/bz-kogany), against base 7dd97d4ce55f166e02f30809b0b63dba5c7faf62 (b7/in-hooks-kogany). The head had not moved.
Authority read: ycash6 upgrade/pqready at 0f32cd26 and at the pinned 0a72f5302 (the authority files are the same at both), yellowback upgrade/pqready bonsai.md (BZ-5), zakura-common-ycash 8da60c95.

## Summary

The change itself is right. I found no input on which kogany and ycash6 would give different verdicts for scheme 3, and nothing changes while `PqFeature::Bonsai` is not built.

One blocker, inherited from the base and not made by this diff: the tests of `zakura-script` do not compile when the crate is built alone, as CI builds it. That job holds the script-level tests of the Bonsai flag, so the head cannot go green as it stands. Fix it (here or in the base), and the rest is approvable as is.

What I checked against the bar:

1. Verification equals ycash6. Both lines call `zpq_blake2_160::verify(pk, msg, "YcashT", sig)` from the same crate bytes, after the same length gate (40 and 7,812). The crate's verify path has no code that depends on the `sign` or `std` features, which is the only build difference between the lines. The digest bytes are the same (the consensus test compares kogany's ZIP-243 digest with each row's). A signature that verifies but is not canonical is accepted on both lines: ycash6 consensus never calls `is_canonical`, only its signer does (`src/rust/src/bonsai.rs` `release`), and kogany has no signer. Other lengths, and every single-byte change of a good signature, key or digest, are refused without a panic (own sweep, below).
2. Both vector files are byte for byte ycash6's (sha256 `fa06fb28…0dbb` and `3559a452…1a75`, at 0a72f5302 and at the branch tip; `qa/yellowback-cross-line.py` run locally: 15 pinned, 0 differences). The KAT file is also the crate's own `vectors/kat.json`. All 36 KAT cases and all 46 spends are replayed, negative rows included. The address rows are not (finding 2).
3. The crate is pinned `=0.4.0` (`Cargo.toml:73`), default features off; `Cargo.lock` checksum `07ca987b…0308` equals ycash6's and the sha256 of the downloaded `.crate`. `cargo tree` shows `zpq-blake2-160 v0.4.0 -> blake2 v0.10.6` only, no `zeroize`, so no signer. `cargo deny check bans licenses sources` (0.19.5): ok. `cargo vet check --store-path qa/supply-chain` (0.10.2): succeeded; the entries for `zpq-blake2-160` 0.4.0 and `blake2` 0.10.6 name the same checksums.
4. Not built: `Flags::PqBonsai` is set in one place only (`crates/zakura-script/src/ycash.rs:163-166`), behind `is_built`; `policy_flags` is never given that flag outside tests; `verify_plain` has two callers (`ycash.rs:324`, `:329`), both behind the interpreter's scheme gate (common fork `vault.rs:333`). ycash6 has the same state (`BonsaiBuilt()` false). The diff touches no file outside `kogany-pq`, tests, test data and the audit pin.
5. Cost: lengths are checked before the crate is called; the crate allocates nothing and does a fixed amount of hashing for a 7,812-byte signature; the interpreter reassembles at most 16 chunks of 520 bytes.

Clean head, as run:

| check | result |
|---|---|
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --locked -p kogany-pq -p zakura-script -p zakura-chain -p zakura-consensus --features …/ycash --all-targets -- -D warnings` | pass |
| `cargo nextest run --locked -p kogany-pq` (dev) and `--cargo-profile release` | 28 of 28 pass, both |
| `cargo nextest run --locked --profile kogany-ycash -p zakura-chain --features zakura-chain/ycash` | 545 pass, 2 skipped |
| `cargo nextest run --locked --profile kogany-ycash -p zakura-script --features zakura-script/ycash` | **does not compile** (finding 1) |
| the same with `,zakura-chain/proptest-impl` added | 51 of 51 pass |
| `cargo nextest run --locked --profile kogany-ycash -p zakura-consensus --features zakura-consensus/ycash,zakura-consensus/yugen -E 'binary(pq_bonsai_vectors)'` | 5 of 5 pass |

## Findings

1. **blocker (inherited from the base)**: `crates/zakura-script/src/pq_hooks_tests.rs:71` calls `Transaction::inputs_mut`, which exists only under `#[cfg(any(test, feature = "proptest-impl"))]` (`crates/zakura-chain/src/transaction.rs:2021`). `zakura-script` does not turn `zakura-chain/proptest-impl` on for its tests, so the CI command of the `ycash` matrix (`.github/workflows/kogany-tests.yml:191`, crate `zakura-script`) stops with E0599 and E0614. Same failure on the base commit 7dd97d4ce (file from 428425b). Concrete input: `cargo nextest run --locked --profile kogany-ycash -p zakura-script --features zakura-script/ycash`. Effect here: the tests that pin "no `PqBonsai` flag while not built" at script level (`pq_hooks_tests.rs:225-245`, `:303`) do not run in that job.

2. **should**: `keys[].addresses` (18 addresses) and `invalid_addresses[]` (24 rows) of `pq_bonsai_vectors.json` are replayed nowhere in kogany. `testdata/yellowback/CHECKLIST.md:501` assigns them to the address codec, but no test reads the file for them (only the two new test files open it). ycash6's `pq_bonsai_tests.cpp` does not read them either, so the lines are level today; they must be replayed on both before the feature is built. Concrete input: `sqb2eq4ebJfMmF1dtsV1xs7uoAmpzqArUm4cJ5ukL8HwmQomC7b22` (row `bad-checksum`).

3. **should**: no test puts a scheme-3 signature through the shared-leader path, `crates/zakura-script/src/ycash.rs:321-325`. Fault 21 below (that line calling `kogany_pq::verify` instead of `verify_plain`, so a Bonsai leader is always refused) passes every test of `zakura-script` and of `pq_bonsai_vectors`. ycash6 verifies a leader of any plain scheme (`interpreter.cpp:1724-1734`). Both features are off today; needed before either is built, since a shared group of Bonsai coins is a planned use (BZ-6 step 3).

4. **nit**: the exact pin has no guard. With `Cargo.toml:73` changed to `version = "0.4.0"` everything passes (fault 24); only `Cargo.lock` under `--locked` holds the version then.

5. **nit**: stale text after this change. `crates/zakura-script/src/pq_hooks_tests.rs:252-254` ("whose stub verifies nothing", test name `…reaches_the_stub_only_with_its_flag`); the scheme table in `crates/kogany-pq/src/lib.rs:13-16` and the package description in `crates/kogany-pq/Cargo.toml` name two schemes.

6. **nit, for the switch-on step, not this change**: `kogany_pq::pubkey_size(3)` and `sig_size(3)` are 0 (`crates/kogany-pq/src/lib.rs:133-146`, asserted at `bonsai.rs:63-66`), where ycash6 `pq::PubKeySize` / `SigSize` give 40 and 7,812 (`src/crypto/pq/scheme.cpp:19-37`). Consensus is not affected (the interpreter has its own table, common fork `vault.rs:55-73`), but the relay sizes in `crates/zakura-consensus/src/transaction/check/ycash_standard.rs:417-470` read these.

7. **nit**: ycash6 wraps verification in `catch_unwind` (`src/rust/src/bonsai.rs:134-138`); kogany does not, and builds with `panic = "unwind"`. I found no input that panics, and ycash6's release build aborts on panic, so there is no verdict difference; noted only because the lines differ in form.

8. **nit**: the four-part check (workspace rule 4) is in no commit message; it has to be in the pull request body.

## Fault table

One fault at a time in a scratch copy; "pq" is `-p kogany-pq`, "script" is `-p zakura-script` (with `proptest-impl` added so that it compiles), "consensus" is the `pq_bonsai_vectors` binary.

| # | fault | result |
|---|---|---|
| 1 | `CONTEXT = b"ZcashT"` | caught: `bonsai.rs:67`, `bonsai_kat.rs:201` (all-regular), `:292` (context-zcash) and 5 more |
| 2 | `CONTEXT = b""` | caught: `bonsai.rs:67`, `bonsai_kat.rs:201`, `:292` (context-empty) |
| 3 | length check removed from `verify_with_context` | equivalent: the crate refuses other lengths itself |
| 4 | `verify` always true | caught: `bonsai.rs:72`, `bonsai_kat.rs:92` (signature-for-another-message), `:255`, `:331` |
| 5 | `verify` always false (the old stub) | caught: `bonsai_kat.rs:92`, `:201`, `:228`, `:315` |
| 6 | `is_canonical` in place of `verify` | caught: `bonsai_kat.rs:92` (second-counter-in-layer-0), `:315` (second-counter) |
| 7 | `verify_with_context` ignores its context | caught: `bonsai_kat.rs:92` (fixture-key-message-130), `:288` |
| 8 | digest bytes reversed | caught: `bonsai_kat.rs:201`, `:228`, `:315`, `:330` |
| 9 | `verify_plain` no longer routes scheme 3 | caught: `bonsai_kat.rs:202` |
| 10 | the registry `verify` (vault owners, tags) also takes scheme 3 | caught: `bonsai_kat.rs:206` |
| 11 | one extra refusal: signatures with the top bit of byte 20 set | caught: `bonsai_kat.rs:92`, `:201` (yugen-branch), `:288`, `:334` |
| 12 | library: digit sum `>=` instead of `==` | caught: `bonsai_kat.rs:274` (digit-sum-233-layer-2) |
| 13 | library: leading zero bit of the digit hash not checked | caught: `bonsai_kat.rs:92` (high-bit-bottom) |
| 14 | library: root compared on its first 19 bytes | caught: `bonsai_kat.rs:274` (root-last-byte) |
| 15 | library: root compared on its last 19 bytes | caught: `bonsai_kat.rs:274` (root-first-byte) |
| 16 | script checker calls `kogany_pq::verify` (`ycash.rs:329`) | script: not caught; consensus: caught, `pq_bonsai_vectors.rs:291` (all-regular), `:437` |
| 17 | script checker accepts every scheme-3 signature | caught: `pq_bonsai_vectors.rs:291` (key-bit-committed) |
| 18 | `PqBonsai` set without asking `is_built` (`ycash.rs:164`) | caught: `pq_hooks_tests.rs:234`, `:303`; `pq_bonsai_vectors.rs:140`, `:385` |
| 19 | `PqFeature::Bonsai.is_built()` true | caught: `pq_coinbase/tests.rs:59`, `:195`; `pq_hooks_tests.rs:225`; `pq_bonsai_vectors.rs:369` |
| 20 | one byte of `pq_bonsai_vectors.json` changed, PIN kept | caught: "differs from its PIN" in 7 tests |
| 21 | shared-leader path calls `kogany_pq::verify` (`ycash.rs:324`) | **not caught** (finding 3) |
| 22 | a KAT verdict changed and PIN updated to match | caught: `bonsai_kat.rs:92`; also `qa/yellowback-cross-line.py` (1 difference) |
| 23 | `default-features = false` removed (signer built) | caught: `--locked` refuses the changed lock file |
| 24 | pin loosened to `"0.4.0"` | **not caught** (finding 4) |

Own sweep (not left in the tree), release build, on the rows all-regular, all-custody and second-counter-layer-2: every signature byte with two masks, every bit of the key and of the digest, lengths 0 to 1 MiB for key and signature, contexts of 0 to 70,000 bytes, constant fills. All refused, no panic, about 3 s for roughly 48,000 verifications.

## Not verified

- No run of ycash6 itself: equality rests on the same crate bytes, the same call and the pinned vectors, not on a differential run of two binaries.
- The crate's cryptography and its agreement with its specification (no published audit; the vet entry says the same).
- CI: no check run exists for the head or the base. The audit legs of `qa/kogany_audit.py` (`guards`, `pin-tests`, `dormancy`) need the upstream Zakura pin, which this checkout lacks; only the cross-line leg was run.
- The full `zakura-consensus` suite and every crate outside the four named above.
- 32-bit and big-endian targets; ARM.
- BZ-5 steps 2 and 4 (the height, the recorded history chain): not in this change.
- The interpreter of the common fork (8da60c95) was read for the scheme-3 path only, against ycash6 `interpreter.cpp:1078-1169`; it is the base's, not this diff's. One point there I did not settle: ycash6 skips the STRICTENC hash-type check for a shared leader (`interpreter.cpp:1155`), and the common fork's `eval_check_pq_sig` has no such exception.
