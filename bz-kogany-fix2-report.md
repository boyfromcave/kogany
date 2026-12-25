e8033738a057bdd6875e7e2b833e27060de9db15

Fix round 2 of `b7/bz-kogany`. Reviewed head f431c1695a29861e6e55a119514e4c09484fad97. Final code head e8033738a057bdd6875e7e2b833e27060de9db15, three commits, fast-forward, pushed. Not rebased.
Authority: ycash6 `upgrade/pqready` at 0f32cd2641011a920376472f6535000c8a22278c and `b7/bz-rule` at b01ca7be4a78c1571e54279939e9dbf4eb071953, read over https. `src/crypto/pq/bonsai.cpp`, `src/rust/src/bonsai.rs`, `Cargo.toml` and `Cargo.lock` do not differ between the two.

Review D (`bz-kogany-D.md`) holds no finding: it is an interim note with a placeholder first line. Review C has four nits. All four are answered.

## Findings

| finding | fix | test | fault caught |
|---|---|---|---|
| F1 (C 1): no test gives the wrapper a good signature with one byte in front | Test only. kogany already says false, as ycash6 (`bonsai.cpp`, the size test; `scheme.cpp` 40 and 7,812). | `other_lengths_are_refused` (`crates/kogany-pq/tests/bonsai_kat.rs:225`): `0x00 ‖ sig` and `0x00 ‖ pk` of `all-regular`, through `verify`, `verify_with_context`, `verify_plain`. | C's P3 (`bonsai.rs`, a 7,813-byte signature loses its first byte): fails at `bonsai_kat.rs:241`. Same for a 41-byte key: fails at `:252`. |
| F2 (C 2): what the node does with a panic is not written and not tested | Comment in `crates/kogany-pq/src/bonsai.rs:46-50`: the Rayon pool has no panic handler, Rayon aborts, a handler or a `catch_unwind` would make it a refused spend. No code change. | `nothing_catches_a_panic_of_the_verifier` (`bonsai_kat.rs:406`): no `panic_handler(` in any crate's `src`, no `catch_unwind(` in `kogany-pq`, `zakura-script`, `zakura-consensus` `script.rs` and `primitives.rs`. `a_panic_in_a_script_check_ends_the_process` (`crates/zakura-consensus/src/script/tests.rs:168`): a panicking check through `spawn_fifo_and_convert` in a child process ends with SIGABRT. | `.panic_handler(\|_\| ())` on the pool in `zakurad/src/application.rs`: text test fails at `:445`. `catch_unwind` in `spawn_fifo` (`primitives.rs`): text test fails at `:449`, process test fails at `script/tests.rs:201` (child exits 0). `catch_unwind` in `bonsai::verify_with_context`: text test fails at `:449`. |
| F3 (C 3): the pin guard reads lines that start with the name; a `[patch]` entry is not seen there | `the_library_is_pinned_exactly` (`bonsai_kat.rs:359`) counts every line that names the library (not the `description`), in `Cargo.toml`, the crate's manifest and `.cargo/config.toml`. | The same test. | `[patch.crates-io.zpq-blake2-160]` with a path in `Cargo.toml`: fails at `:372`, before the lock-file part. A patch in `.cargo/config.toml`: fails at `:381`. Both run without `--locked`; with it cargo refuses first. |
| F4 (C 4, from A8): the four-part check is in no commit and no pull request body | The check is in the message of commit 83416896366f2df4221514044835f8d6c65a2467 and below, for the pull request body. No pull request: the rules forbid one. | None: text. | None: text. See Deviations. |

### The four-part check (for the pull request body)

- X. ycash6 verifies `OP_CHECKPQSIG` scheme 0x03 in `pq::BonsaiVerify` (`src/crypto/pq/bonsai.cpp`): key 40 bytes and signature 7,812 bytes, else false; then `zpq-blake2-160` `=0.4.0` `verify(pk, sighash, "YcashT", sig)` (`src/rust/src/bonsai.rs`). A larger qualifying counter verifies. `BonsaiBuilt()` is false.
- Z. The common fork's interpreter has the scheme 3 path behind the flag `PqBonsai`. `kogany-pq` had no verifier for scheme 3.
- W. `kogany_pq::bonsai::verify`: the same size test, the same library at the same version and checksum, without its signer, the same context. No `catch_unwind`. `PqFeature::Bonsai` stays not built, no network has a height.
- Rung. A verifier behind a closed gate. No rule is switched on. The vectors of ycash6 0a72f5302 are pinned and replayed.

## What ran

At e8033738a057bdd6875e7e2b833e27060de9db15. Toolchain 1.100.0. `cargo test`, not nextest (see Not verified).

| command | result |
|---|---|
| `cargo test --locked -p zakura-script --features zakura-script/ycash` (alone) | 55 passed, 0 failed |
| `cargo test --locked -p kogany-pq` | 32 passed, 0 failed (`bonsai_kat` 11) |
| `cargo test --locked --no-fail-fast -p zakura-consensus --features zakura-consensus/ycash` | 283 passed, 0 failed, 4 ignored. Third run; see Limits. |
| `cargo test --locked -p zakura-chain --features zakura-chain/ycash` | 555 passed, 0 failed, 2 ignored |
| `cargo test --locked -p zakura-script` (feature off) | 42 passed, 0 failed |
| `cargo test --locked -p zakura-consensus` (feature off) | 335 passed, 0 failed, 3 ignored |
| `cargo test --locked -p zakura-chain` (feature off) | 604 passed, 0 failed, 1 ignored |
| `cargo clippy --locked --all-targets -p kogany-pq -p kogany-vault -p kogany-yellowback -- -D warnings` | clean |
| `cargo clippy --locked --all-targets -p zakura-consensus -p zakura-header-chain --features zakura-consensus/ycash,zakura-header-chain/ycash -- -D warnings` | clean |
| `cargo clippy --locked --all-targets -p zakura-chain --features zakura-chain/ycash -- -D warnings` | clean |
| `cargo clippy --locked --all-targets -p zakura-script --features zakura-script/ycash -- -D warnings` | clean |
| `cargo clippy --locked --all-targets -p zakura-script -p zakura-consensus -p zakura-chain -- -D warnings` (feature off) | clean |
| `cargo fmt --all -- --check` | clean |
| `python3 -m unittest discover -s qa -p 'test_kogany_*.py'` | 88 run, OK |
| `a_panic_in_a_script_check_ends_the_process`, 15 times with `ycash`, 15 times without | 30 of 30 pass |

Planted faults: 7, one at a time, each reverted with `git checkout`. 7 caught. Tree clean at the end.

`PqFeature::Bonsai` is not built. No height is set. `Cargo.toml` and `Cargo.lock`: no change (`git diff f431c16 HEAD`: 0 lines). Diff: 4 files, 143 lines added, 3 removed. Production code: 6 comment lines in `bonsai.rs`.

## Deviations

- F4 has no test and no fault. It is text. The rules forbid a pull request, so the body is given here and in a commit message.
- F2 adds a unit test to `crates/zakura-consensus/src/script/tests.rs`, an upstream test file, and one row to `qa/kogany-own-tests.txt`. The row is written by hand, in the tool's format and order: `pin-tests` needs nextest, which this machine cannot fetch.
- The process test took two commits. The first version (c398fca05f4cb80c2dba951bc0649bc119d45fca) failed once in the feature-off run and broke clippy (`print_stdout`). e8033738 fixes both. The first version was pushed before the feature-off run: my error.
- Review D gave nothing to close. Nothing was invented for it.

## Limits

- A panic is seen by the caller as an error for an instant, before the abort: the unwinding drops the reply channel, then Rayon aborts. Measured: the child printed the error and left with success once. So "abort, never invalid" holds for what is stored only if nothing durable is written in that instant. Not examined. No input panics today (review C).
- The abort holds for the block path (`script.rs:79`, Rayon). The relay and RPC callers of `is_valid_in` (`transaction/vault_mempool.rs`, `check/ycash_standard.rs:947`, `kogany-rpc`) were not traced to their threads. A panic there may unwind into a task. Relay only.
- `nothing_catches_a_panic_of_the_verifier` reads text. It finds the call forms `panic_handler(` and `catch_unwind(`. A handler set in a dependency, or a catch in another file on the way, is not seen.
- F3: the guard reads the repository's files. A `[patch]` in a cargo configuration outside the repository (`$CARGO_HOME/config.toml`, a parent directory) is seen only by the lock-file part.
- `mixed_shape_chain2_commits_through_the_pipeline` (`crates/zakura-consensus/tests/mixed_shapes_chain.rs:138`) fails at random with `JoinError::Cancelled`: 14 of 20 runs pass at this head, 8 of 20 with the sources of f431c16. Base code, not this diff. It failed the first two full runs of the `ycash` suite here; the third passed whole. Not fixed.

## Not verified

- nextest and CI's profiles (`kogany-ycash`, `all-tests`): `get.nexte.st` is blocked here. The audit legs `guards` and `pin-tests` (they need nextest), and `dormancy`, `greps`, `decisions` (the upstream pin is not in this checkout).
- No CI run was looked at.
- ycash6 was not built or run. Its release profile `panic = 'abort'` and its size test were read at 0f32cd26.
- The `yugen` feature. The release profile. Clippy of `zakurad`, `zakura-state`, `zakura-rpc`, `zakura-network`, `kogany-rpc`: not touched by this round.
- Non-unix targets: the process test asks only for a failed exit there.
- Whether the base branch moved. Ignored, as told.
