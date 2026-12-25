f431c1695a29861e6e55a119514e4c09484fad97

# Fix round: b7/bz-kogany (Bonsai verification in kogany-pq)

- Code branch `b7/bz-kogany`. Old head `3d3790c3ca2b9057134a373ed9fb9f320497ad2d`. Head after the rebase `b9bbac2de8c2e2ebfe5552bf641a0398a6910b57`. Final head `f431c1695a29861e6e55a119514e4c09484fad97`.
- Base: `b7/in-hooks-kogany` at `3a2e6e3ad53efbed517db7f0cd09bad4c00bc8de` (was `7dd97d4ce55f166e02f30809b0b63dba5c7faf62`).
- Reviews answered: `bz-kogany-A.md`, `bz-kogany-B.md` of `b7ctx/batch15`, both of head `3d3790c3`.
- No production line changed. One doc comment in `crates/kogany-pq/src/bonsai.rs`, the crate's doc table and its package description are the only non-test edits. `PqFeature::Bonsai` is not built. No height is set. No manifest dependency and no lock file line changed.

## Step 1: the rebase

- `git rebase --onto 3a2e6e3a 7dd97d4c`: 4 commits, no conflict.
- One force-push, `--force-with-lease=b7/bz-kogany:3d3790c3…`: `3d3790c3…` -> `b9bbac2d…`.
- Proof at `b9bbac2d` (nextest was not installed yet): `cargo test --locked -p zakura-script --features zakura-script/ycash`: builds alone, 54 passed, 0 failed.
- Proof at the final head: `cargo nextest run --locked --profile kogany-ycash -p zakura-script --features zakura-script/ycash`: 55 run, 55 passed.
- Every later push is fast-forward: `b9bbac2d..f431c169`, 3 commits.

## Findings

Numbers: F1 to F9. "A n" and "B n" are the reviews' own numbers.

| # | finding | fix | test | fault caught |
|---|---|---|---|---|
| F1 | A1, B4 (blocker, inherited): `zakura-script`'s tests do not compile alone (`inputs_mut`) | The rebase. Base commit `3a2e6e3a` edits the spend through `Transaction::V4`. Nothing of this branch | The `zakura-script` suite built alone, the CI command: 55 of 55 | The fault is the old base: both reviews saw E0599 and E0614 there. Not planted again |
| F2 | B1 (must): `qa/test_kogany_cross_line.py` expects 13 PIN rows, there are 15 | 15; the comment names `pq_bonsai_kat.json` and `pq_bonsai_vectors.json` | `python3 -m unittest discover -s qa -p 'test_kogany_*.py'`: 88 run, OK | The `pq_bonsai_kat.json` row removed from `PIN`: `AssertionError: 14 != 15` in `test_the_real_pin_parses`. With 13 in the test the reviews saw `15 != 13` |
| F3 | A2 (should): `keys[].addresses` (18) and `invalid_addresses[]` (24) of `pq_bonsai_vectors.json` replayed nowhere | Replayed as far as the codec reads them without the feature. See "F3 in full" below | `zakura-chain` `transparent::address::tests::bonsai_address_vectors_are_no_addresses_yet` (`address.rs:719`); the file is checked against `PIN` first | In `Address::from_str` a 35-byte payload of an unknown version made a scheme 3 address: the test fails at `address.rs:771` (row `reserved-yed`); `plain_pq_address_round_trips` and `plain_pq_address_shared_vectors` fail too |
| F4 | A3 (should): no scheme 3 signature goes through the shared-leader path (`ycash.rs:321-325`); reviewer A's fault 21 passes | No code change: line 324 already calls `verify_plain`. A test puts the honest spend `all-regular` of ycash6's vectors through `check_pq_sig` as a leader's (group message, byte `SIGHASH_PQ_SHARED`) and as an ordinary one | `zakura-script` `pq_hooks_tests::a_scheme_3_signature_verifies_in_both_branches_of_the_checker` (`pq_hooks_tests.rs:526`) | `ycash.rs:324` calls `kogany_pq::verify`: fails at `pq_hooks_tests.rs:556`, 54 of 55 pass. Also `ycash.rs:329` calls `verify` (reviewer A's fault 16, "script: not caught"): fails at `:561` |
| F5 | A4 (nit): the exact pin has no guard | A test reads the three files: the workspace line is `zpq-blake2-160 = { version = "=0.4.0", default-features = false }`; `kogany-pq` asks `{ workspace = true }` and no feature; `Cargo.lock` holds one such package, 0.4.0, crates.io, checksum `07ca987b…0308` (equal to ycash6's lock file), depending on `blake2` only | `kogany-pq` `bonsai_kat::the_library_is_pinned_exactly` (`tests/bonsai_kat.rs:342`) | Pin loosened to `"0.4.0"` (reviewer A's fault 24): fails at `bonsai_kat.rs:352`. `default-features = false` removed, built without `--locked`: fails at the same line |
| F6 | A5, B2 (nit): stale text and test name in `pq_hooks_tests.rs` ("whose stub verifies nothing", `…reaches_the_stub_only_with_its_flag`) | Test renamed `scheme_3_is_refused_and_reaches_the_verifier_only_with_its_flag`; its comment and the module comment say the verifier refuses bytes that are no signature. `qa/kogany-own-tests.txt` follows | `qa/kogany_audit.py dormancy`: 766 own tests, none missing | The list keeps the old name (committed, then removed): the leg reports 1 missing, exit 1. The prose itself has no test |
| F7 | A5, B3 (nit): `kogany-pq/src/lib.rs` doc and `Cargo.toml` description name two schemes and vendored C only | The doc says schemes 1 and 2 are the vendored C and scheme 3 the `zpq-blake2-160` crate; the table has a row `0x03` (40, 7,812, `YcashT`, plain coins only); a line says scheme 3 is outside the registry's size functions. The description names Bonsai and the crate | None possible for prose. `cargo clippy -D warnings` checks the intra-doc links build | None planted: text only |
| F8 | A6 (nit, for the switch-on): `pubkey_size(3)` and `sig_size(3)` are 0, ycash6 gives 40 and 7,812; the relay sizes read them | Recorded, not fixed. Reasons under Deviations. Two tests pin today's answer and say what is owed | `kogany-pq` `bonsai::tests::the_registry_has_no_size_for_scheme_3_yet` (`bonsai.rs:75`); `zakura-consensus` `transaction::check::ycash_standard::tests::scheme_3_has_no_relay_shape_yet` (`tests.rs:737`): `pq_stack_pushes(3) == 0`, `pq_spend_input_size(3) == 0`, a 19-push spend of a scheme 3 coin is not standard, the same shape of scheme 1 is | The registry made to answer 40 and 7,812 for scheme 3: `bonsai.rs:76` fails, and `ycash_standard/tests.rs:739` fails (19 of 20 in that selection). The 5 tests of `pq_bonsai_vectors` still pass, as expected: consensus does not read these sizes |
| F9 | A7, B "Panic" (nit): ycash6 wraps verification in `catch_unwind`, kogany does not | Decided: no `catch_unwind`. Reasons below. The doc comment of `verify_with_context` states it | `kogany-pq` `bonsai::tests::no_length_panics` (`bonsai.rs:86`): 16 key lengths by 16 signature lengths by 2 fills, through `verify`, `verify_plain` and 4 message and context lengths (context up to 70,000 bytes); all refused, no panic | An index `pk[39]`, `sig[7811]` in place of the length gate: `no_length_panics` and `bytes_that_are_no_signature_are_refused` panic at `bonsai.rs:46` |
| F10 | A8 (nit): the four-part check is in no commit message | Written below under "Pull request text" | Text | None |

### F3 in full: what the address rows can and cannot say today

- kogany's codec (`crates/kogany-yellowback/src/codecs/address.rs`) has two versions per network and coin. It has none for Bonsai.
- ycash6 is the same at `upgrade/pqready` `0f32cd26`: `src/key_io.cpp` `PlainPQAddressVersions` has two schemes, and `EncodePQAddress` and `DecodePQAddressData` ask `pq::IsKnownScheme`. The Bonsai versions exist only in `contrib/pq-multisig-model` and `contrib/bonsai-vectors`.
- Replayed now, 24 of 24 `invalid_addresses[]`: each is refused by `decode_pq` under the plain and the YED table of all three networks, and by `Address::from_str`. The count per reason is asserted (9 reasons).
- Replayed now, 18 of 18 `keys[].addresses`: each is 53 characters with prefix `sqb`, `tqb` or `rqb`; its Base58Check payload is `version ‖ keys[].keyhash`; the version is `4ddc8c`, `4f64a1` or `4c5477` and is none of the registered ones; and today each is refused, which is the answer of the three rows `no-bonsai-height`. A scheme 3 key prints as the empty string.
- Not replayed, and why: that the 18 decode to scheme 3 and their key hash "on a chain that has a Bonsai height". That needs the Bonsai versions and the height condition in the codec. That is the feature, and ycash6 has not built it either.
- Owed at the switch-on step (BZ-6), on both lines: the third version per network in `PqAddressVersions`, the height condition, and this test turned round for the 18 (decode, print back). The test's doc comment and `testdata/yellowback/CHECKLIST.md` say so.

### F9 in full: why no catch_unwind

- ycash6's `guard` (`src/rust/src/bonsai.rs:37`) says of itself: the release profile is `panic = 'abort'`, there the catch never runs. So a shipped ycash6 stops on a panic. It never answers "invalid" for one.
- kogany builds with `panic = "unwind"` (root `Cargo.toml`, dev and release). A catch here would run. It would turn a library fault into the verdict "invalid signature". ycash6 gives no such verdict. That is a silent difference in consensus. A panic that is not caught is loud and stops the check.
- The repository's rule is the same: do not turn an invariant violation into a misleading default.
- It would be a consensus line added without need: the crate has no `unsafe` and reads fixed offsets after its own length checks. Review A (about 48,000 inputs) and review B (about 495,000) found no panic. `no_length_panics` holds the lengths.

## Pull request text

Four-part check (workspace rule 4).

1. ycash6 does X in file Y using mechanism M. ycash6 verifies an `OP_CHECKPQSIG` signature of scheme 0x03 (Bonsai, ZPQ-B2SB-160) in `src/crypto/pq/bonsai.cpp` (`pq::BonsaiVerify`) over `src/rust/src/bonsai.rs` (`bonsai_verify`). The mechanism: the crate `zpq-blake2-160`, pinned `=0.4.0`, called as `verify(pk, msg, "YcashT", sig)` on the 32-byte sighash, after a length gate of 40 and 7,812 bytes. The script reaches it only under `SCRIPT_VERIFY_PQ_BONSAI` and `pq::BonsaiBuilt()` (`src/script/interpreter.cpp:1101`), and `BonsaiBuilt()` is false. `pq::Verify` routes scheme 3 for plain coins (`IsPlainScheme`); vault owners, tags and channels ask `IsKnownScheme` and never reach it. DigiByte has no such scheme; nothing is ported from it.
2. kogany's equivalent Z lacks M. `kogany_pq::bonsai::verify` was a stub that refused everything. `kogany-pq` verifies schemes 1 and 2 with the C++ lines' C, vendored under `csrc/`; it had no verifier for scheme 3 and no vectors for it. The base branch already has the gate: `Flags::PqBonsai`, set in one place (`crates/zakura-script/src/ycash.rs`) behind `PqFeature::Bonsai.is_built()`, which is false.
3. So the adaptation is W. The same crate at the same exact version is a direct dependency of `kogany-pq`, with default features off, so the node has no signer; the features change no code on the verify path. `bonsai::verify` calls it with the same context after the same length gate. `verify_plain` routes scheme 3; the registry's `verify` still refuses it. No bridge is needed: kogany is Rust. ycash6's two vector files are taken byte for byte and pinned (`testdata/yellowback/PIN`, 15 rows); all 36 library cases and all 46 spends are replayed, and the address rows as far as a codec without a Bonsai version reads them.
4. Which rung, and why not a lower one. The lowest there is for a signature scheme: a verifier behind an opcode, a template and a flag that exist already. No opcode, no template, no transaction field, no state, no height; the flag is never set while Bonsai is not built, so no verdict changes on any network. A lower rung would be to keep the stub. Then ycash6's vectors could not be replayed, and at the switch-on kogany would refuse what ycash6 accepts. Vendoring the crate's source instead would be the same rung with a second copy of the bytes to keep equal; the exact pin and the lock checksum (guarded by `the_library_is_pinned_exactly`) do that with none.

Not in this change, and where it is owed: the height (BZ-5 step 2), the recorded history chain (BZ-5 step 4), the Bonsai address versions in the codec and the registry's sizes for scheme 3 with the relay shapes (the switch-on step; F3, F8).

## What ran, with counts

All at the final head `f431c169`, toolchain 1.100.0, cargo-nextest 0.9.154.

| command | result |
|---|---|
| `cargo fmt --all -- --check` | clean |
| `cargo clippy --locked -p kogany-pq -p zakura-script -p zakura-chain -p zakura-consensus --features zakura-script/ycash,zakura-chain/ycash,zakura-consensus/ycash --all-targets -- -D warnings` | clean |
| `cargo nextest run --locked -p kogany-pq` | 31 run, 31 passed (28 before) |
| `cargo nextest run --locked --profile kogany-ycash -p zakura-script --features zakura-script/ycash` | 55 run, 55 passed |
| `cargo nextest run --locked --profile kogany-ycash -p zakura-chain --features zakura-chain/ycash` | 546 run, 546 passed, 2 skipped |
| `cargo nextest run --locked --profile kogany-ycash -p zakura-consensus --features zakura-consensus/ycash` | 280 run, 280 passed, 4 skipped; the 5 of `pq_bonsai_vectors` among them |
| `python3 -m unittest discover -s qa -p 'test_kogany_*.py'` | 88 run, OK |
| `python3 qa/yellowback-cross-line.py --this-line kogany` (offline) | 15 pinned, 0 differences |
| the same with `--other-dir` a ycash6 checkout, `--other-rev` `0f32cd26` | 15 pinned, 0 differences |
| `python3 qa/kogany_audit.py dormancy` (upstream pin `23b79ded` fetched) | none missing; 766 own tests listed |

Planted faults: 9, one at a time, each seen to fail and reverted (F2, F3, F4 twice, F5 twice, F6, F8, F9). The tree at the final head has none: `git status` clean before the push.

## Deviations

- F8 is recorded, not fixed. The fix would give the relay code a shape for scheme 3 (19 pushes) while the scheme cannot be spent. It changes relay answers for a feature that is off, and the reviewer placed it at the switch-on step. No verdict differs today: ycash6 passes such a spend through `AreInputsStandard` and refuses it in the script; kogany refuses it one step earlier. Only the reject reason can differ.
- F9: no `catch_unwind`. Decided against the form of ycash6, for the reasons above.
- F3: the positive decoding of the 18 addresses is not replayed. Owed at the switch-on, as stated.
- Existing tests changed: `test_the_real_pin_parses` (13 to 15, the finding reverses it); `scheme_3_is_refused_and_reaches_the_stub_only_with_its_flag` renamed, body unchanged; in `the_registry_keeps_bonsai_for_plain_coins_only` the size assertion moved, unchanged, into the new `the_registry_has_no_size_for_scheme_3_yet`.
- `qa/kogany-own-tests.txt` was edited by hand (3 lines added, 1 renamed, in order), not written by `pin-tests`: that leg needs nextest lists of every package and feature. The `dormancy` leg accepts the file.
- `cargo-nextest` was installed with `cargo install cargo-nextest --locked`. The step 1 proof at `b9bbac2d` used `cargo test`, before the install ended; the nextest run is at the final head.
- ycash6 was read at the tip of `upgrade/pqready`, `0f32cd26`, not at the pinned `0a72f5302` (a shallow clone; the short hash cannot be fetched). Review A states the authority files are the same at both. The cross-line run against `0f32cd26` finds all 15 files identical.
- The upstream Zakura commit `23b79ded` was fetched into the local object store for the `dormancy` leg. Nothing of it is pushed.
- During the work a fault revert (`git checkout` of a file) also removed two test additions that were not committed yet (`bonsai.rs`, `address.rs`). They were written again from the same text. Every count above is from a run on the final head, after that.
- The round's commits are three: `29e9d91` (qa self-test), `2a74fad` (kogany-pq), `f431c16` (tests of script, chain, consensus; the list; the checklist).

## Limits

- No production code changed, so no verdict of the node changed in this round. The round adds tests, guards and text.
- The pin guard compares text lines of `Cargo.toml` and `Cargo.lock`. A patch section or a registry replacement is outside it; `cargo deny` and `cargo vet` cover sources.
- `no_length_panics` covers lengths and two fills, not contents. Contents are the reviews' sweeps, which are not in the tree.
- The relay pin (F8) and the address test (F3) assert today's answers on purpose. Both must be turned round at the switch-on; each says so in its doc comment.

## Not verified

- No run of ycash6 itself. DigiByte was not read; the sentence about it in the four-part check rests on ycash6's own documents.
- The `yugen` feature builds; `pq_bonsai_vectors` ran under `ycash` only. The release profile. Any crate outside the four named.
- The audit legs `guards` and `pin-tests`, and the legs other than `dormancy`. `cargo deny`, `cargo vet`.
- CI: no check run was looked at. No pull request was opened, no comment written.
- Review A's open point (the STRICTENC hash-type check for a shared leader) belongs to the base; base commit `3a2e6e3a` says it clears `StrictEnc` for a leader only with `Flags::Pq`. Not examined in this round.
- The cryptography of the scheme and the crate against its specification.
