APPROVE f431c1695a29861e6e55a119514e4c09484fad97

Reviewer D (adversarial), branch `b7/bz-kogany`, diff `3a2e6e3ad..f431c1695`.
No blocker. No should. Five nits. No hostile input gave a panic or a wrong verdict. Every CI test command I ran passes.
Nits 1 and 2 are planted faults that no test catches. They are graded nit, not should, for the reason given in each.

## Findings

1. **nit**, `crates/kogany-pq/src/bonsai.rs:33-34,49`. The rule "a signature with a larger qualifying counter verifies" is tested only with counters below 2^16.
   - Input: any valid signature whose layer 2 counter is 0x10000 or more. The largest counter in an accepted row of either vector file is 21,551.
   - Result: a wrapper that refuses such counters passes all tests of `kogany-pq`, `zakura-script` and `pq_bonsai_vectors` (faults P7, P8). ycash6 runs the same crate, so once Bonsai is on that fault would split the lines.
   - The code is right today. I made 12 signatures with counters up to 0xfffffe49 in all three layers. All verify.
   - Why nit: the rule has a test in each layer (`a_second_counter_verifies`), and kogany parses no counter. The vectors are ycash6's, so a high-counter row must come from there. Worth asking for before the switch-on.
2. **nit**, `crates/kogany-pq/tests/bonsai_kat.rs:224-248`. `other_lengths_are_refused` adds a byte only at the end, never in front.
   - Input: `0x00 || good signature`, or `0x00 || good key`.
   - Result: a gate that takes the last 7,812 (or 40) bytes passes the tests (faults P10, X3).
   - The code is right today: both are refused. Why nit: other lengths have tests, and the script interpreter checks the exact sizes first, so a script cannot reach this. Two more cases in the test close it.
3. **nit**, `crates/zakura-chain/src/transparent/address.rs:747-755`. The test's closure `refused` has no positive control.
   - Input: the closure made always true. Result: all 5 address tests pass (fault A3).
   - One known good `sqs…` address that must give false closes it.
4. **nit**, `crates/zakura-script/src/pq_hooks_tests.rs:475-519`. `bonsai_spend` reads the vector file without the PIN check that the other three readers make.
   - Input: prose changed in the file, PIN kept. Result: `zakura-script` passes. The other crates fail, so the tree is still guarded.
5. **nit, not this branch**, `crates/zakura-consensus/tests/mixed_shapes_chain.rs:138`. Under plain `cargo test` one of its two tests fails at times with `JoinError::Cancelled`.
   - Seen in the full run and in 2 of 5 repeats. One test per process: 6 of 6 pass. CI uses nextest, which does that. The branch does not touch the file.

## The survivors of the earlier reviews

Both reviews say 22 of 24.

| survivor | answer | my check |
|---|---|---|
| A 21: shared leader calls `verify` (`ycash.rs:324`) | new test | planted: caught, `pq_hooks_tests.rs:556` |
| A 24: pin loosened to `"0.4.0"` | new test | planted: caught, `bonsai_kat.rs:352` |
| B F4: length gate removed | equivalent | planted: no test fails. The crate converts to fixed-size arrays and refuses other lengths. Agreed |
| B F21: Yugen deposit checker admits scheme 3 | not reachable | `deposit_script_ok` takes a 35-byte script only with 0x51 or 0x52, never 0x53 (read, not planted). Agreed |

## Hostile inputs (scratch tests, not committed)

At the primitive, each input went through `verify`, `verify_plain` and `verify_with_context`; the three always agreed. The registry's `verify` always refused scheme 3.

| input | count | result |
|---|---|---|
| signature lengths 0 to 15,624 (repeated, zero-filled, cut in front); key lengths 0 to 1,000; bytes moved between key and signature | 47,956 | only 40 and 7,812 verify |
| 64 MiB key, signature or both | 300,000 | refused in 12 ms in all: no hashing, no allocation |
| counters 0, 1, 2^16, 2^31, u32::MAX, both ends of the range, byte-swapped, random; all 3 layers | 10,925 | all refused, no panic |
| signatures made with a patched copy of the signer: counters from 0, 2^16, 2^24, 2^31, 0xffff0000 up, and from the maximum down | 12 | all verify; each changed or zeroed counter byte is refused |
| FORS proofs, nodes, layers and script chunks swapped, repeated, rotated, zeroed | 2,091 | all refused |
| key, digest and signature mixed over 27 good rows; key halves mixed | 19,683 mixes | only the known triples verify |
| each key and digest bit, one bit in each signature byte, random bytes and runs | 158,488 | all refused |
| contexts of 0 to 600 bytes; the context and message boundary moved | 640 | only `YcashT` at its place verifies |
| spends through the script verifier, below | 3,137 | no wrong verdict, no panic |

- Script inputs: pushes dropped, repeated, swapped, replaced and re-chunked; lengths off by 1 to 40 at both ends; all 256 hash types; push headers changed; the script cut; over-long scripts.
- Other push encodings of the same stack verify in consensus and are refused under MINIMALDATA. An extra item under the stack verifies, as for any script without CLEANSTACK.
- Build flags: 6,000 mixed inputs give the same verdicts in 4 builds: dev; release; release for the native CPU with overflow checks and debug assertions; release with the signer on.
- Loops: read in the crate. All are bounded by constants, except one hash over the message, which is 32 bytes here. A good signature takes 0.23 ms in release.

## Planted faults

37 faults, one at a time, each reverted. 31 caught, 6 survived. One survivor is equivalent; the other five are nits 1 to 3.
KAT = `crates/kogany-pq/tests/bonsai_kat.rs`. VEC = `crates/zakura-consensus/tests/pq_bonsai_vectors.rs`. HOOK = `crates/zakura-script/src/pq_hooks_tests.rs`.

| # | file:line | fault | result |
|---|---|---|---|
| P1 | `bonsai.rs:15` | scheme byte 4 | caught: `bonsai.rs:60`, KAT:153, 213 |
| P2 | `bonsai.rs:18` | key size 41 | caught: does not compile |
| P3 | `bonsai.rs:24` | context `YCashT` | caught: `bonsai.rs:67`, KAT:201 |
| P4 | `bonsai.rs:49` | context cut to 6 bytes | caught: KAT:92, 297 |
| P5 | `bonsai.rs:36` | last digest bit ignored | caught: KAT:201, 261 |
| P6 | `bonsai.rs:49` | a constant-byte signature accepted | caught: `bonsai.rs:96`, 113 |
| P7 | `bonsai.rs:49` | layer 2 counters from 2^16 refused | **survived** (nit 1) |
| P8 | `bonsai.rs:49` | layer 2 counters from 2^24 refused | **survived** (nit 1) |
| P9 | `bonsai.rs:46` | length gate removed | survived: equivalent |
| P10 | `bonsai.rs:46` | long signature: last 7,812 bytes taken | **survived** (nit 2) |
| P11 | `bonsai.rs:46` | assert in place of false | caught: `no_length_panics`, KAT |
| P12 | `lib.rs`, `pubkey_size` | 40 for scheme 3 | caught: `bonsai.rs:76` |
| P13 | `bonsai.rs:36` | empty message to the crate | caught: KAT:201 |
| T1 | KAT `split` | hash type kept | caught: KAT:200 |
| T2 | KAT `pushes` | length read big-endian | caught: KAT:38 |
| A24 | `Cargo.toml:73` | pin loosened | caught: KAT:352 |
| L1 | `Cargo.lock` | crate checksum changed | caught: cargo refuses the lock file |
| X3 | `bonsai.rs:46` | long key: last 40 bytes taken | **survived** (nit 2) |
| X4 | `bonsai.rs:46` | indexes in place of the gate | caught: `no_length_panics`, KAT |
| X5 | `Cargo.toml:73` | default features on | caught: `--locked`; without it KAT:352 |
| X6 | `PIN:17` | the KAT row removed | caught: python self-test, `common/mod.rs:28` |
| X7 | `address.rs:95` | the Bonsai version decodes on mainnet | caught: `address.rs:765` |
| X8 | `ycash.rs:159` | `PqBonsai` set wherever `Pq` is | caught: HOOK:392, 462; VEC:140 |
| S1 | `ycash.rs:324` | shared leader calls `verify` | caught: HOOK:556 |
| S2 | `ycash.rs:329` | ordinary input calls `verify` | caught: HOOK:561 |
| S3 | `ycash.rs:322` | leader: any hash type byte | caught: HOOK:351, 558 |
| S4 | `ycash.rs:323` | leader without a message passes | caught: HOOK:223, 260, 353, 559 |
| S5 | `ycash.rs:324` | scheme 3 leader checked over zeros | caught: HOOK:556 |
| H1 | HOOK:509 | key read one byte early | caught: HOOK:556 |
| C1 | VEC:119 | `PqBonsai` not among the added flags | caught: VEC:137 |
| C2 | VEC:249 | hash type always `SIGHASH_ALL` | caught: VEC:288 |
| C3 | VEC:111 | flag name `PQ_BONSAI` ignored | caught: VEC:291, 330 |
| C4 | VEC:155 | Vault branch read as PQREADY | caught: VEC:189 |
| R1 | `ycash_standard.rs:419` | 19 pushes for scheme 3 | caught: `ycash_standard/tests.rs:743` |
| A1 | `kogany-yellowback` `codecs/address.rs:60` | Bonsai version read as Falcon | caught: `address.rs:692`, 764 |
| A2 | same file, `:103` | longer payloads accepted | caught: `plain_pq_address_shared_vectors` |
| A3 | `address.rs:748` | test closure `refused` always true | **survived** (nit 3) |

## Can the vector files change unseen?

- File changed, PIN kept: caught in `kogany-pq`, `zakura-chain`, `zakura-consensus` and `qa/yellowback-cross-line.py`.
- File and PIN changed together, in a field the tests read: caught. Tried: a KAT verdict, a dropped KAT case, a key hash, a dropped spend, an address, a dropped invalid row, a spend result, a digest.
- File and PIN changed together, where no verdict moves: no Rust test fails. Tried: a newline, prose, `layer_roots`, one refused signature swapped for another.
- The CI job `cross-line` is the only guard for that last group. It compares with ycash6 at `YCASH6_REV`. I ran its script against a stand-in repository holding the reviewed files: it failed on the 7 re-pinned changes I gave it.
- `pq_bonsai_kat.json` is byte for byte `vectors/kat.json` of the crate 0.4.0 (sha256 `fa06fb28…0dbb`).

## The fix report, claim by claim

| claim | result |
|---|---|
| No production line changed since the rebase | true: `b9bbac2de..f431c1695` holds tests, comments, text and the package description |
| No dependency or lock line changed | true, over the whole diff |
| F1 `zakura-script` builds alone | true: 55 of 55 |
| F2 15 PIN rows | true: 88 python tests OK; the fault is caught |
| F3 24 invalid and 18 key addresses replayed, positive decoding owed | true; the fault is caught |
| F4 both checker branches tested | true; both faults caught |
| F5 pin guard | true; both faults caught. The locked checksum equals the sha256 of the downloaded crate |
| F6 test renamed, list follows | the rename and the 9 added list names match the code. The `dormancy` result was not rerun |
| F7 documents name three schemes | true |
| F8 sizes 0 for scheme 3, recorded as owed | true: two tests hold it. No verdict depends on it while Bonsai is not built |
| F9 no `catch_unwind` | true: kogany unwinds in dev and release, and I found no panic. What ycash6 does was not checked |
| F10 four-part check written | it is in the report. It must go into the pull request body |
| Test counts 31, 55, 546, 280, 88 | all reproduced |
| Commits carry no AI attribution | true for the 7 commits |

## What ran

Toolchain 1.100.0, cargo-nextest 0.9.154, at the reviewed head.

| command | result |
|---|---|
| `cargo fmt --all -- --check` | clean |
| `cargo clippy --locked`, the 4 touched crates, `ycash` features, `--all-targets -- -D warnings` | clean |
| `cargo test --locked -p zakura-script --features zakura-script/ycash`, alone | builds; 55 passed |
| `cargo test --locked -p kogany-pq` | 31 passed |
| nextest `kogany-pq` | 31 of 31 |
| nextest `kogany-pq`, `kogany-vault`, `kogany-yellowback` in dev, release and ci-tests | 363 of 363, each |
| nextest `zakura-script`, profile `kogany-ycash` | 55 of 55 |
| nextest `zakura-chain`, profile `kogany-ycash` | 546 of 546, 2 skipped |
| nextest `zakura-consensus`, profile `kogany-ycash` | 280 of 280, 4 skipped |
| `cargo test`, full `zakura-consensus` | stopped at finding 5; the nextest run covers the rest |
| `python3 -m unittest discover -s qa -p 'test_kogany_*.py'` | 88 run, OK |
| `qa/yellowback-cross-line.py --this-line kogany`, offline | 15 pinned, 0 differences |

## Not verified

- ycash6 was not read or run. So these rest on the earlier reviews: that `pq_bonsai_vectors.json` is ycash6's, that the lock checksum is the one ycash6 locks, and every statement about its code.
- The audit legs `greps`, `workflows` and `decisions` stop here: the upstream Zakura pin `23b79ded` is not in the checkout. `dormancy`, `consensus-diff`, `frozen` and `guards` were not run.
- `cargo deny`, `cargo vet`. The `yugen` feature builds. No GitHub check run was looked at.
- 32-bit, big-endian and ARM targets.
- The cryptography of the scheme, and the crate against its specification.
- The shared-leader STRICTENC point of review A: base code, not in this diff.
