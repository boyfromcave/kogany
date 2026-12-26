APPROVE 249a228c351e715e7643a6f0b468317674be28b3

# Review of kogany PR 106: shared post-quantum signatures, the consensus rule, not switched on

Head 249a228c351e715e7643a6f0b468317674be28b3, target upgrade/pqready (merge base 4e59711c8).
Compared against ycash6 upgrade/pqready at e25b4502d: d0637f719 (#258, the consensus rule) and
f919b4bbf (#265, relay policy). The task calls f919b4bbf "shared signatures"; the rule itself is
d0637f719 (`src/script/pqshared.cpp`), and f919b4bbf touches only policy, doc and tests. Both were read.

## Diff scope

Four files, all Ycash-only: `crates/zakura-chain/src/transaction/sighash/pq_shared.rs`,
`crates/zakura-script/src/pq_shared.rs`, `crates/zakura-script/src/pq_shared_tests.rs` (new),
`testdata/yellowback/CHECKLIST.md`. No upstream Zakura file changes, so there is no tidying of upstream code.
The hook call sites (`zakura-script/src/lib.rs:250-330`, `sighash.rs:201-210`,
`zakura-consensus/src/transaction/check/pq_shared_standard.rs`) were already in the base and are unchanged.

## Parity with ycash6 (no blocker found)

- Roles, `crates/zakura-script/src/pq_shared.rs:60-127` against `ComputePQShared`: the v4 check (Sapling or
  Yugen group, `transaction.rs:1989-1990`), no coinbase, at least one empty scriptSig, `spent.len() == inputs.len()`,
  grouping by the whole scriptPubKey, the group condition `empty > 0 && empty + 1 == count && first not empty`,
  and leader = lowest index. All match. A HashMap in place of std::map does not change the result.
- `is_pq_coin`, `pq_shared.rs:145-152`: uses `script[33].checked_sub(OP_1 - 1)`, which also accepts 0x50 as
  scheme 0, while ycash6 requires `script[33] >= OP_1`. Equivalent, because `kogany_pq::is_plain_scheme(0)` is
  false (`crates/kogany-pq/src/lib.rs:128,170`; ycash6 `IsPlainScheme` covers schemes 1, 2 and 3 only).
- Precheck, `pq_shared.rs:159-188` against `PQSharedPrecheck`: the `Flags::Pq` gate; empty scriptSig on a PQ
  coin gives Accept for a member and `PqShared` otherwise; empty on any other coin gives Continue; a leader
  that is not push-only gives `SigPushOnly` (Sig component). The same order and the same refusals.
  Error texts match ycash6 `script_error.cpp`: "OP_CHECKPQSIG shared signature group not valid" and
  "Only non-push operators allowed in signatures".
- Message, `crates/zakura-chain/src/transaction/sighash/pq_shared.rs:80-157` against `PQSharedDigest`:
  - personalization `YcashPQShare` followed by the LE branch id;
  - header 0x80000004, then the version group;
  - prevouts, then hashSpentCoins (`YcashPQSpentCoin`), then sequence, then outputs;
  - joinsplits, spends and outputs, each zero when empty;
  - lock time, expiry, value balance;
  - the Yugen hash only for the Yugen group;
  - `0x11` as u32 LE, then `0x23` and the 35-byte script.

  All in the same order. The byte-for-byte preimage check against the 15 digest vectors confirms it.
- Activation and switches: kogany gates on `Flags::Pq`, as ycash6 gates on `SCRIPT_VERIFY_PQ`.
  `PqFeature::Shared.is_built()` is still `false` (`zakura-chain/src/parameters/network_upgrade.rs:860`, not touched).
- Coinbase and null coins: the differences the PR body states are accurate and have no effect on any verdict.

## Switch off: no consensus change

While `is_built()` is false, `pq_share_roles` returns None (`pq_shared.rs:70`) and `precheck` returns Continue
(`pq_shared.rs:166`). That is exactly the base behaviour, where both were stubs. With no roles there is no leader,
so `pq_shared_sighash` is never asked and the `StrictEnc` waiver at `lib.rs:264` does not apply.
`has_pq_shared_group` also requires `built`. The test `not_built_no_role_and_no_precheck` covers this.

## Vectors (sha256; byte-equal to ycash6 src/test/data)

- pq_shared_vectors.json   5dad808fcbd9ca1f25796e19097886677452d152b68c5a7ac1bc2c48aa1ad874 (both lines)
- pq_combined_vectors.json 966c326a061d26d23bf250b5017ff3a8cbcc672462eba27ec49eb9ea5c8b2bcd (both lines)

## The four-part check in the PR body

Checked against the code, and true:

- The rule's code sits in kogany's own module, gated on `PqFeature::Shared` and `Pq`.
- The precheck runs in kogany's script entry point before the fork's interpreter (`lib.rs:255`).
- There is no new opcode and no transaction field. The only state is per transaction: the roles on `CachedFfiTransaction`, the message on `SigHasher`.
- The message is written field by field and checked against ycash6's digest vectors.

## Runs

- `cargo fmt --all -- --check`: clean.
- `cargo clippy -p zakura-chain -p zakura-script -p zakura-consensus -p zakura-rpc --features ycash --all-targets --locked -- -D warnings`: clean.
- `cargo clippy -p kogany-pq --all-targets --locked -- -D warnings`: clean. kogany-pq has no `ycash` feature.
- `cargo nextest run -p zakura-chain -p zakura-script -p zakura-consensus -p zakura-rpc --features ycash --locked`:
  1345 run, 1345 passed, 13 skipped. By crate: chain 545, script 65, consensus 280, rpc 408. This includes the
  3 chain and 10 script `pq_shared` tests.
- `cargo nextest run -p kogany-pq --locked`: 18 run, 18 passed.
- `cargo nextest run -p zakura-chain --features yugen -E 'test(pq_shared)'`: 3 run, 3 passed. Under `yugen`
  all 15 digest rows, the Yugen ones included, must parse.

## Planted faults (one at a time, each reverted; the tree was clean afterwards)

1. Roles: dropped the condition that the first input of a group is not empty (`pq_shared.rs:115`). Caught by
   role_table, random_transactions and case_vectors.
2. Precheck: disabled the leader push-only refusal (`pq_shared.rs:181`). Caught by precheck_table,
   random_transactions and case_vectors.
3. Message: swapped hashSpentCoins and hashSequence (sighash `pq_shared.rs`, fields 4 and 5). Caught by
   chain digest_vectors, and by script case_vectors, a_leader_needs_the_byte_and_the_branch_id and
   a_yugen_deposit_cannot_share.

## Findings and follow-ups (none blocking)

- Nit: `PqSharedSighash::new` (`crates/zakura-chain/src/transaction/sighash/pq_shared.rs:50-75`) is not gated
  on `PqFeature::Shared`. It clones the transaction and every spent coin for each v4 transaction with an empty
  scriptSig, even while the feature is off. This costs work linear in the transaction's size once per
  `SigHasher` and changes no verdict. It could be gated, or keep a reference instead.
- Release condition (pre-existing, stated in the PR): ycash6 builds the rule, and kogany does not until the
  switch commit. On a network where PQREADY is active and ycashd mines shared spends (the fast testnet from
  510,400 per f919b4bbf), this koganyd would refuse such blocks. The switch commit must land before koganyd
  runs on that network beside ycashd.
- The PR's own follow-ups stand: the switch commit with SS-11 mempool handling, qa/fuzz/vault verdicts, and the
  block-level Yugen deposit test.

## Not verified

- No cross-line run against a live ycashd (qa/rpc-tests), and no release-profile or `default-release-binaries` run.
- Other kogany crates (kogany-vault, kogany-yugen, kogany-rpc, kogany-yellowback) and zakurad were not tested.
  "kogany" in the task was taken to mean kogany-pq, which the PR body names.
- zakura-consensus was not run with `--features yugen`, and the full nextest `all-tests` profile was not run.
- nextest was not preinstalled. cargo-nextest 0.9.154 was built from crates.io for this review.
