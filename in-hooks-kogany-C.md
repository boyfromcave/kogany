CHANGES NEEDED

Re-read of 7dd97d4ce..3a2e6e3ad (one commit) against ycash6 `b7/in-hooks-policy` f325d2580.
The code is right. No blocker. All tests pass, and earlier findings 1, 3, 5, 6 and 7 are closed. One "should" remains, and it is
about tests only: four of the nine earlier uncaught faults are still uncaught, and the commit does not say so.

## Findings

1. **should** (tests only; no answer can change while nothing is built). Four rules still have no test. The full suites of the four
   crates (1,779 tests) pass with each of these faults:
   - Fault 3, `crates/zakura-chain/src/transparent/pq_coinbase.rs:135`: the exemption is judged at `Height(0)`, not at `spend_height`.
     Input once Bonsai is built: grace period, Bonsai height 20, spend at 25 of a mature coinbase coin
     `0x20 <hash> OP_3 0xc2`. ycash6 waives the shielding rule (`main.cpp:951`); the faulty node refuses the block.
   - Fault 16, `crates/zakura-consensus/src/transaction/check.rs:665`: step 2 judges eligibility at `Height(0)`. Input: step 2 on,
     Bonsai height reached, a coinbase that pays the same script. ycash6 accepts (`main.cpp:1347`); the faulty node says
     `CoinbaseOutputNotPq`.
   - Fault 12, `crates/zakura-script/src/lib.rs:326`: the group's message is asked for the scriptSig, not the scriptPubKey.
   - Fault 18, `crates/zakura-script/src/lib.rs:157`: `new_on` drops the roles.

   The network and height argument is a subject of this branch, and no test sees the height that these two callers pass.
   Faults 3 and 16 can be tested now, with a `built` parameter as in `is_pq_coinbase_scheme_inactive_if`. Faults 12 and 18 need the
   stubs filled (or a test hook like `FORCED_PRECHECK`). To close: add the tests, or defer them in writing to the packages that
   build Bonsai and the shared signature, as was done for findings 4 and 8. Deferring is safe while nothing is built.
2. **nit** (addition to deferred finding 4). One policy site is missing from its list: `crates/zakura-rpc/src/methods/types/transaction.rs:273`
   (`pq_miner_address_refusal`) asks `is_pq_coinbase_scheme_inactive`; ycash6 asks `IsPQCoinbaseSchemeUnusable` (`miner.cpp:130`).
   Input once Bonsai is built: height 25, first use 40, a scheme 3 miner address. ycash6 refuses the address, kogany would mine to it.
   No difference while Bonsai is off. The next part should change it with the others.

## Earlier findings

| # | Verdict | Evidence |
|---|---|---|
| 1 | closed | The CI command, with `cargo nextest` 0.9.154, builds zakura-script alone and passes: 54 of 54. `kogany_audit.py guards` for it: 22 tests checked, all built and run. The test edits `Transaction::V4` and no longer uses `inputs_mut`. |
| 2 | accepted, as decided | The text stays (`script_error_text.rs:69`). The fix commit adds nothing to the feature-off build: its one behaviour change needs role `Leader`, and `pq_share_roles` is `None`. The rest is a visibility, a comment and tests. zakura-script with every feature off: 42 of 42. The commit message does not list the deviation. |
| 3 | closed | Both Bonsai networks have a first-use height (+30 and +20). Faults 6 and 24 now fail. |
| 4 | deferred, safe | `PqFeature::is_built` is false for all, so "inactive" and "unusable" agree at every site. One site to add: finding 2. |
| 5 | closed | `lib.rs:265` needs `Flags::Pq` too. Below PQREADY ycash6's precheck returns CONTINUE (`pqshared.cpp:78`), the scriptSig runs, and OP_CHECKSIG gives the hash type error under STRICTENC. kogany now gives the same text. From PQREADY the leader's scriptSig is push-only and its script the 35-byte template (`pqshared.cpp:86`), so clearing the flag for the input equals ycash6's skip of the one check (`interpreter.cpp:1155`), once the precheck stub is filled. Fault 31 fails. |
| 6 | closed | `an_undecided_restriction_is_refused`, schemes 1 and 2 and P2PKH. Fault 19 fails. |
| 7 | closed | A member keeps `StrictEnc` (fault 9). The role is read at the input's own index (fault 32). The leader's byte is checked over a real signature: 0x11 verifies, six other bytes do not (fault 10). `with_pq_shared` is `pub(crate)`. |
| 8 | deferred, safe | It is about the text of commit da5d0b8. It has no effect on the build. |

## Planted faults

Each was switched on alone at run time in a scratch copy, against 162 selected tests of the four crates (ycash feature). Control
without a fault: 162 pass. The ones not caught, except 33, ran again against all 1,779 tests.

| # | Fault | Caught now by |
|---|---|---|
| 3 | exemption judged at height 0 | **no**, finding 1 |
| 6 | `PqBonsai` flag from "usable" | `the_bonsai_flag_follows_the_switch_and_the_height` |
| 9 | `StrictEnc` cleared for a member too | `a_leader_is_checked_over_the_shared_message_only` |
| 10 | a leader's hash type byte not checked | `a_leaders_signature_verifies_over_the_message_under_the_shared_byte_only` |
| 12 | group message asked for the scriptSig | **no**, finding 1 |
| 16 | step 2 judges eligibility at height 0 | **no**, finding 1 |
| 18 | `new_on` drops the roles | **no**, finding 1 |
| 19 | an undecided restriction is accepted | `an_undecided_restriction_is_refused` |
| 24 | scheme 3 eligible from "usable" | `bonsai_is_eligible_from_its_height_once_built` |
| 31 | new: `StrictEnc` cleared for a leader without `Flags::Pq` | `a_leader_keeps_strict_encoding_without_the_pq_flag` |
| 32 | new: the role always read at index 0 | `the_role_is_the_inputs_own` |
| 33 | new: no group message becomes 32 zero bytes | **no**. Contrived. The test's signature is not over zeros, so it fails either way. A signature over zeros would show it. Not counted as a finding. |

## Runs on the unmodified commit

- `cargo nextest run --locked --profile kogany-ycash -p zakura-script --features zakura-script/ycash`: 54 pass. `cargo test`: 54 pass.
- zakura-script, zakura-chain, zakura-state, zakura-consensus with ycash, one command, profile kogany-ycash: 1,779 pass, 13 skipped.
- zakura-script, every feature off, profile all-tests: 42 pass.
- `cargo clippy --all-targets -- -D warnings`: clean for the four crates with ycash and for zakura-script with every feature off.
  Cargo prints one manifest warning (`zakura-state`: optional dependency `zakura-script` unused without yugen). This commit does not
  change that manifest.
- `cargo fmt --all -- --check`: clean.
- A first round of the faults and of the 1,779 tests was thrown away: two source trees shared one target directory, and stale
  zakura-chain objects were used. All fault results and the 1,779 count above are from clean rebuilds in separate directories.

## Not verified

- A leader accepted end to end: the message is a stub. The checker alone was run with a real signature.
- The differential run of the earlier review was not repeated. "Otherwise upstream's" rests on that run and on reading this diff.
- The yugen feature, zakura-rpc, kogany-rpc, zakurad and a running node.
- ycash6 was read, not built. Its head has moved since the earlier review (0a72f5302). There the shared signature and multisig are
  built and Bonsai is not; kogany builds none of them. So the two nodes differ on shared signatures and multisig until the next parts.
