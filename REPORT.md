RESULT: 249a228c351e715e7643a6f0b468317674be28b3

# b7/ss-kogany rebase 2 report

Rebased b7/ss-kogany (was e7324031112d0bab83e8890967271aa6265a514b) with
`git rebase --onto origin/upgrade/pqready a7b3d7dc0ac06882e3a035c72af3ae4b069e6d0c b7/ss-kogany`
onto upgrade/pqready 4e59711c8a5fc500dc31160481524b693edb9f15.
New head: 249a228c351e715e7643a6f0b468317674be28b3, pushed with
`--force-with-lease=b7/ss-kogany:e7324031112d0bab83e8890967271aa6265a514b`.

## Commits replayed (6)

| old | new | subject |
| --- | --- | --- |
| 64759d5 | 6d8ed10 | sighash: the message of a shared post-quantum signature |
| 0752420 | ed24767 | script: the roles and the precheck of shared post-quantum signatures |
| 6cca568 | 9f06ddd | sighash: the shared message against the digest vectors |
| d64b387 | 2f832eb | script: the case vectors of shared post-quantum signatures, and the rule's own tests |
| 5ddfdd4 | 7ce658c | script: one helper for the empty scriptSig of an input |
| e732403 | 249a228 | testdata: the checklist of pq_shared_vectors.json |

`git range-diff` shows every commit identical (`=`) to its original patch.

## Conflicts resolved

None. All six commits applied cleanly; no file needed manual resolution.

## Checks run (on 249a228)

- `cargo fmt --all --check`: pass.
- `cargo clippy -p zakura-chain -p zakura-consensus -p zakura-rpc -p kogany --all-targets --features ycash -- -D warnings`: pass, no warnings.
- `cargo nextest run -p zakura-chain -p zakura-consensus -p zakura-rpc -p kogany --features ycash --no-fail-fast`
  (cargo-nextest 0.9.154, installed from crates.io for this run):
  2108 run, 2104 passed, 4 failed, 63 skipped.
  Failed, all in `kogany::acceptance`:
  - `config_tests`
  - `activate_mempool_mainnet`
  - `restart_stop_at_height`
  - `sync_one_checkpoint_mainnet`

  All four are pre-existing: the same four tests, run alone on upgrade/pqready
  4e59711c8a5fc500dc31160481524b693edb9f15, also fail (4 run, 0 passed, 4 failed).
  The causes are the sandbox: the IPv6 listener `[::]:8833` cannot be opened
  ("Address family not supported by protocol"), DNS seed lookups fail, and no
  peers are reachable, so the sync tests time out at 240 s.

## Not run

- Workspace-wide build, clippy or tests beyond the four packages named above.
- Ignored tests (`--run-ignored`) and the release / integration nextest profiles.
- The four acceptance tests above could not pass here for lack of network; they
  were not run on a networked host.
