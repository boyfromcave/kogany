RESULT: acdf14ac1cbc380d56bc533b639a3f672d7c357f

# b7/ms-kogany rebase onto upgrade/pqready (second rebase)

- Command: `git rebase --onto origin/upgrade/pqready a7b3d7dc0ac06882e3a035c72af3ae4b069e6d0c b7/ms-kogany`
- Old head: f9b90321affa325ba0805a8ab27bf3ae867af811 (14 commits on a7b3d7dc0ac0)
- New base: origin/upgrade/pqready 4e59711c8a5fc500dc31160481524b693edb9f15
  (79ad61f40 plus one commit, 4e59711 "Network: four upstream Zakura download and retry commits (beta7 ZS) (#103)")
- New head: acdf14ac1cbc380d56bc533b639a3f672d7c357f (14 commits)
- Pushed with `git push --force-with-lease=b7/ms-kogany:f9b90321affa325ba0805a8ab27bf3ae867af811 origin b7/ms-kogany` (accepted, forced update f9b9032...acdf14a).

## Conflicts resolved

None. All 14 commits applied cleanly. The branch diff is identical before and after:
`git diff a7b3d7dc0ac0 f9b90321affa` equals `git diff origin/upgrade/pqready acdf14ac1cbc` byte for byte.

## Checks run (on acdf14ac1cbc)

- `cargo fmt --all --check`: pass.
- `cargo clippy -p zakura-chain -p zakura-consensus -p zakura-rpc -p kogany --all-targets --features ycash -- -D warnings`: pass, no warnings.
- `cargo nextest run -p zakura-chain -p zakura-consensus -p zakura-rpc -p kogany --features ycash --no-fail-fast`:
  2129 run, 2125 passed, 4 failed, 64 skipped.

Failures, all in `kogany::acceptance`, all pre-existing:

- `config_tests`
- `activate_mempool_mainnet`
- `restart_stop_at_height`
- `sync_one_checkpoint_mainnet`

The same four tests were rerun on origin/upgrade/pqready 4e59711c8a5f with the same command
filtered to them: 4 run, 0 passed, 4 failed. They are environmental in this container: the
listener on `[::]:8833` panics with "Address family not supported by protocol" (no IPv6), and
the mainnet tests need outbound peer access, which times out at 240 s.

## Not run

- Workspace-wide build, clippy or tests beyond the four named packages.
- nextest ignored tests, the `all-tests` / `zakura-integration` profiles, release builds.
- No pull request was opened; no other branch was touched.
