CHANGES NEEDED

Reviewer D. Branch b7/zs-picks. Reviewed head 8a093a3b1bf3696d71692fdd0c544ffeb6d824db (confirmed).
Merge base with origin/upgrade/pqready: 5799dca712bb7d6910c97a07ea360db59095faaf.

One should finding. No blocker. All ten earlier findings are closed. No defect was found in the production code of the head.

## Findings

1. **should**. `crates/zakurad/src/components/inbound/downloads.rs:962`. No test defends the rule "a deferred hash that is already downloading is dropped" in `admit_deferred`.
   - Input: peer A has block X in flight. A announces H, so H is deferred. Peer B announces H, so H downloads from B. X finishes.
   - With the check, H is dropped from A's deferred entry. The head is correct.
   - Without the check, `spawn_download_task` runs for H again and panics at line 1350, "blocks are only queued once". The panic happens while the admission lock is held. The lock is then poisoned, and `admission()` (line 861) panics on every later call.
   - Planted as fault Z6. All 258 tests of `components::inbound` and `components::mempool` still pass.
   - A throwaway test showed both sides: `admit_deferred` returns `None` at the head, and panics with the fault.
   - This is the other half of the condition of B6. B6 covered only the queue limit.
   - Fix: a test beside `kogany_a_deferred_block_is_not_admitted_to_a_full_queue` in `missing_parent_tests.rs`. Start H from `legacy(2)`, leave H deferred for `legacy(1)`, call `admit_deferred`, expect no admission.

2. **nit**. `crates/zakura-network/src/peer_set/set.rs:1826`. No test defends that the retry skips an alternate announcer that is already registered as missing the transaction (fault N11).
   - Input: A and B announce T, B has answered `notfound`, then A misses.
   - Without the filter, B is asked again and the retry is wasted. The port equals upstream.

3. **nit**. `crates/zakura-network/src/peer_set/set.rs:1820` and `:1947`. No test defends that a retry or a held request is dropped when its caller gave up (faults N14, N15).
   - Input: a mempool download times out while its request is held.
   - Without the checks, a `getdata` is sent for nobody. The port equals upstream.

4. **nit**. `crates/zakura-network/src/peer_set/set.rs:1837`. No test defends `*peer != retry.first` (fault N16).
   - It looks redundant today: after a miss the first peer is registered as missing, and after a disconnect it is not ready. The port equals upstream.

5. **nit**. `qa/UPSTREAM_DECISIONS.md`, the five new rows. They do not say that upstream's `docs/changelog/unreleased/*.md` fragments, and the change of 13762b9fd to `docs/changelog/params.md`, are left out.
   - `CLAUDE.md` says that upstream's changelog rules do not apply to kogany's branches. One clause in the ledger would cover it.

## Ports against upstream

Added and removed lines of each port were compared with the original commit.

| upstream | port | result |
| --- | --- | --- |
| 13762b9fd | d2b766a3e | Equal, without the `BlockHedge` argument. The ledger says so. |
| e68c40496 | d903bedf9 | Equal. `tx_retry.rs` is inlined in `set.rs`, with visibility changed to match. The ledger says so. |
| 2015397fd | 1a5acfe54 | `initialize.rs` is equal. `init_returns_before_startup_dials_finish` is equal. |
| 2eaa52c3c | 6ff1de907 | All five files are equal, tests included. |
| 000aa8250 | 2eb2c6fd5 | Equal, without pushed bodies and local-submission waiters. The ledger says so. |

Two upstream tests of these commits are not in the tree. Both are covered by the ledger:
- `legacy_announcer_is_sent_to_network_download_request` (e68c40496). It lives in `mempool/tests/boundary.rs`, which kogany does not have.
- `deferred_block_waits_behind_a_local_submission_waiting_for_its_source` (000aa8250). It tests a waiter that kogany does not have.

## Earlier findings

| id | state | evidence |
| --- | --- | --- |
| B1 | closed | The upstream test is ported unchanged. Fault N1 fails it. |
| B2 | closed | The row names `initialize/tests/vectors.rs` and the test, and no longer says the test is missing. |
| B3 | closed | `kogany_init_observes_transaction_announcers`. Fault N2 fails it alone. |
| B4 | closed | `kogany_a_finished_or_dropped_tx_download_is_forgotten`. Fault N3 fails it alone. |
| B5 | closed | `kogany_tx_getdata_past_the_held_limit_does_not_wait`. Fault N4 fails it alone. |
| B6 | closed | `kogany_a_deferred_block_is_not_admitted_to_a_full_queue`. Fault Z1 fails it alone. |
| B7 | closed | The hunk of e68c40496 in `block_sync/tests.rs` is taken in full. |
| C1 | closed | Both test functions are identical to upstream e68c40496. Both pass 10 of 10, default and ycash. Fault N17 fails the stale-completion test. |
| C2 | closed | The row of e68c40496 matches the tree. |
| C3 | closed | The row of 2015397fd says that `sync/tests/trusted_block.rs` is not taken. The file does not exist in kogany. |

## Planted faults

Production code only, default build. All faults were compiled into one binary behind an environment variable, and exactly one was active in each run. With none active, all selected tests passed (181, 258 and 67). The planted code was then reverted.
Selected tests: `peer_set::` for N1 to N16; `needed_block` and `block_sync::reactor` for N17; `components::inbound` and `components::mempool` for Z; `service::read` and `non_finalized_state::chain::index` for S. The `listener_` tests were skipped.

| fault | caught by |
| --- | --- |
| N1 `init` waits for the startup dials | `init_returns_before_startup_dials_finish` (run cut at 280 s, other tests had not finished) |
| N2 `map_request` hook does not observe | `kogany_init_observes_transaction_announcers` |
| N3 dropped `Download` keeps its announcer entry | `kogany_a_finished_or_dropped_tx_download_is_forgotten` |
| N4 no limit on held requests | `kogany_tx_getdata_past_the_held_limit_does_not_wait` |
| N5 retry ignores the tracked alternate | `another_announcer_serves_transaction_after_miss_or_disconnect`, `kogany_init_observes_transaction_announcers` |
| N6 no retry after a miss | the same two tests |
| N7 requests are never held | `tx_getdata_waits_for_busy_advertiser` and 6 others (run cut at 280 s) |
| N8 the named source is ignored | `tx_getdata_goes_to_ready_request_source` and 6 others |
| N9 the wait of 2 s never ends | `held_tx_getdata_asks_another_peer_after_the_wait` and 2 others |
| N10 a source that is missing the transaction is still named | `tx_getdata_skips_request_source_that_is_missing_it` |
| N11 retry asks an alternate that is missing the transaction | **none** (finding 2) |
| N12 held requests not routed while a block waits for an archive peer | `held_transaction_falls_back_while_archive_readiness_is_pending` |
| N13 held requests not routed when no new request waits | `tx_getdata_waits_for_busy_advertiser` and 4 others |
| N14 retry runs for a caller that gave up | **none** (finding 3) |
| N15 held request runs for a caller that gave up | **none** (finding 3) |
| N16 retry may pick the first peer again | **none** (finding 4) |
| N17 second needed-blocks query carries the old tip | `stale_needed_block_completion_cannot_clear_a_newer_query` and 7 tests of `reactor::state` |
| Z1 deferred hash admitted over the queue limit | `kogany_a_deferred_block_is_not_admitted_to_a_full_queue` |
| Z2 deferred hash never admitted | `advert_from_a_busy_source_downloads_when_its_slot_frees` and 4 others |
| Z3 poisoned block keeps the deferred hash | `poisoned_download_drops_its_sources_deferred_block`, `kogany_a_poisoned_block_drops_its_peers_deferred_block` |
| Z4 the oldest deferred hash is kept, not the newest | `kogany_a_busy_peers_newest_announcement_replaces_the_one_before` |
| Z5 mempool does not name the legacy announcer | 8 tests of `mempool/tests/vector.rs` |
| Z6 deferred hash admitted while already downloading | **none** (finding 1) |
| S1 UTXO hash read from a stale chain block | `address_utxo_transaction_ids_ignore_a_stale_chain_at_finalized_heights` |
| S2 hash lookup ignores the transaction index | `block_index_records_each_address_transfers` |

25 faults planted, 20 caught, 5 not caught.

## What ran

Toolchain 1.100.0. `cargo-nextest` was not installed, so the test binaries of `cargo test --locked --lib` ran directly.

| check | default | ycash |
| --- | --- | --- |
| `cargo fmt --all -- --check` | passed | same |
| `cargo clippy --locked -p zakura-network --all-targets -- -D warnings` | passed | passed |
| lib tests of zakura-network | 2982 passed, 13 IPv6 failures, 13 ignored | 2942 passed, 13 IPv6 failures, 13 ignored |
| lib tests of kogany (zakurad) | 706 passed, 0 failed, 5 ignored | 703 passed, 0 failed, 5 ignored |
| lib tests of zakura-state | 940 passed, 0 failed, 7 ignored | 903 passed, 0 failed, 7 ignored |
| the two tests of C1 | 10 of 10 | 10 of 10 |
| six new network tests, together | 10 of 10 | 10 of 10 |

The ycash test binaries were built with `kogany/ycash,zakura-network/ycash,zakura-state/ycash`.

These 13 tests failed in both builds with "Address family not supported by protocol". They are not counted:
- in `peer_set::initialize::tests::vectors`:
  - `listener_fills_free_seats_before_a_held_seat_refuses_a_peer`
  - `listener_gives_dialed_unconditional_peers_inbound_slots_of_their_own`
  - `listener_holds_the_seat_of_a_long_lived_peer`
  - `listener_keeps_an_unconditional_peer_slot_after_its_connection_closes`
  - `listener_lets_unconditional_peers_use_free_public_slots`
  - `listener_limits_the_unconditional_slots_that_one_ip_holds`
  - `listener_releases_the_held_seat_of_a_banned_peer`
  - `listener_releases_the_held_seat_of_an_unconditional_peer_that_returns`
  - `local_listener_fixed_port_localhost_addr_v6`
  - `local_listener_unspecified_port_localhost_addr_v6`
  - `local_listener_unspecified_port_unspecified_addr_v6`
- in `zakura::handler::tests`:
  - `configured_listen_addr_binds_only_requested_family`
  - `unset_listen_addr_binds_loopback_not_unspecified`

## Not verified

- The 13 tests above, on a machine with IPv6.
- The planted faults in the ycash build.
- The `yugen` feature, integration tests, ignored tests, and tests of other crates.
- Clippy on crates other than zakura-network.
- Behaviour on a live network.
- The branch merged with the present `upgrade/pqready`, which is one commit past the merge base. `git merge-tree` reports no conflict. The merged tree was not built.
