CHANGES NEEDED

Reviewer E. Focus: adversarial peers, resource bounds, planted faults.
Reviewed head: 8a093a3b1bf3696d71692fdd0c544ffeb6d824db.
Merge base with origin/upgrade/pqready (23c680a): 5799dca712bb7d6910c97a07ea360db59095faaf.

No production defect found. One `should` finding: a missing test. It guards a crash that remote peers could cause. The six rules named by the earlier reviews now each have a test that fails.

## Findings

1. **should** - `crates/zakurad/src/components/inbound/downloads.rs:962`. No test covers the check that a deferred hash is not already downloading.
   - Input: peer A announces block 1. While block 1 verifies, A announces block 2, which is deferred. Peer B then announces block 2, which is added to the queue. Block 1 finishes first.
   - The code is right: the deferred hash is dropped.
   - Without the check (fault 36), `spawn_download_task` hits the assertion "blocks are only queued once" at line 1347 of the faulted copy. The panic happens under the admission lock, so the lock is poisoned. In my probe the test process aborted.
   - Two ordinary peers can produce this order. All 258 inbound and mempool tests pass with the check removed.
   - Fix: add that sequence as a test in `missing_parent_tests.rs`. Expect one request for block 2, both commits, and an empty `deferred` map. My probe did this with the existing harness. It passes on the head and fails with the fault.

2. **nit** - `crates/zakura-network/src/peer/error.rs:66`. No test shows that a silent peer starts no second request.
   - Input: A is asked for a transaction, B announces it too, A never answers.
   - With every error treated as retryable (fault 17), B gets a `getdata` after A's timeout. The suite passes. It is at most one extra request per download, so it is no storm.

3. **nit** - `crates/zakura-network/src/peer_set/set.rs:1963`. No test shows that an expired held request waits when no peer is ready.
   - Input: two peers, both busy, one held request, 2 seconds pass.
   - Without the check (fault 23), the caller gets a not-found error at once. The suite passes.

4. **nit** - `crates/zakura-state/src/service/read/address/utxo.rs:465`. Only the yugen build tests that the hash of an unfinalized UTXO is read from the chain.
   - With the chain branch disabled (fault 43), all 940 default `zakura-state` tests pass. The database lookup would then panic on its `expect` for such a UTXO.
   - With `--features yugen`, `sync_guard_yugen_address_answers_count_deposits_and_record_outputs` fails, as it should.

5. **nit** - `crates/zakura-network/src/peer_set/initialize.rs:576`. No test fails when the demand for the remaining outbound peers is not sent (fault 24). The code was moved by this branch, not written by it.

6. **nit** - `crates/zakura-network/src/peer_set/set.rs:1844` and `:1991`. No test fails when the owner is not woken after it routes a retry (fault 22) or a held request (fault 21). From reading, the newly busy peer would then be polled only at the owner's next wake.

## Bounds, by reading and by probe

| Item | Bound | Who removes entries |
|---|---|---|
| `TxAnnouncers` map | one entry per tracked download; an announcement never adds an entry | `Download::drop`: completion, timeout or dropped caller |
| Alternate announcer | one per entry, the first one wins | with the entry |
| Retry channel | `PEERSET_BUFFER_SIZE`, `try_send`; when full the first error is returned | the peer set owner |
| Retries | one per download; the second answer is final | - |
| Held requests | 64, 2 seconds each, longer only while no peer is ready | the owner; a cancelled one goes at the next pass |
| Held timer | one, set to the oldest deadline | the owner |
| `deferred` map | one hash per source; only a source with a download in flight has one, so at most the queue limit (200) | the end of any download of that source, or drop of `Downloads` |
| Startup dial task | one task, abort-on-drop handle in the peer set's guards | the peer set |

- 10,000 announced ids, and one id from 1,000 peers: the announcer map stays at one entry, and at zero after the drop. Probe passed.
- 1,000 peers with 10 blocks each: `deferred` stays within the queue limit. All maps are empty after every download fails. Probe passed.
- Peer set shutdown: held callers get an error and do not hang. Probe passed.
- A peer that announces and vanishes: the request goes to the alternate, or falls back to any ready peer.
- No lock is held across an await. Both mutexes are std mutexes, used only in synchronous blocks.
- A source that answered `notfound` is not asked again.
- Needed-block query, tip change while pending: the stale completion is ignored. A failed query is sent again after 250 ms.
- Production code under `crates/zakura-network/src/zakura/` is unchanged by the branch. Only `block_sync/tests.rs` changes there.
- The new production code has no `ycash` gate. Only the mempool's second request after `notfound` is ycash-only, and it is older than this branch.

## Planted faults

All faults were compiled into one scratch build behind a runtime switch. Each run enabled exactly one. With the switch off, the same filters pass. The scratch copy is not in this commit.

Rules named by the earlier reviews:

| No. | Fault | Caught by |
|---|---|---|
| 1 | `init` waits for the startup dials | `init_returns_before_startup_dials_finish` |
| 2 | the `map_request` hook does not call `observe` | `kogany_init_observes_transaction_announcers` |
| 3 | `Download::drop` keeps the entry | `kogany_a_finished_or_dropped_tx_download_is_forgotten` |
| 4 | no limit of 64 held requests | `kogany_tx_getdata_past_the_held_limit_does_not_wait` |
| 31 | a deferred hash ignores the global queue limit | `kogany_a_deferred_block_is_not_admitted_to_a_full_queue` |
| 26 | a stale completion clears the newer query | `stale_needed_block_completion_cannot_clear_a_newer_query` |

My own, caught:

| No. | Fault | Caught by |
|---|---|---|
| 10 | `notfound` starts no retry | `another_announcer_serves_transaction_after_miss_or_disconnect`, `kogany_init_observes_transaction_announcers` |
| 11 | a lost connection starts no retry | `another_announcer_serves_transaction_after_miss_or_disconnect` |
| 14 | a held request never expires | `held_tx_getdata_asks_another_peer_after_the_wait` and 2 more |
| 15 | a held request ignores that its advertiser left | `held_tx_getdata_asks_another_peer_when_advertiser_disconnects` |
| 16 | a source that said `notfound` is named again | `tx_getdata_skips_request_source_that_is_missing_it` |
| 18 | held requests are not routed while a block waits for an archive peer | `held_transaction_falls_back_while_archive_readiness_is_pending` |
| 20 | the held timer is not set | `held_transaction_falls_back_while_archive_readiness_is_pending` |
| 25 | the background outbound task ends at once | `kogany_init_observes_transaction_announcers`, `self_connections_should_fail`, `written_peer_cache_is_automatically_read_on_startup` |
| 27 | a failed needed-block query is never sent again | `failed_needed_block_query_retries_without_losing_newer_query_ownership`, `failed_needed_block_query_keeps_retrying_when_action_queue_is_full` |
| 32 | a poisoned block keeps its peer's deferred hash | `kogany_a_poisoned_block_drops_its_peers_deferred_block`, `poisoned_download_drops_its_sources_deferred_block` |
| 33 | a deferred hash is never admitted | `kogany_two_blocks_announced_by_one_peer_are_both_fetched` and 4 more |
| 34 | the oldest deferred hash wins | `kogany_a_busy_peers_newest_announcement_replaces_the_one_before` |
| 38 | the mempool does not name the legacy source | 8 mempool tests, for example `unconditional_peers_are_never_penalized` |
| 39 | a deferred hash loses its source | `kogany_two_blocks_announced_by_one_peer_are_both_fetched` and 2 more |
| 41 | a finalized UTXO takes its hash from a stale chain | `address_utxo_transaction_ids_ignore_a_stale_chain_at_finalized_heights` |
| 42 | `transaction_hash_by_loc` ignores the index | `block_index_records_each_address_transfers` |

My own, not caught:

| No. | Fault | Assessment |
|---|---|---|
| 36 | a deferred hash already in flight is admitted | finding 1; my probe fails |
| 17 | every error starts a retry | finding 2; my probe fails |
| 23 | an expired held request does not wait for a ready peer | finding 3; my probe fails |
| 43 | a chain UTXO is looked up in the database | finding 4; caught with yugen only |
| 24 | no demand for the remaining peers | finding 5 |
| 21, 22 | no wake after routing | finding 6; no probe written that shows the effect |
| 6 | the last alternate wins, and the first peer can be it | low effect: one other candidate, or none |
| 7, 9 | the first peer can be the alternate, or can be asked again | each hides the other; not planted together |
| 8 | an alternate that already said `notfound` is asked | low effect: one extra request, no repeat |
| 12 | a retry for a departed caller is still routed | no lasting effect: its answer is dropped |
| 13 | a cancelled held request is still routed | no effect on the wire; my probe passes with the fault |
| 19 | held requests are not cleared at shutdown | no effect: dropping the peer set drops them; my probe passes |
| 35 | no per-source limit in `admit_deferred` | unreachable: the slot is freed under the same lock |
| 37 | a closed `Downloads` still keeps and admits deferred hashes | only at shutdown |

## What ran

Linux, 4 cores, no IPv6, cargo 1.100.0. `cargo-nextest` could not be downloaded, so the test binaries ran directly, in parallel shards.

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | pass |
| clippy, `zakura-network`, all targets, default | pass |
| clippy, `zakura-network`, all targets, `ycash` | pass |
| `zakura-network` lib, default (2999) | 2973 passed, 13 failed (IPv6), 13 ignored |
| `zakura-network` lib, `ycash` (2959) | 2932 passed, 14 failed (13 IPv6, 1 under load), 13 ignored |
| `kogany` lib, default | 708 passed, 0 failed, 5 ignored |
| `kogany` lib, `ycash` | 705 passed, 0 failed, 5 ignored |
| `zakura-state` lib, default (947) | 940 passed, 0 failed, 7 ignored |
| `stale_needed_block_completion_cannot_clear_a_newer_query` | 10/10 default, 10/10 ycash |
| `failed_needed_block_query_retries_without_losing_newer_query_ownership` | 10/10 default, 10/10 ycash |

The probes and the extra runs behind the table: 5 network probes and 2 inbound probes pass on the head's code.

The 13 tests that need IPv6. Each fails with `Address family not supported by protocol`, in both builds:

- `peer_set::initialize::tests::vectors::`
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
- `zakura::handler::tests::`
  - `configured_listen_addr_binds_only_requested_family`
  - `unset_listen_addr_binds_loopback_not_unspecified`

The test that failed under load: `zakura::testkit::blocksync_fuzz::tests::fuzz_peer_wedges_after_progress_is_parked`.

- It failed once in the ycash suite, with builds running beside it: "sync stalled at 40 of 400".
- Under load it also fails in the default build: 2 of 4 default, 4 of 4 ycash with 8 copies at once.
- Alone on an idle machine it passes: 4 of 4 default, 4 of 4 ycash.
- It is a wall-clock test. The `kogany-ycash` nextest profile leaves it out. The branch does not change the code it runs, so it is not a finding.

## Not verified

- No comparison with upstream's commits. The ledger rows were read, and the tests they name exist. "As upstream has it" was not checked.
- The base commit was not built or tested.
- The faults ran in the default build only, against the test modules near each fault, except fault 43, which ran against all of `zakura-state` and in part with yugen.
- Faults 21 and 22 have no probe that shows their effect.
- `zakura-state` with `ycash` was not run. With `yugen`, only `sync_guard` and `service::read` ran: 77 passed.
- No integration tests, no RPC tests, and no run against live peers.
