# Upstream sync `sync-zakura-20261223` (Zakura v1.8.9)

Base: `upgrade/pqready` at `ee4f59a94`. Old pin `b44ec121d` (v1.8.0-rc1 lineage), new pin `23b79deda` (release v1.8.9, `qa/UPSTREAM_PIN`): 352 upstream commits, listed by `git log --oneline b44ec121d..23b79deda`. State format stays 30.8.0. The merge goes to `upgrade/pqready` as a **merge commit**: a squash would lose the second parent, and the next sync would meet the whole range again.

| Commit | What |
| --- | --- |
| `03aa3374c` | **the upstream merge**, parents `ee4f59a94` and `23b79deda`, all conflicts resolved |
| `332532236`..`e7f408cdc` | the state tools kept, `sprout` on with `ycash`, the common fork at `e390b0ca` (Common 5.4.0), AVX2 in the start-up check |
| `83af570f3`..`e88074a56` | kogany's rules on upstream's new code, one commit each, and the ledger |
| `cc549c165`..`fa9752e59` | guards for rules that had none, and needless casts removed |

The commits between `03aa3374c` and `8ab823ce0` adapt one crate at a time and were not built one by one (relevant for `git bisect`).

## Conflicts

91 files with 253 conflict hunks (zdiff3), and 148 files that both sides changed and git merged without a conflict.

| Area | Files | Hunks | Silent files |
| --- | --- | --- | --- |
| manifests, locks, CI, image, audit | 15 | 88 | 21 |
| zakura-chain, -script, -header-chain, -consensus | 18 | 32 | 40 |
| zakura-state, finalized and database | 4 | 8 | 17 |
| zakura-state, non-finalized, reads, writes | 10 | 20 | 20 |
| zakura-network | 15 | 31 | 18 |
| zakura-rpc, kogany-rpc | 11 | 34 | 14 |
| zakurad | 18 | 40 | 18 |

Rule for a hunk: a decision of kogany wins; otherwise upstream's shape with kogany's lines put back unchanged. Where upstream's change breaks a rule of Ycash, `qa/UPSTREAM_DECISIONS.md` has the row, its guard and the condition to reopen it:

| Upstream commit | Class | What kogany keeps |
| --- | --- | --- |
| `92525097a` | REFUSE | a transaction that spends from Sprout enters the mempool, one per nullifier |
| `94d8e99fb` | ADAPT | the map of spend owners has the Sprout nullifiers too, with a conflict check |
| `1fa18828c`, `07e0d81dc`, `96bffdcda`, `aa66c7740`, `d78cfd213`, `aa403617b` | ADAPT | the `ycash` feature turns `sprout` on in all three: Sprout proofs and signatures are verified, and the state keeps the Sprout tree and its anchors, in every Ycash build |
| `3216729d4` | ADAPT | state format 30.8.0; the 31.0.0 step is not registered in a `ycash` build, and `MAINTAINS_SPROUT_TREE` is true there |
| `2eea5cc96` | ADAPT | the coins a Yugen deposit takes are read from the state, not from the block's resolved inputs |
| `c70007fe5`, `9902d9d46` | REFUSE | a mined block is validated in full; a proposal's result is neither recorded nor used |
| `1aab17764`, `e5aa2e4ce`, `05e9f2eac` | ADAPT | a finalized Yugen block is served with its stored proof sidecar |
| `754079b1d` | REFUSE | a pruned node advertises no service; no service bit but `NODE_NETWORK` is sent |
| `1e3755827` | REFUSE | `getstandardfee` keeps its value |
| `c6203b162`, `aef7b992b`, `9f2a58ebe`, `8cb1351e6` | REFUSE | a template is chosen by ycashd's rules: the vault and YED filter, the Yugen run, a parent before its child, no unpaid-action limit, no bytes left empty |
| `41a5d9b3d` | REFUSE | no padded warm-up pings; a configuration that asks for them is an error |
| `78911a2df` | REFUSE | the programs `zakura-prune-state` and `zakura-rollback-state` |
| `94ba5c418` | ADAPT | the 2,000,000-byte limit is for the block alone; its sidecar comes on top, inside the message limit. `submitblock` reads the sidecar and does not use `zcash_deserialize_bounded`, which limits both together |
| `376d7c497` | ADAPT | a block with a proof sidecar or a leaf's inline proofs is sent with a checksum of its own: the block hash covers neither, so a checksum remembered for the hash can belong to another body |
| `822587946` | ADAPT | ycashd's log lines; a local peer is disconnected and not banned, its score is its address's own and stays at the threshold; see "The peer scores" below |
| `18e6b8100` | ADAPT | seed nodes that share an IP address are all dialled at startup when slots are left |
| `4b890507f`, `1aab17764` | ADAPT | the memory budgets count a block's sidecar and a bundle's relayed proofs |

Also different after the merge: blocks travel as `BlockHandle` / `BlockRef` with a memory charge, so kogany's code takes those types; `sprout` is an upstream feature that `ycash` needs (a build of `ycash` without it does not compile); the release binary asks for AVX2.

## Gates

On `fa9752e59` (its parent for comparisons: `ee4f59a94`), macOS on Apple silicon, 2026-12-23 and 24. B is the released `v1.9.0-ycash.beta6`, S the merged tree, both built with `ycash yugen`.

| Gate | What ran | Result |
| --- | --- | --- |
| G-1 suites | nextest of the nine crates: `yugen`, `ycash`, no feature | 6388 of 6394, 6245 of 6250, 6362 of 6367; the failures are named below |
| G-1 suites | `tests-unit.yml`'s suite, profile `ci-tests` | 7507 of 7512; the same five failures |
| G-1 suites | `kogany-yugen` without `root_lifecycle`; the pure crates in dev, ci-tests and release; `kogany-regtest`; fuzz verdicts; the release-tag tests; the reissuance oracles; clippy, 8 groups | all pass |
| G-1 lists | test names against the parent, three feature sets | none newly ignored or filtered; 110 deleted by upstream (list below); upstream put others behind `sprout` and `debug-commands`: they pass with these features (138 of 138) |
| G-2 guards | `kogany_audit.py`: greps, dormancy, workflows, decisions, guards (1265 pinned tests); cross-line; vault-params against ycash6 `55a5b9593` | pass; 35 values on the C++ side only are listed as not compared, among them the Vault branch id, the Falcon height, the protocol versions and the attestor set ids |
| G-3 delta | kogany's lines over `qa/kogany-consensus-paths.txt` against both pins: 203 files before, 219 after | differences in 72 files, for the two reviewers |
| G-6 fast testnet | from genesis with one ycashd 6.25.0-beta6 as peer; `replay_compare.py` at 510,400, 513,488, 536,224 and the tip 536,229 | block hashes, vault state, Yugen state, value pools (from 513,488) and transparent pools equal, 0 rejected blocks; **address coins DIFFERENT at all four, so the tool's result is DIFFERENT**, see below |
| Mainnet | from the pruned snapshot at 3,090,808 to the tip 3,146,746, `qa/kogany_sync_gate.py` | 0 mismatches, 0 rejected blocks, 100 treestates equal |
| G-8 mixed | the 13 scripts of `crates/kogany-rpc/qa`; S, B and ycashd on one network; reorganisations of 99, 100 and 101 blocks | pass |
| G-8 mixed | ycash6's mixed suite with S as the follower | all 50 gate scripts pass (`yellowback_mining.py` on a repeat: at first a node of it found its RPC port taken by another program); 24 of 33 report scripts pass, the 9 others fail with B too |
| G-9 contract | `doc/kogany-rpc-openrpc.json` unchanged against the parent; `rpc_{ycash,reject,verbose}_parity.py` and `rpc_stock_contract.py`; answers of B and S to one list of calls at one tip | pass; 280 of 284 answers equal on the fast testnet, 122 of 140 on mainnet, differences below |
| G-12 peers | version message, archive and pruned; a peer with service bits 24, 25, 26 that pushes the next block | equal to B's; the block is not taken |

G-4, G-5, G-7, G-10, G-11 and G-13 are release gates and have not run.

**Address coins (G-6).** The answers to `getaddressutxos` differ in the same 20 rows at all four heights and in nothing else. The rows were examined one by one; kogany needs no change. The difference is followed as IX-1.

**Not compared at any height:** the YED state (no attestor set on the fast testnet; the mixed runs compare it) and the coin set (koganyd has no `gettxoutsetinfo`; G-7).

**The boundaries.** ycashd's `-stopatheight` stops some blocks late (510,423, 513,500), so both nodes stepped back to the boundary with `invalidateblock` and took the blocks again after the comparison.

**The five failures** need what macOS does not have; all pass on Linux at `e88074a56`, and the crates or files they test are unchanged since. Run alone they fail again with the same error:

- `listener_bans_zcashd_compat_peer_before_reserved_slot`, `listener_reserves_one_zcashd_compat_inbound_slot`, `listener_zcashd_compat_reconnect_bypasses_recent_ip_limit`: bind to 127.0.0.2 (`AddrNotAvailable`); they fail on `ee4f59a94` in the same way;
- `the_dialer_loop_sleeps_until_the_round_deadline_after_a_completion`: the same address; new in v1.8.9;
- `only_regular_files_open`: new in v1.8.9.

With `yugen` also `network_policy_digest_production_vectors_are_stable` (zakura-header-chain): its testnet value is pinned for `ycash` only; it fails on `ee4f59a94` with the same value, and no CI job builds it with `yugen`.

**Answers that differ (G-9).** `getstandardfee` 500 instead of 400, `getdeprecationinfo` without `end_of_service`, `saplingNoDeposit` for `saplingWithdrawOnly`, and protocol version 270300 on testnet: all four are in the parent, after beta6. The transparent pools by type are not monitored on a node restored from the pruned snapshot, as in beta6. `chainwork` is left out until its sum has caught up (B had not; S's value equals ycashd's). The rest are peers, forks seen, disk size, build and pruning.

**Register (plan Z.3).** Every row has a green test. P-13 (the Zcash fast-sync artefacts are off on Ycash) is `sync_guard_no_zcash_fast_sync_artifact_on_ycash`, added after the other gates ran. P-5 and P-6 are tests of the common fork, run at `e390b0ca`. P-35, P-38 and P-39 are the feature-off suite, the workflows leg and the `compile_error!` of `kogany-yugen`. The memory budgets are guarded by `sync_guard_yugen_the_memory_budgets_count_the_sidecar`, the refusal of `c70007fe5` and `9902d9d46` by `sync_guard_a_commit_never_reuses_a_proposals_result`.

### Tests that upstream deleted

- kogany: `consecutive_committed_blocks_are_gossiped_without_delay`, `generate_no_args`, `help_no_args`, `in_flight_mined_block_broadcast_handles_delayed_tip_notification`, `in_flight_mined_block_broadcast_suppresses_committed_tip_gossip`, `mainnet_work_floor_covers_the_default_semantic_path`, `mainnet_work_floor_preserves_earlier_blocks_and_other_networks`, `mined_block_mark_survives_pending_submit_queue`, `mined_block_marks_tip_after_successful_broadcast`, `ready_gossip_events_are_selected_in_priority_order`, `stored_configs_parsed_correctly`, `version_no_args`, `zcashd_compat_advertises_node_network_when_pruned`
- zakura-chain: `clears_unauthenticated_fields_when_confirming_roots`, `compact_difficulty_consensus_bytes_round_trip`, `expanded_order`, `hash_type_preserves_bitflags_api`, `limits_stop_stream_reads_including_nested_values`, `memo_fmt`, `memo_from_string`, `nested_limits_preserve_available_bytes_and_advance_the_parent`, `nested_limits_restore_the_enclosing_limit_less_what_was_read`, `one_item_delivery_recovers_only_the_authenticated_header_witness`, `prop_expanded_hash_cmp`, `sinsemilla_hackworks_group_hash_test_vectors`, `verifies_real_roots_and_reports_confirmed_tip_with_one_block_lag`
- zakura-consensus: `block_flush_guard_unregisters_batch`, `block_flush_is_ready_when_expected_transactions_start_checks`, `block_flush_registration_starts_fresh_after_guard_drop`, `cache_key_is_deterministic`, `cancelled_block_flush_ignores_late_transaction_boundaries`, `interleaved_block_flush_registrations_are_isolated`, `receipts_retain_identity_without_retaining_full_bodies`, `verify_block_error_misbehavior_scores`
- zakura-network: `a_waiters_peer_slot_survives_session_replacement_and_cancellation`, `add_initial_peers_is_rate_limited`, `admission_waiters_retain_peer_capacity_and_receive_node_slots_in_order`, `admit_throttles_when_budget_exhausted`, `block_gossip_slot_tracks_connection_write`, `block_liveness_multi_block_range_progress_resets_each_body`, `budget_audit_catches_injected_drift`, `busy_status_wait_preserves_semantic_exclusions`, `cancellation_wakes_duplicate_and_returns_permit`, `cancelling_a_node_waiter_releases_its_partial_peer_claim`, `client_service_ready_ok`, `closing_response_prevents_an_unclaimed_execution`, `compat_i3_unknown_service_bits_are_truncated_without_selecting_zakura`, `concurrent_sessions_for_one_identity_share_capacity`, `crawler_unrestored_failed_dials_do_not_credit_replenishment`, `disconnect_while_waiting_for_an_upload_slot_takes_none`, `discovery_codec_runs_before_work_admission`, `dropping_task_releases_queue_and_publishes_terminal_decoded_view`, `duplicate_announcements_share_upload_and_slot`, `either_side_session_has_one_proactive_opener_across_connection_roles`, `finite_discovery_response_retains_work_through_its_write`, `fresh_block_inventory_does_not_wait_for_older_broadcast_slots`, `guarded_reservation_reports_full_closed_and_unsupported_queues`, `ipv4_mapped_misbehavior_panics_without_fix`, `joined_advertisements_preserve_revocation_and_release_permits`, `low_rtt_peers_cannot_fill_the_first_mined_wave`, `miners_use_rtt_and_relays_use_random_order`, `misbehavior_reports_are_batched_for_five_seconds`, `new_misbehavior_canonicalizes_ipv4_mapped_addr`, `outbound_dial_reports_the_admitted_ip_before_registration`, `oversize_body_hint_keeps_the_body_without_scoring_the_supplier`, `peer_registry_prunes_churn_but_retains_outstanding_work`, `pending_upgrade_registry_matches_and_expires_by_peer_id`, `prelude_rejects_oversized_inputs_before_decoding`, `prelude_roundtrip_and_rejects_trailing`, `probe_rtt_collapses_cwnd_for_a_slow_peer`, `public_constructors_keep_plain_channel_compatibility`, `reactor_accepts_rapid_status_growth_without_spam_score`, `reactor_ignores_redundant_status_burst_without_spam_score`, `received_body_admission_ignores_request_budget`, `reconnect_waits_for_all_old_read_and_frame_owners`, `repeated_no_progress_stall_disconnects_instead_of_parking_again`, `replacement_session_clears_busy_history_before_the_old_disconnect`, `requested_uploads_of_different_blocks_share_the_cap`, `retained_old_session_repair_failure_keeps_the_new_session_eligible`, `run_one_throttles_when_budget_exhausted`, `sink_reject_constructors_preserve_protocol_and_local_contract`, `stale_prepare_emits_no_misbehavior`, `supplier_history_releases_disconnected_sources_without_clearing_the_episode`, `sustained_relay_keeps_uploads_bounded`, `tampered_body_misbehavior_waits_for_a_busy_driver`, `the_default_connection_cap_fits_the_default_budget`, `the_dial_reserve_is_at_least_one_slot`, `truncated_block_request_releases_gossip_slot`, `try_restore_demand_after_failed_dial_honors_force_full`, `unrequested_inventory_holds_no_upload_slot`, `unselected_supplier_retries_on_an_unchanged_status_without_waiting`, `upload_slot_is_taken_on_request_and_held_through_grace`, `upload_timeout_and_disconnect_release_slots`, `vct_request_timeout_keeps_required_work_and_releases_a_disconnected_supplier`, `vct_supplier_disconnect_clears_failure_history_before_reconnect`, `work_queue_keeps_pending_ordered_by_height`, `work_queue_take_dedups_a_height_across_peers`, `work_queue_take_does_not_clamp_high_to_floor`, `work_queue_take_respects_servable_range_contiguity_and_max`
- zakura-rpc: `deserializes_indexer_mtls_config`, `normal_template_construction_leaves_runtime_responsive`, `template_build_paths_retain_capacity_when_cancelled`, `unauthenticated_production_networks_use_the_restricted_surface`
- zakura-state: `cloned_chain_keeps_transparent_address_history_isolated`, `commitment_root_verification_constructors_set_expected_fields`, `final_frontiers_capture_helper_serializes_tip_trees`, `fixture_source_round_trips_payload`, `frontier_encoding_is_deterministic`, `snapshots_share_output_payloads_and_keep_replacements_independent`

## Re-pin (the coordinator's)

After the merge: `ref/zakura` and `kogany-legacy` to `23b79deda5419f834f7fa6117ab1a9e171afe189`, with `repos.yaml`, AGENTS.md and the citations of `docs/mapping.md` §24. Check: `git merge-base upgrade/pqready v1.8.9` prints `23b79deda5419f834f7fa6117ab1a9e171afe189`.
