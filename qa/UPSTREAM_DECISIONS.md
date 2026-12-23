# Upstream decisions

Changes of upstream Zakura that kogany refuses or adapts, and what fails if one returns. Read it before you resolve an upstream sync; `qa/UPSTREAM_PIN` names the synced commit.

- Once merged, a refused commit is not offered again by git; a later upstream edit of the same lines conflicts, and the row says what wins.
- **REFUSE**: a `ycash` build keeps its behaviour. **ADAPT**: the change comes in with the difference named here. **NOT MERGED**: the commit is after the pin; the next sync shows it again. **KOGANY**: a decision of kogany's own that upstream's code would undo.
- `python3 qa/kogany_audit.py decisions` checks the table: no row is gone (`DECISION_ROWS` there lists them), and every backticked name in "guard test" is a file of this tree or a test in `qa/kogany-own-tests.txt`. `none: <reason>` is for a NOT MERGED row, or for an ADAPT row with a section of its own below.
- `python3 qa/kogany_audit.py guards --tests ycash=<list> --tests yugen=<list>` compares `qa/kogany-own-tests.txt` with `cargo nextest list`: a guard that is not built, is ignored or is filtered out fails. The jobs of `kogany-tests.yml` run it on what they built. The leg `pin-tests` writes the file.
- The guards written for this table run with both features:

```console
cargo nextest run --profile kogany-ycash -p zakura-consensus -p zakura-state -p zakura-network -p zakura-rpc -p kogany --features zakura-consensus/ycash,zakura-state/ycash,zakura-network/ycash,zakura-rpc/ycash,kogany/ycash -E 'test(sync_guard_)'
cargo nextest run --profile kogany-ycash -p zakura-consensus -p zakura-state -p zakura-network -p zakura-rpc -p kogany --features zakura-consensus/yugen,zakura-state/yugen,zakura-network/yugen,zakura-rpc/yugen,kogany/yugen -E 'test(sync_guard_)'
```

| commit | files | class | what kogany keeps | guard test | reopen when |
|---|---|---|---|---|---|
| `92525097a` | `crates/zakurad/src/components/mempool/storage.rs`, `storage/verified_set.rs` | REFUSE | a transaction that spends from Sprout enters the mempool, one per nullifier | `sync_guard_the_mempool_stores_one_spend_of_a_sprout_nullifier`, `sync_guard_the_mempool_verifier_accepts_a_sprout_spend` | Ycash closes Sprout |
| `94d8e99fb` | `crates/zakurad/src/components/mempool/storage/verified_set.rs` | ADAPT | the map of spend owners has the Sprout nullifiers too, with a conflict check | `sync_guard_the_mempool_stores_one_spend_of_a_sprout_nullifier` | Ycash closes Sprout |
| `1fa18828c`, `07e0d81dc`, `96bffdcda`, `aa66c7740`, `d78cfd213`, `aa403617b` | `crates/zakura-consensus/src/transaction.rs`, `Cargo.toml` of the three crates | ADAPT | the `ycash` feature turns `sprout` on in all three: Sprout proofs and signatures are verified, and the state keeps the Sprout tree and its anchors, in every Ycash build | `sync_guard_a_block_may_spend_from_sprout_at_every_height`, `sync_guard_sprout_proofs_and_signatures_are_verified`, `sync_guard_the_sprout_tree_grows_with_every_joinsplit` | Ycash closes Sprout |
| `3216729d4` | `crates/zakura-state/src/constants.rs`, `disk_format/upgrade.rs`, `zakura_db/shielded.rs` | ADAPT | state format 30.8.0; the 31.0.0 step is not registered in a `ycash` build, and `MAINTAINS_SPROUT_TREE` is true there | `sync_guard_the_state_format_and_its_steps`, `sync_guard_the_sprout_tree_grows_with_every_joinsplit` | a release may break the state directory |
| `2eea5cc96` | `crates/zakura-state/src/service/finalized_state/zakura_db/block.rs` | ADAPT | the coins a Yugen deposit takes are read from the state, not from the block's resolved inputs | `sync_guard_yugen_a_deposit_is_finalized_through_the_contextual_path` | contextual validation resolves them too |
| `c70007fe5`, `9902d9d46` | `crates/zakura-state/src/service/non_finalized_state.rs` | REFUSE | a mined block is validated in full; a proposal's result is neither recorded nor used | `sync_guard_a_commit_never_reuses_a_proposals_result` | a proposal's result covers the Yugen, vault and YED checks and the sidecar |
| `1aab17764`, `e5aa2e4ce`, `05e9f2eac` | `crates/zakura-rpc/src/methods.rs`, `crates/zakura-rpc/src/indexer/methods.rs` | ADAPT | a finalized Yugen block is served with its stored proof sidecar | `sync_guard_yugen_a_finalized_block_is_served_with_its_sidecar`, `sync_guard_yugen_a_peer_gets_a_finalized_block_with_its_sidecar` | the sidecar is stored with the block |
| `754079b1d` | `crates/zakurad/src/commands/start.rs` | REFUSE | a pruned node advertises no service; no service bit but `NODE_NETWORK` is sent | `sync_guard_a_mainnet_node_advertises_only_what_it_serves`, `sync_guard_the_version_message_bytes` | ycashd reads the pruned bit |
| `1e3755827` | `crates/zakura-rpc/src/methods.rs` | REFUSE | `getstandardfee` keeps its value | `sync_guard_getstandardfee_keeps_its_value` | ycashd's relay fee changes |
| `c6203b162`, `aef7b992b`, `9f2a58ebe`, `8cb1351e6` | `crates/zakura-rpc/src/methods/types/get_block_template/zip317.rs` | REFUSE | a template is chosen by ycashd's rules: the vault and YED filter, the Yugen run, a parent before its child, no unpaid-action limit, no bytes left empty | `sync_guard_a_template_has_no_reserve_and_no_unpaid_action_limit`, `ycash_selects_transaction_with_unpaid_actions`, `reserves_serialized_block_and_pool_tag_overhead`, `includes_tx_with_selected_dependencies`, `excludes_tx_with_unselected_dependencies`, `no_template_carries_two_conflicting_acts`, `the_template_filter_reserves_the_record_run_and_weighs_every_candidate` | ycashd selects by package |
| `41a5d9b3d` | `crates/zakura-network/src/config.rs`, `peer/connection.rs` | REFUSE | no padded warm-up pings; a configuration that asks for them is an error | `sync_guard_padded_pings_cannot_be_configured` | it is tested with ycashd peers |
| `78911a2df` | `crates/zakurad/Cargo.toml` | REFUSE | the programs `zakura-prune-state` and `zakura-rollback-state` | `sync_guard_the_state_tools_are_built` | the snapshot builds and the images stop using them |
| `94ba5c418` | `crates/zakura-chain/src/block/serialize.rs`, `crates/zakura-network/src/protocol/external/codec.rs`, `crates/zakura-rpc/src/methods.rs` | ADAPT | the 2,000,000-byte limit is for the block alone; its sidecar comes on top, inside the message limit. `submitblock` reads the sidecar and does not use `zcash_deserialize_bounded`, which limits both together | `sync_guard_the_limit_covers_only_what_precedes_the_trailing_bytes`, `sync_guard_the_block_limit_leaves_out_the_sidecar`, `sync_guard_submitblock_keeps_the_sidecar_and_limits_the_block` | the block limits change |
| `376d7c497` | `crates/zakura-network/src/protocol/external/codec.rs` | ADAPT | a block with a proof sidecar or a leaf's inline proofs is sent with a checksum of its own: the block hash covers neither, so a checksum remembered for the hash can belong to another body | `a_sidecar_is_never_sent_with_another_bodys_checksum`, `inline_proofs_are_never_sent_with_another_bodys_checksum`, `a_corrupted_block_message_with_a_sidecar_is_refused` | the remembered checksum is found by the whole body |
| `822587946` | `crates/zakura-network/src/address_book.rs` | ADAPT | ycashd's log lines; a local peer is disconnected and not banned, its score is its address's own and stays at the threshold; see "The peer scores" below | `sync_guard_a_local_peer_is_disconnected_and_not_banned`, `misbehaving_local_peer_is_not_banned`, `local_peers_have_their_own_scores`, `a_local_peer_over_the_threshold_is_disconnected_again`, `ycash_banscore_is_a_local_peers_own_and_else_its_addresses` | ycashd's rule changes |
| `18e6b8100` | `crates/zakura-network/src/peer_set/initialize.rs` | ADAPT | seed nodes that share an IP address are all dialled at startup when slots are left | `startup_dials_every_seed_on_a_shared_ip` | the peer set admits by another limit |
| `4b890507f`, `1aab17764` | `crates/zakura-node-services/src/block_memory.rs`, `crates/zakura-chain/src/block.rs`, `crates/zakura-state/src/service/finalized_state/zakura_db/block.rs`, `crates/zakura-network/src/peer/connection.rs` | ADAPT | the memory budgets count a block's sidecar and a bundle's relayed proofs | `sync_guard_the_measured_size_counts_the_sidecar`, `sync_guard_yugen_the_memory_budgets_count_the_sidecar`, `relayed_proofs_are_charged_to_the_budget`; see "The memory budgets" below | the sidecar is no field of `Block` |
| none | `crates/zakurad/src/components/sync/end_of_support.rs` | KOGANY | koganyd has no end-of-support height | `sync_guard_koganyd_has_no_end_of_support`, `sync_guard_a_mainnet_node_advertises_only_what_it_serves` | the lead architect rules otherwise |
| none | `Cargo.toml`, `Cargo.lock` | KOGANY | every crate of the common fork comes from one exact revision | `sync_guard_the_common_fork_has_one_revision` | the fork is dropped |
| none | `crates/zakura-consensus/src/checkpoint.rs`, `crates/zakura-chain/src/parameters/checkpoint/` | KOGANY | the last checkpoint of every network lies below its Yugen height: a checkpoint fixes a block's hash, which does not cover its Yugen proofs | `sync_guard_no_checkpoint_reaches_the_yugen_height` | the checkpoint verifier checks the proofs of Yugen blocks |
| `519381522`, `da148cf0a`, `a42e3ccc8` | `crates/zakura-state` | NOT MERGED | state format 30.8.0 (upstream: 32, a one-way move of all transaction bodies) | `sync_guard_the_state_format_and_its_steps` | a study of its own |
| `6ca556225` | `crates/zakura-state/src/service/finalized_state/disk_format/chain.rs` | NOT MERGED | the `BlockInfo` row is upstream's 60 bytes and kogany's 8 | `ycash_upstream_block_info_row_is_still_60_bytes` | the row gets a tag of its own |
| `022cdb9be` | `crates/zakura-chain`, `crates/zakura-consensus` | NOT MERGED | Ycash has no version 7 transaction | none: the code it changes is not in the tree | the next sync |
| `634d22b78` | `crates/zakura-rpc/src/methods.rs` | NOT MERGED | `sendrawtransaction` ignores bytes after the transaction, as ycashd does | `sync_guard_sendrawtransaction_ignores_trailing_bytes` | ycashd refuses them |
| `0cdd15c12`, `18c4be65c` | `crates/zakura-consensus/src/block/receipt.rs`, `crates/zakura-network/src/peer/handshake.rs` | NOT MERGED | fork choice between tips of equal work: the block received first, not the header announced first | `receipt_fallback_and_backup_restore_ignore_replay_order` | ycashd's rule changes |
| `35f7babbf` | `crates/zakura-network/src/protocol/external/types.rs`, `peer/handshake.rs` | NOT MERGED | no service bit 26 and no unrequested blocks | `sync_guard_the_version_message_bytes`, `sync_guard_a_mainnet_node_advertises_only_what_it_serves` | ycashd knows the bit |
| `eb42fe72b` | `crates/zakura-chain/src/transaction/unmined/zip317.rs` | NOT MERGED | a transaction's weight in the template lottery is capped at 13 times the conventional fee | `zip317_caps_weight_ratio_at_thirteen` | the template follows ycashd's own cap |
| `bf0d8804b`, `3c17926ee`, `a7d844289` | the mempool crate and its relay service | NOT MERGED | one mempool, `crates/zakurad/src/components/mempool`: ycashd's standardness and eviction, a transaction of a disconnected block comes back, each new tip checks again | `ycash_reset_returns_the_disconnected_blocks_transactions`, `the_recheck_evicts_vault_failures_and_yed_refusals`, `orphans_follow_their_parents`, `sync_guard_the_mempool_stores_one_spend_of_a_sprout_nullifier` | a study of its own |

## The peer scores (`822587946`)

Upstream keeps the scores in a registry of its own, `address_book/misbehavior.rs`, outside the address book. `MisbehaviorReporter::report` holds ycashd's rule:

1. A local peer at 100 is not in `bans()`, its connection is closed, and the log has `Misbehaving: … (0 -> 100) BAN THRESHOLD EXCEEDED` and `Warning: not banning local peer …!`, word for word. Upstream closes connections through the ban list, so a local peer has a disconnect of its own.
2. A local peer at 99 keeps its connection.
3. A public peer at 100 is in `bans()`, with the first line and without the second.

Different from ycashd, as upstream has it: the score of a peer that is not local belongs to its IP address, is shared by all connections from there, does not decay and survives a reconnection. In ycashd it ends with the connection. `getpeerinfo` shows this score as `banscore`.

## The memory budgets (`4b890507f`, `1aab17764`)

`ReadMemoryBudget`, `DecodedBlockPool` (`zakura-node-services`) and `InboundBudget` (a TCP connection) limit the memory of decoded blocks. The sidecar may be as large as the block:

- `Block::attributed_memory_size_bytes` counts the heap bytes of `yugen_proofs`, for every caller.
- A read reserves 12 times the recorded block size before it decodes, and the stored sidecar's length on top.
- `raw_block_bytes_within` compares `max_bytes` with block and sidecar together.

## Taken as upstream has it, different from ycashd

- `006720347`: the listener holds the seat of an inbound peer that was connected for 2 hours for its IP address, for 3 minutes after it leaves, at most a tenth of the inbound limit at once. A full listener can refuse a new peer while such a seat is free.
- `18e6b8100`: the peer cache file keeps at most `max_connections_per_ip` addresses of one IP address. Configured seeds are not affected.
- `4b890507f`: a read is refused while other reads hold the state's memory limit; the RPC then answers an error, never "not found".
