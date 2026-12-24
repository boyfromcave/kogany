# kogany mainnet sync gate: results (W1-Y4 / W1-Y8)

kogany (`zakurad --features ycash`, release build, Zakura state format 30.2.0) syncs Ycash
mainnet from live peers with the partial checkpoint list
`crates/zakura-chain/src/parameters/checkpoint/ycash-main-checkpoints.txt`, stopping at each
snapshot height H (`[state] debug_stop_at_height = H`). `qa/kogany_sync_gate.py` compares it with
a ycash6 node (65cb4ae0f) block by block up to H, resuming its state file
(`wt/.data/kogany-mainnet/gate/state.json`). After kogany stops, the cache is reopened by an
isolated instance (no peers) to finish the comparison through H and read `getblockchaininfo`.

The Y8 gate wants zero mismatches and zero rejected blocks.

| H | kogany tip | hash at H (kogany = ycash6) | compared through | mismatches | rejected | list reaches |
|---|---|---|---|---|---|---|
| 570,000 | 570,000 | `0000014fbc5917ba8bcacf3336faf588d86b32443aa3a490a587af5750c77ec5` | 570,000 | 3,922 (all RPC-encoding, below) | 0 | 763,686 (PARTIAL) |
| 1,100,006 | 1,100,006 | `00000388cfe0577f8f2264f001b8ae213f477571af4e873b7d27e54e612205d5` | 1,100,006 | 4,097 (4,094 RPC-encoding, 3 driver-side ZIP-221 off-by-one, below) | 0 | 1,519,286 (PARTIAL) |
| 2,275,000 | 2,275,000 | `000006e55442b4075b60733b91132476f7d897ea34f9218f3ffb187f02c9183c` | 2,275,000 | 3,871 (pre-Sapling `finalsaplingroot` byte order, fixed on the integration tip; recheck pending) | 0 | 2,869,686 (PARTIAL) |

Recheck at the integration tip 9c9f8aa00 (live-reads' `finalsaplingroot` / `blockcommitments` display
order below Sapling and the trimmed `z_gettreestate` finalState), `--recheck --recompare` over
every block 0..2,275,000 with `blockcommitments` now compared at every height: **0 mismatches**
(3,871 before), 537 tree-state samples identical, 0 rejected blocks.

| H | kogany tip | hash at H (kogany = ycash6) | compared through | mismatches | rejected | list reaches |
|---|---|---|---|---|---|---|
| 2,800,000 | 2,800,000 | `000003170414909d5104f4a71708eca4e5b545d231c412c2d3e0e3f33874facb` | 2,800,000 | 0 | 0 | 3,086,086 (COMPLETE) |
| 3,079,999 | 3,079,999 | `000005030be4763e433447000ef6b98c7ce310a8b0b7bb50f1a6aca3d31e4bef` | 3,079,999 | 0 | 0 | 3,086,086 (COMPLETE) |
| tip 3,087,341 | 3,087,341 | `0000002ba6d97af6474d3bac9b8b82da7b54568f47097871d429438b338461bf` | 3,087,341 | 0 | 0 | 3,086,086 (COMPLETE) |

At the tip `debug_stop_at_height` does not apply (it acts on finalized commits; the last 100
blocks stay in the non-finalized state), so kogany was stopped with SIGINT the moment its best
block equalled ycash6's (height and hash); the non-finalized backup under
`state/non_finalized_state` restores those blocks on reopen, which the isolated reopen confirmed.
Blocks above the list's end (3,086,087..3,087,341) were fully verified, none rejected.

## Final Y8 counts (mainnet, genesis..3,087,341)

- block-by-block comparison: 0 mismatches (hash, `finalsaplingroot`, `blockcommitments` at
  every height, ZIP-221 `chainhistoryroot` from Heartwood, `chainSupply`, value pools);
- `z_gettreestate`: 643 samples, all identical (`sapling.finalState`, `sapling.finalRoot`);
- rejected blocks: 0 (the 11 `Checkpoint { source: Finished }` lines are the old partial list's
  end at 280,951, the router's fail-safe, counted separately);
- checkpoint list: COMPLETE through 3,086,086, 7,803 checkpoints, every ycashd pin; no Vault
  epoch on mainnet. Testnet sync remains (no Ycash testnet node yet).

Findings on the way: `zakura-state` lacked the `ycash` feature `is_ycash_network` tests for (a
ycash zakurad panicked on the embedded Zcash VCT frontier; fixed b5ba9b111); kogany's
`finalsaplingroot` / `blockcommitments` below Sapling and `z_gettreestate` finalState encoding
differed from ycashd (fixed on the integration tip, 25518495f and 9c9f8aa00, rechecked here).

## Sync `sync-zakura-20261223` (Zakura v1.8.9): the two early runs

koganyd at `fa9752e59`, release build, `ycash yugen`; state format 30.8.0.

| Run | From | To | Compared with | Mismatches | Rejected |
|---|---|---|---|---|---|
| mainnet, public peers | pruned snapshot 3,090,808 | 3,146,746 (tip) | ycashd, `qa/kogany_sync_gate.py`, every block, 100 `z_gettreestate` samples | 0 | 0 |
| fast testnet, one ycashd as peer | genesis | 536,229 (tip) | ycashd 6.25.0-beta6, `replay_compare.py` at 510,400, 513,488, 536,224 and the tip | block hashes, vault, Yugen and pools: 0; address coins: 20 at each height | 0 |

The address coins differ in 20 rows (IX-1, `doc/sync-zakura-20261223.md`). The YED state was not compared: the fast testnet has no attestor set. The run from genesis on mainnet (G-4, G-5) has not run.
