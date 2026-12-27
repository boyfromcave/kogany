# kogany CI

kogany is the Ycash developers' fork of Zakura: the third Ycash node line, carrying the vault
network upgrade and the Ycash Yellowback (YED) rule module. This file says which GitHub Actions
workflows run on it, on which events, how the rest are kept from running, and which job re-runs
what. The decision is K-15 of the kogany plan (`docs/plans/kogany/kogany-yellowback-plan.md` in
the Yellowback workspace, §0 and §5); the cross-repository side is the workspace's
`docs/plans/kogany/ci-design.md`. [`kogany-workflows.txt`](kogany-workflows.txt) is the
authoritative list; `qa/kogany_audit.py workflows` enforces it.

## Triggers

The Yellowback lead architect's rule (2026-11-01): never trigger the Zakura jobs kogany does not
want, and nothing at all for a branch that is not kogany's. Every file in `.github/workflows/`
keeps to this policy, and the `workflows` leg of `kogany-audit.yml` fails when one does not:

| Event | Allowed |
| --- | --- |
| `push` | only with a `branches:` filter within `upgrade/vault`, `upgrade/yugen`, `upgrade/pqready` and `vaults/**`; no `branches-ignore`, no tag pushes, except `kogany-release.yml`: tags `v*-ycash.*` only, no branch |
| `pull_request` | only with a `branches:` filter (the base) within `upgrade/vault`, `upgrade/yugen`, `upgrade/pqready`, `vaults/**` and `kc/**` (agent branches are pushed without CI and tested by their pull request) |
| `schedule` | yes: GitHub runs it from the default branch, `upgrade/pqready`, only |
| `workflow_dispatch`, `workflow_call` | yes (`workflow_call` only on `called` and `kogany` workflows) |
| anything else | no: in particular no `create` or `delete` (the inherited-branch cleanup deletes hundreds of branches), no `merge_group` (kogany has no merge queue), no `pull_request_target`, no `workflow_run` |

`upgrade/yugen` is the Yugen line (the workspace plan `docs/plans/kogany/kogany-yugen-m5-plan.md`,
package Y0), a record since `upgrade/pqready`.

`upgrade/pqready` is the integration branch of the PQREADY activation slot, cut from `upgrade/yugen`:
since 2026-12-23 (compute) it is the only branch the workflows here name, for pushes, pull requests and
(as the default branch) schedules. `upgrade/vault` and `upgrade/yugen` are records: a workflow runs there
by `workflow_dispatch` only, and pull requests into `kc/*` branches start nothing. Its pushes save the
Rust cache (a pull request can read only its base's and the default branch's caches).
The policy leg still accepts the wider list.

So a push to a `kc/*` branch, to one of the ~600 inherited upstream branches, or a branch
deletion starts nothing. The leg's tests (`qa/test_kogany_audit.py`, `TriggerPolicyTest`) pin
each of those cases. Upstream's own triggers in the kept workflows (`main`, `feat/**`,
`release/**`, the merge queue) are commented out, each with a `kogany (2026-11-01)` comment.

## Which workflows run

| State | Where | Workflows |
| --- | --- | --- |
| kept | `.github/workflows/` | `lint.yml`, `tests-unit.yml`, `zakura-e2e.yml`, `docs-check.yml`, `test-crates.yml`, `header-fuzz.yml`, `rpc-fuzz.yml`: trimmed in place, every edit commented |
| called | `.github/workflows/` | `zakura-cluster.yml` (reusable; `tests-unit.yml` and `zakura-e2e.yml` call it) |
| off | `.github/workflows-off/` | the other 32 upstream workflows: the DigitalOcean fleet and deploy jobs, the release pipeline, `ci-alerts`, `coverage`, `benchmarks`, `legacy-pages`, the cranelift pair, `cross-platform`, `history-growth`, `test-docker`, `zcashd-compat-regtest`, `changelog`, `semver-checks` |
| kogany | `.github/workflows/` | `kogany-audit.yml`, `kogany-build.yml`, `kogany-tests.yml`, `kogany-bin.yml`, `kogany-release.yml`, `kogany-client-legs.yml`, `kogany-mixed.yml`, and the security CI `semgrep.yml`, `codeql.yml`, `secops.yml`, `code-scanning.yml` |

The trims, as K-15 states them:

- `lint.yml` and `tests-unit.yml` run on pull requests into kogany's branches and pushes to
  `upgrade/pqready`. Neither runs nightly: `lint.yml`'s unused-deps job and
  `tests-unit.yml`'s release-profile and simulator jobs run on `workflow_dispatch` only.
  `tests-unit.yml`'s crates.io publish-graph check runs only in upstream's repository.
- `lint.yml`'s Python tests read some off workflows (`ci-alerts.yml`, the deploy and PR-node
  workflows) from `.github/workflows/`; one kogany step copies `.github/workflows-off/*.yml` back
  into that job's checkout first, so upstream's tests run unchanged. Nothing is committed, and no
  workflow can start from a runner's working tree.
- `zakura-e2e.yml` runs its regtest pr-gate on pull requests into kogany's branches; its long
  four-node modes and block-sync fuzz run weekly (Sunday). Pushes run nothing there.
- `docs-check.yml` runs on Markdown changes in kogany's pull requests and pushes.
- `test-crates.yml` runs weekly on the default branch and on dispatch only.
- `header-fuzz.yml` and `rpc-fuzz.yml` keep only the Sunday campaign, and it runs when
  a fuzzed crate changed in the last eight days or on the month's first Sunday (the `due` job).
- `.github/workflows/scripts/test_ci_alert.py` lists kogany's automatic workflows as alert
  exceptions: they report through code scanning, the run summary and artifacts.
- `.github/dependabot.yml` opens security updates only, grouped per ecosystem.

## Why the off workflows are moved to `.github/workflows-off/`

Until 2026-11-02 the off set stayed byte for byte in `.github/workflows/` and was to be disabled
in the repository's Actions settings, to keep upstream syncs conflict-free (plan §4.2 rule 7).
That left them one switch away from running: turning Actions on, or an upstream sync adding or
renaming a workflow (GitHub enables a new file by default), would start fleet deploys, release
jobs and `pull_request_target` handlers before anyone disabled them. The lead architect's
requirement is that they must never trigger, so kogany now uses the same mechanism as the common
fork (`zakura-common-ycash`, its `.github/README-ycash.md`):

- GitHub runs only files directly under `.github/workflows/`. A file in `.github/workflows-off/`
  cannot run, whatever the settings say; nothing has to be done in the settings, and no one can
  forget to.
- The files are moved unchanged (`git mv`), so git's rename detection carries an upstream edit to
  one of them across a merge of upstream. The rebase cost the settings approach avoided is a
  conflict only when upstream renames or deletes an off workflow, which the sync agent resolves
  by moving the file again (plan §4.2 rule 7).
- The `workflows` leg reports (report-only) an off file that differs from the upstream pin's copy
  (`qa/UPSTREAM_PIN`, below), expected only between an upstream merge and the re-pin.
- A workflow an upstream sync adds lands in `.github/workflows/`; the leg fails until it is
  classified, and its trigger policy fails it anyway unless its triggers are kogany's. The sync
  agent moves it off or trims it.

To turn an off workflow back on, `git mv` it back, trim its triggers to the policy and change its
state in `kogany-workflows.txt`, in one reviewed commit.

## Workflow and job map

Every kogany workflow uses: `permissions: {}` at the top and `contents: read` per job; a
`concurrency` group per workflow, event and ref (pull requests cancel superseded runs);
`fail-fast: false` on every matrix; `CARGO_INCREMENTAL=0`; a timeout on every job;
`workflow_dispatch`; and a Rust cache keyed per job, saved only from `upgrade/vault` and
`vaults/**` pushes (upstream saves only from `main`, which kogany never builds), restored
everywhere.

**Compartments.** No job of one check `needs:` another check, so a failure never skips an
unrelated job, and "Re-run failed jobs" re-runs exactly the failed ones. A matrix entry is its own
job. The only `needs:` are on a binary a job runs (`koganyd-bin`, `ycash6-node-bin`): re-running
a failed consumer reuses that run's artifact and does not rebuild it; re-running a failed build
re-runs its consumers.

| Workflow | Job (check name) | What it runs | Blocks | Re-runs alone | Duration (cold / cached) |
| --- | --- | --- | --- | --- | --- |
| `kogany-audit` | `audit self-test` | `qa/test_kogany_*.py` | yes | yes | 1 min |
| | `audit consensus-diff` | leg (a), the reviewers' patch artefact | report-only | yes | 1 min |
| | `audit frozen` | leg (b) | report-only | yes | 1 min |
| | `audit greps` | leg (e), naming and attribution | yes | yes | 1 min |
| | `audit dormancy` | no upstream test deleted, and none of kogany's own in `qa/kogany-own-tests.txt` | yes | yes | 1 min |
| | `audit decisions` | `qa/UPSTREAM_DECISIONS.md`: no row gone, every guard exists | yes | yes | 1 min |
| | `audit workflows` | classification, placement, the trigger policy | yes | yes | 1 min |
| | `audit cross-line (c)` | `qa/yellowback-cross-line.py --this-line kogany` against ycash6 at `YCASH6_REV` (and `testdata/yellowback/PIN` naming that commit) | yes | yes | 1 min |
| | `audit vault-params (d)` | `cargo run -p zakura-chain --features ycash --example kogany_vault_params`, ycash6's `qa/yellowback-vault-params.py extract` at `YCASH6_REV`, `qa/kogany_vault_params.py compare` (the Vault heights, the PQREADY heights and branch ids once the pinned ycash6 extractor prints them, and every network's `ydf_mandate_end_height`, which kogany must print: the release-candidate cut gate of beta3 item 5) | yes | yes | 15 / 5 min |
| `kogany-build` | `check (ycash feature off)`, `check (… on)` | `cargo check -p kogany --all-targets` | yes | each | 25 / 8 min |
| | `clippy kogany-pure`, `kogany-rpc`, `zakura-chain`, `zakura-consensus`, `zakura-state`, `zakura-rpc-network`, `zakurad` | `cargo clippy --all-targets -D warnings`, ycash feature on (feature off is `lint.yml`'s) | yes | each | 5–35 / 3–10 min |
| | `rustfmt (kogany crates)` | `cargo fmt --check` over `kogany-*` | yes | yes | 1 min |
| `kogany-tests` | `kogany crates (dev / release / ci-tests)` | `kogany-pq`, `kogany-vault`, `kogany-yellowback` | yes | each | 5 / 2 min |
| | `kogany-yugen (build, tests, clippy)` | `kogany-yugen` (nextest, clippy `-D warnings`) and `cargo check -p kogany --features yugen`, the yugen tests and the `sync_guard_` tests of the other crates, `kogany_audit.py guards`; on `upgrade/yugen` | yes | yes | not measured yet |
| | `<crate> (feature off)` for `zakura-chain`, `-state`, `-consensus`, `-rpc`, `-network` | nextest profile `all-tests` | yes | each | 20–45 / 8–20 min |
| | `<crate> (ycash)` for `zakura-chain`, `-header-chain`, `-consensus`, `-network`, `-rpc`, `kogany-rpc`, `zakura` | nextest profile `kogany-ycash` (the Ycash-gated tests: `.config/nextest.toml`), then `kogany_audit.py guards`: each test of `qa/kogany-own-tests.txt` is built and run | yes | each | 20–50 / 8–20 min |
| | `vault fuzz verdicts` | the 3,735 ycash6 verdicts (W3-e) | yes | yes | 15 / 5 min |
| | `kogany-regtest (report-only)` | nextest profile `kogany-regtest` (W4-e) | no, until the W4 gate | yes | 40 / 15 min |
| `kogany-bin` | `koganyd-bin (ycash, dev)` | the `koganyd-bin` artifact (cross-line contract) | — | yes | 35 / 10 min |
| `kogany-release` | `guard`, `koganyd and yewd (<platform>)`, `publish pre-release` (`publish-dry-run` in a dry run) | on a pushed `v*-ycash.*` tag or dispatch only: the pre-release binaries of koganyd and of its wallet, yewd; a dispatch is a dry run unless `dry_run=false` ("Cutting a pre-release") | — | each | 60 / — min |
| `kogany-client-legs` | `koganyd / koganyd-bin` (called `kogany-bin`) | this run's `koganyd-bin` | — | yes | 35 / 10 min |
| | `lightwalletd-dd`, `chain-viz`, `yolo` (each report-only) | the client unmodified at its pin against this run's koganyd (`crates/kogany-rpc/qa/kogany_client_legs.py`; yolo's `tests/regtest.rs` kogany mode with ycash6's node-bin) | no, until the lead architect flips one | each | 10–40 min |
| `kogany-mixed` | `koganyd / koganyd-bin`, `ycash6 node-bin` | the two binaries | — | each | 35 / 1 min |
| | `mixed node`, `vault`, `yed`, `fees`, `attest` | ycash6's `qa/kogany_mixed_shards.py run <group>` at the pinned ycash6 commit: `gate` scripts block, `report` scripts never fail the job (the shard list at the pin says which is which); the `node` group also runs kogany's own cross-line scripts from `crates/kogany-rpc/qa` with the two binaries: `reorg_parity.py` (the reorganisation guard, beta3 item 12), `value_pools_parity.py` (items 2 and 11) and `rpc_insight_inputs_parity.py` (item 6) and `coinbase_for_parity.py` (item 3, with the `sapling-output.params` of the `zcash-params-v1` release), each blocking since it passed on a runner; they need a ycashd with `getcoinbasetemplatefor`, `transparentPools` and ycash6 #128: ycash6 `3ed5a96c2` or later | its `gate` scripts, `reorg_parity.py`, `value_pools_parity.py`, `rpc_insight_inputs_parity.py` and `coinbase_for_parity.py` | each | 30–180 min |

Blocking means a candidate for a required status check (see "Turning Actions on"); a
`continue-on-error` job never turns its run red. The durations are estimates for a
GitHub-hosted 4-core runner, not measurements: kogany's Actions first ran on 2026-11-02 (push 38f785543).

**The upstream pin.** The audit legs compare against the upstream Zakura commit the tree is
synced to, which `qa/UPSTREAM_PIN` names (since the beta7 sync, `23b79deda`, release v1.8.9), not against
upstream's moving `main` (already past the sync, with tests the tree does not have yet) and not
against `kogany-legacy` until that branch is moved to the pin. An upstream sync bumps
`qa/UPSTREAM_PIN` in its merge; `kogany-legacy` is fast-forwarded to it afterwards (the audit
prints a note while they differ). `kogany-audit.yml` fetches the pin from zakura-core/zakura when
the checkout lacks it. The `greps` leg scans the lines added against the pin and only kogany's
commits, those reachable from neither the pin nor `upstream/main` (where that remote ref exists):
upstream's commits, merged by a sync, carry upstream's own trailers (co-author lines and the
like), which are not kogany's to fail on. The `dormancy` leg counts the tests at the pin, so a
test upstream itself deleted before the pin is not a kogany deletion.

**What runs where.** Locally (seconds, stdlib Python; run before every push): every audit leg
(`python3 qa/kogany_audit.py all`), its tests, the cross-line leg against a local ycash6 clone
(`--other-dir`), the vault-params comparison with a built example, `actionlint` and
`zizmor --offline --config contrib/secops/zizmor.yml .github/workflows/`. Only in CI (heavy
cargo): the build, clippy and test jobs, the client legs and the mixed shards. Locally they are
run by the chunk agents per crate (`-p`), never workspace-wide (the coordination brief).

`kogany-ycash` selects tests by name (`ycash`, `vault`, `bip68`, `yed`, `yellowback`, `kogany`,
`pq`, `falcon`, `slh`, `checkpoint::list`) plus the kogany test binaries; it is the ycash-feature
subset the chunk agents reported green, per crate. A crate whose subset is red on its first CI
run is a finding for the coordinator, not a reason to widen the filter.

## Before merging an upstream change to BlockInfo's on-disk layout

**Read this before any upstream sync that touches `BlockInfo`, `ValueBalance`'s byte layout, or
`FromDisk for BlockInfo` (`crates/zakura-state/src/service/finalized_state/disk_format/chain.rs`).**

In the `ycash` build (format 30.3.0, beta3), kogany appends the chain transaction count, a
little-endian `u64`, to upstream's 60-byte `block_info` row: 56 bytes of value pools, 4 of block
size, 8 of count, 68 bytes in all. Upstream's reader picks the pool layout by the row length, and
that layout has grown 8 bytes at a time (40, 48, 56 bytes of pools: 44, 52, 60-byte rows). Its
next growth would make **upstream's** row 68 bytes, the same length as kogany's counted row. A
plain merge would then read every existing counted row's count as pool data, and consensus reads
those pools (`AwaitBlockInfo`, the chain value pool rules). It would compile and pass upstream's
tests.

The tripwire is the test `ycash_upstream_block_info_row_is_still_60_bytes`
(`disk_format/chain/tests.rs`, in the `kogany-ycash` nextest profile): it fails when upstream's
row is no longer 60 bytes. Do not edit the test to pass. Instead, in the sync, before it merges:

1. Stop and tell the Yellowback lead architect: this is a change on a consensus path (the review
   gate).
2. Move the count out of the dispatched length range in a kogany format step of its own: for
   example a separate column family keyed by height, or a row tag that no upstream length can
   produce. The step rewrites every counted row back to upstream's layout first, then the
   upstream layout change lands.
3. Update `YCASH_FULL_BLOCK_INFO_LEN`, `ycash_append_chain_tx_count`,
   `ycash_chain_tx_count_from_row`, `ycash_block_info_row_with_count`, the fill in
   `disk_format/upgrade/add_transparent_pools.rs`, the length assertions in
   `zakura_db/transparent_pools/tests.rs` and `tests/issuance_accounting.rs`, and then the tripwire.
4. Test the upgrade on a copy of a mainnet database with counted rows and compare
   `getblockchaininfo` (`valuePools`, `transactions`) with ycashd at the same height.

## Cross-line contract

What kogany publishes and consumes (the workspace's `docs/plans/kogany/ci-design.md` §3, §5):

- **`koganyd-bin` (published; `zakurad-bin` until 2026-11-02).** `kogany-bin.yml`, a job of its own, on pushes to
  `upgrade/vault` and `vaults/**`, weekly (Saturday, so the default branch always has an unexpired
  one), on dispatch, and called by `kogany-client-legs.yml` and `kogany-mixed.yml`. Artifact
  `koganyd-bin` holding `koganyd-bin.tgz`: `koganyd` and `koganyd-bin.json` (`repository`,
  `commit`, `binary`, `features: ["ycash"]`, `profile: "dev"`, `runner`, `librocksdb`, `rustc`,
  `producer`), built by `cargo build --locked -p kogany --bin koganyd --features ycash` on
  ubuntu-24.04 (it links the runner's librocksdb: run it on ubuntu-24.04 with `librocksdb-dev`).
  Retention 30 days. Consumers (ycash6's `zakurad` job, yolo's kogany entry) search every
  workflow's push, schedule or dispatch runs at their pinned kogany commit and fall back to a
  build there. The rename is the one breaking change of the contract (the Yellowback lead
  architect, 2026-11-02: the Ycash node's binary is `koganyd`): a consumer downloads
  `koganyd-bin` and runs `koganyd` from a kogany pin at or after the rename, `zakurad-bin` and
  `zakurad` from an older one. A `--features ycash` build also produces a `zakurad` binary, which
  refuses to run (exit 2), so a consumer that builds at a new pin must run `target/debug/koganyd`.
- **`ycash6-node-bin` (consumed).** From a push, schedule or dispatch run of ycash6's
  `yellowback-tests.yml` at the commit kogany pins: artifact `ycash6-node-bin` (else its current
  name `node-bin`) holding `node-bin.tgz` with `src/ycashd` and `src/ycash-cli` at its root.
  `kogany-mixed.yml` takes the commit from its `ycash6_rev` input (default: the pin in the file)
  and optionally the run from `ycash6_run_id`, as `workflow_dispatch` or `workflow_call` inputs
  (a caller may pass the `YCASH6_ARTIFACT_TOKEN` secret), and runs the harness from ycash6 at that
  same commit. Both it and `kogany-client-legs.yml`'s yolo job (pinned `YCASH6_REV`) fetch through
  `.github/workflows/scripts/fetch-ycash6-node-bin.sh`, which accepts a run only when its workflow
  file is `yellowback-tests.yml` of `boyfromcave/ycash6`, its `head_sha` is the pin, its event is
  push, schedule or dispatch, and its `build` job succeeded, and checks the downloaded zip against
  the artifact's recorded sha256 digest (ycash6 publishes no `SHA256SUMS` for node-bin yet).
  `kogany-mixed.yml` also takes that run's `sidecars` artifact (`sidecars.tgz`: `yolo` and
  `chain-viz`, built by its `sidecars` job), under the same checks, for `yellowback_stratum` and
  `yellowback_chainviz` (`FETCH_SIDECARS=1`).
- **Pins kogany holds** (bumped by a reviewed commit, never a branch tip): `YCASH6_REV` in
  `kogany-audit.yml` (must equal `testdata/yellowback/PIN`'s source commit; the cross-line job
  checks it), `YCASH6_REV` in `kogany-mixed.yml` and `kogany-client-legs.yml`, `LWD_REV`, `CHAINVIZ_REV` and `YOLO_REV` in
  `kogany-client-legs.yml`. `kogany-release.yml` holds no yew pin: it reads the release train
  ("Cutting a pre-release").
- The sidecar (W9) and parity (S5) nightlies follow the `kogany-mixed.yml` pattern with ycash6's
  test rig and yew's `yewd-bin`; they are added, scheduled, once the default branch carries them.

## The Rust toolchain

kogany builds with one exact Rust version (beta3 item 15, 2026-11-15): `rust-toolchain.toml`
pins `channel` (with the `clippy` and `rustfmt` components the gates use), and every enabled
workflow that installs a toolchain names the same version in its `toolchain:` input (and
`tests-unit.yml` in its `rust-version` matrix). The `stable` channel drifted during beta2, so two
builds of one tag could differ and a compiler release could change a build in the middle of
qualification. The exceptions are deliberate: `lint.yml`'s MSRV job (`1.97`), the nightly jobs
(`lint.yml`'s fmt and unused-deps, and the fuzz workflows' dated nightlies), and the off
workflows and `docker/` images, which kogany does not run.

To bump it, in one PR to `upgrade/vault`:

1. Pick a released stable version and install it: `rustup toolchain install <ver> -c clippy,rustfmt`.
2. Change `channel` in `rust-toolchain.toml` and every `toolchain: "<old>"` and
   `rust-version: ["<old>"]` under `.github/workflows/`
   (`git grep -n '"<old>"' -- rust-toolchain.toml .github/workflows`) to the new version.
3. Run the gate with the new compiler: `cargo fmt --check`, the feature-off check with
   `RUSTFLAGS="-D warnings"`, clippy with `--features "default-release-binaries ycash"`, and the
   nextest profile `kogany-ycash`. Fix new lints in the same PR, without tidying consensus code.
4. Make the same change in `zakura-common-ycash` (its own `rust-toolchain.toml` and workflows).
   A change to toolchain files alone there needs no new rev in kogany's `[patch.crates-io]`.
5. Say in the PR body which version CI used before and after.

Never bump it while a release is in qualification.

## Cutting a pre-release

`kogany-release.yml` (the Yellowback lead architect, 2026-11-04) runs only on a pushed tag
`v<X.Y.Z>-ycash.<beta|rc><n>[.<m>]` (or a dispatch naming one; `.<m>` names a point release of that
pre-release, e.g. `v1.8.0-ycash.beta6.1`) and on no branch. Its `guard` job refuses
any other form, refuses a final `vX.Y.Z-ycash.N` (kogany is not a qualified line, plan K-19), and
requires X.Y.Z to equal the `kogany` crate version in `crates/zakurad/Cargo.toml` (pre-release
suffix ignored), and refuses an rc tag, and a beta tag from `v1.8.0-ycash.beta3` on, while
testnet-yb-fast's YDF mandate end (`mandate_end::TESTNET_FAST`) is unset or the provisional 600,000
(`qa/kogany_vault_params.py release`, ycash6's rule R9 and its `R9_BETA_FROM`; the fast testnet
runs betas, so a beta with the provisional value would never end the mandate there; beta1 and beta2
predate the value and still pass), and, wherever that rule binds, a tag whose notes
`doc/release-notes/<tag>.md` are missing or still hold a placeholder (R10, ycash6's rule), and, from `v1.9.0-ycash.beta7` on, a tag
of a tree whose fast testnet has no first-use height of the post-quantum features above 536,224, or
another peer version than 270400 (R12, ycash6's rule): the cut sets the same height on the three lines first, and `audit vault-params (d)` checks kogany's equals ycash6's. Three native jobs build `koganyd` (`--release --features "default-release-binaries
ycash"`, no Rust cache, so a release never restores a cache; no system RocksDB, so the bundled one is
linked statically) on ubuntu-24.04, ubuntu-24.04-arm and
macos-15, and pack `koganyd_<tag>_<platform>.tar.gz` (`koganyd`, `README.txt`, the licences,
`default_config_ycash.toml`; `.github/workflows/scripts/kogany-release-package.sh`) with an SPDX
SBOM each. On Linux the DWARF the release profile keeps (`debug = "line-tables-only"`, as upstream)
is split off first (`objcopy --only-keep-debug`, then `--strip-debug --add-gnu-debuglink`) into
`koganyd_<tag>_<platform>.debug.tar.gz`; the binary keeps its symbol table, and `koganyd.debug`
put beside it restores file:line in backtraces (macOS leaves the DWARF in the object files). `publish` writes `SHA256SUMS`, signs it keylessly with cosign, attests build provenance
for the tarballs and runs `gh release create --prerelease`, with `doc/release-notes/<tag>.md` as
the notes when it exists. The build sets `KOGANY_RELEASE_TAG` to the tag the guard checked (at most
five digits per number; `build.rs` fails the build on any other value), so the released
`koganyd` advertises the BIP 14 user agent `/koganyd:<X.Y.Z>-ycash.<beta|rc><n>[.<m>]/` (a local build
does too when its clean checkout is exactly at such a tag; otherwise `/koganyd:<crate version>/`).

**The wallet, yewd, is in the same release** (the Yellowback lead architect, 2026-12-27; from
`v1.9.0-ycash.beta7`). kogany holds no yew pin: the `guard` job reads the workspace's release train
(`releases/v*.yaml` on `upgrade/pqready` of `boyfromcave/yellowback`,
`.github/workflows/scripts/kogany-release-yew-pin.py`) and takes `yew.commit` of the one train whose
`kogany.tag` is the tag. A publishing run is refused when no train names the tag, when the train's
`kogany.commit` is not the tagged commit, or when its `yew.commit` is still `placeholder`: **merge
the filled-in train before pushing the tag.** After koganyd is packed, each of the three build jobs
checks out `boyfromcave/yew` at that commit, moves it out of the kogany checkout, and builds
`yewd` and `yewd-signer` as yewd's README does (`cargo build --release --locked`, yewd's own
`Cargo.lock`, the Rust version yew's `rust-toolchain.toml` pins, which must be an exact version; no
`RUSTFLAGS`; `protoc` from the runner's package manager), runs both with `--version`, and packs
`yewd_<tag>_<platform>.tar.gz` (`yewd`, `yewd-signer`, `README.txt`, yew's `LICENSE`;
`.github/workflows/scripts/kogany-release-package-yewd.sh`) with an SPDX SBOM, beside koganyd's
files in the same artifact. So the yewd files are in the one `SHA256SUMS` (signed with cosign), are
subjects of the same build provenance and are uploaded by the same `gh release create`. `publish`,
before it signs, and `publish-dry-run` run `.github/workflows/scripts/kogany-release-check-yewd.sh`:
the three yewd tarballs and SBOMs exist, each tarball holds exactly its four files, `SHA256SUMS`
lists them with their hashes, and `yewd --version` and `yewd-signer --version` of the Linux x86_64
tarball answer. The macOS job is one of the three that `publish` needs: while no macOS runner has
started, the release waits. The binaries are not signed with an Apple Developer ID and not notarized;
the tarball's `README.txt` gives the quarantine step.

Prove it before tagging with a dry run, a dispatch on `upgrade/vault` naming the tag the head
would get: `env -u GH_TOKEN gh workflow run kogany-release.yml -R boyfromcave/kogany --ref
upgrade/vault -f tag=v1.8.0-ycash.beta3` (`dry_run` defaults to true). It runs the guard, the
three builds with that release name, the Linux debug split, the packages, SBOMs and `SHA256SUMS`,
then `publish-dry-run` checks the set and the notes file and prints the release it would create.
A dry run made before the train names the yew commit adds `-f yew_rev=<40-hex yew commit>` (a dry
run only: a publishing run refuses the input); a train naming another kogany commit is reported, not refused.
A dry run has no token that can write a release and never signs; `publish` runs only on a pushed
tag, or on a dispatch with `dry_run=false` naming an existing tag (a rebuild), which is refused
unless it is dispatched from `upgrade/vault` or `upgrade/pqready` (the line from
v1.9.0-ycash.beta6). A dispatch and a tag push never share a concurrency
group, so a dry run cannot cancel a pending tag run; still, push the tag only once no dry run of
the same name is in progress.

```sh
git checkout upgrade/vault && git pull --ff-only
git tag -a v1.8.0-ycash.beta3 -m "koganyd v1.8.0-ycash.beta3 (pre-release)"
git push origin v1.8.0-ycash.beta3
```

## Turning Actions on

Actions were turned on for `boyfromcave/kogany` on 2026-11-02, for the kogany workflows above
(the first run was push 38f785543), and the off set stays off. The steps are kept for a fresh fork
or a repository where they were turned off again. Nothing has to be disabled first: the off set
cannot run. When turning them on:

1. Check that the default branch is `upgrade/pqready`: scheduled runs come from it, and a branch
   without kogany's trimmed workflows would run upstream's.
2. Settings → Actions → General: allow GitHub Actions and the actions the workflows use (every
   `uses:` is SHA-pinned, so "require full-length commit SHA" can be on); workflow permissions
   "Read repository contents"; require approval for outside contributors' pull requests;
   artifact and log retention at least 30 days (the `koganyd-bin` contract).
3. Settings → Code security: enable code scanning (the SARIF uploads) and Dependabot security
   updates. For `semgrep.yml`'s `sync` job, allow GitHub Actions to create pull requests
   (optionally the `SEMGREP_PR_TOKEN` secret, see `contrib/semgrep/README.md`).
4. Optional secret `YCASH6_ARTIFACT_TOKEN` (a fine-grained token with Actions: read on
   `boyfromcave/ycash6`), only if the job token cannot download ycash6's public artifacts.
5. Rulesets on `upgrade/vault` (`vaults/kogany-compat` is a record since 2026-11-05, never committed to), after the first green push run: the
   required checks are the blocking jobs above (`audit self-test`, `audit greps`,
   `audit dormancy`, `audit workflows`, `audit cross-line (c)`, `audit vault-params (d)`, both
   `check`, every `clippy`, `rustfmt (kogany crates)`, every `kogany crates`, `(feature off)` and
   `(ycash)` job, `vault fuzz verdicts`) and upstream's `test success` and lint checks. Add
   `kogany-regtest` at the W4 gate and a `mixed <group>` when its first script becomes `gate`.
6. Confirm one push run of `kogany-bin` published `koganyd-bin`, then set ycash6's repository
   variable `KOGANY_MIXED` (ci-design.md §9).

## Security CI

The same design as every Yellowback repository (`SECURITY-CI.md` of the ycash6 node line); the
workflows and scripts are copied from ycash6, with this repository's lists:

| Leg | Workflow / job | Blocks a pull request when | Accepting a finding |
| --- | --- | --- | --- |
| Semgrep | `semgrep.yml` | the PR adds a critical finding | `contrib/semgrep/accepted.json`, `contrib/semgrep/config.json` |
| CodeQL (`rust`, `python`, `actions`) | `codeql.yml` | never (code scanning shows new alerts) | `contrib/secops/code-scanning-dismissals.json` |
| zizmor | `secops.yml` `zizmor` | any finding | `contrib/secops/zizmor.yml`, or an inline `zizmor: ignore[rule]` with its reason |
| gitleaks | `secops.yml` `gitleaks` | a leak not accepted | `.gitleaksignore` (fingerprints, each under its reason), `.gitleaks.toml` |
| OSV-Scanner | `secops.yml` `osv-scanner` | a known vulnerability not accepted | `osv-scanner.toml` (reason and an expiry at most 90 days out) |
| cargo-deny | `secops.yml` `cargo-deny` | an advisory, ban or source not allowed | `contrib/secops/deny-node.toml` |
| Semgrep rule tests | `secops.yml` `semgrep-rules` | a rule test fails | `contrib/semgrep/rules/` |
| triage | `code-scanning.yml` | never | applies the dismissals file |
| Dependabot | `.github/dependabot.yml` | — | security updates only |

CodeQL reads `.github/codeql/codeql-config.yml`, which excludes, besides generated code: upstream
Zakura's operator tooling (`deploy/`, `scripts/zakura-metrics-dashboard.py`,
`scripts/pack-assets-crate.py`; path-injection, response-splitting, clear-text-storage,
overly-permissive-file and insecure-protocol alerts), which is not part of koganyd and is left as
upstream wrote it (none fixed upstream past `b44ec121d` as of 2026-11-02); and test code
(`**/tests/**`, `**/testdata/**`), whose fixed test vectors trip the hard-coded-salt rule by design.
gitleaks allows `qa/fuzz/vault/verdicts/` (hex fuzz vectors) in `.gitleaks.toml`.

Upstream's own checks stay beside these: `lint.yml` runs `cargo deny` with the root `deny.toml`,
`cargo vet` over `qa/supply-chain`, and its own pinned `zizmor`. kogany's zizmor configuration
is `contrib/secops/zizmor.yml` rather than `.github/zizmor.yml`, because upstream's zizmor would
discover that path. Checkov is not run: the Dockerfiles are upstream's release images, which
kogany does not publish.
