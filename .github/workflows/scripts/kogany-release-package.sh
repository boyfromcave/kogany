#!/usr/bin/env bash
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
#
# Packs one koganyd pre-release tarball (kogany-release.yml; run locally for a dry run):
#   kogany-release-package.sh <tag> <platform> <koganyd binary> <out dir>
# writes <out dir>/koganyd_<tag>_<platform>.tar.gz holding koganyd_<tag>_<platform>/ with
# koganyd, README.txt, LICENSE-APACHE, LICENSE-MIT and default_config_ycash.toml.
set -euo pipefail
tag=$1 platform=$2 bin=$3 out=$4
name="koganyd_${tag}_${platform}"
root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/$name" "$out"
install -m 0755 "$bin" "$work/$name/koganyd"
cp "$root/LICENSE-APACHE" "$root/LICENSE-MIT" "$work/$name/"
cp "$root/crates/zakurad/src/commands/default_config_ycash.toml" "$work/$name/"
case "$platform" in
  linux-*) runtime="Linux with glibc 2.39 or newer (Ubuntu 24.04 or newer); RocksDB is linked in statically.
The debug info is in koganyd_${tag}_${platform}.debug.tar.gz: unpack koganyd.debug beside koganyd
for file and line numbers in a backtrace" ;;
  macos-*) runtime="macOS 14 or newer on Apple silicon; RocksDB is linked in statically" ;;
  *) runtime="see kogany's README.md" ;;
esac
commit=$(git rev-parse HEAD)
# What `koganyd --version` prints for a release build. The release jobs check out the tag alone
# (no history, no kogany-ycash-baseline tag), so the build metadata has no commit count:
# <package version>+kogany.g<12-hex commit> (crates/zakurad/src/application.rs,
# kogany_build_metadata).
pkgver=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/crates/zakurad/Cargo.toml" | head -n 1)
[ -n "$pkgver" ] || { echo "no package version in crates/zakurad/Cargo.toml" >&2; exit 1; }
# The state database format this build writes: the major and patch versions, and the minor
# version of the yugen build, or of the ycash build where the tree has no yugen one
# (crates/zakura-state/src/constants.rs).
constants="$root/crates/zakura-state/src/constants.rs"
format=$(awk '
  /^const DATABASE_FORMAT_VERSION: u64 = [0-9]+;/ { major = $NF }
  /^const DATABASE_FORMAT_PATCH_VERSION: u64 = [0-9]+;/ { patch = $NF }
  ycash && /^const DATABASE_FORMAT_MINOR_VERSION: u64 = [0-9]+;/ { yminor = $NF }
  yugen && /^const DATABASE_FORMAT_MINOR_VERSION: u64 = [0-9]+;/ { gminor = $NF }
  { ycash = ($0 == "#[cfg(feature = \"ycash\")]"); yugen = ($0 == "#[cfg(feature = \"yugen\")]") }
  END { minor = (gminor != "") ? gminor : yminor
        gsub(";", "", major); gsub(";", "", minor); gsub(";", "", patch)
        if (major != "" && minor != "" && patch != "") print major "." minor "." patch }
' "$constants")
[ -n "$format" ] || { echo "no state database format version in $constants" >&2; exit 1; }
cat > "$work/$name/README.txt" <<TXT
koganyd ${tag} (${platform})
=================================

koganyd is Kogany, a Ycash full node in Rust: the Ycash developers' fork of Zakura (a Zcash
full node, Zebra lineage), built with the \`ycash\` and \`yugen\` features. It follows Ycash mainnet, the
Ycash testnets (fast, slow and legacy profiles) and Ycash regtest, and enforces the vault network upgrade, the
Ycash Yellowback (YED) rule module and the Yugen shielded pool. Source: https://github.com/boyfromcave/kogany at ${commit}.

PRE-RELEASE. This is a beta for the Ycash testnets. kogany is not yet a qualified Ycash node
line (kogany plan K-19): do not run it for funds on mainnet, and expect breaking changes and
resyncs between pre-releases. Report problems at https://github.com/boyfromcave/kogany/issues.

Runtime: ${runtime}.

Ports (crates/zakura-chain/src/parameters/ycash.rs)
  network                                       config network =   P2P     RPC
  Ycash mainnet                                 "Mainnet"          8833    8832
  Ycash testnet, fast profile (testnet-yb-fast) "Testnet"          18833   18832
  Ycash testnet, slow profile                   "TestnetSlow"      18933   18932
  Ycash testnet, legacy profile                 "TestnetLegacy"    19033   19032
kogany never uses Zcash's ports. The RPC server is off until [rpc] listen_addr is set.
No testnet peer is built in: name one in initial_testnet_peers. The seeds:
  fast   fastnet-seed.ycash.team:18833
  slow   slownet-seed.ycash.team:18933
  legacy legacy-seed.ycash.team:19033

Wallet: koganyd has none. Its wallet is yewd, in yewd_${tag}_${platform}.tar.gz of this
release: yewd runs in front of koganyd and answers ycashd's wallet RPCs (its README.txt).

macOS: the binaries are not notarized. Before the first run of a browser download, clear the
quarantine flag: xattr -dr com.apple.quarantine <this directory>

Getting started
  ./koganyd --version                      # the package version and commit, ${pkgver}+kogany.g${commit:0:12};
                                           # the P2P user agent carries the release name (/koganyd:${tag#v}/)
  ./koganyd generate -o kogany.toml        # the default (mainnet) config; default_config_ycash.toml is the same skeleton
  ./koganyd start                          # Ycash mainnet

Testnet (fast profile): write testnet.toml with

  [network]
  network = "Testnet"
  listen_addr = "[::]"
  initial_testnet_peers = ["fastnet-seed.ycash.team:18833"]

  [rpc]
  listen_addr = "127.0.0.1:18832"

and run: ./koganyd -c testnet.toml start
For the slow or legacy profile set network = "TestnetSlow" or "TestnetLegacy", its seed and its
RPC port (kogany README.md "Ports" and "Networks and identifiers").

Upgrading from an earlier pre-release: stop the old koganyd, put this one in its place and start
it with the same configuration. This koganyd writes state database format ${format}. Its first
start on a database in an older format upgrades it in place, once (a format step takes about a
minute or two on mainnet). The node serves no RPC until it is done, and an interrupted start
continues where it stopped. The upgrade is one-way. The "Upgrading" section of kogany's
README.md and "What an operator must know" in docs/kogany.md have the rest.

Sapling payouts: a coinbase that pays a Sapling address (getcoinbasetemplatefor with a ys1...
address, or a Sapling mining.miner_address) needs sapling-output.params (3,592,860 bytes), the
file ycashd uses. koganyd reads it once at start from mining.sapling_output_params or, when that
is unset, from ycashd's parameter directory (~/.zcash-params on Linux,
~/Library/Application Support/ZcashParams on macOS), and checks its SHA-256. The file is in the
zcash-params-v1 release of https://github.com/boyfromcave/ycash-infra and is what ycashd's
fetch-params installs. Without it the node runs, pays transparent and post-quantum addresses,
and refuses a Sapling payout (docs/kogany.md "The Sapling output parameters").

Environment overrides use the ZAKURA_ prefix, e.g. ZAKURA_NETWORK__NETWORK=Testnet.
State lives in ~/.cache/kogany on Linux and ~/Library/Caches/kogany on macOS. The RPC cookie:
  mainnet            ~/.cache/kogany/.cookie             (macOS ~/Library/Caches/kogany/.cookie)
  test networks      ~/.cache/kogany/<network>/.cookie   (macOS ~/Library/Caches/kogany/<network>/.cookie)
                     <network> is the lowercase network name, e.g. ~/.cache/kogany/testnet/.cookie

RPCs: the stock Ycash RPCs, the vault primitive's set_* and vault_* RPCs and the Yellowback
yed_* RPCs, at rpcversion 15 (doc/ in the source tree has the contracts).

Licence: MIT or Apache-2.0, at your option (LICENSE-MIT, LICENSE-APACHE).
TXT
tar -czf "$out/$name.tar.gz" -C "$work" "$name"
tar -tzf "$out/$name.tar.gz"
