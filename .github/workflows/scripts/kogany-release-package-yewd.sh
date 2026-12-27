#!/usr/bin/env bash
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
#
# Packs the yewd tarball of one koganyd pre-release (kogany-release.yml; run locally for a dry run):
#   kogany-release-package-yewd.sh <tag> <platform> <yew checkout> <out dir> [<bin dir>]
# writes <out dir>/yewd_<tag>_<platform>.tar.gz holding yewd_<tag>_<platform>/ with yewd,
# yewd-signer, README.txt and LICENSE (yew's). <tag> is the koganyd tag the wallet is released with;
# <bin dir> holds the two release binaries (default <yew checkout>/yewd/target/release).
set -euo pipefail
tag=$1 platform=$2 yew=$3 out=$4
bindir=${5:-$yew/yewd/target/release}
name="yewd_${tag}_${platform}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/$name" "$out"
install -m 0755 "$bindir/yewd" "$work/$name/yewd"
install -m 0755 "$bindir/yewd-signer" "$work/$name/yewd-signer"
install -m 0644 "$yew/LICENSE" "$work/$name/LICENSE"
commit=$(git -C "$yew" rev-parse HEAD)
toolchain=$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$yew/rust-toolchain.toml" | head -n 1)
[ -n "$toolchain" ] || { echo "no channel in $yew/rust-toolchain.toml" >&2; exit 1; }
case "$platform" in
  linux-*) runtime="Linux with glibc 2.39 or newer (Ubuntu 24.04 or newer)" ;;
  macos-*) runtime="macOS 14 or newer on Apple silicon" ;;
  *) runtime="see yew's yewd/README.md" ;;
esac
cat > "$work/$name/README.txt" <<TXT
yewd for koganyd ${tag} (${platform})
=================================

yewd is the wallet of koganyd. koganyd has no wallet: yewd sits in front of it, answers ycashd's
wallet RPCs by name and JSON shape, and forwards every other call to koganyd, so the pair behaves
as a ycashd with a wallet. yewd-signer holds the seed and signs: yewd starts it as its child, so
keep the two files in one directory (or name the signer with -signerbin).

Source: https://github.com/boyfromcave/yew at ${commit} (yewd/), the yew commit of
this release's train, built with Rust ${toolchain}:
  cargo build --release --locked --manifest-path yewd/Cargo.toml --bin yewd --bin yewd-signer

PRE-RELEASE. A beta for the Ycash testnets, released with koganyd ${tag}; do not use it for
funds on mainnet. Report problems at https://github.com/boyfromcave/yew/issues.

Runtime: ${runtime}.

macOS: the binaries are not signed with an Apple Developer ID and not notarized. macOS marks a
file downloaded with a browser as quarantined and Gatekeeper then refuses to run it. After
unpacking, clear the mark once, in this directory:
  xattr -d com.apple.quarantine yewd yewd-signer
(or, for the whole directory: xattr -dr com.apple.quarantine .). A file fetched with curl or gh
carries no mark, and xattr then answers "No such xattr", which is harmless. Check SHA256SUMS
first (below): clearing the mark turns off Gatekeeper's check of these files.

Running yewd in front of koganyd (fast testnet)

1. koganyd: give its RPC another loopback port and name its cookie directory, in testnet.toml
   beside the [network] section:

     [rpc]
     listen_addr = "127.0.0.1:18831"
     cookie_dir = "/Users/me/Library/Caches/kogany/rpc"    # Linux: /home/me/.cache/kogany/rpc
     # optional: koganyd's chain-tip and mempool streams wake the wallet at once
     indexer_listen_addr = "127.0.0.1:18230"

   Keep cookie authentication on. On mainnet use, for example, 127.0.0.1:8831.

2. Start both, in either order (yewd answers -28, ycashd's warm-up code, until koganyd answers):

     ./koganyd -c testnet.toml start
     ./yewd -testnet -backendrpcport=18831 \\
            -backendrpccookiefile=/Users/me/Library/Caches/kogany/rpc/.cookie \\
            -backendindexer=127.0.0.1:18230

   yewd listens where ycashd would (18832 on the fast testnet, 8832 on mainnet), so ycash-cli and
   other tools written for ycashd talk to it unchanged:

     ycash-cli -testnet -datadir=\$HOME/.yewd getwalletinfo

3. The wallet is created at the first start, in ~/.yewd/testnet-yb-fast/ (~/.yewd/ on mainnet);
   -datadir moves it. Back it up with backupwallet and keep the recovery phrase
   (z_exportwallet writes it).

4. Sapling: a send with a Sapling source or recipient is proved by yewd-signer with the
   parameter files ycashd uses (~/.zcash-params on Linux, ~/Library/Application
   Support/ZcashParams on macOS, or the directory -paramsdir names). Transparent and
   post-quantum sends do not need them.

  ./yewd --version           # yewd <version> (yew-core <version>)
  ./yewd-signer --version    # yewd-signer <version> (protocol <n>, yew-core <version>)
  ./yewd --help              # every option

The options, the restore from a recovery phrase, mining to the wallet and the wallet's limits are
in yewd/README.md of the source ("Running yewd beside koganyd").

Verify the download with the release's SHA256SUMS, which lists this tarball beside koganyd's:
  sha256sum -c SHA256SUMS --ignore-missing        # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
SHA256SUMS is signed (SHA256SUMS.cosign.bundle) and the tarball carries GitHub build provenance
(gh attestation verify ${name}.tar.gz -R boyfromcave/kogany): the release notes have the commands.

Licence: MIT (LICENSE).
TXT
# COPYFILE_DISABLE: macOS tar otherwise adds a ._ entry for every file with an extended attribute.
COPYFILE_DISABLE=1 tar -czf "$out/$name.tar.gz" -C "$work" "$name"
tar -tzf "$out/$name.tar.gz"
