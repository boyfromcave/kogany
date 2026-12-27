#!/usr/bin/env bash
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
#
# The yewd part of a koganyd pre-release's file set (kogany-release.yml, before a release is
# published and in a dry run; run locally after kogany-release-package-yewd.sh):
#   kogany-release-check-yewd.sh <tag> <dist dir> [<platform> ...]
# For every platform (default: the three the release builds) <dist dir> holds
# yewd_<tag>_<platform>.tar.gz and its SBOM, the tarball holds exactly yewd, yewd-signer, README.txt
# and LICENSE, and SHA256SUMS lists both files with their hashes. The tarball of the platform this
# runs on is unpacked and `yewd --version` and `yewd-signer --version` must answer. Exit 1 otherwise.
set -euo pipefail
tag=$1 dist=$2
shift 2
if [ $# -gt 0 ]; then platforms=("$@"); else platforms=(linux-x86_64 linux-aarch64 macos-aarch64); fi
fail() { echo "::error::$*" >&2; exit 1; }
if command -v sha256sum >/dev/null 2>&1; then sum=(sha256sum); else sum=(shasum -a 256); fi
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) here=linux-x86_64 ;;
  Linux-aarch64) here=linux-aarch64 ;;
  Darwin-arm64) here=macos-aarch64 ;;
  *) here=none ;;
esac
cd "$dist"
[ -f SHA256SUMS ] || fail "no SHA256SUMS in $dist"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
ran=no
for p in "${platforms[@]}"; do
  name="yewd_${tag}_${p}"
  for f in "$name.tar.gz" "$name.spdx.json"; do
    [ -s "$f" ] || fail "missing $f"
    listed=$(awk -v f="$f" '$2 == f || $2 == "*" f { print $1 }' SHA256SUMS)
    [ -n "$listed" ] || fail "SHA256SUMS does not list $f"
    actual=$("${sum[@]}" "$f" | awk '{ print $1 }')
    [ "$listed" = "$actual" ] || fail "SHA256SUMS has $listed for $f, the file is $actual"
  done
  want=$(printf '%s\n' "$name/" "$name/LICENSE" "$name/README.txt" "$name/yewd" "$name/yewd-signer")
  got=$(tar -tzf "$name.tar.gz" | LC_ALL=C sort)
  [ "$got" = "$want" ] || fail "$name.tar.gz holds: $(echo "$got" | tr '\n' ' ')"
  if [ "$p" = "$here" ]; then
    tar -xzf "$name.tar.gz" -C "$work"
    v=$("$work/$name/yewd" --version) || fail "$name: yewd --version failed"
    s=$("$work/$name/yewd-signer" --version) || fail "$name: yewd-signer --version failed"
    echo "$v"
    echo "$s"
    [[ "$v" =~ ^yewd\ [0-9]+\.[0-9]+\.[0-9]+ ]] || fail "$name: yewd --version printed '$v'"
    [[ "$s" =~ ^yewd-signer\ [0-9]+\.[0-9]+\.[0-9]+ ]] || fail "$name: yewd-signer --version printed '$s'"
    ran=yes
  fi
  echo "ok $name.tar.gz, $name.spdx.json"
done
# In the release the check runs on Linux x86_64: a set whose binaries were never run does not pass.
[ "$ran" = yes ] || fail "no yewd tarball for this machine ($here) among: ${platforms[*]}"
