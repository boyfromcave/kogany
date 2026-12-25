#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""Compare kogany's Vault chain parameters with a C++ line's (audit leg (d)), and guard a release.

  qa/kogany_vault_params.py compare KOGANY.json CXX.json
  qa/kogany_vault_params.py release TAG [--root DIR | --params KOGANY.json]

KOGANY.json is the output of
`cargo run -p zakura-chain --features ycash --example kogany_vault_params`; CXX.json is ycash6's
(or ycash-dd's) `qa/yellowback-vault-params.py extract`. Every key kogany prints must be present in
CXX.json with the same value. Of the C++ document's other keys, those named in `REQUIRED_KEYS`
(`ydf_mandate_end_height`, the cut gate of beta3 item 5) must be printed by kogany too: one kogany
lacks is a difference. The rest (the protocol version, the Falcon height, the set maturity, the
branch ids, the shadow split, the YED columns) are not kogany's yet and are listed as "not
compared". ycash6's own `compare` is strict on both key sets, so it cannot take a kogany document.

The PQREADY keys (`pqready_activation_height`, `pqready_branch_id`) are compared like Vault's:
ycash6's extractor prints them (its `network_params`), so `PENDING_CXX_KEYS` is empty and a C++
document without them is a difference. The pinned ycash6 revision of the audit leg
(`YCASH6_REV`, kogany-audit.yml) must be one whose extractor prints them.

The PQ coinbase rule's two heights (`pq_coinbase_step1_height`, `pq_coinbase_step2_height`: ycash6
`consensus.nPQCoinbaseHeight` and `consensus.nPQCoinbaseOnlyHeight`, `"NO_ACTIVATION_HEIGHT"` where
a network sets none) are compared the same way: the pinned ycash6 extractor prints both, per
network, so a C++ document without them is a difference.

The Sapling no-deposit height (`sapling_no_deposit_height`: ycash6
`consensus.nSaplingNoDepositHeight`) and the Bonsai height (`pq_bonsai_height`: ycash6
`consensus.pqBonsaiHeight`) are line-optional (`LINE_OPTIONAL_KEYS`, as ycash6's
`LINE_OPTIONAL`): compared where the C++ document has it (ycash6 prints it), "not compared" where
it does not (ycash-dd, the v4.5.0 line, has neither rule). The first-use height and the peer version
of the post-quantum features (`pq_features_use_height`, `pq_features_protocol_version`) are compared
with both lines.

`release TAG` is the release guard of `kogany-release.yml` (ycash6's rule R9, `release_problems`
and `r9_applies` in its `qa/yellowback-vault-params.py`): a `-ycash.rcN` or final tag, and a
`-ycash.betaN` tag from v1.8.0-ycash.beta3 on, is refused while testnet-yb-fast's YDF mandate end
is unset or still the provisional 600,000 the tree carries until the release-candidate cut. The
fast testnet runs betas, so a beta that kept the provisional value would never end the mandate
there; v1.8.0-ycash.beta1 and -beta2 predate the value and still pass. From v1.9.0-ycash.beta7 on
`release` also applies ycash6's R12: testnet-yb-fast names the first-use height of the post-quantum
features, above 536,224, and their peer protocol version 270400; mainnet names neither, and no Bonsai
height (`PARAMS_SOURCE`; the shadow forks have no constant of their own). Wherever R9 binds, `release`
also applies R10 under `--root`: doc/release-notes/TAG.md exists and holds no placeholder (`NOTES_PLACEHOLDERS`). The height is read from the source
(`mandate_end::TESTNET_FAST` in `YDF_SOURCE`, under `--root`, default `.`) or, with `--params`,
from an extractor document.

Exit 0 when equal (or the tag may be cut), 1 on a difference (or a refused tag), 2 on a usage or
parse error. Python 3 standard library only.
"""

import argparse
import json
import os
import re
import sys

# The C++ keys kogany must print as well (the last component of a flattened key): a key ycash6
# prints and kogany lacks fails the comparison instead of being "not compared".
# The PQ coinbase peer minimum (pqready plan RC-3) is one: both lines print it.
# So are the first-use height and the peer version of the post-quantum features.
REQUIRED_KEYS = ("ydf_mandate_end_height", "pq_peer_min_protocol_version", "pq_peer_min_protocol_version_height",
                 "pq_features_use_height", "pq_features_protocol_version")

# The keys kogany prints that a C++ extractor may not print yet: compared when the C++ document has
# them, "not compared" when it does not. ycash6 prints the PQREADY slot's height and branch id and,
# since its pq/coinbase branch (5015acd59), the PQ coinbase rule's two step heights
# (`pq_coinbase_step1_height`, `pq_coinbase_step2_height`), so none is here. A new kogany key goes
# here only until the pinned ycash6 extractor prints it.
PENDING_CXX_KEYS = ()

# The keys only some lines carry (ycash6 qa/yellowback-vault-params.py `LINE_OPTIONAL`): compared
# when the C++ document has them, "not compared" when it does not. The Sapling no-deposit height
# W is ycash6's and kogany's; ycash-dd has no such rule. Bonsai's height likewise.
LINE_OPTIONAL_KEYS = ("sapling_no_deposit_height", "pq_bonsai_height")

# testnet-yb-fast's mandate end in kogany (beta3 item 5, B3-D4), and the provisional value the tree
# carries until the release-candidate cut (ycash6 qa/yellowback-vault-params.py, the same name).
YDF_SOURCE = "crates/zakura-chain/src/parameters/ycash/ydf.rs"
FAST_YDF_CONSTANT = "mandate_end::TESTNET_FAST"
PROVISIONAL_FAST_YDF_MANDATE_END_HEIGHT = 600000
# The first beta R9 binds (ycash6's R9_BETA_FROM is 6.22.0-beta3, the same cut): (X, Y, Z, N) of
# vX.Y.Z-ycash.betaN.
R9_BETA_FROM = (1, 8, 0, 3)
BETA_TAG = re.compile(r"^v([0-9]+)\.([0-9]+)\.([0-9]+)-ycash\.beta([1-9][0-9]*)(?:\.[0-9]+)?\Z")

# R12 (ycash6's rule of the same name): the first release with the post-quantum features' first-use height,
# (X, Y, Z, build) with build as ycash6 counts it (betaN: N; rcN: 25 + N; a release: 50 + N), the height it
# must be above (the fast testnet's Sapling no-deposit height) and the peer version.
PARAMS_SOURCE = "crates/zakura-chain/src/parameters/ycash.rs"
R12_FROM = (1, 9, 0, 7)
PQ_FEATURES_USE_HEIGHT_ABOVE = 536224
PQ_FEATURES_PROTOCOL_VERSION = 270400
RELEASE_NUMBERS = re.compile(r"^v([0-9]+)\.([0-9]+)\.([0-9]+)-ycash\.(beta|rc)?([0-9]+)(?:\.[0-9]+)?\Z")

# R10 (ycash6's rule of the same name; the beta3 cut): the notes the release publishes
# (doc/release-notes/<tag>.md, which kogany-release.yml passes to `gh release create`) exist and hold
# no placeholder. Binds wherever R9 does; read under --root (not with --params).
NOTES_FILE = "doc/release-notes/%s.md"
NOTES_PLACEHOLDERS = ("set at the release candidate", "<HEIGHT", "<YEW COMMIT", "<H_END>", "TO CONFIRM",
                      "placeholder", "TBD")

STAGES = ("beta", "rc", "final")
# kogany's release tags (.github/README-kogany.md, "Cutting a pre-release"); a pre-release may carry a
# point release's `.<m>` (v1.8.0-ycash.beta6.1).
TAG_PATTERN = re.compile(r"^v[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}-ycash\.(?:(beta|rc)[0-9]{1,5}(?:\.[0-9]{1,5})?|[0-9]{1,5})$")


def flatten(doc, prefix=""):
    for key, value in sorted(doc.items()):
        if isinstance(value, dict):
            yield from flatten(value, prefix + key + ".")
        else:
            yield prefix + key, value


def compare(kogany, cxx):
    """(differences, not compared): kogany's keys against the C++ document's."""
    ours, theirs = dict(flatten(kogany)), dict(flatten(cxx))
    if not ours:
        raise ValueError("the kogany document has no keys")
    bad = []
    skipped = []
    for key, value in sorted(ours.items()):
        if key not in theirs:
            if key.rsplit(".", 1)[-1] in PENDING_CXX_KEYS + LINE_OPTIONAL_KEYS:
                skipped.append(key)
            else:
                bad.append("%s: %r on kogany, missing on the C++ line" % (key, value))
        elif theirs[key] != value:
            bad.append("%s: %r != %r" % (key, value, theirs[key]))
    for key in sorted(set(theirs) - set(ours)):
        if key.rsplit(".", 1)[-1] in REQUIRED_KEYS:
            bad.append("%s: %r on the C++ line, missing on kogany" % (key, theirs[key]))
        else:
            skipped.append(key)
    return bad, sorted(skipped)


def stage_of(tag):
    """The release stage of a kogany tag (`beta`, `rc` or `final`), or None for any other text."""
    m = TAG_PATTERN.match(tag)
    if m is None:
        return None
    return m.group(1) or "final"


def fast_ydf_end_from_source(text):
    """`mandate_end::TESTNET_FAST`'s height in ydf.rs: exactly one definition, else ValueError."""
    found = re.findall(r"\bpub const TESTNET_FAST: Height = Height\(([0-9_]+)\);", text)
    if len(found) != 1:
        raise ValueError("%s: expected one `pub const TESTNET_FAST: Height = Height(N);`, found %d"
                         % (YDF_SOURCE, len(found)))
    return int(found[0].replace("_", ""))


def fast_ydf_end_from_params(doc):
    """test.fast.ydf_mandate_end_height of an extractor document (None when absent)."""
    return doc.get("test", {}).get("fast", {}).get("ydf_mandate_end_height")


def r9_applies(stage, tag=None):
    """Whether R9 binds a tag at STAGE named TAG (ycash6's `r9_applies`): always on an rc or a final
    tag; on a beta from R9_BETA_FROM on, and on a beta whose tag is not given or not of the
    vX.Y.Z-ycash.betaN shape (the strictest reading: only a beta older than R9_BETA_FROM is exempt)."""
    if stage != "beta":
        return True
    m = BETA_TAG.match(tag or "")
    if not m:
        return True
    return tuple(int(g) for g in m.groups()) >= R9_BETA_FROM


def release_problems(fast_ydf_end, stage, tag=None):
    """Why a tag of STAGE, named TAG when known, may not be cut with this fast-testnet mandate end
    (ycash6's R9)."""
    if stage not in STAGES:
        raise ValueError("unknown release stage %r" % (stage,))
    if not r9_applies(stage, tag):
        return []
    if not isinstance(fast_ydf_end, int) or isinstance(fast_ydf_end, bool) or fast_ydf_end <= 0:
        return ["R9: testnet-yb-fast's YDF mandate end (%s) is unset" % FAST_YDF_CONSTANT]
    if fast_ydf_end == PROVISIONAL_FAST_YDF_MANDATE_END_HEIGHT:
        return ["R9: testnet-yb-fast's YDF mandate end (%s) is still the provisional %d; set it at the "
                "release-candidate cut (the fast-testnet tip plus 400 blocks), the same value as ycash6's"
                % (FAST_YDF_CONSTANT, PROVISIONAL_FAST_YDF_MANDATE_END_HEIGHT)]
    return []


def r12_applies(tag):
    """Whether R12 binds TAG: from R12_FROM on, and any text that is not a release tag."""
    m = RELEASE_NUMBERS.match(tag or "")
    if not m:
        return True
    build = {"beta": 0, "rc": 25, None: 50}[m.group(4)] + int(m.group(5))
    return tuple(int(g) for g in m.groups()[:3]) + (build,) >= R12_FROM


def pq_features_from_source(text):
    """{constant: value} of the post-quantum features' constants in ycash.rs, None for a height that is not
    set: exactly one definition of each, else ValueError."""
    out = {}
    for name, kind in (("PQ_BONSAI", "h"), ("PQ_FEATURES_USE_HEIGHT", "h"), ("PQ_FEATURES_PROTOCOL_VERSION", "v"),
                       ("PQ_FEATURES_USE_HEIGHT_FAST", "h"), ("PQ_FEATURES_PROTOCOL_VERSION_FAST", "v")):
        shape = r"Option<Height> = (?:None|Some\(Height\(([0-9_]+)\)\))" if kind == "h" else r"u32 = ([0-9_]+)"
        found = re.findall(r"^ *pub const %s: %s;" % (name, shape), text, flags=re.M)
        if len(found) != 1:
            raise ValueError("%s: expected one definition of %s, found %d" % (PARAMS_SOURCE, name, len(found)))
        out[name] = int(found[0].replace("_", "")) if found[0] else None
    return out


def pq_features_from_params(doc):
    """The same values from an extractor document."""
    main, fast = doc.get("main", {}), doc.get("test", {}).get("fast", {})
    bonsai = main.get("pq_bonsai_height")
    return {"PQ_BONSAI": None if bonsai == "NO_ACTIVATION_HEIGHT" else bonsai,
            "PQ_FEATURES_USE_HEIGHT": main.get("pq_features_use_height") or None,
            "PQ_FEATURES_PROTOCOL_VERSION": main.get("pq_features_protocol_version", 0),
            "PQ_FEATURES_USE_HEIGHT_FAST": fast.get("pq_features_use_height") or None,
            "PQ_FEATURES_PROTOCOL_VERSION_FAST": fast.get("pq_features_protocol_version")}


def pq_features_problems(values, tag):
    """R12: why TAG may not be cut with these values (pq_features_from_source)."""
    if not r12_applies(tag):
        return []
    use, version = values["PQ_FEATURES_USE_HEIGHT_FAST"], values["PQ_FEATURES_PROTOCOL_VERSION_FAST"]
    problems = []
    if not use:
        problems.append("R12: testnet-yb-fast's first-use height of the post-quantum features "
                        "(PQ_FEATURES_USE_HEIGHT_FAST) is unset; set it at the release cut, the same value as ycash6's")
    elif use <= PQ_FEATURES_USE_HEIGHT_ABOVE:
        problems.append("R12: testnet-yb-fast's first-use height of the post-quantum features "
                        "(PQ_FEATURES_USE_HEIGHT_FAST) must be above %d (got %d)" % (PQ_FEATURES_USE_HEIGHT_ABOVE, use))
    if version != PQ_FEATURES_PROTOCOL_VERSION:
        problems.append("R12: testnet-yb-fast's peer protocol version of the post-quantum features "
                        "(PQ_FEATURES_PROTOCOL_VERSION_FAST) must be %d (got %r)" % (PQ_FEATURES_PROTOCOL_VERSION, version))
    for name in ("PQ_BONSAI", "PQ_FEATURES_USE_HEIGHT", "PQ_FEATURES_PROTOCOL_VERSION"):
        if values[name]:
            problems.append("R12: mainnet must not name %s (got %r)" % (name, values[name]))
    return problems


def notes_problems(text, where):
    """R10: the release notes WHERE (TEXT, or None when the file is missing) exist and hold no placeholder."""
    if text is None:
        return ["R10: no release notes: %s is missing (the release would carry the workflow's built-in notes)" % where]
    if not text.strip():
        return ["R10: the release notes %s are empty" % where]
    return ["R10: %s line %d still holds the placeholder %r" % (where, n, marker)
            for n, line in enumerate(text.splitlines(), 1) for marker in NOTES_PLACEHOLDERS if marker in line]


def release(args):
    stage = stage_of(args.tag)
    if stage is None:
        print("kogany_vault_params: %r is not a kogany release tag (v<X.Y.Z>-ycash.<beta|rc><n>)" % args.tag,
              file=sys.stderr)
        return 2
    features = {}
    try:
        if args.params:
            with open(args.params, encoding="utf-8") as f:
                doc = json.load(f)
            end, features = fast_ydf_end_from_params(doc), pq_features_from_params(doc)
        else:
            with open(os.path.join(args.root, YDF_SOURCE), encoding="utf-8") as f:
                end = fast_ydf_end_from_source(f.read())
            if r12_applies(args.tag):
                with open(os.path.join(args.root, PARAMS_SOURCE), encoding="utf-8") as f:
                    features = pq_features_from_source(f.read())
    except (OSError, ValueError) as exc:
        print("kogany_vault_params: %s" % exc, file=sys.stderr)
        return 2
    problems = release_problems(end, stage, args.tag) + pq_features_problems(features, args.tag)
    if not args.params and r9_applies(stage, args.tag):
        where = NOTES_FILE % args.tag
        try:
            with open(os.path.join(args.root, where), encoding="utf-8") as f:
                text = f.read()
        except FileNotFoundError:
            text = None
        problems += notes_problems(text, where)
    for line in problems:
        print("REFUSED %s: %s" % (args.tag, line))
    if problems:
        return 1
    print("%s (%s): testnet-yb-fast's YDF mandate end is %s; the tag may be cut" % (args.tag, stage, end))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    cp = sub.add_parser("compare")
    cp.add_argument("kogany")
    cp.add_argument("cxx")
    rp = sub.add_parser("release")
    rp.add_argument("tag")
    src = rp.add_mutually_exclusive_group()
    src.add_argument("--root", default=".", help="the kogany tree whose %s is read (default .)" % YDF_SOURCE)
    src.add_argument("--params", help="an extractor document to read test.fast.ydf_mandate_end_height from")
    args = parser.parse_args(argv)
    if args.cmd == "release":
        return release(args)
    try:
        with open(args.kogany, encoding="utf-8") as fa, open(args.cxx, encoding="utf-8") as fb:
            kogany, cxx = json.load(fa), json.load(fb)
        bad, skipped = compare(kogany, cxx)
    except (OSError, ValueError) as exc:
        print("kogany_vault_params: %s" % exc, file=sys.stderr)
        return 2
    for key in skipped:
        print("not compared %s" % key)
    for line in bad:
        print("DIFFERENT %s" % line)
    if bad:
        return 1
    print("Vault chain parameters identical on kogany and the C++ line")
    return 0


if __name__ == "__main__":
    sys.exit(main())
