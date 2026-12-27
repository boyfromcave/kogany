#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
"""The yew commit a koganyd pre-release builds yewd from (kogany-release.yml, the guard job).

  kogany-release-yew-pin.py <releases dir> <tag> <kogany commit> [--dry-run] [--yew-rev <commit>]

<releases dir> holds the workspace's release trains (releases/v*.yaml of boyfromcave/yellowback: one
file per release, every component at one commit). The train whose `kogany.tag` is <tag> names the yew
commit, `yew.commit`. A publishing run takes it from there and from nowhere else, and is refused
unless exactly one train names the tag, its `kogany.commit` is <kogany commit> and its `yew.commit` is
a full commit id (a skeleton train still says `placeholder`).

A dry run (--dry-run) is made before the train is filled in: --yew-rev names the commit to build
then, and without it the train's is used; a train naming another kogany commit is only reported.

Prints `yew_rev=<40 hex>` and `train=<file name or none>`, the lines the guard job appends to
GITHUB_OUTPUT; notes go to stderr. Exit 1 with a message when the commit cannot be named.
Standard library only.
"""
import argparse
import glob
import os
import re
import sys

COMMIT = re.compile(r"^[0-9a-f]{40}$")


def parse_flat(text):
    """A train file: unindented `section:` lines, two-space `key: value` fields, `# comment`s."""
    train, section = {}, None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        m = re.match(r"^([A-Za-z0-9_-]+):$", line)
        if m:
            section = train.setdefault(m.group(1), {})
            continue
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*(\S.*)$", line)
        if m and section is not None:
            section[m.group(1)] = m.group(2).strip()
            continue
        raise ValueError("unexpected line %r" % raw)
    return train


def trains_naming(releases, tag):
    """(file name, train) of every train in `releases` whose kogany.tag is `tag`."""
    found = []
    for path in sorted(glob.glob(os.path.join(releases, "v*.yaml"))):
        with open(path, encoding="utf-8") as f:
            try:
                train = parse_flat(f.read())
            except ValueError as e:
                raise ValueError("%s: %s" % (os.path.basename(path), e))
        if train.get("kogany", {}).get("tag") == tag:
            found.append((os.path.basename(path), train))
    return found


def yew_pin(releases, tag, kogany_commit, dry_run=False, yew_rev=None):
    """(yew commit, train file name or None, notes). Raises ValueError when it cannot be named."""
    notes = []
    if yew_rev is not None:
        if not dry_run:
            raise ValueError("--yew-rev is for a dry run: a publishing run reads the release train")
        if not COMMIT.match(yew_rev):
            raise ValueError("--yew-rev %r is not a full commit id (40 lowercase hex digits)" % yew_rev)
    found = trains_naming(releases, tag)
    if len(found) > 1:
        raise ValueError("%d trains name kogany tag %s: %s" % (len(found), tag, ", ".join(n for n, _ in found)))
    if not found:
        if yew_rev is not None:
            notes.append("no release train names kogany tag %s; building the given yew commit" % tag)
            return yew_rev, None, notes
        raise ValueError("no release train names kogany tag %s (releases/v*.yaml, kogany.tag)" % tag)
    name, train = found[0]
    train_kogany = train.get("kogany", {}).get("commit", "")
    train_yew = train.get("yew", {}).get("commit", "")
    if train_kogany != kogany_commit:
        text = "%s names kogany commit %s, this run builds %s" % (name, train_kogany or "(none)", kogany_commit)
        if not dry_run:
            raise ValueError(text)
        notes.append(text)
    if yew_rev is not None:
        if COMMIT.match(train_yew) and train_yew != yew_rev:
            notes.append("%s names yew commit %s; building the given %s" % (name, train_yew, yew_rev))
        return yew_rev, name, notes
    if not COMMIT.match(train_yew):
        raise ValueError("%s: yew.commit is %r, not a full commit id%s"
                         % (name, train_yew, " (a dry run can name one: the yew_rev input)" if dry_run else ""))
    return train_yew, name, notes


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("releases")
    ap.add_argument("tag")
    ap.add_argument("kogany_commit")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--yew-rev")
    args = ap.parse_args(argv)
    if not os.path.isdir(args.releases):
        sys.exit("%s is not a directory" % args.releases)
    try:
        rev, name, notes = yew_pin(args.releases, args.tag, args.kogany_commit, args.dry_run, args.yew_rev or None)
    except ValueError as e:
        sys.exit("yew pin: %s" % e)
    for note in notes:
        print("note: %s" % note, file=sys.stderr)
    print("yew_rev=%s" % rev)
    print("train=%s" % (name or "none"))


if __name__ == "__main__":
    main()
