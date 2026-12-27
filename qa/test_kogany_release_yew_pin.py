#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
"""Tests of .github/workflows/scripts/kogany-release-yew-pin.py (the release guard's yew commit)."""
import importlib.util
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", ".github", "workflows", "scripts", "kogany-release-yew-pin.py")
spec = importlib.util.spec_from_file_location("kogany_release_yew_pin", SCRIPT)
pin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pin)

TAG = "v1.9.0-ycash.beta7"
KOGANY, YEW, OTHER = "a" * 40, "b" * 40, "c" * 40


def train(tag=TAG, kogany=KOGANY, yew=YEW):
    return ("# a train\nrelease:\n  version: 6.25.0-beta7\nyew:\n  commit: %s   # note\n"
            "kogany:\n  commit: %s\n  tag: %s\n" % (yew, kogany, tag))


class YewPin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def put(self, name, text):
        with open(os.path.join(self.tmp.name, name), "w", encoding="utf-8") as f:
            f.write(text)

    def pin(self, commit=KOGANY, **kw):
        return pin.yew_pin(self.tmp.name, TAG, commit, **kw)

    def test_publishing_run_reads_the_train(self):
        self.put("v6.25.0-beta6.yaml", train(tag="v1.9.0-ycash.beta6", yew=OTHER))
        self.put("v6.25.0-beta7.yaml", train())
        self.assertEqual(self.pin(), (YEW, "v6.25.0-beta7.yaml", []))

    def test_publishing_run_is_refused(self):
        with self.assertRaisesRegex(ValueError, "no release train names"):
            self.pin()
        self.put("v6.25.0-beta7.yaml", train(yew="placeholder"))
        with self.assertRaisesRegex(ValueError, "not a full commit id"):
            self.pin()
        self.put("v6.25.0-beta7.yaml", train(kogany=OTHER))
        with self.assertRaisesRegex(ValueError, "names kogany commit"):
            self.pin()
        self.put("v6.25.0-beta7.yaml", train())
        with self.assertRaisesRegex(ValueError, "for a dry run"):
            self.pin(yew_rev=YEW)
        self.put("v6.25.1-beta7.yaml", train())
        with self.assertRaisesRegex(ValueError, "2 trains name"):
            self.pin()

    def test_dry_run(self):
        self.assertEqual(self.pin(dry_run=True, yew_rev=OTHER)[:2], (OTHER, None))
        with self.assertRaisesRegex(ValueError, "no release train names"):
            self.pin(dry_run=True)
        with self.assertRaisesRegex(ValueError, "not a full commit id"):
            self.pin(dry_run=True, yew_rev="upgrade/pqready")
        self.put("v6.25.0-beta7.yaml", train(kogany="placeholder", yew="placeholder"))
        with self.assertRaisesRegex(ValueError, "yew_rev input"):
            self.pin(dry_run=True)
        rev, name, notes = self.pin(dry_run=True, yew_rev=OTHER)
        self.assertEqual((rev, name, len(notes)), (OTHER, "v6.25.0-beta7.yaml", 1))
        self.put("v6.25.0-beta7.yaml", train(kogany=OTHER))
        rev, name, notes = self.pin(dry_run=True)
        self.assertEqual((rev, name, len(notes)), (YEW, "v6.25.0-beta7.yaml", 1))

    def test_a_malformed_train_is_an_error(self):
        self.put("v6.25.0-beta7.yaml", "kogany:\n    tag: " + TAG + "\n")
        with self.assertRaisesRegex(ValueError, "unexpected line"):
            self.pin()


if __name__ == "__main__":
    unittest.main()
