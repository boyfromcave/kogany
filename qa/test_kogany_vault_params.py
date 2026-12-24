#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
"""Tests for qa/kogany_vault_params.py (run: python3 -m unittest discover -s qa -p 'test_kogany_*.py')."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kogany_vault_params as vault_params  # noqa: E402


class VaultParamsTest(unittest.TestCase):
    KOGANY = {"main": {"vault_activation_height": "NO_ACTIVATION_HEIGHT"},
              "test": {"fast": {"vault_activation_height": 510400}}}

    def test_kogany_keys_equal_and_the_rest_not_compared(self):
        cxx = {"main": {"vault_activation_height": "NO_ACTIVATION_HEIGHT", "pq_falcon_height": 0},
               "test": {"fast": {"vault_activation_height": 510400}}, "version": {"PROTOCOL_VERSION": 270200}}
        bad, skipped = vault_params.compare(self.KOGANY, cxx)
        self.assertEqual(bad, [])
        self.assertEqual(skipped, ["main.pq_falcon_height", "version.PROTOCOL_VERSION"])

    def test_a_different_height_is_reported(self):
        cxx = {"main": {"vault_activation_height": 3_100_000}, "test": {"fast": {"vault_activation_height": 510400}}}
        bad, _ = vault_params.compare(self.KOGANY, cxx)
        self.assertEqual(len(bad), 1)
        self.assertIn("main.vault_activation_height", bad[0])

    def test_a_missing_key_is_reported(self):
        bad, _ = vault_params.compare(self.KOGANY, {"main": {"vault_activation_height": "NO_ACTIVATION_HEIGHT"}})
        self.assertEqual(len(bad), 1)
        self.assertIn("missing on the C++ line", bad[0])

    def test_pqready_keys_compare_where_the_cxx_line_prints_them(self):
        kogany = {"main": {"vault_activation_height": "NO_ACTIVATION_HEIGHT",
                           "pqready_activation_height": "NO_ACTIVATION_HEIGHT", "pqready_branch_id": "50515231"},
                  "test": {"fast": {"vault_activation_height": 510400, "pqready_activation_height": 510400,
                                    "pqready_branch_id": "50515231"},
                           "slow": {"vault_activation_height": 3_100_000, "pqready_activation_height": 3_100_000,
                                    "pqready_branch_id": "ca64035f"}}}
        # A C++ extractor from before PQREADY: every missing PQREADY key is a difference (they are not pending).
        self.assertNotIn("pqready_activation_height", vault_params.PENDING_CXX_KEYS)
        self.assertNotIn("pqready_branch_id", vault_params.PENDING_CXX_KEYS)
        old = {net: {"vault_activation_height": v["vault_activation_height"]} for net, v in kogany["test"].items()}
        bad, skipped = vault_params.compare(kogany, {"main": {"vault_activation_height": "NO_ACTIVATION_HEIGHT"},
                                                     "test": old})
        self.assertEqual(skipped, [])
        self.assertEqual([b.split(":")[0] for b in bad],
                         ["main.pqready_activation_height", "main.pqready_branch_id",
                          "test.fast.pqready_activation_height", "test.fast.pqready_branch_id",
                          "test.slow.pqready_activation_height", "test.slow.pqready_branch_id"])
        for b in bad:
            self.assertIn("missing on the C++ line", b)
        # One that prints them: equal values pass, a different height or id is a difference.
        cxx = json.loads(json.dumps(kogany))
        self.assertEqual(vault_params.compare(kogany, cxx), ([], []))
        cxx["test"]["fast"]["pqready_activation_height"] = 510_300
        cxx["test"]["slow"]["pqready_branch_id"] = "50515231"
        bad, skipped = vault_params.compare(kogany, cxx)
        self.assertEqual(skipped, [])
        self.assertEqual(len(bad), 2)
        self.assertIn("test.fast.pqready_activation_height: 510400 != 510300", bad[0])
        self.assertIn("test.slow.pqready_branch_id", bad[1])

    def test_pq_coinbase_step_heights_are_compared(self):
        self.assertEqual(vault_params.PENDING_CXX_KEYS, ())
        kogany = {"main": {"vault_activation_height": "NO_ACTIVATION_HEIGHT",
                           "pq_coinbase_step1_height": "NO_ACTIVATION_HEIGHT",
                           "pq_coinbase_step2_height": "NO_ACTIVATION_HEIGHT"},
                  "test": {"fast": {"vault_activation_height": 510400, "pq_coinbase_step1_height": 600000,
                                    "pq_coinbase_step2_height": 700000}}}
        # A C++ extractor that does not print them: each missing key is a difference.
        cxx = {"main": {"vault_activation_height": "NO_ACTIVATION_HEIGHT"},
               "test": {"fast": {"vault_activation_height": 510400}}}
        bad, skipped = vault_params.compare(kogany, cxx)
        self.assertEqual(skipped, [])
        self.assertEqual(len(bad), 4)
        for b in bad:
            self.assertIn("missing on the C++ line", b)
        # One that prints them: equal values pass, a different height is a difference.
        cxx = json.loads(json.dumps(kogany))
        self.assertEqual(vault_params.compare(kogany, cxx), ([], []))
        cxx["test"]["fast"]["pq_coinbase_step2_height"] = 700001
        cxx["main"]["pq_coinbase_step1_height"] = 5
        bad, skipped = vault_params.compare(kogany, cxx)
        self.assertEqual(skipped, [])
        self.assertEqual(len(bad), 2)
        self.assertIn("main.pq_coinbase_step1_height", bad[0])
        self.assertIn("test.fast.pq_coinbase_step2_height: 700000 != 700001", bad[1])

    def test_sapling_no_deposit_height_is_line_optional(self):
        kogany = {"main": {"sapling_no_deposit_height": "NO_ACTIVATION_HEIGHT"},
                  "test": {"fast": {"sapling_no_deposit_height": 536224}}}
        # A C++ extractor that does not print it (ycash-dd): "not compared", never a difference.
        bad, skipped = vault_params.compare(kogany, {"main": {}, "test": {"fast": {}}})
        self.assertEqual(bad, [])
        self.assertEqual(skipped, ["main.sapling_no_deposit_height",
                                   "test.fast.sapling_no_deposit_height"])
        # One that prints it (ycash6): compared.
        cxx = json.loads(json.dumps(kogany))
        self.assertEqual(vault_params.compare(kogany, cxx), ([], []))
        cxx["test"]["fast"]["sapling_no_deposit_height"] = "NO_ACTIVATION_HEIGHT"
        bad, skipped = vault_params.compare(kogany, cxx)
        self.assertEqual(len(bad), 1)
        self.assertIn("test.fast.sapling_no_deposit_height: 536224 != 'NO_ACTIVATION_HEIGHT'", bad[0])

    def test_pq_features_keys(self):
        fast = {"pq_bonsai_height": "NO_ACTIVATION_HEIGHT", "pq_features_use_height": 0,
                "pq_features_protocol_version": 270400}
        kogany = {"test": {"fast": fast}}
        self.assertEqual(vault_params.compare(kogany, json.loads(json.dumps(kogany))), ([], []))
        # ycash-dd: no Bonsai height; the other two are asked of every line, on both sides.
        dd = {"test": {"fast": {k: v for k, v in fast.items() if k != "pq_bonsai_height"}}}
        self.assertEqual(vault_params.compare(kogany, dd), ([], ["test.fast.pq_bonsai_height"]))
        for key in ("pq_features_use_height", "pq_features_protocol_version"):
            without = {"test": {"fast": {k: v for k, v in fast.items() if k != key}}}
            self.assertIn("missing on the C++ line", vault_params.compare(kogany, without)[0][0])
            self.assertIn("missing on kogany", vault_params.compare(without, kogany)[0][0])
        for key in fast:
            other = {"test": {"fast": dict(fast, **{key: 540000})}}
            self.assertEqual(len(vault_params.compare(kogany, other)[0]), 1, key)

    def test_main_exit_codes(self):
        d = tempfile.mkdtemp()
        a, b = os.path.join(d, "a.json"), os.path.join(d, "b.json")
        with open(a, "w") as f:
            json.dump(self.KOGANY, f)
        with open(b, "w") as f:
            json.dump(self.KOGANY, f)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(vault_params.main(["compare", a, b]), 0)
            with open(b, "w") as f:
                json.dump({}, f)
            self.assertEqual(vault_params.main(["compare", a, b]), 1)

    def test_a_ydf_mandate_end_kogany_lacks_fails(self):
        # beta3 item 5's cut gate: ycash6 prints the key, so kogany must, for every network.
        cxx = {"main": {"vault_activation_height": "NO_ACTIVATION_HEIGHT", "ydf_mandate_end_height": 2_275_000},
               "test": {"fast": {"vault_activation_height": 510400, "ydf_mandate_end_height": 600_000}}}
        bad, skipped = vault_params.compare(self.KOGANY, cxx)
        self.assertEqual(skipped, [])
        self.assertEqual(len(bad), 2)
        self.assertTrue(all("missing on kogany" in b for b in bad), bad)
        self.assertIn("test.fast.ydf_mandate_end_height", bad[1])

    def test_a_different_fast_ydf_mandate_end_is_reported(self):
        kogany = {"test": {"fast": {"ydf_mandate_end_height": 512_345}}}
        bad, _ = vault_params.compare(kogany, {"test": {"fast": {"ydf_mandate_end_height": 512_346}}})
        self.assertEqual(bad, ["test.fast.ydf_mandate_end_height: 512345 != 512346"])

    def test_the_real_extractor_shape_compares(self):
        both = {"main": {"vault_activation_height": "NO_ACTIVATION_HEIGHT", "ydf_mandate_end_height": 2_275_000},
                "regtest": {"vault_activation_height": "NO_ACTIVATION_HEIGHT", "ydf_mandate_end_height": 5},
                "test": {s: {"vault_activation_height": "NO_ACTIVATION_HEIGHT", "ydf_mandate_end_height": 2_275_000}
                         for s in ("legacy", "slow")}}
        both["test"]["fast"] = {"vault_activation_height": 510400, "ydf_mandate_end_height": 600_000}
        cxx = json.loads(json.dumps(both))
        cxx["test"]["slow"]["shadow_split_height"] = 3_079_999
        bad, skipped = vault_params.compare(both, cxx)
        self.assertEqual(bad, [])
        self.assertEqual(skipped, ["test.slow.shadow_split_height"])


class ReleaseGuardTest(unittest.TestCase):
    """The rc/final guard on testnet-yb-fast's provisional mandate end (ycash6's R9)."""

    SOURCE = "    pub const TESTNET_FAST: Height = Height(%s);\n"

    def test_stage_of_tags(self):
        self.assertEqual(vault_params.stage_of("v1.8.0-ycash.beta3"), "beta")
        self.assertEqual(vault_params.stage_of("v1.8.0-ycash.rc1"), "rc")
        self.assertEqual(vault_params.stage_of("v1.8.0-ycash.1"), "final")
        self.assertEqual(vault_params.stage_of("v1.8.0-ycash.beta6.1"), "beta")
        self.assertEqual(vault_params.stage_of("v1.8.0-ycash.rc2.1"), "rc")
        for bad in ("v1.8.0", "1.8.0-ycash.rc1", "v1.8.0-ycash.rc", "v1.8.0-ycash.alpha1", "v1.8.0-ycash.rc1 ",
                    "v1.8.0-ycash.beta6.", "v1.8.0-ycash.beta6.1.1", "v1.8.0-ycash.1.1"):
            self.assertIsNone(vault_params.stage_of(bad), bad)

    def test_provisional_height_refuses_rc_and_final(self):
        p = vault_params.PROVISIONAL_FAST_YDF_MANDATE_END_HEIGHT
        self.assertEqual(p, 600_000)
        for stage in ("rc", "final"):
            problems = vault_params.release_problems(p, stage)
            self.assertEqual(len(problems), 1)
            self.assertIn("provisional 600000", problems[0])

    def test_r9_binds_a_beta_from_beta3_on(self):
        # ycash6's R9_BETA_FROM (6.22.0-beta3) and kogany's are the same cut.
        self.assertEqual(vault_params.R9_BETA_FROM, (1, 8, 0, 3))
        p = vault_params.PROVISIONAL_FAST_YDF_MANDATE_END_HEIGHT
        for old in ("v1.8.0-ycash.beta1", "v1.8.0-ycash.beta2", "v1.7.9-ycash.beta9"):
            self.assertFalse(vault_params.r9_applies("beta", old), old)
            self.assertEqual(vault_params.release_problems(p, "beta", old), [], old)
            self.assertEqual(vault_params.release_problems(None, "beta", old), [], old)
        for new in ("v1.8.0-ycash.beta3", "v1.8.0-ycash.beta10", "v1.8.1-ycash.beta1", "v2.0.0-ycash.beta1",
                    "v1.8.0-ycash.beta6.1"):
            self.assertTrue(vault_params.r9_applies("beta", new), new)
            problems = vault_params.release_problems(p, "beta", new)
            self.assertEqual(len(problems), 1, new)
            self.assertIn("provisional 600000", problems[0])
            self.assertIn("unset", vault_params.release_problems(None, "beta", new)[0])
            self.assertEqual(vault_params.release_problems(512_345, "beta", new), [], new)
        # The strictest reading: a beta named by no tag, or by another shape, is bound.
        for unnamed in (None, "", "v1.8.0-ycash.beta02", "1.8.0-ycash.beta1"):
            self.assertTrue(vault_params.r9_applies("beta", unnamed), unnamed)
        self.assertEqual(len(vault_params.release_problems(p, "beta")), 1)
        for stage in ("rc", "final"):
            self.assertTrue(vault_params.r9_applies(stage, "v1.8.0-ycash.beta1"))

    def test_a_set_height_passes_and_an_unset_one_refuses(self):
        self.assertEqual(vault_params.release_problems(512_345, "rc"), [])
        self.assertEqual(vault_params.release_problems(512_345, "final"), [])
        for unset in (None, 0, -1, True, "NO_ACTIVATION_HEIGHT"):
            self.assertIn("unset", vault_params.release_problems(unset, "rc")[0], unset)

    FEATURES = ("pub const PQ_BONSAI: Option<Height> = %s;\n"
                "pub const PQ_FEATURES_USE_HEIGHT: Option<Height> = %s;\n"
                "pub const PQ_FEATURES_PROTOCOL_VERSION: u32 = %s;\n"
                "pub const PQ_FEATURES_USE_HEIGHT_FAST: Option<Height> = %s;\n"
                "pub const PQ_FEATURES_PROTOCOL_VERSION_FAST: u32 = %s;\n")

    def test_r12_binds_from_beta7_on(self):
        for old in ("v1.9.0-ycash.beta6", "v1.9.0-ycash.beta6.1", "v1.8.0-ycash.rc1", "v1.8.0-ycash.1"):
            self.assertFalse(vault_params.r12_applies(old), old)
        for new in ("v1.9.0-ycash.beta7", "v1.9.0-ycash.beta7.1", "v1.9.0-ycash.beta10", "v1.9.0-ycash.rc1",
                    "v1.9.0-ycash.1", "v1.11.0-ycash.beta1", None, "", "1.9.0-ycash.beta1"):
            self.assertTrue(vault_params.r12_applies(new), new)

    def test_r12_asks_the_first_use_height(self):
        tag = "v1.9.0-ycash.beta7"

        def problems(bonsai="None", use="None", version="0", fast="Some(Height(540_000))", fast_version="270_400"):
            values = vault_params.pq_features_from_source(self.FEATURES % (bonsai, use, version, fast, fast_version))
            return vault_params.pq_features_problems(values, tag)
        self.assertEqual(problems(), [])
        self.assertEqual(problems(fast="Some(Height(536_225))"), [])
        for change, text in (({"fast": "None"}, "is unset"), ({"fast": "Some(Height(536_224))"}, "above 536224"),
                             ({"fast_version": "270_300"}, "must be 270400 (got 270300)"),
                             ({"bonsai": "Some(Height(5))"}, "mainnet must not name PQ_BONSAI"),
                             ({"use": "Some(Height(5))"}, "mainnet must not name PQ_FEATURES_USE_HEIGHT "),
                             ({"version": "270_400"}, "mainnet must not name PQ_FEATURES_PROTOCOL_VERSION")):
            self.assertEqual(len(problems(**change)), 1, change)
            self.assertIn(text, problems(**change)[0])
        one = self.FEATURES % ("None", "None", "0", "None", "270_400")
        for text in ("", one + one, one.replace("270_400", "FOO")):
            with self.assertRaises(ValueError):
                vault_params.pq_features_from_source(text)

    def test_r12_refuses_this_tree_until_the_cut(self):
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
        with open(os.path.join(root, vault_params.PARAMS_SOURCE), encoding="utf-8") as f:
            values = vault_params.pq_features_from_source(f.read())
        self.assertEqual(vault_params.pq_features_problems(dict(values, PQ_FEATURES_USE_HEIGHT_FAST=540000),
                                                           "v1.9.0-ycash.beta7"), [])
        out = io.StringIO()
        with redirect_stdout(out):
            code = vault_params.main(["release", "v1.9.0-ycash.beta7", "--root", root])
        unset = values["PQ_FEATURES_USE_HEIGHT_FAST"] is None
        self.assertEqual("R12" in out.getvalue(), unset, out.getvalue())
        if unset:
            self.assertEqual(code, 1)

    def test_r12_reads_an_extractor_document(self):
        doc = {"main": {"pq_bonsai_height": "NO_ACTIVATION_HEIGHT", "pq_features_use_height": 0,
                        "pq_features_protocol_version": 0},
               "test": {"fast": {"ydf_mandate_end_height": 512_345, "pq_features_use_height": 540_000,
                                 "pq_features_protocol_version": 270_400}}}
        params = os.path.join(tempfile.mkdtemp(), "k.json")
        for use, code in ((540_000, 0), (0, 1)):
            doc["test"]["fast"]["pq_features_use_height"] = use
            with open(params, "w") as f:
                json.dump(doc, f)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(vault_params.main(["release", "v1.9.0-ycash.beta7", "--params", params]), code)

    def test_source_parse_is_exact(self):
        self.assertEqual(vault_params.fast_ydf_end_from_source(self.SOURCE % "600_000"), 600_000)
        with self.assertRaises(ValueError):
            vault_params.fast_ydf_end_from_source("")
        with self.assertRaises(ValueError):
            vault_params.fast_ydf_end_from_source(self.SOURCE % "1" + self.SOURCE % "2")

    def test_the_real_source_parses(self):
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
        with open(os.path.join(root, vault_params.YDF_SOURCE), encoding="utf-8") as f:
            self.assertIsInstance(vault_params.fast_ydf_end_from_source(f.read()), int)

    def _tree(self, height, notes=("v1.8.0-ycash.beta3", "v1.8.0-ycash.rc1", "v1.8.0-ycash.1")):
        d = tempfile.mkdtemp()
        path = os.path.join(d, vault_params.YDF_SOURCE)
        os.makedirs(os.path.dirname(path))
        with open(path, "w", encoding="utf-8") as f:
            f.write(self.SOURCE % height)
        os.makedirs(os.path.join(d, "doc", "release-notes"))
        for tag in notes:   # R10: finished notes for every tag a test cuts
            with open(os.path.join(d, vault_params.NOTES_FILE % tag), "w", encoding="utf-8") as f:
                f.write("koganyd %s\n\nThe mandate ends at 512,345.\n" % tag)
        return d

    def test_r10_release_notes(self):
        self.assertEqual(vault_params.notes_problems("koganyd\n\nends at 512,345\n", "n.md"), [])
        for marker in vault_params.NOTES_PLACEHOLDERS:
            self.assertEqual(vault_params.notes_problems("t\n\nx %s y\n" % marker, "n.md"),
                             ["R10: n.md line 3 still holds the placeholder %r" % marker], marker)
        # The forms the beta3 notes carried before the cut.
        for line in ("`<HEIGHT, set at the release-candidate cut>`", "yew `<YEW COMMIT, set at the release>`",
                     "git checkout <YEW COMMIT>"):
            self.assertEqual(len(vault_params.notes_problems(line, "n.md")), 1, line)
        self.assertIn("missing", vault_params.notes_problems(None, "n.md")[0])
        self.assertIn("empty", vault_params.notes_problems("\n", "n.md")[0])
        cut = self._tree("512_345")
        tag = "v1.8.0-ycash.beta3"
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(vault_params.main(["release", tag, "--root", cut]), 0)
            with open(os.path.join(cut, vault_params.NOTES_FILE % tag), "a", encoding="utf-8") as f:
                f.write("git checkout <YEW COMMIT>\n")
            self.assertEqual(vault_params.main(["release", tag, "--root", cut]), 1)
            os.remove(os.path.join(cut, vault_params.NOTES_FILE % tag))
            self.assertEqual(vault_params.main(["release", tag, "--root", cut]), 1)
            # beta1 and beta2 predate R10 (and R9): no notes needed.
            self.assertEqual(vault_params.main(["release", "v1.8.0-ycash.beta2", "--root", self._tree("600_000", notes=())]), 0)
        out = io.StringIO()
        with redirect_stdout(out):
            vault_params.main(["release", tag, "--root", cut])
        self.assertIn("R10: no release notes: doc/release-notes/v1.8.0-ycash.beta3.md is missing", out.getvalue())

    def test_main_release_exit_codes(self):
        provisional, cut = self._tree("600_000"), self._tree("512_345")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(vault_params.main(["release", "v1.8.0-ycash.beta2", "--root", provisional]), 0)
            self.assertEqual(vault_params.main(["release", "v1.8.0-ycash.beta3", "--root", provisional]), 1)
            self.assertEqual(vault_params.main(["release", "v1.8.0-ycash.beta3", "--root", cut]), 0)
            self.assertEqual(vault_params.main(["release", "v1.8.0-ycash.rc1", "--root", provisional]), 1)
            self.assertEqual(vault_params.main(["release", "v1.8.0-ycash.1", "--root", provisional]), 1)
            self.assertEqual(vault_params.main(["release", "v1.8.0-ycash.rc1", "--root", cut]), 0)
            self.assertEqual(vault_params.main(["release", "not-a-tag", "--root", cut]), 2)
            self.assertEqual(vault_params.main(["release", "v1.8.0-ycash.rc1", "--root", tempfile.mkdtemp()]), 2)
            params = os.path.join(tempfile.mkdtemp(), "k.json")
            with open(params, "w") as f:
                json.dump({"test": {"fast": {"ydf_mandate_end_height": 600_000}}}, f)
            self.assertEqual(vault_params.main(["release", "v1.8.0-ycash.rc1", "--params", params]), 1)


if __name__ == "__main__":
    unittest.main()
