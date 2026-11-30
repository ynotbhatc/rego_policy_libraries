#!/usr/bin/env python3
"""Unit tests of scripts/gen_policy_traceability.py, the traceability generator of policy_documents/.

    python3 -m unittest scripts/tests/test_policy_traceability.py     (also found by `python3 -m unittest discover -s scripts/tests`)
    python3 scripts/gen_policy_traceability.py --self-test

They read the committed crosswalk data and the committed policies; no OPA and no network.
"""
import pathlib, re, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import gen_policy_traceability as gpt  # noqa: E402


class Traceability(unittest.TestCase):
    def test_committed_tree_is_current(self):
        self.assertEqual(gpt.check_all(ROOT), [])

    def test_seeded_defects_are_caught(self):
        self.assertEqual(gpt.self_test(), 0)

    def test_parameter_pattern_skips_links(self):
        text = "The owner shall review [the guide](https://example.org) every [policy review: 12 months]."
        self.assertEqual({m.group(1): m.group(2) for m in gpt.PARAM_RE.finditer(text)}, {"policy review": "12 months"})

    def test_statement_pattern(self):
        self.assertEqual(gpt.STMT_RE.match("**ACP-01** The owner shall act.").group(1), "ACP-01")
        self.assertIsNone(gpt.STMT_RE.match("- **ACP-01** not a statement line"))

    def test_every_policy_statement_id_is_not_a_control_id(self):
        for p in gpt.load_policies(ROOT):
            for s in p.fm["statements"]:
                self.assertIsNone(gpt.CTRL_RE.match(s["id"]), s["id"])

    def test_evidence_text_marks_attestation_only(self):
        data = gpt.Data(ROOT)
        quiet = [c for c in data.spine if not int(data.spine[c]["stig_rule_count"] or 0) and c not in data.evaluated]
        for c in quiet[:3]:
            self.assertTrue(data.evidence(c).startswith(gpt.ATTEST_ONLY))


if __name__ == "__main__":
    unittest.main()
