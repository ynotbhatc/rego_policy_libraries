"""gen_tests.py --strengthen: the pure parts (no OPA)."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import gen_tests as g  # noqa: E402

LOAD_ONLY = """package a.b_test

import rego.v1

# Generated smoke test for x/b.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_b_loads_on_empty_input if {
\tm := data.a.b with input as {}
\tis_object(m)
}
"""


class Strengthen(unittest.TestCase):
    def test_load_only_shape(self):
        self.assertTrue(g.load_only(LOAD_ONLY))
        self.assertFalse(g.load_only(LOAD_ONLY.replace("Generated smoke test for", "Hand-written test for")))
        m = g.LOADS_RE.search(LOAD_ONLY)
        self.assertEqual((m.group(1), m.group(2)), ("b", "a.b"))

    def test_verdict_and_findings_names(self):
        for n in ("compliant", "allow", "pci_requirement_3_compliant", "ato_ready", "audit_passed", "authorized"):
            self.assertTrue(g.VERDICT_RE.match(n), n)
        for n in ("compliant_systems", "allowed", "_compliant", "compliance"):
            self.assertFalse(g.VERDICT_RE.match(n), n)
        for n in ("violations", "violation", "findings", "deny", "ssp_deficiencies", "privacy_findings", "pam_violations"):
            self.assertTrue(g.FINDINGS_RE.match(n), n)
        for n in ("finding_r_sles_15_010000", "violations_by_category", "denylist"):
            self.assertFalse(g.FINDINGS_RE.match(n), n)

    def test_assertions_written_for_what_holds(self):
        out = g.strengthened(LOAD_ONLY, "b", "a.b", (["compliant", "report.compliant"], [], ["violations"], []))
        self.assertIn("test_b_fail_closed_on_empty_input if {", out)
        self.assertIn("\tdata.a.b.report.compliant == false with input as {}", out)
        self.assertIn("\tcount(data.a.b.violations) > 0 with input as {}", out)
        self.assertFalse(g.load_only(out))  # a second run leaves it alone

    def test_true_verdict_is_named_not_asserted(self):
        out = g.strengthened(LOAD_ONLY, "b", "a.b", (["x_compliant"], ["y_compliant"], [], ["z_compliant"]))
        self.assertIn("# NOT MET (found by gen_tests.py --strengthen): fail_closed_on_empty_input -- true on empty input: y_compliant", out)
        self.assertIn("undefined on empty input, so not asserted: z_compliant", out)
        self.assertNotIn("data.a.b.y_compliant", out)
        self.assertIn("data.a.b.x_compliant == false", out)

    def test_no_verdict_keeps_load_only_and_says_so(self):
        out = g.strengthened(LOAD_ONLY, "b", "a.b", ([], [], [], []))
        self.assertIn("# NO VERDICT (gen_tests.py --strengthen)", out)
        self.assertNotIn("fail_closed_on_empty_input if", out)


if __name__ == "__main__":
    unittest.main()
