#!/usr/bin/env python3
"""Unit tests for the section entrypoints of scripts/check_bad_input_fails.py (audit 2026-11-29): which packages
are found, which verdict rule is read, how a bare boolean `compliant` is judged, and that a known-failure entry
that no longer fails makes --check fail (the baseline only shrinks).

    python3 -m unittest discover -s scripts/tests        (run by `make check-bad-input`)

No OPA is needed.
"""
import contextlib, io, pathlib, sys, tempfile, unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import check_bad_input_fails as bad  # noqa: E402


class VerdictRuleTest(unittest.TestCase):
    def found(self, src):
        return set(bad.VERDICT_RE.findall(bad.strip_rego(src)[0]))

    def test_rule_heads_are_found(self):
        src = "package p\n\ndefault compliant := false\n\ncompliant if count(v) == 0\n\nreport := {}\n" \
              "compliance_report := {\"a\": 1}\n"
        self.assertEqual(self.found(src), {"compliant", "report", "compliance_report"})

    def test_comments_strings_and_longer_names_are_not_rules(self):
        src = "package p\n# compliance_report := {}\nx := \"report := 1\"\nreport_card := {}\ncompliant_count := 3\n" \
              "  report := 1\n"
        self.assertEqual(self.found(src), set())


class SectionEntrypointTest(unittest.TestCase):
    def test_preference_and_exclusion(self):
        rules = {"a.main": {"compliance_report"}, "a.s1": {"compliant", "report", "compliance_report"},
                 "a.s2": {"compliant", "report"}, "a.s3": {"compliant"}, "a.lib": set()}
        self.assertEqual(bad.section_entrypoints({"a.main"}, rules),
                         ["a/s1/compliance_report", "a/s2/report", "a/s3/compliant"])

    def test_the_audit_modules_are_sections_of_the_library(self):
        files, rules, _ = bad.package_files()
        from check_no_data_fails import entrypoints  # noqa: E402  (the wasm discovery, no OPA)
        covered = {bad.pkg_of(e) for e in entrypoints()}
        eps = set(bad.section_entrypoints(covered, rules))
        for e in ("supply_chain/slsa_governance/compliance_report", "cis_m365/exchange/compliance_report",
                  "nerc_cip/cip_005/compliance_report", "cis/mysql_8/compliance_report"):
            self.assertIn(e, eps)
        self.assertFalse({bad.pkg_of(e) for e in eps} & covered)

    def test_section_layout_is_the_package_not_the_directory(self):
        pf = bad.package_files()
        e = "cis_rhel9/storage_encryption/compliance_report"
        lay = bad.module_layout([e], {e}, pf)[e]
        self.assertEqual([f.name for f in lay[3]], ["storage_encryption_validation.rego"])
        self.assertTrue(lay[2])
        self.assertTrue(all("data.cis_rhel9.storage_encryption" in t.read_text() for t in lay[2]))


class BooleanVerdictTest(unittest.TestCase):
    def test_bare_true_passes_and_false_does_not(self):
        self.assertTrue(bad.passes(bad.as_verdict("p/q/compliant", "ok", True)[1]))
        self.assertFalse(bad.passes(bad.as_verdict("p/q/compliant", "ok", False)[1]))

    def test_a_non_boolean_compliant_is_not_a_pass(self):
        for v in ("true", 1, {"compliant": True}, None):
            self.assertFalse(bad.passes(bad.as_verdict("p/q/compliant", "ok", v)[1]), v)

    def test_other_rules_and_kinds_are_untouched(self):
        self.assertEqual(bad.as_verdict("p/q/report", "ok", {"compliant": True}), ("ok", {"compliant": True}))
        self.assertEqual(bad.as_verdict("p/q/compliant", "undefined", None), ("undefined", None))


class StaleKnownEntryTest(unittest.TestCase):
    """A listed failure that no longer fails is an error under --check, as in check_undefined_negation.py."""

    def run_main(self, known, failures, argv=("--check",)):
        r = bad.Run(eps=["a/main/compliance_report", "a/s1/report"], fixtures={}, failures=failures, stats={
            "entrypoints": 2, "sections": 1, "gates": 0, "with_fixture": 0, "fixtures": 0, "with_refs": 0, "leaves": 0,
            "cases": 2, "seconds": 0, "fixture_seconds": 0, "scan_seconds": 0, "build_seconds": 0, "case_seconds": 0,
            "probe_seconds": 0}, refs={}, cases={("a.main", "empty"), ("a.s1", "empty")}, excused={},
            section_pkgs={"a.s1"})
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(bad, "ACCEPTED", pathlib.Path(d) / "none.txt"), \
                mock.patch.object(bad, "PENDING", pathlib.Path(d) / "none.txt"), \
                mock.patch.object(bad, "UNSCORED_CEILING", pathlib.Path(d) / "none.txt"), \
                mock.patch.object(bad, "run", return_value=r), \
                mock.patch.object(bad, "load_known", return_value=known), \
                mock.patch.object(bad, "MIN_ENTRYPOINTS", 0), mock.patch.object(bad, "MIN_CASES", 0), \
                mock.patch.object(sys, "argv", ["check_bad_input_fails.py", *argv]), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            return bad.main(), out.getvalue()

    def test_listed_and_still_failing_is_green(self):
        rc, _ = self.run_main({("a.s1", "empty"): "pass: x"}, {("a.s1", "empty"): "pass: x"})
        self.assertEqual(rc, 0)

    def test_listed_and_fixed_fails_the_check(self):
        rc, out = self.run_main({("a.s1", "empty"): "pass: x"}, {})
        self.assertEqual(rc, 1)
        self.assertIn("STALE", out)

    def test_entry_for_a_package_that_is_no_entrypoint_is_stale(self):
        rc, _ = self.run_main({("gone.pkg", "empty"): "pass: x"}, {})
        self.assertEqual(rc, 1)

    def test_new_failure_fails_the_check(self):
        rc, out = self.run_main({}, {("a.main", "empty"): "pass: x"})
        self.assertEqual(rc, 1)
        self.assertIn("NEW a.main empty", out)


class SourceReadsTest(unittest.TestCase):
    """A primary-fixture case is excused as unread only when no parsed input path covers the fact."""
    REFS = [("ssh", "permit_root_login"), ("users", bad.input_refs.ANY, "locked"), ("pam",)]

    def test_exact_under_and_above(self):
        self.assertTrue(bad.source_reads(self.REFS, ("ssh", "permit_root_login")))
        self.assertTrue(bad.source_reads(self.REFS, ("pam", "faillock", "deny")))       # under a path read whole
        self.assertTrue(bad.source_reads(self.REFS, ("ssh",)))                          # above a path read

    def test_list_index_and_iterated_element(self):
        self.assertTrue(bad.source_reads(self.REFS, ("users", 0, "locked")))
        self.assertTrue(bad.source_reads(self.REFS, ("users", "alice", "locked")))
        self.assertFalse(bad.source_reads(self.REFS, ("users", 0, "shell")))

    def test_a_sibling_sections_fact_is_not_read(self):
        self.assertFalse(bad.source_reads(self.REFS, ("disabled_filesystem_modules", "modules", 0, "loaded")))
        self.assertFalse(bad.source_reads(self.REFS, ("ssh", "banner")))

    def test_no_parsed_references_is_never_an_excuse(self):
        self.assertTrue(bad.source_reads([], ("anything",)))
        self.assertTrue(bad.source_reads(None, ("anything",)))

    def test_a_dynamic_top_level_read_covers_everything(self):
        self.assertTrue(bad.source_reads([(bad.input_refs.ANY, "enabled")], ("x", "enabled")))


class RuleReachTest(unittest.TestCase):
    """input_refs.rule_graph / reachable_paths: what the entrypoint rule can reach, not what the file holds."""
    SRC = ("package p\n\nimport rego.v1\n\ndefault compliant := false\n\ncompliant if used\n\n"
           "used if input.a.flag == true\n\norphan if input.b.flag == true\n\n"
           "helper(u) if input.c[u].on == true\n")

    def test_orphan_rule_and_unused_helper_are_not_reached(self):
        import shutil
        if not (bad.input_refs.os.environ.get("OPA") or shutil.which("opa")):
            self.skipTest("opa not found")
        asts = bad.input_refs.parse_sources({"p.rego": self.SRC})
        scan = bad.input_refs.Scan(asts).run()
        graph = bad.input_refs.rule_graph(scan)
        reach = bad.input_refs.reachable_paths(scan, graph, (("p",), "compliant"))
        self.assertEqual(reach, [("a", "flag")])
        self.assertTrue(bad.source_reads(reach, ("a", "flag")))
        self.assertFalse(bad.source_reads(reach, ("b", "flag")))
        self.assertFalse(bad.source_reads(reach, ("c", "x", "on")))
        self.assertIn(("b", "flag"), scan.paths["p.rego"])


if __name__ == "__main__":
    unittest.main()


class PartialCoveragePassTest(unittest.TestCase):
    """2026-12-25 decision 1: a report on part of its standard is never compliant; "nothing failed" is its pass."""

    def test_nothing_failed_on_a_partial_report_passes(self):
        r = {"compliant": False, "assessed_controls": 103, "standard_total": 277, "failed_controls": 0, "open_findings": []}
        self.assertTrue(bad.passes(r))

    def test_a_failed_control_on_a_partial_report_does_not_pass(self):
        r = {"compliant": False, "assessed_controls": 103, "standard_total": 277, "failed_controls": 1, "open_findings": [{}]}
        self.assertFalse(bad.passes(r))

    def test_a_whole_standard_report_needs_compliant(self):
        r = {"compliant": False, "assessed_controls": 277, "standard_total": 277, "failed_controls": 0, "open_findings": []}
        self.assertFalse(bad.passes(r))

    def test_coverage_counts_must_be_integers(self):
        r = {"compliant": False, "assessed_controls": "103", "standard_total": 277, "failed_controls": 0, "open_findings": []}
        self.assertFalse(bad.passes(r))
