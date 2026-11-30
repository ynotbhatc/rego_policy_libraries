#!/usr/bin/env python3
"""Unit tests of scripts/check_boolean_rule.py, the drift check on the yes/no evidence helpers.

A temporary tree holds real registered policy files; each test changes one of them the way a regression would and
asserts that the check names the file, or, for a harmless edit, that it stays quiet.

    python3 -m unittest scripts/tests/test_boolean_rule.py     (also run by `make check-bad-input` and `make check-boolean-rule`)
    python3 scripts/check_boolean_rule.py --self-test

They parse Rego with OPA ($OPA, else `opa` on PATH) and are skipped when there is none.
"""
import json, os, pathlib, shutil, sys, tempfile, unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import check_boolean_rule as cbr  # noqa: E402

HAVE_OPA = shutil.which(os.environ.get("OPA", "opa")) is not None

# one registered file per variant family the audit names, and the strict attestation reader
CRA = "frameworks/compliance/cra/vulnerability_handling/cra_vulnerability_handling.rego"     # _unmet / _problem / _fact
CSA = "frameworks/management/csa_ccm/csa_ccm_identity_access.rego"                         # _finding / _fact
ATTEST = "benchmarks/stig/openshift_4/core.rego"                                           # _attested: input.attest[key] == true
FILES = [CRA, CSA, ATTEST]


@unittest.skipUnless(HAVE_OPA, "opa not available")
class DriftCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.templates, problems = cbr.template_units()      # parsed once: 57 snippets
        assert not problems, problems

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        m = cbr.load_manifest()
        self.manifest = {"variants": m["variants"], "files": {f: m["files"][f] for f in FILES}}
        for f in FILES:
            (self.tmp / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / f, self.tmp / f)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def edit(self, rel, old, new, count=1):
        p = self.tmp / rel
        s = p.read_text()
        self.assertIn(old, s, f"fixture drift: {old!r} is no longer in {rel}")
        p.write_text(s.replace(old, new, count))

    def errors(self):
        return cbr.check(self.tmp, FILES, self.manifest, self.templates)

    def assertCaught(self, rel, fragment=None):
        errs = self.errors()
        self.assertTrue(any(e.startswith(rel) and "(a)" in e for e in errs), errs)
        if fragment:
            self.assertTrue(any(fragment in e for e in errs), errs)

    def test_untouched_tree_passes(self):
        self.assertEqual(self.errors(), [])

    def test_rename_of_callees_and_variables_is_not_drift(self):
        s = (self.tmp / CRA).read_text()
        for old, new in (("_problem", "_why"), ("_fact", "_read"), ("value", "got")):
            s = s.replace(old, new)
        (self.tmp / CRA).write_text(s)
        self.assertEqual(self.errors(), [])

    def test_rename_of_the_root_asks_for_a_new_registration(self):
        s = (self.tmp / ATTEST).read_text().replace("_attested", "_attested_ok")
        (self.tmp / ATTEST).write_text(s)
        errs = self.errors()
        self.assertTrue(any(e.startswith(ATTEST) and "(c)" in e for e in errs), errs)

    def test_field_path_arguments_are_not_drift(self):
        # the CRA unit holds no path literal; the attestation reader's input key is a parameter of the template
        self.edit(ATTEST, "input.attest[key]", "input.controls.attested[key]")
        self.assertEqual(self.errors(), [])

    def test_truthiness_instead_of_equality_with_true(self):
        self.edit(ATTEST, "input.attest[key] == true", "input.attest[key]")
        self.assertCaught(ATTEST)

    def test_not_on_a_possibly_undefined_path(self):
        self.edit(ATTEST, "input.attest[key] == true", "not input.attest[key] == false")
        self.assertCaught(ATTEST)
        self.edit(CRA, '_unmet(root, path) := "" if _fact(root, path) == false', '_unmet(root, path) := "" if not _fact(root, path)')
        self.assertCaught(CRA)

    def test_is_boolean_guard_dropped(self):
        self.edit(CRA, "\tnot is_boolean(_fact(root, path))\n", "")
        self.assertCaught(CRA)

    def test_is_boolean_guard_dropped_in_one_line_helper(self):
        self.edit(CRA, "if not is_boolean(_fact(root, path))\n", "if _fact(root, path) != null\n")
        self.assertCaught(CRA)

    def test_finding_helper_loses_its_type_branch(self):
        self.edit(CSA, "not is_boolean(value)", "value != null")
        self.assertCaught(CSA)

    def test_string_compared_instead_of_boolean(self):
        self.edit(ATTEST, "input.attest[key] == true", 'input.attest[key] == "true"')
        self.assertCaught(ATTEST)

    def test_message_stops_naming_the_problem(self):
        self.edit(CRA, "is not a boolean", "is odd", -1)
        errs = self.errors()
        self.assertTrue(any(e.startswith(CRA) and "messages changed" in e for e in errs), errs)

    def test_new_unregistered_helper(self):
        p = self.tmp / ATTEST
        p.write_text(p.read_text() + "\n_new_bool_problem(x) := \"bad\" if not is_boolean(x)\n")
        errs = self.errors()
        self.assertTrue(any(e.startswith(ATTEST) and "no registry entry" in e and "(b)" in e for e in errs), errs)

    def test_unregistered_file_with_a_helper(self):
        extra = "frameworks/x/x_main.rego"
        (self.tmp / extra).parent.mkdir(parents=True)
        (self.tmp / extra).write_text("package x\n\n_attested(k) if input.attest[k]\n")
        errs = cbr.check(self.tmp, FILES + [extra], self.manifest, self.templates)
        self.assertTrue(any(e.startswith(extra) and "(b)" in e for e in errs), errs)

    def test_registered_file_removed(self):
        (self.tmp / CSA).unlink()
        errs = cbr.check(self.tmp, [CRA, ATTEST], self.manifest, self.templates)
        self.assertTrue(any(e.startswith(CSA) and "(c)" in e for e in errs), errs)

    def test_registered_rule_removed_or_renamed_out_of_the_pattern(self):
        self.edit(ATTEST, "_attested(key) if", "_has_it(key) if")
        errs = self.errors()
        self.assertTrue(any(e.startswith(ATTEST) and "(c)" in e for e in errs), errs)

    def test_missing_template(self):
        m = json.loads(json.dumps(self.manifest))
        vid = m["files"][CRA][0]["variant"]
        m["variants"][vid]["template"] = "does_not_exist.rego.tmpl"
        errs = cbr.check(self.tmp, FILES, m)
        self.assertTrue(any("is missing" in e for e in errs), errs)


@unittest.skipUnless(HAVE_OPA, "opa not available")
class RegistryOnTheRealTree(unittest.TestCase):
    def test_every_template_holds_exactly_one_unit(self):
        tpl, problems = cbr.template_units()
        self.assertEqual(problems, [])
        self.assertEqual(set(tpl), set(cbr.load_manifest()["variants"]))

    def test_the_six_named_modules_are_registered(self):
        files = cbr.load_manifest()["files"]
        for f in (CRA, CSA, "frameworks/management/hitrust/hitrust_main.rego", "frameworks/privacy/ccpa/ccpa_business_obligations.rego",
                  "frameworks/financial/swift_csp/swift_csp_main.rego", "frameworks/financial/ny_dfs/ny_dfs_main.rego"):
            self.assertIn(f, files)


if __name__ == "__main__":
    unittest.main()
