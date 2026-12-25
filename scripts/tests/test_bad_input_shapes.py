#!/usr/bin/env python3
"""Unit tests for the structural cases, the decision entrypoints and the inline test inputs of the bad-input harness
(scripts/bad_input_shapes.py, scripts/check_bad_input_fails.py), and the proof that it sees the defects it missed.

The proof is in two parts. HoleTest runs the whole harness over a small library that holds the defects found on
2026-12-20 in their original form, each beside a version that refuses the same evidence: the first must be reported,
the second not. LibraryTest runs it over the real modules and asserts that the inputs of those findings are among
the cases and that none of them is excused; it does not ask whether they still pass, so it stays true when the
modules are repaired.
"""
import contextlib, io, json, os, pathlib, re, shutil, subprocess, sys, tempfile, types, unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import bad_input_shapes as shapes  # noqa: E402
import check_bad_input_fails as bad  # noqa: E402
import input_refs as ir  # noqa: E402

HAVE_OPA = shutil.which(os.environ.get("OPA", "opa")) is not None


def specs(fx, **kw):
    args = {"readable": lambda p: True, "is_meta": bad.META_FIELD.search}
    return {f"{f}:{bad.fmt(p)}": bad.mutate(fx, f, p, bad.get(fx, p)) for f, p in shapes.structural_specs(fx, **{**args, **kw})}


class StructuralSpecTest(unittest.TestCase):
    FX = {"a": {"rows": [{"mode": "x", "ok": True}, {"mode": "y", "ok": True}], "one": [{"k": 1}], "names": ["n"],
                "deep": {"er": {"v": True}}, "none": [], "id": {"z": True}}}

    def test_every_container_at_every_depth(self):
        got = specs(self.FX)
        for path in ("a", "a.rows", "a.one", "a.names", "a.deep", "a.deep.er", "a.none"):
            for family in ("drop", "null", "text"):
                self.assertIn(f"{family}:{path}", got)
        self.assertEqual(got["text:a.deep.er"]["a"]["deep"]["er"], shapes.MARK)
        self.assertEqual(got["list:a.deep.er"]["a"]["deep"]["er"], [{"v": True}])
        self.assertEqual(got["object:a.one"]["a"]["one"], {"k": 1})                        # one row: the row itself
        self.assertEqual(sorted(got["object:a.rows"]["a"]["rows"]), ["0", "1"])
        self.assertEqual(got["bare:a.names"]["a"]["names"], "n")
        self.assertNotIn("bare:a.one", got)

    def test_rows_and_their_keys(self):
        got = specs(self.FX)
        self.assertEqual([got[f"{f}:a.rows[0]"]["a"]["rows"][0] for f in ("null", "text", "empty")], [None, shapes.MARK, {}])
        self.assertEqual(got["blank:a.names[0]"]["a"]["names"], [""])
        self.assertNotIn("mode", got["drop:a.rows[0].mode"]["a"]["rows"][0])
        self.assertIsNone(got["null:a.rows[0].mode"]["a"]["rows"][0]["mode"])
        self.assertEqual([got[f"{f}:a.none"]["a"]["none"] for f in shapes.ROW_FAMILIES], [[None], [shapes.MARK], [{}]])

    def test_one_place_is_damaged_once_and_each_kind_of_row(self):
        many = {"rows": [{"sub": {"x": True}} for _ in range(50)]}
        one = {"rows": [{"sub": {"x": True}}]}
        self.assertLessEqual(len(specs(many)), len(specs(one)))
        mixed = specs({"rows": [{"a": True}, {"a": True}, {"b": True}]})
        self.assertIn("null:rows[0]", mixed)
        self.assertNotIn("null:rows[1]", mixed)
        self.assertIn("null:rows[2]", mixed)

    def test_metadata_is_not_dropped_but_its_shape_is_damaged(self):
        got = specs(self.FX)
        self.assertNotIn("drop:a.id", got)
        self.assertIn("text:a.id", got)

    def test_readable_and_skip(self):
        got = specs(self.FX, readable=lambda p: "deep" not in p, skip=lambda p: p[:2] == ("a", "rows"))
        self.assertFalse([c for c in got if "deep" in c or "rows" in c])

    def test_put_shares_what_it_does_not_touch(self):
        out = shapes.put(self.FX, ("a", "rows", 0, "ok"), False)
        self.assertIs(self.FX["a"]["rows"][0]["ok"], True)
        self.assertIs(out["a"]["deep"], self.FX["a"]["deep"])

    def test_case_specs_has_no_cap(self):
        fx = {"m": {f"k{i}": True for i in range(200)}}
        ids = [c for c, _, _ in bad.case_specs(fx, " ".join(f"k{i}" for i in range(200)))]
        self.assertEqual(sum(c.startswith("boolopp:") for c in ids), 200)
        self.assertEqual(len(ids), len(set(ids)))

    def test_equal_rows_are_one_case_and_different_values_are_not(self):
        fx = {"rows": [{"on": True}, {"on": True}, {"on": False}]}
        ids = [c for c, _, _ in bad.case_specs(fx, "input.rows[_].on")]
        self.assertEqual([c for c in ids if c.startswith("boolstr:")], ["boolstr:rows[0].on", "boolstr:rows[2].on"])


    def test_a_fact_only_an_imported_package_names(self):
        fx = {"m": {"mine": True, "theirs": True, "n": 5, "rows": [{"k": "x"}]}}
        ids = [c for c, _, _ in bad.case_specs(fx, "mine theirs n rows k", own=bad.Names("input.m.mine"))]
        self.assertIn("boolstr:m.mine", ids)
        self.assertNotIn("boolstr:m.theirs", ids)        # its wrong types are judged where it is named
        self.assertLessEqual({"drop:m.theirs", "null:m.theirs", "numnull:m.n", "drop:m.n", "null:m.rows[0]"}, set(ids))

    def test_other_rows(self):
        fx = {"pods": [{"c": [1]}, {"c": [1]}, {"c": [2]}, {"d": 1}, {"c": [3]}, {"c": [4]}, {"c": [5]}]}
        self.assertEqual(shapes.other_rows(fx, ("pods", 0, "c")), [("pods", i, "c") for i in (2, 4, 5)])


class RowExcuseTest(unittest.TestCase):
    """What a passing structural case is, on a module that scores `list` rows strictly, reads `open` leniently and
    ignores `note`."""
    FX = {"m": {"list": [{"on": True}], "open": [{"port": 443, "src": "10.0.0.0/8"}], "note": {"text": "x"}}}

    @staticmethod
    def module(doc):
        m, v = doc["m"], []
        rows = m.get("list")
        if not isinstance(rows, list) or not rows or not all(isinstance(r, dict) and r.get("on") is True for r in rows):
            v.append("list")
        op = m.get("open") or []
        for r in op.values() if isinstance(op, dict) and "port" not in op else op if isinstance(op, list) else []:
            if isinstance(r, dict) and r.get("src") == "0.0.0.0/0":
                v.append("open")
        return "ok", {"compliant": not v, "violations": v}

    def judge(self, cases, contrasts=()):
        e = "m/main/compliance_report"
        r = self.module(self.FX)[1]
        passing = {e: [(("m_test", "good"), self.FX, 5, None, r)]}
        failures, spec = {}, {}
        for family, path in cases:
            if bad.passes(self.module(bad.mutate(self.FX, family, path, bad.get(self.FX, path)))[1]):
                k = ("m.main", f"{family}:{bad.fmt(path)}")
                failures[k], spec[k] = "pass: x", (e, "", family, path)
        excused = bad.excuse(spec, failures, {e: bad.select_fixtures(passing[e])}, passing,
                             lambda jobs: [self.module(d) for _, d in jobs], contrasts={e: shapes.Contrasts(list(contrasts))})
        return {c: v for (_, c), v in failures.items()}, {c: v for (_, c), v in excused.items()}

    def test_a_strict_list_never_passes(self):
        self.assertEqual(self.judge([("null", ("m", "list")), ("text", ("m", "list", 0)), ("object", ("m", "list"))])[0], {})

    def test_the_bad_value_of_another_test_shows_the_hole(self):
        world = {"m": {"open": [{"port": 22, "src": "0.0.0.0/0"}]}}
        cases = [("null", ("m", "open", 0)), ("text", ("m", "open")), ("drop", ("m", "open", 0, "src"))]
        failures, excused = self.judge(cases, [world])
        self.assertEqual(excused, {})
        self.assertTrue(all("depends: refused when the fact is honestly bad: seen in a test" in v for v in failures.values()))

    def test_a_container_that_is_still_read_is_readable_and_one_that_hides_is_not(self):
        world = {"m": {"open": [{"port": 22, "src": "0.0.0.0/0"}, {"port": 1}]}}
        fx = self.FX["m"]["open"]
        with mock.patch.dict(self.FX["m"], open=fx + [{"port": 80}]):              # two rows: an object of rows
            self.assertTrue(self.judge([("object", ("m", "open"))], [world])[1]["object:m.open"].startswith("readable"))
        failures, excused = self.judge([("object", ("m", "open"))], [world])       # one row: the bare row is not read
        self.assertEqual((list(failures), excused), (["object:m.open"], {}))

    def test_a_text_or_container_nothing_depends_on_is_undecided_below_the_fields_only(self):
        failures, excused = self.judge([("drop", ("m", "note", "text")), ("drop", ("m", "note"))])
        self.assertTrue(excused["drop:m.note.text"].startswith("undecided"))
        self.assertNotIn("drop:m.note", excused)
        self.assertIn("inert", failures["drop:m.note"])


class ProbeValueTest(unittest.TestCase):
    def values(self, v, *a):
        return dict((n, x) for n, x in reversed(shapes.probe_values(v, *a)))

    def test_containers_and_texts(self):
        got = self.values([{"on": True, "n": 5, "s": "x"}])
        self.assertEqual(got["flipped"], [{"on": False, "n": 5, "s": "x"}])
        self.assertEqual(got["huge"], [{"on": False, "n": 10**9, "s": "x"}])
        self.assertEqual(got["unknown texts"], [{"on": True, "n": 5, "s": shapes.MARK}])
        self.assertEqual(got["emptied"], [])
        self.assertEqual(self.values("a", ["b"])["seen in a test"], "b")
        self.assertEqual(self.values([])["row added"], [shapes.MARK])
        self.assertNotIn("emptied", self.values([]))                  # the fixture's own value is no probe

    def test_contrasts_are_looked_up_by_place_and_type(self):
        c = shapes.Contrasts([{"files": ["policies/a"]}, {"files": ["README.md"]}, {"files": "x"}])
        self.assertEqual(c.get(("files",), ["README.md"]), [["policies/a"]])
        self.assertEqual(c.get(("files", 4), "README.md"), ["policies/a"])

    def test_rows_come_from_what_the_module_reads(self):
        refs = [("sys", ir.ANY, "enc"), ("sys", ir.ANY, "n", "deep"), ("names", ir.ANY)]
        self.assertEqual(shapes.rows_read(refs, ("sys",), ir.ANY, ir.document)[0], {"enc": False, "n": {"deep": False}})
        self.assertEqual(shapes.rows_read(refs, ("names",), ir.ANY, ir.document), [False, True, shapes.MARK])
        self.assertEqual(shapes.rows_read(refs, ("other",), ir.ANY, ir.document), [])


class MoreInputsTest(unittest.TestCase):
    def test_an_unknown_text_is_tried_only_where_the_code_compares_the_fact(self):
        fx = {"m": {"impact": "low", "owner": "someone", "cfg": {"on": True}}}
        got = specs(fx, enumerated=lambda p, v: v == "low")
        self.assertEqual(got["unknown:m.impact"]["m"]["impact"], shapes.UNKNOWN)
        self.assertNotIn("unknown:m.owner", got)
        self.assertEqual(got["empty:m.cfg"]["m"]["cfg"], {})

    def test_an_allowed_update_gives_a_delete_and_a_replace(self):
        update = {"action": "update", "prior_state": {"a": 1}}
        got = shapes.request_variants([(("p", "ok"), update)], [update, {"action": "delete"}, {"action": "replace"}])
        self.assertEqual([(c, d["action"]) for c, d in got], [(("p", "ok~delete"), "delete"), (("p", "ok~replace"), "replace")])
        self.assertEqual(shapes.request_variants([(("p", "ok"), update)], [update]), [])     # no test knows the word

    @unittest.skipUnless(HAVE_OPA, "needs OPA")
    def test_the_values_the_code_holds_beside_a_fact(self):
        src = '''
package t.main
import rego.v1
bad_states := {"expired", "revoked"}
is_bad(s) if s in bad_states
v contains "state" if is_bad(input.cert.state)
v contains "port" if { some r in input.rules; r.port == 22 }
v contains sprintf("a long message about %v", [input.other]) if input.other == "x"
now := time.now_ns()
allow if { count(v) == 0; time.weekday(now) != "Sunday" }
fresh if now - input.seen < 1000
'''
        scan = ir.Scan({"t": ir.parse_sources({"t": src})["t"]}).run()
        graph = ir.rule_graph(scan)
        code = ir.CodeValues(scan, graph)
        readers = code.readers((("t", "main"), "allow"))
        self.assertLessEqual({"expired", "revoked"}, set(code.beside(readers, ("cert", "state"))))
        self.assertIn(22, code.beside(readers, ("rules", ir.ANY, "port")))
        self.assertNotIn(22, code.beside(readers, ("cert", "state")))
        self.assertEqual(shapes.code_values("ok", ["ok", "expired", 22]), [("a value the code names", "expired")])
        self.assertTrue(ir.reads_weekday(scan, graph, (("t", "main"), "allow")))
        self.assertFalse(ir.reads_weekday(scan, graph, (("t", "main"), "v")))
        self.assertFalse(ir.reads_weekday(scan, graph, (("t", "main"), "fresh")))      # an age, not a weekday

    def test_the_clock_of_the_gates_is_a_wednesday_noon(self):
        import datetime
        for day in range(8):
            now = 1766188800 + day * 86400 + 3600
            t = bad.working_hour(now) // 10**9
            d = datetime.datetime.fromtimestamp(t, datetime.timezone.utc)
            self.assertEqual((d.weekday(), d.hour), (2, 12))
            self.assertLess(now - t, 8 * 86400)


class CeilingTest(unittest.TestCase):
    FACTS = {"a.main": {"x.y", "x.z"}, "b.main": {"k"}}

    def scope(self, *names):
        s = bad.Scope(names)
        return s

    def test_more_and_fewer_and_gone_are_errors(self):
        scope = self.scope("a.main", "b.main", "c.main")
        self.assertEqual(bad.check_ceilings({"a.main": 2, "b.main": 1}, self.FACTS, scope), [])
        self.assertIn("ceiling 1", bad.check_ceilings({"a.main": 1, "b.main": 1}, self.FACTS, scope)[0])
        self.assertIn("lower it", bad.check_ceilings({"a.main": 3, "b.main": 1}, self.FACTS, scope)[0])
        self.assertIn("ceiling 0", bad.check_ceilings({"a.main": 2}, self.FACTS, scope)[0])
        self.assertIn("lower it", bad.check_ceilings({"a.main": 2, "b.main": 1, "c.main": 1}, self.FACTS, scope)[0])
        self.assertIn("no entrypoint", bad.check_ceilings({"a.main": 2, "b.main": 1, "gone": 1}, self.FACTS, scope)[0])

    def test_a_partial_run_judges_its_own_packages(self):
        scope = self.scope("a.main")
        scope.all = False
        self.assertEqual(bad.check_ceilings({"a.main": 2, "b.main": 9, "gone": 1}, {"a.main": {"x", "y"}}, scope), [])
        scope.library = {"a.main", "b.main"}
        self.assertEqual(len(bad.check_ceilings({"a.main": 2, "b.main": 9, "gone": 1}, {"a.main": {"x", "y"}}, scope)), 1)

    def test_the_file_is_lowered_and_never_raised(self):
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d) / "c.txt"
            scope = self.scope("a.main", "b.main")
            bad.lower_ceilings({}, self.FACTS, scope, f)
            self.assertEqual(bad.read_ceilings(f), {})
            bad.lower_ceilings({}, self.FACTS, scope, f, up=True)
            self.assertEqual(bad.read_ceilings(f), {"a.main": 2, "b.main": 1})
            bad.lower_ceilings(bad.read_ceilings(f), {"a.main": {"x.y"}, "b.main": {"k", "l"}}, scope, f)
            self.assertEqual(bad.read_ceilings(f), {"a.main": 1, "b.main": 1})

    def test_facts_are_counted_once_whatever_the_damage(self):
        got = bad.unscored_facts({("a", "null:r[0].x"): "", ("a", "drop:r[3].x@l2"): "", ("a", "boolno:y"): ""})
        self.assertEqual(got, {"a": {"r[].x", "y"}})


class ChangedPackagesTest(unittest.TestCase):
    WHERE = {"benchmarks/x/main/m.rego": "x.main", "benchmarks/x/s.rego": "x.s", "frameworks/y/y.rego": "y", "frameworks/y/z/z.rego": "y.z"}

    def test_files_to_packages(self):
        read = {"tests/t.rego": "import data.y.z", "frameworks/y/tests/fixtures/a/input.json": ""}.get
        pk = lambda *f: bad.packages_of(f, self.WHERE, read)  # noqa: E731
        self.assertEqual(pk("frameworks/y/z/z.rego"), {"y.z"})
        self.assertEqual(pk("benchmarks/x/main/m.rego"), {"x.main"})
        self.assertEqual(pk("tests/t.rego"), {"y.z"})
        self.assertEqual(pk("frameworks/y/tests/fixtures/a/input.json"), {"y"})
        self.assertEqual(pk("benchmarks/x/s.rego"), {"x.s", "x.main"})        # the report of its module
        self.assertEqual(pk("README.md"), set())


class GateVerdictTest(unittest.TestCase):
    def test_a_decision_is_read_by_its_key(self):
        e = "corporate/git_approval/decision"
        self.assertTrue(bad.passes(bad.as_verdict(e, "ok", {"approved": True, "score": 0})[1]))
        self.assertFalse(bad.passes(bad.as_verdict(e, "ok", {"approved": False, "score": 100})[1]))
        self.assertFalse(bad.passes(bad.as_verdict(e, "ok", {"approved": "true"})[1]))
        self.assertEqual(bad.as_verdict(e, "undefined", None)[0], "undefined")

    def test_boolean_rules_and_deny_sets(self):
        self.assertTrue(bad.passes(bad.as_verdict("a/allow", "ok", True)[1]))
        self.assertEqual(bad.as_verdict("a/allow", "undefined", None), ("ok", {"compliant": None, "verdict_type": "undefined"}))
        self.assertTrue(bad.passes(bad.as_verdict("a/deny", "ok", [])[1]))
        self.assertFalse(bad.passes(bad.as_verdict("a/deny", "ok", ["no"])[1]))

    def test_two_gates_of_one_package_have_two_names(self):
        self.assertEqual(bad.pkg_of("aac/aap/policy/maintenance_window"), "aac.aap.policy/maintenance_window")
        self.assertEqual(bad.pkg_of("cis_rhel9/main/compliance_report"), "cis_rhel9.main")


class ShardTest(unittest.TestCase):
    def test_every_entrypoint_is_in_exactly_one_shard(self):
        for e in (f"p{i}/main/compliance_report" for i in range(50)):
            self.assertEqual(sum(bad.in_shard(e, (i, 3)) for i in (1, 2, 3)), 1)
        self.assertTrue(bad.in_shard("x/report", None))


# ------------------------------------------------------------------------------------------- the defects themselves
HOLES = {
    # H1: the gate approves when it cannot see the files
    "gate/git.rego": '''
package gate.git
import rego.v1
default approved := false
approved if not protected
protected if { some f in input.changed_files; startswith(f, "policies/") }
decision := {"approved": approved, "message": "done"}
''',
    "gate/tests/test_git.rego": '''
package gate.git_test
import data.gate.git
import rego.v1
test_open if { d := git.decision with input as {"changed_files": ["README.md"]}; d.approved }
test_closed if { d := git.decision with input as {"changed_files": ["policies/a.rego"]}; not d.approved }
''',
    "gate_ok/git.rego": '''
package gate_ok.git
import rego.v1
default approved := false
approved if { readable; not protected }
readable if { is_array(input.changed_files); count(input.changed_files) > 0; every f in input.changed_files { is_string(f); f != "" } }
protected if { some f in input.changed_files; startswith(f, "policies/") }
decision := {"approved": approved, "message": "done"}
''',
    "gate_ok/tests/test_git.rego": '''
package gate_ok.git_test
import data.gate_ok.git
import rego.v1
test_open if { d := git.decision with input as {"changed_files": ["README.md"]}; d.approved }
test_closed if { d := git.decision with input as {"changed_files": ["policies/a.rego"]}; not d.approved }
''',
    # H2: a delete is allowed when the state that carries the protected tag is missing
    "provider/main.rego": '''
package provider.main
import rego.v1
deny contains "unknown action" if not input.action in {"create", "delete"}
deny contains "protected" if { input.action == "delete"; input.prior_state.tags.protected == "true" }
compliance_report := {"compliant": count(deny) == 0, "violations": [d | some d in deny]}
''',
    "provider/tests/test_main.rego": '''
package provider.main_test
import rego.v1
create := {"action": "create", "prior_state": null}
delete_open := {"action": "delete", "prior_state": {"tags": {"protected": "false"}}}
delete_closed := {"action": "delete", "prior_state": {"tags": {"protected": "true"}}}
''',
    # H2 repaired: a delete needs a readable tag map. An update does not read prior_state, so a damaged prior_state on
    # the update fixture is excused as scoped only because the delete fixture refuses the same damage.
    "provider_ok/main.rego": '''
package provider_ok.main
import rego.v1
deny contains "unknown action" if not object.get(input, "action", null) in {"update", "delete"}
deny contains "tags unreadable" if { input.action == "delete"; not is_object(object.get(input, ["prior_state", "tags"], null)) }
deny contains "protected" if { input.action == "delete"; object.get(input.prior_state.tags, "protected", "false") != "false" }
compliance_report := {"compliant": count(deny) == 0, "violations": [d | some d in deny]}
''',
    "provider_ok/tests/test_main.rego": '''
package provider_ok.main_test
import rego.v1
allowed_update := {"action": "update", "prior_state": {"tags": {"protected": "false"}}}   # first: the primary fixture
delete_open := {"action": "delete", "prior_state": {"tags": {"protected": "false"}}}
delete_closed := {"action": "delete", "prior_state": {"tags": {"protected": "true"}}}
''',
    # H5: `not input.x` is false for null; H6: a missing list reads as an empty one; H7: a null row is skipped
    "host/main.rego": '''
package host.main
import rego.v1
v contains "mounts missing" if not input.mounts
v contains "nodev" if { some m in input.mounts; m.path == "/tmp"; not m.nodev }
v contains "old token" if { some u in input.users; some t in object.get(u, "tokens", []); t.age_days > 90 }
v contains "no systems" if count(object.get(input, "systems", [])) == 0
v contains "system without mfa" if { some s in input.systems; s.mfa == false }
v contains "impact" if { some t in input.types; t.impact == "" }
v contains "types" if count(object.get(input, "types", [])) == 0
v contains "old password" if { some a in input.accounts; a.has_password == true; a.max_days > 365 }
v contains "no access point" if count(object.get(input, "points", [])) == 0
compliance_report := {"compliant": count(v) == 0, "violations": [x | some x in v]}
''',
    "host/tests/test_main.rego": '''
package host.main_test
import rego.v1
good := {"accounts": [{"has_password": true, "max_days": 90}], "points": ["EAP-1"],
         "mounts": [{"path": "/tmp", "nodev": true}], "users": [{"tokens": [{"age_days": 5}]}],
         "systems": [{"mfa": true}], "types": [{"impact": "low"}]}
''',
    "host_ok/main.rego": '''
package host_ok.main
import rego.v1
rows(x) := x if { is_array(x); count(x) > 0; every r in x { is_object(r) } }
v contains "mounts unreadable" if not rows(object.get(input, "mounts", null))
v contains "nodev" if { some m in input.mounts; object.get(m, "nodev", null) != true }
v contains "path" if { some m in input.mounts; not is_string(object.get(m, "path", null)) }
v contains "users unreadable" if not rows(object.get(input, "users", null))
v contains "tokens unreadable" if { some u in input.users; not rows(object.get(u, "tokens", null)) }
v contains "old token" if { some u in input.users; some t in u.tokens; not fresh(t) }
fresh(t) if { is_number(t.age_days); t.age_days <= 90; t.age_days >= 0 }
v contains "systems unreadable" if not rows(object.get(input, "systems", null))
v contains "system without mfa" if { some s in input.systems; object.get(s, "mfa", null) != true }
v contains "types unreadable" if not rows(object.get(input, "types", null))
v contains "impact" if { some t in input.types; not object.get(t, "impact", null) in {"low", "high"} }
compliance_report := {"compliant": count(v) == 0, "violations": [x | some x in v]}
''',
    "host_ok/tests/test_main.rego": '''
package host_ok.main_test
import rego.v1
good := {"mounts": [{"path": "/tmp", "nodev": true}], "users": [{"tokens": [{"age_days": 5}]}],
         "systems": [{"mfa": true}], "types": [{"impact": "low"}]}
''',
}


def run_harness(root, trees, frameworks, only=None):
    args = types.SimpleNamespace(server=None, only=only, no_sections=False, shard=None)
    with mock.patch.object(bad, "ROOT", root), mock.patch.object(bad, "TREES", trees), \
            mock.patch.object(bad, "_PACKAGES", None), \
            mock.patch.object(bad.nodata, "entrypoints", lambda: list(frameworks)):
        return bad.run(args)


def ids(keys, pkg):
    """Case ids of a package without the fixture suffix."""
    return {c.split("@")[0] for p, c in keys if p == pkg}


@unittest.skipUnless(HAVE_OPA, "needs OPA")
class HoleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(cls.tmp.name).resolve()
        for name, text in HOLES.items():
            f = root / "lib" / name
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)
        cls.r = run_harness(root, ["lib"], ["provider/main/compliance_report", "provider_ok/main/compliance_report",
                                            "host/main/compliance_report",
                                            "host_ok/main/compliance_report"])

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_h1_a_gate_that_cannot_see_its_files(self):
        self.assertIn("gate/git/decision", self.r.eps)
        self.assertNotIn("gate/git/approved", self.r.eps)                     # the decision is computed from it
        got = ids(self.r.failures, "gate.git/decision")
        self.assertLessEqual({"empty", "keys_null", "null:changed_files", "drop:changed_files", "empty:changed_files[0]"}, got)
        # a file may well be called "true": those two reference cases are for the accepted list, with that reason
        self.assertLessEqual(ids(self.r.failures, "gate_ok.git/decision"), {"refs_str_false", "refs_str_true", "refs_str_no"})

    def test_h2_a_delete_without_the_prior_state(self):
        got = ids(self.r.failures, "provider.main")
        self.assertLessEqual({"drop:prior_state", "null:prior_state", "text:prior_state", "null:prior_state.tags"}, got)
        self.assertIn("depends", next(v for (p, c), v in self.r.failures.items()
                                      if p == "provider.main" and c.startswith("null:prior_state@")))

    def test_h2_repaired_the_update_fixture_is_scoped_by_the_delete(self):
        h2 = {"drop:prior_state", "null:prior_state", "text:prior_state"}
        self.assertFalse(h2 & ids(self.r.failures, "provider_ok.main"))
        for c in h2:
            why = self.r.excused[("provider_ok.main", c)]
            self.assertRegex(why, r"^scoped: .*\.delete_open depends on it and fails this mutation$", c)
        self.assertLessEqual(h2, ids(self.r.failures, "provider.main"))   # the same cases on the vulnerable copy

    def test_h5_h6_h7_null_missing_and_unreadable_rows(self):
        got = ids(self.r.failures, "host.main")
        self.assertLessEqual({"null:mounts", "drop:users[0].tokens", "null:systems[0]", "null:types[0]",
                              "null:types[0].impact", "text:systems"}, got)

    def test_a_fact_that_selects_and_a_row_that_only_counts(self):
        got = {c: v for (p, c), v in self.r.failures.items() if p == "host.main"}
        for c in ("null:accounts[0].has_password", "drop:accounts[0].has_password", "boolno:accounts[0].has_password"):
            self.assertIn("hides another fact: accounts[0].max_days = 1000000000", got[c])
        self.assertIn("an unreadable row counts as a row", got["null:points[0]"])

    def test_a_module_that_refuses_them_is_clean(self):
        self.assertEqual({c: v for (p, c), v in self.r.failures.items() if p == "host_ok.main" and ":" in c}, {})
        self.assertGreater(len(ids(self.r.cases, "host_ok.main")), 60)


@unittest.skipUnless(HAVE_OPA, "needs OPA")
class RedShardTest(unittest.TestCase):
    """A hole turns exactly one CI shard red, and one red shard turns the required check red."""

    def test_one_hole_fails_one_shard(self):
        holes = {k: v for k, v in HOLES.items() if k.startswith(("provider/", "host_ok/"))}
        eps = ["provider/main/compliance_report", "host_ok/main/compliance_report"]
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d).resolve()
            for name, text in holes.items():
                f = root / "lib" / name
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text(text)
            refs = [f"host_ok.main {c}: the toy module reads a text where a boolean belongs as a missing fact"
                    for c in ("refs_str_false", "refs_str_true", "refs_str_no", "no_input")]
            (root / "accepted.txt").write_text("\n".join(refs) + "\n")
            codes = []
            for i in range(1, bad.CI_SHARDS + 1):
                with mock.patch.object(bad, "ROOT", root), mock.patch.object(bad, "TREES", ["lib"]), \
                        mock.patch.object(bad, "_PACKAGES", None), mock.patch.object(bad, "ACCEPTED", root / "accepted.txt"), \
                        mock.patch.object(bad, "PENDING", root / "none"), mock.patch.object(bad, "UNSCORED_CEILING", root / "ceilings"), \
                        mock.patch.object(bad, "KNOWN", root / "none"), mock.patch.object(bad, "SECTION_KNOWN", root / "none"), \
                        mock.patch.object(bad, "check_ceilings", lambda *a: []), mock.patch.object(bad, "MIN_ENTRYPOINTS", 2), \
                        mock.patch.object(bad, "MIN_GATES", 0), mock.patch.object(bad, "SHARD_MIN_CASES", (0,) * bad.CI_SHARDS), \
                        mock.patch.object(bad.nodata, "entrypoints", lambda: eps), \
                        mock.patch.object(sys, "argv", ["x", "--check", "--shard", f"{i}/{bad.CI_SHARDS}"]), \
                        contextlib.redirect_stdout(io.StringIO()):
                    codes.append(bad.main())
        red = next(i for i in range(1, bad.CI_SHARDS + 1) if bad.in_shard(eps[0], (i, bad.CI_SHARDS)))
        self.assertEqual(codes, [int(i == red) for i in range(1, bad.CI_SHARDS + 1)])

    def test_the_required_check_needs_every_shard(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("needs PyYAML")
        wf = yaml.safe_load((ROOT / ".github" / "workflows" / "opa-test.yml").read_text())
        job, gate = wf["jobs"]["validate"], wf["jobs"]["validate-all"]
        self.assertEqual((gate["name"], gate["needs"], gate["if"]), ("Check and Test Rego Policies", "validate", "always()"))
        self.assertNotIn("continue-on-error", str(wf["jobs"]["validate"]))
        for result, code in (("success", 0), ("failure", 1), ("cancelled", 1), ("skipped", 1)):
            script = gate["steps"][0]["run"].replace("${{ needs.validate.result }}", result)
            self.assertEqual(subprocess.run(["bash", "-e", "-c", script], capture_output=True).returncode, code)
        shards = {f"harness-{i}" for i in range(1, bad.CI_SHARDS + 1)}
        m = job["strategy"]["matrix"]
        for event, old in (("pull_request", False), ("push", False), ("schedule", True)):
            legs = {(o, p) for o in choose(m["opa"], event) for p in m["part"]} - {
                (x["opa"], x["part"]) for x in choose(m["exclude"], event)}
            self.assertLessEqual({("1.23.2", s) for s in shards}, legs, event)
            self.assertEqual({p for o, p in legs if o == "1.10.0" and p.startswith("harness")}, shards if old else set(), event)


def choose(expression, event):
    """`${{ fromJSON(github.event_name == 'X' && 'A' || 'B') }}` for one event."""
    name, yes, no = re.fullmatch(r"\$\{\{ fromJSON\(github.event_name == '(\w+)' && '(.*)' \|\| '(.*)'\) \}\}", expression).groups()
    return json.loads(yes if event == name else no)


@unittest.skipUnless(HAVE_OPA, "needs OPA")
class LibraryTest(unittest.TestCase):
    """The inputs of findings H1, H5, H6 and H7 of the review of bd70e8ff, on the modules they were found in. H2 is not
    here: on the repaired provider gate an update fixture does not read prior_state and its cases are scoped by a delete
    fixture that refuses them; HoleTest proves that on a repaired copy and the report on the vulnerable one."""
    WANT = {
        "corporate.git_approval/decision": {"empty", "null:changed_files", "drop:changed_files", "empty:changed_files[0]"},
        "cis_debian_11": {"null:mount_options.mounts", "null:required_partitions.partitions",
                               "null:disabled_filesystem_modules.modules", "null:sticky_bit_check.world_writable_dirs",
                               "null:ssh_private_keys.analysis"},
        "cis_oci.main": {f"drop:oci.iam.users[0].{k}" for k in ("api_keys", "customer_secret_keys", "auth_tokens", "db_passwords")},
        "iec_62443.main": {"null:ics_systems[0]"},
        "cmmc.main": {"null:systems[0]"},
        "fisma.main": {"null:fisma.categorize.information_types[0]",
                       "null:fisma.categorize.information_types[0].availability_impact"},
    }
    TREES = ["enforcement/git", "benchmarks/cis/debian_11", "benchmarks/cis/oci",
             "frameworks/critical_infrastructure/iec_62443", "frameworks/federal/cmmc", "frameworks/federal/fisma"]

    @classmethod
    def setUpClass(cls):
        cls.r = run_harness(ROOT, cls.TREES, [p.replace(".", "/") + "/compliance_report" for p in cls.WANT if p.endswith(".main")],
                            only=list(cls.WANT))

    def test_the_inputs_are_cases_and_none_is_excused(self):
        for pkg, want in self.WANT.items():
            with self.subTest(pkg):
                have = ids(self.r.cases, pkg)
                self.assertLessEqual(want, {c if c in want else c.split(":", 1)[0] + ":" + _tail(c, want) for c in have})
                bare = ids(self.r.excused, pkg) - ids(self.r.failures, pkg)
                self.assertFalse(want & bare)


def _tail(case, want):
    """The path of a case, without the wrapper its fixture may put around the module's input."""
    path = case.partition(":")[2]
    return next((w.partition(":")[2] for w in want if path.endswith("." + w.partition(":")[2])), path)


@unittest.skipUnless(HAVE_OPA, "needs OPA")
class InlineInputTest(unittest.TestCase):
    SRC = '''
package a.b_test
import rego.v1
import data.a.b as z
base := {"k": 1}
_with(x) := object.union(base, x)
test_x if {
  doc := {"a": [1, "x", null, true]}
  r := z.decision with input as object.union(doc, {"c": _with({"y": 1})})
  r.ok
  z.q with input as base
  z.q with input as base with data.cfg as {}
}
test_y if { every c in [1] { z.allow with input as {"a": c} } }
'''

    def test_expressions_are_written_out_in_full(self):
        ast = ir.parse_sources({"t": self.SRC})["t"]
        rules, functions = shapes.names_of(ast)
        self.assertEqual(functions, {"_with"})
        got, unresolved = shapes.inline_inputs(ast, "a.b_test", rules, functions)
        self.assertEqual([n for n, _ in got], ["test_x", "test_x#2"])
        self.assertEqual([q for _, q in got], [
            'object.union({"a": [1, "x", null, true]}, {"c": data["a"]["b_test"]["_with"]({"y": 1})})',
            'data["a"]["b_test"]["base"]'])
        self.assertEqual(unresolved, 1)                      # the loop variable


if __name__ == "__main__":
    unittest.main()
