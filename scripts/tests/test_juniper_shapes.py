"""The readability gate of the Juniper STIG modules: its table of readable kinds is derived from the rules
(tools/stig_generators/gen_juniper_shapes.py) and generation stops at a reader that is not classified.

Also the exhaustive sweeps that are too slow for `opa test` on OPA 1.10.0, which traces every test (JuniperSweeps):
every wrong kind at every read path, every wrong container around every finding, every rule test with the gate in force."""
import concurrent.futures
import glob
import json
import os
import re
import subprocess
import tempfile
import shutil
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.join(ROOT, "tools", "stig_generators"))
OPA = os.environ.get("OPA", "opa")


@unittest.skipUnless(shutil.which(OPA), "opa not found")
class JuniperShapes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import gen_juniper
        import gen_juniper_shapes
        cls.gen, cls.shapes = gen_juniper, gen_juniper_shapes

    def derive(self, rules):
        get = "\n\n".join(self.shapes.PRIMITIVES[n] for n in ("_get", "_inactive_step", "_all_inactive", "_entry_inactive"))
        return self.shapes.derive(f"package p\n\nimport rego.v1\n\n_cfg := input.config if is_object(input.config)\n\n{get}\n\n{rules}\n")

    def test_committed_modules_match_the_generator(self):
        for key in self.gen.platforms():
            with self.subTest(key):
                self.assertEqual(self.gen.stale(key), [])

    def test_kinds_follow_the_reader(self):
        got = self.derive('''
_rows(o, p) := v if {
	v := _get(o, p)
	is_array(v)
}

_text(o, k) := v if {
	v := _get(o, [k])
	is_string(v)
}

findings := [x |
	some s in ["a", "b"]
	some r in _rows(_cfg, ["system", s])
	x := sprintf("%v", [r.name])
	startswith(_text(r, "hash"), "$1$")
]''')
        for s in ("a", "b"):
            self.assertEqual(got[("system", s)][0], ["empty list", "list"])
            self.assertEqual(got[("system", s, 0)], (["object"], ["name"]))
            self.assertEqual(got[("system", s, 0, "name")][0], ["number", "string"])
            self.assertEqual(got[("system", s, 0, "hash")][0], ["string"])
        self.assertEqual(got[("system",)][0], ["empty object", "flag", "object"])

    def test_alternatives_of_a_reader_are_united_and_readers_intersected(self):
        one = '''
_list(v) := v if is_array(v)

_list(v) := [v] if is_string(v)
'''
        got = self.derive(one + 'findings := [upper_bound | some x in _list(_get(_cfg, ["k"])); upper_bound := startswith(x, "a")]')
        self.assertEqual(got[("k",)][0], ["empty list", "list", "string"])
        got = self.derive(one + 'findings := [1 | some x in _list(_get(_cfg, ["k"])); startswith(x, "a"); startswith(_get(_cfg, ["k"]), "a")]')
        self.assertEqual(got[("k",)][0], ["string"])

    def test_keys_that_count_as_statements_have_their_values_checked(self):
        keys = "\n\n".join(self.shapes.PRIMITIVES[n] for n in ("_active_keys",))
        got = self.derive(keys + """

_from(t) := v if {
	v := _get(t, ["from"])
	is_object(v)
}

findings := [x |
	some fam in _active_keys(_get(_cfg, ["family"]))
	x := count(_active_keys(_from(_get(_cfg, ["family", fam]))))
]""")
        for path in (("family", "*"), ("family", "*", "from", "*")):
            self.assertNotIn("empty list", got[path][0])
            self.assertIn("flag", got[path][0])
        self.assertIn(("family", "*", "from", "*", 0), got)

    def test_an_unclassified_reader_stops_generation(self):
        for name, rules in {
            "builtin": 'findings := [json.marshal(_get(_cfg, ["system"]))]',
            "computed key": 'findings := [x | x := _get(_cfg, [lower(input.declared.k)])]',
            "walk below the root": 'findings := [x | walk(_get(_cfg, ["system"]), [_, x])]',
            "keys of an untested value": 'findings := [k | some k, _ in _get(_cfg, ["system"])]',
            "keys without their values": 'findings := [k | o := _get(_cfg, ["system"]); is_object(o); some k in object.keys(o)]',
            "keys of a typed value": 'findings := [k | o := _get(_cfg, ["system"]); is_object(o); some k, _ in o]',
            "no kind in common": 'findings := [1 | startswith(_get(_cfg, ["k"]), "a"); count(_get(_cfg, ["k"])) > 0]',
        }.items():
            with self.subTest(name), self.assertRaises(self.shapes.Unclassified):
                self.derive(rules)

    def test_a_changed_primitive_stops_generation(self):
        with self.assertRaises(self.shapes.Unclassified):
            self.shapes.derive('package p\n\nimport rego.v1\n\n_get(o, p) := object.get(o, p, null)\n\nfindings := [_get(input.config, ["a"])]\n')


SWEEP = """package sweep

import rego.v1

import data.stig.@KEY@.core
import data.stig.@KEY@_test.green_fixture
import data.stig.@KEY@_unreadable_config_test as t

# ── every wrong kind at every read path ──
turns := numbers.range(0, count(t._samples) - 1)

unnamed contains [depth, turn] if {
	some depth in numbers.range(1, max([count(x[0]) | some x in t._read_paths]))
	some turn in turns
	not t._names_every_place(depth, turn)
}

# ── every wrong container around every finding ──
_wrong(v) := [null, true, false, "", "x", 7, [v], [[v]], [], ["x"]] if is_object(v)

_wrong(v) := [null, false, "", [null, null], {"0": null}, []] if v == [null]

_wrong(v) := array.concat(
	[null, true, false, "", [v], {"x": v}, [null, null], [""], [{}], array.concat(v, [null]), array.concat(v, [""]), array.concat(v, [{}]), array.concat(v, [true])],
	[w | count([e | some e in v; is_object(e)]) > 0; some w in ["x", 7, ["x"], array.concat(v, ["x"])]],
) if {
	is_array(v)
	v != [null]
}

_wrong(v) := [null, true, false, "", [v], [[v]], {"x": v}] if {
	not is_object(v)
	not is_array(v)
}

# other configurations, not damage: one value where the readers take one instead of an object, and an empty list
_another_form(p, v, w) if {
	is_object(v)
	type_name(w) in {"string", "number"}
	w != ""
	some [q, pattern] in t._read_paths
	q == array.slice(p, 1, count(p))
	type_name(w) in core._read_shapes[pattern]
}

_another_form(p, v, []) if {
	is_array(v)
	v != [null]
}

evaluated := sum([count(_wrong(object.get(json.patch(green_fixture, row[1]), p, null))) | some row in input.rows; some p in row[2]])

better contains [row[0], p, w, worse] if {
	some row in input.rows
	inp := json.patch(green_fixture, row[1])
	open := {id | some id, s in t._statuses(inp); s == "Open"}
	some p in row[2]
	v := object.get(inp, p, null)
	some w in _wrong(v)
	not _another_form(p, v, w)
	doc := t._put(inp, p, w)
	core._config_readable with input as doc
	after := t._statuses(doc)
	worse := {id | some id in open; after[id] != "Open"}
	count(worse) > 0
}
"""


@unittest.skipUnless(shutil.which(OPA), "opa not found")
class JuniperSweeps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import gen_juniper
        cls.gen, cls.platforms = gen_juniper, gen_juniper.platforms()

    def module(self, key):
        return os.path.join(ROOT, "benchmarks", "stig", key)

    def query(self, key, query, data=None):
        with tempfile.TemporaryDirectory() as d:
            rego, doc = os.path.join(d, "sweep.rego"), os.path.join(d, "input.json")
            with open(rego, "w") as f:
                f.write(SWEEP.replace("@KEY@", key))
            with open(doc, "w") as f:
                json.dump(data or {}, f)
            r = subprocess.run([OPA, "eval", "-f", "json", "-d", self.module(key), "-d", rego, "-i", doc, query], capture_output=True, text=True)
        out = json.loads(r.stdout)
        self.assertIn("result", out, r.stdout[:1500])
        return out["result"][0]["expressions"][0]["value"]

    def test_every_wrong_kind_at_every_read_path_is_named(self):
        for key in self.platforms:
            with self.subTest(key):
                self.assertEqual(self.query(key, "data.sweep.unnamed"), [])

    def test_no_wrong_container_makes_any_rule_better(self):
        with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
            for key, cfg in self.platforms.items():
                green = self.query(key, f"data.stig.{key}_test.green_fixture")
                rows = self.gen.failing_configs(green, cfg["rules"])
                rows = [[sid, ops, [p]] for sid, ops, places in rows for p in places]
                parts = [rows[i::24] for i in range(24)]
                got = list(pool.map(lambda part: self.query(key, "[data.sweep.evaluated, data.sweep.better]", {"rows": part}), parts))
                with self.subTest(key):
                    self.assertGreater(sum(n for n, _ in got), 5 * len(rows))
                    self.assertEqual([b for _, better in got for b in better], [])

    def test_rule_tests_pass_with_the_gate_in_force(self):
        """the generated rule tests answer the gate (`with ..._config_readable as true`); here they run without that"""
        for key in self.platforms:
            with self.subTest(key), tempfile.TemporaryDirectory() as d:
                for path in glob.glob(os.path.join(self.module(key), "*.rego")) + [os.path.join(self.module(key), "tests", f"test_stig_{key}.rego")]:
                    with open(path) as f:
                        text = re.sub(r" with [\w.]+\._config_readable as true", "", f.read())
                    with open(os.path.join(d, os.path.basename(path)), "w") as f:
                        f.write(text)
                r = subprocess.run([OPA, "test", d, "--timeout", "60s"], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stdout[-1500:])


if __name__ == "__main__":
    unittest.main()
