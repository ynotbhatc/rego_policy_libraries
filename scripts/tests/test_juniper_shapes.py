"""The readability gate of the Juniper STIG modules: its table of readable kinds is derived from the rules
(tools/stig_generators/gen_juniper_shapes.py) and generation stops at a reader that is not classified."""
import os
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
        get = self.shapes.PRIMITIVES["_get"] + "\n\n" + self.shapes.PRIMITIVES["_inactive_step"]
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
        keys = "\n\n".join(self.shapes.PRIMITIVES[n] for n in ("_active_keys", "_all_inactive", "_entry_inactive"))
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


if __name__ == "__main__":
    unittest.main()
