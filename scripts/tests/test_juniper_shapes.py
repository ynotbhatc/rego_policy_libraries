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

    def test_read_shapes_fit_the_yang_models(self):
        """every form display json gives a node of the YANG model is readable where the rules read it"""
        import juniper_yang
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "juniper_yang_kinds.txt")) as f:
            rows = [line.rstrip("\n").split(" ", 2) for line in f if not line.startswith("#")]
        model = {}
        for names, kind, path in rows:
            for name in names.split(","):
                model.setdefault(name, {})[path] = kind
        used = set()
        for name, keys in juniper_yang.MODELS.items():
            for key in keys:
                with open(os.path.join(ROOT, "benchmarks", "stig", key, "core.rego")) as f:
                    shapes = {"/".join(str(s) for s in p): v for p, v in self.shapes.derive(f.read()).items()}
                for path, (kinds, _) in shapes.items():
                    if path.endswith("/0"):              # judged with its list
                        continue
                    top = path[len(juniper_yang.RI):] if path.startswith(juniper_yang.RI) else path
                    nodes = model[name].get(path) or model[name].get(top)
                    if nodes is None:
                        why = [p for p, _ in NOT_IN_MODEL if re.search(p, path) or re.search(p, top)]
                        used.update(why)
                        self.assertTrue(why, f"{key}: {path} is in no {name} model: extract the table again (juniper_yang.py) or correct the reader")
                        continue
                    for node in nodes.split("|"):
                        node, _, ids = node.partition(":")
                        self.assertLessEqual(DISPLAY_JSON[node], set(kinds), f"{key}: {path} is a {node} in the {name} model")
                        if node in ("list", "values"):
                            row, want = shapes[path + "/0"], "object" if node == "list" else "string"
                            self.assertIn(want, row[0], f"{key}: an entry of {path}")
                            if node == "list" and row[1]:
                                self.assertTrue(set(ids.split(",")) & set(row[1]), f"{key}: {path} is keyed by {ids}, the gate wants {row[1]}")
        self.assertEqual([p for p, _ in NOT_IN_MODEL if p not in used], [], "reasons no path needs any more")

    def test_read_shapes_hold_only_what_junos_writes(self):
        """the other direction: where the model says what Junos writes, the gate reads nothing else. A statement without a
        value is [null], true or {} (never {"0": null}, a text or a list); an entry of a list of values is a value"""
        import juniper_yang
        written = {"empty": {"flag", "true", "empty object"}, "values": {"list", "empty list", "string", "number"},
                   "list": {"list", "empty list", "object", "string", "number"}}
        for name, keys in juniper_yang.MODELS.items():
            for key in keys:
                with open(os.path.join(ROOT, "benchmarks", "stig", key, "core.rego")) as f:
                    text = f.read()
                table = self.shapes.model_kinds(key)
                self.assertTrue(table, key)
                gate = {"/".join(str(s) for s in p): set(v[0]) for p, v in self.shapes.derive(text).items()}
                for path, kinds in gate.items():
                    row = path.endswith("/0")
                    at = path[:-2] if row else path
                    top = at[len(juniper_yang.RI):] if at.startswith(juniper_yang.RI) else at
                    nodes = table.get(at) or table.get(top)
                    if not row and nodes and "container" in nodes and nodes <= {"container", "empty"}:
                        # a container read for its presence only takes no text, number and list together
                        self.assertFalse({"list", "string", "number"} <= kinds, f"{key}: {path} is a container")
                    if not nodes or not all(n in written for n in nodes):
                        continue
                    if row:
                        if nodes == {"values"}:
                            self.assertLessEqual(kinds, {"string", "number"}, f"{key}: an entry of {at}")
                        continue
                    self.assertLessEqual(kinds, set().union(*(written[n] for n in nodes)), f"{key}: {path} is a {'|'.join(sorted(nodes))}")
                    if nodes == {"empty"}:
                        self.assertIn(f'"{path}": {{', text)          # the committed table is the derived one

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


# Paths the rules read that are in none of the YANG models of the platform (juniper_yang_kinds.txt), each with its reason.
# They are extra forms beside a documented one, or statements of another release or platform: they can only add evidence.
NOT_IN_MODEL = [
    (r"(^|/)(list_name|name)$", "an entry of a list of values may be an object with its name (simplified form)"),
    (r"^class-of-service/interfaces/0(/|$)", "simplified form: the list directly under interfaces"),
    (r"/loss-priority/0/code-points?(/|$)", "classifiers say code-points, rewrite-rules code-point; one reader takes both"),
    (r"^class-of-service/interfaces/interface/0/(classifiers|forwarding-class-set)(/|$)", "interface-level CoS of QFX and ELS switches (junos-qfx)"),
    (r"^firewall/(family/[^/]+/)?filter/0/term/0/from/", "one filter reader for every family and platform: each platform has some of these conditions"),
    (r"^policy-options/policy-statement/0/(term/0/)?from/(route-filter|source-address-filter|prefix-list-filter)/",
     "match types are the list keys choice-ident and choice-value in YANG; display json writes them as statements (exact, upto ...)"),
    (r"^policy-options/route-filter-list/0/(route-filter|address)(/|$)", "simplified form of rf_list"),
    (r"^policy-options/route-filter-list/0/rf_list/", "match types, as for route-filter"),
    (r"^protocols/bgp/((group/0/neighbor/0/)?type)$", "type is a group statement; the reader falls back from neighbor to group to global"),
    (r"^protocols/msdp/(group/0/)?(active-source-limit|authentication-key)(/|$)", "the reader falls back from peer to group to global"),
    (r"^protocols/ospf3?/area/0/interface/0/authentication/keychain$", "OSPF keychain authentication came after Junos 23.1"),
    (r"^protocols/rip/(export(/|$)|group/0/authentication-(key|type)$|interface(/|$))", "the reader accepts the setting at any level of rip"),
    (r"^routing-instances/instance/0/protocols/(igmp|mld|l2circuit|router-advertisement)(/|$)", "not supported in an instance; one reader for the global and the instance protocols"),
    (r"^protocols/lldp-med/disable$", "lldp-med is disabled per interface; the general reader asks for both"),
    (r"^interfaces/interface/0/member(/|$)", "a statement of interface-range; one reader for interfaces and ranges"),
    (r"^interfaces/interface(-range)?/0/(gig)?ether-options/802\.3ad(/|$)", "simplified form of ieee-802.3ad"),
    (r"^system/(login/user/0/authentication|root-authentication)/plain-text-password$", "a CLI prompt; never stored, so its presence is a finding"),
    (r"^system/services/(rlogin|rsh|tftp|web-management/http)(/|$)", "removed before Junos 23.1; a finding on the releases that have it"),
    (r"^system/phone-home(/|$)", "zero-touch provisioning of EX and QFX; not in the 23.1 EX model"),
    (r"^system/internet-options/no-tcp-reset/drop-all-tcp$", "simplified form of the word drop-all-tcp"),
    (r"^system/syslog/console/contents(/|$)", "simplified form: console with contents, as file and host have"),
    (r"^security/policies/default-policy/(deny|permit)-all$", "the form before default-action"),
    (r"^security/dynamic-vpn(/|$)", "dynamic VPN of the branch SRX; removed before Junos 23.1"),
    (r"^security/ipsec(/security-association(/|$)|$)", "manual IPsec SA for OSPF: in the junos-ex and junos-es models, not in the junos one"),
    (r"^security/ipsec/vpn/0/(manual|no-anti-replay)(/|$)", "manual VPN of earlier releases; no-anti-replay stands under ike"),
    (r"^chassis/disk-partition/0/level/0/free-space/value$", "simplified form of thres-free"),
]
# YANG node kind -> the kinds display json uses for it
DISPLAY_JSON = {"container": {"object", "flag", "empty object"}, "list": {"list"}, "values": {"list"}, "empty": {"flag"}, "enum": {"string"},
                "number": {"string", "number"}, "text": {"string"}}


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

# ── entries written as an object ({"0": entry}) at every depth ──
unnumbered contains depth if {
	some depth in numbers.range(1, max([count(x[0]) | some x in t._read_paths]))
	not t._numbered_named(depth)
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

# ── a statement moved into an applied group hides no finding ──
moved := sum([count(row[2]) | some row in input.moves])

hidden contains [row[0], path, worse] if {
	some row in input.moves
	inp := json.patch(green_fixture, row[1])
	core._config_readable with input as inp
	open := {id | some id, s in t._statuses(inp); s == "Open"}
	some [path, move] in row[2]
	doc := json.patch(inp, move)
	core._config_readable with input as doc
	after := t._statuses(doc)
	worse := {id | some id in open; after[id] != "Open"}
	count(worse) > 0
}
"""


def group_moves(config, patch):
    """[path, JSON patch] for every part of a configuration around the places a patch changed: the part is taken out of the
    tree and put into an applied group. Resolved, both configurations are the same"""
    ptr = lambda p: "/config" + "".join("/" + str(k).replace("~", "~0").replace("/", "~1") for k in p)
    touched = [o["path"] for o in patch if o["path"].startswith("/config/")]
    out, seen = [], set()

    def body(node, path, value):
        if not path:
            return value
        inner = body(node[path[0]], path[1:], value)
        if isinstance(node, dict):
            return {path[0]: inner}
        row = node[path[0]]
        if len(path) > 1:
            inner = {**{k: row[k] for k in ("name", "list_name", "address", "from-zone-name", "to-zone-name") if k in row and k != path[1]}, **inner}
        return [inner]

    def walk(node, path, above):
        here = ptr(path)
        near = any(t == here or t.startswith(here + "/") or here.startswith(t + "/") for t in touched)
        if path and near and path[-1] not in ("name", "list_name", "address", "from-zone-name", "to-zone-name"):
            shape = tuple("0" if isinstance(k, int) else k for k in path)
            if shape not in seen:
                seen.add(shape)
                cut = path                               # without leaving an empty container behind
                while len(cut) > 1 and len(above[len(cut) - 1]) == 1:
                    cut = cut[:-1]
                group = {"name": "G", **body(config, path, node)}
                out.append([here, [{"op": "remove", "path": ptr(cut)}, {"op": "add", "path": "/config/groups", "value": [group]},
                                   {"op": "add", "path": "/config/apply-groups", "value": ["G"]}]])
        if path and not near:
            return
        items = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
        for k, v in items:
            if v is not None and not str(k).startswith("@"):
                walk(v, path + [k], above + [node])

    walk(config, [], [])
    return out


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

    def test_entries_written_as_an_object_are_named_at_every_depth(self):
        for key in self.platforms:
            with self.subTest(key):
                self.assertEqual(self.query(key, "data.sweep.unnumbered"), [])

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

    def test_a_statement_moved_into_an_applied_group_hides_no_finding(self):
        """the whole-tree and group conditions stand wherever a rule is not monotone: no rule gets better, whatever is moved"""
        with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
            for key, cfg in self.platforms.items():
                green, rows = self.query(key, f"data.stig.{key}_test.green_fixture"), []
                for sid in sorted(cfg["rules"]):
                    for bad in cfg["rules"][sid]["bads"]:
                        if isinstance(bad, dict):
                            continue
                        new = bad(json.loads(json.dumps(green)))
                        changes = self.gen._changes(green, new)
                        ptr = lambda p: "".join("/" + str(k).replace("~", "~0").replace("/", "~1") for k in p)
                        patch = [{"op": o, "path": ptr(p), **({} if o == "remove" else {"value": v})} for o, p, v in changes]
                        if isinstance(new.get("config"), dict):
                            rows.append([sid, patch, group_moves(new["config"], patch)])
                rows = [x for x in rows if x[2]]
                parts = [rows[i::24] for i in range(24)]
                got = list(pool.map(lambda part: self.query(key, "[data.sweep.moved, data.sweep.hidden]", {"moves": part}), parts))
                with self.subTest(key):
                    self.assertGreater(sum(n for n, _ in got), len(rows))
                    self.assertEqual([h for _, hidden in got for h in hidden], [])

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
