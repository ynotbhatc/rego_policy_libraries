#!/usr/bin/env python3
"""Juniper STIG modules (EX switch NDM/L2S/RTR, Router NDM/RTR, SRX NDM/ALG/VPN/IDPS) — hand-authored
logic, catalog-verified, every rule.

    PATH=<dir with opa>:$PATH python3 tools/stig_generators/gen_juniper.py [platform ...]   # default: all built
    python3 tools/stig_generators/gen_juniper.py --check      # committed modules against this generator (no catalog needed)

Every platform covers EVERY rule in its catalog with a TWO-WAY gate (a catalog rule without an entry, or an
entry without a catalog rule, aborts generation). Each rule was written against its own check text.

FAIL-CLOSED: each rule lists the evidence it needs; absent evidence makes it Open with detail
"<STIG-ID>: evidence missing — <field> not collected". Rules that pass on the ABSENCE of a setting (no telnet,
SNMP not used) also require input.collection_status.config == "ok", so a partial fetch cannot pass them.
Documentation, interview and procedure reviews read input.attest.<key> == true (Open "not attested"
otherwise). Not_Applicable is given only where DISA's text states the clause, and only on an explicit
declaration. Every finding carries check_type (machine / attestation / machine+attestation) and detail.

Juniper input contract (one evaluation per device):
  input.config                 : the Junos configuration tree as JSON — the object under "configuration" from
                                 `show configuration | display inheritance no-comments | display json`
                                 (junipernetworks.junos.junos_command, or junos_config/junos_facts with
                                 config_format=json). display inheritance resolves apply-groups, so settings
                                 that live in groups are seen; without it they are not (and the rule fails).
                                 Named lists are arrays of {"name": ...}; presence flags are [null]; integers
                                 may be numbers or decimal strings (converted, never defaulted). Elements
                                 marked "@": {"inactive": true} (or "@<leaf>": {"inactive": true}) do not count.
  input.collection_status.config : "ok" when the WHOLE tree was fetched (not one hierarchy)
  input.declared.<key>         : site facts the configuration cannot reveal (named per rule in the module):
                                 aaa_broker_assigns_authorization (bool), max_concurrent_management_sessions
                                 (number documented in the SSP), ntp_fips_auth_unsupported (bool),
                                 management_interfaces (list of interface names), and the per-STIG keys listed
                                 in each module header
  input.attest.<key>           : organizational attestations (see each rule)
Each rule's comment names the configuration paths it reads.
"""
import json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from gen_k8s import SEV, MAIN_TMPL, esc, rego_ident, rego_lines  # noqa: E402
import gen_juniper_lib as L  # noqa: E402
import gen_juniper_shapes as SH  # noqa: E402

# gen_juniper_lib.HELPERS with the numeric guard restated where a rule body compares a value read through _n_in
# (scripts/check_numeric_guards.py, #300): _n_in ends in _num, which yields only numbers, but the lint reads one
# body at a time. The library text is left as it is; the guard is added here, at its one consumer.
_IDLE_OLD = '\t\tt := _n_in(c, ["idle-timeout"])\n\t\tt >= 1\n'
_IDLE_NEW = '\t\tt := _n_in(c, ["idle-timeout"])\n\t\tis_number(t)\n\t\tt >= 1\n'
assert L.HELPERS.count(_IDLE_OLD) == 1, "gen_juniper_lib._idle_timeout_le changed shape"
HELPERS = L.HELPERS.replace(_IDLE_OLD, _IDLE_NEW)

# N/A selectors are evidence (bad-input check, scripts/check_bad_input_fails.py): a declared or collected fact an N/A
# clause compares (input.declared.X == true / false / "text", or a helper standing for one) joins the rule's evidence
# (absent or null: evidence missing) and every alternative checks its type, so a selector that is not a real answer
# leaves the rule Open instead of quietly taking the evaluated branch.
_SEL_EQ = re.compile(r'\binput\.((?:declared|facts)\.[\w.]+) == (true|false|"[^"]*")')
SELECTOR_HELPERS = {"_rt_backbone": ("declared.dodin_backbone", "true"), "_rt_true_oobm": ("declared.true_oobm", "true"),
                    "_ex_true_oobm": ("declared.true_oobm", "true")}


def typed_selectors(rules):
    """rules, and {selector path: the value that does not trigger its N/A clause} for the green fixture"""
    defaults = {}
    for spec in rules.values():
        found = []
        for alt in spec.get("na") or []:
            for line in alt:
                found += _SEL_EQ.findall(line)
                found += [v for h, v in SELECTOR_HELPERS.items() if re.search(rf"(?<![\w.]){re.escape(h)}\b", line)]
        paths, checks = [], []
        for path, val in found:
            t = tuple(path.split("."))
            if t not in paths:
                paths.append(t)
                checks.append(f"is_boolean(input.{path})" if val in ("true", "false") else f"is_string(input.{path})")
                if val in ("true", "false"):
                    defaults.setdefault(t, val == "false")
        if paths:
            spec["selectors"] = paths
            spec["ev"] = list(spec["ev"]) + [p for p in paths if p not in spec["ev"]]
            spec["alts"] = [list(a) + [c for c in checks if c not in a] for a in spec["alts"]]
    return rules, defaults

REPO = os.path.join(HERE, "..", "..", "benchmarks", "stig")
CATS = os.path.join(HERE, "catalogs")


# ── tests/test_unreadable_config.rego ─────────────────────────────────────────────────────────────
# One finding per module that a wrong container must not hide: (rules Open, path, value). The first six are the inputs of
# the 2026-12-20 review (M3), reported compliant when the object stood in a list.
_SVC = ("system.services", {"telnet": {"connection-limit": 5}, "finger": {"connection-limit": 5}})
_NBR = ("protocols.bgp.group", [{"name": "PLAIN", "type": "external", "peer-as": 64999, "neighbor": [{"name": "198.51.100.1"}]}])
HIDDEN = {
    "juniper_router_ndm": [("JUNI-ND-001120", "snmp", {"community": [{"name": "public", "authorization": "read-write"}]})],
    "juniper_ex_switches_l2s": [("JUEX-L2-000010", *_SVC)],
    "juniper_router_rtr": [("JUNI-RT-000070", *_SVC), ("JUNI-RT-000020", *_NBR)],
    "juniper_ex_switches_rtr": [("JUEX-RT-000270", *_SVC), ("JUEX-RT-000290", *_NBR)],
    "juniper_ex_switches_ndm": [("JUEX-NM-000330", "system.root-authentication", {"encrypted-password": "$1$salt$hash"}),
                                ("JUEX-NM-000330", "system.root-authentication.encrypted-password", "$1$salt$hash")],
    "juniper_srx_sg_alg": [("JUSX-AG-000085", "system.services", {"dns": {"forwarders": [{"name": "192.0.2.53"}]}})],
    "juniper_srx_sg_ndm": [("JUSX-DM-000109", *_SVC)],
    "juniper_srx_sg_vpn": [("JUSX-VN-000012", "security.pki.ca-profile", [{"name": "UNCHECKED", "revocation-check": {"disable": [None]}}])],
    "juniper_srx_sg_idps": [("JUSX-IP-000003", "security.idp", {"active-policy": "idp-std", "idp-policy": [{"name": "idp-std", "rulebase-ips": {"rule": [
        {"name": "r1", "match": {"attacks": {"predefined-attack-groups": ["Critical"]}}, "then": {"action": {"no-action": [None]}}}]}}]})],
}


def _set_op(green, path, value):
    """a JSON patch that sets config.<path> (missing parents created); a list value is added to the list that is there"""
    d, ops, at = green["config"], [], "/config"
    keys = path.split(".")
    for n, k in enumerate(keys):
        at += "/" + k.replace("~", "~0").replace("/", "~1")
        last = n == len(keys) - 1
        if k not in d or last:
            if last and isinstance(d.get(k), list) and isinstance(value, list):
                return ops + [{"op": "replace", "path": at, "value": d[k] + value}]
            ops.append({"op": "add", "path": at, "value": value if last else {}})
            d = {}
        else:
            d = d[k]
    return ops


def _changes(a, b, p=()):
    """the JSON patch from a to b, and the places it changes"""
    if a == b:
        return []
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for k in a:
            out += _changes(a[k], b[k], p + (k,)) if k in b else [("remove", p + (k,), None)]
        return out + [("add", p + (k,), b[k]) for k in b if k not in a]
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        return [c for i, (x, y) in enumerate(zip(a, b)) for c in _changes(x, y, p + (i,))]
    return [("replace", p, b)]


def failing_configs(green, rules):
    """[rule, JSON patch, places]: every fail mutation of every rule that changes the configuration, with the objects and
    lists around each change (each once). A wrong container in any of those places must not turn the rule's finding into a pass"""
    ptr = lambda p: "".join("/" + str(k).replace("~", "~0").replace("/", "~1") for k in p)
    out, seen, tested = [], set(), set()
    for sid in sorted(rules):
        for m in rules[sid]["bads"]:
            if isinstance(m, dict):
                continue
            new = m(json.loads(json.dumps(green)))
            ch = _changes(green, new)
            if not any(p[0] == "config" for _, p, _ in ch):
                continue
            places, around = set(), set()
            for op, p, v in ch:
                if p[0] != "config" or any(str(k).startswith("@") for k in p):
                    continue
                around |= {p[:i] for i in range(2, len(p))}
                old = green
                try:
                    for k in p:
                        old = old[k]
                except (KeyError, IndexError):
                    old = None
                # the changed value itself, unless the mutation already is a wrong container
                if op == "add" or (op == "replace" and type(old) is type(v)):
                    places.add(p)
            # the gate names a wrong container whatever rule reads it: one rule per container is enough
            places |= around - tested
            tested |= around
            ops = [{"op": o, "path": ptr(p), **({} if o == "remove" else {"value": v})} for o, p, v in ch]
            row = [sid, ops, sorted(([str(k) if isinstance(k, str) else k for k in p] for p in places), key=str)]
            if places and json.dumps(row) not in seen:
                seen.add(json.dumps(row))
                out.append(row)
    return out


_UT_HEAD = r"""package stig.@KEY@_unreadable_config_test

import data.stig.@KEY@_test.green_fixture
import rego.v1

# One document-level gate (_config_readable in core.rego): what is not a readable kind of value at a path the rules read
# leaves every rule Open, names the path, and the report is not compliant; a path no rule reads does not matter.
# Generated by tools/stig_generators/gen_juniper.py.

_ptr(p) := concat("", [x | some k in p; x := concat("", ["/", replace(replace(sprintf("%v", [k]), "~", "~0"), "/", "~1")])])

_name(p) := concat(".", [sprintf("%v", [k]) | some i, k in p; i > 0])

_put(doc, p, v) := json.patch(doc, [{"op": "replace", "path": _ptr(p), "value": v}])

_missing := {"nothing": "there"}

_statuses(inp) := {f.stig_id: f.status | some f in fs} if fs := data.stig.@KEY@.core.findings with input as inp

_all_open(inp, path) if {
	fs := data.stig.@KEY@.core.findings with input as inp
	count(fs) > 0
	every f in fs {
		f.status == "Open"
		contains(f.detail, path)
	}
	data.stig.@KEY@.compliance_report.compliant == false with input as inp
}

# ── a finding stays a finding when a container around it is wrong ────────────────────────────────
# the findings of the 2026-12-20 review: Open as configured, every rule Open once wrapped in a list
_hidden := @HIDDEN@

test_hidden_findings_stay_open if {
	every h in _hidden {
		inp := json.patch(green_fixture, h.patch)
		f := data.stig.@KEY@.core[h.finding] with input as inp
		f.status == "Open"
		contains(f.detail, "check failed")
		every wrong in h.wrong {
			v := object.get(inp, h.place, _missing)
			v != _missing
			_all_open(_put(inp, h.place, _wrap(wrong, v)), _name(h.place))
		}
	}
}

_wrap("list", v) := [v]

_wrap("names", v) := [e.name | some e in v]

# the only entry of the list at the place is a name instead of an object
_wrap("neighbor names", v) := [_neighbor_names(e) | some e in v]

_neighbor_names(e) := object.union(e, {"neighbor": [n.name | some n in e.neighbor]}) if e.name == "PLAIN"

_neighbor_names(e) := e if e.name != "PLAIN"

test_readable_configuration_with_a_finding_is_judged_by_its_rules if {
	every h in _hidden {
		data.stig.@KEY@.core._config_readable with input as json.patch(green_fixture, h.patch)
	}
}

# every fail mutation of every rule: [rule, JSON patch on the green fixture, the places around the change]
_failing := @FAILING@

# wrong containers for a value, whatever the gate says about it (not the valid empty or single-value forms)
_wrong(v) := [null, true, "x", [v], [[v]], []] if is_object(v)

_wrong(v) := [null, false, "", [null, null], {"0": null}] if v == [null]

_wrong(v) := array.concat(
	[null, true, [v], {"x": v}, array.concat(v, [null]), array.concat(v, [""]), array.concat(v, [{}])],
	[w | count([e | some e in v; is_object(e)]) > 0; some w in ["x", ["x"], array.concat(v, ["x"])]],
) if {
	is_array(v)
	v != [null]
}

_wrong(v) := [null, true, [v], [[v]], {"x": v}] if {
	not is_object(v)
	not is_array(v)
}

# a single value where the readers take one instead of the object (mac-table-size 1024) is another configuration, not damage
_another_form(p, v, w) if {
	is_object(v)
	some pattern in data.stig.@KEY@.core._patterns(array.slice(p, 1, count(p)))
	data.stig.@KEY@.core._kind(w) == "string"
	"string" in data.stig.@KEY@.core._read_shapes[pattern]
}

# one test part: every @N@th [rule and place]
_failing_places := [[row, p] | some row in _failing; some p in row[2]]

_hides_nothing(part) if {
	every i, x in _failing_places {
		_not_this_part(i, part, x)
	}
}

_not_this_part(i, part, _) if i % @N@ != part

_not_this_part(i, part, [row, p]) if {
	i % @N@ == part
	inp := json.patch(green_fixture, row[1])
	before := data.stig.@KEY@.core[row[0]] with input as inp
	before.status == "Open"
	open := {id | some id, s in _statuses(inp); s == "Open"}
	v := object.get(inp, p, _missing)
	every w in [w | some w in _wrong(v); not _another_form(p, v, w)] {
		_still_open(_put(inp, p, w), open)
	}
}

# no rule of the module gets a better result: the document is unreadable (every rule is Open, tested above), or each rule
# that was Open still is
_still_open(doc, _) if not data.stig.@KEY@.core._config_readable with input as doc

_still_open(doc, open) if {
	data.stig.@KEY@.core._config_readable with input as doc
	after := _statuses(doc)
	every id in open { after[id] == "Open" }
}

# ── every read path of the green fixture, every kind of value its readers do not handle ──────────
_samples := {
	"null": null, "false": false, "empty string": "", "true": true, "flag": [null], "string": "x", "number": 7,
	"object": {"x": 1}, "empty object": {}, "list": ["x"], "empty list": [],
	"list with null": [null, null], "list with an empty string": [""], "list with an empty object": [{}], "list with true": [true],
}

# the green fixture's read paths: [path, pattern]
_read_paths := {[p, pattern] |
	walk(green_fixture.config, [p, _])
	count(p) > 0
	some pattern in data.stig.@KEY@.core._patterns(p)
}

_sorted_paths := sort([x | some x in _read_paths])

_unreadable(kinds, kind) if {
	kind in {"null", "false", "empty string"}
	is_set(kinds)
}

_unreadable(kinds, kind) if {
	_samples[kind]
	not startswith(kind, "list with")
	not kind in kinds
}

_unreadable(kinds, kind) if {
	startswith(kind, "list with")
	is_set(kinds)
}

# places of one depth do not contain one another, so they are damaged together: one document per depth and kind
_places(depth, kind) := {x |
	some x in _read_paths
	count(x[0]) == depth
	_unreadable(data.stig.@KEY@.core._read_shapes[x[1]], kind)
	not _readable_once_null(x[0], kind)
}

# the only entry of a list made null reads as [null], which can be a readable value of the statement the list belongs to
_readable_once_null(p, kind) if {
	_only_entry_null(array.concat(["config"], p), kind)
	every pattern in data.stig.@KEY@.core._patterns(array.slice(p, 0, count(p) - 1)) {
		"flag" in data.stig.@KEY@.core._read_shapes[pattern]
	}
}

_names_every_place(depth) if {
	every kind, _ in _samples {
		_named(_places(depth, kind), kind)
	}
}

_named(places, _) if count(places) == 0

_named(places, kind) if {
	count(places) > 0
	inp := json.patch(green_fixture, _replacements(places, kind))
	paths := data.stig.@KEY@.core._unreadable_paths with input as inp
	not data.stig.@KEY@.core._config_readable with input as inp
	every x in places {
		_under(paths, _name(_place(array.concat(["config"], x[0]), kind)))
	}
}

_replacements(places, kind) := [{"op": "replace", "path": _ptr(array.concat(["config"], x[0])), "value": _samples[kind]} | some x in places]

_under(paths, name) if name in paths

# a list that holds a wrong entry is named with the place of the entry
_under(paths, name) if {
	some path in paths
	startswith(path, concat("", [name, "."]))
}

# the only entry of a list made null reads as [null]: the list itself is the place
_place(p, kind) := p if not _only_entry_null(p, kind)

_place(p, kind) := array.slice(p, 0, count(p) - 1) if _only_entry_null(p, kind)

_only_entry_null(p, "null") if {
	is_number(p[count(p) - 1])
	count(object.get(green_fixture, array.slice(p, 0, count(p) - 1), [])) == 1
}

# ── valid configuration ──────────────────────────────────────────────────────────────────────────
test_green_fixture_is_readable if {
	data.stig.@KEY@.core._config_readable with input as green_fixture
}

# what no rule reads does not matter
test_paths_no_rule_reads_do_not_matter if {
	unread := {sprintf("%szz-unread-%d", [at, i]): v |
		some i, v in [null, true, false, "", 7, [], {}, [null], [{}], ["", null], {"@": null, "name": null, "vlan-id": [10]}]
		some at in ["", "@"]
	}
	inp := object.union(green_fixture, {"config": unread})
	data.stig.@KEY@.core._config_readable with input as inp
	_statuses(inp) == _statuses(green_fixture)
}

# display json attributes on every object and beside every value: comments, protection, active, a list of values annotated
# value by value
_attributes := {"protect": true, "comment": "/* operator note */", "active": true, "junos-configuration-metadata:active": true}

_annotated_inputs := [json.patch(green_fixture, array.concat(
	[{"op": "add", "path": concat("", [_ptr(array.concat(["config"], p)), "/@"]), "value": _attributes} |
		walk(green_fixture.config, [p, v])
		is_object(v)
	],
	[{"op": "add", "path": _ptr(array.concat(["config"], array.concat(array.slice(p, 0, count(p) - 1), [concat("", ["@", p[count(p) - 1]])]))), "value": w} |
		walk(green_fixture.config, [p, v])
		not is_object(v)
		count(p) > 0
		is_string(p[count(p) - 1])
		w := _leaf_attributes(v)
	],
))]

_leaf_attributes(v) := [x | some i, _ in v; x := [null, _attributes][i % 2]] if {
	is_array(v)
	v != [null]
	count([e | some e in v; is_object(e)]) == 0
}

_leaf_attributes(v) := _attributes if v == [null]

_leaf_attributes(v) := _attributes if not is_array(v)

test_attributes_change_no_status if {
	every inp in _annotated_inputs {
		data.stig.@KEY@.core._config_readable with input as inp
		_statuses(inp) == _statuses(green_fixture)
	}
}

# the two other forms of a statement without a value: {} (a presence container) and true (simplified form)
_statements_without_value := {[p, pattern] |
	some [p, pattern] in _read_paths
	object.get(green_fixture.config, p, null) == [null]
}

test_forms_of_a_statement_without_a_value if {
	every form in ["empty object", "true"] {
		inp := json.patch(green_fixture, [{"op": "replace", "path": _ptr(array.concat(["config"], x[0])), "value": _samples[form]} |
			some x in _statements_without_value
			form in data.stig.@KEY@.core._read_shapes[x[1]]
		])
		_statuses(inp) == _statuses(green_fixture)
	}
}

# ── activation markers at a path the rules read ──────────────────────────────────────────────────
_container := min([p[0] | some [p, _] in _read_paths; is_object(green_fixture.config[p[0]])])

test_unreadable_markers_leave_the_configuration_unreadable if {
	every m in [null, "inactive", [], [null], [{"inactive": true}], {"inactive": "true"}, {"inactive": null}, {"active": false}, {"junos-configuration-metadata:active": false}, {"junos-configuration-metadata:inactive": true}] {
		every place in [["config", _container, "@"], ["config", concat("", ["@", _container])]] {
			paths := data.stig.@KEY@.core._unreadable_paths with input as json.patch(green_fixture, [{"op": "add", "path": _ptr(place), "value": m}])
			_name(place) in paths
		}
	}
}

_value_lists := {p |
	some [p, pattern] in _read_paths
	"list" in data.stig.@KEY@.core._read_shapes[pattern]
	v := object.get(green_fixture.config, p, null)
	v != [null]
	count([e | some e in v; is_object(e)]) == 0
	count(v) > 0
}

_marker_place(p) := array.concat(["config"], array.concat(array.slice(p, 0, count(p) - 1), [concat("", ["@", p[count(p) - 1]])]))

test_a_switched_off_value_leaves_its_list_unreadable if {
	places := {_marker_place(p) | some p in _value_lists}
	inp := json.patch(green_fixture, [{"op": "add", "path": _ptr(place), "value": [{"inactive": true}]} | some place in places])
	paths := data.stig.@KEY@.core._unreadable_paths with input as inp
	every place in places {
		_name(place) in paths
	}
}

# ── the configuration itself ─────────────────────────────────────────────────────────────────────
test_config_that_is_not_an_object_leaves_no_rule_passed if {
	every c in ["x", [], [green_fixture.config], 7, true, false] {
		_all_open(_put(green_fixture, ["config"], c), "config")
	}
}

test_config_that_is_null_or_absent_leaves_no_rule_passed if {
	every inp in [_put(green_fixture, ["config"], null), json.remove(green_fixture, ["config"])] {
		fs := data.stig.@KEY@.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.@KEY@.compliance_report.compliant == false with input as inp
	}
}

# a damaged read path leaves every rule Open with the path in its detail (six places; the gate itself is tested for every place below)
_leaves_every_rule_open(part) if {
	places := [x | some i, x in _sorted_paths; i % ceil(count(_sorted_paths) / 6) == part; not _only_entry_null(array.concat(["config"], x[0]), "null")]
	count(places) > 0
	p := array.concat(["config"], places[0][0])
	_all_open(_put(green_fixture, p, null), _name(p))
}
"""
_UT_PART = r"""
test_wrong_containers_hide_no_finding_part_@R@ if {
	_hides_nothing(@R@)
}
"""
_UT_OPEN = r"""
test_damage_leaves_every_rule_open_part_@O@ if {
	_leaves_every_rule_open(@O@)
}
"""
_UT_DEPTH = r"""
test_wrong_kinds_at_depth_@D@_are_unreadable if {
	_names_every_place(@D@)
}
"""

def unreadable_test(key, green, rules):
    hidden = []
    for sid, path, value in HIDDEN[key]:
        wrong = ["neighbor names"] if path == _NBR[0] else ["names", "list"] if isinstance(value, list) else ["list"]
        hidden.append({"finding": f"finding_{rego_ident(sid)}", "place": ["config"] + path.split("."),
                       "patch": _set_op(green, path, value), "wrong": wrong})
    rows = [[f"finding_{rego_ident(s)}", ops, places] for s, ops, places in failing_configs(green, rules)]
    table = lambda xs: "[\n" + "".join(f"\t{json.dumps(x)},\n" for x in xs) + "]"
    depth = lambda v: 1 + max([depth(x) for x in (v.values() if isinstance(v, dict) else v)], default=0) if isinstance(v, (dict, list)) and v else 0
    parts = max(60, sum(len(r[2]) for r in rows) // 4)                # a test evaluates about four places
    text = (_UT_HEAD + "".join(_UT_DEPTH.replace("@D@", str(d + 1)) for d in range(depth(green["config"])))
            + "".join(_UT_OPEN.replace("@O@", str(o)) for o in range(6))
            + "".join(_UT_PART.replace("@R@", str(r)) for r in range(parts)))
    return (text.replace("@N@", str(parts)).replace("@KEY@", key)
            .replace("@HIDDEN@", table(hidden)).replace("@FAILING@", table(rows)))


def platforms():
    import gen_juniper_ndm as ndm
    out = dict(ndm.PLATFORMS)
    for mod in ("gen_juniper_l2s", "gen_juniper_srx", "gen_juniper_rtr"):
        try:
            out.update(__import__(mod).PLATFORMS)
        except ModuleNotFoundError:
            pass
    return out


KEY_MAIN = '''# METADATA
# title: "Bridge: expose stig_{key} under the /v1/data/<framework>/main/compliance_report entrypoint"
# custom:
#   class: security
#   framework: stig_{key}
#   source: disa
#   domains: {domains}
package stig_{key}.main

# Framework-key entrypoint bridge. The product addresses every framework by key at
# /v1/data/<key>/main/compliance_report; this package maps the key stig_{key} onto
# stig.{pkg}.main. Fail-closed: with no facts the report is non-compliant with an
# explicit finding, and the report object is always defined (never {{}}).
# Generated by tools/stig_generators/gen_juniper.py.

import data.stig.{pkg}.main as _t
import rego.v1

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_finding := {{
	"control": "FAIL-CLOSED",
	"title": "no facts supplied for stig_{key} — the assessment could not be evaluated; this is not a passing result",
	"severity": "high",
	"status": "open",
}}

default _target_compliant := false

_target_compliant if _t.compliant == true

default _target_violations := []

_target_violations := [v | some v in _t.violations]

_violations := array.concat(_target_violations, [_no_facts_finding]) if not _facts_supplied

_violations := _target_violations if _facts_supplied

default _compliant := false

_compliant if {{
	_facts_supplied
	_target_compliant
	count(_violations) == 0
}}

default _upstream := {{}}

_upstream := _t.compliance_report

compliance_report := object.union(_upstream, {{
	"framework_key": "stig_{key}",
	"compliant": _compliant,
	"violations": _violations,
	"violation_count": count(_violations),
	"facts_supplied": _facts_supplied,
}})

compliant := _compliant

violations := _violations
'''


def mut_expr(green, m, base="green_fixture"):
    removes, patch = L.apply_mut(green, m)
    e = base
    if removes:
        e = f"json.remove({e}, {json.dumps(removes)})"
    if patch:
        e = f"object.union({e}, {json.dumps(patch)})"
    return e


_STAMP = re.compile(r"^#   coverage:\n(?:#     .*\n)+", re.M)


def read_stamps(outdir):
    """the coverage block scripts/coverage_stamp.py wrote into each module's METADATA; a regeneration keeps it"""
    out = {}
    for n in os.listdir(outdir):
        if n.endswith(".rego"):
            m = _STAMP.search(open(os.path.join(outdir, n)).read())
            if m:
                out[n] = m[0]
    return out


def write_stamps(outdir, stamps):
    for n, block in stamps.items():
        p = os.path.join(outdir, n)
        text = open(p).read()
        head, rest = text.split("\npackage ", 1)
        open(p, "w").write(f"{head}\n{block}package {rest}")


def emit(key, cfg):
    cat = json.load(open(os.path.join(CATS, f"{key}.json")))
    by = {r["stig_id"]: r for r in cat["rules"]}
    rules, sel_defaults = typed_selectors(cfg["rules"])
    missing = [sid for sid in rules if sid not in by]
    if missing:
        raise SystemExit(f"{key}: logic entries without a catalog rule: {missing}")
    uncovered = [sid for sid in by if sid not in rules]
    if uncovered:
        raise SystemExit(f"{key}: catalog rules without logic: {uncovered}")
    bench, ver = cat["benchmark"], cat["version"]
    release = f"Release: {cat['release']} Benchmark Date: {cat['release_date']}"
    pkg = cfg["pkg"]
    outdir = os.path.join(REPO, key)
    os.makedirs(os.path.join(outdir, "tests"), exist_ok=True)
    stamps = read_stamps(outdir)
    n_att = sum(1 for s in rules.values() if s["kind"] == "attestation")
    n_mix = sum(1 for s in rules.values() if s["kind"] == "machine+attestation")
    n_mac = len(rules) - n_att - n_mix
    cat1 = sum(1 for sid in rules if SEV[by[sid]["severity"]] == "CAT I")
    meta = ["# METADATA", f'# title: "DISA STIG — {esc(bench)}"', "# custom:", "#   class: security",
            f"#   framework: stig_{key}", "#   source: disa", f"#   domains: {cfg['domains']}"]
    contract = __doc__.split("Juniper input contract")[1].split("Each rule's comment")[0]
    lines = meta + [f"package stig.{pkg}.core", "",
                    f"# DISA STIG — {bench}", f"# {ver} | {release}",
                    f"# {len(rules)} rules — every rule in the catalog ({cat1} CAT I): {n_mac} machine-checked,",
                    f"# {n_mix} machine-checked plus an attestation, {n_att} attestation-only (DISA's check is a",
                    "# documentation, interview or procedure review). IDs/severities/titles verified against the",
                    "# DISA XCCDF catalog (tools/stig_generators/gen_juniper.py; regenerate, don't hand-edit).",
                    "# FAIL-CLOSED: a rule whose evidence is absent is Open with detail",
                    '# "<STIG-ID>: evidence missing — <field> not collected"; attestations are Open until',
                    "# input.attest.<key> is true. Input contract (gen_juniper.py docstring):",
                    "#   Juniper input contract" + contract.split("\n")[0]]
    lines += ["#   " + l.rstrip() for l in contract.split("\n")[1:] if l.strip()]
    for l in cfg.get("header", []):
        lines.append("#   " + l)
    feat = sorted(sid for sid, s in rules.items() if s.get("na_feature"))
    if feat:
        lines += ["# FEATURE-ABSENT NOT_APPLICABLE (the library's reading; DISA's text for these rules states no N/A",
                  "# clause for the absent feature, though some carry DISA's DoDIN-backbone clause, which still decides",
                  "# first): a control is not evidenced by the absence of the feature it governs, so where the",
                  "# feature, protocol or role is absent the rule is Not_Applicable, not Not_a_Finding. This needs a",
                  "# whole-tree fetch (collection_status.config == \"ok\") of a real Junos tree and, where scope is",
                  "# declared, a present, correctly typed declaration; otherwise the rule stays Open. Rules:"]
        for n in range(0, len(feat), 5):
            lines.append("#   " + ", ".join(f"{sid} ({rules[sid]['na_feature']})" for sid in feat[n:n + 5]))
    lines += ["", "import rego.v1", HELPERS.rstrip(), cfg.get("helpers", "").rstrip(), ""]
    green = {}
    for sid in sorted(rules):
        L.jmerge(green, rules[sid]["green"], sid)
    green = L.jmerge(json.loads(json.dumps(cfg["base"])), green)
    # a selector the green fixture does not declare: the answer that leaves its rule evaluated
    for path, v in sel_defaults.items():
        cur = green
        for k in path[:-1]:
            cur = cur.setdefault(k, {})
        cur.setdefault(path[-1], v)
    finds, tests = [], []
    for sid in sorted(rules):
        s, r = rules[sid], by[sid]
        i, sev = rego_ident(sid), SEV[r["severity"]]
        evs = ", ".join(json.dumps(list(e)) for e in s["ev"])
        miss = (f"missing_{i} := [concat(\".\", p) | some p in [{evs}]; not _collected(p)]" if s["ev"]
                else f"missing_{i} := []")
        lines += [f"# {sid} | {r['vuln_id']} | {sev} | {s['kind']}"]
        if s.get("reads"):
            lines += [f"# reads: {s['reads']}"]
        lines += [miss, "", f"default {i} := false", ""]
        for alt in s["alts"]:
            lines += [i + " if {", f"\tcount(missing_{i}) == 0"] + rego_lines(alt) + ["}", ""]
        if s.get("na"):
            lines += [f"default na_{i} := false", ""]
            for alt in s["na"]:
                lines += [f"na_{i} if {{"] + rego_lines(alt) + ["}", ""]
        if s.get("fna"):
            lines += [f"default fna_{i} := false", ""]
            for alt in s["fna"]:
                lines += [f"fna_{i} if {{"] + rego_lines(alt) + ["}", ""]
        fail_word = "not attested" if s["kind"] == "attestation" else "check failed"
        # a Not Applicable clause stated by DISA (on an explicit declaration) decides before the check
        # an unreadable configuration is Open for every rule: no Not_a_Finding / Not_Applicable without a readable tree
        st = [f'status_{i} := "Open" if not _config_readable']
        dt = [f'detail_{i} := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["{sid}", concat(", ", sort([x | some x in _unreadable_paths]))]) if {{ not _config_readable; _collected(["config"]) }}']
        if s.get("na"):
            st.append(f'else := "Not_Applicable" if na_{i}')
            dt.append(f'else := "{sid}: Not_Applicable — {esc(s["na_expect"])}" if na_{i}')
        if s.get("fna"):        # feature absent (library reading; see the module header)
            st.append(("else := " if st else f"status_{i} := ") + f'"Not_Applicable" if fna_{i}')
            dt.append(("else := " if dt else f"detail_{i} := ") + f'"{sid}: Not_Applicable — {esc(s["fna_expect"])}" if fna_{i}')
        st.append(("else := " if st else f"status_{i} := ") + f'"Not_a_Finding" if {i}')
        dt.append(("else := " if dt else f"detail_{i} := ") + f'"{sid}: Not_a_Finding" if {i}')
        st.append('else := "Open"')
        dt.append(f'else := sprintf("%s: evidence missing — %s not collected", ["{sid}", concat(", ", missing_{i})]) if count(missing_{i}) > 0')
        dt.append(f'else := "{sid}: {fail_word} — {esc(s["expect"])}"')
        title = esc(" ".join(r["title"].split()))
        lines += st + [""] + dt + ["",
                  f"finding_{i} := {{", f'\t"vuln_id": "{r["vuln_id"]}",', f'\t"stig_id": "{sid}",',
                  f'\t"severity": "{sev}",', f'\t"rule_title": "{title}",', f'\t"check_type": "{s["kind"]}",',
                  f'\t"status": status_{i},', f'\t"detail": detail_{i},', "}", ""]
        finds.append(f"finding_{i}")
        m = f"{pkg}.core"
        tests += [f"test_{i}_pass if {{", f'\t{m}.status_{i} == "Not_a_Finding" with input as green_fixture', "}", ""]
        if s.get("selectors"):
            # the N/A selector as text and as null: neither Not Applicable nor a pass
            sp = s["selectors"][0]
            for case, v in (("text", "true" if sel_defaults.get(sp) is False else "false"), ("null", None)):
                patch = v
                for k in reversed(sp):
                    patch = {k: patch}
                tests += [f"test_{i}_selector_{case} if {{",
                          f'\t{m}.status_{i} == "Open" with input as object.union(green_fixture, {json.dumps(patch)})', "}", ""]
        if not s["bads"]:
            raise SystemExit(f"{key}: {sid} has no fail mutation")
        for n, b in enumerate(s["bads"], 1):
            tests += [f"test_{i}_fail_{n} if {{", f"\tf := {m}.finding_{i} with input as {mut_expr(green, b)}",
                      '\tf.status == "Open"', f'\tregex.match("{fail_word}|evidence invalid", f.detail)', "}", ""]
        for n, p in enumerate(s["ev"], 1):
            tests += [f"test_{i}_evidence_missing_{n} if {{",
                      f"\tf := {m}.finding_{i} with input as json.remove(green_fixture, [{json.dumps('/'.join(p))}])",
                      '\tf.status == "Open"', f'\tcontains(f.detail, "evidence missing — {esc(".".join(p))}")', "}", ""]
        for n, na in enumerate(s.get("na_cases", []), 1):
            tests += [f"test_{i}_not_applicable_{n} if {{",
                      f'\t{m}.status_{i} == "Not_Applicable" with input as {mut_expr(green, na)}', "}", ""]
        for n, na in enumerate(s.get("fna_cases", []), 1):
            tests += [f"test_{i}_feature_absent_{n} if {{",
                      f"\tf := {m}.finding_{i} with input as {mut_expr(green, na)}",
                      '\tf.status == "Not_Applicable"', '\tcontains(f.detail, "not configured: requirement not applicable")', "}", ""]
            if True:
                # the same feature-absent input without whole-tree evidence stays Open
                base = mut_expr(green, na)
                if s.get("na_strip_attest"):        # an attestation alternative would pass on any fetch
                    base = f'json.remove({base}, ["attest"])'
                tests += [f"test_{i}_feature_absent_{n}_needs_evidence if {{",
                          f"\tinp := {base}",
                          f'\t{m}.status_{i} == "Open" with input as object.union(inp, {{"collection_status": {{"config": "partial"}}}})',
                          f'\t{m}.status_{i} == "Open" with input as json.remove(inp, ["collection_status"])',
                          f'\t{m}.status_{i} == "Open" with input as object.union(inp, {{"config": {{"system": "x"}}}})']
                if s.get("fna_decl"):
                    tests += [f'\t{m}.status_{i} == "Open" with input as object.union(inp, {{"declared": {{"{s["fna_decl"]}": "x"}}}})']
                tests += ["}", ""]
        for n, ok in enumerate(s.get("pass_cases", []), 2):
            tests += [f"test_{i}_pass_{n} if {{",
                      f'\t{m}.status_{i} == "Not_a_Finding" with input as {mut_expr(green, ok)}', "}", ""]
    lines.append("findings := [")
    lines += [f"\t{f}," for f in finds]
    lines += ["]", "", "default compliant := false", "",
              'compliant if count([f | some f in findings; f.status == "Open"]) == 0']
    core_text = "\n".join(lines) + "\n"
    core_text = core_text.replace(SH.MARK, SH.emit(SH.derive(core_text)))
    open(os.path.join(outdir, "core.rego"), "w").write(core_text)

    o = meta[:1] + [f'# title: "DISA STIG — {esc(bench)} — Master Aggregator"'] + meta[2:] + [
        f"package stig.{pkg}", "",
        f"# DISA STIG — {bench} — Master Aggregator", f"# {ver} | {release}",
        f"# Coverage: {len(rules)} of {len(cat['rules'])} rules ({cat1} CAT I): {n_mac} machine-checked,",
        f"# {n_mix} machine-checked plus an attestation, {n_att} attestation-only.",
        "# Generated by tools/stig_generators/gen_juniper.py.",
        "", "import rego.v1", "", f"import data.stig.{pkg}.core", "",
        "all_findings := core.findings", "",
        'open_findings := [f | some f in all_findings; f.status == "Open"]', "",
        'not_applicable := [f | some f in all_findings; f.status == "Not_Applicable"]', "",
        'cat_i_open := [f | some f in open_findings; f.severity == "CAT I"]', "",
        "default overall_compliant := false", "", "overall_compliant if count(cat_i_open) == 0", "",
        "default fully_compliant := false", "", "fully_compliant if count(open_findings) == 0", "",
        "stig_assessment := {", '\t"metadata": {',
        f'\t\t"stig_title": "{esc(bench)}",', f'\t\t"version": "{ver}",', f'\t\t"release": "{esc(release)}",',
        f'\t\t"platform": "{esc(cfg["platform"])}",',
        '\t\t"assessed_host": object.get(input, ["system_info", "hostname"], "unknown"),', "\t},",
        '\t"summary": {', '\t\t"total_findings": count(all_findings),', '\t\t"open": count(open_findings),',
        '\t\t"not_applicable": count(not_applicable),',
        '\t\t"not_a_finding": (count(all_findings) - count(open_findings)) - count(not_applicable),',
        '\t\t"cat_i_open": count(cat_i_open),',
        '\t\t"overall_compliant": overall_compliant,', '\t\t"fully_compliant": fully_compliant,', "\t},",
        '\t"findings": all_findings,', "}", "",
        "# Uniform library entrypoint contract (consumed by the .main alias's",
        "# fail-closed gate): total_controls + open_findings are required.",
        "compliance_report := {",
        "\t# every rule's DISA status (Not_a_Finding, Open, Not_Applicable), for rollups such as",
        "\t# crosswalk.correlation; violations stay the open findings",
        '\t"rule_results": [{"rule": f.stig_id, "status": f.status} | some f in all_findings],',
        '\t"total_controls": count(all_findings),', '\t"open_findings": open_findings,',
        '\t"passed_controls": count(all_findings) - count(open_findings),', '\t"failed_controls": count(open_findings),',
        '\t"compliant": fully_compliant,', "}"]
    open(os.path.join(outdir, f"stig_{key}_complete.rego"), "w").write("\n".join(o) + "\n")

    gs = json.dumps(green, indent="\t").replace("\n", "\n\t")
    t = [f"package stig.{pkg}_test", "", "import rego.v1", "", f"import data.stig.{pkg}", "",
         "# Generated by tools/stig_generators/gen_juniper.py — per rule: pass on the green fixture, every fail",
         "# mutation, evidence missing for every evidence path, Not_Applicable and alternative-pass cases; plus",
         "# empty-input fail-closed, green-fixture and parser-differential probes.", "",
         f"green_fixture := {gs}", "",
         "test_report_wellformed_on_empty_input if {", f"\treport := {pkg}.stig_assessment with input as {{}}",
         "\tis_object(report)", f"\treport.summary.total_findings == {len(rules)}", "}", "",
         "test_every_finding_open_on_empty_input if {", f"\tfs := {pkg}.core.findings with input as {{}}",
         f"\tcount(fs) == {len(rules)}", '\tcount([f | some f in fs; f.status != "Open"]) == 0', "}", "",
         "test_fully_compliant_on_green_fixture if {", f"\treport := {pkg}.stig_assessment with input as green_fixture",
         f"\treport.summary.total_findings == {len(rules)}", "\treport.summary.fully_compliant == true", "}", "",
         "test_rule_results_cover_every_rule if {",
         f"\trep := {pkg}.compliance_report with input as green_fixture", f"\tcount(rep.rule_results) == {len(rules)}", "}", "",
         "test_main_fail_closed_on_empty_input if {", f"\trep := data.stig.{pkg}.main.compliance_report with input as {{}}",
         "\trep.compliant == false", "\trep.facts_supplied == false", f"\trep.failed_controls == {len(rules)}", "}", "",
         "test_main_compliant_on_green_fixture if {", f"\trep := data.stig.{pkg}.main.compliance_report with input as green_fixture",
         "\trep.compliant == true", "\trep.violation_count == 0", "}", "",
         "test_main_partial_input_is_not_compliant if {",
         f'\trep := data.stig.{pkg}.main.compliance_report with input as {{"config": {{"system": {{"host-name": "x"}}}}}}',
         "\trep.compliant == false", "\trep.facts_supplied == true", "}", "",
         "test_key_main_fail_closed_on_empty_input if {",
         f"\trep := data.stig_{key}.main.compliance_report with input as {{}}",
         "\trep.compliant == false", "\trep.facts_supplied == false", "}", "",
         "test_key_main_compliant_on_green_fixture if {",
         f"\trep := data.stig_{key}.main.compliance_report with input as green_fixture", "\trep.compliant == true", "}", ""] + tests
    # partial fetch: an empty configuration tree with collection_status partial, the green attestations and
    # declarations kept. No machine-checked rule may pass (catches every rule that passes on absence alone).
    exempt = sorted(cfg.get("partial_exempt", []))
    t += ["test_partial_fetch_passes_no_machine_rule if {",
          '	inp := object.union(json.remove(green_fixture, ["config"]), {"config": {}, "collection_status": {"config": "partial"}})',
          f"	fs := {pkg}.core.findings with input as inp",
          f"	passed := [f.stig_id | some f in fs; f.check_type != \"attestation\"; f.status == \"Not_a_Finding\"; not f.stig_id in {json.dumps(exempt).replace('[', '{').replace(']', '}') if exempt else 'set()'}]",
          "	count(passed) == 0", "}", "",
          "# an empty tree reported as whole is not evidence that anything is absent",
          "test_empty_tree_reported_whole_passes_no_machine_rule if {",
          '	inp := object.union(json.remove(green_fixture, ["config"]), {"config": {}, "collection_status": {"config": "ok"}})',
          f"	fs := {pkg}.core.findings with input as inp",
          f"	passed := [f.stig_id | some f in fs; f.check_type != \"attestation\"; f.status == \"Not_a_Finding\"; not f.stig_id in {json.dumps(exempt).replace('[', '{').replace(']', '}') if exempt else 'set()'}]",
          "	count(passed) == 0", "}", ""]
    if feat:
        fs = json.dumps(feat).replace("[", "{").replace("]", "}")
        t += ["# no feature-absent Not_Applicable on a partial fetch or on an empty tree reported as whole",
              "test_partial_or_empty_fetch_gives_no_feature_not_applicable if {",
              '	part := object.union(json.remove(green_fixture, ["config"]), {"config": {}, "collection_status": {"config": "partial"}})',
              '	empty := object.union(json.remove(green_fixture, ["config"]), {"config": {}, "collection_status": {"config": "ok"}})',
              f"	fp := {pkg}.core.findings with input as part",
              f"	fe := {pkg}.core.findings with input as empty",
              f'	count([f | some f in fp; f.stig_id in {fs}; f.status == "Not_Applicable"]) == 0',
              f'	count([f | some f in fe; f.stig_id in {fs}; f.status == "Not_Applicable"]) == 0', "}", ""]
    for n, (sid, m, want) in enumerate(cfg.get("probes", []), 1):
        if sid not in rules:
            raise SystemExit(f"{key}: probe for unknown rule {sid}")
        t += [f"test_differential_{n:02d}_{rego_ident(sid)} if {{",
              f'\t{pkg}.core.status_{rego_ident(sid)} == "{want}" with input as {mut_expr(green, m)}', "}", ""]
    open(os.path.join(outdir, "tests", f"test_stig_{key}.rego"), "w").write("\n".join(t).rstrip() + "\n")
    open(os.path.join(outdir, "tests", "test_unreadable_config.rego"), "w").write(unreadable_test(key, green, rules))
    mmeta = "\n".join(meta[:1] + [f'# title: "Wrapper exposing the {cfg["platform"]} STIG compliance report at the package path"'] + meta[2:])
    open(os.path.join(outdir, f"stig_{key}_main.rego"), "w").write(
        MAIN_TMPL.format(name=cfg["platform"], pkg=pkg, meta=mmeta).replace("gen_k8s.py", "gen_juniper.py")
        .replace("same contract and fail-closed\n# gate as stig_kubernetes_main.rego.", "same contract and fail-closed\n# gate as stig_kubernetes_main.rego."))
    open(os.path.join(outdir, f"stig_{key}_key_main.rego"), "w").write(
        KEY_MAIN.format(key=key, pkg=pkg, domains=cfg["domains"]))
    write_stamps(outdir, stamps)
    subprocess.run([SH.OPA, "fmt", "-w", outdir], check=True)
    print(f"{key}: {len(rules)} of {len(cat['rules'])} rules ({cat1} CAT I): {n_mac} machine, "
          f"{n_mix} machine+attestation, {n_att} attestation-only; {ver} {cat['release_date']}")


def rego_fmt(text):
    r = subprocess.run([SH.OPA, "fmt"], input="package x\n\nimport rego.v1\n\n" + text, capture_output=True, text=True, check=True)
    return r.stdout.split("import rego.v1\n", 1)[1].strip()


def stale(key):
    """what of a committed core.rego differs from this generator, without the DISA catalog: the shared helper text and the
    table of readable kinds, derived again from the committed rules"""
    with open(os.path.join(REPO, key, "core.rego")) as f:
        text = f.read()
    before, after = HELPERS.split(SH.MARK)
    parts = {"the gate": before, "the shared helpers": after, "_read_shapes": SH.emit(SH.derive(text))}
    return [n for n, t in parts.items() if rego_fmt(t) not in text]


if __name__ == "__main__":
    P = platforms()
    if sys.argv[1:] == ["--check"]:
        bad = [f"{key}: {', '.join(x)}" for key in P if (x := stale(key))]
        raise SystemExit("\n".join(["stale, regenerate:"] + bad) if bad else 0)
    for key in (sys.argv[1:] or list(P)):
        if key not in P:
            raise SystemExit(f"unknown platform {key}; known: {', '.join(P)}")
        emit(key, P[key])
