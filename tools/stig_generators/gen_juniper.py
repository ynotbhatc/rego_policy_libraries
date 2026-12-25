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
  input.config                 : the Junos configuration tree as JSON — the object under "configuration" — with
                                 configuration groups resolved: NETCONF <get-configuration inherit="inherit"
                                 format="json"> (junipernetworks.junos.junos_rpc), or on the CLI
                                 `show configuration | display inheritance no-comments | display json`. The
                                 result holds no apply-groups. Where one is still there, a rule that passes
                                 when a setting is absent stays Open if an applied group says anything about
                                 what it reads, and names the group; the other rules read the tree as it is.
                                 NOT readable: the output of `set system export-format json verbose` (every
                                 object a list, values under "data"); every rule stays Open. Fetch it again
                                 with `set system export-format json ietf`, the default from Junos 16.1.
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
import json, os, re, subprocess, sys, tempfile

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
    """For the sweep of scripts/tests/test_juniper_shapes.py. [rule, JSON patch, places]: every fail mutation of every rule that changes the configuration, with the objects and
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
# Each test names the property it proves. The exhaustive forms (every wrong kind at every read path, every wrong container
# around every finding) run outside `opa test`: scripts/tests/test_juniper_shapes.py.
# Generated by tools/stig_generators/gen_juniper.py.

_ptr(p) := concat("", [x | some k in p; x := concat("", ["/", replace(replace(sprintf("%v", [k]), "~", "~0"), "/", "~1")])])

_name(p) := concat(".", [sprintf("%v", [k]) | some k in p])

_put(doc, p, v) := json.patch(doc, [{"op": "replace", "path": _ptr(p), "value": v}])

_statuses(inp) := {f.stig_id: f.status | some f in fs} if fs := data.stig.@KEY@.core.findings with input as inp

# ── an unreadable configuration leaves every rule Open ───────────────────────────────────────────
# structural: whatever the gate names, on an otherwise passing device, every rule is Open with that path in its detail and
# the report is not compliant
test_whatever_the_gate_names_leaves_every_rule_open if {
	fs := data.stig.@KEY@.core.findings with input as green_fixture with data.stig.@KEY@.core._unreadable_paths as {"some.path"}
	count(fs) > 0
	every f in fs {
		f.status == "Open"
		contains(f.detail, "evidence invalid")
		contains(f.detail, "some.path")
	}
	data.stig.@KEY@.compliance_report.compliant == false with input as green_fixture with data.stig.@KEY@.core._unreadable_paths as {"some.path"}
}

# ── every read path of the pass fixture: a kind its readers do not handle is named ───────────────
_samples := [
	["null", null], ["false", false], ["empty string", ""], ["true", true], ["flag", [null]], ["string", "x"], ["number", 7],
	["object", {"x": 1}], ["empty object", {}], ["array", ["x"]], ["empty array", []],
	["array with null", [null, null]], ["array with an empty string", [""]], ["array with an empty object", [{}]], ["array with true", [true]],
]

_read_paths := {[p, pattern] | some [p, pattern, _] in values} if values := data.stig.@KEY@.core._read_values with input as green_fixture

# the samples that are wrong where the readers handle these kinds
_wrong_kinds := {kinds: wrong |
	some kinds in {k | some k in data.stig.@KEY@.core._read_shapes}
	wrong := [v | some [kind, v] in _samples; not kind in kinds]
}

# Places of one depth do not contain one another, so one document damages them all, each with another of its wrong kinds
# (turn r moves every place on to its next one).
_damage(depth, turn) := [[p, wrong[(n + turn) % count(wrong)]] |
	some n, [p, pattern] in [x | some x in _read_paths; count(x[0]) == depth; not _listed_twice(x)]
	wrong := _wrong_kinds[data.stig.@KEY@.core._read_shapes[pattern]]
]

# a path under "any key" that also has a pattern of its own is damaged once
_listed_twice([p, pattern]) if {
	contains(pattern, "*")
	data.stig.@KEY@.core._read_shapes[concat("/", [s | some k in p; s := _step(k)])]
}

_step(k) := k if is_string(k)

_step(k) := "0" if is_number(k)

_damaged(damage) := json.patch(green_fixture, [{"op": "replace", "path": concat("", ["/config", _ptr(d[0])]), "value": d[1]} | some d in damage])

test_a_wrong_kind_at_every_read_path_is_named if {
	deepest := max([count(x[0]) | some x in _read_paths])
	every depth in numbers.range(1, deepest) { _names_every_place(depth, 0) }
}

_names_every_place(depth, turn) if {
	damage := _damage(depth, turn)
	paths := data.stig.@KEY@.core._unreadable_paths with input as _damaged(damage)
	unnamed := [name |
		some [p, v] in damage
		name := _name(p)
		not name in paths
		not concat(".", [name, "0"]) in paths # a list with a wrong entry is named with the entry
		not _valueless(p, v)
	]
	count(unnamed) == 0
}

# the only entry of a list made null reads as [null]: a readable statement without a value, or the list is named
_valueless(p, null) if {
	is_number(p[count(p) - 1])
	count(object.get(green_fixture.config, array.slice(p, 0, count(p) - 1), [])) == 1
}

# ── entries written as an object ({"0": entry}: a list, or a statement without a value, as an object) are named ──
_numbered(depth) := [[p, {"0": v[0]}] |
	some [p, _] in _read_paths
	count(p) == depth
	v := object.get(green_fixture.config, p, null)
	is_array(v)
	count(v) > 0
]

_numbered_named(depth) if {
	damage := _numbered(depth)
	paths := data.stig.@KEY@.core._unreadable_paths with input as _damaged(damage)
	every d in damage { concat(".", [_name(d[0]), "0"]) in paths }
}

# here the depth of the pass fixture with the most lists; every depth: scripts/tests/test_juniper_shapes.py
test_entries_written_as_an_object_are_named if {
	count(_numbered(@NUMBERED@)) > 0
	_numbered_named(@NUMBERED@)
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
			doc := _put(inp, h.place, _wrap(wrong, object.get(inp, h.place, null)))
			g := data.stig.@KEY@.core[h.finding] with input as doc
			g.status == "Open"
			contains(g.detail, "evidence invalid")
			contains(g.detail, _name(array.slice(h.place, 1, count(h.place))))
		}
	}
}

_wrap("list", v) := [v]

_wrap("names", v) := [e.name | some e in v]

# the only entry of the list at the place is a name instead of an object
_wrap("neighbor names", v) := [_neighbor_names(e) | some e in v]

_neighbor_names(e) := object.union(e, {"neighbor": [n.name | some n in e.neighbor]}) if e.name == "PLAIN"

_neighbor_names(e) := e if e.name != "PLAIN"

# ── valid configuration ──────────────────────────────────────────────────────────────────────────
# One document holds every valid form at once; each rule still passes on it, as on the plain pass fixture:
# - what no rule reads does not matter, whatever it is
# - display json attributes stand on every object and beside every value
# - a statement without a value is {} (a presence container) or true (simplified form) instead of [null]
test_valid_forms_change_no_status if {
	{s | some inp in _valid_inputs; some s in _statuses(inp)} == {"Not_a_Finding"}
}

_unread := {sprintf("%szz-unread-%d", [at, i]): v |
	some i, v in [null, true, false, "", 7, [], {}, [null], [{}], ["", null], {"@": null, "name": null, "vlan-id": [10]}]
	some at in ["", "@"]
}

# comments, protection, active; a list of values is annotated value by value
_attributes := {"protect": true, "comment": "/* operator note */", "active": true, "junos-configuration-metadata:active": true}

_valid_inputs := [object.union(json.patch(green_fixture, array.concat(array.concat(
	_other_forms, [{"op": "add", "path": concat("", [_ptr(array.concat(["config"], p)), "/@"]), "value": _attributes} |
		walk(green_fixture.config, [p, v])
		is_object(v)
	],
), [{"op": "add", "path": _ptr(_marker_place(p)), "value": w} |
		walk(green_fixture.config, [p, v])
		not is_object(v)
		count(p) > 0
		is_string(p[count(p) - 1])
		w := _leaf_attributes(v)
	],
)), {"config": _unread})]

_leaf_attributes(v) := [x | some i, _ in v; x := [null, _attributes][i % 2]] if {
	is_array(v)
	v != [null]
	count([e | some e in v; is_object(e)]) == 0
}

_leaf_attributes(v) := _attributes if v == [null]

_leaf_attributes(v) := _attributes if not is_array(v)

_other_forms := [{"op": "replace", "path": concat("", ["/config", _ptr(p)]), "value": v} |
	some i, [p, pattern] in [x | some x in _read_paths; object.get(green_fixture.config, x[0], null) == [null]]
	kinds := data.stig.@KEY@.core._read_shapes[pattern]
	v := [w | some [kind, w] in [["true", true], ["empty object", {}]]; kind in kinds][0]
]

# ── activation markers at a path the rules read ──────────────────────────────────────────────────
_containers := sort({p[0] | some [p, _] in _read_paths; is_object(green_fixture.config[p[0]])})

_bad_markers := [
	null, "inactive", [], [null], [{"inactive": true}], {"inactive": "true"}, {"inactive": null}, {"active": false},
	{"junos-configuration-metadata:active": false}, {"junos-configuration-metadata:inactive": true},
]

test_markers_that_cannot_be_read_are_refused if {
	every m in _bad_markers {
		every k in ["@", "@leaf"] { not data.stig.@KEY@.core._attribute_ok("", k, m) }
	}
}

_value_lists := {p |
	some [p, pattern] in _read_paths
	"array" in data.stig.@KEY@.core._read_shapes[pattern]
	v := object.get(green_fixture.config, p, null)
	v != [null]
	count([e | some e in v; is_object(e)]) == 0
	count(v) > 0
}

_marker_place(p) := array.concat(["config"], array.concat(array.slice(p, 0, count(p) - 1), [concat("", ["@", p[count(p) - 1]])]))

# an unreadable marker inside and beside a container, and one switched-off value of every list of values, are named
test_markers_at_read_paths_are_named if {
	around := {["config", _containers[0], "@"], ["config", concat("", ["@", _containers[0]])]}
	lists := {_marker_place(p) | some p in _value_lists}
	places := around | lists
	inp := json.patch(green_fixture, array.concat(
		[{"op": "add", "path": _ptr(place), "value": {"inactive": "true"}} | some place in around],
		[{"op": "add", "path": _ptr(place), "value": [{"inactive": true}]} | some place in lists],
	))
	paths := data.stig.@KEY@.core._unreadable_paths with input as inp
	every place in places {
		_name(array.slice(place, 1, count(place))) in paths
	}
}

# a container without children is [null] in display json: family inet6;  protocols { ospf3; bgp; }
test_empty_containers_are_readable if {
	empty := {"inet": [null], "inet6": [null], "ethernet-switching": [null]}
	cfg := {
		"interfaces": {"interface": [{"name": "ge-0/0/7", "unit": [{"name": 0, "family": empty}]}, {"name": "lo0", "unit": [{"name": 0, "family": empty}]}]},
		"protocols": {p: [null] | some p in ["bgp", "ospf", "ospf3", "isis", "rip", "ldp", "pim", "igmp-snooping", "rstp"]},
		"routing-instances": {"instance": [{"name": "A", "protocols": {"bgp": [null], "ospf3": [null]}}]},
		"class-of-service": {"interfaces": [null]},
		"security": [null],
		"snmp": [null],
		"firewall": {"family": {"inet": [null], "inet6": [null]}},
	}
	data.stig.@KEY@.core._config_readable with input as {"config": cfg}
}

# ── configuration groups ─────────────────────────────────────────────────────────────────────────
_group := {"groups": [{"name": "G", "system": {"services": {"telnet": {"connection-limit": 5}}}}], "apply-groups": ["G"]}

# a module that reads member-range expands every range itself
_unless_spans_are_read := set() if {
	"interfaces/interface-range/0/member-range" in object.keys(data.stig.@KEY@.core._read_shapes)
} else := {"interface-range R"}

_group_cases := [
	# [case, configuration, what a rule reads, the groups named]
	["a statement at the path", _group, {"system/services/telnet"}, {"G"}],
	["below the path", _group, {"system/services"}, {"G"}],
	["above the path: an entry of the list it reads", {"groups": [{"name": "G", "snmp": {"community": [{"name": "public"}]}}], "apply-groups": ["G"]}, {"snmp/community/0/authorization"}, {"G"}],
	["an empty container is a statement", {"groups": [{"name": "G", "protocols": {"ospf": {}}}], "apply-groups": ["G"]}, {"protocols/ospf"}, {"G"}],
	["a statement without a value", {"groups": [{"name": "G", "protocols": {"mvrp": [null]}}], "apply-groups": ["G"]}, {"protocols/mvrp"}, {"G"}],
	["another path", _group, {"system/services/ssh", "snmp"}, set()],
	["a path that only begins alike", _group, {"system/services/telnet-x"}, set()],
	["a name with dots under a wildcard", {"groups": [{"name": "G", "interfaces": {"interface": [{"name": "<*>", "unit": [{"name": "<*>", "proxy-arp": [null]}]}]}}], "apply-groups": ["G"], "interfaces": {"interface": [{"name": "ge-0/0/1.0"}]}}, {"interfaces/interface/0/unit/0/proxy-arp"}, {"G"}],
	["also in the tree, even deactivated", object.union(_group, {"system": {"services": {"telnet": {"@": {"inactive": true}, "connection-limit": 5}}}}), {"system/services/telnet"}, {"G"}],
	["not applied", {"groups": _group.groups}, {"system"}, set()],
	["apply-groups deactivated", object.union(_group, {"@apply-groups": {"inactive": true}}), {"system"}, set()],
	["the statement deactivated in the group", {"apply-groups": ["G"], "groups": [{"name": "G", "system": {"services": {"ftp": {}, "telnet": {"@": {"inactive": true}, "connection-limit": 5}}}}]}, {"system/services/telnet"}, set()],
	["a container whose statements are all deactivated", {"apply-groups": ["G"], "groups": [{"name": "G", "system": {"ports": {"auxiliary": {"disable": [null], "@disable": {"inactive": true}}}}}]}, {"system/ports/auxiliary"}, {"G"}],
	["one name as text", {"groups": _group.groups, "apply-groups": "G"}, {"system/services"}, {"G"}],
	["no definition in the tree", {"apply-groups": ["G"]}, {"snmp"}, {"G"}],
	["no definition, applied below the top", {"protocols": {"bgp": {"apply-groups": ["G"]}}}, {"snmp"}, {"G"}],
	["applied below the top", {"groups": _group.groups, "system": {"services": {"apply-groups": ["G"]}}}, {"system/services/telnet"}, {"G"}],
	["applied by another group", {"groups": array.concat(_group.groups, [{"name": "H", "system": {"apply-groups": ["G"]}}]), "apply-groups": ["H"]}, {"system/services/telnet"}, {"G"}],
	["a name that cannot be read", {"groups": _group.groups, "apply-groups": [7]}, {"snmp"}, {"(unreadable)"}],
	["the node group", {"groups": [{"name": "node0", "system": {"host-name": "a"}}], "apply-groups": ["${node}"]}, {"system/host-name"}, {"${node}"}],
	["apply-groups null", {"groups": _group.groups, "apply-groups": null}, {"snmp"}, {"(unreadable)"}],
	["apply-groups empty", {"groups": _group.groups, "apply-groups": []}, {"snmp"}, {"(unreadable)"}],
	["a group without a name", {"groups": [{"system": {"services": {"telnet": [null]}}}, {"name": "H"}], "apply-groups": ["H"]}, {"system/services/telnet"}, {"(unnamed)"}],
	["groups that are not a list", {"groups": null, "apply-groups": ["H"]}, {"system/services/telnet"}, {"H", "(unnamed)"}],
	["an interface range", {"interfaces": {"interface-range": [{"name": "R", "member": [{"name": "ge-0/0/1"}], "unit": [{"name": 0}]}]}}, {"interfaces/interface/0/unit"}, {"interface-range R"}],
	["an interface range in a group", {"groups": [{"name": "G", "interfaces": {"interface-range": [{"name": "R"}]}}], "apply-groups": ["G"]}, {"interfaces/interface/0/unit"}, {"G"}],
	["an interface range, for a rule that expands it", {"interfaces": {"interface-range": [{"name": "R"}]}}, {"interfaces/interface/0/unit", "interfaces/interface-range/0/unit"}, set()],
	["a range with a span of members, for a rule that reads listed members only", {"interfaces": {"interface-range": [{"name": "R", "member-range": [{"name": "ge-0/0/1", "end-range": "ge-0/0/5"}]}]}}, {"interfaces/interface/0/unit", "interfaces/interface-range/0/unit"}, _unless_spans_are_read],
	["a range with a wildcard member", {"interfaces": {"interface-range": [{"name": "R", "member": [{"name": "ge-0/0/*"}]}]}}, {"interfaces/interface/0/unit", "interfaces/interface-range/0/unit"}, _unless_spans_are_read],
	["a range and an interface entry for one port", {"interfaces": {"interface": [{"name": "ge-0/0/1"}], "interface-range": [{"name": "R", "member": [{"name": "ge-0/0/1"}]}]}}, {"interfaces/interface/0/unit", "interfaces/interface-range/0/unit"}, _unless_spans_are_read],
	["a range of listed members, for a rule that reads them", {"interfaces": {"interface": [{"name": "ge-0/0/2"}], "interface-range": [{"name": "R", "member": [{"name": "ge-0/0/1"}]}]}}, {"interfaces/interface/0/unit", "interfaces/interface-range/0/unit"}, set()],
	["one port in two ranges", {"interfaces": {"interface-range": [{"name": "R", "member": [{"name": "ge-0/0/1"}]}, {"name": "S", "member": [{"name": "ge-0/0/1"}]}]}}, {"interfaces/interface/0/unit", "interfaces/interface-range/0/unit"}, {n | some n in {"interface-range R", "interface-range S"}; count(_unless_spans_are_read) > 0}],
	["a span over two cards", {"interfaces": {"interface-range": [{"name": "R", "member-range": [{"name": "ge-0/0/0", "end-range": "ge-4/0/40"}]}]}}, {"interfaces/interface/0/unit", "interfaces/interface-range/0/unit"}, {"interface-range R"}],
	["a span without an end", {"interfaces": {"interface-range": [{"name": "R", "member-range": [{"name": "ge-0/0/0"}]}]}}, {"interfaces/interface/0/unit", "interfaces/interface-range/0/unit"}, {"interface-range R"}],
	["ranges as an object", {"interfaces": {"interface-range": {"name": "R"}}}, {"interfaces/interface/0/unit"}, {"interface-range (unreadable)"}],
	["ranges null", {"interfaces": {"interface-range": null}}, {"interfaces/interface/0/unit"}, {"interface-range (unreadable)"}],
	["a range that is a text", {"interfaces": {"interface-range": ["R"]}}, {"interfaces/interface/0/unit"}, {"interface-range (unreadable)"}],
	["an interface range, another path", {"interfaces": {"interface-range": [{"name": "R"}]}}, {"system"}, set()],
	["resolved: no groups", {"system": {"services": {"telnet": {"connection-limit": 5}}}}, {"system"}, set()],
]

test_applied_groups_are_named_for_what_they_say if {
	wrong := [[name, got] |
		some [name, cfg, reads, want] in _group_cases
		got := data.stig.@KEY@.core._hidden_in_groups(reads) with input as {"config": cfg}
		got != want
	]
	wrong == []
}

# a group without a definition can say anything: every rule not proven monotone is Open and names it, the others pass
test_rules_that_absence_helps_wait_for_resolved_groups if {
	fs := data.stig.@KEY@.core.findings with input as object.union(green_fixture, {"config": {"apply-groups": ["G"]}})
	open := {f.stig_id | some f in fs; f.status != "Not_a_Finding"}
	count(@ABSENCE@ - open) == 0
	every f in fs { _waits(f) }
}

_waits(f) if f.status == "Not_a_Finding"

_waits(f) if contains(f.detail, "applied configuration group(s) G not resolved")

# ── the configuration itself ─────────────────────────────────────────────────────────────────────
test_config_that_is_not_an_object_is_unreadable if {
	every c in ["x", [], [green_fixture.config], 7, true, false] {
		paths := data.stig.@KEY@.core._unreadable_paths with input as _put(green_fixture, ["config"], c)
		paths == {"config"}
	}
}

test_config_that_is_null_or_absent_leaves_no_rule_passed if {
	every inp in [_put(green_fixture, ["config"], null), json.remove(green_fixture, ["config"])] {
		{s | some s in _statuses(inp)} == {"Open"}
		data.stig.@KEY@.compliance_report.compliant == false with input as inp
	}
}
"""
def unreadable_test(key, green, rules, group_reads):
    hidden = []
    for sid, path, value in HIDDEN[key]:
        wrong = ["neighbor names"] if path == _NBR[0] else ["names", "list"] if isinstance(value, list) else ["list"]
        hidden.append({"finding": f"finding_{rego_ident(sid)}", "place": ["config"] + path.split("."),
                       "patch": _set_op(green, path, value), "wrong": wrong})
    # rules that pass on the pass fixture only through an alternative that waits for resolved groups
    waits = lambda s: all(any(x.startswith("count(groups_") for x in a) for a in s["alts"])
    absence = [sid for sid in group_reads if waits(rules[sid])]
    table = lambda xs: "[\n" + "".join(f"\t{json.dumps(x)},\n" for x in xs) + "]"
    with open(os.path.join(REPO, key, "core.rego")) as f:
        read = set(SH.derive(f.read()))
    lists = {}

    def walk(v, path):                                   # the lists of the pass fixture at a path the rules read, by depth
        if isinstance(v, list) and v and path in read:
            lists[len(path)] = lists.get(len(path), 0) + 1
        for k, x in (v.items() if isinstance(v, dict) else enumerate(v) if isinstance(v, list) else ()):
            walk(x, path + (SH.ROW if isinstance(v, list) else k,))
    walk(green["config"], ())
    numbered = max(sorted(lists), key=lambda d: lists[d])
    return _UT_HEAD.replace("@NUMBERED@", str(numbered)).replace("@KEY@", key).replace("@HIDDEN@", table(hidden)).replace("@ABSENCE@", json.dumps(sorted(absence)).replace("[", "{").replace("]", "}") if absence else "set()")


_GATED = re.compile(r"^(?P<call>(?:\t\w+ := |\t)(?P<core>\w+\.core)\.(?:status|finding)_\w+(?: == \"\w+\")?) with input as (?P<doc>.+)$", re.M)


def judge_rules_alone(key, text):
    """The generated rule tests judge their rule with the gate answered (`with ..._config_readable as true`), so `opa test`
    does not read the whole configuration in every test (OPA 1.10.0 traces every step of a test). The gate reads each test
    document here, at generation: one it cannot read may only be expected Open, and the rule alone must leave it Open, else
    the test keeps the gate. scripts/tests/test_juniper_shapes.py runs all of them with the gate in force."""
    docs, inp = [], None
    for line in text.split("\n"):
        if line.startswith("\tinp := "):
            inp = line[len("\tinp := "):]
        m = _GATED.match(line)
        if m:
            docs.append(re.sub(r"\binp\b", lambda _: inp, m["doc"]))
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "q.rego"), "w") as f:
            f.write("package q\n\nimport rego.v1\n\nimport data.stig.%s_test.green_fixture\n\n"
                    "_r(doc) if data.stig.%s.core._config_readable with input as doc\n\n_docs := [%s]\n\n"
                    "readable contains i if { some i, doc in _docs; _r(doc) }\n" % (key, key, ",\n".join(docs)))
        fixture = os.path.join(d, "t.rego")
        with open(fixture, "w") as f:
            f.write(text[:text.index("test_report_wellformed_on_empty_input")])
        r = subprocess.run([SH.OPA, "eval", "-f", "json", "-d", os.path.join(REPO, key, "core.rego"), "-d", fixture, "-d",
                            os.path.join(d, "q.rego"), "data.q.readable"], capture_output=True, text=True)
    res = json.loads(r.stdout)
    if "result" not in res:
        raise SystemExit(f"{key}: the gate cannot read the test documents: {r.stdout[:1500]}")
    readable = set(res["result"][0]["expressions"][0]["value"])
    for i, m in enumerate(_GATED.finditer(text)):
        if i not in readable and re.search(r'== "Not', m["call"]):
            raise SystemExit(f"{key}: a test expects a pass or Not_Applicable on a document the gate cannot read: {m[0][:300]}")
    # an unreadable document: the rule alone must leave it Open too, else the test keeps the gate that does
    alone = lambda keep: _substitute(text, keep)
    path = os.path.join(REPO, key, "tests", f"test_stig_{key}.rego")
    with open(path, "w") as f:
        f.write(alone(set()))
    r = subprocess.run([SH.OPA, "test", os.path.join(REPO, key), "--timeout", "60s", "--format", "json",
                        "-r", "test_(r_|differential)"], capture_output=True, text=True)
    failed = {x["name"] for x in json.loads(r.stdout) if x.get("fail")}
    keep, current = set(), None
    for line in text.split("\n"):
        m = re.match(r"(test_\w+) if", line)
        current = m[1] if m else current
        if _GATED.match(line):
            keep.add(current) if current in failed else None
    return alone(keep), len(docs), len(readable), len(keep)


def _substitute(text, keep):
    """the rule judged without the gate in every test but those of keep"""
    out, current = [], None
    for line in text.split("\n"):
        m = re.match(r"(test_\w+) if", line)
        current = m[1] if m else current
        m = _GATED.match(line)
        out.append(line + (f" with {m['core']}._config_readable as true" if m and current not in keep else ""))
    return "\n".join(out)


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


def whole_tree(key, cfg, rules):
    """Every alternative, and every Not_Applicable clause, that reads the configuration gets `_full` (the whole tree was
    fetched) and the check that no applied group hides a statement from it, unless it is proven monotone
    (gen_juniper_shapes.rule_reads). {rule: the paths of that check}"""
    text, names = ["package p", "", "import rego.v1", HELPERS, cfg.get("helpers", ""), "findings := []", ""], {}
    for sid in sorted(rules):
        text += [f"missing_{rego_ident(sid)} := []", ""]
        for part in ("alts", "na", "fna"):
            for n, body in enumerate(rules[sid].get(part) or []):
                names[f"probe_{part}_{n}_{rego_ident(sid)}"] = (sid, part, n)
                text += [f"probe_{part}_{n}_{rego_ident(sid)} if {{"] + rego_lines(body) + ["}", ""]
    out = {}
    for name, (paths, doubts) in SH.rule_reads("\n".join(text) + "\n", names).items():
        sid, part, n = names[name]
        if not paths or not doubts:
            continue
        s, body = rules[sid], list(rules[sid][part][n])
        if not any(re.search(r"\b(_full|_na_evidence)\b", x) for x in body):
            body = ["_full"] + body
        L.jmerge(s["green"], {"collection_status": {"config": "ok"}})
        s[part] = list(s[part])
        s[part][n] = body + [f"count(groups_{rego_ident(sid)}) == 0"]
        out.setdefault(sid, set()).update(paths)
    for sid in out:                                      # required evidence when no alternative passes without it
        s = rules[sid]
        if L.FULL not in s["ev"] and all(any(re.search(r"\b(_full|_na_evidence)\b", x) for x in a) for a in s["alts"]):
            s["ev"] = list(s["ev"]) + [L.FULL]
    return {sid: sorted(p) for sid, p in out.items()}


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
    group_reads = whole_tree(key, cfg, rules)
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
        if sid in group_reads:
            lines += [f"# what an applied configuration group must not say anything about for this rule to pass or not apply",
                      f"groups_{i} := _hidden_in_groups({{{', '.join(json.dumps(p) for p in group_reads[sid])}}})", ""]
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
        if sid in group_reads:
            dt.append(f'else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["{sid}", concat(", ", sort([g | some g in groups_{i}]))]) if count(groups_{i}) > 0')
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
         "# empty-input fail-closed, green-fixture and parser-differential probes. `with ..._config_readable as true`: the",
         "# document was read by the readability gate at generation, and the test judges the rule alone.", "",
         f"green_fixture := {gs}", "",
         "test_report_wellformed_on_empty_input if {", f"\treport := {pkg}.stig_assessment with input as {{}}",
         "\tis_object(report)", f"\treport.summary.total_findings == {len(rules)}", "}", "",
         "test_every_finding_open_on_empty_input if {", f"\tfs := {pkg}.core.findings with input as {{}}",
         f"\tcount(fs) == {len(rules)}", '\tcount([f | some f in fs; f.status != "Open"]) == 0', "}", "",
         "# the key entrypoint is compliant only when the module's main report is, and that only when the assessment is fully",
         "# compliant: one evaluation proves all three, and that the report lists every rule",
         "test_key_main_compliant_on_green_fixture if {",
         f"\trep := data.stig_{key}.main.compliance_report with input as green_fixture",
         "\trep.compliant == true", "\trep.violation_count == 0", "\trep.open_findings == []",
         f"\trep.total_controls == {len(rules)}", f"\tcount(rep.rule_results) == {len(rules)}", "}", "",
         "test_main_fail_closed_on_empty_input if {", f"\trep := data.stig.{pkg}.main.compliance_report with input as {{}}",
         "\trep.compliant == false", "\trep.facts_supplied == false", f"\trep.failed_controls == {len(rules)}", "}", "",
         "test_main_partial_input_is_not_compliant if {",
         f'\trep := data.stig.{pkg}.main.compliance_report with input as {{"config": {{"system": {{"host-name": "x"}}}}}}',
         "\trep.compliant == false", "\trep.facts_supplied == true", "}", "",
         "test_key_main_fail_closed_on_empty_input if {",
         f"\trep := data.stig_{key}.main.compliance_report with input as {{}}",
         "\trep.compliant == false", "\trep.facts_supplied == false", "}", ""] + tests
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
    tests_text, n_docs, n_read, n_gate = judge_rules_alone(key, "\n".join(t).rstrip() + "\n")
    open(os.path.join(outdir, "tests", f"test_stig_{key}.rego"), "w").write(tests_text)
    open(os.path.join(outdir, "tests", "test_unreadable_config.rego"), "w").write(unreadable_test(key, green, rules, group_reads))
    mmeta = "\n".join(meta[:1] + [f'# title: "Wrapper exposing the {cfg["platform"]} STIG compliance report at the package path"'] + meta[2:])
    open(os.path.join(outdir, f"stig_{key}_main.rego"), "w").write(
        MAIN_TMPL.format(name=cfg["platform"], pkg=pkg, meta=mmeta).replace("gen_k8s.py", "gen_juniper.py")
        .replace("same contract and fail-closed\n# gate as stig_kubernetes_main.rego.", "same contract and fail-closed\n# gate as stig_kubernetes_main.rego."))
    open(os.path.join(outdir, f"stig_{key}_key_main.rego"), "w").write(
        KEY_MAIN.format(key=key, pkg=pkg, domains=cfg["domains"]))
    write_stamps(outdir, stamps)
    subprocess.run([SH.OPA, "fmt", "-w", outdir], check=True)
    print(f"{key}: {len(rules)} of {len(cat['rules'])} rules ({cat1} CAT I): {n_mac} machine, "
          f"{n_mix} machine+attestation, {n_att} attestation-only; {ver} {cat['release_date']}; {n_read} of {n_docs} rule-test documents readable, {n_gate} tests keep the gate")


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
    return [n for n, t in parts.items() if _layout_free(rego_fmt(t)) not in _layout_free(text)]


def _layout_free(text):
    """text without the layout opa fmt chooses: OPA 1.10.0 and 1.23.2 break short collections differently"""
    return re.sub(r",(?=[}\]])", "", re.sub(r"\s+", "", text))


if __name__ == "__main__":
    P = platforms()
    if sys.argv[1:] == ["--check"]:
        bad = [f"{key}: {', '.join(x)}" for key in P if (x := stale(key))]
        raise SystemExit("\n".join(["stale, regenerate:"] + bad) if bad else 0)
    for key in (sys.argv[1:] or list(P)):
        if key not in P:
            raise SystemExit(f"unknown platform {key}; known: {', '.join(P)}")
        emit(key, P[key])
