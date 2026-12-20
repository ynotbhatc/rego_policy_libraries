#!/usr/bin/env python3
"""Juniper STIG modules (EX switch NDM/L2S/RTR, Router NDM/RTR, SRX NDM/ALG/VPN/IDPS) — hand-authored
logic, catalog-verified, every rule.

    PATH=<dir with opa>:$PATH python3 tools/stig_generators/gen_juniper.py [platform ...]   # default: all built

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


# the keys under which the rules read lists of values through the list helpers; the readability gate treats a list
# under any of them as a list of values. Derived from the generated rules, so it cannot fall behind them.
VALUE_LIST_HELPERS = ("_rt_items", "_rt_addrs", "_rt_excepts", "_rt_eff_items", "_rt_raw", "_strs_in", "_rt_term_prefixes")
VALUE_LIST_EXTRA = ("trusted-key", "authentication-order", "member", "source-address", "destination-address")


def value_list_keys(core_text):
    keys = set(VALUE_LIST_EXTRA)
    for h in VALUE_LIST_HELPERS:
        for m in re.finditer(re.escape(h) + r"\(([^\n]*)", core_text):
            keys |= {k for k in re.findall(r'"([^"]+)"', m.group(1)) if re.fullmatch(r"[a-z][a-z0-9_-]+", k)}
    return ", ".join(json.dumps(k) for k in sorted(keys))


UNREADABLE_TEST = r'''package stig.{key}_unreadable_config_test

import data.stig.{key}_test.green_fixture
import rego.v1

# One document-level gate (_config_readable in core.rego): damage the green fixture and no rule may be Not_a_Finding or
# Not_Applicable, the report is not compliant and the detail names the damaged path. Damaged: every identifier and
# number (null, true, {{}}, ""), every list that holds values ([null], an entry without a name, true, ""), and a config
# that is a string, a list, a number, true, null or missing. A valueless statement ([null]) stays readable.
# (A number that is the only member of its list, damaged to null, reads as [null]: only true damages such a place.)

_ident_keys := {{"name", "vlan-id", "native-vlan-id", "list_name", "key"}}

_scalar(v) if {{
	not is_object(v)
	not is_array(v)
}}

_number_places contains p if {{
	walk(green_fixture.config, [p, v])
	is_number(v)
}}

_ident_places contains p if {{
	walk(green_fixture.config, [p, v])
	_scalar(v)
	v != null
	count(p) > 0
	p[count(p) - 1] in _ident_keys
}}

_ident_places contains p if {{
	walk(green_fixture.config, [p, v])
	_scalar(v)
	"trusted-key" in p
}}

_ptr(p) := concat("/", array.concat(["", "config"], [replace(replace(sprintf("%v", [k]), "~", "~0"), "/", "~1") | some k in p]))

_damaged(p, d) := json.patch(green_fixture, [{{"op": "replace", "path": _ptr(p), "value": d}}])

_sole_in_list(p) if {{
	is_number(p[count(p) - 1])
	parent := array.slice(p, 0, count(p) - 1)
	count(object.get(green_fixture.config, parent, [])) == 1
}}

_cases contains [p, d] if {{
	some p in _number_places
	not _sole_in_list(p)
	some d in [null, true]
}}

_cases contains [p, true] if {{
	some p in _number_places
	_sole_in_list(p)
}}

_cases contains [p, d] if {{
	some p in _ident_places
	some d in [null, true, {{}}, ""]
}}

_value_places contains p if {{
	walk(green_fixture.config, [p, v])
	count(p) > 0
	is_array(v)
	p[count(p) - 1] in data.stig.{key}.core._value_list_keys
}}

_value_cases contains [p, d] if {{
	some p in _value_places
	some d in [[null], [{{"x": 1}}], [true], [""]]
}}

_value_cases contains [p, array.concat(object.get(green_fixture.config, p, []), [d])] if {{
	some p in _value_places
	some d in [null, {{}}, {{"x": 1}}, true, ""]
}}

_sorted := sort([c | some c in _cases])

_part(r) := {{c | some i, c in _sorted; i % 32 == r}}

_vsorted := sort([c | some c in _value_cases])

_vpart(r) := {{c | some i, c in _vsorted; i % 32 == r}}

test_green_fixture_is_readable if {{
	data.stig.{key}.core._config_readable with input as green_fixture
}}

# a valueless statement is [null] in Junos JSON and stays readable
test_valueless_statement_is_readable if {{
	data.stig.{key}.core._config_readable with input as object.union(green_fixture, {{"config": {{"valueless-statement": [null]}}}})
}}

test_config_that_is_not_an_object_leaves_no_rule_passed if {{
	every c in ["x", [], 7, true] {{
		inp := json.patch(green_fixture, [{{"op": "replace", "path": "/config", "value": c}}])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, "config") }}
	}}
}}

test_config_that_is_null_or_absent_leaves_no_rule_passed if {{
	every inp in [json.patch(green_fixture, [{{"op": "replace", "path": "/config", "value": null}}]), json.remove(green_fixture, ["config"])] {{
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_0 if {{
	count(_cases) > 0
	every c in _part(0) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_1 if {{
	count(_cases) > 0
	every c in _part(1) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_2 if {{
	count(_cases) > 0
	every c in _part(2) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_3 if {{
	count(_cases) > 0
	every c in _part(3) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_4 if {{
	count(_cases) > 0
	every c in _part(4) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_5 if {{
	count(_cases) > 0
	every c in _part(5) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_6 if {{
	count(_cases) > 0
	every c in _part(6) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_7 if {{
	count(_cases) > 0
	every c in _part(7) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_8 if {{
	count(_cases) > 0
	every c in _part(8) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_9 if {{
	count(_cases) > 0
	every c in _part(9) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_10 if {{
	count(_cases) > 0
	every c in _part(10) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_11 if {{
	count(_cases) > 0
	every c in _part(11) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_12 if {{
	count(_cases) > 0
	every c in _part(12) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_13 if {{
	count(_cases) > 0
	every c in _part(13) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_14 if {{
	count(_cases) > 0
	every c in _part(14) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_15 if {{
	count(_cases) > 0
	every c in _part(15) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_16 if {{
	count(_cases) > 0
	every c in _part(16) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_17 if {{
	count(_cases) > 0
	every c in _part(17) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_18 if {{
	count(_cases) > 0
	every c in _part(18) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_19 if {{
	count(_cases) > 0
	every c in _part(19) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_20 if {{
	count(_cases) > 0
	every c in _part(20) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_21 if {{
	count(_cases) > 0
	every c in _part(21) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_22 if {{
	count(_cases) > 0
	every c in _part(22) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_23 if {{
	count(_cases) > 0
	every c in _part(23) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_24 if {{
	count(_cases) > 0
	every c in _part(24) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_25 if {{
	count(_cases) > 0
	every c in _part(25) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_26 if {{
	count(_cases) > 0
	every c in _part(26) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_27 if {{
	count(_cases) > 0
	every c in _part(27) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_28 if {{
	count(_cases) > 0
	every c in _part(28) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_29 if {{
	count(_cases) > 0
	every c in _part(29) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_30 if {{
	count(_cases) > 0
	every c in _part(30) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_31 if {{
	count(_cases) > 0
	every c in _part(31) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_0 if {{
	count(_value_cases) > 0
	every c in _vpart(0) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_1 if {{
	count(_value_cases) > 0
	every c in _vpart(1) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_2 if {{
	count(_value_cases) > 0
	every c in _vpart(2) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_3 if {{
	count(_value_cases) > 0
	every c in _vpart(3) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_4 if {{
	count(_value_cases) > 0
	every c in _vpart(4) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_5 if {{
	count(_value_cases) > 0
	every c in _vpart(5) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_6 if {{
	count(_value_cases) > 0
	every c in _vpart(6) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_7 if {{
	count(_value_cases) > 0
	every c in _vpart(7) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_8 if {{
	count(_value_cases) > 0
	every c in _vpart(8) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_9 if {{
	count(_value_cases) > 0
	every c in _vpart(9) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_10 if {{
	count(_value_cases) > 0
	every c in _vpart(10) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_11 if {{
	count(_value_cases) > 0
	every c in _vpart(11) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_12 if {{
	count(_value_cases) > 0
	every c in _vpart(12) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_13 if {{
	count(_value_cases) > 0
	every c in _vpart(13) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_14 if {{
	count(_value_cases) > 0
	every c in _vpart(14) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_15 if {{
	count(_value_cases) > 0
	every c in _vpart(15) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_16 if {{
	count(_value_cases) > 0
	every c in _vpart(16) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_17 if {{
	count(_value_cases) > 0
	every c in _vpart(17) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_18 if {{
	count(_value_cases) > 0
	every c in _vpart(18) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_19 if {{
	count(_value_cases) > 0
	every c in _vpart(19) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_20 if {{
	count(_value_cases) > 0
	every c in _vpart(20) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_21 if {{
	count(_value_cases) > 0
	every c in _vpart(21) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_22 if {{
	count(_value_cases) > 0
	every c in _vpart(22) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_23 if {{
	count(_value_cases) > 0
	every c in _vpart(23) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_24 if {{
	count(_value_cases) > 0
	every c in _vpart(24) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_25 if {{
	count(_value_cases) > 0
	every c in _vpart(25) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_26 if {{
	count(_value_cases) > 0
	every c in _vpart(26) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_27 if {{
	count(_value_cases) > 0
	every c in _vpart(27) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_28 if {{
	count(_value_cases) > 0
	every c in _vpart(28) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_29 if {{
	count(_value_cases) > 0
	every c in _vpart(29) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_30 if {{
	count(_value_cases) > 0
	every c in _vpart(30) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}

# every 32nd damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_31 if {{
	count(_value_cases) > 0
	every c in _vpart(31) {{
		inp := _damaged(c[0], c[1])
		fs := data.stig.{key}.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.{key}.compliance_report.compliant == false with input as inp
		every f in fs {{ contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }}
	}}
}}
'''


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
        title = esc(" ".join(r["title"].split())[:220])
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
    core_text = core_text.replace("__VALUE_LIST_KEYS__", value_list_keys(core_text))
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
    open(os.path.join(outdir, "tests", "test_unreadable_config.rego"), "w").write(UNREADABLE_TEST.format(key=key))
    mmeta = "\n".join(meta[:1] + [f'# title: "Wrapper exposing the {cfg["platform"]} STIG compliance report at the package path"'] + meta[2:])
    open(os.path.join(outdir, f"stig_{key}_main.rego"), "w").write(
        MAIN_TMPL.format(name=cfg["platform"], pkg=pkg, meta=mmeta).replace("gen_k8s.py", "gen_juniper.py")
        .replace("same contract and fail-closed\n# gate as stig_kubernetes_main.rego.", "same contract and fail-closed\n# gate as stig_kubernetes_main.rego."))
    open(os.path.join(outdir, f"stig_{key}_key_main.rego"), "w").write(
        KEY_MAIN.format(key=key, pkg=pkg, domains=cfg["domains"]))
    subprocess.run(["opa", "fmt", "-w", outdir], check=True)
    print(f"{key}: {len(rules)} of {len(cat['rules'])} rules ({cat1} CAT I): {n_mac} machine, "
          f"{n_mix} machine+attestation, {n_att} attestation-only; {ver} {cat['release_date']}")


if __name__ == "__main__":
    P = platforms()
    for key in (sys.argv[1:] or list(P)):
        if key not in P:
            raise SystemExit(f"unknown platform {key}; known: {', '.join(P)}")
        emit(key, P[key])
