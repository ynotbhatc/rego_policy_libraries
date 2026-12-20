package stig.juniper_ex_switches_l2s_unreadable_config_test

import data.stig.juniper_ex_switches_l2s_test.green_fixture
import rego.v1

# One document-level gate (_config_readable in core.rego): damage the green fixture and no rule may be Not_a_Finding or
# Not_Applicable, the report is not compliant and the detail names the damaged path. Damaged: every identifier and
# number (null, true, {}, ""), every list that holds values ([null], an entry without a name, true, ""), and a config
# that is a string, a list, a number, true, null or missing. A valueless statement ([null]) stays readable.
# (A number that is the only member of its list, damaged to null, reads as [null]: only true damages such a place.)

_ident_keys := {"name", "vlan-id", "native-vlan-id", "list_name", "key"}

_scalar(v) if {
	not is_object(v)
	not is_array(v)
}

_number_places contains p if {
	walk(green_fixture.config, [p, v])
	is_number(v)
}

_ident_places contains p if {
	walk(green_fixture.config, [p, v])
	_scalar(v)
	v != null
	count(p) > 0
	p[count(p) - 1] in _ident_keys
}

_ident_places contains p if {
	walk(green_fixture.config, [p, v])
	_scalar(v)
	"trusted-key" in p
}

_ptr(p) := concat("/", array.concat(["", "config"], [replace(replace(sprintf("%v", [k]), "~", "~0"), "/", "~1") | some k in p]))

_damaged(p, d) := json.patch(green_fixture, [{"op": "replace", "path": _ptr(p), "value": d}])

_sole_in_list(p) if {
	is_number(p[count(p) - 1])
	parent := array.slice(p, 0, count(p) - 1)
	count(object.get(green_fixture.config, parent, [])) == 1
}

_cases contains [p, d] if {
	some p in _number_places
	not _sole_in_list(p)
	some d in [null, true]
}

_cases contains [p, true] if {
	some p in _number_places
	_sole_in_list(p)
}

_cases contains [p, d] if {
	some p in _ident_places
	some d in [null, true, {}, ""]
}

_value_places contains p if {
	walk(green_fixture.config, [p, v])
	count(p) > 0
	is_array(v)
	p[count(p) - 1] in data.stig.juniper_ex_switches_l2s.core._value_list_keys
}

_value_cases contains [p, d] if {
	some p in _value_places
	some d in [[{"x": 1}], [true], [""]]
}

# [null] alone is a valueless statement where the same word is a statement of its own (data.stig.juniper_ex_switches_l2s.core._flag_null)
_value_cases contains [p, [null]] if {
	some p in _value_places
	not data.stig.juniper_ex_switches_l2s.core._flag_null(p, [null], null)
}

_value_cases contains [p, array.concat(object.get(green_fixture.config, p, []), [d])] if {
	some p in _value_places
	some d in [{}, {"x": 1}, true, ""]
}

_value_cases contains [p, array.concat(object.get(green_fixture.config, p, []), [null])] if {
	some p in _value_places
	count(object.get(green_fixture.config, p, [])) > 0
}

_sorted := sort([c | some c in _cases])

_part(r) := {c | some i, c in _sorted; i % 64 == r}

_vsorted := sort([c | some c in _value_cases])

_vpart(r) := {c | some i, c in _vsorted; i % 64 == r}

test_green_fixture_is_readable if {
	data.stig.juniper_ex_switches_l2s.core._config_readable with input as green_fixture
}

# a valueless statement is [null] in Junos JSON and stays readable
test_valueless_statement_is_readable if {
	data.stig.juniper_ex_switches_l2s.core._config_readable with input as object.union(green_fixture, {"config": {"valueless-statement": [null]}})
}

# Valid Junos JSON, written in the documented forms, stays readable and changes no rule status: attribute objects
# (every key that starts with "@", with protect / comment / active / inactive, and "@key": [null, {"inactive": true}]
# for one value of a list), a valueless statement ([null]) under container keys (family inet6;, bgp;, ospf;, vpls;,
# spt-threshold infinity;, source-nat interface;) and a list under the key name
_valid_shapes := {
	"config": {
		"@": {"protect": true, "comment": "/* operator note */", "active": true},
		"@zz-leaf": [null, {"inactive": true}],
		"zz-leaf": ["one", "two"],
		"zz-attrs": {"@": {"junos-configuration-metadata:active": true}, "@host-name": {"comment": "/* x */", "inactive": true}},
		"zz-containers": {
			"family": {"inet": [null], "inet6": [null], "multicast": [null], "vpls": [null]},
			"protocols": {"bgp": [null], "ospf": [null], "ospf3": [null], "isis": [null], "rip": [null]},
			"spt-threshold": {"infinity": [null]},
		},
		"zz-nat": {"rule-set": [{"name": "trust-untrust", "rule": [{"name": "r1", "then": {"source-nat": {"interface": [null]}}}]}]},
		"zz-routing": {"transport-class": {"auto-create": [null], "name": [{"name": "gold", "color": 4000}]}},
	},
}

_statuses(inp) := {f.stig_id: f.status | some f in data.stig.juniper_ex_switches_l2s.core.findings with input as inp}

test_unreadable_markers_and_list_identifiers_leave_the_configuration_unreadable if {
	every damage in [
		{"@": null}, {"@": "inactive"}, {"@": {"inactive": "true"}}, {"@": {"inactive": null}}, {"@": {"active": false}},
		{"@": {"junos-configuration-metadata:active": false}}, {"@": {"junos-configuration-metadata:inactive": true}},
		{"@protocol-version": [{"inactive": true}]}, {"@authentication-order": [null, {"inactive": true}]},
		{"@zz": [null, {"inactive": 1}]}, {"vlan-id": [10]}, {"name": ["a"]}, {"name": []},
	] {
		inp := object.union(green_fixture, {"config": {"zz-probe": damage}})
		not data.stig.juniper_ex_switches_l2s.core._config_readable with input as inp
	}
}

test_valid_junos_shapes_are_readable if {
	inp := object.union(green_fixture, _valid_shapes)
	data.stig.juniper_ex_switches_l2s.core._config_readable with input as inp
}

test_valid_junos_shapes_change_no_rule_status if {
	_statuses(object.union(green_fixture, _valid_shapes)) == _statuses(green_fixture)
}

test_config_that_is_not_an_object_leaves_no_rule_passed if {
	every c in ["x", [], 7, true] {
		inp := json.patch(green_fixture, [{"op": "replace", "path": "/config", "value": c}])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, "config") }
	}
}

test_config_that_is_null_or_absent_leaves_no_rule_passed if {
	every inp in [json.patch(green_fixture, [{"op": "replace", "path": "/config", "value": null}]), json.remove(green_fixture, ["config"])] {
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_0 if {
	count(_cases) > 0
	every c in _part(0) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_1 if {
	count(_cases) > 0
	every c in _part(1) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_2 if {
	count(_cases) > 0
	every c in _part(2) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_3 if {
	count(_cases) > 0
	every c in _part(3) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_4 if {
	count(_cases) > 0
	every c in _part(4) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_5 if {
	count(_cases) > 0
	every c in _part(5) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_6 if {
	count(_cases) > 0
	every c in _part(6) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_7 if {
	count(_cases) > 0
	every c in _part(7) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_8 if {
	count(_cases) > 0
	every c in _part(8) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_9 if {
	count(_cases) > 0
	every c in _part(9) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_10 if {
	count(_cases) > 0
	every c in _part(10) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_11 if {
	count(_cases) > 0
	every c in _part(11) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_12 if {
	count(_cases) > 0
	every c in _part(12) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_13 if {
	count(_cases) > 0
	every c in _part(13) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_14 if {
	count(_cases) > 0
	every c in _part(14) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_15 if {
	count(_cases) > 0
	every c in _part(15) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_16 if {
	count(_cases) > 0
	every c in _part(16) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_17 if {
	count(_cases) > 0
	every c in _part(17) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_18 if {
	count(_cases) > 0
	every c in _part(18) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_19 if {
	count(_cases) > 0
	every c in _part(19) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_20 if {
	count(_cases) > 0
	every c in _part(20) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_21 if {
	count(_cases) > 0
	every c in _part(21) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_22 if {
	count(_cases) > 0
	every c in _part(22) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_23 if {
	count(_cases) > 0
	every c in _part(23) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_24 if {
	count(_cases) > 0
	every c in _part(24) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_25 if {
	count(_cases) > 0
	every c in _part(25) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_26 if {
	count(_cases) > 0
	every c in _part(26) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_27 if {
	count(_cases) > 0
	every c in _part(27) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_28 if {
	count(_cases) > 0
	every c in _part(28) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_29 if {
	count(_cases) > 0
	every c in _part(29) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_30 if {
	count(_cases) > 0
	every c in _part(30) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_31 if {
	count(_cases) > 0
	every c in _part(31) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_32 if {
	count(_cases) > 0
	every c in _part(32) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_33 if {
	count(_cases) > 0
	every c in _part(33) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_34 if {
	count(_cases) > 0
	every c in _part(34) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_35 if {
	count(_cases) > 0
	every c in _part(35) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_36 if {
	count(_cases) > 0
	every c in _part(36) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_37 if {
	count(_cases) > 0
	every c in _part(37) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_38 if {
	count(_cases) > 0
	every c in _part(38) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_39 if {
	count(_cases) > 0
	every c in _part(39) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_40 if {
	count(_cases) > 0
	every c in _part(40) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_41 if {
	count(_cases) > 0
	every c in _part(41) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_42 if {
	count(_cases) > 0
	every c in _part(42) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_43 if {
	count(_cases) > 0
	every c in _part(43) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_44 if {
	count(_cases) > 0
	every c in _part(44) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_45 if {
	count(_cases) > 0
	every c in _part(45) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_46 if {
	count(_cases) > 0
	every c in _part(46) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_47 if {
	count(_cases) > 0
	every c in _part(47) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_48 if {
	count(_cases) > 0
	every c in _part(48) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_49 if {
	count(_cases) > 0
	every c in _part(49) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_50 if {
	count(_cases) > 0
	every c in _part(50) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_51 if {
	count(_cases) > 0
	every c in _part(51) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_52 if {
	count(_cases) > 0
	every c in _part(52) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_53 if {
	count(_cases) > 0
	every c in _part(53) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_54 if {
	count(_cases) > 0
	every c in _part(54) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_55 if {
	count(_cases) > 0
	every c in _part(55) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_56 if {
	count(_cases) > 0
	every c in _part(56) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_57 if {
	count(_cases) > 0
	every c in _part(57) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_58 if {
	count(_cases) > 0
	every c in _part(58) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_59 if {
	count(_cases) > 0
	every c in _part(59) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_60 if {
	count(_cases) > 0
	every c in _part(60) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_61 if {
	count(_cases) > 0
	every c in _part(61) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_62 if {
	count(_cases) > 0
	every c in _part(62) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_63 if {
	count(_cases) > 0
	every c in _part(63) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_0 if {
	count(_value_cases) > 0
	every c in _vpart(0) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_1 if {
	count(_value_cases) > 0
	every c in _vpart(1) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_2 if {
	count(_value_cases) > 0
	every c in _vpart(2) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_3 if {
	count(_value_cases) > 0
	every c in _vpart(3) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_4 if {
	count(_value_cases) > 0
	every c in _vpart(4) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_5 if {
	count(_value_cases) > 0
	every c in _vpart(5) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_6 if {
	count(_value_cases) > 0
	every c in _vpart(6) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_7 if {
	count(_value_cases) > 0
	every c in _vpart(7) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_8 if {
	count(_value_cases) > 0
	every c in _vpart(8) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_9 if {
	count(_value_cases) > 0
	every c in _vpart(9) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_10 if {
	count(_value_cases) > 0
	every c in _vpart(10) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_11 if {
	count(_value_cases) > 0
	every c in _vpart(11) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_12 if {
	count(_value_cases) > 0
	every c in _vpart(12) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_13 if {
	count(_value_cases) > 0
	every c in _vpart(13) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_14 if {
	count(_value_cases) > 0
	every c in _vpart(14) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_15 if {
	count(_value_cases) > 0
	every c in _vpart(15) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_16 if {
	count(_value_cases) > 0
	every c in _vpart(16) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_17 if {
	count(_value_cases) > 0
	every c in _vpart(17) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_18 if {
	count(_value_cases) > 0
	every c in _vpart(18) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_19 if {
	count(_value_cases) > 0
	every c in _vpart(19) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_20 if {
	count(_value_cases) > 0
	every c in _vpart(20) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_21 if {
	count(_value_cases) > 0
	every c in _vpart(21) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_22 if {
	count(_value_cases) > 0
	every c in _vpart(22) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_23 if {
	count(_value_cases) > 0
	every c in _vpart(23) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_24 if {
	count(_value_cases) > 0
	every c in _vpart(24) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_25 if {
	count(_value_cases) > 0
	every c in _vpart(25) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_26 if {
	count(_value_cases) > 0
	every c in _vpart(26) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_27 if {
	count(_value_cases) > 0
	every c in _vpart(27) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_28 if {
	count(_value_cases) > 0
	every c in _vpart(28) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_29 if {
	count(_value_cases) > 0
	every c in _vpart(29) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_30 if {
	count(_value_cases) > 0
	every c in _vpart(30) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_31 if {
	count(_value_cases) > 0
	every c in _vpart(31) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_32 if {
	count(_value_cases) > 0
	every c in _vpart(32) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_33 if {
	count(_value_cases) > 0
	every c in _vpart(33) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_34 if {
	count(_value_cases) > 0
	every c in _vpart(34) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_35 if {
	count(_value_cases) > 0
	every c in _vpart(35) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_36 if {
	count(_value_cases) > 0
	every c in _vpart(36) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_37 if {
	count(_value_cases) > 0
	every c in _vpart(37) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_38 if {
	count(_value_cases) > 0
	every c in _vpart(38) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_39 if {
	count(_value_cases) > 0
	every c in _vpart(39) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_40 if {
	count(_value_cases) > 0
	every c in _vpart(40) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_41 if {
	count(_value_cases) > 0
	every c in _vpart(41) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_42 if {
	count(_value_cases) > 0
	every c in _vpart(42) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_43 if {
	count(_value_cases) > 0
	every c in _vpart(43) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_44 if {
	count(_value_cases) > 0
	every c in _vpart(44) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_45 if {
	count(_value_cases) > 0
	every c in _vpart(45) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_46 if {
	count(_value_cases) > 0
	every c in _vpart(46) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_47 if {
	count(_value_cases) > 0
	every c in _vpart(47) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_48 if {
	count(_value_cases) > 0
	every c in _vpart(48) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_49 if {
	count(_value_cases) > 0
	every c in _vpart(49) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_50 if {
	count(_value_cases) > 0
	every c in _vpart(50) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_51 if {
	count(_value_cases) > 0
	every c in _vpart(51) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_52 if {
	count(_value_cases) > 0
	every c in _vpart(52) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_53 if {
	count(_value_cases) > 0
	every c in _vpart(53) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_54 if {
	count(_value_cases) > 0
	every c in _vpart(54) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_55 if {
	count(_value_cases) > 0
	every c in _vpart(55) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_56 if {
	count(_value_cases) > 0
	every c in _vpart(56) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_57 if {
	count(_value_cases) > 0
	every c in _vpart(57) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_58 if {
	count(_value_cases) > 0
	every c in _vpart(58) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_59 if {
	count(_value_cases) > 0
	every c in _vpart(59) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_60 if {
	count(_value_cases) > 0
	every c in _vpart(60) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_61 if {
	count(_value_cases) > 0
	every c in _vpart(61) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_62 if {
	count(_value_cases) > 0
	every c in _vpart(62) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}

# every 64th damaged document of the sorted list per test (a test runs five seconds at most)
test_value_lists_with_unreadable_entries_leave_no_rule_passed_part_63 if {
	count(_value_cases) > 0
	every c in _vpart(63) {
		inp := _damaged(c[0], c[1])
		fs := data.stig.juniper_ex_switches_l2s.core.findings with input as inp
		count([f | some f in fs; f.status != "Open"]) == 0
		data.stig.juniper_ex_switches_l2s.compliance_report.compliant == false with input as inp
		every f in fs { contains(f.detail, concat(".", [sprintf("%v", [s]) | some s in c[0]])) }
	}
}
