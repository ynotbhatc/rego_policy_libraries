package stig.juniper_ex_switches_ndm_unreadable_config_test

import data.stig.juniper_ex_switches_ndm_test.green_fixture
import rego.v1

# One document-level gate (_config_readable in core.rego): damage an identifier or a number of the green fixture at
# every place it occurs, with null, true, {} and "", and no rule may be Not_a_Finding or Not_Applicable.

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

# a number that is the only member of its list, damaged to null, reads as [null] (Junos' valueless statement): that
# shape cannot be told from a flag, so only true damages such a place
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

test_green_fixture_is_readable if {
	data.stig.juniper_ex_switches_ndm.core._config_readable with input as green_fixture
}

# a valueless statement is [null] in Junos JSON and stays readable
test_valueless_statement_is_readable if {
	data.stig.juniper_ex_switches_ndm.core._config_readable with input as object.union(green_fixture, {"config": {"valueless-statement": [null]}})
}

_sorted := sort([c | some c in _cases])

_part(r) := {c | some i, c in _sorted; i % 8 == r}

# damaged documents, one eighth of them per test (every eighth case of the sorted list; a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_0 if {
	count(_cases) > 0
	every c in _part(0) {
		fs := data.stig.juniper_ex_switches_ndm.core.findings with input as _damaged(c[0], c[1])
		count([f | some f in fs; f.status != "Open"]) == 0
	}
}

# damaged documents, one eighth of them per test (every eighth case of the sorted list; a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_1 if {
	count(_cases) > 0
	every c in _part(1) {
		fs := data.stig.juniper_ex_switches_ndm.core.findings with input as _damaged(c[0], c[1])
		count([f | some f in fs; f.status != "Open"]) == 0
	}
}

# damaged documents, one eighth of them per test (every eighth case of the sorted list; a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_2 if {
	count(_cases) > 0
	every c in _part(2) {
		fs := data.stig.juniper_ex_switches_ndm.core.findings with input as _damaged(c[0], c[1])
		count([f | some f in fs; f.status != "Open"]) == 0
	}
}

# damaged documents, one eighth of them per test (every eighth case of the sorted list; a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_3 if {
	count(_cases) > 0
	every c in _part(3) {
		fs := data.stig.juniper_ex_switches_ndm.core.findings with input as _damaged(c[0], c[1])
		count([f | some f in fs; f.status != "Open"]) == 0
	}
}

# damaged documents, one eighth of them per test (every eighth case of the sorted list; a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_4 if {
	count(_cases) > 0
	every c in _part(4) {
		fs := data.stig.juniper_ex_switches_ndm.core.findings with input as _damaged(c[0], c[1])
		count([f | some f in fs; f.status != "Open"]) == 0
	}
}

# damaged documents, one eighth of them per test (every eighth case of the sorted list; a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_5 if {
	count(_cases) > 0
	every c in _part(5) {
		fs := data.stig.juniper_ex_switches_ndm.core.findings with input as _damaged(c[0], c[1])
		count([f | some f in fs; f.status != "Open"]) == 0
	}
}

# damaged documents, one eighth of them per test (every eighth case of the sorted list; a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_6 if {
	count(_cases) > 0
	every c in _part(6) {
		fs := data.stig.juniper_ex_switches_ndm.core.findings with input as _damaged(c[0], c[1])
		count([f | some f in fs; f.status != "Open"]) == 0
	}
}

# damaged documents, one eighth of them per test (every eighth case of the sorted list; a test runs five seconds at most)
test_damage_leaves_no_rule_passed_or_not_applicable_part_7 if {
	count(_cases) > 0
	every c in _part(7) {
		fs := data.stig.juniper_ex_switches_ndm.core.findings with input as _damaged(c[0], c[1])
		count([f | some f in fs; f.status != "Open"]) == 0
	}
}
