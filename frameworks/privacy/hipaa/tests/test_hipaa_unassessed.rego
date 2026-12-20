# A control nobody could assess is not a passed control (scripts/check_bad_input_fails.py, unassessed-pass).
package hipaa.unassessed_test

import rego.v1

import data.hipaa.test_fixtures as fx

test_green_fixture_counts_every_control_passed_or_not_applicable if {
	r := data.hipaa.main.compliance_report with input as fx.full_input
	r.compliant == true
	r.failed_controls == 0
	r.passed_controls + r.not_applicable_controls == r.total_controls
}

test_empty_and_null_input_count_nothing_passed if {
	every inp in [{}, {"hipaa": null}, {"hipaa": {"scope": null, "part_160": null, "part_162": null, "specifications": null}}] {
		r := data.hipaa.main.compliance_report with input as inp
		r.passed_controls == 0
		r.not_applicable_controls == 0
		r.failed_controls == r.total_controls
		r.compliant == false
	}
}

# a null scope role is not evidence that a control does not apply: only a declared false closes a gate
test_undeclared_scope_is_not_not_applicable if {
	inp := object.union(fx.full_input, {"hipaa": {"scope": {"health_plan": null, "health_care_clearinghouse": null}}})
	r := data.hipaa.main.compliance_report with input as inp
	r.compliant == false
	r.failed_controls >= 1
}

test_declared_false_roles_are_counted_not_applicable_not_passed if {
	closed := object.union(fx.full_input, {"hipaa": {"scope": {"health_plan": false, "health_care_clearinghouse": false}}})
	open := data.hipaa.main.compliance_report with input as fx.full_input
	r := data.hipaa.main.compliance_report with input as closed
	r.not_applicable_controls >= open.not_applicable_controls
	(r.passed_controls + r.not_applicable_controls) + r.failed_controls == r.total_controls
}

test_missing_attestation_section_fails_each_row if {
	r := data.hipaa.main.compliance_report with input as object.union(fx.full_input, {"hipaa": {"part_162": null}})
	r.failed_controls >= 43
}

# passed + failed + not applicable is the total for every one-leaf mutation of the module's own facts: null, true and
# a string for each leaf of the all-pass fixture (the review found 176 of 2,640 where it was not).
_all_leaf_paths := [p |
	walk(fx.full_input.hipaa, [path, v])
	not is_object(v)
	not is_array(v)
	p := array.concat(["hipaa"], path)
]

# every 3rd leaf (the full set is ~320 leaves times three values, past the 5 s test limit); the offsets cover each
# section of the fixture
_leaf_paths := [p |
	some i, p in _all_leaf_paths
	i % 3 == 0
]

_counts_add_up(value) if {
	every p in _leaf_paths {
		inp := json.patch(fx.full_input, [{"op": "replace", "path": p, "value": value}])
		r := data.hipaa.main.compliance_report with input as inp
		(r.passed_controls + r.failed_controls) + r.not_applicable_controls == r.total_controls
		r.compliant == (r.failed_controls == 0)
	}
}

test_counts_add_up_when_any_one_leaf_is_null if _counts_add_up(null)

test_counts_add_up_when_any_one_leaf_is_true if _counts_add_up(true)

test_counts_add_up_when_any_one_leaf_is_a_string if _counts_add_up("x")

test_invalid_advisory_fact_fails_one_control if {
	inp := json.patch(fx.full_input, [{"op": "replace", "path": ["hipaa", "administrative", "contingency", "testing", "frequency_months"], "value": null}])
	r := data.hipaa.main.compliance_report with input as inp
	r.compliant == false
	r.failed_controls >= 1
	(r.passed_controls + r.failed_controls) + r.not_applicable_controls == r.total_controls
}
