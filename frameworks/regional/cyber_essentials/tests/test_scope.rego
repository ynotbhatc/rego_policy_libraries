package cyber_essentials.scope_test

import rego.v1

import data.cyber_essentials.scope

all_true := {"cyber_essentials": {"scope": {"requirements": {id: true | some id, _ in scope.requirements}}}}

test_empty_input_all_fire if {
	r := scope.compliance_report with input as {}
	r.violation_count == 4
	r.requirements_evaluated == 4
	r.compliant == false
}

test_all_attested_compliant if {
	r := scope.compliance_report with input as all_true
	r.violation_count == 0
	r.compliant == true
}

test_each_requirement_false_is_one_named_gap if {
	every id, _ in scope.requirements {
		r := scope.compliance_report with input as json.patch(all_true, [{"op": "replace", "path": ["cyber_essentials", "scope", "requirements", id], "value": false}])
		r.compliant == false
		r.violation_count == 1
		some v in r.violations
		contains(v, id)
	}
}

test_non_object_requirements_fail_closed if {
	r := scope.compliance_report with input as {"cyber_essentials": {"scope": {"requirements": "all"}}}
	r.violation_count == 4
	r.compliant == false
}
