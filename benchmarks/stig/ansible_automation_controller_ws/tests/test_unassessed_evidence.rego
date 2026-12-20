package stig.ansible_automation_controller_ws_test_unassessed_evidence_test

import data.stig.ansible_automation_controller_ws_test.green_fixture as fixture
import rego.v1

# No control counts as passed without evidence (scripts/check_bad_input_fails.py, unassessed-pass).
# _all_null is the passing fixture with every leaf set to null: every scalar, and every list or object that holds nothing.

_ptr(p) := concat("/", array.concat([""], [replace(replace(sprintf("%v", [k]), "~", "~0"), "/", "~1") | some k in p]))

_all_null(doc) := json.patch(doc, [{"op": "replace", "path": _ptr(p), "value": null} |
	walk(doc, [p, v])
	count(p) > 0
	_is_leaf(v)
])

_is_leaf(v) if {
	not is_object(v)
	not is_array(v)
}

_is_leaf(v) if {
	is_object(v)
	count(v) == 0
}

_is_leaf(v) if {
	is_array(v)
	count(v) == 0
}

test_all_null_facts_report_counts_no_unassessed_control_as_passed if {
	r := data.stig.ansible_automation_controller_ws.compliance_report with input as _all_null(fixture)
	r.compliant == false
	r.failed_controls >= 1
	r.passed_controls == 0
}
