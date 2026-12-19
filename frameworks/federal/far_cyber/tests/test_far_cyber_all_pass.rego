# All-pass fixture for far_cyber.main (FAR): every attested row true, every scope or gate fact declared true so
# every row applies. The attestation map is derived from the module's own table; the other facts are written out.
# Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package far_cyber.main_test

import rego.v1

all_pass_input := {"far_cyber": {
	"contract_includes_52_204_21": true,
	"contract_includes_52_204_25": true,
	"contract_includes_52_204_27": true,
	"requirements": {id: true | some id, _ in data.far_cyber.main.requirements},
}}

test_all_pass_is_compliant if {
	r := data.far_cyber.main.compliance_report with input as all_pass_input
	r.compliant == true
	count(r.violations) == 0
	r.violation_count == 0
	r.standard_total > 0
}

test_all_pass_one_false_fails_and_is_named if {
	inp := object.union(all_pass_input, {"far_cyber": {"requirements": {"52.204-25(d)(2)(i)": false}}})
	r := data.far_cyber.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "52.204-25(d)(2)(i)")
}

test_all_pass_missing_attestation_fails_and_is_named if {
	atts := object.remove(all_pass_input.far_cyber.requirements, ["52.204-21(b)(1)(i)"])
	inp2 := {"far_cyber": object.union(object.remove(all_pass_input.far_cyber, ["requirements"]), {"requirements": atts})}
	r := data.far_cyber.main.compliance_report with input as inp2
	r.compliant == false
	some m in r.violations
	contains(m, "52.204-21(b)(1)(i)")
}

test_all_pass_string_true_fails_and_is_named if {
	inp := object.union(all_pass_input, {"far_cyber": {"requirements": {"52.204-21(b)(1)(x)": "true"}}})
	r := data.far_cyber.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "52.204-21(b)(1)(x)")
}
