# All-pass fixture for mas_trm.main (MAS TRM): every attested row true, every scope or gate fact declared true so
# every row applies. The attestation map is derived from the module's own table; the other facts are written out.
# Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package mas_trm.main_test

import rego.v1

all_pass_input := {"mas_trm": {
	"online_financial_services": true,
	"controls": {id: true | some id, _ in data.mas_trm.main.controls},
}}

test_all_pass_is_compliant if {
	r := data.mas_trm.main.compliance_report with input as all_pass_input
	r.compliant == true
	count(r.violations) == 0
	r.violation_count == 0
	r.controls_total > 0
}

test_all_pass_one_false_fails_and_is_named if {
	inp := object.union(all_pass_input, {"mas_trm": {"controls": {"9.1.5": false}}})
	r := data.mas_trm.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "9.1.5")
}

test_all_pass_missing_attestation_fails_and_is_named if {
	atts := object.remove(all_pass_input.mas_trm.controls, ["10.1.3"])
	inp2 := {"mas_trm": object.union(object.remove(all_pass_input.mas_trm, ["controls"]), {"controls": atts})}
	r := data.mas_trm.main.compliance_report with input as inp2
	r.compliant == false
	some m in r.violations
	contains(m, "10.1.3")
}

test_all_pass_string_true_fails_and_is_named if {
	inp := object.union(all_pass_input, {"mas_trm": {"controls": {"10.1.2": "true"}}})
	r := data.mas_trm.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "10.1.2")
}
