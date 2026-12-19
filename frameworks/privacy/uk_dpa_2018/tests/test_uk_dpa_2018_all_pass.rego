# All-pass fixture for uk_dpa_2018.main (Data Protection Act 2018): every scope flag declared true so every duty
# applies, and every duty attested. The duty map is derived from the module's own table; the scope flags are
# written out. Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package uk_dpa_2018.main_test

import rego.v1

all_pass_input := {"uk_dpa_2018": {
	"scope": {
		"competent_authority": true,
		"credit_reference_agency": true,
		"exam_data": true,
		"foi_public_authority": true,
		"health_data_serious_harm_exemption": true,
		"national_security_defence_exemption": true,
		"schedule_1_policy_document": true,
		"scottish_social_work_or_education_authority": true,
		"special_category_or_criminal_data": true,
		"special_purposes": true,
		"withholds_third_party_information": true,
	},
	"duties": {id: true | some id, _ in data.uk_dpa_2018.main.duties},
}}

test_all_pass_is_compliant if {
	r := data.uk_dpa_2018.main.compliance_report with input as all_pass_input
	r.compliant == true
	count(r.violations) == 0
	r.violation_count == 0
	r.total_controls > 0
}

test_all_pass_one_false_fails_and_is_named if {
	inp := object.union(all_pass_input, {"uk_dpa_2018": {"duties": {"s.62(1)": false}}})
	r := data.uk_dpa_2018.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "s.62(1)")
}

test_all_pass_missing_duty_fails_and_is_named if {
	duties := object.remove(all_pass_input.uk_dpa_2018.duties, ["s.35(1)"])
	inp := {"uk_dpa_2018": object.union(object.remove(all_pass_input.uk_dpa_2018, ["duties"]), {"duties": duties})}
	r := data.uk_dpa_2018.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "s.35(1)")
}

test_all_pass_string_true_duty_fails_and_is_named if {
	inp := object.union(all_pass_input, {"uk_dpa_2018": {"duties": {"s.35(2)": "true"}}})
	r := data.uk_dpa_2018.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "s.35(2)")
}

test_all_pass_undeclared_scope_flag_fails_and_is_named if {
	scope := object.remove(all_pass_input.uk_dpa_2018.scope, ["special_purposes"])
	inp := {"uk_dpa_2018": object.union(object.remove(all_pass_input.uk_dpa_2018, ["scope"]), {"scope": scope})}
	r := data.uk_dpa_2018.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "special_purposes")
}
