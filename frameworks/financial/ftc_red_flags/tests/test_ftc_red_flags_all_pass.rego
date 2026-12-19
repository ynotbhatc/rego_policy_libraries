# All-pass fixture for ftc_red_flags.main (FTC): every attested row true, every scope or gate fact declared true so
# every row applies. The attestation map is derived from the module's own table; the other facts are written out.
# Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package ftc_red_flags.main_test

import rego.v1

all_pass_input := {"ftc_red_flags": {
	"is_financial_institution_or_creditor_with_covered_accounts": true,
	"possesses_consumer_report_information": true,
	"obligations": {id: true | some id, _ in data.ftc_red_flags.main.obligations},
}}

test_all_pass_is_compliant if {
	r := data.ftc_red_flags.main.compliance_report with input as all_pass_input
	r.compliant == true
	count(r.violations) == 0
	r.violation_count == 0
	r.standard_total > 0
}

test_all_pass_one_false_fails_and_is_named if {
	inp := object.union(all_pass_input, {"ftc_red_flags": {"obligations": {"681.1(e)(1)": false}}})
	r := data.ftc_red_flags.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "681.1(e)(1)")
}

test_all_pass_missing_attestation_fails_and_is_named if {
	atts := object.remove(all_pass_input.ftc_red_flags.obligations, ["682.3(a)"])
	inp2 := {"ftc_red_flags": object.union(object.remove(all_pass_input.ftc_red_flags, ["obligations"]), {"obligations": atts})}
	r := data.ftc_red_flags.main.compliance_report with input as inp2
	r.compliant == false
	some m in r.violations
	contains(m, "682.3(a)")
}

test_all_pass_string_true_fails_and_is_named if {
	inp := object.union(all_pass_input, {"ftc_red_flags": {"obligations": {"681.1(c)": "true"}}})
	r := data.ftc_red_flags.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "681.1(c)")
}
