# All-pass fixture for nist.sp800_171_r2.main (NIST SP 800-171): every attested row true, every scope or gate fact declared true so
# every row applies. The attestation map is derived from the module's own table; the other facts are written out.
# Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package nist.sp800_171_r2.main_test

import rego.v1

all_pass_input := {"nist_sp_800_171_r2": {
	"requirements": {id: true | some id, _ in data.nist.sp800_171_r2.main.requirements},
}}

test_all_pass_is_compliant if {
	r := data.nist.sp800_171_r2.main.compliance_report with input as all_pass_input
	r.compliant == true
	count(r.violations) == 0
	r.violation_count == 0
	r.standard_total > 0
}

test_all_pass_one_false_fails_and_is_named if {
	inp := object.union(all_pass_input, {"nist_sp_800_171_r2": {"requirements": {"3.13.11": false}}})
	r := data.nist.sp800_171_r2.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "3.13.11")
}

test_all_pass_missing_attestation_fails_and_is_named if {
	atts := object.remove(all_pass_input.nist_sp_800_171_r2.requirements, ["3.1.1"])
	inp2 := {"nist_sp_800_171_r2": object.union(object.remove(all_pass_input.nist_sp_800_171_r2, ["requirements"]), {"requirements": atts})}
	r := data.nist.sp800_171_r2.main.compliance_report with input as inp2
	r.compliant == false
	some m in r.violations
	contains(m, "3.1.1")
}

test_all_pass_string_true_fails_and_is_named if {
	inp := object.union(all_pass_input, {"nist_sp_800_171_r2": {"requirements": {"3.1.2": "true"}}})
	r := data.nist.sp800_171_r2.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "3.1.2")
}
