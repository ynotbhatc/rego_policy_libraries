# All-pass fixture for cert_rmm.main (CERT-RMM): every attested row true, every scope or gate fact declared true so
# every row applies. The attestation map is derived from the module's own table; the other facts are written out.
# Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package cert_rmm.main_test

import rego.v1

all_pass_input := {"cert_rmm": {
	"practices": {r.id: true | some r in data.cert_rmm.main.practice_rows},
}}

test_all_pass_is_compliant if {
	r := data.cert_rmm.main.compliance_report with input as all_pass_input
	r.compliant == true
	count(r.violations) == 0
	r.violation_count == 0
	r.total_controls > 0
}

test_all_pass_one_false_fails_and_is_named if {
	inp := object.union(all_pass_input, {"cert_rmm": {"practices": {"AM:SG1.SP3": false}}})
	r := data.cert_rmm.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "AM:SG1.SP3")
}

test_all_pass_missing_attestation_fails_and_is_named if {
	atts := object.remove(all_pass_input.cert_rmm.practices, ["ADM:SG1.SP1"])
	inp2 := {"cert_rmm": object.union(object.remove(all_pass_input.cert_rmm, ["practices"]), {"practices": atts})}
	r := data.cert_rmm.main.compliance_report with input as inp2
	r.compliant == false
	some m in r.violations
	contains(m, "ADM:SG1.SP1")
}

test_all_pass_string_true_fails_and_is_named if {
	inp := object.union(all_pass_input, {"cert_rmm": {"practices": {"VAR:SG4.SP1": "true"}}})
	r := data.cert_rmm.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "VAR:SG4.SP1")
}
