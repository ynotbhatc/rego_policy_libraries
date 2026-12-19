# All-pass fixture for bnm_rmit.main (RMiT): every attested row true, every scope or gate fact declared true so
# every row applies. The attestation map is derived from the module's own table; the other facts are written out.
# Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package bnm_rmit.main_test

import rego.v1

all_pass_input := {"bnm_rmit": {
	"uses_cloud_services": true,
	"engages_third_party_service_providers": true,
	"designated_ncii_entity": true,
	"provides_digital_services": true,
	"standards": {id: true | some id, _ in data.bnm_rmit.main.standards},
}}

test_all_pass_is_compliant if {
	r := data.bnm_rmit.main.compliance_report with input as all_pass_input
	r.compliant == true
	count(r.violations) == 0
	r.violation_count == 0
	r.standards_total > 0
}

test_all_pass_one_false_fails_and_is_named if {
	inp := object.union(all_pass_input, {"bnm_rmit": {"standards": {"10.55": false}}})
	r := data.bnm_rmit.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "10.55")
}

test_all_pass_missing_attestation_fails_and_is_named if {
	atts := object.remove(all_pass_input.bnm_rmit.standards, ["10.2"])
	inp2 := {"bnm_rmit": object.union(object.remove(all_pass_input.bnm_rmit, ["standards"]), {"standards": atts})}
	r := data.bnm_rmit.main.compliance_report with input as inp2
	r.compliant == false
	some m in r.violations
	contains(m, "10.2")
}

test_all_pass_string_true_fails_and_is_named if {
	inp := object.union(all_pass_input, {"bnm_rmit": {"standards": {"10.1": "true"}}})
	r := data.bnm_rmit.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "10.1")
}
