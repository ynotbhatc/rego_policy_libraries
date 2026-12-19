# All-pass fixture for cisa_tic3.main (CISA TIC 3.0): every attested row true, every scope or gate fact declared true so
# every row applies. The attestation map is derived from the module's own table; the other facts are written out.
# Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package cisa_tic3.main_test

import rego.v1

all_pass_input := {"cisa_tic3": {
	"pep_groups_in_scope": ["data_protection", "dns", "email", "enterprise", "files", "identity", "intrusion_detection", "networking", "resiliency", "services", "ucc", "web"],
	"capabilities": {id: true | some id, _ in data.cisa_tic3.main.capabilities},
}}

test_all_pass_is_compliant if {
	r := data.cisa_tic3.main.compliance_report with input as all_pass_input
	r.compliant == true
	count(r.violations) == 0
	r.violation_count == 0
	r.total_controls > 0
}

test_all_pass_one_false_fails_and_is_named if {
	inp := object.union(all_pass_input, {"cisa_tic3": {"capabilities": {"3.PEP.WE.BINSP": false}}})
	r := data.cisa_tic3.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "3.PEP.WE.BINSP")
}

test_all_pass_missing_attestation_fails_and_is_named if {
	atts := object.remove(all_pass_input.cisa_tic3.capabilities, ["3.PEP.DO.DNMON"])
	inp2 := {"cisa_tic3": object.union(object.remove(all_pass_input.cisa_tic3, ["capabilities"]), {"capabilities": atts})}
	r := data.cisa_tic3.main.compliance_report with input as inp2
	r.compliant == false
	some m in r.violations
	contains(m, "3.PEP.DO.DNMON")
}

test_all_pass_string_true_fails_and_is_named if {
	inp := object.union(all_pass_input, {"cisa_tic3": {"capabilities": {"3.PEP.DA.ACONT": "true"}}})
	r := data.cisa_tic3.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "3.PEP.DA.ACONT")
}
