# All-pass fixture for nispom.main (NISPOM): every attested row true, every scope or gate fact declared true so
# every row applies. The attestation map is derived from the module's own table; the other facts are written out.
# Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package nispom.main_test

import rego.v1

all_pass_input := {"nispom": {
	"conducts_classified_meetings": true,
	"handles_accm": true,
	"handles_cnwdi": true,
	"handles_comsec": true,
	"handles_nato_information": true,
	"handles_nnpi": true,
	"handles_restricted_data": true,
	"handles_sci": true,
	"has_117_23_program_contracts": true,
	"has_foci": true,
	"international_operations": true,
	"is_cleared_defense_contractor": true,
	"is_joint_venture": true,
	"operates_classified_information_systems": true,
	"participates_in_ccipp": true,
	"participates_in_sap": true,
	"subcontracts_classified_work": true,
	"uses_intrusion_detection_system": true,
	"obligations": {r.id: true | some r in data.nispom.main._rows},
}}

test_all_pass_is_compliant if {
	r := data.nispom.main.compliance_report with input as all_pass_input
	r.compliant == true
	count(r.violations) == 0
	r.violation_count == 0
	r.total_controls > 0
}

test_all_pass_one_false_fails_and_is_named if {
	inp := object.union(all_pass_input, {"nispom": {"obligations": {"117.10(c)": false}}})
	r := data.nispom.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "117.10(c)")
}

test_all_pass_missing_attestation_fails_and_is_named if {
	atts := object.remove(all_pass_input.nispom.obligations, ["117.10(d)(1)"])
	inp2 := {"nispom": object.union(object.remove(all_pass_input.nispom, ["obligations"]), {"obligations": atts})}
	r := data.nispom.main.compliance_report with input as inp2
	r.compliant == false
	some m in r.violations
	contains(m, "117.10(d)(1)")
}

test_all_pass_string_true_fails_and_is_named if {
	inp := object.union(all_pass_input, {"nispom": {"obligations": {"117.10(e)": "true"}}})
	r := data.nispom.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "117.10(e)")
}
