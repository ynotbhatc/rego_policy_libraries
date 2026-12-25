package nerc_cip_main_all_pass_high_medium_test

import rego.v1

# A fully compliant entity with a high and a medium impact system: every per-system record of CIP-007, CIP-009 and
# CIP-010 for both, and every section the fourteen standards read. The all-pass fixture of nerc_cip_main for the
# in-scope rules (the low-only fixture in test_rating_keys_and_not_applicable.rego covers the exemption).
_base := data.nerc_cip_main_parts_test.all_pass

all_pass_high_medium := object.union(_base, {
	"bes_cyber_systems": [
		{"system_id": "S1", "impact_level": "high"},
		{"system_id": "S2", "impact_level": "medium"},
	],
	"patch_management": {"S1": {"patches_applied_or_mitigated": true}, "S2": {"patches_applied_or_mitigated": true}},
	"malicious_code_protection": {"S1": {"deployed": true}, "S2": {"deployed": true}},
	"system_access_controls": {"S1": {"authentication_required": true}, "S2": {"authentication_required": true}},
	"recovery_plans": {"S1": {"documented": true, "conditions_defined": true}, "S2": {"documented": true, "conditions_defined": true}},
	"backup_procedures": {"S1": {"documented": true}, "S2": {"documented": true}},
	"baseline_configurations": {"S1": {"documented": true}, "S2": {"documented": true}},
	"vulnerability_assessments": {"S1": {"performed": true}, "S2": {"performed": true}},
})

test_all_pass_high_medium_is_compliant if {
	r := data.nerc_cip_main.report with input as all_pass_high_medium
	r.overall_compliant == true
	r.standards_not_applicable == []
	r.standards_passing == 14
	data.nerc_cip.main.compliance_report.compliant == true with input as all_pass_high_medium
}

# Each per-system record of the medium system is read: without it its standard fails and names S2.
test_each_record_of_the_medium_system_is_read if {
	every k, std in {
		"patch_management": "CIP-007", "malicious_code_protection": "CIP-007", "system_access_controls": "CIP-007",
		"recovery_plans": "CIP-009", "backup_procedures": "CIP-009",
		"baseline_configurations": "CIP-010", "vulnerability_assessments": "CIP-010",
	} {
		doc := json.patch(all_pass_high_medium, [{"op": "remove", "path": sprintf("/%s/S2", [k])}])
		r := data.nerc_cip_main.report with input as doc
		r.standards[std].compliant == false
		some v in data.nerc_cip_main.all_violations with input as doc
		v == sprintf("%s: evidence missing — high or medium impact system S2 has no record in %s", [std, k])
	}
}
