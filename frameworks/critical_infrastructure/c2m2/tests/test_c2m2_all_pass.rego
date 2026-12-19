# All-pass fixture for c2m2.main (DOE C2M2 v2.1): every one of the 356 practices attested performed at target MIL3.
# The attestation map is derived from the module's own practice table; the target is written out.
# Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package c2m2.main_test

import rego.v1

all_pass_input := {"c2m2": {
	"target_mil": 3,
	"practices": {id: true | some id, _ in data.c2m2.main.practices},
}}

test_all_pass_is_compliant if {
	r := data.c2m2.main.compliance_report with input as all_pass_input
	r.compliant == true
	r.violation_count == 0
	count(r.violations) == 0
	r.practices_evaluated == 356
	r.standard_total == 356
}

test_all_pass_one_practice_not_performed_fails if {
	inp := object.union(all_pass_input, {"c2m2": {"practices": {"RISK-2a": false}}})
	r := data.c2m2.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "RISK-2a")
}

test_all_pass_practice_missing_fails if {
	inp := {"c2m2": {"target_mil": 3, "practices": object.remove(all_pass_input.c2m2.practices, ["ASSET-1a"])}}
	r := data.c2m2.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "ASSET-1a")
}

test_all_pass_string_true_fails if {
	inp := object.union(all_pass_input, {"c2m2": {"practices": {"THREAT-1a": "true"}}})
	r := data.c2m2.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "THREAT-1a")
}
