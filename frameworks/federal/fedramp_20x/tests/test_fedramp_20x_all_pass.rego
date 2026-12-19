# All-pass fixture for fedramp_20x.main (FedRAMP 20x): every attested row true, every scope or gate fact declared true so
# every row applies. The attestation map is derived from the module's own table; the other facts are written out.
# Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package fedramp_20x.main_test

import rego.v1

all_pass_input := {"fedramp_20x": {
	"target_class": "c",
	"ksis": {id: true | some id, _ in data.fedramp_20x.main.ksis},
}}

test_all_pass_is_compliant if {
	r := data.fedramp_20x.main.compliance_report with input as all_pass_input
	r.compliant == true
	count(r.violations) == 0
	r.violation_count == 0
	r.ksis_evaluated > 0
}

test_all_pass_one_false_fails_and_is_named if {
	inp := object.union(all_pass_input, {"fedramp_20x": {"ksis": {"KSI-IAM-ELP": false}}})
	r := data.fedramp_20x.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "KSI-IAM-ELP")
}

test_all_pass_missing_attestation_fails_and_is_named if {
	atts := object.remove(all_pass_input.fedramp_20x.ksis, ["KSI-CMT-LMC"])
	inp2 := {"fedramp_20x": object.union(object.remove(all_pass_input.fedramp_20x, ["ksis"]), {"ksis": atts})}
	r := data.fedramp_20x.main.compliance_report with input as inp2
	r.compliant == false
	some m in r.violations
	contains(m, "KSI-CMT-LMC")
}

test_all_pass_string_true_fails_and_is_named if {
	inp := object.union(all_pass_input, {"fedramp_20x": {"ksis": {"KSI-CED-RAT": "true"}}})
	r := data.fedramp_20x.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "KSI-CED-RAT")
}
