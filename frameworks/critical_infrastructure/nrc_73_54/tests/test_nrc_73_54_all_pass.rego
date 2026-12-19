# All-pass fixture for nrc_73_54.main (10 CFR 73.54): every attested row true, every scope or gate fact declared true so
# every row applies. The attestation map is derived from the module's own table; the other facts are written out.
# Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package nrc_73_54.main_test

import rego.v1

all_pass_input := {"nrc_73_54": {
	"paragraphs": {r.id: true | some r in data.nrc_73_54.main._rows},
}}

test_all_pass_is_compliant if {
	r := data.nrc_73_54.main.compliance_report with input as all_pass_input
	r.compliant == true
	count(r.violations) == 0
	r.violation_count == 0
	r.total_controls > 0
}

test_all_pass_one_false_fails_and_is_named if {
	inp := object.union(all_pass_input, {"nrc_73_54": {"paragraphs": {"73.54(e)(2)(iii)": false}}})
	r := data.nrc_73_54.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "73.54(e)(2)(iii)")
}

test_all_pass_missing_attestation_fails_and_is_named if {
	atts := object.remove(all_pass_input.nrc_73_54.paragraphs, ["73.54(a)"])
	inp2 := {"nrc_73_54": object.union(object.remove(all_pass_input.nrc_73_54, ["paragraphs"]), {"paragraphs": atts})}
	r := data.nrc_73_54.main.compliance_report with input as inp2
	r.compliant == false
	some m in r.violations
	contains(m, "73.54(a)")
}

test_all_pass_string_true_fails_and_is_named if {
	inp := object.union(all_pass_input, {"nrc_73_54": {"paragraphs": {"73.54(b)(1)": "true"}}})
	r := data.nrc_73_54.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "73.54(b)(1)")
}
