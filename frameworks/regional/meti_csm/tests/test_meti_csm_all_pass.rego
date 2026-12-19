# All-pass fixture for meti_csm.main (METI): every attested row true, every scope or gate fact declared true so
# every row applies. The attestation map is derived from the module's own table; the other facts are written out.
# Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package meti_csm.main_test

import rego.v1

all_pass_input := {"meti_csm": {
	"items": {id: true | some id, _ in data.meti_csm.main.items},
}}

test_all_pass_is_compliant if {
	r := data.meti_csm.main.compliance_report with input as all_pass_input
	r.compliant == true
	count(r.violations) == 0
	r.violation_count == 0
	r.items_total > 0
}

test_all_pass_one_false_fails_and_is_named if {
	inp := object.union(all_pass_input, {"meti_csm": {"items": {"D5-06": false}}})
	r := data.meti_csm.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "D5-06")
}

test_all_pass_missing_attestation_fails_and_is_named if {
	atts := object.remove(all_pass_input.meti_csm.items, ["D1-02"])
	inp2 := {"meti_csm": object.union(object.remove(all_pass_input.meti_csm, ["items"]), {"items": atts})}
	r := data.meti_csm.main.compliance_report with input as inp2
	r.compliant == false
	some m in r.violations
	contains(m, "D1-02")
}

test_all_pass_string_true_fails_and_is_named if {
	inp := object.union(all_pass_input, {"meti_csm": {"items": {"D1-01": "true"}}})
	r := data.meti_csm.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "D1-01")
}
