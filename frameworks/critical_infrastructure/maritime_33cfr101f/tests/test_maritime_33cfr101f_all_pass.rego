# All-pass fixture for maritime_33cfr101f.main (33 CFR Part 101 Subpart F): every attested row true, every scope or gate fact declared true so
# every row applies. The attestation map is derived from the module's own table; the other facts are written out.
# Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package maritime_33cfr101f.main_test

import rego.v1

all_pass_input := {"maritime_33cfr101f": {
	"obligations": {r.id: true | some r in data.maritime_33cfr101f.main._rows},
}}

test_all_pass_is_compliant if {
	r := data.maritime_33cfr101f.main.compliance_report with input as all_pass_input
	r.compliant == true
	count(r.violations) == 0
	r.violation_count == 0
	r.total_controls > 0
}

test_all_pass_one_false_fails_and_is_named if {
	inp := object.union(all_pass_input, {"maritime_33cfr101f": {"obligations": {"101.650(a)(4)": false}}})
	r := data.maritime_33cfr101f.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "101.650(a)(4)")
}

test_all_pass_missing_attestation_fails_and_is_named if {
	atts := object.remove(all_pass_input.maritime_33cfr101f.obligations, ["101.620(a)"])
	inp2 := {"maritime_33cfr101f": object.union(object.remove(all_pass_input.maritime_33cfr101f, ["obligations"]), {"obligations": atts})}
	r := data.maritime_33cfr101f.main.compliance_report with input as inp2
	r.compliant == false
	some m in r.violations
	contains(m, "101.620(a)")
}

test_all_pass_string_true_fails_and_is_named if {
	inp := object.union(all_pass_input, {"maritime_33cfr101f": {"obligations": {"101.655": "true"}}})
	r := data.maritime_33cfr101f.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "101.655")
}
