# All-pass fixture for eo_14028.main (EO 14028): every attested row true, every scope or gate fact declared true so
# every row applies. The attestation map is derived from the module's own table; the other facts are written out.
# Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package eo_14028.main_test

import rego.v1

all_pass_input := {"eo_14028": {
	"is_agency": true,
	"is_fceb_agency": true,
	"is_supplier": true,
	"directives": {id: true | some id, _ in data.eo_14028.main.directives},
}}

test_all_pass_is_compliant if {
	r := data.eo_14028.main.compliance_report with input as all_pass_input
	r.compliant == true
	count(r.violations) == 0
	r.violation_count == 0
	r.directives_total > 0
}

test_all_pass_one_false_fails_and_is_named if {
	inp := object.union(all_pass_input, {"eo_14028": {"directives": {"4.e.vii": false}}})
	r := data.eo_14028.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "4(e)(vii)")
}

test_all_pass_missing_attestation_fails_and_is_named if {
	atts := object.remove(all_pass_input.eo_14028.directives, ["2.k"])
	inp2 := {"eo_14028": object.union(object.remove(all_pass_input.eo_14028, ["directives"]), {"directives": atts})}
	r := data.eo_14028.main.compliance_report with input as inp2
	r.compliant == false
	some m in r.violations
	contains(m, "2(k)")
}

test_all_pass_string_true_fails_and_is_named if {
	inp := object.union(all_pass_input, {"eo_14028": {"directives": {"3.d": "true"}}})
	r := data.eo_14028.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "3(d)")
}
