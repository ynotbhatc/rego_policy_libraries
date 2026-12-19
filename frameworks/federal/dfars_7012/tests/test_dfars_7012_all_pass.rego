# All-pass fixture for dfars_7012.main (DFARS 252.204-7012): every attested row true, every scope or gate fact declared true so
# every row applies. The attestation map is derived from the module's own table; the other facts are written out.
# Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package dfars_7012.main_test

import rego.v1

all_pass_input := {"dfars_7012": {
	"operates_it_on_behalf_of_government": true,
	"has_systems_not_operated_for_government": true,
	"contract_awarded_before_2017_10_01": true,
	"requests_variance_from_800_171": true,
	"relies_on_prior_dod_cio_adjudication": true,
	"uses_external_cloud_service_provider": true,
	"has_covered_subcontracts": true,
	"obligations": {id: true | some id, _ in data.dfars_7012.main.obligations},
}}

test_all_pass_is_compliant if {
	r := data.dfars_7012.main.compliance_report with input as all_pass_input
	r.compliant == true
	count(r.violations) == 0
	r.violation_count == 0
	r.obligations_total > 0
}

test_all_pass_one_false_fails_and_is_named if {
	inp := object.union(all_pass_input, {"dfars_7012": {"obligations": {"c.1.ii": false}}})
	r := data.dfars_7012.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "(c)(1)(ii)")
}

test_all_pass_missing_attestation_fails_and_is_named if {
	atts := object.remove(all_pass_input.dfars_7012.obligations, ["d"])
	inp2 := {"dfars_7012": object.union(object.remove(all_pass_input.dfars_7012, ["obligations"]), {"obligations": atts})}
	r := data.dfars_7012.main.compliance_report with input as inp2
	r.compliant == false
	some m in r.violations
	contains(m, "(d)")
}

test_all_pass_string_true_fails_and_is_named if {
	inp := object.union(all_pass_input, {"dfars_7012": {"obligations": {"b.3": "true"}}})
	r := data.dfars_7012.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "(b)(3)")
}
