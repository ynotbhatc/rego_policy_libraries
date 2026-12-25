package nerc_cip.cip_012_declared_na_test

import rego.v1

import data.nerc_cip.cip_012 as c

# CIP-012-2 section 4.1 (validation 2026-12-25): an entity without a Control Center declares it, and the section agrees
# with nerc_cip_main.
test_no_control_centers_is_not_applicable if {
	na := {"control_center_communications": {"entity_has_control_centers": false}}
	r := c.compliance_report with input as na
	r.compliant == true
	r.applicable == false
	count(r.violations) == 0
	count(r.supporting_findings) == 0
	r.not_applicable_controls == r.total_controls
	r.failed_controls == 0
	data.nerc_cip_main.report.standards["CIP-012"].status == "not_applicable" with input as na
}

test_anything_but_false_keeps_it_in_scope if {
	every v in [true, "false", null, 0] {
		doc := {"control_center_communications": {"entity_has_control_centers": v}}
		r := c.compliance_report with input as doc
		r.compliant == false
		r.applicable == true
		r.not_applicable_controls == 0
		count(r.violations) > 0
	}
	r := c.compliance_report with input as data.nerc_cip.cip_012_parts_test.all_pass
	r.compliant == true
	r.applicable == true
}
