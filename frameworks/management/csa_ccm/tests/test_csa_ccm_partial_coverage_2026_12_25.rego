package csa_ccm.partial_coverage_test

import rego.v1

# Decision 1 (validation 2026-12-25): compliant only when every one of the 197 controls is assessed and passes.

test_whole_standard_needs_every_control_assessed if {
	not data.csa_ccm.main.whole_standard_compliant with data.csa_ccm.main.overall_compliant as true
		with data.csa_ccm.main._controls_checked as 196
	data.csa_ccm.main.whole_standard_compliant with data.csa_ccm.main.overall_compliant as true
		with data.csa_ccm.main._controls_checked as 197
}

test_report_states_the_partial_cover if {
	r := data.csa_ccm.main.compliance_report with input as {}
	r.standard_total == 197
	r.assessed_controls + r.controls_not_checked == 197
	r.compliant == false
}
