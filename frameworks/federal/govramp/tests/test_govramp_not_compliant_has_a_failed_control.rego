package govramp.failed_control_test

import rego.v1

# Regrade 2026-12-20, L1 class: every control passed and the impact level is not declared: not compliant, 0 failed.
test_undeclared_level if {
	r := data.govramp.main.compliance_report with input as data.govramp.main_test._govramp_fully_compliant_input
	r.compliant == false
	r.failed_controls == 1
	(r.passed_controls + r.failed_controls) + r.not_applicable_controls == r.total_controls
}
