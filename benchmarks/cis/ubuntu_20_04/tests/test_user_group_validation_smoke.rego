package cis_ubuntu_20_04.user_group_test

import rego.v1

# Generated smoke test for benchmarks/cis/ubuntu_20_04/user_group_validation.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_user_group_validation_loads_on_empty_input if {
	m := data.cis_ubuntu_20_04.user_group with input as {}
	is_object(m)
}

test_user_group_validation_report_wellformed_on_empty_input if {
	report := data.cis_ubuntu_20_04.user_group.report with input as {}
	is_object(report)
	count(report) > 0
}

test_user_group_validation_fail_closed_on_empty_input if {
	data.cis_ubuntu_20_04.user_group.compliant == false with input as {}
	data.cis_ubuntu_20_04.user_group.report.compliant == false with input as {}
}

test_user_group_validation_violations_on_empty_input if {
	count(data.cis_ubuntu_20_04.user_group.violations) > 0 with input as {}
}
