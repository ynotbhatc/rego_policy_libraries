package cis_ubuntu_20_04.ssh_test

import rego.v1

# Generated smoke test for benchmarks/cis/ubuntu_20_04/ssh_validation.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_ssh_validation_loads_on_empty_input if {
	m := data.cis_ubuntu_20_04.ssh with input as {}
	is_object(m)
}

test_ssh_validation_report_wellformed_on_empty_input if {
	report := data.cis_ubuntu_20_04.ssh.report with input as {}
	is_object(report)
	count(report) > 0
}

test_ssh_validation_fail_closed_on_empty_input if {
	data.cis_ubuntu_20_04.ssh.compliant == false with input as {}
	data.cis_ubuntu_20_04.ssh.report.compliant == false with input as {}
}

test_ssh_validation_violations_on_empty_input if {
	count(data.cis_ubuntu_20_04.ssh.config_violations) > 0 with input as {}
	count(data.cis_ubuntu_20_04.ssh.permission_violations) > 0 with input as {}
	count(data.cis_ubuntu_20_04.ssh.violations) > 0 with input as {}
}
