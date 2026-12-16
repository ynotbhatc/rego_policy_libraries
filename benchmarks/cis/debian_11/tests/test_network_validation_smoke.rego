package cis_debian_11.network_test

import rego.v1

# Generated smoke test for benchmarks/cis/debian_11/network_validation.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_network_validation_loads_on_empty_input if {
	m := data.cis_debian_11.network with input as {}
	is_object(m)
}

test_network_validation_report_wellformed_on_empty_input if {
	report := data.cis_debian_11.network.report with input as {}
	is_object(report)
	count(report) > 0
}

test_network_validation_fail_closed_on_empty_input if {
	data.cis_debian_11.network.compliant == false with input as {}
	data.cis_debian_11.network.report.compliant == false with input as {}
}

test_network_validation_violations_on_empty_input if {
	count(data.cis_debian_11.network.ip_forwarding_violations) > 0 with input as {}
	count(data.cis_debian_11.network.ipv6_violations) > 0 with input as {}
	count(data.cis_debian_11.network.network_interface_violations) > 0 with input as {}
	count(data.cis_debian_11.network.sysctl_violations) > 0 with input as {}
	count(data.cis_debian_11.network.violations) > 0 with input as {}
}
