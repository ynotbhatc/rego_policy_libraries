package cis.network.cisco_test

import rego.v1

# Generated smoke test for benchmarks/cis/network/cisco/cisco_security.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_cisco_security_loads_on_empty_input if {
	m := data.cis.network.cisco with input as {}
	is_object(m)
}

test_cisco_security_fail_closed_on_empty_input if {
	data.cis.network.cisco.cisco_device_compliance.overall_compliant == false with input as {}
	data.cis.network.cisco.cisco_device_compliant == false with input as {}
}
