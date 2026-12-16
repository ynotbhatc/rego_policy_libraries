package cis.network_test

import rego.v1

# Generated smoke test for benchmarks/cis/os/linux/redhat/network.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_network_loads_on_empty_input if {
	m := data.cis.network with input as {}
	is_object(m)
}

test_network_fail_closed_on_empty_input if {
	data.cis.network.network_compliance.overall_compliant == false with input as {}
	data.cis.network.network_compliant == false with input as {}
}
