package stig.windows_server_2025.registry_other_test

import rego.v1

# Generated smoke test for benchmarks/stig/windows_server_2025/registry_other.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_registry_other_loads_on_empty_input if {
	m := data.stig.windows_server_2025.registry_other with input as {}
	is_object(m)
}

test_registry_other_fail_closed_on_empty_input if {
	data.stig.windows_server_2025.registry_other.compliant == false with input as {}
}

test_registry_other_violations_on_empty_input if {
	count(data.stig.windows_server_2025.registry_other.findings) > 0 with input as {}
}
