package cis.windows.server2022_test

import rego.v1

# Generated smoke test for benchmarks/cis/os/windows/server_2022/windows_security.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_windows_security_loads_on_empty_input if {
	m := data.cis.windows.server2022 with input as {}
	is_object(m)
}

test_windows_security_fail_closed_on_empty_input if {
	data.cis.windows.server2022.compliant == false with input as {}
	data.cis.windows.server2022.windows_server_compliance.overall_compliant == false with input as {}
	data.cis.windows.server2022.windows_server_compliant == false with input as {}
}
