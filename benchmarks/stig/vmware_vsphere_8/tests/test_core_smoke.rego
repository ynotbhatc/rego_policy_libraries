package stig.vmware_vsphere_8.core_test

import rego.v1

# Generated smoke test for benchmarks/stig/vmware_vsphere_8/core.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_core_loads_on_empty_input if {
	m := data.stig.vmware_vsphere_8.core with input as {}
	is_object(m)
}

test_core_fail_closed_on_empty_input if {
	data.stig.vmware_vsphere_8.core.compliant == false with input as {}
}

test_core_violations_on_empty_input if {
	count(data.stig.vmware_vsphere_8.core.findings) > 0 with input as {}
}
