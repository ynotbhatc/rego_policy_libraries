package cis_vcenter_8_test

import rego.v1

# Generated smoke test for benchmarks/cis/vmware/vcenter/cis_vcenter_8.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_cis_vcenter_8_loads_on_empty_input if {
	m := data.cis_vcenter_8 with input as {}
	is_object(m)
}

test_cis_vcenter_8_fail_closed_on_empty_input if {
	data.cis_vcenter_8.compliant == false with input as {}
}

test_cis_vcenter_8_violations_on_empty_input if {
	count(data.cis_vcenter_8.findings) > 0 with input as {}
	count(data.cis_vcenter_8.inventory_service_violations) > 0 with input as {}
	count(data.cis_vcenter_8.lookup_service_violations) > 0 with input as {}
	count(data.cis_vcenter_8.performance_charts_violations) > 0 with input as {}
	count(data.cis_vcenter_8.photon_os_violations) > 0 with input as {}
	count(data.cis_vcenter_8.postgresql_violations) > 0 with input as {}
	count(data.cis_vcenter_8.sso_violations) > 0 with input as {}
	count(data.cis_vcenter_8.vcenter_server_violations) > 0 with input as {}
	count(data.cis_vcenter_8.violations) > 0 with input as {}
	count(data.cis_vcenter_8.vsphere_client_violations) > 0 with input as {}
}
