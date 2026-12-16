package cis_debian_11.filesystem_test

import rego.v1

# Generated smoke test for benchmarks/cis/debian_11/filesystem_validation.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_filesystem_validation_loads_on_empty_input if {
	m := data.cis_debian_11.filesystem with input as {}
	is_object(m)
}

test_filesystem_validation_report_wellformed_on_empty_input if {
	report := data.cis_debian_11.filesystem.compliance_report with input as {}
	is_object(report)
	count(report) > 0
}

test_filesystem_validation_fail_closed_on_empty_input if {
	data.cis_debian_11.filesystem.compliance_report.compliant == false with input as {}
	data.cis_debian_11.filesystem.compliant == false with input as {}
}

test_filesystem_validation_violations_on_empty_input if {
	count(data.cis_debian_11.filesystem.filesystem_module_violations) > 0 with input as {}
	count(data.cis_debian_11.filesystem.mount_option_violations) > 0 with input as {}
	count(data.cis_debian_11.filesystem.partition_violations) > 0 with input as {}
	count(data.cis_debian_11.filesystem.sticky_bit_violations) > 0 with input as {}
	count(data.cis_debian_11.filesystem.usb_storage_violation) > 0 with input as {}
	count(data.cis_debian_11.filesystem.violations) > 0 with input as {}
}
