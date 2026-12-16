package iso27001.system_acquisition_maintenance_test

import rego.v1

# Generated smoke test for frameworks/management/iso27001/system_acquisition_maintenance/system_acquisition_maintenance.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_system_acquisition_maintenance_loads_on_empty_input if {
	m := data.iso27001.system_acquisition_maintenance with input as {}
	is_object(m)
}

test_system_acquisition_maintenance_fail_closed_on_empty_input if {
	data.iso27001.system_acquisition_maintenance.compliance_details.overall_compliant == false with input as {}
	data.iso27001.system_acquisition_maintenance.compliance_report.compliant == false with input as {}
	data.iso27001.system_acquisition_maintenance.compliant == false with input as {}
}

test_system_acquisition_maintenance_violations_on_empty_input if {
	count(data.iso27001.system_acquisition_maintenance.violations) > 0 with input as {}
}
