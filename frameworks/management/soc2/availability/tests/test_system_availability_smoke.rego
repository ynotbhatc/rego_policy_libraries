package soc2.availability.system_availability_test

import rego.v1

# Generated smoke test for frameworks/management/soc2/availability/system_availability.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_system_availability_loads_on_empty_input if {
	m := data.soc2.availability.system_availability with input as {}
	is_object(m)
}

test_system_availability_fail_closed_on_empty_input if {
	data.soc2.availability.system_availability.availability_controls_compliant == false with input as {}
	data.soc2.availability.system_availability.incident_response_ready == false with input as {}
	data.soc2.availability.system_availability.openshift_availability_compliant == false with input as {}
	data.soc2.availability.system_availability.overall_availability_compliant == false with input as {}
}

test_system_availability_violations_on_empty_input if {
	count(data.soc2.availability.system_availability.availability_findings) > 0 with input as {}
}
