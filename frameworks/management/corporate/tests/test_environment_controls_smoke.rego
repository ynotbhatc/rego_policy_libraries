package corporate.environment.controls_test

import rego.v1

# Generated smoke test for frameworks/management/corporate/environment_controls.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_environment_controls_loads_on_empty_input if {
	m := data.corporate.environment.controls with input as {}
	is_object(m)
}

test_environment_controls_fail_closed_on_empty_input if {
	data.corporate.environment.controls.access_segregation_compliant == false with input as {}
	data.corporate.environment.controls.data_flow_controls_compliant == false with input as {}
	data.corporate.environment.controls.deployment_controls_compliant == false with input as {}
	data.corporate.environment.controls.environment_controls_compliant == false with input as {}
	data.corporate.environment.controls.monitoring_controls_compliant == false with input as {}
	data.corporate.environment.controls.pci_dss_environment_controls_compliant == false with input as {}
	data.corporate.environment.controls.sox_environment_controls_compliant == false with input as {}
}

test_environment_controls_violations_on_empty_input if {
	count(data.corporate.environment.controls.access_violations) > 0 with input as {}
	count(data.corporate.environment.controls.environment_violations) > 0 with input as {}
	count(data.corporate.environment.controls.monitoring_violations) > 0 with input as {}
	count(data.corporate.environment.controls.separation_violations) > 0 with input as {}
}
