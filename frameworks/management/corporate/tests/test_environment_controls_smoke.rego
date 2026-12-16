package corporate.environment.controls_test

import rego.v1

# Generated smoke test for frameworks/management/corporate/environment_controls.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_environment_controls_loads_on_empty_input if {
	m := data.corporate.environment.controls with input as {}
	is_object(m)
}

# NOT MET (found by gen_tests.py --strengthen): fail_closed_on_empty_input -- true on empty input: access_segregation_compliant

# NOTE (gen_tests.py --strengthen): declared without a `default` and undefined on empty input, so not asserted: data_flow_controls_compliant, deployment_controls_compliant, monitoring_controls_compliant, pci_dss_environment_controls_compliant, sox_environment_controls_compliant

test_environment_controls_fail_closed_on_empty_input if {
	data.corporate.environment.controls.environment_controls_compliant == false with input as {}
}

test_environment_controls_violations_on_empty_input if {
	count(data.corporate.environment.controls.environment_violations) > 0 with input as {}
	count(data.corporate.environment.controls.monitoring_violations) > 0 with input as {}
	count(data.corporate.environment.controls.separation_violations) > 0 with input as {}
}
