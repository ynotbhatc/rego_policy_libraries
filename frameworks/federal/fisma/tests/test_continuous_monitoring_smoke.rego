package fisma.continuous_monitoring_test

import rego.v1

# Generated smoke test for frameworks/federal/fisma/continuous_monitoring.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_continuous_monitoring_loads_on_empty_input if {
	m := data.fisma.continuous_monitoring with input as {}
	is_object(m)
}

# NOTE (gen_tests.py --strengthen): declared without a `default` and undefined on empty input, so not asserted: regulatory_reporting_compliant

test_continuous_monitoring_fail_closed_on_empty_input if {
	data.fisma.continuous_monitoring.continuous_monitoring_assessment.continuous_monitoring_compliant == false with input as {}
	data.fisma.continuous_monitoring.continuous_monitoring_compliant == false with input as {}
}

test_continuous_monitoring_violations_on_empty_input if {
	count(data.fisma.continuous_monitoring.continuous_monitoring_gaps) > 0 with input as {}
}
