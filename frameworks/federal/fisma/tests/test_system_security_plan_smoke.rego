package fisma.ssp_test

import rego.v1

# Generated smoke test for frameworks/federal/fisma/system_security_plan.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_system_security_plan_loads_on_empty_input if {
	m := data.fisma.ssp with input as {}
	is_object(m)
}

test_system_security_plan_fail_closed_on_empty_input if {
	data.fisma.ssp.ssp_assessment.ssp_compliant == false with input as {}
	data.fisma.ssp.ssp_compliant == false with input as {}
}

test_system_security_plan_violations_on_empty_input if {
	count(data.fisma.ssp.ssp_deficiencies) > 0 with input as {}
}
