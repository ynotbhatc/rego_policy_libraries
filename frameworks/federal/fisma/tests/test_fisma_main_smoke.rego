package fisma.main_test

import rego.v1

# Generated smoke test for frameworks/federal/fisma/fisma_main.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_fisma_main_loads_on_empty_input if {
	m := data.fisma.main with input as {}
	is_object(m)
}

test_fisma_main_fail_closed_on_empty_input if {
	data.fisma.main.compliance_report.compliant == false with input as {}
	data.fisma.main.fisma_compliant == false with input as {}
	data.fisma.main.rmf_step_1_prepare_compliant == false with input as {}
	data.fisma.main.rmf_step_2_categorize_compliant == false with input as {}
	data.fisma.main.rmf_step_3_select_compliant == false with input as {}
	data.fisma.main.rmf_step_4_implement_compliant == false with input as {}
	data.fisma.main.rmf_step_5_assess_compliant == false with input as {}
	data.fisma.main.rmf_step_6_authorize_compliant == false with input as {}
	data.fisma.main.rmf_step_7_monitor_compliant == false with input as {}
}

test_fisma_main_violations_on_empty_input if {
	count(data.fisma.main.fisma_violations) > 0 with input as {}
}
