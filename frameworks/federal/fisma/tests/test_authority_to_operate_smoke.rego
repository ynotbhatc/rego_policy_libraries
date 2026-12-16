package fisma.ato_test

import rego.v1

# Generated smoke test for frameworks/federal/fisma/authority_to_operate.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_authority_to_operate_loads_on_empty_input if {
	m := data.fisma.ato with input as {}
	is_object(m)
}

# NOTE (gen_tests.py --strengthen): declared without a `default` and undefined on empty input, so not asserted: continuous_monitoring_ready

test_authority_to_operate_fail_closed_on_empty_input if {
	data.fisma.ato.ato_assessment.ato_ready == false with input as {}
	data.fisma.ato.ato_ready == false with input as {}
}

test_authority_to_operate_violations_on_empty_input if {
	count(data.fisma.ato.ato_deficiencies) > 0 with input as {}
	count(data.fisma.ato.poam_evidence_findings) > 0 with input as {}
}
