package nerc_cip_cip015_test

import rego.v1

# Generated smoke test for frameworks/critical_infrastructure/nerc_cip/cip_015_insm.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_cip_015_insm_loads_on_empty_input if {
	m := data.nerc_cip_cip015 with input as {}
	is_object(m)
}

test_cip_015_insm_fail_closed_on_empty_input if {
	data.nerc_cip_cip015.cip_015_compliance_report.compliant == false with input as {}
	data.nerc_cip_cip015.cip_015_compliant == false with input as {}
	data.nerc_cip_cip015.supporting_r1_scope_checks == false with input as {}
	data.nerc_cip_cip015.supporting_network_baseline == false with input as {}
	data.nerc_cip_cip015.r2_2_compliant == false with input as {}
	data.nerc_cip_cip015.supporting_malicious_comm_detection == false with input as {}
	data.nerc_cip_cip015.r2_4_compliant == false with input as {}
	data.nerc_cip_cip015.supporting_r1_implementation_checks == false with input as {}
	data.nerc_cip_cip015.supporting_r1_documentation_checks == false with input as {}
}

test_cip_015_insm_violations_on_empty_input if {
	count(data.nerc_cip_cip015.cip_015_violations) > 0 with input as {}
	count(data.nerc_cip_cip015.date_violations) > 0 with input as {}
	count(data.nerc_cip_cip015.r1_review_violations) > 0 with input as {}
	count(data.nerc_cip_cip015.r1_violations) > 0 with input as {}
	count(data.nerc_cip_cip015.r3_review_violations) > 0 with input as {}
	count(data.nerc_cip_cip015.r3_violations) > 0 with input as {}
}
