package soc2.confidentiality.data_confidentiality_test

import rego.v1

# Generated smoke test for frameworks/management/soc2/confidentiality/data_confidentiality.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_data_confidentiality_loads_on_empty_input if {
	m := data.soc2.confidentiality.data_confidentiality with input as {}
	is_object(m)
}

test_data_confidentiality_fail_closed_on_empty_input if {
	data.soc2.confidentiality.data_confidentiality.confidentiality_controls_compliant == false with input as {}
	data.soc2.confidentiality.data_confidentiality.data_lifecycle_compliant == false with input as {}
	data.soc2.confidentiality.data_confidentiality.dlp_controls_compliant == false with input as {}
	data.soc2.confidentiality.data_confidentiality.monitoring_compliant == false with input as {}
	data.soc2.confidentiality.data_confidentiality.openshift_confidentiality_compliant == false with input as {}
	data.soc2.confidentiality.data_confidentiality.overall_confidentiality_compliant == false with input as {}
}

test_data_confidentiality_violations_on_empty_input if {
	count(data.soc2.confidentiality.data_confidentiality.confidentiality_findings) > 0 with input as {}
}
