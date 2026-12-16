package soc2.processing_integrity.data_processing_test

import rego.v1

# Generated smoke test for frameworks/management/soc2/processing_integrity/data_processing.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_data_processing_loads_on_empty_input if {
	m := data.soc2.processing_integrity.data_processing with input as {}
	is_object(m)
}

test_data_processing_fail_closed_on_empty_input if {
	data.soc2.processing_integrity.data_processing.application_controls_compliant == false with input as {}
	data.soc2.processing_integrity.data_processing.data_quality_compliant == false with input as {}
	data.soc2.processing_integrity.data_processing.openshift_processing_compliant == false with input as {}
	data.soc2.processing_integrity.data_processing.overall_processing_integrity_compliant == false with input as {}
	data.soc2.processing_integrity.data_processing.processing_integrity_controls_compliant == false with input as {}
}

test_data_processing_violations_on_empty_input if {
	count(data.soc2.processing_integrity.data_processing.processing_integrity_findings) > 0 with input as {}
}
