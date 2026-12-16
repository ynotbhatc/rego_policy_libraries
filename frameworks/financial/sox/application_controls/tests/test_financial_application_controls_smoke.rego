package sox.application_controls_test

import rego.v1

# Generated smoke test for frameworks/financial/sox/application_controls/financial_application_controls.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_financial_application_controls_loads_on_empty_input if {
	m := data.sox.application_controls with input as {}
	is_object(m)
}

test_financial_application_controls_fail_closed_on_empty_input if {
	data.sox.application_controls.application_controls_compliant == false with input as {}
	data.sox.application_controls.log_retention_compliant == false with input as {}
}

test_financial_application_controls_violations_on_empty_input if {
	count(data.sox.application_controls.get_data_integrity_findings) > 0 with input as {}
	count(data.sox.application_controls.get_error_handling_findings) > 0 with input as {}
	count(data.sox.application_controls.get_financial_application_findings) > 0 with input as {}
	count(data.sox.application_controls.get_input_control_findings) > 0 with input as {}
	count(data.sox.application_controls.get_output_control_findings) > 0 with input as {}
	count(data.sox.application_controls.get_processing_control_findings) > 0 with input as {}
	count(data.sox.application_controls.get_transaction_logging_findings) > 0 with input as {}
}
