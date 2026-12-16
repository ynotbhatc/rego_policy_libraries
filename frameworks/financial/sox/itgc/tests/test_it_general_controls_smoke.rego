package sox.itgc_test

import rego.v1

# Generated smoke test for frameworks/financial/sox/itgc/it_general_controls.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_it_general_controls_loads_on_empty_input if {
	m := data.sox.itgc with input as {}
	is_object(m)
}

test_it_general_controls_fail_closed_on_empty_input if {
	data.sox.itgc.access_controls_compliant == false with input as {}
	data.sox.itgc.backup_recovery_compliant == false with input as {}
	data.sox.itgc.change_management_compliant == false with input as {}
	data.sox.itgc.computer_operations_compliant == false with input as {}
	data.sox.itgc.data_center_operations_compliant == false with input as {}
	data.sox.itgc.financial_application_itgc_compliant == false with input as {}
	data.sox.itgc.itgc_compliant == false with input as {}
	data.sox.itgc.system_development_compliant == false with input as {}
}
