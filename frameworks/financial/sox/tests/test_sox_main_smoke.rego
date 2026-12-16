package sox.main_test

import rego.v1

# Generated smoke test for frameworks/financial/sox/sox_main.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_sox_main_loads_on_empty_input if {
	m := data.sox.main with input as {}
	is_object(m)
}

test_sox_main_fail_closed_on_empty_input if {
	data.sox.main.application_controls_all_compliant == false with input as {}
	data.sox.main.compliance_report.compliant == false with input as {}
	data.sox.main.itgc_controls_compliant == false with input as {}
	data.sox.main.management_assessment_compliant == false with input as {}
	data.sox.main.section_302_compliant == false with input as {}
	data.sox.main.section_404_compliant == false with input as {}
	data.sox.main.section_409_compliant == false with input as {}
	data.sox.main.sox_compliant == false with input as {}
}

test_sox_main_violations_on_empty_input if {
	count(data.sox.main.application_control_findings) > 0 with input as {}
	count(data.sox.main.itgc_findings) > 0 with input as {}
	count(data.sox.main.management_findings) > 0 with input as {}
	count(data.sox.main.section_302_findings) > 0 with input as {}
	count(data.sox.main.section_404_findings) > 0 with input as {}
	count(data.sox.main.section_409_findings) > 0 with input as {}
	count(data.sox.main.sox_detailed_findings) > 0 with input as {}
}
