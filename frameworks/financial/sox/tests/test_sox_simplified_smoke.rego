package sox.simplified_test

import rego.v1

# Generated smoke test for frameworks/financial/sox/sox_simplified.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_sox_simplified_loads_on_empty_input if {
	m := data.sox.simplified with input as {}
	is_object(m)
}

test_sox_simplified_fail_closed_on_empty_input if {
	data.sox.simplified.itgc_compliant == false with input as {}
	data.sox.simplified.section_302_compliant == false with input as {}
	data.sox.simplified.section_404_compliant == false with input as {}
	data.sox.simplified.section_409_compliant == false with input as {}
	data.sox.simplified.sox_compliant == false with input as {}
}

test_sox_simplified_violations_on_empty_input if {
	count(data.sox.simplified.itgc_findings) > 0 with input as {}
	count(data.sox.simplified.section_302_findings) > 0 with input as {}
	count(data.sox.simplified.section_404_findings) > 0 with input as {}
	count(data.sox.simplified.section_409_findings) > 0 with input as {}
	count(data.sox.simplified.sox_detailed_findings) > 0 with input as {}
}
