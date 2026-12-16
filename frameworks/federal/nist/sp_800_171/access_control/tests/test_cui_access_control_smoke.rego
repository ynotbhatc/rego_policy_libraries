package nist.sp800_171.access_control_test

import rego.v1

# Generated smoke test for frameworks/federal/nist/sp_800_171/access_control/cui_access_control.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_cui_access_control_loads_on_empty_input if {
	m := data.nist.sp800_171.access_control with input as {}
	is_object(m)
}

test_cui_access_control_fail_closed_on_empty_input if {
	data.nist.sp800_171.access_control.compliance_report.compliant == false with input as {}
	data.nist.sp800_171.access_control.compliant == false with input as {}
	data.nist.sp800_171.access_control.nist_sp800_171_ac_compliance.overall_compliant == false with input as {}
	data.nist.sp800_171.access_control.nist_sp800_171_ac_compliant == false with input as {}
}

test_cui_access_control_violations_on_empty_input if {
	count(data.nist.sp800_171.access_control.violations) > 0 with input as {}
}
