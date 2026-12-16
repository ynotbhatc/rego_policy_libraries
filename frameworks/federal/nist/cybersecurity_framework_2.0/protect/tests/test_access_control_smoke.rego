package nist.csf.protect_test

import rego.v1

# Generated smoke test for frameworks/federal/nist/cybersecurity_framework_2.0/protect/access_control.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_access_control_loads_on_empty_input if {
	m := data.nist.csf.protect with input as {}
	is_object(m)
}

test_access_control_fail_closed_on_empty_input if {
	data.nist.csf.protect.nist_csf_protect_compliance.overall_compliant == false with input as {}
	data.nist.csf.protect.nist_csf_protect_compliant == false with input as {}
}

test_access_control_violations_on_empty_input if {
	count(data.nist.csf.protect.violation) > 0 with input as {}
}
