package nist.csf.govern_test

import rego.v1

# Generated smoke test for frameworks/federal/nist/cybersecurity_framework_2.0/govern/governance.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_governance_loads_on_empty_input if {
	m := data.nist.csf.govern with input as {}
	is_object(m)
}

test_governance_fail_closed_on_empty_input if {
	data.nist.csf.govern.nist_csf_govern_compliance.overall_compliant == false with input as {}
	data.nist.csf.govern.nist_csf_govern_compliant == false with input as {}
}

test_governance_violations_on_empty_input if {
	count(data.nist.csf.govern.violation) > 0 with input as {}
}
