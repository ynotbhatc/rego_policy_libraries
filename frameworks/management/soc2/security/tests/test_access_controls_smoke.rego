package soc2.security.access_controls_test

import rego.v1

# Generated smoke test for frameworks/management/soc2/security/access_controls.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_access_controls_loads_on_empty_input if {
	m := data.soc2.security.access_controls with input as {}
	is_object(m)
}

test_access_controls_fail_closed_on_empty_input if {
	data.soc2.security.access_controls.openshift_security_compliant == false with input as {}
	data.soc2.security.access_controls.overall_security_compliant == false with input as {}
	data.soc2.security.access_controls.security_controls_compliant == false with input as {}
}

test_access_controls_violations_on_empty_input if {
	count(data.soc2.security.access_controls.evidence_findings) > 0 with input as {}
	count(data.soc2.security.access_controls.security_findings) > 0 with input as {}
}
