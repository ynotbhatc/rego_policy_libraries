package iso27001.communications_security_test

import rego.v1

# Generated smoke test for frameworks/management/iso27001/communications_security/communications_security.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_communications_security_loads_on_empty_input if {
	m := data.iso27001.communications_security with input as {}
	is_object(m)
}

test_communications_security_fail_closed_on_empty_input if {
	data.iso27001.communications_security.compliance_details.overall_compliant == false with input as {}
	data.iso27001.communications_security.compliant == false with input as {}
}
