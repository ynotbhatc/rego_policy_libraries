package iso27001.cryptography_test

import rego.v1

# Generated smoke test for frameworks/management/iso27001/cryptography/cryptography.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_cryptography_loads_on_empty_input if {
	m := data.iso27001.cryptography with input as {}
	is_object(m)
}

test_cryptography_fail_closed_on_empty_input if {
	data.iso27001.cryptography.compliance_details.overall_compliant == false with input as {}
	data.iso27001.cryptography.compliance_report.compliant == false with input as {}
	data.iso27001.cryptography.compliant == false with input as {}
}

test_cryptography_violations_on_empty_input if {
	count(data.iso27001.cryptography.violations) > 0 with input as {}
}
