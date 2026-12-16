package corporate.password_test

import rego.v1

# Generated smoke test for frameworks/management/corporate/password_policy.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_password_policy_loads_on_empty_input if {
	m := data.corporate.password with input as {}
	is_object(m)
}

test_password_policy_fail_closed_on_empty_input if {
	data.corporate.password.password_compliant == false with input as {}
	data.corporate.password.pci_dss_password_compliant == false with input as {}
	data.corporate.password.service_account_compliant == false with input as {}
	data.corporate.password.sox_password_compliant == false with input as {}
	data.corporate.password.temporary_password_compliant == false with input as {}
}

test_password_policy_violations_on_empty_input if {
	count(data.corporate.password.password_violations) > 0 with input as {}
}
