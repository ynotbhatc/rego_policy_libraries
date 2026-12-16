package corporate.access.control_test

import rego.v1

# Generated smoke test for frameworks/management/corporate/access_control.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_access_control_loads_on_empty_input if {
	m := data.corporate.access.control with input as {}
	is_object(m)
}

# NOTE (gen_tests.py --strengthen): declared without a `default` and undefined on empty input, so not asserted: pci_dss_access_control_compliant, sox_access_control_compliant

test_access_control_fail_closed_on_empty_input if {
	data.corporate.access.control.access_control_compliant == false with input as {}
}
