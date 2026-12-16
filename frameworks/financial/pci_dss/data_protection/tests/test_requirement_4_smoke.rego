package pci_dss_tests.data_protection.requirement_4_test

import rego.v1

# Generated smoke test for frameworks/financial/pci_dss/data_protection/requirement_4.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_requirement_4_loads_on_empty_input if {
	m := data.pci_dss.data_protection.requirement_4 with input as {}
	is_object(m)
}

test_requirement_4_fail_closed_on_empty_input if {
	data.pci_dss.data_protection.requirement_4.pci_requirement_4_compliant == false with input as {}
}

test_requirement_4_violations_on_empty_input if {
	count(data.pci_dss.data_protection.requirement_4.pci_requirement_4_findings) > 0 with input as {}
}
