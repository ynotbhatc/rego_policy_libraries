package pci_dss_tests.data_protection.requirement_3_test

import rego.v1

# Generated smoke test for frameworks/financial/pci_dss/data_protection/requirement_3.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_requirement_3_loads_on_empty_input if {
	m := data.pci_dss.data_protection.requirement_3 with input as {}
	is_object(m)
}

test_requirement_3_fail_closed_on_empty_input if {
	data.pci_dss.data_protection.requirement_3.cloud_data_protection_compliant == false with input as {}
	data.pci_dss.data_protection.requirement_3.openshift_data_protection_compliant == false with input as {}
	data.pci_dss.data_protection.requirement_3.openshift_secrets_pci_compliant == false with input as {}
	data.pci_dss.data_protection.requirement_3.pci_requirement_3_compliant == false with input as {}
	data.pci_dss.data_protection.requirement_3.requirement_3_1_compliant == false with input as {}
	data.pci_dss.data_protection.requirement_3.requirement_3_2_compliant == false with input as {}
	data.pci_dss.data_protection.requirement_3.requirement_3_3_compliant == false with input as {}
	data.pci_dss.data_protection.requirement_3.requirement_3_4_compliant == false with input as {}
	data.pci_dss.data_protection.requirement_3.requirement_3_5_compliant == false with input as {}
	data.pci_dss.data_protection.requirement_3.requirement_3_6_compliant == false with input as {}
	data.pci_dss.data_protection.requirement_3.requirement_3_7_compliant == false with input as {}
}

test_requirement_3_violations_on_empty_input if {
	count(data.pci_dss.data_protection.requirement_3.pci_requirement_3_findings) > 0 with input as {}
}
