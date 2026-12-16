package pci_dss_tests.network_security.requirement_1_test

import rego.v1

# Generated smoke test for frameworks/financial/pci_dss/network_security/requirement_1.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_requirement_1_loads_on_empty_input if {
	m := data.pci_dss.network_security.requirement_1 with input as {}
	is_object(m)
}

test_requirement_1_fail_closed_on_empty_input if {
	data.pci_dss.network_security.requirement_1.cloud_network_security_compliant == false with input as {}
	data.pci_dss.network_security.requirement_1.network_monitoring_compliant == false with input as {}
	data.pci_dss.network_security.requirement_1.openshift_network_security_compliant == false with input as {}
	data.pci_dss.network_security.requirement_1.pci_requirement_1_compliant == false with input as {}
	data.pci_dss.network_security.requirement_1.requirement_1_1_compliant == false with input as {}
	data.pci_dss.network_security.requirement_1.requirement_1_2_compliant == false with input as {}
	data.pci_dss.network_security.requirement_1.requirement_1_3_compliant == false with input as {}
	data.pci_dss.network_security.requirement_1.requirement_1_4_compliant == false with input as {}
	data.pci_dss.network_security.requirement_1.requirement_1_5_compliant == false with input as {}
}

test_requirement_1_violations_on_empty_input if {
	count(data.pci_dss.network_security.requirement_1.pci_requirement_1_findings) > 0 with input as {}
}
