package pci_dss_test

import rego.v1

# Generated smoke test for frameworks/financial/pci_dss/pci_dss_assessment.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_pci_dss_assessment_loads_on_empty_input if {
	m := data.pci_dss with input as {}
	is_object(m)
}

test_pci_dss_assessment_fail_closed_on_empty_input if {
	data.pci_dss.main.all_requirements_compliant == false with input as {}
	data.pci_dss.main.overall_pci_dss_compliant == false with input as {}
	data.pci_dss.main.requirement_10_compliant == false with input as {}
	data.pci_dss.main.requirement_11_compliant == false with input as {}
	data.pci_dss.main.requirement_12_compliant == false with input as {}
	data.pci_dss.main.requirement_1_compliant == false with input as {}
	data.pci_dss.main.requirement_2_compliant == false with input as {}
	data.pci_dss.main.requirement_3_compliant == false with input as {}
	data.pci_dss.main.requirement_4_compliant == false with input as {}
	data.pci_dss.main.requirement_5_compliant == false with input as {}
	data.pci_dss.main.requirement_6_compliant == false with input as {}
	data.pci_dss.main.requirement_7_compliant == false with input as {}
	data.pci_dss.main.requirement_8_compliant == false with input as {}
	data.pci_dss.main.requirement_9_compliant == false with input as {}
	data.pci_dss.pci_dss_assessment.compliant == false with input as {}
}
