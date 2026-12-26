package pci_dss_tests.secure_development.requirement_6_4_3_validation_test

import rego.v1

import data.pci_dss.secure_development.requirement_6 as r6

# Validation 2026-12-25: 6.4.3 payment page scripts (authorized, integrity assured, inventoried with a justification).

_pages(scripts) := {"pci": {"ecommerce": {"payment_pages": {"in_scope": true, "scripts": scripts}}}}

test_managed_scripts_pass if {
	r6.payment_page_scripts_managed with input as _pages({"authorized": true, "integrity_assured": true, "inventory_with_justification": true})
}

test_unjustified_inventory_fails if {
	not r6.payment_page_scripts_managed with input as _pages({"authorized": true, "integrity_assured": true})
}

test_no_payment_pages_is_not_applicable if {
	r6.payment_page_scripts_managed with input as {"pci": {"ecommerce": {"payment_pages": {"in_scope": false}}}}
}

test_scope_unstated_fails_and_gates_requirement_6 if {
	not r6.payment_page_scripts_managed with input as {}
	not r6.pci_requirement_6_compliant with input as {}
}
