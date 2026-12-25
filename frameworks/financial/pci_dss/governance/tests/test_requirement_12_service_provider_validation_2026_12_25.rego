package pci_dss_tests.governance.requirement_12_sp_validation_test

import rego.v1

import data.pci_dss.governance.requirement_12 as r12

# Validation 2026-12-25: 12.4.1, 12.4.2, 12.5.2.1 and 12.9 are service-provider requirements; 12.2.1 sets no
# annual review.

test_merchant_passes_12_4_without_quarterly_reviews if {
	r12.pci_compliance_management with input as {"pci": {"entity": {"service_provider": false}}}
	r12.service_provider_scope_semiannual with input as {"pci": {"entity": {"service_provider": false}}}
	r12.tpsp_customer_support with input as {"pci": {"entity": {"service_provider": false}}}
}

test_service_provider_needs_12_4_facts if {
	not r12.pci_compliance_management with input as {"pci": {"entity": {"service_provider": true}}}
	not r12.service_provider_scope_semiannual with input as {"pci": {"entity": {"service_provider": true}, "scope": {"validation": {"every_six_months": true}}}}
	not r12.tpsp_customer_support with input as {"pci": {"entity": {"service_provider": true}}}
}

test_absent_entity_type_fails_closed if {
	not r12.pci_compliance_management with input as {"pci": {}}
	not r12.service_provider_scope_semiannual with input as {"pci": {}}
	not r12.tpsp_customer_support with input as {"pci": {}}
}

test_service_provider_with_facts_passes_12_5_2_1_and_12_9 if {
	r12.service_provider_scope_semiannual with input as {"pci": {"entity": {"service_provider": true}, "scope": {"validation": {"every_six_months": true, "after_organizational_changes": true}}}}
	r12.tpsp_customer_support with input as {"pci": {"entity": {"service_provider": true}, "tpsp_customer_support": {"written_acknowledgment_to_customers": true, "information_provided_on_request": true}}}
}

_aup := {"documented": true, "approved": true, "explicit_approval_required": true, "covers": {"technologies": true, "cardholder_data": true, "internet_usage": true, "removable_media": true}}

test_aup_needs_no_annual_update if {
	r12.acceptable_use_policy with input as {"pci": {"aup": _aup}}
	not r12.acceptable_use_policy with input as {"pci": {"aup": object.remove(_aup, ["explicit_approval_required"])}}
}
