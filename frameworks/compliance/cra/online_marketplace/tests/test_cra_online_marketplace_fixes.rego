package cra.online_marketplace_test

import rego.v1

# Validation fixes 2026-10-17: critical severity, missing severity / sample size / takedown hours.

m := data.cra.online_marketplace

compliant_marketplace := {"online_marketplace": {
	"is_marketplace_provider": true,
	"products_offered": {"includes_products_with_digital_elements": true},
	"single_point_of_contact": {"designated_for_authorities": true, "designated_for_end_users": true},
	"cooperation": {"with_authorities_documented": true},
	"trader_due_diligence": {"identity_verified": true, "cra_compliance_attested": true},
	"random_checks": {"performed": true, "sample_size_pct": 5},
	"reporting_channel": {"exists_for_consumers": true},
	"process_documentation": {"cra_process_documented": true},
	"authority_takedown_order_received": false,
	"non_compliant_listing_identified": false,
}}

test_marketplace_declared_non_provider_is_compliant if {
	m.good_practice_met with input as {"online_marketplace": {"is_marketplace_provider": false}}
}

test_marketplace_fully_compliant if {
	m.good_practice_met with input as compliant_marketplace
}

test_marketplace_critical_listing_must_be_removed if {
	i := json.patch(compliant_marketplace, [
		{"op": "add", "path": "/online_marketplace/non_compliant_listing_identified", "value": true},
		{"op": "add", "path": "/online_marketplace/manufacturer_notified", "value": true},
		{"op": "add", "path": "/online_marketplace/severity", "value": "critical"},
	])
	some v in m.good_practice with input as i
	startswith(v, "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): marketplace has not removed a high-severity non-compliant listing")
}

test_marketplace_identified_listing_without_severity_is_violation if {
	i := json.patch(compliant_marketplace, [
		{"op": "add", "path": "/online_marketplace/non_compliant_listing_identified", "value": true},
		{"op": "add", "path": "/online_marketplace/manufacturer_notified", "value": true},
	])
	not m.good_practice_met with input as i
}

test_marketplace_random_checks_without_sample_size_is_violation if {
	i := json.remove(compliant_marketplace, ["/online_marketplace/random_checks/sample_size_pct"])
	not m.good_practice_met with input as i
}

test_marketplace_tiny_sample_size_is_violation if {
	i := json.patch(compliant_marketplace, [{"op": "replace", "path": "/online_marketplace/random_checks/sample_size_pct", "value": 0.5}])
	not m.good_practice_met with input as i
}

test_marketplace_takedown_without_hours_is_violation if {
	i := json.patch(compliant_marketplace, [{"op": "add", "path": "/online_marketplace/authority_takedown_order_received", "value": true}])
	not m.good_practice_met with input as i
}

# decisions 2026-10-19: undeclared applicability fails closed; explicit false stays not-applicable.
test_marketplace_undeclared_provider_flag_is_violation if {
	not m.good_practice_met with input as {}
	"Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): applicability not determined — is_marketplace_provider not declared" in m.good_practice with input as {}
}

test_marketplace_provider_without_products_flag_is_violation if {
	i := {"online_marketplace": {"is_marketplace_provider": true}}
	not m.good_practice_met with input as i
	"Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): applicability not determined — products_offered.includes_products_with_digital_elements not declared" in m.good_practice with input as i
}

test_marketplace_provider_without_digital_products_declared_false_is_compliant if {
	m.good_practice_met with input as {"online_marketplace": {"is_marketplace_provider": true, "products_offered": {"includes_products_with_digital_elements": false}}}
}

# Owner decision 2026-12-16: the regulation puts no duty on online marketplaces, so every check of this module
# is good practice. The findings say so and name no article; the module's own verdict still fails on a gap and
# on missing evidence; cra.main keeps them out of the regulation's verdict (tests/test_cra_main.rego).
test_marketplace_findings_are_labelled_good_practice if {
	r := m.compliance_report with input as {}
	r.basis == "good_practice"
	r.compliant == false
	r.good_practice_met == false
	r.good_practice_evaluated == 13
	r.good_practice_count == r.violation_count
	r.good_practice_count > 0
	every g in r.good_practice {
		startswith(g, "Good practice (not a requirement of the regulation)")
		not contains(g, "Art.")
		not contains(g, "non-CRA")
	}
}

test_marketplace_good_practice_met_when_followed if {
	r := m.compliance_report with input as compliant_marketplace
	r.compliant == true
	r.good_practice_count == 0
	r.good_practice_met == true
}
