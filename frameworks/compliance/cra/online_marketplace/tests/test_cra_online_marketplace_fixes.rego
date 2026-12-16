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

# Review 2026-12-16 (defect 10). The regulation puts no duty on online marketplaces, so every check of this module
# is good practice: a finding is in `good_practice`, `violation` is empty, and `compliant` (the regulation's
# verdict) does not depend on it. The module's verdict on marketplace due diligence is `good_practice_met`. For a
# while the same findings were also in `violation`, and these tests asserted `good_practice_met` only; each one
# below asserts both verdicts and the finding.
_followed(report) if {
	report.compliant == true
	report.violation_count == 0
	report.good_practice_met == true
	report.good_practice_count == 0
	report.good_practice_applicability == set()
}

# a gap: the regulation's verdict is untouched, the due-diligence verdict is false, and the finding is named
_gap(report, text) if {
	report.compliant == true
	report.violation_count == 0
	report.violations == set()
	report.good_practice_met == false
	some g in report.good_practice
	startswith(g, concat("", [_practice, text]))
}

_practice := "Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): "

test_marketplace_declared_non_provider_is_compliant if {
	_followed(m.compliance_report) with input as {"online_marketplace": {"is_marketplace_provider": false}}
}

test_marketplace_fully_compliant if {
	_followed(m.compliance_report) with input as compliant_marketplace
}

test_marketplace_critical_listing_must_be_removed if {
	i := json.patch(compliant_marketplace, [
		{"op": "add", "path": "/online_marketplace/non_compliant_listing_identified", "value": true},
		{"op": "add", "path": "/online_marketplace/manufacturer_notified", "value": true},
		{"op": "add", "path": "/online_marketplace/severity", "value": "critical"},
	])
	_gap(m.compliance_report, "marketplace has not removed a high-severity non-compliant listing") with input as i
}

test_marketplace_identified_listing_without_severity_is_violation if {
	i := json.patch(compliant_marketplace, [
		{"op": "add", "path": "/online_marketplace/non_compliant_listing_identified", "value": true},
		{"op": "add", "path": "/online_marketplace/manufacturer_notified", "value": true},
	])
	_gap(m.compliance_report, "evidence missing — a non-compliant listing was identified but its severity was not declared") with input as i
}

test_marketplace_random_checks_without_sample_size_is_violation if {
	i := json.remove(compliant_marketplace, ["/online_marketplace/random_checks/sample_size_pct"])
	_gap(m.compliance_report, "evidence missing — random_checks.performed is true but sample_size_pct was not declared") with input as i
}

test_marketplace_tiny_sample_size_is_violation if {
	i := json.patch(compliant_marketplace, [{"op": "replace", "path": "/online_marketplace/random_checks/sample_size_pct", "value": 0.5}])
	_gap(m.compliance_report, "Marketplace random-check sample size (0.5%) is below a defensible threshold") with input as i
}

test_marketplace_takedown_without_hours_is_violation if {
	i := json.patch(compliant_marketplace, [{"op": "add", "path": "/online_marketplace/authority_takedown_order_received", "value": true}])
	_gap(m.compliance_report, "evidence missing — a takedown order was received but authority_takedown_order_hours_pending was not declared") with input as i
}

# decisions 2026-10-19: undeclared applicability fails closed; explicit false stays not-applicable. The note is
# not a check (review 2026-12-16), so it is reported in `good_practice_applicability` and keeps
# `good_practice_met` false.
test_marketplace_undeclared_provider_flag_is_violation if {
	every doc in [{}, null, [], {"online_marketplace": null}, {"online_marketplace": {"is_marketplace_provider": "false"}}] {
		r := m.compliance_report with input as doc
		r.good_practice_met == false
		r.good_practice_applicability == {"Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): applicability not determined — is_marketplace_provider not declared"}
		r.good_practice_count == 0
	}
	no_input := m.compliance_report
	no_input.good_practice_met == false
}

test_marketplace_provider_without_products_flag_is_violation if {
	i := {"online_marketplace": {"is_marketplace_provider": true}}
	r := m.compliance_report with input as i
	r.good_practice_met == false
	"Good practice (not a requirement of the regulation): marketplace due diligence (DSA/GPSR-derived): applicability not determined — products_offered.includes_products_with_digital_elements not declared" in r.good_practice_applicability
}

test_marketplace_provider_without_digital_products_declared_false_is_compliant if {
	_followed(m.compliance_report) with input as {"online_marketplace": {"is_marketplace_provider": true, "products_offered": {"includes_products_with_digital_elements": false}}}
}

# The reproducing input of the review: on an empty document the module's report said compliant: false with one
# "Good practice (not a requirement of the regulation)" string in `violations`, while cra.main reported the
# module as compliant with 0 violations. The module and the orchestrator now say the same thing.
test_marketplace_findings_are_good_practice_only if {
	r := m.compliance_report with input as {}
	r.basis == "good_practice"
	r.compliant == true
	r.violations == set()
	r.violation_count == 0
	r.controls_evaluated == 0
	r.good_practice_evaluated == 13
	r.good_practice_met == false
	summary := data.cra.main.compliance_report.module_summary.online_marketplace with input as {}
	summary.compliant == r.compliant
	summary.violations == r.violation_count
	summary.good_practice == r.good_practice_count
}

# every check open at once: no finding is a violation, every finding carries the marker and names no article
test_marketplace_gaps_never_reach_the_violations if {
	i := {"online_marketplace": {
		"is_marketplace_provider": true,
		"products_offered": {"includes_products_with_digital_elements": true},
		"authority_takedown_order_received": true,
		"authority_takedown_order_hours_pending": 72,
		"authority_takedown_order_actioned": false,
		"random_checks": {"performed": false},
		"non_compliant_listing_identified": true,
		"severity": "high",
		"buyers_affected": true,
	}}
	r := m.compliance_report with input as i
	r.compliant == true
	r.violations == set()
	r.good_practice_met == false
	r.good_practice_count == 12
	r.good_practice_count <= r.good_practice_evaluated
	every g in r.good_practice {
		startswith(g, "Good practice (not a requirement of the regulation)")
		not contains(g, "Art.")
		not contains(g, "non-CRA")
		not contains(g, "applicability not determined")
	}
	main := data.cra.main.compliance_report with input as i
	every v in main.violations {
		not contains(v, "marketplace due diligence")
	}
	count([g | some g in main.good_practice; contains(g, "marketplace due diligence")]) == 12
}

test_marketplace_good_practice_met_when_followed if {
	_followed(m.compliance_report) with input as compliant_marketplace
}
