package cra.authorised_representative_test

import rego.v1

# Validation fixes 2026-10-17: an appointed representative always needs a written mandate.

m := data.cra.authorised_representative

# decisions 2026-10-19: (name kept for test discovery) undeclared applicability is no longer a pass.
test_cra_art18_undeclared_applicability_is_documented_pass if {
	not m.compliant with input as {}
	"CRA Art.18: applicability not determined — manufacturer_outside_eu not declared" in m.violation with input as {}
}

test_cra_art18_applicability_violation_only_when_undeclared if {
	not "CRA Art.18: applicability not determined — manufacturer_outside_eu not declared" in m.violation with input as {"authorised_representative": {"manufacturer_outside_eu": false}}
}

test_cra_art18_declared_not_applicable_is_compliant if {
	m.compliant with input as {"authorised_representative": {"manufacturer_outside_eu": false}}
}

test_cra_art18_appointed_without_written_mandate_is_violation_even_if_required_absent if {
	i := {"authorised_representative": {"manufacturer_outside_eu": true, "appointed": true}}
	some v in m.violation with input as i
	startswith(v, "CRA Art.18(1): Written mandate from the manufacturer to the authorised representative not in place")
}

# Advisory since 2026-12-07 (owner decision): Art.18(1) says a manufacturer "may" appoint a representative, so a
# non-EU manufacturer without one is reported in `advisories` and is not a violation.
test_cra_art18_non_eu_not_appointed_is_advisory if {
	i := {"authorised_representative": {"manufacturer_outside_eu": true, "appointed": false}}
	r := m.compliance_report with input as i
	r.compliant == true
	r.violation_count == 0
	r.advisory_count == 1
	some a in r.advisories
	startswith(a, "Good practice (not a requirement of the regulation): Non-EU manufacturer has not appointed")
	r.good_practice_count == 1
	r.good_practice == r.advisories
	r.good_practice_met == false
}

# The fact not collected is advisory too, and names the field; it does not pass silently.
test_cra_art18_non_eu_appointed_not_collected_is_advisory if {
	i := {"authorised_representative": {"manufacturer_outside_eu": true}}
	r := m.compliance_report with input as i
	r.advisory_count == 1
	some a in r.advisories
	contains(a, "authorised_representative.appointed")
}

test_cra_art18_delegated_conformity_assessment_is_advisory if {
	i := {"authorised_representative": {
		"manufacturer_outside_eu": true, "appointed": true, "written_mandate_in_place": true,
		"mandate_enables_required_tasks": true, "contact_in_user_info": true, "manufacturer_breaching_cra": false,
		"tasks": {
			"keeps_declaration_of_conformity": true, "keeps_technical_documentation": true, "retention_years": 10, "support_period_years": 5,
			"provide_info_on_request": true, "cooperate_on_cyber_risk_action": true,
			"essential_requirements_delegated": false, "conformity_assessment_delegated": true,
		},
	}}
	r := m.compliance_report with input as i
	r.compliant == true
	r.advisory_count == 1
}

test_cra_art18_fully_compliant_non_eu if {
	i := {"authorised_representative": {
		"manufacturer_outside_eu": true, "appointed": true, "written_mandate_in_place": true,
		"mandate_enables_required_tasks": true, "contact_in_user_info": true, "manufacturer_breaching_cra": false,
		"tasks": {"keeps_declaration_of_conformity": true, "keeps_technical_documentation": true, "retention_years": 10, "support_period_years": 5, "provide_info_on_request": true, "cooperate_on_cyber_risk_action": true, "essential_requirements_delegated": false, "conformity_assessment_delegated": false},
	}}
	m.compliant with input as i
}

test_cra_art18_report_populated_on_failure if {
	i := {"authorised_representative": {"manufacturer_outside_eu": true, "appointed": true}}
	r := m.compliance_report with input as i
	r.compliant == false
	r.violation_count > 0
	r.controls_evaluated == 8
	r.good_practice_evaluated == 5
	r.advisories_evaluated == 5
}

# Owner decision 2026-12-16: the three checks with no provision in Article 18 behind them (inform the authorities
# of a manufacturer breach, consider ending the mandate, representative contact details in the user information)
# were violations citing "CRA Art.18" and decided `compliant`. They are good practice now: kept, reported in
# `good_practice`, with no article in the text, and outside the verdict.
_breach_input := {"authorised_representative": {
	"manufacturer_outside_eu": true, "appointed": true, "written_mandate_in_place": true,
	"mandate_enables_required_tasks": true, "contact_in_user_info": false, "manufacturer_breaching_cra": true,
	"tasks": {
		"keeps_declaration_of_conformity": true, "keeps_technical_documentation": true, "retention_years": 10, "support_period_years": 5,
		"provide_info_on_request": true, "cooperate_on_cyber_risk_action": true,
		"essential_requirements_delegated": false, "conformity_assessment_delegated": false,
		"notified_competent_authority": false, "mandate_termination_considered": false,
	},
}}

test_cra_art18_checks_without_a_provision_are_good_practice if {
	r := m.compliance_report with input as _breach_input
	r.compliant == true
	r.violation_count == 0
	r.good_practice_count == 3
	r.good_practice_met == false
	every g in r.good_practice {
		startswith(g, "Good practice (not a requirement of the regulation): ")
		not contains(g, "Art.")
		not contains(g, "CRA")
	}
}

test_cra_art18_good_practice_met_when_followed if {
	i := json.patch(_breach_input, [
		{"op": "replace", "path": "/authorised_representative/contact_in_user_info", "value": true},
		{"op": "replace", "path": "/authorised_representative/tasks/notified_competent_authority", "value": true},
		{"op": "replace", "path": "/authorised_representative/tasks/mandate_termination_considered", "value": true},
	])
	r := m.compliance_report with input as i
	r.compliant == true
	r.good_practice_count == 0
	r.good_practice_met == true
}

# A good-practice fact that is missing, null or mistyped is reported in `good_practice`; it never reads as followed.
# A fact that switches a good-practice check on is reported in `good_practice_applicability` when it is not stated
# (review 2026-12-16: the note is not a check and was counted in `good_practice_count`).
test_cra_art18_good_practice_bad_evidence_is_reported if {
	every bad in [null, "true", 1] {
		i := json.patch(_breach_input, [{"op": "replace", "path": "/authorised_representative/contact_in_user_info", "value": bad}])
		r := m.compliance_report with input as i
		r.good_practice_met == false
		some g in r.good_practice
		contains(g, "authorised_representative.contact_in_user_info")
	}
	i2 := json.remove(_breach_input, ["/authorised_representative/manufacturer_breaching_cra"])
	r2 := m.compliance_report with input as i2
	some g2 in r2.good_practice_applicability
	contains(g2, "applicability not determined")
	contains(g2, "manufacturer_breaching_cra")
	r2.good_practice_met == false
	every g in r2.good_practice {
		not contains(g, "applicability not determined")
	}
	r2.good_practice_count <= r2.good_practice_evaluated
}

# Review 2026-12-16 (defect 12): on an empty document no good-practice check of this module is switched on, and
# `good_practice_met` said true. It is false until manufacturer_outside_eu is stated.
test_cra_art18_good_practice_is_not_met_when_nothing_was_assessed if {
	every doc in [{}, {"authorised_representative": {}}, {"authorised_representative": {"manufacturer_outside_eu": "false"}}, {"authorised_representative": null}] {
		r := m.compliance_report with input as doc
		r.good_practice_count == 0
		r.good_practice_met == false
	}
	stated := m.compliance_report with input as {"authorised_representative": {"manufacturer_outside_eu": false}}
	stated.good_practice_met == true
	stated.compliant == true
}

# 2026-12-23: `appointed` switches the mandate checks on. Missing, null or text, it is "applicability not determined"
# (a violation) for a manufacturer outside the Union, not a pass; false is a manufacturer that appointed nobody.
test_cra_art18_appointed_unreadable_is_violation if {
	every doc in [{"manufacturer_outside_eu": true}, {"manufacturer_outside_eu": true, "appointed": null}, {"manufacturer_outside_eu": true, "appointed": "true"}] {
		r := m.compliance_report with input as {"authorised_representative": doc}
		r.compliant == false
		some v in r.violations
		startswith(v, "CRA Art.18(1): applicability not determined — evidence ")
		contains(v, "authorised_representative.appointed")
	}
}

test_cra_art18_appointed_stated_or_not_applicable_is_no_applicability_finding if {
	every doc in [{"manufacturer_outside_eu": true, "appointed": false}, {"manufacturer_outside_eu": false}] {
		r := m.compliance_report with input as {"authorised_representative": doc}
		r.compliant == true
		not _art18_1_applicability(r.violations)
	}
}

_art18_1_applicability(vs) if {
	some v in vs
	startswith(v, "CRA Art.18(1): applicability not determined")
}
