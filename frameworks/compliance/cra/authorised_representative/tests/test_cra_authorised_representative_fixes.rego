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
	startswith(a, "CRA Art.18 (practice, not a CRA clause): Non-EU manufacturer has not appointed")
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
			"keeps_declaration_of_conformity": true, "keeps_technical_documentation": true, "retention_10_years": true,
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
		"tasks": {"keeps_declaration_of_conformity": true, "keeps_technical_documentation": true, "retention_10_years": true, "provide_info_on_request": true, "cooperate_on_cyber_risk_action": true, "essential_requirements_delegated": false, "conformity_assessment_delegated": false},
	}}
	m.compliant with input as i
}

test_cra_art18_report_populated_on_failure if {
	i := {"authorised_representative": {"manufacturer_outside_eu": true, "appointed": true}}
	r := m.compliance_report with input as i
	r.compliant == false
	r.violation_count > 0
	r.controls_evaluated == 11
	r.advisories_evaluated == 2
}
