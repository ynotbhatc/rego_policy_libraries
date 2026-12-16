package fisma.library_values_test

# Threshold review of 2026-12-04. The 95 percent implementation floor, the 90-day and 10-item ATO
# recommendation figures and the score bands are not in FISMA or SP 800-37 Rev 2. The floor and the two ATO
# figures are organization parameters with the old numbers as defaults; "COMPLIANT" needs fisma_compliant.

import rego.v1

_impl(pct) := {"fisma": {"implement": {"controls": {"implementation_percentage": pct, "configuration_management_applied": true, "change_control_applied": true}}}}

_ato_impl(pct) := {"ato": {"controls": {"implementation": {"implementation_percentage": pct, "evidence_artifacts_available": true, "configuration_verified": true, "procedures_documented": true}}}}

_odp(inp, v) := object.union(inp, {"org_defined": {"control_implementation_minimum_percent": v}})

test_default_floor_is_95 if {
	data.fisma.main.security_controls_implemented with input as _impl(95)
	not data.fisma.main.security_controls_implemented with input as _impl(94)
	data.fisma.ato.control_implementation_verified with input as _ato_impl(95)
	not data.fisma.ato.control_implementation_verified with input as _ato_impl(94)
}

test_floor_follows_the_organization_value if {
	not data.fisma.main.security_controls_implemented with input as _odp(_impl(97), 100)
	data.fisma.main.security_controls_implemented with input as _odp(_impl(100), 100)
	not data.fisma.ato.control_implementation_verified with input as _odp(_ato_impl(97), 100)
	data.fisma.ato.control_implementation_verified with input as _odp(_ato_impl(100), 100)
}

test_bad_floor_fails_closed if {
	every bad in [0, -1, 101, "95", true] {
		not data.fisma.main.security_controls_implemented with input as _odp(_impl(100), bad)
		not data.fisma.ato.control_implementation_verified with input as _odp(_ato_impl(100), bad)
	}
}

test_percentage_above_100_does_not_pass if {
	not data.fisma.main.security_controls_implemented with input as _impl(150)
	not data.fisma.ato.control_implementation_verified with input as _ato_impl(150)
}

test_reports_say_whose_value_was_applied if {
	r := data.fisma.main.fisma_assessment with input as {}
	r.control_implementation_minimum_percent.applied == 95
	contains(r.control_implementation_minimum_percent.basis, "library default, not a figure from FISMA")
	contains(r.compliance_level_basis, "library reporting scale")
	a := data.fisma.ato.ato_assessment with input as {"org_defined": {"control_implementation_minimum_percent": 100}}
	a.organization_defined.control_implementation_minimum_percent.applied == 100
	contains(a.organization_defined.control_implementation_minimum_percent.basis, "organization-defined")
	a.organization_defined.interim_authorization_critical_items_days == 90
	a.organization_defined.conditional_authorization_max_poam_items == 10
}

test_compliant_label_needs_the_compliance_verdict if {
	level := data.fisma.main.fisma_compliance_level with data.fisma.main.fisma_compliance_score as 100
		with data.fisma.main.fisma_compliant as false
	level == "SUBSTANTIALLY_COMPLIANT"
	ok := data.fisma.main.fisma_compliance_level with data.fisma.main.fisma_compliance_score as 100
		with data.fisma.main.fisma_compliant as true
	ok == "COMPLIANT"
}

_ato(risk, resolved, items, days) := {"ato": {
	"risk_assessment": {"residual_risk": {"overall_risk_level": risk}},
	"controls": {"deficiencies": {"critical_deficiencies_resolved": resolved}},
	"authorization_package": {"poam": {"action_items": items}},
	"poam": {"timeline": {"critical_items_timeline": days}},
}}

test_interim_window_default_90_and_organization_value if {
	r := data.fisma.ato.ato_decision_recommendation with input as _ato("moderate", false, [], 90)
		with data.fisma.ato.authorization_package_complete as true
	r == "INTERIM_AUTHORIZE"
	late := data.fisma.ato.ato_decision_recommendation with input as _ato("moderate", false, [], 91)
		with data.fisma.ato.authorization_package_complete as true
	late == "DENY"
	short := data.fisma.ato.ato_decision_recommendation with input as object.union(_ato("moderate", false, [], 60), {"org_defined": {"interim_authorization_critical_items_days": 30}})
		with data.fisma.ato.authorization_package_complete as true
	short == "DENY"
}

test_interim_window_of_zero_or_less_does_not_authorize if {
	every bad in [0, -1] {
		r := data.fisma.ato.ato_decision_recommendation with input as _ato("moderate", false, [], bad)
			with data.fisma.ato.authorization_package_complete as true
		r == "DENY"
	}
}

test_conditional_item_limit_follows_the_organization_value if {
	three := data.fisma.ato.ato_decision_recommendation with input as object.union(_ato("moderate", false, [1, 2, 3], 400), {"org_defined": {"conditional_authorization_max_poam_items": 2}})
		with data.fisma.ato.authorization_package_complete as true
		with data.fisma.ato.security_controls_effective as true
	three == "DENY"
	ok := data.fisma.ato.ato_decision_recommendation with input as _ato("moderate", false, [1, 2, 3], 400)
		with data.fisma.ato.authorization_package_complete as true
		with data.fisma.ato.security_controls_effective as true
	ok == "AUTHORIZE_WITH_CONDITIONS"
	bad := data.fisma.ato.ato_decision_recommendation with input as object.union(_ato("moderate", false, [1, 2, 3], 400), {"org_defined": {"conditional_authorization_max_poam_items": 0}})
		with data.fisma.ato.authorization_package_complete as true
		with data.fisma.ato.security_controls_effective as true
	bad == "DENY"
}

# A supplied value that cannot be used must not make the reports undefined.
test_reports_stay_defined_on_a_bad_organization_value if {
	bad := {"org_defined": {"control_implementation_minimum_percent": 0, "interim_authorization_critical_items_days": "x", "conditional_authorization_max_poam_items": -1}}
	r := data.fisma.main.fisma_assessment with input as bad
	r.control_implementation_minimum_percent.applied == null
	contains(r.control_implementation_minimum_percent.basis, "not usable")
	r.compliance_status == false
	a := data.fisma.ato.ato_assessment with input as bad
	a.organization_defined.control_implementation_minimum_percent.applied == null
	a.organization_defined.interim_authorization_critical_items_days == null
	a.organization_defined.conditional_authorization_max_poam_items == null
	a.ato_ready == false
}
