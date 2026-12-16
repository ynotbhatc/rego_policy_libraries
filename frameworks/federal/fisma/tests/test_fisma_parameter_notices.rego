package fisma.parameter_notices_test

# Review of 2026-12-16, item 15. A value in input.org_defined that is looser than this library's default (the
# review used control_implementation_minimum_percent: 0.001) passes the check, as it should, and the reports
# now say so (parameter_notices) and list every parameter applied (organization_parameters). A block that is
# present and is not an object is a finding and the assessment is not compliant. Verdicts are otherwise unchanged.

import rego.v1

_impl(pct) := {"fisma": {"implement": {"controls": {"implementation_percentage": pct, "configuration_management_applied": true, "change_control_applied": true}}}}

_ato_impl(pct) := {"ato": {"controls": {"implementation": {"implementation_percentage": pct, "evidence_artifacts_available": true, "configuration_verified": true, "procedures_documented": true}}}}

_block(inp, block) := object.union(inp, {"org_defined": block})

_param(r, name) := p if {
	some p in r.organization_parameters
	p.name == name
}

_floor := "control_implementation_minimum_percent"

_floor_notice(v) := sprintf("input.org_defined.control_implementation_minimum_percent is %v, looser than this library's default of 95; the organization set it", [v])

test_looser_floor_keeps_the_verdict_and_gets_a_notice if {
	every v in [0.001, 50] {
		i := _block(_impl(50), {_floor: v})

		# as before the change: the organization's floor decides
		data.fisma.main.security_controls_implemented with input as i
		r := data.fisma.main.fisma_assessment with input as i
		r.parameter_notices == [_floor_notice(v)]
		_param(r, _floor) == {
			"name": _floor,
			"path": "input.org_defined.control_implementation_minimum_percent",
			"value": v,
			"library_default": 95,
			"source": "organization",
			"limit": "min",
			"looser_than_default": true,
			"notice": _floor_notice(v),
		}
		e := data.fisma.main.compliance_report with input as i
		e.parameter_notices == [_floor_notice(v)]
		e.organization_parameters == r.organization_parameters
		data.fisma.ato.control_implementation_verified with input as _block(_ato_impl(50), {_floor: v})
		a := data.fisma.ato.ato_assessment with input as _block(_ato_impl(50), {_floor: v})
		a.parameter_notices == [_floor_notice(v)]
	}
}

test_stricter_or_equal_floor_has_no_notice if {
	every v in [95, 100] {
		r := data.fisma.main.fisma_assessment with input as _block(_impl(100), {_floor: v})
		r.parameter_notices == []
		_param(r, _floor).value == v
		_param(r, _floor).source == "organization"
		_param(r, _floor).looser_than_default == false
		not _param(r, _floor).notice
		a := data.fisma.ato.ato_assessment with input as _block(_ato_impl(100), {_floor: v})
		a.parameter_notices == []
	}
}

test_without_a_block_the_defaults_are_listed if {
	every i in [{}, _impl(94)] {
		r := data.fisma.main.fisma_assessment with input as i
		r.organization_parameters == [{
			"name": _floor,
			"path": "input.org_defined.control_implementation_minimum_percent",
			"value": 95,
			"library_default": 95,
			"source": "library default",
			"limit": "min",
			"looser_than_default": false,
		}]
		r.parameter_notices == []
		every v in r.violations {
			v.rmf_step != "INPUT"
		}
	}
	a := data.fisma.ato.ato_assessment with input as {}
	{p.name: [p.value, p.source, p.limit] | some p in a.organization_parameters} == {
		"conditional_authorization_max_poam_items": [10, "library default", "max"],
		"control_implementation_minimum_percent": [95, "library default", "min"],
		"interim_authorization_critical_items_days": [90, "library default", "max"],
	}
	a.parameter_notices == []
}

test_unusable_floor_is_listed_as_not_usable if {
	r := data.fisma.main.fisma_assessment with input as _block(_impl(100), {_floor: "95"})
	_param(r, _floor).value == null
	_param(r, _floor).source == "not usable"
	r.parameter_notices == []
}

# The seven RMF steps are set to pass so that the block finding alone decides.
_main_verdict(i) := c if {
	c := data.fisma.main.fisma_compliant with input as i
		with data.fisma.main.rmf_step_1_prepare_compliant as true
		with data.fisma.main.rmf_step_2_categorize_compliant as true
		with data.fisma.main.rmf_step_3_select_compliant as true
		with data.fisma.main.rmf_step_4_implement_compliant as true
		with data.fisma.main.rmf_step_5_assess_compliant as true
		with data.fisma.main.rmf_step_6_authorize_compliant as true
		with data.fisma.main.rmf_step_7_monitor_compliant as true
}

test_main_block_that_is_not_an_object_is_a_finding_and_the_default_applies if {
	_main_verdict({}) == true
	_main_verdict({"org_defined": {_floor: 50}}) == true
	every bad in ["x", [50], 50, true, null] {
		i := _block(_impl(94), bad)
		_main_verdict(i) == false
		r := data.fisma.main.compliance_report with input as i
		r.compliant == false
		some v in r.violations
		v.rmf_step == "INPUT"
		v.description == sprintf("input.org_defined is not an object (got %s); this library's defaults apply", [type_name(bad)])

		# the default of 95 still decides
		not data.fisma.main.security_controls_implemented with input as i
		_param(r, _floor).value == 95
		_param(r, _floor).source == "library default"
		r.parameter_notices == []
		r.violation_count == count(r.violations)
	}
}

_ato_verdict(i) := c if {
	c := data.fisma.ato.ato_ready with input as i
		with data.fisma.ato.authorization_package_complete as true
		with data.fisma.ato.risk_assessment_acceptable as true
		with data.fisma.ato.security_controls_effective as true
		with data.fisma.ato.plan_of_actions_acceptable as true
		with data.fisma.ato.authorizing_official_prepared as true
		with data.fisma.ato.ongoing_authorization_considerations as true
}

test_ato_block_that_is_not_an_object_is_a_finding_and_the_default_applies if {
	_ato_verdict({}) == true
	every bad in ["x", [50]] {
		i := _block(_ato_impl(94), bad)
		_ato_verdict(i) == false
		a := data.fisma.ato.ato_assessment with input as i
		a.ato_ready == false
		some d in a.deficiencies
		d.area == "Organization-defined parameters"
		d.description == sprintf("input.org_defined is not an object (got %s); this library's defaults apply", [type_name(bad)])
		a.total_deficiencies == count(a.deficiencies)
		not data.fisma.ato.control_implementation_verified with input as i
		every p in a.organization_parameters {
			p.source == "library default"
			p.value == p.library_default
		}
		a.parameter_notices == []
	}
}

# The two ATO recommendation figures are "max" limits: larger is looser.
test_ato_recommendation_figures_are_noticed_when_larger if {
	a := data.fisma.ato.ato_assessment with input as {"org_defined": {"interim_authorization_critical_items_days": 180, "conditional_authorization_max_poam_items": 50}}
	a.parameter_notices == [
		"input.org_defined.conditional_authorization_max_poam_items is 50, looser than this library's default of 10; the organization set it",
		"input.org_defined.interim_authorization_critical_items_days is 180, looser than this library's default of 90; the organization set it",
	]
	b := data.fisma.ato.ato_assessment with input as {"org_defined": {"interim_authorization_critical_items_days": 30, "conditional_authorization_max_poam_items": 10}}
	b.parameter_notices == []
	_param(b, "interim_authorization_critical_items_days").source == "organization"
}
