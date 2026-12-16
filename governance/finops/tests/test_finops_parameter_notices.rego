package finops.tagging_fixes_test

# Review of 2026-12-16, item 15. input.policy.budget_overrun_tolerance_percent is the organization's setting;
# any tolerance above this library's default of 0 removes the overrun finding for spend inside it. The report
# now says so (parameter_notices) and lists the setting applied (organization_parameters). Verdicts are
# unchanged. The helpers (ft, _budget, has_prefix_msg) are those of test_finops_tagging_fixes.rego, the same
# package.

import rego.v1

_pn_name := "budget_overrun_tolerance_percent"

_pn_param(r) := p if {
	some p in r.organization_parameters
	p.name == _pn_name
}

test_tolerance_above_zero_keeps_the_verdict_and_gets_a_notice if {
	i := _budget(105, {_pn_name: 10})

	# as before the change: 5 percent over is inside the organization's 10 percent
	not has_prefix_msg(ft.violations, "exceeds budget") with input as i
	ft.compliant with input as i
	r := ft.compliance_report with input as i
	notice := "input.policy.budget_overrun_tolerance_percent is 10, looser than this library's default of 0; the organization set it"
	r.parameter_notices == [notice]
	_pn_param(r) == {
		"name": _pn_name,
		"path": "input.policy.budget_overrun_tolerance_percent",
		"value": 10,
		"library_default": 0,
		"source": "organization",
		"limit": "max",
		"looser_than_default": true,
		"notice": notice,
	}
}

test_tolerance_of_zero_has_no_notice if {
	r := ft.compliance_report with input as _budget(105, {_pn_name: 0})
	has_prefix_msg(r.violations, "exceeds budget $100")
	r.parameter_notices == []
	_pn_param(r).value == 0
	_pn_param(r).source == "organization"
	_pn_param(r).looser_than_default == false
	not _pn_param(r).notice
}

test_without_a_tolerance_the_default_is_listed if {
	every i in [_budget(105, {}), {"resources": [res("web-1", {})]}, {}] {
		r := ft.compliance_report with input as i
		r.organization_parameters == [{
			"name": _pn_name,
			"path": "input.policy.budget_overrun_tolerance_percent",
			"value": 0,
			"library_default": 0,
			"source": "library default",
			"limit": "max",
			"looser_than_default": false,
		}]
		r.parameter_notices == []
	}
}

# A tolerance that is not a number from 0 to 100 was already a finding; none is applied and none is noticed.
test_unusable_tolerance_is_listed_with_the_default if {
	every bad in ["10", -5, 500, true, [10]] {
		r := ft.compliance_report with input as _budget(105, {_pn_name: bad})
		has_prefix_msg(r.violations, "exceeds budget $100")
		has_prefix_msg(r.violations, "policy.budget_overrun_tolerance_percent is")
		_pn_param(r).value == 0
		_pn_param(r).source == "library default"
		r.parameter_notices == []
	}
}
