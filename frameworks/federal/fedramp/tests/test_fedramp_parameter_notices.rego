package fedramp.thresholds_test

# Review of 2026-12-16, item 15. input.authorization.renewal_lead_days is the organization's; a lead time
# shorter than this library's default of 90 days removes the CA-6 finding. The policy report now says so
# (parameter_notices) and lists the parameter applied (organization_parameters). Verdicts are unchanged.
# The helpers (_set, _passes, _has) are those of test_fedramp_thresholds.rego, the same package.

import data.fedramp.levels_test.all_pass_moderate as fx
import rego.v1

_pn_report(inp) := r if r := data.fedramp.fedramp_compliance_report with input as inp

_pn_lead(inp) := p if {
	some p in _pn_report(inp).organization_parameters
	p.name == "renewal_lead_days"
}

_pn_expiring(lead) := json.patch(fx, [{"op": "add", "path": "/authorization/ato_expiry_days", "value": 60}, {"op": "add", "path": "/authorization/renewal_lead_days", "value": lead}])

test_shorter_lead_time_keeps_the_verdict_and_gets_a_notice if {
	i := _pn_expiring(45)

	# as before the change: 60 days to expiry is outside the organization's 45-day lead time
	_passes(i)
	notice := "input.authorization.renewal_lead_days is 45, looser than this library's default of 90; the organization set it"
	_pn_report(i).parameter_notices == [notice]
	_pn_lead(i) == {
		"name": "renewal_lead_days",
		"path": "input.authorization.renewal_lead_days",
		"value": 45,
		"library_default": 90,
		"source": "organization",
		"limit": "min",
		"looser_than_default": true,
		"notice": notice,
	}
}

test_longer_or_equal_lead_time_has_no_notice if {
	every v in [90, 180] {
		i := _pn_expiring(v)
		not _passes(i)
		_pn_report(i).parameter_notices == []
		_pn_lead(i).value == v
		_pn_lead(i).source == "organization"
		_pn_lead(i).looser_than_default == false
		not _pn_lead(i).notice
	}
}

test_without_a_lead_time_the_default_is_listed if {
	i := _set("/authorization/ato_expiry_days", 60)
	not _passes(i)
	_has(i, "FedRAMP CA-6: ATO/P-ATO expires in 60 days, inside the 90-day renewal lead time")
	_pn_report(i).organization_parameters == [{
		"name": "renewal_lead_days",
		"path": "input.authorization.renewal_lead_days",
		"value": 90,
		"library_default": 90,
		"source": "library default",
		"limit": "min",
		"looser_than_default": false,
	}]
	_pn_report(i).parameter_notices == []
	_pn_report({}).parameter_notices == []
	_pn_lead({}).source == "library default"
}

# A lead time that is not a number above zero was already a finding; the report lists it as not usable.
test_unusable_lead_time_is_listed_as_not_usable if {
	every bad in [0, -1, "45", true] {
		i := _pn_expiring(bad)
		not _passes(i)
		_has(i, "FedRAMP CA-6: evidence invalid — input.authorization.renewal_lead_days must be a number above zero")
		_pn_lead(i).value == null
		_pn_lead(i).source == "not usable"
		_pn_report(i).parameter_notices == []
	}
}
