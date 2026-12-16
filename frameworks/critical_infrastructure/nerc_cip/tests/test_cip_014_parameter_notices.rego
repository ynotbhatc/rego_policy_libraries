package nerc_cip.cip_014_test

# Review of 2026-12-16, item 15. station_security_plans[id].execution_timeline_months is the plan's own
# timeline; a timeline longer than this library's default of 12 months lets R5 pass for a later
# implementation. The report now says so (parameter_notices) and lists the timeline applied for each
# applicable station that has a plan (organization_parameters). Verdicts are unchanged. The helper r5 is
# that of test_cip_014_physical_security_transmission_logic.rego, the same package.

import rego.v1

import data.nerc_cip.cip_014 as c

_pn_path := "station_security_plans[s1].execution_timeline_months"

# implemented 15 months (455 days) after an R2 verification of 2025-01-01
_pn_late(extra) := json.patch(r5("2025-02-01T00:00:00Z", "2026-04-01T00:00:00Z", extra), [{"op": "replace", "path": "/transmission_risk_assessment/third_party_verification/last_verification_date", "value": "2025-01-01T00:00:00Z"}])

test_longer_timeline_keeps_the_verdict_and_gets_a_notice if {
	i := _pn_late({"execution_timeline_months": 18})

	# as before the change: 15 months is inside the plan's own 18 months
	c.plan_implementation_timely with input as i
	r := c.compliance_report with input as i
	notice := "station_security_plans[s1].execution_timeline_months is 18, looser than this library's default of 12; the organization set it"
	r.parameter_notices == [notice]
	r.organization_parameters == [{
		"name": "execution_timeline_months",
		"path": _pn_path,
		"value": 18,
		"library_default": 12,
		"source": "organization",
		"limit": "max",
		"looser_than_default": true,
		"notice": notice,
	}]
	r.parameter_notices == c.report.parameter_notices with input as i
}

test_shorter_or_equal_timeline_has_no_notice if {
	every v in [6, 12] {
		i := _pn_late({"execution_timeline_months": v})
		not c.plan_implementation_timely with input as i
		r := c.compliance_report with input as i
		r.parameter_notices == []
		r.organization_parameters[0].value == v
		r.organization_parameters[0].source == "organization"
		r.organization_parameters[0].looser_than_default == false
		not r.organization_parameters[0].notice
	}
}

test_plan_without_a_timeline_lists_the_default if {
	i := _pn_late({})
	not c.plan_implementation_timely with input as i
	r := c.compliance_report with input as i
	r.organization_parameters == [{
		"name": "execution_timeline_months",
		"path": _pn_path,
		"value": 12,
		"library_default": 12,
		"source": "library default",
		"limit": "max",
		"looser_than_default": false,
	}]
	r.parameter_notices == []
}

# A timeline that is present and is not a number above 0 gives no timeline (R5 fails, as before).
test_unusable_timeline_is_listed_as_not_usable if {
	every bad in [0, -6, "18", null, true, [18]] {
		i := _pn_late({"execution_timeline_months": bad})
		not c.plan_implementation_timely with input as i
		r := c.compliance_report with input as i
		r.organization_parameters[0].value == null
		r.organization_parameters[0].source == "not usable"
		r.organization_parameters[0].looser_than_default == false
		r.parameter_notices == []
	}
}

test_no_stations_or_no_plan_lists_nothing if {
	every i in [{}, {"applicable_transmission_stations": [{"station_id": "s9"}]}, {"applicable_transmission_stations": [{"station_id": "s9"}], "station_security_plans": "x"}] {
		r := c.compliance_report with input as i
		r.organization_parameters == []
		r.parameter_notices == []
	}
}
