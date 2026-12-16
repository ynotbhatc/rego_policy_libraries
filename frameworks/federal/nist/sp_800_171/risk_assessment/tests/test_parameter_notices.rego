package nist.sp800_171.risk_assessment_parameter_notices_test

import rego.v1

# Review of 2026-12-16, item 15. A value in input.nist_800_171.org_defined that is looser than this library's
# default removes a finding; the report now says so (parameter_notices) and lists every parameter applied
# (organization_parameters). A block that is present and is not an object is a finding. Verdicts are unchanged.

_ra(critical, high) := {"nist_800_171": {"risk_assessment": {"remediation": {"risk_based_prioritization": true, "critical_days": critical, "high_days": high, "tracking_system": true}}}}

_block(inp, block) := object.union(inp, {"nist_800_171": {"org_defined": block}})

_param(r, name) := p if {
	some p in r.organization_parameters
	p.name == name
}

_notice := "input.nist_800_171.org_defined.critical_vulnerability_remediation_days is 45, looser than this library's default of 15; the organization set it"

test_looser_value_keeps_the_verdict_and_gets_a_notice if {
	i := _block(_ra(45, 30), {"critical_vulnerability_remediation_days": 45})

	# as before the change: the organization's value decides, and the check passes
	data.nist.sp800_171.risk_assessment.vulnerability_remediation with input as i
	r := data.nist.sp800_171.risk_assessment.compliance_report with input as i
	r.parameter_notices == [_notice]
	_param(r, "critical_vulnerability_remediation_days") == {
		"name": "critical_vulnerability_remediation_days",
		"path": "input.nist_800_171.org_defined.critical_vulnerability_remediation_days",
		"value": 45,
		"library_default": 15,
		"source": "organization",
		"limit": "max",
		"looser_than_default": true,
		"notice": _notice,
	}
}

test_stricter_or_equal_value_has_no_notice if {
	every v in [7, 15] {
		r := data.nist.sp800_171.risk_assessment.compliance_report with input as _block(_ra(45, 30), {"critical_vulnerability_remediation_days": v})
		r.parameter_notices == []
		p := _param(r, "critical_vulnerability_remediation_days")
		p.value == v
		p.source == "organization"
		p.looser_than_default == false
		not p.notice
	}
}

test_without_a_block_the_defaults_are_listed if {
	i := _ra(45, 30)
	not data.nist.sp800_171.risk_assessment.vulnerability_remediation with input as i
	r := data.nist.sp800_171.risk_assessment.compliance_report with input as i
	count(r.organization_parameters) == 2
	every p in r.organization_parameters {
		p.source == "library default"
		p.value == p.library_default
		p.looser_than_default == false
		not p.notice
	}
	r.parameter_notices == []
	every v in r.violations {
		not contains(v, "is not an object")
	}
}

test_block_that_is_not_an_object_is_a_finding_and_the_default_applies if {
	every bad in ["x", [45], ["critical_vulnerability_remediation_days"], 7, true, null] {
		i := _block(_ra(45, 30), bad)
		r := data.nist.sp800_171.risk_assessment.compliance_report with input as i
		sprintf("NIST SP 800-171 organization-defined parameters: input.nist_800_171.org_defined is not an object (got %s); this library's defaults apply", [type_name(bad)]) in r.violations
		r.compliant == false

		# the default still decides
		not data.nist.sp800_171.risk_assessment.vulnerability_remediation with input as i
		p := _param(r, "critical_vulnerability_remediation_days")
		p.value == 15
		p.source == "library default"
		r.parameter_notices == []
	}
}

test_unusable_value_is_listed_as_not_usable if {
	r := data.nist.sp800_171.risk_assessment.compliance_report with input as _block(_ra(45, 30), {"critical_vulnerability_remediation_days": "45"})
	p := _param(r, "critical_vulnerability_remediation_days")
	p.value == null
	p.source == "not usable"
	p.looser_than_default == false
	r.parameter_notices == []
}

test_both_response_times_are_listed_and_noticed if {
	r := data.nist.sp800_171.risk_assessment.compliance_report with input as _block(_ra(45, 90), {"critical_vulnerability_remediation_days": 45, "high_vulnerability_remediation_days": 90})
	r.parameter_notices == [
		_notice,
		"input.nist_800_171.org_defined.high_vulnerability_remediation_days is 90, looser than this library's default of 30; the organization set it",
	]
}
