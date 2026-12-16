package nist.sp800_171.identification_authentication_parameter_notices_test

import rego.v1

# Review of 2026-12-16, item 15. A value in input.nist_800_171.org_defined that is looser than this library's
# default removes a finding; the report now says so (parameter_notices) and lists every parameter applied
# (organization_parameters). A block that is present and is not an object is a finding. Verdicts are unchanged.

_pw(n) := {"nist_800_171": {"identification_authentication": {"password_complexity": {"minimum_length": n, "complexity_enforced": true, "change_requirements_defined": true}}}}

_block(inp, block) := object.union(inp, {"nist_800_171": {"org_defined": block}})

_param(r, name) := p if {
	some p in r.organization_parameters
	p.name == name
}

_notice := "input.nist_800_171.org_defined.password_minimum_length is 6, looser than this library's default of 12; the organization set it"

test_looser_value_keeps_the_verdict_and_gets_a_notice if {
	i := _block(_pw(6), {"password_minimum_length": 6})

	# as before the change: the organization's value decides, and the check passes
	data.nist.sp800_171.identification_authentication.password_complexity with input as i
	r := data.nist.sp800_171.identification_authentication.compliance_report with input as i
	r.parameter_notices == [_notice]
	_param(r, "password_minimum_length") == {
		"name": "password_minimum_length",
		"path": "input.nist_800_171.org_defined.password_minimum_length",
		"value": 6,
		"library_default": 12,
		"source": "organization",
		"limit": "min",
		"looser_than_default": true,
		"notice": _notice,
	}
}

test_stricter_or_equal_value_has_no_notice if {
	every v in [16, 12] {
		r := data.nist.sp800_171.identification_authentication.compliance_report with input as _block(_pw(6), {"password_minimum_length": v})
		r.parameter_notices == []
		p := _param(r, "password_minimum_length")
		p.value == v
		p.source == "organization"
		p.looser_than_default == false
		not p.notice
	}
}

test_without_a_block_the_defaults_are_listed if {
	i := _pw(6)
	not data.nist.sp800_171.identification_authentication.password_complexity with input as i
	r := data.nist.sp800_171.identification_authentication.compliance_report with input as i
	count(r.organization_parameters) == 1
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
	every bad in ["x", [6], ["password_minimum_length"], 7, true, null] {
		i := _block(_pw(6), bad)
		r := data.nist.sp800_171.identification_authentication.compliance_report with input as i
		sprintf("NIST SP 800-171 organization-defined parameters: input.nist_800_171.org_defined is not an object (got %s); this library's defaults apply", [type_name(bad)]) in r.violations
		r.compliant == false

		# the default still decides
		not data.nist.sp800_171.identification_authentication.password_complexity with input as i
		p := _param(r, "password_minimum_length")
		p.value == 12
		p.source == "library default"
		r.parameter_notices == []
	}
}

test_unusable_value_is_listed_as_not_usable if {
	r := data.nist.sp800_171.identification_authentication.compliance_report with input as _block(_pw(6), {"password_minimum_length": "6"})
	p := _param(r, "password_minimum_length")
	p.value == null
	p.source == "not usable"
	p.looser_than_default == false
	r.parameter_notices == []
}
