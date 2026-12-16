package nist.sp800_171.access_control_parameter_notices_test

import rego.v1

# Review of 2026-12-16, item 15. A value in input.nist_800_171.org_defined that is looser than this library's
# default removes a finding; the report now says so (parameter_notices) and lists every parameter applied
# (organization_parameters). A block that is present and is not an object is a finding. Verdicts are unchanged.

_logon(attempts, duration) := {"cui_access": {"logon_limits": {"maximum_attempts": attempts, "lockout_implemented": true, "lockout_duration": duration}}}

_lock(timeout) := {"cui_access": {"session_lock": {"inactivity_timeout": timeout, "pattern_hiding": true, "authentication_required": true}}}

_block(inp, block) := object.union(inp, {"nist_800_171": {"org_defined": block}})

_param(r, name) := p if {
	some p in r.organization_parameters
	p.name == name
}

_notice := "input.nist_800_171.org_defined.max_unsuccessful_logon_attempts is 10, looser than this library's default of 3; the organization set it"

test_looser_value_keeps_the_verdict_and_gets_a_notice if {
	i := _block(_logon(10, 15), {"max_unsuccessful_logon_attempts": 10})

	# as before the change: the organization's value decides, and the check passes
	data.nist.sp800_171.access_control.logon_attempt_limits with input as i
	r := data.nist.sp800_171.access_control.compliance_report with input as i
	r.parameter_notices == [_notice]
	_param(r, "max_unsuccessful_logon_attempts") == {
		"name": "max_unsuccessful_logon_attempts",
		"path": "input.nist_800_171.org_defined.max_unsuccessful_logon_attempts",
		"value": 10,
		"library_default": 3,
		"source": "organization",
		"limit": "max",
		"looser_than_default": true,
		"notice": _notice,
	}
}

test_stricter_or_equal_value_has_no_notice if {
	every v in [2, 3] {
		r := data.nist.sp800_171.access_control.compliance_report with input as _block(_logon(10, 15), {"max_unsuccessful_logon_attempts": v})
		r.parameter_notices == []
		p := _param(r, "max_unsuccessful_logon_attempts")
		p.value == v
		p.source == "organization"
		p.looser_than_default == false
		not p.notice
	}
}

test_without_a_block_the_defaults_are_listed if {
	i := _logon(10, 15)
	not data.nist.sp800_171.access_control.logon_attempt_limits with input as i
	r := data.nist.sp800_171.access_control.compliance_report with input as i
	count(r.organization_parameters) == 3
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
	every bad in ["x", [10], ["max_unsuccessful_logon_attempts"], 7, true, null] {
		i := _block(_logon(10, 15), bad)
		r := data.nist.sp800_171.access_control.compliance_report with input as i
		sprintf("NIST SP 800-171 organization-defined parameters: input.nist_800_171.org_defined is not an object (got %s); this library's defaults apply", [type_name(bad)]) in r.violations
		r.compliant == false

		# the default still decides
		not data.nist.sp800_171.access_control.logon_attempt_limits with input as i
		p := _param(r, "max_unsuccessful_logon_attempts")
		p.value == 3
		p.source == "library default"
		r.parameter_notices == []
	}
}

test_unusable_value_is_listed_as_not_usable if {
	r := data.nist.sp800_171.access_control.compliance_report with input as _block(_logon(10, 15), {"max_unsuccessful_logon_attempts": "10"})
	p := _param(r, "max_unsuccessful_logon_attempts")
	p.value == null
	p.source == "not usable"
	p.looser_than_default == false
	r.parameter_notices == []
}

# lockout_duration_minutes is a "min" limit (looser when smaller); device_lock_inactivity_seconds is a "max" limit.
test_each_limit_has_its_own_direction if {
	short := data.nist.sp800_171.access_control.compliance_report with input as _block(_logon(3, 5), {"lockout_duration_minutes": 5})
	short.parameter_notices == ["input.nist_800_171.org_defined.lockout_duration_minutes is 5, looser than this library's default of 15; the organization set it"]
	long := data.nist.sp800_171.access_control.compliance_report with input as _block(_logon(3, 60), {"lockout_duration_minutes": 60})
	long.parameter_notices == []
	data.nist.sp800_171.access_control.session_lock_implementation with input as _block(_lock(3600), {"device_lock_inactivity_seconds": 3600})
	lock := data.nist.sp800_171.access_control.compliance_report with input as _block(_lock(3600), {"device_lock_inactivity_seconds": 3600})
	lock.parameter_notices == ["input.nist_800_171.org_defined.device_lock_inactivity_seconds is 3600, looser than this library's default of 900; the organization set it"]
	{p.name: p.limit | some p in lock.organization_parameters} == {"max_unsuccessful_logon_attempts": "max", "lockout_duration_minutes": "min", "device_lock_inactivity_seconds": "max"}
}
