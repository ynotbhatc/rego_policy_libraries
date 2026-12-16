package nist.sp800_171.access_control_org_defined_test

import rego.v1

# Threshold review of 2026-12-04. 03.01.08 and 03.01.10 leave the numbers to the organization; the checks had
# fixed numbers and no lower bound, so 0 ("no limit", "never lock") passed.

_logon(attempts, duration) := {"cui_access": {"logon_limits": {"maximum_attempts": attempts, "lockout_implemented": true, "lockout_duration": duration}}}

_lock(timeout) := {"cui_access": {"session_lock": {"inactivity_timeout": timeout, "pattern_hiding": true, "authentication_required": true}}}

_with_odp(inp, odp) := object.union(inp, {"nist_800_171": {"org_defined": odp}})

test_logon_limit_default_passes_at_three if {
	data.nist.sp800_171.access_control.logon_attempt_limits with input as _logon(3, 15)
}

test_logon_limit_of_zero_or_less_fails if {
	every bad in [0, -1] {
		not data.nist.sp800_171.access_control.logon_attempt_limits with input as _logon(bad, 15)
	}
}

test_logon_limit_follows_the_organization_value if {
	data.nist.sp800_171.access_control.logon_attempt_limits with input as _with_odp(_logon(5, 15), {"max_unsuccessful_logon_attempts": 5})
	not data.nist.sp800_171.access_control.logon_attempt_limits with input as _logon(5, 15)
	not data.nist.sp800_171.access_control.logon_attempt_limits with input as _with_odp(_logon(3, 15), {"lockout_duration_minutes": 30})
	data.nist.sp800_171.access_control.logon_attempt_limits with input as _with_odp(_logon(3, 30), {"lockout_duration_minutes": 30})
}

test_bad_organization_value_fails_closed if {
	every bad in [0, -1, "3", true] {
		not data.nist.sp800_171.access_control.logon_attempt_limits with input as _with_odp(_logon(3, 15), {"max_unsuccessful_logon_attempts": bad})
		not data.nist.sp800_171.access_control.logon_attempt_limits with input as _with_odp(_logon(3, 15), {"lockout_duration_minutes": bad})
		not data.nist.sp800_171.access_control.session_lock_implementation with input as _with_odp(_lock(600), {"device_lock_inactivity_seconds": bad})
	}
}

test_device_lock_default_passes_at_900 if {
	data.nist.sp800_171.access_control.session_lock_implementation with input as _lock(900)
	not data.nist.sp800_171.access_control.session_lock_implementation with input as _lock(901)
}

test_device_lock_of_zero_or_less_fails if {
	every bad in [0, -1, "600", null] {
		not data.nist.sp800_171.access_control.session_lock_implementation with input as _lock(bad)
	}
}

test_device_lock_follows_the_organization_value if {
	data.nist.sp800_171.access_control.session_lock_implementation with input as _with_odp(_lock(1800), {"device_lock_inactivity_seconds": 1800})
	not data.nist.sp800_171.access_control.session_lock_implementation with input as _with_odp(_lock(900), {"device_lock_inactivity_seconds": 300})
}

test_findings_say_the_value_is_the_organizations if {
	v := data.nist.sp800_171.access_control.violations with input as _lock(0)
	some m in v
	startswith(m, "NIST SP 800-171 03.01.10: fact check failed")
	contains(m, "organization-defined")
	contains(m, "library default, not a figure from SP 800-171")
	w := data.nist.sp800_171.access_control.violations with input as _with_odp(_lock(0), {"device_lock_inactivity_seconds": 600})
	some n in w
	contains(n, "600 (organization-defined, input.nist_800_171.org_defined.device_lock_inactivity_seconds)")
	x := data.nist.sp800_171.access_control.violations with input as _with_odp(_lock(600), {"device_lock_inactivity_seconds": 0})
	some o in x
	startswith(o, "NIST SP 800-171 03.01.10: fact check failed")
	contains(o, "must be a number above zero")
}
