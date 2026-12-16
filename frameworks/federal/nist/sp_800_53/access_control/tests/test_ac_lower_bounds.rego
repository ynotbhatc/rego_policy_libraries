package nist.sp800_53.access_control_lower_bounds_test

# Threshold review of 2026-12-04: AC-7 and AC-11 compared the configured value with the organization-defined
# one with no lower bound, so a limit of 0 ("no limit") or a timeout of 0 ("never lock") passed, as did any
# value against an organization-defined 0.

import data.nist.sp800_53.access_control as ac
import rego.v1

_finding(r, id) := [v | some v in r.violations; startswith(v, concat("", ["NIST ", id, ":"]))]

_ac7(configured, odp) := {"ac_controls": {"logon_attempts": {"lockout_configured": true, "maximum_attempts": configured, "odp": {"max_attempts": odp}}}}

_ac11(configured, odp) := {"ac_controls": {"session_lock": {"inactivity_timeout": configured, "authentication_required": true, "pattern_hiding": true, "odp": {"inactivity_timeout": odp}}}}

test_ac7_real_limit_within_org_value_passes if {
	r := ac.compliance_report with input as _ac7(3, 5)
	count(_finding(r, "AC-7")) == 0
}

test_ac7_limit_of_zero_or_less_fails if {
	every bad in [0, -1] {
		r := ac.compliance_report with input as _ac7(bad, 5)
		count(_finding(r, "AC-7")) > 0
	}
}

test_ac7_org_value_of_zero_or_less_fails if {
	every bad in [0, -1] {
		r := ac.compliance_report with input as _ac7(3, bad)
		count(_finding(r, "AC-7")) > 0
		r0 := ac.compliance_report with input as _ac7(bad, bad)
		count(_finding(r0, "AC-7")) > 0
	}
}

test_ac11_real_timeout_within_org_value_passes if {
	r := ac.compliance_report with input as _ac11(600, 900)
	count(_finding(r, "AC-11")) == 0
}

test_ac11_timeout_of_zero_or_less_fails if {
	every bad in [0, -1] {
		r := ac.compliance_report with input as _ac11(bad, 900)
		count(_finding(r, "AC-11")) > 0
	}
}

test_ac11_org_value_of_zero_or_less_fails if {
	every bad in [0, -1] {
		r := ac.compliance_report with input as _ac11(600, bad)
		count(_finding(r, "AC-11")) > 0
		r0 := ac.compliance_report with input as _ac11(bad, bad)
		count(_finding(r0, "AC-11")) > 0
	}
}
