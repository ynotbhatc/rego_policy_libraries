package iec_62443.organization_limits_test

import rego.v1

# Threshold review 2026-12-04 (file G, "no basis in the cited source" and defect 15).
#
# The numeric limits of these modules (password length, lockout threshold, session lock timeout, log retention,
# patch delay, detection and response times, backup interval, recovery time, review, training and audit
# intervals, notification time) were stated in the findings as requirements of IEC 62443. They are limits the
# organization sets: each is read from input.iec_62443_parameters.<name>, the number the check always used is
# the default, and the finding says whose number it is.

_msgs(pkg, inp) := v if {
	v := data.iec_62443[pkg].violations with input as inp
}

_has(pkg, inp, prefix) if {
	some m in _msgs(pkg, inp)
	startswith(m, prefix)
}

_sys(extra) := {"target_sl": 1, "ics_systems": [object.union({"name": "plc1"}, extra)]}

_lock := "IEC 62443 SR 2.5 (UC): ICS system 'plc1' session lock timeout"

# Defect 15: a session lock timeout of 0 (the session never locks) passed "30 minutes or less".
test_session_lock_timeout_zero_or_negative_is_flagged if {
	every bad in [0, -5] {
		_has("fr2", _sys({"session_lock_timeout_minutes": bad}), _lock)
	}
}

test_session_lock_timeout_within_the_default_is_not_flagged if {
	every ok in [1, 30] {
		not _has("fr2", _sys({"session_lock_timeout_minutes": ok}), _lock)
	}
	_has("fr2", _sys({"session_lock_timeout_minutes": 31}), _lock)
}

# The finding names the limit as the organization's and does not say IEC 62443 requires the number.
test_finding_attributes_the_limit_to_the_organization if {
	some m in _msgs("fr2", _sys({"session_lock_timeout_minutes": 60}))
	startswith(m, _lock)
	contains(m, "Limit: 30 (iec_62443_parameters.session_lock_timeout_minutes_max, the organization's value; 30 is this library's default and is not a number quoted from IEC 62443).")
	not contains(m, "must be 30 minutes or less")
}

# The organization's own value replaces the default, in both directions.
test_organization_value_replaces_the_default if {
	strict := object.union(_sys({"session_lock_timeout_minutes": 20}), {"iec_62443_parameters": {"session_lock_timeout_minutes_max": 10}})
	_has("fr2", strict, _lock)
	some m in _msgs("fr2", strict)
	contains(m, "Limit: 10 (iec_62443_parameters.session_lock_timeout_minutes_max")
	loose := object.union(_sys({"session_lock_timeout_minutes": 45}), {"iec_62443_parameters": {"session_lock_timeout_minutes_max": 60}})
	not _has("fr2", loose, _lock)
}

# A parameter that is not a number above 0 does not switch the check off: it is reported and the default applies.
test_bad_parameter_is_reported_and_the_default_applies if {
	every bad in [0, -1, "60", null, true] {
		i := object.union(_sys({"session_lock_timeout_minutes": 45}), {"iec_62443_parameters": {"session_lock_timeout_minutes_max": bad}})
		_has("fr2", i, _lock)
		_has("fr2", i, "IEC 62443 parameters: iec_62443_parameters.session_lock_timeout_minutes_max is")
	}
}

test_unknown_parameter_name_is_ignored if {
	i := object.union(_sys({"session_lock_timeout_minutes": 10}), {"iec_62443_parameters": {"something_else": 0}})
	not _has("fr2", i, "IEC 62443 parameters:")
}

# One site per module family: password length (FR 1), log retention (FR 6), review interval (2-1, 3-2).
test_fr1_password_length_limit_is_the_organizations if {
	i := _sys({"password_min_length": 6})
	some m in _msgs("fr1", i)
	startswith(m, "IEC 62443 SR 1.7 (IAC): ICS system 'plc1' has minimum password length of 6 characters.")
	contains(m, "Limit: 8 (iec_62443_parameters.password_min_length_min")
	not contains(m, "Minimum 8 characters required")
	longer := object.union(_sys({"password_min_length": 10}), {"iec_62443_parameters": {"password_min_length_min": 14}})
	_has("fr1", longer, "IEC 62443 SR 1.7 (IAC): ICS system 'plc1' has minimum password length of 10")
	not _has("fr1", _sys({"password_min_length": 10}), "IEC 62443 SR 1.7 (IAC): ICS system 'plc1' has minimum password length")
}

test_fr6_log_retention_limit_is_the_organizations if {
	some m in _msgs("fr6", {"monitoring": {"ics_log_retention_days": 30}})
	startswith(m, "IEC 62443 SR 6.1 (TRE): IACS audit logs are retained for only 30 days.")
	contains(m, "Limit: 90 (iec_62443_parameters.audit_log_retention_days_min")
	not _has("fr6", {"monitoring": {"ics_log_retention_days": 90}}, "IEC 62443 SR 6.1 (TRE): IACS audit logs are retained for only")
	_has("fr6", {"monitoring": {"ics_log_retention_days": 90}, "iec_62443_parameters": {"audit_log_retention_days_min": 365}}, "IEC 62443 SR 6.1 (TRE): IACS audit logs are retained for only 90 days.")
}

test_part2_1_policy_review_limit_is_the_organizations if {
	i := {"security_management": {"policy_approved": true, "policy_review_cycle_months": 18}}
	some m in _msgs("part2_1", i)
	startswith(m, "IEC 62443-2-1 (CSMS): IACS security policy is reviewed every 18 months.")
	contains(m, "Limit: 12 (iec_62443_parameters.policy_review_cycle_months_max")
	not contains(m, "must be reviewed at least annually")
	not _has("part2_1", {"security_management": {"policy_approved": true, "policy_review_cycle_months": 12}}, "IEC 62443-2-1 (CSMS): IACS security policy is reviewed every")
}

test_part3_2_review_limit_is_the_organizations if {
	i := {"risk_assessment": {"conducted": true, "review_frequency_months": 36}}
	some m in _msgs("part3_2", i)
	startswith(m, "IEC 62443-3-2: Risk assessment review cycle is 36 months.")
	contains(m, "Limit: 24 (iec_62443_parameters.risk_assessment_review_months_max")
}
