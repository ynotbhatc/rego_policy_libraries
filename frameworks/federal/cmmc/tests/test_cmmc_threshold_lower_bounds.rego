package cmmc_threshold_lower_bounds_test

import rego.v1

# Threshold review of 2026-12-04: "at most" comparisons had no lower bound, so an
# interval, timeout or inactivity period of 0 or -1 ("never", "disabled") passed,
# and an organisation-defined value of 0 made the comparison empty. Each case
# below passed before the fix.

_has(vs, prefix) if {
	some v in vs
	startswith(v, prefix)
}

_none(vs, prefix) if {
	every v in vs {
		not startswith(v, prefix)
	}
}

# --- 3.13.9 network session timeout ---
_scp(minutes, odp) := {"scp": {"session_timeout_enabled": true, "network_session_timeout_minutes": minutes}, "org_defined": {"network_session_inactivity_minutes": odp}}

test_3_13_9_real_timeout_within_org_value_passes if {
	data.cmmc.system_communications_protection.compliant_3_13_9 with input as _scp(30, 30)
}

test_3_13_9_timeout_of_zero_or_less_fails if {
	some bad in [0, -1]
	not data.cmmc.system_communications_protection.compliant_3_13_9 with input as _scp(bad, 30)
	v := data.cmmc.system_communications_protection.all_violations with input as _scp(bad, 30)
	_has(v, "3.13.9: input.scp.network_session_timeout_minutes is")
}

test_3_13_9_string_or_null_timeout_fails if {
	some bad in ["30", null]
	not data.cmmc.system_communications_protection.compliant_3_13_9 with input as _scp(bad, 30)
}

test_3_13_9_org_value_of_zero_or_less_fails if {
	some bad in [0, -5]
	not data.cmmc.system_communications_protection.compliant_3_13_9 with input as _scp(30, bad)
	v := data.cmmc.system_communications_protection.all_violations with input as _scp(30, bad)
	_has(v, "3.13.9: evidence missing - input.org_defined.network_session_inactivity_minutes")
}

# --- 3.5.6 inactive identifiers ---
_ia(days) := {"identity": {"identifier_management_policy": true, "inactive_account_disable_days": days, "terminated_accounts_disabled_immediately": true}, "org_defined": {"identifier_inactivity_days": 35}}

test_3_5_6_inactivity_period_real_passes_zero_fails if {
	data.cmmc.identification_authentication.compliant_3_5_6 with input as _ia(35)
	not data.cmmc.identification_authentication.compliant_3_5_6 with input as _ia(0)
	not data.cmmc.identification_authentication.compliant_3_5_6 with input as _ia(-1)
	v := data.cmmc.identification_authentication.all_violations with input as _ia(0)
	_has(v, "3.5.6: input.identity.inactive_account_disable_days is 0")
}

# --- 3.11.2 scan interval ---
_ra(days) := {"risk": {"vulnerability_scanning_enabled": true, "scan_frequency_days": days, "scan_results_reviewed": true, "new_vuln_scan_triggered": true}, "org_defined": {"vulnerability_scan_interval_days": 30}}

test_3_11_2_scan_interval_real_passes_zero_fails if {
	data.cmmc.risk_assessment.compliant_3_11_2 with input as _ra(7)
	not data.cmmc.risk_assessment.compliant_3_11_2 with input as _ra(0)
	v := data.cmmc.risk_assessment.all_violations with input as _ra(0)
	_has(v, "3.11.2: input.risk.scan_frequency_days is 0")
}

# --- 3.3.3 days since the last review: zero is a real value, a negative one is not ---
_au(days) := {"audit": {"event_review_process": true, "last_review_days_ago": days}, "org_defined": {"audit_event_review_interval_days": 365}}

test_3_3_3_reviewed_today_passes_negative_age_fails if {
	data.cmmc.audit_accountability.compliant_3_3_3 with input as _au(0)
	ok := data.cmmc.audit_accountability.all_violations with input as _au(0)
	_none(ok, "3.3.3")
	not data.cmmc.audit_accountability.compliant_3_3_3 with input as _au(-1)
	v := data.cmmc.audit_accountability.all_violations with input as _au(-1)
	_has(v, "3.3.3: input.audit.last_review_days_ago is -1")
}

# --- 3.3.1 "at least" against an organisation-defined value of zero ---
test_3_3_1_org_retention_of_zero_does_not_pass if {
	inp := {"audit": {"logging_enabled": true, "auditd_active": true, "log_retention_days": 1}, "org_defined": {"audit_log_retention_days": 0}}
	not data.cmmc.audit_accountability.compliant_3_3_1 with input as inp
	v := data.cmmc.audit_accountability.all_violations with input as inp
	_has(v, "3.3.1: evidence missing - input.org_defined.audit_log_retention_days")
}

# --- AC.L2-3.1.10 session lock ---
_ac(minutes, odp) := {"cmmc_level": 2, "session": {"lock_timeout_minutes": minutes}, "org_defined": {"session_lock_minutes": odp}}

test_ac_3_1_10_real_timeout_has_no_finding if {
	v := data.cmmc.access_control.violations with input as _ac(10, 15)
	_none(v, "CMMC AC.L2-3.1.10")
}

test_ac_3_1_10_timeout_of_zero_or_less_is_a_finding if {
	some bad in [0, -1]
	v := data.cmmc.access_control.violations with input as _ac(bad, 15)
	_has(v, "CMMC AC.L2-3.1.10: Session lock timeout is")
}

test_ac_3_1_10_org_value_of_zero_or_less_is_a_finding if {
	some bad in [0, -1]
	v := data.cmmc.access_control.violations with input as _ac(10, bad)
	_has(v, "CMMC AC.L2-3.1.10: input.org_defined.session_lock_minutes is")
}

# --- IR.L2-3.6.1 plan review interval: the organisation's value, default 365 ---
_ir_full := {"plan_documented": true, "plan_tested": true, "plan_age_days": 200, "incident_tracking_system": true, "reporting_to_dod_required_when_applicable": true, "tabletop_exercise_completed": true}

test_ir_default_interval_applies_when_none_is_supplied if {
	data.cmmc.incident_response.compliant with input as {"cmmc_level": 2, "incident_response": _ir_full}
	old := object.union(_ir_full, {"plan_age_days": 400})
	v := data.cmmc.incident_response.violations with input as {"cmmc_level": 2, "incident_response": old}
	some m in v
	contains(m, "not shown reviewed within 365 days")
	contains(m, "library default, not a figure from 3.6.1")
}

test_ir_org_defined_interval_is_used if {
	inp := {"cmmc_level": 2, "incident_response": _ir_full, "org_defined": {"incident_response_plan_review_days": 180}}
	not data.cmmc.incident_response.compliant with input as inp
	v := data.cmmc.incident_response.violations with input as inp
	some m in v
	contains(m, "not shown reviewed within 180 days")
	contains(m, "organisation-defined")
	data.cmmc.incident_response.compliant with input as object.union(inp, {"org_defined": {"incident_response_plan_review_days": 730}})
}

test_ir_bad_org_defined_interval_fails_closed if {
	some bad in [0, -1, "365", true]
	inp := {"cmmc_level": 2, "incident_response": _ir_full, "org_defined": {"incident_response_plan_review_days": bad}}
	not data.cmmc.incident_response.compliant with input as inp
	v := data.cmmc.incident_response.violations with input as inp
	_has(v, "CMMC IR.L2-3.6.1: evidence missing - input.org_defined.incident_response_plan_review_days")
}

test_ir_negative_plan_age_fails if {
	ir := object.union(_ir_full, {"plan_age_days": -3})
	not data.cmmc.incident_response.compliant with input as {"cmmc_level": 2, "incident_response": ir}
}

test_ir_messages_do_not_attribute_numbers_to_the_practice if {
	v := data.cmmc.incident_response.violations with input as {"cmmc_level": 2, "incident_response": {"plan_documented": true}}
	every m in v {
		not contains(m, "at least annually")
		not contains(m, "authorities within 72 hours")
	}
}
