package corporate.access.control_test

import rego.v1

import data.corporate.access.control as c

# Validation 2026-10-17.

now_rfc := time.format([time.now_ns(), "UTC", "2006-01-02T15:04:05Z07:00"])

test_missing_job_function_is_excessive if {
	u := {"u1": {"id": "u1", "status": "active", "roles": [{"name": "system_admin"}]}}
	not c.roles_follow_least_privilege with input as {"users": u}
	v := c.rbac_violations with input as {"users": u}
	count(v) == 1
}

test_matching_job_function_is_not_excessive if {
	u := {"u1": {"id": "u1", "status": "active", "roles": [{"name": "developer"}], "job_function": "developer"}}
	c.roles_follow_least_privilege with input as {"users": u}
}

test_separated_financial_process_passes if {
	p := {"name": "close", "criticality_level": "normal", "participants": [{"user_id": "a", "role": "preparer"}, {"user_id": "b", "role": "approver"}]}
	c.financial_process_separation with input as {"financial_processes": [p]}
}

test_same_person_preparer_and_approver_fails if {
	p := {"name": "close", "criticality_level": "normal", "participants": [{"user_id": "a", "role": "preparer"}, {"user_id": "a", "role": "approver"}]}
	not c.financial_process_separation with input as {"financial_processes": [p]}
}

test_separated_it_process_passes if {
	p := {"name": "rel", "environment": "production", "participants": [{"user_id": "d", "role": "developer"}, {"user_id": "e", "role": "deployer"}, {"user_id": "f", "role": "approver"}]}
	c.it_process_separation with input as {"it_processes": [p]}
}

test_developer_deploying_to_production_fails if {
	p := {"name": "rel", "environment": "production", "participants": [{"user_id": "d", "role": "developer"}, {"user_id": "d", "role": "deployer"}]}
	not c.it_process_separation with input as {"it_processes": [p]}
}

test_missing_access_review_is_overdue if {
	u := {"u1": {"id": "u1", "status": "active", "roles": []}}
	not c.account_maintenance_performed with input as {"users": u}
}

test_iso_old_access_review_is_overdue if {
	u := {"u1": {"id": "u1", "status": "active", "roles": [], "last_access_review": "2019-01-01T00:00:00Z"}}
	not c.account_maintenance_performed with input as {"users": u}
}

test_recent_iso_access_review_ok if {
	u := {"u1": {"id": "u1", "status": "active", "roles": [], "last_access_review": now_rfc}}
	c.account_maintenance_performed with input as {"users": u}
}

test_sox_only_financial_users_in_scope if {
	users := {
		"f": {"id": "f", "system_access": ["financial_reporting"], "quarterly_access_review": true},
		"n": {"id": "n", "system_access": ["wiki"]},
	}
	c.sox_access_control_compliant with input as {"users": users} with c.access_control_compliant as true with c.segregation_of_duties_enforced as true
}

test_sox_financial_user_without_review_fails if {
	users := {"f": {"id": "f", "system_access": ["financial_reporting"], "quarterly_access_review": false}}
	not c.sox_access_control_compliant with input as {"users": users} with c.access_control_compliant as true with c.segregation_of_duties_enforced as true
}

test_pci_only_cardholder_users_in_scope if {
	users := {
		"c": {"id": "c", "data_access": ["cardholder_data"], "mfa_enabled": true, "unique_user_id": true},
		"n": {"id": "n", "data_access": ["wiki"]},
	}
	c.pci_dss_access_control_compliant with input as {"users": users} with c.access_control_compliant as true
}

test_unknown_manager_is_orphan if {
	users := {"u1": {"id": "u1", "status": "active", "manager_id": "M-999"}}
	not c.orphaned_accounts_managed with input as {"users": users}
}

test_known_active_manager_not_orphan if {
	users := {
		"u1": {"id": "u1", "status": "active", "manager_id": "m1"},
		"m1": {"id": "m1", "status": "active", "manager_id": "m1"},
	}
	c.orphaned_accounts_managed with input as {"users": users}
}

test_score_not_zeroed_by_undefined_check if {
	# One failing roll-up (the unmanaged privileged user breaks mfa) must not zero the score.
	u := {"p": {"id": "p", "status": "active", "roles": [{"name": "root"}], "job_function": "admin"}}
	c.access_control_score > 0 with input as {"users": u}
	c.access_control_score < 100 with input as {"users": u}
}

test_no_users_not_compliant if {
	not c.access_control_compliant with input as {}
}

# ── Threshold review 2026-12-04, G9 and G10 ──────────────────────────────────────────────────────────────
# G9: a failed-attempts threshold of 0 ("never lock out") or below passed `<= 5`; an MFA session timeout of 0
# ("no timeout") passed `<= 480`.
_login(threshold) := {"systems": [{"login_monitoring": {"enabled": true, "failed_attempts_threshold": threshold, "lockout_duration": 30}}]}

test_g9_lockout_threshold_zero_or_negative_fails if {
	every bad in [0, -1, 6, "5", null, true] {
		not c.login_monitoring_configured with input as _login(bad)
	}
}

test_g9_lockout_threshold_one_to_five_passes if {
	every ok in [1, 3, 5] {
		c.login_monitoring_configured with input as _login(ok)
	}
}

_mfa_policy(minutes) := {"mfa_policy": {"enforcement_mode": "enforced", "bypass_allowed": false, "session_timeout_minutes": minutes}}

test_g9_mfa_session_timeout_zero_or_negative_fails if {
	every bad in [0, -30, 481, "60", null] {
		not c.mfa_policy_enforced with input as _mfa_policy(bad)
	}
}

test_g9_mfa_session_timeout_in_range_passes if {
	every ok in [1, 60, 480] {
		c.mfa_policy_enforced with input as _mfa_policy(ok)
	}
}

# G10: a user with MFA on and no mfa_methods on record was skipped, and the check passed.
test_g10_mfa_user_without_methods_on_record_fails if {
	not c.mfa_backup_methods_configured with input as {"users": [{"mfa_enabled": true}]}
	every bad in [null, "totp,sms", 2, {"a": 1, "b": 2}, [], ["totp"]] {
		not c.mfa_backup_methods_configured with input as {"users": [{"mfa_enabled": true, "mfa_methods": bad}]}
	}
}

test_g10_mfa_user_with_two_methods_passes if {
	c.mfa_backup_methods_configured with input as {"users": [{"mfa_enabled": true, "mfa_methods": ["totp", "fido2"]}, {"mfa_enabled": false}]}
}

# Validation 2026-12-25: input.users as a list of rows. A user id indexed a list, so privileged sessions were never
# judged and every account with a manager was orphaned.
_list_users := [
	{"id": "u1", "status": "active", "manager_id": "m1", "roles": [{"name": "system_admin"}]},
	{"id": "u2", "status": "active", "manager_id": "m1", "roles": [{"name": "viewer"}]},
	{"id": "m1", "status": "active", "manager_id": "u1", "roles": [{"name": "viewer"}]},
]

_monitored := {"enabled": true, "recording": true, "real_time_alerts": true, "activity_logging": true}

test_list_users_privileged_session_is_judged if {
	not c.privileged_sessions_monitored with input as {"users": _list_users, "active_sessions": [{"user_id": "u1", "monitoring": {"enabled": false}}]}
	c.privileged_sessions_monitored with input as {"users": _list_users, "active_sessions": [{"user_id": "u1", "monitoring": _monitored}]}
	c.privileged_sessions_monitored with input as {"users": _list_users, "active_sessions": [{"user_id": "u2", "monitoring": {"enabled": false}}]}
	not c.privileged_sessions_monitored with input as {"users": _list_users, "active_sessions": [{"user_id": "nobody", "monitoring": {"enabled": false}}]}
}

test_list_users_with_active_manager_are_not_orphaned if {
	c.orphaned_accounts_managed with input as {"users": _list_users}
	inactive := json.patch(_list_users, [{"op": "replace", "path": "/2/status", "value": "terminated"}])
	not c.orphaned_accounts_managed with input as {"users": inactive}
	unknown := json.patch(_list_users, [{"op": "replace", "path": "/1/manager_id", "value": "ghost"}])
	not c.orphaned_accounts_managed with input as {"users": unknown}
}

test_object_users_still_looked_up_by_key if {
	keyed := {"u1": _list_users[0], "u2": _list_users[1], "m1": _list_users[2]}
	c.orphaned_accounts_managed with input as {"users": keyed}
	not c.privileged_sessions_monitored with input as {"users": keyed, "active_sessions": [{"user_id": "u1", "monitoring": {"enabled": false}}]}
}
