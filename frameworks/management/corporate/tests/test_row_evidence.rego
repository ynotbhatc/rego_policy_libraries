package corporate.row_evidence_test

import rego.v1

import data.corporate.access.control as ac
import data.corporate.backup
import data.corporate.environment.controls as env

# Review of 2026-12-16, defect 14. A user, system or vendor row without the fields the checks read was not judged
# and not reported: with {"systems": [{}], "users": [{}], "backup_vendors": []} rbac_implemented,
# segregation_of_duties_enforced and account_lifecycle_managed were true, and backup_compliant was false with no
# finding in backup_violations.

review_input := {"systems": [{}], "users": [{}], "backup_vendors": []}

now_rfc := time.format([time.now_ns(), "UTC", "2006-01-02T15:04:05Z07:00"])

_row_fields(vs, row) := {v.field | some v in vs; v.type == "evidence_missing"; object.get(v, "row", "") == row}

# ── fixtures that pass every part of each module ──
role(name) := {"name": name, "business_justification": "job", "approved_by": "m1", "approval_date": now_rfc, "risk_level": "low"}

user(id, job, role_name) := {
	"id": id, "status": "active", "employment_status": "employed", "job_function": job, "roles": [role(role_name)],
	"mfa_enabled": true, "mfa_methods": ["totp", "security_key"], "manager_id": "m1", "last_access_review": now_rfc,
	"provisioning": {"manager_approval": true, "hr_verification": true, "security_clearance_verified": true, "access_request_documented": true},
}

ac_system := {
	"id": "s1", "sensitivity_level": "internal",
	"login_monitoring": {"enabled": true, "failed_attempts_threshold": 5, "lockout_duration": 30},
	"privilege_monitoring": {"enabled": true, "sudo_logging": true, "admin_activity_monitoring": true},
}

ac_good := {
	"users": {"u1": user("u1", "developer", "developer"), "m1": user("m1", "manager", "manager")},
	"role_definitions": {"developer": {"documented": true}, "manager": {"documented": true}},
	"systems": [ac_system],
	"emergency_access": [],
	"access_monitoring": {
		"alert_rules": [],
		"behavioral_analysis": {"enabled": true},
		"geolocation_monitoring": {"enabled": true},
		"time_based_analysis": {"enabled": true},
	},
	"mfa_policy": {"enforcement_mode": "enforced", "bypass_allowed": false, "session_timeout_minutes": 60},
}

backup_system := {
	"id": "s1", "name": "Ledger", "criticality_level": "critical", "data_types": ["operational"],
	"backup_config": {
		"schedule": "0 2 * * *", "frequency": "daily", "backup_window": {"duration_hours": 2},
		"retention_policy": {"years": 3}, "automated_deletion": {"enabled": true},
		"last_restore_test": now_rfc, "test_success_rate": 99, "test_documentation": {"complete": true},
		"encryption": {"enabled": true},
		"access_controls": {"rbac_enabled": true, "mfa_required": true, "authorized_users": ["a", "b"]},
		"immutable_storage": {"enabled": true}, "integrity_verification": {"enabled": true},
		"offsite": {"distance_km": 600, "encryption_in_transit": true},
	},
	"recovery_config": {"rto_hours": 4, "rpo_hours": 1, "procedures_documented": true, "last_dr_test": now_rfc},
}

backup_vendor := {"name": "Vault Co", "certifications": ["SOC 2"], "sla": {"availability": 99.99}, "contract": {"data_residency_compliant": true}}

backup_good := {"systems": [backup_system], "backup_vendors": [backup_vendor]}

environment(vlan, host, shared) := {
	"network": {"vlan_id": vlan},
	"infrastructure": {"shared": shared, "dedicated_hosts": true, "hosts": [host]},
	"data_sources": [],
	"deployment": {"automated": true, "pipeline": {"source_control_integration": true, "automated_testing": true}},
	"monitoring": {
		"availability_monitoring": true, "performance_monitoring": true, "security_monitoring": true,
		"compliance_monitoring": true, "alert_escalation": true, "sla_monitoring": true,
	},
	"security_monitoring": {"access_logging": true, "change_detection": true, "anomaly_detection": true},
	"compliance_monitoring": {"policy_violations": true, "access_reviews": true, "audit_logging": true},
	"incident_response": {"procedures_documented": true, "contact_list_current": true, "escalation_matrix": true, "last_test_date": time.now_ns()},
}

env_good := {
	"environments": {"development": environment(10, "d1", true), "qa": environment(20, "q1", true), "production": environment(30, "p1", false)},
	"data_flows": [],
	"deployments": [],
	"users": [{"id": "u1", "environment_access": {"development": {"authorized": true, "roles": ["developer"]}}}],
}

# ── the complete rows pass, with no finding ──
test_complete_rows_are_compliant_with_no_finding if {
	ac.access_control_compliant with input as ac_good
	count(ac.access_control_violations) == 0 with input as ac_good
	backup.backup_compliant with input as backup_good
	count(backup.backup_violations) == 0 with input as backup_good
	env.environment_controls_compliant with input as env_good
	count(env.environment_violations) == 0 with input as env_good
}

# ── access control ──
test_access_control_empty_user_row_passes_nothing if {
	ac.rbac_implemented == false with input as review_input
	ac.segregation_of_duties_enforced == false with input as review_input
	ac.account_lifecycle_managed == false with input as review_input
	ac.privileged_access_managed == false with input as review_input
	ac.mfa_requirements_met == false with input as review_input
	ac.access_control_compliant == false with input as review_input
	every leaf in [
		ac.all_users_have_roles, ac.roles_follow_least_privilege, ac.role_definitions_documented,
		ac.role_assignments_justified, ac.privileged_accounts_identified, ac.privileged_access_controls_enforced,
		ac.conflicting_roles_prevented, ac.account_provisioning_controlled, ac.account_maintenance_performed,
		ac.account_deprovisioning_timely, ac.orphaned_accounts_managed, ac.privileged_users_have_mfa,
		ac.sensitive_systems_require_mfa, ac.mfa_backup_methods_configured,
	] {
		leaf == false
	} with input as review_input
}

test_access_control_empty_rows_are_named_with_their_missing_fields if {
	vs := ac.access_control_violations with input as review_input
	_row_fields(vs, "input.users[0]") == {"id", "status", "employment_status", "roles", "mfa_enabled"}
	_row_fields(vs, "input.systems[0]") == {"id", "login_monitoring", "privilege_monitoring", "sensitivity_level"}
	some v in vs
	v.type == "access_monitoring"
	v.system_id == "<row 0, id not collected>"
}

test_access_control_one_missing_field_fails_the_checks_that_read_it if {
	doc := json.remove(ac_good, ["/users/u1/employment_status"])
	vs := ac.access_control_violations with input as doc
	_row_fields(vs, "input.users[u1]") == {"employment_status"}
	ac.account_deprovisioning_timely == false with input as doc
	ac.account_lifecycle_managed == false with input as doc
	ac.rbac_implemented with input as doc
	ac.access_control_compliant == false with input as doc
}

test_access_control_role_without_a_name_is_a_row_finding if {
	doc := json.patch(ac_good, [{"op": "add", "path": "/users/u1/roles/-", "value": {"permissions": []}}])
	vs := ac.access_control_violations with input as doc
	"roles[1].name" in _row_fields(vs, "input.users[u1]")
	ac.privileged_accounts_identified == false with input as doc
}

# a row keyed by id needs no id field, and its findings carry the key
test_access_control_keyed_row_is_named_by_its_key if {
	doc := json.patch(json.remove(ac_good, ["/users/u1/id"]), [{"op": "replace", "path": "/users/u1/job_function", "value": "auditor"}])
	vs := ac.access_control_violations with input as doc
	_row_fields(vs, "input.users[u1]") == set()
	some v in vs
	v.type == "excessive_permissions"
	v.user_id == "u1"
}

# a terminated user who is still active had no finding when the row carried no id
test_access_control_finding_survives_a_missing_id if {
	u := object.union(object.remove(user("x", "developer", "developer"), ["id"]), {"employment_status": "terminated"})
	doc := object.union(ac_good, {"users": [u]})
	vs := ac.lifecycle_violations with input as doc
	count([v | some v in vs; v.type == "account_deprovisioning"; v.user_id == "<row 0, id not collected>"]) == 1
}

test_access_monitoring_needs_systems if {
	doc := object.union(ac_good, {"systems": []})
	ac.access_monitoring_enabled == false with input as doc
	ac.access_control_compliant == false with input as doc
}

test_process_row_without_participants_is_not_separated if {
	ac.financial_process_separation == false with input as {"financial_processes": [{}]}
	ac.it_process_separation == false with input as {"it_processes": [{}]}
	ac.financial_process_separation with input as {"financial_processes": [{"name": "close", "participants": [{"user_id": "a", "role": "preparer"}, {"user_id": "b", "role": "approver"}]}]}
}

# ── backup ──
test_backup_empty_system_row_has_findings if {
	backup.backup_compliant == false with input as review_input
	vs := backup.backup_violations with input as review_input
	count(vs) > 0
	_row_fields(vs, "input.systems[0]") == {"id", "criticality_level", "data_types", "backup_config", "recovery_config"}
	{v.type | some v in vs} & {"backup_schedule", "retention_policy", "backup_testing", "disaster_recovery", "backup_security"} == {"backup_schedule", "retention_policy", "backup_testing", "disaster_recovery", "backup_security"}
	every v in vs {
		object.get(v, "system_id", "<row 0, id not collected>") == "<row 0, id not collected>"
	}
}

test_backup_row_without_criticality_is_not_judged_as_met if {
	backup.immutable_storage_configured == false with input as review_input
	backup.geographic_separation_adequate == false with input as review_input
	doc := {"systems": [object.remove(backup_system, ["criticality_level"])], "backup_vendors": [backup_vendor]}
	backup.immutable_storage_configured == false with input as doc
	_row_fields(backup.backup_violations, "input.systems[0]") == {"criticality_level"} with input as doc
	backup.immutable_storage_configured with input as backup_good
	backup.geographic_separation_adequate with input as backup_good
}

test_backup_vendor_row_is_reported if {
	doc := object.union(backup_good, {"backup_vendors": [{}, {"name": "Cheap Tapes", "certifications": [], "sla": {"availability": 90}, "contract": {"data_residency_compliant": true}}]})
	backup.offsite_vendor_compliant == false with input as doc
	vs := backup.backup_violations with input as doc
	_row_fields(vs, "input.backup_vendors[0]") == {"certifications", "sla", "contract"}
	_row_fields(vs, "input.backup_vendors[1]") == set()
	{v.vendor | some v in vs; v.type == "offsite_vendor"} == {"<row 0, id not collected>", "Cheap Tapes"}
}

# a failing check that has no per-system finding (the backup window) is still reported
test_backup_failed_check_without_a_per_item_finding_is_named if {
	doc := json.patch(backup_good, [{"op": "replace", "path": "/systems/0/backup_config/backup_window/duration_hours", "value": 9}])
	backup.backup_compliant == false with input as doc
	vs := backup.backup_violations with input as doc
	count(vs) == 1
	vs[0].type == "control_not_met"
	vs[0].control == "backup_schedule_compliant"
	vs[0].failed_checks == ["backup_windows_appropriate"]
}

# ── environment controls ──
test_environment_empty_user_row_passes_nothing if {
	env.access_segregation_compliant == false with input as review_input
	every leaf in [env.role_based_access_enforced, env.segregation_of_duties_maintained, env.privileged_access_controlled, env.temporary_access_managed] {
		leaf == false
	} with input as review_input
	_row_fields(env.environment_violations, "input.users[0]") == {"id", "environment_access"} with input as review_input
}

# a user with unauthorized production access and no id made no finding object, so the check held
test_environment_inappropriate_access_survives_a_missing_id if {
	doc := object.union(env_good, {"users": [{"environment_access": {"production": {"authorized": false, "roles": ["production_admin"]}}}]})
	env.role_based_access_enforced == false with input as doc
	env.privileged_access_controlled == false with input as doc
	vs := env.access_violations with input as doc
	count([v | some v in vs; v.type == "inappropriate_access"; v.user_id == "<row 0, id not collected>"]) == 1
}

test_environment_user_with_no_access_is_complete if {
	doc := object.union(env_good, {"users": [{"id": "u2", "environment_access": {}}]})
	env.environment_controls_compliant with input as doc
}

# ── a verdict that is false always has a finding ──
_ac_cases := array.concat(
	[json.remove(ac_good, [sprintf("/%s", [k])]) | some k, _ in ac_good],
	[
		review_input, {}, {"users": [{}]}, {"systems": [{}]},
		object.union(ac_good, {"mfa_policy": {"enforcement_mode": "audit"}}),
		object.union(ac_good, {"emergency_access": [{}]}),
		object.union(ac_good, {"approval_workflows": [{}]}),
		object.union(ac_good, {"financial_processes": [{}]}),
		object.union(ac_good, {"access_monitoring": {"alert_rules": [{}]}}),
		object.union(ac_good, {"users": ["u1"]}),
	],
)

test_access_control_not_compliant_always_has_a_finding if {
	every doc in _ac_cases {
		ac.access_control_compliant == false with input as doc
		count(ac.access_control_violations) > 0 with input as doc
	}
}

_backup_cases := array.concat(
	[json.remove(backup_good, [sprintf("/systems/0/backup_config/%s", [k])]) | some k, _ in backup_system.backup_config],
	array.concat(
		[json.remove(backup_good, [sprintf("/systems/0/recovery_config/%s", [k])]) | some k, _ in backup_system.recovery_config],
		[review_input, {}, {"systems": [{}]}, {"systems": [backup_system]}, object.union(backup_good, {"backup_vendors": [{}]}), object.union(backup_good, {"systems": ["s1"]})],
	),
)

test_backup_not_compliant_always_has_a_finding if {
	every doc in _backup_cases {
		backup.backup_compliant == false with input as doc
		count(backup.backup_violations) > 0 with input as doc
	}
}

# (the data sources of production are not read: the checks are on production data in development and qa)
_env_cases := array.concat(
	[json.remove(env_good, [sprintf("/environments/production/%s", [k])]) | some k, _ in env_good.environments.production; k != "data_sources"],
	[
		review_input, {}, {"users": [{}]},
		object.union(env_good, {"data_flows": [{}]}),
		object.union(env_good, {"deployments": [{}]}),
		object.union(env_good, {"users": [{"id": "u1"}]}),
		object.union(env_good, {"users": ["u1"]}),
	],
)

test_environment_not_compliant_always_has_a_finding if {
	every doc in _env_cases {
		env.environment_controls_compliant == false with input as doc
		count(env.environment_violations) > 0 with input as doc
	}
}
