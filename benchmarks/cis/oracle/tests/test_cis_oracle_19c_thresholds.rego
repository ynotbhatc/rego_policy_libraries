# Thresholds and value checks corrected on 2026-12-07 against CIS Oracle Database 19c Benchmark v2.0.1.
# Each rule: a compliant value, the boundary, a too-weak value, UNLIMITED / the disabling value, a string where
# a number is expected, null, and missing.
package cis.oracle_19c_thresholds_test

import rego.v1

p := data.cis.oracle_19c

param(k, v) := {"oracle": {"init_parameters": {k: v}}}

policy(o) := {"oracle": {"password_policy": o}}

# --- SEC_MAX_FAILED_LOGIN_ATTEMPTS: 1, 2 or 3 (v2.0.1 2.3.7) ----------------------------------------------------

test_ora19_thr_sec_max_failed_logins_one_to_three_passes if {
	every good in [1, 2, 3] {
		p.sec_max_failed_login_attempts_set with input as param("sec_max_failed_login_attempts", good)
	}
}

test_ora19_thr_sec_max_failed_logins_above_three_fails if {
	every bad in [4, 5, 10, 9999] {
		not p.sec_max_failed_login_attempts_set with input as param("sec_max_failed_login_attempts", bad)
	}
}

test_ora19_thr_sec_max_failed_logins_zero_untyped_or_missing_fails if {
	every bad in [0, -1, 2.5, "3", "UNLIMITED", null, true] {
		not p.sec_max_failed_login_attempts_set with input as param("sec_max_failed_login_attempts", bad)
	}
	not p.sec_max_failed_login_attempts_set with input as {"oracle": {"init_parameters": {}}}
}

# --- SEC_PROTOCOL_ERROR_FURTHER_ACTION: (DROP,3) (v2.0.1 2.3.8) -------------------------------------------------

test_ora19_thr_protocol_error_action_drop_3_passes if {
	every good in ["(DROP,3)", "(DROP, 3)", "DROP,3", "drop, 3"] {
		p.sec_protocol_error_further_action_set with input as param("sec_protocol_error_further_action", good)
	}
}

test_ora19_thr_protocol_error_action_other_values_fail if {
	every bad in ["CONTINUE", "DROP", "DELAY", "(DELAY,3)", "(DROP,10)", "", null, 3] {
		not p.sec_protocol_error_further_action_set with input as param("sec_protocol_error_further_action", bad)
	}
	not p.sec_protocol_error_further_action_set with input as {"oracle": {"init_parameters": {}}}
}

# --- FAILED_LOGIN_ATTEMPTS <= 5, PASSWORD_LOCK_TIME >= 1 (v2.0.1 3.1, 3.2) --------------------------------------

_lockout(attempts, lock) := policy({"failed_login_attempts": attempts, "password_lock_time": lock})

test_ora19_thr_lockout_within_the_limits_passes if {
	p.account_lockout_enforced with input as _lockout(5, 1)
	p.account_lockout_enforced with input as _lockout(3, 1)
	p.account_lockout_enforced with input as _lockout(1, 30)
}

test_ora19_thr_lockout_lock_time_unlimited_passes if {
	p.account_lockout_enforced with input as _lockout(5, "UNLIMITED")
	p.account_lockout_enforced with input as _lockout(5, " unlimited ")
}

test_ora19_thr_lockout_attempts_above_five_or_unlimited_fails if {
	every bad in [6, 10, 9999, "UNLIMITED", "DEFAULT", 0, -1, "5", null] {
		not p.account_lockout_enforced with input as _lockout(bad, 1)
	}
	not p.account_lockout_enforced with input as policy({"password_lock_time": 1})
}

test_ora19_thr_lockout_lock_time_under_a_day_or_unresolved_fails if {
	every bad in [0, 0.5, -1, "DEFAULT", "1", "", null] {
		not p.account_lockout_enforced with input as _lockout(5, bad)
	}
	not p.account_lockout_enforced with input as policy({"failed_login_attempts": 5})
	not p.account_lockout_enforced with input as {"oracle": {}}
}

# --- PASSWORD_LIFE_TIME + PASSWORD_GRACE_TIME <= 365 (v2.0.1 3.3) ------------------------------------------------

_life(life, grace) := policy({"password_life_time": life, "password_grace_time": grace})

test_ora19_thr_life_plus_grace_within_a_year_passes if {
	every c in [[90, 7], [180, 7], [360, 5], [365, 0], [1, 364]] {
		p.password_expiration_enforced with input as _life(c[0], c[1])
		p.password_grace_period_limited with input as _life(c[0], c[1])
	}
}

test_ora19_thr_life_plus_grace_over_a_year_fails if {
	every c in [[365, 1], [360, 6], [366, 0], [180, 186], [9999, 0]] {
		not p.password_expiration_enforced with input as _life(c[0], c[1])
		not p.password_grace_period_limited with input as _life(c[0], c[1])
	}
}

test_ora19_thr_life_or_grace_unlimited_fails if {
	every c in [["UNLIMITED", 7], [90, "UNLIMITED"], ["UNLIMITED", "UNLIMITED"]] {
		not p.password_expiration_enforced with input as _life(c[0], c[1])
		not p.password_grace_period_limited with input as _life(c[0], c[1])
	}
}

test_ora19_thr_life_or_grace_untyped_or_missing_fails if {
	every c in [["90", 7], [90, "7"], ["DEFAULT", 7], [90, "DEFAULT"], [null, 7], [90, null], [0, 7], [-1, 7], [90, -1]] {
		not p.password_expiration_enforced with input as _life(c[0], c[1])
		not p.password_grace_period_limited with input as _life(c[0], c[1])
	}
	not p.password_expiration_enforced with input as policy({"password_life_time": 90})
	not p.password_grace_period_limited with input as policy({"password_grace_time": 7})
	not p.password_expiration_enforced with input as {"oracle": {}}
}

# --- PASSWORD_REUSE_MAX is UNLIMITED (v2.0.1 3.4) ---------------------------------------------------------------

_reuse(max, days) := policy({"password_reuse_max": max, "password_reuse_time": days})

test_ora19_thr_reuse_max_unlimited_passes if {
	p.password_reuse_limited with input as _reuse("UNLIMITED", 365)
	p.password_reuse_limited with input as _reuse("UNLIMITED", "UNLIMITED")
	p.password_reuse_limited with input as _reuse("unlimited", 400)
}

test_ora19_thr_reuse_max_a_count_fails if {
	every bad in [5, 20, 9998, 0, "DEFAULT", "20", null] {
		not p.password_reuse_limited with input as _reuse(bad, 365)
	}
	not p.password_reuse_limited with input as policy({"password_reuse_time": 365})
}

test_ora19_thr_reuse_time_under_a_year_or_untyped_fails if {
	every bad in [364, 90, 0, "365", "DEFAULT", null] {
		not p.password_reuse_limited with input as _reuse("UNLIMITED", bad)
	}
	not p.password_reuse_limited with input as policy({"password_reuse_max": "UNLIMITED"})
}

# --- resource limits: UNLIMITED and DEFAULT are not numbers -----------------------------------------------------

test_ora19_thr_resource_limits_unlimited_or_default_fail if {
	ok := {"oracle": {"resource_limits": {"idle_time": 60, "connect_time": 480, "sessions_per_user": 5}}}
	p.idle_time_limits_enforced with input as ok
	p.connect_time_limits_enforced with input as ok
	p.concurrent_session_limits_enforced with input as ok
	every bad in ["UNLIMITED", "DEFAULT", "60", 0, null] {
		b := {"oracle": {"resource_limits": {"idle_time": bad, "connect_time": bad, "sessions_per_user": bad}}}
		not p.idle_time_limits_enforced with input as b
		not p.connect_time_limits_enforced with input as b
		not p.concurrent_session_limits_enforced with input as b
	}
	over := {"oracle": {"resource_limits": {"idle_time": 61, "connect_time": 481, "sessions_per_user": 6}}}
	not p.idle_time_limits_enforced with input as over
	not p.connect_time_limits_enforced with input as over
	not p.concurrent_session_limits_enforced with input as over
}

# --- timeouts and rate limit: 0 switches the control off --------------------------------------------------------

_timeouts(inbound, expire) := {"oracle": {"sqlnet_config": {"inbound_connect_timeout": inbound, "expire_time": expire}}}

test_ora19_thr_connection_timeouts_bounds if {
	p.connection_timeout_configured with input as _timeouts(60, 10)
	p.connection_timeout_configured with input as _timeouts(1, 1)
	every bad in [0, 61, -1, "60", null] {
		not p.connection_timeout_configured with input as _timeouts(bad, 10)
	}
	every bad in [0, 11, -1, "10", null] {
		not p.connection_timeout_configured with input as _timeouts(60, bad)
	}
	not p.connection_timeout_configured with input as {"oracle": {"sqlnet_config": {"expire_time": 10}}}
}

_rate(n) := {"oracle": {"connection_rate_limiting": {"enabled": true, "max_connections_per_second": n}}}

test_ora19_thr_connection_rate_limit_bounds if {
	p.connection_rate_limiting_configured with input as _rate(10)
	p.connection_rate_limiting_configured with input as _rate(1)
	every bad in [0, 11, -1, "10", null] {
		not p.connection_rate_limiting_configured with input as _rate(bad)
	}
	not p.connection_rate_limiting_configured with input as {"oracle": {"connection_rate_limiting": {"enabled": true}}}
}

# --- values that passed when they were null ---------------------------------------------------------------------

test_ora19_thr_listener_port_must_be_a_number_other_than_the_default if {
	p.listener_not_default_port with input as {"oracle": {"listener": {"port": 1522}}}
	every bad in [1521, "1521", "1522", null] {
		not p.listener_not_default_port with input as {"oracle": {"listener": {"port": bad}}}
	}
	not p.listener_not_default_port with input as {"oracle": {"listener": {}}}
}

test_ora19_thr_listener_uid_must_be_a_number_other_than_root if {
	p.listener_non_privileged_user with input as {"oracle": {"listener_process": {"user": "oracle", "effective_uid": 54321}}}
	every bad in [0, "54321", null] {
		not p.listener_non_privileged_user with input as {"oracle": {"listener_process": {"user": "oracle", "effective_uid": bad}}}
	}
	not p.listener_non_privileged_user with input as {"oracle": {"listener_process": {"user": "oracle"}}}
}

test_ora19_thr_null_strings_do_not_pass if {
	p.sqlnet_gssapi_service_correct with input as {"oracle": {"sqlnet_config": {"authentication_gssapi_service": "oracle"}}}
	p.listener_ssl_configured with input as {"oracle": {"ssl_config": {"listener_ssl_enabled": true, "ssl_cert_configured": true, "ssl_cipher_suites": "TLS_AES_256_GCM_SHA384"}}}
	p.external_procedures_secured with input as {"oracle": {"external_procedures": {"enabled": true, "secured": true, "user": "extproc"}}}
	every bad in [null, "", 0] {
		not p.sqlnet_gssapi_service_correct with input as {"oracle": {"sqlnet_config": {"authentication_gssapi_service": bad}}}
		not p.listener_ssl_configured with input as {"oracle": {"ssl_config": {"listener_ssl_enabled": true, "ssl_cert_configured": true, "ssl_cipher_suites": bad}}}
		not p.external_procedures_secured with input as {"oracle": {"external_procedures": {"enabled": true, "secured": true, "user": bad}}}
		not p.sqlnet_crypto_seed_configured with input as {"oracle": {"sqlnet_config": {"crypto_seed": bad}}}
	}
	not p.external_procedures_secured with input as {"oracle": {"external_procedures": {"enabled": true, "secured": true, "user": "oracle"}}}
}

test_ora19_thr_public_synonym_without_a_review_flag_fails if {
	p.synonyms_used_appropriately with input as {"oracle": {"synonyms": [{"type": "PUBLIC", "security_reviewed": true}, {"type": "PRIVATE"}]}}
	every bad in [false, null, "true"] {
		not p.synonyms_used_appropriately with input as {"oracle": {"synonyms": [{"type": "PUBLIC", "security_reviewed": bad}]}}
	}
	not p.synonyms_used_appropriately with input as {"oracle": {"synonyms": [{"type": "PUBLIC"}]}}
}

# --- evidence: lists and rows -----------------------------------------------------------------------------------

_lists := {
	"data_files": "1.5", "processes": "1.7", "default_accounts": "1.13", "schemas": "1.14", "database_links": "1.15",
	"fga_policies": "3.13", "sensitive_tables": "3.13", "users": "4.2", "accounts": "4.3",
	"authentication_methods": "4.10", "application_accounts": "4.11", "shared_accounts": "4.24", "roles": "5.1",
	"user_roles": "5.2", "custom_admin_roles": "5.4", "public_grants": "5.6", "admin_privilege_grants": "5.7",
	"system_privileges": "5.8", "system_privilege_grants": "5.11", "object_privilege_grants": "5.12",
	"admin_option_grants": "5.13", "grant_option_grants": "5.14", "database_link_privileges": "5.17",
	"directory_privileges": "5.18", "java_privileges": "5.19", "external_procedure_privileges": "5.20",
	"application_contexts": "6.2", "synonyms": "6.8",
}

test_ora19_thr_a_list_that_is_not_an_array_is_a_finding if {
	every name, id in _lists {
		every bad in [null, "", {}, 0] {
			vs := p.violations with input as {"oracle": {name: bad}}
			sprintf("%s: evidence invalid — oracle.%s is not a list (got %s)", [id, name, type_name(bad)]) in vs
		}
	}
}

test_ora19_thr_empty_lists_raise_no_evidence_finding if {
	vs := p.oracle_evidence_violations with input as {"oracle": {name: [] | some name, _ in _lists}}
	count(vs) == 0
	none := p.oracle_evidence_violations with input as {}
	count(none) == 0
}

# [list, field, recommendation, a complete row]
_row_cases := [
	["data_files", "path", "1.5", {"path": "/u01/oradata/a.dbf"}],
	["processes", "user", "1.7", {"user": "oracle"}],
	["default_accounts", "status", "1.13", {"status": "LOCKED", "password_changed": true, "needed": false}],
	["default_accounts", "password_changed", "4.1", {"status": "LOCKED", "password_changed": true, "needed": false}],
	["default_accounts", "needed", "4.4", {"status": "LOCKED", "password_changed": true, "needed": false}],
	["schemas", "name", "1.14", {"name": "APP"}],
	["database_links", "owner", "1.15", {"owner": "APP", "password_stored": false, "encrypted": true}],
	["database_links", "password_stored", "1.15", {"owner": "APP", "password_stored": false, "encrypted": true}],
	["database_links", "encrypted", "1.15", {"owner": "APP", "password_stored": false, "encrypted": true}],
	["fga_policies", "table_name", "3.13", {"table_name": "HR.SALARY"}],
	["users", "username", "4.2", {"username": "APP"}],
	["accounts", "necessary", "4.3", {"necessary": true, "status": "OPEN"}],
	["accounts", "status", "4.3", {"necessary": true, "status": "OPEN"}],
	["application_accounts", "authentication_method", "4.11", {"authentication_method": "KERBEROS"}],
	["roles", "role_name", "5.1", {"role_name": "APP_READ"}],
	["user_roles", "role_name", "5.2", {"role_name": "APP_READ"}],
	["public_grants", "grant_type", "5.6", {"grant_type": "OBJECT"}],
	["admin_privilege_grants", "justified", "5.7", {"justified": true}],
	["system_privileges", "privilege", "5.8", {"privilege": "CREATE SESSION"}],
	["system_privilege_grants", "justified", "5.11", {"justified": true}],
	["object_privilege_grants", "justified", "5.12", {"justified": true}],
	["admin_option_grants", "justified", "5.13", {"justified": true}],
	["grant_option_grants", "justified", "5.14", {"justified": true}],
	["database_link_privileges", "grantee", "5.17", {"grantee": "APP"}],
	["directory_privileges", "grantee", "5.18", {"grantee": "APP"}],
	["java_privileges", "grantee", "5.19", {"grantee": "APP"}],
	["external_procedure_privileges", "grantee", "5.20", {"grantee": "APP"}],
	["synonyms", "type", "6.8", {"type": "PRIVATE"}],
]

test_ora19_thr_complete_rows_raise_no_evidence_finding if {
	every c in _row_cases {
		vs := p.oracle_evidence_violations with input as {"oracle": {c[0]: [c[3]]}}
		count(vs) == 0
	}
}

test_ora19_thr_a_row_without_its_field_is_a_finding if {
	every c in _row_cases {
		vs := p.violations with input as {"oracle": {c[0]: [object.remove(c[3], [c[1]])]}}
		sprintf("%s: evidence missing — oracle.%s[0].%s not collected", [c[2], c[0], c[1]]) in vs
		nulled := p.violations with input as {"oracle": {c[0]: [object.union(c[3], {c[1]: null})]}}
		sprintf("%s: evidence missing — oracle.%s[0].%s not collected", [c[2], c[0], c[1]]) in nulled
	}
}

test_ora19_thr_a_row_field_of_the_wrong_type_is_a_finding if {
	every c in _row_cases {
		vs := p.oracle_evidence_violations with input as {"oracle": {c[0]: [object.union(c[3], {c[1]: 7})]}}
		some v in vs
		startswith(v, sprintf("%s: evidence missing — oracle.%s[0].%s is not a ", [c[2], c[0], c[1]]))
		endswith(v, "(got number)")
	}
}

test_ora19_thr_a_row_that_is_not_an_object_is_a_finding if {
	vs := p.violations with input as {"oracle": {"users": ["SCOTT"], "sensitive_tables": [{"name": "HR.SALARY"}]}}
	"4.2: evidence invalid — oracle.users[0] is not an object (got string)" in vs
	"3.13: evidence invalid — oracle.sensitive_tables[0] is not a string (got object)" in vs
}

# the case that used to pass: an unjustified-grant check over rows that carry no `justified` flag
test_ora19_thr_grant_rows_without_a_justification_no_longer_pass_silently if {
	inp := {"oracle": {"admin_privilege_grants": [{"grantee": "APP", "privilege": "SYSDBA"}]}}
	p.admin_privileges_granted_appropriately with input as inp
	"5.7: evidence missing — oracle.admin_privilege_grants[0].justified not collected" in p.violations with input as inp
	not p.compliant with input as inp
}

# --- nothing passes without evidence ----------------------------------------------------------------------------

test_ora19_thr_every_control_fails_on_empty_null_or_untyped_input if {
	every inp in [{}, {"oracle": {}}, {"oracle": null}, {"oracle": "x"}, {"oracle": []}] {
		r := p.compliance_report with input as inp
		r.violations_count >= r.total_controls
		r.compliant == false
		every _, sec in r.sections {
			sec.violations == sec.controls
		}
	}
}
