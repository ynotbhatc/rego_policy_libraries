# Thresholds and value checks corrected on 2026-12-07 against CIS Oracle MySQL Enterprise Edition 8.0
# Benchmark v1.5.0. Each rule: a compliant value, the boundary, a too-weak value, the disabling value, a string
# where a number is expected, null, and missing.
package cis.mysql_8_thresholds_test

import rego.v1

p := data.cis.mysql_8

cfg(k, v) := {"mysql": {"config": {k: v}}}

none := {"mysql": {"config": {}}}

# --- password lifetime: 1..365 days (v1.5.0 2.7, 7.4) ---------------------------------------------------------

_lifetime_fields := ["password_expiration", "default_password_lifetime", "password_lifetime"]

_lifetime_true("password_expiration") if p.password_expiration_365_days

_lifetime_true("default_password_lifetime") if p.default_password_lifetime_365

_lifetime_true("password_lifetime") if p.password_lifetime_365

# the lifetime rules that pass on this input
_lifetime_pass(inp) := s if {
	s := {f | some f in _lifetime_fields; _lifetime_true(f)} with input as inp
}

test_mysql8_thr_lifetime_passes_inside_a_year if {
	every f in _lifetime_fields {
		every good in [1, 90, 180, 365] {
			f in _lifetime_pass(cfg(f, good))
		}
	}
}

test_mysql8_thr_lifetime_fails_above_a_year_never_expiring_or_untyped if {
	every f in _lifetime_fields {
		every bad in [366, 9999, 0, -1, "90", "365", null, true] {
			not f in _lifetime_pass(cfg(f, bad))
		}
		not f in _lifetime_pass(none)
	}
}

test_mysql8_thr_password_expiration_enforced_uses_the_same_bound if {
	p.password_expiration_enforced with input as cfg("default_password_lifetime", 365)
	not p.password_expiration_enforced with input as cfg("default_password_lifetime", 366)
	not p.password_expiration_enforced with input as cfg("default_password_lifetime", 0)
	not p.password_expiration_enforced with input as cfg("default_password_lifetime", "365")
	not p.password_expiration_enforced with input as none
}

test_mysql8_thr_lifetime_messages_reach_the_report if {
	vs := p.violations with input as cfg("default_password_lifetime", 0)
	"2.16: 'default_password_lifetime' must be 1 to 365" in vs
	"2.15: Password Expiration must be set and at most 365 Days" in vs
	"4.15: 'password_lifetime' must be 1 to 365" in vs
	ok := p.violations with input as {"mysql": {"config": {"default_password_lifetime": 365, "password_lifetime": 365, "password_expiration": 365}}}
	not "2.16: 'default_password_lifetime' must be 1 to 365" in ok
	not "2.15: Password Expiration must be set and at most 365 Days" in ok
	not "4.15: 'password_lifetime' must be 1 to 365" in ok
}

# --- per-account lifetime ---------------------------------------------------------------------------------------

users(rows) := {"mysql": {"users": rows}}

test_mysql8_thr_account_lifetime_null_or_inside_a_year_passes if {
	p.password_expiration_set with input as users([{"user": "a", "password_lifetime": null}, {"user": "b", "password_lifetime": 365}])
	p.password_lifetime_set with input as users([{"user": "a", "password_lifetime": null}, {"user": "b", "password_lifetime": 1}])
}

test_mysql8_thr_account_lifetime_zero_too_long_untyped_or_missing_fails if {
	every bad in [0, 366, "90", "0", true] {
		not p.password_expiration_set with input as users([{"user": "a", "password_lifetime": bad}])
		not p.password_lifetime_set with input as users([{"user": "a", "password_lifetime": bad}])
	}
	not p.password_expiration_set with input as users([{"user": "a"}])
	not p.password_lifetime_set with input as users([{"user": "a"}])
	not p.password_expiration_set with input as {"mysql": {}}
	not p.password_expiration_set with input as users(null)
	not p.password_lifetime_set with input as users("none")
}

test_mysql8_thr_account_lifetime_root_is_still_exempt_from_the_authentication_check if {
	p.password_lifetime_set with input as users([{"user": "root", "password_lifetime": 0}])
	not p.password_expiration_set with input as users([{"user": "root", "password_lifetime": 0}])
}

# --- password complexity: length 14, policy STRONG (v1.5.0 7.5) ------------------------------------------------

_complexity(length, policy) := {"mysql": {"config": {
	"validate_password_policy": policy, "validate_password_length": length,
	"validate_password_mixed_case_count": 1, "validate_password_number_count": 1,
	"validate_password_special_char_count": 1,
}}}

test_mysql8_thr_password_length_14_or_more_passes if {
	p.password_length_configured with input as cfg("validate_password_length", 14)
	p.password_length_configured with input as cfg("validate_password_length", 20)
	p.password_complexity_configured with input as _complexity(14, "STRONG")
}

test_mysql8_thr_password_length_below_14_fails if {
	every bad in [13, 8, 0, -1, "14", null] {
		not p.password_length_configured with input as cfg("validate_password_length", bad)
		not p.password_complexity_configured with input as _complexity(bad, "STRONG")
	}
	not p.password_length_configured with input as none
}

test_mysql8_thr_password_policy_must_be_strong if {
	p.password_complexity_enabled with input as cfg("validate_password_policy", "STRONG")
	every bad in ["MEDIUM", "LOW", "strong", 2, null] {
		not p.password_complexity_enabled with input as cfg("validate_password_policy", bad)
		not p.password_complexity_configured with input as _complexity(14, bad)
	}
	not p.password_complexity_enabled with input as none
}

test_mysql8_thr_dictionary_file_must_be_a_path if {
	ok := {"mysql": {"config": {"validate_password_check_user_name": "ON", "validate_password_dictionary_file": "/etc/mysql/dictionary.txt"}}}
	p.password_policy_enforced with input as ok
	every bad in ["", "  ", null, 0] {
		not p.password_policy_enforced with input as json.patch(ok, [{"op": "replace", "path": "/mysql/config/validate_password_dictionary_file", "value": bad}])
	}
	not p.password_policy_enforced with input as cfg("validate_password_check_user_name", "ON")
}

# --- account locking per account (v1.5.0 2.18) ------------------------------------------------------------------

_acct(attempts, lock) := users([{"user": "app", "failed_login_attempts": attempts, "password_lock_time": lock}])

test_mysql8_thr_account_locking_at_the_benchmark_value_passes if {
	p.account_locking_configured with input as _acct(12, "UNBOUNDED")
	p.account_locking_configured with input as _acct(12, 1)
	p.account_locking_configured with input as _acct(20, 7)
}

test_mysql8_thr_account_locking_below_12_or_off_fails if {
	every bad in [11, 5, 0, -1, "12", null] {
		not p.account_locking_configured with input as _acct(bad, "UNBOUNDED")
	}
}

test_mysql8_thr_account_locking_needs_a_lock_time_in_days if {
	every bad in [0, -1, 0.5, "1", "3600", "", null] {
		not p.account_locking_configured with input as _acct(12, bad)
	}
}

test_mysql8_thr_account_locking_missing_evidence_fails if {
	not p.account_locking_configured with input as users([{"user": "app"}])
	not p.account_locking_configured with input as users([])
	not p.account_locking_configured with input as users(null)
	not p.account_locking_configured with input as {"mysql": {}}

	# the old server-level fields are no longer evidence
	not p.account_locking_configured with input as {"mysql": {"config": {"failed_login_attempts": 5, "password_lock_time": 3600}}}
}

test_mysql8_thr_account_locking_one_unprotected_account_fails if {
	not p.account_locking_configured with input as users([
		{"user": "app", "failed_login_attempts": 12, "password_lock_time": "UNBOUNDED"},
		{"user": "batch", "failed_login_attempts": 0, "password_lock_time": 0},
	])
}

test_mysql8_thr_account_locking_fields_are_named_when_missing if {
	vs := p.violations with input as users([{"user": "app"}])
	"7.12: evidence missing — mysql.users[0].failed_login_attempts not collected" in vs
	"7.12: evidence missing — mysql.users[0].password_lock_time not collected" in vs
	"7.12: Account Locking must be explicitly configured" in vs
}

# --- connection control (v1.5.0 2.18) ---------------------------------------------------------------------------

_cc(threshold, min_delay, max_delay) := {"mysql": {
	"plugins": [
		{"name": "CONNECTION_CONTROL", "status": "ACTIVE"},
		{"name": "CONNECTION_CONTROL_FAILED_LOGIN_ATTEMPTS", "status": "ACTIVE"},
	],
	"config": {
		"connection_control_failed_connections_threshold": threshold,
		"connection_control_min_connection_delay": min_delay,
		"connection_control_max_connection_delay": max_delay,
	},
}}

test_mysql8_thr_connection_control_at_the_benchmark_values_passes if {
	p.connection_control_plugin_active with input as _cc(5, 60000, 1920000)
	p.connection_control_plugin_active with input as _cc(6, 120000, 2147483647)
}

test_mysql8_thr_connection_control_threshold_below_5_fails if {
	every bad in [4, 3, 0, -1, "5", null] {
		not p.connection_control_plugin_active with input as _cc(bad, 60000, 1920000)
	}
}

test_mysql8_thr_connection_control_min_delay_below_a_minute_fails if {
	every bad in [59999, 1000, 0, "60000", null] {
		not p.connection_control_plugin_active with input as _cc(5, bad, 1920000)
	}
}

test_mysql8_thr_connection_control_max_delay_below_32_minutes_fails if {
	every bad in [1919999, 60000, 0, "1920000", null] {
		not p.connection_control_plugin_active with input as _cc(5, 60000, bad)
	}
}

test_mysql8_thr_connection_control_needs_plugins_and_settings if {
	both := _cc(5, 60000, 1920000)
	not p.connection_control_plugin_active with input as {"mysql": {"plugins": both.mysql.plugins}}
	not p.connection_control_plugin_active with input as {"mysql": {"config": both.mysql.config}}
	not p.connection_control_plugin_active with input as json.patch(both, [{"op": "remove", "path": "/mysql/plugins/1"}])
}

# --- log_error_verbosity is 2 (v1.5.0 6.3) ----------------------------------------------------------------------

test_mysql8_thr_log_error_verbosity_two_only if {
	p.log_error_verbosity_adequate with input as cfg("log_error_verbosity", 2)
	every bad in [1, 3, 0, "2", null] {
		not p.log_error_verbosity_adequate with input as cfg("log_error_verbosity", bad)
	}
	not p.log_error_verbosity_adequate with input as none
}

# --- secure_file_priv (v1.5.0 4.8) ------------------------------------------------------------------------------

test_mysql8_thr_secure_file_priv_path_or_null_string_passes if {
	p.secure_file_priv_set with input as cfg("secure_file_priv", "/var/lib/mysql-files/")
	p.secure_file_priv_set with input as cfg("secure_file_priv", "NULL")
}

test_mysql8_thr_secure_file_priv_empty_or_uncollected_fails if {
	every bad in ["", " ", null, 0, false] {
		not p.secure_file_priv_set with input as cfg("secure_file_priv", bad)
	}
	not p.secure_file_priv_set with input as none
}

# --- TLS versions (v1.5.0 2.15) ---------------------------------------------------------------------------------

test_mysql8_thr_tls_only_1_2_and_1_3 if {
	p.tls_version_secure with input as cfg("tls_version", "TLSv1.3")
	p.tls_version_secure with input as cfg("tls_version", "TLSv1.2,TLSv1.3")
	every bad in ["TLSv1,TLSv1.1,TLSv1.2,TLSv1.3", "TLSv1.1,TLSv1.2", "TLSv1", "", ",", null, 1.2, ["TLSv1.3"]] {
		not p.tls_version_secure with input as cfg("tls_version", bad)
	}
	not p.tls_version_secure with input as none
}

# --- file modes (v1.5.0 3.1 to 3.8) -----------------------------------------------------------------------------

perm(name, owner, mode) := {"mysql": {"file_permissions": {name: {"owner": owner, "group": "mysql", "mode": mode}}}}

_perm_true("datadir") if p.datadir_permissions_correct

_perm_true("log_bin_basename") if p.log_bin_permissions_correct

_perm_true("log_error") if p.log_error_permissions_correct

_perm_true("slow_query_log") if p.slow_query_log_permissions_correct

_perm_true("relay_log_basename") if p.relay_log_permissions_correct

_perm_true("general_log_file") if p.general_log_permissions_correct

_perm_true("ssl_key") if p.ssl_key_permissions_correct

_perm_true("plugin_dir") if p.plugin_dir_permissions_correct

# the permission rules that pass on this input
_perm_pass(inp) := s if {
	s := {c[0] | some c in _perm_cases; _perm_true(c[0])} with input as inp
}

# [file, limit, a stricter mode that passes, modes that grant more and fail]
_perm_cases := [
	["datadir", "750", "700", ["751", "755", "770"]],
	["log_bin_basename", "660", "640", ["664", "661", "666"]],
	["log_error", "600", "400", ["660", "640", "604"]],
	["slow_query_log", "660", "600", ["664", "670"]],
	["relay_log_basename", "660", "600", ["664", "662"]],
	["general_log_file", "600", "400", ["660", "640", "644"]],
	["ssl_key", "400", "0400", ["600", "440", "404"]],
	["plugin_dir", "554", "550", ["755", "750", "555", "774"]],
]

test_mysql8_thr_file_mode_at_or_under_the_limit_passes if {
	every c in _perm_cases {
		c[0] in _perm_pass(perm(c[0], "mysql", c[1]))
		c[0] in _perm_pass(perm(c[0], "mysql", c[2]))
	}
}

test_mysql8_thr_file_mode_beyond_the_limit_fails if {
	every c in _perm_cases {
		every bad in c[3] {
			not c[0] in _perm_pass(perm(c[0], "mysql", bad))
		}
	}
}

test_mysql8_thr_file_mode_unparsable_missing_or_wrong_owner_fails if {
	every c in _perm_cases {
		every bad in ["rw-------", "", null, 600, "999"] {
			not c[0] in _perm_pass(perm(c[0], "mysql", bad))
		}
		not c[0] in _perm_pass(perm(c[0], "root", c[1]))
		not c[0] in _perm_pass({"mysql": {"file_permissions": {c[0]: {"owner": "mysql", "group": "mysql"}}}})
		not c[0] in _perm_pass({"mysql": {}})
	}
}

# --- evidence that used to pass when it was null or never collected ---------------------------------------------

test_mysql8_thr_mysql_pwd_must_be_reported_false if {
	p.mysql_pwd_not_used with input as {"mysql": {"environment": {"mysql_pwd_set": false}}}
	every bad in [true, null, "false", 0] {
		not p.mysql_pwd_not_used with input as {"mysql": {"environment": {"mysql_pwd_set": bad}}}
	}
	not p.mysql_pwd_not_used with input as {"mysql": {"environment": {}}}
	not p.mysql_pwd_not_used with input as {}
	"1.4: Verify That the MYSQL_PWD Environment Variable Is Not In Use" in p.violations with input as {}
}

test_mysql8_thr_port_must_be_a_number_other_than_the_default if {
	p.port_non_default with input as cfg("port", 3307)
	every bad in [3306, "3306", "3307", null] {
		not p.port_non_default with input as cfg("port", bad)
	}
	not p.port_non_default with input as none
}

test_mysql8_thr_bind_address_must_be_a_specific_address if {
	p.bind_address_specific with input as cfg("bind_address", "192.0.2.24")
	every bad in ["0.0.0.0", "::", "*", "", null, 0] {
		not p.bind_address_specific with input as cfg("bind_address", bad)
	}
	not p.bind_address_specific with input as none
}

test_mysql8_thr_log_error_must_be_a_file_path if {
	p.log_error_configured with input as cfg("log_error", "/logs/mysql/error.log")
	every bad in ["stderr", "./stderr.err", "", null, 1] {
		not p.log_error_configured with input as cfg("log_error", bad)
	}
	not p.log_error_configured with input as none
}

test_mysql8_thr_null_log_paths_do_not_pass_the_location_checks if {
	good := {"mysql": {"config": {"log_error": "/logs/error.log", "general_log_file": "/logs/gen.log", "slow_query_log_file": "/logs/slow.log", "log_bin": "/data/binlog/mysql-bin"}}}
	p.log_files_non_system_partition with input as good
	p.log_files_not_tmp with input as good
	p.logs_on_non_system_partitions with input as good
	p.general_log_file_non_default with input as good
	every f in ["log_error", "general_log_file", "slow_query_log_file"] {
		bad := json.patch(good, [{"op": "replace", "path": concat("/", ["/mysql/config", f]), "value": null}])
		not p.log_files_non_system_partition with input as bad
		not p.log_files_not_tmp with input as bad
	}
	every f in ["general_log_file", "slow_query_log_file"] {
		not p.logs_on_non_system_partitions with input as json.patch(good, [{"op": "replace", "path": concat("/", ["/mysql/config", f]), "value": null}])
	}
	not p.general_log_file_non_default with input as cfg("general_log_file", null)
	not p.slow_query_log_file_set with input as cfg("slow_query_log_file", null)
	p.slow_query_log_file_set with input as cfg("slow_query_log_file", "/logs/slow.log")
}

test_mysql8_thr_binary_logging_off_or_uncollected_fails if {
	p.binary_logging_enabled with input as cfg("log_bin", "ON")
	p.binary_logging_enabled with input as cfg("log_bin", "/data/binlog/mysql-bin")
	every bad in ["OFF", "off", "0", "", null, 0] {
		not p.binary_logging_enabled with input as cfg("log_bin", bad)
	}
	not p.binary_logging_enabled with input as none
}

test_mysql8_thr_audit_connection_policy_none_or_uncollected_fails if {
	p.audit_log_connection_policy_set with input as cfg("audit_log_connection_policy", "ALL")
	every bad in ["NONE", "none", "", null] {
		not p.audit_log_connection_policy_set with input as cfg("audit_log_connection_policy", bad)
	}
	not p.audit_log_connection_policy_set with input as none
}

test_mysql8_thr_cipher_list_must_be_set if {
	p.ssl_cipher_secure with input as cfg("ssl_cipher", "ECDHE-ECDSA-AES128-GCM-SHA256")
	every bad in ["", null, "DES-CBC3-SHA", "RC4-SHA"] {
		not p.ssl_cipher_secure with input as cfg("ssl_cipher", bad)
	}
	not p.ssl_cipher_secure with input as none
}

test_mysql8_thr_tls_material_null_does_not_pass if {
	good := {"mysql": {"ssl": {"enabled": true}, "config": {"ssl_cert": "/tls/server.pem", "ssl_key": "/tls/server.key", "ssl_ca": "/tls/ca.pem"}}}
	p.ssl_configured_enabled with input as good
	every f in ["ssl_cert", "ssl_key", "ssl_ca"] {
		not p.ssl_configured_enabled with input as json.patch(good, [{"op": "replace", "path": concat("/", ["/mysql/config", f]), "value": null}])
		not p.ssl_configured_enabled with input as json.patch(good, [{"op": "replace", "path": concat("/", ["/mysql/config", f]), "value": ""}])
	}
}

_replica(v) := {"mysql": {"replication": {"is_slave": true}, "config": {"master_ssl_ca": v, "master_ssl_cert": v, "master_ssl_key": v, "master_ssl_capath": v, "master_ssl_crl": v, "master_ssl_crlpath": v}}}

test_mysql8_thr_replica_tls_setting_null_does_not_pass if {
	p.master_ssl_ca_set with input as _replica("/tls/x")
	p.master_ssl_crlpath_set with input as _replica("/tls/x")
	every bad in [null, "", 0] {
		not p.master_ssl_ca_set with input as _replica(bad)
		not p.master_ssl_capath_set with input as _replica(bad)
		not p.master_ssl_cert_set with input as _replica(bad)
		not p.master_ssl_key_set with input as _replica(bad)
		not p.master_ssl_crl_set with input as _replica(bad)
		not p.master_ssl_crlpath_set with input as _replica(bad)
	}
	p.replication_traffic_secured with input as {"mysql": {"replication": {"ssl_enabled": true, "ssl_cert": "/tls/c", "ssl_key": "/tls/k"}}}
	not p.replication_traffic_secured with input as {"mysql": {"replication": {"ssl_enabled": true, "ssl_cert": null, "ssl_key": null}}}
}

test_mysql8_thr_suspicious_udfs_off_passes if {
	p.allow_suspicious_udfs_disabled with input as cfg("allow_suspicious_udfs", "OFF")
	p.allow_suspicious_udfs_disabled with input as cfg("allow_suspicious_udfs", "FALSE")
	every bad in ["ON", "TRUE", null, false] {
		not p.allow_suspicious_udfs_disabled with input as cfg("allow_suspicious_udfs", bad)
	}
	not p.allow_suspicious_udfs_disabled with input as none
}

test_mysql8_thr_a_collection_that_is_not_a_list_is_a_finding if {
	every bad in [null, "none", {}, 0] {
		vs := p.violations with input as {"mysql": {"users": bad, "plugins": bad, "databases": bad}}
		sprintf("2.21: evidence invalid — mysql.users is not a list (got %s)", [type_name(bad)]) in vs
		sprintf("6.24: evidence invalid — mysql.plugins is not a list (got %s)", [type_name(bad)]) in vs
		sprintf("4.2: evidence invalid — mysql.databases is not a list (got %s)", [type_name(bad)]) in vs
	}
	ok := p.mysql_row_evidence_violations with input as {"mysql": {"users": [], "plugins": [], "databases": []}}
	count(ok) == 0
}

# --- values confirmed against v1.5.0 2.8 and left as they were ---------------------------------------------------

test_mysql8_thr_password_history_and_reuse_interval_bounds if {
	p.password_reuse_limited with input as cfg("password_history", 5)
	not p.password_reuse_limited with input as cfg("password_history", 4)
	not p.password_reuse_limited with input as cfg("password_history", 0)
	not p.password_reuse_limited with input as cfg("password_history", "5")
	not p.password_reuse_limited with input as none
	p.password_reuse_interval_365 with input as cfg("password_reuse_interval", 365)
	not p.password_reuse_interval_365 with input as cfg("password_reuse_interval", 364)
	not p.password_reuse_interval_365 with input as cfg("password_reuse_interval", 0)
	not p.password_reuse_interval_365 with input as cfg("password_reuse_interval", "365")
	not p.password_reuse_interval_365 with input as none
}

test_mysql8_thr_connection_limits_zero_means_no_limit if {
	p.connection_limits_set with input as {"mysql": {"config": {"max_connections": 151, "max_user_connections": 50}}}
	not p.connection_limits_set with input as {"mysql": {"config": {"max_connections": 151, "max_user_connections": 0}}}
	not p.connection_limits_set with input as {"mysql": {"config": {"max_connections": 0, "max_user_connections": 50}}}
	not p.connection_limits_set with input as {"mysql": {"config": {"max_connections": "151", "max_user_connections": 50}}}
	not p.connection_limits_set with input as cfg("max_connections", 151)
}
