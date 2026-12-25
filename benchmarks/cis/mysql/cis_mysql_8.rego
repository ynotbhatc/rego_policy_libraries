# METADATA
# title: "CIS MySQL 8.0 Benchmark v1.2.0 (module numbering)"
# custom:
#   class: security
#   framework: cis_mysql
#   source: cis
#   domains: [database, mysql]
#   coverage:
#     checks: 172
#     cited: 156
#     expected: 156
#     found: 156
#     scope: module
#     density: full
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.6.0
package cis.mysql_8

import rego.v1

# CIS MySQL 8.0 Benchmark v1.2.0 (module numbering)
# Checks for MySQL 8.0 Community and Enterprise Server. The module and its report are labelled v1.2.0.
# Reference: https://www.cisecurity.org/benchmark/mysql
#
# Numbering: the recommendation ids in this module are the module's own. They do not follow the numbering of
# CIS Oracle MySQL Enterprise Edition 8.0 Benchmark v1.5.0, and they are not confirmed to follow the v1.2.0
# named in the label (no v1.2.0 text was available to compare). The thresholds and value checks follow the
# v1.5.0 text (reviewed 2026-12-07); where a rule enforces a v1.5.0 value the comment above it cites the
# v1.5.0 recommendation ("v1.5.0 7.5"). The ids were not renumbered.
#
# Input contract (fields whose meaning the 2026-12-07 review fixed; every other field is read as named in
# the rule that uses it). Missing, null or wrongly typed evidence is a finding.
#   mysql.config.default_password_lifetime, .password_lifetime, mysql.config.password_expiration
#                                        number of days, 1..365 (0 = never expires, fails)
#   mysql.config.validate_password_length  number, at least 14
#   mysql.config.validate_password_policy  "STRONG"
#   mysql.config.validate_password_dictionary_file  non-empty string (path)
#   mysql.config.log_error_verbosity       number, exactly 2
#   mysql.config.secure_file_priv          non-empty string: a path, or the string "NULL" (import/export off)
#   mysql.config.tls_version               comma separated string; every entry TLSv1.2 or TLSv1.3
#   mysql.config.connection_control_failed_connections_threshold  number, at least 5        (new)
#   mysql.config.connection_control_min_connection_delay          number of ms, >= 60000    (new)
#   mysql.config.connection_control_max_connection_delay          number of ms, >= 1920000  (new)
#   mysql.users[].failed_login_attempts    number, at least 12 (the account's FAILED_LOGIN_ATTEMPTS) (new)
#   mysql.users[].password_lock_time       number of DAYS >= 1, or the string "UNBOUNDED"            (new)
#   mysql.users[].password_lifetime        null (the account follows the global value) or number 1..365
#   mysql.environment.mysql_pwd_set        boolean; only false passes
#   mysql.config.binlog_expire_logs_seconds number of seconds, 1..2592000 (6.22; 0 = never expires, then
#                                          expire_logs_days 1..30 is read instead)          (2026-12-25)
#   mysql.config.old_passwords             absent on MySQL 8.0 (removed in 5.7.5); if sent, must be 0 (2026-12-25)
#   mysql.file_permissions.<name>.mode     octal string ("640", "0640"); passes when it grants nothing
#                                          beyond the limit of the rule

# Main compliance evaluation
default compliant := false

compliant if {
	count(violations) == 0
}

# Aggregate all violations across sections
violations := [v |
	arrays := [
		installation_violations,
		mysql_configuration_violations,
		filesystem_permissions_violations,
		general_violations,
		mysql_permissions_violations,
		auditing_logging_violations,
		authentication_violations,
		network_violations,
		replication_violations,
		mysql_row_evidence_violations,
		mysql_flag_evidence_violations,
	]
	v := arrays[_][_]
]

# Generate compliance report
compliance_report := {
	"benchmark": "CIS MySQL 8.0 Benchmark v1.2.0 (module numbering)",
	"timestamp": time.now_ns(),
	"total_controls": 156,
	"compliant": compliant,
	"violations_count": count(violations),
	"violations": violations,
	"sections": {
		"installation": {
			"violations": count(installation_violations),
			"controls": 8,
		},
		"mysql_configuration": {
			"violations": count(mysql_configuration_violations),
			"controls": 22,
		},
		"filesystem_permissions": {
			"violations": count(filesystem_permissions_violations),
			"controls": 12,
		},
		"general": {
			"violations": count(general_violations),
			"controls": 28,
		},
		"mysql_permissions": {
			"violations": count(mysql_permissions_violations),
			"controls": 18,
		},
		"auditing_logging": {
			"violations": count(auditing_logging_violations),
			"controls": 24,
		},
		"authentication": {
			"violations": count(authentication_violations),
			"controls": 16,
		},
		"network": {
			"violations": count(network_violations),
			"controls": 14,
		},
		"replication": {
			"violations": count(replication_violations),
			"controls": 14,
		},
	},
}

# Parse an octal permission string ("640", "0640", "0o640") to an integer; undefined if not octal.
# A number is not accepted: 600 as a JSON number does not say whether it is octal or decimal.
_octal(s) := n if {
	is_string(s)
	t := trim_prefix(lower(trim_space(s)), "0o")
	regex.match(`^[0-7]{1,4}$`, t)
	p := concat("", [substring("0000", 0, 4 - count(t)), t])
	ds := [to_number(substring(p, i, 1)) | some i in numbers.range(0, 3)]
	n := ((ds[0] * 512) + (ds[1] * 64)) + ((ds[2] * 8) + ds[3])
}

# true when mode grants nothing beyond max (both octal strings); an unparsable mode is undefined, so it fails.
_mode_within(mode, max) if bits.and(_octal(mode), bits.and(bits.negate(_octal(max)), 4095)) == 0

_owned_within(perms, owner, group, max) if {
	perms.owner == owner
	perms.group == group
	_mode_within(perms.mode, max)
}

# A configured value: a string with something in it. null, a number or "" is not evidence of a setting.
_nonempty_string(v) if {
	is_string(v)
	trim_space(v) != ""
}

# A password lifetime in days that expires within a year. 0 means "never expires" and fails (v1.5.0 2.7, 7.4).
_lifetime_days_ok(v) if {
	is_number(v)
	v > 0
	v <= 365
}

# Section 1: Installation and Planning
installation_violations := [v |
	arrays := [
		["1.1: Place Databases on Non-System Partitions" | not databases_on_non_system_partitions],
		["1.2: Use Dedicated Least Privileged Account for MySQL Daemon/Service" | not dedicated_mysql_account],
		["1.3: Disable MySQL Command History" | not mysql_history_disabled],
		["1.4: Verify That the MYSQL_PWD Environment Variable Is Not In Use" | not mysql_pwd_not_used],
		["1.5: Disable Interactive Login" | not interactive_login_disabled],
		["1.6: Verify That 'MYSQL_PWD' Is Not Set In Users' Profiles" | not mysql_pwd_not_in_profiles],
		["1.7: Verify That the 'mysql' Database Is Not Accessible by Unauthorized Users" | not mysql_db_access_restricted],
		["1.8: Place MySQL Logs on Non-System Partitions" | not logs_on_non_system_partitions],
	]
	v := arrays[_][_]
]

databases_on_non_system_partitions if {
	datadir := input.mysql.config.datadir
	startswith(datadir, "/")
	not startswith(datadir, "/var")
	not startswith(datadir, "/usr")
}

dedicated_mysql_account if {
	user := input.mysql.process.user
	user == "mysql"
	group := input.mysql.process.group
	group == "mysql"
}

mysql_history_disabled if {
	input.mysql.config.disable_mysql_history == true
}

# Only the boolean false passes: `not input...mysql_pwd_set` passed when the fact was never collected.
mysql_pwd_not_used if input.mysql.environment.mysql_pwd_set == false

interactive_login_disabled if {
	shell := input.mysql.user_account.shell
	shell in ["/bin/false", "/sbin/nologin", "/usr/sbin/nologin"]
}

mysql_pwd_not_in_profiles if {
	profiles := input.mysql.user_profiles
	count([p | p := profiles[_]; contains(p.content, "MYSQL_PWD")]) == 0
}

mysql_db_access_restricted if {
	privileges := input.mysql.database_privileges.mysql_db
	unauthorized_users := [u | u := privileges[_]; not u.user in ["mysql.sys", "mysql.session", "mysql.infoschema"]]
	count(unauthorized_users) == 0
}

logs_on_non_system_partitions if {
	log_bin := input.mysql.config.log_bin
	general_log_file := input.mysql.config.general_log_file
	slow_query_log_file := input.mysql.config.slow_query_log_file

	is_string(general_log_file)
	is_string(slow_query_log_file)
	startswith(log_bin, "/")
	not startswith(log_bin, "/var")
	not startswith(log_bin, "/usr")
	not startswith(general_log_file, "/var")
	not startswith(slow_query_log_file, "/var")
}

# Section 2: MySQL Configuration
mysql_configuration_violations := [v |
	arrays := [
		["2.1: 'local_infile' must be turned off" | not local_infile_disabled],
		["2.2: 'mysqld' must be Not Started with '--skip-grant-tables'" | not skip_grant_tables_disabled],
		["2.3: 'mysqld' must be Not Started with '--skip-networking'" | not skip_networking_disabled],
		["2.4: 'mysqld' must be Not Started with '--skip-show-database'" | not skip_show_database_disabled],
		["2.5: 'symbolic-links' must be turned off" | not symbolic_links_disabled],
		["2.6: 'secure_file_priv' must be Not Empty" | not secure_file_priv_set],
		["2.7: checked condition — 'sql_mode' Contains 'STRICT_TRANS_TABLES'" | not strict_trans_tables_enabled],
		["2.8: checked condition — 'sql_mode' Contains 'ERROR_FOR_DIVISION_BY_ZERO'" | not error_for_division_by_zero],
		["2.9: checked condition — GRANT cannot create users implicitly (MySQL 8.0 removed 'NO_AUTO_CREATE_USER'); 'sql_mode' must be readable" | not no_auto_create_user],
		["2.10: checked condition — 'sql_mode' Contains 'NO_ENGINE_SUBSTITUTION'" | not no_engine_substitution],
		["2.11: checked condition — 'sql_mode' Contains 'ONLY_FULL_GROUP_BY'" | not only_full_group_by],
		["2.12: checked condition — 'sql_mode' Contains 'NO_AUTO_VALUE_ON_ZERO'" | not no_auto_value_on_zero],
		["2.13: Password Complexity must be In Place" | not password_complexity_enabled],
		["2.14: Password Reuse must be limited to named principals" | not password_reuse_limited],
		["2.15: Password Expiration must be set and at most 365 Days" | not password_expiration_365_days],
		["2.16: 'default_password_lifetime' must be 1 to 365" | not default_password_lifetime_365],
		["2.17: 'validate_password_length' must be 14 or more" | not password_length_configured],
		["2.18: 'validate_password_mixed_case_count' must be explicitly configured" | not mixed_case_count_configured],
		["2.19: 'validate_password_number_count' must be explicitly configured" | not number_count_configured],
		["2.20: 'validate_password_special_char_count' must be explicitly configured" | not special_char_count_configured],
		["2.21: checked condition — No Wildcards In User Hostnames" | not no_wildcards_in_hostnames],
		["2.22: checked condition — No Anonymous Accounts Exist" | not no_anonymous_accounts],
	]
	v := arrays[_][_]
]

local_infile_disabled if {
	input.mysql.config.local_infile == "OFF"
}

# 2.2-2.4: the startup option is reported as a boolean (true = mysqld was started with it).
# Only the boolean false passes; a missing flag is not evidence that the option was not used
# (audit 2026-11-28 M1: `not input.mysql.startup_options.<flag>` passed when the flag was absent).
skip_grant_tables_disabled if input.mysql.startup_options.skip_grant_tables == false

skip_networking_disabled if input.mysql.startup_options.skip_networking == false

skip_show_database_disabled if input.mysql.startup_options.skip_show_database == false

symbolic_links_disabled if {
	input.mysql.config.symbolic_links == "OFF"
}

# v1.5.0 4.8: a path, or NULL (import and export disabled entirely), passes; only the empty string fails.
# The string "NULL" used to fail. A JSON null is missing evidence, not the server value NULL.
secure_file_priv_set if _nonempty_string(input.mysql.config.secure_file_priv)

strict_trans_tables_enabled if {
	sql_mode := input.mysql.config.sql_mode
	contains(sql_mode, "STRICT_TRANS_TABLES")
}

error_for_division_by_zero if {
	sql_mode := input.mysql.config.sql_mode
	contains(sql_mode, "ERROR_FOR_DIVISION_BY_ZERO")
}

# 2.9: MySQL 8.0 removed NO_AUTO_CREATE_USER (8.0.11; a server whose sql_mode names it does not start) because
# GRANT can no longer create an account; accounts are made only by CREATE USER. The intent is therefore met by every
# 8.0 server. The rule still needs a readable sql_mode, so a host whose configuration was not read does not pass.
no_auto_create_user if is_string(input.mysql.config.sql_mode)

no_engine_substitution if {
	sql_mode := input.mysql.config.sql_mode
	contains(sql_mode, "NO_ENGINE_SUBSTITUTION")
}

only_full_group_by if {
	sql_mode := input.mysql.config.sql_mode
	contains(sql_mode, "ONLY_FULL_GROUP_BY")
}

no_auto_value_on_zero if {
	sql_mode := input.mysql.config.sql_mode
	contains(sql_mode, "NO_AUTO_VALUE_ON_ZERO")
}

# v1.5.0 7.5: the policy must be STRONG (MEDIUM, the server default, has no dictionary check).
password_complexity_enabled if {
	input.mysql.config.validate_password_policy == "STRONG"
}

password_reuse_limited if {
	is_number(input.mysql.config.password_history)
	input.mysql.config.password_history >= 5
}

# v1.5.0 2.7 / 7.4: not 0 and at most 365 days (was 90).
password_expiration_365_days if _lifetime_days_ok(input.mysql.config.password_expiration)

default_password_lifetime_365 if _lifetime_days_ok(input.mysql.config.default_password_lifetime)

# v1.5.0 7.5: 14 or more (was 8, the server default).
password_length_configured if {
	is_number(input.mysql.config.validate_password_length)
	input.mysql.config.validate_password_length >= 14
}

mixed_case_count_configured if {
	is_number(input.mysql.config.validate_password_mixed_case_count)
	input.mysql.config.validate_password_mixed_case_count >= 1
}

number_count_configured if {
	is_number(input.mysql.config.validate_password_number_count)
	input.mysql.config.validate_password_number_count >= 1
}

special_char_count_configured if {
	is_number(input.mysql.config.validate_password_special_char_count)
	input.mysql.config.validate_password_special_char_count >= 1
}

no_wildcards_in_hostnames if {
	users := input.mysql.users
	wildcard_users := [u | u := users[_]; contains(u.host, "%")]
	count(wildcard_users) == 0
}

no_anonymous_accounts if {
	users := input.mysql.users
	anonymous_users := [u | u := users[_]; u.user == ""]
	count(anonymous_users) == 0
}

# Section 3: File System Permissions
filesystem_permissions_violations := [v |
	arrays := [
		["3.1: owner and mode of 'datadir' must be restrictive" | not datadir_permissions_correct],
		["3.2: 'log_bin_basename' Files must have Appropriate Permissions" | not log_bin_permissions_correct],
		["3.3: owner and mode of 'log_error' must be restrictive" | not log_error_permissions_correct],
		["3.4: owner and mode of 'slow_query_log' must be restrictive" | not slow_query_log_permissions_correct],
		["3.5: 'relay_log_basename' Files must have Appropriate Permissions" | not relay_log_permissions_correct],
		["3.6: owner and mode of 'general_log_file' must be restrictive" | not general_log_permissions_correct],
		["3.7: SSL Key Files must have Appropriate Permissions" | not ssl_key_permissions_correct],
		["3.8: SSL Certificate Files must have Appropriate Permissions" | not ssl_cert_permissions_correct],
		["3.9: owner and mode of 'plugin_dir' must be restrictive" | not plugin_dir_permissions_correct],
		["3.10: owner and mode of 'mysql' Directory must be restrictive" | not mysql_dir_permissions_correct],
		["3.11: owner and mode of 'mysql' Binary must be restrictive" | not mysql_binary_permissions_correct],
		["3.12: owner and mode of 'mysqld' Binary must be restrictive" | not mysqld_binary_permissions_correct],
	]
	v := arrays[_][_]
]

# v1.5.0 3.1: 750, mysql:mysql.
datadir_permissions_correct if _owned_within(input.mysql.file_permissions.datadir, "mysql", "mysql", "750")

# v1.5.0 3.2: nothing beyond 660.
log_bin_permissions_correct if _owned_within(input.mysql.file_permissions.log_bin_basename, "mysql", "mysql", "660")

# v1.5.0 3.3: owner read/write only, 600 (was 660).
log_error_permissions_correct if _owned_within(input.mysql.file_permissions.log_error, "mysql", "mysql", "600")

# v1.5.0 3.4: nothing beyond 660.
slow_query_log_permissions_correct if _owned_within(input.mysql.file_permissions.slow_query_log, "mysql", "mysql", "660")

# v1.5.0 3.5: nothing beyond 660.
relay_log_permissions_correct if _owned_within(input.mysql.file_permissions.relay_log_basename, "mysql", "mysql", "660")

# v1.5.0 3.6: owner read/write only, 600 (was 660).
general_log_permissions_correct if _owned_within(input.mysql.file_permissions.general_log_file, "mysql", "mysql", "600")

# v1.5.0 3.7: owner read only, 400 (was 600).
ssl_key_permissions_correct if _owned_within(input.mysql.file_permissions.ssl_key, "mysql", "mysql", "400")

ssl_cert_permissions_correct if _owned_within(input.mysql.file_permissions.ssl_cert, "mysql", "mysql", "644")

# v1.5.0 3.8: 550 or 554, never writable (was 755).
plugin_dir_permissions_correct if _owned_within(input.mysql.file_permissions.plugin_dir, "mysql", "mysql", "554")

mysql_dir_permissions_correct if _owned_within(input.mysql.file_permissions.mysql_dir, "mysql", "mysql", "755")

mysql_binary_permissions_correct if _owned_within(input.mysql.file_permissions.mysql_binary, "root", "mysql", "755")

mysqld_binary_permissions_correct if _owned_within(input.mysql.file_permissions.mysqld_binary, "root", "mysql", "755")

# Section 4: General
general_violations := [v |
	arrays := [
		["4.1: Latest Security Patches must be Applied" | not security_patches_applied],
		["4.2: the 'test' Database must not be present" | not mysql_test_db_removed],
		["4.3: 'old_passwords' must be Not Used" | not old_passwords_disabled],
		["4.4: 'safe-user-create' must be turned on" | not safe_user_create_enabled],
		["4.5: 'skip-symbolic-links' must be turned on" | not skip_symbolic_links_enabled],
		["4.6: 'secure-auth' must be turned on" | not secure_auth_enabled],
		["4.7: 'skip-show-database' must be turned on" | not skip_show_database_enabled],
		["4.8: 'local-infile' must be turned off" | not local_infile_config_disabled],
		["4.9: 'mysqld' must be Not Started with '--skip-grant-tables'" | not skip_grant_tables_config_disabled],
		["4.10: MySQL must be Run Under a Sandbox" | not mysql_sandbox_enabled],
		["4.11: required value of 'allow-suspicious-udfs' is 'FALSE'" | not allow_suspicious_udfs_disabled],
		["4.12: 'automatic_sp_privileges' must be turned off" | not automatic_sp_privileges_disabled],
		["4.13: checked condition — SQL_MODE Contains 'STRICT_TRANS_TABLES'" | not sql_mode_strict_trans_tables],
		["4.14: 'log-raw' must be turned off" | not log_raw_disabled],
		["4.15: 'password_lifetime' must be 1 to 365" | not password_lifetime_365],
		["4.16: 'password_reuse_interval' must be at least 365" | not password_reuse_interval_365],
		["4.17: 'password_require_current' must be turned on" | not password_require_current_enabled],
		["4.18: required value of 'default_table_encryption' is 'ON'" | not default_table_encryption_on],
		["4.19: required value of 'table_encryption_privilege_check' is 'ON'" | not table_encryption_privilege_check_on],
		["4.20: required value of 'audit_log_policy' is 'ALL'" | not audit_log_policy_all],
		["4.21: 'audit_log_rotate_on_size' must be explicitly configured" | not audit_log_rotate_configured],
		["4.22: required value of 'audit_log_format' is 'JSON'" | not audit_log_format_json],
		["4.23: 'binlog_encryption' must be turned on" | not binlog_encryption_enabled],
		["4.24: required value of 'binlog_row_image' is 'FULL'" | not binlog_row_image_full],
		["4.25: 'log_slave_updates' must be turned on" | not log_slave_updates_enabled],
		["4.26: required value of 'master_info_repository' is 'TABLE'" | not master_info_repository_table],
		["4.27: required value of 'relay_log_info_repository' is 'TABLE'" | not relay_log_info_repository_table],
		["4.28: Binary and Relay Logs must be Encrypted" | not binary_relay_logs_encrypted],
	]
	v := arrays[_][_]
]

security_patches_applied if {
	current_version := input.mysql.version.current
	latest_version := input.mysql.version.latest_security
	current_version == latest_version
}

mysql_test_db_removed if {
	databases := input.mysql.databases
	test_db := [db | db := databases[_]; db.name == "test"]
	count(test_db) == 0
}

# 4.3: old_passwords was removed in MySQL 5.7.5, so an 8.0 server has no such variable and cannot use the old
# hash. Met when the configuration was read and old_passwords is absent, or present and 0.
old_passwords_disabled if {
	is_object(input.mysql.config)
	not "old_passwords" in object.keys(input.mysql.config)
}

old_passwords_disabled if input.mysql.config.old_passwords == 0

safe_user_create_enabled if {
	input.mysql.config.safe_user_create == "ON"
}

skip_symbolic_links_enabled if {
	input.mysql.config.skip_symbolic_links == "ON"
}

secure_auth_enabled if {
	input.mysql.config.secure_auth == "ON"
}

skip_show_database_enabled if {
	input.mysql.config.skip_show_database == "ON"
}

local_infile_config_disabled if {
	input.mysql.config.local_infile == "OFF"
}

# config.* values are the server's ON / OFF strings, as for every other config check in this module;
# only "OFF" passes (a missing value used to pass, and "OFF" used to fail).
skip_grant_tables_config_disabled if input.mysql.config.skip_grant_tables == "OFF"

mysql_sandbox_enabled if {
	input.mysql.config.sandbox_mode == "ON"
}

# v1.5.0 4.3 names the value OFF; "FALSE" is kept for collectors that already send it.
allow_suspicious_udfs_disabled if {
	input.mysql.config.allow_suspicious_udfs in {"OFF", "FALSE"}
}

automatic_sp_privileges_disabled if {
	input.mysql.config.automatic_sp_privileges == "OFF"
}

sql_mode_strict_trans_tables if {
	sql_mode := input.mysql.config.sql_mode
	contains(sql_mode, "STRICT_TRANS_TABLES")
}

log_raw_disabled if {
	input.mysql.config.log_raw == "OFF"
}

# v1.5.0 2.7: at most 365 days (was 90), and 0 (never expires) used to pass.
password_lifetime_365 if _lifetime_days_ok(input.mysql.config.password_lifetime)

password_reuse_interval_365 if {
	is_number(input.mysql.config.password_reuse_interval)
	input.mysql.config.password_reuse_interval >= 365
}

password_require_current_enabled if {
	input.mysql.config.password_require_current == "ON"
}

default_table_encryption_on if {
	input.mysql.config.default_table_encryption == "ON"
}

table_encryption_privilege_check_on if {
	input.mysql.config.table_encryption_privilege_check == "ON"
}

audit_log_policy_all if {
	input.mysql.config.audit_log_policy == "ALL"
}

audit_log_rotate_configured if {
	rotate_size := input.mysql.config.audit_log_rotate_on_size
	is_number(rotate_size)
	rotate_size > 0
	rotate_size <= 1073741824 # 1GB
}

audit_log_format_json if {
	input.mysql.config.audit_log_format == "JSON"
}

binlog_encryption_enabled if {
	input.mysql.config.binlog_encryption == "ON"
}

binlog_row_image_full if {
	input.mysql.config.binlog_row_image == "FULL"
}

log_slave_updates_enabled if {
	input.mysql.config.log_slave_updates == "ON"
}

master_info_repository_table if {
	input.mysql.config.master_info_repository == "TABLE"
}

relay_log_info_repository_table if {
	input.mysql.config.relay_log_info_repository == "TABLE"
}

binary_relay_logs_encrypted if {
	input.mysql.config.binlog_encryption == "ON"
	input.mysql.config.binlog_rotate_encryption_master_key_at_startup == "ON"
}

# Section 5: MySQL Permissions
mysql_permissions_violations := [v |
	arrays := [
		["5.1: Only Administrative Users must have Full Database Access" | not admin_users_only_full_access],
		["5.2: 'file_priv' must not be 'Y' for Non-Administrative Users" | not file_priv_restricted],
		["5.3: 'process_priv' must not be 'Y' for Non-Administrative Users" | not process_priv_restricted],
		["5.4: 'super_priv' must not be 'Y' for Non-Administrative Users" | not super_priv_restricted],
		["5.5: 'shutdown_priv' must not be 'Y' for Non-Administrative Users" | not shutdown_priv_restricted],
		["5.6: 'create_user_priv' must not be 'Y' for Non-Administrative Users" | not create_user_priv_restricted],
		["5.7: 'grant_priv' must not be 'Y' for Non-Administrative Users" | not grant_priv_restricted],
		["5.8: 'repl_slave_priv' must not be 'Y' for Non-Administrative Users" | not repl_slave_priv_restricted],
		["5.9: DML/DDL Grants must be Limited to Specific Databases and Users" | not dml_ddl_grants_limited],
		["5.10: No Users must have Wildcard Hostnames" | not no_wildcard_hostnames],
		["5.11: checked condition — No Anonymous Accounts Exist" | not no_anonymous_user_accounts],
		["5.12: checked condition — 'sql_mode' Contains 'STRICT_TRANS_TABLES' for All Users" | not users_strict_trans_tables],
		["5.13: MySQL Users' Passwords must be Strong" | not users_strong_passwords],
		["5.14: No Users must have Empty Passwords" | not no_empty_passwords],
		["5.15: the local account database must not contain duplicate MySQL User Accounts" | not no_duplicate_users],
		["5.16: Password Expiration must be set for All Users" | not password_expiration_set],
		["5.17: All Users must be Assigned to Appropriate Roles" | not users_assigned_roles],
		["5.18: Administrative Users must be Separated From Application Users" | not admin_app_users_separated],
	]
	v := arrays[_][_]
]

admin_users_only_full_access if {
	users := input.mysql.users
	full_access_users := [u | u := users[_]; u.privileges.all_privileges == "Y"]
	non_admin_full_access := [u | u := full_access_users[_]; not u.user in ["root", "mysql.sys"]]
	count(non_admin_full_access) == 0
}

file_priv_restricted if {
	users := input.mysql.users
	file_priv_users := [u | u := users[_]; u.privileges.file_priv == "Y"]
	non_admin_file_priv := [u | u := file_priv_users[_]; not u.user in ["root", "mysql.sys"]]
	count(non_admin_file_priv) == 0
}

process_priv_restricted if {
	users := input.mysql.users
	process_priv_users := [u | u := users[_]; u.privileges.process_priv == "Y"]
	non_admin_process_priv := [u | u := process_priv_users[_]; not u.user in ["root", "mysql.sys"]]
	count(non_admin_process_priv) == 0
}

super_priv_restricted if {
	users := input.mysql.users
	super_priv_users := [u | u := users[_]; u.privileges.super_priv == "Y"]
	non_admin_super_priv := [u | u := super_priv_users[_]; not u.user in ["root", "mysql.sys"]]
	count(non_admin_super_priv) == 0
}

shutdown_priv_restricted if {
	users := input.mysql.users
	shutdown_priv_users := [u | u := users[_]; u.privileges.shutdown_priv == "Y"]
	non_admin_shutdown_priv := [u | u := shutdown_priv_users[_]; not u.user in ["root", "mysql.sys"]]
	count(non_admin_shutdown_priv) == 0
}

create_user_priv_restricted if {
	users := input.mysql.users
	create_user_priv_users := [u | u := users[_]; u.privileges.create_user_priv == "Y"]
	non_admin_create_user_priv := [u | u := create_user_priv_users[_]; not u.user in ["root", "mysql.sys"]]
	count(non_admin_create_user_priv) == 0
}

grant_priv_restricted if {
	users := input.mysql.users
	grant_priv_users := [u | u := users[_]; u.privileges.grant_priv == "Y"]
	non_admin_grant_priv := [u | u := grant_priv_users[_]; not u.user in ["root", "mysql.sys"]]
	count(non_admin_grant_priv) == 0
}

repl_slave_priv_restricted if {
	users := input.mysql.users
	repl_slave_priv_users := [u | u := users[_]; u.privileges.repl_slave_priv == "Y"]
	non_replication_users := [u | u := repl_slave_priv_users[_]; not contains(u.user, "repl")]
	count(non_replication_users) == 0
}

dml_ddl_grants_limited if {
	database_grants := input.mysql.database_grants
	wildcard_grants := [g | g := database_grants[_]; g.db == "*"]
	count(wildcard_grants) == 0
}

no_wildcard_hostnames if {
	users := input.mysql.users
	wildcard_hosts := [u | u := users[_]; contains(u.host, "%")]
	count(wildcard_hosts) == 0
}

no_anonymous_user_accounts if {
	users := input.mysql.users
	anonymous_users := [u | u := users[_]; u.user == ""]
	count(anonymous_users) == 0
}

users_strict_trans_tables if {
	users := input.mysql.users
	users_without_strict := [u | u := users[_]; not contains(u.sql_mode, "STRICT_TRANS_TABLES")]
	count(users_without_strict) == 0
}

users_strong_passwords if {
	users := input.mysql.users
	weak_password_users := [u | u := users[_]; u.password_strength == "weak"]
	count(weak_password_users) == 0
}

no_empty_passwords if {
	users := input.mysql.users
	empty_password_users := [u | u := users[_]; u.password == ""]
	count(empty_password_users) == 0
}

no_duplicate_users if {
	users := input.mysql.users
	user_host_pairs := [sprintf("%s@%s", [u.user, u.host]) | u := users[_]]
	unique_pairs := {pair | pair := user_host_pairs[_]}
	count(user_host_pairs) == count(unique_pairs)
}

# v1.5.0 2.7: an account lifetime of 0 (never expires) or above 365 days fails; null follows the global value,
# which 2.16 checks. A row without the field, or with a string in it, used to pass.
_user_lifetime_ok(u) if u.password_lifetime == null

_user_lifetime_ok(u) if _lifetime_days_ok(u.password_lifetime)

password_expiration_set if {
	users := input.mysql.users
	is_array(users)
	users_no_expiration := [u | some u in users; not _user_lifetime_ok(u)]
	count(users_no_expiration) == 0
}

users_assigned_roles if {
	users := input.mysql.users
	users_no_roles := [u | u := users[_]; count(u.roles) == 0; u.user != "root"]
	count(users_no_roles) == 0
}

admin_app_users_separated if {
	users := input.mysql.users
	admin_users := [u | u := users[_]; u.user_type == "admin"]
	app_users := [u | u := users[_]; u.user_type == "application"]

	admin_app_overlap := [u | u := admin_users[_]; u.user in [app.user | app := app_users[_]]]
	count(admin_app_overlap) == 0
}

# Section 6: Auditing and Logging
auditing_logging_violations := [v |
	arrays := [
		["6.1: 'log_error' must be Not Empty" | not log_error_configured],
		["6.2: Log Files must be Stored on a Non-System Partition" | not log_files_non_system_partition],
		["6.3: 'log_error_verbosity' must be 2" | not log_error_verbosity_adequate],
		["6.4: required value of 'log_warnings' is '2'" | not log_warnings_level_2],
		["6.5: required value of 'log_raw' is 'OFF'" | not log_raw_off],
		["6.6: required value of audit_log_policy is log logins" | not audit_log_policy_logins],
		["6.7: audit_log_connection_policy must not be 'NONE'" | not audit_log_connection_policy_set],
		["6.8: audit_log_exclude_accounts must match the approved configuration" | not audit_log_exclude_accounts_configured],
		["6.9: audit_log_include_accounts must match the approved configuration" | not audit_log_include_accounts_configured],
		["6.10: Logs must be Rotated" | not logs_rotated],
		["6.11: Log Files must be Not Stored in '/tmp'" | not log_files_not_tmp],
		["6.12: required value of 'general_log_file' is a Non-Default Location" | not general_log_file_non_default],
		["6.13: 'general_log' must be turned off" | not general_log_disabled],
		["6.14: 'slow_query_log' must be turned on" | not slow_query_log_enabled],
		["6.15: 'slow_query_log_file' must be populated" | not slow_query_log_file_set],
		["6.16: required value of 'long_query_time' is 10 or Less" | not long_query_time_10],
		["6.17: 'log_queries_not_using_indexes' must be turned on" | not log_queries_not_using_indexes_enabled],
		["6.18: required value of 'log_throttle_queries_not_using_indexes' is 0" | not log_throttle_queries_disabled],
		["6.19: Binary Logging must be turned on" | not binary_logging_enabled],
		["6.20: required value of 'binlog_format' is 'ROW'" | not binlog_format_row],
		["6.21: required value of 'sync_binlog' is 1" | not sync_binlog_1],
		["6.22: required value of 'binlog_expire_logs_seconds' (or the deprecated 'expire_logs_days') is 30 days or Less" | not expire_logs_days_30],
		["6.23: 'max_binlog_size' must be populated" | not max_binlog_size_set],
		["6.24: audit plugin must be Active" | not audit_plugin_active],
	]
	v := arrays[_][_]
]

# v1.5.0 6.1: a path to a file, not the stderr default. null used to pass.
log_error_configured if {
	log_error := input.mysql.config.log_error
	_nonempty_string(log_error)
	not log_error in {"stderr", "./stderr.err", "stderr.err"}
}

log_files_non_system_partition if {
	log_error := input.mysql.config.log_error
	general_log_file := input.mysql.config.general_log_file
	slow_query_log_file := input.mysql.config.slow_query_log_file

	_nonempty_string(log_error)
	_nonempty_string(general_log_file)
	_nonempty_string(slow_query_log_file)
	not startswith(log_error, "/var")
	not startswith(general_log_file, "/var")
	not startswith(slow_query_log_file, "/var")
}

# v1.5.0 6.3: exactly 2 (errors and warnings); 3 used to pass.
log_error_verbosity_adequate if {
	is_number(input.mysql.config.log_error_verbosity)
	input.mysql.config.log_error_verbosity == 2
}

log_warnings_level_2 if {
	input.mysql.config.log_warnings == 2
}

log_raw_off if {
	input.mysql.config.log_raw == "OFF"
}

audit_log_policy_logins if {
	policy := input.mysql.config.audit_log_policy
	policy in ["LOGINS", "ALL", "QUERIES"]
}

audit_log_connection_policy_set if {
	_nonempty_string(input.mysql.config.audit_log_connection_policy)
	upper(input.mysql.config.audit_log_connection_policy) != "NONE"
}

audit_log_exclude_accounts_configured if {
	exclude_accounts := input.mysql.config.audit_log_exclude_accounts

	# Should exclude system accounts but not user accounts
	"mysql.sys@localhost" in exclude_accounts
}

audit_log_include_accounts_configured if {
	include_accounts := input.mysql.config.audit_log_include_accounts

	# Should include critical user accounts
	count(include_accounts) > 0
}

logs_rotated if {
	log_rotation := input.mysql.log_rotation
	log_rotation.enabled == true
	is_number(log_rotation.max_size)
	log_rotation.max_size > 0
}

log_files_not_tmp if {
	log_error := input.mysql.config.log_error
	general_log_file := input.mysql.config.general_log_file
	slow_query_log_file := input.mysql.config.slow_query_log_file

	_nonempty_string(log_error)
	_nonempty_string(general_log_file)
	_nonempty_string(slow_query_log_file)
	not startswith(log_error, "/tmp")
	not startswith(general_log_file, "/tmp")
	not startswith(slow_query_log_file, "/tmp")
}

general_log_file_non_default if {
	general_log_file := input.mysql.config.general_log_file
	_nonempty_string(general_log_file)
	not endswith(general_log_file, "general.log")
}

general_log_disabled if {
	input.mysql.config.general_log == "OFF"
}

slow_query_log_enabled if {
	input.mysql.config.slow_query_log == "ON"
}

slow_query_log_file_set if _nonempty_string(input.mysql.config.slow_query_log_file)

long_query_time_10 if {
	is_number(input.mysql.config.long_query_time)
	input.mysql.config.long_query_time <= 10
}

log_queries_not_using_indexes_enabled if {
	input.mysql.config.log_queries_not_using_indexes == "ON"
}

log_throttle_queries_disabled if {
	input.mysql.config.log_throttle_queries_not_using_indexes == 0
}

# log_bin arrives as the binary log base path (see 1.8) or as the server's ON; OFF, "0", "" and null are not enabled.
binary_logging_enabled if {
	_nonempty_string(input.mysql.config.log_bin)
	not upper(trim_space(input.mysql.config.log_bin)) in {"OFF", "0", "NULL"}
}

binlog_format_row if {
	input.mysql.config.binlog_format == "ROW"
}

sync_binlog_1 if {
	input.mysql.config.sync_binlog == 1
}

# 6.22: binary-log retention of 30 days or less, and not unlimited. MySQL 8.0 sets it with binlog_expire_logs_seconds
# (default 2592000 = 30 days); expire_logs_days is deprecated and is used only when binlog_expire_logs_seconds is 0
# or not sent. A non-zero binlog_expire_logs_seconds wins over expire_logs_days, as in the server.
expire_logs_days_30 if {
	secs := input.mysql.config.binlog_expire_logs_seconds
	is_number(secs)
	secs > 0
	secs <= 2592000
}

expire_logs_days_30 if {
	_binlog_seconds_unset
	is_number(input.mysql.config.expire_logs_days)
	input.mysql.config.expire_logs_days <= 30
	input.mysql.config.expire_logs_days > 0
}

_binlog_seconds_unset if {
	is_object(input.mysql.config)
	not "binlog_expire_logs_seconds" in object.keys(input.mysql.config)
}

_binlog_seconds_unset if input.mysql.config.binlog_expire_logs_seconds == 0

max_binlog_size_set if {
	is_number(input.mysql.config.max_binlog_size)
	input.mysql.config.max_binlog_size > 0
}

audit_plugin_active if {
	plugins := input.mysql.plugins
	audit_plugins := [p | p := plugins[_]; p.name == "audit_log"; p.status == "ACTIVE"]
	count(audit_plugins) > 0
}

# Section 7: Authentication
authentication_violations := [v |
	arrays := [
		["7.1: Password Validation Plugin must be Installed and Active" | not password_validation_plugin_active],
		["7.2: Password Complexity must be explicitly configured" | not password_complexity_configured],
		["7.3: Password Policy must be in Force" | not password_policy_enforced],
		["7.4: Password Reuse must be limited to named principals" | not password_reuse_limited_auth],
		["7.5: Password Expiration must be in Force" | not password_expiration_enforced],
		["7.6: MySQL Passwords must be Not Stored in History" | not passwords_not_in_history],
		["7.7: No Users must have Wildcard Hostnames" | not no_wildcard_hostnames_auth],
		["7.8: checked condition — No Anonymous Accounts Exist" | not no_anonymous_accounts_auth],
		["7.9: All Users must be Assigned to Roles" | not all_users_assigned_roles],
		["7.10: Default Roles must be Set for All Users" | not default_roles_set],
		["7.11: Password Lifetime must be Set" | not password_lifetime_set],
		["7.12: Account Locking must be explicitly configured" | not account_locking_configured],
		["7.13: 'default_authentication_plugin' must be populated" | not default_authentication_plugin_set],
		["7.14: SHA256 Password Authentication Plugin must be Used" | not sha256_password_plugin_used],
		["7.15: Caching SHA2 Authentication Plugin must be Used" | not caching_sha2_plugin_used],
		["7.16: Connection Control Plugin must be Installed and Active" | not connection_control_plugin_active],
	]
	v := arrays[_][_]
]

password_validation_plugin_active if {
	plugins := input.mysql.plugins
	validation_plugins := [p | p := plugins[_]; p.name == "validate_password"; p.status == "ACTIVE"]
	count(validation_plugins) > 0
}

# v1.5.0 7.5: policy STRONG and length 14 or more (was MEDIUM or STRONG, and 8).
password_complexity_configured if {
	input.mysql.config.validate_password_policy == "STRONG"
	is_number(input.mysql.config.validate_password_length)
	input.mysql.config.validate_password_length >= 14
	is_number(input.mysql.config.validate_password_mixed_case_count)
	input.mysql.config.validate_password_mixed_case_count >= 1
	is_number(input.mysql.config.validate_password_number_count)
	input.mysql.config.validate_password_number_count >= 1
	is_number(input.mysql.config.validate_password_special_char_count)
	input.mysql.config.validate_password_special_char_count >= 1
}

password_policy_enforced if {
	input.mysql.config.validate_password_check_user_name == "ON"
	_nonempty_string(input.mysql.config.validate_password_dictionary_file)
}

password_reuse_limited_auth if {
	is_number(input.mysql.config.password_history)
	input.mysql.config.password_history >= 5
	is_number(input.mysql.config.password_reuse_interval)
	input.mysql.config.password_reuse_interval >= 365
}

# v1.5.0 7.4: not 0 and at most 365 days (was 90).
password_expiration_enforced if _lifetime_days_ok(input.mysql.config.default_password_lifetime)

passwords_not_in_history if {
	history_length := input.mysql.config.password_history
	is_number(history_length)
	history_length >= 5
}

no_wildcard_hostnames_auth if {
	users := input.mysql.users
	wildcard_users := [u | u := users[_]; contains(u.host, "%")]
	count(wildcard_users) == 0
}

no_anonymous_accounts_auth if {
	users := input.mysql.users
	anonymous_users := [u | u := users[_]; u.user == ""]
	count(anonymous_users) == 0
}

all_users_assigned_roles if {
	users := input.mysql.users
	users_without_roles := [u | u := users[_]; count(u.roles) == 0; u.user != "root"]
	count(users_without_roles) == 0
}

default_roles_set if {
	users := input.mysql.users
	users_without_default_roles := [u | u := users[_]; count(u.default_roles) == 0; u.user != "root"]
	count(users_without_default_roles) == 0
}

password_lifetime_set if {
	users := input.mysql.users
	is_array(users)
	users_no_lifetime := [u | some u in users; not _user_lifetime_ok(u); not u.user == "root"]
	count(users_no_lifetime) == 0
}

# v1.5.0 2.18 (last audit step): failed-login tracking is an attribute of each account, not a server variable,
# so it is read from every mysql.users row. The benchmark fails an account whose FAILED_LOGIN_ATTEMPTS is below
# 12 (0 or NULL = no tracking). MySQL only locks when PASSWORD_LOCK_TIME is also non-zero; its unit is DAYS
# (or UNBOUNDED), so the old `password_lock_time >= 3600` could not be met by a sane setting.
# The rule used to read mysql.config.failed_login_attempts (at most 5) and mysql.config.password_lock_time.
_account_locking_ok(u) if {
	is_number(u.failed_login_attempts)
	u.failed_login_attempts >= 12
	_lock_time_set(u.password_lock_time)
}

_lock_time_set(v) if {
	is_number(v)
	v >= 1
}

_lock_time_set(v) if {
	is_string(v)
	upper(trim_space(v)) == "UNBOUNDED"
}

account_locking_configured if {
	users := input.mysql.users
	is_array(users)
	count(users) > 0
	unlocked := [u | some u in users; not _account_locking_ok(u)]
	count(unlocked) == 0
}

default_authentication_plugin_set if {
	plugin := input.mysql.config.default_authentication_plugin
	plugin in ["caching_sha2_password", "sha256_password"]
}

sha256_password_plugin_used if {
	plugins := input.mysql.plugins
	sha256_plugins := [p | p := plugins[_]; p.name == "sha256_password"; p.status == "ACTIVE"]
	count(sha256_plugins) > 0
}

caching_sha2_plugin_used if {
	plugins := input.mysql.plugins
	caching_sha2_plugins := [p | p := plugins[_]; p.name == "caching_sha2_password"; p.status == "ACTIVE"]
	count(caching_sha2_plugins) > 0
}

# v1.5.0 2.18: both plugins active, and the delay settings at or above the benchmark values. Below 5 failed
# connections, below 60000 ms minimum delay, or a maximum delay of 0 or below 1920000 ms is a fail.
connection_control_plugin_active if {
	plugins := input.mysql.plugins
	connection_control_plugins := [p | p := plugins[_]; startswith(p.name, "CONNECTION_CONTROL"); p.status == "ACTIVE"]
	count(connection_control_plugins) >= 2
	cfg := input.mysql.config
	is_number(cfg.connection_control_failed_connections_threshold)
	cfg.connection_control_failed_connections_threshold >= 5
	is_number(cfg.connection_control_min_connection_delay)
	cfg.connection_control_min_connection_delay >= 60000
	is_number(cfg.connection_control_max_connection_delay)
	cfg.connection_control_max_connection_delay >= 1920000
}

# Section 8: Network
network_violations := [v |
	arrays := [
		["8.1: required value of 'bind_address' is a Specific Interface" | not bind_address_specific],
		["8.2: required value of 'port' is a Non-Default Value" | not port_non_default],
		["8.3: 'skip_networking' must be turned off" | not skip_networking_disabled_network],
		["8.4: 'skip_name_resolve' must be turned on" | not skip_name_resolve_enabled],
		["8.5: SSL must be explicitly configured and Enabled" | not ssl_configured_enabled],
		["8.6: required value of 'ssl_type' is 'ANY', 'X509', or 'SPECIFIED' for All Users" | not ssl_type_configured],
		["8.7: Certificates must be Valid" | not certificates_valid],
		["8.8: checked condition — SSL Certificates Use Strong Cryptographic Algorithms" | not ssl_strong_crypto],
		["8.9: 'require_secure_transport' must be turned on" | not require_secure_transport_enabled],
		["8.10: checked condition — 'tls_version' Contains Secure TLS Versions" | not tls_version_secure],
		["8.11: 'ssl_cipher' must be explicitly configured with Secure Ciphers" | not ssl_cipher_secure],
		["8.12: Connection Limits must be Set" | not connection_limits_set],
		["8.13: required value of 'connect_timeout' is 10 or Less" | not connect_timeout_10],
		["8.14: 'interactive_timeout' and 'wait_timeout' must be Set" | not timeout_values_set],
	]
	v := arrays[_][_]
]

# null (not collected) used to pass both checks, and so did the port as the string "3306".
bind_address_specific if {
	bind_address := input.mysql.config.bind_address
	_nonempty_string(bind_address)
	not trim_space(bind_address) in {"0.0.0.0", "::", "*"}
}

port_non_default if {
	is_number(input.mysql.config.port)
	input.mysql.config.port != 3306
}

skip_networking_disabled_network if input.mysql.config.skip_networking == "OFF"

skip_name_resolve_enabled if {
	input.mysql.config.skip_name_resolve == "ON"
}

ssl_configured_enabled if {
	_nonempty_string(input.mysql.config.ssl_cert)
	_nonempty_string(input.mysql.config.ssl_key)
	_nonempty_string(input.mysql.config.ssl_ca)
	input.mysql.ssl.enabled == true
}

ssl_type_configured if {
	users := input.mysql.users
	users_without_ssl := [u | u := users[_]; not u.ssl_type in ["ANY", "X509", "SPECIFIED"]; u.user != "mysql.sys"]
	count(users_without_ssl) == 0
}

certificates_valid if {
	ssl_config := input.mysql.ssl
	ssl_config.certificate_valid == true
	is_number(ssl_config.certificate_expires_after)
	ssl_config.certificate_expires_after > 86400000000000 # 24 hours in nanoseconds
}

ssl_strong_crypto if {
	ssl_config := input.mysql.ssl
	is_number(ssl_config.key_size)
	ssl_config.key_size >= 2048
	ssl_config.signature_algorithm in ["SHA256", "SHA384", "SHA512"]
}

require_secure_transport_enabled if {
	input.mysql.config.require_secure_transport == "ON"
}

# v1.5.0 2.15: a list that includes TLSv1 or TLSv1.1 fails. The rule used to pass as soon as one accepted
# version was secure, so "TLSv1.1,TLSv1.2" passed.
tls_version_secure if {
	tls_version := input.mysql.config.tls_version
	is_string(tls_version)
	supported_versions := [trim_space(t) | some t in split(tls_version, ","); trim_space(t) != ""]
	count(supported_versions) > 0
	every v in supported_versions {
		v in {"TLSv1.2", "TLSv1.3"}
	}
}

ssl_cipher_secure if {
	ssl_cipher := input.mysql.config.ssl_cipher

	# an empty or uncollected list means the server defaults, which is not a restricted list
	_nonempty_string(ssl_cipher)

	# checked condition — no weak ciphers
	not contains(ssl_cipher, "DES")
	not contains(ssl_cipher, "RC4")
	not contains(ssl_cipher, "MD5")
}

connection_limits_set if {
	is_number(input.mysql.config.max_connections)
	input.mysql.config.max_connections > 0
	is_number(input.mysql.config.max_user_connections)
	input.mysql.config.max_user_connections > 0
}

connect_timeout_10 if {
	is_number(input.mysql.config.connect_timeout)
	input.mysql.config.connect_timeout <= 10
}

timeout_values_set if {
	is_number(input.mysql.config.interactive_timeout)
	input.mysql.config.interactive_timeout > 0
	is_number(input.mysql.config.wait_timeout)
	input.mysql.config.wait_timeout > 0
	is_number(input.mysql.config.interactive_timeout)
	input.mysql.config.interactive_timeout <= 28800 # 8 hours
	is_number(input.mysql.config.wait_timeout)
	input.mysql.config.wait_timeout <= 28800 # 8 hours
}

# Section 9: Replication
replication_violations := [v |
	arrays := [
		["9.1: Replication Traffic must be Secured" | not replication_traffic_secured],
		["9.2: required value of 'master_ssl_verify_server_cert' is 'ON'" | not master_ssl_verify_server_cert_on],
		["9.3: 'master_ssl_ca' must be Set on Slaves" | not master_ssl_ca_set],
		["9.4: 'master_ssl_capath' must be Set on Slaves" | not master_ssl_capath_set],
		["9.5: 'master_ssl_cert' must be Set on Slaves" | not master_ssl_cert_set],
		["9.6: 'master_ssl_key' must be Set on Slaves" | not master_ssl_key_set],
		["9.7: 'master_ssl_crl' must be Set on Slaves" | not master_ssl_crl_set],
		["9.8: 'master_ssl_crlpath' must be Set on Slaves" | not master_ssl_crlpath_set],
		["9.9: required value of 'slave_ssl_verify_server_cert' is 'ON'" | not slave_ssl_verify_server_cert_on],
		["9.10: Replication User must have Limited Privileges" | not replication_user_limited_privileges],
		["9.11: 'log_slave_updates' must be turned on" | not log_slave_updates_enabled_repl],
		["9.12: 'slave_compressed_protocol' must be turned off" | not slave_compressed_protocol_disabled],
		["9.13: 'gtid_mode' must be turned on" | not gtid_mode_enabled],
		["9.14: 'enforce_gtid_consistency' must be turned on" | not enforce_gtid_consistency_enabled],
	]
	v := arrays[_][_]
]

replication_traffic_secured if {
	replication := input.mysql.replication
	replication.ssl_enabled == true
	_nonempty_string(replication.ssl_cert)
	_nonempty_string(replication.ssl_key)
}

master_ssl_verify_server_cert_on if {
	# fail closed: applicability is only established when is_slave is explicitly false
	input.mysql.replication.is_slave == false
}

master_ssl_verify_server_cert_on if {
	input.mysql.replication.is_slave
	input.mysql.config.master_ssl_verify_server_cert == "ON"
}

master_ssl_ca_set if {
	# fail closed: applicability is only established when is_slave is explicitly false
	input.mysql.replication.is_slave == false
}

master_ssl_ca_set if {
	input.mysql.replication.is_slave
	_nonempty_string(input.mysql.config.master_ssl_ca)
}

master_ssl_capath_set if {
	# fail closed: applicability is only established when is_slave is explicitly false
	input.mysql.replication.is_slave == false
}

master_ssl_capath_set if {
	input.mysql.replication.is_slave
	_nonempty_string(input.mysql.config.master_ssl_capath)
}

master_ssl_cert_set if {
	# fail closed: applicability is only established when is_slave is explicitly false
	input.mysql.replication.is_slave == false
}

master_ssl_cert_set if {
	input.mysql.replication.is_slave
	_nonempty_string(input.mysql.config.master_ssl_cert)
}

master_ssl_key_set if {
	# fail closed: applicability is only established when is_slave is explicitly false
	input.mysql.replication.is_slave == false
}

master_ssl_key_set if {
	input.mysql.replication.is_slave
	_nonempty_string(input.mysql.config.master_ssl_key)
}

master_ssl_crl_set if {
	# fail closed: applicability is only established when is_slave is explicitly false
	input.mysql.replication.is_slave == false
}

master_ssl_crl_set if {
	input.mysql.replication.is_slave
	_nonempty_string(input.mysql.config.master_ssl_crl)
}

master_ssl_crlpath_set if {
	# fail closed: applicability is only established when is_slave is explicitly false
	input.mysql.replication.is_slave == false
}

master_ssl_crlpath_set if {
	input.mysql.replication.is_slave
	_nonempty_string(input.mysql.config.master_ssl_crlpath)
}

slave_ssl_verify_server_cert_on if {
	# fail closed: applicability is only established when is_slave is explicitly false
	input.mysql.replication.is_slave == false
}

slave_ssl_verify_server_cert_on if {
	input.mysql.replication.is_slave
	input.mysql.config.slave_ssl_verify_server_cert == "ON"
}

replication_user_limited_privileges if {
	replication_users := input.mysql.replication.users
	super_priv_users := [u | u := replication_users[_]; u.privileges.super_priv == "Y"]
	file_priv_users := [u | u := replication_users[_]; u.privileges.file_priv == "Y"]
	process_priv_users := [u | u := replication_users[_]; u.privileges.process_priv == "Y"]
	excessive_priv_users := array.concat(super_priv_users, array.concat(file_priv_users, process_priv_users))
	count(excessive_priv_users) == 0
}

log_slave_updates_enabled_repl if {
	input.mysql.config.log_slave_updates == "ON"
}

slave_compressed_protocol_disabled if {
	input.mysql.config.slave_compressed_protocol == "OFF"
}

gtid_mode_enabled if {
	input.mysql.config.gtid_mode == "ON"
}

enforce_gtid_consistency_enabled if {
	input.mysql.config.enforce_gtid_consistency == "ON"
}

# ---------------------------------------------------------------------------
# Row evidence. The checks above select rows by a field of the row (`u.privileges.file_priv == "Y"`,
# `u.sql_mode`, `count(u.roles) == 0` ...). A row that lacks the field is undefined in that expression, so it
# used to drop out of the list of offending rows and the control passed. Each field a check reads is now
# required on every row, and a row without it is a finding under the recommendation that reads it.
# ---------------------------------------------------------------------------

# [field, type, recommendation]; a field of type "any" must be present (null is a value MySQL reports)
_user_fields := [
	["host", "string", "2.21"],
	["user", "string", "2.22"],
	["privileges", "object", "5.1"],
	["sql_mode", "string", "5.12"],
	["password_strength", "string", "5.13"],
	["password", "string", "5.14"],
	["roles", "array", "5.17"],
	["user_type", "string", "5.18"],
	["default_roles", "array", "7.10"],
	["password_lifetime", "any", "7.11"],
	["ssl_type", "string", "8.6"],
]

_priv_flags := [
	["all_privileges", "5.1"], ["file_priv", "5.2"], ["process_priv", "5.3"], ["super_priv", "5.4"],
	["shutdown_priv", "5.5"], ["create_user_priv", "5.6"], ["grant_priv", "5.7"], ["repl_slave_priv", "5.8"],
]

_rows(path) := rows if {
	rows := object.get(input, path, null)
	is_array(rows)
} else := []

_row_problem(v, type) := "not collected" if {
	type != "any"
	v == null
}

_row_problem(v, type) := sprintf("is not a %s (got %s)", [type, type_name(v)]) if {
	type != "any"
	v != null
	type_name(v) != type
}

mysql_row_evidence_violations contains sprintf("%s: evidence missing — mysql.users[%d].%s %s", [id, i, field, _row_problem(object.get(u, field, null), type)]) if {
	some i, u in _rows(["mysql", "users"])
	is_object(u)
	some [field, type, id] in _user_fields
	type != "any"
	_row_problem(object.get(u, field, null), type)
}

mysql_row_evidence_violations contains sprintf("%s: evidence missing — mysql.users[%d].%s not collected", [id, i, field]) if {
	some i, u in _rows(["mysql", "users"])
	is_object(u)
	some [field, type, id] in _user_fields
	type == "any"
	not field in object.keys(u)
}

mysql_row_evidence_violations contains sprintf("%s: evidence missing — mysql.users[%d] is not an object (got %s)", ["2.22", i, type_name(u)]) if {
	some i, u in _rows(["mysql", "users"])
	not is_object(u)
}

mysql_row_evidence_violations contains sprintf("%s: evidence missing — mysql.users[%d].privileges.%s %s", [id, i, flag, _row_problem(object.get(object.get(u, "privileges", {}), flag, null), "string")]) if {
	some i, u in _rows(["mysql", "users"])
	is_object(u)
	is_object(object.get(u, "privileges", null))
	some [flag, id] in _priv_flags
	_row_problem(object.get(u.privileges, flag, null), "string")
}

# A privilege column of mysql.user is enum('N','Y'): the checks above look for "Y", so any other string
# ("false", "yes", "") used to read as "not granted". Only "Y" and "N" are values.
mysql_row_evidence_violations contains sprintf("%s: evidence invalid — mysql.users[%d].privileges.%s must be \"Y\" or \"N\" (got %s)", [id, i, flag, json.marshal(v)]) if {
	some i, u in _rows(["mysql", "users"])
	is_object(u)
	is_object(object.get(u, "privileges", null))
	some [flag, id] in _priv_flags
	v := object.get(u.privileges, flag, null)
	is_string(v)
	not v in {"Y", "N"}
}

mysql_row_evidence_violations contains sprintf("9.10: evidence invalid — mysql.replication.users[%d].privileges.%s must be \"Y\" or \"N\" (got %s)", [i, flag, json.marshal(v)]) if {
	some i, r in _rows(["mysql", "replication", "users"])
	is_object(r)
	some flag in ["super_priv", "file_priv", "process_priv"]
	v := object.get(object.get(r, "privileges", {}), flag, null)
	is_string(v)
	not v in {"Y", "N"}
}

mysql_row_evidence_violations contains sprintf("1.7: evidence missing — mysql.database_privileges.mysql_db[%d].user %s", [i, _row_problem(object.get(r, "user", null), "string")]) if {
	some i, r in _rows(["mysql", "database_privileges", "mysql_db"])
	is_object(r)
	_row_problem(object.get(r, "user", null), "string")
}

mysql_row_evidence_violations contains sprintf("5.9: evidence missing — mysql.database_grants[%d].db %s", [i, _row_problem(object.get(r, "db", null), "string")]) if {
	some i, r in _rows(["mysql", "database_grants"])
	is_object(r)
	_row_problem(object.get(r, "db", null), "string")
}

mysql_row_evidence_violations contains sprintf("4.2: evidence missing — mysql.databases[%d].name %s", [i, _row_problem(object.get(r, "name", null), "string")]) if {
	some i, r in _rows(["mysql", "databases"])
	is_object(r)
	_row_problem(object.get(r, "name", null), "string")
}

mysql_row_evidence_violations contains sprintf("9.10: evidence missing — mysql.replication.users[%d].privileges.%s %s", [i, flag, _row_problem(object.get(object.get(r, "privileges", {}), flag, null), "string")]) if {
	some i, r in _rows(["mysql", "replication", "users"])
	is_object(r)
	some flag in ["super_priv", "file_priv", "process_priv"]
	_row_problem(object.get(object.get(r, "privileges", {}), flag, null), "string")
}

mysql_row_evidence_violations contains sprintf("1.6: evidence missing — mysql.user_profiles[%d].content %s", [i, _row_problem(object.get(r, "content", null), "string")]) if {
	some i, r in _rows(["mysql", "user_profiles"])
	is_object(r)
	_row_problem(object.get(r, "content", null), "string")
}

# A collection that is present but is not a list (null, a string, an object) iterates as empty, so every check
# that counts offending rows in it used to pass. It is a finding under the first recommendation that reads it.
_mysql_collections := [
	[["mysql", "users"], "2.21"],
	[["mysql", "plugins"], "6.24"],
	[["mysql", "databases"], "4.2"],
	[["mysql", "database_grants"], "5.9"],
	[["mysql", "database_privileges", "mysql_db"], "1.7"],
	[["mysql", "user_profiles"], "1.6"],
	[["mysql", "replication", "users"], "9.10"],
]

mysql_row_evidence_violations contains sprintf("%s: evidence invalid — %s is not a list (got %s)", [id, concat(".", path), type_name(v)]) if {
	some [path, id] in _mysql_collections
	v := object.get(input, path, "__absent__")
	v != "__absent__"
	not is_array(v)
}

# 7.12 reads the two account-locking attributes from every user row.
mysql_row_evidence_violations contains sprintf("7.12: evidence missing — mysql.users[%d].%s not collected", [i, field]) if {
	some i, u in _rows(["mysql", "users"])
	is_object(u)
	some field in ["failed_login_attempts", "password_lock_time"]
	object.get(u, field, null) == null
}

# Why a skip flag did not pass (audit 2026-11-28 M1): missing or wrongly typed evidence is named, so a
# finding is never only "must be Not Started" when the collector did not send the flag.
_mysql_flag_checks := [
	["2.2", "startup_options", "skip_grant_tables", "boolean"],
	["2.3", "startup_options", "skip_networking", "boolean"],
	["2.4", "startup_options", "skip_show_database", "boolean"],
	["4.9", "config", "skip_grant_tables", "OFF"],
	["8.3", "config", "skip_networking", "OFF"],
]

mysql_flag_evidence_violations contains sprintf("%s: evidence missing — mysql.%s.%s not collected", [id, section, flag]) if {
	some [id, section, flag, _] in _mysql_flag_checks
	object.get(input, ["mysql", section, flag], null) == null
}

mysql_flag_evidence_violations contains sprintf("%s: evidence invalid — mysql.%s.%s is not a boolean (got %s)", [id, section, flag, type_name(v)]) if {
	some [id, section, flag, want] in _mysql_flag_checks
	want == "boolean"
	v := object.get(input, ["mysql", section, flag], null)
	v != null
	not is_boolean(v)
}

mysql_flag_evidence_violations contains sprintf("%s: evidence invalid — mysql.%s.%s must be the server value \"ON\" or \"OFF\" (got %s)", [id, section, flag, json.marshal(v)]) if {
	some [id, section, flag, want] in _mysql_flag_checks
	want == "OFF"
	v := object.get(input, ["mysql", section, flag], null)
	v != null
	not v in {"ON", "OFF"}
}
