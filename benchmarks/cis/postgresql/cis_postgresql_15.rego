# METADATA
# title: "CIS PostgreSQL 15 Benchmark v1.2.0 (module numbering)"
# custom:
#   class: security
#   framework: cis_postgresql
#   source: cis
#   domains: [database, postgresql]
#   coverage:
#     checks: 172
#     cited: 172
#     expected: 172
#     found: 172
#     scope: module
#     density: full
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package cis.postgresql_15

import rego.v1

# CIS PostgreSQL 15 Benchmark v1.2.0 (module numbering)
# Numbering (validation 2026-12-25): the ids and the section totals in this module are its own layout, not the
# numbering of the benchmark named; no workbook for this version was used. The report says so (numbering: module).
# This policy implements the CIS benchmarks for PostgreSQL 15 Database Server
# Reference: https://www.cisecurity.org/benchmark/postgresql

# Main compliance evaluation
default compliant := false

compliant if {
	count(violations) == 0
}

# Aggregate all violations across sections
violations := [v |
	arrays := [
		installation_violations,
		directory_file_permissions_violations,
		logging_violations,
		user_access_violations,
		connection_ssl_violations,
		postgresql_settings_violations,
		replication_violations,
		special_requirements_violations,
	]
	v := arrays[_][_]
]

# Generate compliance report
compliance_report := {
	"benchmark": "CIS PostgreSQL 15 Benchmark v1.2.0 (module numbering)",
	"numbering": "module",
	"numbering_note": "The recommendation ids and the totals are this module's own layout, not the numbering of the CIS benchmark named; the PostgreSQL 16 to 18 modules are built from the CIS workbooks.",
	"timestamp": time.now_ns(),
	"total_controls": 172,
	"compliant": compliant,
	"violations_count": count(violations),
	"violations": violations,
	"sections": {
		"installation": {
			"violations": count(installation_violations),
			"controls": 12,
		},
		"directory_file_permissions": {
			"violations": count(directory_file_permissions_violations),
			"controls": 18,
		},
		"logging": {
			"violations": count(logging_violations),
			"controls": 28,
		},
		"user_access": {
			"violations": count(user_access_violations),
			"controls": 32,
		},
		"connection_ssl": {
			"violations": count(connection_ssl_violations),
			"controls": 26,
		},
		"postgresql_settings": {
			"violations": count(postgresql_settings_violations),
			"controls": 42,
		},
		"replication": {
			"violations": count(replication_violations),
			"controls": 10,
		},
		"special_requirements": {
			"violations": count(special_requirements_violations),
			"controls": 4,
		},
	},
}

# Section 1: Installation and Patches
installation_violations := [v |
	arrays := [
		["1.1: packages must be obtained from authorized repositories" | not packages_from_authorized_repos],
		["1.2: systemd service files must be turned on" | not systemd_service_enabled],
		["1.3: checked condition — data cluster initialized successfully" | not data_cluster_initialized],
		["1.4: the installation must be up to date" | not installation_up_to_date],
		["1.5: PostgreSQL must be not running as root" | not postgresql_not_running_as_root],
		["1.6: PostgreSQL installation directories must be secured" | not installation_directories_secured],
		["1.7: PostgreSQL configuration files must be secured" | not config_files_secured],
		["1.8: PostgreSQL subdirectory locations must be outside system directories" | not subdirs_outside_system],
		["1.9: PostgreSQL backup and recovery procedures must be in place" | not backup_recovery_procedures],
		["1.10: PostgreSQL monitoring must be explicitly configured" | not monitoring_configured],
		["1.11: PostgreSQL timezone must match the approved value" | not timezone_set_appropriately],
		["1.12: PostgreSQL locale settings must be explicitly configured" | not locale_settings_configured],
	]
	v := arrays[_][_]
]

packages_from_authorized_repos if {
	installation := input.postgresql.installation
	installation.source == "official_repository"
	installation.verified_signature == true
}

systemd_service_enabled if {
	service := input.postgresql.service
	service.enabled == true
	service.status == "active"
}

data_cluster_initialized if {
	cluster := input.postgresql.cluster
	cluster.initialized == true
	cluster.version == "15"
}

installation_up_to_date if {
	version := input.postgresql.version
	version.current == version.latest_patch
	version.security_updates_applied == true
}

postgresql_not_running_as_root if {
	process := input.postgresql.process
	process.user != "root"
	process.effective_uid != 0
}

installation_directories_secured if {
	dirs := input.postgresql.directories
	dirs.bin_directory.owner == "root"
	dirs.bin_directory.group == "postgres"
	dirs.bin_directory.mode == "755"
}

config_files_secured if {
	config := input.postgresql.config_files
	config.postgresql_conf.owner == "postgres"
	config.postgresql_conf.group == "postgres"
	config.postgresql_conf.mode == "600"
	config.pg_hba_conf.mode == "600"
}

subdirs_outside_system if {
	dirs := input.postgresql.directories
	data_dir := dirs.data_directory
	startswith(data_dir, "/") # an absolute path is required to judge the location
	not startswith(data_dir, "/usr")
	not startswith(data_dir, "/etc")
}

backup_recovery_procedures if {
	backup := input.postgresql.backup
	backup.procedure_documented == true
	backup.automated_backups == true
	backup.recovery_tested == true
}

monitoring_configured if {
	monitoring := input.postgresql.monitoring
	monitoring.enabled == true
	monitoring.log_monitoring == true
	monitoring.performance_monitoring == true
}

timezone_set_appropriately if {
	settings := input.postgresql.settings
	settings.timezone != ""
	settings.timezone != "localtime"
}

locale_settings_configured if {
	locale := input.postgresql.locale
	locale.lc_collate != ""
	locale.lc_ctype != ""
	locale.encoding == "UTF8"
}

# Section 2: Directory and File Permissions
directory_file_permissions_violations := [v |
	arrays := [
		["2.1: the file permissions mask must be correct" | not file_permissions_mask_correct],
		["2.2: the PostgreSQL Data Cluster must be initialized" | not data_cluster_perms_correct],
		["2.3: owner and mode of the data directory must be restrictive" | not data_directory_permissions],
		["2.4: the configuration files must have appropriate permissions" | not config_file_permissions],
		["2.5: the log files must have appropriate permissions" | not log_file_permissions],
		["2.6: the backup files must have appropriate permissions" | not backup_file_permissions],
		["2.7: WAL archive files must have appropriate permissions" | not wal_archive_permissions],
		["2.8: temporary files must have appropriate permissions" | not temp_file_permissions],
		["2.9: tablespace files must have appropriate permissions" | not tablespace_permissions],
		["2.10: socket files must have appropriate permissions" | not socket_file_permissions],
		["2.11: certificate files must have appropriate permissions" | not certificate_file_permissions],
		["2.12: private key files must have appropriate permissions" | not private_key_permissions],
		["2.13: SSL CRL files must have appropriate permissions" | not ssl_crl_permissions],
		["2.14: external configuration files must have appropriate permissions" | not external_config_permissions],
		["2.15: pgpass files must have appropriate permissions" | not pgpass_file_permissions],
		["2.16: service files must have appropriate permissions" | not service_file_permissions],
		["2.17: script files must have appropriate permissions" | not script_file_permissions],
		["2.18: extension files must have appropriate permissions" | not extension_file_permissions],
	]
	v := arrays[_][_]
]

file_permissions_mask_correct if {
	umask := input.postgresql.system.umask
	umask == "077"
}

data_cluster_perms_correct if {
	cluster_perms := input.postgresql.file_permissions.data_cluster
	cluster_perms.owner == "postgres"
	cluster_perms.group == "postgres"
	cluster_perms.mode == "700"
}

data_directory_permissions if {
	data_perms := input.postgresql.file_permissions.data_directory
	data_perms.owner == "postgres"
	data_perms.group == "postgres"
	data_perms.mode == "700"
}

config_file_permissions if {
	config_perms := input.postgresql.file_permissions.config_files
	config_perms.postgresql_conf.mode == "600"
	config_perms.pg_hba_conf.mode == "600"
	config_perms.pg_ident_conf.mode == "600"
}

log_file_permissions if {
	log_perms := input.postgresql.file_permissions.log_files
	log_perms.owner == "postgres"
	log_perms.group == "postgres"
	log_perms.mode == "600"
}

backup_file_permissions if {
	backup_perms := input.postgresql.file_permissions.backup_files
	backup_perms.owner == "postgres"
	backup_perms.group == "postgres"
	backup_perms.mode == "600"
}

wal_archive_permissions if {
	wal_perms := input.postgresql.file_permissions.wal_archive
	wal_perms.owner == "postgres"
	wal_perms.group == "postgres"
	wal_perms.mode == "700"
}

temp_file_permissions if {
	temp_perms := input.postgresql.file_permissions.temp_files
	temp_perms.owner == "postgres"
	temp_perms.group == "postgres"
	temp_perms.mode == "600"
}

tablespace_permissions if {
	tablespace_perms := input.postgresql.file_permissions.tablespaces
	tablespace_perms.owner == "postgres"
	tablespace_perms.group == "postgres"
	tablespace_perms.mode == "700"
}

socket_file_permissions if {
	socket_perms := input.postgresql.file_permissions.socket_files
	socket_perms.owner == "postgres"
	socket_perms.group == "postgres"
	socket_perms.mode == "755"
}

certificate_file_permissions if {
	cert_perms := input.postgresql.file_permissions.certificates
	cert_perms.owner == "postgres"
	cert_perms.group == "postgres"
	cert_perms.mode == "644"
}

private_key_permissions if {
	key_perms := input.postgresql.file_permissions.private_keys
	key_perms.owner == "postgres"
	key_perms.group == "postgres"
	key_perms.mode == "600"
}

ssl_crl_permissions if {
	crl_perms := input.postgresql.file_permissions.ssl_crl
	crl_perms.owner == "postgres"
	crl_perms.group == "postgres"
	crl_perms.mode == "644"
}

external_config_permissions if {
	ext_config_perms := input.postgresql.file_permissions.external_config
	ext_config_perms.owner == "postgres"
	ext_config_perms.group == "postgres"
	ext_config_perms.mode == "600"
}

pgpass_file_permissions if {
	pgpass_perms := input.postgresql.file_permissions.pgpass
	pgpass_perms.owner == "postgres"
	pgpass_perms.group == "postgres"
	pgpass_perms.mode == "600"
}

service_file_permissions if {
	service_perms := input.postgresql.file_permissions.service_files
	service_perms.owner == "root"
	service_perms.group == "root"
	service_perms.mode == "644"
}

script_file_permissions if {
	script_perms := input.postgresql.file_permissions.scripts
	script_perms.owner == "postgres"
	script_perms.group == "postgres"
	script_perms.mode == "755"
}

extension_file_permissions if {
	ext_perms := input.postgresql.file_permissions.extensions
	ext_perms.owner == "root"
	ext_perms.group == "postgres"
	ext_perms.mode == "644"
}

# Section 3: Logging Monitoring and Auditing (Enhanced for PostgreSQL 15)
logging_violations := [v |
	arrays := [
		["3.1: the log destinations must match the approved value" | not log_destinations_correct],
		["3.2: the logging collector must be turned on" | not logging_collector_enabled],
		["3.3: the log file destination directory must match the approved value" | not log_directory_correct],
		["3.4: the filename pattern for log files must match the approved value" | not log_filename_pattern_correct],
		["3.5: the log file permissions must match the approved value" | not log_permissions_correct],
		["3.6: log_truncate_on_rotation must be turned on" | not log_truncate_enabled],
		["3.7: the maximum log file lifetime must match the approved value" | not log_rotation_age_correct],
		["3.8: the maximum log file size must match the approved value" | not log_rotation_size_correct],
		["3.9: the appropriate syslog facility must be selected" | not syslog_facility_correct],
		["3.10: the program name for PostgreSQL syslog messages must be correct" | not syslog_ident_correct],
		["3.11: the correct syslog sequence numbers must be logged" | not syslog_sequence_numbers],
		["3.12: the correct syslog split messages must be logged" | not syslog_split_messages],
		["3.13: 'log_connections' must be turned on" | not log_connections_enabled],
		["3.14: 'log_disconnections' must be turned on" | not log_disconnections_enabled],
		["3.15: 'log_error_verbosity' must match the approved value" | not log_error_verbosity_correct],
		["3.16: 'log_hostname' must match the approved value" | not log_hostname_correct],
		["3.17: 'log_line_prefix' must match the approved value" | not log_line_prefix_correct],
		["3.18: 'log_statement' must match the approved value" | not log_statement_correct],
		["3.19: 'log_timezone' must match the approved value" | not log_timezone_correct],
		["3.20: 'shared_preload_libraries' must match the approved value" | not shared_preload_libraries_correct],
		["3.21: 'pgaudit.log' must match the approved value" | not pgaudit_log_correct],
		["3.22: 'pgaudit.log_catalog' must be turned on" | not pgaudit_log_catalog_enabled],
		["3.23: 'pgaudit.log_parameter' must be turned on" | not pgaudit_log_parameter_enabled],
		["3.24: 'pgaudit.log_level' must match the approved value" | not pgaudit_log_level_correct],
		["3.25: 'log_checkpoints' must be turned on" | not log_checkpoints_enabled],
		["3.26: 'log_lock_waits' must be turned on" | not log_lock_waits_enabled],
		["3.27: 'log_recovery_conflict_waits' must be turned on" | not log_recovery_conflict_waits_enabled],
		["3.28: 'log_parameter_max_length' must match the approved value" | not log_parameter_max_length_set],
	]
	v := arrays[_][_]
]

log_destinations_correct if {
	log_config := input.postgresql.logging
	destinations := log_config.log_destination
	"stderr" in destinations
	not "syslog" in destinations
}

log_destinations_correct if {
	log_config := input.postgresql.logging
	destinations := log_config.log_destination
	"stderr" in destinations
	"syslog" in destinations
	log_config.syslog_configured == true
}

logging_collector_enabled if {
	input.postgresql.logging.logging_collector == "on"
}

log_directory_correct if {
	log_dir := input.postgresql.logging.log_directory
	log_dir != ""
	not startswith(log_dir, "/tmp")
	startswith(log_dir, "/var/log/postgresql")
}

log_directory_correct if {
	log_dir := input.postgresql.logging.log_directory
	log_dir != ""
	not startswith(log_dir, "/tmp")
	startswith(log_dir, "log")
}

log_filename_pattern_correct if {
	log_filename := input.postgresql.logging.log_filename
	contains(log_filename, "%Y")
	contains(log_filename, "%m")
	contains(log_filename, "%d")
}

log_permissions_correct if {
	log_perms := input.postgresql.logging.log_file_mode
	log_perms == "0600"
}

log_truncate_enabled if {
	input.postgresql.logging.log_truncate_on_rotation == "on"
}

log_rotation_age_correct if {
	rotation_age_minutes := _duration_minutes(input.postgresql.logging.log_rotation_age)
	rotation_age_minutes <= 1440 # 1 day
	rotation_age_minutes > 0
}

# PostgreSQL time setting to minutes ("1d", "24h", "60min", "3600s"); a bare number is minutes (log_rotation_age's unit).
_duration_minutes(raw) := m if {
	parts := regex.find_all_string_submatch_n(`^\s*([0-9]+)\s*(ms|s|min|h|d)?\s*$`, sprintf("%v", [raw]), 1)[0]
	mult := {"": 1, "ms": 1 / 60000, "s": 1 / 60, "min": 1, "h": 60, "d": 1440}[parts[2]]
	m := to_number(parts[1]) * mult
}

log_rotation_size_correct if {
	rotation_size := input.postgresql.logging.log_rotation_size
	rotation_size_kb := size_to_kb(rotation_size)
	rotation_size_kb > 0
	rotation_size_kb <= 1048576 # 1024 MB
}

# Parse a PostgreSQL size setting ("10MB", "1GB", "512kB", "1024" = kB by default) to kB
size_to_kb(raw) := kb if {
	m := regex.find_all_string_submatch_n(`^\s*([0-9]+)\s*(kB|MB|GB|TB)?\s*$`, sprintf("%v", [raw]), 1)[0]
	mult := {"": 1, "kB": 1, "MB": 1024, "GB": 1048576, "TB": 1073741824}[m[2]]
	kb := to_number(m[1]) * mult
}

syslog_facility_correct if {
	syslog_facility := input.postgresql.logging.syslog_facility
	syslog_facility in ["LOCAL0", "LOCAL1", "LOCAL2", "LOCAL3", "LOCAL4", "LOCAL5", "LOCAL6", "LOCAL7"]
}

syslog_ident_correct if {
	syslog_ident := input.postgresql.logging.syslog_ident
	syslog_ident == "postgres"
}

syslog_sequence_numbers if {
	input.postgresql.logging.syslog_sequence_numbers == "on"
}

syslog_split_messages if {
	input.postgresql.logging.syslog_split_messages == "on"
}

log_connections_enabled if {
	input.postgresql.logging.log_connections == "on"
}

log_disconnections_enabled if {
	input.postgresql.logging.log_disconnections == "on"
}

log_error_verbosity_correct if {
	error_verbosity := input.postgresql.logging.log_error_verbosity
	error_verbosity == "verbose"
}

# log_hostname off: no reverse DNS lookup on every connection; the client address is logged by %h instead.
log_hostname_correct if {
	input.postgresql.logging.log_hostname == "off"
}

log_line_prefix_correct if {
	line_prefix := input.postgresql.logging.log_line_prefix
	_prefix_has_timestamp(line_prefix)
	contains(line_prefix, "%u")
	contains(line_prefix, "%d")
	contains(line_prefix, "%p")
}

# a time stamp, with (%m) or without (%t) milliseconds; the benchmark's example prefix uses %m.
_prefix_has_timestamp(p) if contains(p, "%t")

_prefix_has_timestamp(p) if contains(p, "%m")

log_statement_correct if {
	log_statement := input.postgresql.logging.log_statement
	log_statement in ["ddl", "mod", "all"]
}

log_timezone_correct if {
	log_timezone := input.postgresql.logging.log_timezone
	log_timezone != ""
}

shared_preload_libraries_correct if {
	preload_libs := input.postgresql.settings.shared_preload_libraries
	"pgaudit" in preload_libs
}

pgaudit_log_correct if {
	pgaudit_log := input.postgresql.pgaudit.log
	pgaudit_settings := {trim_space(t) | some t in split(pgaudit_log, ",")}
	pgaudit_covers(pgaudit_settings)
}

# "all" is the superset of every class; otherwise both ddl and write are required
pgaudit_covers(settings) if "all" in settings

pgaudit_covers(settings) if {
	"ddl" in settings
	"write" in settings
}

pgaudit_log_catalog_enabled if {
	input.postgresql.pgaudit.log_catalog == "on"
}

pgaudit_log_parameter_enabled if {
	input.postgresql.pgaudit.log_parameter == "on"
}

pgaudit_log_level_correct if {
	pgaudit_log_level := input.postgresql.pgaudit.log_level
	pgaudit_log_level in ["log", "notice"]
}

log_checkpoints_enabled if {
	input.postgresql.logging.log_checkpoints == "on"
}

log_lock_waits_enabled if {
	input.postgresql.logging.log_lock_waits == "on"
}

log_recovery_conflict_waits_enabled if {
	input.postgresql.logging.log_recovery_conflict_waits == "on"
}

log_parameter_max_length_set if {
	log_param_max_length := input.postgresql.logging.log_parameter_max_length
	is_number(log_param_max_length)
	log_param_max_length >= 0
	log_param_max_length <= 1024
}

# Section 4: User Access and Authorization (Enhanced for PostgreSQL 15)
user_access_violations := [v |
	arrays := [
		["4.1: sudo must match the approved configuration" | not sudo_configured_correctly],
		["4.2: excessive administrative privileges must be revoked" | not excessive_admin_privileges_revoked],
		["4.3: excessive function privileges must be revoked" | not excessive_function_privileges_revoked],
		["4.4: excessive DML privileges must be revoked" | not excessive_dml_privileges_revoked],
		["4.5: row level security must be turned on when supported" | not row_level_security_enabled],
		["4.6: the PostgreSQL default administrative database 'postgres' must be protected" | not postgres_db_protected],
		["4.7: database names must be not descriptive or default" | not database_names_appropriate],
		["4.8: the PostgreSQL version must be not easily identifiable" | not version_not_identifiable],
		["4.9: role-based authentication must be explicitly configured" | not role_based_auth_configured],
		["4.10: password authentication must be required for local connections" | not password_auth_local_required],
		["4.11: password complexity rules must be explicitly configured" | not password_complexity_configured],
		["4.12: password expiration must be enforced" | not password_expiration_enforced],
		["4.13: account lockout policies must be enforced" | not account_lockout_enforced],
		["4.14: minimum password age must be enforced" | not min_password_age_enforced],
		["4.15: password history must be enforced" | not password_history_enforced],
		["4.16: login events must be monitored" | not login_events_monitored],
		["4.17: superuser account usage must be limited to named principals" | not superuser_usage_limited],
		["4.18: role membership must be controlled" | not role_membership_controlled],
		["4.19: object ownership must be controlled" | not object_ownership_controlled],
		["4.20: schema usage must be controlled" | not schema_usage_controlled],
		["4.21: table access must be controlled" | not table_access_controlled],
		["4.22: column-level security must be implemented" | not column_level_security_implemented],
		["4.23: function execution must be controlled" | not function_execution_controlled],
		["4.24: sequence access must be controlled" | not sequence_access_controlled],
		["4.25: foreign data wrapper access must be controlled" | not fdw_access_controlled],
		["4.26: language usage must be controlled" | not language_usage_controlled],
		["4.27: large object access must be controlled" | not large_object_access_controlled],
		["4.28: tablespace usage must be controlled" | not tablespace_usage_controlled],
		["4.29: checked condition — publication and subscription security" | not publication_subscription_security],
		["4.30: parallel query security must be explicitly configured" | not parallel_query_security],
		["4.31: predefined roles must be used appropriately" | not predefined_roles_appropriate],
		["4.32: security definer functions must be reviewed" | not security_definer_functions_reviewed],
	]
	v := arrays[_][_]
]

sudo_configured_correctly if {
	sudo_config := input.postgresql.system.sudo_config
	_all_rows_given(sudo_config)
	postgres_sudo := [rule | rule := sudo_config[_]; rule.user == "postgres"]
	count(postgres_sudo) > 0
	count([r | some r in postgres_sudo; r.allow_all_commands]) == 0
}

excessive_admin_privileges_revoked if {
	users := input.postgresql.users
	_all_rows_given(users)
	superusers := [u | u := users[_]; u.is_superuser == true]
	superuser_count := count(superusers)
	superuser_count <= 2
}

excessive_function_privileges_revoked if {
	functions := input.postgresql.functions
	_all_rows_given(functions)
	public_functions := [f | f := functions[_]; "public" in f.execute_privileges]
	dangerous_public_functions := [f |
		f := public_functions[_]
		f.language in ["plpgsql", "c", "internal"]
	]
	count(dangerous_public_functions) == 0
}

excessive_dml_privileges_revoked if {
	roles := input.postgresql.roles
	_all_rows_given(roles)
	public_role := [r | r := roles[_]; r.name == "public"][0]
	not "CONNECT" in public_role.privileges
	not "CREATE" in public_role.privileges
}

row_level_security_enabled if {
	tables := input.postgresql.tables
	_all_rows_given(tables)
	sensitive_tables := [t | t := tables[_]; t.contains_sensitive_data == true]
	rls_enabled_tables := [t | t := sensitive_tables[_]; t.row_level_security == true]
	count(rls_enabled_tables) == count(sensitive_tables)
}

postgres_db_protected if {
	databases := input.postgresql.databases
	_all_rows_given(databases)
	postgres_db := [db | db := databases[_]; db.name == "postgres"][0]
	postgres_db.public_access == false
	is_number(postgres_db.connection_limit)
	postgres_db.connection_limit > 0
}

database_names_appropriate if {
	databases := input.postgresql.databases
	_all_rows_given(databases)
	default_names := ["postgres", "template0", "template1"]
	user_databases := [db | db := databases[_]; not db.name in default_names]

	# whole name tokens only: "product_catalog" or "latest_orders" are not environment names
	prod_names := [db | db := user_databases[_]; name_has_token(db.name, {"prod", "production"})]
	test_names := [db | db := user_databases[_]; name_has_token(db.name, {"test"})]
	dev_names := [db | db := user_databases[_]; name_has_token(db.name, {"dev", "development"})]
	count(prod_names) == 0
	count(test_names) == 0
	count(dev_names) == 0
}

name_has_token(name, tokens) if {
	some t in regex.split(`[^a-z0-9]+`, lower(name))
	t in tokens
}

version_not_identifiable if {
	server_settings := input.postgresql.settings
	server_settings.server_version_num_hidden == true
}

role_based_auth_configured if {
	auth_config := input.postgresql.authentication
	role_based_entries := [entry |
		entry := auth_config.pg_hba_entries[_]
		entry.auth_method in ["md5", "scram-sha-256"]
	]
	count(role_based_entries) > 0
}

password_auth_local_required if {
	auth_config := input.postgresql.authentication
	local_entries := [entry |
		entry := auth_config.pg_hba_entries[_]
		entry.connection_type == "local"
	]
	password_local_entries := [entry |
		entry := local_entries[_]
		entry.auth_method in ["md5", "scram-sha-256"]
	]
	count(password_local_entries) == count(local_entries)
}

password_complexity_configured if {
	password_config := input.postgresql.password_policy
	is_number(password_config.min_length)
	password_config.min_length >= 8
	password_config.require_mixed_case == true
	password_config.require_numbers == true
	password_config.require_symbols == true
}

password_expiration_enforced if {
	users := input.postgresql.users
	_all_rows_given(users)
	users_with_expiration := [u | u := users[_]; u.password_expires_at != null]
	count(users_with_expiration) == count(users)
}

account_lockout_enforced if {
	lockout_config := input.postgresql.account_lockout
	lockout_config.enabled == true
	is_number(lockout_config.max_failed_attempts)
	lockout_config.max_failed_attempts <= 5
	is_number(lockout_config.lockout_duration)
	lockout_config.lockout_duration >= 300 # 5 minutes
}

min_password_age_enforced if {
	password_config := input.postgresql.password_policy
	is_number(password_config.min_age_days)
	password_config.min_age_days >= 1
}

password_history_enforced if {
	password_config := input.postgresql.password_policy
	is_number(password_config.history_count)
	password_config.history_count >= 5
}

login_events_monitored if {
	monitoring := input.postgresql.monitoring
	monitoring.login_events == true
	monitoring.failed_login_events == true
}

superuser_usage_limited if {
	superuser_activity := input.postgresql.superuser_activity
	superuser_activity.regular_usage == false
	superuser_activity.emergency_only == true
}

role_membership_controlled if {
	roles := input.postgresql.roles
	_all_rows_given(roles)
	inherited_roles := [r | r := roles[_]; count(r.members) > 0]
	documented_roles := [r | r := inherited_roles[_]; r.membership_documented == true]
	count(documented_roles) == count(inherited_roles)
}

object_ownership_controlled if {
	objects := input.postgresql.objects
	_all_rows_given(objects)
	owned_by_users := [obj | obj := objects[_]; obj.owner_type == "user"]
	sensitive_owned := [obj | obj := owned_by_users[_]; obj.sensitive == true]
	count(sensitive_owned) == 0
}

schema_usage_controlled if {
	schemas := input.postgresql.schemas
	_all_rows_given(schemas)
	public_schema := [s | s := schemas[_]; s.name == "public"][0]
	not "CREATE" in public_schema.default_privileges
	not "USAGE" in public_schema.default_privileges
}

table_access_controlled if {
	tables := input.postgresql.tables
	_all_rows_given(tables)
	public_readable_tables := [t | t := tables[_]; "public" in t.select_privileges]
	count(public_readable_tables) == 0
}

column_level_security_implemented if {
	columns := input.postgresql.columns
	_all_rows_given(columns)
	sensitive_columns := [c | c := columns[_]; c.contains_pii == true]
	secured_columns := [c | c := sensitive_columns[_]; c.access_controlled == true]
	count(secured_columns) == count(sensitive_columns)
}

function_execution_controlled if {
	functions := input.postgresql.functions
	_all_rows_given(functions)
	public_executable := [f | f := functions[_]; "public" in f.execute_privileges]
	security_definer_functions := [f | f := public_executable[_]; f.security_definer == true]
	count(security_definer_functions) == 0
}

sequence_access_controlled if {
	sequences := input.postgresql.sequences
	_all_rows_given(sequences)
	public_sequences := [s | s := sequences[_]; "public" in s.usage_privileges]
	count(public_sequences) == 0
}

fdw_access_controlled if {
	fdws := input.postgresql.foreign_data_wrappers
	_all_rows_given(fdws)
	public_fdws := [f | f := fdws[_]; "public" in f.usage_privileges]
	count(public_fdws) == 0
}

language_usage_controlled if {
	languages := input.postgresql.languages
	_all_rows_given(languages)
	trusted_languages := [l | l := languages[_]; l.trusted == true]
	public_languages := [l | l := trusted_languages[_]; "public" in l.usage_privileges]
	count(public_languages) == 0
}

large_object_access_controlled if {
	large_objects := input.postgresql.large_objects
	_all_rows_given(large_objects)
	public_readable_los := [lo | lo := large_objects[_]; "public" in lo.select_privileges]
	count(public_readable_los) == 0
}

tablespace_usage_controlled if {
	tablespaces := input.postgresql.tablespaces
	_all_rows_given(tablespaces)
	public_tablespaces := [ts | ts := tablespaces[_]; "public" in ts.create_privileges]
	count(public_tablespaces) == 0
}

publication_subscription_security if {
	publications := input.postgresql.publications
	_all_rows_given(publications)
	subscriptions := input.postgresql.subscriptions
	_all_rows_given(subscriptions)

	secure_publications := [p | p := publications[_]; p.access_controlled == true]
	secure_subscriptions := [s | s := subscriptions[_]; s.ssl_required == true]

	count(secure_publications) == count(publications)
	count(secure_subscriptions) == count(subscriptions)
}

parallel_query_security if {
	parallel_config := input.postgresql.parallel_query
	is_number(parallel_config.max_parallel_workers_per_gather)
	parallel_config.max_parallel_workers_per_gather <= 4
	is_number(parallel_config.parallel_tuple_cost)
	parallel_config.parallel_tuple_cost >= 0.1
}

predefined_roles_appropriate if {
	predefined_roles := input.postgresql.predefined_roles
	role_usage := predefined_roles.usage
	role_usage.pg_read_all_data_justified == true
	role_usage.pg_write_all_data_justified == true
	role_usage.pg_read_all_settings_controlled == true
}

security_definer_functions_reviewed if {
	security_definer_functions := input.postgresql.security_definer_functions
	_all_rows_given(security_definer_functions)
	reviewed_functions := [f | f := security_definer_functions[_]; f.security_reviewed == true]
	count(reviewed_functions) == count(security_definer_functions)
}

# Section 5: Connection and Login (Enhanced for PostgreSQL 15)
connection_ssl_violations := [v |
	arrays := [
		["5.1: login via 'local' socket must match the approved configuration" | not local_socket_configured],
		["5.2: login via 'host' TCP/IP socket must match the approved configuration" | not host_tcp_configured],
		["5.3: SSL must be turned on and configured correctly" | not ssl_enabled_configured],
		["5.4: SSL certificate and key files must be correctly configured" | not ssl_cert_key_configured],
		["5.5: SSL certificate authority file must be correctly configured" | not ssl_ca_configured],
		["5.6: SSL certificate revocation list must be explicitly configured" | not ssl_crl_configured],
		["5.7: SSL ciphers must be explicitly configured appropriately" | not ssl_ciphers_appropriate],
		["5.8: SSL key exchange must be explicitly configured appropriately" | not ssl_key_exchange_appropriate],
		["5.9: connection_limit must be explicitly configured" | not connection_limit_configured],
		["5.10: connection timeout must be explicitly configured" | not connection_timeout_configured],
		["5.11: superuser connection restrictions must be explicitly configured" | not superuser_connection_restricted],
		["5.12: database connection restrictions must be explicitly configured" | not database_connection_restricted],
		["5.13: IP address restrictions must be explicitly configured" | not ip_address_restrictions_configured],
		["5.14: authentication timeout must be explicitly configured" | not authentication_timeout_configured],
		["5.15: TCP keepalives must be explicitly configured" | not tcp_keepalives_configured],
		["5.16: statement timeout must be explicitly configured" | not statement_timeout_configured],
		["5.17: idle timeout must be explicitly configured" | not idle_timeout_configured],
		["5.18: connection encryption must be required" | not connection_encryption_required],
		["5.19: client authentication must match the approved configuration" | not client_auth_configured],
		["5.20: trust authentication must be not used" | not trust_auth_not_used],
		["5.21: peer authentication must be used appropriately" | not peer_auth_appropriate],
		["5.22: certificate authentication must be explicitly configured for appropriate connections" | not cert_auth_configured],
		["5.23: GSSAPI authentication must be explicitly configured securely" | not gssapi_auth_secure],
		["5.24: SCRAM-SHA-256 must be preferred over MD5" | not scram_sha256_preferred],
		["5.25: SSL passphrase command must be explicitly configured securely" | not ssl_passphrase_command_secure],
		["5.26: ssl_library must match the approved value" | not ssl_library_appropriate],
	]
	v := arrays[_][_]
]

local_socket_configured if {
	auth_config := input.postgresql.authentication
	local_entries := [entry |
		entry := auth_config.pg_hba_entries[_]
		entry.connection_type == "local"
	]
	count(local_entries) > 0
	appropriate_local := [entry |
		entry := local_entries[_]
		entry.auth_method in ["peer", "md5", "scram-sha-256"]
	]
	count(appropriate_local) == count(local_entries)
}

host_tcp_configured if {
	auth_config := input.postgresql.authentication
	host_entries := [entry |
		entry := auth_config.pg_hba_entries[_]
		entry.connection_type == "host"
	]
	ssl_required_entries := [entry |
		entry := host_entries[_]
		entry.ssl_required == true
	]
	count(ssl_required_entries) == count(host_entries)
}

ssl_enabled_configured if {
	ssl_config := input.postgresql.ssl
	ssl_config.enabled == true
	ssl_config.ssl_cert_file != ""
	ssl_config.ssl_key_file != ""
}

ssl_cert_key_configured if {
	ssl_config := input.postgresql.ssl
	ssl_config.ssl_cert_file != ""
	ssl_config.ssl_key_file != ""
	ssl_config.certificate_valid == true
	ssl_config.private_key_valid == true
}

ssl_ca_configured if {
	ssl_config := input.postgresql.ssl
	ssl_config.ssl_ca_file != ""
	ssl_config.ca_certificate_valid == true
}

ssl_crl_configured if {
	ssl_config := input.postgresql.ssl
	ssl_config.ssl_crl_file != ""
}

ssl_ciphers_appropriate if {
	ssl_config := input.postgresql.ssl
	ssl_ciphers := ssl_config.ssl_ciphers
	weak_ciphers := ["NULL", "aNULL", "eNULL", "EXPORT", "DES", "RC4", "MD5"]
	weak_found := [cipher | cipher := weak_ciphers[_]; contains(ssl_ciphers, cipher)]
	count(weak_found) == 0
}

ssl_key_exchange_appropriate if {
	ssl_config := input.postgresql.ssl
	ssl_config.ssl_ecdh_curve != ""
	ssl_config.ssl_dh_params_file != ""
}

connection_limit_configured if {
	connection_config := input.postgresql.connection
	is_number(connection_config.max_connections)
	connection_config.max_connections > 0
	connection_config.max_connections <= 200
}

connection_timeout_configured if {
	timeout_config := input.postgresql.timeouts
	is_number(timeout_config.tcp_user_timeout)
	timeout_config.tcp_user_timeout > 0
	timeout_config.tcp_user_timeout <= 60000
}

superuser_connection_restricted if {
	superuser_config := input.postgresql.superuser_restrictions
	is_number(superuser_config.connection_limit)
	superuser_config.connection_limit >= 0 # -1 is "no limit" (CREATE ROLE)
	superuser_config.connection_limit <= 5
	superuser_config.source_ip_restricted == true
}

database_connection_restricted if {
	databases := input.postgresql.databases
	is_array(databases)

	# a limit is a number (pg_database.datconnlimit): a string compares greater than any number and used to pass
	restricted_dbs := [db | db := databases[_]; is_number(db.connection_limit); db.connection_limit > 0]
	count(restricted_dbs) == count(databases)
}

ip_address_restrictions_configured if {
	auth_config := input.postgresql.authentication
	host_entries := [entry |
		entry := auth_config.pg_hba_entries[_]
		entry.connection_type == "host"
	]
	wildcard_entries := [entry |
		entry := host_entries[_]
		entry.address in ["0.0.0.0/0", "::/0", "all"]
	]
	count(wildcard_entries) == 0
}

authentication_timeout_configured if {
	auth_config := input.postgresql.authentication
	is_number(auth_config.authentication_timeout)
	auth_config.authentication_timeout <= 60
	auth_config.authentication_timeout > 0
}

tcp_keepalives_configured if {
	tcp_config := input.postgresql.tcp_keepalives
	is_number(tcp_config.tcp_keepalives_idle)
	tcp_config.tcp_keepalives_idle > 0 # 0 selects the operating system default, usually two hours
	tcp_config.tcp_keepalives_idle <= 600
	is_number(tcp_config.tcp_keepalives_interval)
	tcp_config.tcp_keepalives_interval > 0 # 0 selects the operating system default
	tcp_config.tcp_keepalives_interval <= 30
	is_number(tcp_config.tcp_keepalives_count)
	tcp_config.tcp_keepalives_count > 0 # 0 selects the operating system default
	tcp_config.tcp_keepalives_count <= 3
}

statement_timeout_configured if {
	timeout_config := input.postgresql.timeouts
	is_number(timeout_config.statement_timeout)
	timeout_config.statement_timeout > 0
	timeout_config.statement_timeout <= 1800000 # 30 minutes
}

idle_timeout_configured if {
	timeout_config := input.postgresql.timeouts
	is_number(timeout_config.idle_in_transaction_session_timeout)
	timeout_config.idle_in_transaction_session_timeout > 0
	timeout_config.idle_in_transaction_session_timeout <= 600000 # 10 minutes
}

connection_encryption_required if {
	ssl_config := input.postgresql.ssl
	ssl_config.ssl_prefer_server_ciphers == true
	ssl_config.ssl_min_protocol_version in ["TLSv1.2", "TLSv1.3"]
}

client_auth_configured if {
	auth_config := input.postgresql.authentication
	strong_auth_entries := [entry |
		entry := auth_config.pg_hba_entries[_]
		entry.auth_method in ["scram-sha-256", "cert", "ldap", "radius"]
	]
	count(strong_auth_entries) > 0
}

trust_auth_not_used if {
	auth_config := input.postgresql.authentication
	trust_entries := [entry |
		entry := auth_config.pg_hba_entries[_]
		entry.auth_method == "trust"
	]
	count(trust_entries) == 0
}

peer_auth_appropriate if {
	auth_config := input.postgresql.authentication
	peer_entries := [entry |
		entry := auth_config.pg_hba_entries[_]
		entry.auth_method == "peer"
	]
	local_peer_entries := [entry |
		entry := peer_entries[_]
		entry.connection_type == "local"
	]
	count(local_peer_entries) == count(peer_entries)
}

cert_auth_configured if {
	auth_config := input.postgresql.authentication
	cert_entries := [entry |
		entry := auth_config.pg_hba_entries[_]
		entry.auth_method == "cert"
	]
	ssl_cert_entries := [entry |
		entry := cert_entries[_]
		entry.ssl_required == true
	]
	count(ssl_cert_entries) == count(cert_entries)
}

gssapi_auth_secure if {
	auth_config := input.postgresql.authentication
	gssapi_entries := [entry |
		entry := auth_config.pg_hba_entries[_]
		entry.auth_method == "gss"
	]
	secure_gssapi_entries := [entry |
		entry := gssapi_entries[_]
		entry.include_realm == false
		entry.krb_realm != ""
	]
	count(secure_gssapi_entries) == count(gssapi_entries)
}

scram_sha256_preferred if {
	auth_config := input.postgresql.authentication
	password_entries := [entry |
		entry := auth_config.pg_hba_entries[_]
		entry.auth_method in ["md5", "scram-sha-256"]
	]
	scram_entries := [entry |
		entry := password_entries[_]
		entry.auth_method == "scram-sha-256"
	]
	count(scram_entries) >= count(password_entries) / 2
}

ssl_passphrase_command_secure if {
	ssl_config := input.postgresql.ssl
	passphrase_command := ssl_config.ssl_passphrase_command
	passphrase_command != ""

	# match the commands as whole words ("locate" must not match "cat")
	not regex.match(`(^|[\s/;|&])(echo|cat)($|[\s;|&])`, lower(passphrase_command))
}

ssl_library_appropriate if {
	ssl_config := input.postgresql.ssl
	ssl_library := ssl_config.ssl_library
	ssl_library == "openssl"
}

# Section 6: PostgreSQL Settings (Enhanced for PostgreSQL 15)
postgresql_settings_violations := [v |
	arrays := [
		["6.1: 'backend' runtime parameters must match the approved configuration" | not backend_params_configured],
		["6.2: 'postgresql.conf' file must be secured" | not postgresql_conf_secured],
		["6.3: 'FIPS 140-2' OpenSSL Cryptography must be Used" | not fips_140_2_used],
		["6.4: 'ssl_renegotiation_limit' must be turned off" | not ssl_renegotiation_disabled],
		["6.5: 'shared_preload_libraries' must match the approved configuration" | not shared_preload_libs_configured],
		["6.6: 'dynamic_library_path' must be blank" | not dynamic_library_path_empty],
		["6.7: 'local_preload_libraries' must be blank" | not local_preload_libraries_empty],
		["6.8: 'session_preload_libraries' must be blank" | not session_preload_libraries_empty],
		["6.9: 'shared_buffers' must match the approved configuration" | not shared_buffers_configured],
		["6.10: 'max_connections' must match the approved configuration" | not max_connections_configured],
		["6.11: 'work_mem' must match the approved configuration" | not work_mem_configured],
		["6.12: 'maintenance_work_mem' must match the approved configuration" | not maintenance_work_mem_configured],
		["6.13: 'effective_cache_size' must match the approved configuration" | not effective_cache_size_configured],
		["6.14: 'checkpoint_completion_target' must match the approved configuration" | not checkpoint_completion_target_configured],
		["6.15: 'wal_buffers' must match the approved configuration" | not wal_buffers_configured],
		["6.16: 'max_wal_senders' must match the approved configuration" | not max_wal_senders_configured],
		["6.17: 'max_replication_slots' must match the approved configuration" | not max_replication_slots_configured],
		["6.18: 'hot_standby' must match the approved value" | not hot_standby_configured],
		["6.19: 'wal_level' must match the approved configuration" | not wal_level_configured],
		["6.20: 'archive_mode' must be turned on" | not archive_mode_enabled],
		["6.21: 'archive_command' must match the approved value" | not archive_command_configured],
		["6.22: 'archive_timeout' must match the approved configuration" | not archive_timeout_configured],
		["6.23: 'max_wal_size' must match the approved value" | not max_wal_size_configured],
		["6.24: 'min_wal_size' must match the approved value" | not min_wal_size_configured],
		["6.25: 'wal_keep_size' must match the approved configuration" | not wal_keep_size_configured],
		["6.26: 'wal_compression' must be turned on" | not wal_compression_enabled],
		["6.27: 'fsync' must be turned on" | not fsync_enabled],
		["6.28: 'synchronous_commit' must be turned on" | not synchronous_commit_enabled],
		["6.29: 'full_page_writes' must be turned on" | not full_page_writes_enabled],
		["6.30: 'wal_sync_method' must match the approved value" | not wal_sync_method_configured],
		["6.31: 'random_page_cost' must match the approved value" | not random_page_cost_configured],
		["6.32: 'seq_page_cost' must match the approved value" | not seq_page_cost_configured],
		["6.33: 'cpu_tuple_cost' must match the approved value" | not cpu_tuple_cost_configured],
		["6.34: 'cpu_index_tuple_cost' must match the approved value" | not cpu_index_tuple_cost_configured],
		["6.35: 'cpu_operator_cost' must match the approved value" | not cpu_operator_cost_configured],
		["6.36: 'vacuum_cost_delay' must match the approved configuration" | not vacuum_cost_delay_configured],
		["6.37: 'autovacuum' must be turned on" | not autovacuum_enabled],
		["6.38: 'track_counts' must be turned on" | not track_counts_enabled],
		["6.39: 'huge_pages' must be explicitly configured appropriately" | not huge_pages_configured],
		["6.40: 'max_parallel_workers' must match the approved configuration" | not max_parallel_workers_configured],
		["6.41: 'wal_init_zero' must be turned on for security" | not wal_init_zero_enabled],
		["6.42: 'wal_recycle' must be turned off for security" | not wal_recycle_disabled],
	]
	v := arrays[_][_]
]

backend_params_configured if {
	backend_config := input.postgresql.backend_settings
	backend_config.track_activities == true
	backend_config.track_counts == true
	backend_config.track_io_timing == true
}

postgresql_conf_secured if {
	config_security := input.postgresql.config_security
	config_security.postgresql_conf_readable_by_postgres_only == true
	config_security.includes_secured == true
}

fips_140_2_used if {
	crypto_config := input.postgresql.cryptography
	crypto_config.fips_140_2_enabled == true
	crypto_config.openssl_fips_mode == true
}

ssl_renegotiation_disabled if {
	ssl_config := input.postgresql.ssl
	ssl_config.ssl_renegotiation_limit == 0
}

shared_preload_libs_configured if {
	preload_config := input.postgresql.preload_libraries
	shared_libs := preload_config.shared_preload_libraries
	approved_libs := ["pgaudit", "pg_stat_statements", "auto_explain"]
	unapproved_libs := [lib | lib := shared_libs[_]; not lib in approved_libs]
	count(unapproved_libs) == 0
}

dynamic_library_path_empty if {
	library_config := input.postgresql.library_settings
	library_config.dynamic_library_path == ""
}

local_preload_libraries_empty if {
	preload_config := input.postgresql.preload_libraries
	preload_config.local_preload_libraries == ""
}

session_preload_libraries_empty if {
	preload_config := input.postgresql.preload_libraries
	preload_config.session_preload_libraries == ""
}

shared_buffers_configured if {
	memory_config := input.postgresql.memory_settings
	shared_buffers_mb := memory_config.shared_buffers_mb
	total_memory_mb := memory_config.total_system_memory_mb
	shared_buffers_percent := (shared_buffers_mb / total_memory_mb) * 100
	is_number(shared_buffers_percent)
	shared_buffers_percent >= 20
	shared_buffers_percent <= 40
}

max_connections_configured if {
	connection_config := input.postgresql.connection_settings
	max_connections := connection_config.max_connections
	is_number(max_connections)
	max_connections >= 10
	max_connections <= 500
}

work_mem_configured if {
	memory_config := input.postgresql.memory_settings
	work_mem_mb := memory_config.work_mem_mb
	is_number(work_mem_mb)
	work_mem_mb >= 4
	work_mem_mb <= 1024
}

maintenance_work_mem_configured if {
	memory_config := input.postgresql.memory_settings
	maintenance_work_mem_mb := memory_config.maintenance_work_mem_mb
	is_number(maintenance_work_mem_mb)
	maintenance_work_mem_mb >= 64
	maintenance_work_mem_mb <= 2048
}

effective_cache_size_configured if {
	memory_config := input.postgresql.memory_settings
	effective_cache_size_mb := memory_config.effective_cache_size_mb
	total_memory_mb := memory_config.total_system_memory_mb
	cache_size_percent := (effective_cache_size_mb / total_memory_mb) * 100
	is_number(cache_size_percent)
	cache_size_percent >= 50
	cache_size_percent <= 75
}

checkpoint_completion_target_configured if {
	checkpoint_config := input.postgresql.checkpoint_settings
	completion_target := checkpoint_config.checkpoint_completion_target
	is_number(completion_target)
	completion_target >= 0.5
	completion_target <= 0.9
}

wal_buffers_configured if {
	wal_config := input.postgresql.wal_settings
	wal_buffers_mb := wal_config.wal_buffers_mb
	is_number(wal_buffers_mb)
	wal_buffers_mb >= 16
	wal_buffers_mb <= 64
}

max_wal_senders_configured if {
	replication_config := input.postgresql.replication_settings
	max_wal_senders := replication_config.max_wal_senders
	is_number(max_wal_senders)
	max_wal_senders >= 0
	max_wal_senders <= 10
}

max_replication_slots_configured if {
	replication_config := input.postgresql.replication_settings
	max_replication_slots := replication_config.max_replication_slots
	is_number(max_replication_slots)
	max_replication_slots >= 0
	max_replication_slots <= 10
}

hot_standby_configured if {
	standby_config := input.postgresql.standby_settings
	standby_config.hot_standby == "on"
}

wal_level_configured if {
	wal_config := input.postgresql.wal_settings
	wal_level := wal_config.wal_level
	wal_level in ["replica", "logical"]
}

archive_mode_enabled if {
	archive_config := input.postgresql.archive_settings
	archive_config.archive_mode == "on"
}

archive_command_configured if {
	archive_config := input.postgresql.archive_settings
	archive_command := archive_config.archive_command
	archive_command != ""
	not archive_command == "test ! -f /tmp/%f && cp %p /tmp/%f"
}

archive_timeout_configured if {
	archive_config := input.postgresql.archive_settings
	archive_timeout := archive_config.archive_timeout
	is_number(archive_timeout)
	archive_timeout > 0
	archive_timeout <= 3600 # 1 hour
}

max_wal_size_configured if {
	wal_config := input.postgresql.wal_settings
	max_wal_size_gb := wal_config.max_wal_size_gb
	is_number(max_wal_size_gb)
	max_wal_size_gb >= 1
	max_wal_size_gb <= 100
}

min_wal_size_configured if {
	wal_config := input.postgresql.wal_settings
	min_wal_size_mb := wal_config.min_wal_size_mb
	is_number(min_wal_size_mb)
	min_wal_size_mb >= 80
	min_wal_size_mb <= 2048
}

wal_keep_size_configured if {
	wal_config := input.postgresql.wal_settings
	wal_keep_size_mb := wal_config.wal_keep_size_mb
	is_number(wal_keep_size_mb)
	wal_keep_size_mb >= 1024
	wal_keep_size_mb <= 32768
}

wal_compression_enabled if {
	wal_config := input.postgresql.wal_settings
	wal_config.wal_compression == "on"
}

fsync_enabled if {
	durability_config := input.postgresql.durability_settings
	durability_config.fsync == "on"
}

synchronous_commit_enabled if {
	durability_config := input.postgresql.durability_settings
	synchronous_commit := durability_config.synchronous_commit
	synchronous_commit in ["on", "remote_apply", "remote_write"]
}

full_page_writes_enabled if {
	durability_config := input.postgresql.durability_settings
	durability_config.full_page_writes == "on"
}

wal_sync_method_configured if {
	wal_config := input.postgresql.wal_settings
	wal_sync_method := wal_config.wal_sync_method
	wal_sync_method in ["fdatasync", "fsync", "open_sync", "open_datasync"]
}

random_page_cost_configured if {
	cost_config := input.postgresql.cost_settings
	random_page_cost := cost_config.random_page_cost
	is_number(random_page_cost)
	random_page_cost >= 1.0
	random_page_cost <= 4.0
}

seq_page_cost_configured if {
	cost_config := input.postgresql.cost_settings
	seq_page_cost := cost_config.seq_page_cost
	seq_page_cost == 1.0
}

cpu_tuple_cost_configured if {
	cost_config := input.postgresql.cost_settings
	cpu_tuple_cost := cost_config.cpu_tuple_cost
	is_number(cpu_tuple_cost)
	cpu_tuple_cost >= 0.01
	cpu_tuple_cost <= 0.1
}

cpu_index_tuple_cost_configured if {
	cost_config := input.postgresql.cost_settings
	cpu_index_tuple_cost := cost_config.cpu_index_tuple_cost
	is_number(cpu_index_tuple_cost)
	cpu_index_tuple_cost >= 0.005
	cpu_index_tuple_cost <= 0.05
}

cpu_operator_cost_configured if {
	cost_config := input.postgresql.cost_settings
	cpu_operator_cost := cost_config.cpu_operator_cost
	is_number(cpu_operator_cost)
	cpu_operator_cost >= 0.0025
	cpu_operator_cost <= 0.025
}

vacuum_cost_delay_configured if {
	vacuum_config := input.postgresql.vacuum_settings
	vacuum_cost_delay := vacuum_config.vacuum_cost_delay
	is_number(vacuum_cost_delay)
	vacuum_cost_delay >= 0
	vacuum_cost_delay <= 100
}

autovacuum_enabled if {
	vacuum_config := input.postgresql.vacuum_settings
	vacuum_config.autovacuum == "on"
}

track_counts_enabled if {
	stats_config := input.postgresql.statistics_settings
	stats_config.track_counts == "on"
}

huge_pages_configured if {
	memory_config := input.postgresql.memory_settings
	huge_pages := memory_config.huge_pages
	huge_pages in ["on", "try"]
}

max_parallel_workers_configured if {
	parallel_config := input.postgresql.parallel_settings
	max_parallel_workers := parallel_config.max_parallel_workers
	is_number(max_parallel_workers)
	max_parallel_workers >= 2
	max_parallel_workers <= 32
}

wal_init_zero_enabled if {
	wal_config := input.postgresql.wal_settings
	wal_config.wal_init_zero == "on"
}

wal_recycle_disabled if {
	wal_config := input.postgresql.wal_settings
	wal_config.wal_recycle == "off"
}

# Section 7: Replication (Updated for PostgreSQL 15)
replication_violations := [v |
	arrays := [
		["7.1: a backup and recovery policy must be in place" | not backup_recovery_policy_in_place],
		["7.2: the backup must be done using pg_basebackup or similar tools" | not backup_using_appropriate_tools],
		["7.3: WAL archiving must be explicitly configured and functional" | not wal_archiving_functional],
		["7.4: streaming replication must be explicitly configured securely" | not streaming_replication_secure],
		["7.5: replication user accounts must be properly secured" | not replication_users_secured],
		["7.6: replication connections must be authenticated" | not replication_connections_authenticated],
		["7.7: replication traffic must be encrypted" | not replication_traffic_encrypted],
		["7.8: standby servers must be explicitly configured appropriately" | not standby_servers_configured],
		["7.9: synchronous replication must be used for critical data" | not synchronous_replication_critical_data],
		["7.10: replication lag monitoring must be in place" | not replication_lag_monitoring],
	]
	v := arrays[_][_]
]

backup_recovery_policy_in_place if {
	backup_policy := input.postgresql.backup_policy
	backup_policy.documented == true
	backup_policy.automated == true
	backup_policy.tested_regularly == true
}

backup_using_appropriate_tools if {
	backup_methods := input.postgresql.backup_methods
	_all_rows_given(backup_methods)
	appropriate_tools := ["pg_basebackup", "pg_dump", "pg_dumpall", "barman", "pgbackrest"]
	used_tools := [tool | tool := backup_methods[_]; tool in appropriate_tools]
	count(used_tools) > 0
}

wal_archiving_functional if {
	archive_config := input.postgresql.archive_config
	archive_config.archive_mode == "on"
	archive_config.archive_command_functional == true
	archive_config.archive_status_monitored == true
}

streaming_replication_secure if {
	replication_config := input.postgresql.streaming_replication
	replication_config.ssl_enabled == true
	replication_config.authentication_required == true
	replication_config.dedicated_user == true
}

replication_users_secured if {
	replication_users := input.postgresql.replication_users
	secured_users := [u |
		u := replication_users[_]
		u.password_authentication == true
		u.ssl_required == true
		u.limited_privileges == true
	]
	count(secured_users) == count(replication_users)
}

replication_connections_authenticated if {
	replication_auth := input.postgresql.replication_authentication
	replication_auth.method in ["md5", "scram-sha-256", "cert"]
	replication_auth.trust_not_used == true
}

replication_traffic_encrypted if {
	replication_ssl := input.postgresql.replication_ssl
	replication_ssl.enabled == true
	replication_ssl.certificate_validation == true
	replication_ssl.strong_ciphers == true
}

standby_servers_configured if {
	standby_config := input.postgresql.standby_configuration
	standby_config.hot_standby == "on"
	standby_config.primary_conninfo_secured == true
	standby_config.standby_signal_file_present == true
}

synchronous_replication_critical_data if {
	sync_replication := input.postgresql.synchronous_replication
	sync_replication.enabled == true
	sync_replication.synchronous_standby_names != ""
	sync_replication.synchronous_commit in ["on", "remote_apply"]
}

replication_lag_monitoring if {
	lag_monitoring := input.postgresql.replication_monitoring
	lag_monitoring.enabled == true
	lag_monitoring.alert_thresholds_configured == true
	lag_monitoring.automated_alerts == true
}

# Section 8: Special Configuration Considerations
special_requirements_violations := [v |
	arrays := [
		["8.1: PostgreSQL version must be supported" | not postgresql_version_supported],
		["8.2: security updates must be applied promptly" | not security_updates_prompt],
		["8.3: database server must be in a protected network segment" | not server_network_protected],
		["8.4: unnecessary PostgreSQL extensions must be turned off" | not unnecessary_extensions_disabled],
	]
	v := arrays[_][_]
]

postgresql_version_supported if {
	version_info := input.postgresql.version_info
	version_info.supported == true
	version_info.security_support == true
	version_info.end_of_life_date > time.now_ns()
}

security_updates_prompt if {
	update_policy := input.postgresql.update_policy
	update_policy.automated_security_updates == true
	update_policy.patch_window_defined == true
	update_policy.emergency_patching_procedure == true
}

server_network_protected if {
	network_config := input.postgresql.network_security
	network_config.firewall_configured == true
	network_config.network_segmentation == true
	network_config.intrusion_detection == true
}

unnecessary_extensions_disabled if {
	extensions := input.postgresql.extensions
	_all_rows_given(extensions)
	enabled_extensions := [ext | ext := extensions[_]; ext.enabled == true]
	approved_extensions := ["pgaudit", "pg_stat_statements", "uuid-ossp", "citext", "pgcrypto"]
	unapproved_extensions := [ext | ext := enabled_extensions[_]; not object.get(ext, "name", null) in approved_extensions]
	count(unapproved_extensions) == 0
}

# the rows a check looks through: a list (or a map) in which no entry is null, blank or empty. Anything else would
# read as "no row of the kind that is a finding".
_all_rows_given(v) if {
	type_name(v) in {"array", "object"}
	every x in v { not x in {null, "", {}, []} }
}
