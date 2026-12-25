# METADATA
# title: "DISA STIG — MariaDB Enterprise 10.x Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_mariadb_enterprise_10
#   source: disa
#   domains: [database]
#   coverage:
#     checks: 107
#     cited: 107
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.mariadb_enterprise_10.core

# DISA STIG — MariaDB Enterprise 10.x Security Technical Implementation Guide
# V2R6 | Release: 6 Benchmark Date: 30 Sep 2026
# 107 rules — every rule in the catalog (14 CAT I): 25 machine-checked,
# 31 machine-checked plus an attestation, 51 attestation-only (DISA's check is a
# documentation, interview or procedure review); 17 carry the check's Not Applicable clause
# as a named attestation (status Not_Applicable where DISA writes NA, Not_a_Finding where it writes
# "this is not a finding"). Generated from DISA's XCCDF by
# tools/stig_generators/gen_nosql_mariadb.py (2026-12-05); regenerate, don't hand-edit.
# FAIL-CLOSED: a rule whose evidence is absent is Open with detail
# "<STIG-ID>: evidence missing — <path> not collected"; attestations are Open until
# input.attest.<key> is true. Input contract (fact path : collecting module / command):
#   input.mariadb.variables[<name>] : SHOW GLOBAL VARIABLES (community.mysql.mysql_info filter settings, or
#                                 community.mysql.mysql_query); values as the server returns them (text); the policy converts
#   input.mariadb.status[<name>]    : SHOW GLOBAL STATUS (Server_audit_active) (community.mysql.mysql_query)
#   input.mariadb.session_status.Ssl_cipher : the collector's own session over TLS (SHOW SESSION STATUS; what STATUS shows as SSL:)
#   input.mariadb.plugins[<name>]   : SHOW PLUGINS / INFORMATION_SCHEMA.PLUGINS status (ACTIVE)
#   input.mariadb.users[]           : mysql.user rows {user, host, is_role (N/Y), plugin, max_user_connections, ssl_type}
#   input.mariadb.audit_filters[]   : mysql.server_audit_filters {filtername, rule (the JSON rule parsed: connect_event,
#                                 query_event, table_event, each "ALL" or a list; the plural spellings are read too)}
#   input.mariadb.databases         : SHOW DATABASES (list of names)
#   input.mariadb.files.my_cnf      : ansible.builtin.stat of /etc/my.cnf {path, mode (octal string), owner, group}
#   input.mariadb.files.data_entries: every file and directory under datadir, the directories the my.cnf log/tmp/undo variables
#                                 name and the backup directory, recursive (ansible.builtin.find + stat) [{path, mode, owner, group}]
#   input.mariadb.files.ssl         : ansible.builtin.stat of the ssl_ca, ssl_cert, ssl_key and ssl_crlpath files (list)
#   input.mariadb.packages          : ansible.builtin.package_facts entries whose name contains mariadb: {name: [versions]}
#   input.mariadb.collection_status.<query> : "ok" when the query ran to completion (users, audit_filters, databases, ssl_files)
#   input.os.crypto_fips_enabled    : sysctl crypto.fips_enabled; input.os.openssl_fips_provider_active : openssl list -providers
#                                 shows a fips provider with status active; input.os.pam_mariadb_config_present : a PAM
#                                 service file for MariaDB exists in /etc/pam.d or /etc/pam.conf (ansible.builtin.stat / find)
#   input.attest.<key>              : organizational attestations (see each rule)

import rego.v1

# ── shared helpers ─────────────────────────────────────────────────────────────────────────────
# evidence present: the value exists at the path (an explicit null counts as not collected)
_collected(path) if {
	v := object.get(input, path, null)
	v != null
	_entries_filled(v)
	_not_hollow(v)
}

# a non-empty object holds at least one value that is not null
_not_hollow(v) if not is_object(v)

_not_hollow(v) if count(v) == 0

_not_hollow(v) if {
	is_object(v)
	walk(v, [_, x])
	not is_object(x)
	not is_array(x)
	x != null
}

# a list holds no entry without a value: an entry whose every leaf is null (or that is empty) is a slot that was never filled
_entries_filled(v) if not _has_empty_entry(v)

_has_empty_entry(v) if {
	walk(v, [p, x])
	count(p) > 0
	is_number(p[count(p) - 1])
	not _has_leaf(x)
}

_has_leaf(x) if {
	walk(x, [_, y])
	not is_object(y)
	not is_array(y)
	y != null
}

_nonempty(s) if {
	is_string(s)
	trim_space(s) != ""
}

# a whole number: a JSON number with no fraction, or digits sent as text (SHOW VARIABLES returns text).
# Anything else (null, a boolean, "", "-1", "15 chars") is undefined: to_number(null) is 0 and
# to_number(true) is 1, so raw input never reaches to_number.
_int(v) := v if {
	is_number(v)
	round(v) == v
}

_int(v) := to_number(trim_space(v)) if {
	is_string(v)
	regex.match(`^[0-9]+$`, trim_space(v))
}

_on(v) if {
	is_string(v)
	upper(trim_space(v)) == "ON"
}

# octal mode string ("0600", "600", "2750") no more permissive than mx ("600"): no permission bit outside
# mx in any of user/group/other, and no setuid/setgid/sticky bit. Bitwise, so "0060" is more permissive
# than "600" although 60 < 600. A numeric mode (420) is not read: the collector sends the octal string.
_mode_le(m, mx) if {
	is_string(m)
	regex.match(`^0?[0-7]{3}$`, m)
	d := substring(m, count(m) - 3, 3)
	every i in [0, 1, 2] {
		bits.and(to_number(substring(d, i, 1)), 7 - to_number(substring(mx, i, 1))) == 0
	}
}

# a stat result {path, mode, owner, group} owned as required and no more permissive than mx
_file_ok(f, owners, groups, mx) if {
	is_object(f)
	f.owner in owners
	f.group in groups
	_mode_le(f.mode, mx)
}

# ── MariaDB helpers ───────────────────────────────────────────────────────────────────────────
# a decimal number as text or JSON (max_statement_time is reported as "10.000000")
_dec(v) := v if is_number(v)

_dec(v) := to_number(trim_space(v)) if {
	is_string(v)
	regex.match(`^[0-9]+(\.[0-9]+)?$`, trim_space(v))
}

_yes(v) if {
	is_string(v)
	upper(trim_space(v)) == "YES"
}

_is_role(u) if upper(u.is_role) == "Y"

# login accounts: every mysql.user row that is not a role (a row without is_role counts as an account)
_accounts := [u | some u in input.mariadb.users; not _is_role(u)]

_users_ok if {
	is_array(input.mariadb.users)
	count(input.mariadb.users) > 0
}

_plugin_active(name) if upper(input.mariadb.plugins[name]) == "ACTIVE"

_audit_active if _on(input.mariadb.status.Server_audit_active)

_as_list(x) := x if is_array(x)

_as_list(x) := [x] if is_string(x)

# values of an event class in a filter rule ("query_event" or DISA's "query_events"), upper-cased
_event_vals(rule, base) := {upper(trim_space(v)) |
	some k in [base, concat("", [base, "s"])]
	some v in _as_list(rule[k])
	is_string(v)
}

# every audit filter (default and named) includes one of the accepted values for the event class
_every_filter_has(base, accepted) if {
	is_array(input.mariadb.audit_filters)
	count(input.mariadb.audit_filters) > 0
	every f in input.mariadb.audit_filters {
		is_object(f.rule)
		some v in _event_vals(f.rule, base)
		v in accepted
	}
}

_every_filter_logs_query_and_table if {
	is_array(input.mariadb.audit_filters)
	count(input.mariadb.audit_filters) > 0
	every f in input.mariadb.audit_filters {
		is_object(f.rule)
		count(_event_vals(f.rule, "query_event")) > 0
		count(_event_vals(f.rule, "table_event")) > 0
	}
}

# encryption at rest with a key-management plugin (DISA: "one possible way")
_native_at_rest_encryption if {
	_plugin_active("file_key_management")
	upper(input.mariadb.variables.innodb_encrypt_tables) in {"ON", "FORCE"}
	_on(input.mariadb.variables.innodb_encrypt_log)
	_on(input.mariadb.variables.aria_encrypt_tables)
	_on(input.mariadb.variables.encrypt_binlog)
	_on(input.mariadb.variables.encrypt_tmp_files)
	_on(input.mariadb.variables.encrypt_tmp_disk_tables)
}

# DISA: a FIPS OpenSSL 1.x build carries "fips" in its version; OpenSSL 3.x needs an active FIPS provider
_ssl_library_fips if {
	is_string(input.mariadb.variables.version_ssl_library)
	not startswith(input.mariadb.variables.version_ssl_library, "OpenSSL 3")
	contains(lower(input.mariadb.variables.version_ssl_library), "fips")
}

_ssl_library_fips if {
	startswith(input.mariadb.variables.version_ssl_library, "OpenSSL 3")
	input.os.openssl_fips_provider_active == true
}

_os_fips if input.os.crypto_fips_enabled in {1, true, "1"}

# owner has read and write ("-rw-r--r--" and stricter or looser for group/other are not this check)
_owner_rw(m) if {
	is_string(m)
	regex.match(`^0?[0-7]{3}$`, m)
	bits.and(to_number(substring(m, count(m) - 3, 1)), 6) == 6
}

# MADB-10-007600: time_zone SYSTEM needs system_time_zone UTC; any other time_zone must itself be UTC
_tz_utc if {
	upper(input.mariadb.variables.time_zone) == "SYSTEM"
	upper(input.mariadb.variables.system_time_zone) == "UTC"
}

_tz_utc if upper(input.mariadb.variables.time_zone) == "UTC"

# MADB-10-004100: a configured SSL path has a stat entry (an absolute path exactly; a bare file name is relative to
# datadir, so it matches as the last path component); "" means the variable is not set
_ssl_path_listed(v) if not _nonempty(v)

_ssl_path_listed(v) if {
	_nonempty(v)
	startswith(trim_space(v), "/")
	some f in input.mariadb.files.ssl
	f.path == trim_space(v)
}

_ssl_path_listed(v) if {
	_nonempty(v)
	not startswith(trim_space(v), "/")
	some f in input.mariadb.files.ssl
	is_string(f.path)
	endswith(f.path, concat("/", ["", trim_space(v)]))
}

# MADB-10-004100: files user/group read only; a directory (ssl_crlpath) may also carry the search bit
_ssl_entry_ok(f) if {
	object.get(f, "type", "file") != "directory"
	_file_ok(f, {"mysql"}, {"mysql"}, "440")
}

_ssl_entry_ok(f) if {
	f.type == "directory"
	_file_ok(f, {"mysql"}, {"mysql"}, "550")
}

# MADB-10-000100 | V-253666 | CAT III | machine+attestation
missing_r_madb_10_000100 := [concat(".", p) | some p in [["mariadb", "users"], ["mariadb", "collection_status", "users"]]; not _collected(p)]

default r_madb_10_000100 := false

r_madb_10_000100 if {
	count(missing_r_madb_10_000100) == 0
	_users_ok
	input.mariadb.collection_status.users == "ok"
	every u in _accounts {
		_int(u.max_user_connections) > 0
	}
	input.attest.mariadb_max_user_connections_within_documented_limits == true
}

default detail_r_madb_10_000100 := ""

detail_r_madb_10_000100 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-000100", concat(", ", missing_r_madb_10_000100)]) if {
	count(missing_r_madb_10_000100) > 0
}

detail_r_madb_10_000100 := "MADB-10-000100: check failed — every account's max_user_connections a positive whole number (0 is unlimited); input.attest.mariadb_max_user_connections_within_documented_limits must be true (no account allows more connections than documented)" if {
	count(missing_r_madb_10_000100) == 0
	not r_madb_10_000100
}

detail_r_madb_10_000100 := "MADB-10-000100: Not_a_Finding" if {
	r_madb_10_000100
}

finding_r_madb_10_000100 := {
	"vuln_id": "V-253666",
	"stig_id": "MADB-10-000100",
	"severity": "CAT III",
	"rule_title": "MariaDB must limit the number of concurrent sessions to an organization-defined number per user for all accounts and/or account types.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_000100,
	"detail": detail_r_madb_10_000100,
}

status_r_madb_10_000100 := "Not_a_Finding" if r_madb_10_000100

status_r_madb_10_000100 := "Open" if not r_madb_10_000100

# MADB-10-000200 | V-253667 | CAT I | machine+attestation
missing_r_madb_10_000200 := [concat(".", p) | some p in [["mariadb", "users"], ["mariadb", "plugins"]]; not _collected(p)]

default r_madb_10_000200 := false

r_madb_10_000200 if {
	count(missing_r_madb_10_000200) == 0
	_users_ok
	every u in _accounts {
		u.plugin in {"pam", "gssapi"}
	}
}

r_madb_10_000200 if {
	count(missing_r_madb_10_000200) == 0
	_plugin_active("pam")
	input.os.pam_mariadb_config_present == true
	input.attest.mariadb_dbms_managed_accounts_documented_and_approved == true
}

default detail_r_madb_10_000200 := ""

detail_r_madb_10_000200 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-000200", concat(", ", missing_r_madb_10_000200)]) if {
	count(missing_r_madb_10_000200) > 0
}

detail_r_madb_10_000200 := "MADB-10-000200: check failed — every account authenticated by PAM/GSSAPI; or the pam plugin ACTIVE, a PAM service file present and DBMS-managed accounts documented and approved" if {
	count(missing_r_madb_10_000200) == 0
	not r_madb_10_000200
}

detail_r_madb_10_000200 := "MADB-10-000200: Not_a_Finding" if {
	r_madb_10_000200
}

finding_r_madb_10_000200 := {
	"vuln_id": "V-253667",
	"stig_id": "MADB-10-000200",
	"severity": "CAT I",
	"rule_title": "MariaDB must integrate with an organization-level authentication/access mechanism providing account management and automation for all users, groups, roles, and any other principals.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_000200,
	"detail": detail_r_madb_10_000200,
}

status_r_madb_10_000200 := "Not_a_Finding" if r_madb_10_000200

status_r_madb_10_000200 := "Open" if not r_madb_10_000200

# MADB-10-000300 | V-253668 | CAT I | machine+attestation
missing_r_madb_10_000300 := [concat(".", p) | some p in [["mariadb", "users"], ["mariadb", "collection_status", "users"]]; not _collected(p)]

default r_madb_10_000300 := false

r_madb_10_000300 if {
	count(missing_r_madb_10_000300) == 0
	_users_ok
	input.mariadb.collection_status.users == "ok"
	every u in _accounts {
		u.plugin == "pam"
	}
	input.attest.mariadb_privileges_match_documented_permissions == true
}

default detail_r_madb_10_000300 := ""

detail_r_madb_10_000300 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-000300", concat(", ", missing_r_madb_10_000300)]) if {
	count(missing_r_madb_10_000300) > 0
}

detail_r_madb_10_000300 := "MADB-10-000300: check failed — no account may use a plugin other than pam; input.attest.mariadb_privileges_match_documented_permissions must be true (documented permissions exist and no user or role exceeds them)" if {
	count(missing_r_madb_10_000300) == 0
	not r_madb_10_000300
}

detail_r_madb_10_000300 := "MADB-10-000300: Not_a_Finding" if {
	r_madb_10_000300
}

finding_r_madb_10_000300 := {
	"vuln_id": "V-253668",
	"stig_id": "MADB-10-000300",
	"severity": "CAT I",
	"rule_title": "MariaDB must enforce approved authorizations for logical access to information and system resources in accordance with applicable access control policies.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_000300,
	"detail": detail_r_madb_10_000300,
}

status_r_madb_10_000300 := "Not_a_Finding" if r_madb_10_000300

status_r_madb_10_000300 := "Open" if not r_madb_10_000300

# MADB-10-000400 | V-253669 | CAT II | attestation
missing_r_madb_10_000400 := []

default r_madb_10_000400 := false

r_madb_10_000400 if {
	count(missing_r_madb_10_000400) == 0
	input.attest.mariadb_shared_accounts_individually_authenticated == true
}

default detail_r_madb_10_000400 := ""

detail_r_madb_10_000400 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-000400", concat(", ", missing_r_madb_10_000400)]) if {
	count(missing_r_madb_10_000400) > 0
}

detail_r_madb_10_000400 := "MADB-10-000400: not attested — input.attest.mariadb_shared_accounts_individually_authenticated must be true (shared accounts individually authenticated first, not directly accessible to end users, individual identity captured)" if {
	count(missing_r_madb_10_000400) == 0
	not r_madb_10_000400
}

detail_r_madb_10_000400 := "MADB-10-000400: Not_a_Finding" if {
	r_madb_10_000400
}

finding_r_madb_10_000400 := {
	"vuln_id": "V-253669",
	"stig_id": "MADB-10-000400",
	"severity": "CAT II",
	"rule_title": "MariaDB must protect against a user falsely repudiating having performed organization-defined actions.",
	"check_type": "attestation",
	"status": status_r_madb_10_000400,
	"detail": detail_r_madb_10_000400,
}

status_r_madb_10_000400 := "Not_a_Finding" if r_madb_10_000400

status_r_madb_10_000400 := "Open" if not r_madb_10_000400

# MADB-10-000500 | V-253670 | CAT II | machine+attestation
missing_r_madb_10_000500 := [concat(".", p) | some p in [["mariadb", "status"]]; not _collected(p)]

default r_madb_10_000500 := false

r_madb_10_000500 if {
	count(missing_r_madb_10_000500) == 0
	_audit_active
	input.attest.mariadb_audit_filters_meet_org_requirements == true
}

default detail_r_madb_10_000500 := ""

detail_r_madb_10_000500 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-000500", concat(", ", missing_r_madb_10_000500)]) if {
	count(missing_r_madb_10_000500) > 0
}

detail_r_madb_10_000500 := "MADB-10-000500: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); input.attest.mariadb_audit_filters_meet_org_requirements must be true (audit filters match the organization-defined auditing requirements)" if {
	count(missing_r_madb_10_000500) == 0
	not r_madb_10_000500
}

detail_r_madb_10_000500 := "MADB-10-000500: Not_a_Finding" if {
	r_madb_10_000500
}

finding_r_madb_10_000500 := {
	"vuln_id": "V-253670",
	"stig_id": "MADB-10-000500",
	"severity": "CAT II",
	"rule_title": "MariaDB must provide audit record generation capability for DoW-defined auditable events within all DBMS/database components.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_000500,
	"detail": detail_r_madb_10_000500,
}

status_r_madb_10_000500 := "Not_a_Finding" if r_madb_10_000500

status_r_madb_10_000500 := "Open" if not r_madb_10_000500

# MADB-10-000600 | V-253671 | CAT II | attestation
missing_r_madb_10_000600 := []

default r_madb_10_000600 := false

r_madb_10_000600 if {
	count(missing_r_madb_10_000600) == 0
	input.attest.mariadb_audit_filter_modifiers_authorized == true
}

default detail_r_madb_10_000600 := ""

detail_r_madb_10_000600 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-000600", concat(", ", missing_r_madb_10_000600)]) if {
	count(missing_r_madb_10_000600) > 0
}

detail_r_madb_10_000600 := "MADB-10-000600: not attested — input.attest.mariadb_audit_filter_modifiers_authorized must be true (only ISSM-appointed users can modify mysql.server_audit_filters / server_audit_users)" if {
	count(missing_r_madb_10_000600) == 0
	not r_madb_10_000600
}

detail_r_madb_10_000600 := "MADB-10-000600: Not_a_Finding" if {
	r_madb_10_000600
}

finding_r_madb_10_000600 := {
	"vuln_id": "V-253671",
	"stig_id": "MADB-10-000600",
	"severity": "CAT II",
	"rule_title": "MariaDB must allow only the ISSM (or individuals or roles appointed by the ISSM) to select which auditable events are to be audited.",
	"check_type": "attestation",
	"status": status_r_madb_10_000600,
	"detail": detail_r_madb_10_000600,
}

status_r_madb_10_000600 := "Not_a_Finding" if r_madb_10_000600

status_r_madb_10_000600 := "Open" if not r_madb_10_000600

# MADB-10-000700 | V-253672 | CAT II | machine+attestation
missing_r_madb_10_000700 := [concat(".", p) | some p in [["mariadb", "status"], ["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_000700 := false

r_madb_10_000700 if {
	count(missing_r_madb_10_000700) == 0
	_audit_active
	_every_filter_has("query_event", {"ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
	input.attest.mariadb_audit_record_on_show_grants_observed == true
}

default detail_r_madb_10_000700 := ""

detail_r_madb_10_000700 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-000700", concat(", ", missing_r_madb_10_000700)]) if {
	count(missing_r_madb_10_000700) > 0
}

detail_r_madb_10_000700 := "MADB-10-000700: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); every audit filter's query_events must include ALL; input.attest.mariadb_audit_record_on_show_grants_observed must be true (an audit record was produced for SHOW GRANTS)" if {
	count(missing_r_madb_10_000700) == 0
	not r_madb_10_000700
}

detail_r_madb_10_000700 := "MADB-10-000700: Not_a_Finding" if {
	r_madb_10_000700
}

finding_r_madb_10_000700 := {
	"vuln_id": "V-253672",
	"stig_id": "MADB-10-000700",
	"severity": "CAT II",
	"rule_title": "MariaDB must be able to generate audit records when privileges/permissions are retrieved.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_000700,
	"detail": detail_r_madb_10_000700,
}

status_r_madb_10_000700 := "Not_a_Finding" if r_madb_10_000700

status_r_madb_10_000700 := "Open" if not r_madb_10_000700

# MADB-10-000800 | V-253673 | CAT II | attestation
missing_r_madb_10_000800 := []

default r_madb_10_000800 := false

r_madb_10_000800 if {
	count(missing_r_madb_10_000800) == 0
	input.attest.mariadb_audit_record_on_denied_privilege_retrieval_observed == true
}

default detail_r_madb_10_000800 := ""

detail_r_madb_10_000800 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-000800", concat(", ", missing_r_madb_10_000800)]) if {
	count(missing_r_madb_10_000800) > 0
}

detail_r_madb_10_000800 := "MADB-10-000800: not attested — input.attest.mariadb_audit_record_on_denied_privilege_retrieval_observed must be true (an audit record was produced when retrieval of privileges was denied)" if {
	count(missing_r_madb_10_000800) == 0
	not r_madb_10_000800
}

detail_r_madb_10_000800 := "MADB-10-000800: Not_a_Finding" if {
	r_madb_10_000800
}

finding_r_madb_10_000800 := {
	"vuln_id": "V-253673",
	"stig_id": "MADB-10-000800",
	"severity": "CAT II",
	"rule_title": "MariaDB must be able to generate audit records when unsuccessful attempts to retrieve privileges/permissions occur.",
	"check_type": "attestation",
	"status": status_r_madb_10_000800,
	"detail": detail_r_madb_10_000800,
}

status_r_madb_10_000800 := "Not_a_Finding" if r_madb_10_000800

status_r_madb_10_000800 := "Open" if not r_madb_10_000800

# MADB-10-000900 | V-253674 | CAT II | machine+attestation
missing_r_madb_10_000900 := [concat(".", p) | some p in [["mariadb", "status"]]; not _collected(p)]

default r_madb_10_000900 := false

r_madb_10_000900 if {
	count(missing_r_madb_10_000900) == 0
	_audit_active
	input.attest.mariadb_user_audit_filters_in_place == true
}

default detail_r_madb_10_000900 := ""

detail_r_madb_10_000900 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-000900", concat(", ", missing_r_madb_10_000900)]) if {
	count(missing_r_madb_10_000900) > 0
}

detail_r_madb_10_000900 := "MADB-10-000900: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); input.attest.mariadb_user_audit_filters_in_place must be true (the corresponding named audit filters are assigned to users)" if {
	count(missing_r_madb_10_000900) == 0
	not r_madb_10_000900
}

detail_r_madb_10_000900 := "MADB-10-000900: Not_a_Finding" if {
	r_madb_10_000900
}

finding_r_madb_10_000900 := {
	"vuln_id": "V-253674",
	"stig_id": "MADB-10-000900",
	"severity": "CAT II",
	"rule_title": "MariaDB must initiate session auditing upon startup.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_000900,
	"detail": detail_r_madb_10_000900,
}

status_r_madb_10_000900 := "Not_a_Finding" if r_madb_10_000900

status_r_madb_10_000900 := "Open" if not r_madb_10_000900

# MADB-10-001000 | V-253675 | CAT II | machine+attestation
missing_r_madb_10_001000 := [concat(".", p) | some p in [["mariadb", "status"]]; not _collected(p)]

default r_madb_10_001000 := false

r_madb_10_001000 if {
	count(missing_r_madb_10_001000) == 0
	_audit_active
	input.attest.mariadb_audit_records_contain_event_type == true
}

default detail_r_madb_10_001000 := ""

detail_r_madb_10_001000 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-001000", concat(", ", missing_r_madb_10_001000)]) if {
	count(missing_r_madb_10_001000) > 0
}

detail_r_madb_10_001000 := "MADB-10-001000: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); input.attest.mariadb_audit_records_contain_event_type must be true (a logged entry contained the event type information)" if {
	count(missing_r_madb_10_001000) == 0
	not r_madb_10_001000
}

detail_r_madb_10_001000 := "MADB-10-001000: Not_a_Finding" if {
	r_madb_10_001000
}

finding_r_madb_10_001000 := {
	"vuln_id": "V-253675",
	"stig_id": "MADB-10-001000",
	"severity": "CAT II",
	"rule_title": "MariaDB must produce audit records containing sufficient information to establish what type of events occurred.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_001000,
	"detail": detail_r_madb_10_001000,
}

status_r_madb_10_001000 := "Not_a_Finding" if r_madb_10_001000

status_r_madb_10_001000 := "Open" if not r_madb_10_001000

# MADB-10-001600 | V-253676 | CAT II | machine+attestation
missing_r_madb_10_001600 := [concat(".", p) | some p in [["mariadb", "status"]]; not _collected(p)]

default r_madb_10_001600 := false

r_madb_10_001600 if {
	count(missing_r_madb_10_001600) == 0
	_audit_active
	input.attest.mariadb_audit_records_contain_user_information == true
}

default detail_r_madb_10_001600 := ""

detail_r_madb_10_001600 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-001600", concat(", ", missing_r_madb_10_001600)]) if {
	count(missing_r_madb_10_001600) > 0
}

detail_r_madb_10_001600 := "MADB-10-001600: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); input.attest.mariadb_audit_records_contain_user_information must be true (a logged entry contained the event user information)" if {
	count(missing_r_madb_10_001600) == 0
	not r_madb_10_001600
}

detail_r_madb_10_001600 := "MADB-10-001600: Not_a_Finding" if {
	r_madb_10_001600
}

finding_r_madb_10_001600 := {
	"vuln_id": "V-253676",
	"stig_id": "MADB-10-001600",
	"severity": "CAT II",
	"rule_title": "MariaDB must include additional, more detailed, organization-defined information in the audit records for audit events identified by type, location, or subject.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_001600,
	"detail": detail_r_madb_10_001600,
}

status_r_madb_10_001600 := "Not_a_Finding" if r_madb_10_001600

status_r_madb_10_001600 := "Open" if not r_madb_10_001600

# MADB-10-001700 | V-253677 | CAT II | attestation
missing_r_madb_10_001700 := []

default r_madb_10_001700 := false

r_madb_10_001700 if {
	count(missing_r_madb_10_001700) == 0
	input.attest.mariadb_audit_space_procedures_exist_and_followed == true
}

default na_r_madb_10_001700 := false

na_r_madb_10_001700 if input.attest.mariadb_availability_outweighs_complete_audit_trail == true

default detail_r_madb_10_001700 := ""

detail_r_madb_10_001700 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-001700", concat(", ", missing_r_madb_10_001700)]) if {
	count(missing_r_madb_10_001700) > 0
	not na_r_madb_10_001700
}

detail_r_madb_10_001700 := "MADB-10-001700: not attested — input.attest.mariadb_audit_space_procedures_exist_and_followed must be true (audit space monitoring and off-load procedures exist, are followed, and no unremedied exhaustion in two years)" if {
	count(missing_r_madb_10_001700) == 0
	not r_madb_10_001700
	not na_r_madb_10_001700
}

detail_r_madb_10_001700 := "MADB-10-001700: Not_a_Finding" if {
	r_madb_10_001700
	not na_r_madb_10_001700
}

detail_r_madb_10_001700 := "MADB-10-001700: Not_Applicable — input.attest.mariadb_availability_outweighs_complete_audit_trail (the application owner determined availability outweighs a complete audit trail)" if na_r_madb_10_001700

finding_r_madb_10_001700 := {
	"vuln_id": "V-253677",
	"stig_id": "MADB-10-001700",
	"severity": "CAT II",
	"rule_title": "MariaDB must by default shut down upon audit failure, to include the unavailability of space for more audit log records; or must be configurable to shut down upon audit failure.",
	"check_type": "attestation",
	"status": status_r_madb_10_001700,
	"detail": detail_r_madb_10_001700,
}

status_r_madb_10_001700 := "Not_Applicable" if na_r_madb_10_001700

status_r_madb_10_001700 := "Not_a_Finding" if {
	not na_r_madb_10_001700
	r_madb_10_001700
}

status_r_madb_10_001700 := "Open" if {
	not na_r_madb_10_001700
	not r_madb_10_001700
}

# MADB-10-001800 | V-253678 | CAT II | attestation
missing_r_madb_10_001800 := []

default r_madb_10_001800 := false

r_madb_10_001800 if {
	count(missing_r_madb_10_001800) == 0
	input.attest.mariadb_audit_disk_space_managed_fifo == true
}

default na_r_madb_10_001800 := false

na_r_madb_10_001800 if input.attest.mariadb_availability_outweighs_complete_audit_trail == true

default detail_r_madb_10_001800 := ""

detail_r_madb_10_001800 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-001800", concat(", ", missing_r_madb_10_001800)]) if {
	count(missing_r_madb_10_001800) > 0
	not na_r_madb_10_001800
}

detail_r_madb_10_001800 := "MADB-10-001800: not attested — input.attest.mariadb_audit_disk_space_managed_fifo must be true (the audit directory is grown dynamically, or monitored with oldest logs removed/replaced first)" if {
	count(missing_r_madb_10_001800) == 0
	not r_madb_10_001800
	not na_r_madb_10_001800
}

detail_r_madb_10_001800 := "MADB-10-001800: Not_a_Finding" if {
	r_madb_10_001800
	not na_r_madb_10_001800
}

detail_r_madb_10_001800 := "MADB-10-001800: Not_Applicable — input.attest.mariadb_availability_outweighs_complete_audit_trail (the application owner determined availability outweighs a complete audit trail)" if na_r_madb_10_001800

finding_r_madb_10_001800 := {
	"vuln_id": "V-253678",
	"stig_id": "MADB-10-001800",
	"severity": "CAT II",
	"rule_title": "MariaDB must be configurable to overwrite audit log records, oldest first (First-In-First-Out - FIFO), in the event of unavailability of space for more audit log records.",
	"check_type": "attestation",
	"status": status_r_madb_10_001800,
	"detail": detail_r_madb_10_001800,
}

status_r_madb_10_001800 := "Not_Applicable" if na_r_madb_10_001800

status_r_madb_10_001800 := "Not_a_Finding" if {
	not na_r_madb_10_001800
	r_madb_10_001800
}

status_r_madb_10_001800 := "Open" if {
	not na_r_madb_10_001800
	not r_madb_10_001800
}

# MADB-10-002000 | V-253679 | CAT II | attestation
missing_r_madb_10_002000 := []

default r_madb_10_002000 := false

r_madb_10_002000 if {
	count(missing_r_madb_10_002000) == 0
	input.attest.mariadb_audit_log_permissions_meet_org_standard == true
}

default detail_r_madb_10_002000 := ""

detail_r_madb_10_002000 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-002000", concat(", ", missing_r_madb_10_002000)]) if {
	count(missing_r_madb_10_002000) > 0
}

detail_r_madb_10_002000 := "MADB-10-002000: not attested — input.attest.mariadb_audit_log_permissions_meet_org_standard must be true (audit log file (or syslog) permissions and ownership meet the organization's standard)" if {
	count(missing_r_madb_10_002000) == 0
	not r_madb_10_002000
}

detail_r_madb_10_002000 := "MADB-10-002000: Not_a_Finding" if {
	r_madb_10_002000
}

finding_r_madb_10_002000 := {
	"vuln_id": "V-253679",
	"stig_id": "MADB-10-002000",
	"severity": "CAT II",
	"rule_title": "The audit information produced by MariaDB must be protected from unauthorized read access.",
	"check_type": "attestation",
	"status": status_r_madb_10_002000,
	"detail": detail_r_madb_10_002000,
}

status_r_madb_10_002000 := "Not_a_Finding" if r_madb_10_002000

status_r_madb_10_002000 := "Open" if not r_madb_10_002000

# MADB-10-002100 | V-253680 | CAT II | attestation
missing_r_madb_10_002100 := []

default r_madb_10_002100 := false

r_madb_10_002100 if {
	count(missing_r_madb_10_002100) == 0
	input.attest.mariadb_audit_log_permissions_meet_org_standard == true
}

default detail_r_madb_10_002100 := ""

detail_r_madb_10_002100 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-002100", concat(", ", missing_r_madb_10_002100)]) if {
	count(missing_r_madb_10_002100) > 0
}

detail_r_madb_10_002100 := "MADB-10-002100: not attested — input.attest.mariadb_audit_log_permissions_meet_org_standard must be true (audit log file (or syslog) permissions and ownership meet the organization's standard)" if {
	count(missing_r_madb_10_002100) == 0
	not r_madb_10_002100
}

detail_r_madb_10_002100 := "MADB-10-002100: Not_a_Finding" if {
	r_madb_10_002100
}

finding_r_madb_10_002100 := {
	"vuln_id": "V-253680",
	"stig_id": "MADB-10-002100",
	"severity": "CAT II",
	"rule_title": "The audit information produced by MariaDB must be protected from unauthorized modification.",
	"check_type": "attestation",
	"status": status_r_madb_10_002100,
	"detail": detail_r_madb_10_002100,
}

status_r_madb_10_002100 := "Not_a_Finding" if r_madb_10_002100

status_r_madb_10_002100 := "Open" if not r_madb_10_002100

# MADB-10-002200 | V-253681 | CAT II | attestation
missing_r_madb_10_002200 := []

default r_madb_10_002200 := false

r_madb_10_002200 if {
	count(missing_r_madb_10_002200) == 0
	input.attest.mariadb_audit_log_permissions_meet_org_standard == true
}

default detail_r_madb_10_002200 := ""

detail_r_madb_10_002200 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-002200", concat(", ", missing_r_madb_10_002200)]) if {
	count(missing_r_madb_10_002200) > 0
}

detail_r_madb_10_002200 := "MADB-10-002200: not attested — input.attest.mariadb_audit_log_permissions_meet_org_standard must be true (audit log file (or syslog) permissions and ownership meet the organization's standard)" if {
	count(missing_r_madb_10_002200) == 0
	not r_madb_10_002200
}

detail_r_madb_10_002200 := "MADB-10-002200: Not_a_Finding" if {
	r_madb_10_002200
}

finding_r_madb_10_002200 := {
	"vuln_id": "V-253681",
	"stig_id": "MADB-10-002200",
	"severity": "CAT II",
	"rule_title": "The audit information produced by MariaDB must be protected from unauthorized deletion.",
	"check_type": "attestation",
	"status": status_r_madb_10_002200,
	"detail": detail_r_madb_10_002200,
}

status_r_madb_10_002200 := "Not_a_Finding" if r_madb_10_002200

status_r_madb_10_002200 := "Open" if not r_madb_10_002200

# MADB-10-002300 | V-253682 | CAT II | attestation
missing_r_madb_10_002300 := []

default r_madb_10_002300 := false

r_madb_10_002300 if {
	count(missing_r_madb_10_002300) == 0
	input.attest.mariadb_audit_log_permissions_meet_org_standard == true
}

default detail_r_madb_10_002300 := ""

detail_r_madb_10_002300 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-002300", concat(", ", missing_r_madb_10_002300)]) if {
	count(missing_r_madb_10_002300) > 0
}

detail_r_madb_10_002300 := "MADB-10-002300: not attested — input.attest.mariadb_audit_log_permissions_meet_org_standard must be true (audit log file (or syslog) permissions and ownership meet the organization's standard)" if {
	count(missing_r_madb_10_002300) == 0
	not r_madb_10_002300
}

detail_r_madb_10_002300 := "MADB-10-002300: Not_a_Finding" if {
	r_madb_10_002300
}

finding_r_madb_10_002300 := {
	"vuln_id": "V-253682",
	"stig_id": "MADB-10-002300",
	"severity": "CAT II",
	"rule_title": "MariaDB must protect its audit features from unauthorized access.",
	"check_type": "attestation",
	"status": status_r_madb_10_002300,
	"detail": detail_r_madb_10_002300,
}

status_r_madb_10_002300 := "Not_a_Finding" if r_madb_10_002300

status_r_madb_10_002300 := "Open" if not r_madb_10_002300

# MADB-10-002400 | V-253683 | CAT II | attestation
missing_r_madb_10_002400 := []

default r_madb_10_002400 := false

r_madb_10_002400 if {
	count(missing_r_madb_10_002400) == 0
	input.attest.mariadb_audit_log_permissions_meet_org_standard == true
}

default detail_r_madb_10_002400 := ""

detail_r_madb_10_002400 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-002400", concat(", ", missing_r_madb_10_002400)]) if {
	count(missing_r_madb_10_002400) > 0
}

detail_r_madb_10_002400 := "MADB-10-002400: not attested — input.attest.mariadb_audit_log_permissions_meet_org_standard must be true (audit log file (or syslog) permissions and ownership meet the organization's standard)" if {
	count(missing_r_madb_10_002400) == 0
	not r_madb_10_002400
}

detail_r_madb_10_002400 := "MADB-10-002400: Not_a_Finding" if {
	r_madb_10_002400
}

finding_r_madb_10_002400 := {
	"vuln_id": "V-253683",
	"stig_id": "MADB-10-002400",
	"severity": "CAT II",
	"rule_title": "MariaDB must protect its audit configuration from unauthorized modification.",
	"check_type": "attestation",
	"status": status_r_madb_10_002400,
	"detail": detail_r_madb_10_002400,
}

status_r_madb_10_002400 := "Not_a_Finding" if r_madb_10_002400

status_r_madb_10_002400 := "Open" if not r_madb_10_002400

# MADB-10-002500 | V-253684 | CAT II | attestation
missing_r_madb_10_002500 := []

default r_madb_10_002500 := false

r_madb_10_002500 if {
	count(missing_r_madb_10_002500) == 0
	input.attest.mariadb_audit_log_permissions_meet_org_standard == true
}

default detail_r_madb_10_002500 := ""

detail_r_madb_10_002500 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-002500", concat(", ", missing_r_madb_10_002500)]) if {
	count(missing_r_madb_10_002500) > 0
}

detail_r_madb_10_002500 := "MADB-10-002500: not attested — input.attest.mariadb_audit_log_permissions_meet_org_standard must be true (audit log file (or syslog) permissions and ownership meet the organization's standard)" if {
	count(missing_r_madb_10_002500) == 0
	not r_madb_10_002500
}

detail_r_madb_10_002500 := "MADB-10-002500: Not_a_Finding" if {
	r_madb_10_002500
}

finding_r_madb_10_002500 := {
	"vuln_id": "V-253684",
	"stig_id": "MADB-10-002500",
	"severity": "CAT II",
	"rule_title": "MariaDB must protect its audit features from unauthorized removal.",
	"check_type": "attestation",
	"status": status_r_madb_10_002500,
	"detail": detail_r_madb_10_002500,
}

status_r_madb_10_002500 := "Not_a_Finding" if r_madb_10_002500

status_r_madb_10_002500 := "Open" if not r_madb_10_002500

# MADB-10-002600 | V-253685 | CAT II | attestation
missing_r_madb_10_002600 := []

default r_madb_10_002600 := false

r_madb_10_002600 if {
	count(missing_r_madb_10_002600) == 0
	input.attest.mariadb_plugin_install_rights_authorized_and_changes_monitored == true
}

default detail_r_madb_10_002600 := ""

detail_r_madb_10_002600 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-002600", concat(", ", missing_r_madb_10_002600)]) if {
	count(missing_r_madb_10_002600) > 0
}

detail_r_madb_10_002600 := "MADB-10-002600: not attested — input.attest.mariadb_plugin_install_rights_authorized_and_changes_monitored must be true (only authorized users can modify binaries or install plugins, and monitoring is complete)" if {
	count(missing_r_madb_10_002600) == 0
	not r_madb_10_002600
}

detail_r_madb_10_002600 := "MADB-10-002600: Not_a_Finding" if {
	r_madb_10_002600
}

finding_r_madb_10_002600 := {
	"vuln_id": "V-253685",
	"stig_id": "MADB-10-002600",
	"severity": "CAT II",
	"rule_title": "MariaDB must limit privileges to change software modules, to include stored procedures, functions and triggers, and links to software external to the DBMS.",
	"check_type": "attestation",
	"status": status_r_madb_10_002600,
	"detail": detail_r_madb_10_002600,
}

status_r_madb_10_002600 := "Not_a_Finding" if r_madb_10_002600

status_r_madb_10_002600 := "Open" if not r_madb_10_002600

# MADB-10-002700 | V-253686 | CAT I | attestation
missing_r_madb_10_002700 := []

default r_madb_10_002700 := false

r_madb_10_002700 if {
	count(missing_r_madb_10_002700) == 0
	input.attest.mariadb_install_account_restricted == true
}

default detail_r_madb_10_002700 := ""

detail_r_madb_10_002700 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-002700", concat(", ", missing_r_madb_10_002700)]) if {
	count(missing_r_madb_10_002700) > 0
}

detail_r_madb_10_002700 := "MADB-10-002700: not attested — input.attest.mariadb_install_account_restricted must be true (installation account use restricted to the minimum authorized personnel)" if {
	count(missing_r_madb_10_002700) == 0
	not r_madb_10_002700
}

detail_r_madb_10_002700 := "MADB-10-002700: Not_a_Finding" if {
	r_madb_10_002700
}

finding_r_madb_10_002700 := {
	"vuln_id": "V-253686",
	"stig_id": "MADB-10-002700",
	"severity": "CAT I",
	"rule_title": "The MariaDB software installation account must be restricted to authorized users.",
	"check_type": "attestation",
	"status": status_r_madb_10_002700,
	"detail": detail_r_madb_10_002700,
}

status_r_madb_10_002700 := "Not_a_Finding" if r_madb_10_002700

status_r_madb_10_002700 := "Open" if not r_madb_10_002700

# MADB-10-002800 | V-253687 | CAT II | attestation
missing_r_madb_10_002800 := []

default r_madb_10_002800 := false

r_madb_10_002800 if {
	count(missing_r_madb_10_002800) == 0
	input.attest.mariadb_software_directories_dedicated == true
}

default detail_r_madb_10_002800 := ""

detail_r_madb_10_002800 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-002800", concat(", ", missing_r_madb_10_002800)]) if {
	count(missing_r_madb_10_002800) > 0
}

detail_r_madb_10_002800 := "MADB-10-002800: not attested — input.attest.mariadb_software_directories_dedicated must be true (no other application's software in the MariaDB directories)" if {
	count(missing_r_madb_10_002800) == 0
	not r_madb_10_002800
}

detail_r_madb_10_002800 := "MADB-10-002800: Not_a_Finding" if {
	r_madb_10_002800
}

finding_r_madb_10_002800 := {
	"vuln_id": "V-253687",
	"stig_id": "MADB-10-002800",
	"severity": "CAT II",
	"rule_title": "Database software, including MariaDB configuration files, must be stored in dedicated directories, separate from the host OS and other applications.",
	"check_type": "attestation",
	"status": status_r_madb_10_002800,
	"detail": detail_r_madb_10_002800,
}

status_r_madb_10_002800 := "Not_a_Finding" if r_madb_10_002800

status_r_madb_10_002800 := "Open" if not r_madb_10_002800

# MADB-10-002900 | V-253688 | CAT II | attestation
missing_r_madb_10_002900 := []

default r_madb_10_002900 := false

r_madb_10_002900 if {
	count(missing_r_madb_10_002900) == 0
	input.attest.mariadb_object_privileges_and_definers_authorized == true
}

default detail_r_madb_10_002900 := ""

detail_r_madb_10_002900 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-002900", concat(", ", missing_r_madb_10_002900)]) if {
	count(missing_r_madb_10_002900) > 0
}

detail_r_madb_10_002900 := "MADB-10-002900: not attested — input.attest.mariadb_object_privileges_and_definers_authorized must be true (user privileges and routine/trigger DEFINERs match the documentation)" if {
	count(missing_r_madb_10_002900) == 0
	not r_madb_10_002900
}

detail_r_madb_10_002900 := "MADB-10-002900: Not_a_Finding" if {
	r_madb_10_002900
}

finding_r_madb_10_002900 := {
	"vuln_id": "V-253688",
	"stig_id": "MADB-10-002900",
	"severity": "CAT II",
	"rule_title": "Database objects (including but not limited to tables, indexes, storage, stored procedures, functions, triggers, links to software external to MariaDB, etc.) must be owned by database/MariaDB principals authorized for ow",
	"check_type": "attestation",
	"status": status_r_madb_10_002900,
	"detail": detail_r_madb_10_002900,
}

status_r_madb_10_002900 := "Not_a_Finding" if r_madb_10_002900

status_r_madb_10_002900 := "Open" if not r_madb_10_002900

# MADB-10-003000 | V-253689 | CAT II | attestation
missing_r_madb_10_003000 := []

default r_madb_10_003000 := false

r_madb_10_003000 if {
	count(missing_r_madb_10_003000) == 0
	input.attest.mariadb_structure_privileges_and_datadir_restricted == true
}

default detail_r_madb_10_003000 := ""

detail_r_madb_10_003000 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-003000", concat(", ", missing_r_madb_10_003000)]) if {
	count(missing_r_madb_10_003000) > 0
}

detail_r_madb_10_003000 := "MADB-10-003000: not attested — input.attest.mariadb_structure_privileges_and_datadir_restricted must be true (grants correct and the data directory limited to the authorized account)" if {
	count(missing_r_madb_10_003000) == 0
	not r_madb_10_003000
}

detail_r_madb_10_003000 := "MADB-10-003000: Not_a_Finding" if {
	r_madb_10_003000
}

finding_r_madb_10_003000 := {
	"vuln_id": "V-253689",
	"stig_id": "MADB-10-003000",
	"severity": "CAT II",
	"rule_title": "The role(s)/group(s) used to modify database structure (including but not necessarily limited to tables, indexes, storage, etc.) and logic modules (stored procedures, functions, triggers, links to software external to th",
	"check_type": "attestation",
	"status": status_r_madb_10_003000,
	"detail": detail_r_madb_10_003000,
}

status_r_madb_10_003000 := "Not_a_Finding" if r_madb_10_003000

status_r_madb_10_003000 := "Open" if not r_madb_10_003000

# MADB-10-003100 | V-253690 | CAT II | machine
missing_r_madb_10_003100 := [concat(".", p) | some p in [["mariadb", "databases"], ["mariadb", "collection_status", "databases"]]; not _collected(p)]

default r_madb_10_003100 := false

r_madb_10_003100 if {
	count(missing_r_madb_10_003100) == 0
	is_array(input.mariadb.databases)
	not "test" in input.mariadb.databases
	input.mariadb.collection_status.databases == "ok"
}

default detail_r_madb_10_003100 := ""

detail_r_madb_10_003100 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-003100", concat(", ", missing_r_madb_10_003100)]) if {
	count(missing_r_madb_10_003100) > 0
}

detail_r_madb_10_003100 := "MADB-10-003100: check failed — the test database must not exist" if {
	count(missing_r_madb_10_003100) == 0
	not r_madb_10_003100
}

detail_r_madb_10_003100 := "MADB-10-003100: Not_a_Finding" if {
	r_madb_10_003100
}

finding_r_madb_10_003100 := {
	"vuln_id": "V-253690",
	"stig_id": "MADB-10-003100",
	"severity": "CAT II",
	"rule_title": "Default demonstration and sample databases, database objects, and applications must be removed.",
	"check_type": "machine",
	"status": status_r_madb_10_003100,
	"detail": detail_r_madb_10_003100,
}

status_r_madb_10_003100 := "Not_a_Finding" if r_madb_10_003100

status_r_madb_10_003100 := "Open" if not r_madb_10_003100

# MADB-10-003200 | V-253691 | CAT II | attestation
missing_r_madb_10_003200 := []

default r_madb_10_003200 := false

r_madb_10_003200 if {
	count(missing_r_madb_10_003200) == 0
	input.attest.mariadb_installed_plugins_documented_and_authorized == true
}

default detail_r_madb_10_003200 := ""

detail_r_madb_10_003200 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-003200", concat(", ", missing_r_madb_10_003200)]) if {
	count(missing_r_madb_10_003200) > 0
}

detail_r_madb_10_003200 := "MADB-10-003200: not attested — input.attest.mariadb_installed_plugins_documented_and_authorized must be true (every installed plugin is used, documented and authorized)" if {
	count(missing_r_madb_10_003200) == 0
	not r_madb_10_003200
}

detail_r_madb_10_003200 := "MADB-10-003200: Not_a_Finding" if {
	r_madb_10_003200
}

finding_r_madb_10_003200 := {
	"vuln_id": "V-253691",
	"stig_id": "MADB-10-003200",
	"severity": "CAT II",
	"rule_title": "Unused database components, DBMS software, and database objects must be removed.",
	"check_type": "attestation",
	"status": status_r_madb_10_003200,
	"detail": detail_r_madb_10_003200,
}

status_r_madb_10_003200 := "Not_a_Finding" if r_madb_10_003200

status_r_madb_10_003200 := "Open" if not r_madb_10_003200

# MADB-10-003400 | V-253692 | CAT II | attestation
missing_r_madb_10_003400 := []

default r_madb_10_003400 := false

r_madb_10_003400 if {
	count(missing_r_madb_10_003400) == 0
	input.attest.mariadb_local_infile_and_file_grant_privileges_per_security_guide == true
}

default detail_r_madb_10_003400 := ""

detail_r_madb_10_003400 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-003400", concat(", ", missing_r_madb_10_003400)]) if {
	count(missing_r_madb_10_003400) > 0
}

detail_r_madb_10_003400 := "MADB-10-003400: not attested — input.attest.mariadb_local_infile_and_file_grant_privileges_per_security_guide must be true (local_infile set per the security guide; FILE and GRANT OPTION only where authorized)" if {
	count(missing_r_madb_10_003400) == 0
	not r_madb_10_003400
}

detail_r_madb_10_003400 := "MADB-10-003400: Not_a_Finding" if {
	r_madb_10_003400
}

finding_r_madb_10_003400 := {
	"vuln_id": "V-253692",
	"stig_id": "MADB-10-003400",
	"severity": "CAT II",
	"rule_title": "Access to external executables must be disabled or restricted.",
	"check_type": "attestation",
	"status": status_r_madb_10_003400,
	"detail": detail_r_madb_10_003400,
}

status_r_madb_10_003400 := "Not_a_Finding" if r_madb_10_003400

status_r_madb_10_003400 := "Open" if not r_madb_10_003400

# MADB-10-003500 | V-253693 | CAT II | attestation
missing_r_madb_10_003500 := []

default r_madb_10_003500 := false

r_madb_10_003500 if {
	count(missing_r_madb_10_003500) == 0
	input.attest.mariadb_ports_permitted_by_ppsm == true
}

default detail_r_madb_10_003500 := ""

detail_r_madb_10_003500 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-003500", concat(", ", missing_r_madb_10_003500)]) if {
	count(missing_r_madb_10_003500) > 0
}

detail_r_madb_10_003500 := "MADB-10-003500: not attested — input.attest.mariadb_ports_permitted_by_ppsm must be true (the configured port is not prohibited)" if {
	count(missing_r_madb_10_003500) == 0
	not r_madb_10_003500
}

detail_r_madb_10_003500 := "MADB-10-003500: Not_a_Finding" if {
	r_madb_10_003500
}

finding_r_madb_10_003500 := {
	"vuln_id": "V-253693",
	"stig_id": "MADB-10-003500",
	"severity": "CAT II",
	"rule_title": "MariaDB must be configured to prohibit or restrict the use of organization-defined functions, ports, protocols, and/or services, as defined in the PPSM CAL and vulnerability assessments.",
	"check_type": "attestation",
	"status": status_r_madb_10_003500,
	"detail": detail_r_madb_10_003500,
}

status_r_madb_10_003500 := "Not_a_Finding" if r_madb_10_003500

status_r_madb_10_003500 := "Open" if not r_madb_10_003500

# MADB-10-003600 | V-253694 | CAT II | attestation
missing_r_madb_10_003600 := []

default r_madb_10_003600 := false

r_madb_10_003600 if {
	count(missing_r_madb_10_003600) == 0
	input.attest.mariadb_shared_accounts_individually_authenticated == true
}

default detail_r_madb_10_003600 := ""

detail_r_madb_10_003600 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-003600", concat(", ", missing_r_madb_10_003600)]) if {
	count(missing_r_madb_10_003600) > 0
}

detail_r_madb_10_003600 := "MADB-10-003600: not attested — input.attest.mariadb_shared_accounts_individually_authenticated must be true (shared accounts individually authenticated first, not directly accessible to end users, individual identity captured)" if {
	count(missing_r_madb_10_003600) == 0
	not r_madb_10_003600
}

detail_r_madb_10_003600 := "MADB-10-003600: Not_a_Finding" if {
	r_madb_10_003600
}

finding_r_madb_10_003600 := {
	"vuln_id": "V-253694",
	"stig_id": "MADB-10-003600",
	"severity": "CAT II",
	"rule_title": "MariaDB must uniquely identify and authenticate organizational users (or processes acting on behalf of organizational users).",
	"check_type": "attestation",
	"status": status_r_madb_10_003600,
	"detail": detail_r_madb_10_003600,
}

status_r_madb_10_003600 := "Not_a_Finding" if r_madb_10_003600

status_r_madb_10_003600 := "Open" if not r_madb_10_003600

# MADB-10-003700 | V-253695 | CAT I | machine
missing_r_madb_10_003700 := [concat(".", p) | some p in [["mariadb", "variables"]]; not _collected(p)]

default r_madb_10_003700 := false

r_madb_10_003700 if {
	count(missing_r_madb_10_003700) == 0
	_int(input.mariadb.variables.simple_password_check_minimal_length) >= 15
	_int(input.mariadb.variables.simple_password_check_letters_same_case) >= 1
	_int(input.mariadb.variables.simple_password_check_digits) >= 1
	_int(input.mariadb.variables.simple_password_check_other_characters) >= 1
}

default detail_r_madb_10_003700 := ""

detail_r_madb_10_003700 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-003700", concat(", ", missing_r_madb_10_003700)]) if {
	count(missing_r_madb_10_003700) > 0
}

detail_r_madb_10_003700 := "MADB-10-003700: check failed — simple_password_check: minimal_length >= 15, letters_same_case >= 1 (an upper and a lower case letter), digits >= 1, other_characters >= 1" if {
	count(missing_r_madb_10_003700) == 0
	not r_madb_10_003700
}

detail_r_madb_10_003700 := "MADB-10-003700: Not_a_Finding" if {
	r_madb_10_003700
}

finding_r_madb_10_003700 := {
	"vuln_id": "V-253695",
	"stig_id": "MADB-10-003700",
	"severity": "CAT I",
	"rule_title": "If MariaDB authentication, using passwords, is employed, then MariaDB must enforce the DoW standards for password complexity.",
	"check_type": "machine",
	"status": status_r_madb_10_003700,
	"detail": detail_r_madb_10_003700,
}

status_r_madb_10_003700 := "Not_a_Finding" if r_madb_10_003700

status_r_madb_10_003700 := "Open" if not r_madb_10_003700

# MADB-10-003750 | V-253696 | CAT II | machine
missing_r_madb_10_003750 := [concat(".", p) | some p in [["mariadb", "variables"]]; not _collected(p)]

default r_madb_10_003750 := false

r_madb_10_003750 if {
	count(missing_r_madb_10_003750) == 0
	d := _int(input.mariadb.variables.default_password_lifetime)
	d > 0
	d <= 180
}

default detail_r_madb_10_003750 := ""

detail_r_madb_10_003750 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-003750", concat(", ", missing_r_madb_10_003750)]) if {
	count(missing_r_madb_10_003750) > 0
}

detail_r_madb_10_003750 := "MADB-10-003750: check failed — default_password_lifetime between 1 and 180 (0 never expires)" if {
	count(missing_r_madb_10_003750) == 0
	not r_madb_10_003750
}

detail_r_madb_10_003750 := "MADB-10-003750: Not_a_Finding" if {
	r_madb_10_003750
}

finding_r_madb_10_003750 := {
	"vuln_id": "V-253696",
	"stig_id": "MADB-10-003750",
	"severity": "CAT II",
	"rule_title": "If MariaDB authentication using passwords is employed, MariaDB must enforce the DoW standards for password lifetime.",
	"check_type": "machine",
	"status": status_r_madb_10_003750,
	"detail": detail_r_madb_10_003750,
}

status_r_madb_10_003750 := "Not_a_Finding" if r_madb_10_003750

status_r_madb_10_003750 := "Open" if not r_madb_10_003750

# MADB-10-003800 | V-253697 | CAT I | attestation
missing_r_madb_10_003800 := []

default r_madb_10_003800 := false

r_madb_10_003800 if {
	count(missing_r_madb_10_003800) == 0
	input.attest.mariadb_third_party_stored_passwords_encrypted == true
}

default detail_r_madb_10_003800 := ""

detail_r_madb_10_003800 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-003800", concat(", ", missing_r_madb_10_003800)]) if {
	count(missing_r_madb_10_003800) > 0
}

detail_r_madb_10_003800 := "MADB-10-003800: not attested — input.attest.mariadb_third_party_stored_passwords_encrypted must be true (no third-party application or script stores a database password in clear text)" if {
	count(missing_r_madb_10_003800) == 0
	not r_madb_10_003800
}

detail_r_madb_10_003800 := "MADB-10-003800: Not_a_Finding" if {
	r_madb_10_003800
}

finding_r_madb_10_003800 := {
	"vuln_id": "V-253697",
	"stig_id": "MADB-10-003800",
	"severity": "CAT I",
	"rule_title": "If passwords are used for authentication, MariaDB must store only hashed, salted representations of passwords.",
	"check_type": "attestation",
	"status": status_r_madb_10_003800,
	"detail": detail_r_madb_10_003800,
}

status_r_madb_10_003800 := "Not_a_Finding" if r_madb_10_003800

status_r_madb_10_003800 := "Open" if not r_madb_10_003800

# MADB-10-003900 | V-253698 | CAT I | machine
missing_r_madb_10_003900 := [concat(".", p) | some p in [["mariadb", "users"]]; not _collected(p)]

default r_madb_10_003900 := false

r_madb_10_003900 if {
	count(missing_r_madb_10_003900) == 0
	_users_ok
	every u in _accounts {
		u.plugin != "pam"
	}
}

r_madb_10_003900 if {
	count(missing_r_madb_10_003900) == 0
	_nonempty(input.mariadb.session_status.Ssl_cipher)
}

default detail_r_madb_10_003900 := ""

detail_r_madb_10_003900 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-003900", concat(", ", missing_r_madb_10_003900)]) if {
	count(missing_r_madb_10_003900) > 0
}

detail_r_madb_10_003900 := "MADB-10-003900: check failed — with PAM accounts, SSL must be in use (STATUS SSL: not \"Not in use\")" if {
	count(missing_r_madb_10_003900) == 0
	not r_madb_10_003900
}

detail_r_madb_10_003900 := "MADB-10-003900: Not_a_Finding" if {
	r_madb_10_003900
}

finding_r_madb_10_003900 := {
	"vuln_id": "V-253698",
	"stig_id": "MADB-10-003900",
	"severity": "CAT I",
	"rule_title": "If passwords are used for authentication, MariaDB must transmit only encrypted representations of passwords.",
	"check_type": "machine",
	"status": status_r_madb_10_003900,
	"detail": detail_r_madb_10_003900,
}

status_r_madb_10_003900 := "Not_a_Finding" if r_madb_10_003900

status_r_madb_10_003900 := "Open" if not r_madb_10_003900

# MADB-10-004000 | V-253699 | CAT II | attestation
missing_r_madb_10_004000 := []

default r_madb_10_004000 := false

r_madb_10_004000 if {
	count(missing_r_madb_10_004000) == 0
	input.attest.mariadb_pki_certificate_path_validation_configured == true
}

default detail_r_madb_10_004000 := ""

detail_r_madb_10_004000 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-004000", concat(", ", missing_r_madb_10_004000)]) if {
	count(missing_r_madb_10_004000) > 0
}

detail_r_madb_10_004000 := "MADB-10-004000: not attested — input.attest.mariadb_pki_certificate_path_validation_configured must be true (users' ssl_type and the server's SSL settings configured as expected)" if {
	count(missing_r_madb_10_004000) == 0
	not r_madb_10_004000
}

detail_r_madb_10_004000 := "MADB-10-004000: Not_a_Finding" if {
	r_madb_10_004000
}

finding_r_madb_10_004000 := {
	"vuln_id": "V-253699",
	"stig_id": "MADB-10-004000",
	"severity": "CAT II",
	"rule_title": "MariaDB, when utilizing PKI-based authentication, must validate certificates by performing RFC 5280-compliant certification path validation.",
	"check_type": "attestation",
	"status": status_r_madb_10_004000,
	"detail": detail_r_madb_10_004000,
}

status_r_madb_10_004000 := "Not_a_Finding" if r_madb_10_004000

status_r_madb_10_004000 := "Open" if not r_madb_10_004000

# MADB-10-004100 | V-253700 | CAT I | machine
missing_r_madb_10_004100 := [concat(".", p) | some p in [["mariadb", "files", "ssl"], ["mariadb", "variables"], ["mariadb", "collection_status", "ssl_files"]]; not _collected(p)]

default r_madb_10_004100 := false

r_madb_10_004100 if {
	count(missing_r_madb_10_004100) == 0
	is_array(input.mariadb.files.ssl)
	count(input.mariadb.files.ssl) > 0
	every f in input.mariadb.files.ssl {
		_ssl_entry_ok(f)
	}
	every n in ["ssl_ca", "ssl_cert", "ssl_key", "ssl_crlpath"] {
		is_string(input.mariadb.variables[n])
		_ssl_path_listed(input.mariadb.variables[n])
	}
	input.mariadb.collection_status.ssl_files == "ok"
}

default detail_r_madb_10_004100 := ""

detail_r_madb_10_004100 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-004100", concat(", ", missing_r_madb_10_004100)]) if {
	count(missing_r_madb_10_004100) > 0
}

detail_r_madb_10_004100 := "MADB-10-004100: check failed — ssl_ca, ssl_cert, ssl_key and ssl_crlpath files owned mysql:mysql with at most user and group read (440; a directory 550)" if {
	count(missing_r_madb_10_004100) == 0
	not r_madb_10_004100
}

detail_r_madb_10_004100 := "MADB-10-004100: Not_a_Finding" if {
	r_madb_10_004100
}

finding_r_madb_10_004100 := {
	"vuln_id": "V-253700",
	"stig_id": "MADB-10-004100",
	"severity": "CAT I",
	"rule_title": "MariaDB must enforce authorized access to all PKI private keys stored/used by the DBMS.",
	"check_type": "machine",
	"status": status_r_madb_10_004100,
	"detail": detail_r_madb_10_004100,
}

status_r_madb_10_004100 := "Not_a_Finding" if r_madb_10_004100

status_r_madb_10_004100 := "Open" if not r_madb_10_004100

# MADB-10-004200 | V-253701 | CAT II | attestation
missing_r_madb_10_004200 := []

default r_madb_10_004200 := false

r_madb_10_004200 if {
	count(missing_r_madb_10_004200) == 0
	input.attest.mariadb_pki_issuer_subject_mapped_to_users == true
}

default detail_r_madb_10_004200 := ""

detail_r_madb_10_004200 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-004200", concat(", ", missing_r_madb_10_004200)]) if {
	count(missing_r_madb_10_004200) > 0
}

detail_r_madb_10_004200 := "MADB-10-004200: not attested — input.attest.mariadb_pki_issuer_subject_mapped_to_users must be true (x509_issuer / x509_subject mapped correctly for each user)" if {
	count(missing_r_madb_10_004200) == 0
	not r_madb_10_004200
}

detail_r_madb_10_004200 := "MADB-10-004200: Not_a_Finding" if {
	r_madb_10_004200
}

finding_r_madb_10_004200 := {
	"vuln_id": "V-253701",
	"stig_id": "MADB-10-004200",
	"severity": "CAT II",
	"rule_title": "MariaDB must map PKI ID to an associated user account.",
	"check_type": "attestation",
	"status": status_r_madb_10_004200,
	"detail": detail_r_madb_10_004200,
}

status_r_madb_10_004200 := "Not_a_Finding" if r_madb_10_004200

status_r_madb_10_004200 := "Open" if not r_madb_10_004200

# MADB-10-004300 | V-253702 | CAT I | attestation
missing_r_madb_10_004300 := []

default r_madb_10_004300 := false

r_madb_10_004300 if {
	count(missing_r_madb_10_004300) == 0
	input.attest.mariadb_users_trained_on_password_prompt == true
}

default detail_r_madb_10_004300 := ""

detail_r_madb_10_004300 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-004300", concat(", ", missing_r_madb_10_004300)]) if {
	count(missing_r_madb_10_004300) > 0
}

detail_r_madb_10_004300 := "MADB-10-004300: not attested — input.attest.mariadb_users_trained_on_password_prompt must be true (best practices documented and users trained not to pass passwords on the command line)" if {
	count(missing_r_madb_10_004300) == 0
	not r_madb_10_004300
}

detail_r_madb_10_004300 := "MADB-10-004300: Not_a_Finding" if {
	r_madb_10_004300
}

finding_r_madb_10_004300 := {
	"vuln_id": "V-253702",
	"stig_id": "MADB-10-004300",
	"severity": "CAT I",
	"rule_title": "MariaDB must obscure feedback of authentication information during the authentication process to protect the information from possible exploitation/use by unauthorized individuals.",
	"check_type": "attestation",
	"status": status_r_madb_10_004300,
	"detail": detail_r_madb_10_004300,
}

status_r_madb_10_004300 := "Not_a_Finding" if r_madb_10_004300

status_r_madb_10_004300 := "Open" if not r_madb_10_004300

# MADB-10-004400 | V-253703 | CAT I | machine
missing_r_madb_10_004400 := [concat(".", p) | some p in [["mariadb", "variables"], ["os", "crypto_fips_enabled"]]; not _collected(p)]

default r_madb_10_004400 := false

r_madb_10_004400 if {
	count(missing_r_madb_10_004400) == 0
	_os_fips
	_yes(input.mariadb.variables.have_openssl)
	_ssl_library_fips
}

default detail_r_madb_10_004400 := ""

detail_r_madb_10_004400 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-004400", concat(", ", missing_r_madb_10_004400)]) if {
	count(missing_r_madb_10_004400) > 0
}

detail_r_madb_10_004400 := "MADB-10-004400: check failed — OS FIPS enabled, have_openssl YES, and version_ssl_library a FIPS build (1.x) or an active OpenSSL 3 FIPS provider" if {
	count(missing_r_madb_10_004400) == 0
	not r_madb_10_004400
}

detail_r_madb_10_004400 := "MADB-10-004400: Not_a_Finding" if {
	r_madb_10_004400
}

finding_r_madb_10_004400 := {
	"vuln_id": "V-253703",
	"stig_id": "MADB-10-004400",
	"severity": "CAT I",
	"rule_title": "MariaDB must use NIST FIPS 140-2/140-3 validated cryptographic modules for cryptographic operations.",
	"check_type": "machine",
	"status": status_r_madb_10_004400,
	"detail": detail_r_madb_10_004400,
}

status_r_madb_10_004400 := "Not_a_Finding" if r_madb_10_004400

status_r_madb_10_004400 := "Open" if not r_madb_10_004400

# MADB-10-004500 | V-253704 | CAT II | attestation
missing_r_madb_10_004500 := []

default r_madb_10_004500 := false

r_madb_10_004500 if {
	count(missing_r_madb_10_004500) == 0
	input.attest.mariadb_shared_accounts_individually_authenticated == true
}

default detail_r_madb_10_004500 := ""

detail_r_madb_10_004500 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-004500", concat(", ", missing_r_madb_10_004500)]) if {
	count(missing_r_madb_10_004500) > 0
}

detail_r_madb_10_004500 := "MADB-10-004500: not attested — input.attest.mariadb_shared_accounts_individually_authenticated must be true (shared accounts individually authenticated first, not directly accessible to end users, individual identity captured)" if {
	count(missing_r_madb_10_004500) == 0
	not r_madb_10_004500
}

detail_r_madb_10_004500 := "MADB-10-004500: Not_a_Finding" if {
	r_madb_10_004500
}

finding_r_madb_10_004500 := {
	"vuln_id": "V-253704",
	"stig_id": "MADB-10-004500",
	"severity": "CAT II",
	"rule_title": "The MariaDB must uniquely identify and authenticate nonorganizational users (or processes acting on behalf of nonorganizational users).",
	"check_type": "attestation",
	"status": status_r_madb_10_004500,
	"detail": detail_r_madb_10_004500,
}

status_r_madb_10_004500 := "Not_a_Finding" if r_madb_10_004500

status_r_madb_10_004500 := "Open" if not r_madb_10_004500

# MADB-10-004600 | V-253705 | CAT II | attestation
missing_r_madb_10_004600 := []

default r_madb_10_004600 := false

r_madb_10_004600 if {
	count(missing_r_madb_10_004600) == 0
	input.attest.mariadb_nonadmin_roles_lack_admin_privileges == true
}

default detail_r_madb_10_004600 := ""

detail_r_madb_10_004600 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-004600", concat(", ", missing_r_madb_10_004600)]) if {
	count(missing_r_madb_10_004600) > 0
}

detail_r_madb_10_004600 := "MADB-10-004600: not attested — input.attest.mariadb_nonadmin_roles_lack_admin_privileges must be true (no nonadministrative role holds Create user, Event, Process, Proxy, Reload, Replication, Show databases, Shutdown or Super)" if {
	count(missing_r_madb_10_004600) == 0
	not r_madb_10_004600
}

detail_r_madb_10_004600 := "MADB-10-004600: Not_a_Finding" if {
	r_madb_10_004600
}

finding_r_madb_10_004600 := {
	"vuln_id": "V-253705",
	"stig_id": "MADB-10-004600",
	"severity": "CAT II",
	"rule_title": "MariaDB must separate user functionality (including user interface services) from database management functionality.",
	"check_type": "attestation",
	"status": status_r_madb_10_004600,
	"detail": detail_r_madb_10_004600,
}

status_r_madb_10_004600 := "Not_a_Finding" if r_madb_10_004600

status_r_madb_10_004600 := "Open" if not r_madb_10_004600

# MADB-10-004700 | V-253706 | CAT II | machine
missing_r_madb_10_004700 := [concat(".", p) | some p in [["mariadb", "variables"]]; not _collected(p)]

default r_madb_10_004700 := false

r_madb_10_004700 if {
	count(missing_r_madb_10_004700) == 0
	_int(input.mariadb.variables.tcp_keepalive_interval) > 0
	_int(input.mariadb.variables.tcp_keepalive_probes) > 0
	_int(input.mariadb.variables.tcp_keepalive_time) > 0
	_nonempty(input.mariadb.variables.tcp_nodelay)
	_dec(input.mariadb.variables.max_statement_time) > 0
}

default detail_r_madb_10_004700 := ""

detail_r_madb_10_004700 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-004700", concat(", ", missing_r_madb_10_004700)]) if {
	count(missing_r_madb_10_004700) > 0
}

detail_r_madb_10_004700 := "MADB-10-004700: check failed — tcp_keepalive_interval, tcp_keepalive_probes, tcp_keepalive_time and max_statement_time set (non-zero), tcp_nodelay set" if {
	count(missing_r_madb_10_004700) == 0
	not r_madb_10_004700
}

detail_r_madb_10_004700 := "MADB-10-004700: Not_a_Finding" if {
	r_madb_10_004700
}

finding_r_madb_10_004700 := {
	"vuln_id": "V-253706",
	"stig_id": "MADB-10-004700",
	"severity": "CAT II",
	"rule_title": "MariaDB must invalidate session identifiers upon user logout or other session termination.",
	"check_type": "machine",
	"status": status_r_madb_10_004700,
	"detail": detail_r_madb_10_004700,
}

status_r_madb_10_004700 := "Not_a_Finding" if r_madb_10_004700

status_r_madb_10_004700 := "Open" if not r_madb_10_004700

# MADB-10-004900 | V-253707 | CAT II | machine
missing_r_madb_10_004900 := [concat(".", p) | some p in [["mariadb", "variables"]]; not _collected(p)]

default r_madb_10_004900 := false

r_madb_10_004900 if {
	count(missing_r_madb_10_004900) == 0
	_on(input.mariadb.variables.require_secure_transport)
}

default detail_r_madb_10_004900 := ""

detail_r_madb_10_004900 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-004900", concat(", ", missing_r_madb_10_004900)]) if {
	count(missing_r_madb_10_004900) > 0
}

detail_r_madb_10_004900 := "MADB-10-004900: check failed — require_secure_transport must be ON" if {
	count(missing_r_madb_10_004900) == 0
	not r_madb_10_004900
}

detail_r_madb_10_004900 := "MADB-10-004900: Not_a_Finding" if {
	r_madb_10_004900
}

finding_r_madb_10_004900 := {
	"vuln_id": "V-253707",
	"stig_id": "MADB-10-004900",
	"severity": "CAT II",
	"rule_title": "MariaDB must maintain the authenticity of communications sessions by guarding against man-in-the-middle attacks that guess at Session ID values.",
	"check_type": "machine",
	"status": status_r_madb_10_004900,
	"detail": detail_r_madb_10_004900,
}

status_r_madb_10_004900 := "Not_a_Finding" if r_madb_10_004900

status_r_madb_10_004900 := "Open" if not r_madb_10_004900

# MADB-10-005000 | V-253708 | CAT II | machine
missing_r_madb_10_005000 := [concat(".", p) | some p in [["mariadb", "variables"]]; not _collected(p)]

default r_madb_10_005000 := false

r_madb_10_005000 if {
	count(missing_r_madb_10_005000) == 0
	_on(input.mariadb.variables.log_bin)
}

default detail_r_madb_10_005000 := ""

detail_r_madb_10_005000 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-005000", concat(", ", missing_r_madb_10_005000)]) if {
	count(missing_r_madb_10_005000) > 0
}

detail_r_madb_10_005000 := "MADB-10-005000: check failed — log_bin must be ON" if {
	count(missing_r_madb_10_005000) == 0
	not r_madb_10_005000
}

detail_r_madb_10_005000 := "MADB-10-005000: Not_a_Finding" if {
	r_madb_10_005000
}

finding_r_madb_10_005000 := {
	"vuln_id": "V-253708",
	"stig_id": "MADB-10-005000",
	"severity": "CAT II",
	"rule_title": "MariaDB must fail to a secure state if system initialization fails, shutdown fails, or aborts fail.",
	"check_type": "machine",
	"status": status_r_madb_10_005000,
	"detail": detail_r_madb_10_005000,
}

status_r_madb_10_005000 := "Not_a_Finding" if r_madb_10_005000

status_r_madb_10_005000 := "Open" if not r_madb_10_005000

# MADB-10-005100 | V-253709 | CAT II | machine
missing_r_madb_10_005100 := [concat(".", p) | some p in [["mariadb", "variables"]]; not _collected(p)]

default r_madb_10_005100 := false

r_madb_10_005100 if {
	count(missing_r_madb_10_005100) == 0
	_on(input.mariadb.variables.log_bin)
}

default detail_r_madb_10_005100 := ""

detail_r_madb_10_005100 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-005100", concat(", ", missing_r_madb_10_005100)]) if {
	count(missing_r_madb_10_005100) > 0
}

detail_r_madb_10_005100 := "MADB-10-005100: check failed — log_bin must be ON" if {
	count(missing_r_madb_10_005100) == 0
	not r_madb_10_005100
}

detail_r_madb_10_005100 := "MADB-10-005100: Not_a_Finding" if {
	r_madb_10_005100
}

finding_r_madb_10_005100 := {
	"vuln_id": "V-253709",
	"stig_id": "MADB-10-005100",
	"severity": "CAT II",
	"rule_title": "In the event of a system failure, MariaDB must preserve any information necessary to determine cause of failure and any information necessary to return to operations with least disruption to mission processes.",
	"check_type": "machine",
	"status": status_r_madb_10_005100,
	"detail": detail_r_madb_10_005100,
}

status_r_madb_10_005100 := "Not_a_Finding" if r_madb_10_005100

status_r_madb_10_005100 := "Open" if not r_madb_10_005100

# MADB-10-005200 | V-253710 | CAT I | machine+attestation
missing_r_madb_10_005200 := [concat(".", p) | some p in [["mariadb", "variables"], ["mariadb", "plugins"]]; not _collected(p)]

default r_madb_10_005200 := false

r_madb_10_005200 if {
	count(missing_r_madb_10_005200) == 0
	_native_at_rest_encryption
}

r_madb_10_005200 if {
	count(missing_r_madb_10_005200) == 0
	input.attest.mariadb_at_rest_encryption_by_disk_or_filesystem == true
}

default na_r_madb_10_005200 := false

na_r_madb_10_005200 if input.attest.mariadb_at_rest_encryption_not_required == true

default detail_r_madb_10_005200 := ""

detail_r_madb_10_005200 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-005200", concat(", ", missing_r_madb_10_005200)]) if {
	count(missing_r_madb_10_005200) > 0
	not na_r_madb_10_005200
}

detail_r_madb_10_005200 := "MADB-10-005200: check failed — file_key_management ACTIVE and innodb_encrypt_tables (ON/FORCE), innodb_encrypt_log, aria_encrypt_tables, encrypt_binlog, encrypt_tmp_files, encrypt_tmp_disk_tables ON; or disk-level encryption attested" if {
	count(missing_r_madb_10_005200) == 0
	not r_madb_10_005200
	not na_r_madb_10_005200
}

detail_r_madb_10_005200 := "MADB-10-005200: Not_a_Finding" if {
	r_madb_10_005200
	not na_r_madb_10_005200
}

detail_r_madb_10_005200 := "MADB-10-005200: Not_a_Finding — input.attest.mariadb_at_rest_encryption_not_required (the application owner and AO determined encryption at rest is not required)" if na_r_madb_10_005200

finding_r_madb_10_005200 := {
	"vuln_id": "V-253710",
	"stig_id": "MADB-10-005200",
	"severity": "CAT I",
	"rule_title": "MariaDB must protect the confidentiality and integrity of all information at rest.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_005200,
	"detail": detail_r_madb_10_005200,
}

status_r_madb_10_005200 := "Not_a_Finding" if na_r_madb_10_005200

status_r_madb_10_005200 := "Not_a_Finding" if {
	not na_r_madb_10_005200
	r_madb_10_005200
}

status_r_madb_10_005200 := "Open" if {
	not na_r_madb_10_005200
	not r_madb_10_005200
}

# MADB-10-005400 | V-253711 | CAT II | attestation
missing_r_madb_10_005400 := []

default r_madb_10_005400 := false

r_madb_10_005400 if {
	count(missing_r_madb_10_005400) == 0
	input.attest.mariadb_production_data_transfer_controlled == true
}

default detail_r_madb_10_005400 := ""

detail_r_madb_10_005400 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-005400", concat(", ", missing_r_madb_10_005400)]) if {
	count(missing_r_madb_10_005400) > 0
}

detail_r_madb_10_005400 := "MADB-10-005400: not attested — input.attest.mariadb_production_data_transfer_controlled must be true (data movement complies with the data-transfer policy, no unprotected copies)" if {
	count(missing_r_madb_10_005400) == 0
	not r_madb_10_005400
}

detail_r_madb_10_005400 := "MADB-10-005400: Not_a_Finding" if {
	r_madb_10_005400
}

finding_r_madb_10_005400 := {
	"vuln_id": "V-253711",
	"stig_id": "MADB-10-005400",
	"severity": "CAT II",
	"rule_title": "Database contents must be protected from unauthorized and unintended information transfer by enforcement of a data-transfer policy.",
	"check_type": "attestation",
	"status": status_r_madb_10_005400,
	"detail": detail_r_madb_10_005400,
}

status_r_madb_10_005400 := "Not_a_Finding" if r_madb_10_005400

status_r_madb_10_005400 := "Open" if not r_madb_10_005400

# MADB-10-005500 | V-253712 | CAT II | attestation
missing_r_madb_10_005500 := []

default r_madb_10_005500 := false

r_madb_10_005500 if {
	count(missing_r_madb_10_005500) == 0
	input.attest.mariadb_production_data_transfer_controlled == true
}

default detail_r_madb_10_005500 := ""

detail_r_madb_10_005500 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-005500", concat(", ", missing_r_madb_10_005500)]) if {
	count(missing_r_madb_10_005500) > 0
}

detail_r_madb_10_005500 := "MADB-10-005500: not attested — input.attest.mariadb_production_data_transfer_controlled must be true (data movement complies with the data-transfer policy, no unprotected copies)" if {
	count(missing_r_madb_10_005500) == 0
	not r_madb_10_005500
}

detail_r_madb_10_005500 := "MADB-10-005500: Not_a_Finding" if {
	r_madb_10_005500
}

finding_r_madb_10_005500 := {
	"vuln_id": "V-253712",
	"stig_id": "MADB-10-005500",
	"severity": "CAT II",
	"rule_title": "MariaDB must prevent unauthorized and unintended information transfer via shared system resources.",
	"check_type": "attestation",
	"status": status_r_madb_10_005500,
	"detail": detail_r_madb_10_005500,
}

status_r_madb_10_005500 := "Not_a_Finding" if r_madb_10_005500

status_r_madb_10_005500 := "Open" if not r_madb_10_005500

# MADB-10-005600 | V-253713 | CAT II | machine+attestation
missing_r_madb_10_005600 := [concat(".", p) | some p in [["mariadb", "files", "data_entries"], ["mariadb", "collection_status", "data_entries"]]; not _collected(p)]

default r_madb_10_005600 := false

r_madb_10_005600 if {
	count(missing_r_madb_10_005600) == 0
	is_array(input.mariadb.files.data_entries)
	count(input.mariadb.files.data_entries) > 0
	every e in input.mariadb.files.data_entries {
		_mode_le(e.mode, "700")
	}
	input.mariadb.collection_status.data_entries == "ok"
	input.attest.mariadb_database_file_owner_is_dba_and_readers_authorized == true
}

default detail_r_madb_10_005600 := ""

detail_r_madb_10_005600 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-005600", concat(", ", missing_r_madb_10_005600)]) if {
	count(missing_r_madb_10_005600) > 0
}

detail_r_madb_10_005600 := "MADB-10-005600: check failed — no database, log or backup file or directory grants any permission to group or other; input.attest.mariadb_database_file_owner_is_dba_and_readers_authorized must be true (the owning account is the database administrator/service account and only authorized need-to-know administrators can read the files)" if {
	count(missing_r_madb_10_005600) == 0
	not r_madb_10_005600
}

detail_r_madb_10_005600 := "MADB-10-005600: Not_a_Finding" if {
	r_madb_10_005600
}

finding_r_madb_10_005600 := {
	"vuln_id": "V-253713",
	"stig_id": "MADB-10-005600",
	"severity": "CAT II",
	"rule_title": "Access to database files must be limited to relevant processes and to authorized, administrative users.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_005600,
	"detail": detail_r_madb_10_005600,
}

status_r_madb_10_005600 := "Not_a_Finding" if r_madb_10_005600

status_r_madb_10_005600 := "Open" if not r_madb_10_005600

# MADB-10-005700 | V-253714 | CAT II | attestation
missing_r_madb_10_005700 := []

default r_madb_10_005700 := false

r_madb_10_005700 if {
	count(missing_r_madb_10_005700) == 0
	input.attest.mariadb_input_validation_implemented == true
}

default detail_r_madb_10_005700 := ""

detail_r_madb_10_005700 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-005700", concat(", ", missing_r_madb_10_005700)]) if {
	count(missing_r_madb_10_005700) > 0
}

detail_r_madb_10_005700 := "MADB-10-005700: not attested — input.attest.mariadb_input_validation_implemented must be true (constraints, validity checks and prepared statements in place)" if {
	count(missing_r_madb_10_005700) == 0
	not r_madb_10_005700
}

detail_r_madb_10_005700 := "MADB-10-005700: Not_a_Finding" if {
	r_madb_10_005700
}

finding_r_madb_10_005700 := {
	"vuln_id": "V-253714",
	"stig_id": "MADB-10-005700",
	"severity": "CAT II",
	"rule_title": "MariaDB must check the validity of all data inputs except those specifically identified by the organization.",
	"check_type": "attestation",
	"status": status_r_madb_10_005700,
	"detail": detail_r_madb_10_005700,
}

status_r_madb_10_005700 := "Not_a_Finding" if r_madb_10_005700

status_r_madb_10_005700 := "Open" if not r_madb_10_005700

# MADB-10-005800 | V-253715 | CAT II | attestation
missing_r_madb_10_005800 := []

default r_madb_10_005800 := false

r_madb_10_005800 if {
	count(missing_r_madb_10_005800) == 0
	input.attest.mariadb_dynamic_code_execution_justified == true
}

default detail_r_madb_10_005800 := ""

detail_r_madb_10_005800 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-005800", concat(", ", missing_r_madb_10_005800)]) if {
	count(missing_r_madb_10_005800) > 0
}

detail_r_madb_10_005800 := "MADB-10-005800: not attested — input.attest.mariadb_dynamic_code_execution_justified must be true (dynamic code used only where static execution is impractical)" if {
	count(missing_r_madb_10_005800) == 0
	not r_madb_10_005800
}

detail_r_madb_10_005800 := "MADB-10-005800: Not_a_Finding" if {
	r_madb_10_005800
}

finding_r_madb_10_005800 := {
	"vuln_id": "V-253715",
	"stig_id": "MADB-10-005800",
	"severity": "CAT II",
	"rule_title": "MariaDB and associated applications must reserve the use of dynamic code execution for situations that require it.",
	"check_type": "attestation",
	"status": status_r_madb_10_005800,
	"detail": detail_r_madb_10_005800,
}

status_r_madb_10_005800 := "Not_a_Finding" if r_madb_10_005800

status_r_madb_10_005800 := "Open" if not r_madb_10_005800

# MADB-10-005900 | V-253716 | CAT II | attestation
missing_r_madb_10_005900 := []

default r_madb_10_005900 := false

r_madb_10_005900 if {
	count(missing_r_madb_10_005900) == 0
	input.attest.mariadb_dynamic_code_injection_protected == true
}

default detail_r_madb_10_005900 := ""

detail_r_madb_10_005900 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-005900", concat(", ", missing_r_madb_10_005900)]) if {
	count(missing_r_madb_10_005900) > 0
}

detail_r_madb_10_005900 := "MADB-10-005900: not attested — input.attest.mariadb_dynamic_code_injection_protected must be true (dynamic code execution scans input for injection)" if {
	count(missing_r_madb_10_005900) == 0
	not r_madb_10_005900
}

detail_r_madb_10_005900 := "MADB-10-005900: Not_a_Finding" if {
	r_madb_10_005900
}

finding_r_madb_10_005900 := {
	"vuln_id": "V-253716",
	"stig_id": "MADB-10-005900",
	"severity": "CAT II",
	"rule_title": "MariaDB and associated applications, when making use of dynamic code execution, must scan input data for invalid values that may indicate a code injection attack.",
	"check_type": "attestation",
	"status": status_r_madb_10_005900,
	"detail": detail_r_madb_10_005900,
}

status_r_madb_10_005900 := "Not_a_Finding" if r_madb_10_005900

status_r_madb_10_005900 := "Open" if not r_madb_10_005900

# MADB-10-006200 | V-253717 | CAT II | attestation
missing_r_madb_10_006200 := []

default r_madb_10_006200 := false

r_madb_10_006200 if {
	count(missing_r_madb_10_006200) == 0
	input.attest.mariadb_session_timeouts_per_security_procedures == true
}

default detail_r_madb_10_006200 := ""

detail_r_madb_10_006200 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-006200", concat(", ", missing_r_madb_10_006200)]) if {
	count(missing_r_madb_10_006200) > 0
}

detail_r_madb_10_006200 := "MADB-10-006200: not attested — input.attest.mariadb_session_timeouts_per_security_procedures must be true (timeout variables match the documented termination requirements (or none required))" if {
	count(missing_r_madb_10_006200) == 0
	not r_madb_10_006200
}

detail_r_madb_10_006200 := "MADB-10-006200: Not_a_Finding" if {
	r_madb_10_006200
}

finding_r_madb_10_006200 := {
	"vuln_id": "V-253717",
	"stig_id": "MADB-10-006200",
	"severity": "CAT II",
	"rule_title": "MariaDB must automatically terminate a user's session after organization-defined conditions or trigger events requiring session disconnect.",
	"check_type": "attestation",
	"status": status_r_madb_10_006200,
	"detail": detail_r_madb_10_006200,
}

status_r_madb_10_006200 := "Not_a_Finding" if r_madb_10_006200

status_r_madb_10_006200 := "Open" if not r_madb_10_006200

# MADB-10-006300 | V-253718 | CAT II | attestation
missing_r_madb_10_006300 := []

default r_madb_10_006300 := false

r_madb_10_006300 if {
	count(missing_r_madb_10_006300) == 0
	input.attest.mariadb_session_timeouts_per_security_procedures == true
}

default detail_r_madb_10_006300 := ""

detail_r_madb_10_006300 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-006300", concat(", ", missing_r_madb_10_006300)]) if {
	count(missing_r_madb_10_006300) > 0
}

detail_r_madb_10_006300 := "MADB-10-006300: not attested — input.attest.mariadb_session_timeouts_per_security_procedures must be true (timeout variables match the documented termination requirements (or none required))" if {
	count(missing_r_madb_10_006300) == 0
	not r_madb_10_006300
}

detail_r_madb_10_006300 := "MADB-10-006300: Not_a_Finding" if {
	r_madb_10_006300
}

finding_r_madb_10_006300 := {
	"vuln_id": "V-253718",
	"stig_id": "MADB-10-006300",
	"severity": "CAT II",
	"rule_title": "MariaDB must provide logout functionality to allow the user to manually terminate a session initiated by that user.",
	"check_type": "attestation",
	"status": status_r_madb_10_006300,
	"detail": detail_r_madb_10_006300,
}

status_r_madb_10_006300 := "Not_a_Finding" if r_madb_10_006300

status_r_madb_10_006300 := "Open" if not r_madb_10_006300

# MADB-10-006400 | V-253719 | CAT II | attestation
missing_r_madb_10_006400 := []

default r_madb_10_006400 := false

r_madb_10_006400 if {
	count(missing_r_madb_10_006400) == 0
	input.attest.mariadb_security_labels_in_storage_maintained == true
}

default na_r_madb_10_006400 := false

na_r_madb_10_006400 if input.attest.mariadb_security_labeling_not_required == true

default detail_r_madb_10_006400 := ""

detail_r_madb_10_006400 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-006400", concat(", ", missing_r_madb_10_006400)]) if {
	count(missing_r_madb_10_006400) > 0
	not na_r_madb_10_006400
}

detail_r_madb_10_006400 := "MADB-10-006400: not attested — input.attest.mariadb_security_labels_in_storage_maintained must be true (labeling implemented and reliable for information in storage)" if {
	count(missing_r_madb_10_006400) == 0
	not r_madb_10_006400
	not na_r_madb_10_006400
}

detail_r_madb_10_006400 := "MADB-10-006400: Not_a_Finding" if {
	r_madb_10_006400
	not na_r_madb_10_006400
}

detail_r_madb_10_006400 := "MADB-10-006400: Not_a_Finding — input.attest.mariadb_security_labeling_not_required (security labeling is not required)" if na_r_madb_10_006400

finding_r_madb_10_006400 := {
	"vuln_id": "V-253719",
	"stig_id": "MADB-10-006400",
	"severity": "CAT II",
	"rule_title": "MariaDB must associate organization-defined types of security labels having organization-defined security label values with information in storage.",
	"check_type": "attestation",
	"status": status_r_madb_10_006400,
	"detail": detail_r_madb_10_006400,
}

status_r_madb_10_006400 := "Not_a_Finding" if na_r_madb_10_006400

status_r_madb_10_006400 := "Not_a_Finding" if {
	not na_r_madb_10_006400
	r_madb_10_006400
}

status_r_madb_10_006400 := "Open" if {
	not na_r_madb_10_006400
	not r_madb_10_006400
}

# MADB-10-006500 | V-253720 | CAT II | attestation
missing_r_madb_10_006500 := []

default r_madb_10_006500 := false

r_madb_10_006500 if {
	count(missing_r_madb_10_006500) == 0
	input.attest.mariadb_security_labels_in_process_maintained == true
}

default na_r_madb_10_006500 := false

na_r_madb_10_006500 if input.attest.mariadb_security_labeling_not_required == true

default detail_r_madb_10_006500 := ""

detail_r_madb_10_006500 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-006500", concat(", ", missing_r_madb_10_006500)]) if {
	count(missing_r_madb_10_006500) > 0
	not na_r_madb_10_006500
}

detail_r_madb_10_006500 := "MADB-10-006500: not attested — input.attest.mariadb_security_labels_in_process_maintained must be true (labeling implemented and reliable for information in process)" if {
	count(missing_r_madb_10_006500) == 0
	not r_madb_10_006500
	not na_r_madb_10_006500
}

detail_r_madb_10_006500 := "MADB-10-006500: Not_a_Finding" if {
	r_madb_10_006500
	not na_r_madb_10_006500
}

detail_r_madb_10_006500 := "MADB-10-006500: Not_a_Finding — input.attest.mariadb_security_labeling_not_required (security labeling is not required)" if na_r_madb_10_006500

finding_r_madb_10_006500 := {
	"vuln_id": "V-253720",
	"stig_id": "MADB-10-006500",
	"severity": "CAT II",
	"rule_title": "MariaDB must associate organization-defined types of security labels having organization-defined security label values with information in process.",
	"check_type": "attestation",
	"status": status_r_madb_10_006500,
	"detail": detail_r_madb_10_006500,
}

status_r_madb_10_006500 := "Not_a_Finding" if na_r_madb_10_006500

status_r_madb_10_006500 := "Not_a_Finding" if {
	not na_r_madb_10_006500
	r_madb_10_006500
}

status_r_madb_10_006500 := "Open" if {
	not na_r_madb_10_006500
	not r_madb_10_006500
}

# MADB-10-006600 | V-253721 | CAT II | attestation
missing_r_madb_10_006600 := []

default r_madb_10_006600 := false

r_madb_10_006600 if {
	count(missing_r_madb_10_006600) == 0
	input.attest.mariadb_security_labels_in_transmission_maintained == true
}

default na_r_madb_10_006600 := false

na_r_madb_10_006600 if input.attest.mariadb_security_labeling_not_required == true

default detail_r_madb_10_006600 := ""

detail_r_madb_10_006600 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-006600", concat(", ", missing_r_madb_10_006600)]) if {
	count(missing_r_madb_10_006600) > 0
	not na_r_madb_10_006600
}

detail_r_madb_10_006600 := "MADB-10-006600: not attested — input.attest.mariadb_security_labels_in_transmission_maintained must be true (labeling implemented and reliable for information in transmission)" if {
	count(missing_r_madb_10_006600) == 0
	not r_madb_10_006600
	not na_r_madb_10_006600
}

detail_r_madb_10_006600 := "MADB-10-006600: Not_a_Finding" if {
	r_madb_10_006600
	not na_r_madb_10_006600
}

detail_r_madb_10_006600 := "MADB-10-006600: Not_a_Finding — input.attest.mariadb_security_labeling_not_required (security labeling is not required)" if na_r_madb_10_006600

finding_r_madb_10_006600 := {
	"vuln_id": "V-253721",
	"stig_id": "MADB-10-006600",
	"severity": "CAT II",
	"rule_title": "MariaDB must associate organization-defined types of security labels having organization-defined security label values with information in transmission.",
	"check_type": "attestation",
	"status": status_r_madb_10_006600,
	"detail": detail_r_madb_10_006600,
}

status_r_madb_10_006600 := "Not_a_Finding" if na_r_madb_10_006600

status_r_madb_10_006600 := "Not_a_Finding" if {
	not na_r_madb_10_006600
	r_madb_10_006600
}

status_r_madb_10_006600 := "Open" if {
	not na_r_madb_10_006600
	not r_madb_10_006600
}

# MADB-10-006700 | V-253722 | CAT II | attestation
missing_r_madb_10_006700 := []

default r_madb_10_006700 := false

r_madb_10_006700 if {
	count(missing_r_madb_10_006700) == 0
	input.attest.mariadb_discretionary_access_control_per_documentation == true
}

default detail_r_madb_10_006700 := ""

detail_r_madb_10_006700 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-006700", concat(", ", missing_r_madb_10_006700)]) if {
	count(missing_r_madb_10_006700) > 0
}

detail_r_madb_10_006700 := "MADB-10-006700: not attested — input.attest.mariadb_discretionary_access_control_per_documentation must be true (user and role grants and admin_option match the documented DAC)" if {
	count(missing_r_madb_10_006700) == 0
	not r_madb_10_006700
}

detail_r_madb_10_006700 := "MADB-10-006700: Not_a_Finding" if {
	r_madb_10_006700
}

finding_r_madb_10_006700 := {
	"vuln_id": "V-253722",
	"stig_id": "MADB-10-006700",
	"severity": "CAT II",
	"rule_title": "MariaDB must enforce discretionary access control policies, as defined by the data owner, over defined subjects, and objects.",
	"check_type": "attestation",
	"status": status_r_madb_10_006700,
	"detail": detail_r_madb_10_006700,
}

status_r_madb_10_006700 := "Not_a_Finding" if r_madb_10_006700

status_r_madb_10_006700 := "Open" if not r_madb_10_006700

# MADB-10-006800 | V-253723 | CAT II | attestation
missing_r_madb_10_006800 := []

default r_madb_10_006800 := false

r_madb_10_006800 if {
	count(missing_r_madb_10_006800) == 0
	input.attest.mariadb_privileged_functions_protected == true
}

default detail_r_madb_10_006800 := ""

detail_r_madb_10_006800 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-006800", concat(", ", missing_r_madb_10_006800)]) if {
	count(missing_r_madb_10_006800) > 0
}

detail_r_madb_10_006800 := "MADB-10-006800: not attested — input.attest.mariadb_privileged_functions_protected must be true (the configuration protects every action defined as privileged)" if {
	count(missing_r_madb_10_006800) == 0
	not r_madb_10_006800
}

detail_r_madb_10_006800 := "MADB-10-006800: Not_a_Finding" if {
	r_madb_10_006800
}

finding_r_madb_10_006800 := {
	"vuln_id": "V-253723",
	"stig_id": "MADB-10-006800",
	"severity": "CAT II",
	"rule_title": "MariaDB must prevent nonprivileged users from executing privileged functions, to include disabling, circumventing, or altering implemented security safeguards/countermeasures.",
	"check_type": "attestation",
	"status": status_r_madb_10_006800,
	"detail": detail_r_madb_10_006800,
}

status_r_madb_10_006800 := "Not_a_Finding" if r_madb_10_006800

status_r_madb_10_006800 := "Open" if not r_madb_10_006800

# MADB-10-006900 | V-253724 | CAT II | attestation
missing_r_madb_10_006900 := []

default r_madb_10_006900 := false

r_madb_10_006900 if {
	count(missing_r_madb_10_006900) == 0
	input.attest.mariadb_definer_security_elevation_documented_and_bounded == true
}

default detail_r_madb_10_006900 := ""

detail_r_madb_10_006900 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-006900", concat(", ", missing_r_madb_10_006900)]) if {
	count(missing_r_madb_10_006900) > 0
}

detail_r_madb_10_006900 := "MADB-10-006900: not attested — input.attest.mariadb_definer_security_elevation_documented_and_bounded must be true (DEFINER-rights routines and triggers documented, implemented as documented, not invocable otherwise)" if {
	count(missing_r_madb_10_006900) == 0
	not r_madb_10_006900
}

detail_r_madb_10_006900 := "MADB-10-006900: Not_a_Finding" if {
	r_madb_10_006900
}

finding_r_madb_10_006900 := {
	"vuln_id": "V-253724",
	"stig_id": "MADB-10-006900",
	"severity": "CAT II",
	"rule_title": "Execution of software modules (to include stored procedures, functions, and triggers) with elevated privileges must be restricted to necessary cases only.",
	"check_type": "attestation",
	"status": status_r_madb_10_006900,
	"detail": detail_r_madb_10_006900,
}

status_r_madb_10_006900 := "Not_a_Finding" if r_madb_10_006900

status_r_madb_10_006900 := "Open" if not r_madb_10_006900

# MADB-10-007300 | V-253727 | CAT II | attestation
missing_r_madb_10_007300 := []

default r_madb_10_007300 := false

r_madb_10_007300 if {
	count(missing_r_madb_10_007300) == 0
	input.attest.mariadb_audit_storage_capacity_meets_requirements == true
}

default detail_r_madb_10_007300 := ""

detail_r_madb_10_007300 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-007300", concat(", ", missing_r_madb_10_007300)]) if {
	count(missing_r_madb_10_007300) > 0
}

detail_r_madb_10_007300 := "MADB-10-007300: not attested — input.attest.mariadb_audit_storage_capacity_meets_requirements must be true (no audit space exhaustion incidents and remaining storage meets requirements)" if {
	count(missing_r_madb_10_007300) == 0
	not r_madb_10_007300
}

detail_r_madb_10_007300 := "MADB-10-007300: Not_a_Finding" if {
	r_madb_10_007300
}

finding_r_madb_10_007300 := {
	"vuln_id": "V-253727",
	"stig_id": "MADB-10-007300",
	"severity": "CAT II",
	"rule_title": "MariaDB must allocate audit record storage capacity in accordance with organization-defined audit record storage requirements.",
	"check_type": "attestation",
	"status": status_r_madb_10_007300,
	"detail": detail_r_madb_10_007300,
}

status_r_madb_10_007300 := "Not_a_Finding" if r_madb_10_007300

status_r_madb_10_007300 := "Open" if not r_madb_10_007300

# MADB-10-007400 | V-253728 | CAT II | attestation
missing_r_madb_10_007400 := []

default r_madb_10_007400 := false

r_madb_10_007400 if {
	count(missing_r_madb_10_007400) == 0
	input.attest.mariadb_audit_storage_75_percent_warning == true
}

default detail_r_madb_10_007400 := ""

detail_r_madb_10_007400 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-007400", concat(", ", missing_r_madb_10_007400)]) if {
	count(missing_r_madb_10_007400) > 0
}

detail_r_madb_10_007400 := "MADB-10-007400: not attested — input.attest.mariadb_audit_storage_75_percent_warning must be true (a warning is provided at 75 percent of audit log storage)" if {
	count(missing_r_madb_10_007400) == 0
	not r_madb_10_007400
}

detail_r_madb_10_007400 := "MADB-10-007400: Not_a_Finding" if {
	r_madb_10_007400
}

finding_r_madb_10_007400 := {
	"vuln_id": "V-253728",
	"stig_id": "MADB-10-007400",
	"severity": "CAT II",
	"rule_title": "MariaDB must provide a warning to appropriate support staff when allocated audit record storage volume reaches 75 percent of maximum audit record storage capacity.",
	"check_type": "attestation",
	"status": status_r_madb_10_007400,
	"detail": detail_r_madb_10_007400,
}

status_r_madb_10_007400 := "Not_a_Finding" if r_madb_10_007400

status_r_madb_10_007400 := "Open" if not r_madb_10_007400

# MADB-10-007500 | V-253729 | CAT II | attestation
missing_r_madb_10_007500 := []

default r_madb_10_007500 := false

r_madb_10_007500 if {
	count(missing_r_madb_10_007500) == 0
	input.attest.mariadb_audit_failure_realtime_alert == true
}

default detail_r_madb_10_007500 := ""

detail_r_madb_10_007500 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-007500", concat(", ", missing_r_madb_10_007500)]) if {
	count(missing_r_madb_10_007500) > 0
}

detail_r_madb_10_007500 := "MADB-10-007500: not attested — input.attest.mariadb_audit_failure_realtime_alert must be true (real-time alert sent when auditing fails)" if {
	count(missing_r_madb_10_007500) == 0
	not r_madb_10_007500
}

detail_r_madb_10_007500 := "MADB-10-007500: Not_a_Finding" if {
	r_madb_10_007500
}

finding_r_madb_10_007500 := {
	"vuln_id": "V-253729",
	"stig_id": "MADB-10-007500",
	"severity": "CAT II",
	"rule_title": "MariaDB must provide an immediate real-time alert to appropriate support staff of all audit failure events requiring real-time alerts.",
	"check_type": "attestation",
	"status": status_r_madb_10_007500,
	"detail": detail_r_madb_10_007500,
}

status_r_madb_10_007500 := "Not_a_Finding" if r_madb_10_007500

status_r_madb_10_007500 := "Open" if not r_madb_10_007500

# MADB-10-007600 | V-253730 | CAT II | machine
missing_r_madb_10_007600 := [concat(".", p) | some p in [["mariadb", "variables"]]; not _collected(p)]

default r_madb_10_007600 := false

r_madb_10_007600 if {
	count(missing_r_madb_10_007600) == 0
	_tz_utc
}

default detail_r_madb_10_007600 := ""

detail_r_madb_10_007600 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-007600", concat(", ", missing_r_madb_10_007600)]) if {
	count(missing_r_madb_10_007600) > 0
}

detail_r_madb_10_007600 := "MADB-10-007600: check failed — time_zone UTC, or SYSTEM with system_time_zone UTC" if {
	count(missing_r_madb_10_007600) == 0
	not r_madb_10_007600
}

detail_r_madb_10_007600 := "MADB-10-007600: Not_a_Finding" if {
	r_madb_10_007600
}

finding_r_madb_10_007600 := {
	"vuln_id": "V-253730",
	"stig_id": "MADB-10-007600",
	"severity": "CAT II",
	"rule_title": "MariaDB must record time stamps, in audit records and application data, that can be mapped to Coordinated Universal Time (UTC, formerly GMT).",
	"check_type": "machine",
	"status": status_r_madb_10_007600,
	"detail": detail_r_madb_10_007600,
}

status_r_madb_10_007600 := "Not_a_Finding" if r_madb_10_007600

status_r_madb_10_007600 := "Open" if not r_madb_10_007600

# MADB-10-007800 | V-253731 | CAT II | attestation
missing_r_madb_10_007800 := []

default r_madb_10_007800 := false

r_madb_10_007800 if {
	count(missing_r_madb_10_007800) == 0
	input.attest.mariadb_logic_module_privileges_documented_and_approved == true
}

default na_r_madb_10_007800 := false

na_r_madb_10_007800 if input.attest.mariadb_development_only_system == true

default detail_r_madb_10_007800 := ""

detail_r_madb_10_007800 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-007800", concat(", ", missing_r_madb_10_007800)]) if {
	count(missing_r_madb_10_007800) > 0
	not na_r_madb_10_007800
}

detail_r_madb_10_007800 := "MADB-10-007800: not attested — input.attest.mariadb_logic_module_privileges_documented_and_approved must be true (nonadministrative create/alter of routines, triggers and views documented and approved)" if {
	count(missing_r_madb_10_007800) == 0
	not r_madb_10_007800
	not na_r_madb_10_007800
}

detail_r_madb_10_007800 := "MADB-10-007800: Not_a_Finding" if {
	r_madb_10_007800
	not na_r_madb_10_007800
}

detail_r_madb_10_007800 := "MADB-10-007800: Not_a_Finding — input.attest.mariadb_development_only_system (MariaDB supports only development, experimentation or developer-level testing)" if na_r_madb_10_007800

finding_r_madb_10_007800 := {
	"vuln_id": "V-253731",
	"stig_id": "MADB-10-007800",
	"severity": "CAT II",
	"rule_title": "MariaDB must prohibit user installation of logic modules (stored procedures, functions, triggers, views, etc.) without explicit privileged status.",
	"check_type": "attestation",
	"status": status_r_madb_10_007800,
	"detail": detail_r_madb_10_007800,
}

status_r_madb_10_007800 := "Not_a_Finding" if na_r_madb_10_007800

status_r_madb_10_007800 := "Not_a_Finding" if {
	not na_r_madb_10_007800
	r_madb_10_007800
}

status_r_madb_10_007800 := "Open" if {
	not na_r_madb_10_007800
	not r_madb_10_007800
}

# MADB-10-007900 | V-253732 | CAT II | attestation
missing_r_madb_10_007900 := []

default r_madb_10_007900 := false

r_madb_10_007900 if {
	count(missing_r_madb_10_007900) == 0
	input.attest.mariadb_configuration_change_privileges_restricted == true
}

default detail_r_madb_10_007900 := ""

detail_r_madb_10_007900 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-007900", concat(", ", missing_r_madb_10_007900)]) if {
	count(missing_r_madb_10_007900) > 0
}

detail_r_madb_10_007900 := "MADB-10-007900: not attested — input.attest.mariadb_configuration_change_privileges_restricted must be true (no role with unwarranted admin_option, no unwarranted update/create privileges)" if {
	count(missing_r_madb_10_007900) == 0
	not r_madb_10_007900
}

detail_r_madb_10_007900 := "MADB-10-007900: Not_a_Finding" if {
	r_madb_10_007900
}

finding_r_madb_10_007900 := {
	"vuln_id": "V-253732",
	"stig_id": "MADB-10-007900",
	"severity": "CAT II",
	"rule_title": "MariaDB must enforce access restrictions associated with changes to the configuration of MariaDB or database(s).",
	"check_type": "attestation",
	"status": status_r_madb_10_007900,
	"detail": detail_r_madb_10_007900,
}

status_r_madb_10_007900 := "Not_a_Finding" if r_madb_10_007900

status_r_madb_10_007900 := "Open" if not r_madb_10_007900

# MADB-10-008000 | V-253733 | CAT II | machine+attestation
missing_r_madb_10_008000 := [concat(".", p) | some p in [["mariadb", "files", "my_cnf"]]; not _collected(p)]

default r_madb_10_008000 := false

r_madb_10_008000 if {
	count(missing_r_madb_10_008000) == 0
	input.mariadb.files.my_cnf.owner == "root"
	_owner_rw(input.mariadb.files.my_cnf.mode)
	input.attest.mariadb_config_change_denial_audited == true
}

default detail_r_madb_10_008000 := ""

detail_r_madb_10_008000 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-008000", concat(", ", missing_r_madb_10_008000)]) if {
	count(missing_r_madb_10_008000) > 0
}

detail_r_madb_10_008000 := "MADB-10-008000: check failed — /etc/my.cnf owned by root with owner read and write; input.attest.mariadb_config_change_denial_audited must be true (an unprivileged ALTER TABLE denial was logged)" if {
	count(missing_r_madb_10_008000) == 0
	not r_madb_10_008000
}

detail_r_madb_10_008000 := "MADB-10-008000: Not_a_Finding" if {
	r_madb_10_008000
}

finding_r_madb_10_008000 := {
	"vuln_id": "V-253733",
	"stig_id": "MADB-10-008000",
	"severity": "CAT II",
	"rule_title": "MariaDB must produce audit records of its enforcement of access restrictions associated with changes to the configuration of the DBMS or database(s).",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_008000,
	"detail": detail_r_madb_10_008000,
}

status_r_madb_10_008000 := "Not_a_Finding" if r_madb_10_008000

status_r_madb_10_008000 := "Open" if not r_madb_10_008000

# MADB-10-008100 | V-253734 | CAT II | attestation
missing_r_madb_10_008100 := []

default r_madb_10_008100 := false

r_madb_10_008100 if {
	count(missing_r_madb_10_008100) == 0
	input.attest.mariadb_ports_permitted_by_ppsm == true
}

default detail_r_madb_10_008100 := ""

detail_r_madb_10_008100 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-008100", concat(", ", missing_r_madb_10_008100)]) if {
	count(missing_r_madb_10_008100) > 0
}

detail_r_madb_10_008100 := "MADB-10-008100: not attested — input.attest.mariadb_ports_permitted_by_ppsm must be true (the configured port is not prohibited)" if {
	count(missing_r_madb_10_008100) == 0
	not r_madb_10_008100
}

detail_r_madb_10_008100 := "MADB-10-008100: Not_a_Finding" if {
	r_madb_10_008100
}

finding_r_madb_10_008100 := {
	"vuln_id": "V-253734",
	"stig_id": "MADB-10-008100",
	"severity": "CAT II",
	"rule_title": "MariaDB must disable network functions, ports, protocols, and services deemed by the organization to be nonsecure, in accord with the Ports, Protocols, and Services Management (PPSM) guidance.",
	"check_type": "attestation",
	"status": status_r_madb_10_008100,
	"detail": detail_r_madb_10_008100,
}

status_r_madb_10_008100 := "Not_a_Finding" if r_madb_10_008100

status_r_madb_10_008100 := "Open" if not r_madb_10_008100

# MADB-10-008200 | V-253735 | CAT II | attestation
missing_r_madb_10_008200 := []

default r_madb_10_008200 := false

r_madb_10_008200 if {
	count(missing_r_madb_10_008200) == 0
	input.attest.mariadb_reauthentication_enforced == true
}

default detail_r_madb_10_008200 := ""

detail_r_madb_10_008200 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-008200", concat(", ", missing_r_madb_10_008200)]) if {
	count(missing_r_madb_10_008200) > 0
}

detail_r_madb_10_008200 := "MADB-10-008200: not attested — input.attest.mariadb_reauthentication_enforced must be true (connections are killed to force reauthentication in the documented situations)" if {
	count(missing_r_madb_10_008200) == 0
	not r_madb_10_008200
}

detail_r_madb_10_008200 := "MADB-10-008200: Not_a_Finding" if {
	r_madb_10_008200
}

finding_r_madb_10_008200 := {
	"vuln_id": "V-253735",
	"stig_id": "MADB-10-008200",
	"severity": "CAT II",
	"rule_title": "MariaDB must require users to reauthenticate when organization-defined circumstances or situations require reauthentication.",
	"check_type": "attestation",
	"status": status_r_madb_10_008200,
	"detail": detail_r_madb_10_008200,
}

status_r_madb_10_008200 := "Not_a_Finding" if r_madb_10_008200

status_r_madb_10_008200 := "Open" if not r_madb_10_008200

# MADB-10-008300 | V-253736 | CAT II | machine
missing_r_madb_10_008300 := [concat(".", p) | some p in [["mariadb", "variables"]]; not _collected(p)]

default r_madb_10_008300 := false

r_madb_10_008300 if {
	count(missing_r_madb_10_008300) == 0
	_int(input.mariadb.variables.idle_transaction_timeout) > 0
}

default detail_r_madb_10_008300 := ""

detail_r_madb_10_008300 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-008300", concat(", ", missing_r_madb_10_008300)]) if {
	count(missing_r_madb_10_008300) > 0
}

detail_r_madb_10_008300 := "MADB-10-008300: check failed — idle_transaction_timeout must not be 0" if {
	count(missing_r_madb_10_008300) == 0
	not r_madb_10_008300
}

detail_r_madb_10_008300 := "MADB-10-008300: Not_a_Finding" if {
	r_madb_10_008300
}

finding_r_madb_10_008300 := {
	"vuln_id": "V-253736",
	"stig_id": "MADB-10-008300",
	"severity": "CAT II",
	"rule_title": "MariaDB must prohibit the use of cached authenticators after an organization-defined time period.",
	"check_type": "machine",
	"status": status_r_madb_10_008300,
	"detail": detail_r_madb_10_008300,
}

status_r_madb_10_008300 := "Not_a_Finding" if r_madb_10_008300

status_r_madb_10_008300 := "Open" if not r_madb_10_008300

# MADB-10-008400 | V-253737 | CAT I | machine+attestation
missing_r_madb_10_008400 := [concat(".", p) | some p in [["mariadb", "variables"]]; not _collected(p)]

default r_madb_10_008400 := false

r_madb_10_008400 if {
	count(missing_r_madb_10_008400) == 0
	_yes(input.mariadb.variables.have_ssl)
	input.attest.mariadb_nsa_approved_encryption_devices == true
}

default na_r_madb_10_008400 := false

na_r_madb_10_008400 if input.attest.mariadb_deployed_unclassified == true

default detail_r_madb_10_008400 := ""

detail_r_madb_10_008400 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-008400", concat(", ", missing_r_madb_10_008400)]) if {
	count(missing_r_madb_10_008400) > 0
	not na_r_madb_10_008400
}

detail_r_madb_10_008400 := "MADB-10-008400: check failed — have_ssl must be YES; input.attest.mariadb_nsa_approved_encryption_devices must be true (the server is protected by NSA-approved encrypting devices and cryptography)" if {
	count(missing_r_madb_10_008400) == 0
	not r_madb_10_008400
	not na_r_madb_10_008400
}

detail_r_madb_10_008400 := "MADB-10-008400: Not_a_Finding" if {
	r_madb_10_008400
	not na_r_madb_10_008400
}

detail_r_madb_10_008400 := "MADB-10-008400: Not_Applicable — input.attest.mariadb_deployed_unclassified (MariaDB is deployed in an unclassified environment)" if na_r_madb_10_008400

finding_r_madb_10_008400 := {
	"vuln_id": "V-253737",
	"stig_id": "MADB-10-008400",
	"severity": "CAT I",
	"rule_title": "MariaDB must use NSA-approved cryptography to protect classified information in accordance with the data owner's requirements.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_008400,
	"detail": detail_r_madb_10_008400,
}

status_r_madb_10_008400 := "Not_Applicable" if na_r_madb_10_008400

status_r_madb_10_008400 := "Not_a_Finding" if {
	not na_r_madb_10_008400
	r_madb_10_008400
}

status_r_madb_10_008400 := "Open" if {
	not na_r_madb_10_008400
	not r_madb_10_008400
}

# MADB-10-008500 | V-253738 | CAT II | attestation
missing_r_madb_10_008500 := []

default r_madb_10_008500 := false

r_madb_10_008500 if {
	count(missing_r_madb_10_008500) == 0
	input.attest.mariadb_certificates_issued_by_dow_approved_pki == true
}

default detail_r_madb_10_008500 := ""

detail_r_madb_10_008500 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-008500", concat(", ", missing_r_madb_10_008500)]) if {
	count(missing_r_madb_10_008500) > 0
}

detail_r_madb_10_008500 := "MADB-10-008500: not attested — input.attest.mariadb_certificates_issued_by_dow_approved_pki must be true (ssl_ca and ssl_cert issuers are DoW-approved PKIs)" if {
	count(missing_r_madb_10_008500) == 0
	not r_madb_10_008500
}

detail_r_madb_10_008500 := "MADB-10-008500: Not_a_Finding" if {
	r_madb_10_008500
}

finding_r_madb_10_008500 := {
	"vuln_id": "V-253738",
	"stig_id": "MADB-10-008500",
	"severity": "CAT II",
	"rule_title": "MariaDB must only accept end entity certificates issued by DoW PKI or DoW-approved PKI Certification Authorities (CAs) for the establishment of all encrypted sessions.",
	"check_type": "attestation",
	"status": status_r_madb_10_008500,
	"detail": detail_r_madb_10_008500,
}

status_r_madb_10_008500 := "Not_a_Finding" if r_madb_10_008500

status_r_madb_10_008500 := "Open" if not r_madb_10_008500

# MADB-10-008600 | V-253739 | CAT I | machine+attestation
missing_r_madb_10_008600 := [concat(".", p) | some p in [["mariadb", "variables"], ["mariadb", "plugins"]]; not _collected(p)]

default r_madb_10_008600 := false

r_madb_10_008600 if {
	count(missing_r_madb_10_008600) == 0
	_native_at_rest_encryption
}

r_madb_10_008600 if {
	count(missing_r_madb_10_008600) == 0
	input.attest.mariadb_at_rest_encryption_by_disk_or_filesystem == true
}

default na_r_madb_10_008600 := false

na_r_madb_10_008600 if input.attest.mariadb_no_information_requiring_at_rest_protection == true

default detail_r_madb_10_008600 := ""

detail_r_madb_10_008600 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-008600", concat(", ", missing_r_madb_10_008600)]) if {
	count(missing_r_madb_10_008600) > 0
	not na_r_madb_10_008600
}

detail_r_madb_10_008600 := "MADB-10-008600: check failed — file_key_management ACTIVE and innodb_encrypt_tables (ON/FORCE), innodb_encrypt_log, aria_encrypt_tables, encrypt_binlog, encrypt_tmp_files, encrypt_tmp_disk_tables ON; or disk-level encryption attested" if {
	count(missing_r_madb_10_008600) == 0
	not r_madb_10_008600
	not na_r_madb_10_008600
}

detail_r_madb_10_008600 := "MADB-10-008600: Not_a_Finding" if {
	r_madb_10_008600
	not na_r_madb_10_008600
}

detail_r_madb_10_008600 := "MADB-10-008600: Not_a_Finding — input.attest.mariadb_no_information_requiring_at_rest_protection (no information is identified as requiring cryptographic protection at rest)" if na_r_madb_10_008600

finding_r_madb_10_008600 := {
	"vuln_id": "V-253739",
	"stig_id": "MADB-10-008600",
	"severity": "CAT I",
	"rule_title": "MariaDB must implement cryptographic mechanisms to prevent unauthorized modification of organization-defined information at rest (to include, at a minimum, PII and classified information) on organization-defined informat",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_008600,
	"detail": detail_r_madb_10_008600,
}

status_r_madb_10_008600 := "Not_a_Finding" if na_r_madb_10_008600

status_r_madb_10_008600 := "Not_a_Finding" if {
	not na_r_madb_10_008600
	r_madb_10_008600
}

status_r_madb_10_008600 := "Open" if {
	not na_r_madb_10_008600
	not r_madb_10_008600
}

# MADB-10-008700 | V-253740 | CAT I | machine+attestation
missing_r_madb_10_008700 := [concat(".", p) | some p in [["mariadb", "variables"], ["mariadb", "plugins"]]; not _collected(p)]

default r_madb_10_008700 := false

r_madb_10_008700 if {
	count(missing_r_madb_10_008700) == 0
	_native_at_rest_encryption
}

r_madb_10_008700 if {
	count(missing_r_madb_10_008700) == 0
	input.attest.mariadb_at_rest_encryption_by_disk_or_filesystem == true
}

default na_r_madb_10_008700 := false

na_r_madb_10_008700 if input.attest.mariadb_no_information_requiring_at_rest_protection == true

default detail_r_madb_10_008700 := ""

detail_r_madb_10_008700 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-008700", concat(", ", missing_r_madb_10_008700)]) if {
	count(missing_r_madb_10_008700) > 0
	not na_r_madb_10_008700
}

detail_r_madb_10_008700 := "MADB-10-008700: check failed — file_key_management ACTIVE and innodb_encrypt_tables (ON/FORCE), innodb_encrypt_log, aria_encrypt_tables, encrypt_binlog, encrypt_tmp_files, encrypt_tmp_disk_tables ON; or disk-level encryption attested" if {
	count(missing_r_madb_10_008700) == 0
	not r_madb_10_008700
	not na_r_madb_10_008700
}

detail_r_madb_10_008700 := "MADB-10-008700: Not_a_Finding" if {
	r_madb_10_008700
	not na_r_madb_10_008700
}

detail_r_madb_10_008700 := "MADB-10-008700: Not_a_Finding — input.attest.mariadb_no_information_requiring_at_rest_protection (no information is identified as requiring cryptographic protection at rest)" if na_r_madb_10_008700

finding_r_madb_10_008700 := {
	"vuln_id": "V-253740",
	"stig_id": "MADB-10-008700",
	"severity": "CAT I",
	"rule_title": "MariaDB must implement cryptographic mechanisms preventing the unauthorized disclosure of organization-defined information at rest on organization-defined information system components.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_008700,
	"detail": detail_r_madb_10_008700,
}

status_r_madb_10_008700 := "Not_a_Finding" if na_r_madb_10_008700

status_r_madb_10_008700 := "Not_a_Finding" if {
	not na_r_madb_10_008700
	r_madb_10_008700
}

status_r_madb_10_008700 := "Open" if {
	not na_r_madb_10_008700
	not r_madb_10_008700
}

# MADB-10-008900 | V-253741 | CAT II | machine+attestation
missing_r_madb_10_008900 := [concat(".", p) | some p in [["mariadb", "variables"]]; not _collected(p)]

default r_madb_10_008900 := false

r_madb_10_008900 if {
	count(missing_r_madb_10_008900) == 0
	_nonempty(input.mariadb.variables.ssl_ca)
	_nonempty(input.mariadb.variables.ssl_cert)
	_nonempty(input.mariadb.variables.ssl_key)
	input.attest.mariadb_transmission_preparation_protected == true
}

default na_r_madb_10_008900 := false

na_r_madb_10_008900 if input.attest.mariadb_no_strict_transmission_integrity_requirement == true

default detail_r_madb_10_008900 := ""

detail_r_madb_10_008900 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-008900", concat(", ", missing_r_madb_10_008900)]) if {
	count(missing_r_madb_10_008900) > 0
	not na_r_madb_10_008900
}

detail_r_madb_10_008900 := "MADB-10-008900: check failed — ssl_ca, ssl_cert and ssl_key must be set (SSL enabled); input.attest.mariadb_transmission_preparation_protected must be true (protective measures during preparation for transmission)" if {
	count(missing_r_madb_10_008900) == 0
	not r_madb_10_008900
	not na_r_madb_10_008900
}

detail_r_madb_10_008900 := "MADB-10-008900: Not_a_Finding" if {
	r_madb_10_008900
	not na_r_madb_10_008900
}

detail_r_madb_10_008900 := "MADB-10-008900: Not_a_Finding — input.attest.mariadb_no_strict_transmission_integrity_requirement (the data owner has no strict transmission confidentiality/integrity requirement)" if na_r_madb_10_008900

finding_r_madb_10_008900 := {
	"vuln_id": "V-253741",
	"stig_id": "MADB-10-008900",
	"severity": "CAT II",
	"rule_title": "MariaDB must maintain the confidentiality and integrity of information during preparation for transmission.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_008900,
	"detail": detail_r_madb_10_008900,
}

status_r_madb_10_008900 := "Not_a_Finding" if na_r_madb_10_008900

status_r_madb_10_008900 := "Not_a_Finding" if {
	not na_r_madb_10_008900
	r_madb_10_008900
}

status_r_madb_10_008900 := "Open" if {
	not na_r_madb_10_008900
	not r_madb_10_008900
}

# MADB-10-009000 | V-253742 | CAT II | machine+attestation
missing_r_madb_10_009000 := [concat(".", p) | some p in [["mariadb", "variables"]]; not _collected(p)]

default r_madb_10_009000 := false

r_madb_10_009000 if {
	count(missing_r_madb_10_009000) == 0
	_nonempty(input.mariadb.variables.ssl_ca)
	_nonempty(input.mariadb.variables.ssl_cert)
	_nonempty(input.mariadb.variables.ssl_key)
	input.attest.mariadb_reception_protected == true
}

default na_r_madb_10_009000 := false

na_r_madb_10_009000 if input.attest.mariadb_no_strict_transmission_integrity_requirement == true

default detail_r_madb_10_009000 := ""

detail_r_madb_10_009000 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-009000", concat(", ", missing_r_madb_10_009000)]) if {
	count(missing_r_madb_10_009000) > 0
	not na_r_madb_10_009000
}

detail_r_madb_10_009000 := "MADB-10-009000: check failed — ssl_ca, ssl_cert and ssl_key must be set (SSL enabled); input.attest.mariadb_reception_protected must be true (protective measures during reception)" if {
	count(missing_r_madb_10_009000) == 0
	not r_madb_10_009000
	not na_r_madb_10_009000
}

detail_r_madb_10_009000 := "MADB-10-009000: Not_a_Finding" if {
	r_madb_10_009000
	not na_r_madb_10_009000
}

detail_r_madb_10_009000 := "MADB-10-009000: Not_a_Finding — input.attest.mariadb_no_strict_transmission_integrity_requirement (the data owner has no strict transmission confidentiality/integrity requirement)" if na_r_madb_10_009000

finding_r_madb_10_009000 := {
	"vuln_id": "V-253742",
	"stig_id": "MADB-10-009000",
	"severity": "CAT II",
	"rule_title": "MariaDB must maintain the confidentiality and integrity of information during reception.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_009000,
	"detail": detail_r_madb_10_009000,
}

status_r_madb_10_009000 := "Not_a_Finding" if na_r_madb_10_009000

status_r_madb_10_009000 := "Not_a_Finding" if {
	not na_r_madb_10_009000
	r_madb_10_009000
}

status_r_madb_10_009000 := "Open" if {
	not na_r_madb_10_009000
	not r_madb_10_009000
}

# MADB-10-009100 | V-253743 | CAT II | attestation
missing_r_madb_10_009100 := []

default r_madb_10_009100 := false

r_madb_10_009100 if {
	count(missing_r_madb_10_009100) == 0
	input.attest.mariadb_invalid_input_handling_documented_and_logged == true
}

default detail_r_madb_10_009100 := ""

detail_r_madb_10_009100 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-009100", concat(", ", missing_r_madb_10_009100)]) if {
	count(missing_r_madb_10_009100) > 0
}

detail_r_madb_10_009100 := "MADB-10-009100: not attested — input.attest.mariadb_invalid_input_handling_documented_and_logged must be true (syntax errors logged and handled as the security guide documents)" if {
	count(missing_r_madb_10_009100) == 0
	not r_madb_10_009100
}

detail_r_madb_10_009100 := "MADB-10-009100: Not_a_Finding" if {
	r_madb_10_009100
}

finding_r_madb_10_009100 := {
	"vuln_id": "V-253743",
	"stig_id": "MADB-10-009100",
	"severity": "CAT II",
	"rule_title": "When invalid inputs are received, MariaDB must behave in a predictable and documented manner that reflects organizational and system objectives.",
	"check_type": "attestation",
	"status": status_r_madb_10_009100,
	"detail": detail_r_madb_10_009100,
}

status_r_madb_10_009100 := "Not_a_Finding" if r_madb_10_009100

status_r_madb_10_009100 := "Open" if not r_madb_10_009100

# MADB-10-009200 | V-253744 | CAT II | machine
missing_r_madb_10_009200 := [concat(".", p) | some p in [["mariadb", "packages"]]; not _collected(p)]

default r_madb_10_009200 := false

r_madb_10_009200 if {
	count(missing_r_madb_10_009200) == 0
	is_object(input.mariadb.packages)
	count(input.mariadb.packages) > 0
	every _, vs in input.mariadb.packages {
		is_array(vs)
		count(vs) == 1
	}
}

default detail_r_madb_10_009200 := ""

detail_r_madb_10_009200 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-009200", concat(", ", missing_r_madb_10_009200)]) if {
	count(missing_r_madb_10_009200) > 0
}

detail_r_madb_10_009200 := "MADB-10-009200: check failed — no MariaDB package may have an older version still installed" if {
	count(missing_r_madb_10_009200) == 0
	not r_madb_10_009200
}

detail_r_madb_10_009200 := "MADB-10-009200: Not_a_Finding" if {
	r_madb_10_009200
}

finding_r_madb_10_009200 := {
	"vuln_id": "V-253744",
	"stig_id": "MADB-10-009200",
	"severity": "CAT II",
	"rule_title": "When updates are applied to the MariaDB software, any software components that have been replaced or made unnecessary must be removed.",
	"check_type": "machine",
	"status": status_r_madb_10_009200,
	"detail": detail_r_madb_10_009200,
}

status_r_madb_10_009200 := "Not_a_Finding" if r_madb_10_009200

status_r_madb_10_009200 := "Open" if not r_madb_10_009200

# MADB-10-009300 | V-253745 | CAT II | attestation
missing_r_madb_10_009300 := []

default r_madb_10_009300 := false

r_madb_10_009300 if {
	count(missing_r_madb_10_009300) == 0
	input.attest.mariadb_at_latest_version == true
}

default detail_r_madb_10_009300 := ""

detail_r_madb_10_009300 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-009300", concat(", ", missing_r_madb_10_009300)]) if {
	count(missing_r_madb_10_009300) > 0
}

detail_r_madb_10_009300 := "MADB-10-009300: not attested — input.attest.mariadb_at_latest_version must be true (MariaDB is at the latest version (with IAVA CVEs outstanding this is CAT I))" if {
	count(missing_r_madb_10_009300) == 0
	not r_madb_10_009300
}

detail_r_madb_10_009300 := "MADB-10-009300: Not_a_Finding" if {
	r_madb_10_009300
}

finding_r_madb_10_009300 := {
	"vuln_id": "V-253745",
	"stig_id": "MADB-10-009300",
	"severity": "CAT II",
	"rule_title": "Security-relevant software updates to MariaDB must be installed within the time period directed by an authoritative source (e.g., IAVM, CTOs, DTMs, and STIGs).",
	"check_type": "attestation",
	"status": status_r_madb_10_009300,
	"detail": detail_r_madb_10_009300,
}

status_r_madb_10_009300 := "Not_a_Finding" if r_madb_10_009300

status_r_madb_10_009300 := "Open" if not r_madb_10_009300

# MADB-10-009400 | V-253746 | CAT II | machine
missing_r_madb_10_009400 := [concat(".", p) | some p in [["mariadb", "status"], ["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_009400 := false

r_madb_10_009400 if {
	count(missing_r_madb_10_009400) == 0
	_audit_active
	_every_filter_has("query_event", {"ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
}

default detail_r_madb_10_009400 := ""

detail_r_madb_10_009400 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-009400", concat(", ", missing_r_madb_10_009400)]) if {
	count(missing_r_madb_10_009400) > 0
}

detail_r_madb_10_009400 := "MADB-10-009400: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); every audit filter's query_events must include ALL" if {
	count(missing_r_madb_10_009400) == 0
	not r_madb_10_009400
}

detail_r_madb_10_009400 := "MADB-10-009400: Not_a_Finding" if {
	r_madb_10_009400
}

finding_r_madb_10_009400 := {
	"vuln_id": "V-253746",
	"stig_id": "MADB-10-009400",
	"severity": "CAT II",
	"rule_title": "MariaDB must be able to generate audit records when security objects are accessed.",
	"check_type": "machine",
	"status": status_r_madb_10_009400,
	"detail": detail_r_madb_10_009400,
}

status_r_madb_10_009400 := "Not_a_Finding" if r_madb_10_009400

status_r_madb_10_009400 := "Open" if not r_madb_10_009400

# MADB-10-009500 | V-253747 | CAT II | machine
missing_r_madb_10_009500 := [concat(".", p) | some p in [["mariadb", "status"], ["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_009500 := false

r_madb_10_009500 if {
	count(missing_r_madb_10_009500) == 0
	_audit_active
	_every_filter_has("query_event", {"ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
}

default detail_r_madb_10_009500 := ""

detail_r_madb_10_009500 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-009500", concat(", ", missing_r_madb_10_009500)]) if {
	count(missing_r_madb_10_009500) > 0
}

detail_r_madb_10_009500 := "MADB-10-009500: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); every audit filter's query_events must include ALL" if {
	count(missing_r_madb_10_009500) == 0
	not r_madb_10_009500
}

detail_r_madb_10_009500 := "MADB-10-009500: Not_a_Finding" if {
	r_madb_10_009500
}

finding_r_madb_10_009500 := {
	"vuln_id": "V-253747",
	"stig_id": "MADB-10-009500",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when unsuccessful attempts to access security objects occur.",
	"check_type": "machine",
	"status": status_r_madb_10_009500,
	"detail": detail_r_madb_10_009500,
}

status_r_madb_10_009500 := "Not_a_Finding" if r_madb_10_009500

status_r_madb_10_009500 := "Open" if not r_madb_10_009500

# MADB-10-009600 | V-253748 | CAT II | machine
missing_r_madb_10_009600 := [concat(".", p) | some p in [["mariadb", "status"], ["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_009600 := false

r_madb_10_009600 if {
	count(missing_r_madb_10_009600) == 0
	_audit_active
	_every_filter_has("query_event", {"ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
}

default detail_r_madb_10_009600 := ""

detail_r_madb_10_009600 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-009600", concat(", ", missing_r_madb_10_009600)]) if {
	count(missing_r_madb_10_009600) > 0
}

detail_r_madb_10_009600 := "MADB-10-009600: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); every audit filter's query_events must include ALL" if {
	count(missing_r_madb_10_009600) == 0
	not r_madb_10_009600
}

detail_r_madb_10_009600 := "MADB-10-009600: Not_a_Finding" if {
	r_madb_10_009600
}

finding_r_madb_10_009600 := {
	"vuln_id": "V-253748",
	"stig_id": "MADB-10-009600",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when categories of information (e.g., classification levels/security levels) are accessed.",
	"check_type": "machine",
	"status": status_r_madb_10_009600,
	"detail": detail_r_madb_10_009600,
}

status_r_madb_10_009600 := "Not_a_Finding" if r_madb_10_009600

status_r_madb_10_009600 := "Open" if not r_madb_10_009600

# MADB-10-009700 | V-253749 | CAT II | machine
missing_r_madb_10_009700 := [concat(".", p) | some p in [["mariadb", "status"], ["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_009700 := false

r_madb_10_009700 if {
	count(missing_r_madb_10_009700) == 0
	_audit_active
	_every_filter_has("query_event", {"ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
}

default na_r_madb_10_009700 := false

na_r_madb_10_009700 if input.attest.mariadb_category_tracking_not_required == true

default detail_r_madb_10_009700 := ""

detail_r_madb_10_009700 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-009700", concat(", ", missing_r_madb_10_009700)]) if {
	count(missing_r_madb_10_009700) > 0
	not na_r_madb_10_009700
}

detail_r_madb_10_009700 := "MADB-10-009700: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); every audit filter's query_events must include ALL" if {
	count(missing_r_madb_10_009700) == 0
	not r_madb_10_009700
	not na_r_madb_10_009700
}

detail_r_madb_10_009700 := "MADB-10-009700: Not_a_Finding" if {
	r_madb_10_009700
	not na_r_madb_10_009700
}

detail_r_madb_10_009700 := "MADB-10-009700: Not_Applicable — input.attest.mariadb_category_tracking_not_required (category tracking is not required in the database)" if na_r_madb_10_009700

finding_r_madb_10_009700 := {
	"vuln_id": "V-253749",
	"stig_id": "MADB-10-009700",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when unsuccessful attempts to access categories of information (e.g., classification levels/security levels) occur.",
	"check_type": "machine",
	"status": status_r_madb_10_009700,
	"detail": detail_r_madb_10_009700,
}

status_r_madb_10_009700 := "Not_Applicable" if na_r_madb_10_009700

status_r_madb_10_009700 := "Not_a_Finding" if {
	not na_r_madb_10_009700
	r_madb_10_009700
}

status_r_madb_10_009700 := "Open" if {
	not na_r_madb_10_009700
	not r_madb_10_009700
}

# MADB-10-009800 | V-253750 | CAT II | machine+attestation
missing_r_madb_10_009800 := [concat(".", p) | some p in [["mariadb", "status"], ["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_009800 := false

r_madb_10_009800 if {
	count(missing_r_madb_10_009800) == 0
	_audit_active
	_every_filter_has("query_event", {"DCL", "ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
	input.attest.mariadb_audit_record_on_privilege_add_observed == true
}

default detail_r_madb_10_009800 := ""

detail_r_madb_10_009800 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-009800", concat(", ", missing_r_madb_10_009800)]) if {
	count(missing_r_madb_10_009800) > 0
}

detail_r_madb_10_009800 := "MADB-10-009800: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); every audit filter's query_events must include DCL or ALL; input.attest.mariadb_audit_record_on_privilege_add_observed must be true (records produced for successful GRANTs)" if {
	count(missing_r_madb_10_009800) == 0
	not r_madb_10_009800
}

detail_r_madb_10_009800 := "MADB-10-009800: Not_a_Finding" if {
	r_madb_10_009800
}

finding_r_madb_10_009800 := {
	"vuln_id": "V-253750",
	"stig_id": "MADB-10-009800",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when privileges/permissions are added.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_009800,
	"detail": detail_r_madb_10_009800,
}

status_r_madb_10_009800 := "Not_a_Finding" if r_madb_10_009800

status_r_madb_10_009800 := "Open" if not r_madb_10_009800

# MADB-10-009900 | V-253751 | CAT II | machine+attestation
missing_r_madb_10_009900 := [concat(".", p) | some p in [["mariadb", "status"], ["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_009900 := false

r_madb_10_009900 if {
	count(missing_r_madb_10_009900) == 0
	_audit_active
	_every_filter_has("query_event", {"DCL", "ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
	input.attest.mariadb_audit_record_on_failed_privilege_add_observed == true
}

default detail_r_madb_10_009900 := ""

detail_r_madb_10_009900 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-009900", concat(", ", missing_r_madb_10_009900)]) if {
	count(missing_r_madb_10_009900) > 0
}

detail_r_madb_10_009900 := "MADB-10-009900: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); every audit filter's query_events must include DCL or ALL; input.attest.mariadb_audit_record_on_failed_privilege_add_observed must be true (records produced for unsuccessful GRANTs)" if {
	count(missing_r_madb_10_009900) == 0
	not r_madb_10_009900
}

detail_r_madb_10_009900 := "MADB-10-009900: Not_a_Finding" if {
	r_madb_10_009900
}

finding_r_madb_10_009900 := {
	"vuln_id": "V-253751",
	"stig_id": "MADB-10-009900",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when unsuccessful attempts to add privileges/permissions occur.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_009900,
	"detail": detail_r_madb_10_009900,
}

status_r_madb_10_009900 := "Not_a_Finding" if r_madb_10_009900

status_r_madb_10_009900 := "Open" if not r_madb_10_009900

# MADB-10-010000 | V-253752 | CAT II | machine+attestation
missing_r_madb_10_010000 := [concat(".", p) | some p in [["mariadb", "status"], ["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_010000 := false

r_madb_10_010000 if {
	count(missing_r_madb_10_010000) == 0
	_audit_active
	_every_filter_has("query_event", {"DCL", "ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
	input.attest.mariadb_audit_record_on_privilege_modify_observed == true
}

default detail_r_madb_10_010000 := ""

detail_r_madb_10_010000 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-010000", concat(", ", missing_r_madb_10_010000)]) if {
	count(missing_r_madb_10_010000) > 0
}

detail_r_madb_10_010000 := "MADB-10-010000: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); every audit filter's query_events must include DCL or ALL; input.attest.mariadb_audit_record_on_privilege_modify_observed must be true (records produced for successful privilege modification)" if {
	count(missing_r_madb_10_010000) == 0
	not r_madb_10_010000
}

detail_r_madb_10_010000 := "MADB-10-010000: Not_a_Finding" if {
	r_madb_10_010000
}

finding_r_madb_10_010000 := {
	"vuln_id": "V-253752",
	"stig_id": "MADB-10-010000",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when privileges/permissions are modified.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_010000,
	"detail": detail_r_madb_10_010000,
}

status_r_madb_10_010000 := "Not_a_Finding" if r_madb_10_010000

status_r_madb_10_010000 := "Open" if not r_madb_10_010000

# MADB-10-010100 | V-253753 | CAT II | machine+attestation
missing_r_madb_10_010100 := [concat(".", p) | some p in [["mariadb", "status"], ["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_010100 := false

r_madb_10_010100 if {
	count(missing_r_madb_10_010100) == 0
	_audit_active
	_every_filter_has("query_event", {"DCL", "ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
	input.attest.mariadb_audit_record_on_failed_privilege_modify_observed == true
}

default detail_r_madb_10_010100 := ""

detail_r_madb_10_010100 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-010100", concat(", ", missing_r_madb_10_010100)]) if {
	count(missing_r_madb_10_010100) > 0
}

detail_r_madb_10_010100 := "MADB-10-010100: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); every audit filter's query_events must include DCL or ALL; input.attest.mariadb_audit_record_on_failed_privilege_modify_observed must be true (records produced for unsuccessful privilege modification)" if {
	count(missing_r_madb_10_010100) == 0
	not r_madb_10_010100
}

detail_r_madb_10_010100 := "MADB-10-010100: Not_a_Finding" if {
	r_madb_10_010100
}

finding_r_madb_10_010100 := {
	"vuln_id": "V-253753",
	"stig_id": "MADB-10-010100",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when unsuccessful attempts to modify privileges/permissions occur.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_010100,
	"detail": detail_r_madb_10_010100,
}

status_r_madb_10_010100 := "Not_a_Finding" if r_madb_10_010100

status_r_madb_10_010100 := "Open" if not r_madb_10_010100

# MADB-10-010200 | V-253754 | CAT II | machine
missing_r_madb_10_010200 := [concat(".", p) | some p in [["mariadb", "status"], ["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_010200 := false

r_madb_10_010200 if {
	count(missing_r_madb_10_010200) == 0
	_audit_active
	_every_filter_has("query_event", {"ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
}

default detail_r_madb_10_010200 := ""

detail_r_madb_10_010200 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-010200", concat(", ", missing_r_madb_10_010200)]) if {
	count(missing_r_madb_10_010200) > 0
}

detail_r_madb_10_010200 := "MADB-10-010200: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); every audit filter's query_events must include ALL" if {
	count(missing_r_madb_10_010200) == 0
	not r_madb_10_010200
}

detail_r_madb_10_010200 := "MADB-10-010200: Not_a_Finding" if {
	r_madb_10_010200
}

finding_r_madb_10_010200 := {
	"vuln_id": "V-253754",
	"stig_id": "MADB-10-010200",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when security objects are modified.",
	"check_type": "machine",
	"status": status_r_madb_10_010200,
	"detail": detail_r_madb_10_010200,
}

status_r_madb_10_010200 := "Not_a_Finding" if r_madb_10_010200

status_r_madb_10_010200 := "Open" if not r_madb_10_010200

# MADB-10-010300 | V-253755 | CAT II | machine
missing_r_madb_10_010300 := [concat(".", p) | some p in [["mariadb", "status"], ["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_010300 := false

r_madb_10_010300 if {
	count(missing_r_madb_10_010300) == 0
	_audit_active
	_every_filter_has("query_event", {"ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
}

default detail_r_madb_10_010300 := ""

detail_r_madb_10_010300 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-010300", concat(", ", missing_r_madb_10_010300)]) if {
	count(missing_r_madb_10_010300) > 0
}

detail_r_madb_10_010300 := "MADB-10-010300: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); every audit filter's query_events must include ALL" if {
	count(missing_r_madb_10_010300) == 0
	not r_madb_10_010300
}

detail_r_madb_10_010300 := "MADB-10-010300: Not_a_Finding" if {
	r_madb_10_010300
}

finding_r_madb_10_010300 := {
	"vuln_id": "V-253755",
	"stig_id": "MADB-10-010300",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when unsuccessful attempts to modify security objects occur.",
	"check_type": "machine",
	"status": status_r_madb_10_010300,
	"detail": detail_r_madb_10_010300,
}

status_r_madb_10_010300 := "Not_a_Finding" if r_madb_10_010300

status_r_madb_10_010300 := "Open" if not r_madb_10_010300

# MADB-10-010400 | V-253756 | CAT II | machine
missing_r_madb_10_010400 := [concat(".", p) | some p in [["mariadb", "status"], ["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_010400 := false

r_madb_10_010400 if {
	count(missing_r_madb_10_010400) == 0
	_audit_active
	_every_filter_has("query_event", {"ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
}

default na_r_madb_10_010400 := false

na_r_madb_10_010400 if input.attest.mariadb_category_tracking_not_required == true

default detail_r_madb_10_010400 := ""

detail_r_madb_10_010400 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-010400", concat(", ", missing_r_madb_10_010400)]) if {
	count(missing_r_madb_10_010400) > 0
	not na_r_madb_10_010400
}

detail_r_madb_10_010400 := "MADB-10-010400: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); every audit filter's query_events must include ALL" if {
	count(missing_r_madb_10_010400) == 0
	not r_madb_10_010400
	not na_r_madb_10_010400
}

detail_r_madb_10_010400 := "MADB-10-010400: Not_a_Finding" if {
	r_madb_10_010400
	not na_r_madb_10_010400
}

detail_r_madb_10_010400 := "MADB-10-010400: Not_Applicable — input.attest.mariadb_category_tracking_not_required (category tracking is not required in the database)" if na_r_madb_10_010400

finding_r_madb_10_010400 := {
	"vuln_id": "V-253756",
	"stig_id": "MADB-10-010400",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when categories of information (e.g., classification levels/security levels) are modified.",
	"check_type": "machine",
	"status": status_r_madb_10_010400,
	"detail": detail_r_madb_10_010400,
}

status_r_madb_10_010400 := "Not_Applicable" if na_r_madb_10_010400

status_r_madb_10_010400 := "Not_a_Finding" if {
	not na_r_madb_10_010400
	r_madb_10_010400
}

status_r_madb_10_010400 := "Open" if {
	not na_r_madb_10_010400
	not r_madb_10_010400
}

# MADB-10-010500 | V-253757 | CAT II | machine
missing_r_madb_10_010500 := [concat(".", p) | some p in [["mariadb", "status"], ["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_010500 := false

r_madb_10_010500 if {
	count(missing_r_madb_10_010500) == 0
	_audit_active
	_every_filter_has("query_event", {"ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
}

default na_r_madb_10_010500 := false

na_r_madb_10_010500 if input.attest.mariadb_category_tracking_not_required == true

default detail_r_madb_10_010500 := ""

detail_r_madb_10_010500 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-010500", concat(", ", missing_r_madb_10_010500)]) if {
	count(missing_r_madb_10_010500) > 0
	not na_r_madb_10_010500
}

detail_r_madb_10_010500 := "MADB-10-010500: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); every audit filter's query_events must include ALL" if {
	count(missing_r_madb_10_010500) == 0
	not r_madb_10_010500
	not na_r_madb_10_010500
}

detail_r_madb_10_010500 := "MADB-10-010500: Not_a_Finding" if {
	r_madb_10_010500
	not na_r_madb_10_010500
}

detail_r_madb_10_010500 := "MADB-10-010500: Not_Applicable — input.attest.mariadb_category_tracking_not_required (category tracking is not required in the database)" if na_r_madb_10_010500

finding_r_madb_10_010500 := {
	"vuln_id": "V-253757",
	"stig_id": "MADB-10-010500",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when unsuccessful attempts to modify categories of information (e.g., classification levels/security levels) occur.",
	"check_type": "machine",
	"status": status_r_madb_10_010500,
	"detail": detail_r_madb_10_010500,
}

status_r_madb_10_010500 := "Not_Applicable" if na_r_madb_10_010500

status_r_madb_10_010500 := "Not_a_Finding" if {
	not na_r_madb_10_010500
	r_madb_10_010500
}

status_r_madb_10_010500 := "Open" if {
	not na_r_madb_10_010500
	not r_madb_10_010500
}

# MADB-10-010600 | V-253758 | CAT II | machine+attestation
missing_r_madb_10_010600 := [concat(".", p) | some p in [["mariadb", "status"]]; not _collected(p)]

default r_madb_10_010600 := false

r_madb_10_010600 if {
	count(missing_r_madb_10_010600) == 0
	_audit_active
	input.attest.mariadb_audit_record_on_privilege_delete_observed == true
}

default detail_r_madb_10_010600 := ""

detail_r_madb_10_010600 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-010600", concat(", ", missing_r_madb_10_010600)]) if {
	count(missing_r_madb_10_010600) > 0
}

detail_r_madb_10_010600 := "MADB-10-010600: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); input.attest.mariadb_audit_record_on_privilege_delete_observed must be true (records for REVOKE and the second GRANT produced)" if {
	count(missing_r_madb_10_010600) == 0
	not r_madb_10_010600
}

detail_r_madb_10_010600 := "MADB-10-010600: Not_a_Finding" if {
	r_madb_10_010600
}

finding_r_madb_10_010600 := {
	"vuln_id": "V-253758",
	"stig_id": "MADB-10-010600",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when privileges/permissions are deleted.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_010600,
	"detail": detail_r_madb_10_010600,
}

status_r_madb_10_010600 := "Not_a_Finding" if r_madb_10_010600

status_r_madb_10_010600 := "Open" if not r_madb_10_010600

# MADB-10-010700 | V-253759 | CAT II | machine+attestation
missing_r_madb_10_010700 := [concat(".", p) | some p in [["mariadb", "status"]]; not _collected(p)]

default r_madb_10_010700 := false

r_madb_10_010700 if {
	count(missing_r_madb_10_010700) == 0
	_audit_active
	input.attest.mariadb_audit_record_on_failed_privilege_delete_observed == true
}

default detail_r_madb_10_010700 := ""

detail_r_madb_10_010700 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-010700", concat(", ", missing_r_madb_10_010700)]) if {
	count(missing_r_madb_10_010700) > 0
}

detail_r_madb_10_010700 := "MADB-10-010700: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); input.attest.mariadb_audit_record_on_failed_privilege_delete_observed must be true (records for the unsuccessful REVOKE and GRANT produced)" if {
	count(missing_r_madb_10_010700) == 0
	not r_madb_10_010700
}

detail_r_madb_10_010700 := "MADB-10-010700: Not_a_Finding" if {
	r_madb_10_010700
}

finding_r_madb_10_010700 := {
	"vuln_id": "V-253759",
	"stig_id": "MADB-10-010700",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when unsuccessful attempts to delete privileges/permissions occur.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_010700,
	"detail": detail_r_madb_10_010700,
}

status_r_madb_10_010700 := "Not_a_Finding" if r_madb_10_010700

status_r_madb_10_010700 := "Open" if not r_madb_10_010700

# MADB-10-010800 | V-253760 | CAT II | machine+attestation
missing_r_madb_10_010800 := [concat(".", p) | some p in [["mariadb", "status"]]; not _collected(p)]

default r_madb_10_010800 := false

r_madb_10_010800 if {
	count(missing_r_madb_10_010800) == 0
	_audit_active
	input.attest.mariadb_audit_record_on_security_object_delete_observed == true
}

default detail_r_madb_10_010800 := ""

detail_r_madb_10_010800 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-010800", concat(", ", missing_r_madb_10_010800)]) if {
	count(missing_r_madb_10_010800) > 0
}

detail_r_madb_10_010800 := "MADB-10-010800: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); input.attest.mariadb_audit_record_on_security_object_delete_observed must be true (record for DROP ROLE produced)" if {
	count(missing_r_madb_10_010800) == 0
	not r_madb_10_010800
}

detail_r_madb_10_010800 := "MADB-10-010800: Not_a_Finding" if {
	r_madb_10_010800
}

finding_r_madb_10_010800 := {
	"vuln_id": "V-253760",
	"stig_id": "MADB-10-010800",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when security objects are deleted.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_010800,
	"detail": detail_r_madb_10_010800,
}

status_r_madb_10_010800 := "Not_a_Finding" if r_madb_10_010800

status_r_madb_10_010800 := "Open" if not r_madb_10_010800

# MADB-10-010900 | V-253761 | CAT II | machine+attestation
missing_r_madb_10_010900 := [concat(".", p) | some p in [["mariadb", "status"]]; not _collected(p)]

default r_madb_10_010900 := false

r_madb_10_010900 if {
	count(missing_r_madb_10_010900) == 0
	_audit_active
	input.attest.mariadb_audit_record_on_failed_security_object_delete_observed == true
}

default detail_r_madb_10_010900 := ""

detail_r_madb_10_010900 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-010900", concat(", ", missing_r_madb_10_010900)]) if {
	count(missing_r_madb_10_010900) > 0
}

detail_r_madb_10_010900 := "MADB-10-010900: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); input.attest.mariadb_audit_record_on_failed_security_object_delete_observed must be true (records for the unsuccessful REVOKE and GRANT produced)" if {
	count(missing_r_madb_10_010900) == 0
	not r_madb_10_010900
}

detail_r_madb_10_010900 := "MADB-10-010900: Not_a_Finding" if {
	r_madb_10_010900
}

finding_r_madb_10_010900 := {
	"vuln_id": "V-253761",
	"stig_id": "MADB-10-010900",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when unsuccessful attempts to delete security objects occur.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_010900,
	"detail": detail_r_madb_10_010900,
}

status_r_madb_10_010900 := "Not_a_Finding" if r_madb_10_010900

status_r_madb_10_010900 := "Open" if not r_madb_10_010900

# MADB-10-011000 | V-253762 | CAT II | machine
missing_r_madb_10_011000 := [concat(".", p) | some p in [["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_011000 := false

r_madb_10_011000 if {
	count(missing_r_madb_10_011000) == 0
	_every_filter_has("query_event", {"ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
}

default na_r_madb_10_011000 := false

na_r_madb_10_011000 if input.attest.mariadb_category_tracking_not_required == true

default detail_r_madb_10_011000 := ""

detail_r_madb_10_011000 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-011000", concat(", ", missing_r_madb_10_011000)]) if {
	count(missing_r_madb_10_011000) > 0
	not na_r_madb_10_011000
}

detail_r_madb_10_011000 := "MADB-10-011000: check failed — every audit filter's query_events must include ALL" if {
	count(missing_r_madb_10_011000) == 0
	not r_madb_10_011000
	not na_r_madb_10_011000
}

detail_r_madb_10_011000 := "MADB-10-011000: Not_a_Finding" if {
	r_madb_10_011000
	not na_r_madb_10_011000
}

detail_r_madb_10_011000 := "MADB-10-011000: Not_Applicable — input.attest.mariadb_category_tracking_not_required (category tracking is not required in the database)" if na_r_madb_10_011000

finding_r_madb_10_011000 := {
	"vuln_id": "V-253762",
	"stig_id": "MADB-10-011000",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when categories of information (e.g., classification levels/security levels) are deleted.",
	"check_type": "machine",
	"status": status_r_madb_10_011000,
	"detail": detail_r_madb_10_011000,
}

status_r_madb_10_011000 := "Not_Applicable" if na_r_madb_10_011000

status_r_madb_10_011000 := "Not_a_Finding" if {
	not na_r_madb_10_011000
	r_madb_10_011000
}

status_r_madb_10_011000 := "Open" if {
	not na_r_madb_10_011000
	not r_madb_10_011000
}

# MADB-10-011100 | V-253763 | CAT II | machine
missing_r_madb_10_011100 := [concat(".", p) | some p in [["mariadb", "status"], ["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_011100 := false

r_madb_10_011100 if {
	count(missing_r_madb_10_011100) == 0
	_audit_active
	_every_filter_has("query_event", {"ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
}

default na_r_madb_10_011100 := false

na_r_madb_10_011100 if input.attest.mariadb_category_tracking_not_required == true

default detail_r_madb_10_011100 := ""

detail_r_madb_10_011100 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-011100", concat(", ", missing_r_madb_10_011100)]) if {
	count(missing_r_madb_10_011100) > 0
	not na_r_madb_10_011100
}

detail_r_madb_10_011100 := "MADB-10-011100: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); every audit filter's query_events must include ALL" if {
	count(missing_r_madb_10_011100) == 0
	not r_madb_10_011100
	not na_r_madb_10_011100
}

detail_r_madb_10_011100 := "MADB-10-011100: Not_a_Finding" if {
	r_madb_10_011100
	not na_r_madb_10_011100
}

detail_r_madb_10_011100 := "MADB-10-011100: Not_Applicable — input.attest.mariadb_category_tracking_not_required (category tracking is not required in the database)" if na_r_madb_10_011100

finding_r_madb_10_011100 := {
	"vuln_id": "V-253763",
	"stig_id": "MADB-10-011100",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when unsuccessful attempts to delete categories of information (e.g., classification levels/security levels) occur.",
	"check_type": "machine",
	"status": status_r_madb_10_011100,
	"detail": detail_r_madb_10_011100,
}

status_r_madb_10_011100 := "Not_Applicable" if na_r_madb_10_011100

status_r_madb_10_011100 := "Not_a_Finding" if {
	not na_r_madb_10_011100
	r_madb_10_011100
}

status_r_madb_10_011100 := "Open" if {
	not na_r_madb_10_011100
	not r_madb_10_011100
}

# MADB-10-011200 | V-253764 | CAT II | machine+attestation
missing_r_madb_10_011200 := [concat(".", p) | some p in [["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_011200 := false

r_madb_10_011200 if {
	count(missing_r_madb_10_011200) == 0
	_every_filter_has("connect_event", {"CONNECT", "ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
	input.attest.mariadb_connect_logged_observed == true
}

default detail_r_madb_10_011200 := ""

detail_r_madb_10_011200 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-011200", concat(", ", missing_r_madb_10_011200)]) if {
	count(missing_r_madb_10_011200) > 0
}

detail_r_madb_10_011200 := "MADB-10-011200: check failed — every audit filter's connect_events must include connect; input.attest.mariadb_connect_logged_observed must be true (a login was logged)" if {
	count(missing_r_madb_10_011200) == 0
	not r_madb_10_011200
}

detail_r_madb_10_011200 := "MADB-10-011200: Not_a_Finding" if {
	r_madb_10_011200
}

finding_r_madb_10_011200 := {
	"vuln_id": "V-253764",
	"stig_id": "MADB-10-011200",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when successful logons or connections occur.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_011200,
	"detail": detail_r_madb_10_011200,
}

status_r_madb_10_011200 := "Not_a_Finding" if r_madb_10_011200

status_r_madb_10_011200 := "Open" if not r_madb_10_011200

# MADB-10-011300 | V-253765 | CAT II | machine+attestation
missing_r_madb_10_011300 := [concat(".", p) | some p in [["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_011300 := false

r_madb_10_011300 if {
	count(missing_r_madb_10_011300) == 0
	_every_filter_has("connect_event", {"CONNECT", "ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
	input.attest.mariadb_connect_disconnect_and_invalid_login_logged_observed == true
}

default detail_r_madb_10_011300 := ""

detail_r_madb_10_011300 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-011300", concat(", ", missing_r_madb_10_011300)]) if {
	count(missing_r_madb_10_011300) > 0
}

detail_r_madb_10_011300 := "MADB-10-011300: check failed — every audit filter's connect_events must include connect; input.attest.mariadb_connect_disconnect_and_invalid_login_logged_observed must be true (connect, disconnect and invalid logins were logged)" if {
	count(missing_r_madb_10_011300) == 0
	not r_madb_10_011300
}

detail_r_madb_10_011300 := "MADB-10-011300: Not_a_Finding" if {
	r_madb_10_011300
}

finding_r_madb_10_011300 := {
	"vuln_id": "V-253765",
	"stig_id": "MADB-10-011300",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when unsuccessful logons or connection attempts occur.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_011300,
	"detail": detail_r_madb_10_011300,
}

status_r_madb_10_011300 := "Not_a_Finding" if r_madb_10_011300

status_r_madb_10_011300 := "Open" if not r_madb_10_011300

# MADB-10-011400 | V-253766 | CAT II | machine+attestation
missing_r_madb_10_011400 := [concat(".", p) | some p in [["mariadb", "status"], ["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_011400 := false

r_madb_10_011400 if {
	count(missing_r_madb_10_011400) == 0
	_audit_active
	_every_filter_logs_query_and_table
	input.mariadb.collection_status.audit_filters == "ok"
	input.attest.mariadb_audit_covers_privileged_actions == true
}

default detail_r_madb_10_011400 := ""

detail_r_madb_10_011400 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-011400", concat(", ", missing_r_madb_10_011400)]) if {
	count(missing_r_madb_10_011400) > 0
}

detail_r_madb_10_011400 := "MADB-10-011400: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); every audit filter includes QUERY and TABLE events; input.attest.mariadb_audit_covers_privileged_actions must be true (audit logging covers every action the security plan defines as privileged)" if {
	count(missing_r_madb_10_011400) == 0
	not r_madb_10_011400
}

detail_r_madb_10_011400 := "MADB-10-011400: Not_a_Finding" if {
	r_madb_10_011400
}

finding_r_madb_10_011400 := {
	"vuln_id": "V-253766",
	"stig_id": "MADB-10-011400",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records for all privileged activities or other system-level access.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_011400,
	"detail": detail_r_madb_10_011400,
}

status_r_madb_10_011400 := "Not_a_Finding" if r_madb_10_011400

status_r_madb_10_011400 := "Open" if not r_madb_10_011400

# MADB-10-011500 | V-253767 | CAT II | attestation
missing_r_madb_10_011500 := []

default r_madb_10_011500 := false

r_madb_10_011500 if {
	count(missing_r_madb_10_011500) == 0
	input.attest.mariadb_audit_filters_log_desired_actions_per_user == true
}

default detail_r_madb_10_011500 := ""

detail_r_madb_10_011500 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-011500", concat(", ", missing_r_madb_10_011500)]) if {
	count(missing_r_madb_10_011500) > 0
}

detail_r_madb_10_011500 := "MADB-10-011500: not attested — input.attest.mariadb_audit_filters_log_desired_actions_per_user must be true (audit filters log the desired actions per user)" if {
	count(missing_r_madb_10_011500) == 0
	not r_madb_10_011500
}

detail_r_madb_10_011500 := "MADB-10-011500: Not_a_Finding" if {
	r_madb_10_011500
}

finding_r_madb_10_011500 := {
	"vuln_id": "V-253767",
	"stig_id": "MADB-10-011500",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when unsuccessful attempts to execute privileged activities or other system-level access occur.",
	"check_type": "attestation",
	"status": status_r_madb_10_011500,
	"detail": detail_r_madb_10_011500,
}

status_r_madb_10_011500 := "Not_a_Finding" if r_madb_10_011500

status_r_madb_10_011500 := "Open" if not r_madb_10_011500

# MADB-10-011600 | V-253768 | CAT II | attestation
missing_r_madb_10_011600 := []

default r_madb_10_011600 := false

r_madb_10_011600 if {
	count(missing_r_madb_10_011600) == 0
	input.attest.mariadb_connect_and_disconnect_logged_observed == true
}

default detail_r_madb_10_011600 := ""

detail_r_madb_10_011600 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-011600", concat(", ", missing_r_madb_10_011600)]) if {
	count(missing_r_madb_10_011600) > 0
}

detail_r_madb_10_011600 := "MADB-10-011600: not attested — input.attest.mariadb_connect_and_disconnect_logged_observed must be true (connect and disconnect were logged)" if {
	count(missing_r_madb_10_011600) == 0
	not r_madb_10_011600
}

detail_r_madb_10_011600 := "MADB-10-011600: Not_a_Finding" if {
	r_madb_10_011600
}

finding_r_madb_10_011600 := {
	"vuln_id": "V-253768",
	"stig_id": "MADB-10-011600",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records showing starting and ending time for user access to the database(s).",
	"check_type": "attestation",
	"status": status_r_madb_10_011600,
	"detail": detail_r_madb_10_011600,
}

status_r_madb_10_011600 := "Not_a_Finding" if r_madb_10_011600

status_r_madb_10_011600 := "Open" if not r_madb_10_011600

# MADB-10-011700 | V-253769 | CAT II | machine
missing_r_madb_10_011700 := [concat(".", p) | some p in [["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_011700 := false

r_madb_10_011700 if {
	count(missing_r_madb_10_011700) == 0
	_every_filter_has("connect_event", {"CONNECT", "ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
}

default detail_r_madb_10_011700 := ""

detail_r_madb_10_011700 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-011700", concat(", ", missing_r_madb_10_011700)]) if {
	count(missing_r_madb_10_011700) > 0
}

detail_r_madb_10_011700 := "MADB-10-011700: check failed — every audit filter's connect_events must include connect" if {
	count(missing_r_madb_10_011700) == 0
	not r_madb_10_011700
}

detail_r_madb_10_011700 := "MADB-10-011700: Not_a_Finding" if {
	r_madb_10_011700
}

finding_r_madb_10_011700 := {
	"vuln_id": "V-253769",
	"stig_id": "MADB-10-011700",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when concurrent logons/connections by the same user from different workstations occur.",
	"check_type": "machine",
	"status": status_r_madb_10_011700,
	"detail": detail_r_madb_10_011700,
}

status_r_madb_10_011700 := "Not_a_Finding" if r_madb_10_011700

status_r_madb_10_011700 := "Open" if not r_madb_10_011700

# MADB-10-011800 | V-253770 | CAT II | machine+attestation
missing_r_madb_10_011800 := [concat(".", p) | some p in [["mariadb", "status"]]; not _collected(p)]

default r_madb_10_011800 := false

r_madb_10_011800 if {
	count(missing_r_madb_10_011800) == 0
	_audit_active
	input.attest.mariadb_object_access_auditing_in_place == true
}

default detail_r_madb_10_011800 := ""

detail_r_madb_10_011800 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-011800", concat(", ", missing_r_madb_10_011800)]) if {
	count(missing_r_madb_10_011800) > 0
}

detail_r_madb_10_011800 := "MADB-10-011800: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); input.attest.mariadb_object_access_auditing_in_place must be true (the necessary default and named audit filters are in place)" if {
	count(missing_r_madb_10_011800) == 0
	not r_madb_10_011800
}

detail_r_madb_10_011800 := "MADB-10-011800: Not_a_Finding" if {
	r_madb_10_011800
}

finding_r_madb_10_011800 := {
	"vuln_id": "V-253770",
	"stig_id": "MADB-10-011800",
	"severity": "CAT II",
	"rule_title": "MariaDB must be able to generate audit records when successful accesses to objects occur.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_011800,
	"detail": detail_r_madb_10_011800,
}

status_r_madb_10_011800 := "Not_a_Finding" if r_madb_10_011800

status_r_madb_10_011800 := "Open" if not r_madb_10_011800

# MADB-10-011900 | V-253771 | CAT II | machine+attestation
missing_r_madb_10_011900 := [concat(".", p) | some p in [["mariadb", "status"]]; not _collected(p)]

default r_madb_10_011900 := false

r_madb_10_011900 if {
	count(missing_r_madb_10_011900) == 0
	_audit_active
	input.attest.mariadb_object_access_auditing_in_place == true
}

default detail_r_madb_10_011900 := ""

detail_r_madb_10_011900 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-011900", concat(", ", missing_r_madb_10_011900)]) if {
	count(missing_r_madb_10_011900) > 0
}

detail_r_madb_10_011900 := "MADB-10-011900: check failed — SHOW GLOBAL STATUS Server_audit_active must be ON (MariaDB Enterprise Audit loaded and logging); input.attest.mariadb_object_access_auditing_in_place must be true (the necessary default and named audit filters are in place)" if {
	count(missing_r_madb_10_011900) == 0
	not r_madb_10_011900
}

detail_r_madb_10_011900 := "MADB-10-011900: Not_a_Finding" if {
	r_madb_10_011900
}

finding_r_madb_10_011900 := {
	"vuln_id": "V-253771",
	"stig_id": "MADB-10-011900",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records when unsuccessful accesses to objects occur.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_011900,
	"detail": detail_r_madb_10_011900,
}

status_r_madb_10_011900 := "Not_a_Finding" if r_madb_10_011900

status_r_madb_10_011900 := "Open" if not r_madb_10_011900

# MADB-10-012000 | V-253772 | CAT II | machine
missing_r_madb_10_012000 := [concat(".", p) | some p in [["mariadb", "audit_filters"], ["mariadb", "collection_status", "audit_filters"]]; not _collected(p)]

default r_madb_10_012000 := false

r_madb_10_012000 if {
	count(missing_r_madb_10_012000) == 0
	_every_filter_has("connect_event", {"CONNECT", "ALL"})
	input.mariadb.collection_status.audit_filters == "ok"
}

default detail_r_madb_10_012000 := ""

detail_r_madb_10_012000 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-012000", concat(", ", missing_r_madb_10_012000)]) if {
	count(missing_r_madb_10_012000) > 0
}

detail_r_madb_10_012000 := "MADB-10-012000: check failed — every audit filter's connect_events must include connect" if {
	count(missing_r_madb_10_012000) == 0
	not r_madb_10_012000
}

detail_r_madb_10_012000 := "MADB-10-012000: Not_a_Finding" if {
	r_madb_10_012000
}

finding_r_madb_10_012000 := {
	"vuln_id": "V-253772",
	"stig_id": "MADB-10-012000",
	"severity": "CAT II",
	"rule_title": "MariaDB must generate audit records for all direct access to the database(s).",
	"check_type": "machine",
	"status": status_r_madb_10_012000,
	"detail": detail_r_madb_10_012000,
}

status_r_madb_10_012000 := "Not_a_Finding" if r_madb_10_012000

status_r_madb_10_012000 := "Open" if not r_madb_10_012000

# MADB-10-012400 | V-253776 | CAT II | machine+attestation
missing_r_madb_10_012400 := [concat(".", p) | some p in [["mariadb", "variables"]]; not _collected(p)]

default r_madb_10_012400 := false

r_madb_10_012400 if {
	count(missing_r_madb_10_012400) == 0
	upper(input.mariadb.variables.server_audit_output_type) == "SYSLOG"
	input.attest.mariadb_os_centralized_syslog == true
}

default detail_r_madb_10_012400 := ""

detail_r_madb_10_012400 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-012400", concat(", ", missing_r_madb_10_012400)]) if {
	count(missing_r_madb_10_012400) > 0
}

detail_r_madb_10_012400 := "MADB-10-012400: check failed — server_audit_output_type must be SYSLOG; input.attest.mariadb_os_centralized_syslog must be true (the OS forwards syslog to a centralized utility such as rsyslogd)" if {
	count(missing_r_madb_10_012400) == 0
	not r_madb_10_012400
}

detail_r_madb_10_012400 := "MADB-10-012400: Not_a_Finding" if {
	r_madb_10_012400
}

finding_r_madb_10_012400 := {
	"vuln_id": "V-253776",
	"stig_id": "MADB-10-012400",
	"severity": "CAT II",
	"rule_title": "MariaDB must off-load audit data to a separate log management facility; this must be continuous and in near real time for systems with a network connection to the storage facility and weekly or more often for stand-alone",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_012400,
	"detail": detail_r_madb_10_012400,
}

status_r_madb_10_012400 := "Not_a_Finding" if r_madb_10_012400

status_r_madb_10_012400 := "Open" if not r_madb_10_012400

# MADB-10-012600 | V-265882 | CAT I | machine+attestation
missing_r_madb_10_012600 := [concat(".", p) | some p in [["mariadb", "variables"]]; not _collected(p)]

default r_madb_10_012600 := false

r_madb_10_012600 if {
	count(missing_r_madb_10_012600) == 0
	contains(lower(input.mariadb.variables.version), "-enterprise")
	input.attest.mariadb_enterprise_release_not_eol == true
}

default detail_r_madb_10_012600 := ""

detail_r_madb_10_012600 := sprintf("%s: evidence missing — %s not collected", ["MADB-10-012600", concat(", ", missing_r_madb_10_012600)]) if {
	count(missing_r_madb_10_012600) > 0
}

detail_r_madb_10_012600 := "MADB-10-012600: check failed — version must carry \"-enterprise\" (not MariaDB Community); input.attest.mariadb_enterprise_release_not_eol must be true (the Enterprise release has not reached end of life)" if {
	count(missing_r_madb_10_012600) == 0
	not r_madb_10_012600
}

detail_r_madb_10_012600 := "MADB-10-012600: Not_a_Finding" if {
	r_madb_10_012600
}

finding_r_madb_10_012600 := {
	"vuln_id": "V-265882",
	"stig_id": "MADB-10-012600",
	"severity": "CAT I",
	"rule_title": "MariaDB products must be an enterprise version supported by the vendor.",
	"check_type": "machine+attestation",
	"status": status_r_madb_10_012600,
	"detail": detail_r_madb_10_012600,
}

status_r_madb_10_012600 := "Not_a_Finding" if r_madb_10_012600

status_r_madb_10_012600 := "Open" if not r_madb_10_012600

# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──
# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule
# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.

_unreadable contains "mariadb.audit_filters[].rule[]" if {
	some v1 in input.mariadb.audit_filters
	some v2 in v1.rule
	not type_name(v2) in {"array", "string"}
}

_unreadable contains "mariadb.audit_filters[].rule[]" if {
	some v1 in input.mariadb.audit_filters
	some v2 in v1.rule
	trim_space(v2) == ""
}

_unreadable contains "mariadb.audit_filters[].rule[][]" if {
	some v1 in input.mariadb.audit_filters
	some v2 in v1.rule
	some v3 in v2
	not type_name(v3) in {"string"}
}

_unreadable contains "mariadb.audit_filters[].rule[][]" if {
	some v1 in input.mariadb.audit_filters
	some v2 in v1.rule
	some v3 in v2
	trim_space(v3) == ""
}

_unreadable contains "mariadb.databases[]" if {
	some v1 in input.mariadb.databases
	not type_name(v1) in {"string"}
}

_unreadable contains "mariadb.databases[]" if {
	some v1 in input.mariadb.databases
	trim_space(v1) == ""
}

_unreadable contains "mariadb.packages[][]" if {
	some v1 in input.mariadb.packages
	some v2 in v1
	not type_name(v2) in {"string"}
}

_unreadable contains "mariadb.packages[][]" if {
	some v1 in input.mariadb.packages
	count(v1) > 0
	every x in v1 {
		is_string(x)
		trim_space(x) == ""
	}
}

_unreadable contains "mariadb.plugins" if {
	v := input.mariadb.plugins
	not type_name(v) in {"object"}
}

_unreadable contains "mariadb.plugins.pam" if {
	v := input.mariadb.plugins.pam
	not type_name(v) in {"string"}
}

_unreadable contains "mariadb.users" if {
	v := input.mariadb.users
	not type_name(v) in {"array"}
}

_unreadable contains "mariadb.users[]" if {
	some v1 in input.mariadb.users
	not type_name(v1) in {"object"}
}

_unreadable contains "mariadb.users[].is_role" if {
	some v1 in input.mariadb.users
	v := v1.is_role
	not type_name(v) in {"string"}
}

_unreadable contains "mariadb.users[].is_role" if {
	some v1 in input.mariadb.users
	not "is_role" in object.keys(v1)
}

_unreadable contains "mariadb.variables.default_password_lifetime" if {
	v := input.mariadb.variables.default_password_lifetime
	not type_name(v) in {"string"}
}

_unreadable contains "mariadb.variables.max_statement_time" if {
	v := input.mariadb.variables.max_statement_time
	not type_name(v) in {"string"}
}

_unreadable contains "mariadb.variables.simple_password_check_digits" if {
	v := input.mariadb.variables.simple_password_check_digits
	not type_name(v) in {"string"}
}

_unreadable contains "mariadb.variables.simple_password_check_letters_same_case" if {
	v := input.mariadb.variables.simple_password_check_letters_same_case
	not type_name(v) in {"string"}
}

_unreadable contains "mariadb.variables.simple_password_check_other_characters" if {
	v := input.mariadb.variables.simple_password_check_other_characters
	not type_name(v) in {"string"}
}

_unreadable contains "mariadb.variables.ssl_key" if {
	trim_space(input.mariadb.variables.ssl_key) == ""
}

_unreadable contains "mariadb.variables.tcp_keepalive_interval" if {
	v := input.mariadb.variables.tcp_keepalive_interval
	not type_name(v) in {"string"}
}

_unreadable contains "mariadb.variables.tcp_keepalive_probes" if {
	v := input.mariadb.variables.tcp_keepalive_probes
	not type_name(v) in {"string"}
}

_unreadable contains "mariadb.variables.tcp_keepalive_time" if {
	v := input.mariadb.variables.tcp_keepalive_time
	not type_name(v) in {"string"}
}

_unreadable contains "os" if {
	v := input.os
	not type_name(v) in {"object"}
}

# the rules that read each of those places
_readers := {
	"mariadb.audit_filters[].rule[]": {"MADB-10-000700", "MADB-10-009400", "MADB-10-009500", "MADB-10-009600", "MADB-10-009700", "MADB-10-009800", "MADB-10-009900", "MADB-10-010000", "MADB-10-010100", "MADB-10-010200", "MADB-10-010300", "MADB-10-010400", "MADB-10-010500", "MADB-10-011000", "MADB-10-011100", "MADB-10-011200", "MADB-10-011300", "MADB-10-011400", "MADB-10-011700", "MADB-10-012000"},
	"mariadb.audit_filters[].rule[][]": {"MADB-10-000700", "MADB-10-009400", "MADB-10-009500", "MADB-10-009600", "MADB-10-009700", "MADB-10-009800", "MADB-10-009900", "MADB-10-010000", "MADB-10-010100", "MADB-10-010200", "MADB-10-010300", "MADB-10-010400", "MADB-10-010500", "MADB-10-011000", "MADB-10-011100", "MADB-10-011200", "MADB-10-011300", "MADB-10-011400", "MADB-10-011700", "MADB-10-012000"},
	"mariadb.databases": {"MADB-10-003100"},
	"mariadb.databases[]": {"MADB-10-003100"},
	"mariadb.packages[]": {"MADB-10-009200"},
	"mariadb.packages[][]": {"MADB-10-009200"},
	"mariadb.plugins": {"MADB-10-000200", "MADB-10-005200", "MADB-10-008600", "MADB-10-008700"},
	"mariadb.plugins.pam": {"MADB-10-000200"},
	"mariadb.users": {"MADB-10-000100", "MADB-10-000200", "MADB-10-000300", "MADB-10-003900"},
	"mariadb.users[]": {"MADB-10-000100", "MADB-10-000200", "MADB-10-000300", "MADB-10-003900"},
	"mariadb.users[].is_role": {"MADB-10-000100", "MADB-10-000200", "MADB-10-000300", "MADB-10-003900"},
	"mariadb.variables.default_password_lifetime": {"MADB-10-003750"},
	"mariadb.variables.max_statement_time": {"MADB-10-004700"},
	"mariadb.variables.simple_password_check_digits": {"MADB-10-003700"},
	"mariadb.variables.simple_password_check_letters_same_case": {"MADB-10-003700"},
	"mariadb.variables.simple_password_check_other_characters": {"MADB-10-003700"},
	"mariadb.variables.ssl_key": {"MADB-10-004100", "MADB-10-008900", "MADB-10-009000"},
	"mariadb.variables.tcp_keepalive_interval": {"MADB-10-004700"},
	"mariadb.variables.tcp_keepalive_probes": {"MADB-10-004700"},
	"mariadb.variables.tcp_keepalive_time": {"MADB-10-004700"},
	"os": {"MADB-10-000200", "MADB-10-004400"},
}

_judged(f) := object.union(f, {
	"status": "Open",
	"detail": sprintf("%s: evidence invalid — %s cannot be read", [f.stig_id, concat(", ", facts)]),
}) if {
	f.status in {"Not_a_Finding", "Not_Applicable"}
	facts := [u | some u in _unreadable; f.stig_id in _readers[u]]
	count(facts) > 0
}

else := f

# ── end of the evidence guard ──

findings := [_judged(f) |
	some f in [
		finding_r_madb_10_000100,
		finding_r_madb_10_000200,
		finding_r_madb_10_000300,
		finding_r_madb_10_000400,
		finding_r_madb_10_000500,
		finding_r_madb_10_000600,
		finding_r_madb_10_000700,
		finding_r_madb_10_000800,
		finding_r_madb_10_000900,
		finding_r_madb_10_001000,
		finding_r_madb_10_001600,
		finding_r_madb_10_001700,
		finding_r_madb_10_001800,
		finding_r_madb_10_002000,
		finding_r_madb_10_002100,
		finding_r_madb_10_002200,
		finding_r_madb_10_002300,
		finding_r_madb_10_002400,
		finding_r_madb_10_002500,
		finding_r_madb_10_002600,
		finding_r_madb_10_002700,
		finding_r_madb_10_002800,
		finding_r_madb_10_002900,
		finding_r_madb_10_003000,
		finding_r_madb_10_003100,
		finding_r_madb_10_003200,
		finding_r_madb_10_003400,
		finding_r_madb_10_003500,
		finding_r_madb_10_003600,
		finding_r_madb_10_003700,
		finding_r_madb_10_003750,
		finding_r_madb_10_003800,
		finding_r_madb_10_003900,
		finding_r_madb_10_004000,
		finding_r_madb_10_004100,
		finding_r_madb_10_004200,
		finding_r_madb_10_004300,
		finding_r_madb_10_004400,
		finding_r_madb_10_004500,
		finding_r_madb_10_004600,
		finding_r_madb_10_004700,
		finding_r_madb_10_004900,
		finding_r_madb_10_005000,
		finding_r_madb_10_005100,
		finding_r_madb_10_005200,
		finding_r_madb_10_005400,
		finding_r_madb_10_005500,
		finding_r_madb_10_005600,
		finding_r_madb_10_005700,
		finding_r_madb_10_005800,
		finding_r_madb_10_005900,
		finding_r_madb_10_006200,
		finding_r_madb_10_006300,
		finding_r_madb_10_006400,
		finding_r_madb_10_006500,
		finding_r_madb_10_006600,
		finding_r_madb_10_006700,
		finding_r_madb_10_006800,
		finding_r_madb_10_006900,
		finding_r_madb_10_007300,
		finding_r_madb_10_007400,
		finding_r_madb_10_007500,
		finding_r_madb_10_007600,
		finding_r_madb_10_007800,
		finding_r_madb_10_007900,
		finding_r_madb_10_008000,
		finding_r_madb_10_008100,
		finding_r_madb_10_008200,
		finding_r_madb_10_008300,
		finding_r_madb_10_008400,
		finding_r_madb_10_008500,
		finding_r_madb_10_008600,
		finding_r_madb_10_008700,
		finding_r_madb_10_008900,
		finding_r_madb_10_009000,
		finding_r_madb_10_009100,
		finding_r_madb_10_009200,
		finding_r_madb_10_009300,
		finding_r_madb_10_009400,
		finding_r_madb_10_009500,
		finding_r_madb_10_009600,
		finding_r_madb_10_009700,
		finding_r_madb_10_009800,
		finding_r_madb_10_009900,
		finding_r_madb_10_010000,
		finding_r_madb_10_010100,
		finding_r_madb_10_010200,
		finding_r_madb_10_010300,
		finding_r_madb_10_010400,
		finding_r_madb_10_010500,
		finding_r_madb_10_010600,
		finding_r_madb_10_010700,
		finding_r_madb_10_010800,
		finding_r_madb_10_010900,
		finding_r_madb_10_011000,
		finding_r_madb_10_011100,
		finding_r_madb_10_011200,
		finding_r_madb_10_011300,
		finding_r_madb_10_011400,
		finding_r_madb_10_011500,
		finding_r_madb_10_011600,
		finding_r_madb_10_011700,
		finding_r_madb_10_011800,
		finding_r_madb_10_011900,
		finding_r_madb_10_012000,
		finding_r_madb_10_012400,
		finding_r_madb_10_012600,
	]
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
