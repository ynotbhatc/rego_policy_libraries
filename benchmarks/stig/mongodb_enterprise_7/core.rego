# METADATA
# title: "DISA STIG — MongoDB Enterprise Advanced 7.x Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_mongodb_enterprise_7
#   source: disa
#   domains: [database]
#   coverage:
#     checks: 51
#     cited: 51
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.mongodb_enterprise_7.core

# DISA STIG — MongoDB Enterprise Advanced 7.x Security Technical Implementation Guide
# V1R2 | Release: 2 Benchmark Date: 01 Jul 2026
# 51 rules — every rule in the catalog (12 CAT I): 19 machine-checked,
# 11 machine-checked plus an attestation, 21 attestation-only (DISA's check is a
# documentation, interview or procedure review); 7 carry the check's Not Applicable clause
# as a named attestation (status Not_Applicable where DISA writes NA, Not_a_Finding where it writes
# "this is not a finding"). Generated from DISA's XCCDF by
# tools/stig_generators/gen_nosql_mariadb.py (2026-12-05); regenerate, don't hand-edit.
# FAIL-CLOSED: a rule whose evidence is absent is Open with detail
# "<STIG-ID>: evidence missing — <path> not collected"; attestations are Open until
# input.attest.<key> is true. Input contract (fact path : collecting module / command):
#   input.mongodb.config        : /etc/mongod.conf parsed as YAML (ansible.builtin.slurp + from_yaml): security.{authorization,
#                                 ldap.servers, javascriptEnabled, kmip.*}, net.{maxIncomingConnections, tls.*}, auditLog.*, setParameter.*
#   input.mongodb.cmdline_opts  : db.adminCommand({getCmdLineOpts: 1}).parsed (community.mongodb.mongodb_shell, or
#                                 ansible.builtin.command: mongosh --quiet --eval 'EJSON.stringify(...)')
#   input.mongodb.auth_schema_version : admin.system.version {_id: 'authSchema'}.currentVersion (mongosh --eval), a number
#   input.mongodb.server_status.encryptionAtRest : db.serverStatus().encryptionAtRest {encryptionEnabled, encryptionCipherMode,
#                                 encryptionKeyId} (community.mongodb.mongodb_shell / mongosh --eval)
#   input.mongodb.where_js_rejected : true when db.col.find({$where: 'return true;'}) raised an error (mongosh --eval)
#   input.mongodb.admin_db_users : admin.system.users documents [{user, db, roles: [{role, db}], authenticationRestrictions:
#                                 [{clientSource: [], serverAddress: []}]}] (community.mongodb.mongodb_shell)
#   input.mongodb.approved_admin_client_sources / approved_admin_server_addresses : the organization's management networks
#                                 (lists); absent means DISA's default, 127.0.0.1 only. custom_admin_roles: extra admin role names
#   input.mongodb.files.<name>  : ansible.builtin.stat {path, mode (octal string "0600"), owner, group} for config,
#                                 audit_log_dir, tls_certificate_key_file, tls_ca_file, data_dir
#   input.mongodb.files.data_dir_entries : every file and directory under the data directory, recursive
#                                 (ansible.builtin.find + stat) [{path, type: file|directory, mode, owner, group}]
#   input.mongodb.package.installed_via_package_manager : mongodb-enterprise-server is an RPM (ansible.builtin.package_facts)
#   input.mongodb.collection_status.<query> : "ok" when the query ran to completion (admin_db_users, data_dir_entries)
#   input.os.crypto_fips_enabled : sysctl crypto.fips_enabled (ansible.builtin.command), 1 or true
#   input.attest.<key>          : organizational attestations (see each rule)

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

# ── MongoDB helpers ───────────────────────────────────────────────────────────────────────────
# a mongod.conf boolean that must not be true: absent, or the YAML boolean false. "true", "false" as text,
# 1 or null do not pass (the file is parsed as YAML, so a real boolean arrives as one).
_false_or_absent(obj, k) if {
	is_object(obj)
	not k in object.keys(obj)
}

_false_or_absent(obj, k) if {
	is_object(obj)
	obj[k] == false
}

_ldap_servers_set if _nonempty(input.mongodb.config.security.ldap.servers)

_ldap_servers_set if {
	is_array(input.mongodb.config.security.ldap.servers)
	count(input.mongodb.config.security.ldap.servers) > 0
	every s in input.mongodb.config.security.ldap.servers {
		_nonempty(s)
	}
}

_authz_enabled if input.mongodb.config.security.authorization == "enabled"

_js_disabled if input.mongodb.config.security.javascriptEnabled == false

_require_tls if input.mongodb.config.net.tls.mode == "requireTLS"

_redact_on if input.mongodb.cmdline_opts.security.redactClientLogData == true

_audit_dest_ok if {
	is_object(input.mongodb.config.auditLog)
	input.mongodb.config.auditLog.destination in {"file", "syslog"}
}

# FIPS mode in mongod.conf or in the running options (DISA accepts either source)
_mongo_fips if input.mongodb.config.net.tls.FIPSMode == true

_mongo_fips if input.mongodb.cmdline_opts.net.tls.FIPSMode == true

_os_fips if input.os.crypto_fips_enabled in {1, true, "1"}

# ── MD7X-00-003350: administrative users restricted to authorized addresses ──
_admin_roles := {"root", "clusterAdmin", "dbAdminAnyDatabase", "userAdminAnyDatabase", "dbAdmin", "userAdmin", "dbOwner"} | {r |
	some r in object.get(input.mongodb, "custom_admin_roles", [])
	is_string(r)
}

# DISA: "In the absence of approved documentation, assume localhost (127.0.0.1) is the only approved address."
_approved(field) := s if {
	s := input.mongodb[field]
	is_array(s)
	count(s) > 0
} else := ["127.0.0.1"]

_roles_wellformed(u) if {
	is_array(u.roles)
	every r in u.roles {
		is_string(r.role)
	}
}

_is_admin(u) if {
	some r in u.roles
	r.role in _admin_roles
}

# MongoDB treats each authenticationRestrictions document as an alternative: one document without the field
# leaves that side unrestricted, so EVERY document must carry a non-empty, fully approved list.
_restricted_to(u, field, approved) if {
	is_array(u.authenticationRestrictions)
	count(u.authenticationRestrictions) > 0
	every r in u.authenticationRestrictions {
		is_array(r[field])
		count(r[field]) > 0
		every s in r[field] {
			s in approved
		}
	}
}

_server_ok(_) if input.attest.mongodb_interface_isolation_not_required == true

_server_ok(u) if _restricted_to(u, "serverAddress", _approved("approved_admin_server_addresses"))

_admin_user_ok(u) if {
	_roles_wellformed(u)
	not _is_admin(u)
}

_admin_user_ok(u) if {
	_roles_wellformed(u)
	_is_admin(u)
	_restricted_to(u, "clientSource", _approved("approved_admin_client_sources"))
	_server_ok(u)
}

# ── MD7X-00-005500: data directory entries owned by mongod, files <= 600, sub-directories <= 700 ──
_data_entry_ok(e) if {
	e.type == "file"
	_file_ok(e, {"mongod"}, {"mongod"}, "600")
}

_data_entry_ok(e) if {
	e.type == "directory"
	_file_ok(e, {"mongod"}, {"mongod"}, "700")
}

_kmip_client_cert if _nonempty(input.mongodb.config.security.kmip.clientCertificateFile)

_kmip_client_cert if _nonempty(input.mongodb.config.security.kmip.clientCertificateSelector)

# MD7X-00-000150 | V-265973 | CAT II | machine+attestation
missing_r_md7x_00_000150 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_000150 := false

r_md7x_00_000150 if {
	count(missing_r_md7x_00_000150) == 0
	_int(input.mongodb.config.net.maxIncomingConnections) > 0
}

r_md7x_00_000150 if {
	count(missing_r_md7x_00_000150) == 0
	input.attest.mongodb_os_limits_connections == true
}

default detail_r_md7x_00_000150 := ""

detail_r_md7x_00_000150 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-000150", concat(", ", missing_r_md7x_00_000150)]) if {
	count(missing_r_md7x_00_000150) > 0
}

detail_r_md7x_00_000150 := "MD7X-00-000150: check failed — net.maxIncomingConnections a positive whole number, or OS connection limits attested" if {
	count(missing_r_md7x_00_000150) == 0
	not r_md7x_00_000150
}

detail_r_md7x_00_000150 := "MD7X-00-000150: Not_a_Finding" if {
	r_md7x_00_000150
}

finding_r_md7x_00_000150 := {
	"vuln_id": "V-265973",
	"stig_id": "MD7X-00-000150",
	"severity": "CAT II",
	"rule_title": "MongoDB must limit the total number of concurrent connections to the database.",
	"check_type": "machine+attestation",
	"status": status_r_md7x_00_000150,
	"detail": detail_r_md7x_00_000150,
}

status_r_md7x_00_000150 := "Not_a_Finding" if r_md7x_00_000150

status_r_md7x_00_000150 := "Open" if not r_md7x_00_000150

# MD7X-00-000200 | V-265905 | CAT I | machine+attestation
missing_r_md7x_00_000200 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_000200 := false

r_md7x_00_000200 if {
	count(missing_r_md7x_00_000200) == 0
	_authz_enabled
	_ldap_servers_set
}

r_md7x_00_000200 if {
	count(missing_r_md7x_00_000200) == 0
	_authz_enabled
	input.attest.mongodb_org_auth_without_ldap_mandate == true
}

default detail_r_md7x_00_000200 := ""

detail_r_md7x_00_000200 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-000200", concat(", ", missing_r_md7x_00_000200)]) if {
	count(missing_r_md7x_00_000200) > 0
}

detail_r_md7x_00_000200 := "MD7X-00-000200: check failed — security.authorization must be \"enabled\"; security.ldap.servers must list the LDAP servers (organization-mandated authorization)" if {
	count(missing_r_md7x_00_000200) == 0
	not r_md7x_00_000200
}

detail_r_md7x_00_000200 := "MD7X-00-000200: Not_a_Finding" if {
	r_md7x_00_000200
}

finding_r_md7x_00_000200 := {
	"vuln_id": "V-265905",
	"stig_id": "MD7X-00-000200",
	"severity": "CAT I",
	"rule_title": "MongoDB must integrate with an organization-level authentication/access mechanism providing account management and automation for all users, groups, roles, and any other principals.",
	"check_type": "machine+attestation",
	"status": status_r_md7x_00_000200,
	"detail": detail_r_md7x_00_000200,
}

status_r_md7x_00_000200 := "Not_a_Finding" if r_md7x_00_000200

status_r_md7x_00_000200 := "Open" if not r_md7x_00_000200

# MD7X-00-000300 | V-265906 | CAT I | attestation
missing_r_md7x_00_000300 := []

default r_md7x_00_000300 := false

r_md7x_00_000300 if {
	count(missing_r_md7x_00_000300) == 0
	input.attest.mongodb_role_privileges_match_documentation == true
}

default detail_r_md7x_00_000300 := ""

detail_r_md7x_00_000300 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-000300", concat(", ", missing_r_md7x_00_000300)]) if {
	count(missing_r_md7x_00_000300) > 0
}

detail_r_md7x_00_000300 := "MD7X-00-000300: not attested — input.attest.mongodb_role_privileges_match_documentation must be true (permissions in place match the documented protection levels)" if {
	count(missing_r_md7x_00_000300) == 0
	not r_md7x_00_000300
}

detail_r_md7x_00_000300 := "MD7X-00-000300: Not_a_Finding" if {
	r_md7x_00_000300
}

finding_r_md7x_00_000300 := {
	"vuln_id": "V-265906",
	"stig_id": "MD7X-00-000300",
	"severity": "CAT I",
	"rule_title": "MongoDB must enforce approved authorizations for logical access to information and system resources in accordance with applicable access control policies.",
	"check_type": "attestation",
	"status": status_r_md7x_00_000300,
	"detail": detail_r_md7x_00_000300,
}

status_r_md7x_00_000300 := "Not_a_Finding" if r_md7x_00_000300

status_r_md7x_00_000300 := "Open" if not r_md7x_00_000300

# MD7X-00-000400 | V-265907 | CAT II | machine+attestation
missing_r_md7x_00_000400 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_000400 := false

r_md7x_00_000400 if {
	count(missing_r_md7x_00_000400) == 0
	_audit_dest_ok
	input.mongodb.config.setParameter.auditAuthorizationSuccess == true
	input.attest.mongodb_audit_filter_valid_and_meets_site_policy == true
}

default detail_r_md7x_00_000400 := ""

detail_r_md7x_00_000400 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-000400", concat(", ", missing_r_md7x_00_000400)]) if {
	count(missing_r_md7x_00_000400) > 0
}

detail_r_md7x_00_000400 := "MD7X-00-000400: check failed — auditLog.destination must be \"file\" or \"syslog\"; setParameter.auditAuthorizationSuccess must be true; input.attest.mongodb_audit_filter_valid_and_meets_site_policy must be true (auditLog.filter, if any, is valid and meets the site auditing policy)" if {
	count(missing_r_md7x_00_000400) == 0
	not r_md7x_00_000400
}

detail_r_md7x_00_000400 := "MD7X-00-000400: Not_a_Finding" if {
	r_md7x_00_000400
}

finding_r_md7x_00_000400 := {
	"vuln_id": "V-265907",
	"stig_id": "MD7X-00-000400",
	"severity": "CAT II",
	"rule_title": "MongoDB must provide audit record generation for DOD-defined auditable events within all DBMS/database components.",
	"check_type": "machine+attestation",
	"status": status_r_md7x_00_000400,
	"detail": detail_r_md7x_00_000400,
}

status_r_md7x_00_000400 := "Not_a_Finding" if r_md7x_00_000400

status_r_md7x_00_000400 := "Open" if not r_md7x_00_000400

# MD7X-00-002000 | V-265908 | CAT II | machine
missing_r_md7x_00_002000 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_002000 := false

r_md7x_00_002000 if {
	count(missing_r_md7x_00_002000) == 0
	is_object(input.mongodb.config.auditLog)
	is_string(input.mongodb.config.auditLog.destination)
	input.mongodb.config.auditLog.destination != "file"
}

r_md7x_00_002000 if {
	count(missing_r_md7x_00_002000) == 0
	input.mongodb.config.auditLog.destination == "file"
	_file_ok(input.mongodb.files.audit_log_dir, {"mongod"}, {"mongod"}, "700")
}

default detail_r_md7x_00_002000 := ""

detail_r_md7x_00_002000 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-002000", concat(", ", missing_r_md7x_00_002000)]) if {
	count(missing_r_md7x_00_002000) > 0
}

detail_r_md7x_00_002000 := "MD7X-00-002000: check failed — auditLog must exist; with destination file the auditLog directory must be mongod:mongod and no more permissive than 700" if {
	count(missing_r_md7x_00_002000) == 0
	not r_md7x_00_002000
}

detail_r_md7x_00_002000 := "MD7X-00-002000: Not_a_Finding" if {
	r_md7x_00_002000
}

finding_r_md7x_00_002000 := {
	"vuln_id": "V-265908",
	"stig_id": "MD7X-00-002000",
	"severity": "CAT II",
	"rule_title": "The audit information produced by MongoDB must be protected from unauthorized access.",
	"check_type": "machine",
	"status": status_r_md7x_00_002000,
	"detail": detail_r_md7x_00_002000,
}

status_r_md7x_00_002000 := "Not_a_Finding" if r_md7x_00_002000

status_r_md7x_00_002000 := "Open" if not r_md7x_00_002000

# MD7X-00-002300 | V-265909 | CAT II | machine
missing_r_md7x_00_002300 := [concat(".", p) | some p in [["mongodb", "files", "config"]]; not _collected(p)]

default r_md7x_00_002300 := false

r_md7x_00_002300 if {
	count(missing_r_md7x_00_002300) == 0
	_file_ok(input.mongodb.files.config, {"mongod"}, {"mongod"}, "600")
}

default detail_r_md7x_00_002300 := ""

detail_r_md7x_00_002300 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-002300", concat(", ", missing_r_md7x_00_002300)]) if {
	count(missing_r_md7x_00_002300) > 0
}

detail_r_md7x_00_002300 := "MD7X-00-002300: check failed — /etc/mongod.conf must be owned by mongod:mongod and no more permissive than 600" if {
	count(missing_r_md7x_00_002300) == 0
	not r_md7x_00_002300
}

detail_r_md7x_00_002300 := "MD7X-00-002300: Not_a_Finding" if {
	r_md7x_00_002300
}

finding_r_md7x_00_002300 := {
	"vuln_id": "V-265909",
	"stig_id": "MD7X-00-002300",
	"severity": "CAT II",
	"rule_title": "MongoDB must protect its audit features from unauthorized access.",
	"check_type": "machine",
	"status": status_r_md7x_00_002300,
	"detail": detail_r_md7x_00_002300,
}

status_r_md7x_00_002300 := "Not_a_Finding" if r_md7x_00_002300

status_r_md7x_00_002300 := "Open" if not r_md7x_00_002300

# MD7X-00-002600 | V-265910 | CAT II | attestation
missing_r_md7x_00_002600 := []

default r_md7x_00_002600 := false

r_md7x_00_002600 if {
	count(missing_r_md7x_00_002600) == 0
	input.attest.mongodb_software_change_monitoring_in_place == true
}

default detail_r_md7x_00_002600 := ""

detail_r_md7x_00_002600 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-002600", concat(", ", missing_r_md7x_00_002600)]) if {
	count(missing_r_md7x_00_002600) > 0
}

detail_r_md7x_00_002600 := "MD7X-00-002600: not attested — input.attest.mongodb_software_change_monitoring_in_place must be true (monitoring of MongoDB files, libraries and configuration is active and complete)" if {
	count(missing_r_md7x_00_002600) == 0
	not r_md7x_00_002600
}

detail_r_md7x_00_002600 := "MD7X-00-002600: Not_a_Finding" if {
	r_md7x_00_002600
}

finding_r_md7x_00_002600 := {
	"vuln_id": "V-265910",
	"stig_id": "MD7X-00-002600",
	"severity": "CAT II",
	"rule_title": "MongoDB must limit privileges to change software modules, to include stored procedures, functions and triggers, and links to software external to MongoDB.",
	"check_type": "attestation",
	"status": status_r_md7x_00_002600,
	"detail": detail_r_md7x_00_002600,
}

status_r_md7x_00_002600 := "Not_a_Finding" if r_md7x_00_002600

status_r_md7x_00_002600 := "Open" if not r_md7x_00_002600

# MD7X-00-002700 | V-265911 | CAT I | machine
missing_r_md7x_00_002700 := [concat(".", p) | some p in [["mongodb", "files", "config"]]; not _collected(p)]

default r_md7x_00_002700 := false

r_md7x_00_002700 if {
	count(missing_r_md7x_00_002700) == 0
	_file_ok(input.mongodb.files.config, {"mongod"}, {"mongod"}, "600")
}

default detail_r_md7x_00_002700 := ""

detail_r_md7x_00_002700 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-002700", concat(", ", missing_r_md7x_00_002700)]) if {
	count(missing_r_md7x_00_002700) > 0
}

detail_r_md7x_00_002700 := "MD7X-00-002700: check failed — /etc/mongod.conf must be owned by mongod:mongod and no more permissive than 600" if {
	count(missing_r_md7x_00_002700) == 0
	not r_md7x_00_002700
}

detail_r_md7x_00_002700 := "MD7X-00-002700: Not_a_Finding" if {
	r_md7x_00_002700
}

finding_r_md7x_00_002700 := {
	"vuln_id": "V-265911",
	"stig_id": "MD7X-00-002700",
	"severity": "CAT I",
	"rule_title": "MongoDB software installation account must be restricted to authorized users.",
	"check_type": "machine",
	"status": status_r_md7x_00_002700,
	"detail": detail_r_md7x_00_002700,
}

status_r_md7x_00_002700 := "Not_a_Finding" if r_md7x_00_002700

status_r_md7x_00_002700 := "Open" if not r_md7x_00_002700

# MD7X-00-002800 | V-265912 | CAT II | attestation
missing_r_md7x_00_002800 := []

default r_md7x_00_002800 := false

r_md7x_00_002800 if {
	count(missing_r_md7x_00_002800) == 0
	input.attest.mongodb_directories_contain_only_mongodb_content == true
}

default detail_r_md7x_00_002800 := ""

detail_r_md7x_00_002800 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-002800", concat(", ", missing_r_md7x_00_002800)]) if {
	count(missing_r_md7x_00_002800) > 0
}

detail_r_md7x_00_002800 := "MD7X-00-002800: not attested — input.attest.mongodb_directories_contain_only_mongodb_content must be true (no non-MongoDB application, data or directory under the MongoDB-created directories)" if {
	count(missing_r_md7x_00_002800) == 0
	not r_md7x_00_002800
}

detail_r_md7x_00_002800 := "MD7X-00-002800: Not_a_Finding" if {
	r_md7x_00_002800
}

finding_r_md7x_00_002800 := {
	"vuln_id": "V-265912",
	"stig_id": "MD7X-00-002800",
	"severity": "CAT II",
	"rule_title": "Database software, including DBMS configuration files, must be stored in dedicated directories, or DASD pools, separate from the host OS and other applications.",
	"check_type": "attestation",
	"status": status_r_md7x_00_002800,
	"detail": detail_r_md7x_00_002800,
}

status_r_md7x_00_002800 := "Not_a_Finding" if r_md7x_00_002800

status_r_md7x_00_002800 := "Open" if not r_md7x_00_002800

# MD7X-00-002900 | V-265913 | CAT II | attestation
missing_r_md7x_00_002900 := []

default r_md7x_00_002900 := false

r_md7x_00_002900 if {
	count(missing_r_md7x_00_002900) == 0
	input.attest.mongodb_dbowner_holders_authorized == true
}

default detail_r_md7x_00_002900 := ""

detail_r_md7x_00_002900 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-002900", concat(", ", missing_r_md7x_00_002900)]) if {
	count(missing_r_md7x_00_002900) > 0
}

detail_r_md7x_00_002900 := "MD7X-00-002900: not attested — input.attest.mongodb_dbowner_holders_authorized must be true (every dbOwner role holder is authorized for the databases listed)" if {
	count(missing_r_md7x_00_002900) == 0
	not r_md7x_00_002900
}

detail_r_md7x_00_002900 := "MD7X-00-002900: Not_a_Finding" if {
	r_md7x_00_002900
}

finding_r_md7x_00_002900 := {
	"vuln_id": "V-265913",
	"stig_id": "MD7X-00-002900",
	"severity": "CAT II",
	"rule_title": "Database objects (including but not limited to tables, indexes, storage, stored procedures, functions, triggers, links to software external to MongoDB, etc.) must be owned by database/DBMS principals authorized for owner",
	"check_type": "attestation",
	"status": status_r_md7x_00_002900,
	"detail": detail_r_md7x_00_002900,
}

status_r_md7x_00_002900 := "Not_a_Finding" if r_md7x_00_002900

status_r_md7x_00_002900 := "Open" if not r_md7x_00_002900

# MD7X-00-003000 | V-265914 | CAT II | attestation
missing_r_md7x_00_003000 := []

default r_md7x_00_003000 := false

r_md7x_00_003000 if {
	count(missing_r_md7x_00_003000) == 0
	input.attest.mongodb_structure_modifying_roles_restricted == true
}

default detail_r_md7x_00_003000 := ""

detail_r_md7x_00_003000 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-003000", concat(", ", missing_r_md7x_00_003000)]) if {
	count(missing_r_md7x_00_003000) > 0
}

detail_r_md7x_00_003000 := "MD7X-00-003000: not attested — input.attest.mongodb_structure_modifying_roles_restricted must be true (no role or user has unauthorized access)" if {
	count(missing_r_md7x_00_003000) == 0
	not r_md7x_00_003000
}

detail_r_md7x_00_003000 := "MD7X-00-003000: Not_a_Finding" if {
	r_md7x_00_003000
}

finding_r_md7x_00_003000 := {
	"vuln_id": "V-265914",
	"stig_id": "MD7X-00-003000",
	"severity": "CAT II",
	"rule_title": "The role(s)/group(s) used to modify database structure (including but not limited to tables, indexes, storage, etc.) and logic modules (stored procedures, functions, triggers, links to software external to MongoDB, etc.)",
	"check_type": "attestation",
	"status": status_r_md7x_00_003000,
	"detail": detail_r_md7x_00_003000,
}

status_r_md7x_00_003000 := "Not_a_Finding" if r_md7x_00_003000

status_r_md7x_00_003000 := "Open" if not r_md7x_00_003000

# MD7X-00-003200 | V-265915 | CAT II | machine
missing_r_md7x_00_003200 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_003200 := false

r_md7x_00_003200 if {
	count(missing_r_md7x_00_003200) == 0
	_js_disabled
}

default detail_r_md7x_00_003200 := ""

detail_r_md7x_00_003200 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-003200", concat(", ", missing_r_md7x_00_003200)]) if {
	count(missing_r_md7x_00_003200) > 0
}

detail_r_md7x_00_003200 := "MD7X-00-003200: check failed — security.javascriptEnabled must be false" if {
	count(missing_r_md7x_00_003200) == 0
	not r_md7x_00_003200
}

detail_r_md7x_00_003200 := "MD7X-00-003200: Not_a_Finding" if {
	r_md7x_00_003200
}

finding_r_md7x_00_003200 := {
	"vuln_id": "V-265915",
	"stig_id": "MD7X-00-003200",
	"severity": "CAT II",
	"rule_title": "Unused database components that are integrated in MongoDB and cannot be uninstalled must be disabled.",
	"check_type": "machine",
	"status": status_r_md7x_00_003200,
	"detail": detail_r_md7x_00_003200,
}

status_r_md7x_00_003200 := "Not_a_Finding" if r_md7x_00_003200

status_r_md7x_00_003200 := "Open" if not r_md7x_00_003200

# MD7X-00-003350 | V-285312 | CAT II | machine
missing_r_md7x_00_003350 := [concat(".", p) | some p in [["mongodb", "admin_db_users"], ["mongodb", "collection_status", "admin_db_users"]]; not _collected(p)]

default r_md7x_00_003350 := false

r_md7x_00_003350 if {
	count(missing_r_md7x_00_003350) == 0
	is_array(input.mongodb.admin_db_users)
	every u in input.mongodb.admin_db_users {
		_admin_user_ok(u)
	}
	input.mongodb.collection_status.admin_db_users == "ok"
}

default detail_r_md7x_00_003350 := ""

detail_r_md7x_00_003350 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-003350", concat(", ", missing_r_md7x_00_003350)]) if {
	count(missing_r_md7x_00_003350) > 0
}

detail_r_md7x_00_003350 := "MD7X-00-003350: check failed — every user holding an administrative role has authenticationRestrictions clientSource (and serverAddress) within the approved addresses" if {
	count(missing_r_md7x_00_003350) == 0
	not r_md7x_00_003350
}

detail_r_md7x_00_003350 := "MD7X-00-003350: Not_a_Finding" if {
	r_md7x_00_003350
}

finding_r_md7x_00_003350 := {
	"vuln_id": "V-285312",
	"stig_id": "MD7X-00-003350",
	"severity": "CAT II",
	"rule_title": "MongoDB must be configured to restrict the use of administrator access to authorized IP addresses.",
	"check_type": "machine",
	"status": status_r_md7x_00_003350,
	"detail": detail_r_md7x_00_003350,
}

status_r_md7x_00_003350 := "Not_a_Finding" if r_md7x_00_003350

status_r_md7x_00_003350 := "Open" if not r_md7x_00_003350

# MD7X-00-003600 | V-265916 | CAT II | machine+attestation
missing_r_md7x_00_003600 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_003600 := false

r_md7x_00_003600 if {
	count(missing_r_md7x_00_003600) == 0
	_authz_enabled
	input.attest.mongodb_users_members_of_authorized_organizations == true
}

default detail_r_md7x_00_003600 := ""

detail_r_md7x_00_003600 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-003600", concat(", ", missing_r_md7x_00_003600)]) if {
	count(missing_r_md7x_00_003600) > 0
}

detail_r_md7x_00_003600 := "MD7X-00-003600: check failed — security.authorization must be \"enabled\"; input.attest.mongodb_users_members_of_authorized_organizations must be true (each user is a member of an appropriate organization)" if {
	count(missing_r_md7x_00_003600) == 0
	not r_md7x_00_003600
}

detail_r_md7x_00_003600 := "MD7X-00-003600: Not_a_Finding" if {
	r_md7x_00_003600
}

finding_r_md7x_00_003600 := {
	"vuln_id": "V-265916",
	"stig_id": "MD7X-00-003600",
	"severity": "CAT II",
	"rule_title": "MongoDB must uniquely identify and authenticate organizational users (or processes acting on behalf of organizational users).",
	"check_type": "machine+attestation",
	"status": status_r_md7x_00_003600,
	"detail": detail_r_md7x_00_003600,
}

status_r_md7x_00_003600 := "Not_a_Finding" if r_md7x_00_003600

status_r_md7x_00_003600 := "Open" if not r_md7x_00_003600

# MD7X-00-003800 | V-265917 | CAT I | machine
missing_r_md7x_00_003800 := [concat(".", p) | some p in [["mongodb", "config"], ["mongodb", "auth_schema_version"]]; not _collected(p)]

default r_md7x_00_003800 := false

r_md7x_00_003800 if {
	count(missing_r_md7x_00_003800) == 0
	_nonempty(input.mongodb.config.setParameter.authenticationMechanisms)
	_int(input.mongodb.auth_schema_version) >= 5
}

default detail_r_md7x_00_003800 := ""

detail_r_md7x_00_003800 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-003800", concat(", ", missing_r_md7x_00_003800)]) if {
	count(missing_r_md7x_00_003800) > 0
}

detail_r_md7x_00_003800 := "MD7X-00-003800: check failed — setParameter.authenticationMechanisms must be set and authSchema currentVersion must be 5 or more" if {
	count(missing_r_md7x_00_003800) == 0
	not r_md7x_00_003800
}

detail_r_md7x_00_003800 := "MD7X-00-003800: Not_a_Finding" if {
	r_md7x_00_003800
}

finding_r_md7x_00_003800 := {
	"vuln_id": "V-265917",
	"stig_id": "MD7X-00-003800",
	"severity": "CAT I",
	"rule_title": "If passwords are used for authentication, MongoDB must store only hashed, salted representations of passwords.",
	"check_type": "machine",
	"status": status_r_md7x_00_003800,
	"detail": detail_r_md7x_00_003800,
}

status_r_md7x_00_003800 := "Not_a_Finding" if r_md7x_00_003800

status_r_md7x_00_003800 := "Open" if not r_md7x_00_003800

# MD7X-00-003900 | V-265918 | CAT I | machine
missing_r_md7x_00_003900 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_003900 := false

r_md7x_00_003900 if {
	count(missing_r_md7x_00_003900) == 0
	is_object(input.mongodb.config.net.tls)
	_nonempty(input.mongodb.config.net.tls.certificateKeyFile)
	_nonempty(input.mongodb.config.net.tls.CAFile)
	_false_or_absent(input.mongodb.config.net.tls, "allowInvalidCertificates")
	_false_or_absent(input.mongodb.config.net.tls, "allowConnectionsWithoutCertificates")
}

default detail_r_md7x_00_003900 := ""

detail_r_md7x_00_003900 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-003900", concat(", ", missing_r_md7x_00_003900)]) if {
	count(missing_r_md7x_00_003900) > 0
}

detail_r_md7x_00_003900 := "MD7X-00-003900: check failed — net.tls with certificateKeyFile and CAFile; allowInvalidCertificates and allowConnectionsWithoutCertificates not true" if {
	count(missing_r_md7x_00_003900) == 0
	not r_md7x_00_003900
}

detail_r_md7x_00_003900 := "MD7X-00-003900: Not_a_Finding" if {
	r_md7x_00_003900
}

finding_r_md7x_00_003900 := {
	"vuln_id": "V-265918",
	"stig_id": "MD7X-00-003900",
	"severity": "CAT I",
	"rule_title": "If passwords are used for authentication, MongoDB must transmit only encrypted representations of passwords.",
	"check_type": "machine",
	"status": status_r_md7x_00_003900,
	"detail": detail_r_md7x_00_003900,
}

status_r_md7x_00_003900 := "Not_a_Finding" if r_md7x_00_003900

status_r_md7x_00_003900 := "Open" if not r_md7x_00_003900

# MD7X-00-004100 | V-265919 | CAT I | machine
missing_r_md7x_00_004100 := [concat(".", p) | some p in [["mongodb", "files", "config"], ["mongodb", "files", "tls_certificate_key_file"], ["mongodb", "files", "tls_ca_file"]]; not _collected(p)]

default r_md7x_00_004100 := false

r_md7x_00_004100 if {
	count(missing_r_md7x_00_004100) == 0
	_file_ok(input.mongodb.files.config, {"mongodb", "mongod"}, {"mongodb", "mongod"}, "600")
	_file_ok(input.mongodb.files.tls_certificate_key_file, {"mongodb", "mongod"}, {"mongodb", "mongod"}, "600")
	_file_ok(input.mongodb.files.tls_ca_file, {"mongodb", "mongod"}, {"mongodb", "mongod"}, "600")
}

default detail_r_md7x_00_004100 := ""

detail_r_md7x_00_004100 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-004100", concat(", ", missing_r_md7x_00_004100)]) if {
	count(missing_r_md7x_00_004100) > 0
}

detail_r_md7x_00_004100 := "MD7X-00-004100: check failed — /etc/mongod.conf must be owned by mongodb/mongod:mongodb/mongod and no more permissive than 600; /etc/ssl/mongodb.pem must be owned by mongodb/mongod:mongodb/mongod and no more permissive than 600; /etc/ssl/mongodbca.pem must be owned by mongodb/mongod:mongodb/mongod and no more permissive than 600" if {
	count(missing_r_md7x_00_004100) == 0
	not r_md7x_00_004100
}

detail_r_md7x_00_004100 := "MD7X-00-004100: Not_a_Finding" if {
	r_md7x_00_004100
}

finding_r_md7x_00_004100 := {
	"vuln_id": "V-265919",
	"stig_id": "MD7X-00-004100",
	"severity": "CAT I",
	"rule_title": "MongoDB must enforce authorized access to all PKI private keys stored/used by MongoDB.",
	"check_type": "machine",
	"status": status_r_md7x_00_004100,
	"detail": detail_r_md7x_00_004100,
}

status_r_md7x_00_004100 := "Not_a_Finding" if r_md7x_00_004100

status_r_md7x_00_004100 := "Open" if not r_md7x_00_004100

# MD7X-00-004200 | V-265920 | CAT II | machine+attestation
missing_r_md7x_00_004200 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_004200 := false

r_md7x_00_004200 if {
	count(missing_r_md7x_00_004200) == 0
	_ldap_servers_set
}

r_md7x_00_004200 if {
	count(missing_r_md7x_00_004200) == 0
	input.attest.mongodb_x509_subject_maps_to_single_user == true
}

default detail_r_md7x_00_004200 := ""

detail_r_md7x_00_004200 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-004200", concat(", ", missing_r_md7x_00_004200)]) if {
	count(missing_r_md7x_00_004200) > 0
}

detail_r_md7x_00_004200 := "MD7X-00-004200: check failed — LDAP authentication (N/A) or each x.509 Subject mapped to its user" if {
	count(missing_r_md7x_00_004200) == 0
	not r_md7x_00_004200
}

detail_r_md7x_00_004200 := "MD7X-00-004200: Not_a_Finding" if {
	r_md7x_00_004200
}

finding_r_md7x_00_004200 := {
	"vuln_id": "V-265920",
	"stig_id": "MD7X-00-004200",
	"severity": "CAT II",
	"rule_title": "MongoDB must map the PKI-authenticated identity to an associated user account.",
	"check_type": "machine+attestation",
	"status": status_r_md7x_00_004200,
	"detail": detail_r_md7x_00_004200,
}

status_r_md7x_00_004200 := "Not_a_Finding" if r_md7x_00_004200

status_r_md7x_00_004200 := "Open" if not r_md7x_00_004200

# MD7X-00-004300 | V-265921 | CAT I | attestation
missing_r_md7x_00_004300 := []

default r_md7x_00_004300 := false

r_md7x_00_004300 if {
	count(missing_r_md7x_00_004300) == 0
	input.attest.mongodb_cli_password_tools_documented_approved_and_users_trained == true
}

default detail_r_md7x_00_004300 := ""

detail_r_md7x_00_004300 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-004300", concat(", ", missing_r_md7x_00_004300)]) if {
	count(missing_r_md7x_00_004300) > 0
}

detail_r_md7x_00_004300 := "MD7X-00-004300: not attested — input.attest.mongodb_cli_password_tools_documented_approved_and_users_trained must be true (plain-text password CLI tools documented, AO-approved, users trained)" if {
	count(missing_r_md7x_00_004300) == 0
	not r_md7x_00_004300
}

detail_r_md7x_00_004300 := "MD7X-00-004300: Not_a_Finding" if {
	r_md7x_00_004300
}

finding_r_md7x_00_004300 := {
	"vuln_id": "V-265921",
	"stig_id": "MD7X-00-004300",
	"severity": "CAT I",
	"rule_title": "MongoDB must obscure feedback of authentication information during the authentication process to protect the information from possible exploitation/use by unauthorized individuals.",
	"check_type": "attestation",
	"status": status_r_md7x_00_004300,
	"detail": detail_r_md7x_00_004300,
}

status_r_md7x_00_004300 := "Not_a_Finding" if r_md7x_00_004300

status_r_md7x_00_004300 := "Open" if not r_md7x_00_004300

# MD7X-00-004400 | V-265922 | CAT I | machine
missing_r_md7x_00_004400 := [concat(".", p) | some p in [["mongodb", "config"], ["os", "crypto_fips_enabled"]]; not _collected(p)]

default r_md7x_00_004400 := false

r_md7x_00_004400 if {
	count(missing_r_md7x_00_004400) == 0
	_mongo_fips
	_os_fips
}

default detail_r_md7x_00_004400 := ""

detail_r_md7x_00_004400 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-004400", concat(", ", missing_r_md7x_00_004400)]) if {
	count(missing_r_md7x_00_004400) > 0
}

detail_r_md7x_00_004400 := "MD7X-00-004400: check failed — net.tls.FIPSMode true (mongod.conf or running options) and FIPS enabled in the OS" if {
	count(missing_r_md7x_00_004400) == 0
	not r_md7x_00_004400
}

detail_r_md7x_00_004400 := "MD7X-00-004400: Not_a_Finding" if {
	r_md7x_00_004400
}

finding_r_md7x_00_004400 := {
	"vuln_id": "V-265922",
	"stig_id": "MD7X-00-004400",
	"severity": "CAT I",
	"rule_title": "MongoDB must use NIST FIPS 140-2 or 140-3 validated cryptographic modules for cryptographic operations.",
	"check_type": "machine",
	"status": status_r_md7x_00_004400,
	"detail": detail_r_md7x_00_004400,
}

status_r_md7x_00_004400 := "Not_a_Finding" if r_md7x_00_004400

status_r_md7x_00_004400 := "Open" if not r_md7x_00_004400

# MD7X-00-004500 | V-265923 | CAT II | attestation
missing_r_md7x_00_004500 := []

default r_md7x_00_004500 := false

r_md7x_00_004500 if {
	count(missing_r_md7x_00_004500) == 0
	input.attest.mongodb_nonorganizational_user_roles_appropriate == true
}

default detail_r_md7x_00_004500 := ""

detail_r_md7x_00_004500 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-004500", concat(", ", missing_r_md7x_00_004500)]) if {
	count(missing_r_md7x_00_004500) > 0
}

detail_r_md7x_00_004500 := "MD7X-00-004500: not attested — input.attest.mongodb_nonorganizational_user_roles_appropriate must be true (no user holds a role with inappropriate privileges)" if {
	count(missing_r_md7x_00_004500) == 0
	not r_md7x_00_004500
}

detail_r_md7x_00_004500 := "MD7X-00-004500: Not_a_Finding" if {
	r_md7x_00_004500
}

finding_r_md7x_00_004500 := {
	"vuln_id": "V-265923",
	"stig_id": "MD7X-00-004500",
	"severity": "CAT II",
	"rule_title": "MongoDB must uniquely identify and authenticate nonorganizational users (or processes acting on behalf of nonorganizational users).",
	"check_type": "attestation",
	"status": status_r_md7x_00_004500,
	"detail": detail_r_md7x_00_004500,
}

status_r_md7x_00_004500 := "Not_a_Finding" if r_md7x_00_004500

status_r_md7x_00_004500 := "Open" if not r_md7x_00_004500

# MD7X-00-004600 | V-265924 | CAT II | attestation
missing_r_md7x_00_004600 := []

default r_md7x_00_004600 := false

r_md7x_00_004600 if {
	count(missing_r_md7x_00_004600) == 0
	input.attest.mongodb_user_and_admin_functionality_separated == true
}

default detail_r_md7x_00_004600 := ""

detail_r_md7x_00_004600 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-004600", concat(", ", missing_r_md7x_00_004600)]) if {
	count(missing_r_md7x_00_004600) > 0
}

detail_r_md7x_00_004600 := "MD7X-00-004600: not attested — input.attest.mongodb_user_and_admin_functionality_separated must be true (no user holds a role with inappropriate privileges)" if {
	count(missing_r_md7x_00_004600) == 0
	not r_md7x_00_004600
}

detail_r_md7x_00_004600 := "MD7X-00-004600: Not_a_Finding" if {
	r_md7x_00_004600
}

finding_r_md7x_00_004600 := {
	"vuln_id": "V-265924",
	"stig_id": "MD7X-00-004600",
	"severity": "CAT II",
	"rule_title": "MongoDB must separate user functionality (including user interface services) from database management functionality.",
	"check_type": "attestation",
	"status": status_r_md7x_00_004600,
	"detail": detail_r_md7x_00_004600,
}

status_r_md7x_00_004600 := "Not_a_Finding" if r_md7x_00_004600

status_r_md7x_00_004600 := "Open" if not r_md7x_00_004600

# MD7X-00-004900 | V-265925 | CAT II | machine
missing_r_md7x_00_004900 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_004900 := false

r_md7x_00_004900 if {
	count(missing_r_md7x_00_004900) == 0
	_require_tls
}

default detail_r_md7x_00_004900 := ""

detail_r_md7x_00_004900 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-004900", concat(", ", missing_r_md7x_00_004900)]) if {
	count(missing_r_md7x_00_004900) > 0
}

detail_r_md7x_00_004900 := "MD7X-00-004900: check failed — net.tls.mode must be \"requireTLS\"" if {
	count(missing_r_md7x_00_004900) == 0
	not r_md7x_00_004900
}

detail_r_md7x_00_004900 := "MD7X-00-004900: Not_a_Finding" if {
	r_md7x_00_004900
}

finding_r_md7x_00_004900 := {
	"vuln_id": "V-265925",
	"stig_id": "MD7X-00-004900",
	"severity": "CAT II",
	"rule_title": "MongoDB must maintain the authenticity of communications sessions by guarding against man-in-the-middle attacks that guess at Session ID values.",
	"check_type": "machine",
	"status": status_r_md7x_00_004900,
	"detail": detail_r_md7x_00_004900,
}

status_r_md7x_00_004900 := "Not_a_Finding" if r_md7x_00_004900

status_r_md7x_00_004900 := "Open" if not r_md7x_00_004900

# MD7X-00-005200 | V-265926 | CAT I | machine
missing_r_md7x_00_005200 := [concat(".", p) | some p in [["mongodb", "server_status", "encryptionAtRest"]]; not _collected(p)]

default r_md7x_00_005200 := false

r_md7x_00_005200 if {
	count(missing_r_md7x_00_005200) == 0
	input.mongodb.server_status.encryptionAtRest.encryptionEnabled == true
	input.mongodb.server_status.encryptionAtRest.encryptionCipherMode == "AES256-GCM"
	_nonempty(input.mongodb.server_status.encryptionAtRest.encryptionKeyId)
	input.mongodb.server_status.encryptionAtRest.encryptionKeyId != "local"
}

default detail_r_md7x_00_005200 := ""

detail_r_md7x_00_005200 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-005200", concat(", ", missing_r_md7x_00_005200)]) if {
	count(missing_r_md7x_00_005200) > 0
}

detail_r_md7x_00_005200 := "MD7X-00-005200: check failed — encryptionEnabled true, encryptionCipherMode AES256-GCM, encryptionKeyId from KMIP (not local)" if {
	count(missing_r_md7x_00_005200) == 0
	not r_md7x_00_005200
}

detail_r_md7x_00_005200 := "MD7X-00-005200: Not_a_Finding" if {
	r_md7x_00_005200
}

finding_r_md7x_00_005200 := {
	"vuln_id": "V-265926",
	"stig_id": "MD7X-00-005200",
	"severity": "CAT I",
	"rule_title": "MongoDB must protect the confidentiality and integrity of all information at rest.",
	"check_type": "machine",
	"status": status_r_md7x_00_005200,
	"detail": detail_r_md7x_00_005200,
}

status_r_md7x_00_005200 := "Not_a_Finding" if r_md7x_00_005200

status_r_md7x_00_005200 := "Open" if not r_md7x_00_005200

# MD7X-00-005400 | V-265927 | CAT II | attestation
missing_r_md7x_00_005400 := []

default r_md7x_00_005400 := false

r_md7x_00_005400 if {
	count(missing_r_md7x_00_005400) == 0
	input.attest.mongodb_production_data_transfer_controlled == true
}

default detail_r_md7x_00_005400 := ""

detail_r_md7x_00_005400 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-005400", concat(", ", missing_r_md7x_00_005400)]) if {
	count(missing_r_md7x_00_005400) > 0
}

detail_r_md7x_00_005400 := "MD7X-00-005400: not attested — input.attest.mongodb_production_data_transfer_controlled must be true (data movement complies with the data-transfer policy, no unprotected copies)" if {
	count(missing_r_md7x_00_005400) == 0
	not r_md7x_00_005400
}

detail_r_md7x_00_005400 := "MD7X-00-005400: Not_a_Finding" if {
	r_md7x_00_005400
}

finding_r_md7x_00_005400 := {
	"vuln_id": "V-265927",
	"stig_id": "MD7X-00-005400",
	"severity": "CAT II",
	"rule_title": "Database contents must be protected from unauthorized and unintended information transfer by enforcement of a data-transfer policy.",
	"check_type": "attestation",
	"status": status_r_md7x_00_005400,
	"detail": detail_r_md7x_00_005400,
}

status_r_md7x_00_005400 := "Not_a_Finding" if r_md7x_00_005400

status_r_md7x_00_005400 := "Open" if not r_md7x_00_005400

# MD7X-00-005500 | V-265928 | CAT II | machine
missing_r_md7x_00_005500 := [concat(".", p) | some p in [["mongodb", "files", "config"], ["mongodb", "files", "data_dir"], ["mongodb", "files", "data_dir_entries"], ["mongodb", "collection_status", "data_dir_entries"]]; not _collected(p)]

default r_md7x_00_005500 := false

r_md7x_00_005500 if {
	count(missing_r_md7x_00_005500) == 0
	_file_ok(input.mongodb.files.config, {"mongod"}, {"mongod"}, "600")
	_file_ok(input.mongodb.files.data_dir, {"mongod"}, {"mongod"}, "755")
	is_array(input.mongodb.files.data_dir_entries)
	every e in input.mongodb.files.data_dir_entries {
		_data_entry_ok(e)
	}
	input.mongodb.collection_status.data_dir_entries == "ok"
}

default detail_r_md7x_00_005500 := ""

detail_r_md7x_00_005500 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-005500", concat(", ", missing_r_md7x_00_005500)]) if {
	count(missing_r_md7x_00_005500) > 0
}

detail_r_md7x_00_005500 := "MD7X-00-005500: check failed — /etc/mongod.conf must be owned by mongod:mongod and no more permissive than 600; /var/lib/mongo must be owned by mongod:mongod and no more permissive than 755; every entry under the data directory mongod:mongod, files <= 600, sub-directories <= 700" if {
	count(missing_r_md7x_00_005500) == 0
	not r_md7x_00_005500
}

detail_r_md7x_00_005500 := "MD7X-00-005500: Not_a_Finding" if {
	r_md7x_00_005500
}

finding_r_md7x_00_005500 := {
	"vuln_id": "V-265928",
	"stig_id": "MD7X-00-005500",
	"severity": "CAT II",
	"rule_title": "MongoDB must prevent unauthorized and unintended information transfer via shared system resources.",
	"check_type": "machine",
	"status": status_r_md7x_00_005500,
	"detail": detail_r_md7x_00_005500,
}

status_r_md7x_00_005500 := "Not_a_Finding" if r_md7x_00_005500

status_r_md7x_00_005500 := "Open" if not r_md7x_00_005500

# MD7X-00-005700 | V-265929 | CAT II | machine
missing_r_md7x_00_005700 := [concat(".", p) | some p in [["mongodb", "where_js_rejected"]]; not _collected(p)]

default r_md7x_00_005700 := false

r_md7x_00_005700 if {
	count(missing_r_md7x_00_005700) == 0
	input.mongodb.where_js_rejected == true
}

default detail_r_md7x_00_005700 := ""

detail_r_md7x_00_005700 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-005700", concat(", ", missing_r_md7x_00_005700)]) if {
	count(missing_r_md7x_00_005700) > 0
}

detail_r_md7x_00_005700 := "MD7X-00-005700: check failed — a $where query must return an error (server-side JavaScript disabled)" if {
	count(missing_r_md7x_00_005700) == 0
	not r_md7x_00_005700
}

detail_r_md7x_00_005700 := "MD7X-00-005700: Not_a_Finding" if {
	r_md7x_00_005700
}

finding_r_md7x_00_005700 := {
	"vuln_id": "V-265929",
	"stig_id": "MD7X-00-005700",
	"severity": "CAT II",
	"rule_title": "MongoDB must check the validity of all data inputs except those specifically identified by the organization.",
	"check_type": "machine",
	"status": status_r_md7x_00_005700,
	"detail": detail_r_md7x_00_005700,
}

status_r_md7x_00_005700 := "Not_a_Finding" if r_md7x_00_005700

status_r_md7x_00_005700 := "Open" if not r_md7x_00_005700

# MD7X-00-005800 | V-265930 | CAT II | machine
missing_r_md7x_00_005800 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_005800 := false

r_md7x_00_005800 if {
	count(missing_r_md7x_00_005800) == 0
	_js_disabled
}

default detail_r_md7x_00_005800 := ""

detail_r_md7x_00_005800 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-005800", concat(", ", missing_r_md7x_00_005800)]) if {
	count(missing_r_md7x_00_005800) > 0
}

detail_r_md7x_00_005800 := "MD7X-00-005800: check failed — security.javascriptEnabled must be false" if {
	count(missing_r_md7x_00_005800) == 0
	not r_md7x_00_005800
}

detail_r_md7x_00_005800 := "MD7X-00-005800: Not_a_Finding" if {
	r_md7x_00_005800
}

finding_r_md7x_00_005800 := {
	"vuln_id": "V-265930",
	"stig_id": "MD7X-00-005800",
	"severity": "CAT II",
	"rule_title": "MongoDB and associated applications must reserve the use of dynamic code execution for situations that require it.",
	"check_type": "machine",
	"status": status_r_md7x_00_005800,
	"detail": detail_r_md7x_00_005800,
}

status_r_md7x_00_005800 := "Not_a_Finding" if r_md7x_00_005800

status_r_md7x_00_005800 := "Open" if not r_md7x_00_005800

# MD7X-00-006000 | V-265931 | CAT II | machine+attestation
missing_r_md7x_00_006000 := [concat(".", p) | some p in [["mongodb", "cmdline_opts"]]; not _collected(p)]

default r_md7x_00_006000 := false

r_md7x_00_006000 if {
	count(missing_r_md7x_00_006000) == 0
	_redact_on
	input.attest.mongodb_application_error_messages_minimal == true
}

default detail_r_md7x_00_006000 := ""

detail_r_md7x_00_006000 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-006000", concat(", ", missing_r_md7x_00_006000)]) if {
	count(missing_r_md7x_00_006000) > 0
}

detail_r_md7x_00_006000 := "MD7X-00-006000: check failed — getCmdLineOpts parsed.security.redactClientLogData must be true; input.attest.mongodb_application_error_messages_minimal must be true (custom application error messages reveal no PII, sensitive or structural data)" if {
	count(missing_r_md7x_00_006000) == 0
	not r_md7x_00_006000
}

detail_r_md7x_00_006000 := "MD7X-00-006000: Not_a_Finding" if {
	r_md7x_00_006000
}

finding_r_md7x_00_006000 := {
	"vuln_id": "V-265931",
	"stig_id": "MD7X-00-006000",
	"severity": "CAT II",
	"rule_title": "MongoDB must provide nonprivileged users with error messages that provide information necessary for corrective actions without revealing information that could be exploited by adversaries.",
	"check_type": "machine+attestation",
	"status": status_r_md7x_00_006000,
	"detail": detail_r_md7x_00_006000,
}

status_r_md7x_00_006000 := "Not_a_Finding" if r_md7x_00_006000

status_r_md7x_00_006000 := "Open" if not r_md7x_00_006000

# MD7X-00-006100 | V-265932 | CAT II | machine+attestation
missing_r_md7x_00_006100 := [concat(".", p) | some p in [["mongodb", "cmdline_opts"]]; not _collected(p)]

default r_md7x_00_006100 := false

r_md7x_00_006100 if {
	count(missing_r_md7x_00_006100) == 0
	_redact_on
	input.attest.mongodb_application_users_lack_getlog == true
}

default detail_r_md7x_00_006100 := ""

detail_r_md7x_00_006100 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-006100", concat(", ", missing_r_md7x_00_006100)]) if {
	count(missing_r_md7x_00_006100) > 0
}

detail_r_md7x_00_006100 := "MD7X-00-006100: check failed — getCmdLineOpts parsed.security.redactClientLogData must be true; input.attest.mongodb_application_users_lack_getlog must be true (no application user is permitted the getLog action on the cluster resource)" if {
	count(missing_r_md7x_00_006100) == 0
	not r_md7x_00_006100
}

detail_r_md7x_00_006100 := "MD7X-00-006100: Not_a_Finding" if {
	r_md7x_00_006100
}

finding_r_md7x_00_006100 := {
	"vuln_id": "V-265932",
	"stig_id": "MD7X-00-006100",
	"severity": "CAT II",
	"rule_title": "MongoDB must reveal detailed error messages only to the information system security officer (ISSO), information system security manager (ISSM), system administrator (SA), and database administrator (DBA).",
	"check_type": "machine+attestation",
	"status": status_r_md7x_00_006100,
	"detail": detail_r_md7x_00_006100,
}

status_r_md7x_00_006100 := "Not_a_Finding" if r_md7x_00_006100

status_r_md7x_00_006100 := "Open" if not r_md7x_00_006100

# MD7X-00-006200 | V-265933 | CAT II | attestation
missing_r_md7x_00_006200 := []

default r_md7x_00_006200 := false

r_md7x_00_006200 if {
	count(missing_r_md7x_00_006200) == 0
	input.attest.mongodb_session_termination_per_documentation == true
}

default detail_r_md7x_00_006200 := ""

detail_r_md7x_00_006200 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-006200", concat(", ", missing_r_md7x_00_006200)]) if {
	count(missing_r_md7x_00_006200) > 0
}

detail_r_md7x_00_006200 := "MD7X-00-006200: not attested — input.attest.mongodb_session_termination_per_documentation must be true (documented session-termination circumstances are met (or documented as not required))" if {
	count(missing_r_md7x_00_006200) == 0
	not r_md7x_00_006200
}

detail_r_md7x_00_006200 := "MD7X-00-006200: Not_a_Finding" if {
	r_md7x_00_006200
}

finding_r_md7x_00_006200 := {
	"vuln_id": "V-265933",
	"stig_id": "MD7X-00-006200",
	"severity": "CAT II",
	"rule_title": "The DBMS must automatically terminate a user session after organization-defined conditions or trigger events requiring session disconnect.",
	"check_type": "attestation",
	"status": status_r_md7x_00_006200,
	"detail": detail_r_md7x_00_006200,
}

status_r_md7x_00_006200 := "Not_a_Finding" if r_md7x_00_006200

status_r_md7x_00_006200 := "Open" if not r_md7x_00_006200

# MD7X-00-006400 | V-265934 | CAT II | attestation
missing_r_md7x_00_006400 := []

default r_md7x_00_006400 := false

r_md7x_00_006400 if {
	count(missing_r_md7x_00_006400) == 0
	input.attest.mongodb_security_labeling_implemented == true
}

default na_r_md7x_00_006400 := false

na_r_md7x_00_006400 if input.attest.mongodb_security_labeling_not_required == true

default detail_r_md7x_00_006400 := ""

detail_r_md7x_00_006400 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-006400", concat(", ", missing_r_md7x_00_006400)]) if {
	count(missing_r_md7x_00_006400) > 0
	not na_r_md7x_00_006400
}

detail_r_md7x_00_006400 := "MD7X-00-006400: not attested — input.attest.mongodb_security_labeling_implemented must be true (labeling role, labelled documents and $redact middleware per the labeling policy)" if {
	count(missing_r_md7x_00_006400) == 0
	not r_md7x_00_006400
	not na_r_md7x_00_006400
}

detail_r_md7x_00_006400 := "MD7X-00-006400: Not_a_Finding" if {
	r_md7x_00_006400
	not na_r_md7x_00_006400
}

detail_r_md7x_00_006400 := "MD7X-00-006400: Not_a_Finding — input.attest.mongodb_security_labeling_not_required (security labeling is not required)" if na_r_md7x_00_006400

finding_r_md7x_00_006400 := {
	"vuln_id": "V-265934",
	"stig_id": "MD7X-00-006400",
	"severity": "CAT II",
	"rule_title": "MongoDB must associate organization-defined types of security labels having organization-defined security label values with information in storage.",
	"check_type": "attestation",
	"status": status_r_md7x_00_006400,
	"detail": detail_r_md7x_00_006400,
}

status_r_md7x_00_006400 := "Not_a_Finding" if na_r_md7x_00_006400

status_r_md7x_00_006400 := "Not_a_Finding" if {
	not na_r_md7x_00_006400
	r_md7x_00_006400
}

status_r_md7x_00_006400 := "Open" if {
	not na_r_md7x_00_006400
	not r_md7x_00_006400
}

# MD7X-00-006700 | V-265935 | CAT II | machine
missing_r_md7x_00_006700 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_006700 := false

r_md7x_00_006700 if {
	count(missing_r_md7x_00_006700) == 0
	_authz_enabled
}

default detail_r_md7x_00_006700 := ""

detail_r_md7x_00_006700 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-006700", concat(", ", missing_r_md7x_00_006700)]) if {
	count(missing_r_md7x_00_006700) > 0
}

detail_r_md7x_00_006700 := "MD7X-00-006700: check failed — security.authorization must be \"enabled\"" if {
	count(missing_r_md7x_00_006700) == 0
	not r_md7x_00_006700
}

detail_r_md7x_00_006700 := "MD7X-00-006700: Not_a_Finding" if {
	r_md7x_00_006700
}

finding_r_md7x_00_006700 := {
	"vuln_id": "V-265935",
	"stig_id": "MD7X-00-006700",
	"severity": "CAT II",
	"rule_title": "MongoDB must enforce discretionary access control (DAC) policies, as defined by the data owner, over defined subjects and objects.",
	"check_type": "machine",
	"status": status_r_md7x_00_006700,
	"detail": detail_r_md7x_00_006700,
}

status_r_md7x_00_006700 := "Not_a_Finding" if r_md7x_00_006700

status_r_md7x_00_006700 := "Open" if not r_md7x_00_006700

# MD7X-00-006800 | V-265936 | CAT II | attestation
missing_r_md7x_00_006800 := []

default r_md7x_00_006800 := false

r_md7x_00_006800 if {
	count(missing_r_md7x_00_006800) == 0
	input.attest.mongodb_nonadmin_user_roles_per_documentation == true
}

default detail_r_md7x_00_006800 := ""

detail_r_md7x_00_006800 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-006800", concat(", ", missing_r_md7x_00_006800)]) if {
	count(missing_r_md7x_00_006800) > 0
}

detail_r_md7x_00_006800 := "MD7X-00-006800: not attested — input.attest.mongodb_nonadmin_user_roles_per_documentation must be true (no nonadministrative user holds a noncompliant role)" if {
	count(missing_r_md7x_00_006800) == 0
	not r_md7x_00_006800
}

detail_r_md7x_00_006800 := "MD7X-00-006800: Not_a_Finding" if {
	r_md7x_00_006800
}

finding_r_md7x_00_006800 := {
	"vuln_id": "V-265936",
	"stig_id": "MD7X-00-006800",
	"severity": "CAT II",
	"rule_title": "MongoDB must prevent nonprivileged users from executing privileged functions, to include disabling, circumventing, or altering implemented security safeguards/countermeasures.",
	"check_type": "attestation",
	"status": status_r_md7x_00_006800,
	"detail": detail_r_md7x_00_006800,
}

status_r_md7x_00_006800 := "Not_a_Finding" if r_md7x_00_006800

status_r_md7x_00_006800 := "Open" if not r_md7x_00_006800

# MD7X-00-007200 | V-265938 | CAT II | attestation
missing_r_md7x_00_007200 := []

default r_md7x_00_007200 := false

r_md7x_00_007200 if {
	count(missing_r_md7x_00_007200) == 0
	input.attest.mongodb_no_audit_storage_exhaustion_incidents == true
}

default detail_r_md7x_00_007200 := ""

detail_r_md7x_00_007200 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-007200", concat(", ", missing_r_md7x_00_007200)]) if {
	count(missing_r_md7x_00_007200) > 0
}

detail_r_md7x_00_007200 := "MD7X-00-007200: not attested — input.attest.mongodb_no_audit_storage_exhaustion_incidents must be true (no incident of the server running out of audit log space since the last allocation)" if {
	count(missing_r_md7x_00_007200) == 0
	not r_md7x_00_007200
}

detail_r_md7x_00_007200 := "MD7X-00-007200: Not_a_Finding" if {
	r_md7x_00_007200
}

finding_r_md7x_00_007200 := {
	"vuln_id": "V-265938",
	"stig_id": "MD7X-00-007200",
	"severity": "CAT II",
	"rule_title": "MongoDB must allocate audit record storage capacity in accordance with site audit record storage requirements.",
	"check_type": "attestation",
	"status": status_r_md7x_00_007200,
	"detail": detail_r_md7x_00_007200,
}

status_r_md7x_00_007200 := "Not_a_Finding" if r_md7x_00_007200

status_r_md7x_00_007200 := "Open" if not r_md7x_00_007200

# MD7X-00-007300 | V-265939 | CAT II | machine+attestation
missing_r_md7x_00_007300 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_007300 := false

r_md7x_00_007300 if {
	count(missing_r_md7x_00_007300) == 0
	_audit_dest_ok
	input.attest.mongodb_audit_volume_75_percent_alert == true
}

default detail_r_md7x_00_007300 := ""

detail_r_md7x_00_007300 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-007300", concat(", ", missing_r_md7x_00_007300)]) if {
	count(missing_r_md7x_00_007300) > 0
}

detail_r_md7x_00_007300 := "MD7X-00-007300: check failed — auditLog.destination must be \"file\" or \"syslog\"; input.attest.mongodb_audit_volume_75_percent_alert must be true (staff alerted when the audit log volume reaches 75 percent)" if {
	count(missing_r_md7x_00_007300) == 0
	not r_md7x_00_007300
}

detail_r_md7x_00_007300 := "MD7X-00-007300: Not_a_Finding" if {
	r_md7x_00_007300
}

finding_r_md7x_00_007300 := {
	"vuln_id": "V-265939",
	"stig_id": "MD7X-00-007300",
	"severity": "CAT II",
	"rule_title": "MongoDB must provide a warning to appropriate support staff when allocated audit record storage volume reaches 75 percent of maximum audit record storage capacity.",
	"check_type": "machine+attestation",
	"status": status_r_md7x_00_007300,
	"detail": detail_r_md7x_00_007300,
}

status_r_md7x_00_007300 := "Not_a_Finding" if r_md7x_00_007300

status_r_md7x_00_007300 := "Open" if not r_md7x_00_007300

# MD7X-00-007400 | V-265940 | CAT II | attestation
missing_r_md7x_00_007400 := []

default r_md7x_00_007400 := false

r_md7x_00_007400 if {
	count(missing_r_md7x_00_007400) == 0
	input.attest.mongodb_audit_volume_realtime_alert == true
}

default detail_r_md7x_00_007400 := ""

detail_r_md7x_00_007400 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-007400", concat(", ", missing_r_md7x_00_007400)]) if {
	count(missing_r_md7x_00_007400) > 0
}

detail_r_md7x_00_007400 := "MD7X-00-007400: not attested — input.attest.mongodb_audit_volume_realtime_alert must be true (real-time alert on the audit log volume's remaining capacity)" if {
	count(missing_r_md7x_00_007400) == 0
	not r_md7x_00_007400
}

detail_r_md7x_00_007400 := "MD7X-00-007400: Not_a_Finding" if {
	r_md7x_00_007400
}

finding_r_md7x_00_007400 := {
	"vuln_id": "V-265940",
	"stig_id": "MD7X-00-007400",
	"severity": "CAT II",
	"rule_title": "MongoDB must provide an immediate real-time alert to appropriate support staff of all audit log failures.",
	"check_type": "attestation",
	"status": status_r_md7x_00_007400,
	"detail": detail_r_md7x_00_007400,
}

status_r_md7x_00_007400 := "Not_a_Finding" if r_md7x_00_007400

status_r_md7x_00_007400 := "Open" if not r_md7x_00_007400

# MD7X-00-007700 | V-265941 | CAT II | machine+attestation
missing_r_md7x_00_007700 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_007700 := false

r_md7x_00_007700 if {
	count(missing_r_md7x_00_007700) == 0
	_js_disabled
	input.attest.mongodb_nonadmin_user_roles_per_documentation == true
}

default na_r_md7x_00_007700 := false

na_r_md7x_00_007700 if input.attest.mongodb_development_only_system == true

default detail_r_md7x_00_007700 := ""

detail_r_md7x_00_007700 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-007700", concat(", ", missing_r_md7x_00_007700)]) if {
	count(missing_r_md7x_00_007700) > 0
	not na_r_md7x_00_007700
}

detail_r_md7x_00_007700 := "MD7X-00-007700: check failed — security.javascriptEnabled must be false; input.attest.mongodb_nonadmin_user_roles_per_documentation must be true (no user holds a role that is not allowed)" if {
	count(missing_r_md7x_00_007700) == 0
	not r_md7x_00_007700
	not na_r_md7x_00_007700
}

detail_r_md7x_00_007700 := "MD7X-00-007700: Not_a_Finding" if {
	r_md7x_00_007700
	not na_r_md7x_00_007700
}

detail_r_md7x_00_007700 := "MD7X-00-007700: Not_a_Finding — input.attest.mongodb_development_only_system (MongoDB supports only development, experimentation or developer-level testing)" if na_r_md7x_00_007700

finding_r_md7x_00_007700 := {
	"vuln_id": "V-265941",
	"stig_id": "MD7X-00-007700",
	"severity": "CAT II",
	"rule_title": "MongoDB must prohibit user installation of logic modules (stored procedures, functions, triggers, views, etc.) without explicit privileged status.",
	"check_type": "machine+attestation",
	"status": status_r_md7x_00_007700,
	"detail": detail_r_md7x_00_007700,
}

status_r_md7x_00_007700 := "Not_a_Finding" if na_r_md7x_00_007700

status_r_md7x_00_007700 := "Not_a_Finding" if {
	not na_r_md7x_00_007700
	r_md7x_00_007700
}

status_r_md7x_00_007700 := "Open" if {
	not na_r_md7x_00_007700
	not r_md7x_00_007700
}

# MD7X-00-007800 | V-265942 | CAT II | attestation
missing_r_md7x_00_007800 := []

default r_md7x_00_007800 := false

r_md7x_00_007800 if {
	count(missing_r_md7x_00_007800) == 0
	input.attest.mongodb_rbac_denial_test_passed == true
}

default detail_r_md7x_00_007800 := ""

detail_r_md7x_00_007800 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-007800", concat(", ", missing_r_md7x_00_007800)]) if {
	count(missing_r_md7x_00_007800) > 0
}

detail_r_md7x_00_007800 := "MD7X-00-007800: not attested — input.attest.mongodb_rbac_denial_test_passed must be true (a read-only test user's write attempt failed)" if {
	count(missing_r_md7x_00_007800) == 0
	not r_md7x_00_007800
}

detail_r_md7x_00_007800 := "MD7X-00-007800: Not_a_Finding" if {
	r_md7x_00_007800
}

finding_r_md7x_00_007800 := {
	"vuln_id": "V-265942",
	"stig_id": "MD7X-00-007800",
	"severity": "CAT II",
	"rule_title": "MongoDB must enforce access restrictions associated with changes to the configuration of MongoDB or database(s).",
	"check_type": "attestation",
	"status": status_r_md7x_00_007800,
	"detail": detail_r_md7x_00_007800,
}

status_r_md7x_00_007800 := "Not_a_Finding" if r_md7x_00_007800

status_r_md7x_00_007800 := "Open" if not r_md7x_00_007800

# MD7X-00-008000 | V-265943 | CAT II | attestation
missing_r_md7x_00_008000 := []

default r_md7x_00_008000 := false

r_md7x_00_008000 if {
	count(missing_r_md7x_00_008000) == 0
	input.attest.mongodb_ppsm_prohibited_protocols_disabled == true
}

default detail_r_md7x_00_008000 := ""

detail_r_md7x_00_008000 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-008000", concat(", ", missing_r_md7x_00_008000)]) if {
	count(missing_r_md7x_00_008000) > 0
}

detail_r_md7x_00_008000 := "MD7X-00-008000: not attested — input.attest.mongodb_ppsm_prohibited_protocols_disabled must be true (no PPSM-prohibited protocol is enabled)" if {
	count(missing_r_md7x_00_008000) == 0
	not r_md7x_00_008000
}

detail_r_md7x_00_008000 := "MD7X-00-008000: Not_a_Finding" if {
	r_md7x_00_008000
}

finding_r_md7x_00_008000 := {
	"vuln_id": "V-265943",
	"stig_id": "MD7X-00-008000",
	"severity": "CAT II",
	"rule_title": "The DBMS must disable network functions, ports, protocols, and services deemed by the organization to be nonsecure, in accord with the Ports, Protocols, and Services Management (PPSM) guidance.",
	"check_type": "attestation",
	"status": status_r_md7x_00_008000,
	"detail": detail_r_md7x_00_008000,
}

status_r_md7x_00_008000 := "Not_a_Finding" if r_md7x_00_008000

status_r_md7x_00_008000 := "Open" if not r_md7x_00_008000

# MD7X-00-008300 | V-265945 | CAT I | machine
missing_r_md7x_00_008300 := [concat(".", p) | some p in [["mongodb", "cmdline_opts"]]; not _collected(p)]

default r_md7x_00_008300 := false

r_md7x_00_008300 if {
	count(missing_r_md7x_00_008300) == 0
	input.mongodb.cmdline_opts.net.tls.FIPSMode == true
}

default na_r_md7x_00_008300 := false

na_r_md7x_00_008300 if input.attest.mongodb_deployed_unclassified == true

default detail_r_md7x_00_008300 := ""

detail_r_md7x_00_008300 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-008300", concat(", ", missing_r_md7x_00_008300)]) if {
	count(missing_r_md7x_00_008300) > 0
	not na_r_md7x_00_008300
}

detail_r_md7x_00_008300 := "MD7X-00-008300: check failed — getCmdLineOpts parsed.net.tls.FIPSMode must be true" if {
	count(missing_r_md7x_00_008300) == 0
	not r_md7x_00_008300
	not na_r_md7x_00_008300
}

detail_r_md7x_00_008300 := "MD7X-00-008300: Not_a_Finding" if {
	r_md7x_00_008300
	not na_r_md7x_00_008300
}

detail_r_md7x_00_008300 := "MD7X-00-008300: Not_a_Finding — input.attest.mongodb_deployed_unclassified (MongoDB is deployed in an unclassified environment)" if na_r_md7x_00_008300

finding_r_md7x_00_008300 := {
	"vuln_id": "V-265945",
	"stig_id": "MD7X-00-008300",
	"severity": "CAT I",
	"rule_title": "MongoDB must use NSA-approved cryptography to protect classified information in accordance with the data owner's requirements.",
	"check_type": "machine",
	"status": status_r_md7x_00_008300,
	"detail": detail_r_md7x_00_008300,
}

status_r_md7x_00_008300 := "Not_a_Finding" if na_r_md7x_00_008300

status_r_md7x_00_008300 := "Not_a_Finding" if {
	not na_r_md7x_00_008300
	r_md7x_00_008300
}

status_r_md7x_00_008300 := "Open" if {
	not na_r_md7x_00_008300
	not r_md7x_00_008300
}

# MD7X-00-008400 | V-265946 | CAT II | attestation
missing_r_md7x_00_008400 := []

default r_md7x_00_008400 := false

r_md7x_00_008400 if {
	count(missing_r_md7x_00_008400) == 0
	input.attest.mongodb_certificates_issued_by_dod_approved_ca == true
}

default detail_r_md7x_00_008400 := ""

detail_r_md7x_00_008400 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-008400", concat(", ", missing_r_md7x_00_008400)]) if {
	count(missing_r_md7x_00_008400) > 0
}

detail_r_md7x_00_008400 := "MD7X-00-008400: not attested — input.attest.mongodb_certificates_issued_by_dod_approved_ca must be true (every certificate in net.tls and security.kmip is issued by a DOD-approved CA)" if {
	count(missing_r_md7x_00_008400) == 0
	not r_md7x_00_008400
}

detail_r_md7x_00_008400 := "MD7X-00-008400: Not_a_Finding" if {
	r_md7x_00_008400
}

finding_r_md7x_00_008400 := {
	"vuln_id": "V-265946",
	"stig_id": "MD7X-00-008400",
	"severity": "CAT II",
	"rule_title": "MongoDB must only accept end entity certificates issued by DOD PKI or DOD-approved PKI Certification Authorities (CAs) for the establishment of all encrypted sessions.",
	"check_type": "attestation",
	"status": status_r_md7x_00_008400,
	"detail": detail_r_md7x_00_008400,
}

status_r_md7x_00_008400 := "Not_a_Finding" if r_md7x_00_008400

status_r_md7x_00_008400 := "Open" if not r_md7x_00_008400

# MD7X-00-008500 | V-265947 | CAT I | machine+attestation
missing_r_md7x_00_008500 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_008500 := false

r_md7x_00_008500 if {
	count(missing_r_md7x_00_008500) == 0
	input.attest.mongodb_at_rest_encryption_method_documented == true
	is_object(input.mongodb.config.security.kmip)
	_nonempty(input.mongodb.config.security.kmip.serverName)
	_int(input.mongodb.config.security.kmip.port) > 0
	_nonempty(input.mongodb.config.security.kmip.serverCAFile)
	_kmip_client_cert
}

r_md7x_00_008500 if {
	count(missing_r_md7x_00_008500) == 0
	input.attest.mongodb_at_rest_encryption_method_documented == true
	input.attest.mongodb_at_rest_encryption_outside_mongodb == true
}

default na_r_md7x_00_008500 := false

na_r_md7x_00_008500 if input.attest.mongodb_no_data_requiring_at_rest_protection == true

default detail_r_md7x_00_008500 := ""

detail_r_md7x_00_008500 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-008500", concat(", ", missing_r_md7x_00_008500)]) if {
	count(missing_r_md7x_00_008500) > 0
	not na_r_md7x_00_008500
}

detail_r_md7x_00_008500 := "MD7X-00-008500: check failed — input.attest.mongodb_at_rest_encryption_method_documented must be true (the at-rest encryption method is documented); native encryption: security.kmip serverName, port, serverCAFile and a client certificate" if {
	count(missing_r_md7x_00_008500) == 0
	not r_md7x_00_008500
	not na_r_md7x_00_008500
}

detail_r_md7x_00_008500 := "MD7X-00-008500: Not_a_Finding" if {
	r_md7x_00_008500
	not na_r_md7x_00_008500
}

detail_r_md7x_00_008500 := "MD7X-00-008500: Not_a_Finding — input.attest.mongodb_no_data_requiring_at_rest_protection (no PII, classified or organization-designated data requires encryption at rest)" if na_r_md7x_00_008500

finding_r_md7x_00_008500 := {
	"vuln_id": "V-265947",
	"stig_id": "MD7X-00-008500",
	"severity": "CAT I",
	"rule_title": "MongoDB must implement cryptographic mechanisms to prevent unauthorized modification of organization-defined information at rest (to include, at a minimum, PII and classified information) on organization-defined informat",
	"check_type": "machine+attestation",
	"status": status_r_md7x_00_008500,
	"detail": detail_r_md7x_00_008500,
}

status_r_md7x_00_008500 := "Not_a_Finding" if na_r_md7x_00_008500

status_r_md7x_00_008500 := "Not_a_Finding" if {
	not na_r_md7x_00_008500
	r_md7x_00_008500
}

status_r_md7x_00_008500 := "Open" if {
	not na_r_md7x_00_008500
	not r_md7x_00_008500
}

# MD7X-00-008800 | V-265948 | CAT II | machine
missing_r_md7x_00_008800 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_008800 := false

r_md7x_00_008800 if {
	count(missing_r_md7x_00_008800) == 0
	_require_tls
}

default na_r_md7x_00_008800 := false

na_r_md7x_00_008800 if input.attest.mongodb_no_strict_transmission_integrity_requirement == true

default detail_r_md7x_00_008800 := ""

detail_r_md7x_00_008800 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-008800", concat(", ", missing_r_md7x_00_008800)]) if {
	count(missing_r_md7x_00_008800) > 0
	not na_r_md7x_00_008800
}

detail_r_md7x_00_008800 := "MD7X-00-008800: check failed — net.tls.mode must be \"requireTLS\"" if {
	count(missing_r_md7x_00_008800) == 0
	not r_md7x_00_008800
	not na_r_md7x_00_008800
}

detail_r_md7x_00_008800 := "MD7X-00-008800: Not_a_Finding" if {
	r_md7x_00_008800
	not na_r_md7x_00_008800
}

detail_r_md7x_00_008800 := "MD7X-00-008800: Not_a_Finding — input.attest.mongodb_no_strict_transmission_integrity_requirement (the data owner has no strict transmission confidentiality/integrity requirement)" if na_r_md7x_00_008800

finding_r_md7x_00_008800 := {
	"vuln_id": "V-265948",
	"stig_id": "MD7X-00-008800",
	"severity": "CAT II",
	"rule_title": "MongoDB must maintain the confidentiality and integrity of information during preparation for transmission.",
	"check_type": "machine",
	"status": status_r_md7x_00_008800,
	"detail": detail_r_md7x_00_008800,
}

status_r_md7x_00_008800 := "Not_a_Finding" if na_r_md7x_00_008800

status_r_md7x_00_008800 := "Not_a_Finding" if {
	not na_r_md7x_00_008800
	r_md7x_00_008800
}

status_r_md7x_00_008800 := "Open" if {
	not na_r_md7x_00_008800
	not r_md7x_00_008800
}

# MD7X-00-008900 | V-265949 | CAT II | machine
missing_r_md7x_00_008900 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_008900 := false

r_md7x_00_008900 if {
	count(missing_r_md7x_00_008900) == 0
	_require_tls
}

default na_r_md7x_00_008900 := false

na_r_md7x_00_008900 if input.attest.mongodb_no_strict_transmission_integrity_requirement == true

default detail_r_md7x_00_008900 := ""

detail_r_md7x_00_008900 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-008900", concat(", ", missing_r_md7x_00_008900)]) if {
	count(missing_r_md7x_00_008900) > 0
	not na_r_md7x_00_008900
}

detail_r_md7x_00_008900 := "MD7X-00-008900: check failed — net.tls.mode must be \"requireTLS\"" if {
	count(missing_r_md7x_00_008900) == 0
	not r_md7x_00_008900
	not na_r_md7x_00_008900
}

detail_r_md7x_00_008900 := "MD7X-00-008900: Not_a_Finding" if {
	r_md7x_00_008900
	not na_r_md7x_00_008900
}

detail_r_md7x_00_008900 := "MD7X-00-008900: Not_a_Finding — input.attest.mongodb_no_strict_transmission_integrity_requirement (the data owner has no strict transmission confidentiality/integrity requirement)" if na_r_md7x_00_008900

finding_r_md7x_00_008900 := {
	"vuln_id": "V-265949",
	"stig_id": "MD7X-00-008900",
	"severity": "CAT II",
	"rule_title": "MongoDB must maintain the confidentiality and integrity of information during reception.",
	"check_type": "machine",
	"status": status_r_md7x_00_008900,
	"detail": detail_r_md7x_00_008900,
}

status_r_md7x_00_008900 := "Not_a_Finding" if na_r_md7x_00_008900

status_r_md7x_00_008900 := "Not_a_Finding" if {
	not na_r_md7x_00_008900
	r_md7x_00_008900
}

status_r_md7x_00_008900 := "Open" if {
	not na_r_md7x_00_008900
	not r_md7x_00_008900
}

# MD7X-00-009000 | V-265950 | CAT II | attestation
missing_r_md7x_00_009000 := []

default r_md7x_00_009000 := false

r_md7x_00_009000 if {
	count(missing_r_md7x_00_009000) == 0
	input.attest.mongodb_collection_validators_match_application_requirements == true
}

default na_r_md7x_00_009000 := false

na_r_md7x_00_009000 if input.attest.mongodb_no_collection_schema_validation_requirement == true

default detail_r_md7x_00_009000 := ""

detail_r_md7x_00_009000 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-009000", concat(", ", missing_r_md7x_00_009000)]) if {
	count(missing_r_md7x_00_009000) > 0
	not na_r_md7x_00_009000
}

detail_r_md7x_00_009000 := "MD7X-00-009000: not attested — input.attest.mongodb_collection_validators_match_application_requirements must be true (required collections carry validators for the required fields and types)" if {
	count(missing_r_md7x_00_009000) == 0
	not r_md7x_00_009000
	not na_r_md7x_00_009000
}

detail_r_md7x_00_009000 := "MD7X-00-009000: Not_a_Finding" if {
	r_md7x_00_009000
	not na_r_md7x_00_009000
}

detail_r_md7x_00_009000 := "MD7X-00-009000: Not_a_Finding — input.attest.mongodb_no_collection_schema_validation_requirement (no collection-level schema validation is required)" if na_r_md7x_00_009000

finding_r_md7x_00_009000 := {
	"vuln_id": "V-265950",
	"stig_id": "MD7X-00-009000",
	"severity": "CAT II",
	"rule_title": "When invalid inputs are received, MongoDB must behave in a predictable and documented manner that reflects organizational and system objectives.",
	"check_type": "attestation",
	"status": status_r_md7x_00_009000,
	"detail": detail_r_md7x_00_009000,
}

status_r_md7x_00_009000 := "Not_a_Finding" if na_r_md7x_00_009000

status_r_md7x_00_009000 := "Not_a_Finding" if {
	not na_r_md7x_00_009000
	r_md7x_00_009000
}

status_r_md7x_00_009000 := "Open" if {
	not na_r_md7x_00_009000
	not r_md7x_00_009000
}

# MD7X-00-009100 | V-265951 | CAT II | machine
missing_r_md7x_00_009100 := [concat(".", p) | some p in [["mongodb", "package", "installed_via_package_manager"]]; not _collected(p)]

default r_md7x_00_009100 := false

r_md7x_00_009100 if {
	count(missing_r_md7x_00_009100) == 0
	input.mongodb.package.installed_via_package_manager == true
}

default detail_r_md7x_00_009100 := ""

detail_r_md7x_00_009100 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-009100", concat(", ", missing_r_md7x_00_009100)]) if {
	count(missing_r_md7x_00_009100) > 0
}

detail_r_md7x_00_009100 := "MD7X-00-009100: check failed — mongodb-enterprise-server must be installed with the package manager" if {
	count(missing_r_md7x_00_009100) == 0
	not r_md7x_00_009100
}

detail_r_md7x_00_009100 := "MD7X-00-009100: Not_a_Finding" if {
	r_md7x_00_009100
}

finding_r_md7x_00_009100 := {
	"vuln_id": "V-265951",
	"stig_id": "MD7X-00-009100",
	"severity": "CAT II",
	"rule_title": "When updates are applied to MongoDB software, any software components that have been replaced or made unnecessary must be removed.",
	"check_type": "machine",
	"status": status_r_md7x_00_009100,
	"detail": detail_r_md7x_00_009100,
}

status_r_md7x_00_009100 := "Not_a_Finding" if r_md7x_00_009100

status_r_md7x_00_009100 := "Open" if not r_md7x_00_009100

# MD7X-00-009200 | V-265972 | CAT II | attestation
missing_r_md7x_00_009200 := []

default r_md7x_00_009200 := false

r_md7x_00_009200 if {
	count(missing_r_md7x_00_009200) == 0
	input.attest.mongodb_security_updates_within_policy == true
}

default detail_r_md7x_00_009200 := ""

detail_r_md7x_00_009200 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-009200", concat(", ", missing_r_md7x_00_009200)]) if {
	count(missing_r_md7x_00_009200) > 0
}

detail_r_md7x_00_009200 := "MD7X-00-009200: not attested — input.attest.mongodb_security_updates_within_policy must be true (updated to the required release within the policy's time frame)" if {
	count(missing_r_md7x_00_009200) == 0
	not r_md7x_00_009200
}

detail_r_md7x_00_009200 := "MD7X-00-009200: Not_a_Finding" if {
	r_md7x_00_009200
}

finding_r_md7x_00_009200 := {
	"vuln_id": "V-265972",
	"stig_id": "MD7X-00-009200",
	"severity": "CAT II",
	"rule_title": "Security-relevant software updates to MongoDB must be installed within the time period directed by an authoritative source (e.g., IAVM, CTOs, DTMs, and STIGs).",
	"check_type": "attestation",
	"status": status_r_md7x_00_009200,
	"detail": detail_r_md7x_00_009200,
}

status_r_md7x_00_009200 := "Not_a_Finding" if r_md7x_00_009200

status_r_md7x_00_009200 := "Open" if not r_md7x_00_009200

# MD7X-00-009300 | V-265952 | CAT I | attestation
missing_r_md7x_00_009300 := []

default r_md7x_00_009300 := false

r_md7x_00_009300 if {
	count(missing_r_md7x_00_009300) == 0
	input.attest.mongodb_version_not_end_of_life == true
}

default detail_r_md7x_00_009300 := ""

detail_r_md7x_00_009300 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-009300", concat(", ", missing_r_md7x_00_009300)]) if {
	count(missing_r_md7x_00_009300) > 0
}

detail_r_md7x_00_009300 := "MD7X-00-009300: not attested — input.attest.mongodb_version_not_end_of_life must be true (the running db version has not reached its End of Life Date)" if {
	count(missing_r_md7x_00_009300) == 0
	not r_md7x_00_009300
}

detail_r_md7x_00_009300 := "MD7X-00-009300: Not_a_Finding" if {
	r_md7x_00_009300
}

finding_r_md7x_00_009300 := {
	"vuln_id": "V-265952",
	"stig_id": "MD7X-00-009300",
	"severity": "CAT I",
	"rule_title": "MongoDB products must be a supported version.",
	"check_type": "attestation",
	"status": status_r_md7x_00_009300,
	"detail": detail_r_md7x_00_009300,
}

status_r_md7x_00_009300 := "Not_a_Finding" if r_md7x_00_009300

status_r_md7x_00_009300 := "Open" if not r_md7x_00_009300

# MD7X-00-012400 | V-265953 | CAT II | machine+attestation
missing_r_md7x_00_012400 := [concat(".", p) | some p in [["mongodb", "config"]]; not _collected(p)]

default r_md7x_00_012400 := false

r_md7x_00_012400 if {
	count(missing_r_md7x_00_012400) == 0
	_audit_dest_ok
	input.attest.mongodb_audit_offloaded_to_central_log_management == true
}

default detail_r_md7x_00_012400 := ""

detail_r_md7x_00_012400 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-012400", concat(", ", missing_r_md7x_00_012400)]) if {
	count(missing_r_md7x_00_012400) > 0
}

detail_r_md7x_00_012400 := "MD7X-00-012400: check failed — auditLog.destination must be \"file\" or \"syslog\"; input.attest.mongodb_audit_offloaded_to_central_log_management must be true (the audit destination is the intended central log facility)" if {
	count(missing_r_md7x_00_012400) == 0
	not r_md7x_00_012400
}

detail_r_md7x_00_012400 := "MD7X-00-012400: Not_a_Finding" if {
	r_md7x_00_012400
}

finding_r_md7x_00_012400 := {
	"vuln_id": "V-265953",
	"stig_id": "MD7X-00-012400",
	"severity": "CAT II",
	"rule_title": "MongoDB must off-load audit data to a separate log management facility; this must be continuous and in near real time for systems with a network connection to the storage facility and weekly or more often for standalone ",
	"check_type": "machine+attestation",
	"status": status_r_md7x_00_012400,
	"detail": detail_r_md7x_00_012400,
}

status_r_md7x_00_012400 := "Not_a_Finding" if r_md7x_00_012400

status_r_md7x_00_012400 := "Open" if not r_md7x_00_012400

# MD7X-00-012500 | V-265954 | CAT II | attestation
missing_r_md7x_00_012500 := []

default r_md7x_00_012500 := false

r_md7x_00_012500 if {
	count(missing_r_md7x_00_012500) == 0
	input.attest.mongodb_configured_per_dod_guidance == true
}

default detail_r_md7x_00_012500 := ""

detail_r_md7x_00_012500 := sprintf("%s: evidence missing — %s not collected", ["MD7X-00-012500", concat(", ", missing_r_md7x_00_012500)]) if {
	count(missing_r_md7x_00_012500) > 0
}

detail_r_md7x_00_012500 := "MD7X-00-012500: not attested — input.attest.mongodb_configured_per_dod_guidance must be true (configured per DOD STIGs, NSA guides, CTOs, DTMs and IAVMs)" if {
	count(missing_r_md7x_00_012500) == 0
	not r_md7x_00_012500
}

detail_r_md7x_00_012500 := "MD7X-00-012500: Not_a_Finding" if {
	r_md7x_00_012500
}

finding_r_md7x_00_012500 := {
	"vuln_id": "V-265954",
	"stig_id": "MD7X-00-012500",
	"severity": "CAT II",
	"rule_title": "MongoDB must be configured in accordance with the security configuration settings based on DOD security configuration and implementation guidance, including STIGs, NSA configuration guides, CTOs, DTMs, and IAVMs.",
	"check_type": "attestation",
	"status": status_r_md7x_00_012500,
	"detail": detail_r_md7x_00_012500,
}

status_r_md7x_00_012500 := "Not_a_Finding" if r_md7x_00_012500

status_r_md7x_00_012500 := "Open" if not r_md7x_00_012500

# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──
# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule
# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.

_unreadable contains "mongodb.admin_db_users[].roles[].role" if {
	some v1 in input.mongodb.admin_db_users
	some v2 in v1.roles
	trim_space(v2.role) == ""
}

_unreadable contains "mongodb.approved_admin_client_sources[]" if {
	some v1 in input.mongodb.approved_admin_client_sources
	not type_name(v1) in {"string"}
}

_unreadable contains "mongodb.approved_admin_client_sources[]" if {
	some v1 in input.mongodb.approved_admin_client_sources
	trim_space(v1) == ""
}

_unreadable contains "mongodb.cmdline_opts" if {
	v := input.mongodb.cmdline_opts
	not type_name(v) in {"object"}
}

_unreadable contains "mongodb.cmdline_opts.net" if {
	v := input.mongodb.cmdline_opts.net
	not type_name(v) in {"object"}
}

_unreadable contains "mongodb.cmdline_opts.net.tls" if {
	v := input.mongodb.cmdline_opts.net.tls
	not type_name(v) in {"object"}
}

_unreadable contains "mongodb.cmdline_opts.net.tls.FIPSMode" if {
	v := input.mongodb.cmdline_opts.net.tls.FIPSMode
	not type_name(v) in {"boolean"}
}

_unreadable contains "mongodb.config" if {
	v := input.mongodb.config
	not type_name(v) in {"object"}
}

_unreadable contains "mongodb.config.auditLog.destination" if {
	trim_space(input.mongodb.config.auditLog.destination) == ""
}

_unreadable contains "mongodb.config.net" if {
	v := input.mongodb.config.net
	not type_name(v) in {"object"}
}

_unreadable contains "mongodb.config.net.tls" if {
	v := input.mongodb.config.net.tls
	not type_name(v) in {"object"}
}

_unreadable contains "mongodb.config.net.tls.FIPSMode" if {
	v := input.mongodb.config.net.tls.FIPSMode
	not type_name(v) in {"boolean"}
}

_unreadable contains "mongodb.config.security.kmip.port" if {
	v := input.mongodb.config.security.kmip.port
	not type_name(v) in {"string"}
}

_unreadable contains "mongodb.config.security.ldap.servers" if {
	v := input.mongodb.config.security.ldap.servers
	not type_name(v) in {"number", "string"}
}

_unreadable contains "mongodb.custom_admin_roles" if {
	v := input.mongodb.custom_admin_roles
	not type_name(v) in {"array"}
}

_unreadable contains "mongodb.custom_admin_roles[]" if {
	some v1 in input.mongodb.custom_admin_roles
	not type_name(v1) in {"string"}
}

_unreadable contains "mongodb.custom_admin_roles[]" if {
	some v1 in input.mongodb.custom_admin_roles
	trim_space(v1) == ""
}

_unreadable contains "mongodb.files" if {
	v := input.mongodb.files
	not type_name(v) in {"object"}
}

# the rules that read each of those places
_readers := {
	"mongodb.admin_db_users[].roles[].role": {"MD7X-00-003350"},
	"mongodb.approved_admin_client_sources[]": {"MD7X-00-003350"},
	"mongodb.cmdline_opts": {"MD7X-00-004400", "MD7X-00-006000", "MD7X-00-006100", "MD7X-00-008300"},
	"mongodb.cmdline_opts.net": {"MD7X-00-004400", "MD7X-00-008300"},
	"mongodb.cmdline_opts.net.tls": {"MD7X-00-004400", "MD7X-00-008300"},
	"mongodb.cmdline_opts.net.tls.FIPSMode": {"MD7X-00-004400", "MD7X-00-008300"},
	"mongodb.config": {"MD7X-00-000150", "MD7X-00-000200", "MD7X-00-000400", "MD7X-00-002000", "MD7X-00-003200", "MD7X-00-003600", "MD7X-00-003800", "MD7X-00-003900", "MD7X-00-004200", "MD7X-00-004400", "MD7X-00-004900", "MD7X-00-005800", "MD7X-00-006700", "MD7X-00-007300", "MD7X-00-007700", "MD7X-00-008500", "MD7X-00-008800", "MD7X-00-008900", "MD7X-00-012400"},
	"mongodb.config.auditLog.destination": {"MD7X-00-000400", "MD7X-00-002000", "MD7X-00-007300", "MD7X-00-012400"},
	"mongodb.config.net": {"MD7X-00-000150", "MD7X-00-003900", "MD7X-00-004400", "MD7X-00-004900", "MD7X-00-008800", "MD7X-00-008900"},
	"mongodb.config.net.tls": {"MD7X-00-003900", "MD7X-00-004400", "MD7X-00-004900", "MD7X-00-008800", "MD7X-00-008900"},
	"mongodb.config.net.tls.FIPSMode": {"MD7X-00-004400"},
	"mongodb.config.security.kmip.port": {"MD7X-00-008500"},
	"mongodb.config.security.ldap.servers": {"MD7X-00-000200", "MD7X-00-004200"},
	"mongodb.custom_admin_roles": {"MD7X-00-003350"},
	"mongodb.custom_admin_roles[]": {"MD7X-00-003350"},
	"mongodb.files": {"MD7X-00-002000", "MD7X-00-002300", "MD7X-00-002700", "MD7X-00-004100", "MD7X-00-005500"},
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
		finding_r_md7x_00_000150,
		finding_r_md7x_00_000200,
		finding_r_md7x_00_000300,
		finding_r_md7x_00_000400,
		finding_r_md7x_00_002000,
		finding_r_md7x_00_002300,
		finding_r_md7x_00_002600,
		finding_r_md7x_00_002700,
		finding_r_md7x_00_002800,
		finding_r_md7x_00_002900,
		finding_r_md7x_00_003000,
		finding_r_md7x_00_003200,
		finding_r_md7x_00_003350,
		finding_r_md7x_00_003600,
		finding_r_md7x_00_003800,
		finding_r_md7x_00_003900,
		finding_r_md7x_00_004100,
		finding_r_md7x_00_004200,
		finding_r_md7x_00_004300,
		finding_r_md7x_00_004400,
		finding_r_md7x_00_004500,
		finding_r_md7x_00_004600,
		finding_r_md7x_00_004900,
		finding_r_md7x_00_005200,
		finding_r_md7x_00_005400,
		finding_r_md7x_00_005500,
		finding_r_md7x_00_005700,
		finding_r_md7x_00_005800,
		finding_r_md7x_00_006000,
		finding_r_md7x_00_006100,
		finding_r_md7x_00_006200,
		finding_r_md7x_00_006400,
		finding_r_md7x_00_006700,
		finding_r_md7x_00_006800,
		finding_r_md7x_00_007200,
		finding_r_md7x_00_007300,
		finding_r_md7x_00_007400,
		finding_r_md7x_00_007700,
		finding_r_md7x_00_007800,
		finding_r_md7x_00_008000,
		finding_r_md7x_00_008300,
		finding_r_md7x_00_008400,
		finding_r_md7x_00_008500,
		finding_r_md7x_00_008800,
		finding_r_md7x_00_008900,
		finding_r_md7x_00_009000,
		finding_r_md7x_00_009100,
		finding_r_md7x_00_009200,
		finding_r_md7x_00_009300,
		finding_r_md7x_00_012400,
		finding_r_md7x_00_012500,
	]
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
