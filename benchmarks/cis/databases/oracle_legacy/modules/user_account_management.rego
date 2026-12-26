# METADATA
# title: "CIS Oracle Database 19c Benchmark - Section 3 (deprecated: ids are not the benchmark's)"
# custom:
#   deprecated: true
#   superseded_by: cis.oracle_19c
#   class: security
#   framework: cis_databases
#   source: cis
#   domains: [database, oracle]
#   coverage:
#     checks: 37
#     cited: 8
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_oracle.user_account_management

# DEPRECATED (validation 2026-12-25, decision 3): the control ids and titles in this module are the module's own and
# do not follow the published benchmark, so they cannot be matched to it. Kept, unchanged in its ids, so that
# existing callers keep working. Replacement: benchmarks/cis/oracle/cis_oracle_19c.rego (CIS Oracle Database 19c Benchmark v2.0.0).
# Still called from the compliance repo (examples, docs or deployment), so it stays in the OSCAL export for now.

# CIS Oracle Database 19c Benchmark - Section 3
# User Account Management
# Validates Oracle user accounts, profiles, and authentication

import rego.v1

# fail-closed: these booleans are referenced by the report and must be false, not undefined, without facts
default default_profile_secure := false

# =============================================================================
# MAIN COMPLIANCE RULES
# =============================================================================

default compliant := false

compliant if {
	# fail-closed: no facts, no compliance
	count(_list("password_profiles")) > 0
	count(violations) == 0
}

violations := array.concat(
	array.concat(
		array.concat(
			[v | some v in default_account_violations],
			[v | some v in password_policy_violations],
		),
		array.concat(
			[v | some v in privilege_violations],
			[v | some v in account_lockout_violations],
		),
	),
	[v | some v in evidence_violations],
)

# =============================================================================
# EVIDENCE: a collection is a list of objects; anything else is reported, never iterated as nothing
# =============================================================================

# The whole input, or {} when there is none, so the report is defined on any input.
default _doc := {}

_doc := input if is_object(input)

# [input key, the section that reads it]
_collections := [
	["default_accounts", "3.1"],
	["all_accounts", "3.1"],
	# 3.5 (the ANONYMOUS account) is read from all_accounts as well: without it 3.5 was not looked at
	["all_accounts", "3.5"],
	["password_profiles", "3.2"],
	["privileged_accounts", "3.3"],
	["dba_users", "3.3"],
	["locked_accounts", "3.4"],
	["inactive_accounts", "3.4"],
]

# The rows of a collection: its objects when it is a list, nothing otherwise (the finding is below).
_list(key) := [row | some row in v; is_object(row)] if {
	v := object.get(_doc, key, null)
	is_array(v)
} else := []

evidence_violations contains violation if {
	some [key, id] in _collections
	v := object.get(_doc, key, null)
	v != null
	not is_array(v)
	violation := sprintf("CIS %s: evidence invalid — %s is not a list (got %s)", [id, key, type_name(v)])
}

evidence_violations contains violation if {
	some [key, id] in _collections
	some i, row in object.get(_doc, key, null)
	is_array(object.get(_doc, key, null))
	not is_object(row)
	violation := sprintf("CIS %s: evidence invalid — %s[%d] is not an object (got %s)", [id, key, i, type_name(row)])
}

# What a row of each collection must state for its recommendation to be judged. A row without it was read as an
# account that is not open, has no password or holds no role.
_row_fields := {
	"default_accounts": ["account_name", "status"],
	"all_accounts": ["account_name", "status"],
	"privileged_accounts": ["account_name", "account_status", "authentication_type"],
	"dba_users": ["account_name", "granted_role"],
	"locked_accounts": ["account_name", "lock_reason"],
	"inactive_accounts": ["account_name", "status"],
}

evidence_violations contains violation if {
	some [key, id] in _collections
	some i, row in object.get(_doc, key, null)
	is_object(row)
	some field in object.get(_row_fields, key, [])
	not _field_text(row, field)
	violation := sprintf("CIS %s: evidence missing — %s[%d].%s not collected", [id, key, i, field])
}

_field_text(row, field) if {
	is_string(row[field])
	trim_space(row[field]) != ""
}

# The two reuse limits decide together whether passwords may be reused, so one without the other cannot be judged.
evidence_violations contains violation if {
	some profile in _list("password_profiles")
	some [limit, other] in [["PASSWORD_REUSE_TIME", "PASSWORD_REUSE_MAX"], ["PASSWORD_REUSE_MAX", "PASSWORD_REUSE_TIME"]]
	object.get(profile, other, null) != null
	object.get(profile, limit, null) == null
	violation := sprintf("CIS 3.2: evidence missing — %s of profile '%s' not collected", [limit, object.get(profile, "profile_name", "not collected")])
}

# Every collection is required: a section whose rows were not collected cannot pass. An empty list is a
# collected answer (no locked accounts), except for password_profiles: a database always has DEFAULT.
evidence_violations contains violation if {
	some [key, id] in _collections
	object.get(_doc, key, null) == null
	violation := sprintf("CIS %s: evidence missing — %s not collected", [id, key])
}

evidence_violations contains "CIS 3.2: evidence missing — password_profiles not collected" if {
	object.get(_doc, "password_profiles", null) == []
}

evidence_violations contains "CIS 3.6: evidence missing — public_privileges not collected" if {
	object.get(_doc, "public_privileges", null) == null
}

evidence_violations contains "CIS 3.6: evidence missing — public_privileges.granted_privileges / dangerous_privileges not collected" if {
	is_object(object.get(_doc, "public_privileges", null))
	object.get(_doc, ["public_privileges", "granted_privileges"], null) == null
	object.get(_doc, ["public_privileges", "dangerous_privileges"], null) == null
}

evidence_violations contains violation if {
	v := object.get(_doc, "public_privileges", null)
	v != null
	not is_object(v)
	violation := sprintf("CIS 3.6: evidence invalid — public_privileges is not an object (got %s)", [type_name(v)])
}

# a list that is sent must be a list (null included: a sent null is not the list left out), and each of its entries
# names a privilege as the data dictionary prints it (DBA_SYS_PRIVS / DBA_TAB_PRIVS: upper case, "CREATE ANY TABLE"):
# null, {}, "" or another spelling could have been one of the dangerous privileges, which are compared exactly
evidence_violations contains violation if {
	some key in ["dangerous_privileges", "granted_privileges"]
	pp := object.get(_doc, "public_privileges", null)
	is_object(pp)
	key in object.keys(pp)
	not is_array(pp[key])
	violation := sprintf("CIS 3.6: evidence invalid — public_privileges.%s is not a list (got %s)", [key, type_name(pp[key])])
}

evidence_violations contains violation if {
	some key in ["dangerous_privileges", "granted_privileges"]
	some i, priv in _priv_list(key)
	not _privilege_name(priv)
	violation := sprintf("CIS 3.6: evidence invalid — public_privileges.%s[%d] is not a privilege name (got %s)", [key, i, json.marshal(priv)])
}

_named(v) if {
	is_string(v)
	trim_space(v) != ""
}

_privilege_name(v) if {
	is_string(v)
	regex.match(`^[A-Z][A-Z0-9_$#]*( [A-Z0-9_$#]+)*$`, v)
}

# SYSDBA through a password is a finding (CIS 3.3): an account with SYSDBA must state how it authenticates
evidence_violations contains violation if {
	some account in _list("all_accounts")
	account.sysdba_privilege == true
	not _named(object.get(account, "authentication_type", null))
	violation := sprintf("CIS 3.3: evidence missing — authentication_type of SYSDBA account '%s' not collected", [object.get(account, "account_name", "not collected")])
}

# A yes/no fact passes only as a boolean. "" for a boolean or an absent value (the plain finding), a note
# for a value of another type.
_bool_note(obj, field) := sprintf(" [evidence invalid: %s is not a boolean (got %s)]", [field, type_name(obj[field])]) if {
	object.get(obj, field, null) != null
	not is_boolean(obj[field])
} else := ""

# A profile limit Oracle reports as a number of days or attempts, UNLIMITED or DEFAULT.
_limit_ok(v) if is_number(v)

_limit_ok(v) if {
	is_string(v)
	regex.match(`^([0-9]+(\.[0-9]+)?|UNLIMITED|DEFAULT)$`, upper(v))
}

_required_limits := ["PASSWORD_LIFE_TIME", "PASSWORD_GRACE_TIME", "FAILED_LOGIN_ATTEMPTS"]

_checked_limits := ["PASSWORD_LIFE_TIME", "PASSWORD_GRACE_TIME", "FAILED_LOGIN_ATTEMPTS", "PASSWORD_LOCK_TIME", "PASSWORD_REUSE_TIME", "PASSWORD_REUSE_MAX"]

evidence_violations contains violation if {
	some profile in _list("password_profiles")
	some limit in _required_limits
	object.get(profile, limit, null) == null
	violation := sprintf("CIS 3.2: evidence missing — %s of profile '%s' not collected", [limit, object.get(profile, "profile_name", "not collected")])
}

evidence_violations contains violation if {
	some profile in _list("password_profiles")
	some limit in _checked_limits
	v := object.get(profile, limit, null)
	v != null
	not _limit_ok(v)
	violation := sprintf("CIS 3.2: evidence invalid — %s of profile '%s' is not a number, UNLIMITED or DEFAULT (got %s)", [limit, object.get(profile, "profile_name", "not collected"), json.marshal(v)])
}

evidence_violations contains violation if {
	some account in _list("all_accounts")
	object.get(account, "sysdba_privilege", null) == null
	violation := sprintf("CIS 3.3: evidence missing — sysdba_privilege of account '%s' not collected", [object.get(account, "account_name", "not collected")])
}

evidence_violations contains violation if {
	some account in _list("all_accounts")
	v := object.get(account, "sysdba_privilege", null)
	v != null
	not is_boolean(v)
	violation := sprintf("CIS 3.3: evidence invalid — sysdba_privilege of account '%s' is not a boolean (got %s)", [object.get(account, "account_name", "not collected"), type_name(v)])
}

# =============================================================================
# CIS 3.1 - DEFAULT ACCOUNTS
# =============================================================================

default_account_violations contains violation if {
	some account in _list("default_accounts")
	account.status == "OPEN"
	not account.account_name == "SYS"
	not account.account_name == "SYSTEM"
	violation := sprintf("CIS 3.1: Default account '%s' is OPEN (should be LOCKED or DROPPED)", [object.get(account, "account_name", "not collected")])
}

default_account_violations contains violation if {
	some account in _list("default_accounts")
	account.status == "OPEN"
	object.get(account, "password_changed", null) != true
	violation := sprintf("CIS 3.1: Default account '%s' has never changed password (CRITICAL: using default password)%s", [object.get(account, "account_name", "not collected"), _bool_note(account, "password_changed")])
}

# Common default accounts that should be locked/dropped
default_accounts_to_lock := [
	"ANONYMOUS",
	"APPQOSSYS",
	"CTXSYS",
	"DBSNMP",
	"DIP",
	"GSMADMIN_INTERNAL",
	"GSMCATUSER",
	"GSMUSER",
	"LBACSYS",
	"MDDATA",
	"MDSYS",
	"ORACLE_OCM",
	"OUTLN",
	"REMOTE_SCHEDULER_AGENT",
	"SI_INFORMTN_SCHEMA",
	"SPATIAL_CSW_ADMIN_USR",
	"SPATIAL_WFS_ADMIN_USR",
	"WMSYS",
	"XDB",
	"XS$NULL",
]

default_account_violations contains violation if {
	some default_account in default_accounts_to_lock
	some account in _list("all_accounts")
	account.account_name == default_account
	account.status == "OPEN"
	violation := sprintf("CIS 3.1: Default Oracle account '%s' is OPEN (should be LOCKED)", [default_account])
}

# =============================================================================
# CIS 3.2 - PASSWORD PROFILES
# =============================================================================

password_policy_violations contains violation if {
	some profile in _list("password_profiles")
	profile.profile_name == "DEFAULT"
	profile.PASSWORD_LIFE_TIME == "UNLIMITED"
	violation := "CIS 3.2: DEFAULT profile has PASSWORD_LIFE_TIME=UNLIMITED (passwords never expire)"
}

password_policy_violations contains violation if {
	some profile in _list("password_profiles")
	profile.PASSWORD_REUSE_TIME == "UNLIMITED"
	profile.PASSWORD_REUSE_MAX == "UNLIMITED"
	violation := sprintf("CIS 3.2: Profile '%s' allows unlimited password reuse", [object.get(profile, "profile_name", "not collected")])
}

default_unlimited_life(profile) if {
	profile.profile_name == "DEFAULT"
	profile.PASSWORD_LIFE_TIME == "UNLIMITED"
}

# A limit is exceeded when the value is UNLIMITED (to_number("UNLIMITED") is undefined,
# so a bare numeric comparison silently passed) or numerically above max.
exceeds(value, _) if upper(sprintf("%v", [value])) == "UNLIMITED"

exceeds(value, max) if to_number(sprintf("%v", [value])) > max

password_policy_violations contains violation if {
	some profile in _list("password_profiles")
	profile.PASSWORD_LIFE_TIME
	exceeds(profile.PASSWORD_LIFE_TIME, 90)
	not default_unlimited_life(profile) # reported by the DEFAULT-profile rule above
	not profile.profile_name == "DEFAULT" # DEFAULT + UNLIMITED has its own message above
	violation := sprintf("CIS 3.2: Profile '%s' has PASSWORD_LIFE_TIME=%s days (should be 90 or less)", [
		object.get(profile, "profile_name", "not collected"),
		profile.PASSWORD_LIFE_TIME,
	])
}

password_policy_violations contains violation if {
	some profile in _list("password_profiles")
	profile.PASSWORD_GRACE_TIME
	exceeds(profile.PASSWORD_GRACE_TIME, 5)
	violation := sprintf("CIS 3.2: Profile '%s' has PASSWORD_GRACE_TIME=%s days (should be 5 or less)", [
		object.get(profile, "profile_name", "not collected"),
		profile.PASSWORD_GRACE_TIME,
	])
}

password_policy_violations contains violation if {
	some profile in _list("password_profiles")
	profile.FAILED_LOGIN_ATTEMPTS
	exceeds(profile.FAILED_LOGIN_ATTEMPTS, 5)
	violation := sprintf("CIS 3.2: Profile '%s' has FAILED_LOGIN_ATTEMPTS=%s (should be 5 or less)", [
		object.get(profile, "profile_name", "not collected"),
		profile.FAILED_LOGIN_ATTEMPTS,
	])
}

password_policy_violations contains violation if {
	some profile in _list("password_profiles")
	profile.PASSWORD_LOCK_TIME
	to_number(profile.PASSWORD_LOCK_TIME) < 1
	profile.PASSWORD_LOCK_TIME != "UNLIMITED"
	violation := sprintf("CIS 3.2: Profile '%s' has PASSWORD_LOCK_TIME=%s (should be 1 day or UNLIMITED)", [
		object.get(profile, "profile_name", "not collected"),
		profile.PASSWORD_LOCK_TIME,
	])
}

# A profile passes only with a real (non-NULL) verify function
verify_function_set(profile) if {
	profile.PASSWORD_VERIFY_FUNCTION
	profile.PASSWORD_VERIFY_FUNCTION != "NULL"
}

password_policy_violations contains violation if {
	some profile in _list("password_profiles")
	not verify_function_set(profile)
	violation := sprintf("CIS 3.2: Profile '%s' has no password complexity function (PASSWORD_VERIFY_FUNCTION=NULL)", [object.get(profile, "profile_name", "not collected")])
}

# =============================================================================
# CIS 3.3 - PRIVILEGED ACCOUNTS
# =============================================================================

privilege_violations contains violation if {
	some account in _list("privileged_accounts")
	account.account_status == "OPEN"
	account.authentication_type == "PASSWORD"
	object.get(account, "password_recently_changed", null) != true
	violation := sprintf("CIS 3.3: Privileged account '%s' has old password (last changed: %s)%s", [
		object.get(account, "account_name", "not collected"),
		object.get(account, "password_last_changed", "not collected"),
		_bool_note(account, "password_recently_changed"),
	])
}

privilege_violations contains violation if {
	some account in _list("dba_users")
	not object.get(account, "account_name", null) in ["SYS", "SYSTEM"]
	account.granted_role == "DBA"
	violation := sprintf("CIS 3.3: Account '%s' has DBA role granted directly (should use custom roles)", [object.get(account, "account_name", "not collected")])
}

privilege_violations contains violation if {
	some account in _list("all_accounts")
	account.sysdba_privilege == true
	account.authentication_type == "PASSWORD"
	violation := sprintf("CIS 3.3: Account '%s' has SYSDBA using password authentication (should use OS or certificate auth)", [object.get(account, "account_name", "not collected")])
}

# =============================================================================
# CIS 3.4 - ACCOUNT LOCKOUT
# =============================================================================

account_lockout_violations contains violation if {
	some account in _list("locked_accounts")
	account.lock_reason == "FAILED_LOGIN_ATTEMPTS"
	is_number(account.locked_days)
	account.locked_days > 30
	violation := sprintf("CIS 3.4: Account '%s' has been locked for %d days (should be reviewed/dropped)", [
		object.get(account, "account_name", "not collected"),
		account.locked_days,
	])
}

account_lockout_violations contains violation if {
	some account in _list("locked_accounts")
	account.lock_reason == "FAILED_LOGIN_ATTEMPTS"
	not is_number(object.get(account, "locked_days", null))
	violation := sprintf("CIS 3.4: evidence missing — locked_days for account '%s' is not a number", [object.get(account, "account_name", "not collected")])
}

account_lockout_violations contains violation if {
	some account in _list("inactive_accounts")
	is_number(account.last_login_days)
	account.last_login_days > 90
	account.status == "OPEN"
	violation := sprintf("CIS 3.4: Account '%s' has not logged in for %d days (should be locked)", [
		object.get(account, "account_name", "not collected"),
		account.last_login_days,
	])
}

account_lockout_violations contains violation if {
	some account in _list("inactive_accounts")
	account.status == "OPEN"
	not is_number(object.get(account, "last_login_days", null))
	violation := sprintf("CIS 3.4: evidence missing — last_login_days for account '%s' is not a number", [object.get(account, "account_name", "not collected")])
}

# =============================================================================
# CIS 3.5 - ANONYMOUS ACCESS
# =============================================================================

privilege_violations contains violation if {
	some account in _list("all_accounts")
	account.account_name == "ANONYMOUS"
	account.status == "OPEN"
	violation := "CIS 3.5: ANONYMOUS account is OPEN (should be LOCKED - allows anonymous HTTP access)"
}

# =============================================================================
# CIS 3.6 - PUBLIC PRIVILEGES
# =============================================================================

privilege_violations contains violation if {
	some priv in _priv_list("dangerous_privileges")
	violation := sprintf("CIS 3.6: Dangerous privilege '%s' is granted to PUBLIC (should be revoked)", [priv])
}

_priv_list(key) := v if {
	v := object.get(_doc, ["public_privileges", key], null)
	is_array(v)
} else := []

dangerous_public_privileges := [
	"CREATE ANY TABLE",
	"CREATE ANY PROCEDURE",
	"DROP ANY TABLE",
	"EXECUTE ANY PROCEDURE",
	"SELECT ANY TABLE",
	"UPDATE ANY TABLE",
	"DELETE ANY TABLE",
]

privilege_violations contains violation if {
	some dangerous_priv in dangerous_public_privileges
	some granted_priv in _priv_list("granted_privileges")
	granted_priv == dangerous_priv
	violation := sprintf("CIS 3.6: CRITICAL: '%s' is granted to PUBLIC", [dangerous_priv])
}

# =============================================================================
# REPORTING
# =============================================================================

report := {
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"account_summary": {
		"total_accounts": count(_list("all_accounts")),
		"open_accounts": count([a | some a in _list("all_accounts"); a.status == "OPEN"]),
		"locked_accounts": count([a | some a in _list("all_accounts"); a.status == "LOCKED"]),
		"expired_accounts": count([a | some a in _list("all_accounts"); a.status == "EXPIRED"]),
		"default_accounts_open": count([a | some a in _list("default_accounts"); a.status == "OPEN"]),
		"privileged_accounts": count(_list("privileged_accounts")),
		"dba_users": count(_list("dba_users")),
		"inactive_accounts": count([a | some a in _list("inactive_accounts"); is_number(a.last_login_days); a.last_login_days > 90]),
	},
	"password_policy_status": {
		"default_profile_secure": default_profile_secure,
		"profiles_with_complexity": count([p | some p in _list("password_profiles"); p.PASSWORD_VERIFY_FUNCTION; p.PASSWORD_VERIFY_FUNCTION != "NULL"]),
		"profiles_total": count(_list("password_profiles")),
	},
	"risk_level": risk_level,
	"collection_timestamp": collection_timestamp,
}

# null when it was not sent, and when there is no input document at all: the report stays defined
default collection_timestamp := null

collection_timestamp := input.collection_timestamp

default_profile_secure if {
	some profile in _list("password_profiles")
	profile.profile_name == "DEFAULT"
	profile.PASSWORD_LIFE_TIME != "UNLIMITED"
	to_number(profile.PASSWORD_LIFE_TIME) <= 90
	to_number(profile.FAILED_LOGIN_ATTEMPTS) <= 5
}

risk_level := "critical" if {
	some account in _list("default_accounts")
	account.status == "OPEN"
	object.get(account, "password_changed", null) != true
} else := "critical" if {
	input.parameters.REMOTE_OS_AUTHENT != "FALSE"
} else := "critical" if {
	some account in _list("all_accounts")
	account.account_name == "ANONYMOUS"
	account.status == "OPEN"
} else := "high" if {
	count([a | some a in _list("default_accounts"); a.status == "OPEN"]) > 2
} else := "high" if {
	count(_priv_list("dangerous_privileges")) > 0
} else := "medium" if {
	count(violations) > 0
} else := "low"

# The entrypoint every module exposes (CONTRIBUTING.md): `report` above, unchanged, plus the control counts the
# product reads. One control is one recommendation id this module files findings under (every finding starts
# "CIS <id>:"); a control fails when a finding carries its id. total_violations stays the finding count: one
# recommendation can yield several findings. With no facts supplied every control fails, and a report that is not
# compliant never states zero failed controls.
_control_ids := {"3.1", "3.2", "3.3", "3.4", "3.5", "3.6"}

total_controls := count(_control_ids)

_failed_ids contains id if {
	some v in violations
	m := regex.find_all_string_submatch_n(`^CIS ([0-9.]+):`, v, 1)
	count(m) == 1
	id := m[0][1]
}

# A control is passed only when its own facts were collected and none of its findings fired: every control whose
# fact is absent has an evidence-missing finding under its own id (above), so the failed controls are the ids the
# findings carry. Until 2026-12-16 any non-empty input counted every control without a finding as passed, so
# {"x": 1} reported controls passed that had never been looked at.
default failed_controls := 0

failed_controls := max([count(_failed_ids & _control_ids), 1]) if not compliant

compliance_report := object.union(report, {
	"total_controls": total_controls,
	"failed_controls": failed_controls,
	"passed_controls": total_controls - failed_controls,
})
