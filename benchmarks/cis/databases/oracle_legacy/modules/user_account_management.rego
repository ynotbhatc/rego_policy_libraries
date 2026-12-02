# METADATA
# title: "CIS Oracle Database 19c Benchmark - Section 3"
# custom:
#   class: security
#   framework: cis_databases
#   source: cis
#   domains: [database, oracle]
#   coverage:
#     checks: 22
#     cited: 8
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: report
#     guard: self
#     as_of: v2.5.0
package cis_oracle.user_account_management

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
	input.password_profiles
	count(violations) == 0
}

violations := array.concat(
	array.concat(
		[v | some v in default_account_violations],
		[v | some v in password_policy_violations],
	),
	array.concat(
		[v | some v in privilege_violations],
		[v | some v in account_lockout_violations],
	),
)

# =============================================================================
# CIS 3.1 - DEFAULT ACCOUNTS
# =============================================================================

default_account_violations contains violation if {
	some account in input.default_accounts
	account.status == "OPEN"
	not account.account_name == "SYS"
	not account.account_name == "SYSTEM"
	violation := sprintf("CIS 3.1: Default account '%s' is OPEN (should be LOCKED or DROPPED)", [object.get(account, "account_name", "not collected")])
}

default_account_violations contains violation if {
	some account in input.default_accounts
	account.status == "OPEN"
	not account.password_changed
	violation := sprintf("CIS 3.1: Default account '%s' has never changed password (CRITICAL: using default password)", [object.get(account, "account_name", "not collected")])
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
	some account in input.all_accounts
	account.account_name == default_account
	account.status == "OPEN"
	violation := sprintf("CIS 3.1: Default Oracle account '%s' is OPEN (should be LOCKED)", [default_account])
}

# =============================================================================
# CIS 3.2 - PASSWORD PROFILES
# =============================================================================

password_policy_violations contains violation if {
	some profile in input.password_profiles
	profile.profile_name == "DEFAULT"
	profile.PASSWORD_LIFE_TIME == "UNLIMITED"
	violation := "CIS 3.2: DEFAULT profile has PASSWORD_LIFE_TIME=UNLIMITED (passwords never expire)"
}

password_policy_violations contains violation if {
	some profile in input.password_profiles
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
	some profile in input.password_profiles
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
	some profile in input.password_profiles
	profile.PASSWORD_GRACE_TIME
	exceeds(profile.PASSWORD_GRACE_TIME, 5)
	violation := sprintf("CIS 3.2: Profile '%s' has PASSWORD_GRACE_TIME=%s days (should be 5 or less)", [
		object.get(profile, "profile_name", "not collected"),
		profile.PASSWORD_GRACE_TIME,
	])
}

password_policy_violations contains violation if {
	some profile in input.password_profiles
	profile.FAILED_LOGIN_ATTEMPTS
	exceeds(profile.FAILED_LOGIN_ATTEMPTS, 5)
	violation := sprintf("CIS 3.2: Profile '%s' has FAILED_LOGIN_ATTEMPTS=%s (should be 5 or less)", [
		object.get(profile, "profile_name", "not collected"),
		profile.FAILED_LOGIN_ATTEMPTS,
	])
}

password_policy_violations contains violation if {
	some profile in input.password_profiles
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
	some profile in input.password_profiles
	not verify_function_set(profile)
	violation := sprintf("CIS 3.2: Profile '%s' has no password complexity function (PASSWORD_VERIFY_FUNCTION=NULL)", [object.get(profile, "profile_name", "not collected")])
}

# =============================================================================
# CIS 3.3 - PRIVILEGED ACCOUNTS
# =============================================================================

privilege_violations contains violation if {
	some account in input.privileged_accounts
	account.account_status == "OPEN"
	account.authentication_type == "PASSWORD"
	not account.password_recently_changed
	violation := sprintf("CIS 3.3: Privileged account '%s' has old password (last changed: %s)", [
		object.get(account, "account_name", "not collected"),
		account.password_last_changed,
	])
}

privilege_violations contains violation if {
	some account in input.dba_users
	not object.get(account, "account_name", null) in ["SYS", "SYSTEM"]
	account.granted_role == "DBA"
	violation := sprintf("CIS 3.3: Account '%s' has DBA role granted directly (should use custom roles)", [object.get(account, "account_name", "not collected")])
}

privilege_violations contains violation if {
	some account in input.all_accounts
	account.sysdba_privilege
	account.authentication_type == "PASSWORD"
	violation := sprintf("CIS 3.3: Account '%s' has SYSDBA using password authentication (should use OS or certificate auth)", [object.get(account, "account_name", "not collected")])
}

# =============================================================================
# CIS 3.4 - ACCOUNT LOCKOUT
# =============================================================================

account_lockout_violations contains violation if {
	some account in input.locked_accounts
	account.lock_reason == "FAILED_LOGIN_ATTEMPTS"
	is_number(account.locked_days)
	account.locked_days > 30
	violation := sprintf("CIS 3.4: Account '%s' has been locked for %d days (should be reviewed/dropped)", [
		object.get(account, "account_name", "not collected"),
		account.locked_days,
	])
}

account_lockout_violations contains violation if {
	some account in input.locked_accounts
	account.lock_reason == "FAILED_LOGIN_ATTEMPTS"
	not is_number(object.get(account, "locked_days", 0))
	violation := sprintf("CIS 3.4: evidence missing — locked_days for account '%s' is not a number", [object.get(account, "account_name", "not collected")])
}

account_lockout_violations contains violation if {
	some account in input.inactive_accounts
	is_number(account.last_login_days)
	account.last_login_days > 90
	account.status == "OPEN"
	violation := sprintf("CIS 3.4: Account '%s' has not logged in for %d days (should be locked)", [
		object.get(account, "account_name", "not collected"),
		account.last_login_days,
	])
}

account_lockout_violations contains violation if {
	some account in input.inactive_accounts
	account.status == "OPEN"
	not is_number(object.get(account, "last_login_days", 0))
	violation := sprintf("CIS 3.4: evidence missing — last_login_days for account '%s' is not a number", [object.get(account, "account_name", "not collected")])
}

# =============================================================================
# CIS 3.5 - ANONYMOUS ACCESS
# =============================================================================

privilege_violations contains violation if {
	some account in input.all_accounts
	account.account_name == "ANONYMOUS"
	account.status == "OPEN"
	violation := "CIS 3.5: ANONYMOUS account is OPEN (should be LOCKED - allows anonymous HTTP access)"
}

# =============================================================================
# CIS 3.6 - PUBLIC PRIVILEGES
# =============================================================================

privilege_violations contains violation if {
	some priv in input.public_privileges.dangerous_privileges
	violation := sprintf("CIS 3.6: Dangerous privilege '%s' is granted to PUBLIC (should be revoked)", [priv])
}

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
	some granted_priv in input.public_privileges.granted_privileges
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
		"total_accounts": count(object.get(input, ["all_accounts"], [])),
		"open_accounts": count([a | some a in object.get(input, ["all_accounts"], []); a.status == "OPEN"]),
		"locked_accounts": count([a | some a in object.get(input, ["all_accounts"], []); a.status == "LOCKED"]),
		"expired_accounts": count([a | some a in object.get(input, ["all_accounts"], []); a.status == "EXPIRED"]),
		"default_accounts_open": count([a | some a in object.get(input, ["default_accounts"], []); a.status == "OPEN"]),
		"privileged_accounts": count(object.get(input, ["privileged_accounts"], [])),
		"dba_users": count(object.get(input, ["dba_users"], [])),
		"inactive_accounts": count([a | some a in object.get(input, ["inactive_accounts"], []); a.last_login_days > 90]),
	},
	"password_policy_status": {
		"default_profile_secure": default_profile_secure,
		"profiles_with_complexity": count([p | some p in object.get(input, ["password_profiles"], []); p.PASSWORD_VERIFY_FUNCTION; p.PASSWORD_VERIFY_FUNCTION != "NULL"]),
		"profiles_total": count(object.get(input, ["password_profiles"], [])),
	},
	"risk_level": risk_level,
	"collection_timestamp": collection_timestamp,
}

# null when it was not sent, and when there is no input document at all: the report stays defined
default collection_timestamp := null

collection_timestamp := input.collection_timestamp

default_profile_secure if {
	some profile in input.password_profiles
	profile.profile_name == "DEFAULT"
	profile.PASSWORD_LIFE_TIME != "UNLIMITED"
	to_number(profile.PASSWORD_LIFE_TIME) <= 90
	to_number(profile.FAILED_LOGIN_ATTEMPTS) <= 5
}

risk_level := "critical" if {
	some account in input.default_accounts
	account.status == "OPEN"
	not account.password_changed
} else := "critical" if {
	input.parameters.REMOTE_OS_AUTHENT != "FALSE"
} else := "critical" if {
	some account in input.all_accounts
	account.account_name == "ANONYMOUS"
	account.status == "OPEN"
} else := "high" if {
	count([a | some a in input.default_accounts; a.status == "OPEN"]) > 2
} else := "high" if {
	count(object.get(input, ["public_privileges", "dangerous_privileges"], [])) > 0
} else := "medium" if {
	count(violations) > 0
} else := "low"
