package cis_oracle.bad_input_test

import rego.v1

import data.cis_oracle.database_parameters as dp
import data.cis_oracle.user_account_management as uam

# Bad-input backlog (issue #301): a yes/no fact passes only as the boolean true, a collection is a list of
# objects, a profile limit is a number / UNLIMITED / DEFAULT, and the report is defined on any input.

bad_values := [false, "false", "true", 1, null]

has_prefix(vs, prefix) if {
	some v in vs
	startswith(v, prefix)
}

# ── database_parameters ────────────────────────────────────────────────

dp_good := data.cis_oracle.database_parameters_test.good_input

dp_set(ptr, v) := json.patch(dp_good, [{"op": "replace", "path": ptr, "value": v}])

test_dp_good_compliant if {
	dp.compliant with input as dp_good
}

test_unified_auditing_only_true if {
	every v in bad_values {
		vs := dp.violations with input as dp_set("/unified_auditing/enabled", v)
		has_prefix(vs, "CIS 2.2: Unified Auditing is not enabled (recommended for Oracle 12c+)")
	}
	"CIS 2.2: Unified Auditing is not enabled (recommended for Oracle 12c+)" in dp.violations with input as dp_set("/unified_auditing/enabled", false)
	"CIS 2.2: Unified Auditing is not enabled (recommended for Oracle 12c+) [evidence invalid: enabled is not a boolean (got string)]" in dp.violations with input as dp_set("/unified_auditing/enabled", "true")
	"CIS 2.2: Unified Auditing is not enabled (recommended for Oracle 12c+) [evidence missing: enabled not collected]" in dp.violations with input as json.remove(dp_good, ["/unified_auditing/enabled"])
	"CIS 2.2: Unified Auditing is not enabled (recommended for Oracle 12c+) [evidence missing: enabled not collected]" in dp.violations with input as json.remove(dp_good, ["/unified_auditing"])
}

test_network_encryption_only_true if {
	every v in bad_values {
		vs := dp.violations with input as dp_set("/network_encryption/enabled", v)
		has_prefix(vs, "CIS 2.2: Network encryption is not enabled (sqlnet.ora SQLNET.ENCRYPTION_SERVER)")
	}
	"CIS 2.2: Network encryption is not enabled (sqlnet.ora SQLNET.ENCRYPTION_SERVER)" in dp.violations with input as dp_set("/network_encryption/enabled", false)
	"CIS 2.2: Network encryption is not enabled (sqlnet.ora SQLNET.ENCRYPTION_SERVER) [evidence invalid: enabled is not a boolean (got number)]" in dp.violations with input as dp_set("/network_encryption/enabled", 1)
	"CIS 2.2: Network encryption is not enabled (sqlnet.ora SQLNET.ENCRYPTION_SERVER) [evidence missing: enabled not collected]" in dp.violations with input as json.remove(dp_good, ["/network_encryption/enabled"])
}

test_sec_max_failed_login_attempts_must_be_a_number if {
	inp := json.patch(dp_good, [{"op": "add", "path": "/parameters/SEC_MAX_FAILED_LOGIN_ATTEMPTS", "value": "false"}])
	"CIS 2.2.10: evidence invalid — SEC_MAX_FAILED_LOGIN_ATTEMPTS is not a number (got \"false\")" in dp.violations with input as inp
	ok := json.patch(dp_good, [{"op": "add", "path": "/parameters/SEC_MAX_FAILED_LOGIN_ATTEMPTS", "value": "3"}])
	dp.compliant with input as ok
}

test_dp_report_defined_without_input if {
	r := dp.report
	r.compliant == false
	r2 := dp.report with input as {"parameters": null, "oracle_version": null, "unified_auditing": null, "network_encryption": null}
	r2.compliant == false
}

# ── user_account_management ────────────────────────────────────────────

uam_good := {
	"default_accounts": [{"account_name": "SYSTEM", "status": "OPEN", "password_changed": true}],
	"all_accounts": [{"account_name": "APP_OWNER", "status": "OPEN", "sysdba_privilege": false, "authentication_type": "PASSWORD"}],
	"password_profiles": [{
		"profile_name": "DEFAULT",
		"PASSWORD_LIFE_TIME": "90",
		"PASSWORD_GRACE_TIME": "5",
		"FAILED_LOGIN_ATTEMPTS": "5",
		"PASSWORD_LOCK_TIME": "1",
		"PASSWORD_REUSE_TIME": "365",
		"PASSWORD_REUSE_MAX": "20",
		"PASSWORD_VERIFY_FUNCTION": "ORA12C_VERIFY_FUNCTION",
	}],
	"privileged_accounts": [{
		"account_name": "DBA_OPS", "account_status": "OPEN", "authentication_type": "PASSWORD",
		"password_recently_changed": true, "password_last_changed": "2026-10-01",
	}],
	"dba_users": [{"account_name": "SYS", "granted_role": "DBA"}],
	"locked_accounts": [{"account_name": "OLD_APP", "lock_reason": "FAILED_LOGIN_ATTEMPTS", "locked_days": 3}],
	"inactive_accounts": [{"account_name": "REPORTS", "status": "OPEN", "last_login_days": 10}],
	"public_privileges": {"dangerous_privileges": [], "granted_privileges": ["CREATE SESSION"]},
}

uam_set(ptr, v) := json.patch(uam_good, [{"op": "replace", "path": ptr, "value": v}])

test_uam_good_compliant if {
	uam.compliant with input as uam_good
	r := uam.report with input as uam_good
	r.compliant == true
	r.risk_level == "low"
}

test_uam_report_defined_on_any_input if {
	r := uam.report
	r.compliant == false
	"CIS 3.2: evidence missing — password_profiles not collected" in r.violations
	nulls := {k: null | some k, _ in uam_good}
	r2 := uam.report with input as nulls
	r2.compliant == false
	r3 := uam.report with input as {}
	r3.compliant == false
	r4 := uam.report with input as {"password_profiles": []}
	"CIS 3.2: evidence missing — password_profiles not collected" in r4.violations
}

test_uam_collection_must_be_a_list if {
	strs := {k: "true" | some k, _ in uam_good}
	vs := uam.violations with input as strs
	"CIS 3.1: evidence invalid — default_accounts is not a list (got string)" in vs
	"CIS 3.1: evidence invalid — all_accounts is not a list (got string)" in vs
	"CIS 3.2: evidence invalid — password_profiles is not a list (got string)" in vs
	"CIS 3.3: evidence invalid — privileged_accounts is not a list (got string)" in vs
	"CIS 3.3: evidence invalid — dba_users is not a list (got string)" in vs
	"CIS 3.4: evidence invalid — locked_accounts is not a list (got string)" in vs
	"CIS 3.4: evidence invalid — inactive_accounts is not a list (got string)" in vs
	"CIS 3.6: evidence invalid — public_privileges is not an object (got string)" in vs
	not uam.compliant with input as strs
	"CIS 3.2: evidence invalid — password_profiles[0] is not an object (got string)" in uam.violations with input as uam_set("/password_profiles/0", "x")
	"CIS 3.6: evidence invalid — public_privileges.dangerous_privileges is not a list (got string)" in uam.violations with input as uam_set("/public_privileges/dangerous_privileges", "no")
}

test_uam_password_changed_only_true if {
	every v in bad_values {
		vs := uam.violations with input as uam_set("/default_accounts/0/password_changed", v)
		has_prefix(vs, "CIS 3.1: Default account 'SYSTEM' has never changed password (CRITICAL: using default password)")
		r := uam.report with input as uam_set("/default_accounts/0/password_changed", v)
		r.risk_level == "critical"
	}
	"CIS 3.1: Default account 'SYSTEM' has never changed password (CRITICAL: using default password) [evidence invalid: password_changed is not a boolean (got string)]" in uam.violations with input as uam_set("/default_accounts/0/password_changed", "true")
	"CIS 3.1: Default account 'SYSTEM' has never changed password (CRITICAL: using default password)" in uam.violations with input as json.remove(uam_good, ["/default_accounts/0/password_changed"])
}

test_uam_password_recently_changed_only_true if {
	every v in bad_values {
		vs := uam.violations with input as uam_set("/privileged_accounts/0/password_recently_changed", v)
		has_prefix(vs, "CIS 3.3: Privileged account 'DBA_OPS' has old password (last changed: 2026-10-01)")
	}
	"CIS 3.3: Privileged account 'DBA_OPS' has old password (last changed: 2026-10-01) [evidence invalid: password_recently_changed is not a boolean (got number)]" in uam.violations with input as uam_set("/privileged_accounts/0/password_recently_changed", 1)
	"CIS 3.3: Privileged account 'DBA_OPS' has old password (last changed: 2026-10-01)" in uam.violations with input as json.remove(uam_good, ["/privileged_accounts/0/password_recently_changed"])
}

test_uam_every_collection_is_required if {
	every key, _ in uam_good {
		not uam.compliant with input as object.remove(uam_good, [key])
		not uam.compliant with input as object.union(uam_good, {key: null})
	}
	"CIS 3.1: evidence missing — all_accounts not collected" in uam.violations with input as object.remove(uam_good, ["all_accounts"])
	"CIS 3.4: evidence missing — locked_accounts not collected" in uam.violations with input as object.remove(uam_good, ["locked_accounts"])
	"CIS 3.6: evidence missing — public_privileges not collected" in uam.violations with input as object.remove(uam_good, ["public_privileges"])
	"CIS 3.6: evidence missing — public_privileges.granted_privileges / dangerous_privileges not collected" in uam.violations with input as uam_set("/public_privileges", {})
	"CIS 3.3: evidence missing — sysdba_privilege of account 'APP_OWNER' not collected" in uam.violations with input as json.remove(uam_good, ["/all_accounts/0/sysdba_privilege"])

	# an empty list is a collected answer
	uam.compliant with input as object.union(uam_good, {"locked_accounts": [], "inactive_accounts": [], "dba_users": []})
}

test_uam_sysdba_privilege_typed if {
	"CIS 3.3: Account 'APP_OWNER' has SYSDBA using password authentication (should use OS or certificate auth)" in uam.violations with input as uam_set("/all_accounts/0/sysdba_privilege", true)
	every v in ["false", "true", 1] {
		vs := uam.violations with input as uam_set("/all_accounts/0/sysdba_privilege", v)
		has_prefix(vs, "CIS 3.3: evidence invalid — sysdba_privilege of account 'APP_OWNER' is not a boolean")
	}
}

test_uam_profile_limits_typed_and_required if {
	"CIS 3.2: evidence invalid — PASSWORD_LIFE_TIME of profile 'DEFAULT' is not a number, UNLIMITED or DEFAULT (got \"false\")" in uam.violations with input as uam_set("/password_profiles/0/PASSWORD_LIFE_TIME", "false")
	"CIS 3.2: evidence invalid — PASSWORD_REUSE_MAX of profile 'DEFAULT' is not a number, UNLIMITED or DEFAULT (got true)" in uam.violations with input as uam_set("/password_profiles/0/PASSWORD_REUSE_MAX", true)
	"CIS 3.2: evidence missing — FAILED_LOGIN_ATTEMPTS of profile 'DEFAULT' not collected" in uam.violations with input as json.remove(uam_good, ["/password_profiles/0/FAILED_LOGIN_ATTEMPTS"])
	"CIS 3.2: evidence missing — PASSWORD_GRACE_TIME of profile 'DEFAULT' not collected" in uam.violations with input as uam_set("/password_profiles/0/PASSWORD_GRACE_TIME", null)
	uam.compliant with input as uam_set("/password_profiles/0/PASSWORD_LOCK_TIME", "UNLIMITED")
	uam.compliant with input as uam_set("/password_profiles/0/PASSWORD_GRACE_TIME", 5)
}

# CIS 3.6: a granted privilege that names nothing could be a dangerous one; a list sent as null is not left out
test_uam_unreadable_public_privilege_entries if {
	every bad in [null, "", {}, "create any table", "false", " CREATE SESSION"] {
		some v in uam.violations with input as uam_set("/public_privileges/granted_privileges/0", bad)
		startswith(v, "CIS 3.6: evidence invalid — public_privileges.granted_privileges[0]")
	}
	some v in uam.violations with input as uam_set("/public_privileges/granted_privileges", null)
	startswith(v, "CIS 3.6: evidence invalid — public_privileges.granted_privileges is not a list")
	uam.compliant with input as uam_set("/public_privileges/granted_privileges", ["CREATE SESSION", "SELECT ANY DICTIONARY"])
}

# CIS 3.3: an account with SYSDBA must state how it authenticates
test_uam_sysdba_account_without_authentication_type if {
	acct := {"account_name": "OPS", "status": "OPEN", "sysdba_privilege": true}
	some v in uam.violations with input as uam_set("/all_accounts/0", acct)
	startswith(v, "CIS 3.3: evidence missing — authentication_type of SYSDBA account 'OPS'")
	uam.compliant with input as uam_set("/all_accounts/0", object.union(acct, {"authentication_type": "EXTERNAL"}))
	uam.compliant with input as uam_set("/all_accounts/0", {"account_name": "APP", "status": "OPEN", "sysdba_privilege": false})
}
