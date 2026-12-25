package cis_oracle.unreadable_rows_test

import rego.v1

import data.cis_oracle.listener_configuration as listener
import data.cis_oracle.user_account_management as accounts

_listener := {
	"name": "LISTENER", "services": ["orcl"], "admin_restrictions": "ON", "logging_enabled": true, "log_directory": "/u01/log",
	"port": 1522, "password_protected": true, "secure_protocol": "TCPS", "valid_node_checking_enabled": true,
}

_listener_input(rows) := {"listeners": rows, "listener_ora": {
	"contains_extproc": false, "admin_restrictions_enabled": true, "file_permissions": "0640", "owner": "oracle",
}}

_flagged(vs, id) if {
	some v in vs
	startswith(v, sprintf("CIS %s: evidence", [id]))
}

test_listener_rows_that_cannot_be_read_are_findings if {
	count(listener.violations) == 0 with input as _listener_input([_listener])
	every row in [null, "unreadable", {}] {
		vs := listener.violations with input as _listener_input([_listener, row])
		every id in ["2.1.1", "2.1.2", "2.1.3", "2.1.4", "2.1.5", "2.1.6"] { _flagged(vs, id) }
	}
	every rows in ["unreadable", {"0": _listener}] {
		vs := listener.violations with input as _listener_input(rows)
		_flagged(vs, "2.1.2")
	}
	vs := listener.violations with input as _listener_input([object.union(_listener, {"services": ["orcl", null]})])
	some v in vs
	contains(v, "services holds a name that cannot be read")
}

test_account_rows_without_their_fields_are_findings if {
	every key, id in {"default_accounts": "3.1", "privileged_accounts": "3.3", "dba_users": "3.3", "locked_accounts": "3.4", "inactive_accounts": "3.4"} {
		vs := accounts.violations with input as {key: [{}]}
		_flagged(vs, id)
		some v in vs
		contains(v, sprintf("%s[0].", [key]))
	}
}

test_days_not_collected_are_findings if {
	a := accounts.violations with input as {"locked_accounts": [{"account_name": "APP", "lock_reason": "FAILED_LOGIN_ATTEMPTS"}]}
	some v in a
	contains(v, "locked_days for account 'APP'")
	b := accounts.violations with input as {"inactive_accounts": [{"account_name": "APP", "status": "OPEN"}]}
	some w in b
	contains(w, "last_login_days for account 'APP'")
}

test_one_reuse_limit_without_the_other_is_a_finding if {
	vs := accounts.violations with input as {"password_profiles": [{"profile_name": "DEFAULT", "PASSWORD_REUSE_TIME": "UNLIMITED"}]}
	some v in vs
	contains(v, "PASSWORD_REUSE_MAX of profile 'DEFAULT' not collected")
}
