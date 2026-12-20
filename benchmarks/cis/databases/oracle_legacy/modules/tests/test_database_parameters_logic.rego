package cis_oracle.database_parameters_test

import rego.v1

# Validation fix 2026-10-17: a missing parameters section / key produced no violation.

good_params := {
	"AUDIT_SYS_OPERATIONS": "TRUE",
	"AUDIT_TRAIL": "DB",
	"GLOBAL_NAMES": "TRUE",
	"OS_ROLES": "FALSE",
	"REMOTE_LISTENER": "",
	"SEC_MAX_FAILED_LOGIN_ATTEMPTS": "3",
	"REMOTE_LOGIN_PASSWORDFILE": "NONE",
	"REMOTE_OS_AUTHENT": "FALSE",
	"REMOTE_OS_ROLES": "FALSE",
	"SEC_CASE_SENSITIVE_LOGON": "TRUE",
	"SEC_RETURN_SERVER_RELEASE_BANNER": "FALSE",
	"SQL92_SECURITY": "TRUE",
	"O7_DICTIONARY_ACCESSIBILITY": "FALSE",
	"SEC_PROTOCOL_ERROR_FURTHER_ACTION": "DROP,3",
}

good_input := {
	"parameters": good_params,
	"oracle_version": {"major": 19},
	"unified_auditing": {"enabled": true},
	"network_encryption": {"enabled": true, "crypto_checksumming": "REQUIRED"},
}

test_missing_parameters_section_not_compliant if {
	inp := object.remove(good_input, ["parameters"])
	not data.cis_oracle.database_parameters.compliant with input as inp
}

test_missing_single_key_not_compliant if {
	inp := {"parameters": object.remove(good_params, ["GLOBAL_NAMES"]), "oracle_version": {"major": 19}, "unified_auditing": {"enabled": true}, "network_encryption": {"enabled": true, "crypto_checksumming": "REQUIRED"}}
	not data.cis_oracle.database_parameters.compliant with input as inp
}

test_missing_version_not_compliant if {
	inp := object.remove(good_input, ["oracle_version"])
	not data.cis_oracle.database_parameters.compliant with input as inp
}

test_good_input_compliant if {
	data.cis_oracle.database_parameters.compliant with input as good_input
}

# Network encryption switched on without the checksumming value is evidence missing, not a pass.
test_network_encryption_without_checksumming_is_a_finding if {
	v := data.cis_oracle.database_parameters.violations with input as {"network_encryption": {"enabled": true}}
	"CIS 2.2: evidence missing — network_encryption.crypto_checksumming not collected" in v
}

# Threshold review of 2026-12-04: SEC_MAX_FAILED_LOGIN_ATTEMPTS passed at 4 to 10 (the limit is 3).
sec_max(v) := [x |
	some x in data.cis_oracle.database_parameters.parameter_violations with input as {"parameters": object.union(good_params, {"SEC_MAX_FAILED_LOGIN_ATTEMPTS": v})}
	startswith(x, "CIS 2.2.10:")
]

test_sec_max_failed_login_attempts_three_or_less_passes if {
	every v in [1, 2, 3, "3"] {
		count(sec_max(v)) == 0
	}
}

test_sec_max_failed_login_attempts_over_three_fails if {
	every v in [4, 5, 10, "10", 11] {
		count(sec_max(v)) == 1
	}
}

test_sec_max_failed_login_attempts_zero_or_negative_fails if {
	every v in [0, "0", -1] {
		count(sec_max(v)) == 1
	}
}

# an empty REMOTE_LISTENER is "", not null: null is a value that was not read, so 2.2.5 is failed, not passed
test_null_remote_listener_is_not_an_empty_parameter if {
	inp := json.patch(good_input, [{"op": "replace", "path": "/parameters/REMOTE_LISTENER", "value": null}])
	r := data.cis_oracle.database_parameters.compliance_report with input as inp
	r.failed_controls >= 1
	some v in r.violations
	startswith(v, "CIS 2.2.5: evidence invalid")
}
