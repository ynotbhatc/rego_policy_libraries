package cis.oracle_26ai_unreadable_evidence_test

import rego.v1

# Evidence that cannot be read, or that holds a form the product's grammar does not have, is a finding of the named
# recommendation. Each case is [recommendation, JSON patch on the passing fixture].
_bad := [
	["3.1", [{"op": "replace", "path": "/oracle/profiles/ORA_STIG_PROFILE/FAILED_LOGIN_ATTEMPTS", "value": null}]],
	["3.1", [{"op": "replace", "path": "/oracle/profiles/ORA_STIG_PROFILE/FAILED_LOGIN_ATTEMPTS", "value": true}]],
	["3.1", [{"op": "replace", "path": "/oracle/profiles/ORA_STIG_PROFILE/FAILED_LOGIN_ATTEMPTS", "value": ""}]],
	["3.1", [{"op": "replace", "path": "/oracle/profiles/ORA_STIG_PROFILE/FAILED_LOGIN_ATTEMPTS", "value": -1}]],
	["3.1", [{"op": "replace", "path": "/oracle/profiles/ORA_STIG_PROFILE/FAILED_LOGIN_ATTEMPTS", "value": "UNLIMITED"}]],
	["6.2.3", [{"op": "add", "path": "/oracle/grants/role_privs/-", "value": null}]],
	["6.2.3", [{"op": "add", "path": "/oracle/grants/role_privs/-", "value": "unreadable"}]],
	["6.2.3", [{"op": "add", "path": "/oracle/grants/role_privs/-", "value": {}}]],
	["6.4.1", [{"op": "add", "path": "/oracle/grants/tab_privs/-", "value": null}]],
	["6.4.1", [{"op": "add", "path": "/oracle/grants/tab_privs/-", "value": "unreadable"}]],
	["6.4.1", [{"op": "add", "path": "/oracle/grants/tab_privs/-", "value": {}}]],
	["6.1.1", [{"op": "add", "path": "/oracle/grants/sys_privs/-", "value": {"grantee": "APP"}}]],
	["2.3.1", [{"op": "remove", "path": "/oracle/parameters/background_core_dump"}]],
	["2.3.2", [{"op": "replace", "path": "/oracle/parameters/shadow_core_dump", "value": ""}]],
	["2.3.13", [{"op": "remove", "path": "/oracle/parameters/remote_listener"}]],
	["2.2.1", [{"op": "replace", "path": "/oracle/sqlnet/ACCEPT_MD5_CERTS", "value": "TRUE"}]],
	["2.2.1", [{"op": "replace", "path": "/oracle/sqlnet/ACCEPT_MD5_CERTS", "value": "ON"}]],
	["2.2.1", [{"op": "replace", "path": "/oracle/sqlnet/ACCEPT_MD5_CERTS", "value": "YES"}]],
	["2.2.1", [{"op": "replace", "path": "/oracle/sqlnet/ACCEPT_MD5_CERTS", "value": "1"}]],
	["2.2.1", [{"op": "replace", "path": "/oracle/sqlnet/ACCEPT_MD5_CERTS", "value": "unreadable"}]],
	["2.2.1", [{"op": "replace", "path": "/oracle/sqlnet/ACCEPT_MD5_CERTS", "value": null}]],
	["2.2.3", [{"op": "add", "path": "/oracle/sqlnet/ALLOWED_WEAK_CERT_ALGORITHMS", "value": "(MD5)"}]],
	["2.2.3", [{"op": "add", "path": "/oracle/sqlnet/ALLOWED_WEAK_CERT_ALGORITHMS", "value": "SHA1"}]],
	["2.2.3", [{"op": "add", "path": "/oracle/sqlnet/ALLOWED_WEAK_CERT_ALGORITHMS", "value": "TRUE"}]],
	["2.2.3", [{"op": "add", "path": "/oracle/sqlnet/ALLOWED_WEAK_CERT_ALGORITHMS", "value": ""}]],
	["2.2.3", [{"op": "add", "path": "/oracle/sqlnet/ALLOWED_WEAK_CERT_ALGORITHMS", "value": null}]],
	["2.2.1", [{"op": "add", "path": "/oracle/sqlnet/accept_md5_certs", "value": "TRUE"}]],
	["2.2.3", [{"op": "add", "path": "/oracle/sqlnet/allowed_weak_cert_algorithms", "value": "(MD5)"}]],
	["2.2.1", [{"op": "add", "path": "/oracle/sqlnet/Accept_MD5_Certs", "value": "TRUE"}]],
]

# valid forms that must keep passing: [what it is, JSON patch]
_good := [
	["no weak algorithms, as the benchmark sets it", [{"op": "add", "path": "/oracle/sqlnet/ALLOWED_WEAK_CERT_ALGORITHMS", "value": "(NONE)"}]],
	["a limit as a number", [{"op": "replace", "path": "/oracle/profiles/ORA_STIG_PROFILE/FAILED_LOGIN_ATTEMPTS", "value": 3}]],
	["the MD5 switch not set", [{"op": "remove", "path": "/oracle/sqlnet/ACCEPT_MD5_CERTS"}]],
	["the switch in lower case", [{"op": "remove", "path": "/oracle/sqlnet/ACCEPT_MD5_CERTS"}, {"op": "add", "path": "/oracle/sqlnet/accept_md5_certs", "value": "false"}]],
]

_violations(patch) := vs if {
	vs := data.cis.oracle_26ai.violations with input as json.patch(data.cis.oracle_26ai_test.green, patch)
}

_survivors := [c |
	some c in _bad
	vs := _violations(c[1])
	count([v | some v in vs; startswith(v, sprintf("%s: ", [c[0]]))]) == 0
]

test_unreadable_evidence_is_a_finding if _survivors == []

_refused := [c[0] | some c in _good; count(_violations(c[1])) > 0]

test_valid_forms_still_pass if _refused == []
