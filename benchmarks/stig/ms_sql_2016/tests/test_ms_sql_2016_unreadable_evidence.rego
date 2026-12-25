package stig.ms_sql_2016_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"registry": {"HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 2.0\\Client": {"DisabledByDefault": 1, "Enabled": 0}, "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 2.0\\Server": {"DisabledByDefault": 1, "Enabled": 0}, "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 3.0\\Client": {"DisabledByDefault": 1, "Enabled": 0}, "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 3.0\\Server": {"DisabledByDefault": 1, "Enabled": 0}, "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Client": {"DisabledByDefault": 1, "Enabled": 0}, "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server": {"DisabledByDefault": 1, "Enabled": 0}, "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.1\\Client": {"DisabledByDefault": 1, "Enabled": 0}, "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.1\\Server": {"DisabledByDefault": 1, "Enabled": 0}, "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Client": {"DisabledByDefault": 0, "Enabled": 1}, "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Server": {"DisabledByDefault": 0, "Enabled": 1}}, "sql": {"auth_feedback_obscured": true, "authorizations_enforced": true, "data_at_rest_protected": true, "encrypted_password_transmission": true, "fips_modules_in_use": true, "install_account_restricted": true, "org_level_auth_integrated": true, "password_standards_enforced": true, "pki_keys_access_enforced": true, "sa_login": {"is_disabled": 1}, "sqlcmd_no_cleartext_credentials": true, "vendor_supported_version": true}}

_core_cases := [
	{"at": "registry[]", "damage": "blank", "rule": "SQL6-D0-008300", "finding": "finding_r_sql6_d0_008300", "patch": [{"op": "add", "path": "/registry/zz_unreadable", "value": ""}]},
	{"at": "registry[]", "damage": "empty object", "rule": "SQL6-D0-008300", "finding": "finding_r_sql6_d0_008300", "patch": [{"op": "add", "path": "/registry/zz_unreadable", "value": {}}]},
	{"at": "registry[]", "damage": "null", "rule": "SQL6-D0-008300", "finding": "finding_r_sql6_d0_008300", "patch": [{"op": "add", "path": "/registry/zz_unreadable", "value": null}]},
	{"at": "registry[]", "damage": "number", "rule": "SQL6-D0-008300", "finding": "finding_r_sql6_d0_008300", "patch": [{"op": "add", "path": "/registry/zz_unreadable", "value": 7}]},
	{"at": "registry[]", "damage": "text", "rule": "SQL6-D0-008300", "finding": "finding_r_sql6_d0_008300", "patch": [{"op": "add", "path": "/registry/zz_unreadable", "value": "unreadable"}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		f := data.stig.ms_sql_2016.core._judged(data.stig.ms_sql_2016.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}
