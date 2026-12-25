package stig.amazon_linux_2023_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"crypto_policy": {"openssh_client_ciphers": "aes256-gcm@openssh.com,aes256-ctr,aes128-gcm@openssh.com,aes128-ctr", "openssh_client_macs": "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512", "opensshserver_ciphers": "aes256-gcm@openssh.com,aes256-ctr,aes128-gcm@openssh.com,aes128-ctr", "opensshserver_macs": "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512", "overridden": false, "policy": "FIPS"}, "crypto_policy_state": {"hash": ["SHA2-256", "SHA2-384", "SHA2-512", "SHA2-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE-256", "SHA1"], "min_rsa_size": 2048}, "fips": {"enabled": true}, "os": {"vendor_supported": true}, "packages": ["openssh-server", "crypto-policies"], "repos": {"all_repos_gpgcheck": true, "gpgcheck": true, "localpkg_gpgcheck": true}, "selinux": {"enforcing": true}, "services": {"sshd": {"active": true}}, "sshd_config": {"PermitEmptyPasswords": "no", "PermitRootLogin": "no", "RekeyLimit": "1G 1h", "UsePAM": "yes"}, "storage": {"persistent_partitions_encrypted": true}, "sysctl": {"kernel.dmesg_restrict": 1, "kernel.randomize_va_space": 2}}

_core_cases := [
	{"at": "crypto_policy_state.hash[]", "damage": "blank", "rule": "AZLX-23-001270", "finding": "finding_r_azlx_23_001270", "patch": [{"op": "replace", "path": "/crypto_policy_state/hash/8", "value": ""}]},
	{"at": "packages", "damage": "as an object", "rule": "AZLX-23-001180", "finding": "finding_r_azlx_23_001180", "patch": [{"op": "replace", "path": "/packages", "value": {"0": "openssh-server"}}]},
	{"at": "packages[]", "damage": "blank", "rule": "AZLX-23-000300", "finding": "finding_r_azlx_23_000300", "patch": [{"op": "add", "path": "/packages/-", "value": ""}]},
	{"at": "packages[]", "damage": "blank rows", "rule": "AZLX-23-000300", "finding": "finding_r_azlx_23_000300", "patch": [{"op": "replace", "path": "/packages", "value": [""]}]},
	{"at": "packages[]", "damage": "empty object", "rule": "AZLX-23-001180", "finding": "finding_r_azlx_23_001180", "patch": [{"op": "add", "path": "/packages/-", "value": {}}]},
	{"at": "packages[]", "damage": "null", "rule": "AZLX-23-001180", "finding": "finding_r_azlx_23_001180", "patch": [{"op": "add", "path": "/packages/-", "value": null}]},
	{"at": "packages[]", "damage": "number", "rule": "AZLX-23-001180", "finding": "finding_r_azlx_23_001180", "patch": [{"op": "add", "path": "/packages/-", "value": 7}]},
	{"at": "packages[]", "damage": "object", "rule": "AZLX-23-001180", "finding": "finding_r_azlx_23_001180", "patch": [{"op": "add", "path": "/packages/-", "value": {"name": "zz_unreadable"}}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		f := data.stig.amazon_linux_2023.core._judged(data.stig.amazon_linux_2023.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}
