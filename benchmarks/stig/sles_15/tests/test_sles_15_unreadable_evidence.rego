package stig.sles_15_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"accounts": {"root_only_uid0": true}, "crypto_policy": {"opensshserver_ciphers": "aes256-gcm@openssh.com,aes256-ctr,aes128-gcm@openssh.com,aes128-ctr", "opensshserver_macs": "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512", "overridden": false, "policy": "FIPS"}, "crypto_policy_state": {"hash": ["SHA2-256", "SHA2-384", "SHA2-512", "SHA2-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE-256"], "min_rsa_size": 2048}, "fips": {"enabled": true}, "firewall": {"ppsm_clsa_matched": true}, "forbidden_files": {"shosts_equiv_present": false, "shosts_present": false}, "gdm": {"automatic_login_enabled": false, "ctrl_alt_del_disabled": true}, "grub": {"password_required": true, "uefi_password_required": true}, "os": {"vendor_supported": true}, "packages": ["crypto-policies"], "pam": {"nullok_present": false}, "passwd": {"blank_password_accounts": []}, "repos": {"gpgcheck": true}, "services": {"firewalld": {"active": true, "enabled": true}, "sshd": {"active": true}}, "sshd_config": {"ClientAliveInterval": 600, "PermitEmptyPasswords": "no", "PermitRootLogin": "no", "PermitUserEnvironment": "no", "X11Forwarding": "no"}, "storage": {"persistent_partitions_encrypted": true}, "sudo": {"nopasswd_or_noauthenticate_present": false}, "systemd": {"ctrl_alt_del_burst_disabled": true, "ctrl_alt_del_masked": true}}

_core_cases := [
	{"at": "crypto_policy_state.hash[]", "damage": "blank", "rule": "SLES-15-010045", "finding": "finding_r_sles_15_010045", "patch": [{"op": "add", "path": "/crypto_policy_state/hash/-", "value": ""}]},
	{"at": "packages", "damage": "as an object", "rule": "SLES-15-010035", "finding": "finding_r_sles_15_010035", "patch": [{"op": "replace", "path": "/packages", "value": {"0": "crypto-policies"}}]},
	{"at": "packages[]", "damage": "blank", "rule": "SLES-15-010030", "finding": "finding_r_sles_15_010030", "patch": [{"op": "add", "path": "/packages/-", "value": ""}]},
	{"at": "packages[]", "damage": "blank rows", "rule": "SLES-15-010030", "finding": "finding_r_sles_15_010030", "patch": [{"op": "replace", "path": "/packages/0", "value": ""}]},
	{"at": "packages[]", "damage": "empty object", "rule": "SLES-15-010035", "finding": "finding_r_sles_15_010035", "patch": [{"op": "add", "path": "/packages/-", "value": {}}]},
	{"at": "packages[]", "damage": "null", "rule": "SLES-15-010035", "finding": "finding_r_sles_15_010035", "patch": [{"op": "add", "path": "/packages/-", "value": null}]},
	{"at": "packages[]", "damage": "number", "rule": "SLES-15-010035", "finding": "finding_r_sles_15_010035", "patch": [{"op": "add", "path": "/packages/-", "value": 7}]},
	{"at": "packages[]", "damage": "object", "rule": "SLES-15-010035", "finding": "finding_r_sles_15_010035", "patch": [{"op": "add", "path": "/packages/-", "value": {"name": "zz_unreadable"}}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		f := data.stig.sles_15.core._judged(data.stig.sles_15.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}
