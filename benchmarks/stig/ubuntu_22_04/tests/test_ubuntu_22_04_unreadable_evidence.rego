package stig.ubuntu_22_04_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"fips": {"enabled": true}, "gdm": {"ctrl_alt_del_disabled": true}, "grub": {"password_required": true}, "os": {"vendor_supported": true}, "packages": ["kdump-tools", "openssh-server"], "pam": {"nullok_present": false}, "passwd": {"blank_password_accounts": []}, "services": {"kdump-tools": {"active": false, "masked": true}, "ssh": {"active": true, "enabled": true}}, "sshd_config": {"Ciphers": "aes256-ctr,aes256-gcm@openssh.com,aes128-ctr,aes128-gcm@openssh.com", "ClientAliveCountMax": 1, "ClientAliveInterval": 600, "MACs": "hmac-sha2-512,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-256-etm@openssh.com", "PermitEmptyPasswords": "no", "PermitUserEnvironment": "no", "X11Forwarding": "no", "X11UseLocalhost": "yes"}, "sssd": {"pki_mapping_configured": true}, "sudo": {"only_required_members": true}, "sysctl": {"kernel.dmesg_restrict": 1}, "systemd": {"ctrl_alt_del_masked": true}}

_core_cases := [
	{"at": "packages", "damage": "as an object", "rule": "UBTU-22-213015", "finding": "finding_r_ubtu_22_213015", "patch": [{"op": "replace", "path": "/packages", "value": {"0": "kdump-tools"}}]},
	{"at": "packages", "damage": "null", "rule": "UBTU-22-213015", "finding": "finding_r_ubtu_22_213015", "patch": [{"op": "replace", "path": "/packages", "value": null}]},
	{"at": "packages", "damage": "number", "rule": "UBTU-22-213015", "finding": "finding_r_ubtu_22_213015", "patch": [{"op": "replace", "path": "/packages", "value": 7}]},
	{"at": "packages", "damage": "text", "rule": "UBTU-22-213015", "finding": "finding_r_ubtu_22_213015", "patch": [{"op": "replace", "path": "/packages", "value": "unreadable"}]},
	{"at": "packages[]", "damage": "blank", "rule": "UBTU-22-213015", "finding": "finding_r_ubtu_22_213015", "patch": [{"op": "add", "path": "/packages/-", "value": ""}]},
	{"at": "packages[]", "damage": "blank rows", "rule": "UBTU-22-215030", "finding": "finding_r_ubtu_22_215030", "patch": [{"op": "replace", "path": "/packages", "value": [""]}]},
	{"at": "packages[]", "damage": "empty object", "rule": "UBTU-22-213015", "finding": "finding_r_ubtu_22_213015", "patch": [{"op": "add", "path": "/packages/-", "value": {}}]},
	{"at": "packages[]", "damage": "in a list", "rule": "UBTU-22-213015", "finding": "finding_r_ubtu_22_213015", "patch": [{"op": "replace", "path": "/packages", "value": [["kdump-tools", "openssh-server"]]}]},
	{"at": "packages[]", "damage": "in an object", "rule": "UBTU-22-213015", "finding": "finding_r_ubtu_22_213015", "patch": [{"op": "replace", "path": "/packages/0", "value": {"name": "kdump-tools"}}]},
	{"at": "packages[]", "damage": "null", "rule": "UBTU-22-213015", "finding": "finding_r_ubtu_22_213015", "patch": [{"op": "add", "path": "/packages/-", "value": null}]},
	{"at": "packages[]", "damage": "number", "rule": "UBTU-22-213015", "finding": "finding_r_ubtu_22_213015", "patch": [{"op": "add", "path": "/packages/-", "value": 7}]},
	{"at": "packages[]", "damage": "object", "rule": "UBTU-22-213015", "finding": "finding_r_ubtu_22_213015", "patch": [{"op": "add", "path": "/packages/-", "value": {"name": "zz_unreadable"}}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		f := data.stig.ubuntu_22_04.core._judged(data.stig.ubuntu_22_04.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}
