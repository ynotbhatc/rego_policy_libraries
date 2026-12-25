package cis_rhel9.authorized_keys_test

import rego.v1

# Validation fixes 2026-10-17: an empty authorized_keys object is not evidence; octal modes.

good := {"authorized_keys": {
	"files": [{"path": "/home/a/.ssh/authorized_keys", "user": "a", "expected_owner": "a", "owner": "a", "mode": "0600", "keys": [{"type": "ssh-ed25519", "bits": 256, "fingerprint": "SHA256:x", "comment": "a@host", "age_minutes": 9999}]}],
	"ssh_dirs": [{"path": "/home/a/.ssh", "mode": "0700"}],
}}

test_authorized_keys_empty_object_is_not_compliant if {
	not data.cis_rhel9.authorized_keys.compliant with input as {"authorized_keys": {}}
	some v in data.cis_rhel9.authorized_keys.violations with input as {"authorized_keys": {}}
	contains(v, "evidence missing")
}

test_authorized_keys_good_input_is_compliant if {
	data.cis_rhel9.authorized_keys.compliant with input as good
}

test_authorized_keys_empty_collections_are_evidence if {
	data.cis_rhel9.authorized_keys.compliant with input as {"authorized_keys": {"files": [], "ssh_dirs": []}}
}

test_authorized_keys_missing_ssh_dirs_flagged if {
	i := {"authorized_keys": {"files": []}}
	not data.cis_rhel9.authorized_keys.compliant with input as i
}

test_authorized_keys_group_writable_flagged if {
	i := json.patch(good, [{"op": "replace", "path": "/authorized_keys/files/0/mode", "value": "0660"}])
	not data.cis_rhel9.authorized_keys.compliant with input as i
}

test_authorized_keys_unparsable_mode_flagged if {
	i := json.patch(good, [{"op": "replace", "path": "/authorized_keys/files/0/mode", "value": "rw-r--r--"}])
	not data.cis_rhel9.authorized_keys.compliant with input as i
}

test_authorized_keys_0o_prefix_world_writable_flagged if {
	i := json.patch(good, [{"op": "replace", "path": "/authorized_keys/files/0/mode", "value": "0o666"}])
	not data.cis_rhel9.authorized_keys.compliant with input as i
}

test_authorized_keys_stricter_ssh_dir_mode_ok if {
	i := json.patch(good, [{"op": "replace", "path": "/authorized_keys/ssh_dirs/0/mode", "value": "0500"}])
	data.cis_rhel9.authorized_keys.compliant with input as i
}

test_authorized_keys_loose_ssh_dir_flagged if {
	i := json.patch(good, [{"op": "replace", "path": "/authorized_keys/ssh_dirs/0/mode", "value": "0755"}])
	not data.cis_rhel9.authorized_keys.compliant with input as i
}

# Audit 2026-11-24, round 2: `not f(row.field)` is undefined when the field is missing, so a file or directory
# record without a mode, and a key without a fingerprint, raised no finding at all.
test_authorized_keys_file_without_mode_flagged if {
	i := json.patch(good, [{"op": "remove", "path": "/authorized_keys/files/0/mode"}])
	not data.cis_rhel9.authorized_keys.compliant with input as i
	some v in data.cis_rhel9.authorized_keys.violations with input as i
	contains(v, "unparsable mode")
}

test_authorized_keys_ssh_dir_without_mode_flagged if {
	i := json.patch(good, [{"op": "remove", "path": "/authorized_keys/ssh_dirs/0/mode"}])
	not data.cis_rhel9.authorized_keys.compliant with input as i
}

test_authorized_keys_key_without_fingerprint_is_not_approved if {
	base := json.patch(good, [{"op": "add", "path": "/authorized_keys/approved_fingerprints", "value": ["SHA256:x"]}])
	data.cis_rhel9.authorized_keys.compliant with input as base
	i := json.patch(base, [{"op": "remove", "path": "/authorized_keys/files/0/keys/0/fingerprint"}])
	some v in data.cis_rhel9.authorized_keys.violations with input as i
	contains(v, "not in the approved fingerprint list")
}

# Labels (2026-12-16): the findings carried DISA ids of other rules (RHEL-09-255045 is PermitRootLogin,
# RHEL-09-255050 is UsePAM, RHEL-09-255060 does not exist) and "CIS 5.2", which is sudo in v3.0.0.
test_authorized_keys_findings_carry_no_stig_id if {
	bad := json.patch(good, [
		{"op": "replace", "path": "/authorized_keys/files/0/mode", "value": "0664"},
		{"op": "replace", "path": "/authorized_keys/files/0/owner", "value": "mallory"},
		{"op": "replace", "path": "/authorized_keys/ssh_dirs/0/mode", "value": "0755"},
		{"op": "add", "path": "/authorized_keys/approved_fingerprints", "value": ["SHA256:other"]},
	])
	vs := data.cis_rhel9.authorized_keys.violations with input as bad
	count(vs) >= 4
	every v in vs {
		not contains(v, "RHEL-09-")
		not startswith(v, "CIS 5.2")
	}
	some v in vs
	startswith(v, "CIS 5.1 (extension): /home/a/.ssh/authorized_keys has permissions 0664")
}

test_authorized_keys_good_input_has_no_findings if {
	vs := data.cis_rhel9.authorized_keys.violations with input as good
	count(vs) == 0
}

# a key type outside the OpenSSH types takes the key out of every strength rule: it is a finding
_with_type(t) := json.patch(good, [{"op": "replace", "path": "/authorized_keys/files/0/keys/0/type", "value": t}])

test_authorized_keys_unknown_key_type_is_a_finding if {
	every t in ["banana", "rsa", "unverified"] {
		some v in data.cis_rhel9.authorized_keys.violations with input as _with_type(t)
		contains(v, "is not an OpenSSH key type")
	}
}

test_authorized_keys_openssh_key_types_pass if {
	every t in ["ssh-ed25519", "ecdsa-sha2-nistp384", "sk-ssh-ed25519@openssh.com", "ssh-ed25519-cert-v01@openssh.com", "sk-ssh-ed25519-cert-v01@openssh.com"] {
		data.cis_rhel9.authorized_keys.compliant with input as _with_type(t)
	}
}
