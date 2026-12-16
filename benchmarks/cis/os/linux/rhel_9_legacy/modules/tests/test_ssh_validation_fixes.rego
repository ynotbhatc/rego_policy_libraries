package cis_rhel9.ssh_validation_test

import rego.v1

# Regression tests for the 2026-10-17 validation pass.

ids(v) := {x.control_id | some x in v; x.control_id}

test_ssh_unset_ciphers_flagged if {
	v := data.cis_rhel9.ssh_validation.violations with input as {"ssh": {"config": {}}}
	"5.1.13" in ids(v)
}

test_ssh_unset_macs_flagged if {
	v := data.cis_rhel9.ssh_validation.violations with input as {"ssh": {"config": {}}}
	"5.1.14" in ids(v)
}

test_ssh_unset_kex_flagged if {
	v := data.cis_rhel9.ssh_validation.violations with input as {"ssh": {"config": {}}}
	"5.1.15" in ids(v)
}

test_ssh_strong_list_ok if {
	i := {"ssh": {"config": {
		"Ciphers": ["aes256-gcm@openssh.com", "aes128-ctr"],
		"MACs": ["hmac-sha2-512"],
		"KexAlgorithms": ["curve25519-sha256"],
	}}}
	v := data.cis_rhel9.ssh_validation.violations with input as i
	not "5.1.13" in ids(v)
	not "5.1.14" in ids(v)
	not "5.1.15" in ids(v)
}

test_ssh_strong_csv_ok if {
	i := {"ssh": {"config": {"Ciphers": "aes256-gcm@openssh.com,aes128-ctr"}}}
	v := data.cis_rhel9.ssh_validation.violations with input as i
	not "5.1.13" in ids(v)
}

test_ssh_weak_cipher_in_csv_flagged if {
	i := {"ssh": {"config": {"Ciphers": "aes256-gcm@openssh.com, aes128-cbc"}}}
	v := data.cis_rhel9.ssh_validation.violations with input as i
	"5.1.13" in ids(v)
}

test_ssh_weak_mac_list_flagged if {
	i := {"ssh": {"config": {"MACs": ["hmac-sha1"]}}}
	v := data.cis_rhel9.ssh_validation.violations with input as i
	"5.1.14" in ids(v)
}

# Threshold review of 2026-12-04: MaxStartups passed on any value holding a colon, and ClientAliveCountMax 0
# (which never ends an unresponsive session) passed.
ssh_ids(cfg) := ids(v) if {
	v := data.cis_rhel9.ssh_validation.violations with input as {"ssh": {"config": cfg}}
}

test_max_startups_10_30_60_or_tighter_passes if {
	not "5.1.20" in ssh_ids({"MaxStartups": "10:30:60"})
	not "5.1.20" in ssh_ids({"MaxStartups": "5:20:30"})
}

test_max_startups_looser_fails if {
	"5.1.20" in ssh_ids({"MaxStartups": "100:100:100"})
	"5.1.20" in ssh_ids({"MaxStartups": "11:30:60"})
	"5.1.20" in ssh_ids({"MaxStartups": "10:31:60"})
	"5.1.20" in ssh_ids({"MaxStartups": "10:30:100"})
}

test_max_startups_missing_or_malformed_fails if {
	"5.1.20" in ssh_ids({})
	every v in ["", ":", "10", "a:b:c", "10:30", null, 10, ["10:30:60"]] {
		"5.1.20" in ssh_ids({"MaxStartups": v})
	}
}

test_client_alive_count_max_zero_fails if {
	"5.1.16" in ssh_ids({"ClientAliveInterval": "300", "ClientAliveCountMax": "0"})
	"5.1.16" in ssh_ids({"ClientAliveInterval": "300", "ClientAliveCountMax": "-1"})
	"5.1.16" in ssh_ids({"ClientAliveInterval": "300"})
	not "5.1.16" in ssh_ids({"ClientAliveInterval": "300", "ClientAliveCountMax": "3"})
	not "5.1.16" in ssh_ids({"ClientAliveInterval": "300", "ClientAliveCountMax": "1"})
}

# Review of 2026-12-16 (defect 13, parsed settings): sshd reads directive names without regard to case.
# The module read the exact spelling "PermitRootLogin" only, so a settings object that also held
# "permitrootlogin": "yes" passed, and the lower-case names that `sshd -T` prints were all "not set".
test_ssh_conflicting_case_spellings_do_not_pass if {
	i := {"ssh": {"config": {"permitrootlogin": "yes", "PermitRootLogin": "no", "maxauthtries": "100", "MaxAuthTries": "4"}}}
	v := data.cis_rhel9.ssh_validation.violations with input as i
	"5.1.7" in ids(v)
	"5.1.19" in ids(v)
	some x in v
	x.control_id == "5.1.7"
	contains(x.finding, "conflicting values")
}

test_ssh_lower_case_directive_names_are_read if {
	bad := {"ssh": {"config": {"permitrootlogin": "yes", "maxauthtries": "100", "x11forwarding": "yes"}}}
	vb := data.cis_rhel9.ssh_validation.violations with input as bad
	{"5.1.7", "5.1.12", "5.1.19"} & ids(vb) == {"5.1.7", "5.1.12", "5.1.19"}
	some x in vb
	x.control_id == "5.1.7"
	x.finding == "SSH PermitRootLogin is set to: yes"

	good := {"ssh": {"config": {"permitrootlogin": "no", "maxauthtries": "4", "x11forwarding": "no", "PERMITEMPTYPASSWORDS": "no"}}}
	vg := data.cis_rhel9.ssh_validation.violations with input as good
	{"5.1.7", "5.1.9", "5.1.12", "5.1.19"} & ids(vg) == set()
}

# the same value under two spellings is one setting
test_ssh_same_value_under_two_spellings_passes if {
	i := {"ssh": {"config": {"permitrootlogin": "no", "PermitRootLogin": "no"}}}
	v := data.cis_rhel9.ssh_validation.violations with input as i
	not "5.1.7" in ids(v)
}

test_ssh_config_that_is_not_an_object_reads_nothing if {
	v := data.cis_rhel9.ssh_validation.violations with input as {"ssh": {"config": ["PermitRootLogin no"]}}
	"5.1.7" in ids(v)
}
