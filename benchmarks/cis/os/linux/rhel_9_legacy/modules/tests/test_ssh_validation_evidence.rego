package cis_rhel9.ssh_validation_evidence_test

import rego.v1

# Settings of the wrong type are findings in the legacy SSH module. Before this change the numeric settings
# went through to_number, which reads true as 1 (ClientAliveInterval, ClientAliveCountMax, LoginGraceTime,
# MaxAuthTries and MaxSessions true all passed); Banner passed on anything that was not the text "none" or ""
# (true, null, a number); an empty Ciphers, MACs or KexAlgorithms value passed as "no weak algorithm"; and a
# host key entry that was not an object raised a type error in the finding text, so the entry passed.

ids(inp) := {x.control_id |
	some x in data.cis_rhel9.ssh_validation.violations with input as inp
	x.control_id
}

findings(inp, id) := {x.finding |
	some x in data.cis_rhel9.ssh_validation.violations with input as inp
	x.control_id == id
}

set(path, value) := json.patch(good, [{"op": "add", "path": path, "value": value}])

drop(path) := json.remove(good, [path])

good := {"ssh": {
	"sshd_config_stat": {"exists": true, "mode": "0600", "owner": "root", "group": "root"},
	"private_host_keys": [{"path": "/etc/ssh/ssh_host_ed25519_key", "mode": "0600", "owner": "root", "group": "ssh_keys"}],
	"public_host_keys": [{"path": "/etc/ssh/ssh_host_ed25519_key.pub", "mode": "0644", "owner": "root", "group": "root"}],
	"config": {
		"AllowGroups": ["sshusers"], "LogLevel": "VERBOSE", "UsePAM": "yes", "PermitRootLogin": "no",
		"HostbasedAuthentication": "no", "PermitEmptyPasswords": "no", "PermitUserEnvironment": "no",
		"IgnoreRhosts": "yes", "X11Forwarding": "no", "Ciphers": ["aes256-gcm@openssh.com"],
		"MACs": ["hmac-sha2-512-etm@openssh.com"], "KexAlgorithms": ["curve25519-sha256"],
		"ClientAliveInterval": "300", "ClientAliveCountMax": "3", "LoginGraceTime": "60",
		"Banner": "/etc/issue.net", "MaxAuthTries": "4", "MaxStartups": "10:30:60", "MaxSessions": "10",
	},
}}

ssh := data.cis_rhel9.ssh_validation

test_good_facts_have_no_finding if {
	count(ssh.violations) == 0 with input as good
	ssh.passed_ssh_controls == 21 with input as good
	ssh.ssh_compliance_percentage == 100 with input as good
}

# ── the module as a whole ──

test_empty_input_fails_every_control if {
	every inp in [{}, {"ssh": {}}, {"ssh": null}, {"ssh": "sshd"}, {"ssh": {"config": {}}}, {"ssh": {"config": null}}] {
		ids(inp) == ssh.ssh_control_ids
		ssh.passed_ssh_controls == 0 with input as inp
		ssh.ssh_compliance_percentage == 0 with input as inp
	}
}

test_total_is_the_number_of_controls if ssh.total_ssh_controls == 21

# 5.1.2 reports one finding per key file; the control is counted once
test_one_failed_control_is_counted_once if {
	inp := set("/ssh/private_host_keys", [{"path": "/a", "mode": "0644"}, {"path": "/b", "mode": "0644"}])
	count(findings(inp, "5.1.2")) == 2
	ssh.passed_ssh_controls == 20 with input as inp
}

# ── 5.1.16 client alive interval ──

test_5_1_16_client_alive_interval_missing_is_a_finding if "5.1.16" in ids(drop("/ssh/config/ClientAliveInterval"))

test_5_1_16_client_alive_interval_null_is_a_finding if "5.1.16" in ids(set("/ssh/config/ClientAliveInterval", null))

test_5_1_16_client_alive_interval_wrong_type_is_a_finding if {
	every bad in [true, false, "", "abc", "7x", 1.5, [], {}, [1], {"value": 1}] {
		"5.1.16" in ids(set("/ssh/config/ClientAliveInterval", bad))
	}
}

test_5_1_16_client_alive_interval_good_value_passes if {
	every ok in [1, 300, 900, "900"] {
		not "5.1.16" in ids(set("/ssh/config/ClientAliveInterval", ok))
	}
}

test_5_1_16_client_alive_interval_outside_the_limit_is_a_finding if {
	every bad in [0, -1, 901, "901"] {
		"5.1.16" in ids(set("/ssh/config/ClientAliveInterval", bad))
	}
}

# ── 5.1.16 client alive count max ──

test_5_1_16_client_alive_count_max_missing_is_a_finding if "5.1.16" in ids(drop("/ssh/config/ClientAliveCountMax"))

test_5_1_16_client_alive_count_max_null_is_a_finding if "5.1.16" in ids(set("/ssh/config/ClientAliveCountMax", null))

test_5_1_16_client_alive_count_max_wrong_type_is_a_finding if {
	every bad in [true, false, "", "abc", "7x", 1.5, [], {}, [1], {"value": 1}] {
		"5.1.16" in ids(set("/ssh/config/ClientAliveCountMax", bad))
	}
}

test_5_1_16_client_alive_count_max_good_value_passes if {
	every ok in [1, 3, "3"] {
		not "5.1.16" in ids(set("/ssh/config/ClientAliveCountMax", ok))
	}
}

test_5_1_16_client_alive_count_max_outside_the_limit_is_a_finding if {
	every bad in [0, -1, 4, "4"] {
		"5.1.16" in ids(set("/ssh/config/ClientAliveCountMax", bad))
	}
}

# ── 5.1.17 login grace time ──

test_5_1_17_login_grace_time_missing_is_a_finding if "5.1.17" in ids(drop("/ssh/config/LoginGraceTime"))

test_5_1_17_login_grace_time_null_is_a_finding if "5.1.17" in ids(set("/ssh/config/LoginGraceTime", null))

test_5_1_17_login_grace_time_wrong_type_is_a_finding if {
	every bad in [true, false, "", "abc", "7x", 1.5, [], {}, [1], {"value": 1}] {
		"5.1.17" in ids(set("/ssh/config/LoginGraceTime", bad))
	}
}

test_5_1_17_login_grace_time_good_value_passes if {
	every ok in [1, 60, "60"] {
		not "5.1.17" in ids(set("/ssh/config/LoginGraceTime", ok))
	}
}

test_5_1_17_login_grace_time_outside_the_limit_is_a_finding if {
	every bad in [0, -1, 61, "61"] {
		"5.1.17" in ids(set("/ssh/config/LoginGraceTime", bad))
	}
}

# ── 5.1.19 max auth tries ──

test_5_1_19_max_auth_tries_missing_is_a_finding if "5.1.19" in ids(drop("/ssh/config/MaxAuthTries"))

test_5_1_19_max_auth_tries_null_is_a_finding if "5.1.19" in ids(set("/ssh/config/MaxAuthTries", null))

test_5_1_19_max_auth_tries_wrong_type_is_a_finding if {
	every bad in [true, false, "", "abc", "7x", 1.5, [], {}, [1], {"value": 1}] {
		"5.1.19" in ids(set("/ssh/config/MaxAuthTries", bad))
	}
}

test_5_1_19_max_auth_tries_good_value_passes if {
	every ok in [1, 4, "4"] {
		not "5.1.19" in ids(set("/ssh/config/MaxAuthTries", ok))
	}
}

test_5_1_19_max_auth_tries_outside_the_limit_is_a_finding if {
	every bad in [0, -1, 5, "5"] {
		"5.1.19" in ids(set("/ssh/config/MaxAuthTries", bad))
	}
}

# ── 5.1.21 max sessions ──

test_5_1_21_max_sessions_missing_is_a_finding if "5.1.21" in ids(drop("/ssh/config/MaxSessions"))

test_5_1_21_max_sessions_null_is_a_finding if "5.1.21" in ids(set("/ssh/config/MaxSessions", null))

test_5_1_21_max_sessions_wrong_type_is_a_finding if {
	every bad in [true, false, "", "abc", "7x", 1.5, [], {}, [1], {"value": 1}] {
		"5.1.21" in ids(set("/ssh/config/MaxSessions", bad))
	}
}

test_5_1_21_max_sessions_good_value_passes if {
	every ok in [1, 10, "10"] {
		not "5.1.21" in ids(set("/ssh/config/MaxSessions", ok))
	}
}

test_5_1_21_max_sessions_outside_the_limit_is_a_finding if {
	every bad in [0, -1, 11, "11"] {
		"5.1.21" in ids(set("/ssh/config/MaxSessions", bad))
	}
}

# ── 5.1.18 banner ──

test_5_1_18_banner_missing_is_a_finding if "5.1.18" in ids(drop("/ssh/config/Banner"))

test_5_1_18_banner_null_is_a_finding if "5.1.18" in ids(set("/ssh/config/Banner", null))

test_5_1_18_banner_wrong_type_is_a_finding if {
	every bad in [true, false, 0, 1, [], {}, ["/etc/issue.net"], "", " ", "none", "NONE", " None "] {
		"5.1.18" in ids(set("/ssh/config/Banner", bad))
	}
}

test_5_1_18_banner_good_value_passes if {
	every ok in ["/etc/issue.net", "/etc/issue"] {
		not "5.1.18" in ids(set("/ssh/config/Banner", ok))
	}
}

# ── 5.1.13 ciphers ──

test_5_1_13_ciphers_missing_is_a_finding if "5.1.13" in ids(drop("/ssh/config/Ciphers"))

test_5_1_13_ciphers_null_is_a_finding if "5.1.13" in ids(set("/ssh/config/Ciphers", null))

test_5_1_13_ciphers_wrong_type_is_a_finding if {
	every bad in [true, false, 1, {}, "", " ", ",", "aes256-ctr,", [], [""], [1], ["aes256-ctr", null], ["aes256-ctr", ""]] {
		"5.1.13" in ids(set("/ssh/config/Ciphers", bad))
	}
}

test_5_1_13_ciphers_good_value_passes if {
	every ok in ["aes256-ctr", ["aes256-ctr"], "aes256-ctr, aes256-ctr"] {
		not "5.1.13" in ids(set("/ssh/config/Ciphers", ok))
	}
}

test_5_1_13_ciphers_weak_algorithm_is_a_finding if {
	"5.1.13" in ids(set("/ssh/config/Ciphers", "aes256-ctr,aes128-cbc"))
	"5.1.13" in ids(set("/ssh/config/Ciphers", ["aes256-ctr", "aes128-cbc"]))
}

# ── 5.1.14 macs ──

test_5_1_14_macs_missing_is_a_finding if "5.1.14" in ids(drop("/ssh/config/MACs"))

test_5_1_14_macs_null_is_a_finding if "5.1.14" in ids(set("/ssh/config/MACs", null))

test_5_1_14_macs_wrong_type_is_a_finding if {
	every bad in [true, false, 1, {}, "", " ", ",", "hmac-sha2-512,", [], [""], [1], ["hmac-sha2-512", null], ["hmac-sha2-512", ""]] {
		"5.1.14" in ids(set("/ssh/config/MACs", bad))
	}
}

test_5_1_14_macs_good_value_passes if {
	every ok in ["hmac-sha2-512", ["hmac-sha2-512"], "hmac-sha2-512, hmac-sha2-512"] {
		not "5.1.14" in ids(set("/ssh/config/MACs", ok))
	}
}

test_5_1_14_macs_weak_algorithm_is_a_finding if {
	"5.1.14" in ids(set("/ssh/config/MACs", "hmac-sha2-512,hmac-sha1"))
	"5.1.14" in ids(set("/ssh/config/MACs", ["hmac-sha2-512", "hmac-sha1"]))
}

# ── 5.1.15 kexalgorithms ──

test_5_1_15_kexalgorithms_missing_is_a_finding if "5.1.15" in ids(drop("/ssh/config/KexAlgorithms"))

test_5_1_15_kexalgorithms_null_is_a_finding if "5.1.15" in ids(set("/ssh/config/KexAlgorithms", null))

test_5_1_15_kexalgorithms_wrong_type_is_a_finding if {
	every bad in [true, false, 1, {}, "", " ", ",", "curve25519-sha256,", [], [""], [1], ["curve25519-sha256", null], ["curve25519-sha256", ""]] {
		"5.1.15" in ids(set("/ssh/config/KexAlgorithms", bad))
	}
}

test_5_1_15_kexalgorithms_good_value_passes if {
	every ok in ["curve25519-sha256", ["curve25519-sha256"], "curve25519-sha256, curve25519-sha256"] {
		not "5.1.15" in ids(set("/ssh/config/KexAlgorithms", ok))
	}
}

test_5_1_15_kexalgorithms_weak_algorithm_is_a_finding if {
	"5.1.15" in ids(set("/ssh/config/KexAlgorithms", "curve25519-sha256,diffie-hellman-group1-sha1"))
	"5.1.15" in ids(set("/ssh/config/KexAlgorithms", ["curve25519-sha256", "diffie-hellman-group1-sha1"]))
}

# ── 5.1.2 private host keys ──

test_5_1_2_private_host_keys_missing_is_a_finding if "5.1.2" in ids(drop("/ssh/private_host_keys"))

test_5_1_2_private_host_keys_null_is_a_finding if "5.1.2" in ids(set("/ssh/private_host_keys", null))

test_5_1_2_private_host_keys_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"5.1.2" in ids(set("/ssh/private_host_keys", bad))
	}
}

test_5_1_2_private_host_keys_good_value_passes if {
	every ok in [[], [{"path": "/etc/ssh/k", "mode": "0600", "owner": "root", "group": "root"}]] {
		not "5.1.2" in ids(set("/ssh/private_host_keys", ok))
	}
}

test_5_1_2_entry_that_is_not_an_object_is_a_finding if {
	every bad in ["/etc/ssh/k", true, null, 1, [], ["0600", "root", "root"]] {
		findings(set("/ssh/private_host_keys", [bad]), "5.1.2") == {"Private key not collected has incorrect permissions: mode=not collected owner=not collected group=not collected"}
	}
}

test_5_1_2_entry_field_missing_null_or_wrong_type_is_a_finding if {
	entry := {"path": "/etc/ssh/k", "mode": "0600", "owner": "root", "group": "root"}
	every field in ["mode", "owner", "group"] {
		"5.1.2" in ids(set("/ssh/private_host_keys", [object.remove(entry, [field])]))
		every bad in [null, true, 0, 600, [], {}] {
			"5.1.2" in ids(set("/ssh/private_host_keys", [object.union(entry, {field: bad})]))
		}
	}
}

# ── 5.1.3 public host keys ──

test_5_1_3_public_host_keys_missing_is_a_finding if "5.1.3" in ids(drop("/ssh/public_host_keys"))

test_5_1_3_public_host_keys_null_is_a_finding if "5.1.3" in ids(set("/ssh/public_host_keys", null))

test_5_1_3_public_host_keys_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"5.1.3" in ids(set("/ssh/public_host_keys", bad))
	}
}

test_5_1_3_public_host_keys_good_value_passes if {
	every ok in [[], [{"path": "/etc/ssh/k", "mode": "0644", "owner": "root", "group": "root"}]] {
		not "5.1.3" in ids(set("/ssh/public_host_keys", ok))
	}
}

test_5_1_3_entry_that_is_not_an_object_is_a_finding if {
	every bad in ["/etc/ssh/k", true, null, 1, [], ["0644", "root", "root"]] {
		findings(set("/ssh/public_host_keys", [bad]), "5.1.3") == {"Public key not collected has incorrect permissions: mode=not collected owner=not collected group=not collected"}
	}
}

test_5_1_3_entry_field_missing_null_or_wrong_type_is_a_finding if {
	entry := {"path": "/etc/ssh/k", "mode": "0644", "owner": "root", "group": "root"}
	every field in ["mode", "owner", "group"] {
		"5.1.3" in ids(set("/ssh/public_host_keys", [object.remove(entry, [field])]))
		every bad in [null, true, 0, 644, [], {}] {
			"5.1.3" in ids(set("/ssh/public_host_keys", [object.union(entry, {field: bad})]))
		}
	}
}

# ── 5.1.4 access limited to named principals ──

access(v) := json.patch(json.remove(good, ["/ssh/config/AllowGroups"]), [{"op": "add", "path": "/ssh/config/AllowUsers", "value": v}])

test_5_1_4_no_access_directive_is_a_finding if "5.1.4" in ids(drop("/ssh/config/AllowGroups"))

test_5_1_4_null_is_a_finding if "5.1.4" in ids(access(null))

test_5_1_4_wrong_type_is_a_finding if {
	every bad in [true, false, 1, "", " ", [], [""], [1], ["alice", null], {}, {"user": "alice"}] {
		"5.1.4" in ids(access(bad))
	}
}

test_5_1_4_named_principals_pass if {
	every ok in ["alice bob", ["alice"], ["alice", "bob"]] {
		not "5.1.4" in ids(access(ok))
	}
}
