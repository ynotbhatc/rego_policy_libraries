package cis_rhel9.ssh_validation_bool_facts_test

import rego.v1

import data.cis_rhel9.ssh_validation as ssh

# Audit 2026-11-29 sweep: sshd_config_stat.exists was read as a bare truthy value, and every finding
# built its message from the raw fact, so a missing setting made the violation undefined and the
# control passed (17 of 21 controls on an empty sshd config). Only boolean true passes `exists`, and a
# missing fact keeps its finding.

ids(v) := {x.control_id | some x in v}

all_pass := {"ssh": {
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

test_all_pass_has_no_violations if {
	v := ssh.violations with input as all_pass
	count(v) == 0
}

test_exists_only_true if {
	every x in [false, "false", "true", 1, 0, null] {
		v := ssh.violations with input as json.patch(all_pass, [{"op": "replace", "path": "/ssh/sshd_config_stat/exists", "value": x}])
		"5.1.1" in ids(v)
	}
	v := ssh.violations with input as json.remove(all_pass, ["/ssh/sshd_config_stat/exists"])
	"5.1.1" in ids(v)
}

test_missing_stat_keeps_the_finding if {
	v := ssh.violations with input as json.remove(all_pass, ["/ssh/sshd_config_stat"])
	some x in v
	x.control_id == "5.1.1"
	x.finding == "sshd_config permissions: mode=not collected owner=not collected group=not collected"
}

test_empty_config_fails_every_config_control if {
	v := ssh.violations with input as {"ssh": {"config": {}}}
	every id in ["5.1.1", "5.1.2", "5.1.3", "5.1.4", "5.1.5", "5.1.6", "5.1.7", "5.1.8", "5.1.9", "5.1.10", "5.1.11", "5.1.12", "5.1.13", "5.1.14", "5.1.15", "5.1.16", "5.1.17", "5.1.18", "5.1.19", "5.1.20", "5.1.21"] {
		id in ids(v)
	}
}

test_each_missing_setting_keeps_its_finding if {
	every key, _ in all_pass.ssh.config {
		v := ssh.violations with input as json.remove(all_pass, [sprintf("/ssh/config/%s", [key])])
		count(v) > 0
	}
}

test_missing_host_key_lists_are_findings if {
	v := ssh.violations with input as json.remove(all_pass, ["/ssh/private_host_keys"])
	ids(v) == {"5.1.2"}
	w := ssh.violations with input as json.remove(all_pass, ["/ssh/public_host_keys"])
	ids(w) == {"5.1.3"}
}
