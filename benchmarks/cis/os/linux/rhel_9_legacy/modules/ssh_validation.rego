# METADATA
# title: "CIS RHEL 9 Benchmark v2.0.0 (legacy tree, label not verified) - Section 5.1: SSH Server Configuration"
# custom:
#   class: security
#   framework: cis_os
#   source: cis
#   domains: [linux]
#   coverage:
#     checks: 21
#     cited: 21
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: self
#     as_of: v2.4.2
package cis_rhel9.ssh_validation

import rego.v1

# CIS RHEL 9 Benchmark v2.0.0 - Section 5.1: SSH Server Configuration
# Validates SSH daemon configuration for secure remote access
#
# Version label: this legacy module carries the label "CIS RHEL 9 Benchmark v2.0.0". No v2.0.0 workbook was
# available to check it against, so the label is not verified. The module for the current benchmark is
# benchmarks/cis/rhel_9 (v3.0.0).
# Its 21 control numbers all exist as recommendation numbers in v3.0.0 (section 5.1, Configure SSH Server),
# and the MaxStartups check follows v3.0.0 5.1.18. The other checks were not compared with the v3.0.0 text.

# =============================================================================
# CIS 5.1.1 - owner, group, and mode of /etc/ssh/sshd_config must be tightened
# =============================================================================

# exists is a yes/no fact: only the boolean true passes (audit 2026-11-29 sweep; the library rule since
# #358 / #361). Findings read every fact with object.get, so a missing fact still produces the finding
# instead of dropping it (an undefined sprintf argument used to drop the violation, and a missing
# setting passed).
validate_sshd_config_permissions if {
	input.ssh.sshd_config_stat.exists == true
	input.ssh.sshd_config_stat.mode == "0600"
	input.ssh.sshd_config_stat.owner == "root"
	input.ssh.sshd_config_stat.group == "root"
}

violations contains {
	"control_id": "5.1.1",
	"title": "owner, group, and mode of /etc/ssh/sshd_config must be tightened",
	"severity": "high",
	"description": "The /etc/ssh/sshd_config file must be owned by root and have mode 0600",
	"status": "fail",
	"finding": sprintf("sshd_config permissions: mode=%v owner=%v group=%v", [
		object.get(input, ["ssh", "sshd_config_stat", "mode"], "not collected"),
		object.get(input, ["ssh", "sshd_config_stat", "owner"], "not collected"),
		object.get(input, ["ssh", "sshd_config_stat", "group"], "not collected"),
	]),
	"remediation": "Run: chown root:root /etc/ssh/sshd_config && chmod 0600 /etc/ssh/sshd_config",
} if {
	not validate_sshd_config_permissions
}

# =============================================================================
# CIS 5.1.2 - owner, group, and mode of SSH private host key files must be tightened
# =============================================================================

validate_ssh_private_key_permissions(key) if {
	key.mode == "0600"
	key.owner == "root"
	key.group in ["root", "ssh_keys"]
}

violations contains {
	"control_id": "5.1.2",
	"title": "owner, group, and mode of SSH private host key files must be tightened",
	"severity": "critical",
	"description": "SSH private host keys must be protected with mode 0600 and owned by root",
	"status": "fail",
	"finding": sprintf("Private key %v has incorrect permissions: mode=%v owner=%v group=%v", [
		object.get(key, "path", "not collected"),
		object.get(key, "mode", "not collected"),
		object.get(key, "owner", "not collected"),
		object.get(key, "group", "not collected"),
	]),
	"remediation": sprintf("Run: chown root:root %v && chmod 0600 %v", [object.get(key, "path", "not collected"), object.get(key, "path", "not collected")]),
} if {
	some key in input.ssh.private_host_keys
	not validate_ssh_private_key_permissions(key)
}

violations contains {
	"control_id": "5.1.2",
	"title": "owner, group, and mode of SSH private host key files must be tightened",
	"severity": "critical",
	"description": "SSH private host keys must be protected with mode 0600 and owned by root",
	"status": "fail",
	"finding": "evidence missing: ssh.private_host_keys not collected (a list is required, empty when the host has none)",
	"remediation": "Collect the mode, owner and group of every /etc/ssh/ssh_host_*_key file",
} if {
	not is_array(object.get(input, ["ssh", "private_host_keys"], null))
}

# =============================================================================
# CIS 5.1.3 - owner, group, and mode of SSH public host key files must be tightened
# =============================================================================

validate_ssh_public_key_permissions(key) if {
	key.mode == "0644"
	key.owner == "root"
	key.group == "root"
}

violations contains {
	"control_id": "5.1.3",
	"title": "owner, group, and mode of SSH public host key files must be tightened",
	"severity": "medium",
	"description": "SSH public host keys should have mode 0644 and be owned by root",
	"status": "fail",
	"finding": sprintf("Public key %v has incorrect permissions: mode=%v owner=%v group=%v", [
		object.get(key, "path", "not collected"),
		object.get(key, "mode", "not collected"),
		object.get(key, "owner", "not collected"),
		object.get(key, "group", "not collected"),
	]),
	"remediation": sprintf("Run: chown root:root %v && chmod 0644 %v", [object.get(key, "path", "not collected"), object.get(key, "path", "not collected")]),
} if {
	some key in input.ssh.public_host_keys
	not validate_ssh_public_key_permissions(key)
}

violations contains {
	"control_id": "5.1.3",
	"title": "owner, group, and mode of SSH public host key files must be tightened",
	"severity": "medium",
	"description": "SSH public host keys should have mode 0644 and be owned by root",
	"status": "fail",
	"finding": "evidence missing: ssh.public_host_keys not collected (a list is required, empty when the host has none)",
	"remediation": "Collect the mode, owner and group of every /etc/ssh/ssh_host_*_key.pub file",
} if {
	not is_array(object.get(input, ["ssh", "public_host_keys"], null))
}

# =============================================================================
# CIS 5.1.4 - SSH access must be limited to named principals
# =============================================================================

validate_ssh_access_limited if {
	count(input.ssh.config.AllowUsers) > 0
}

validate_ssh_access_limited if {
	count(input.ssh.config.AllowGroups) > 0
}

validate_ssh_access_limited if {
	count(input.ssh.config.DenyUsers) > 0
}

validate_ssh_access_limited if {
	count(input.ssh.config.DenyGroups) > 0
}

violations contains {
	"control_id": "5.1.4",
	"title": "SSH access must be limited to named principals",
	"severity": "high",
	"description": "SSH access should be limited using AllowUsers, AllowGroups, DenyUsers, or DenyGroups",
	"status": "fail",
	"finding": "No SSH access restrictions configured (AllowUsers, AllowGroups, DenyUsers, DenyGroups)",
	"remediation": "Edit /etc/ssh/sshd_config and add AllowUsers or AllowGroups directive to limit SSH access",
} if {
	not validate_ssh_access_limited
}

# =============================================================================
# CIS 5.1.5 - SSH LogLevel must use an approved value
# =============================================================================

validate_ssh_loglevel if {
	input.ssh.config.LogLevel in ["INFO", "VERBOSE"]
}

violations contains {
	"control_id": "5.1.5",
	"title": "SSH LogLevel must use an approved value",
	"severity": "medium",
	"description": "SSH LogLevel should be set to INFO or VERBOSE for adequate logging",
	"status": "fail",
	"finding": sprintf("SSH LogLevel is set to: %v", [object.get(input, ["ssh", "config", "LogLevel"], "not set")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'LogLevel INFO' or 'LogLevel VERBOSE'",
} if {
	not validate_ssh_loglevel
}

# =============================================================================
# CIS 5.1.6 - SSH PAM must be turned on
# =============================================================================

validate_ssh_pam_enabled if {
	input.ssh.config.UsePAM == "yes"
}

violations contains {
	"control_id": "5.1.6",
	"title": "SSH PAM must be turned on",
	"severity": "high",
	"description": "SSH should use PAM for additional authentication and session management",
	"status": "fail",
	"finding": sprintf("SSH UsePAM is set to: %v", [object.get(input, ["ssh", "config", "UsePAM"], "not set")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'UsePAM yes'",
} if {
	not validate_ssh_pam_enabled
}

# =============================================================================
# CIS 5.1.7 - SSH root login must be turned off
# =============================================================================

validate_ssh_root_login_disabled if {
	input.ssh.config.PermitRootLogin == "no"
}

violations contains {
	"control_id": "5.1.7",
	"title": "SSH root login must be turned off",
	"severity": "critical",
	"description": "Direct root login via SSH should be disabled",
	"status": "fail",
	"finding": sprintf("SSH PermitRootLogin is set to: %v", [object.get(input, ["ssh", "config", "PermitRootLogin"], "not set")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'PermitRootLogin no'",
} if {
	not validate_ssh_root_login_disabled
}

# =============================================================================
# CIS 5.1.8 - SSH HostbasedAuthentication must be turned off
# =============================================================================

validate_ssh_hostbased_disabled if {
	input.ssh.config.HostbasedAuthentication == "no"
}

violations contains {
	"control_id": "5.1.8",
	"title": "SSH HostbasedAuthentication must be turned off",
	"severity": "high",
	"description": "SSH host-based authentication should be disabled",
	"status": "fail",
	"finding": sprintf("SSH HostbasedAuthentication is set to: %v", [object.get(input, ["ssh", "config", "HostbasedAuthentication"], "not set")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'HostbasedAuthentication no'",
} if {
	not validate_ssh_hostbased_disabled
}

# =============================================================================
# CIS 5.1.9 - SSH PermitEmptyPasswords must be turned off
# =============================================================================

validate_ssh_empty_passwords_disabled if {
	input.ssh.config.PermitEmptyPasswords == "no"
}

violations contains {
	"control_id": "5.1.9",
	"title": "SSH PermitEmptyPasswords must be turned off",
	"severity": "critical",
	"description": "SSH should not permit empty passwords",
	"status": "fail",
	"finding": sprintf("SSH PermitEmptyPasswords is set to: %v", [object.get(input, ["ssh", "config", "PermitEmptyPasswords"], "not set")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'PermitEmptyPasswords no'",
} if {
	not validate_ssh_empty_passwords_disabled
}

# =============================================================================
# CIS 5.1.10 - SSH PermitUserEnvironment must be turned off
# =============================================================================

validate_ssh_user_environment_disabled if {
	input.ssh.config.PermitUserEnvironment == "no"
}

violations contains {
	"control_id": "5.1.10",
	"title": "SSH PermitUserEnvironment must be turned off",
	"severity": "high",
	"description": "SSH should not permit user environment variables",
	"status": "fail",
	"finding": sprintf("SSH PermitUserEnvironment is set to: %v", [object.get(input, ["ssh", "config", "PermitUserEnvironment"], "not set")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'PermitUserEnvironment no'",
} if {
	not validate_ssh_user_environment_disabled
}

# =============================================================================
# CIS 5.1.11 - SSH IgnoreRhosts must be turned on
# =============================================================================

validate_ssh_ignore_rhosts if {
	input.ssh.config.IgnoreRhosts == "yes"
}

violations contains {
	"control_id": "5.1.11",
	"title": "SSH IgnoreRhosts must be turned on",
	"severity": "high",
	"description": "SSH should ignore .rhosts and .shosts files",
	"status": "fail",
	"finding": sprintf("SSH IgnoreRhosts is set to: %v", [object.get(input, ["ssh", "config", "IgnoreRhosts"], "not set")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'IgnoreRhosts yes'",
} if {
	not validate_ssh_ignore_rhosts
}

# =============================================================================
# CIS 5.1.12 - SSH X11 forwarding must be turned off
# =============================================================================

validate_ssh_x11_forwarding_disabled if {
	input.ssh.config.X11Forwarding == "no"
}

violations contains {
	"control_id": "5.1.12",
	"title": "SSH X11 forwarding must be turned off",
	"severity": "medium",
	"description": "SSH X11 forwarding should be disabled unless specifically required",
	"status": "fail",
	"finding": sprintf("SSH X11Forwarding is set to: %v", [object.get(input, ["ssh", "config", "X11Forwarding"], "not set")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'X11Forwarding no'",
} if {
	not validate_ssh_x11_forwarding_disabled
}

# =============================================================================
# CIS 5.1.13 - only strong ciphers must be used
# =============================================================================

# Algorithm directives arrive as a list or as the comma-separated sshd value.
ssh_algorithm_list(v) := v if is_array(v)

ssh_algorithm_list(v) := [trim_space(x) | some x in split(v, ",")] if is_string(v)

weak_ciphers := [
	"3des-cbc",
	"aes128-cbc",
	"aes192-cbc",
	"aes256-cbc",
	"arcfour",
	"arcfour128",
	"arcfour256",
	"blowfish-cbc",
	"cast128-cbc",
	"rijndael-cbc@lysator.liu.se",
]

# An unset or unparsable Ciphers directive is missing evidence, not a pass.
validate_ssh_strong_ciphers if {
	algos := ssh_algorithm_list(input.ssh.config.Ciphers)
	count([cipher |
		some cipher in algos
		cipher in weak_ciphers
	]) == 0
}

violations contains {
	"control_id": "5.1.13",
	"title": "only strong ciphers must be used",
	"severity": "high",
	"description": "SSH should only use strong encryption ciphers",
	"status": "fail",
	"finding": sprintf("SSH is configured with weak ciphers: %v", [object.get(input, ["ssh", "config", "Ciphers"], "not set")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr'",
} if {
	not validate_ssh_strong_ciphers
}

# =============================================================================
# CIS 5.1.14 - only strong MAC algorithms must be used
# =============================================================================

weak_macs := [
	"hmac-md5",
	"hmac-md5-96",
	"hmac-ripemd160",
	"hmac-sha1",
	"hmac-sha1-96",
	"umac-64@openssh.com",
	"hmac-md5-etm@openssh.com",
	"hmac-md5-96-etm@openssh.com",
	"hmac-ripemd160-etm@openssh.com",
	"hmac-sha1-etm@openssh.com",
	"hmac-sha1-96-etm@openssh.com",
	"umac-64-etm@openssh.com",
]

# An unset or unparsable MACs directive is missing evidence, not a pass.
validate_ssh_strong_macs if {
	algos := ssh_algorithm_list(input.ssh.config.MACs)
	count([mac |
		some mac in algos
		mac in weak_macs
	]) == 0
}

violations contains {
	"control_id": "5.1.14",
	"title": "only strong MAC algorithms must be used",
	"severity": "high",
	"description": "SSH should only use strong MAC algorithms",
	"status": "fail",
	"finding": sprintf("SSH is configured with weak MACs: %v", [object.get(input, ["ssh", "config", "MACs"], "not set")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256'",
} if {
	not validate_ssh_strong_macs
}

# =============================================================================
# CIS 5.1.15 - only strong Key Exchange algorithms must be used
# =============================================================================

weak_kex := [
	"diffie-hellman-group1-sha1",
	"diffie-hellman-group14-sha1",
	"diffie-hellman-group-exchange-sha1",
]

# An unset or unparsable KexAlgorithms directive is missing evidence, not a pass.
validate_ssh_strong_kex if {
	algos := ssh_algorithm_list(input.ssh.config.KexAlgorithms)
	count([kex |
		some kex in algos
		kex in weak_kex
	]) == 0
}

violations contains {
	"control_id": "5.1.15",
	"title": "only strong Key Exchange algorithms must be used",
	"severity": "high",
	"description": "SSH should only use strong key exchange algorithms",
	"status": "fail",
	"finding": sprintf("SSH is configured with weak key exchange algorithms: %v", [object.get(input, ["ssh", "config", "KexAlgorithms"], "not set")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256'",
} if {
	not validate_ssh_strong_kex
}

# =============================================================================
# CIS 5.1.16 - SSH Idle Timeout Interval must be explicitly configured
# =============================================================================

validate_ssh_idle_timeout if {
	to_number(input.ssh.config.ClientAliveInterval) > 0
	to_number(input.ssh.config.ClientAliveInterval) <= 900
	to_number(input.ssh.config.ClientAliveCountMax) > 0 # 0 never ends an unresponsive session
	to_number(input.ssh.config.ClientAliveCountMax) <= 3
}

violations contains {
	"control_id": "5.1.16",
	"title": "SSH Idle Timeout Interval must be explicitly configured",
	"severity": "medium",
	"description": "SSH idle timeout should be configured to automatically disconnect idle sessions",
	"status": "fail",
	"finding": sprintf("SSH timeout settings: ClientAliveInterval=%v ClientAliveCountMax=%v", [
		object.get(input, ["ssh", "config", "ClientAliveInterval"], "not set"),
		object.get(input, ["ssh", "config", "ClientAliveCountMax"], "not set"),
	]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'ClientAliveInterval 300' and 'ClientAliveCountMax 3'",
} if {
	not validate_ssh_idle_timeout
}

# =============================================================================
# CIS 5.1.17 - required value of SSH LoginGraceTime is one minute or less
# =============================================================================

validate_ssh_login_grace_time if {
	to_number(input.ssh.config.LoginGraceTime) > 0
	to_number(input.ssh.config.LoginGraceTime) <= 60
}

violations contains {
	"control_id": "5.1.17",
	"title": "required value of SSH LoginGraceTime is one minute or less",
	"severity": "medium",
	"description": "SSH LoginGraceTime should be limited to reduce connection resource usage",
	"status": "fail",
	"finding": sprintf("SSH LoginGraceTime is set to: %v seconds", [object.get(input, ["ssh", "config", "LoginGraceTime"], "not set")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'LoginGraceTime 60'",
} if {
	not validate_ssh_login_grace_time
}

# =============================================================================
# CIS 5.1.18 - SSH warning banner must be explicitly configured
# =============================================================================

validate_ssh_banner if {
	input.ssh.config.Banner != "none"
	input.ssh.config.Banner != ""
}

violations contains {
	"control_id": "5.1.18",
	"title": "SSH warning banner must be explicitly configured",
	"severity": "low",
	"description": "SSH should display a warning banner before authentication",
	"status": "fail",
	"finding": sprintf("SSH Banner is set to: %v", [object.get(input, ["ssh", "config", "Banner"], "not set")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'Banner /etc/issue.net'",
} if {
	not validate_ssh_banner
}

# =============================================================================
# CIS 5.1.19 - required value of SSH MaxAuthTries is 4 or less
# =============================================================================

validate_ssh_max_auth_tries if {
	to_number(input.ssh.config.MaxAuthTries) <= 4
	to_number(input.ssh.config.MaxAuthTries) > 0
}

violations contains {
	"control_id": "5.1.19",
	"title": "required value of SSH MaxAuthTries is 4 or less",
	"severity": "medium",
	"description": "SSH should limit authentication attempts to prevent brute force attacks",
	"status": "fail",
	"finding": sprintf("SSH MaxAuthTries is set to: %v", [object.get(input, ["ssh", "config", "MaxAuthTries"], "not set")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'MaxAuthTries 4'",
} if {
	not validate_ssh_max_auth_tries
}

# =============================================================================
# CIS 5.1.20 - SSH MaxStartups must be explicitly configured
# =============================================================================

# 10:30:60 or more restrictive, each part compared (CIS RHEL 9 v3.0.0 5.1.18: the audit reports a start over
# 10, a rate over 30 or a full count over 60). Any value holding a colon passed here before 2026-12-16
# (100:100:100 did).
validate_ssh_max_startups if {
	is_string(input.ssh.config.MaxStartups)
	m := regex.find_all_string_submatch_n(`^\s*(\d+):(\d+):(\d+)\s*$`, input.ssh.config.MaxStartups, 1)
	to_number(m[0][1]) <= 10
	to_number(m[0][2]) <= 30
	to_number(m[0][3]) <= 60
}

violations contains {
	"control_id": "5.1.20",
	"title": "SSH MaxStartups must be 10:30:60 or more restrictive",
	"severity": "medium",
	"description": "SSH MaxStartups should be configured to limit concurrent unauthenticated connections",
	"status": "fail",
	"finding": sprintf("SSH MaxStartups is set to: %v", [object.get(input, ["ssh", "config", "MaxStartups"], "not set")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'MaxStartups 10:30:60'",
} if {
	not validate_ssh_max_startups
}

# =============================================================================
# CIS 5.1.21 - SSH MaxSessions must be limited to named principals
# =============================================================================

validate_ssh_max_sessions if {
	to_number(input.ssh.config.MaxSessions) <= 10
	to_number(input.ssh.config.MaxSessions) > 0
}

violations contains {
	"control_id": "5.1.21",
	"title": "SSH MaxSessions must be limited to named principals",
	"severity": "low",
	"description": "SSH should limit the number of concurrent sessions per connection",
	"status": "fail",
	"finding": sprintf("SSH MaxSessions is set to: %v", [object.get(input, ["ssh", "config", "MaxSessions"], "not set")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'MaxSessions 10'",
} if {
	not validate_ssh_max_sessions
}

# =============================================================================
# Summary Functions
# =============================================================================

# Collect all SSH violations
ssh_violations := violations

# Count total SSH controls
total_ssh_controls := 21

# Count passed SSH controls
passed_ssh_controls := total_ssh_controls - count(ssh_violations)

# SSH compliance percentage
ssh_compliance_percentage := (passed_ssh_controls / total_ssh_controls) * 100
