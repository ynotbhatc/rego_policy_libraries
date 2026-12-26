# METADATA
# title: "CIS RHEL 9 Benchmark v2.0.0 (legacy tree, label not verified) - Section 5.1: SSH Server Configuration (deprecated: ids are not the benchmark's)"
# custom:
#   deprecated: true
#   superseded_by: cis_rhel9.main
#   oscal_export: false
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

# DEPRECATED (validation 2026-12-25, decision 3): the control ids in this module follow no verified edition of the
# benchmark (several are v3.0.0 numbers that name other recommendations), so they cannot be matched to it. Kept, unchanged in its ids, so that
# existing callers keep working. Replacement: benchmarks/cis/rhel_9/ (CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0, generated from the workbook).
# No caller found in the compliance, Portal or demos repos, so it is left out of the OSCAL export (oscal_export: false).

import rego.v1

# CIS RHEL 9 Benchmark v2.0.0 - Section 5.1: SSH Server Configuration
# Validates SSH daemon configuration for secure remote access
#
# Version label: this legacy module carries the label "CIS RHEL 9 Benchmark v2.0.0". No v2.0.0 workbook was
# available to check it against, so the label is not verified. The module for the current benchmark is
# benchmarks/cis/rhel_9 (v3.0.0).
# Its 21 control numbers all exist as recommendation numbers in v3.0.0 (section 5.1, Configure SSH Server),
# and the MaxStartups check follows v3.0.0 5.1.18. The other checks were not compared with the v3.0.0 text.
#
# A setting that is missing or of the wrong type is a finding, never a pass: numeric settings are whole
# numbers or digit strings (a boolean or null is not a number), Banner is a path, the algorithm directives
# name at least one algorithm, and every host key entry is an object.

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
# Settings of input.ssh.config, read without regard to the case of the directive name
# =============================================================================

# sshd reads directive names without regard to case (sshd_config(5)), and `sshd -T` prints them in lower case.
# A setting is therefore found under "PermitRootLogin", "permitrootlogin" or any other spelling. When the
# object holds the same directive under two spellings with different values, the effective value is not
# known from this evidence: no value is read, and the control is reported with both values shown.
ssh_cfg_values(key) := {v |
	some k, v in input.ssh.config
	is_string(k)
	lower(k) == lower(key)
}

ssh_cfg(key) := v if {
	vs := ssh_cfg_values(key)
	count(vs) == 1
	some v in vs
}

ssh_cfg_shown(key) := ssh_cfg(key)

ssh_cfg_shown(key) := sprintf("conflicting values under directive names that differ only in case: %v", [sort(ssh_cfg_values(key))]) if {
	count(ssh_cfg_values(key)) > 1
}

ssh_cfg_shown(key) := "not set" if count(ssh_cfg_values(key)) == 0

# A whole number given as a number or as a string of digits; undefined for anything else, so a setting of the
# wrong type never satisfies a limit (to_number alone reads null as 0 and true as 1).
whole_number(x) := x if {
	is_number(x)
	round(x) == x
}

whole_number(x) := to_number(trim_space(x)) if {
	is_string(x)
	regex.match(`^\s*-?[0-9]+\s*$`, x)
}

# One field of a host key entry for the finding text. An entry that is not an object has no fields; read
# with object.get alone it raised a type error, the finding was dropped and the entry passed.
key_field(key, field) := object.get(key, field, "not collected") if {
	is_object(key)
} else := "not collected"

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
		key_field(key, "path"),
		key_field(key, "mode"),
		key_field(key, "owner"),
		key_field(key, "group"),
	]),
	"remediation": sprintf("Run: chown root:root %v && chmod 0600 %v", [key_field(key, "path"), key_field(key, "path")]),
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
		key_field(key, "path"),
		key_field(key, "mode"),
		key_field(key, "owner"),
		key_field(key, "group"),
	]),
	"remediation": sprintf("Run: chown root:root %v && chmod 0644 %v", [key_field(key, "path"), key_field(key, "path")]),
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

# An access directive names at least one principal: text that is not blank, or a list of names that are not
# blank. A boolean, a number, an object, blank text or a list holding anything else names nobody.
ssh_names_principals(v) if {
	is_string(v)
	trim_space(v) != ""
}

ssh_names_principals(v) if {
	is_array(v)
	count(v) > 0
	every name in v {
		is_string(name)
		trim_space(name) != ""
	}
}

validate_ssh_access_limited if {
	some directive in ["AllowUsers", "AllowGroups", "DenyUsers", "DenyGroups"]
	ssh_names_principals(ssh_cfg(directive))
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
	ssh_cfg("LogLevel") in ["INFO", "VERBOSE"]
}

violations contains {
	"control_id": "5.1.5",
	"title": "SSH LogLevel must use an approved value",
	"severity": "medium",
	"description": "SSH LogLevel should be set to INFO or VERBOSE for adequate logging",
	"status": "fail",
	"finding": sprintf("SSH LogLevel is set to: %v", [ssh_cfg_shown("LogLevel")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'LogLevel INFO' or 'LogLevel VERBOSE'",
} if {
	not validate_ssh_loglevel
}

# =============================================================================
# CIS 5.1.6 - SSH PAM must be turned on
# =============================================================================

validate_ssh_pam_enabled if {
	ssh_cfg("UsePAM") == "yes"
}

violations contains {
	"control_id": "5.1.6",
	"title": "SSH PAM must be turned on",
	"severity": "high",
	"description": "SSH should use PAM for additional authentication and session management",
	"status": "fail",
	"finding": sprintf("SSH UsePAM is set to: %v", [ssh_cfg_shown("UsePAM")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'UsePAM yes'",
} if {
	not validate_ssh_pam_enabled
}

# =============================================================================
# CIS 5.1.7 - SSH root login must be turned off
# =============================================================================

validate_ssh_root_login_disabled if {
	ssh_cfg("PermitRootLogin") == "no"
}

violations contains {
	"control_id": "5.1.7",
	"title": "SSH root login must be turned off",
	"severity": "critical",
	"description": "Direct root login via SSH should be disabled",
	"status": "fail",
	"finding": sprintf("SSH PermitRootLogin is set to: %v", [ssh_cfg_shown("PermitRootLogin")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'PermitRootLogin no'",
} if {
	not validate_ssh_root_login_disabled
}

# =============================================================================
# CIS 5.1.8 - SSH HostbasedAuthentication must be turned off
# =============================================================================

validate_ssh_hostbased_disabled if {
	ssh_cfg("HostbasedAuthentication") == "no"
}

violations contains {
	"control_id": "5.1.8",
	"title": "SSH HostbasedAuthentication must be turned off",
	"severity": "high",
	"description": "SSH host-based authentication should be disabled",
	"status": "fail",
	"finding": sprintf("SSH HostbasedAuthentication is set to: %v", [ssh_cfg_shown("HostbasedAuthentication")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'HostbasedAuthentication no'",
} if {
	not validate_ssh_hostbased_disabled
}

# =============================================================================
# CIS 5.1.9 - SSH PermitEmptyPasswords must be turned off
# =============================================================================

validate_ssh_empty_passwords_disabled if {
	ssh_cfg("PermitEmptyPasswords") == "no"
}

violations contains {
	"control_id": "5.1.9",
	"title": "SSH PermitEmptyPasswords must be turned off",
	"severity": "critical",
	"description": "SSH should not permit empty passwords",
	"status": "fail",
	"finding": sprintf("SSH PermitEmptyPasswords is set to: %v", [ssh_cfg_shown("PermitEmptyPasswords")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'PermitEmptyPasswords no'",
} if {
	not validate_ssh_empty_passwords_disabled
}

# =============================================================================
# CIS 5.1.10 - SSH PermitUserEnvironment must be turned off
# =============================================================================

validate_ssh_user_environment_disabled if {
	ssh_cfg("PermitUserEnvironment") == "no"
}

violations contains {
	"control_id": "5.1.10",
	"title": "SSH PermitUserEnvironment must be turned off",
	"severity": "high",
	"description": "SSH should not permit user environment variables",
	"status": "fail",
	"finding": sprintf("SSH PermitUserEnvironment is set to: %v", [ssh_cfg_shown("PermitUserEnvironment")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'PermitUserEnvironment no'",
} if {
	not validate_ssh_user_environment_disabled
}

# =============================================================================
# CIS 5.1.11 - SSH IgnoreRhosts must be turned on
# =============================================================================

validate_ssh_ignore_rhosts if {
	ssh_cfg("IgnoreRhosts") == "yes"
}

violations contains {
	"control_id": "5.1.11",
	"title": "SSH IgnoreRhosts must be turned on",
	"severity": "high",
	"description": "SSH should ignore .rhosts and .shosts files",
	"status": "fail",
	"finding": sprintf("SSH IgnoreRhosts is set to: %v", [ssh_cfg_shown("IgnoreRhosts")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'IgnoreRhosts yes'",
} if {
	not validate_ssh_ignore_rhosts
}

# =============================================================================
# CIS 5.1.12 - SSH X11 forwarding must be turned off
# =============================================================================

validate_ssh_x11_forwarding_disabled if {
	ssh_cfg("X11Forwarding") == "no"
}

violations contains {
	"control_id": "5.1.12",
	"title": "SSH X11 forwarding must be turned off",
	"severity": "medium",
	"description": "SSH X11 forwarding should be disabled unless specifically required",
	"status": "fail",
	"finding": sprintf("SSH X11Forwarding is set to: %v", [ssh_cfg_shown("X11Forwarding")]),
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

# The algorithms a directive names: at least one, each a name. An empty value, an empty list or a list
# holding anything but names is not evidence that no weak algorithm is offered.
ssh_algorithms(key) := algos if {
	algos := ssh_algorithm_list(ssh_cfg(key))
	count(algos) > 0
	every a in algos {
		is_string(a)
		trim_space(a) != ""
	}
}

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

# An unset, empty or unparsable Ciphers directive is missing evidence, not a pass.
validate_ssh_strong_ciphers if {
	algos := ssh_algorithms("Ciphers")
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
	"finding": sprintf("SSH is configured with weak ciphers: %v", [ssh_cfg_shown("Ciphers")]),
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

# An unset, empty or unparsable MACs directive is missing evidence, not a pass.
validate_ssh_strong_macs if {
	algos := ssh_algorithms("MACs")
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
	"finding": sprintf("SSH is configured with weak MACs: %v", [ssh_cfg_shown("MACs")]),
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

# An unset, empty or unparsable KexAlgorithms directive is missing evidence, not a pass.
validate_ssh_strong_kex if {
	algos := ssh_algorithms("KexAlgorithms")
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
	"finding": sprintf("SSH is configured with weak key exchange algorithms: %v", [ssh_cfg_shown("KexAlgorithms")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256'",
} if {
	not validate_ssh_strong_kex
}

# =============================================================================
# CIS 5.1.16 - SSH Idle Timeout Interval must be explicitly configured
# =============================================================================

validate_ssh_idle_timeout if {
	interval := whole_number(ssh_cfg("ClientAliveInterval"))
	interval >= 1
	interval <= 900
	count_max := whole_number(ssh_cfg("ClientAliveCountMax"))
	count_max >= 1 # 0 never ends an unresponsive session
	count_max <= 3
}

violations contains {
	"control_id": "5.1.16",
	"title": "SSH Idle Timeout Interval must be explicitly configured",
	"severity": "medium",
	"description": "SSH idle timeout should be configured to automatically disconnect idle sessions",
	"status": "fail",
	"finding": sprintf("SSH timeout settings: ClientAliveInterval=%v ClientAliveCountMax=%v", [
		ssh_cfg_shown("ClientAliveInterval"),
		ssh_cfg_shown("ClientAliveCountMax"),
	]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'ClientAliveInterval 300' and 'ClientAliveCountMax 3'",
} if {
	not validate_ssh_idle_timeout
}

# =============================================================================
# CIS 5.1.17 - required value of SSH LoginGraceTime is one minute or less
# =============================================================================

validate_ssh_login_grace_time if {
	seconds := whole_number(ssh_cfg("LoginGraceTime"))
	seconds >= 1
	seconds <= 60
}

violations contains {
	"control_id": "5.1.17",
	"title": "required value of SSH LoginGraceTime is one minute or less",
	"severity": "medium",
	"description": "SSH LoginGraceTime should be limited to reduce connection resource usage",
	"status": "fail",
	"finding": sprintf("SSH LoginGraceTime is set to: %v seconds", [ssh_cfg_shown("LoginGraceTime")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'LoginGraceTime 60'",
} if {
	not validate_ssh_login_grace_time
}

# =============================================================================
# CIS 5.1.18 - SSH warning banner must be explicitly configured
# =============================================================================

validate_ssh_banner if {
	# a path: text that is not blank and not "none" (sshd reads "none" without regard to case)
	banner := ssh_cfg("Banner")
	is_string(banner)
	trim_space(banner) != ""
	lower(trim_space(banner)) != "none"
}

violations contains {
	"control_id": "5.1.18",
	"title": "SSH warning banner must be explicitly configured",
	"severity": "low",
	"description": "SSH should display a warning banner before authentication",
	"status": "fail",
	"finding": sprintf("SSH Banner is set to: %v", [ssh_cfg_shown("Banner")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'Banner /etc/issue.net'",
} if {
	not validate_ssh_banner
}

# =============================================================================
# CIS 5.1.19 - required value of SSH MaxAuthTries is 4 or less
# =============================================================================

validate_ssh_max_auth_tries if {
	tries := whole_number(ssh_cfg("MaxAuthTries"))
	tries >= 1
	tries <= 4
}

violations contains {
	"control_id": "5.1.19",
	"title": "required value of SSH MaxAuthTries is 4 or less",
	"severity": "medium",
	"description": "SSH should limit authentication attempts to prevent brute force attacks",
	"status": "fail",
	"finding": sprintf("SSH MaxAuthTries is set to: %v", [ssh_cfg_shown("MaxAuthTries")]),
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
	is_string(ssh_cfg("MaxStartups"))
	m := regex.find_all_string_submatch_n(`^\s*(\d+):(\d+):(\d+)\s*$`, ssh_cfg("MaxStartups"), 1)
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
	"finding": sprintf("SSH MaxStartups is set to: %v", [ssh_cfg_shown("MaxStartups")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'MaxStartups 10:30:60'",
} if {
	not validate_ssh_max_startups
}

# =============================================================================
# CIS 5.1.21 - SSH MaxSessions must be limited to named principals
# =============================================================================

validate_ssh_max_sessions if {
	sessions := whole_number(ssh_cfg("MaxSessions"))
	sessions >= 1
	sessions <= 10
}

violations contains {
	"control_id": "5.1.21",
	"title": "SSH MaxSessions must be limited to named principals",
	"severity": "low",
	"description": "SSH should limit the number of concurrent sessions per connection",
	"status": "fail",
	"finding": sprintf("SSH MaxSessions is set to: %v", [ssh_cfg_shown("MaxSessions")]),
	"remediation": "Edit /etc/ssh/sshd_config and set 'MaxSessions 10'",
} if {
	not validate_ssh_max_sessions
}

# =============================================================================
# Summary Functions
# =============================================================================

# Collect all SSH violations
ssh_violations := violations

# The controls of this module: 5.1.1 to 5.1.21
ssh_control_ids := {sprintf("5.1.%d", [n]) | some n in numbers.range(1, 21)}

# Controls with at least one finding. A control is counted once however many findings it has (5.1.2 and
# 5.1.3 report one per key file).
failed_ssh_controls := {v.control_id |
	some v in violations
	v.control_id in ssh_control_ids
}

# Count total SSH controls
total_ssh_controls := count(ssh_control_ids)

# Count passed SSH controls
passed_ssh_controls := total_ssh_controls - count(failed_ssh_controls)

# SSH compliance percentage
ssh_compliance_percentage := (passed_ssh_controls / total_ssh_controls) * 100
