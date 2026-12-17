# METADATA
# title: "CIS Benchmark - Access, Authentication and Authorization"
# custom:
#   class: security
#   framework: cis_os
#   source: cis
#   domains: [linux]
#   coverage:
#     checks: 26
#     cited: 0
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.4.2
package cis.access_control

import rego.v1

# CIS Benchmark - Access, Authentication and Authorization
# Section 5: Access, Authentication and Authorization

# Parse a string of octal digits ("644", "0644", "0o644") to an integer; undefined for anything else.
# A file mode is read from a string only. A JSON number is not read: 644 prints as "644" and would be read as
# octal 644, while a collector that sends the stat mode as a number sends 420 for the same file.
octal(s) := n if {
	is_string(s)
	t := trim_prefix(lower(trim_space(s)), "0o")
	regex.match(`^[0-7]{1,4}$`, t)
	p := concat("", [substring("0000", 0, 4 - count(t)), t])
	ds := [to_number(substring(p, i, 1)) | some i in numbers.range(0, 3)]
	n := ((ds[0] * 512) + (ds[1] * 64)) + ((ds[2] * 8) + ds[3])
}

# true when mode grants nothing beyond max (both strings of octal digits)
mode_within(mode, max) if bits.and(octal(mode), bits.and(bits.negate(octal(max)), 4095)) == 0

# true for a value that is a file mode, within a limit or not: a string of octal digits
mode_readable(m) if octal(m) >= 0

# SSH configuration as normalized lines: comments dropped, the keyword lower-cased, one space between the
# keyword and its value, whitespace in the value collapsed. sshd reads keywords without regard to case and
# accepts "Keyword value", "Keyword=value" and "Keyword = value" (sshd_config(5)), so "permitrootlogin yes",
# "PermitRootLogin=yes" and "PermitRootLogin yes" are the same setting here. The value keeps its case.
# The fact may be an array of lines or the raw file text.
ssh_config_lines := lines if {
	is_array(input.ssh_config)
	lines := [norm |
		some raw in input.ssh_config
		norm := ssh_normal_line(raw)
		not startswith(norm, "#")
		norm != ""
	]
} else := lines if {
	is_string(input.ssh_config)
	lines := [norm |
		some raw in split(input.ssh_config, "\n")
		norm := ssh_normal_line(raw)
		not startswith(norm, "#")
		norm != ""
	]
}

# keyword and value of one line; a line with a keyword only is the lower-cased keyword
ssh_normal_line(raw) := norm if {
	m := regex.find_all_string_submatch_n(`^([^\s=#]+)(?:\s*=\s*|\s+)(\S.*)$`, trim_space(raw), 1)
	count(m) > 0
	norm := concat(" ", [lower(m[0][1]), regex.replace(m[0][2], `\s+`, " ")])
} else := lower(trim_right(trim_space(raw), "= \t"))

# sshd keeps the first value it reads for a keyword, which CIS RHEL 8 v4.0.0 notes under 5.1.9, 5.1.15 and
# 5.1.20 (the first occurrence of an option wins). A later line with the required value does not undo
# an earlier one, so every keyword below is judged on its first line, whatever case it is written in.
# (Match blocks are not interpreted: the effective `sshd -T` output is what the per-release modules read.)
ssh_first_line(keyword) := ssh_config_lines[idx[0]] if {
	key := lower(keyword)
	idx := [i | some i, l in ssh_config_lines; ssh_line_keyword(l) == key]
	count(idx) > 0
}

ssh_line_keyword(line) := split(line, " ")[0]

# the value of the first line of a keyword ("" when the line has the keyword only)
ssh_first_value(keyword) := trim_prefix(ssh_first_line(keyword), concat("", [lower(keyword), " "]))

# "Keyword value": the first line of the keyword carries exactly this value
ssh_setting_is(line) if {
	parts := split(line, " ")
	ssh_first_line(parts[0]) == concat(" ", [lower(parts[0]), concat(" ", array.slice(parts, 1, count(parts)))])
}

# CIS 5.1.1 - cron daemon must be turned on
default cron_enabled := false

cron_enabled if {
	input.services.cron.enabled == true
}

# CIS 5.1.2 - owner, group, and mode of /etc/crontab must be tightened
default crontab_permissions := false

crontab_permissions if {
	mode_within(input.file_permissions["/etc/crontab"].mode, "0600")
	input.file_permissions["/etc/crontab"].owner == "root"
	input.file_permissions["/etc/crontab"].group == "root"
}

# CIS 5.1.3 - owner, group, and mode of /etc/cron.hourly must be tightened
default cron_hourly_permissions := false

cron_hourly_permissions if {
	mode_within(input.file_permissions["/etc/cron.hourly"].mode, "0700")
	input.file_permissions["/etc/cron.hourly"].owner == "root"
	input.file_permissions["/etc/cron.hourly"].group == "root"
}

# CIS 5.1.4 - owner, group, and mode of /etc/cron.daily must be tightened
default cron_daily_permissions := false

cron_daily_permissions if {
	mode_within(input.file_permissions["/etc/cron.daily"].mode, "0700")
	input.file_permissions["/etc/cron.daily"].owner == "root"
	input.file_permissions["/etc/cron.daily"].group == "root"
}

# CIS 5.1.5 - owner, group, and mode of /etc/cron.weekly must be tightened
default cron_weekly_permissions := false

cron_weekly_permissions if {
	mode_within(input.file_permissions["/etc/cron.weekly"].mode, "0700")
	input.file_permissions["/etc/cron.weekly"].owner == "root"
	input.file_permissions["/etc/cron.weekly"].group == "root"
}

# CIS 5.1.6 - owner, group, and mode of /etc/cron.monthly must be tightened
default cron_monthly_permissions := false

cron_monthly_permissions if {
	mode_within(input.file_permissions["/etc/cron.monthly"].mode, "0700")
	input.file_permissions["/etc/cron.monthly"].owner == "root"
	input.file_permissions["/etc/cron.monthly"].group == "root"
}

# CIS 5.2.1 - owner, group, and mode of /etc/ssh/sshd_config must be tightened
default sshd_config_permissions := false

sshd_config_permissions if {
	mode_within(input.file_permissions["/etc/ssh/sshd_config"].mode, "0600")
	input.file_permissions["/etc/ssh/sshd_config"].owner == "root"
	input.file_permissions["/etc/ssh/sshd_config"].group == "root"
}

# CIS 5.2.2 - SSH access must be limited to named principals
default ssh_access_limited := false

ssh_access_limited if {
	# Check if AllowUsers, AllowGroups, DenyUsers, or DenyGroups are configured
	count([x | x := ssh_config_lines[_]; startswith(x, "allowusers ")]) > 0
}

ssh_access_limited if {
	count([x | x := ssh_config_lines[_]; startswith(x, "allowgroups ")]) > 0
}

ssh_access_limited if {
	count([x | x := ssh_config_lines[_]; startswith(x, "denyusers ")]) > 0
}

ssh_access_limited if {
	count([x | x := ssh_config_lines[_]; startswith(x, "denygroups ")]) > 0
}

# CIS 5.2.3 - owner, group, and mode of SSH private host key files must be tightened
default ssh_private_key_permissions := false

ssh_private_key_permissions if {
	count(input.ssh_private_keys) > 0
	every key in input.ssh_private_keys {
		mode_within(input.file_permissions[key].mode, "0600")
		input.file_permissions[key].owner == "root"
		input.file_permissions[key].group == "root"
	}
}

# CIS 5.2.4 - owner, group, and mode of SSH public host key files must be tightened
default ssh_public_key_permissions := false

ssh_public_key_permissions if {
	count(input.ssh_public_keys) > 0
	every key in input.ssh_public_keys {
		mode_within(input.file_permissions[key].mode, "0644")
		input.file_permissions[key].owner == "root"
		input.file_permissions[key].group == "root"
	}
}

# CIS 5.2.5 - SSH LogLevel must use an approved value
default ssh_loglevel_appropriate := false

ssh_loglevel_appropriate if {
	ssh_setting_is("LogLevel INFO")
}

ssh_loglevel_appropriate if {
	ssh_setting_is("LogLevel VERBOSE")
}

# CIS 5.2.6 - SSH X11 forwarding must be turned off
default ssh_x11_forwarding_disabled := false

ssh_x11_forwarding_disabled if {
	ssh_setting_is("X11Forwarding no")
}

# CIS 5.2.7 - required value of SSH MaxAuthTries is 4 or less
default ssh_maxauthtries_limited := false

ssh_maxauthtries_limited if {
	auth_tries := to_number(ssh_first_value("MaxAuthTries"))
	auth_tries <= 4
}

# CIS 5.2.8 - SSH IgnoreRhosts must be turned on
default ssh_ignorerhosts_enabled := false

ssh_ignorerhosts_enabled if {
	ssh_setting_is("IgnoreRhosts yes")
}

# CIS 5.2.9 - SSH HostbasedAuthentication must be turned off
default ssh_hostbased_auth_disabled := false

ssh_hostbased_auth_disabled if {
	ssh_setting_is("HostbasedAuthentication no")
}

# CIS 5.2.10 - SSH root login must be turned off
default ssh_root_login_disabled := false

ssh_root_login_disabled if {
	ssh_setting_is("PermitRootLogin no")
}

# CIS 5.2.11 - SSH PermitEmptyPasswords must be turned off
default ssh_empty_passwords_disabled := false

ssh_empty_passwords_disabled if {
	ssh_setting_is("PermitEmptyPasswords no")
}

# CIS 5.2.12 - SSH PermitUserEnvironment must be turned off
default ssh_user_environment_disabled := false

ssh_user_environment_disabled if {
	ssh_setting_is("PermitUserEnvironment no")
}

# CIS 5.2.13 - SSH Idle Timeout Interval must be explicitly configured
default ssh_idle_timeout_configured := false

ssh_idle_timeout_configured if {
	interval := to_number(ssh_first_value("ClientAliveInterval"))
	count_max := to_number(ssh_first_value("ClientAliveCountMax"))
	interval > 0
	interval <= 300

	# both must be greater than zero (the audit of CIS RHEL 8 v4.0.0 5.1.9 and RHEL 9 v3.0.0 5.1.10); a
	# count of 0 never ends an unresponsive session
	count_max > 0
	count_max <= 3
}

# CIS 5.2.14 - required value of SSH LoginGraceTime is one minute or less
default ssh_login_grace_time_limited := false

ssh_login_grace_time_limited if {
	grace_time := to_number(ssh_first_value("LoginGraceTime"))

	# 1 to 60 seconds (CIS RHEL 8 v4.0.0 5.1.15); 0 is no limit in sshd
	grace_time > 0
	grace_time <= 60
}

# CIS 5.2.15 - SSH warning banner must be explicitly configured
default ssh_banner_configured := false

ssh_banner_configured if {
	# the first Banner line decides, as for every other keyword; "none" in any case is no banner
	value := ssh_first_value("Banner")
	value != ""
	lower(value) != "none"
}

# CIS 5.2.16 - SSH PAM must be turned on
default ssh_pam_enabled := false

ssh_pam_enabled if {
	ssh_setting_is("UsePAM yes")
}

# CIS 5.2.17 - SSH AllowTcpForwarding must be turned off
default ssh_tcp_forwarding_disabled := false

ssh_tcp_forwarding_disabled if {
	ssh_setting_is("AllowTcpForwarding no")
}

# CIS 5.2.18 - SSH MaxStartups must be explicitly configured
default ssh_max_startups_configured := false

ssh_max_startups_configured if {
	line := ssh_first_line("MaxStartups")

	# CIS: 10:30:60 or more restrictive (start:rate:full), or a bare start count of 10 or less
	m := regex.find_all_string_submatch_n(`^maxstartups (\d+):(\d+):(\d+)$`, line, 1)
	to_number(m[0][1]) <= 10
	to_number(m[0][2]) <= 30
	to_number(m[0][3]) <= 60
}

ssh_max_startups_configured if {
	line := ssh_first_line("MaxStartups")
	m := regex.find_all_string_submatch_n(`^maxstartups (\d+)$`, line, 1)
	to_number(m[0][1]) <= 10
}

# CIS 5.2.19 - SSH MaxSessions must be limited to named principals
default ssh_max_sessions_limited := false

ssh_max_sessions_limited if {
	sessions := to_number(ssh_first_value("MaxSessions"))
	sessions <= 10
}

# CIS 5.2.20 - system-wide crypto policy must be not over-ridden
default ssh_crypto_policy_not_overridden := false

ssh_crypto_policy_not_overridden if {
	count(ssh_config_lines) > 0
	not ssh_crypto_policy_override_present
}

ssh_crypto_policy_override_present if {
	some line in ssh_config_lines
	contains(line, "CRYPTO_POLICY")
}

# Aggregate access control compliance
default access_control_compliant := false

access_control_compliant if {
	cron_enabled
	crontab_permissions
	cron_hourly_permissions
	cron_daily_permissions
	cron_weekly_permissions
	cron_monthly_permissions
	sshd_config_permissions
	ssh_access_limited
	ssh_private_key_permissions
	ssh_public_key_permissions
	ssh_loglevel_appropriate
	ssh_x11_forwarding_disabled
	ssh_maxauthtries_limited
	ssh_ignorerhosts_enabled
	ssh_hostbased_auth_disabled
	ssh_root_login_disabled
	ssh_empty_passwords_disabled
	ssh_user_environment_disabled
	ssh_idle_timeout_configured
	ssh_login_grace_time_limited
	ssh_banner_configured
	ssh_pam_enabled
	ssh_tcp_forwarding_disabled
	ssh_max_startups_configured
	ssh_max_sessions_limited
	ssh_crypto_policy_not_overridden
}

# Detailed access control compliance report
access_control_compliance := {
	"cron_enabled": cron_enabled,
	"crontab_permissions": crontab_permissions,
	"cron_hourly_permissions": cron_hourly_permissions,
	"cron_daily_permissions": cron_daily_permissions,
	"cron_weekly_permissions": cron_weekly_permissions,
	"cron_monthly_permissions": cron_monthly_permissions,
	"sshd_config_permissions": sshd_config_permissions,
	"ssh_access_limited": ssh_access_limited,
	"ssh_private_key_permissions": ssh_private_key_permissions,
	"ssh_public_key_permissions": ssh_public_key_permissions,
	"ssh_loglevel_appropriate": ssh_loglevel_appropriate,
	"ssh_x11_forwarding_disabled": ssh_x11_forwarding_disabled,
	"ssh_maxauthtries_limited": ssh_maxauthtries_limited,
	"ssh_ignorerhosts_enabled": ssh_ignorerhosts_enabled,
	"ssh_hostbased_auth_disabled": ssh_hostbased_auth_disabled,
	"ssh_root_login_disabled": ssh_root_login_disabled,
	"ssh_empty_passwords_disabled": ssh_empty_passwords_disabled,
	"ssh_user_environment_disabled": ssh_user_environment_disabled,
	"ssh_idle_timeout_configured": ssh_idle_timeout_configured,
	"ssh_login_grace_time_limited": ssh_login_grace_time_limited,
	"ssh_banner_configured": ssh_banner_configured,
	"ssh_pam_enabled": ssh_pam_enabled,
	"ssh_tcp_forwarding_disabled": ssh_tcp_forwarding_disabled,
	"ssh_max_startups_configured": ssh_max_startups_configured,
	"ssh_max_sessions_limited": ssh_max_sessions_limited,
	"ssh_crypto_policy_not_overridden": ssh_crypto_policy_not_overridden,
	"overall_compliant": access_control_compliant,
}
