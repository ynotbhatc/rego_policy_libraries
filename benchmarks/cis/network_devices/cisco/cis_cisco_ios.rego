# METADATA
# title: "CIS Cisco IOS Benchmark v4.1.0"
# custom:
#   class: security
#   framework: cis_network_devices
#   source: cis
#   domains: [network, cisco]
#   coverage:
#     checks: 47
#     cited: 44
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: self
#     as_of: v2.8.0
package cis_cisco_ios

# CIS Cisco IOS Benchmark v4.1.0
# Center for Internet Security (CIS) Cisco IOS Benchmark
# This policy implements checks for Cisco IOS security controls. Full coverage of the benchmark is not claimed
# (the custom.coverage block above holds the measured count).
#
# Benchmark version and control ids: this legacy module is labelled "CIS Cisco IOS Benchmark v4.1.0" (plain
# Cisco IOS, not IOS XE 17). No workbook for that label was available, so the label is not verified, and the
# rules it could not be checked against keep the label UNMAPPED-CISCO-<n>. The ids 1.1.1, 2.1.1 and 3.1.1 are
# the module's own numbers. The section lists below are the module's own grouping.
#
# Cross-reference only (these are NOT this module's ids): 30 of the UNMAPPED-CISCO rules check a setting that
# CIS Cisco IOS XE 17.x Benchmark v2.2.2 also has a recommendation for, and those rules apply that
# recommendation's value (for example exec-timeout of 10 minutes or less on the console and vty lines):
#   UNMAPPED-CISCO-1.2   same setting as v2.2.2 1.1.2
#   UNMAPPED-CISCO-1.4   same setting as v2.2.2 1.1.8
#   UNMAPPED-CISCO-1.5   same setting as v2.2.2 1.1.6
#   UNMAPPED-CISCO-1.6   same setting as v2.2.2 1.1.7
#   UNMAPPED-CISCO-1.7   same setting as v2.2.2 1.1.10
#   UNMAPPED-CISCO-1.8   same setting as v2.2.2 1.4.1
#   UNMAPPED-CISCO-1.9   same setting as v2.2.2 1.4.2
#   UNMAPPED-CISCO-1.10  same setting as v2.2.2 1.3.3
#   UNMAPPED-CISCO-1.11  same setting as v2.2.2 1.3.2
#   UNMAPPED-CISCO-1.12  same setting as v2.2.2 1.3.1
#   UNMAPPED-CISCO-1.13  same setting as v2.2.2 1.2.2
#   UNMAPPED-CISCO-1.14  same setting as v2.2.2 1.2.8
#   UNMAPPED-CISCO-1.16  same setting as v2.2.2 1.2.5
#   UNMAPPED-CISCO-1.17  same setting as v2.2.2 1.2.7
#   UNMAPPED-CISCO-1.19  same setting as v2.2.2 2.1.1.2
#   UNMAPPED-CISCO-1.20  same setting as v2.2.2 2.1.1.1.4
#   UNMAPPED-CISCO-1.21  same setting as v2.2.2 2.1.1.1.5
#   UNMAPPED-CISCO-1.23  same setting as v2.2.2 2.2.2
#   UNMAPPED-CISCO-1.24  same setting as v2.2.2 2.2.3
#   UNMAPPED-CISCO-1.25  same setting as v2.2.2 2.2.4
#   UNMAPPED-CISCO-1.26  same setting as v2.2.2 2.2.5
#   UNMAPPED-CISCO-1.28  same setting as v2.2.2 2.2.6
#   UNMAPPED-CISCO-1.29  same setting as v2.2.2 2.3.1.1
#   UNMAPPED-CISCO-1.30  same setting as v2.2.2 2.3.1.2
#   UNMAPPED-CISCO-1.31  same setting as v2.2.2 2.3.1.3
#   UNMAPPED-CISCO-1.32  same setting as v2.2.2 2.3.1.4
#   UNMAPPED-CISCO-2.2   same setting as v2.2.2 2.1.7
#   UNMAPPED-CISCO-2.5   same setting as v2.2.2 2.1.2
#   UNMAPPED-CISCO-2.7   same setting as v2.2.2 2.1.4
#   UNMAPPED-CISCO-2.8   same setting as v2.2.2 2.1.3
# The other 14 UNMAPPED-CISCO rules check settings v2.2.2 has no recommendation for.
# The module for the current benchmark is benchmarks/cis/network_devices/cisco_ios_xe_17.
#
# Input:
#   cisco_config    list of global configuration lines
#   vty_config      list of the lines under every `line vty` block
#   console_config  list of the lines under `line con 0`
#   access_lists    list of {"type": ..., "name": ...}
# Collect vty_config and console_config with `show running-config all`: an exec-timeout left at the device
# default is not shown by plain `show running-config`, and a block with no exec-timeout line is a finding.

import rego.v1

# Main compliance rule - all controls must pass
default compliant := false

compliant if {
	count(violations) == 0
}

# Aggregate all violations across sections
violations := [v |
	arrays := [
		management_plane_violations,
		control_plane_violations,
		data_plane_violations,
		evidence_violations,
	]
	v := arrays[_][_]
]

# Missing evidence fails closed: without the running config nothing can be judged.
evidence_violations := [
"0.0: evidence missing — cisco_config not collected" |
	not is_array(object.get(input, "cisco_config", null))
]

# Section 1: Management Plane
management_plane_checks := [
	{"msg": "UNMAPPED-CISCO-1.2: aaa authentication login must be explicitly configured", "ok": aaa_authentication_login_configured},
	{"msg": "UNMAPPED-CISCO-1.3: aaa authorization exec must be explicitly configured", "ok": aaa_authorization_exec_configured},
	{"msg": "UNMAPPED-CISCO-1.4: aaa accounting exec must be explicitly configured", "ok": aaa_accounting_exec_configured},
	{"msg": "UNMAPPED-CISCO-1.5: aaa accounting commands 15 must be explicitly configured", "ok": aaa_accounting_commands_configured},
	{"msg": "UNMAPPED-CISCO-1.6: aaa accounting connection must be explicitly configured", "ok": aaa_accounting_connection_configured},
	{"msg": "UNMAPPED-CISCO-1.7: aaa accounting system must be explicitly configured", "ok": aaa_accounting_system_configured},
	{"msg": "UNMAPPED-CISCO-1.8: an enable secret of hash type 5, 8 or 9 must be set", "ok": enable_secret_configured},
	{"msg": "UNMAPPED-CISCO-1.9: service password encryption must be explicitly configured", "ok": service_password_encryption_configured},
	{"msg": "UNMAPPED-CISCO-1.10: banner motd must be explicitly configured", "ok": banner_motd_configured},
	{"msg": "UNMAPPED-CISCO-1.11: banner login must be explicitly configured", "ok": banner_login_configured},
	{"msg": "UNMAPPED-CISCO-1.12: banner exec must be explicitly configured", "ok": banner_exec_configured},
	{"msg": "UNMAPPED-CISCO-1.13: every vty line must accept SSH only (transport input ssh)", "ok": vty_transport_ssh_only},
	{"msg": "UNMAPPED-CISCO-1.14: vty exec-timeout must be 10 minutes or less on every vty line (no line, 'no exec-timeout' or '0 0' fails)", "ok": vty_exec_timeout_configured},
	{"msg": "UNMAPPED-CISCO-1.15: logging synchronous must be configured on every vty line", "ok": vty_logging_synchronous_configured},
	{"msg": "UNMAPPED-CISCO-1.16: an inbound access-class must be configured on every vty line", "ok": vty_access_class_configured},
	{"msg": "UNMAPPED-CISCO-1.17: console exec-timeout must be 10 minutes or less (no line, 'no exec-timeout' or '0 0' fails)", "ok": console_exec_timeout_configured},
	{"msg": "UNMAPPED-CISCO-1.18: console logging synchronous must be explicitly configured", "ok": console_logging_synchronous_configured},
	{"msg": "UNMAPPED-CISCO-1.19: ssh version 2 must be explicitly configured", "ok": ssh_version_2_configured},
	{"msg": "UNMAPPED-CISCO-1.20: ssh timeout must be explicitly configured", "ok": ssh_timeout_configured},
	{"msg": "UNMAPPED-CISCO-1.21: ssh auth retries must be explicitly configured", "ok": ssh_auth_retries_configured},
	{"msg": "UNMAPPED-CISCO-1.22: logging on must be explicitly configured", "ok": logging_on_configured},
	{"msg": "UNMAPPED-CISCO-1.23: logging buffered must be explicitly configured", "ok": logging_buffered_configured},
	{"msg": "UNMAPPED-CISCO-1.24: logging console must be explicitly configured", "ok": logging_console_configured},
	{"msg": "UNMAPPED-CISCO-1.25: logging host must be explicitly configured", "ok": logging_host_configured},
	{"msg": "UNMAPPED-CISCO-1.26: logging trap must be set to informational", "ok": logging_trap_configured},
	{"msg": "UNMAPPED-CISCO-1.27: service timestamps log must be explicitly configured", "ok": service_timestamps_log_configured},
	{"msg": "UNMAPPED-CISCO-1.28: service timestamps debug must be explicitly configured", "ok": service_timestamps_debug_configured},
	{"msg": "UNMAPPED-CISCO-1.29: ntp authenticate must be explicitly configured", "ok": ntp_authenticate_configured},
	{"msg": "UNMAPPED-CISCO-1.30: ntp authentication key must be explicitly configured", "ok": ntp_authentication_key_configured},
	{"msg": "UNMAPPED-CISCO-1.31: ntp trusted key must be explicitly configured", "ok": ntp_trusted_key_configured},
	{"msg": "UNMAPPED-CISCO-1.32: every ntp server must be configured with a key", "ok": ntp_server_with_key_configured},
	{"msg": "UNMAPPED-CISCO-1.33: snmp server location must be explicitly configured", "ok": snmp_server_location_configured},
	{"msg": "UNMAPPED-CISCO-1.34: snmp server contact must be explicitly configured", "ok": snmp_server_contact_configured},
]

management_plane_violations := array.concat(
	[
	"1.1.1: 'aaa new-model' must be explicitly configured" |
		not aaa_new_model_configured
	],
	[c.msg | some c in management_plane_checks; not c.ok],
)

aaa_new_model_configured if {
	"aaa new-model" in input.cisco_config
}

default aaa_authentication_login_configured := false

aaa_authentication_login_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "aaa authentication login default")
}

default aaa_authorization_exec_configured := false

aaa_authorization_exec_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "aaa authorization exec default")
}

default aaa_accounting_exec_configured := false

aaa_accounting_exec_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "aaa accounting exec default")
}

default aaa_accounting_commands_configured := false

aaa_accounting_commands_configured if {
	config_line := input.cisco_config[_]
	regex.match(`^\s*aaa accounting commands 15 default(\s|$)`, config_line)
}

default aaa_accounting_connection_configured := false

aaa_accounting_connection_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "aaa accounting connection default")
}

default aaa_accounting_system_configured := false

aaa_accounting_system_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "aaa accounting system default")
}

default enable_secret_configured := false

# The running configuration shows the secret with its hash type: 5 (MD5), 8 (PBKDF2-SHA-256) or 9 (scrypt) as in
# CIS Cisco IOS XE 17.x v2.2.2 1.4.1; type 0 (clear text) or a secret without a type fails.
enable_secret_configured if {
	some config_line in input.cisco_config
	regex.match(`^\s*enable secret\s+(5|8|9)\s+\S+`, config_line)
}

default service_password_encryption_configured := false

service_password_encryption_configured if {
	"service password-encryption" in input.cisco_config
}

default banner_motd_configured := false

banner_motd_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "banner motd")
}

default banner_login_configured := false

banner_login_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "banner login")
}

default banner_exec_configured := false

banner_exec_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "banner exec")
}

default vty_transport_ssh_only := false

# Every vty block must say `transport input ssh` and no `transport input` line in it may allow anything else.
vty_transport_ssh_only if vty_every_block_ok(input.vty_config, "transport")

default vty_exec_timeout_configured := false

vty_exec_timeout_configured if exec_timeout_within_limit(input.vty_config, "vty")

# exec-timeout <minutes> [seconds]: the idle time must be above zero and no more than 10 minutes.
# "exec-timeout 0 0" and "no exec-timeout" both mean the session never times out.
exec_timeout_max_seconds := 600

exec_timeout_part("") := 0

exec_timeout_part(s) := to_number(s) if s != ""

# idle time of one line in seconds; undefined when the line is not `exec-timeout <minutes> [seconds]`
exec_timeout_seconds(line) := (to_number(m[0][1]) * 60) + exec_timeout_part(m[0][2]) if {
	m := regex.find_all_string_submatch_n(`^\s*exec-timeout\s+(\d+)(?:\s+(\d+))?\s*$`, line, 1)
	count(m) > 0
}

# one block of line configuration: at least one exec-timeout line, and every one of them within the limit
exec_timeout_block_ok(lines) if {
	timeout_lines := [l | some l in lines; regex.match(`^\s*(no\s+)?exec-timeout(\s|$)`, l)]
	count(timeout_lines) > 0
	every l in timeout_lines {
		secs := exec_timeout_seconds(l)
		secs > 0
		secs <= exec_timeout_max_seconds
	}
}

# positions of the `line vty 0 4` / `line con 0` headers in a list of configuration lines
line_headers(lines) := [i | some i, l in lines; regex.match(`^\s*line\s+\S`, l)]

# True when the evidence is a list of strings (one entry that is not a string makes the whole list unreadable:
# a valid line beside it does not vouch for it) and every block of it is within the limit. `kind` is the line
# type the control is about ("vty" or "con"): every `line ...` header in the list must be of that type, so
# console evidence does not answer the vty control or the reverse. A list that carries headers is read block by
# block, so one block with a timeout does not cover another without one. A list without headers cannot be
# split: it is read as one block, which is what the collector attests by sending it that way (send the
# headers when the device has more than one block). Lines before the first header belong to no block and
# must not hold a timeout that breaks the limit.
exec_timeout_within_limit(lines, _) if {
	is_array(lines)
	every l in lines {
		is_string(l)
	}
	count(line_headers(lines)) == 0
	exec_timeout_block_ok(lines)
}

exec_timeout_within_limit(lines, kind) if {
	is_array(lines)
	every l in lines {
		is_string(l)
	}
	starts := line_headers(lines)
	count(starts) > 0
	every st in starts {
		regex.match(sprintf(`^\s*line\s+%s(\s|$)`, [kind]), lines[st])
	}
	ends := array.concat(array.slice(starts, 1, count(starts)), [count(lines)])
	every k, st in starts {
		exec_timeout_block_ok(array.slice(lines, st + 1, ends[k]))
	}
	every l in array.slice(lines, 0, starts[0]) {
		not exec_timeout_out_of_limit(l)
	}
}

exec_timeout_out_of_limit(l) if {
	regex.match(`^\s*(no\s+)?exec-timeout(\s|$)`, l)
	not exec_timeout_line_ok(l)
}

exec_timeout_line_ok(l) if {
	secs := exec_timeout_seconds(l)
	secs > 0
	secs <= exec_timeout_max_seconds
}

default vty_logging_synchronous_configured := false

vty_logging_synchronous_configured if vty_every_block_ok(input.vty_config, "logging_synchronous")

default vty_access_class_configured := false

vty_access_class_configured if vty_every_block_ok(input.vty_config, "access_class")

# The vty evidence split into its `line vty` blocks, read as exec_timeout_within_limit reads it: a list of strings
# only; with headers, every header must be a vty header and each block is judged alone (one block's setting does
# not cover another); without headers the list is one block. Lines before the first header belong to no block.
vty_blocks(lines) := [lines] if {
	is_array(lines)
	every l in lines {
		is_string(l)
	}
	count(line_headers(lines)) == 0
}

vty_blocks(lines) := [array.slice(lines, st + 1, ends[k]) | some k, st in starts] if {
	is_array(lines)
	every l in lines {
		is_string(l)
	}
	starts := line_headers(lines)
	count(starts) > 0
	every st in starts {
		regex.match(`^\s*line\s+vty(\s|$)`, lines[st])
	}
	ends := array.concat(array.slice(starts, 1, count(starts)), [count(lines)])
}

vty_every_block_ok(lines, setting) if {
	blocks := vty_blocks(lines)
	count(blocks) > 0
	every b in blocks {
		vty_block_ok(b, setting)
	}
}

vty_block_ok(b, "transport") if {
	transport := [l | some l in b; regex.match(`^\s*transport\s+input(\s|$)`, l)]
	count(transport) > 0
	every l in transport {
		regex.match(`^\s*transport\s+input\s+ssh\s*$`, l)
	}
}

vty_block_ok(b, "logging_synchronous") if {
	some l in b
	regex.match(`^\s*logging\s+synchronous\s*$`, l)
}

vty_block_ok(b, "access_class") if {
	some l in b
	regex.match(`^\s*access-class\s+\S+\s+in(\s|$)`, l)
}

default console_exec_timeout_configured := false

console_exec_timeout_configured if exec_timeout_within_limit(input.console_config, "con(sole)?")

default console_logging_synchronous_configured := false

console_logging_synchronous_configured if {
	console_line := input.console_config[_]
	console_line == "logging synchronous"
}

default ssh_version_2_configured := false

ssh_version_2_configured if {
	"ip ssh version 2" in input.cisco_config
}

default ssh_timeout_configured := false

ssh_timeout_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "ip ssh time-out")
	parts := split(config_line, " ")
	timeout := to_number(parts[3])
	timeout <= 60
}

default ssh_auth_retries_configured := false

ssh_auth_retries_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "ip ssh authentication-retries")
	parts := split(config_line, " ")
	retries := to_number(parts[3])
	retries <= 3
}

default logging_on_configured := false

logging_on_configured if {
	"logging on" in input.cisco_config
}

default logging_buffered_configured := false

logging_buffered_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "logging buffered")
}

default logging_console_configured := false

logging_console_configured if {
	config_line := input.cisco_config[_]
	regex.match("logging console (critical|alerts|emergencies)", config_line)
}

default logging_host_configured := false

logging_host_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "logging host")
}

default logging_trap_configured := false

logging_trap_configured if {
	config_line := input.cisco_config[_]
	regex.match(`^\s*logging trap (informational|6)\s*$`, config_line)
}

default service_timestamps_log_configured := false

service_timestamps_log_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "service timestamps log datetime")
}

default service_timestamps_debug_configured := false

service_timestamps_debug_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "service timestamps debug datetime")
}

default ntp_authenticate_configured := false

ntp_authenticate_configured if {
	"ntp authenticate" in input.cisco_config
}

default ntp_authentication_key_configured := false

ntp_authentication_key_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "ntp authentication-key")
}

default ntp_trusted_key_configured := false

ntp_trusted_key_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "ntp trusted-key")
}

default ntp_server_with_key_configured := false

# The configuration must be a list of strings: an entry that is not a string is evidence this check cannot
# read, and a keyed server beside it does not vouch for it. A server line is `ntp server ...` with any
# leading or repeated blanks.
ntp_server_with_key_configured if {
	is_array(input.cisco_config)
	every l in input.cisco_config {
		is_string(l)
	}
	servers := [l | some l in input.cisco_config; regex.match(`^\s*ntp\s+server(\s|$)`, l)]
	count(servers) > 0
	every l in servers {
		regex.match(`\skey\s+\d+(\s|$)`, l)
	}
}

default snmp_server_location_configured := false

snmp_server_location_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "snmp-server location")
}

default snmp_server_contact_configured := false

snmp_server_contact_configured if {
	config_line := input.cisco_config[_]
	startswith(config_line, "snmp-server contact")
}

# Section 2: Control Plane
control_plane_checks := [
	{"msg": "UNMAPPED-CISCO-2.2: service pad must be turned off", "ok": service_pad_disabled},
	{"msg": "UNMAPPED-CISCO-2.3: service udp small servers must be turned off", "ok": service_udp_small_servers_disabled},
	{"msg": "UNMAPPED-CISCO-2.4: service tcp small servers must be turned off", "ok": service_tcp_small_servers_disabled},
	{"msg": "UNMAPPED-CISCO-2.5: cdp must be turned off", "ok": cdp_disabled},
	{"msg": "UNMAPPED-CISCO-2.6: lldp must be turned off", "ok": lldp_disabled},
	{"msg": "UNMAPPED-CISCO-2.7: service dhcp must be turned off", "ok": service_dhcp_disabled},
	{"msg": "UNMAPPED-CISCO-2.8: ip bootp server must be turned off", "ok": ip_bootp_server_disabled},
	{"msg": "UNMAPPED-CISCO-2.9: ip http server must be turned off", "ok": ip_http_server_disabled},
	{"msg": "UNMAPPED-CISCO-2.10: ip http secure server must be turned off", "ok": ip_http_secure_server_disabled},
	{"msg": "UNMAPPED-CISCO-2.11: infrastructure acl must be explicitly configured", "ok": infrastructure_acl_configured},
	{"msg": "UNMAPPED-CISCO-2.12: control plane must be explicitly configured", "ok": control_plane_configured},
]

control_plane_violations := array.concat(
	[
	"2.1.1: 'no service finger' must be explicitly configured" |
		not service_finger_disabled
	],
	[c.msg | some c in control_plane_checks; not c.ok],
)

service_finger_disabled if {
	"no service finger" in input.cisco_config
}

default service_pad_disabled := false

service_pad_disabled if {
	"no service pad" in input.cisco_config
}

default service_udp_small_servers_disabled := false

service_udp_small_servers_disabled if {
	"no service udp-small-servers" in input.cisco_config
}

default service_tcp_small_servers_disabled := false

service_tcp_small_servers_disabled if {
	"no service tcp-small-servers" in input.cisco_config
}

default cdp_disabled := false

cdp_disabled if {
	"no cdp run" in input.cisco_config
}

default lldp_disabled := false

lldp_disabled if {
	"no lldp run" in input.cisco_config
}

default service_dhcp_disabled := false

service_dhcp_disabled if {
	"no service dhcp" in input.cisco_config
}

default ip_bootp_server_disabled := false

ip_bootp_server_disabled if {
	"no ip bootp server" in input.cisco_config
}

default ip_http_server_disabled := false

ip_http_server_disabled if {
	"no ip http server" in input.cisco_config
}

default ip_http_secure_server_disabled := false

ip_http_secure_server_disabled if {
	"no ip http secure-server" in input.cisco_config
}

default infrastructure_acl_configured := false

infrastructure_acl_configured if {
	acl := input.access_lists[_]
	acl.type == "extended"
	acl.name == "INFRASTRUCTURE_ACL"
}

default control_plane_configured := false

control_plane_configured if {
	"control-plane" in input.cisco_config
}

# Section 3: Data Plane
data_plane_violations := [
"3.1.1: 'no ip source-route' must be explicitly configured" |
	not ip_source_route_disabled
]

ip_source_route_disabled if {
	"no ip source-route" in input.cisco_config
}

# Compliance summary for reporting
# The totals count the checks this module implements (one named check per section plus its check table), not the
# size of a benchmark: a hard-coded 72 counted 25 checks nobody ran as passed. Without the running configuration
# every check fails.
section_totals := {
	"management_plane": count(management_plane_checks) + 1,
	"control_plane": count(control_plane_checks) + 1,
	"data_plane": 1,
}

total_controls := sum([n | some n in section_totals])

section_violations := {
	"management_plane": management_plane_violations,
	"control_plane": control_plane_violations,
	"data_plane": data_plane_violations,
}

failing_controls := total_controls if count(evidence_violations) > 0

failing_controls := min([total_controls, count({v | some vs in section_violations; some v in vs})]) if {
	count(evidence_violations) == 0
}

compliance_summary := {
	"total_controls": total_controls,
	"passing_controls": total_controls - failing_controls,
	"failing_controls": failing_controls,
	"compliance_percentage": ((total_controls - failing_controls) * 100) / total_controls,
	"sections": {s: {"total": section_totals[s], "violations": count(section_violations[s])} | some s, _ in section_totals},
}

# Detailed findings for remediation
detailed_findings := {
	"management_plane_violations": management_plane_violations,
	"control_plane_violations": control_plane_violations,
	"data_plane_violations": data_plane_violations,
}
