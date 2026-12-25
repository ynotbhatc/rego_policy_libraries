# METADATA
# title: "CIS Red Hat Enterprise Linux 10 Benchmark v1.0.1 (Draft)"
# custom:
#   class: security
#   framework: cis_rhel_10
#   source: cis
#   domains: [linux, rhel]
#   coverage:
#     checks: 25
#     cited: 25
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: self
#     as_of: v2.4.2
package cis.rhel_10

# CIS Red Hat Enterprise Linux 10 Benchmark v1.0.1 (Draft)
# Center for Internet Security (CIS) Red Hat Enterprise Linux 10 Benchmark
# This policy implements a subset of the benchmark's recommendations
# (the custom.coverage block above holds the measured count).

import rego.v1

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

# a number sent as its own field: a JSON number, or the plain decimal text of a whole one, because an Ansible template
# gives "365" where 365 was meant, of a whole number: these settings take no fraction. Nothing else is read: not null, a
# boolean, an empty or padded text, a fraction, or digits with a leading zero. File modes are not numbers and have their own rule.
number_of(v) := v if {
	is_number(v)
	v == floor(v)
}

number_of(v) := to_number(v) if {
	is_string(v)
	regex.match(`^-?(0|[1-9][0-9]*)$`, v)
}

# Main compliance rule - all controls must pass
default compliant := false

compliant if {
	count(violations) == 0
}

# Aggregate all violations across sections
violations := [v |
	arrays := [
		initial_setup_violations,
		services_violations,
		network_violations,
		logging_violations,
		access_auth_violations,
		system_maintenance_violations,
		container_security_violations,
		systemd_security_violations,
		file_mode_evidence_violations,
	]
	v := arrays[_][_]
]

# File modes the checks below read, as [control, fact, value]. A mode that was sent and is not a string of octal
# digits (a number, a boolean, a list, other text) cannot be read: the control does not pass and the finding
# below says why, next to the control's own finding.
file_mode_facts contains ["UNMAPPED-RHEL10-1.2", "ansible_facts.grub_config.mode", input.ansible_facts.grub_config.mode]

file_mode_facts contains [id, sprintf("ansible_facts.file_permissions[%s].mode", [path]), input.ansible_facts.file_permissions[path].mode] if {
	some [id, path] in [["UNMAPPED-RHEL10-5.2", "/etc/cron.allow"], ["UNMAPPED-RHEL10-5.3", "/etc/at.allow"]]
}

file_mode_evidence_violations := sort([msg |
	some [id, fact, v] in file_mode_facts
	v != null
	not mode_readable(v)
	msg := sprintf("%s: evidence invalid — %s cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [id, fact, type_name(v), json.marshal(v)])
])

# Section 1: Initial Setup (Enhanced for RHEL 10)
initial_setup_checks := [
	{"msg": "UNMAPPED-RHEL10-1.2: grub config must be secure (root:root, mode 0600 or stricter)", "ok": grub_config_secure},
	{"msg": "UNMAPPED-RHEL10-1.3: core dumps must be restricted", "ok": core_dumps_restricted},
]

initial_setup_violations := array.concat(
	[
	"1.1.1.1: mounting of squashfs filesystems must be turned off" |
		not filesystem_disabled("squashfs")
	],
	[c.msg | some c in initial_setup_checks; not c.ok],
)

filesystem_disabled(fs_type) if {
	modprobe_config := input.ansible_facts.ansible_modprobe_config[_]
	modprobe_config.filesystem == fs_type
	modprobe_config.state == "disabled"
}

separate_partition_exists(mount_point) if {
	mount := input.ansible_facts.ansible_mounts[_]
	mount.mount == mount_point
}

mount_option_set(mount_point, option) if {
	mount := input.ansible_facts.ansible_mounts[_]
	mount.mount == mount_point
	option in mount.options
}

tmpfs_configured(mount_point) if {
	mount := input.ansible_facts.ansible_mounts[_]
	mount.mount == mount_point
	mount.fstype == "tmpfs"
}

removable_media_mount(mount_point) if {
	startswith(mount_point, "/media")
}

removable_media_mount(mount_point) if {
	startswith(mount_point, "/mnt")
}

removable_media_mount(mount_point) if {
	startswith(mount_point, "/run/media")
}

package_installed(package_name) if {
	pkg := input.ansible_facts.ansible_packages[package_name]
	pkg.version != null
	pkg.version != false
}

# A leaf that holds a value: an object whose every field is null (a package, an interface, a file that was not
# really collected) is no evidence.
_has_value(x) if {
	walk(x, [_, leaf])
	not is_object(leaf)
	not is_array(leaf)
	leaf != null
}

# "Not installed" is an answer only when the package list was collected: an absent or all-null list is not one.
default packages_collected := false

packages_collected if {
	pkgs := input.ansible_facts.ansible_packages
	is_object(pkgs)
	count(pkgs) > 0
	every _, pkg in pkgs {
		_has_value(pkg)
	}
}

default grub_config_secure := false

grub_config_secure if {
	grub := input.ansible_facts.grub_config
	grub.owner == "root"
	grub.group == "root"
	mode_within(grub.mode, "0600")
}

default core_dumps_restricted := false

core_dumps_restricted if {
	sysctl := input.ansible_facts.ansible_sysctl
	sysctl["fs.suid_dumpable"] == "0"
}

core_dumps_restricted if {
	limits := input.ansible_facts.security_limits
	limit := limits[_]
	limit.domain == "*"
	limit.limit_type == "hard"
	limit.limit_item == "core"
	limit.value == "0"
}

file_permissions_secure(file, expected_owner, expected_group, expected_mode) if {
	file.owner == expected_owner
	file.group == expected_group
	mode_within(file.mode, expected_mode)
}

# Section 2: Services (Enhanced for RHEL 10)
services_checks := [{"msg": "UNMAPPED-RHEL10-2.2: mta local only must be explicitly configured", "ok": mta_local_only_configured}]

services_violations := array.concat(
	array.concat(
		["2.1.1: evidence missing — ansible_facts.ansible_packages not collected" | not packages_collected],
		[
		"2.1.1: xinetd must not be present" |
			package_installed("xinetd")
		],
	),
	[c.msg | some c in services_checks; not c.ok],
)

default mta_local_only_configured := false

mta_local_only_configured if {
	postfix := input.ansible_facts.postfix_config
	postfix.inet_interfaces == "localhost"
}

# Section 3: Network Configuration (Enhanced for RHEL 10)
network_checks := [
	{"msg": "UNMAPPED-RHEL10-3.2: checked condition — nftables base chains (input, forward, output) exist", "ok": nftables_base_chains_exist},
	{"msg": "UNMAPPED-RHEL10-3.3: nftables loopback must be explicitly configured", "ok": nftables_loopback_configured},
	{"msg": "UNMAPPED-RHEL10-3.4: nftables outbound must be explicitly configured", "ok": nftables_outbound_configured},
	{"msg": "UNMAPPED-RHEL10-3.5: nftables default deny must be explicitly configured", "ok": nftables_default_deny_configured},
]

# An absent interface list is not evidence that IPv6 is off: the control is decided only on collected evidence.
network_violations := array.concat(
	array.concat(
		array.concat(
			["3.1.1: evidence missing — ansible_facts.ansible_interfaces not collected" | not interfaces_collected],
			[sprintf("3.1.1: evidence missing — ansible_facts.ansible_%s not collected: the IPv6 state of interface %s is not known (neither ipv6.disabled nor the disable_ipv6 values of ansible_facts.ansible_sysctl state it)", [interface_key(name), name]) |
				some name in interfaces_without_details
				not ipv6_state_known
			],
		),
		[
		"3.1.1: Verify if IPv6 is enabled on the system" |
			ipv6_enabled
			not ipv6_properly_configured
		],
	),
	[c.msg | some c in network_checks; not c.ok],
)

default interfaces_collected := false

# Every host has an interface (lo), so an empty list is no evidence either.
interfaces_collected if {
	is_array(input.ansible_facts.ansible_interfaces)
	count(input.ansible_facts.ansible_interfaces) > 0
	every interface in input.ansible_facts.ansible_interfaces {
		interface_readable(interface)
	}
}

# Ansible reports ansible_interfaces as a list of names; what it knows of an interface is in ansible_<name>. A
# collector may send one object per interface instead. Both shapes are read.
interface_readable(interface) if {
	is_string(interface)
	trim_space(interface) != ""
}

interface_readable(interface) if interface_details_readable(interface)

# an interface without IPv6 addresses has no ipv6 key
interface_details_readable(details) if {
	is_object(details)
	_has_value(details)
	not "ipv6" in object.keys(details)
}

interface_details_readable(details) if {
	is_object(details)
	_has_value(details)
	type_name(details.ipv6) in {"array", "object"}
}

# Ansible replaces the hyphens of a fact name and nothing else (PrefixFactNamespace in module_utils/facts/namespace.py):
# br-ex is ansible_br_ex, and the VLAN eth0.100 stays ansible_eth0.100
interface_key(name) := replace(name, "-", "_")

interface_details contains interface if {
	some interface in input.ansible_facts.ansible_interfaces
	is_object(interface)
}

interface_details contains details if {
	some name in input.ansible_facts.ansible_interfaces
	is_string(name)
	details := input.ansible_facts[concat("", ["ansible_", interface_key(name)])]
	interface_details_readable(details)
}

interfaces_without_details contains name if {
	some name in input.ansible_facts.ansible_interfaces
	is_string(name)
	not interface_details_readable(object.get(input.ansible_facts, concat("", ["ansible_", interface_key(name)]), null))
}

ipv6_enabled if {
	some interface in interface_details
	count(interface.ipv6) > 0
}

# The collector's ipv6.disabled (the kernel was started without IPv6, or has no IPv6) decides where the interface
# details were not sent: false is IPv6 in use, unless the kernel settings below turn it off.
ipv6_enabled if {
	count(interfaces_without_details) > 0
	input.ipv6.disabled == false
	not ipv6_off_in_sysctl
}

ipv6_state_known if is_boolean(input.ipv6.disabled)

ipv6_state_known if ipv6_state_in_sysctl

# the kernel settings state the IPv6 status of the host on their own: on (0) or off (1), for all and default
ipv6_state_in_sysctl if ipv6_properly_configured

ipv6_state_in_sysctl if ipv6_off_in_sysctl

ipv6_off_in_sysctl if {
	disable_ipv6("all") == "1"
	disable_ipv6("default") == "1"
}

ipv6_properly_configured if {
	disable_ipv6("all") == "0"
	disable_ipv6("default") == "0"
}

# the value as a text, sent as the text `sysctl -n` prints or as a number
disable_ipv6(scope) := sprintf("%v", [v]) if {
	v := input.ansible_facts.ansible_sysctl[sprintf("net.ipv6.conf.%s.disable_ipv6", [scope])]
	type_name(v) in {"string", "number"}
}

wireless_interface(interface) if {
	startswith(interface, "wlan")
}

wireless_interface(interface) if {
	startswith(interface, "wifi")
}

protocol_disabled(protocol) if {
	modprobe_config := input.ansible_facts.ansible_modprobe_config[_]
	modprobe_config.protocol == protocol
	modprobe_config.state == "disabled"
}

interface_zone_assigned(interface) if {
	firewalld := input.ansible_facts.firewalld_config
	zone := firewalld.zones[_]
	interface in zone.interfaces
}

necessary_service(service) if {
	service in ["ssh", "dhcpv6-client"]
}

default nftables_base_chains_exist := false

nftables_base_chains_exist if {
	nftables := input.ansible_facts.nftables_config
	table := nftables.tables[_]
	"input" in table.chains
	"forward" in table.chains
	"output" in table.chains
}

default nftables_loopback_configured := false

nftables_loopback_configured if {
	nftables := input.ansible_facts.nftables_config
	rule := nftables.rules[_]
	rule.interface == "lo"
	rule.action == "accept"
}

default nftables_outbound_configured := false

nftables_outbound_configured if {
	nftables := input.ansible_facts.nftables_config
	rule := nftables.rules[_]
	rule.connection_state in ["established", "related"]
	rule.action == "accept"
}

default nftables_default_deny_configured := false

nftables_default_deny_configured if {
	nftables := input.ansible_facts.nftables_config
	table := nftables.tables[_]
	table.input_policy == "drop"
	table.forward_policy == "drop"
	table.output_policy == "drop"
}

# Section 4: Logging and Auditing (Enhanced for RHEL 10)
logging_violations := array.concat(
	["4.1.1.1: evidence missing — ansible_facts.ansible_packages not collected" | not packages_collected],
	[
	"4.1.1.1: auditd must be present" |
		not package_installed("audit")
	],
)

audit_rule_exists(rule) if {
	audit_rules := input.ansible_facts.audit_rules
	rule in audit_rules
}

log_file_permissions_secure(log_file) if {
	mode_within(log_file.mode, "0640")
	log_file.owner == "root"
}

# Section 5: Access, Authentication and Authorization (Enhanced for RHEL 10)
access_auth_checks := [
	{"msg": "UNMAPPED-RHEL10-5.2: cron access must be restricted", "ok": cron_access_restricted},
	{"msg": "UNMAPPED-RHEL10-5.3: at access must be restricted", "ok": at_access_restricted},
	{"msg": "UNMAPPED-RHEL10-5.4: pam faillock must be explicitly configured", "ok": pam_faillock_configured},
	{"msg": "UNMAPPED-RHEL10-5.5: pam pwquality must be explicitly configured", "ok": pam_pwquality_configured},
	{"msg": "UNMAPPED-RHEL10-5.6: password lockout must be explicitly configured", "ok": password_lockout_configured},
	{"msg": "UNMAPPED-RHEL10-5.7: shell timeout must be explicitly configured", "ok": shell_timeout_configured},
	{"msg": "UNMAPPED-RHEL10-5.8: su access must be restricted", "ok": su_access_restricted},
]

access_auth_violations := array.concat(
	[
	"5.1.1: cron daemon must be turned on and running" |
		not cron_running_and_enabled
	],
	[c.msg | some c in access_auth_checks; not c.ok],
)

# Missing service evidence (no crond entry) fails closed; running AND enabled required.
default cron_running_and_enabled := false

cron_running_and_enabled if {
	service := input.ansible_facts.ansible_services.crond
	service.state == "running"
	service.enabled == true
}

default cron_access_restricted := false

cron_access_restricted if {
	file_exists("/etc/cron.deny")
	not file_exists("/etc/cron.allow")
}

cron_access_restricted if {
	file_exists("/etc/cron.allow")
	file := input.ansible_facts.file_permissions["/etc/cron.allow"]
	file_permissions_secure(file, "root", "root", "600")
}

file_exists(filepath) if {
	input.ansible_facts.file_permissions[filepath]
}

default at_access_restricted := false

at_access_restricted if {
	file_exists("/etc/at.deny")
	not file_exists("/etc/at.allow")
}

at_access_restricted if {
	file_exists("/etc/at.allow")
	file := input.ansible_facts.file_permissions["/etc/at.allow"]
	file_permissions_secure(file, "root", "root", "600")
}

ssh_access_limited(ssh) if {
	ssh.AllowUsers
}

ssh_access_limited(ssh) if {
	ssh.AllowGroups
}

ssh_access_limited(ssh) if {
	ssh.DenyUsers
}

ssh_access_limited(ssh) if {
	ssh.DenyGroups
}

weak_ssh_cipher(cipher) if {
	weak_ciphers := [
		"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc",
		"arcfour", "arcfour128", "arcfour256", "blowfish-cbc",
		"cast128-cbc", "rijndael-cbc@lysator.liu.se",
	]
	cipher in weak_ciphers
}

weak_ssh_mac(mac) if {
	weak_macs := [
		"hmac-md5", "hmac-md5-96", "hmac-ripemd160",
		"hmac-sha1", "hmac-sha1-96", "umac-64@openssh.com",
		"umac-128@openssh.com", "hmac-md5-etm@openssh.com",
		"hmac-md5-96-etm@openssh.com", "hmac-ripemd160-etm@openssh.com",
		"hmac-sha1-etm@openssh.com", "hmac-sha1-96-etm@openssh.com",
		"umac-64-etm@openssh.com", "umac-128-etm@openssh.com",
	]
	mac in weak_macs
}

weak_ssh_kex(kex) if {
	weak_kexs := [
		"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
		"diffie-hellman-group-exchange-sha1",
	]
	kex in weak_kexs
}

default pam_faillock_configured := false

pam_faillock_configured if {
	pam := input.ansible_facts.pam_config
	number_of(pam.faillock.deny) > 0 # deny = 0 never locks an account
	number_of(pam.faillock.deny) <= 5
	unlock_time_ok(number_of(pam.faillock.unlock_time))
}

# 0 keeps an account locked until an administrator unlocks it, which the benchmark accepts as well
unlock_time_ok(t) if t >= 900

unlock_time_ok(0)

default pam_pwquality_configured := false

pam_pwquality_configured if {
	pam := input.ansible_facts.pam_config
	number_of(pam.pwquality.minlen) >= 14
	number_of(pam.pwquality.minclass) >= 4
}

default password_lockout_configured := false

password_lockout_configured if {
	pam := input.ansible_facts.pam_config
	pam.faillock.configured == true
}

system_account_not_secured(user) if {
	not user.shell in ["/sbin/nologin", "/usr/sbin/nologin", "/bin/false"]
}

system_account_not_secured(user) if {
	user.password != "!!"
	user.password != "*"
}

default shell_timeout_configured := false

shell_timeout_configured if {
	timeout := input.ansible_facts.shell_timeout
	number_of(timeout) > 0 # TMOUT=0 turns the shell timeout off
	number_of(timeout) <= 900
}

default su_access_restricted := false

su_access_restricted if {
	pam := input.ansible_facts.pam_config
	pam.su_restricted == true
}

# Section 6: System Maintenance (Enhanced for RHEL 10)
system_maintenance_checks := [
	{"msg": "6.1.0: evidence missing — ansible_facts.system_files not collected", "ok": system_files_collected},
	{"msg": "UNMAPPED-RHEL10-6.2: root PATH must be secure", "ok": root_path_secure},
]

system_maintenance_violations := array.concat(
	array.concat(
		["6.1.1: evidence missing — ansible_facts.system_files not collected" | not system_files_collected],
		[
		"6.1.1: Audit system file permissions" |
			file := input.ansible_facts.system_files[_]
			not system_file_permissions_correct(file)
		],
	),
	[c.msg | some c in system_maintenance_checks; not c.ok],
)

# An absent file list is not evidence that permissions are correct.
default system_files_collected := false

system_files_collected if {
	is_array(input.ansible_facts.system_files)
	count(input.ansible_facts.system_files) > 0
	every file in input.ansible_facts.system_files {
		_has_value(file)
	}
}

system_file_permissions_correct(file) if {
	file.permissions_correct == true
}

group_exists(gid) if {
	group := input.ansible_facts.groups[_]
	group.gid == gid
}

default root_path_secure := false

# Every directory of root's PATH must be secure, not one of them: a world-writable directory among secure ones fails.
root_path_secure if {
	path := input.ansible_facts.root_path
	is_array(path.directories)
	count(path.directories) > 0
	not "." in path.directories
	not "" in path.directories
	every directory in path.directories { directory_secure(directory) }
}

# world_writable is a boolean: only false passes (the string "false" is not false).
directory_secure(directory) if {
	dir_info := input.ansible_facts.directory_permissions[directory]
	dir_info.owner == "root"
	dir_info.world_writable == false
}

directory_exists(path) if {
	input.ansible_facts.directory_permissions[path]
}

# Section 7: Container Security (New for RHEL 10)
container_security_checks := [{"msg": "UNMAPPED-RHEL10-7.2: container network policies must be explicitly configured", "ok": container_network_policies_configured}]

container_security_violations := array.concat(
	[
	"7.1.1: Podman must be explicitly configured securely" |
		not podman_configured_securely
	],
	[c.msg | some c in container_security_checks; not c.ok],
)

podman_configured_securely if {
	podman := input.ansible_facts.podman_config
	podman.rootless_mode == true
	podman.seccomp_enabled == true
}

trusted_registry(image) if {
	trusted_registries := input.ansible_facts.trusted_registries
	registry := trusted_registries[_]
	startswith(image, registry)
}

default container_network_policies_configured := false

container_network_policies_configured if {
	podman := input.ansible_facts.podman_config
	podman.network_policy_enabled == true
}

# Section 8: Systemd Security (New for RHEL 10)
default systemd_services_collected := false

# every systemd host has units, so an empty list is no evidence
systemd_services_collected if {
	is_array(input.ansible_facts.systemd_services)
	count(input.ansible_facts.systemd_services) > 0
}

# Evidence of the unit list is required; `custom` and `user_directive` are booleans (true when the unit sets User=):
# a value of another type is reported, never read as true or false.
systemd_security_violations := array.concat(
	array.concat(
		["8.1.1: evidence missing — ansible_facts.systemd_services not collected" | not systemd_services_collected],
		array.concat(
			[sprintf("8.1.1: evidence missing — ansible_facts.systemd_services[%d] is not an object (got %s)", [i, type_name(service)]) |
				some i, service in input.ansible_facts.systemd_services
				not is_object(service)
			],
			[sprintf("8.1.1: evidence invalid — ansible_facts.systemd_services[%d].custom must be a boolean (got %s %s)", [i, type_name(v), json.marshal(v)]) |
				some i, service in input.ansible_facts.systemd_services
				v := object.get(service, "custom", null)
				not is_boolean(v)
			],
		),
	),
	[
	"8.1.1: checked condition — systemd services use User= directive" |
		service := input.ansible_facts.systemd_services[_]
		service.custom == true
		not service.user_directive == true
	],
)

# Compliance summary for reporting
# Totals count the checks this module implements: one base check per section
# plus the wired checks (previously hard-coded 312/327, which did not reconcile).
section_totals := {
	"initial_setup": count(initial_setup_checks) + 1,
	"services": count(services_checks) + 1,
	"network": count(network_checks) + 1,
	"logging": 1,
	"access_auth": count(access_auth_checks) + 1,
	"system_maintenance": count(system_maintenance_checks) + 1,
	"container_security": count(container_security_checks) + 1,
	"systemd_security": 1,
}

total_controls := sum([t | some t in section_totals])

# One control can raise several findings (6.1.1 raises one per file): the summary counts failing control ids, not
# messages, and never more failing controls than the section holds. A message without a recognised id counts as its
# own control.
_id_re := `^(?:CIS\s+)?((?:UNMAPPED-RHEL10-)?[0-9]+(?:\.[0-9]+)*):`

violation_control_id(v) := m[0][1] if {
	m := regex.find_all_string_submatch_n(_id_re, v, 1)
	count(m) > 0
}

violation_control_id(v) := v if not regex.match(_id_re, v)

failing_control_ids := {violation_control_id(v) | some v in violations}

_failing(vs, total) := min([total, count({violation_control_id(v) | some v in vs})])

_failing_total := min([total_controls, count(failing_control_ids)])

compliance_summary := {
	"total_controls": total_controls,
	"passing_controls": total_controls - _failing_total,
	"failing_controls": _failing_total,
	"findings": count(violations),
	"compliance_percentage": ((total_controls - _failing_total) * 100) / total_controls,
	"sections": {
		"initial_setup": {
			"total": section_totals.initial_setup,
			"violations": count(initial_setup_violations),
			"failing_controls": _failing(initial_setup_violations, section_totals.initial_setup),
		},
		"services": {
			"total": section_totals.services,
			"violations": count(services_violations),
			"failing_controls": _failing(services_violations, section_totals.services),
		},
		"network": {
			"total": section_totals.network,
			"violations": count(network_violations),
			"failing_controls": _failing(network_violations, section_totals.network),
		},
		"logging": {
			"total": section_totals.logging,
			"violations": count(logging_violations),
			"failing_controls": _failing(logging_violations, section_totals.logging),
		},
		"access_auth": {
			"total": section_totals.access_auth,
			"violations": count(access_auth_violations),
			"failing_controls": _failing(access_auth_violations, section_totals.access_auth),
		},
		"system_maintenance": {
			"total": section_totals.system_maintenance,
			"violations": count(system_maintenance_violations),
			"failing_controls": _failing(system_maintenance_violations, section_totals.system_maintenance),
		},
		"container_security": {
			"total": section_totals.container_security,
			"violations": count(container_security_violations),
			"failing_controls": _failing(container_security_violations, section_totals.container_security),
		},
		"systemd_security": {
			"total": section_totals.systemd_security,
			"violations": count(systemd_security_violations),
			"failing_controls": _failing(systemd_security_violations, section_totals.systemd_security),
		},
	},
}

# Detailed findings for remediation
detailed_findings := {
	"initial_setup_violations": initial_setup_violations,
	"services_violations": services_violations,
	"network_violations": network_violations,
	"logging_violations": logging_violations,
	"access_auth_violations": access_auth_violations,
	"system_maintenance_violations": system_maintenance_violations,
	"container_security_violations": container_security_violations,
	"systemd_security_violations": systemd_security_violations,
}
