# METADATA
# title: "CIS Ubuntu 20.04 LTS Benchmark v3.0.0 (module numbering) - Section 4.1: Configure System Accounting (auditd)"
# custom:
#   class: security
#   framework: cis_ubuntu_20_04
#   source: cis
#   domains: [linux, ubuntu]
#   coverage:
#     checks: 34
#     cited: 14
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_ubuntu_20_04.auditd

# CIS Ubuntu 20.04 LTS Benchmark v3.0.0 (module numbering) - Section 4.1: Configure System Accounting (auditd)
# Numbering: the section and recommendation numbers in this file are this module's own, an earlier layout of
# the benchmark. They do not follow the numbering of v3.0.0 (see cis_ubuntu_20_04_complete.rego).
#
# Input contract (value bounds confirmed against the publisher's benchmark text, 2026-12). No new fields.
#   auditd.config           text of auditd.conf; active lines only, last occurrence of a key wins:
#                           max_log_file a whole number, max_log_file_action keep_logs,
#                           space_left_action email|exec|single|halt, admin_space_left_action single|halt
#   bootloader.grub_config  kernel command line text; active lines only: audit=1 and
#                           audit_backlog_limit=<number, 8192 or more> as whole words

import rego.v1

default compliant := false

compliant if {
	count(violations) == 0
}

# The input document, or an empty object when OPA is queried with no input document at all. object.get(input, ...)
# is undefined then, so every evidence finding built on it would vanish (and the report with it); reading the
# facts through this rule makes "no input" the same as "empty input".
default input_doc := {}

input_doc := input

base_violations := array.concat(
	array.concat([v | some v in service_violations], [v | some v in config_violations]),
	array.concat([v | some v in rules_violations], [v | some v in permission_violations]),
)

violations := array.concat(base_violations, [v | some v in control_facts_violations])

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

# true for a value that was sent and is not a file mode (a number, a boolean, a list, other text): evidence a
# check cannot read, never a pass. Undefined for a fact that was not sent or is null: the rules above and below
# report those as before.
mode_unreadable(m) if {
	m != null
	not mode_readable(m)
}

# Missing evidence must not pass: absent collector sections are violations.
service_violations contains msg if {
	not is_object(object.get(input_doc, ["services", "auditd.service"], null))
	msg := "CIS 4.1.1.2: evidence missing — services.auditd.service not collected"
}

config_violations contains msg if {
	not is_string(object.get(input_doc, ["bootloader", "grub_config"], null))
	msg := "CIS 4.1.1.3: evidence missing — bootloader.grub_config not collected"
}

config_violations contains msg if {
	not is_string(object.get(input_doc, ["auditd", "config"], null))
	msg := "CIS 4.1.2.1: evidence missing — auditd.config not collected"
}

permission_violations contains msg if {
	not is_object(object.get(input_doc, ["auditd", "log_permissions"], null))
	msg := "CIS 4.1.4.1: evidence missing — auditd.log_permissions not collected"
}

# CIS 4.1.1.1: audit must be present
service_violations contains msg if {
	not input.packages.auditd == true
	not input.packages.audit == true
	audit_package_answered
	msg := "CIS 4.1.1.1: auditd package not installed"
}

# the package is reported under either name; at least one of the two must be a boolean answer
audit_package_names := ["auditd", "audit"]

audit_package_answered if {
	some name in audit_package_names
	is_boolean(input.packages[name])
}

service_violations contains msg if {
	not audit_package_answered
	every name in audit_package_names {
		is_null(object.get(input_doc, ["packages", name], null))
	}
	msg := "CIS 4.1.1.1: evidence missing — packages.auditd not collected"
}

service_violations contains msg if {
	some name in audit_package_names
	v := object.get(input_doc, ["packages", name], null)
	not is_null(v)
	not is_boolean(v)
	msg := sprintf("CIS 4.1.1.1: evidence missing — packages.%s is not a boolean (got %s)", [name, type_name(v)])
}

# CIS 4.1.1.2: auditd service must be turned on and running
service_violations contains msg if {
	service := input.services["auditd.service"]
	service.status != "enabled"
	msg := "CIS 4.1.1.2: auditd service not enabled"
}

service_violations contains msg if {
	service := input.services["auditd.service"]
	service.state != "running"
	msg := "CIS 4.1.1.2: auditd service not running"
}

# --- auditd.conf: only active (non-comment) lines count, the key is matched whole, the last occurrence wins ---
conf_lines := [t |
	some l in split(input.auditd.config, "\n")
	t := trim_space(l)
	t != ""
	not startswith(t, "#")
] if {
	is_string(input.auditd.config)
}

# last value assigned to key in auditd.conf, lower-cased (undefined when unset)
conf_value(key) := v if {
	vals := [lower(m[1]) |
		some l in conf_lines
		m := regex.find_all_string_submatch_n(sprintf(`(?i)^%s\s*=\s*(\S+)`, [key]), l, 1)[0]
	]
	count(vals) > 0
	v := vals[count(vals) - 1]
}

conf_in(key, allowed) if conf_value(key) in allowed

# --- kernel command line: active lines only; a parameter is a whole word (quotes around the list are allowed) ---
grub_lines := [t |
	some l in split(input.bootloader.grub_config, "\n")
	t := trim_space(l)
	t != ""
	not startswith(t, "#")
] if {
	is_string(input.bootloader.grub_config)
}

grub_audit_on if {
	some l in grub_lines
	regex.match(`(^|[\s"'])audit=1($|[\s"'])`, l)
}

# every audit_backlog_limit value on the command line, as numbers
grub_backlog_values := [to_number(m[2]) |
	some l in grub_lines
	some m in regex.find_all_string_submatch_n(`(^|[\s"'])audit_backlog_limit=([0-9]+)($|[\s"'])`, l, -1)
]

# CIS 4.1.1.3: checked condition — auditing for processes prior to auditd
config_violations contains msg if {
	not grub_audit_on
	msg := "CIS 4.1.1.3: audit=1 not set in bootloader configuration"
}

# CIS 4.1.1.4: audit_backlog_limit must be set to a number; 8192 or more is the size the benchmark recommends
config_violations contains msg if {
	count(object.get({"v": grub_backlog_values}, "v", [])) == 0
	msg := "CIS 4.1.1.4: audit_backlog_limit not configured (should be 8192 or higher)"
}

config_violations contains msg if {
	some n in grub_backlog_values
	is_number(n)
	n < 8192
	msg := sprintf("CIS 4.1.1.4: audit_backlog_limit is %d, should be 8192 or higher", [n])
}

# CIS 4.1.2.1: audit log storage size must be explicitly configured
config_violations contains msg if {
	is_string(object.get(input_doc, ["auditd", "config"], null))
	not conf_value("max_log_file")
	msg := "CIS 4.1.2.1: max_log_file not configured in auditd.conf"
}

# the size is a whole number of megabytes: text, a negative number or an empty value is not a size
config_violations contains msg if {
	v := conf_value("max_log_file")
	not regex.match(`^[0-9]+$`, v)
	msg := sprintf("CIS 4.1.2.1: max_log_file is %s, should be a whole number of megabytes", [v])
}

# CIS 4.1.2.2: audit logs must be not automatically deleted
config_violations contains msg if {
	conf_value("max_log_file_action") == "delete"
	msg := "CIS 4.1.2.2: max_log_file_action set to delete (logs will be deleted)"
}

config_violations contains msg if {
	conf_value("max_log_file_action") == "ignore"
	msg := "CIS 4.1.2.2: max_log_file_action set to ignore (no action on full logs)"
}

# only keep_logs passes: rotate (the auditd default when the key is unset), suspend, syslog and the rest all
# stop or overwrite the record
config_violations contains msg if {
	v := conf_value("max_log_file_action")
	not v in {"keep_logs", "delete", "ignore"}
	msg := sprintf("CIS 4.1.2.2: max_log_file_action is %s, should be keep_logs", [v])
}

config_violations contains msg if {
	is_string(object.get(input_doc, ["auditd", "config"], null))
	not conf_value("max_log_file_action")
	msg := "CIS 4.1.2.2: max_log_file_action not configured in auditd.conf (the default rotates logs away), should be keep_logs"
}

# CIS 4.1.2.3: system must be turned off when audit logs are full
config_violations contains msg if {
	not conf_in("space_left_action", {"email", "exec", "single", "halt"})
	msg := "CIS 4.1.2.3: space_left_action not appropriate (should be email, exec, single, or halt)"
}

config_violations contains msg if {
	not conf_in("admin_space_left_action", {"single", "halt"})
	msg := "CIS 4.1.2.3: admin_space_left_action not appropriate (should be single or halt)"
}

# Required audit rules (CIS 4.1.3.x)
required_rules := [
	# Time changes (4.1.3.1)
	"-a always,exit -F arch=b64 -S adjtimex,settimeofday -k time-change",
	"-a always,exit -F arch=b32 -S adjtimex,settimeofday -k time-change",
	"-a always,exit -F arch=b64 -S clock_settime -F a0=0x0 -k time-change",
	"-w /etc/localtime -p wa -k time-change",
	# User/Group changes (4.1.3.2)
	"-w /etc/group -p wa -k identity",
	"-w /etc/passwd -p wa -k identity",
	"-w /etc/gshadow -p wa -k identity",
	"-w /etc/shadow -p wa -k identity",
	"-w /etc/security/opasswd -p wa -k identity",
	# System network environment (4.1.3.3)
	"-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale",
	"-a always,exit -F arch=b32 -S sethostname,setdomainname -k system-locale",
	"-w /etc/issue -p wa -k system-locale",
	"-w /etc/issue.net -p wa -k system-locale",
	"-w /etc/hosts -p wa -k system-locale",
	# MAC policy (4.1.3.4)
	"-w /etc/apparmor -p wa -k MAC-policy",
	"-w /etc/apparmor.d -p wa -k MAC-policy",
	# Login/logout events (4.1.3.5)
	"-w /var/log/lastlog -p wa -k logins",
	"-w /var/run/faillock -p wa -k logins",
	# Session initiation (4.1.3.6)
	"-w /var/run/utmp -p wa -k session",
	"-w /var/log/wtmp -p wa -k logins",
	"-w /var/log/btmp -p wa -k logins",
	# DAC permission changes (4.1.3.7)
	"-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod",
	"-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod",
	"-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -k perm_mod",
	"-a always,exit -F arch=b32 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -k perm_mod",
	# Unauthorized access attempts (4.1.3.8)
	"-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access",
	"-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access",
	"-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access",
	# Successful mounts (4.1.3.10)
	"-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts",
	"-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=unset -k mounts",
	# File deletion events (4.1.3.11)
	"-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -k delete",
	"-a always,exit -F arch=b32 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -k delete",
	# sudoers changes (4.1.3.12)
	"-w /etc/sudoers -p wa -k scope",
	"-w /etc/sudoers.d -p wa -k scope",
	# sudo log (4.1.3.13)
	"-w /var/log/sudo.log -p wa -k actions",
	# Kernel modules (4.1.3.14)
	"-w /sbin/insmod -p x -k modules",
	"-w /sbin/rmmod -p x -k modules",
	"-w /sbin/modprobe -p x -k modules",
	"-a always,exit -F arch=b64 -S init_module,delete_module -k modules",
]

rule_exists(required_rule) if {
	some active_rule in input.auditd.active_rules
	normalized_required := regex.replace(required_rule, `\s+`, " ")
	normalized_active := regex.replace(active_rule, `\s+`, " ")
	contains(normalized_active, normalized_required)
}

extract_rule_description(rule) := desc if {
	contains(rule, "-w")
	parts := split(rule, " ")
	desc := parts[1]
} else := "system call monitoring"

rules_violations contains msg if {
	some required_rule in required_rules
	rule_desc := extract_rule_description(required_rule)
	not rule_exists(required_rule)
	msg := sprintf("CIS 4.1.3.x: Missing audit rule for: %s", [rule_desc])
}

# CIS 4.1.3.21: Audit configuration immutable
rules_violations contains msg if {
	not "-e 2" in input.auditd.active_rules
	msg := "CIS 4.1.3.21: Audit configuration not set to immutable (missing '-e 2')"
}

# CIS 4.1.4.1: Audit log file permissions
permission_violations contains msg if {
	mode := input.auditd.log_permissions.mode
	not mode_unreadable(mode)
	not mode_within(mode, "0640")
	msg := sprintf("CIS 4.1.4.1: Audit log permissions too permissive (mode: %s, should be 0640 or less)", [mode])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
permission_violations contains msg if {
	v := input.auditd.log_permissions.mode
	mode_unreadable(v)
	msg := sprintf("CIS 4.1.4.1: evidence invalid — auditd.log_permissions.mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

# CIS 4.1.4.2: Audit log file ownership
permission_violations contains msg if {
	owner := input.auditd.log_permissions.pw_name
	owner != "root"
	msg := sprintf("CIS 4.1.4.2: Audit log not owned by root (owner: %s)", [owner])
}

permission_violations contains msg if {
	group := input.auditd.log_permissions.gr_name
	not group in ["root", "adm"]
	msg := sprintf("CIS 4.1.4.2: Audit log group not root or adm (group: %s)", [group])
}

# fields compared as text: a collected section must carry them
service_violations contains msg if {
	is_object(input.services["auditd.service"])
	some key in ["status", "state"]
	not is_string(object.get(input.services["auditd.service"], key, null))
	msg := sprintf("CIS 4.1.1.2: evidence missing — services.auditd.service.%s not collected", [key])
}

log_permission_fields := {"mode": "4.1.4.1", "pw_name": "4.1.4.2", "gr_name": "4.1.4.2"}

permission_violations contains msg if {
	is_object(input.auditd.log_permissions)
	some key, ctl in log_permission_fields
	is_null(object.get(input.auditd.log_permissions, key, null))
	msg := sprintf("CIS %s: evidence missing — auditd.log_permissions.%s not collected", [ctl, key])
}

# Evidence each control reads. A control that fails only when a bad value is present counts as passed when the
# value was never collected, so each control id below gets a finding of its own when a fact it reads is missing
# (a gated fact only where its gate fact is true). One rule per control and fact, so the paths read stay literal.
control_facts_violations contains "CIS 4.1.2.2: evidence missing — auditd.config not collected" if {
	_unusable(object.get(input_doc, ["auditd", "config"], null))
}

control_facts_violations contains "CIS 4.1.3.21: evidence missing — auditd.active_rules not collected" if {
	_unusable(object.get(input_doc, ["auditd", "active_rules"], null))
}

control_facts_violations contains "CIS 4.1.4.2: evidence missing — auditd.log_permissions not collected" if {
	_unusable(object.get(input_doc, ["auditd", "log_permissions"], null))
}

# a fact that was not sent, is null, or holds a null (a list or object with an empty slot) is not evidence
_unusable(v) if is_null(v)

_unusable(v) if {
	[_, x] := walk(v)
	is_null(x)
}

report := {
	"compliant": compliant,
	"violations": violations,
	"total_violations": count(violations),
	"service_violations": count(service_violations),
	"config_violations": count(config_violations),
	"rules_violations": count(rules_violations),
	"permission_violations": count(permission_violations),
	"controls_checked": 38,
	"rules_checked": count(required_rules),
	"section": "4.1 Configure System Accounting (auditd)",
	"benchmark": "CIS Ubuntu 20.04 v3.0.0",
}

# Library entrypoint name; `report` stays for existing callers.
compliance_report := report
