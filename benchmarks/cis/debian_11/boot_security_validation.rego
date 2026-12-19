# METADATA
# title: "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Sections 1.3-1.5: Boot..."
# custom:
#   class: security
#   framework: cis_debian_11
#   source: cis
#   domains: [linux, debian]
#   coverage:
#     checks: 26
#     cited: 11
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: report
#     guard: self
#     as_of: v2.8.0
package cis_debian_11.boot_security

# DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Sections 1.3-1.5: Boot Security and Process Hardening
# Numbering: the section and recommendation numbers in this file are those of benchmarks/cis/ubuntu_20_04,
# an earlier layout of the Ubuntu benchmark. They do not follow the numbering of the Ubuntu v3.0.0 text and
# are not CIS Debian Linux 11 Benchmark numbers (see cis_debian_11_complete.rego).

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
	array.concat([v | some v in aide_violations], [v | some v in grub_violations]),
	array.concat([v | some v in process_hardening_violations], [v | some v in apparmor_boot_violations]),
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

# CIS 1.3.1: AIDE installed
aide_violations contains msg if {
	input.aide.installed == false
	msg := "CIS 1.3.1: AIDE (Advanced Intrusion Detection Environment) is not installed"
}

# CIS 1.3.2: AIDE scheduled
aide_violations contains msg if {
	input.aide.installed == true
	not aide_scheduled
	some key in aide_schedule_facts
	input.aide[key] == false
	msg := "CIS 1.3.2: AIDE is not scheduled to run regularly (no cron job or systemd timer)"
}

aide_violations contains msg if {
	input.aide.installed == true
	input.aide.database_exists == false
	msg := "CIS 1.3.1: AIDE database has not been initialized (run aideinit)"
}

# CIS 1.4.1: GRUB boot loader password
grub_violations contains msg if {
	input.grub.password_configured == false
	msg := "CIS 1.4.1: GRUB boot loader password is not configured"
}

# CIS 1.4.2: GRUB config file permissions
grub_violations contains msg if {
	not has_key(object.get(input_doc, "grub", {}), "config_mode")
	msg := "CIS 1.4.2: evidence missing — grub.config_mode not collected"
}

grub_violations contains msg if {
	mode := input.grub.config_mode
	not mode_unreadable(mode)
	not mode_within(mode, "0600")
	msg := sprintf("CIS 1.4.2: GRUB configuration file has mode %s, should be 0400 or 0600", [mode])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
grub_violations contains msg if {
	v := input.grub.config_mode
	mode_unreadable(v)
	msg := sprintf("CIS 1.4.2: evidence invalid — grub.config_mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

grub_violations contains msg if {
	not has_key(object.get(input_doc, "grub", {}), "config_owner")
	msg := "CIS 1.4.2: evidence missing — grub.config_owner not collected"
}

grub_violations contains msg if {
	input.grub.config_owner != "root"
	msg := sprintf("CIS 1.4.2: GRUB configuration file is owned by %s, should be root", [input.grub.config_owner])
}

# CIS 1.4.3: Single user mode authentication
grub_violations contains msg if {
	input.grub.sulogin_configured == false
	msg := "CIS 1.4.3: Single user mode does not require authentication (sulogin not configured)"
}

has_key(obj, k) if {
	_ = obj[k]
}

# CIS 1.5: evidence for each process-hardening fact must be collected
process_hardening_violations contains msg if {
	some k in ["fs_suid_dumpable"]
	not has_key(object.get(input_doc, "process_hardening", {}), k)
	msg := sprintf("CIS 1.5: evidence missing — process_hardening.%s not collected", [k])
}

# CIS 1.5.1: Core dumps restricted
process_hardening_violations contains msg if {
	input.process_hardening.core_dumps_enabled == true
	msg := "CIS 1.5.1: Core dumps are not restricted (/etc/security/limits.conf * hard core 0 missing)"
}

process_hardening_violations contains msg if {
	v := input.process_hardening.fs_suid_dumpable
	sprintf("%v", [v]) != "0"
	msg := sprintf("CIS 1.5.1: fs.suid_dumpable is %v, should be 0", [v])
}

# CIS 1.5.2: ASLR enabled
process_hardening_violations contains msg if {
	input.process_hardening.aslr_enabled == false
	msg := "CIS 1.5.2: Address Space Layout Randomization (ASLR) is not enabled (kernel.randomize_va_space != 2)"
}

# CIS 1.5.3: prelink disabled
process_hardening_violations contains msg if {
	input.process_hardening.prelink_installed == true
	msg := "CIS 1.5.3: prelink is installed - remove it as it can reduce ASLR effectiveness"
}

# CIS 1.5.4: ptrace scope
process_hardening_violations contains msg if {
	input.process_hardening.ptrace_scope_restricted == false
	msg := "CIS 1.5.4: ptrace scope is not restricted (kernel.yama.ptrace_scope should be >= 1)"
}

# AppArmor boot configuration (Ubuntu-specific)
apparmor_boot_violations contains msg if {
	input.apparmor.bootloader_enabled == false
	msg := "CIS 1.6.1.2: AppArmor is not enabled in bootloader configuration"
}

apparmor_boot_violations contains msg if {
	input.apparmor.bootloader_enabled == true
	not contains(input.apparmor.grub_cmdline, "security=apparmor")
	msg := "CIS 1.6.1.2: AppArmor security= parameter not set in bootloader"
}

# ---------------------------------------------------------------------------
# Evidence rule: a yes/no fact is answered only by a JSON boolean. A missing fact, null, a string
# ("true", "false", "no") or a number is an evidence problem: the control fails and the finding names it.
# ---------------------------------------------------------------------------
flag_problem(path) := "not collected" if is_null(object.get(input_doc, path, null))

flag_problem(path) := sprintf("is not a boolean (got %s)", [type_name(v)]) if {
	v := object.get(input_doc, path, null)
	not is_null(v)
	not is_boolean(v)
}

flag_evidence(prefix, path) := sprintf("%s: evidence missing — %s %s", [prefix, concat(".", path), flag_problem(path)])

# yes/no facts read unconditionally: [finding prefix, input path]
required_flags_aide_violations := [
	["CIS 1.3.1", ["aide", "installed"]],
]

aide_violations contains msg if {
	some [prefix, path] in required_flags_aide_violations
	msg := flag_evidence(prefix, path)
}

# yes/no facts read unconditionally: [finding prefix, input path]
required_flags_grub_violations := [
	["CIS 1.4.1", ["grub", "password_configured"]],
	["CIS 1.4.3", ["grub", "sulogin_configured"]],
]

grub_violations contains msg if {
	some [prefix, path] in required_flags_grub_violations
	msg := flag_evidence(prefix, path)
}

# yes/no facts read unconditionally: [finding prefix, input path]
required_flags_process_hardening_violations := [
	["CIS 1.5.1", ["process_hardening", "core_dumps_enabled"]],
	["CIS 1.5.2", ["process_hardening", "aslr_enabled"]],
	["CIS 1.5.3", ["process_hardening", "prelink_installed"]],
	["CIS 1.5.4", ["process_hardening", "ptrace_scope_restricted"]],
]

process_hardening_violations contains msg if {
	some [prefix, path] in required_flags_process_hardening_violations
	msg := flag_evidence(prefix, path)
}

# yes/no facts read unconditionally: [finding prefix, input path]
required_flags_apparmor_boot_violations := [
	["CIS 1.6.1.2", ["apparmor", "bootloader_enabled"]],
]

apparmor_boot_violations contains msg if {
	some [prefix, path] in required_flags_apparmor_boot_violations
	msg := flag_evidence(prefix, path)
}

# AIDE schedule and database are judged only on a host where AIDE is installed (aide.installed is the boolean true)
gated_flags := [["CIS 1.3.1", ["aide", "database_exists"], [["aide", "installed"]]]]

# 1.3.2 is met by a cron job or by a systemd timer: one boolean true is the answer, and the other fact
# may then be left out. A fact that is sent must still be a boolean, and with neither true each fact
# that was not collected is named.
aide_schedule_facts := ["cron_configured", "systemd_timer_configured"]

aide_scheduled if {
	some key in aide_schedule_facts
	input.aide[key] == true
}

aide_violations contains msg if {
	input.aide.installed == true
	some key in aide_schedule_facts
	v := object.get(input_doc, ["aide", key], null)
	not is_null(v)
	not is_boolean(v)
	msg := flag_evidence("CIS 1.3.2", ["aide", key])
}

aide_violations contains msg if {
	input.aide.installed == true
	not aide_scheduled
	some key in aide_schedule_facts
	is_null(object.get(input_doc, ["aide", key], null))
	msg := flag_evidence("CIS 1.3.2", ["aide", key])
}

# yes/no facts read only when every gate fact is the boolean true: [finding prefix, input path, gate paths]
aide_violations contains msg if {
	some [prefix, path, gates] in gated_flags
	every gate in gates {
		object.get(input_doc, gate, null) == true
	}
	msg := flag_evidence(prefix, path)
}

# the kernel command line is what 1.6.1.2 reads once the bootloader flag says AppArmor is on
apparmor_boot_violations contains msg if {
	input.apparmor.bootloader_enabled == true
	not is_string(object.get(input_doc, ["apparmor", "grub_cmdline"], null))
	msg := "CIS 1.6.1.2: evidence missing — apparmor.grub_cmdline not collected"
}

# Evidence each control reads, as [fact, gates]: a gated fact is required only where every gate fact is true.
# A control that fails only when a bad value is present counts as passed when the
# value was never collected, so each control id below gets a finding of its own when a fact it reads is missing.
control_facts := {
	"1.3.2": [[["aide", "installed"], []]],
}

control_facts_violations contains msg if {
	some id, facts in control_facts
	some [path, gates] in facts
	every gate in gates {
		object.get(input_doc, gate, null) == true
	}
	fact_unknown(path)
	msg := sprintf("CIS %s: evidence missing — %s not collected", [id, concat(".", path)])
}

# a fact that was not sent, is null, or holds a null (a list or object with an empty slot) is not evidence
fact_unknown(path) if is_null(object.get(input_doc, path, null))

fact_unknown(path) if {
	[_, x] := walk(object.get(input_doc, path, null))
	is_null(x)
}

report := {
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"aide_violations": count(aide_violations),
	"grub_violations": count(grub_violations),
	"process_hardening_violations": count(process_hardening_violations),
	"controls_checked": 12,
	"section": "1.3-1.5 Boot Security and Process Hardening",
	"benchmark": "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 (applied to Debian 11)",
}
