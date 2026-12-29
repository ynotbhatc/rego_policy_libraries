# METADATA
# title: "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Sections 1.2, 1.7, 1.8:..."
# custom:
#   class: security
#   framework: cis_debian_11
#   source: cis
#   domains: [linux, debian]
#   coverage:
#     checks: 58
#     cited: 22
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_debian_11.initial_setup

# DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Sections 1.2, 1.7, 1.8: Initial System Setup
# Numbering: the section and recommendation numbers in this file are those of benchmarks/cis/ubuntu_20_04,
# an earlier layout of the Ubuntu benchmark. They do not follow the numbering of the Ubuntu v3.0.0 text and
# are not CIS Debian Linux 11 Benchmark numbers (see cis_debian_11_complete.rego).
#
# Input contract (value bounds confirmed against the publisher's benchmark text, 2026-12).
#   initial_setup.gdm_idle_delay  number of seconds, 1 to 900 (0 switches the idle lock off and fails)
#   initial_setup.gdm_lock_delay  NEW FIELD: number of seconds (org.gnome.desktop.screensaver lock-delay), 0 to 5
# Both are read only when gdm_installed, gui_required and gdm_screen_lock_enabled are true; then a missing value,
# null or a string is a finding.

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

# a number sent as its own field: a JSON number, or the plain decimal text of a whole one, because an Ansible template
# gives "365" where 365 was meant. Nothing else is read: not null, a boolean, an empty or padded text, or digits with a
# leading zero. File modes are not numbers and have their own rule.
number_of(v) := v if is_number(v)

number_of(v) := to_number(v) if {
	is_string(v)
	regex.match(`^-?(0|[1-9][0-9]*)$`, v)
}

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

has_key(obj, k) if {
	_ = obj[k]
}

# Missing evidence fails closed: every fact below must be collected.
violations contains msg if {
	some k in ["enabled_repos", "gpg_keys", "grub_config_mode", "motd_owner", "issue_owner", "issue_net_owner"]
	not has_key(object.get(input_doc, "initial_setup", {}), k)
	msg := sprintf("CIS 1.x: evidence missing — initial_setup.%s not collected", [k])
}

# a file that exists needs its mode collected
violations contains msg if {
	some f in ["motd", "issue", "issue_net"]
	input.initial_setup[sprintf("%s_exists", [f])] == true
	not has_key(input.initial_setup, sprintf("%s_mode", [f]))
	msg := sprintf("CIS 1.7.x: evidence missing — initial_setup.%s_mode not collected", [f])
}

violations contains msg if {
	input.initial_setup.gdm_installed == true
	input.initial_setup.gui_required == true
	input.initial_setup.gdm_screen_lock_enabled == true
	number_missing(["initial_setup", "gdm_idle_delay"])
	msg := "CIS 1.8.4: evidence missing — initial_setup.gdm_idle_delay not collected"
}

# CIS 1.2: Configure Software Updates (Ubuntu uses apt)

# the repository and key lists are lists. A value that is sent and is not one (null, a boolean, a string: count()
# of a string is its length, so a string used to read as a configured list) is not an answer.
list_facts := {"enabled_repos": "1.2.1", "gpg_keys": "1.2.2"}

violations contains msg if {
	some key, ctl in list_facts
	v := input.initial_setup[key]
	not is_array(v)
	msg := sprintf("CIS %s: evidence missing — initial_setup.%s is not a list (got %s)", [ctl, key, type_name(v)])
}

# each row names a repository or a key: a row that is not a non-blank text (null, {}, "") names none, so a list
# of such rows is not a configured repository or key.
violations contains msg if {
	some key, ctl in list_facts
	some i, row in input.initial_setup[key]
	not _named_row(row)
	msg := sprintf("CIS %s: evidence missing — initial_setup.%s[%d] is not a name (got %s %s)", [ctl, key, i, type_name(row), json.marshal(row)])
}

_named_row(row) if {
	is_string(row)
	trim_space(row) != ""
}

# CIS 1.2.1: package manager repositories must be explicitly configured
violations contains msg if {
	count(input.initial_setup.enabled_repos) == 0
	msg := "CIS 1.2.1: No apt package repositories are enabled"
}

# CIS 1.2.2: APT GPG keys must be explicitly configured
violations contains msg if {
	count(input.initial_setup.gpg_keys) == 0
	msg := "CIS 1.2.2: No GPG keys configured for apt package verification"
}

# CIS 1.3: Filesystem Integrity Checking (AIDE)
violations contains msg if {
	input.initial_setup.aide_installed == false
	msg := "CIS 1.3.1: AIDE is not installed"
}

violations contains msg if {
	input.initial_setup.aide_installed == true
	input.initial_setup.aide_cron_configured == false
	msg := "CIS 1.3.2: AIDE is not configured to run on a schedule (cron job missing)"
}

# CIS 1.4: Secure Boot Settings (GRUB)
violations contains msg if {
	input.initial_setup.grub_password_configured == false
	msg := "CIS 1.4.1: GRUB boot loader password is not configured"
}

violations contains msg if {
	not mode_unreadable(input.initial_setup.grub_config_mode)
	not mode_within(input.initial_setup.grub_config_mode, "0600")
	msg := sprintf("CIS 1.4.2: GRUB configuration file has mode %s, should be 0400 or 0600", [input.initial_setup.grub_config_mode])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
violations contains msg if {
	v := input.initial_setup.grub_config_mode
	mode_unreadable(v)
	msg := sprintf("CIS 1.4.2: evidence invalid — initial_setup.grub_config_mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

violations contains msg if {
	input.initial_setup.grub_owner_root == false
	msg := "CIS 1.4.2: GRUB configuration file is not owned by root"
}

# CIS 1.5: Additional Process Hardening
violations contains msg if {
	input.initial_setup.core_dumps_enabled == true
	msg := "CIS 1.5.1: Core dumps are not restricted (hard limit should be 0)"
}

violations contains msg if {
	input.initial_setup.aslr_enabled == false
	msg := "CIS 1.5.2: Address Space Layout Randomization (ASLR) is not enabled"
}

violations contains msg if {
	input.initial_setup.prelink_installed == true
	msg := "CIS 1.5.3: prelink is installed (disables ASLR effectiveness)"
}

violations contains msg if {
	input.initial_setup.ptrace_scope_restricted == false
	msg := "CIS 1.5.4: ptrace scope is not restricted (kernel.yama.ptrace_scope should be >= 1)"
}

# CIS 1.7: Command Line Warning Banners
violations contains msg if {
	input.initial_setup.motd_exists == false
	msg := "CIS 1.7.1: /etc/motd does not exist"
}

violations contains msg if {
	input.initial_setup.motd_exists == true
	not mode_unreadable(input.initial_setup.motd_mode)
	not mode_within(input.initial_setup.motd_mode, "0644")
	msg := sprintf("CIS 1.7.1: /etc/motd has mode %s, should be 0644", [input.initial_setup.motd_mode])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
violations contains msg if {
	input.initial_setup.motd_exists == true
	v := input.initial_setup.motd_mode
	mode_unreadable(v)
	msg := sprintf("CIS 1.7.1: evidence invalid — initial_setup.motd_mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

violations contains msg if {
	input.initial_setup.motd_contains_sensitive_info == true
	msg := "CIS 1.7.1: /etc/motd contains sensitive system information"
}

violations contains msg if {
	input.initial_setup.issue_exists == false
	msg := "CIS 1.7.2: /etc/issue does not exist"
}

violations contains msg if {
	input.initial_setup.issue_exists == true
	not mode_unreadable(input.initial_setup.issue_mode)
	not mode_within(input.initial_setup.issue_mode, "0644")
	msg := sprintf("CIS 1.7.2: /etc/issue has mode %s, should be 0644", [input.initial_setup.issue_mode])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
violations contains msg if {
	input.initial_setup.issue_exists == true
	v := input.initial_setup.issue_mode
	mode_unreadable(v)
	msg := sprintf("CIS 1.7.2: evidence invalid — initial_setup.issue_mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

violations contains msg if {
	input.initial_setup.issue_contains_sensitive_info == true
	msg := "CIS 1.7.2: /etc/issue contains sensitive system information"
}

violations contains msg if {
	input.initial_setup.issue_net_exists == false
	msg := "CIS 1.7.3: /etc/issue.net does not exist"
}

violations contains msg if {
	input.initial_setup.issue_net_exists == true
	not mode_unreadable(input.initial_setup.issue_net_mode)
	not mode_within(input.initial_setup.issue_net_mode, "0644")
	msg := sprintf("CIS 1.7.3: /etc/issue.net has mode %s, should be 0644", [input.initial_setup.issue_net_mode])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
violations contains msg if {
	input.initial_setup.issue_net_exists == true
	v := input.initial_setup.issue_net_mode
	mode_unreadable(v)
	msg := sprintf("CIS 1.7.3: evidence invalid — initial_setup.issue_net_mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

violations contains msg if {
	input.initial_setup.issue_net_contains_sensitive_info == true
	msg := "CIS 1.7.3: /etc/issue.net contains sensitive system information"
}

violations contains msg if {
	input.initial_setup.motd_owner != "root"
	msg := sprintf("CIS 1.7.4: /etc/motd owned by %s, should be root", [input.initial_setup.motd_owner])
}

violations contains msg if {
	input.initial_setup.issue_owner != "root"
	msg := sprintf("CIS 1.7.5: /etc/issue owned by %s, should be root", [input.initial_setup.issue_owner])
}

violations contains msg if {
	input.initial_setup.issue_net_owner != "root"
	msg := sprintf("CIS 1.7.6: /etc/issue.net owned by %s, should be root", [input.initial_setup.issue_net_owner])
}

# CIS 1.8: GNOME Display Manager
violations contains msg if {
	input.initial_setup.gdm_installed == true
	input.initial_setup.server_environment == true
	input.initial_setup.gui_required == false
	msg := "CIS 1.8.1: GNOME Display Manager (GDM) installed on server without GUI requirement"
}

violations contains msg if {
	input.initial_setup.gdm_installed == true
	input.initial_setup.gui_required == true
	input.initial_setup.gdm_banner_configured == false
	msg := "CIS 1.8.2: GDM login banner is not configured"
}

violations contains msg if {
	input.initial_setup.gdm_installed == true
	input.initial_setup.gui_required == true
	input.initial_setup.gdm_screen_lock_enabled == false
	msg := "CIS 1.8.3: GDM automatic screen lock is not enabled"
}

violations contains msg if {
	input.initial_setup.gdm_installed == true
	input.initial_setup.gui_required == true
	input.initial_setup.gdm_screen_lock_enabled == true
	number_of(input.initial_setup.gdm_idle_delay) > 900
	msg := sprintf("CIS 1.8.4: GDM idle delay is %d seconds, should be 900 or less", [number_of(input.initial_setup.gdm_idle_delay)])
}

# an idle delay of 0 means the session never goes idle, so the screen never locks
violations contains msg if {
	input.initial_setup.gdm_installed == true
	input.initial_setup.gui_required == true
	input.initial_setup.gdm_screen_lock_enabled == true
	number_of(input.initial_setup.gdm_idle_delay) < 1
	msg := sprintf("CIS 1.8.4: GDM idle delay is %v, which disables the idle lock; should be 1 to 900 seconds", [number_of(input.initial_setup.gdm_idle_delay)])
}

# lock delay (seconds between the screen blanking and the lock): 0 to 5
violations contains msg if {
	input.initial_setup.gdm_installed == true
	input.initial_setup.gui_required == true
	input.initial_setup.gdm_screen_lock_enabled == true
	number_of(input.initial_setup.gdm_lock_delay) > 5
	msg := sprintf("CIS 1.8.4: GDM lock delay is %v seconds, should be 5 or less", [number_of(input.initial_setup.gdm_lock_delay)])
}

violations contains msg if {
	input.initial_setup.gdm_installed == true
	input.initial_setup.gui_required == true
	input.initial_setup.gdm_screen_lock_enabled == true
	number_of(input.initial_setup.gdm_lock_delay) < 0
	msg := sprintf("CIS 1.8.4: GDM lock delay is %v, not a valid delay; should be 0 to 5 seconds", [number_of(input.initial_setup.gdm_lock_delay)])
}

violations contains msg if {
	input.initial_setup.gdm_installed == true
	input.initial_setup.gui_required == true
	input.initial_setup.gdm_screen_lock_enabled == true
	v := object.get(input_doc, ["initial_setup", "gdm_lock_delay"], null)
	not is_null(v)
	not number_of(v)
	msg := "CIS 1.8.4: evidence missing — initial_setup.gdm_lock_delay is not a number"
}

violations contains msg if {
	input.initial_setup.gdm_installed == true
	input.initial_setup.gui_required == true
	input.initial_setup.gdm_screen_lock_enabled == true
	number_missing(["initial_setup", "gdm_lock_delay"])
	msg := "CIS 1.8.4: evidence missing — initial_setup.gdm_lock_delay not collected"
}

violations contains msg if {
	input.initial_setup.gdm_installed == true
	input.initial_setup.gui_required == true
	input.initial_setup.gdm_screen_lock_enabled == true
	not number_of(object.get(input_doc, ["initial_setup", "gdm_idle_delay"], 0))
	msg := "CIS 1.8.4: evidence missing — initial_setup.gdm_idle_delay is not a number"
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

# a number that must be collected: missing and null are "not collected" (a wrong type is reported by the rule that reads it)
number_missing(path) if is_null(object.get(input_doc, path, null))

# yes/no facts read unconditionally: [finding prefix, input path]
required_flags := [
	["CIS 1.3.1", ["initial_setup", "aide_installed"]],
	["CIS 1.4.1", ["initial_setup", "grub_password_configured"]],
	["CIS 1.4.2", ["initial_setup", "grub_owner_root"]],
	["CIS 1.5.1", ["initial_setup", "core_dumps_enabled"]],
	["CIS 1.5.2", ["initial_setup", "aslr_enabled"]],
	["CIS 1.5.3", ["initial_setup", "prelink_installed"]],
	["CIS 1.5.4", ["initial_setup", "ptrace_scope_restricted"]],
	["CIS 1.7.1", ["initial_setup", "motd_exists"]],
	["CIS 1.7.1", ["initial_setup", "motd_contains_sensitive_info"]],
	["CIS 1.7.2", ["initial_setup", "issue_exists"]],
	["CIS 1.7.2", ["initial_setup", "issue_contains_sensitive_info"]],
	["CIS 1.7.3", ["initial_setup", "issue_net_exists"]],
	["CIS 1.7.3", ["initial_setup", "issue_net_contains_sensitive_info"]],
]

violations contains msg if {
	some [prefix, path] in required_flags
	msg := flag_evidence(prefix, path)
}

# Facts judged only where they apply. "Does not apply" is the gate fact sent as the boolean false
# (gdm_installed: false on a host without GDM); a missing gate fact is an evidence problem, reported
# by required_flags.
gated_flags := [
	["CIS 1.3.2", ["initial_setup", "aide_cron_configured"], [["initial_setup", "aide_installed"]]],
	["CIS 1.8.1", ["initial_setup", "server_environment"], [["initial_setup", "gdm_installed"]]],
	["CIS 1.8.1", ["initial_setup", "gui_required"], [["initial_setup", "gdm_installed"]]],
	["CIS 1.8.2", ["initial_setup", "gdm_banner_configured"], [["initial_setup", "gdm_installed"], ["initial_setup", "gui_required"]]],
	["CIS 1.8.3", ["initial_setup", "gdm_screen_lock_enabled"], [["initial_setup", "gdm_installed"], ["initial_setup", "gui_required"]]],
]

# yes/no facts read only when every gate fact is the boolean true: [finding prefix, input path, gate paths]
violations contains msg if {
	some [prefix, path, gates] in gated_flags
	every gate in gates {
		object.get(input_doc, gate, null) == true
	}
	msg := flag_evidence(prefix, path)
}

violations contains msg if {
	msg := flag_evidence("CIS 1.8.1", ["initial_setup", "gdm_installed"])
}

# Evidence each control reads. A control that fails only when a bad value is present counts as passed when the
# value was never collected, so each control id below gets a finding of its own when a fact it reads is missing
# (a gated fact only where its gate fact is true). One rule per control and fact, so the paths read stay literal.
control_facts_violations contains "CIS 1.2.1: evidence missing — initial_setup.enabled_repos not collected" if {
	_unusable(object.get(input_doc, ["initial_setup", "enabled_repos"], null))
}

control_facts_violations contains "CIS 1.2.2: evidence missing — initial_setup.gpg_keys not collected" if {
	_unusable(object.get(input_doc, ["initial_setup", "gpg_keys"], null))
}

control_facts_violations contains "CIS 1.3.2: evidence missing — initial_setup.aide_installed not collected" if {
	_unusable(object.get(input_doc, ["initial_setup", "aide_installed"], null))
}

control_facts_violations contains "CIS 1.7.4: evidence missing — initial_setup.motd_owner not collected" if {
	_unusable(object.get(input_doc, ["initial_setup", "motd_owner"], null))
}

control_facts_violations contains "CIS 1.7.5: evidence missing — initial_setup.issue_owner not collected" if {
	_unusable(object.get(input_doc, ["initial_setup", "issue_owner"], null))
}

control_facts_violations contains "CIS 1.7.6: evidence missing — initial_setup.issue_net_owner not collected" if {
	_unusable(object.get(input_doc, ["initial_setup", "issue_net_owner"], null))
}

control_facts_violations contains "CIS 1.8.2: evidence missing — initial_setup.gdm_installed not collected" if {
	_unusable(object.get(input_doc, ["initial_setup", "gdm_installed"], null))
}

control_facts_violations contains "CIS 1.8.2: evidence missing — initial_setup.gui_required not collected" if {
	object.get(input_doc, ["initial_setup", "gdm_installed"], null) == true
	_unusable(object.get(input_doc, ["initial_setup", "gui_required"], null))
}

control_facts_violations contains "CIS 1.8.3: evidence missing — initial_setup.gdm_installed not collected" if {
	_unusable(object.get(input_doc, ["initial_setup", "gdm_installed"], null))
}

control_facts_violations contains "CIS 1.8.3: evidence missing — initial_setup.gui_required not collected" if {
	object.get(input_doc, ["initial_setup", "gdm_installed"], null) == true
	_unusable(object.get(input_doc, ["initial_setup", "gui_required"], null))
}

control_facts_violations contains "CIS 1.8.4: evidence missing — initial_setup.gdm_installed not collected" if {
	_unusable(object.get(input_doc, ["initial_setup", "gdm_installed"], null))
}

control_facts_violations contains "CIS 1.8.4: evidence missing — initial_setup.gui_required not collected" if {
	object.get(input_doc, ["initial_setup", "gdm_installed"], null) == true
	_unusable(object.get(input_doc, ["initial_setup", "gui_required"], null))
}

# a fact that was not sent, is null, or holds a null (a list or object with an empty slot) is not evidence
_unusable(v) if is_null(v)

_unusable(v) if {
	[_, x] := walk(v)
	is_null(x)
}

violations contains msg if {
	some msg in control_facts_violations
}

report := {
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"controls_checked": 24,
	"section": "1.2-1.8 Initial System Setup",
	"benchmark": "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 (applied to Debian 11)",
}

# Library entrypoint name; `report` stays for existing callers.
compliance_report := report
