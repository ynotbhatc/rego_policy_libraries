# METADATA
# title: "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Section 4.2: Logging..."
# custom:
#   class: security
#   framework: cis_debian_11
#   source: cis
#   domains: [linux, debian]
#   coverage:
#     checks: 34
#     cited: 14
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_debian_11.logging

# DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Section 4.2: Logging Configuration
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

# a number sent as its own field: a JSON number, or the plain decimal text of a whole one, because an Ansible template
# gives "365" where 365 was meant. Nothing else is read: not null, a boolean, an empty or padded text, or digits with a
# leading zero. File modes are not numbers and have their own rule.
number_of(v) := v if is_number(v)

number_of(v) := to_number(v) if {
	is_string(v)
	regex.match(`^-?(0|[1-9][0-9]*)$`, v)
}

base_violations := array.concat(
	array.concat([v | some v in rsyslog_violations], [v | some v in journald_violations]),
	[v | some v in log_file_violations],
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

has_key(obj, k) if {
	_ = obj[k]
}

# Missing evidence fails closed.
rsyslog_violations contains msg if {
	some k in ["file_create_mode", "logging_rules_count"]
	not has_key(object.get(input_doc, "rsyslog", {}), k)
	msg := sprintf("CIS 4.2.1.x: evidence missing — rsyslog.%s not collected", [k])
}

journald_violations contains msg if {
	some k in ["forward_to_syslog", "compress_enabled", "storage_mode"]
	not has_key(object.get(input_doc, "journald", {}), k)
	msg := sprintf("CIS 4.2.x: evidence missing — journald.%s not collected", [k])
}

# CIS 4.2.1.1: rsyslog installed
rsyslog_violations contains msg if {
	input.rsyslog.installed == false
	msg := "CIS 4.2.1.1: rsyslog is not installed"
}

# CIS 4.2.1.2: rsyslog service enabled and active
rsyslog_violations contains msg if {
	input.rsyslog.installed == true
	input.rsyslog.service_active == false
	msg := "CIS 4.2.1.2: rsyslog service is not active"
}

rsyslog_violations contains msg if {
	input.rsyslog.installed == true
	input.rsyslog.service_enabled == false
	msg := "CIS 4.2.1.2: rsyslog service is not enabled"
}

# CIS 4.2.1.3: journald forwards to rsyslog
journald_violations contains msg if {
	input.journald.forward_to_syslog != "yes"
	msg := sprintf("CIS 4.2.1.3: journald not configured to forward to rsyslog (ForwardToSyslog: %s)", [input.journald.forward_to_syslog])
}

# CIS 4.2.1.4: rsyslog default file permissions
rsyslog_violations contains msg if {
	not mode_unreadable(object.get(input_doc, ["rsyslog", "file_create_mode"], null))
	not mode_within(object.get(input_doc, ["rsyslog", "file_create_mode"], ""), "0640")
	msg := sprintf("CIS 4.2.1.4: rsyslog FileCreateMode not secure (current: %s, expected: 0640 or 0600)", [object.get(input_doc, ["rsyslog", "file_create_mode"], "not collected")])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
rsyslog_violations contains msg if {
	v := input_doc.rsyslog.file_create_mode
	mode_unreadable(v)
	msg := sprintf("CIS 4.2.1.4: evidence invalid — rsyslog.file_create_mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

# CIS 4.2.1.5: Logging configured
rsyslog_violations contains msg if {
	number_of(input.rsyslog.logging_rules_count) == 0
	msg := "CIS 4.2.1.5: No rsyslog logging rules configured"
}

rsyslog_violations contains msg if {
	number_of(input.rsyslog.logging_rules_count) > 0
	number_of(input.rsyslog.logging_rules_count) < 4
	msg := sprintf("CIS 4.2.1.5: Insufficient rsyslog logging rules (%d rules, expected at least 4)", [number_of(input.rsyslog.logging_rules_count)])
}

rsyslog_violations contains msg if {
	not number_of(object.get(input_doc, ["rsyslog", "logging_rules_count"], 0))
	msg := "CIS 4.2.1.5: evidence missing — rsyslog.logging_rules_count is not a number"
}

# CIS 4.2.1.6: Remote logging (conditional)
rsyslog_violations contains msg if {
	input.rsyslog.remote_logging_configured == false
	input.require_remote_logging == true
	msg := "CIS 4.2.1.6: rsyslog not configured to send logs to remote host"
}

# CIS 4.2.2.1: journald compression
journald_violations contains msg if {
	input.journald.compress_enabled != "yes"
	msg := sprintf("CIS 4.2.2.1: journald compression not enabled (Compress: %s)", [input.journald.compress_enabled])
}

# CIS 4.2.2.2: journald persistent storage
journald_violations contains msg if {
	input.journald.storage_mode != "persistent"
	msg := sprintf("CIS 4.2.2.2: journald not configured for persistent storage (Storage: %s)", [input.journald.storage_mode])
}

# CIS 4.2.2.3: systemd-journald active
journald_violations contains msg if {
	input.journald.service_active == false
	msg := "CIS 4.2.2.3: systemd-journald service is not active"
}

# CIS 4.2.3: Log file permissions
log_file_violations contains msg if {
	some file in input.log_file_permissions.analysis
	file.fully_compliant == false
	file.exists == true
	msg := sprintf("CIS 4.2.3: Log file '%s' has incorrect permissions (mode: %s/%s, owner: %s/%s, group: %s/%s)", [
		object.get(file, "file", "not collected"),
		object.get(file, "actual_mode", "not collected"), object.get(file, "expected_mode", "not collected"),
		object.get(file, "actual_owner", "not collected"), object.get(file, "expected_owner", "not collected"),
		object.get(file, "actual_group", "not collected"), object.get(file, "expected_group", "not collected"),
	])
}

log_file_violations contains msg if {
	some file in input.excessive_permissions.files
	msg := sprintf("CIS 4.2.3: Log file '%s' has excessive permissions (mode: %s, issue: %s)", [object.get(file, "file", "not collected"), object.get(file, "mode", "not collected"), object.get(file, "issue", "not collected")])
}

# logrotate installed
rsyslog_violations contains msg if {
	input.logrotate.installed == false
	msg := "CIS 4.2.x: logrotate is not installed (logs may fill disk)"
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

# the same for a yes/no field of one collected row
row_flag_problem(row, key) := "not collected" if is_null(object.get(row, key, null))

row_flag_problem(row, key) := sprintf("is not a boolean (got %s)", [type_name(v)]) if {
	v := object.get(row, key, null)
	not is_null(v)
	not is_boolean(v)
}

# yes/no facts read unconditionally: [finding prefix, input path]
required_flags_rsyslog_violations := [
	["CIS 4.2.1.1", ["rsyslog", "installed"]],
	["CIS 4.2.x", ["logrotate", "installed"]],
]

rsyslog_violations contains msg if {
	some [prefix, path] in required_flags_rsyslog_violations
	msg := flag_evidence(prefix, path)
}

# yes/no facts read unconditionally: [finding prefix, input path]
required_flags_journald_violations := [
	["CIS 4.2.2.3", ["journald", "service_active"]],
]

journald_violations contains msg if {
	some [prefix, path] in required_flags_journald_violations
	msg := flag_evidence(prefix, path)
}

# Service state is judged only when rsyslog is installed. Remote logging (4.2.1.6) is judged only when the
# site requires it: require_remote_logging must say so either way (true or false), a missing switch is not "no".
gated_flags := [
	["CIS 4.2.1.2", ["rsyslog", "service_active"], [["rsyslog", "installed"]]],
	["CIS 4.2.1.2", ["rsyslog", "service_enabled"], [["rsyslog", "installed"]]],
	["CIS 4.2.1.6", ["rsyslog", "remote_logging_configured"], [["require_remote_logging"]]],
]

# yes/no facts read only when every gate fact is the boolean true: [finding prefix, input path, gate paths]
rsyslog_violations contains msg if {
	some [prefix, path, gates] in gated_flags
	every gate in gates {
		object.get(input_doc, gate, null) == true
	}
	msg := flag_evidence(prefix, path)
}

rsyslog_violations contains msg if {
	msg := flag_evidence("CIS 4.2.1.6", ["require_remote_logging"])
}

# yes/no fields of collected rows: every row must answer with a boolean
log_file_violations contains msg if {
	is_array(input.log_file_permissions.analysis)
	some i, row in input.log_file_permissions.analysis
	some key in ["fully_compliant", "exists"]
	msg := sprintf("CIS 4.2.3: evidence missing — log_file_permissions.analysis[%d].%s %s", [i, key, row_flag_problem(row, key)])
}

# Evidence each control reads. A control that fails only when a bad value is present counts as passed when the
# value was never collected, so each control id below gets a finding of its own when a fact it reads is missing
# (a gated fact only where its gate fact is true). One rule per control and fact, so the paths read stay literal.
control_facts_violations contains "CIS 4.2.1.2: evidence missing — rsyslog.installed not collected" if {
	_unusable(object.get(input_doc, ["rsyslog", "installed"], null))
}

control_facts_violations contains "CIS 4.2.1.2: evidence missing — rsyslog.service_active not collected" if {
	_unusable(object.get(input_doc, ["rsyslog", "service_active"], null))
}

control_facts_violations contains "CIS 4.2.1.2: evidence missing — rsyslog.service_enabled not collected" if {
	_unusable(object.get(input_doc, ["rsyslog", "service_enabled"], null))
}

control_facts_violations contains "CIS 4.2.1.3: evidence missing — journald.forward_to_syslog not collected" if {
	_unusable(object.get(input_doc, ["journald", "forward_to_syslog"], null))
}

control_facts_violations contains "CIS 4.2.1.5: evidence missing — rsyslog.logging_rules_count not collected" if {
	_unusable(object.get(input_doc, ["rsyslog", "logging_rules_count"], null))
}

control_facts_violations contains "CIS 4.2.2.1: evidence missing — journald.compress_enabled not collected" if {
	_unusable(object.get(input_doc, ["journald", "compress_enabled"], null))
}

control_facts_violations contains "CIS 4.2.2.2: evidence missing — journald.storage_mode not collected" if {
	_unusable(object.get(input_doc, ["journald", "storage_mode"], null))
}

# a fact that was not sent, is null, or holds a null (a list or object with an empty slot) is not evidence
_unusable(v) if is_null(v)

_unusable(v) if {
	[_, x] := walk(v)
	is_null(x)
}

# ---------------------------------------------------------------------------
# Lists the checks above iterate. `some row in x` over something that is not a list, and a comparison on an entry
# of another kind than its rule reads, are undefined: they give no finding, and the control counted as passed. So each
# of these lists must be a list, and each entry readable. One line per list: [finding prefix, input path, kinds of
# entry, "sent" (must be there, may be empty) / "entries" (must hold at least one) / "optional" (another fact of the
# section answers without it; checked when it is there)].
# ---------------------------------------------------------------------------
list_facts := [
	["CIS 4.2.3", ["log_file_permissions", "analysis"], {"object"}, "entries"],
	["CIS 4.2.3", ["excessive_permissions", "files"], {"object"}, "optional"],
]

list_violations contains msg if {
	some [prefix, path, kinds, need] in list_facts
	some problem in list_problems(path, kinds, need)
	msg := sprintf("%s: evidence missing — %s%s", [prefix, concat(".", path), problem])
}

list_problems(path, _, need) := {" not collected"} if {
	need != "optional"
	is_null(object.get(input_doc, path, null))
}

list_problems(path, _, "optional") := {" is not a list (got null)"} if {
	is_null(object.get(input_doc, path, null))
	list_sent(path)
}

list_problems(path, _, _) := {sprintf(" is not a list (got %s)", [type_name(v)])} if {
	v := object.get(input_doc, path, null)
	not is_null(v)
	not is_array(v)
}

list_problems(path, _, "entries") := {" not collected"} if object.get(input_doc, path, null) == []

list_problems(path, kinds, _) := {sprintf("[%d] %s", [i, problem]) | some i, row in v; problem := entry_problem(row, kinds)} if {
	v := object.get(input_doc, path, null)
	is_array(v)
	count(v) > 0
}

# the key is in the input document, whatever it holds
list_sent(path) if {
	parent := object.get(input_doc, array.slice(path, 0, count(path) - 1), {})
	path[count(path) - 1] in object.keys(parent)
}

entry_problem(row, kinds) := sprintf("cannot be read (got %s, expected %s)", [type_name(row), concat(" or ", sort(kinds))]) if not type_name(row) in kinds

entry_problem(row, kinds) := "is empty" if {
	"string" in kinds
	trim_space(row) == ""
}

log_file_violations contains msg if {
	some msg in list_violations
	startswith(msg, "CIS 4.2.3: ")
}

report := {
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"rsyslog_violations": count(rsyslog_violations),
	"journald_violations": count(journald_violations),
	"log_file_violations": count(log_file_violations),
	"rsyslog": {
		"installed": object.get(input_doc, ["rsyslog", "installed"], null),
		"service_active": object.get(input_doc, ["rsyslog", "service_active"], null),
		"service_enabled": object.get(input_doc, ["rsyslog", "service_enabled"], null),
		"file_create_mode": object.get(input_doc, ["rsyslog", "file_create_mode"], null),
		"logging_rules_count": object.get(input_doc, ["rsyslog", "logging_rules_count"], null),
	},
	"journald": {
		"service_active": object.get(input_doc, ["journald", "service_active"], null),
		"storage_mode": object.get(input_doc, ["journald", "storage_mode"], null),
		"compress_enabled": object.get(input_doc, ["journald", "compress_enabled"], null),
		"forward_to_syslog": object.get(input_doc, ["journald", "forward_to_syslog"], null),
	},
	"section": "4.2 Logging Configuration",
	"benchmark": "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 (applied to Debian 11)",
}

# Library entrypoint name; `report` stays for existing callers.
compliance_report := report
