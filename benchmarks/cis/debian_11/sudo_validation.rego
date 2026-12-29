# METADATA
# title: "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Section 5.3: Configure Sudo"
# custom:
#   class: security
#   framework: cis_debian_11
#   source: cis
#   domains: [linux, debian]
#   coverage:
#     checks: 19
#     cited: 9
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_debian_11.sudo

# DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Section 5.3: Configure Sudo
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

# Missing evidence fails closed. timestamp_timeout is exempt: sudo's default (15 minutes per the benchmark; 5 in upstream sudo) passes CIS 5.3.6 (decision 2026-10-19).
violations contains msg if {
	some k in ["sudoers_mode"]
	not has_key(object.get(input_doc, "sudo", {}), k)
	msg := sprintf("CIS 5.3.x: evidence missing — sudo.%s not collected", [k])
}

# CIS 5.3.1: sudo must be present
violations contains msg if {
	input.sudo.installed == false
	msg := "CIS 5.3.1: sudo is not installed"
}

# CIS 5.3.2: sudo commands must allocate a pseudo-terminal
violations contains msg if {
	input.sudo.use_pty == false
	msg := "CIS 5.3.2: sudo is not configured to use pty (Defaults use_pty not found)"
}

# CIS 5.3.3: a log file for sudo must exist
violations contains msg if {
	input.sudo.logfile_configured == false
	msg := "CIS 5.3.3: sudo log file is not configured (Defaults logfile not found)"
}

# CIS 5.3.4: checked condition — users must provide password for privilege escalation
violations contains msg if {
	some line in input.sudo.nopasswd_entries
	is_string(line)
	not startswith(trim_space(line), "#")
	msg := sprintf("CIS 5.3.4: NOPASSWD found in sudoers: %s", [line])
}

# CIS 5.3.5: re-authentication for privilege escalation must stay in effect globally
violations contains msg if {
	some line in input.sudo.noauthenticate_entries
	is_string(line)
	not startswith(trim_space(line), "#")
	msg := sprintf("CIS 5.3.5: !authenticate found in sudoers: %s", [line])
}

# CIS 5.3.6: sudo authentication timeout must match the approved configuration
violations contains msg if {
	number_of(input.sudo.timestamp_timeout) > 15
	msg := sprintf("CIS 5.3.6: sudo timestamp_timeout is %v minutes, should be 15 or less", [number_of(input.sudo.timestamp_timeout)])
}

violations contains msg if {
	number_of(input.sudo.timestamp_timeout) < 0
	msg := sprintf("CIS 5.3.6: sudo timestamp_timeout is %v; a negative value disables the timeout, should be 0 to 15", [number_of(input.sudo.timestamp_timeout)])
}

violations contains msg if {
	not number_of(object.get(input_doc, ["sudo", "timestamp_timeout"], 0))
	msg := "CIS 5.3.6: evidence missing — sudo.timestamp_timeout is not a number"
}

# CIS 5.3.7: access to the su command must be restricted
violations contains msg if {
	input.sudo.su_restricted == false
	msg := "CIS 5.3.7: su command is not restricted (pam_wheel.so not configured)"
}

violations contains msg if {
	group := object.get(input_doc, ["sudo", "su_allowed_group"], "wheel")
	not group in {"sudo", "wheel"}
	msg := sprintf("CIS 5.3.7: su is restricted to group '%v' - verify this is the correct privileged group", [group])
}

# CIS 5.3.8: sudo must be not executable by all users
violations contains msg if {
	input.sudo.sudoers_world_readable == true
	msg := "CIS 5.3.8: /etc/sudoers is world-readable"
}

violations contains msg if {
	not mode_unreadable(object.get(input_doc, ["sudo", "sudoers_mode"], null))
	not mode_within(object.get(input_doc, ["sudo", "sudoers_mode"], ""), "0440")
	msg := sprintf("CIS 5.3.8: /etc/sudoers has mode %s, should be 0440", [object.get(input_doc, ["sudo", "sudoers_mode"], "not collected")])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
violations contains msg if {
	v := input_doc.sudo.sudoers_mode
	mode_unreadable(v)
	msg := sprintf("CIS 5.3.8: evidence invalid — sudo.sudoers_mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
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
required_flags := [
	["CIS 5.3.1", ["sudo", "installed"]],
	["CIS 5.3.2", ["sudo", "use_pty"]],
	["CIS 5.3.3", ["sudo", "logfile_configured"]],
	["CIS 5.3.7", ["sudo", "su_restricted"]],
	["CIS 5.3.8", ["sudo", "sudoers_world_readable"]],
]

violations contains msg if {
	some [prefix, path] in required_flags
	msg := flag_evidence(prefix, path)
}

# Evidence each control reads. A control that fails only when a bad value is present counts as passed when the
# value was never collected, so each control id below gets a finding of its own when a fact it reads is missing
# (a gated fact only where its gate fact is true). One rule per control and fact, so the paths read stay literal.
control_facts_violations contains "CIS 5.3.6: evidence missing — sudo.installed not collected" if {
	_unusable(object.get(input_doc, ["sudo", "installed"], null))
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

violations contains msg if {
	some msg in list_violations
}

# ---------------------------------------------------------------------------
# Lists the checks above iterate. `some row in x` over something that is not a list, and a comparison on an entry
# of another kind than its rule reads, are undefined: they give no finding, and the control counted as passed. So each
# of these lists must be a list, and each entry readable. One line per list: [finding prefix, input path, kinds of
# entry, "sent" (must be there, may be empty) / "entries" (must hold at least one) / "optional" (another fact of the
# section answers without it; checked when it is there)].
# ---------------------------------------------------------------------------
list_facts := [
	["CIS 5.3.4", ["sudo", "nopasswd_entries"], {"string"}, "sent"],
	["CIS 5.3.5", ["sudo", "noauthenticate_entries"], {"string"}, "sent"],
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

report := {
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"controls_checked": 8,
	"section": "5.3 Configure Sudo",
	"benchmark": "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 (applied to Debian 11)",
}

# Library entrypoint name; `report` stays for existing callers.
compliance_report := report
