# METADATA
# title: "CIS Ubuntu 20.04 LTS Benchmark v3.0.0 (module numbering) - Section 5.1: Configure time-based job schedulers"
# custom:
#   class: security
#   framework: cis_ubuntu_20_04
#   source: cis
#   domains: [linux, ubuntu]
#   coverage:
#     checks: 46
#     cited: 9
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_ubuntu_20_04.cron

# CIS Ubuntu 20.04 LTS Benchmark v3.0.0 (module numbering) - Section 5.1: Configure time-based job schedulers
# Numbering: the section and recommendation numbers in this file are this module's own, an earlier layout of
# the benchmark. They do not follow the numbering of v3.0.0 (see cis_ubuntu_20_04_complete.rego).
#
# Input contract (value bounds confirmed against the publisher's benchmark text, 2026-12). No new fields.
#   cron.cron_allow_mode, cron.at_allow_mode  octal mode, 0640 or more restrictive (was 0600)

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

# CIS 5.1.1: cron daemon must be turned on and running
violations contains msg if {
	input.cron.crond_enabled == false
	msg := "CIS 5.1.1: cron daemon (cron) is not enabled"
}

violations contains msg if {
	input.cron.crond_enabled == true
	input.cron.crond_running == false
	msg := "CIS 5.1.1: cron daemon (cron) is not running"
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

# CIS 5.1.2-5.1.7: mode (at most `max`), owner and group of cron paths.
# Missing evidence is a violation, not a pass: a fact that is absent or null is "not collected". A fact of the
# wrong type (a boolean, a number) is reported by the rule that reads it ("has mode false", "owned by false").
# CIS 5.1.2: /etc/crontab
violations contains msg if {
	mode := input.cron.crontab_mode
	not mode_unreadable(mode)
	not mode_within(mode, "0600")
	msg := sprintf("CIS 5.1.2: /etc/crontab has mode %s, should be 0600", [mode])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
violations contains msg if {
	v := input.cron.crontab_mode
	mode_unreadable(v)
	msg := sprintf("CIS 5.1.2: evidence invalid — cron.crontab_mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

violations contains msg if {
	owner := input.cron.crontab_owner
	owner != "root"
	msg := sprintf("CIS 5.1.2: /etc/crontab owned by %s, should be root", [owner])
}

violations contains msg if {
	group := input.cron.crontab_group
	group != "root"
	msg := sprintf("CIS 5.1.2: /etc/crontab group is %s, should be root", [group])
}

violations contains msg if {
	is_null(object.get(input_doc, ["cron", "crontab_mode"], null))
	msg := "CIS 5.1.2: evidence missing — cron.crontab_mode not collected"
}

violations contains msg if {
	is_null(object.get(input_doc, ["cron", "crontab_owner"], null))
	msg := "CIS 5.1.2: evidence missing — cron.crontab_owner not collected"
}

violations contains msg if {
	is_null(object.get(input_doc, ["cron", "crontab_group"], null))
	msg := "CIS 5.1.2: evidence missing — cron.crontab_group not collected"
}

# CIS 5.1.3: /etc/cron.hourly
violations contains msg if {
	mode := input.cron.cron_hourly_mode
	not mode_unreadable(mode)
	not mode_within(mode, "0700")
	msg := sprintf("CIS 5.1.3: /etc/cron.hourly has mode %s, should be 0700", [mode])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
violations contains msg if {
	v := input.cron.cron_hourly_mode
	mode_unreadable(v)
	msg := sprintf("CIS 5.1.3: evidence invalid — cron.cron_hourly_mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

violations contains msg if {
	owner := input.cron.cron_hourly_owner
	owner != "root"
	msg := sprintf("CIS 5.1.3: /etc/cron.hourly owned by %s, should be root", [owner])
}

violations contains msg if {
	is_null(object.get(input_doc, ["cron", "cron_hourly_mode"], null))
	msg := "CIS 5.1.3: evidence missing — cron.cron_hourly_mode not collected"
}

violations contains msg if {
	is_null(object.get(input_doc, ["cron", "cron_hourly_owner"], null))
	msg := "CIS 5.1.3: evidence missing — cron.cron_hourly_owner not collected"
}

# CIS 5.1.4: /etc/cron.daily
violations contains msg if {
	mode := input.cron.cron_daily_mode
	not mode_unreadable(mode)
	not mode_within(mode, "0700")
	msg := sprintf("CIS 5.1.4: /etc/cron.daily has mode %s, should be 0700", [mode])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
violations contains msg if {
	v := input.cron.cron_daily_mode
	mode_unreadable(v)
	msg := sprintf("CIS 5.1.4: evidence invalid — cron.cron_daily_mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

violations contains msg if {
	owner := input.cron.cron_daily_owner
	owner != "root"
	msg := sprintf("CIS 5.1.4: /etc/cron.daily owned by %s, should be root", [owner])
}

violations contains msg if {
	is_null(object.get(input_doc, ["cron", "cron_daily_mode"], null))
	msg := "CIS 5.1.4: evidence missing — cron.cron_daily_mode not collected"
}

violations contains msg if {
	is_null(object.get(input_doc, ["cron", "cron_daily_owner"], null))
	msg := "CIS 5.1.4: evidence missing — cron.cron_daily_owner not collected"
}

# CIS 5.1.5: /etc/cron.weekly
violations contains msg if {
	mode := input.cron.cron_weekly_mode
	not mode_unreadable(mode)
	not mode_within(mode, "0700")
	msg := sprintf("CIS 5.1.5: /etc/cron.weekly has mode %s, should be 0700", [mode])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
violations contains msg if {
	v := input.cron.cron_weekly_mode
	mode_unreadable(v)
	msg := sprintf("CIS 5.1.5: evidence invalid — cron.cron_weekly_mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

violations contains msg if {
	owner := input.cron.cron_weekly_owner
	owner != "root"
	msg := sprintf("CIS 5.1.5: /etc/cron.weekly owned by %s, should be root", [owner])
}

violations contains msg if {
	is_null(object.get(input_doc, ["cron", "cron_weekly_mode"], null))
	msg := "CIS 5.1.5: evidence missing — cron.cron_weekly_mode not collected"
}

violations contains msg if {
	is_null(object.get(input_doc, ["cron", "cron_weekly_owner"], null))
	msg := "CIS 5.1.5: evidence missing — cron.cron_weekly_owner not collected"
}

# CIS 5.1.6: /etc/cron.monthly
violations contains msg if {
	mode := input.cron.cron_monthly_mode
	not mode_unreadable(mode)
	not mode_within(mode, "0700")
	msg := sprintf("CIS 5.1.6: /etc/cron.monthly has mode %s, should be 0700", [mode])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
violations contains msg if {
	v := input.cron.cron_monthly_mode
	mode_unreadable(v)
	msg := sprintf("CIS 5.1.6: evidence invalid — cron.cron_monthly_mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

violations contains msg if {
	owner := input.cron.cron_monthly_owner
	owner != "root"
	msg := sprintf("CIS 5.1.6: /etc/cron.monthly owned by %s, should be root", [owner])
}

violations contains msg if {
	is_null(object.get(input_doc, ["cron", "cron_monthly_mode"], null))
	msg := "CIS 5.1.6: evidence missing — cron.cron_monthly_mode not collected"
}

violations contains msg if {
	is_null(object.get(input_doc, ["cron", "cron_monthly_owner"], null))
	msg := "CIS 5.1.6: evidence missing — cron.cron_monthly_owner not collected"
}

# CIS 5.1.7: /etc/cron.d
violations contains msg if {
	mode := input.cron.cron_d_mode
	not mode_unreadable(mode)
	not mode_within(mode, "0700")
	msg := sprintf("CIS 5.1.7: /etc/cron.d has mode %s, should be 0700", [mode])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
violations contains msg if {
	v := input.cron.cron_d_mode
	mode_unreadable(v)
	msg := sprintf("CIS 5.1.7: evidence invalid — cron.cron_d_mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

violations contains msg if {
	owner := input.cron.cron_d_owner
	owner != "root"
	msg := sprintf("CIS 5.1.7: /etc/cron.d owned by %s, should be root", [owner])
}

violations contains msg if {
	is_null(object.get(input_doc, ["cron", "cron_d_mode"], null))
	msg := "CIS 5.1.7: evidence missing — cron.cron_d_mode not collected"
}

violations contains msg if {
	is_null(object.get(input_doc, ["cron", "cron_d_owner"], null))
	msg := "CIS 5.1.7: evidence missing — cron.cron_d_owner not collected"
}

# CIS 5.1.8: cron must be restricted to authorized users
violations contains msg if {
	input.cron.cron_deny_exists == true
	msg := "CIS 5.1.8: /etc/cron.deny exists - should be removed"
}

violations contains msg if {
	input.cron.cron_allow_exists == false
	msg := "CIS 5.1.8: /etc/cron.allow does not exist - should be created"
}

violations contains msg if {
	input.cron.cron_allow_exists == true
	not mode_unreadable(input.cron.cron_allow_mode)
	not mode_within(input.cron.cron_allow_mode, "0640")
	msg := sprintf("CIS 5.1.8: /etc/cron.allow has mode %s, should be 0640 or more restrictive", [input.cron.cron_allow_mode])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
violations contains msg if {
	input.cron.cron_allow_exists == true
	v := input.cron.cron_allow_mode
	mode_unreadable(v)
	msg := sprintf("CIS 5.1.8: evidence invalid — cron.cron_allow_mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

violations contains msg if {
	input.cron.cron_allow_exists == true
	is_null(object.get(input_doc, ["cron", "cron_allow_mode"], null))
	msg := "CIS 5.1.8: evidence missing — cron.cron_allow_mode not collected"
}

# CIS 5.1.9: at must be restricted to authorized users
violations contains msg if {
	input.cron.at_deny_exists == true
	msg := "CIS 5.1.9: /etc/at.deny exists - should be removed"
}

violations contains msg if {
	input.cron.at_allow_exists == false
	msg := "CIS 5.1.9: /etc/at.allow does not exist - should be created"
}

violations contains msg if {
	input.cron.at_allow_exists == true
	not mode_unreadable(input.cron.at_allow_mode)
	not mode_within(input.cron.at_allow_mode, "0640")
	msg := sprintf("CIS 5.1.9: /etc/at.allow has mode %s, should be 0640 or more restrictive", [input.cron.at_allow_mode])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
violations contains msg if {
	input.cron.at_allow_exists == true
	v := input.cron.at_allow_mode
	mode_unreadable(v)
	msg := sprintf("CIS 5.1.9: evidence invalid — cron.at_allow_mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

violations contains msg if {
	input.cron.at_allow_exists == true
	is_null(object.get(input_doc, ["cron", "at_allow_mode"], null))
	msg := "CIS 5.1.9: evidence missing — cron.at_allow_mode not collected"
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
	["CIS 5.1.1", ["cron", "crond_enabled"]],
	["CIS 5.1.8", ["cron", "cron_deny_exists"]],
	["CIS 5.1.8", ["cron", "cron_allow_exists"]],
	["CIS 5.1.9", ["cron", "at_deny_exists"]],
	["CIS 5.1.9", ["cron", "at_allow_exists"]],
]

violations contains msg if {
	some [prefix, path] in required_flags
	msg := flag_evidence(prefix, path)
}

# the running state is judged only when the daemon is enabled
gated_flags := [["CIS 5.1.1", ["cron", "crond_running"], [["cron", "crond_enabled"]]]]

# yes/no facts read only when every gate fact is the boolean true: [finding prefix, input path, gate paths]
violations contains msg if {
	some [prefix, path, gates] in gated_flags
	every gate in gates {
		object.get(input_doc, gate, null) == true
	}
	msg := flag_evidence(prefix, path)
}

report := {
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"controls_checked": 9,
	"section": "5.1 Configure time-based job schedulers",
	"benchmark": "CIS Ubuntu 20.04 v3.0.0",
}

# Library entrypoint name; `report` stays for existing callers.
compliance_report := report
