# METADATA
# title: "CIS Ubuntu 20.04 LTS Benchmark v3.0.0 (module numbering) - Sections 5.4-5.5: PAM and Password Policies"
# custom:
#   class: security
#   framework: cis_ubuntu_20_04
#   source: cis
#   domains: [linux, ubuntu]
#   coverage:
#     checks: 47
#     cited: 13
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_ubuntu_20_04.pam

# CIS Ubuntu 20.04 LTS Benchmark v3.0.0 (module numbering) - Sections 5.4-5.5: PAM and Password Policies
# Numbering: the section and recommendation numbers in this file are this module's own, an earlier layout of
# the benchmark. They do not follow the numbering of v3.0.0 (see cis_ubuntu_20_04_complete.rego).
#
# Input contract (value bounds confirmed against the publisher's benchmark text, 2026-12). No new fields.
#   pam.faillock_deny         number, 1 to 5 (0 and negative values switch the lockout off and fail)
#   pam.faillock_unlock_time  number, 0 (never) or 900 and above; negative fails
#   pam.remember_count        number, 24 or more
#   pam.pass_min_days         number, 1 or more
#   pam.pass_max_days         number, 1 to 365 (-1 and 0 fail)
#   pam.pass_warn_age         number, 7 or more
#   pam.inactive_days         number, 0 to 45 (-1 fails)
#   pam.tmout_value           number, 1 to 900 (0 switches the timeout off and fails)
#   pam.pwquality_conf_raw    text of pwquality.conf: minlen 14 or more; minclass 2 or more or a negative
#                             dcredit/ucredit/lcredit/ocredit; no credit above 0
# A string where a number is expected, null, or a missing fact is a finding.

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
	array.concat([v | some v in pwquality_violations], [v | some v in faillock_violations]),
	array.concat([v | some v in password_aging_violations], [v | some v in account_violations]),
)

violations := array.concat(base_violations, [v | some v in control_facts_violations])

# CIS 5.4.1: password creation requirements must be explicitly configured (pwquality)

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

# Active (non-comment, non-blank) lines of a config file; undefined when the file was not collected.
active_lines(raw) := [l |
	some line in split(raw, "\n")
	l := trim_space(line)
	l != ""
	not startswith(l, "#")
]

pwq_lines := active_lines(input.pam.pwquality_conf_raw) if is_string(input.pam.pwquality_conf_raw)

# Value of the last active `name = value` line in pwquality.conf (libpwquality: later lines win).
pwq_value(name) := vals[count(vals) - 1] if {
	vals := [m[1] |
		some l in pwq_lines
		m := regex.find_all_string_submatch_n(sprintf(`^%s\s*=\s*(\S+)`, [name]), l, 1)[0]
	]
	count(vals) > 0
}

# the file is text: absent, null, a boolean or a number is not it
pwquality_violations contains msg if {
	not is_string(object.get(input_doc, ["pam", "pwquality_conf_raw"], null))
	msg := "CIS 5.4.1: evidence missing — pam.pwquality_conf_raw not collected"
}

# CIS 5.4.1.1: Minimum password length >= 14
pwquality_violations contains msg if {
	v := pwq_value("minlen")
	not regex.match(`^\d+$`, v)
	msg := sprintf("CIS 5.4.1.1: Password minimum length is %s, should be at least 14", [v])
}

pwquality_violations contains msg if {
	v := pwq_value("minlen")
	regex.match(`^\d+$`, v)
	to_number(v) < 14
	msg := sprintf("CIS 5.4.1.1: Password minimum length is %s, should be at least 14", [v])
}

pwquality_violations contains msg if {
	pwq_lines
	not pwq_value("minlen")
	msg := "CIS 5.4.1.1: Password minimum length (minlen) not configured in pwquality.conf"
}

# CIS 5.4.1.2: checked condition — password complexity (minclass or dcredit/ucredit/lcredit/ocredit)
# Complexity is required when minclass asks for two or more character classes (0 and 1 ask for nothing: every
# password has one class) or when a credit is negative (a negative credit is a required count of that class).
credit_names := ["dcredit", "ucredit", "lcredit", "ocredit"]

# whole-number value of a pwquality setting; undefined when unset or not a whole number
pwq_int(name) := to_number(v) if {
	v := pwq_value(name)
	regex.match(`^-?\d+$`, v)
}

complexity_required if {
	n := pwq_int("minclass")
	is_number(n)
	n >= 2
}

complexity_required if {
	some name in credit_names
	n := pwq_int(name)
	is_number(n)
	n < 0
}

pwquality_violations contains msg if {
	pwq_lines
	not complexity_required
	msg := "CIS 5.4.1.2: Password complexity not configured (minclass below 2 and no negative dcredit/ucredit/lcredit/ocredit)"
}

# a credit above 0 shortens the required length instead of requiring the class
pwquality_violations contains msg if {
	some name in credit_names
	n := pwq_int(name)
	is_number(n)
	n > 0
	msg := sprintf("CIS 5.4.1.2: pwquality %s is %d, a length credit; should be 0 or negative", [name, n])
}

# a complexity setting whose value is not a whole number is not an answer
pwquality_violations contains msg if {
	some name in array.concat(credit_names, ["minclass"])
	v := pwq_value(name)
	not regex.match(`^-?\d+$`, v)
	msg := sprintf("CIS 5.4.1.2: pwquality %s is not a whole number (%s)", [name, v])
}

# CIS 5.4.2: checked condition — lockout for failed password attempts
faillock_violations contains msg if {
	input.pam.faillock_configured == false
	msg := "CIS 5.4.2: pam_faillock (or pam_tally2) not configured for failed password lockout"
}

faillock_violations contains msg if {
	input.pam.faillock_configured == true
	number_of(input.pam.faillock_deny) > 5
	msg := sprintf("CIS 5.4.2: Account lockout threshold is %d attempts, should be 5 or less", [number_of(input.pam.faillock_deny)])
}

# deny = 0 (or a negative number) never locks the account: the lockout is off
faillock_violations contains msg if {
	input.pam.faillock_configured == true
	number_of(input.pam.faillock_deny) < 1
	msg := sprintf("CIS 5.4.2: Account lockout threshold is %v, which disables the lockout; should be 1 to 5", [number_of(input.pam.faillock_deny)])
}

faillock_violations contains msg if {
	input.pam.faillock_configured == true
	not number_of(object.get(input_doc, ["pam", "faillock_deny"], 0))
	msg := "CIS 5.4.2: evidence missing — pam.faillock_deny is not a number"
}

faillock_violations contains msg if {
	input.pam.faillock_configured == true
	number_of(input.pam.faillock_unlock_time) > 0
	number_of(input.pam.faillock_unlock_time) < 900
	msg := sprintf("CIS 5.4.2: Account unlock time is %d seconds, should be 900 or more (or 0 for never)", [number_of(input.pam.faillock_unlock_time)])
}

faillock_violations contains msg if {
	input.pam.faillock_configured == true
	number_of(input.pam.faillock_unlock_time) < 0
	msg := sprintf("CIS 5.4.2: Account unlock time is %v, which is not a valid time; should be 900 or more (or 0 for never)", [number_of(input.pam.faillock_unlock_time)])
}

faillock_violations contains msg if {
	input.pam.faillock_configured == true
	not number_of(object.get(input_doc, ["pam", "faillock_unlock_time"], 0))
	msg := "CIS 5.4.2: evidence missing — pam.faillock_unlock_time is not a number"
}

# CIS 5.4.3: password history must remember 24 or more passwords (0 and negative values switch it off)
faillock_violations contains msg if {
	input.pam.remember_configured == false
	msg := "CIS 5.4.3: Password history (remember) not configured in PAM"
}

faillock_violations contains msg if {
	input.pam.remember_configured == true
	number_of(input.pam.remember_count) < 24
	msg := sprintf("CIS 5.4.3: Password history remembers only %d passwords, should be 24 or more", [number_of(input.pam.remember_count)])
}

faillock_violations contains msg if {
	input.pam.remember_configured == true
	not number_of(object.get(input_doc, ["pam", "remember_count"], 0))
	msg := "CIS 5.4.3: evidence missing — pam.remember_count is not a number"
}

# CIS 5.4.4: password hashing algorithm must be SHA-512 or yescrypt
pwquality_violations contains msg if {
	not is_string(object.get(input_doc, ["pam", "common_password_raw"], null))
	msg := "CIS 5.4.4: evidence missing — pam.common_password_raw not collected"
}

pwquality_violations contains msg if {
	lines := active_lines(input.pam.common_password_raw)
	hashing := [l | some l in lines; regex.match(`\b(sha512|yescrypt)\b`, l)]
	count(hashing) == 0
	msg := "CIS 5.4.4: Password hashing algorithm is not SHA-512 or yescrypt"
}

# CIS 5.5.1: checked condition — minimum days between password changes
password_aging_violations contains msg if {
	number_of(input.pam.pass_min_days) < 1
	msg := sprintf("CIS 5.5.1: PASS_MIN_DAYS is %d, should be 1 or more", [number_of(input.pam.pass_min_days)])
}

password_aging_violations contains msg if {
	not number_of(object.get(input_doc, ["pam", "pass_min_days"], 0))
	msg := "CIS 5.5.1: evidence missing — pam.pass_min_days is not a number"
}

# CIS 5.5.2: password expiration must be 1 to 365 days
password_aging_violations contains msg if {
	number_of(input.pam.pass_max_days) > 365
	msg := sprintf("CIS 5.5.2: PASS_MAX_DAYS is %d, should be 365 or less", [number_of(input.pam.pass_max_days)])
}

# -1 switches password expiry off and 0 is not a usable maximum age
password_aging_violations contains msg if {
	number_of(input.pam.pass_max_days) < 1
	msg := sprintf("CIS 5.5.2: PASS_MAX_DAYS is %v, which disables password expiry; should be 1 to 365", [number_of(input.pam.pass_max_days)])
}

password_aging_violations contains msg if {
	not number_of(object.get(input_doc, ["pam", "pass_max_days"], 0))
	msg := "CIS 5.5.2: evidence missing — pam.pass_max_days is not a number"
}

# CIS 5.5.3: password expiration warning days must be 7 or more
password_aging_violations contains msg if {
	number_of(input.pam.pass_warn_age) < 7
	msg := sprintf("CIS 5.5.3: PASS_WARN_AGE is %d, should be 7 or more", [number_of(input.pam.pass_warn_age)])
}

password_aging_violations contains msg if {
	not number_of(object.get(input_doc, ["pam", "pass_warn_age"], 0))
	msg := "CIS 5.5.3: evidence missing — pam.pass_warn_age is not a number"
}

# CIS 5.5.4: inactive password lock must be 0 to 45 days (-1 switches it off)
account_violations contains msg if {
	number_of(input.pam.inactive_days) > 45
	msg := sprintf("CIS 5.5.4: INACTIVE is %d days, should be 45 or less", [number_of(input.pam.inactive_days)])
}

account_violations contains msg if {
	number_of(input.pam.inactive_days) < 0
	msg := "CIS 5.5.4: INACTIVE is not set (-1), inactive accounts will never be locked"
}

account_violations contains msg if {
	not number_of(object.get(input_doc, ["pam", "inactive_days"], 0))
	msg := "CIS 5.5.4: evidence missing — pam.inactive_days is not a number"
}

# CIS 5.5.5: all users last password change date must be in the past
account_violations contains msg if {
	some user in input.pam.users_with_future_password_change
	msg := sprintf("CIS 5.5.5: User %s has a last password change date in the future", [user])
}

# CIS 5.6: system accounts must be secured
account_violations contains msg if {
	some user in input.pam.system_accounts_with_login_shell
	msg := sprintf("CIS 5.6: System account %s has an interactive login shell", [user])
}

# TMOUT for idle session timeout
account_violations contains msg if {
	input.pam.tmout_configured == false
	msg := "CIS 5.5.x: TMOUT is not configured for automatic session timeout"
}

account_violations contains msg if {
	input.pam.tmout_configured == true
	number_of(input.pam.tmout_value) > 900
	msg := sprintf("CIS 5.5.x: TMOUT is %d seconds, should be 900 or less", [number_of(input.pam.tmout_value)])
}

# TMOUT=0 switches the shell timeout off
account_violations contains msg if {
	input.pam.tmout_configured == true
	number_of(input.pam.tmout_value) < 1
	msg := sprintf("CIS 5.5.x: TMOUT is %v, which disables the session timeout; should be 1 to 900", [number_of(input.pam.tmout_value)])
}

account_violations contains msg if {
	input.pam.tmout_configured == true
	not number_of(object.get(input_doc, ["pam", "tmout_value"], 0))
	msg := "CIS 5.5.x: evidence missing — pam.tmout_value is not a number"
}

# A umask is read from a string of octal digits only ("027", "0077"). A JSON number is not read: 27 prints as
# "27" and would pass as octal 027, although decimal 27 is octal 033.
# at least as restrictive as 027 (group write and all other bits masked; 027 octal = 23)
umask_ok(u) if {
	is_string(u)
	bits.and(octal(u), 23) == 23
}

# true for a value that is a umask, strict enough or not. Anything else sent (a number, a boolean, a list, other
# text) is evidence this policy cannot read and never a pass.
umask_readable(u) if {
	is_string(u)
	octal(u) >= 0
}

# Default umask
# absent or null is "not collected"; any other value that is not a umask is reported by the rule below
account_violations contains msg if {
	is_null(object.get(input_doc, ["pam", "default_umask"], null))
	msg := "CIS 5.5.x: evidence missing — pam.default_umask not collected"
}

# sent, and not a umask this check can read
account_violations contains msg if {
	v := input.pam.default_umask
	not is_null(v)
	not umask_readable(v)
	msg := sprintf("CIS 5.5.x: evidence invalid — pam.default_umask cannot be read as a umask (got %s %s): send a string of octal digits such as \"027\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

account_violations contains msg if {
	u := input.pam.default_umask
	umask_readable(u)
	not umask_ok(u)
	msg := sprintf("CIS 5.5.x: Default umask is %s, should be 027 or more restrictive", [u])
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
required_flags_faillock_violations := [
	["CIS 5.4.2", ["pam", "faillock_configured"]],
	["CIS 5.4.3", ["pam", "remember_configured"]],
]

faillock_violations contains msg if {
	some [prefix, path] in required_flags_faillock_violations
	msg := flag_evidence(prefix, path)
}

# yes/no facts read unconditionally: [finding prefix, input path]
required_flags_account_violations := [
	["CIS 5.5.x", ["pam", "tmout_configured"]],
]

account_violations contains msg if {
	some [prefix, path] in required_flags_account_violations
	msg := flag_evidence(prefix, path)
}

# Numbers that must be collected: a missing value is not a passing value.
required_numbers := {
	"pass_min_days": "5.5.1",
	"pass_max_days": "5.5.2",
	"pass_warn_age": "5.5.3",
}

password_aging_violations contains msg if {
	some key, ctl in required_numbers
	number_missing(["pam", key])
	msg := sprintf("CIS %s: evidence missing — pam.%s not collected", [ctl, key])
}

account_violations contains msg if {
	number_missing(["pam", "inactive_days"])
	msg := "CIS 5.5.4: evidence missing — pam.inactive_days not collected"
}

# numbers read only when the feature they belong to is configured: [finding prefix, key, gate key]
gated_numbers := [
	["CIS 5.4.2", "faillock_deny", "faillock_configured"],
	["CIS 5.4.2", "faillock_unlock_time", "faillock_configured"],
	["CIS 5.4.3", "remember_count", "remember_configured"],
	["CIS 5.5.x", "tmout_value", "tmout_configured"],
]

gated_number_violations contains msg if {
	some [prefix, key, gate] in gated_numbers
	input.pam[gate] == true
	number_missing(["pam", key])
	msg := sprintf("%s: evidence missing — pam.%s not collected", [prefix, key])
}

faillock_violations contains msg if {
	some msg in gated_number_violations
	not startswith(msg, "CIS 5.5.x:")
}

account_violations contains msg if {
	some msg in gated_number_violations
	startswith(msg, "CIS 5.5.x:")
}

# offender lists: an empty list is an answer ("none found"), a missing list is not
required_lists := {
	"users_with_future_password_change": "5.5.5",
	"system_accounts_with_login_shell": "5.6",
}

account_violations contains msg if {
	some key, ctl in required_lists
	not is_array(object.get(input_doc, ["pam", key], null))
	msg := sprintf("CIS %s: evidence missing — pam.%s not collected", [ctl, key])
}

# Evidence each control reads. A control that fails only when a bad value is present counts as passed when the
# value was never collected, so each control id below gets a finding of its own when a fact it reads is missing
# (a gated fact only where its gate fact is true). One rule per control and fact, so the paths read stay literal.
control_facts_violations contains "CIS 5.4.1.1: evidence missing — pam.pwquality_conf_raw not collected" if {
	_unusable(object.get(input_doc, ["pam", "pwquality_conf_raw"], null))
}

control_facts_violations contains "CIS 5.4.1.2: evidence missing — pam.pwquality_conf_raw not collected" if {
	_unusable(object.get(input_doc, ["pam", "pwquality_conf_raw"], null))
}

# a fact that was not sent, is null, or holds a null (a list or object with an empty slot) is not evidence
_unusable(v) if is_null(v)

_unusable(v) if {
	[_, x] := walk(v)
	is_null(x)
}

report := {
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"pwquality_violations": count(pwquality_violations),
	"faillock_violations": count(faillock_violations),
	"password_aging_violations": count(password_aging_violations),
	"account_violations": count(account_violations),
	"controls_checked": 17,
	"section": "5.4-5.5 PAM and Password Policies",
	"benchmark": "CIS Ubuntu 20.04 v3.0.0",
}

# Library entrypoint name; `report` stays for existing callers.
compliance_report := report
