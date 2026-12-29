# METADATA
# title: "CIS Ubuntu 20.04 LTS Benchmark v3.0.0 (module numbering) - Section 5.2: Configure SSH Server"
# custom:
#   class: security
#   framework: cis_ubuntu_20_04
#   source: cis
#   domains: [linux, ubuntu]
#   coverage:
#     checks: 65
#     cited: 23
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_ubuntu_20_04.ssh

# CIS Ubuntu 20.04 LTS Benchmark v3.0.0 (module numbering) - Section 5.2: Configure SSH Server
# Numbering: the section and recommendation numbers in this file are this module's own, an earlier layout of
# the benchmark. They do not follow the numbering of v3.0.0 (see cis_ubuntu_20_04_complete.rego).
#
# Input contract (value bounds confirmed against the publisher's benchmark text, 2026-12). No new fields: every
# value is read from ssh.sshd_config_raw (active lines before the first Match block, first occurrence wins).
#   PermitRootLogin      no (any other value, or unset, fails)
#   MaxStartups          start:rate:full with start <= 10, rate <= 30, full <= 60 (a single number n is n:30:n)
#   ClientAliveInterval  a time value greater than 0;  ClientAliveCountMax  a whole number greater than 0
#   LoginGraceTime       1 to 60 seconds;  MaxAuthTries  4 or less;  MaxSessions  10 or less
#   Banner               the absolute path of a banner file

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
	array.concat([v | some v in config_violations], [v | some v in crypto_violations]),
	[v | some v in permission_violations],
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

# ---------------------------------------------------------------------------
# sshd_config parsing: only active (non-comment) lines before the first Match
# block count; keywords are case-insensitive; sshd uses the FIRST occurrence.
# ---------------------------------------------------------------------------
all_active_lines := [l |
	some line in split(input.ssh.sshd_config_raw, "\n")
	l := trim_space(line)
	l != ""
	not startswith(l, "#")
] if {
	is_string(input.ssh.sshd_config_raw)
}

match_indexes := [i | some i, l in all_active_lines; regex.match(`(?i)^match\s`, l)]

global_end := min(array.concat(match_indexes, [count(all_active_lines)]))

global_lines := array.slice(all_active_lines, 0, global_end)

# all values given for a directive (global section), in file order
directive_values(name) := [trim_space(m[1]) |
	some l in global_lines
	m := regex.find_all_string_submatch_n(sprintf(`(?i)^%s(?:\s*=\s*|\s+)(\S.*)$`, [name]), l, 1)[0]
]

# effective (first) value, lower-cased
first_value(name) := lower(directive_values(name)[0])

# effective value, or a sentinel when the directive is absent (so `not … in {…}` sees a value)
effective_value(name) := first_value(name) if count(directive_values(name)) > 0

else := "<unset>"

# comma-separated algorithm list of the effective directive, '+' prefix stripped
alg_tokens(name) := {t |
	some tok in split(directive_values(name)[0], ",")
	t := lower(trim_prefix(trim_space(tok), "+"))
}

# durations such as "60", "90s", "1m" in seconds
seconds(v) := n if {
	m := regex.find_all_string_submatch_n(`^(\d+)([smhdw]?)$`, v, 1)[0]
	mult := {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m[2]]
	n := to_number(m[1]) * mult
}

# Missing evidence must not pass. The configuration is text: absent, null, a boolean or a number is not it.
config_violations contains msg if {
	not is_string(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
	msg := "CIS 5.2.x: evidence missing — ssh.sshd_config_raw not collected"
}

# CIS 5.2.1: owner, group, and mode of /etc/ssh/sshd_config must be tightened
permission_violations contains msg if {
	not mode_unreadable(input.ssh.sshd_config_mode)
	not mode_within(input.ssh.sshd_config_mode, "0600")
	msg := sprintf("CIS 5.2.1: /etc/ssh/sshd_config has mode %s, should be 0600 or more restrictive", [input.ssh.sshd_config_mode])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
permission_violations contains msg if {
	v := input.ssh.sshd_config_mode
	mode_unreadable(v)
	msg := sprintf("CIS 5.2.1: evidence invalid — ssh.sshd_config_mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

permission_violations contains msg if {
	input.ssh.sshd_config_owner != "root"
	msg := sprintf("CIS 5.2.1: /etc/ssh/sshd_config owned by %s, should be root", [input.ssh.sshd_config_owner])
}

permission_violations contains msg if {
	input.ssh.sshd_config_group != "root"
	msg := sprintf("CIS 5.2.1: /etc/ssh/sshd_config group is %s, should be root", [input.ssh.sshd_config_group])
}

permission_violations contains msg if {
	some field in ["sshd_config_mode", "sshd_config_owner", "sshd_config_group"]
	is_null(object.get(input_doc, ["ssh", field], null))
	msg := sprintf("CIS 5.2.1: evidence missing — ssh.%s not collected", [field])
}

# CIS 5.2.2: checked condition — permissions on SSH private host key files
permission_violations contains msg if {
	some key in input.ssh.private_key_files
	not mode_unreadable(key.mode)
	not mode_within(key.mode, "0600")
	msg := sprintf("CIS 5.2.2: SSH private host key %s has mode %s, should be 0600 or more restrictive", [object.get(key, "path", "not collected"), object.get(key, "mode", "not collected")])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
permission_violations contains msg if {
	some key in input.ssh.private_key_files
	v := key.mode
	mode_unreadable(v)
	msg := sprintf("CIS 5.2.2: evidence invalid — ssh.private_key_files[].mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

permission_violations contains msg if {
	not host_keys_collected("private_key_files")
	msg := "CIS 5.2.2: evidence missing — ssh.private_key_files not collected"
}

# CIS 5.2.3: checked condition — permissions on SSH public host key files
permission_violations contains msg if {
	some key in input.ssh.public_key_files
	not mode_unreadable(key.mode)
	not mode_within(key.mode, "0644")
	msg := sprintf("CIS 5.2.3: SSH public host key %s has mode %s, should be 0644 or more restrictive", [object.get(key, "path", "not collected"), object.get(key, "mode", "not collected")])
}

# sent, and not a file mode this check can read: the finding names the fact and replaces the one above
permission_violations contains msg if {
	some key in input.ssh.public_key_files
	v := key.mode
	mode_unreadable(v)
	msg := sprintf("CIS 5.2.3: evidence invalid — ssh.public_key_files[].mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [type_name(v), json.marshal(v)])
}

permission_violations contains msg if {
	not host_keys_collected("public_key_files")
	msg := "CIS 5.2.3: evidence missing — ssh.public_key_files not collected"
}

# CIS 5.2.4: SSH access must be limited to named principals
config_violations contains msg if {
	is_array(all_active_lines)
	limiting := [n | some n in ["AllowUsers", "AllowGroups", "DenyUsers", "DenyGroups"]; count(directive_values(n)) > 0]
	count(limiting) == 0
	msg := "CIS 5.2.4: SSH access is not limited via AllowUsers/AllowGroups/DenyUsers/DenyGroups"
}

# CIS 5.2.5: SSH LogLevel must use an approved value
config_violations contains msg if {
	is_array(all_active_lines)
	not effective_value("LogLevel") in {"verbose", "info"}
	msg := "CIS 5.2.5: SSH LogLevel is not set to VERBOSE or INFO"
}

# CIS 5.2.7: SSH root login must be turned off: only `no` passes (key-only and forced-command root logins are still root logins)
config_violations contains msg if {
	is_array(all_active_lines)
	not effective_value("PermitRootLogin") in {"no"}
	msg := "CIS 5.2.7: SSH root login is not disabled"
}

# Directives that must not carry a given value (first occurrence wins).
forbidden_settings := [
	{"name": "UsePAM", "bad": "no", "msg": "CIS 5.2.6: SSH UsePAM is disabled"},
	{"name": "HostbasedAuthentication", "bad": "yes", "msg": "CIS 5.2.8: SSH HostbasedAuthentication is enabled"},
	{"name": "PermitEmptyPasswords", "bad": "yes", "msg": "CIS 5.2.9: SSH PermitEmptyPasswords is enabled"},
	{"name": "PermitUserEnvironment", "bad": "yes", "msg": "CIS 5.2.10: SSH PermitUserEnvironment is enabled"},
	{"name": "IgnoreRhosts", "bad": "no", "msg": "CIS 5.2.11: SSH IgnoreRhosts is disabled"},
	{"name": "X11Forwarding", "bad": "yes", "msg": "CIS 5.2.12: SSH X11Forwarding is enabled"},
	{"name": "AllowTcpForwarding", "bad": "yes", "msg": "CIS 5.2.13: SSH AllowTcpForwarding is enabled"},
	{"name": "Banner", "bad": "none", "msg": "CIS 5.2.14: SSH banner is set to none"},
]

config_violations contains setting.msg if {
	some setting in forbidden_settings
	first_value(setting.name) == setting.bad
}

# CIS 5.2.14: SSH warning banner must be explicitly configured
config_violations contains msg if {
	is_array(all_active_lines)
	count(directive_values("Banner")) == 0
	msg := "CIS 5.2.14: SSH warning banner (Banner) is not configured"
}

# the banner must name a file: any value that is not an absolute path (and is not "none", reported above) fails
config_violations contains msg if {
	v := first_value("Banner")
	v != "none"
	not startswith(v, "/")
	msg := sprintf("CIS 5.2.14: SSH Banner is %s, should be the path of a banner file", [v])
}

# CIS 5.2.15: required value of SSH MaxAuthTries is 4 or less
config_violations contains msg if {
	v := first_value("MaxAuthTries")
	not regex.match(`^\d+$`, v)
	msg := sprintf("CIS 5.2.15: SSH MaxAuthTries is %s, should be 4 or less", [v])
}

config_violations contains msg if {
	v := first_value("MaxAuthTries")
	regex.match(`^\d+$`, v)
	to_number(v) > 4
	msg := sprintf("CIS 5.2.15: SSH MaxAuthTries is %s, should be 4 or less", [v])
}

config_violations contains msg if {
	is_array(all_active_lines)
	count(directive_values("MaxAuthTries")) == 0
	msg := "CIS 5.2.15: SSH MaxAuthTries is not configured (sshd default is 6), should be 4 or less"
}

# CIS 5.2.16: SSH MaxStartups must be explicitly configured
config_violations contains msg if {
	is_array(all_active_lines)
	count(directive_values("MaxStartups")) == 0
	msg := "CIS 5.2.16: SSH MaxStartups is not configured"
}

# MaxStartups as [start, rate, full]. sshd also takes a single number n, which sets start and full to n and
# leaves the rate at its default of 30. Anything else (text, negative numbers, two fields) is undefined.
maxstartups_parts(v) := [to_number(m[1]), to_number(m[2]), to_number(m[3])] if {
	m := regex.find_all_string_submatch_n(`^(\d+):(\d+):(\d+)$`, v, 1)[0]
}

maxstartups_parts(v) := [to_number(m[1]), 30, to_number(m[1])] if {
	m := regex.find_all_string_submatch_n(`^(\d+)$`, v, 1)[0]
}

maxstartups_limits := [10, 30, 60]

# CIS 5.2.16: required value of SSH MaxStartups is 10:30:60 or more restrictive (each field at or below its limit)
config_violations contains msg if {
	v := first_value("MaxStartups")
	not maxstartups_parts(v)
	msg := sprintf("CIS 5.2.16: SSH MaxStartups is %s, not a start:rate:full value; should be 10:30:60 or more restrictive", [v])
}

config_violations contains msg if {
	v := first_value("MaxStartups")
	parts := maxstartups_parts(v)
	some i, limit in maxstartups_limits
	is_number(parts[i])
	parts[i] > limit
	msg := sprintf("CIS 5.2.16: SSH MaxStartups is %s, should be 10:30:60 or more restrictive", [v])
}

# CIS 5.2.17: required value of SSH MaxSessions is 10 or less (sshd default is 10)
config_violations contains msg if {
	v := first_value("MaxSessions")
	not regex.match(`^\d+$`, v)
	msg := sprintf("CIS 5.2.17: SSH MaxSessions is %s, should be 10 or less", [v])
}

config_violations contains msg if {
	v := first_value("MaxSessions")
	regex.match(`^\d+$`, v)
	to_number(v) > 10
	msg := sprintf("CIS 5.2.17: SSH MaxSessions is %s, should be 10 or less", [v])
}

# CIS 5.2.18: required value of SSH LoginGraceTime is one minute or less (sshd default is 120s)
config_violations contains msg if {
	v := first_value("LoginGraceTime")
	not seconds(v)
	msg := sprintf("CIS 5.2.18: SSH LoginGraceTime is %s seconds, should be 60 or less", [v])
}

config_violations contains msg if {
	v := first_value("LoginGraceTime")
	seconds(v) > 60
	msg := sprintf("CIS 5.2.18: SSH LoginGraceTime is %s seconds, should be 60 or less", [v])
}

config_violations contains msg if {
	v := first_value("LoginGraceTime")
	seconds(v) == 0
	msg := sprintf("CIS 5.2.18: SSH LoginGraceTime is %s (0 disables the limit), should be 1-60 seconds", [v])
}

config_violations contains msg if {
	is_array(all_active_lines)
	count(directive_values("LoginGraceTime")) == 0
	msg := "CIS 5.2.18: SSH LoginGraceTime is not configured (sshd default is 120 seconds), should be 60 or less"
}

# CIS 5.2.19: SSH Idle Timeout Interval must be explicitly configured
config_violations contains msg if {
	is_array(all_active_lines)
	count(directive_values("ClientAliveInterval")) == 0
	msg := "CIS 5.2.19: SSH ClientAliveInterval is not configured"
}

config_violations contains msg if {
	is_array(all_active_lines)
	count(directive_values("ClientAliveCountMax")) == 0
	msg := "CIS 5.2.19: SSH ClientAliveCountMax is not configured"
}

# both values must be above 0: an interval of 0 sends no keepalive at all (the sshd default), and a count of 0
# never ends an unresponsive session
config_violations contains msg if {
	v := first_value("ClientAliveInterval")
	not seconds(v)
	msg := sprintf("CIS 5.2.19: SSH ClientAliveInterval is %s, not a time value; should be greater than 0", [v])
}

config_violations contains msg if {
	v := first_value("ClientAliveInterval")
	n := seconds(v)
	is_number(n)
	n < 1
	msg := sprintf("CIS 5.2.19: SSH ClientAliveInterval is %s (0 disables the keepalive), should be greater than 0", [v])
}

config_violations contains msg if {
	v := first_value("ClientAliveCountMax")
	not regex.match(`^[0-9]+$`, v)
	msg := sprintf("CIS 5.2.19: SSH ClientAliveCountMax is %s, not a whole number; should be greater than 0", [v])
}

config_violations contains msg if {
	v := first_value("ClientAliveCountMax")
	regex.match(`^[0-9]+$`, v)
	n := to_number(v)
	is_number(n)
	n < 1
	msg := sprintf("CIS 5.2.19: SSH ClientAliveCountMax is %s (0 never ends an unresponsive session), should be greater than 0", [v])
}

# CIS 5.2.20: SSH Ciphers must be explicitly configured
weak_ciphers := ["arcfour", "arcfour128", "arcfour256", "3des-cbc", "blowfish-cbc", "cast128-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "rijndael-cbc@lysator.liu.se"]

crypto_violations contains msg if {
	some weak_cipher in weak_ciphers
	weak_cipher in alg_tokens("Ciphers")
	msg := sprintf("CIS 5.2.20: SSH configuration contains weak cipher: %s", [weak_cipher])
}

# CIS 5.2.21: only strong MAC algorithms must be used
weak_macs := [
	"hmac-md5", "hmac-md5-96", "hmac-ripemd160", "hmac-sha1", "hmac-sha1-96", "umac-64@openssh.com",
	"hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com", "hmac-ripemd160-etm@openssh.com",
	"hmac-sha1-etm@openssh.com", "hmac-sha1-96-etm@openssh.com", "umac-64-etm@openssh.com", "umac-128-etm@openssh.com",
]

crypto_violations contains msg if {
	some weak_mac in weak_macs
	weak_mac in alg_tokens("MACs")
	msg := sprintf("CIS 5.2.21: SSH configuration contains weak MAC algorithm: %s", [weak_mac])
}

# CIS 5.2.22: only strong Key Exchange algorithms must be used
weak_kex := ["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"]

crypto_violations contains msg if {
	some weak_kex_algo in weak_kex
	weak_kex_algo in alg_tokens("KexAlgorithms")
	msg := sprintf("CIS 5.2.22: SSH configuration contains weak key exchange algorithm: %s", [weak_kex_algo])
}

# a host key list is a non-empty list of rows (count() of a string is its length, so a string is not one)
host_keys_collected(lst) if {
	is_array(input.ssh[lst])
	count(input.ssh[lst]) > 0
}

# every collected host key row must carry its mode
key_lists := {"private_key_files": "5.2.2", "public_key_files": "5.2.3"}

permission_violations contains msg if {
	some lst, ctl in key_lists
	is_array(input.ssh[lst])
	some i, key in input.ssh[lst]
	is_null(object.get(key, "mode", null))
	msg := sprintf("CIS %s: evidence missing — ssh.%s[%d].mode not collected", [ctl, lst, i])
}

permission_violations contains msg if {
	some lst, ctl in key_lists
	is_array(input.ssh[lst])
	some i, key in input.ssh[lst]
	not is_object(key)
	msg := sprintf("CIS %s: evidence missing — ssh.%s[%d] is not an object (got %s)", [ctl, lst, i, type_name(key)])
}

# Evidence each control reads. A control that fails only when a bad value is present counts as passed when the
# value was never collected, so each control id below gets a finding of its own when a fact it reads is missing
# (a gated fact only where its gate fact is true). One rule per control and fact, so the paths read stay literal.
control_facts_violations contains "CIS 5.2.4: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.5: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.6: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.7: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.8: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.9: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.10: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.11: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.12: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.13: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.14: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.15: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.16: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.17: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.18: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.19: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.20: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.21: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
}

control_facts_violations contains "CIS 5.2.22: evidence missing — ssh.sshd_config_raw not collected" if {
	_unusable(object.get(input_doc, ["ssh", "sshd_config_raw"], null))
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
	"config_violations": count(config_violations),
	"crypto_violations": count(crypto_violations),
	"permission_violations": count(permission_violations),
	"controls_checked": 22,
	"section": "5.2 Configure SSH Server",
	"benchmark": "CIS Ubuntu 20.04 v3.0.0",
}

# Library entrypoint name; `report` stays for existing callers.
compliance_report := report
