# METADATA
# title: "AAC Golden Benchmark, RHEL 9 - AC-7: failed logon lockout"
# custom:
#   class: security
#   framework: golden_rhel_9
#   source: aac
#   domains: [linux, rhel]
#   coverage:
#     checks: 10
#     cited: 10
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package golden.rhel_9.ac_7

# Failed logons lock an account. Checked against DISA STIG for RHEL 9 V2R10 and CIS RHEL 9 Benchmark v3.0.0; where the
# two ask for different values the stricter is the golden default (golden/parameters/rhel_9/data.json).
# This is the library's own benchmark: a pass here is not a STIG or a CIS result (docs/GOLDEN_BENCHMARK.md).
#
# Input (the facts the STIG and CIS RHEL 9 modules read; either shape is enough, and both must agree when both are sent):
#   faillock_conf.{deny, fail_interval, unlock_time}      numbers, null when not set
#   faillock_conf.{even_deny_root, audit}                 booleans: the option is present and not commented out
#   faillock_conf.dir                                     text
#   pam.faillock_conf_raw                                 text of /etc/security/faillock.conf
#   pam_d["system-auth"|"password-auth"]                  list of the active lines, in file order
#   pam.system_auth, pam.password_auth                    text of the same files
#   faillock_dir.selinux_type                             SELinux type of the tally directory (ls -Zd)
#   ssh.sshd_config_raw                                   text of `sshd -T`
#   parameters.<name>                                     optional overrides of the golden defaults

import rego.v1

CONTROL := "AC-7"

CHECKS := {
	"AC-7.01": {
		"title": "an account locks after a few failed logons",
		"requirement": "deny from 1 to {faillock_deny}",
		"stig": ["RHEL-09-411075"],
		"cis": ["5.3.3.1.1"],
		"origin": "benchmark",
		"parameters": ["faillock_deny"],
		"facts": ["faillock_conf.deny", "pam.faillock_conf_raw"],
	},
	"AC-7.02": {
		"title": "the lockout covers the root account",
		"requirement": "even_deny_root present, and root_unlock_time, when the text of the file sets it, at least {faillock_root_unlock_time} seconds",
		"stig": ["RHEL-09-411080"],
		"cis": ["5.3.3.1.3"],
		"origin": "benchmark",
		"parameters": ["faillock_root_unlock_time"],
		"facts": ["faillock_conf.even_deny_root", "pam.faillock_conf_raw"],
	},
	"AC-7.03": {
		"title": "failed logons are counted over a long enough interval",
		"requirement": "fail_interval from 1 to {faillock_fail_interval} seconds",
		"stig": ["RHEL-09-411085"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["faillock_fail_interval"],
		"facts": ["faillock_conf.fail_interval", "pam.faillock_conf_raw"],
	},
	"AC-7.04": {
		"title": "a locked account stays locked",
		"requirement": "unlock_time 0 (an administrator unlocks) or, when the parameter is not 0, at least that many seconds; parameter: {faillock_unlock_time}",
		"stig": ["RHEL-09-411090"],
		"cis": ["5.3.3.1.2"],
		"origin": "benchmark",
		"parameters": ["faillock_unlock_time"],
		"facts": ["faillock_conf.unlock_time", "pam.faillock_conf_raw"],
	},
	"AC-7.05": {
		"title": "the lockout record survives a reboot",
		"requirement": "dir names an absolute path other than /var/run/faillock",
		"stig": ["RHEL-09-411105"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["faillock_conf.dir", "pam.faillock_conf_raw"],
	},
	"AC-7.06": {
		"title": "the user name of a failed logon is logged",
		"requirement": "the audit option present in faillock.conf",
		"stig": ["RHEL-09-412045"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["faillock_conf.audit", "pam.faillock_conf_raw"],
	},
	"AC-7.07": {
		"title": "SELinux lets pam_faillock write its record",
		"requirement": "the tally directory has the type faillog_t",
		"stig": ["RHEL-09-431020"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["faillock_dir.selinux_type"],
	},
	"AC-7.08": {
		"title": "pam_faillock is active in system-auth",
		"requirement": "auth lines for pam_faillock.so preauth (before pam_unix.so) and authfail, and an account line",
		"stig": ["RHEL-09-611030"],
		"cis": ["5.3.2.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["pam_d.system-auth", "pam.system_auth"],
	},
	"AC-7.09": {
		"title": "pam_faillock is active in password-auth",
		"requirement": "auth lines for pam_faillock.so preauth (before pam_unix.so) and authfail, and an account line",
		"stig": ["RHEL-09-611035"],
		"cis": ["5.3.2.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["pam_d.password-auth", "pam.password_auth"],
	},
	"AC-7.10": {
		"title": "sshd ends a connection after a few failed attempts",
		"requirement": "MaxAuthTries from 1 to {sshd_max_auth_tries}",
		"stig": [],
		"cis": ["5.1.17"],
		"origin": "benchmark",
		"parameters": ["sshd_max_auth_tries"],
		"facts": ["ssh.sshd_config_raw"],
	},
}

# STIG rules the spine puts on this control that no check covers, each with its reason
NOT_COVERED := {}

not_applicable := set()

# ---- AC-7.01 to .04: the numbers, from the parsed file, its text, and any module argument that overrides it

readings contains _reading("AC-7.01", "faillock_conf.deny", _num_state("faillock_deny", v), v) if {
	v := object.get(input, ["faillock_conf", "deny"], null)
	v != null
}

readings contains _reading("AC-7.03", "faillock_conf.fail_interval", _num_state("faillock_fail_interval", v), v) if {
	v := object.get(input, ["faillock_conf", "fail_interval"], null)
	v != null
}

readings contains _reading("AC-7.04", "faillock_conf.unlock_time", _num_state("faillock_unlock_time", v), v) if {
	v := object.get(input, ["faillock_conf", "unlock_time"], null)
	v != null
}

_conf_numbers := {
	["AC-7.01", "deny", "faillock_deny"],
	["AC-7.03", "fail_interval", "faillock_fail_interval"],
	["AC-7.04", "unlock_time", "faillock_unlock_time"],
}

readings contains _reading(check, sprintf("pam.faillock_conf_raw: %s", [key]), r.state, r.observed) if {
	text := object.get(input, ["pam", "faillock_conf_raw"], null)
	text != null
	some [check, key, name] in _conf_numbers
	r := _conf_num(name, text, key)
}

# an argument on a pam_faillock.so line can only spoil the result: the file setting must be good on its own
readings contains _reading(check, o.source, "unmet", o.value) if {
	some [check, key, name] in _conf_numbers
	some o in _pam_overrides("pam_faillock.so", key)
	_num_state(name, o.value) == "unmet"
}

# ---- AC-7.02

readings contains _reading("AC-7.02", "faillock_conf.even_deny_root", _bool_state(v, true), v) if {
	v := object.get(input, ["faillock_conf", "even_deny_root"], null)
	v != null
}

readings contains _reading("AC-7.02", "pam.faillock_conf_raw: even_deny_root", _conf_flag_state(text, "even_deny_root"), "option line") if {
	text := object.get(input, ["pam", "faillock_conf_raw"], null)
	text != null
}

readings contains _reading("AC-7.02", "pam.faillock_conf_raw: root_unlock_time", "unmet", r.observed) if {
	r := _conf_num("faillock_root_unlock_time", input.pam.faillock_conf_raw, "root_unlock_time")
	r.state == "unmet"
}

readings contains _reading("AC-7.02", o.source, "unmet", o.value) if {
	some o in _pam_overrides("pam_faillock.so", "root_unlock_time")
	_num_state("faillock_root_unlock_time", o.value) == "unmet"
}

# ---- AC-7.05 to .07

readings contains _reading("AC-7.05", "faillock_conf.dir", _dir_state(v), v) if {
	v := object.get(input, ["faillock_conf", "dir"], null)
	v != null
}

readings contains _reading("AC-7.05", "pam.faillock_conf_raw: dir", _dir_state(v), v) if {
	_usable_text(input.pam.faillock_conf_raw)
	v := _conf_last(input.pam.faillock_conf_raw, "dir")
}

readings contains _reading("AC-7.05", "pam.faillock_conf_raw: dir", "unset", null) if {
	_usable_text(input.pam.faillock_conf_raw)
	not _conf_last(input.pam.faillock_conf_raw, "dir")
}

_volatile_dirs := {"/var/run/faillock", "/run/faillock"}

_dir_state(v) := "invalid" if {
	not _usable_text(v)
} else := "met" if {
	d := trim_right(trim_space(v), "/")
	startswith(d, "/")
	not d in _volatile_dirs
} else := "unmet"

readings contains _reading("AC-7.06", "faillock_conf.audit", _bool_state(v, true), v) if {
	v := object.get(input, ["faillock_conf", "audit"], null)
	v != null
}

readings contains _reading("AC-7.06", "pam.faillock_conf_raw: audit", _conf_flag_state(text, "audit"), "option line") if {
	text := object.get(input, ["pam", "faillock_conf_raw"], null)
	text != null
}

readings contains _reading("AC-7.07", "faillock_dir.selinux_type", _type_state(v), v) if {
	v := object.get(input, ["faillock_dir", "selinux_type"], null)
	v != null
}

_type_state(v) := "invalid" if {
	not _usable_text(v)
} else := _state(trim_space(v) == "faillog_t")

# ---- AC-7.08 and .09

readings contains _reading(check, s.source, _stack_state(s.lines), _module_lines(s.lines, "pam_faillock.so")) if {
	some check, file in {"AC-7.08": "system-auth", "AC-7.09": "password-auth"}
	some s in _pam_stacks[file]
}

_stack_state(null) := "invalid"

_stack_state(lines) := _state(count([1 | _faillock_active(lines)]) > 0) if is_array(lines)

_faillock_active(lines) if {
	_pam_has(lines, "auth", "pam_faillock.so", `\spreauth(\s|$)`)
	_pam_has(lines, "auth", "pam_faillock.so", `\sauthfail(\s|$)`)
	count(_pam_calls(lines, "account", "pam_faillock.so")) > 0
	first := min([i | some i, l in lines; contains(l, "pam_faillock.so"); regex.match(`\spreauth(\s|$)`, l)])
	every i, l in lines { _not_unix_before(l, i, first) }
}

_not_unix_before(l, _, _) if not contains(l, "pam_unix.so")

_not_unix_before(l, i, first) if {
	contains(l, "pam_unix.so")
	i > first
}

# ---- AC-7.10

readings contains _reading("AC-7.10", s.source, _sshd_num_state("sshd_max_auth_tries", s), s.value) if {
	some s in _sshd_effective("maxauthtries")
}

# BEGIN golden block: core (stamped by scripts/gen_golden_index.py; edit golden/blocks/core.rego.tmpl)

# How a verdict is reached. The module above states CHECKS (what is checked) and `readings` (what the facts say).
# A reading is {check, source, state, observed}; `source` is the input path it came from, and `state` is
#   met      the fact was read and satisfies the check
#   unmet    the fact was read and does not
#   unset    the file was read and does not set the option
#   invalid  the fact was sent and cannot be read (wrong type, unreadable text, or unable to decide)
# When one setting is collected in two shapes, each gives a reading. Any unmet reading fails the check, then any
# invalid one leaves it without evidence, then one met reading passes it; unset counts when nothing else was read,
# because another source may see a drop-in file the first does not. No reading at all is evidence_missing.

CONTROL_STATUSES := ["pass", "fail", "evidence_missing", "not_attested", "not_applicable"]

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

# (the underscores keep the library's check counter from reading this object as a table of checks)
_reading(_id, _path, _verdict, _seen) := {"check": _id, "source": _path, "state": _verdict, "observed": _seen}

# the state of a yes/no comparison made on a readable fact
_state(true) := "met"

_state(false) := "unmet"

# a boolean fact that must hold the wanted value; anything that is not a boolean is not read
_bool_state(v, want) := _state(v == want) if is_boolean(v)

_bool_state(v, _) := "invalid" if not is_boolean(v)

# a field of a row, null when the row lacks it. `not is_string(row.x)` is undefined, not true, when x is missing, and a
# row would drop out of the check without a word: test a field through _get before negating a test on it.
_get(row, key) := object.get(row, key, null) if {
	is_object(row)
} else := null

_whole(v) if {
	is_number(v)
	v == floor(v)
}

# ---- parameters: data.golden.parameters.rhel_9 holds the golden defaults, input.parameters.<name> replaces one

default _specs := {}

_specs := data.golden.parameters.rhel_9

_parameter_names := {p | some _, c in CHECKS; some p in c.parameters}

# {kind, golden, given, value, relation}: `value` is what the checks use. An override that is not a usable value is
# not applied: the golden default stays in force and the override is reported.
parameters[name] := row if {
	some name in _parameter_names
	spec := _specs[name]
	given := object.get(input, ["parameters", name], null)
	relation := _relation(spec, given)
	row := {
		"kind": spec.kind,
		"floor": object.get(spec, "floor", null),
		"golden": spec.default,
		"given": given,
		"value": _effective(spec, given, relation),
		"relation": relation,
	}
}

_effective(spec, _, relation) := spec.default if relation in {"default", "invalid"}

_effective(_, given, relation) := given if not relation in {"default", "invalid"}

_relation(spec, given) := "default" if {
	given == null
} else := _number_relation(spec, given) if {
	spec.kind in {"at_most", "at_least", "zero_or_at_least"}
} else := _list_relation(spec, given) if {
	spec.kind in {"allowed", "required"}
} else := _text_relation(spec, given)

_number_relation(spec, given) := "invalid" if {
	not _usable_number(spec, given)
} else := "equal" if {
	given == spec.default
} else := "stricter" if {
	_stricter_number(spec, given)
} else := "looser"

_usable_number(spec, n) if {
	_whole(n)
	is_number(spec.floor)
	n >= spec.floor
}

_stricter_number(spec, n) if {
	spec.kind == "at_most"
	n < spec.default
}

_stricter_number(spec, n) if {
	spec.kind == "at_least"
	n > spec.default
}

_stricter_number(spec, n) if {
	spec.kind == "zero_or_at_least"
	n == 0
}

_stricter_number(spec, n) if {
	spec.kind == "zero_or_at_least"
	spec.default != 0
	n > spec.default
}

_list_relation(spec, given) := "invalid" if {
	not _usable_list(spec, given)
} else := "equal" if {
	{x | some x in given} == {x | some x in spec.default}
} else := "stricter" if {
	_stricter_list(spec, {x | some x in given}, {x | some x in spec.default})
} else := "looser"

# `closed`: each entry has a check of its own, so a name no check covers cannot be enforced and is refused
_usable_list(spec, given) if {
	is_array(given)
	count(given) > 0
	every x in given {
		is_string(x)
		trim_space(x) != ""
	}
	every x in given { _enforceable(spec, x) }
}

_enforceable(spec, _) if object.get(spec, "closed", false) == false

_enforceable(spec, x) if x in spec.default

# allowed: fewer permitted values is stricter; required: more required values is stricter. A list that neither
# contains nor is contained in the golden one is not shown to be as strict, and reads as looser.
_stricter_list(spec, given, golden) if {
	spec.kind == "allowed"
	count(given - golden) == 0
}

_stricter_list(spec, given, golden) if {
	spec.kind == "required"
	count(golden - given) == 0
}

# a text has no order: any other text replaces the golden one and is reported as replaced
_text_relation(spec, given) := "invalid" if {
	not _usable_text(given)
} else := "equal" if {
	given == spec.default
} else := "replaced"

_usable_text(v) if {
	is_string(v)
	trim_space(v) != ""
}

_p(name) := parameters[name].value

# a number against the parameter `name`; undefined when the parameters are not loaded
_num_state(name, v) := "invalid" if {
	not _whole(v)
} else := "met" if {
	_num_ok(parameters[name], v)
} else := "unmet" if {
	is_number(_p(name))
}

_num_ok(p, n) if {
	p.kind == "at_most"
	n >= p.floor
	n <= p.value
}

_num_ok(p, n) if {
	p.kind == "at_least"
	n >= p.value
}

_num_ok(p, n) if {
	p.kind == "zero_or_at_least"
	n == 0
}

_num_ok(p, n) if {
	p.kind == "zero_or_at_least"
	p.value != 0
	n >= p.value
}

# one value against an `allowed` list, letters case-insensitive; undefined when the parameters are not loaded
_allowed_state(name, v) := "invalid" if {
	not is_string(v)
} else := _state(lower(trim_space(v)) in {lower(x) | some x in _p(name)})

# every entry of a comma-separated value is in an `allowed` list, and there is at least one entry
_csv_state(name, v) := "invalid" if {
	not is_string(v)
} else := _state(count({x | some x in _csv(v)} - {lower(x) | some x in _p(name)}) == 0) if {
	count(_csv(v)) > 0
} else := "unmet"

_csv(v) := [x | some part in split(lower(v), ","); x := trim_space(part); x != ""]

# overrides that are not at least as strict as the golden default, or that could not be used
parameter_exceptions := [row |
	some name in sort(object.keys(parameters))
	p := parameters[name]
	p.relation in {"looser", "replaced", "invalid"}
	row := {
		"parameter": name,
		"control": CONTROL,
		"relation": p.relation,
		"golden": p.golden,
		"given": p.given,
		"in_force": p.value,
		"message": sprintf("%s parameter %s: %s", [CONTROL, name, _exception_text(p)]),
	}
]

_exception_text(p) := sprintf("override %s is looser than the golden default %s", [_show(p.given), _show(p.golden)]) if p.relation == "looser"

_exception_text(p) := "override replaces the golden text; it has no order to compare" if p.relation == "replaced"

_exception_text(p) := sprintf("override %s is not a usable value and was not applied; the golden default %s is in force", [_show(p.given), _show(p.golden)]) if p.relation == "invalid"

# ---- status, one row per check

_states[r.check] contains r.state if some r in readings

_parameters_missing(id) if {
	some p in CHECKS[id].parameters
	not p in object.keys(parameters)
}

_status(id) := "evidence_missing" if {
	not _facts_supplied
} else := "evidence_missing" if {
	_parameters_missing(id)
} else := "not_applicable" if {
	id in not_applicable
} else := "fail" if {
	"unmet" in _states[id]
} else := "evidence_missing" if {
	"invalid" in _states[id]
} else := "pass" if {
	"met" in _states[id]
} else := "fail" if {
	"unset" in _states[id]
} else := "evidence_missing"

_show(v) := s if {
	s := json.marshal(v)
	count(s) <= 200
} else := concat("", [substring(json.marshal(v), 0, 200), "..."])

_observed(id, state) := concat("; ", sort([concat(" = ", [r.source, _show(r.observed)]) | some r in readings; r.check == id; r.state == state]))

_sources(id, state) := concat(", ", sort([r.source | some r in readings; r.check == id; r.state == state]))

_plain(v) := concat(", ", v) if is_array(v)

_plain(v) := v if is_string(v)

_plain(v) := format_int(v, 10) if is_number(v)

_required(id) := strings.replace_n({sprintf("{%s}", [n]): _plain(p.value) | some n, p in parameters}, CHECKS[id].requirement)

_cites(c) := concat(", ", array.concat(
	array.concat([concat(" ", ["STIG", s]) | some s in c.stig], [concat(" ", ["CIS", s]) | some s in c.cis]),
	[concat(" ", ["AAC, ATT&CK", s]) | some s in object.get(c, "attack", [])],
))

_detail(id, "evidence_missing") := "evidence missing — no facts supplied" if {
	not _facts_supplied
} else := "evidence missing — golden parameters not loaded (data.golden.parameters.rhel_9)" if {
	_parameters_missing(id)
} else := sprintf("evidence invalid — %s cannot be read; required: %s", [_observed(id, "invalid"), _required(id)]) if {
	"invalid" in _states[id]
} else := sprintf("evidence missing — none of %s collected; required: %s", [concat(", ", CHECKS[id].facts), _required(id)])

_detail(id, "fail") := sprintf("observed %s; required: %s", [_observed(id, "unmet"), _required(id)]) if {
	"unmet" in _states[id]
} else := sprintf("not set in %s; required: %s", [_sources(id, "unset"), _required(id)])

_message(id, status) := sprintf("%s (golden %s; %s): %s — %s", [CONTROL, id, _cites(CHECKS[id]), CHECKS[id].title, _detail(id, status)])

_row_findings(id, status) := [_message(id, status)] if status in {"fail", "evidence_missing"}

_row_findings(_, status) := [] if not status in {"fail", "evidence_missing"}

control_results := [row |
	some id in sort(object.keys(CHECKS))
	c := CHECKS[id]
	status := _status(id)
	row := {
		"id": id,
		"control": CONTROL,
		"title": c.title,
		"status": status,
		"basis": "evidence",
		"in_scope": status != "not_applicable",
		"profile": [],
		"origin": c.origin,
		"stig": c.stig,
		"cis": c.cis,
		"parameters": c.parameters,
		"findings": _row_findings(id, status),
	}
]

control_result_counts := {s: n |
	some s in CONTROL_STATUSES
	n := count([r | some r in control_results; r.status == s])
}

violations := [f | some r in control_results; some f in r.findings]

default compliant := false

compliant if {
	_facts_supplied
	count(control_results) > 0
	every r in control_results { r.status in {"pass", "not_applicable"} }
}

compliance_report := {
	"control": CONTROL,
	"platform": "rhel_9",
	"compliant": compliant,
	"facts_supplied": _facts_supplied,
	"total_controls": count(control_results),
	"passed_controls": control_result_counts.pass,
	"failed_controls": count(violations),
	"not_applicable_controls": control_result_counts.not_applicable,
	"violations": violations,
	"violation_count": count(violations),
	"control_results": control_results,
	"control_result_counts": control_result_counts,
	"parameters": parameters,
	"parameter_exceptions": parameter_exceptions,
}

# END golden block: core

# BEGIN golden block: conf (stamped by scripts/gen_golden_index.py; edit golden/blocks/conf.rego.tmpl)

# Configuration text as collected: comment and blank lines are dropped, "key = value" and "key value" are both read,
# and the last occurrence of a key wins.

_lines(text) := [l |
	some raw in split(text, "\n")
	l := trim_space(raw)
	l != ""
	not startswith(l, "#")
]

_conf_values(text, key) := [trim(m[1], "\"' ") |
	some l in _lines(text)
	some m in regex.find_all_string_submatch_n(sprintf(`(?i)^%s(?:\s*=\s*|\s+)(.*?)\s*$`, [key]), l, 1)
]

_conf_last(text, key) := vs[count(vs) - 1] if {
	vs := _conf_values(text, key)
	count(vs) > 0
}

# a bare option line such as `even_deny_root`
_conf_flag(text, option) if {
	some l in _lines(text)
	regex.match(sprintf(`(?i)^%s(\s|=|$)`, [option]), l)
}

# {state, observed} of a numeric key in configuration text, against the parameter `name`
_conf_num(name, text, key) := {"state": "invalid", "observed": type_name(text)} if {
	not _usable_text(text)
} else := {"state": "unset", "observed": null} if {
	not _conf_last(text, key)
} else := {"state": _num_state(name, _decimal(_conf_last(text, key))), "observed": _conf_last(text, key)} if {
	_is_decimal(_conf_last(text, key))
} else := {"state": "unmet", "observed": _conf_last(text, key)}

_conf_flag_state(text, _) := "invalid" if not _usable_text(text)

_conf_flag_state(text, option) := "met" if {
	_usable_text(text)
	_conf_flag(text, option)
}

_conf_flag_state(text, option) := "unset" if {
	_usable_text(text)
	not _conf_flag(text, option)
}

_is_decimal(s) if regex.match(`^\s*-?[0-9]+\s*$`, s)

_decimal(s) := to_number(regex.replace(trim_space(s), `^(-?)0+([0-9])`, "$1$2"))

# a number the collector reports as its own field, in a shape where an Ansible template may give "365" for 365:
# the CIS modules of this library read both, so the golden modules do
_field_num(v) := to_number(v) if {
	is_string(v)
	regex.match(`^-?(0|[1-9][0-9]*)$`, v)
} else := v

# END golden block: conf

# BEGIN golden block: pam (stamped by scripts/gen_golden_index.py; edit golden/blocks/pam.rego.tmpl)

# PAM stacks, one entry per shape supplied: input.pam_d[<file>] is a list of lines (STIG shape); input.pam.system_auth
# and input.pam.password_auth are text (CIS shape), the first with every file under an "=== <name> ===" header.
# In the STIG shape input.pam.password_auth is an object with other facts, which is not a stack and is not read here.

_pam_stacks["system-auth"] contains {"source": "pam_d.system-auth", "lines": _pam_list(v)} if {
	v := object.get(input, ["pam_d", "system-auth"], null)
	v != null
}

_pam_stacks["password-auth"] contains {"source": "pam_d.password-auth", "lines": _pam_list(v)} if {
	v := object.get(input, ["pam_d", "password-auth"], null)
	v != null
}

_pam_stacks["system-auth"] contains {"source": "pam.system_auth", "lines": _pam_text(v)} if {
	v := object.get(input, ["pam", "system_auth"], null)
	v != null
}

_pam_stacks["password-auth"] contains {"source": "pam.password_auth", "lines": _pam_text(v)} if {
	v := object.get(input, ["pam", "password_auth"], null)
	v != null
	not is_object(v)
}

# null marks a stack that was sent and cannot be read
_pam_list(v) := [trim_space(l) | some l in v] if {
	is_array(v)
	count(v) > 0
	every l in v {
		is_string(l)
		trim_space(l) != ""
	}
} else := null

_pam_text(v) := _lines(split(split(v, "=== system-auth ===")[1], "\n===")[0]) if {
	is_string(v)
	contains(v, "=== system-auth ===")
} else := _lines(v) if {
	_usable_text(v)
} else := null

# the lines of one management group (auth, account, password, session) that call a module
_pam_calls(lines, group, module) := [l |
	some l in lines
	regex.match(sprintf(`^-?%s\s+(\[[^\]]*\]|\S+)\s+%s(\s|$)`, [group, replace(module, ".", `\.`)]), l)
]

_pam_has(lines, group, module, argument) if {
	some l in _pam_calls(lines, group, module)
	regex.match(argument, l)
}

# every line that calls the module (at least one in the group) carries the argument
_pam_all(lines, group, module, argument) if {
	count(_pam_calls(lines, group, module)) > 0
	every l in _pam_calls(lines, group, module) { regex.match(argument, l) }
}

# `option=<n>` on a module's lines overrides the configuration file. {source, value} for every one found.
_pam_overrides(module, option) := {{"source": sprintf("%s: %s %s", [s.source, module, option]), "value": to_number(m[1])} |
	some file in ["system-auth", "password-auth"]
	some s in _pam_stacks[file]
	some l in s.lines
	contains(l, module)
	some m in regex.find_all_string_submatch_n(sprintf(`\s%s=([0-9]+)(?:\s|$)`, [option]), l, -1)
}

# what a finding shows of a stack: the lines that name the module
_module_lines(null, _) := "unreadable"

_module_lines(lines, module) := [l | some l in lines; contains(l, module)] if is_array(lines)

# END golden block: pam

# BEGIN golden block: sshd (stamped by scripts/gen_golden_index.py; edit golden/blocks/sshd.rego.tmpl)

# sshd settings, one entry per shape supplied: input.ssh_config.<Keyword> (STIG shape: a number for numeric keywords,
# null when the keyword is not set) and input.ssh.sshd_config_raw (CIS shape: `sshd -T` output, or sshd_config text, of
# which only the lines before the first Match block are the host's own settings; the first occurrence wins).

_sshd_field(path) := {{"source": concat(".", path), "raw": false, "set": true, "value": v} |
	v := object.get(input, path, null)
	v != null
}

_sshd_text(keyword) := {{"source": sprintf("ssh.sshd_config_raw: %s", [keyword]), "raw": true, "set": count(vs) > 0, "value": _first_or_null(vs)} |
	_usable_text(input.ssh.sshd_config_raw)
	vs := _sshd_values(keyword)
}

_first_or_null(vs) := vs[0] if count(vs) > 0

_first_or_null(vs) := null if count(vs) == 0

_sshd_unreadable := {{"source": "ssh.sshd_config_raw", "raw": true, "set": true, "value": {"unreadable": type_name(v)}} |
	v := object.get(input, ["ssh", "sshd_config_raw"], null)
	v != null
	not _usable_text(v)
}

_sshd(path, keyword) := (_sshd_field(path) | _sshd_text(keyword)) | _sshd_unreadable

# a keyword the STIG shape has no field for
_sshd_effective(keyword) := _sshd_text(keyword) | _sshd_unreadable

_sshd_global := array.slice(ls, 0, end) if {
	ls := _lines(input.ssh.sshd_config_raw)
	end := min(array.concat([i | some i, l in ls; regex.match(`(?i)^match\s`, l)], [count(ls)]))
}

_sshd_values(keyword) := [trim_space(m[2]) |
	some l in _sshd_global
	some m in regex.find_all_string_submatch_n(`^([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.*)$`, l, 1)
	lower(m[1]) == keyword
]

# a numeric keyword against the parameter `name`
_sshd_num_state(name, s) := "unset" if {
	s.set == false
} else := "invalid" if {
	is_object(s.value)
} else := _num_state(name, _decimal(s.value)) if {
	s.raw == true
	_is_decimal(s.value)
} else := "unmet" if {
	s.raw == true
} else := _num_state(name, s.value)

# a keyword with a value from an `allowed` parameter
_sshd_allowed_state(name, s) := "unset" if {
	s.set == false
} else := _allowed_state(name, s.value)

# a comma-separated keyword whose every entry must be in an `allowed` parameter
_sshd_csv_state(name, s) := "unset" if {
	s.set == false
} else := _csv_state(name, s.value)

# a keyword with a fixed value
_sshd_is_state(s, want) := "unset" if {
	s.set == false
} else := "invalid" if {
	not is_string(_get(s, "value"))
} else := _state(lower(trim_space(s.value)) == want)

# a keyword whose value must match a pattern
_sshd_match_state(s, pattern) := "unset" if {
	s.set == false
} else := "invalid" if {
	not is_string(_get(s, "value"))
} else := _state(regex.match(pattern, trim_space(s.value)))

# END golden block: sshd
