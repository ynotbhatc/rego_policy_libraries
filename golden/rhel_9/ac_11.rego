# METADATA
# title: "AAC Golden Benchmark, RHEL 9 - AC-11: device lock"
# custom:
#   class: security
#   framework: golden_rhel_9
#   source: aac
#   domains: [linux, rhel]
#   coverage:
#     checks: 11
#     cited: 11
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package golden.rhel_9.ac_11

# An unattended session locks itself and stays locked until the user authenticates again.
# This is the library's own benchmark: a pass here is not a STIG or a CIS result (docs/GOLDEN_BENCHMARK.md).
# Compared: DISA STIG for RHEL 9 V2R10 and CIS RHEL 9 Benchmark v3.0.0; golden defaults in golden/parameters/rhel_9/data.json.
#
# Input (the facts the STIG and CIS RHEL 9 modules read; either shape is enough, and both must agree when both are sent):
#   gui_installed / initial_setup.gdm_installed            boolean; false makes the GNOME checks not applicable
#   gnome.*, gnome_writable.*                              `gsettings get` and `gsettings writable` output
#   initial_setup.gdm_idle_delay, gdm_lock_delay           numbers (or their decimal text); gdm_lock_override_allowed boolean
#   profile_tmout                                          list of {file, value}: every TMOUT assignment in /etc/profile
#                                                          and /etc/profile.d (a value that is not a number, as text)
#   pam.tmout, pam.tmout_readonly_exported                 the effective TMOUT, and whether it is readonly and exported

import rego.v1

CONTROL := "AC-11"

CHECKS := {
	"AC-11.01": {
		"title": "removing the smart card locks the session",
		"requirement": "removal-action is lock-screen",
		"stig": ["RHEL-09-271045"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["gnome.smartcard_removal_action"],
	},
	"AC-11.02": {
		"title": "a user cannot change what smart card removal does",
		"requirement": "removal-action is locked",
		"stig": ["RHEL-09-271050"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["gnome_writable.smartcard_removal_action"],
	},
	"AC-11.03": {
		"title": "the screen saver locks the session",
		"requirement": "lock-enabled is true",
		"stig": ["RHEL-09-271055"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["gnome.screensaver_lock_enabled"],
	},
	"AC-11.04": {
		"title": "a user cannot turn the screen lock off",
		"requirement": "lock-enabled is locked",
		"stig": ["RHEL-09-271060"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["gnome_writable.screensaver_lock_enabled"],
	},
	"AC-11.05": {
		"title": "an idle desktop session is detected in time",
		"requirement": "idle-delay from 1 to {desktop_idle_delay} seconds",
		"stig": ["RHEL-09-271065"],
		"cis": ["1.8.3"],
		"origin": "benchmark",
		"parameters": ["desktop_idle_delay"],
		"facts": ["gnome.session_idle_delay", "initial_setup.gdm_idle_delay"],
	},
	"AC-11.06": {
		"title": "a user cannot change the idle time",
		"requirement": "idle-delay is locked",
		"stig": ["RHEL-09-271070"],
		"cis": ["1.8.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["gnome_writable.session_idle_delay", "initial_setup.gdm_lock_override_allowed"],
	},
	"AC-11.07": {
		"title": "the lock follows the screen saver at once",
		"requirement": "lock-delay from 0 to {desktop_lock_delay} seconds",
		"stig": ["RHEL-09-271075"],
		"cis": ["1.8.3"],
		"origin": "benchmark",
		"parameters": ["desktop_lock_delay"],
		"facts": ["gnome.screensaver_lock_delay", "initial_setup.gdm_lock_delay"],
	},
	"AC-11.08": {
		"title": "a user cannot change the lock delay",
		"requirement": "lock-delay is locked",
		"stig": ["RHEL-09-271080"],
		"cis": ["1.8.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["gnome_writable.screensaver_lock_delay", "initial_setup.gdm_lock_override_allowed"],
	},
	"AC-11.09": {
		"title": "the locked screen shows no user content",
		"requirement": "picture-uri is locked",
		"stig": ["RHEL-09-271085"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["gnome_writable.screensaver_picture_uri"],
	},
	"AC-11.10": {
		"title": "an idle shell ends",
		"requirement": "every TMOUT assignment from 1 to {shell_timeout} seconds, at least one of them in /etc/profile.d",
		"stig": ["RHEL-09-412035"],
		"cis": ["5.4.3.2"],
		"origin": "benchmark",
		"parameters": ["shell_timeout"],
		"facts": ["profile_tmout", "pam.tmout"],
	},
	"AC-11.11": {
		"title": "a user cannot change the shell timeout",
		"requirement": "TMOUT is readonly and exported",
		"stig": [],
		"cis": ["5.4.3.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["pam.tmout_readonly_exported"],
	},
}

# STIG rules the spine puts on this control that no check covers, each with its reason
NOT_COVERED := {}

_desktop_checks := {"AC-11.01", "AC-11.02", "AC-11.03", "AC-11.04", "AC-11.05", "AC-11.06", "AC-11.07", "AC-11.08", "AC-11.09"}

not_applicable := _desktop_checks if _no_gui

else := set()

readings contains _reading("AC-11.01", "gnome.smartcard_removal_action", _removal_state(v), v) if {
	v := object.get(input, ["gnome", "smartcard_removal_action"], null)
	v != null
}

_removal_state(v) := "invalid" if {
	not is_string(v)
} else := _state(trim(trim_space(v), "'") == "lock-screen")

readings contains r if some r in _gs_readings("AC-11.02", ["gnome_writable", "smartcard_removal_action"], false)

readings contains r if some r in _gs_readings("AC-11.03", ["gnome", "screensaver_lock_enabled"], true)

readings contains r if some r in _gs_readings("AC-11.04", ["gnome_writable", "screensaver_lock_enabled"], false)

readings contains r if some r in _gs_readings("AC-11.06", ["gnome_writable", "session_idle_delay"], false)

readings contains r if some r in _gs_readings("AC-11.08", ["gnome_writable", "screensaver_lock_delay"], false)

readings contains r if some r in _gs_readings("AC-11.09", ["gnome_writable", "screensaver_picture_uri"], false)

# the CIS shape has one flag for the two locks
readings contains _reading(check, "initial_setup.gdm_lock_override_allowed", _bool_state(v, false), v) if {
	some check in ["AC-11.06", "AC-11.08"]
	v := object.get(input, ["initial_setup", "gdm_lock_override_allowed"], null)
	v != null
}

readings contains _reading("AC-11.05", "gnome.session_idle_delay", _num_state("desktop_idle_delay", _gs_number(v)), v) if {
	v := object.get(input, ["gnome", "session_idle_delay"], null)
	v != null
}

readings contains _reading("AC-11.05", "initial_setup.gdm_idle_delay", _num_state("desktop_idle_delay", _field_num(v)), v) if {
	v := object.get(input, ["initial_setup", "gdm_idle_delay"], null)
	v != null
}

readings contains _reading("AC-11.07", "gnome.screensaver_lock_delay", _num_state("desktop_lock_delay", _gs_number(v)), v) if {
	v := object.get(input, ["gnome", "screensaver_lock_delay"], null)
	v != null
}

readings contains _reading("AC-11.07", "initial_setup.gdm_lock_delay", _num_state("desktop_lock_delay", _field_num(v)), v) if {
	v := object.get(input, ["initial_setup", "gdm_lock_delay"], null)
	v != null
}

# ---- AC-11.10 and .11

readings contains _reading("AC-11.10", "profile_tmout", "invalid", type_name(v)) if {
	v := object.get(input, ["profile_tmout"], null)
	v != null
	not _tmout_rows(v)
}

_tmout_rows(v) if {
	is_array(v)
	every e in v {
		_usable_text(e.file)
		e.value != null
	}
}

# a value that is not a number ($IDLE, unlimited) sets no limit that can be shown, so it is unmet and not unreadable
readings contains _reading("AC-11.10", sprintf("profile_tmout[%s]", [e.file]), "unmet", e.value) if {
	_tmout_rows(input.profile_tmout)
	some e in input.profile_tmout
	_num_state("shell_timeout", e.value) in {"unmet", "invalid"}
}

readings contains _reading("AC-11.10", "profile_tmout", _state(count(_drop_ins) > 0), input.profile_tmout) if {
	_tmout_rows(input.profile_tmout)
	is_number(_p("shell_timeout"))
}

_drop_ins := [e | some e in input.profile_tmout; startswith(e.file, "/etc/profile.d/")]

readings contains _reading("AC-11.10", "pam.tmout", _num_state("shell_timeout", _field_num(v)), v) if {
	v := object.get(input, ["pam", "tmout"], null)
	v != null
}

readings contains _reading("AC-11.11", "pam.tmout_readonly_exported", _bool_state(v, true), v) if {
	v := object.get(input, ["pam", "tmout_readonly_exported"], null)
	v != null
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

# BEGIN golden block: host (stamped by scripts/gen_golden_index.py; edit golden/blocks/host.rego.tmpl)

# Packages, units and the desktop. input.packages.<name> is a boolean in both shapes. input.services holds two
# shapes: services.<name> is the text of `systemctl is-active` (STIG shape) and services["<name>.service"] is
# {status, state} (CIS shape), where "in use" means enabled and running.

_package_readings(check, name, want) := {_reading(check, sprintf("packages.%s", [name]), _bool_state(v, want), v) |
	v := object.get(input, ["packages", name], null)
	v != null
}

_unit_in_use_readings(check, name) := (_is_active_readings(check, name) | _unit_entry_readings(check, name)) | _unit_absent_readings(check, name)

# a unit that has to come back after a restart as well. `systemctl is-active` says nothing about that, so its text can
# fail the check and cannot pass it: without the unit's entry the check has no answer.
_unit_enabled_readings(check, name) := (_unit_entry_readings(check, name) | _unit_absent_readings(check, name)) | _is_active_only_readings(check, name)

_is_active_only_readings(check, name) := {r | some r in _is_active_readings(check, name); r.state != "met"} | {_reading(check, sprintf("services[%s.service]", [name]), "invalid", "active, and whether it is enabled was not collected") |
	some r in _is_active_readings(check, name)
	r.state == "met"
	unit := concat("", [name, ".service"])
	object.get(input, ["services", unit], null) == null
}

_is_active_readings(check, name) := {_reading(check, sprintf("services.%s", [name]), _is_active_state(v), v) |
	v := object.get(input, ["services", name], null)
	v != null
}

_is_active_state(v) := _state(lower(trim_space(v)) == "active") if is_string(v)

_is_active_state(v) := "invalid" if not is_string(v)

_unit_entry_readings(check, name) := {_reading(check, sprintf("services[%s.service]", [name]), _unit_in_use_state(v), v) |
	unit := concat("", [name, ".service"])
	v := object.get(input, ["services", unit], null)
	v != null
}

_unit_readable(v) if {
	_usable_text(v.status)
	_usable_text(v.state)
}

_unit_in_use_state(v) := "invalid" if {
	not _unit_readable(v)
} else := "met" if {
	v.status == "enabled"
	lower(v.state) in {"running", "active"}
} else := "unmet"

# the unit inventory was collected and does not list the unit
_unit_absent_readings(check, name) := {_reading(check, sprintf("services[%s.service]", [name]), "unset", null) |
	unit := concat("", [name, ".service"])
	is_object(input.services)
	object.get(input.services, unit, null) == null
	some u, _ in input.services
	endswith(u, ".service")
}

# A host without a graphical login has nothing for the GNOME checks to read: input.gui_installed (STIG shape) or
# input.initial_setup.gdm_installed (CIS shape) is false. When both are sent, both must be.
default _no_gui := false

_no_gui if {
	flags := [v |
		some path in [["gui_installed"], ["initial_setup", "gdm_installed"]]
		v := object.get(input, path, null)
		v != null
	]
	count(flags) > 0
	every v in flags { v == false }
}

# `gsettings get` / `gsettings writable` output, or a JSON boolean
_gs_bool_state(v, want) := _state(v == want) if is_boolean(v)

_gs_bool_state(v, want) := _state((lower(trim_space(v)) == "true") == want) if {
	is_string(v)
	lower(trim_space(v)) in {"true", "false"}
} else := "invalid" if not is_boolean(v)

_gs_readings(check, path, want) := {_reading(check, concat(".", path), _gs_bool_state(v, want), v) |
	v := object.get(input, path, null)
	v != null
}

# a GNOME unsigned value: a JSON number or the text gsettings prints ("uint32 600")
_gs_number(v) := to_number(regex.find_all_string_submatch_n(`^\s*uint32\s+([0-9]+)\s*$`, v, 1)[0][1]) if {
	is_string(v)
	regex.match(`^\s*uint32\s+[0-9]+\s*$`, v)
} else := v

# END golden block: host
