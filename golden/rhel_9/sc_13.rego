# METADATA
# title: "AAC Golden Benchmark, RHEL 9 - SC-13: cryptographic protection"
# custom:
#   class: security
#   framework: golden_rhel_9
#   source: aac
#   domains: [linux, rhel]
#   coverage:
#     checks: 8
#     cited: 8
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package golden.rhel_9.sc_13

# The host uses validated cryptography, set in one place and overridden nowhere.
# This is the library's own benchmark: a pass here is not a STIG or a CIS result (docs/GOLDEN_BENCHMARK.md).
# Compared: DISA STIG for RHEL 9 V2R10 and CIS RHEL 9 Benchmark v3.0.0; golden defaults in golden/parameters/rhel_9/data.json.
#
# Input (the facts the STIG and CIS RHEL 9 modules read; either shape is enough, and both must agree when both are sent):
#   packages["crypto-policies"]                            boolean
#   crypto_policy                                          STIG shape: text of `update-crypto-policies --show`;
#                                                          CIS shape: an object, whose current_pol_raw is the text of
#                                                          /etc/crypto-policies/state/CURRENT.pol
#   initial_setup.crypto_policy                            the policy name in the CIS shape
#   crypto_policy_state.{hash, min_rsa_size}              the hash list and the RSA limit of CURRENT.pol
#   crypto_policy_check.output, crypto_backends            `update-crypto-policies --check`, and the back-end links as
#                                                          {name, is_symlink, target}
#   fips.fips_enabled                                      text of /proc/sys/crypto/fips_enabled
#
# The two benchmarks disagree in one place: the STIG requires the policy to be exactly FIPS, and CIS 1.6.7 requires the
# PQ subpolicy where the host has it. No host satisfies both. The golden default is FIPS and CIS 1.6.7 is not claimed;
# post-quantum readiness is assessed by pqc.main.

import rego.v1

CONTROL := "SC-13"

CHECKS := {
	"SC-13.01": {
		"title": "the system-wide crypto policies are installed",
		"requirement": "the crypto-policies package is installed",
		"stig": ["RHEL-09-215100"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["packages.crypto-policies"],
	},
	"SC-13.02": {
		"title": "the system crypto policy is an approved one",
		"requirement": "the policy is one of {crypto_policies}",
		"stig": ["RHEL-09-215105"],
		"cis": ["1.6.1"],
		"origin": "benchmark",
		"parameters": ["crypto_policies"],
		"facts": ["crypto_policy", "initial_setup.crypto_policy"],
	},
	"SC-13.03": {
		"title": "the crypto policy in force has no weak hash",
		"requirement": "the hash list of CURRENT.pol holds {crypto_policy_hashes} and nothing with SHA-1, MD5 or a digest below 224 bits",
		"stig": ["RHEL-09-215105"],
		"cis": ["1.6.2"],
		"origin": "benchmark",
		"parameters": ["crypto_policy_hashes"],
		"facts": ["crypto_policy_state.hash", "crypto_policy.current_pol_raw"],
	},
	"SC-13.04": {
		"title": "the crypto policy in force refuses short RSA keys",
		"requirement": "min_rsa_size at least {crypto_policy_min_rsa}",
		"stig": ["RHEL-09-215105"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["crypto_policy_min_rsa"],
		"facts": ["crypto_policy_state.min_rsa_size", "crypto_policy.current_pol_raw"],
	},
	"SC-13.05": {
		"title": "the crypto policy in force has no weak message authentication code",
		"requirement": "no mac line of CURRENT.pol names a 64-bit code",
		"stig": [],
		"cis": ["1.6.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["crypto_policy.current_pol_raw"],
	},
	"SC-13.06": {
		"title": "the crypto policy in force has no CBC cipher for SSH",
		"requirement": "no cipher line of CURRENT.pol that applies to SSH names a CBC mode",
		"stig": [],
		"cis": ["1.6.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["crypto_policy.current_pol_raw"],
	},
	"SC-13.07": {
		"title": "the crypto policy is not overridden",
		"requirement": "the generated policy matches the configured one, and every back-end links to its file under one of {crypto_policies}",
		"stig": ["RHEL-09-672020"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["crypto_policies"],
		"facts": ["crypto_policy_check.output with crypto_backends"],
	},
	"SC-13.08": {
		"title": "the system runs in FIPS mode",
		"requirement": "/proc/sys/crypto/fips_enabled is 1",
		"stig": ["RHEL-09-671010"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["fips.fips_enabled"],
	},
}

# STIG rules the spine puts on this control that no check covers, each with its reason
NOT_COVERED := {}

not_applicable := set()

readings contains r if some r in _package_readings("SC-13.01", "crypto-policies", true)

readings contains _reading("SC-13.02", "crypto_policy", _allowed_state("crypto_policies", v), v) if {
	v := object.get(input, ["crypto_policy"], null)
	v != null
	not is_object(v)
}

readings contains _reading("SC-13.02", "initial_setup.crypto_policy", _allowed_state("crypto_policies", v), v) if {
	v := object.get(input, ["initial_setup", "crypto_policy"], null)
	v != null
}

# ---- SC-13.03 and .04

readings contains _reading("SC-13.03", "crypto_policy_state.hash", _hash_state(v), v) if {
	v := object.get(input, ["crypto_policy_state", "hash"], null)
	v != null
	is_array(_p("crypto_policy_hashes"))
}

_hash_state(v) := "invalid" if {
	not is_array(v)
} else := "invalid" if {
	some h in v
	not _usable_text(h)
} else := _state(count(_hash_problems(v)) == 0)

_hash_problems(v) := {h | some h in _p("crypto_policy_hashes"); not upper(h) in {upper(x) | some x in v}} | {h | some h in v; _weak_hash(upper(h))}

_weak_hash(h) if regex.match(`SHA-?1(\b|$)`, h)

_weak_hash(h) if contains(h, "MD5")

_weak_hash(h) if {
	m := regex.find_all_string_submatch_n(`-([0-9]+)$`, h, 1)
	bits := to_number(m[0][1])
	bits < 224
}

# CURRENT.pol as text. A hash or sign line that applies only to RPM, DNSSEC, S/MIME or PKCS#12 keeps old data readable
# and may name SHA-1; every other one may not, and SHA-1 signatures in certificates must be off (they are when not set).
_pol := object.get(input, ["crypto_policy", "current_pol_raw"], null)

readings contains _reading("SC-13.03", "crypto_policy.current_pol_raw", _pol_hash_state, _pol_hash_problems) if {
	_pol != null
	is_array(_p("crypto_policy_hashes"))
}

_pol_hash_state := "invalid" if {
	not _usable_text(_pol)
} else := _state(count(_pol_hash_problems) == 0)

_pol_words(key) := {upper(w) | some v in _conf_values(_pol, key); some w in regex.split(`\s+`, v); w != ""}

_pol_hash_problems contains sprintf("%s missing", [h]) if {
	some h in _p("crypto_policy_hashes")
	not upper(h) in _pol_words("hash")
}

_pol_hash_problems contains h if {
	some h in _pol_words("hash")
	_weak_hash(h)
}

_pol_hash_problems contains l if {
	some l in _lines(_pol)
	regex.match(`(?i)^(hash|sign)(@\S+)?\s*=`, l)
	not regex.match(`(?i)^(hash|sign)@(rpm|dnssec|smime|pkcs12)`, l)
	regex.match(`(?i)\bSHA-?1\b`, l)
}

_pol_hash_problems contains sprintf("sha1_in_certs = %s", [v]) if {
	v := _conf_last(_pol, "sha1_in_certs")
	not regex.match(`^0+$`, v)
}

readings contains _reading("SC-13.04", "crypto_policy_state.min_rsa_size", _num_state("crypto_policy_min_rsa", v), v) if {
	v := object.get(input, ["crypto_policy_state", "min_rsa_size"], null)
	v != null
}

readings contains _reading("SC-13.04", "crypto_policy.current_pol_raw: min_rsa_size", r.state, r.observed) if {
	_pol != null
	r := _conf_num("crypto_policy_min_rsa", _pol, "min_rsa_size")
}

# ---- SC-13.05 and .06

readings contains _reading("SC-13.05", "crypto_policy.current_pol_raw", _pol_free_of(`(?i)^mac(@[^=\s]+)?\s*=`, `(?i)-64\b`), "mac lines") if _pol != null

readings contains _reading("SC-13.06", "crypto_policy.current_pol_raw", _pol_free_of(`(?i)^cipher(@(lib|open)ssh(-server|-client)?)?\s*=`, `(?i)-CBC\b`), "cipher lines") if _pol != null

# no line of the kind names the weak algorithm. A text without any such line is not a policy state, and shows nothing.
_pol_free_of(kind, weak) := "invalid" if {
	not _usable_text(_pol)
} else := "invalid" if {
	count(_pol_lines(kind)) == 0
} else := _state(count([l | some l in _pol_lines(kind); regex.match(weak, l)]) == 0)

_pol_lines(kind) := [l | some l in _lines(_pol); regex.match(kind, l)]

# ---- SC-13.07 and .08

readings contains _reading("SC-13.07", "crypto_policy_check.output", _check_state(v), v) if {
	v := object.get(input, ["crypto_policy_check", "output"], null)
	v != null
}

_check_state(v) := "invalid" if {
	not _usable_text(v)
} else := "unmet" if {
	not contains(v, "The configured policy matches the generated policy")
} else := "unmet" if {
	contains(v, "does NOT match")
} else := "invalid" if {
	object.get(input, ["crypto_backends"], null) == null
} else := "met"

readings contains _reading("SC-13.07", "crypto_backends", _backends_state(v), v) if {
	v := object.get(input, ["crypto_backends"], null)
	v != null
	is_array(_p("crypto_policies"))
	object.get(input, ["crypto_policy_check", "output"], null) != null
}

_backends_state(v) := "invalid" if {
	not is_array(v)
} else := "invalid" if {
	count(v) == 0
} else := "invalid" if {
	some b in v
	not _usable_text(_get(b, "name"))
} else := _state(count([b | some b in v; not _backend_ok(b)]) == 0)

# nss.config is a generated file; every other back-end links to its own file under the policy's directory
_backend_ok(b) if {
	b.name == "nss.config"
	b.is_symlink == false
}

_backend_ok(b) if {
	b.name != "nss.config"
	b.is_symlink == true
	some policy in _p("crypto_policies")
	b.target == sprintf("/usr/share/crypto-policies/%s/%s.txt", [policy, trim_suffix(b.name, ".config")])
}

readings contains _reading("SC-13.08", "fips.fips_enabled", _fips_state(v), v) if {
	v := object.get(input, ["fips", "fips_enabled"], null)
	v != null
}

_fips_state(v) := _state(trim_space(v) == "1") if is_string(v)

_fips_state(v) := _state(v == 1) if is_number(v)

_fips_state(v) := "invalid" if {
	not is_string(v)
	not is_number(v)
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
