# METADATA
# title: "AAC Golden Benchmark, RHEL 9 - AC-17: remote access"
# custom:
#   class: security
#   framework: golden_rhel_9
#   source: aac
#   domains: [linux, rhel]
#   coverage:
#     checks: 20
#     cited: 20
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package golden.rhel_9.ac_17

# Remote access goes through a firewall and through sshd with approved algorithms, is limited to named users, and is logged.
# This is the library's own benchmark: a pass here is not a STIG or a CIS result (docs/GOLDEN_BENCHMARK.md).
# Compared: DISA STIG for RHEL 9 V2R10 and CIS RHEL 9 Benchmark v3.0.0; golden defaults in golden/parameters/rhel_9/data.json.
#
# Input (the facts the STIG and CIS RHEL 9 modules read; either shape is enough, and both must agree when both are sent):
#   packages.<name>, services.firewalld, services["firewalld.service"]
#   ssh_config.{LogLevel, RekeyLimit} / ssh.sshd_config_raw   sshd settings (sshd -T)
#   openssh_config.{Ciphers, MACs}, opensshserver_config.{Ciphers, MACs}   the crypto-policy back-ends
#   rsyslog.config_lines                                   active lines of rsyslog.conf and rsyslog.d
#   fips.fips_enabled                                      text of /proc/sys/crypto/fips_enabled
#   ipsec.include_lines, openssl_cnf.lines                 configuration lines, one string each
#
# PermitRootLogin and PermitEmptyPasswords are on IA-2 on the spine, and most other sshd keywords on CM-6 or CM-5; they
# belong to those modules and are not repeated here.

import rego.v1

CONTROL := "AC-17"

CHECKS := {
	"AC-17.01": {
		"title": "the firewall is installed",
		"requirement": "the firewalld package is installed",
		"stig": ["RHEL-09-251010"],
		"cis": ["4.1.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["packages.firewalld"],
	},
	"AC-17.02": {
		"title": "the firewall is running",
		"requirement": "firewalld.service is enabled and running",
		"stig": ["RHEL-09-251015"],
		"cis": ["4.1.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["services.firewalld", "services[firewalld.service]"],
	},
	"AC-17.03": {
		"title": "sshd logs enough to follow a session",
		"requirement": "LogLevel is one of {sshd_log_level}",
		"stig": ["RHEL-09-255030"],
		"cis": ["5.1.16"],
		"origin": "benchmark",
		"parameters": ["sshd_log_level"],
		"facts": ["ssh_config.LogLevel", "ssh.sshd_config_raw"],
	},
	"AC-17.04": {
		"title": "the SSH client uses approved ciphers",
		"requirement": "Ciphers in /etc/crypto-policies/back-ends/openssh.config lists only {ssh_ciphers}",
		"stig": ["RHEL-09-255064"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["ssh_ciphers"],
		"facts": ["openssh_config.Ciphers"],
	},
	"AC-17.05": {
		"title": "the SSH server back-end uses approved ciphers",
		"requirement": "Ciphers in /etc/crypto-policies/back-ends/opensshserver.config lists only {ssh_ciphers}",
		"stig": ["RHEL-09-255065"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["ssh_ciphers"],
		"facts": ["opensshserver_config.Ciphers"],
	},
	"AC-17.06": {
		"title": "the SSH client uses approved message authentication codes",
		"requirement": "MACs in /etc/crypto-policies/back-ends/openssh.config lists only {ssh_macs}",
		"stig": ["RHEL-09-255070"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["ssh_macs"],
		"facts": ["openssh_config.MACs"],
	},
	"AC-17.07": {
		"title": "the SSH server back-end uses approved message authentication codes",
		"requirement": "MACs in /etc/crypto-policies/back-ends/opensshserver.config lists only {ssh_macs}",
		"stig": ["RHEL-09-255075"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["ssh_macs"],
		"facts": ["opensshserver_config.MACs"],
	},
	"AC-17.08": {
		"title": "the running sshd offers only approved ciphers",
		"requirement": "the effective Ciphers list only {ssh_ciphers}",
		"stig": [],
		"cis": ["5.1.5"],
		"origin": "benchmark",
		"parameters": ["ssh_ciphers"],
		"facts": ["ssh.sshd_config_raw"],
	},
	"AC-17.09": {
		"title": "the running sshd offers only approved message authentication codes",
		"requirement": "the effective MACs list only {ssh_macs}",
		"stig": [],
		"cis": ["5.1.7"],
		"origin": "benchmark",
		"parameters": ["ssh_macs"],
		"facts": ["ssh.sshd_config_raw"],
	},
	"AC-17.10": {
		"title": "the running sshd offers no weak key exchange",
		"requirement": "the effective KexAlgorithms hold none of {ssh_kex_denied}",
		"stig": [],
		"cis": ["5.1.6"],
		"origin": "benchmark",
		"parameters": ["ssh_kex_denied"],
		"facts": ["ssh.sshd_config_raw"],
	},
	"AC-17.11": {
		"title": "sshd renews session keys",
		"requirement": "RekeyLimit sets both an amount of data and a time",
		"stig": ["RHEL-09-255090"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["ssh_config.RekeyLimit", "ssh.sshd_config_raw"],
	},
	"AC-17.12": {
		"title": "only named users or groups can log on over SSH",
		"requirement": "AllowUsers, AllowGroups, DenyUsers or DenyGroups is set",
		"stig": [],
		"cis": ["5.1.8"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["ssh.sshd_config_raw"],
	},
	"AC-17.13": {
		"title": "sshd forwards nothing",
		"requirement": "DisableForwarding is yes",
		"stig": [],
		"cis": ["5.1.11"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["ssh.sshd_config_raw"],
	},
	"AC-17.14": {
		"title": "an SSH connection that does not authenticate is dropped",
		"requirement": "LoginGraceTime from 1 to {sshd_login_grace_time} seconds",
		"stig": [],
		"cis": ["5.1.15"],
		"origin": "benchmark",
		"parameters": ["sshd_login_grace_time"],
		"facts": ["ssh.sshd_config_raw"],
	},
	"AC-17.15": {
		"title": "sshd limits unauthenticated connections",
		"requirement": "MaxStartups start, rate and full at most {sshd_max_startups}",
		"stig": [],
		"cis": ["5.1.18"],
		"origin": "benchmark",
		"parameters": ["sshd_max_startups"],
		"facts": ["ssh.sshd_config_raw"],
	},
	"AC-17.16": {
		"title": "sshd refuses passwords",
		"requirement": "PasswordAuthentication and KbdInteractiveAuthentication are both no",
		"stig": [],
		"cis": [],
		"origin": "aac",
		"parameters": [],
		"facts": ["ssh.sshd_config_raw"],
		"attack": ["T1021.004"],
		"rationale": "A password that was guessed, sprayed or stolen elsewhere is enough to log on over SSH as a valid user. Lockout slows guessing and does nothing against a password that is already known. With keys or certificates only, a stolen password opens no SSH session. Neither the STIG nor the CIS benchmark for RHEL 9 requires this.",
	},
	"AC-17.17": {
		"title": "remote access is logged",
		"requirement": "auth.*, authpriv.* and daemon.* are each selected by an rsyslog rule",
		"stig": ["RHEL-09-652030"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["rsyslog.config_lines"],
	},
	"AC-17.18": {
		"title": "the system runs in FIPS mode",
		"requirement": "/proc/sys/crypto/fips_enabled is 1",
		"stig": ["RHEL-09-671010"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["fips.fips_enabled"],
	},
	"AC-17.19": {
		"title": "Libreswan follows the system crypto policy",
		"requirement": "when libreswan is installed, its configuration includes /etc/crypto-policies/back-ends/libreswan.config",
		"stig": ["RHEL-09-671020"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["packages.libreswan", "ipsec.include_lines"],
	},
	"AC-17.20": {
		"title": "OpenSSL follows the system crypto policy",
		"requirement": "openssl.cnf includes /etc/crypto-policies/back-ends/opensslcnf.config",
		"stig": ["RHEL-09-672055"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["openssl_cnf.lines"],
	},
}

# STIG rules the spine puts on this control that no check covers, each with its reason
NOT_COVERED := {}

not_applicable := {"AC-17.19"} if input.packages.libreswan == false

else := set()

readings contains r if some r in _package_readings("AC-17.01", "firewalld", true)

readings contains r if some r in _unit_enabled_readings("AC-17.02", "firewalld")

readings contains _reading("AC-17.03", s.source, _sshd_allowed_state("sshd_log_level", s), s.value) if {
	some s in _sshd(["ssh_config", "LogLevel"], "loglevel")
}

# ---- AC-17.04 to .10: algorithms

readings contains _reading("AC-17.04", "openssh_config.Ciphers", _csv_state("ssh_ciphers", v), v) if {
	v := object.get(input, ["openssh_config", "Ciphers"], null)
	v != null
}

readings contains _reading("AC-17.05", "opensshserver_config.Ciphers", _csv_state("ssh_ciphers", v), v) if {
	v := object.get(input, ["opensshserver_config", "Ciphers"], null)
	v != null
}

readings contains _reading("AC-17.06", "openssh_config.MACs", _csv_state("ssh_macs", v), v) if {
	v := object.get(input, ["openssh_config", "MACs"], null)
	v != null
}

readings contains _reading("AC-17.07", "opensshserver_config.MACs", _csv_state("ssh_macs", v), v) if {
	v := object.get(input, ["opensshserver_config", "MACs"], null)
	v != null
}

readings contains _reading("AC-17.08", s.source, _sshd_csv_state("ssh_ciphers", s), s.value) if {
	some s in _sshd_effective("ciphers")
}

readings contains _reading("AC-17.09", s.source, _sshd_csv_state("ssh_macs", s), s.value) if {
	some s in _sshd_effective("macs")
}

readings contains _reading("AC-17.10", s.source, _kex_state(s), s.value) if {
	some s in _sshd_effective("kexalgorithms")
}

_kex_state(s) := "unset" if {
	s.set == false
} else := "invalid" if {
	not is_string(_get(s, "value"))
} else := "unmet" if {
	count(_csv(s.value)) == 0
} else := _state(count({x | some x in _csv(s.value)} & {lower(x) | some x in _p("ssh_kex_denied")}) == 0)

# ---- AC-17.11 to .15

readings contains _reading("AC-17.11", s.source, _sshd_match_state(s, `(?i)^[0-9]+[kmg]?\s+([0-9]+[smhdw]?)+$`), s.value) if {
	some s in _sshd(["ssh_config", "RekeyLimit"], "rekeylimit")
}

# `sshd -T` prints "rekeylimit 0 0" when neither limit is set
readings contains _reading("AC-17.11", s.source, "unmet", s.value) if {
	some s in _sshd(["ssh_config", "RekeyLimit"], "rekeylimit")
	is_string(s.value)
	regex.match(`(^|\s)0+[a-zA-Z]?(\s|$)`, trim_space(s.value))
}

_access_lists := ["allowusers", "allowgroups", "denyusers", "denygroups"]

readings contains _reading("AC-17.12", "ssh.sshd_config_raw", _state(count(_access_set) > 0), _access_set) if _usable_text(input.ssh.sshd_config_raw)

readings contains _reading("AC-17.12", s.source, "invalid", s.value) if some s in _sshd_unreadable

_access_set := {k | some k in _access_lists; some v in _sshd_values(k); v != ""}

readings contains _reading("AC-17.13", s.source, _sshd_is_state(s, "yes"), s.value) if {
	some s in _sshd_effective("disableforwarding")
}

readings contains _reading("AC-17.14", s.source, _grace_state(s), s.value) if {
	some s in _sshd_effective("logingracetime")
}

# sshd time values: a sequence of a number and an optional unit ("60", "1m", "1m30s")
_grace_state(s) := "unset" if {
	s.set == false
} else := _num_state("sshd_login_grace_time", s.value) if {
	is_number(s.value)
} else := _num_state("sshd_login_grace_time", _seconds(s.value)) if {
	is_string(s.value)
	regex.match(`^([0-9]+[smhdwSMHDW]?)+$`, s.value)
} else := "unmet" if {
	is_string(s.value)
} else := "invalid"

_seconds(v) := sum([(to_number(m[1]) * _units[lower(m[2])]) | some m in regex.find_all_string_submatch_n(`([0-9]+)([smhdwSMHDW]?)`, v, -1)])

_units := {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}

readings contains _reading("AC-17.15", s.source, _startups_state(s), s.value) if {
	some s in _sshd_effective("maxstartups")
}

# start:rate:full, each at most the parameter's value for it; a lone number is the start value
_startups_state(s) := "unset" if {
	s.set == false
} else := "invalid" if {
	not is_string(_get(s, "value"))
} else := _state(count(_startups_over(s.value)) == 0) if {
	regex.match(`^[0-9]+(:[0-9]+:[0-9]+)?$`, trim_space(s.value))
	regex.match(`^[0-9]+:[0-9]+:[0-9]+$`, _p("sshd_max_startups"))
} else := "unmet" if {
	is_string(_p("sshd_max_startups"))
}

_startups_over(v) := [i |
	limits := split(_p("sshd_max_startups"), ":")
	some i, n in split(trim_space(v), ":")
	to_number(n) > to_number(limits[i])
]

# ---- AC-17.16: beyond both benchmarks. Both keywords must be read, so one alone decides nothing but a failure.

readings contains _reading("AC-17.16", "ssh.sshd_config_raw", "invalid", "passwordauthentication and kbdinteractiveauthentication are not both in the text; send sshd -T") if {
	_usable_text(input.ssh.sshd_config_raw)
	some k in ["passwordauthentication", "kbdinteractiveauthentication"]
	count(_sshd_values(k)) == 0
}

readings contains _reading("AC-17.16", sprintf("ssh.sshd_config_raw: %s", [k]), _state(lower(vs[0]) == "no"), vs[0]) if {
	some k in ["passwordauthentication", "kbdinteractiveauthentication"]
	vs := _sshd_values(k)
	count(vs) > 0
}

readings contains _reading("AC-17.16", s.source, "invalid", s.value) if some s in _sshd_unreadable

# ---- AC-17.17 to .20

readings contains _reading("AC-17.17", "rsyslog.config_lines", _line_list_state(v, _rsyslog_logs_all(v)), "active rsyslog lines") if {
	v := object.get(input, ["rsyslog", "config_lines"], null)
	v != null
}

_line_list_state(v, _) := "invalid" if not _text_list(v)

_line_list_state(v, ok) := _state(ok) if _text_list(v)

_text_list(v) if {
	is_array(v)
	every l in v { _usable_text(l) }
}

_rsyslog_logs_all(v) := count(_rsyslog_missing(v)) == 0

_rsyslog_missing(v) := [fac |
	some fac in ["auth", "authpriv", "daemon"]
	count([l | some l in v; is_string(l); regex.match(sprintf(`(^|[;,\s])%s\.\*`, [fac]), l)]) == 0
]

readings contains _reading("AC-17.18", "fips.fips_enabled", _fips_state(v), v) if {
	v := object.get(input, ["fips", "fips_enabled"], null)
	v != null
}

_fips_state(v) := _state(trim_space(v) == "1") if is_string(v)

_fips_state(v) := _state(v == 1) if is_number(v)

_fips_state(v) := "invalid" if {
	not is_string(v)
	not is_number(v)
}

readings contains _reading("AC-17.19", "ipsec.include_lines", _line_list_state(v, _any_match(v, `^\s*include\s+/etc/crypto-policies/back-ends/libreswan\.config\s*$`)), v) if {
	input.packages.libreswan == true
	v := object.get(input, ["ipsec", "include_lines"], null)
	v != null
}

readings contains _reading("AC-17.19", "packages.libreswan", "invalid", v) if {
	v := object.get(input, ["packages", "libreswan"], null)
	v != null
	not is_boolean(v)
}

readings contains _reading("AC-17.20", "openssl_cnf.lines", _line_list_state(v, _any_match(v, `^\s*\.include\s*=?\s*/etc/crypto-policies/back-ends/opensslcnf\.config\s*$`)), v) if {
	v := object.get(input, ["openssl_cnf", "lines"], null)
	v != null
}

_any_match(v, pattern) := count([l | some l in v; is_string(l); regex.match(pattern, l)]) > 0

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
