# METADATA
# title: "AAC Golden Benchmark, RHEL 9 - IA-5: authenticator management"
# custom:
#   class: security
#   framework: golden_rhel_9
#   source: aac
#   domains: [linux, rhel]
#   coverage:
#     checks: 35
#     cited: 35
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package golden.rhel_9.ia_5

# Passwords are long, varied, not reused, aged, and stored with a strong hash; keys carry a passphrase.
# This is the library's own benchmark: a pass here is not a STIG or a CIS result (docs/GOLDEN_BENCHMARK.md).
# Compared: DISA STIG for RHEL 9 V2R10 and CIS RHEL 9 Benchmark v3.0.0; golden defaults in golden/parameters/rhel_9/data.json.
#
# Input (the facts the STIG and CIS RHEL 9 modules read; either shape is enough, and both must agree when both are sent):
#   password_policy.{maxdays, mindays}                    numbers from /etc/login.defs
#   password_policy.{minlen, difok, minclass, maxrepeat, maxclassrepeat, retry, dcredit, lcredit, ocredit, ucredit}
#                                                          numbers, effective over pwquality.conf and pwquality.conf.d
#   password_policy.enforce_for_root                       boolean: the option is present
#   pam.pwquality_conf_raw, pam.pwhistory_conf_raw         text of the two files in /etc/security
#   pam_d["system-auth"|"password-auth"]                   list of the active lines, in file order
#   pam.system_auth, pam.password_auth                     text of the same files
#   pam.password_auth.pam_unix_password_lines              list of lines (STIG shape)
#   login_defs.ENCRYPT_METHOD / pam.encrypt_method         text
#   pam.pass_max_days, pam.pass_warn_age                   numbers from /etc/login.defs (or their decimal text)
#   shadow_maxdays_out_of_range                            list of {name, max_days, system_account}: the accounts whose
#                                                          maximum age is above 180, empty, or 0 or less
#   shadow_min_age_below_one                               list of {name, min_days, system_account}: minimum age below 1
#   user_group.shadow_entries                              list of {has_password, max_days, warn_days, last_change}
#   interactive_shadow_hashes                              list of {name, hash}: the scheme prefix only, never the hash
#   packages.{vsftpd, libuser}, libuser_conf.defaults.crypt_style
#   ssh_private_keys_without_passphrase                    list of paths
#   sssd.cache_credentials_values, sssd.offline_credentials_expiration
#
# `nullok` and empty passwords are on CM-6 on the spine, and the inactivity lock on AC-2; those modules own them.

import rego.v1

CONTROL := "IA-5"

CHECKS := {
	"IA-5.01": {
		"title": "a password expires",
		"requirement": "PASS_MAX_DAYS from 1 to {password_max_days} days",
		"stig": ["RHEL-09-411010"],
		"cis": ["5.4.1.1"],
		"origin": "benchmark",
		"parameters": ["password_max_days"],
		"facts": ["password_policy.maxdays", "pam.pass_max_days"],
	},
	"IA-5.02": {
		"title": "every account's password expires",
		"requirement": "the maximum age of every account with a password is from 1 to {password_max_days} days",
		"stig": ["RHEL-09-411015"],
		"cis": ["5.4.1.1"],
		"origin": "benchmark",
		"parameters": ["password_max_days"],
		"facts": ["shadow_maxdays_out_of_range", "user_group.shadow_entries"],
	},
	"IA-5.03": {
		"title": "a new password is kept for a while",
		"requirement": "PASS_MIN_DAYS at least {password_min_days} days",
		"stig": ["RHEL-09-611075"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["password_min_days"],
		"facts": ["password_policy.mindays"],
	},
	"IA-5.04": {
		"title": "every account's new password is kept for a while",
		"requirement": "the minimum age of every account is at least {password_min_days} days",
		"stig": ["RHEL-09-611080"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["password_min_days"],
		"facts": ["shadow_min_age_below_one"],
	},
	"IA-5.05": {
		"title": "a user is warned before the password expires",
		"requirement": "PASS_WARN_AGE, and the warning of every account with a password, at least {password_warn_days} days",
		"stig": [],
		"cis": ["5.4.1.3"],
		"origin": "benchmark",
		"parameters": ["password_warn_days"],
		"facts": ["pam.pass_warn_age with user_group.shadow_entries"],
	},
	"IA-5.06": {
		"title": "no password was changed in the future",
		"requirement": "the last change of every account with a password is not later than today",
		"stig": [],
		"cis": ["5.4.1.6"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["user_group.shadow_entries"],
	},
	"IA-5.07": {
		"title": "a password is long",
		"requirement": "minlen at least {password_min_length}",
		"stig": ["RHEL-09-611090"],
		"cis": ["5.3.3.2.2"],
		"origin": "benchmark",
		"parameters": ["password_min_length"],
		"facts": ["password_policy.minlen", "pam.pwquality_conf_raw"],
	},
	"IA-5.08": {
		"title": "a new password differs from the old one",
		"requirement": "difok at least {password_min_changed}",
		"stig": ["RHEL-09-611115"],
		"cis": ["5.3.3.2.1"],
		"origin": "benchmark",
		"parameters": ["password_min_changed"],
		"facts": ["password_policy.difok", "pam.pwquality_conf_raw"],
	},
	"IA-5.09": {
		"title": "a password mixes character classes",
		"requirement": "minclass at least {password_min_classes}",
		"stig": ["RHEL-09-611130"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["password_min_classes"],
		"facts": ["password_policy.minclass", "pam.pwquality_conf_raw"],
	},
	"IA-5.10": {
		"title": "a new password needs a digit",
		"requirement": "dcredit at most {password_class_credit} (a negative value is the number required)",
		"stig": ["RHEL-09-611070"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["password_class_credit"],
		"facts": ["password_policy.dcredit", "pam.pwquality_conf_raw"],
	},
	"IA-5.11": {
		"title": "a new password needs a lower-case letter",
		"requirement": "lcredit at most {password_class_credit} (a negative value is the number required)",
		"stig": ["RHEL-09-611065"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["password_class_credit"],
		"facts": ["password_policy.lcredit", "pam.pwquality_conf_raw"],
	},
	"IA-5.12": {
		"title": "a new password needs a special character",
		"requirement": "ocredit at most {password_class_credit} (a negative value is the number required)",
		"stig": ["RHEL-09-611100"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["password_class_credit"],
		"facts": ["password_policy.ocredit", "pam.pwquality_conf_raw"],
	},
	"IA-5.13": {
		"title": "a new password needs an upper-case letter",
		"requirement": "ucredit at most {password_class_credit} (a negative value is the number required)",
		"stig": ["RHEL-09-611110"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["password_class_credit"],
		"facts": ["password_policy.ucredit", "pam.pwquality_conf_raw"],
	},
	"IA-5.14": {
		"title": "a password does not repeat one character",
		"requirement": "maxrepeat from 1 to {password_max_repeat}",
		"stig": ["RHEL-09-611125"],
		"cis": ["5.3.3.2.4"],
		"origin": "benchmark",
		"parameters": ["password_max_repeat"],
		"facts": ["password_policy.maxrepeat", "pam.pwquality_conf_raw"],
	},
	"IA-5.15": {
		"title": "a password does not stay in one character class",
		"requirement": "maxclassrepeat from 1 to {password_max_class_repeat}",
		"stig": ["RHEL-09-611120"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["password_max_class_repeat"],
		"facts": ["password_policy.maxclassrepeat", "pam.pwquality_conf_raw"],
	},
	"IA-5.16": {
		"title": "a password holds no long sequence",
		"requirement": "maxsequence from 1 to {password_max_sequence}",
		"stig": [],
		"cis": ["5.3.3.2.5"],
		"origin": "benchmark",
		"parameters": ["password_max_sequence"],
		"facts": ["pam.pwquality_conf_raw"],
	},
	"IA-5.17": {
		"title": "a password is checked against a dictionary",
		"requirement": "dictcheck is not 0 (it is on when not set)",
		"stig": [],
		"cis": ["5.3.3.2.6"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["pam.pwquality_conf_raw"],
	},
	"IA-5.18": {
		"title": "the password rules apply to root",
		"requirement": "enforce_for_root is present",
		"stig": ["RHEL-09-611060"],
		"cis": ["5.3.3.2.7"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["password_policy.enforce_for_root", "pam.pwquality_conf_raw"],
	},
	"IA-5.19": {
		"title": "password change prompts are limited",
		"requirement": "retry from 1 to {password_retry}",
		"stig": ["RHEL-09-611010"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["password_retry"],
		"facts": ["password_policy.retry", "pam.pwquality_conf_raw"],
	},
	"IA-5.20": {
		"title": "password-auth applies the password rules",
		"requirement": "a password line for pam_pwquality.so",
		"stig": ["RHEL-09-611040"],
		"cis": ["5.3.2.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["pam_d.password-auth", "pam.password_auth"],
	},
	"IA-5.21": {
		"title": "system-auth applies the password rules",
		"requirement": "a password line for pam_pwquality.so",
		"stig": [],
		"cis": ["5.3.2.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["pam_d.system-auth", "pam.system_auth"],
	},
	"IA-5.22": {
		"title": "both stacks refuse an old password",
		"requirement": "a password line for pam_pwhistory.so with use_authtok",
		"stig": [],
		"cis": ["5.3.2.4", "5.3.3.3.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["pam_d", "pam.system_auth and pam.password_auth"],
	},
	"IA-5.23": {
		"title": "old passwords are remembered",
		"requirement": "remember at least {password_history}",
		"stig": [],
		"cis": ["5.3.3.3.1"],
		"origin": "benchmark",
		"parameters": ["password_history"],
		"facts": ["pam.pwhistory_conf_raw"],
	},
	"IA-5.24": {
		"title": "the password history applies to root",
		"requirement": "enforce_for_root is present in pwhistory.conf",
		"stig": [],
		"cis": ["5.3.3.3.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["pam.pwhistory_conf_raw"],
	},
	"IA-5.25": {
		"title": "pam_unix takes the password the rules accepted",
		"requirement": "every pam_unix.so password line carries use_authtok and none carries remember=",
		"stig": [],
		"cis": ["5.3.3.4.2", "5.3.3.4.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["pam_d", "pam.system_auth and pam.password_auth"],
	},
	"IA-5.26": {
		"title": "new passwords get a strong hash",
		"requirement": "ENCRYPT_METHOD is one of {password_hash_methods}",
		"stig": ["RHEL-09-611140"],
		"cis": ["5.4.1.4"],
		"origin": "benchmark",
		"parameters": ["password_hash_methods"],
		"facts": ["login_defs.ENCRYPT_METHOD", "pam.encrypt_method"],
	},
	"IA-5.27": {
		"title": "password-auth stores a strong hash",
		"requirement": "every pam_unix.so password line names one of {password_hash_methods}",
		"stig": ["RHEL-09-671025"],
		"cis": ["5.3.3.4.3"],
		"origin": "benchmark",
		"parameters": ["password_hash_methods"],
		"facts": ["pam_d.password-auth", "pam.password_auth", "pam.password_auth.pam_unix_password_lines"],
	},
	"IA-5.28": {
		"title": "system-auth stores a strong hash",
		"requirement": "every pam_unix.so password line names one of {password_hash_methods}",
		"stig": [],
		"cis": ["5.3.3.4.3"],
		"origin": "benchmark",
		"parameters": ["password_hash_methods"],
		"facts": ["pam_d.system-auth", "pam.system_auth"],
	},
	"IA-5.29": {
		"title": "stored passwords have a strong hash",
		"requirement": "the hash of every interactive user has a scheme of {password_hash_methods}, or the account is locked",
		"stig": ["RHEL-09-671015"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["password_hash_methods"],
		"facts": ["interactive_shadow_hashes"],
	},
	"IA-5.30": {
		"title": "password-auth hashes with many rounds",
		"requirement": "a pam_unix.so password line sets rounds, and every rounds= is at least {password_hash_rounds}",
		"stig": ["RHEL-09-611050"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["password_hash_rounds"],
		"facts": ["pam_d.password-auth", "pam.password_auth"],
	},
	"IA-5.31": {
		"title": "system-auth hashes with many rounds",
		"requirement": "a pam_unix.so password line sets rounds, and every rounds= is at least {password_hash_rounds}",
		"stig": ["RHEL-09-611055"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["password_hash_rounds"],
		"facts": ["pam_d.system-auth", "pam.system_auth"],
	},
	"IA-5.32": {
		"title": "libuser stores a strong hash",
		"requirement": "when libuser is installed, crypt_style is one of {password_hash_methods}",
		"stig": ["RHEL-09-611135"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["password_hash_methods"],
		"facts": ["packages.libuser", "libuser_conf.defaults.crypt_style"],
	},
	"IA-5.33": {
		"title": "no password crosses the network in clear text over FTP",
		"requirement": "the vsftpd package is not installed",
		"stig": ["RHEL-09-215015"],
		"cis": ["2.1.8"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["packages.vsftpd"],
	},
	"IA-5.34": {
		"title": "a private SSH key has a passphrase",
		"requirement": "no private key can be read without one",
		"stig": ["RHEL-09-611190"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["ssh_private_keys_without_passphrase"],
	},
	"IA-5.35": {
		"title": "cached credentials expire",
		"requirement": "cache_credentials is not set or false, or offline_credentials_expiration is 1",
		"stig": ["RHEL-09-631020"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["sssd.cache_credentials_values"],
	},
}

# STIG rules the spine puts on this control that no check covers, each with its reason
NOT_COVERED := {
	"RHEL-09-631010": "It requires a DoD root certificate authority in the SSSD trust store. That is one organisation's PKI, not a requirement of IA-5 for every adopter; stig_rhel_9 checks it.",
	"RHEL-09-631015": "It checks how certificates are mapped to accounts, or accepts a written explanation. What a correct mapping is depends on the organisation's PKI; stig_rhel_9 checks it.",
}

not_applicable := {"IA-5.32"} if input.packages.libuser == false

else := set()

# ---- numbers: the parsed STIG-shape fact, the text of pwquality.conf, and any argument on the module's own lines

# [check, option, parameter]. maxsequence is read from the text only: the STIG shape has no field for it.
_quality_numbers := {
	["IA-5.07", "minlen", "password_min_length"],
	["IA-5.08", "difok", "password_min_changed"],
	["IA-5.09", "minclass", "password_min_classes"],
	["IA-5.10", "dcredit", "password_class_credit"],
	["IA-5.11", "lcredit", "password_class_credit"],
	["IA-5.12", "ocredit", "password_class_credit"],
	["IA-5.13", "ucredit", "password_class_credit"],
	["IA-5.14", "maxrepeat", "password_max_repeat"],
	["IA-5.15", "maxclassrepeat", "password_max_class_repeat"],
	["IA-5.16", "maxsequence", "password_max_sequence"],
	["IA-5.19", "retry", "password_retry"],
}

readings contains _reading(check, sprintf("password_policy.%s", [option]), _num_state(name, v), v) if {
	some [check, option, name] in _quality_numbers
	option != "maxsequence"
	v := object.get(input, ["password_policy", option], null)
	v != null
}

readings contains _reading(check, sprintf("pam.pwquality_conf_raw: %s", [option]), r.state, r.observed) if {
	text := object.get(input, ["pam", "pwquality_conf_raw"], null)
	text != null
	some [check, option, name] in _quality_numbers
	r := _conf_num(name, text, option)
}

readings contains _reading(check, o.source, "unmet", o.value) if {
	some [check, option, name] in _quality_numbers
	some o in _pam_overrides("pam_pwquality.so", option)
	_num_state(name, o.value) == "unmet"
}

# ---- IA-5.01 to .06: age

readings contains _reading("IA-5.01", "password_policy.maxdays", _num_state("password_max_days", v), v) if {
	v := object.get(input, ["password_policy", "maxdays"], null)
	v != null
}

readings contains _reading("IA-5.01", "pam.pass_max_days", _num_state("password_max_days", _field_num(v)), v) if {
	v := object.get(input, ["pam", "pass_max_days"], null)
	v != null
}

readings contains _reading("IA-5.03", "password_policy.mindays", _num_state("password_min_days", v), v) if {
	v := object.get(input, ["password_policy", "mindays"], null)
	v != null
}

# The two shadow lists are collected against the STIG's own limits, so they hold no account that is inside them. They
# can show that an account is outside a limit that is as strict or looser, and nothing about a stricter one.
_list_limits := {"password_max_days": 180, "password_min_days": 1}

readings contains _reading("IA-5.02", "shadow_maxdays_out_of_range", _account_list_state(v, "max_days", "password_max_days"), v) if {
	v := object.get(input, ["shadow_maxdays_out_of_range"], null)
	v != null
}

readings contains _reading("IA-5.04", "shadow_min_age_below_one", _account_list_state(v, "min_days", "password_min_days"), v) if {
	v := object.get(input, ["shadow_min_age_below_one"], null)
	v != null
}

_account_list_state(v, field, name) := "invalid" if {
	not is_array(v)
} else := "unmet" if {
	some a in v
	not _account_ok(a, field, name)
} else := "invalid" if {
	not _list_decides(name)
} else := "met" if {
	is_number(_p(name))
}

_list_decides("password_max_days") if _p("password_max_days") >= _list_limits.password_max_days

_list_decides("password_min_days") if _p("password_min_days") <= _list_limits.password_min_days

_account_ok(a, _, _) if a.system_account == true

_account_ok(a, field, name) if _num_state(name, a[field]) == "met"

# the CIS shape: every /etc/shadow entry
_shadow := object.get(input, ["user_group", "shadow_entries"], null)

_shadow_readable if {
	is_array(_shadow)
	count(_shadow) > 0
	every u in _shadow { is_boolean(u.has_password) }
}

_with_password := [u | some u in _shadow; u.has_password == true]

_shadow_state(_) := "invalid" if not _shadow_readable

_shadow_state(bad) := _state(count(bad) == 0) if _shadow_readable

readings contains _reading("IA-5.02", "user_group.shadow_entries", _shadow_state(bad), bad) if {
	_shadow != null
	is_number(_p("password_max_days"))
	bad := [u | some u in _with_password; not _account_ok(_numbered(u, "max_days"), "max_days", "password_max_days")]
}

readings contains _reading("IA-5.05", "user_group.shadow_entries", _warn_state(bad), {"pass_warn_age": _warn_age, "accounts": bad}) if {
	_shadow != null
	is_number(_p("password_warn_days"))
	bad := [u | some u in _with_password; not _account_ok(_numbered(u, "warn_days"), "warn_days", "password_warn_days")]
}

_warn_age := object.get(input, ["pam", "pass_warn_age"], null)

_warn_state(bad) := "invalid" if {
	not _shadow_readable
} else := "unmet" if {
	count(bad) > 0
} else := "invalid" if {
	_warn_age == null
} else := _num_state("password_warn_days", _field_num(_warn_age))

# the entry with one field read as a number, and without a claim to be a system account (the shape has no such field)
_numbered(u, field) := {field: _field_num(object.get(u, field, null))}

readings contains _reading("IA-5.06", "user_group.shadow_entries", _shadow_state(bad), bad) if {
	_shadow != null
	bad := [u | some u in _with_password; not _changed_in_the_past(u)]
}

# shadow(5): an empty last-change field turns password aging off, and the collector sends null for it. Such a password
# never expires, whatever the maximum age says, so null fails here. (CIS leaves the account out.)
_changed_in_the_past(u) if {
	n := _field_num(u.last_change)
	_whole(n)
	n <= time.now_ns() / 86400000000000
}

# ---- IA-5.17 and .18

readings contains _reading("IA-5.17", "pam.pwquality_conf_raw: dictcheck", _dict_state(v), "dictcheck") if {
	v := object.get(input, ["pam", "pwquality_conf_raw"], null)
	v != null
}

_dict_state(v) := "invalid" if {
	not _usable_text(v)
} else := _state(count([x | some x in _conf_values(v, "dictcheck"); not regex.match(`^0*[1-9][0-9]*$`, x)]) == 0)

readings contains _reading("IA-5.17", o.source, "unmet", o.value) if {
	some o in _pam_overrides("pam_pwquality.so", "dictcheck")
	o.value == 0
}

readings contains _reading("IA-5.18", "password_policy.enforce_for_root", _bool_state(v, true), v) if {
	v := object.get(input, ["password_policy", "enforce_for_root"], null)
	v != null
}

readings contains _reading("IA-5.18", "pam.pwquality_conf_raw: enforce_for_root", _conf_flag_state(v, "enforce_for_root"), "option line") if {
	v := object.get(input, ["pam", "pwquality_conf_raw"], null)
	v != null
}

# ---- IA-5.20 to .25: the PAM stacks

_stack_state(null, _) := "invalid"

_stack_state(lines, ok) := _state(ok) if is_array(lines)

readings contains _reading(check, s.source, _stack_state(s.lines, _calls_quality(s.lines)), _module_lines(s.lines, "pam_pwquality.so")) if {
	some check, file in {"IA-5.20": "password-auth", "IA-5.21": "system-auth"}
	some s in _pam_stacks[file]
}

_calls_quality(lines) := count(_pam_calls(lines, "password", "pam_pwquality.so")) > 0

# a check of both stacks has evidence only when both were sent
_both := ["system-auth", "password-auth"]

readings contains _reading(check, sprintf("pam_d or pam: %s", [file]), "invalid", "not collected") if {
	some check in ["IA-5.22", "IA-5.25"]
	collected := {f | some f in _both; count(_pam_stacks[f]) > 0}
	count(collected) > 0
	some file in _both
	not file in collected
}

readings contains _reading("IA-5.22", s.source, _stack_state(s.lines, _holds_all(s.lines, "pam_pwhistory.so")), _module_lines(s.lines, "pam_pwhistory.so")) if {
	some file in _both
	some s in _pam_stacks[file]
}

readings contains _reading("IA-5.25", s.source, _stack_state(s.lines, _holds_all(s.lines, "pam_unix.so")), _module_lines(s.lines, "pam_unix.so")) if {
	some file in _both
	some s in _pam_stacks[file]
}

readings contains _reading("IA-5.25", s.source, "unmet", l) if {
	some file in _both
	some s in _pam_stacks[file]
	some l in _pam_calls(s.lines, "password", "pam_unix.so")
	regex.match(`\sremember=`, l)
}

_holds_all(lines, module) := count([1 | _pam_all(lines, "password", module, `\suse_authtok(\s|$)`)]) > 0

readings contains _reading("IA-5.23", "pam.pwhistory_conf_raw: remember", r.state, r.observed) if {
	v := object.get(input, ["pam", "pwhistory_conf_raw"], null)
	v != null
	r := _conf_num("password_history", v, "remember")
}

readings contains _reading("IA-5.23", o.source, "unmet", o.value) if {
	some o in _pam_overrides("pam_pwhistory.so", "remember")
	_num_state("password_history", o.value) == "unmet"
}

readings contains _reading("IA-5.24", "pam.pwhistory_conf_raw: enforce_for_root", _conf_flag_state(v, "enforce_for_root"), "option line") if {
	v := object.get(input, ["pam", "pwhistory_conf_raw"], null)
	v != null
}

# ---- IA-5.26 to .32: hashes

readings contains _reading("IA-5.26", "login_defs.ENCRYPT_METHOD", _allowed_state("password_hash_methods", v), v) if {
	v := object.get(input, ["login_defs", "ENCRYPT_METHOD"], null)
	v != null
}

readings contains _reading("IA-5.26", "pam.encrypt_method", _allowed_state("password_hash_methods", v), v) if {
	v := object.get(input, ["pam", "encrypt_method"], null)
	v != null
}

_methods := {lower(m) | some m in _p("password_hash_methods")}

readings contains _reading(check, s.source, _stack_state(s.lines, _strong_unix(_pam_calls(s.lines, "password", "pam_unix.so"))), _module_lines(s.lines, "pam_unix.so")) if {
	some check, file in {"IA-5.27": "password-auth", "IA-5.28": "system-auth"}
	some s in _pam_stacks[file]
	count(_methods) > 0
}

readings contains _reading("IA-5.27", "pam.password_auth.pam_unix_password_lines", _unix_list_state(v), v) if {
	v := object.get(input, ["pam", "password_auth", "pam_unix_password_lines"], null)
	v != null
	count(_methods) > 0
}

_unix_list_state(v) := "invalid" if {
	not is_array(v)
} else := "invalid" if {
	some l in v
	not is_string(l)
} else := _state(_strong_unix(v))

# at least one line, and every line names a permitted scheme
_strong_unix(ls) := count(ls) > 0 if {
	every l in ls { count({t | some t in regex.split(`\s+`, lower(l))} & _methods) > 0 }
} else := false

# crypt(5) prefixes of the schemes a parameter can name
_prefixes := {"sha512": "$6$", "yescrypt": "$y$", "gost_yescrypt": "$gy$", "sha256": "$5$", "bcrypt": "$2b$"}

readings contains _reading("IA-5.29", "interactive_shadow_hashes", _hash_list_state(v), v) if {
	v := object.get(input, ["interactive_shadow_hashes"], null)
	v != null
	count(_methods) > 0
}

_hash_list_state(v) := "invalid" if {
	not is_array(v)
} else := "invalid" if {
	some h in v
	not _usable_text(_get(h, "hash"))
} else := _state(count([h | some h in v; not _hash_ok(_get(h, "hash"))]) == 0)

_hash_ok(h) if startswith(h, "!")

_hash_ok(h) if startswith(h, "*")

_hash_ok(h) if {
	some m in _methods
	startswith(h, _prefixes[m])
}

readings contains _reading(check, s.source, _stack_state(s.lines, _rounds_ok(s.lines)), _module_lines(s.lines, "pam_unix.so")) if {
	some check, file in {"IA-5.30": "password-auth", "IA-5.31": "system-auth"}
	some s in _pam_stacks[file]
	is_number(_p("password_hash_rounds"))
}

_rounds_ok(lines) := count([v | some v in _rounds(_pam_calls(lines, "password", "pam_unix.so"))]) > 0 if {
	every v in _rounds(lines) { _num_state("password_hash_rounds", v) == "met" }
} else := false

# every rounds= value; one that is not a number is null, and no number
_rounds(ls) := [_digits(m[1]) | some l in ls; some m in regex.find_all_string_submatch_n(`\srounds=(\S*)`, l, -1)]

_digits(s) := to_number(s) if regex.match(`^[1-9][0-9]*$`, s)

_digits(s) := null if not regex.match(`^[1-9][0-9]*$`, s)

readings contains _reading("IA-5.32", "libuser_conf.defaults.crypt_style", _allowed_state("password_hash_methods", v), v) if {
	input.packages.libuser == true
	v := object.get(input, ["libuser_conf", "defaults", "crypt_style"], null)
	v != null
}

readings contains _reading("IA-5.32", "packages.libuser", "invalid", v) if {
	v := object.get(input, ["packages", "libuser"], null)
	v != null
	not is_boolean(v)
}

# ---- IA-5.33 to .35

readings contains r if some r in _package_readings("IA-5.33", "vsftpd", false)

readings contains _reading("IA-5.34", "ssh_private_keys_without_passphrase", _empty_list_state(v), v) if {
	v := object.get(input, ["ssh_private_keys_without_passphrase"], null)
	v != null
}

_empty_list_state(v) := _state(count(v) == 0) if is_array(v)

_empty_list_state(v) := "invalid" if not is_array(v)

readings contains _reading("IA-5.35", "sssd.cache_credentials_values", _cache_state(v), {"cache_credentials": v, "offline_credentials_expiration": object.get(input, ["sssd", "offline_credentials_expiration"], null)}) if {
	v := object.get(input, ["sssd", "cache_credentials_values"], null)
	v != null
}

_cache_state(v) := "invalid" if {
	not is_array(v)
} else := "met" if {
	count([x | some x in v; lower(sprintf("%v", [x])) != "false"]) == 0
} else := _state(sprintf("%v", [object.get(input, ["sssd", "offline_credentials_expiration"], null)]) == "1")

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
