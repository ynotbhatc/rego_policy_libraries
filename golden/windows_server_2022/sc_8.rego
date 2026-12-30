# METADATA
# title: "AAC Golden Benchmark, Windows Server 2022 - SC-8: protection of data in transit"
# custom:
#   class: security
#   framework: golden_windows_server_2022
#   source: aac
#   domains: [windows]
#   coverage:
#     checks: 15
#     cited: 15
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package golden.windows_server_2022.sc_8

# SMB, LDAP, the domain secure channel and remote printing are signed or encrypted.
# This is the library's own benchmark: a pass here is not a STIG or a CIS result (docs/GOLDEN_BENCHMARK.md).
# Compared: DISA STIG for Windows Server 2022 V2R11 and CIS Windows Server 2022 Benchmark v5.1.0; golden defaults in
# golden/parameters/windows_server_2022/data.json. Settings of both CIS levels are checked.
#
# Input (the facts the library's STIG and CIS Windows Server 2022 modules read):
#   registry["<HKLM key>"]["<value name>"]             REG_DWORD: number; REG_SZ: text. Keys and names: `registry` in CHECKS
#   cis_profile.role or system_info.domain_role        member_server or domain_controller; member, standalone or domain_controller
#   parameters.<name>                                  optional overrides of the golden defaults

import rego.v1

CONTROL := "SC-8"

CHECKS := {
	"SC-8.01": {
		"title": "the secure channel is always signed or encrypted",
		"requirement": "RequireSignOrSeal is 1",
		"stig": ["WN22-SO-000060"],
		"cis": ["2.3.6.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters].RequireSignOrSeal"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters", "RequireSignOrSeal", "number", 1]],
	},
	"SC-8.02": {
		"title": "the secure channel is encrypted when the peer can",
		"requirement": "SealSecureChannel is 1",
		"stig": ["WN22-SO-000070"],
		"cis": ["2.3.6.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters].SealSecureChannel"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters", "SealSecureChannel", "number", 1]],
	},
	"SC-8.03": {
		"title": "the secure channel is signed when the peer can",
		"requirement": "SignSecureChannel is 1",
		"stig": ["WN22-SO-000080"],
		"cis": ["2.3.6.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters].SignSecureChannel"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters", "SignSecureChannel", "number", 1]],
	},
	"SC-8.04": {
		"title": "the secure channel uses a strong session key",
		"requirement": "RequireStrongKey is 1",
		"stig": ["WN22-SO-000110"],
		"cis": ["2.3.6.6"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters].RequireStrongKey"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters", "RequireStrongKey", "number", 1]],
	},
	"SC-8.05": {
		"title": "the SMB client always signs",
		"requirement": "RequireSecuritySignature is 1",
		"stig": ["WN22-SO-000160"],
		"cis": ["2.3.8.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters].RequireSecuritySignature"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters", "RequireSecuritySignature", "number", 1]],
	},
	"SC-8.06": {
		"title": "the SMB client signs when the server agrees",
		"requirement": "EnableSecuritySignature is 1",
		"stig": ["WN22-SO-000170"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters].EnableSecuritySignature"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters", "EnableSecuritySignature", "number", 1]],
	},
	"SC-8.07": {
		"title": "the SMB server always signs",
		"requirement": "RequireSecuritySignature is 1",
		"stig": ["WN22-SO-000190"],
		"cis": ["2.3.9.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters].RequireSecuritySignature"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters", "RequireSecuritySignature", "number", 1]],
	},
	"SC-8.08": {
		"title": "the SMB server signs when the client agrees",
		"requirement": "EnableSecuritySignature is 1",
		"stig": ["WN22-SO-000200"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters].EnableSecuritySignature"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters", "EnableSecuritySignature", "number", 1]],
	},
	"SC-8.09": {
		"title": "a domain controller requires signed LDAP",
		"requirement": "LDAPServerIntegrity is 2",
		"stig": ["WN22-DC-000320"],
		"cis": ["2.3.5.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters].LDAPServerIntegrity", "cis_profile.role or system_info.domain_role"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters", "LDAPServerIntegrity", "number", 2]],
		"role": "domain_controller",
	},
	"SC-8.10": {
		"title": "a domain controller binds LDAP to its TLS channel",
		"requirement": "LdapEnforceChannelBinding is 2",
		"stig": [],
		"cis": ["2.3.5.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters].LdapEnforceChannelBinding", "cis_profile.role or system_info.domain_role"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters", "LdapEnforceChannelBinding", "number", 2]],
		"role": "domain_controller",
	},
	"SC-8.11": {
		"title": "a domain controller lets no account use an unprotected secure channel",
		"requirement": "VulnerableChannelAllowList is not set",
		"stig": [],
		"cis": ["2.3.5.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters].VulnerableChannelAllowList", "cis_profile.role or system_info.domain_role"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters", "VulnerableChannelAllowList", "absent", ""]],
		"role": "domain_controller",
	},
	"SC-8.12": {
		"title": "the SMB server speaks only a recent version",
		"requirement": "MinSmb2Dialect at least {smb_min_dialect} (785 is SMB 3.1.1)",
		"stig": [],
		"cis": ["18.6.7.1"],
		"origin": "benchmark",
		"parameters": ["smb_min_dialect"],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer].MinSmb2Dialect"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer", "MinSmb2Dialect", "parameter", "smb_min_dialect"]],
	},
	"SC-8.13": {
		"title": "the SMB client requires encryption",
		"requirement": "RequireEncryption is 1",
		"stig": [],
		"cis": ["18.6.8.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation].RequireEncryption"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation", "RequireEncryption", "number", 1]],
	},
	"SC-8.14": {
		"title": "remote print calls are encrypted",
		"requirement": "RpcAuthnLevelPrivacyEnabled is 1",
		"stig": [],
		"cis": ["18.7.8"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print].RpcAuthnLevelPrivacyEnabled"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print", "RpcAuthnLevelPrivacyEnabled", "number", 1]],
	},
	"SC-8.15": {
		"title": "CredSSP refuses peers without the encryption oracle fix",
		"requirement": "AllowEncryptionOracle is 0",
		"stig": [],
		"cis": ["18.9.4.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\CredSSP\\Parameters].AllowEncryptionOracle"],
		"registry": [["HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\CredSSP\\Parameters", "AllowEncryptionOracle", "number", 0]],
	},
}

# STIG rules the spine puts on this control that no check covers, each with its reason
NOT_COVERED := {
	"WN22-00-000260": "Decided by a person, not from facts: it depends on what the data owner requires. The STIG module reads the result as input.attest.wn22_00_000260_met.",
}

not_applicable := _windows_not_applicable

# BEGIN golden block: windows (stamped by scripts/gen_golden_index.py; edit golden/blocks/windows.rego.tmpl)

# Windows facts, in the shape the library's STIG and CIS Windows modules read. A check names what it reads in its row:
#   registry        list of [key, value name, comparison, wanted]     input.registry
#   user_registry   the same, required in every loaded user profile   input.registry_users.<SID>
#   policy          [key, comparison, wanted]                         input.secedit.system_access
#   right           a privilege constant, held by SIDs; the row's first parameter lists them, and its kind says whether
#                   they are the only ones allowed or the ones required            input.secedit.privilege_rights
#   audit           a subcategory GUID; the row's first parameter lists the events required    input.audit_policy
#   role            domain_controller or member_server, when the check is for one role only
#   function        a name the row's first parameter lists; the check applies while the list holds it
#   feature         a Windows feature that must not be installed               input.windows_features
#   fact            [path in the input, comparison, wanted]; null is read as "not set"
#
# A key or a value name is matched without regard to case, as Windows does: the two modules spell some differently.
# A key that is not in the facts was not read, and the check has no answer. The collector sends {} for a key it looked up
# that holds none of the values: then a required value is not set and the check fails.
# Role: input.system_info.domain_role (STIG shape) or input.cis_profile.role (CIS shape). A check for one role has no
# answer until one of them is sent, and none when they disagree.

_registry_values[[lower(path), lower(name)]] contains {"source": sprintf("registry[%s].%s", [path, name]), "value": v} if {
	some path, values in input.registry
	some name, v in values
}

_registry_unreadable[lower(path)] contains {"source": sprintf("registry[%s]", [path]), "value": values} if {
	some path, values in input.registry
	not is_object(values)
}

# {check id: what the row's field names}, for the rows that have the field
_rows(field) := {id: v |
	some id, c in CHECKS
	v := object.get(c, field, null)
	v != null
}

_first_parameter(id) := object.get(CHECKS, [id, "parameters", 0], null)

_keys_read contains lower(path) if {
	some path, values in input.registry
	is_object(values)
}

_section_state(v) := "sent" if {
	is_object(v)
	count(v) > 0
} else := "not collected" if {
	v in {null, {}}
} else := "invalid"

_section(path) := object.get(input, path, null)

# ---- role

_role_facts["system_info.domain_role"] := v if {
	v := _section(["system_info", "domain_role"])
	v != null
}

_role_facts["cis_profile.role"] := v if {
	v := _section(["cis_profile", "role"])
	v != null
}

_role_named := {"domain_controller": "domain_controller", "member": "member_server", "standalone": "member_server", "member_server": "member_server"}

_role_of(v) := _role_named[v] if {
	is_string(v)
} else := "not readable"

_role := r if {
	roles := {_role_of(v) | some v in _role_facts}
	count(roles) == 1
	some r in roles
	r in {"domain_controller", "member_server"}
}

# the checks that apply whatever the role is, and those of the role the host has
_judged := (object.keys(CHECKS) - object.keys(_rows("role"))) | {id | some id, role in _rows("role"); role == _role}

readings contains _reading(id, "system_info.domain_role, cis_profile.role", "invalid", _role_facts) if {
	some id, _ in _rows("role")
	not _role
	_facts_supplied
}

# the host has the other role, or the adopting organisation took the function out of the list
_windows_not_applicable contains id if {
	some id, role in _rows("role")
	role != _role
}

_windows_not_applicable contains id if {
	some id, name in _rows("function")
	count({name} - {f | some f in _p(_first_parameter(id))}) == 1
}

# ---- registry

readings contains _reading(id, "registry", "invalid", type_name(input.registry)) if {
	some id, _ in _rows("registry")
	_section_state(_section(["registry"])) == "invalid"
}

readings contains r if {
	_section_state(_section(["registry"])) == "sent"
	some id, settings in _rows("registry")
	id in _judged
	some s in settings
	some r in _registry_readings(id, CHECKS[id], s)
}

_registry_readings(id, c, s) := (_present | _unreadable) | {_missing_reading(id, c, s) | count(_present | _unreadable) == 0} if {
	key := lower(s[0])
	_present := {_reading(id, row.source, _setting_state(s[2], s[3], row.value), row.value) | some row in _registry_values[[key, lower(s[1])]]}
	_unreadable := {_reading(id, row.source, "invalid", row.value) | some row in _registry_unreadable[key]}
}

# the registry was read and the value is not in it. The collector leaves out a value that does not exist, and a key it could
# not open: without the key nothing shows that it was read, whatever the check asks of the value. When the key is there, a
# value that must be absent is met, and a check of several values fails at once: `unset` would give way to another value
# that is met.
_missing_reading(id, c, s) := _reading(id, sprintf("registry[%s].%s", [s[0], s[1]]), _missing_state(c, s), _missing_seen(s))

_missing_seen(s) := "the value is not in the key" if {
	lower(s[0]) in _keys_read
} else := "the key is not in the facts"

_missing_state(c, s) := "met" if {
	lower(s[0]) in _keys_read
	s[2] == "absent"
} else := "unmet" if {
	lower(s[0]) in _keys_read
	count(c.registry) > 1
} else := "unset" if {
	lower(s[0]) in _keys_read
} else := "invalid"

# comparisons. A REG_DWORD arrives as a JSON number and a REG_SZ as text, also when it holds a number; the wrong type
# is a fault of the collection and leaves the check without an answer.
_setting_state("number", want, v) := "invalid" if {
	not is_number(v)
} else := _state(v == want)

_setting_state("one_of", want, v) := "invalid" if {
	not is_number(v)
} else := _state(v in {x | some x in want})

_setting_state("parameter", name, v) := _num_state(name, v)

_setting_state("digits", want, v) := "invalid" if {
	not _digits(v)
} else := _state(to_number(trim_space(v)) == want)

_setting_state("text", want, v) := "invalid" if {
	not is_string(v)
} else := _state(lower(trim_space(v)) == lower(want))

_setting_state("any text", _, v) := "invalid" if {
	not is_string(v)
} else := _state(trim_space(v) != "")

_setting_state("absent", _, v) := "invalid" if {
	v == null
} else := _state(v in {"", []})

_digits(v) if {
	is_string(v)
	regex.match(`^\s*[0-9]+\s*$`, v)
}

# ---- user profiles: each loaded one must comply. Every hive is a user's, whatever the form of its SID (a Microsoft Entra ID
# account is S-1-12-1-...), except the default one, the service accounts (S-1-5-18, -19, -20), the virtual accounts of
# services (S-1-5-80-...) and IIS application pools (S-1-5-82-...), and the _Classes hives.

_user_hives := {sid: hive |
	some sid, hive in input.registry_users
	regex.match(`^(\.default|s-1-5-(18|19|20)|s-1-5-(80|82)-.*|.*_classes)$`, lower(sid)) == false
}

readings contains _reading(id, "registry_users", "invalid", type_name(input.registry_users)) if {
	some id, _ in _rows("user_registry")
	_section_state(_section(["registry_users"])) == "invalid"
}

readings contains _reading(id, sprintf("registry_users[%s][%s].%s", [sid, s[0], s[1]]), _user_state(hive, s), _user_value(hive, s)) if {
	some id, settings in _rows("user_registry")
	some s in settings
	some sid, hive in _user_hives
}

_user_values(hive, s) := [v |
	some path, values in hive
	lower(path) == lower(s[0])
	some name, v in values
	lower(name) == lower(s[1])
]

_user_unreadable(hive, _) if not is_object(hive)

_user_unreadable(hive, s) if {
	some path, values in hive
	lower(path) == lower(s[0])
	not is_object(values)
}

# the profile holds the key, with or without the value
_user_key_read(hive, s) if {
	some path, _ in hive
	lower(path) == lower(s[0])
}

_user_state(hive, s) := "invalid" if {
	_user_unreadable(hive, s)
} else := "invalid" if {
	not _user_key_read(hive, s)
} else := "unmet" if {
	count(_user_values(hive, s)) == 0
} else := "unmet" if {
	some v in _user_values(hive, s)
	_setting_state(s[2], s[3], v) == "unmet"
} else := "invalid" if {
	some v in _user_values(hive, s)
	_setting_state(s[2], s[3], v) == "invalid"
} else := "met"

_user_value(hive, s) := "not readable" if {
	_user_unreadable(hive, s)
} else := "the key is not in the facts" if {
	not _user_key_read(hive, s)
} else := "not set" if {
	count(_user_values(hive, s)) == 0
} else := _user_values(hive, s)

# ---- account policy (secedit)

readings contains _reading(id, "secedit.system_access", "invalid", "not an object") if {
	some id, _ in _rows("policy")
	_section_state(_section(["secedit", "system_access"])) == "invalid"
}

readings contains _reading(id, sprintf("secedit.system_access.%s", [policy[0]]), state, v) if {
	_section_state(_section(["secedit", "system_access"])) == "sent"
	some id, policy in _rows("policy")
	some k, v in input.secedit.system_access
	k == policy[0]
	state := _setting_state(policy[1], policy[2], v)
}

readings contains _reading(id, sprintf("secedit.system_access.%s", [policy[0]]), "unset", null) if {
	_section_state(_section(["secedit", "system_access"])) == "sent"
	some id, policy in _rows("policy")
	count({policy[0]} - object.keys(input.secedit.system_access)) == 1
}

# ---- user rights (secedit): a right nobody holds is left out of the export, so an absent one is an empty list

readings contains _reading(id, "secedit.privilege_rights", "invalid", "not an object") if {
	some id, _ in _rows("right")
	_section_state(_section(["secedit", "privilege_rights"])) == "invalid"
}

readings contains _reading(id, sprintf("secedit.privilege_rights.%s", [right]), _right_state(parameters[_first_parameter(id)], v), v) if {
	_section_state(_section(["secedit", "privilege_rights"])) == "sent"
	some id, right in _rows("right")
	id in _judged
	some v in _holders_sent(right)
}

# what the facts say of a right, under any spelling of its name; an empty list when it is not there
_holders_sent(right) := found if {
	found := [v | some name, v in input.secedit.privilege_rights; lower(name) == lower(right)]
	count(found) > 0
} else := [[]]

_right_state(p, v) := "invalid" if {
	not _sid_list(v)
} else := _state(count(_sids(v) - _sids(p.value)) == 0) if {
	p.kind == "allowed"
} else := _state(count(_sids(p.value) - _sids(v)) == 0)

_sid_list(v) if {
	is_array(v)
	every s in v { is_string(s) }
}

_sids(v) := {upper(trim_left(trim_space(s), "*")) | some s in v}

# ---- advanced audit policy: 0 none, 1 success, 2 failure, 3 both

readings contains _reading(id, "audit_policy", "invalid", type_name(input.audit_policy)) if {
	some id, _ in _rows("audit")
	_section_state(_section(["audit_policy"])) == "invalid"
}

# a subcategory that is not in the facts gives no reading: the collector leaves out one it could not tell apart
readings contains _reading(id, sprintf("audit_policy[%s]", [guid]), _audit_state(_p(_first_parameter(id)), v), v) if {
	_section_state(_section(["audit_policy"])) == "sent"
	some id, audit in _rows("audit")
	id in _judged
	some guid, v in input.audit_policy
	lower(guid) == audit
}

_audit_events := {0: set(), 1: {"success"}, 2: {"failure"}, 3: {"success", "failure"}}

_audit_state(want, v) := "invalid" if {
	not v in object.keys(_audit_events)
} else := _state(count({lower(trim_space(e)) | some e in want} - _audit_events[v]) == 0)

# ---- Windows features: "Absent" is a name the host's Windows does not know

readings contains _reading(id, "windows_features", "invalid", type_name(input.windows_features)) if {
	some id, _ in _rows("feature")
	_section_state(_section(["windows_features"])) == "invalid"
}

readings contains _reading(id, sprintf("windows_features.%s", [name]), _feature_state(v), v) if {
	_section_state(_section(["windows_features"])) == "sent"
	some id, name in _rows("feature")
	v := input.windows_features[name]
}

_feature_state(v) := "unmet" if {
	v == "Installed"
} else := "met" if {
	v in {"Available", "Removed", "Absent"}
} else := "invalid"

# ---- one value at a path of its own

readings contains _reading(id, concat(".", fact[0]), _fact_state(fact, v), v) if {
	some id, fact in _rows("fact")
	id in _judged
	v := object.get(input, fact[0], _not_sent)
	v != _not_sent
}

_not_sent := {"golden": "not sent"}

_fact_state(_, v) := "unset" if v == null

_fact_state(fact, v) := _setting_state(fact[1], fact[2], v) if v != null

# END golden block: windows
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

# ---- parameters: data.golden.parameters.windows_server_2022 holds the golden defaults, input.parameters.<name> replaces one

default _specs := {}

_specs := data.golden.parameters.windows_server_2022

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
} else := "evidence missing — golden parameters not loaded (data.golden.parameters.windows_server_2022)" if {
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
	"platform": "windows_server_2022",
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
