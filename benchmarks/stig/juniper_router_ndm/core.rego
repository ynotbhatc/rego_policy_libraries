# METADATA
# title: "DISA STIG — Juniper Router NDM Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_juniper_router_ndm
#   source: disa
#   domains: [network]
#   coverage:
#     checks: 49
#     cited: 49
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.juniper_router_ndm.core

# DISA STIG — Juniper Router NDM Security Technical Implementation Guide
# V3R2 | Release: 2 Benchmark Date: 30 Jan 2025
# 49 rules — every rule in the catalog (7 CAT I): 38 machine-checked,
# 6 machine-checked plus an attestation, 5 attestation-only (DISA's check is a
# documentation, interview or procedure review). IDs/severities/titles verified against the
# DISA XCCDF catalog (tools/stig_generators/gen_juniper.py; regenerate, don't hand-edit).
# FAIL-CLOSED: a rule whose evidence is absent is Open with detail
# "<STIG-ID>: evidence missing — <field> not collected"; attestations are Open until
# input.attest.<key> is true. Input contract (gen_juniper.py docstring):
#   Juniper input contract (one evaluation per device):
#     input.config                 : the Junos configuration tree as JSON — the object under "configuration" — with
#                                    configuration groups resolved: NETCONF <get-configuration inherit="inherit"
#                                    format="json"> (junipernetworks.junos.junos_rpc), or on the CLI
#                                    `show configuration | display inheritance no-comments | display json`. The
#                                    result holds no apply-groups. Where one is still there, a rule that passes
#                                    when a setting is absent stays Open if an applied group says anything about
#                                    what it reads, and names the group; the other rules read the tree as it is.
#                                    NOT readable: the output of `set system export-format json verbose` (every
#                                    object a list, values under "data"); every rule stays Open. Fetch it again
#                                    with `set system export-format json ietf`, the default from Junos 16.1.
#                                    Named lists are arrays of {"name": ...}; presence flags are [null]; integers
#                                    may be numbers or decimal strings (converted, never defaulted). Elements
#                                    marked "@": {"inactive": true} (or "@<leaf>": {"inactive": true}) do not count.
#     input.collection_status.config : "ok" when the WHOLE tree was fetched (not one hierarchy)
#     input.declared.<key>         : site facts the configuration cannot reveal (named per rule in the module):
#                                    aaa_broker_assigns_authorization (bool), max_concurrent_management_sessions
#                                    (number documented in the SSP), ntp_fips_auth_unsupported (bool),
#                                    management_interfaces (list of interface names), and the per-STIG keys listed
#                                    in each module header
#     input.attest.<key>           : organizational attestations (see each rule)
#   Router NDM declared facts: ntp_fips_auth_unsupported (not used: md5 keys are accepted by this STIG)
# FEATURE-ABSENT NOT_APPLICABLE (the library's reading; DISA's text for these rules states no N/A
# clause for the absent feature, though some carry DISA's DoDIN-backbone clause, which still decides
# first): a control is not evidenced by the absence of the feature it governs, so where the
# feature, protocol or role is absent the rule is Not_Applicable, not Not_a_Finding. This needs a
# whole-tree fetch (collection_status.config == "ok") of a real Junos tree and, where scope is
# declared, a present, correctly typed declaration; otherwise the rule stays Open. Rules:
#   JUNI-ND-001120 (SNMP), JUNI-ND-001130 (SNMP)

import rego.v1

# ── shared helpers ─────────────────────────────────────────────────────────────────────────────
# evidence present: the value exists at the path (an explicit null counts as not collected)
_collected(path) if object.get(input, path, null) != null

# ── readability of input.config: one document-level gate. Every status below depends on it, so an unreadable
# configuration leaves no rule Not_a_Finding or Not_Applicable, absence rules and Not_Applicable clauses included.
# _read_shapes states what IS readable: for every path the rules of this module read, the kinds of value their readers
# handle. Anything else at such a path makes the configuration unreadable; a path no rule reads does not matter. The table
# is derived from the rules below at generation (tools/stig_generators/gen_juniper_shapes.py), not kept by hand.
# Both documented forms are readable: `show configuration | display json` ([null] for a statement without a value, "@"
# attributes) and the simplified object form (true or {} for a statement without a value).
_config_readable if {
	is_object(input.config)
	count(_unreadable_paths) == 0
}

# a config that is present but is not an object (a string, a list) is itself unreadable; an absent or null config is
# "evidence missing" in every rule
_unreadable_paths contains "config" if {
	c := object.get(input, "config", null)
	c != null
	not is_object(c)
}

_unreadable_paths contains _cfg_path(p) if {
	some [p, pattern, x] in _read_values
	not _readable_at(pattern, x)
}

# Every value at a path the rules read, as [path, pattern, value]: found by going down from the configuration one level at
# a time (_level_1, _level_2 ...), only where _read_shapes has the next step. A pattern is the steps joined with "/", with
# 0 for any entry of a list and "*" for any key.
_level_1 := [[[key], key, v] |
	is_object(input.config)
	some key, v in input.config
	_read_shapes[key]
]

_below(level) := array.concat(
	array.concat(
		[[array.concat(p, [key]), pattern, v] |
			some [p, parent, x] in level
			is_object(x)
			some key, v in x
			pattern := concat("/", [parent, key])
			_read_shapes[pattern]
		],
		[[array.concat(p, [i]), pattern, v] |
			some [p, parent, x] in level
			is_array(x)
			x != [null]
			pattern := concat("/", [parent, "0"])
			_read_shapes[pattern]
			some i, v in x
		],
	),
	[[array.concat(p, [key]), pattern, v] |
		some [p, parent, x] in level
		some step, except in _any_key_steps[parent]
		is_object(x)
		some key, v in x
		not startswith(key, "@")
		not key in except
		pattern := concat("/", [parent, step])
	],
)

# the usual case first: a value of a kind the rules read, with its identifier where they need one
_readable_at(pattern, x) if {
	not x in _special_values
	type_name(x) in _read_shapes[pattern]
	not _unnamed(pattern, x)
	not _empty_row(pattern, x)
}

_readable_at(pattern, x) if _special_kinds[json.marshal(x)] in _read_shapes[pattern]

# Values whose type does not say what they are: [null] is Junos' statement without a value, {} and [] hold nothing, and the
# simplified form writes a statement without a value as true. Null, false and "" are never readable.
_special_values := {null, false, true, "", [null], [], {}}

_special_kinds := {"[null]": "flag", "[]": "empty array", "{}": "empty object", "true": "true"}

# an entry the rules find by its identifier (name; list_name or address where the rules read those) must carry one
_unnamed(pattern, x) if {
	ids := _entry_identifiers[pattern]
	is_object(x)
	count([k | some k in ids; _ident_ok(object.get(x, k, null))]) == 0
}

# an entry of a list says something besides its "@" attributes
_empty_row(pattern, x) if {
	object.keys(x) == {"@"}
	endswith(pattern, "/0")
}

# a key of digits only is no Junos statement (a YANG identifier begins with a letter or "_", RFC 7950 section 6.2): an
# object keyed "0", "1" ... is a list or a value written as an object, which no rule reads as what it stands for
_unreadable_paths contains _cfg_path(array.concat(p, [k])) if {
	some [p, _, x] in _read_containers
	is_object(x)
	some k in object.keys(x)
	regex.match(`^[0-9]+$`, k)
}

_ident_ok(v) if {
	is_string(v)
	v != ""
}

_ident_ok(v) if is_number(v)

# Junos attribute objects ("@" inside a container, "@<leaf>" beside a leaf) are not configuration, but what they say about
# activation decides whether a statement counts, so at a path the rules read it must be readable: `inactive` a boolean,
# `active` true. A list of values has one entry per value ("@key": [null, {"comment": "..."}]); the
# rules read such a list whole, so one switched-off value leaves it unreadable for them.
_unreadable_paths contains _cfg_path(array.concat(p, [k])) if {
	some [p, pattern, x] in _read_containers
	is_object(x)
	some k, v in x
	startswith(k, "@")
	some marked in _marked(pattern, k)
	not _attribute_ok(marked, k, v)
}

_read_containers := array.concat([[[], "", input.config]], _read_values)

# the pattern of the statement an attribute object belongs to
_marked(pattern, "@") := {pattern} if pattern != ""

_marked("", k) := {key | key := substring(k, 1, -1); _read_shapes[key]} if k != "@"

_marked(pattern, k) := {x |
	some step in _steps_for(pattern, substring(k, 1, -1))
	x := concat("/", [pattern, step])
	_read_shapes[x]
} if {
	k != "@"
	pattern != ""
}

_steps_for(pattern, key) := {key} | {step | some step, except in _any_key_steps[pattern]; not key in except}

_attribute_ok(_, _, v) if _markers_ok(v)

_attribute_ok(pattern, k, v) if {
	k != "@"
	"array" in _read_shapes[pattern]
	is_array(v)
	every e in v { _value_marker_ok(e) }
}

_markers_ok(v) if {
	is_object(v)
	is_boolean(object.get(v, "inactive", false))
	every k, w in v { _marker_readable(k, w) }
}

# a marker can carry a module prefix ("junos-configuration-metadata:active"): `active` is true in any form, and a prefixed
# `inactive: true` is not the form the rules know, so it leaves the configuration unreadable
_marker_readable(k, _) if not regex.match(`(^|:)(active|inactive)$`, k)

_marker_readable(k, w) if {
	regex.match(`(^|:)active$`, k)
	w == true
}

_marker_readable("inactive", w) if is_boolean(w)

_marker_readable(k, w) if {
	endswith(k, ":inactive")
	w == false
}

_value_marker_ok(e) if e == null

_value_marker_ok(e) if {
	_markers_ok(e)
	object.get(e, "inactive", false) == false
}

_cfg_path(p) := concat(".", [sprintf("%v", [s]) | some s in p])

# derived from the rules of this module: path -> the kinds of value its readers handle
_read_shapes := {
	"firewall": {"empty object", "flag", "object"},
	"firewall/family": {"empty object", "flag", "object"},
	"firewall/family/inet": {"empty object", "flag", "object"},
	"firewall/family/inet/filter": {"empty array", "array"},
	"firewall/family/inet/filter/0": {"object"},
	"firewall/family/inet/filter/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term": {"empty array", "array"},
	"firewall/family/inet/filter/0/term/0": {"object"},
	"firewall/family/inet/filter/0/term/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/then": {"empty object", "flag", "object"},
	"firewall/family/inet/filter/0/term/0/then/policer": {"string"},
	"firewall/filter": {"empty array", "array"},
	"firewall/filter/0": {"object"},
	"firewall/filter/0/name": {"number", "string"},
	"firewall/filter/0/term": {"empty array", "array"},
	"firewall/filter/0/term/0": {"object"},
	"firewall/filter/0/term/0/name": {"number", "string"},
	"firewall/filter/0/term/0/then": {"empty object", "flag", "object"},
	"firewall/filter/0/term/0/then/policer": {"string"},
	"firewall/policer": {"empty array", "array"},
	"firewall/policer/0": {"object"},
	"firewall/policer/0/name": {"number", "string"},
	"interfaces": {"empty object", "flag", "object"},
	"interfaces/interface": {"empty array", "array"},
	"interfaces/interface/0": {"object"},
	"interfaces/interface/0/name": {"number", "string"},
	"interfaces/interface/0/unit": {"empty array", "array"},
	"interfaces/interface/0/unit/0": {"object"},
	"interfaces/interface/0/unit/0/name": {"number", "string"},
	"interfaces/interface/0/unit/0/family": {"empty object", "flag", "object"},
	"interfaces/interface/0/unit/0/family/inet": {"empty object", "flag", "object"},
	"interfaces/interface/0/unit/0/family/inet/filter": {"empty object", "flag", "object"},
	"interfaces/interface/0/unit/0/family/inet/filter/input": {"empty object", "flag", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet/filter/input/filter-name": {"string"},
	"interfaces/interface/0/unit/0/family/inet/filter/input-list": {"empty array", "array", "string"},
	"interfaces/interface/0/unit/0/family/inet/filter/input-list/0": {"string"},
	"security": {"empty object", "flag", "object"},
	"security/pki": {"empty object", "flag", "object"},
	"security/pki/ca-profile": {"empty array", "array"},
	"security/pki/ca-profile/0": {"object"},
	"security/pki/ca-profile/0/name": {"number", "string"},
	"snmp": {"empty object", "flag", "object", "string"},
	"snmp/community": {"empty array", "array"},
	"snmp/community/0": {"object"},
	"snmp/community/0/name": {"number", "string"},
	"snmp/trap-group": {"empty array", "array"},
	"snmp/trap-group/0": {"object"},
	"snmp/trap-group/0/name": {"number", "string"},
	"snmp/v3": {"empty object", "flag", "object"},
	"snmp/v3/target-parameters": {"empty array", "array"},
	"snmp/v3/target-parameters/0": {"object"},
	"snmp/v3/target-parameters/0/name": {"number", "string"},
	"snmp/v3/target-parameters/0/parameters": {"empty object", "flag", "object"},
	"snmp/v3/target-parameters/0/parameters/message-processing-model": {"string"},
	"snmp/v3/target-parameters/0/parameters/security-level": {"string"},
	"snmp/v3/usm": {"empty object", "flag", "object"},
	"snmp/v3/usm/local-engine": {"empty object", "flag", "object"},
	"snmp/v3/usm/local-engine/user": {"empty array", "array"},
	"snmp/v3/usm/local-engine/user/0": {"object"},
	"snmp/v3/usm/local-engine/user/0/name": {"number", "string"},
	"snmp/v3/usm/local-engine/user/0/authentication-md5/0": {"number", "object", "string"},
	"snmp/v3/usm/local-engine/user/0/authentication-md5": {"empty object", "flag", "object", "true"},
	"snmp/v3/usm/local-engine/user/0/authentication-none/0": {"number", "object", "string"},
	"snmp/v3/usm/local-engine/user/0/authentication-none": {"empty object", "flag", "true"},
	"snmp/v3/usm/local-engine/user/0/authentication-sha/0": {"number", "object", "string"},
	"snmp/v3/usm/local-engine/user/0/authentication-sha": {"empty object", "flag", "object", "true"},
	"snmp/v3/usm/local-engine/user/0/authentication-sha224/0": {"number", "object", "string"},
	"snmp/v3/usm/local-engine/user/0/authentication-sha224": {"empty object", "flag", "object", "true"},
	"snmp/v3/usm/local-engine/user/0/authentication-sha256/0": {"number", "object", "string"},
	"snmp/v3/usm/local-engine/user/0/authentication-sha256": {"empty object", "flag", "object", "true"},
	"snmp/v3/usm/local-engine/user/0/authentication-sha384/0": {"number", "object", "string"},
	"snmp/v3/usm/local-engine/user/0/authentication-sha384": {"empty object", "flag", "object", "true"},
	"snmp/v3/usm/local-engine/user/0/authentication-sha512/0": {"number", "object", "string"},
	"snmp/v3/usm/local-engine/user/0/authentication-sha512": {"empty object", "flag", "object", "true"},
	"snmp/v3/usm/local-engine/user/0/privacy-aes128/0": {"number", "object", "string"},
	"snmp/v3/usm/local-engine/user/0/privacy-aes128": {"empty object", "flag", "object", "true"},
	"system": {"empty object", "flag", "object"},
	"system/archival": {"empty object", "flag", "object"},
	"system/archival/configuration": {"empty object", "flag", "object"},
	"system/archival/configuration/archive-sites": {"empty array", "array"},
	"system/archival/configuration/archive-sites/0": {"object"},
	"system/archival/configuration/archive-sites/0/name": {"number", "string"},
	"system/archival/configuration/transfer-on-commit": {"empty object", "flag", "true"},
	"system/authentication-order": {"empty array", "array", "string"},
	"system/authentication-order/0": {"string"},
	"system/login": {"empty object", "flag", "object"},
	"system/login/class": {"empty array", "array"},
	"system/login/class/0": {"object"},
	"system/login/class/0/idle-timeout": {"number", "string"},
	"system/login/class/0/name": {"number", "string"},
	"system/login/message": {"string"},
	"system/login/password": {"empty object", "flag", "object"},
	"system/login/password/minimum-length": {"number", "string"},
	"system/login/password/minimum-lower-cases": {"number", "string"},
	"system/login/password/minimum-numerics": {"number", "string"},
	"system/login/password/minimum-punctuations": {"number", "string"},
	"system/login/password/minimum-upper-cases": {"number", "string"},
	"system/login/retry-options": {"empty object", "flag", "object"},
	"system/login/retry-options/lockout-period": {"number", "string"},
	"system/login/retry-options/tries-before-disconnect": {"number", "string"},
	"system/login/user": {"empty array", "array"},
	"system/login/user/0": {"object"},
	"system/login/user/0/name": {"number", "string"},
	"system/login/user/0/authentication/0": {"number", "object", "string"},
	"system/login/user/0/authentication": {"empty object", "flag", "object", "true"},
	"system/login/user/0/class": {"string"},
	"system/master-password/0": {"number", "object", "string"},
	"system/master-password": {"empty object", "flag", "object", "true"},
	"system/ntp": {"empty object", "flag", "object"},
	"system/ntp/authentication-key": {"empty array", "array"},
	"system/ntp/authentication-key/0": {"object"},
	"system/ntp/authentication-key/0/name": {"number", "string"},
	"system/ntp/authentication-key/0/type": {"string"},
	"system/ntp/server": {"empty array", "array"},
	"system/ntp/server/0": {"object"},
	"system/ntp/server/0/key": {"number", "string"},
	"system/ntp/server/0/name": {"number", "string"},
	"system/ntp/trusted-key": {"empty array", "array"},
	"system/ntp/trusted-key/0": {"number", "string"},
	"system/radius-server": {"empty array", "array"},
	"system/radius-server/0": {"object"},
	"system/radius-server/0/name": {"number", "string"},
	"system/services": {"empty object", "flag", "object"},
	"system/services/finger/0": {"number", "object", "string"},
	"system/services/finger": {"empty object", "flag", "object", "true"},
	"system/services/ssh": {"empty object", "flag", "object"},
	"system/services/ssh/ciphers": {"empty array", "array", "string"},
	"system/services/ssh/ciphers/0": {"string"},
	"system/services/ssh/connection-limit": {"number", "string"},
	"system/services/ssh/macs": {"empty array", "array", "string"},
	"system/services/ssh/macs/0": {"string"},
	"system/services/ssh/protocol-version": {"empty array", "array", "string"},
	"system/services/ssh/protocol-version/0": {"string"},
	"system/services/telnet/0": {"number", "object", "string"},
	"system/services/telnet": {"empty object", "flag", "object", "true"},
	"system/services/xnm-clear-text/0": {"number", "object", "string"},
	"system/services/xnm-clear-text": {"empty object", "flag", "object", "true"},
	"system/syslog": {"empty object", "flag", "object"},
	"system/syslog/archive": {"empty object", "flag", "object"},
	"system/syslog/archive/files": {"number", "string"},
	"system/syslog/archive/size": {"number", "string"},
	"system/syslog/file": {"empty array", "array"},
	"system/syslog/file/0": {"object"},
	"system/syslog/file/0/name": {"number", "string"},
	"system/syslog/file/0/archive": {"empty object", "flag", "object"},
	"system/syslog/file/0/archive/files": {"number", "string"},
	"system/syslog/file/0/archive/size": {"number", "string"},
	"system/syslog/file/0/contents": {"empty array", "array"},
	"system/syslog/file/0/contents/0": {"object"},
	"system/syslog/file/0/contents/0/any": {"empty object", "flag", "true"},
	"system/syslog/file/0/contents/0/info": {"empty object", "flag", "true"},
	"system/syslog/file/0/contents/0/name": {"number", "string"},
	"system/syslog/host": {"empty array", "array"},
	"system/syslog/host/0": {"object"},
	"system/syslog/host/0/contents": {"empty array", "array"},
	"system/syslog/host/0/contents/0": {"object"},
	"system/syslog/host/0/contents/0/alert": {"empty object", "flag", "true"},
	"system/syslog/host/0/contents/0/any": {"empty object", "flag", "true"},
	"system/syslog/host/0/contents/0/critical": {"empty object", "flag", "true"},
	"system/syslog/host/0/contents/0/emergency": {"empty object", "flag", "true"},
	"system/syslog/host/0/contents/0/error": {"empty object", "flag", "true"},
	"system/syslog/host/0/contents/0/info": {"empty object", "flag", "true"},
	"system/syslog/host/0/contents/0/name": {"number", "string"},
	"system/syslog/host/0/contents/0/notice": {"empty object", "flag", "true"},
	"system/syslog/host/0/contents/0/warning": {"empty object", "flag", "true"},
	"system/syslog/host/0/name": {"number", "string"},
	"system/tacplus-server": {"empty array", "array"},
	"system/tacplus-server/0": {"object"},
	"system/tacplus-server/0/name": {"number", "string"},
	"system/time-zone": {"string"},
}

# entries that the rules find by an identifier: path -> the keys that can carry it
_entry_identifiers := {
	"firewall/family/inet/filter/0": ["name"],
	"firewall/filter/0": ["name"],
	"firewall/policer/0": ["name"],
	"interfaces/interface/0": ["name"],
	"system/login/class/0": ["name"],
	"system/ntp/authentication-key/0": ["name"],
	"system/ntp/server/0": ["name"],
	"system/radius-server/0": ["name"],
	"system/syslog/file/0/contents/0": ["name"],
	"system/syslog/host/0": ["name"],
	"system/syslog/host/0/contents/0": ["name"],
	"system/tacplus-server/0": ["name"],
}

# objects the rules read under every key: pattern -> {step: the keys it leaves out}
_any_key_steps := {}

_level_2 := _below(_level_1)

_level_3 := _below(_level_2)

_level_4 := _below(_level_3)

_level_5 := _below(_level_4)

_level_6 := _below(_level_5)

_level_7 := _below(_level_6)

_level_8 := _below(_level_7)

_level_9 := _below(_level_8)

_level_10 := _below(_level_9)

_read_values := [x | some level in [_level_1, _level_2, _level_3, _level_4, _level_5, _level_6, _level_7, _level_8, _level_9, _level_10]; some x in level]

_cfg := input.config if is_object(input.config)

# the collector fetched the whole configuration tree (needed wherever absence is what passes)
# (and a real Junos tree: an empty or deactivated system stanza is not evidence that anything is absent)
_full if {
	input.collection_status.config == "ok"
	_has_statement(_at(["system"]))
}

# ── configuration groups ─────────────────────────────────────────────────────────────────────────
# With inheritance resolved (<get-configuration inherit="inherit">) Junos puts the statements of applied groups where they take
# effect, and the output holds no groups, apply-groups or apply-groups-except. A tree that still holds an apply-groups is
# not resolved: what its groups say stands where no rule looks. Whether a group changes what a rule reads is not worked out
# here (wildcards, exceptions and order decide that on the device). A rule that absence can help stays Open when an applied
# group says anything at, above or below a path the rule reads, and names the group; the other rules do not depend on it.
# Read in favour of the group: it counts wherever it is applied, <...> stands for any entry, and a group without a
# definition in the tree, or a name that cannot be read, says anything.
_hidden_in_groups(reads) := {name |
	some [name, said] in _said_by_groups
	some read in reads
	_overlap(said, read)
} | _hidden_by_ranges(reads)

_overlap(said, read) if startswith(_below_path(said), _below_path(read))

_overlap(said, read) if startswith(_below_path(read), _below_path(said))

_below_path("") := ""

_below_path(p) := concat("", [p, "/"]) if p != ""

_groups_applied := {name |
	contains(json.marshal(_cfg), `"apply-groups"`)
	walk(_cfg, [_, x])
	is_object(x)
	"apply-groups" in object.keys(x)
	not _inactive_step(x, [], "apply-groups")
	some name in _names_applied(x["apply-groups"])
}

_names_applied(v) := {v} if is_string(v)

_names_applied(v) := {n | some e in v; n := _applied_name(e)} if {
	is_array(v)
	count(v) > 0
}

_names_applied([]) := {"(unreadable)"}

_names_applied(v) := {"(unreadable)"} if {
	not is_string(v)
	not is_array(v)
}

_applied_name(e) := e if is_string(e)

_applied_name(e) := "(unreadable)" if not is_string(e)

_group_definitions(name) := [g |
	some g in _cfg.groups
	_may_be(name, g)
]

_may_be(name, g) if g.name == name

_may_be(name, _) if startswith(name, "$") # ${node}, ${re}: which group it is, only the device knows

# [group, path]: every value, container without an active statement and list entry of an applied group that is not deactivated there
_said_by_groups contains [name, concat("/", _group_steps(p))] if {
	some name in _groups_applied
	some g in _group_definitions(name)
	walk(g, [p, v])
	_says_something(p, v)
	not _switched_off(g, p)
}

# a range in a group speaks of the interfaces it names
_said_by_groups contains [name, "interfaces/interface"] if {
	some name in _groups_applied
	some g in _group_definitions(name)
	g.interfaces["interface-range"]
}

_said_by_groups contains [name, ""] if {
	some name in _groups_applied
	count(_group_definitions(name)) == 0
}

# a definition that cannot be told from another: which groups are applied is then unknown
_said_by_groups contains ["(unnamed)", ""] if {
	count(_groups_applied) > 0
	some key, v in _cfg
	key == "groups"
	not _all_named(v)
}

_all_named(v) if {
	is_array(v)
	every g in v { is_string(g.name) }
}

# An interface-range is the same sign: resolved, its statements stand at its members. Only a rule that expands ranges itself
# can read one: every range where the module reads member-range, else one that lists its members by name and shares none of them with
# an interface entry or another range (the statements of all of them belong together).
_hidden_by_ranges(reads) := {name |
	_overlap_interfaces(reads)
	some r in _cfg.interfaces["interface-range"]
	is_object(r)
	not _entry_inactive(r)
	name := sprintf("interface-range %v", [object.get(r, "name", "(unnamed)")])
	not _expanded(reads, r)
} | {"interface-range (unreadable)" |
	_overlap_interfaces(reads)
	some k, rs in _cfg.interfaces
	k == "interface-range"
	not _ranges_readable(rs)
}

_overlap_interfaces(reads) if {
	some read in reads
	_overlap("interfaces/interface", read)
}

_ranges_readable(rs) if {
	is_array(rs)
	every r in rs { is_object(r) }
}

_expanded(reads, r) if {
	"interfaces/interface-range/0/member-range" in object.keys(_read_shapes)
	some p in reads
	startswith(p, "interfaces/interface-range")
	spans := object.get(r, "member-range", [])
	is_array(spans)
	every s in spans { _span_on_one_card(s) }
}

_expanded(reads, r) if {
	some p in reads
	startswith(p, "interfaces/interface-range")
	not "member-range" in object.keys(r)
	members := object.get(r, "member", [])
	is_array(members)
	every m in members { _plain_member(m) }
}

# ge-0/0/5 to ge-0/0/10; a span over more than one card or slot is not expanded by any rule
_span_on_one_card(s) if {
	first := regex.find_all_string_submatch_n(`^(.*/)[0-9]+$`, object.get(s, "name", object.get(s, "list_name", null)), 1)
	last := regex.find_all_string_submatch_n(`^(.*/)[0-9]+$`, object.get(s, "end-range", null), 1)
	first[0][1] == last[0][1]
}

_plain_member(m) if {
	name := object.get(m, "name", null)
	is_string(name)
	not regex.match(`[*?\[\]{}<>]`, name)
	not _interface_named(name)
	count([1 | some r in _ranges_in_force; some other in r.member; other.name == name]) == 1
	every r in _ranges_in_force { _lists_members_by_name(r) }
}

_ranges_in_force := [r | some r in _cfg.interfaces["interface-range"]; not _entry_inactive(r)]

# a range that could cover any interface makes every other one uncertain
_lists_members_by_name(r) if {
	not "member-range" in object.keys(r)
	every m in object.get(r, "member", []) {
		is_string(m.name)
		not regex.match(`[*?\[\]{}<>]`, m.name)
	}
}

_interface_named(name) if {
	some e in _cfg.interfaces.interface
	e.name == name
}

_says_something(p, v) if {
	count(p) > 0
	p != ["name"]
	not _is_attribute(p)
	not is_object(v)
}

_says_something(p, v) if {
	count(p) > 0
	not _is_attribute(p)
	is_object(v)
	count(_active_keys(v)) == 0 # a container is there, also when every statement in it is deactivated
}

_says_something(p, v) if {
	count(p) > 0
	is_number(p[count(p) - 1])
	not _is_attribute(p)
	is_object(v)
}

_is_attribute(p) if {
	some k in p
	is_string(k)
	startswith(k, "@")
}

_switched_off(o, p) if {
	some i, k in p
	_inactive_step(o, array.slice(p, 0, i), k)
}

_group_steps(p) := [s | some k in p; s := _group_step(k)]

_group_step(k) := k if is_string(k)

_group_step(k) := "0" if is_number(k)

# evidence for a feature-absent Not_Applicable (the library's reading, see the module header): the whole
# tree was fetched and is a real Junos tree (an empty or partial tree never makes a rule Not_Applicable)
_na_evidence if _full

# ── Junos JSON configuration tree ───────────────────────────────────────────────────────────────
# _get(obj, path): the ACTIVE value at path (object steps). A step marked inactive in Junos JSON
# ("@": {"inactive": true} on a container, "@<leaf>": {"inactive": true} beside a leaf) is not
# configured, so the value is undefined; nor is a list whose entries are all inactive.
_get(obj, path) := v if {
	v := object.get(obj, path, null)
	v != null
	not _all_inactive(v)
	every i in numbers.range(0, count(path) - 1) {
		not _inactive_step(obj, array.slice(path, 0, i), path[i])
	}
}

_inactive_step(obj, parent, key) if object.get(obj, array.concat(parent, [concat("", ["@", key]), "inactive"]), false) == true

_inactive_step(obj, parent, key) if object.get(obj, array.concat(parent, [key, "@", "inactive"]), false) == true

_at(path) := _get(_cfg, path)

# The statements of an object that are in force: its keys without "@" attributes, without deactivated statements and without
# lists whose entries are all deactivated. Every rule that asks WHICH keys an object has asks here; the gate then requires
# each of those values to be readable, so a null or empty value is not taken for a statement.
_active_keys(o) := {k |
	some k in object.keys(o)
	not startswith(k, "@")
	not startswith(k, "inactive:")
	not _inactive_step(o, [], k)
	not _all_inactive(o[k])
}

_all_inactive(v) if {
	is_array(v)
	count(v) > 0
	every e in v {
		is_object(e)
		_entry_inactive(e)
	}
}

# the object holds at least one statement with a value
_has_statement(o) if {
	some k in _active_keys(o)
	not o[k] in [null, false, "", []]
}

# a Junos presence flag: [null] in display json (true / {} also accepted)
_flagval(v) if v == [null]

_flagval(v) if v == true

_flagval(v) if is_object(v)

_on(path) if _flagval(_at(path))

_on_in(obj, path) if _flagval(_get(obj, path))

_set(path) if _at(path)

# active entries of a named list (Junos lists of objects with "name"); [] when the list is absent,
# undefined when the value is not a list (wrong type fails closed)
# (a comprehension over an undefined list would silently be [], so the list is bound first: a value that
# is not a list, or a list holding a non-object, leaves the entries undefined)
_entries_in(obj, path) := r if {
	l := _raw_list(obj, path)
	every e in l {
		is_object(e)
	}
	r := [e | some e in l; not _entry_inactive(e)]
}

_entries(path) := _entries_in(_cfg, path)

_raw_list(obj, path) := v if {
	v := _get(obj, path)
	is_array(v)
}

_raw_list(obj, path) := [] if not _get(obj, path)

_entry_inactive(e) if object.get(e, ["@", "inactive"], false) == true

# a leaf-list of strings (one string accepted as a list of one)
_strs_in(obj, path) := v if {
	v := _get(obj, path)
	is_array(v)
	count(v) > 0
	every x in v {
		is_string(x)
	}
}

_strs_in(obj, path) := [v] if {
	v := _get(obj, path)
	is_string(v)
	v != ""
}

_strs(path) := _strs_in(_cfg, path)

_subset_of(path, allowed) if {
	vs := _strs(path)
	every x in vs {
		x in allowed
	}
}

# numbers: Junos JSON may give integers as numbers or decimal strings; anything else is undefined
_num(v) := v if is_number(v)

_num(v) := to_number(v) if {
	is_string(v)
	regex.match(`^[0-9]+$`, v)
}

_n(path) := _num(_at(path))

_n_in(obj, path) := _num(_get(obj, path))

_str(path) := v if {
	v := _at(path)
	is_string(v)
}

_str_in(obj, path) := v if {
	v := _get(obj, path)
	is_string(v)
}

_name(e) := sprintf("%v", [e.name])

# ── syslog ─────────────────────────────────────────────────────────────────────────────────────
_syslog_hosts := [h | some h in _entries(["system", "syslog", "host"]); not _name(h) in {"other-routing-engine", "scc-master"}]

_syslog_files := _entries(["system", "syslog", "file"])

_syslog_dests := array.concat(_syslog_hosts, _syslog_files)

# destination d records facility fac at severity info or more verbose (facility "any" covers all)
_logs(d, fac) if {
	some c in _entries_in(d, ["contents"])
	_name(c) in {fac, "any"}
	_sev_info(c)
}

_sev_info(c) if {
	some s in ["info", "any"]
	_on_in(c, [s])
}

# destination d records the audit facilities (any, or authorization + change-log + interactive-commands)
_audit_dest(d) if _logs_exact(d, "any")

_audit_dest(d) if {
	every f in ["authorization", "change-log", "interactive-commands"] {
		_logs(d, f)
	}
}

_logs_exact(d, fac) if {
	some c in _entries_in(d, ["contents"])
	_name(c) == fac
	_sev_info(c)
}

_some_dest_logs(fac) if {
	some d in _syslog_dests
	_logs(d, fac)
}

_logging_enabled if _some_dest_logs("any")

_audit_hosts := [h | some h in _syslog_hosts; _audit_dest(h)]

# ── login ──────────────────────────────────────────────────────────────────────────────────────
_builtin_classes := {"super-user", "operator", "read-only", "unauthorized"}

_classes := _entries(["system", "login", "class"])

_class_names := {_name(c) | some c in _classes}

_users := _entries(["system", "login", "user"])

# every account is assigned a login class (a configured class or a Junos predefined class)
_users_have_class if {
	_has_statement(_at(["system", "login"]))
	every u in _users {
		cl := _str_in(u, ["class"])
		cl in (_class_names | _builtin_classes)
	}
}

# every login class has an idle-timeout from 1 to <mx> minutes, and every account uses a configured class
# (predefined classes carry no idle-timeout)
_idle_timeout_le(mx) if {
	count(_classes) > 0
	every c in _classes {
		t := _n_in(c, ["idle-timeout"])
		is_number(t)
		t >= 1
		t <= mx
	}
	every u in _users {
		_str_in(u, ["class"]) in _class_names
	}
}

_local_users := [u | some u in _users; _get(u, ["authentication"])]

# the stored password hashes are not MD5-crypt ($1$) and no plain-text form is held
_no_md5_hashes if {
	every u in _users {
		not _md5_or_plain(object.get(u, "authentication", {}))
	}
	not _md5_or_plain(object.get(_cfg, ["system", "root-authentication"], {}))
}

_md5_or_plain(a) if startswith(a["encrypted-password"], "$1$")

_md5_or_plain(a) if a["plain-text-password-value"]

_md5_or_plain(a) if a["plain-text-password"]

# ── AAA ────────────────────────────────────────────────────────────────────────────────────────
_aaa_kinds := {"radius": "radius-server", "tacplus": "tacplus-server"}

_aaa_configured if {
	some k in object.keys(_aaa_kinds)
	count(_entries(["system", _aaa_kinds[k]])) > 0
}

# the authentication order puts an external server first and that server type is configured
_aaa_first if {
	order := _strs(["system", "authentication-order"])
	k := order[0]
	k in object.keys(_aaa_kinds)
	count(_entries(["system", _aaa_kinds[k]])) > 0
}

# ── SSH / SNMP / NTP ───────────────────────────────────────────────────────────────────────────
_ssh_v2_only if {
	vs := _strs(["system", "services", "ssh", "protocol-version"])
	every v in vs {
		v == "v2"
	}
}

_snmp_used if count(_entries(["snmp", "community"])) > 0

_snmp_used if count(_entries(["snmp", "v3", "usm", "local-engine", "user"])) > 0

_snmp_used if count(_entries(["snmp", "trap-group"])) > 0

_snmp_used if _set(["snmp", "v3", "usm", "remote-engine"])

# a community, trap-group or USM user list that is present but not a list of objects is wrongly typed: treat SNMP as
# used, so the SNMPv3 check (which then cannot read the list) fails closed instead of passing on absence
_snmp_used if {
	some p in [["snmp", "community"], ["snmp", "trap-group"], ["snmp", "v3", "usm", "local-engine", "user"]]
	_at(p)
	not _entries(p)
}

_sha_auth := {"authentication-sha", "authentication-sha224", "authentication-sha256", "authentication-sha384", "authentication-sha512"}

# no SNMPv1/v2c: no community, no trap-group (v1/v2c traps), and every v3 target-parameters uses the v3
# message-processing model at security-level authentication or privacy
_snmp_no_v1v2 if {
	count(_entries(["snmp", "community"])) == 0
	count(_entries(["snmp", "trap-group"])) == 0
	every tp in _entries(["snmp", "v3", "target-parameters"]) {
		_str_in(tp, ["parameters", "message-processing-model"]) == "v3"
		_str_in(tp, ["parameters", "security-level"]) in {"authentication", "privacy"}
	}
}

# SNMP, when used, is SNMPv3 only and every USM user authenticates with an HMAC-SHA family protocol
_snmp_v3_sha if {
	_snmp_no_v1v2
	users := _entries(["snmp", "v3", "usm", "local-engine", "user"])
	count(users) > 0
	every u in users {
		some k in _sha_auth
		_get(u, [k])
		not _get(u, ["authentication-md5"])
		not _get(u, ["authentication-none"])
	}
}

_snmp_ok_if_used if {
	_full
	not _snmp_used
}

# SNMP is absent as the configuration shows it (2026-12-25 decision 9): the whole tree has no snmp statement, or the
# snmp stanza is deactivated. An snmp stanza that is there (even empty, null, or without its users or v3 part) does
# not show SNMP absent: the rule then reads it, and an unreadable or incomplete stanza is Open.
_snmp_absent if object.get(_cfg, "snmp", "-absent-") == "-absent-"

_snmp_absent if _inactive_step(_cfg, [], "snmp")

_snmp_ok_if_used if _snmp_v3_sha

_ntp_servers := _entries(["system", "ntp", "server"])

_ntp_keys := _entries(["system", "ntp", "authentication-key"])

_ntp_trusted := {sprintf("%v", [k]) | some k in _get(_cfg, ["system", "ntp", "trusted-key"])}

# every NTP server is authenticated with a trusted key of an allowed type
_ntp_authenticated(types) if {
	count(_ntp_servers) > 0
	every s in _ntp_servers {
		k := sprintf("%v", [_get(s, ["key"])])
		k in _ntp_trusted
		some key in _ntp_keys
		_name(key) == k
		_str_in(key, ["type"]) in types
	}
}

# class-of-service interfaces: {"interface": [...]} in display json, or the list itself in the simplified form
_cos_interfaces := _entries(["class-of-service", "interfaces"]) if is_array(_at(["class-of-service", "interfaces"]))

_cos_interfaces := _entries(["class-of-service", "interfaces", "interface"]) if not is_array(_at(["class-of-service", "interfaces"]))

_cos_interfaces := [] if _at(["class-of-service", "interfaces"]) == [null]

# ── interfaces / filters ───────────────────────────────────────────────────────────────────────
_ifaces := _entries(["interfaces", "interface"])

_units(i) := _entries_in(i, ["unit"])

# input filter names on a unit for a family (filter input X, or input-list [..])
_in_filters(u, fam) := {f |
	some f in _filter_refs(_get(u, ["family", fam, "filter"]))
}

_filter_refs(fl) := {x | some x in array.concat(_ref_one(fl), _strs_or_empty(fl, ["input-list"]))}

_strs_or_empty(obj, path) := v if v := _strs_in(obj, path)

else := []

_ref_one(fl) := [v] if {
	v := _get(fl, ["input", "filter-name"])
	is_string(v)
} else := [v] if {
	v := _get(fl, ["input"])
	is_string(v)
} else := []

_fw_filters(fam) := {_name(f) | some f in array.concat(_entries(["firewall", "family", fam, "filter"]), _fam_legacy(fam))}

_fam_legacy("inet") := _entries(["firewall", "filter"])

_fam_legacy(fam) := [] if fam != "inet"

# security zones: every zone (and zone interface) host-inbound-traffic system-services list is well typed
# (a wrongly typed zone list or service list is undefined here, so a rule that passes on a service's
# absence fails closed instead)
_zone_holders_typed(zs) if {
	every z in zs {
		ifs := _entries_in(z, ["interfaces"])
		every h in array.concat([z], ifs) {
			is_array(_entries_in(h, ["host-inbound-traffic", "system-services"]))
		}
	}
}

# holder h (a zone or zone interface) offers system service svc: by name, or through "all" without
# "svc except"
_holder_offers(h, svc) if {
	some s in _entries_in(h, ["host-inbound-traffic", "system-services"])
	_name(s) == svc
	not _get(s, ["except"])
}

_holder_offers(h, svc) if {
	some s in _entries_in(h, ["host-inbound-traffic", "system-services"])
	_name(s) == "all"
	not _svc_excepted(h, svc)
}

_svc_excepted(h, svc) if {
	some s in _entries_in(h, ["host-inbound-traffic", "system-services"])
	_name(s) == svc
	_get(s, ["except"])
}

# ── DoD Notice and Consent banner (system login message), compared on letters and digits only ──
# (literal "\n" escapes become spaces first, so formatting, punctuation and case do not matter)
_banner_norm(s) := regex.replace(lower(replace(s, "\\n", " ")), `[^a-z0-9]`, "")

_dod_banner := _banner_norm("You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only. By using this IS (which includes any device attached to this IS), you consent to the following conditions: -The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations. -At any time, the USG may inspect and seize data stored on this IS. -Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose. -This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy. -Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details.")

_banner_ok(path) if _banner_norm(_str(path)) == _dod_banner

_mgmt_names := {"fxp0", "me0", "em0", "vme", "lo0"} | {x | some x in object.get(input, ["declared", "management_interfaces"], [])}

_mgmt_units := [u | some i in _ifaces; _name(i) in _mgmt_names; some u in _units(i)]

_unit_filtered(u, fam) if {
	some fname in _in_filters(u, fam)
	fname in _fw_filters(fam)
}

_mgmt_filtered if {
	some u in _mgmt_units
	_unit_filtered(u, "inet")
	every v in _mgmt_units {
		_inet6_ok(v)
	}
}

_inet6_ok(u) if not _get(u, ["family", "inet6"])

_inet6_ok(u) if _unit_filtered(u, "inet6")
_syslog_has_year if _on(["system", "syslog", "time-format", "year"])

_syslog_has_year if {
	some d in _syslog_dests
	_set_in(d, ["structured-data"])
}

_set_in(obj, path) if _get(obj, path)

_ssh_root_login_denied if {
	is_object(_at(["system", "services", "ssh"]))
	not _at(["system", "services", "ssh", "root-login"])
}

_ssh_root_login_denied if _str(["system", "services", "ssh", "root-login"]) == "deny"

_no_world_readable_files if {
	every f in _syslog_files {
		not _get(f, ["archive", "world-readable"])
	}
}

# connection limit 1, or the organization-defined value documented in the SSP
_limit_ok(n) if n == 1

_limit_ok(n) if {
	is_number(n)
	n >= 1
	n == input.declared.max_concurrent_management_sessions
}

_netconf_session_limit_ok if {
	_full
	not _set(["system", "services", "netconf", "ssh"])
}

_netconf_session_limit_ok if _limit_ok(_n(["system", "services", "netconf", "ssh", "connection-limit"]))

# NETCONF over SSH, when configured, carries its own connection-limit and rate-limit (1..250)
_netconf_limits_ok if {
	_full
	not _set(["system", "services", "netconf", "ssh"])
}

_netconf_limits_ok if {
	every k in ["connection-limit", "rate-limit"] {
		v := _n(["system", "services", "netconf", "ssh", k])
		is_number(v)
		v >= 1
		v <= 250
	}
}

_health_monitor_ok if {
	r := _n(["snmp", "health-monitor", "rising-threshold"])
	f := _n(["snmp", "health-monitor", "falling-threshold"])
	f < r
}

# chassis disk-partition /var: free-space <n> percent at levels high and full, high >= full.
# free-space is {"thres-free": <n>, "percent": [null]} in display json ("mb" instead of "percent": no share of the
# partition can be told from it, so it does not satisfy the rule), {"value": <n>, "percent": ...} in the simplified form.
_free_pct(l) := n if {
	fs := _get(l, ["free-space"])
	_on_in(fs, ["percent"])
	ns := [x | some k in ["thres-free", "value"]; x := _n_in(fs, [k])]
	count(ns) == 1
	n := ns[0]
}

_var_partition_ok if {
	some p in _entries(["chassis", "disk-partition"])
	_name(p) == "/var"
	some hi in _entries_in(p, ["level"])
	_name(hi) == "high"
	some fu in _entries_in(p, ["level"])
	_name(fu) == "full"
	_free_pct(hi) >= _free_pct(fu)
	_free_pct(fu) >= 1
}

# loopback (lo0) units carrying an existing inet input filter
_lo0_filters := {fname |
	some i in _ifaces
	_name(i) == "lo0"
	some u in _units(i)
	some fname in _in_filters(u, "inet")
	fname in _fw_filters("inet")
}

_lo0_filtered if count(_lo0_filters) > 0

_policers := {_name(p) | some p in _entries(["firewall", "policer"])}

# a lo0 input filter has a term whose action is a configured policer
_lo0_policed if {
	some fname in _lo0_filters
	some f in array.concat(_entries(["firewall", "family", "inet", "filter"]), _entries(["firewall", "filter"]))
	_name(f) == fname
	some t in _entries_in(f, ["term"])
	_str_in(t, ["then", "policer"]) in _policers
}

# severity at least as verbose as <floor> (critical .. info, or any = debug)
_sev_rank := {"emergency": 0, "alert": 1, "critical": 2, "error": 3, "warning": 4, "notice": 5, "info": 6, "any": 7}

_host_logs_any_at(level) if {
	some h in _syslog_hosts
	some c in _entries_in(h, ["contents"])
	_name(c) == "any"
	some s in object.keys(_sev_rank)
	_on_in(c, [s])
	_sev_rank[s] >= _sev_rank[level]
}

# external authentication: the first method in authentication-order has at least <n> servers configured
_aaa_first_n(n) if {
	order := _strs(["system", "authentication-order"])
	k := order[0]
	k in object.keys(_aaa_kinds)
	count({_name(s) | some s in _entries(["system", _aaa_kinds[k]])}) >= n
}

# syslog archive size and files set (global, or on a file)
_archive_sized if {
	_n(["system", "syslog", "archive", "size"]) > 0
	_n(["system", "syslog", "archive", "files"]) > 0
}

_archive_sized if {
	some f in _syslog_files
	_n_in(f, ["archive", "size"]) > 0
	_n_in(f, ["archive", "files"]) > 0
}

# SNMP, when used, is SNMPv3 only with every USM user on privacy-aes128 and every target at security-level privacy
_snmp_v3_priv if {
	_snmp_v3_sha
	every u in _entries(["snmp", "v3", "usm", "local-engine", "user"]) {
		_get(u, ["privacy-aes128"])
	}
	every tp in _entries(["snmp", "v3", "target-parameters"]) {
		_str_in(tp, ["parameters", "security-level"]) == "privacy"
	}
}

_snmp_priv_ok_if_used if {
	_full
	not _snmp_used
}

_snmp_priv_ok_if_used if _snmp_v3_priv

_tz_utc if _str(["system", "time-zone"]) in {"UTC", "GMT"}

_tz_utc if {
	_full
	is_object(_at(["system"]))
	not _at(["system", "time-zone"])
}

# JUNI-ND-000010 | V-217305 | CAT II | machine
# reads: system.services.ssh.connection-limit
missing_r_juni_nd_000010 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juni_nd_000010 := false

r_juni_nd_000010 if {
	count(missing_r_juni_nd_000010) == 0
	_n(["system", "services", "ssh", "connection-limit"]) >= 1
}

status_r_juni_nd_000010 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000010

else := "Open"

detail_r_juni_nd_000010 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000010", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000010: Not_a_Finding" if r_juni_nd_000010

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000010", concat(", ", missing_r_juni_nd_000010)]) if count(missing_r_juni_nd_000010) > 0

else := "JUNI-ND-000010: check failed — system services ssh connection-limit must be set (limits concurrent sessions)"

finding_r_juni_nd_000010 := {
	"vuln_id": "V-217305",
	"stig_id": "JUNI-ND-000010",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to limit the number of concurrent management sessions to an organization-defined number.",
	"check_type": "machine",
	"status": status_r_juni_nd_000010,
	"detail": detail_r_juni_nd_000010,
}

# JUNI-ND-000090 | V-217306 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juni_nd_000090 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_000090 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_000090 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_nd_000090 if {
	count(missing_r_juni_nd_000090) == 0
	_full
	_some_dest_logs("change-log")
	count(groups_r_juni_nd_000090) == 0
}

status_r_juni_nd_000090 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000090

else := "Open"

detail_r_juni_nd_000090 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000090", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000090: Not_a_Finding" if r_juni_nd_000090

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000090", concat(", ", missing_r_juni_nd_000090)]) if count(missing_r_juni_nd_000090) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-000090", concat(", ", sort([g | some g in groups_r_juni_nd_000090]))]) if count(groups_r_juni_nd_000090) > 0

else := "JUNI-ND-000090: check failed — a syslog destination must record facility change-log (or any) at info"

finding_r_juni_nd_000090 := {
	"vuln_id": "V-217306",
	"stig_id": "JUNI-ND-000090",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to automatically audit account creation.",
	"check_type": "machine",
	"status": status_r_juni_nd_000090,
	"detail": detail_r_juni_nd_000090,
}

# JUNI-ND-000100 | V-217307 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juni_nd_000100 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_000100 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_000100 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_nd_000100 if {
	count(missing_r_juni_nd_000100) == 0
	_full
	_some_dest_logs("change-log")
	count(groups_r_juni_nd_000100) == 0
}

status_r_juni_nd_000100 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000100

else := "Open"

detail_r_juni_nd_000100 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000100", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000100: Not_a_Finding" if r_juni_nd_000100

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000100", concat(", ", missing_r_juni_nd_000100)]) if count(missing_r_juni_nd_000100) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-000100", concat(", ", sort([g | some g in groups_r_juni_nd_000100]))]) if count(groups_r_juni_nd_000100) > 0

else := "JUNI-ND-000100: check failed — a syslog destination must record facility change-log (or any) at info"

finding_r_juni_nd_000100 := {
	"vuln_id": "V-217307",
	"stig_id": "JUNI-ND-000100",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to automatically audit account modification.",
	"check_type": "machine",
	"status": status_r_juni_nd_000100,
	"detail": detail_r_juni_nd_000100,
}

# JUNI-ND-000110 | V-217308 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juni_nd_000110 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_000110 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_000110 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_nd_000110 if {
	count(missing_r_juni_nd_000110) == 0
	_full
	_some_dest_logs("change-log")
	count(groups_r_juni_nd_000110) == 0
}

status_r_juni_nd_000110 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000110

else := "Open"

detail_r_juni_nd_000110 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000110", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000110: Not_a_Finding" if r_juni_nd_000110

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000110", concat(", ", missing_r_juni_nd_000110)]) if count(missing_r_juni_nd_000110) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-000110", concat(", ", sort([g | some g in groups_r_juni_nd_000110]))]) if count(groups_r_juni_nd_000110) > 0

else := "JUNI-ND-000110: check failed — a syslog destination must record facility change-log (or any) at info"

finding_r_juni_nd_000110 := {
	"vuln_id": "V-217308",
	"stig_id": "JUNI-ND-000110",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to automatically audit account disabling actions.",
	"check_type": "machine",
	"status": status_r_juni_nd_000110,
	"detail": detail_r_juni_nd_000110,
}

# JUNI-ND-000120 | V-217309 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juni_nd_000120 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_000120 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_000120 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_nd_000120 if {
	count(missing_r_juni_nd_000120) == 0
	_full
	_some_dest_logs("change-log")
	count(groups_r_juni_nd_000120) == 0
}

status_r_juni_nd_000120 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000120

else := "Open"

detail_r_juni_nd_000120 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000120", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000120: Not_a_Finding" if r_juni_nd_000120

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000120", concat(", ", missing_r_juni_nd_000120)]) if count(missing_r_juni_nd_000120) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-000120", concat(", ", sort([g | some g in groups_r_juni_nd_000120]))]) if count(groups_r_juni_nd_000120) > 0

else := "JUNI-ND-000120: check failed — a syslog destination must record facility change-log (or any) at info"

finding_r_juni_nd_000120 := {
	"vuln_id": "V-217309",
	"stig_id": "JUNI-ND-000120",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to automatically audit account removal actions.",
	"check_type": "machine",
	"status": status_r_juni_nd_000120,
	"detail": detail_r_juni_nd_000120,
}

# JUNI-ND-000140 | V-217310 | CAT II | machine+attestation
# reads: interfaces.interface[lo0].unit[].family.inet.filter.input, firewall filters
missing_r_juni_nd_000140 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_000140 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_000140 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface"})

r_juni_nd_000140 if {
	count(missing_r_juni_nd_000140) == 0
	_full
	_lo0_filtered
	input.attest.lo0_filter_restricts_management_access == true
	count(groups_r_juni_nd_000140) == 0
}

status_r_juni_nd_000140 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000140

else := "Open"

detail_r_juni_nd_000140 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000140", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000140: Not_a_Finding" if r_juni_nd_000140

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000140", concat(", ", missing_r_juni_nd_000140)]) if count(missing_r_juni_nd_000140) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-000140", concat(", ", sort([g | some g in groups_r_juni_nd_000140]))]) if count(groups_r_juni_nd_000140) > 0

else := "JUNI-ND-000140: check failed — an existing input filter must be applied to lo0 (family inet); and input.attest.lo0_filter_restricts_management_access must be true (the lo0 filter admits management protocols only from authorized addresses and discards the rest)"

finding_r_juni_nd_000140 := {
	"vuln_id": "V-217310",
	"stig_id": "JUNI-ND-000140",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to enforce approved authorizations for controlling the flow of management information within the device based on control policies.",
	"check_type": "machine+attestation",
	"status": status_r_juni_nd_000140,
	"detail": detail_r_juni_nd_000140,
}

# JUNI-ND-000150 | V-217311 | CAT II | machine
# reads: system.login.retry-options
missing_r_juni_nd_000150 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juni_nd_000150 := false

r_juni_nd_000150 if {
	count(missing_r_juni_nd_000150) == 0
	_n(["system", "login", "retry-options", "tries-before-disconnect"]) >= 1
	_n(["system", "login", "retry-options", "tries-before-disconnect"]) <= 3
	_n(["system", "login", "retry-options", "lockout-period"]) >= 15
}

status_r_juni_nd_000150 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000150

else := "Open"

detail_r_juni_nd_000150 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000150", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000150: Not_a_Finding" if r_juni_nd_000150

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000150", concat(", ", missing_r_juni_nd_000150)]) if count(missing_r_juni_nd_000150) > 0

else := "JUNI-ND-000150: check failed — retry-options tries-before-disconnect must be 3 or fewer (not 0) and lockout-period at least 15 minutes"

finding_r_juni_nd_000150 := {
	"vuln_id": "V-217311",
	"stig_id": "JUNI-ND-000150",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to enforce the limit of three consecutive invalid logon attempts after which time lock out the user account from accessing the device for 15 minutes.",
	"check_type": "machine",
	"status": status_r_juni_nd_000150,
	"detail": detail_r_juni_nd_000150,
}

# JUNI-ND-000160 | V-217312 | CAT II | machine
# reads: system.login.message
missing_r_juni_nd_000160 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juni_nd_000160 := false

r_juni_nd_000160 if {
	count(missing_r_juni_nd_000160) == 0
	_banner_ok(["system", "login", "message"])
}

status_r_juni_nd_000160 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000160

else := "Open"

detail_r_juni_nd_000160 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000160", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000160: Not_a_Finding" if r_juni_nd_000160

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000160", concat(", ", missing_r_juni_nd_000160)]) if count(missing_r_juni_nd_000160) > 0

else := "JUNI-ND-000160: check failed — system login message must be the Standard Mandatory DoD Notice and Consent Banner"

finding_r_juni_nd_000160 := {
	"vuln_id": "V-217312",
	"stig_id": "JUNI-ND-000160",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to display the Standard Mandatory DoD Notice and Consent Banner before granting access to the device.",
	"check_type": "machine",
	"status": status_r_juni_nd_000160,
	"detail": detail_r_juni_nd_000160,
}

# JUNI-ND-000210 | V-217313 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juni_nd_000210 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_000210 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_000210 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_nd_000210 if {
	count(missing_r_juni_nd_000210) == 0
	_full
	_some_dest_logs("change-log")
	count(groups_r_juni_nd_000210) == 0
}

status_r_juni_nd_000210 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000210

else := "Open"

detail_r_juni_nd_000210 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000210", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000210: Not_a_Finding" if r_juni_nd_000210

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000210", concat(", ", missing_r_juni_nd_000210)]) if count(missing_r_juni_nd_000210) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-000210", concat(", ", sort([g | some g in groups_r_juni_nd_000210]))]) if count(groups_r_juni_nd_000210) > 0

else := "JUNI-ND-000210: check failed — a syslog destination must record facility change-log (or any) at info"

finding_r_juni_nd_000210 := {
	"vuln_id": "V-217313",
	"stig_id": "JUNI-ND-000210",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to protect against an individual falsely denying having performed organization-defined actions to be covered by non-repudiation.",
	"check_type": "machine",
	"status": status_r_juni_nd_000210,
	"detail": detail_r_juni_nd_000210,
}

# JUNI-ND-000250 | V-217315 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juni_nd_000250 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_000250 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_000250 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_nd_000250 if {
	count(missing_r_juni_nd_000250) == 0
	_full
	_some_dest_logs("authorization")
	count(groups_r_juni_nd_000250) == 0
}

status_r_juni_nd_000250 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000250

else := "Open"

detail_r_juni_nd_000250 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000250", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000250: Not_a_Finding" if r_juni_nd_000250

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000250", concat(", ", missing_r_juni_nd_000250)]) if count(missing_r_juni_nd_000250) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-000250", concat(", ", sort([g | some g in groups_r_juni_nd_000250]))]) if count(groups_r_juni_nd_000250) > 0

else := "JUNI-ND-000250: check failed — a syslog destination must record facility authorization (or any) at info"

finding_r_juni_nd_000250 := {
	"vuln_id": "V-217315",
	"stig_id": "JUNI-ND-000250",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to generate audit records when successful/unsuccessful attempts to logon with access privileges occur.",
	"check_type": "machine",
	"status": status_r_juni_nd_000250,
	"detail": detail_r_juni_nd_000250,
}

# JUNI-ND-000330 | V-217316 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juni_nd_000330 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_000330 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_000330 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_nd_000330 if {
	count(missing_r_juni_nd_000330) == 0
	_full
	_some_dest_logs("change-log")
	count(groups_r_juni_nd_000330) == 0
}

status_r_juni_nd_000330 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000330

else := "Open"

detail_r_juni_nd_000330 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000330", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000330: Not_a_Finding" if r_juni_nd_000330

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000330", concat(", ", missing_r_juni_nd_000330)]) if count(missing_r_juni_nd_000330) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-000330", concat(", ", sort([g | some g in groups_r_juni_nd_000330]))]) if count(groups_r_juni_nd_000330) > 0

else := "JUNI-ND-000330: check failed — a syslog destination must record facility change-log (or any) at info"

finding_r_juni_nd_000330 := {
	"vuln_id": "V-217316",
	"stig_id": "JUNI-ND-000330",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to generate audit records containing the full-text recording of privileged commands.",
	"check_type": "machine",
	"status": status_r_juni_nd_000330,
	"detail": detail_r_juni_nd_000330,
}

# JUNI-ND-000380 | V-217317 | CAT II | attestation
missing_r_juni_nd_000380 := []

default r_juni_nd_000380 := false

r_juni_nd_000380 if {
	count(missing_r_juni_nd_000380) == 0
	input.attest.audit_config_restricted_by_class == true
}

status_r_juni_nd_000380 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000380

else := "Open"

detail_r_juni_nd_000380 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000380", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000380: Not_a_Finding" if r_juni_nd_000380

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000380", concat(", ", missing_r_juni_nd_000380)]) if count(missing_r_juni_nd_000380) > 0

else := "JUNI-ND-000380: not attested — input.attest.audit_config_restricted_by_class must be true (only authorized login classes may configure system syslog)"

finding_r_juni_nd_000380 := {
	"vuln_id": "V-217317",
	"stig_id": "JUNI-ND-000380",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to protect audit information from unauthorized modification.",
	"check_type": "attestation",
	"status": status_r_juni_nd_000380,
	"detail": detail_r_juni_nd_000380,
}

# JUNI-ND-000390 | V-217318 | CAT II | attestation
missing_r_juni_nd_000390 := []

default r_juni_nd_000390 := false

r_juni_nd_000390 if {
	count(missing_r_juni_nd_000390) == 0
	input.attest.audit_deletion_restricted_by_class == true
}

status_r_juni_nd_000390 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000390

else := "Open"

detail_r_juni_nd_000390 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000390", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000390: Not_a_Finding" if r_juni_nd_000390

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000390", concat(", ", missing_r_juni_nd_000390)]) if count(missing_r_juni_nd_000390) > 0

else := "JUNI-ND-000390: not attested — input.attest.audit_deletion_restricted_by_class must be true (login classes deny file delete / syslog changes to unauthorized users)"

finding_r_juni_nd_000390 := {
	"vuln_id": "V-217318",
	"stig_id": "JUNI-ND-000390",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to protect audit information from unauthorized deletion.",
	"check_type": "attestation",
	"status": status_r_juni_nd_000390,
	"detail": detail_r_juni_nd_000390,
}

# JUNI-ND-000460 | V-217319 | CAT II | attestation
missing_r_juni_nd_000460 := []

default r_juni_nd_000460 := false

r_juni_nd_000460 if {
	count(missing_r_juni_nd_000460) == 0
	input.attest.software_change_restricted_by_class == true
}

status_r_juni_nd_000460 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000460

else := "Open"

detail_r_juni_nd_000460 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000460", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000460: Not_a_Finding" if r_juni_nd_000460

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000460", concat(", ", missing_r_juni_nd_000460)]) if count(missing_r_juni_nd_000460) > 0

else := "JUNI-ND-000460: not attested — input.attest.software_change_restricted_by_class must be true (login classes deny request system software to unauthorized users)"

finding_r_juni_nd_000460 := {
	"vuln_id": "V-217319",
	"stig_id": "JUNI-ND-000460",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to limit privileges to change the software resident within software libraries.",
	"check_type": "attestation",
	"status": status_r_juni_nd_000460,
	"detail": detail_r_juni_nd_000460,
}

# JUNI-ND-000470 | V-217320 | CAT I | machine+attestation
# reads: system.services.*
missing_r_juni_nd_000470 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_000470 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_000470 := _hidden_in_groups({"system/services/finger", "system/services/telnet", "system/services/xnm-clear-text"})

r_juni_nd_000470 if {
	count(missing_r_juni_nd_000470) == 0
	_full
	not _set(["system", "services", "finger"])
	not _set(["system", "services", "telnet"])
	not _set(["system", "services", "xnm-clear-text"])
	input.attest.enabled_services_operationally_required == true
	count(groups_r_juni_nd_000470) == 0
}

status_r_juni_nd_000470 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000470

else := "Open"

detail_r_juni_nd_000470 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000470", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000470: Not_a_Finding" if r_juni_nd_000470

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000470", concat(", ", missing_r_juni_nd_000470)]) if count(missing_r_juni_nd_000470) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-000470", concat(", ", sort([g | some g in groups_r_juni_nd_000470]))]) if count(groups_r_juni_nd_000470) > 0

else := "JUNI-ND-000470: check failed — finger, telnet and xnm-clear-text must not be enabled; and input.attest.enabled_services_operationally_required must be true (every other enabled service (NETCONF, FTP, DHCP, xnm-ssl, ...) is operationally required)"

finding_r_juni_nd_000470 := {
	"vuln_id": "V-217320",
	"stig_id": "JUNI-ND-000470",
	"severity": "CAT I",
	"rule_title": "The Juniper router must be configured to prohibit the use of all unnecessary and nonsecure functions and services.",
	"check_type": "machine+attestation",
	"status": status_r_juni_nd_000470,
	"detail": detail_r_juni_nd_000470,
}

# JUNI-ND-000490 | V-217321 | CAT II | machine
# reads: system.login.user[].authentication, system.authentication-order
missing_r_juni_nd_000490 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_000490 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_000490 := _hidden_in_groups({"system/authentication-order", "system/login/user", "system/radius-server", "system/tacplus-server"})

r_juni_nd_000490 if {
	count(missing_r_juni_nd_000490) == 0
	_full
	count(_local_users) == 1
	_aaa_first
	count(groups_r_juni_nd_000490) == 0
}

status_r_juni_nd_000490 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000490

else := "Open"

detail_r_juni_nd_000490 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000490", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000490: Not_a_Finding" if r_juni_nd_000490

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000490", concat(", ", missing_r_juni_nd_000490)]) if count(missing_r_juni_nd_000490) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-000490", concat(", ", sort([g | some g in groups_r_juni_nd_000490]))]) if count(groups_r_juni_nd_000490) > 0

else := "JUNI-ND-000490: check failed — exactly one account with an authentication stanza (last resort) and an authentication server first in authentication-order"

finding_r_juni_nd_000490 := {
	"vuln_id": "V-217321",
	"stig_id": "JUNI-ND-000490",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured with only one local account to be used as the account of last resort in the event the authentication server is unavailable.",
	"check_type": "machine",
	"status": status_r_juni_nd_000490,
	"detail": detail_r_juni_nd_000490,
}

# JUNI-ND-000530 | V-217322 | CAT II | machine
missing_r_juni_nd_000530 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_000530 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_000530 := _hidden_in_groups({"system/services/ssh/macs", "system/services/ssh/protocol-version"})

r_juni_nd_000530 if {
	count(missing_r_juni_nd_000530) == 0
	_full
	_ssh_v2_only
	_subset_of(["system", "services", "ssh", "macs"], {"hmac-sha2-256", "hmac-sha2-512"})
	count(groups_r_juni_nd_000530) == 0
}

status_r_juni_nd_000530 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000530

else := "Open"

detail_r_juni_nd_000530 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000530", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000530: Not_a_Finding" if r_juni_nd_000530

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000530", concat(", ", missing_r_juni_nd_000530)]) if count(missing_r_juni_nd_000530) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-000530", concat(", ", sort([g | some g in groups_r_juni_nd_000530]))]) if count(groups_r_juni_nd_000530) > 0

else := "JUNI-ND-000530: check failed — system services ssh protocol-version must be [v2] only; ssh macs must be only hmac-sha2-256, hmac-sha2-512"

finding_r_juni_nd_000530 := {
	"vuln_id": "V-217322",
	"stig_id": "JUNI-ND-000530",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to implement replay-resistant authentication mechanisms for network access to privileged accounts.",
	"check_type": "machine",
	"status": status_r_juni_nd_000530,
	"detail": detail_r_juni_nd_000530,
}

# JUNI-ND-000550 | V-217323 | CAT II | machine
# reads: system.login.password.minimum-length
missing_r_juni_nd_000550 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juni_nd_000550 := false

r_juni_nd_000550 if {
	count(missing_r_juni_nd_000550) == 0
	_n(["system", "login", "password", "minimum-length"]) >= 15
}

status_r_juni_nd_000550 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000550

else := "Open"

detail_r_juni_nd_000550 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000550", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000550: Not_a_Finding" if r_juni_nd_000550

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000550", concat(", ", missing_r_juni_nd_000550)]) if count(missing_r_juni_nd_000550) > 0

else := "JUNI-ND-000550: check failed — system login password minimum-length must be at least 15 (15-character minimum)"

finding_r_juni_nd_000550 := {
	"vuln_id": "V-217323",
	"stig_id": "JUNI-ND-000550",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to enforce a minimum 15-character password length.",
	"check_type": "machine",
	"status": status_r_juni_nd_000550,
	"detail": detail_r_juni_nd_000550,
}

# JUNI-ND-000570 | V-217324 | CAT II | machine
# reads: system.login.password.minimum-upper-cases
missing_r_juni_nd_000570 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juni_nd_000570 := false

r_juni_nd_000570 if {
	count(missing_r_juni_nd_000570) == 0
	_n(["system", "login", "password", "minimum-upper-cases"]) >= 1
}

status_r_juni_nd_000570 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000570

else := "Open"

detail_r_juni_nd_000570 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000570", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000570: Not_a_Finding" if r_juni_nd_000570

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000570", concat(", ", missing_r_juni_nd_000570)]) if count(missing_r_juni_nd_000570) > 0

else := "JUNI-ND-000570: check failed — system login password minimum-upper-cases must be at least 1 (one uppercase)"

finding_r_juni_nd_000570 := {
	"vuln_id": "V-217324",
	"stig_id": "JUNI-ND-000570",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to enforce password complexity by requiring that at least one uppercase character be used.",
	"check_type": "machine",
	"status": status_r_juni_nd_000570,
	"detail": detail_r_juni_nd_000570,
}

# JUNI-ND-000580 | V-217325 | CAT II | machine
# reads: system.login.password.minimum-lower-cases
missing_r_juni_nd_000580 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juni_nd_000580 := false

r_juni_nd_000580 if {
	count(missing_r_juni_nd_000580) == 0
	_n(["system", "login", "password", "minimum-lower-cases"]) >= 1
}

status_r_juni_nd_000580 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000580

else := "Open"

detail_r_juni_nd_000580 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000580", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000580: Not_a_Finding" if r_juni_nd_000580

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000580", concat(", ", missing_r_juni_nd_000580)]) if count(missing_r_juni_nd_000580) > 0

else := "JUNI-ND-000580: check failed — system login password minimum-lower-cases must be at least 1 (one lowercase)"

finding_r_juni_nd_000580 := {
	"vuln_id": "V-217325",
	"stig_id": "JUNI-ND-000580",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to enforce password complexity by requiring that at least one lowercase character be used.",
	"check_type": "machine",
	"status": status_r_juni_nd_000580,
	"detail": detail_r_juni_nd_000580,
}

# JUNI-ND-000590 | V-217326 | CAT II | machine
# reads: system.login.password.minimum-numerics
missing_r_juni_nd_000590 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juni_nd_000590 := false

r_juni_nd_000590 if {
	count(missing_r_juni_nd_000590) == 0
	_n(["system", "login", "password", "minimum-numerics"]) >= 1
}

status_r_juni_nd_000590 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000590

else := "Open"

detail_r_juni_nd_000590 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000590", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000590: Not_a_Finding" if r_juni_nd_000590

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000590", concat(", ", missing_r_juni_nd_000590)]) if count(missing_r_juni_nd_000590) > 0

else := "JUNI-ND-000590: check failed — system login password minimum-numerics must be at least 1 (one numeric)"

finding_r_juni_nd_000590 := {
	"vuln_id": "V-217326",
	"stig_id": "JUNI-ND-000590",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to enforce password complexity by requiring that at least one numeric character be used.",
	"check_type": "machine",
	"status": status_r_juni_nd_000590,
	"detail": detail_r_juni_nd_000590,
}

# JUNI-ND-000600 | V-217327 | CAT II | machine
# reads: system.login.password.minimum-punctuations
missing_r_juni_nd_000600 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juni_nd_000600 := false

r_juni_nd_000600 if {
	count(missing_r_juni_nd_000600) == 0
	_n(["system", "login", "password", "minimum-punctuations"]) >= 1
}

status_r_juni_nd_000600 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000600

else := "Open"

detail_r_juni_nd_000600 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000600", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000600: Not_a_Finding" if r_juni_nd_000600

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000600", concat(", ", missing_r_juni_nd_000600)]) if count(missing_r_juni_nd_000600) > 0

else := "JUNI-ND-000600: check failed — system login password minimum-punctuations must be at least 1 (one special character)"

finding_r_juni_nd_000600 := {
	"vuln_id": "V-217327",
	"stig_id": "JUNI-ND-000600",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to enforce password complexity by requiring that at least one special character be used.",
	"check_type": "machine",
	"status": status_r_juni_nd_000600,
	"detail": detail_r_juni_nd_000600,
}

# JUNI-ND-000710 | V-217328 | CAT I | machine
# reads: system.login.class[].idle-timeout, system.login.user[].class
missing_r_juni_nd_000710 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_000710 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_000710 := _hidden_in_groups({"system/login/class", "system/login/user"})

r_juni_nd_000710 if {
	count(missing_r_juni_nd_000710) == 0
	_full
	_idle_timeout_le(5)
	count(groups_r_juni_nd_000710) == 0
}

status_r_juni_nd_000710 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000710

else := "Open"

detail_r_juni_nd_000710 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000710", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000710: Not_a_Finding" if r_juni_nd_000710

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000710", concat(", ", missing_r_juni_nd_000710)]) if count(missing_r_juni_nd_000710) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-000710", concat(", ", sort([g | some g in groups_r_juni_nd_000710]))]) if count(groups_r_juni_nd_000710) > 0

else := "JUNI-ND-000710: check failed — every login class must set idle-timeout 1..5 minutes and every account must use a configured class"

finding_r_juni_nd_000710 := {
	"vuln_id": "V-217328",
	"stig_id": "JUNI-ND-000710",
	"severity": "CAT I",
	"rule_title": "The Juniper router must be configured to terminate all network connections associated with device management after five minutes of inactivity.",
	"check_type": "machine",
	"status": status_r_juni_nd_000710,
	"detail": detail_r_juni_nd_000710,
}

# JUNI-ND-000870 | V-217329 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juni_nd_000870 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_000870 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_000870 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_nd_000870 if {
	count(missing_r_juni_nd_000870) == 0
	_full
	_some_dest_logs("change-log")
	count(groups_r_juni_nd_000870) == 0
}

status_r_juni_nd_000870 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000870

else := "Open"

detail_r_juni_nd_000870 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000870", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000870: Not_a_Finding" if r_juni_nd_000870

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000870", concat(", ", missing_r_juni_nd_000870)]) if count(missing_r_juni_nd_000870) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-000870", concat(", ", sort([g | some g in groups_r_juni_nd_000870]))]) if count(groups_r_juni_nd_000870) > 0

else := "JUNI-ND-000870: check failed — a syslog destination must record facility change-log (or any) at info"

finding_r_juni_nd_000870 := {
	"vuln_id": "V-217329",
	"stig_id": "JUNI-ND-000870",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to automatically audit account enabling actions.",
	"check_type": "machine",
	"status": status_r_juni_nd_000870,
	"detail": detail_r_juni_nd_000870,
}

# JUNI-ND-000930 | V-217330 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juni_nd_000930 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_000930 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_000930 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_nd_000930 if {
	count(missing_r_juni_nd_000930) == 0
	_full
	_some_dest_logs("interactive-commands")
	_some_dest_logs("change-log")
	count(groups_r_juni_nd_000930) == 0
}

status_r_juni_nd_000930 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000930

else := "Open"

detail_r_juni_nd_000930 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000930", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000930: Not_a_Finding" if r_juni_nd_000930

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000930", concat(", ", missing_r_juni_nd_000930)]) if count(missing_r_juni_nd_000930) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-000930", concat(", ", sort([g | some g in groups_r_juni_nd_000930]))]) if count(groups_r_juni_nd_000930) > 0

else := "JUNI-ND-000930: check failed — syslog must record interactive-commands and change-log (or any) at info"

finding_r_juni_nd_000930 := {
	"vuln_id": "V-217330",
	"stig_id": "JUNI-ND-000930",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to audit the execution of privileged functions.",
	"check_type": "machine",
	"status": status_r_juni_nd_000930,
	"detail": detail_r_juni_nd_000930,
}

# JUNI-ND-000970 | V-217332 | CAT II | machine+attestation
# reads: system.syslog.archive / system.syslog.file[].archive size, files
missing_r_juni_nd_000970 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juni_nd_000970 := false

r_juni_nd_000970 if {
	count(missing_r_juni_nd_000970) == 0
	_archive_sized
	input.attest.audit_storage_meets_org_requirements == true
}

status_r_juni_nd_000970 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000970

else := "Open"

detail_r_juni_nd_000970 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000970", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000970: Not_a_Finding" if r_juni_nd_000970

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000970", concat(", ", missing_r_juni_nd_000970)]) if count(missing_r_juni_nd_000970) > 0

else := "JUNI-ND-000970: check failed — syslog archive size and files must be set (globally or on a file); and input.attest.audit_storage_meets_org_requirements must be true (the archive size and file count meet the organization-defined audit storage requirement)"

finding_r_juni_nd_000970 := {
	"vuln_id": "V-217332",
	"stig_id": "JUNI-ND-000970",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to allocate audit record storage capacity in accordance with organization-defined audit record storage requirements.",
	"check_type": "machine+attestation",
	"status": status_r_juni_nd_000970,
	"detail": detail_r_juni_nd_000970,
}

# JUNI-ND-000990 | V-217333 | CAT II | machine
# reads: system.syslog.host[].contents
missing_r_juni_nd_000990 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_000990 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_000990 := _hidden_in_groups({"system/syslog/host"})

r_juni_nd_000990 if {
	count(missing_r_juni_nd_000990) == 0
	_full
	_host_logs_any_at("critical")
	count(groups_r_juni_nd_000990) == 0
}

status_r_juni_nd_000990 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_000990

else := "Open"

detail_r_juni_nd_000990 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-000990", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-000990: Not_a_Finding" if r_juni_nd_000990

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-000990", concat(", ", missing_r_juni_nd_000990)]) if count(missing_r_juni_nd_000990) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-000990", concat(", ", sort([g | some g in groups_r_juni_nd_000990]))]) if count(groups_r_juni_nd_000990) > 0

else := "JUNI-ND-000990: check failed — a syslog host must receive facility any at severity critical or lower (error, warning, notice, info)"

finding_r_juni_nd_000990 := {
	"vuln_id": "V-217333",
	"stig_id": "JUNI-ND-000990",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to generate an alert for all audit failure events.",
	"check_type": "machine",
	"status": status_r_juni_nd_000990,
	"detail": detail_r_juni_nd_000990,
}

# JUNI-ND-001020 | V-217334 | CAT II | machine
# reads: system.ntp.server[]
missing_r_juni_nd_001020 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juni_nd_001020 := false

r_juni_nd_001020 if {
	count(missing_r_juni_nd_001020) == 0
	count({_name(s) | some s in _ntp_servers}) >= 2
}

status_r_juni_nd_001020 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001020

else := "Open"

detail_r_juni_nd_001020 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001020", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001020: Not_a_Finding" if r_juni_nd_001020

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001020", concat(", ", missing_r_juni_nd_001020)]) if count(missing_r_juni_nd_001020) > 0

else := "JUNI-ND-001020: check failed — at least two NTP servers (primary and secondary) must be configured"

finding_r_juni_nd_001020 := {
	"vuln_id": "V-217334",
	"stig_id": "JUNI-ND-001020",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to synchronize its clock with the primary and secondary time sources using redundant authoritative time sources.",
	"check_type": "machine",
	"status": status_r_juni_nd_001020,
	"detail": detail_r_juni_nd_001020,
}

# JUNI-ND-001030 | V-217335 | CAT II | machine
# reads: system.time-zone
missing_r_juni_nd_001030 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_001030 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_001030 := _hidden_in_groups({"system"})

r_juni_nd_001030 if {
	count(missing_r_juni_nd_001030) == 0
	_full
	_tz_utc
	count(groups_r_juni_nd_001030) == 0
}

status_r_juni_nd_001030 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001030

else := "Open"

detail_r_juni_nd_001030 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001030", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001030: Not_a_Finding" if r_juni_nd_001030

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001030", concat(", ", missing_r_juni_nd_001030)]) if count(missing_r_juni_nd_001030) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-001030", concat(", ", sort([g | some g in groups_r_juni_nd_001030]))]) if count(groups_r_juni_nd_001030) > 0

else := "JUNI-ND-001030: check failed — system time-zone must be UTC/GMT or unset (UTC is the default)"

finding_r_juni_nd_001030 := {
	"vuln_id": "V-217335",
	"stig_id": "JUNI-ND-001030",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to record time stamps for log records that can be mapped to Coordinated Universal Time (UTC) or Greenwich Mean Time (GMT).",
	"check_type": "machine",
	"status": status_r_juni_nd_001030,
	"detail": detail_r_juni_nd_001030,
}

# JUNI-ND-001060 | V-217336 | CAT II | attestation
missing_r_juni_nd_001060 := []

default r_juni_nd_001060 := false

r_juni_nd_001060 if {
	count(missing_r_juni_nd_001060) == 0
	input.attest.software_install_restricted_by_class == true
}

status_r_juni_nd_001060 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001060

else := "Open"

detail_r_juni_nd_001060 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001060", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001060: Not_a_Finding" if r_juni_nd_001060

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001060", concat(", ", missing_r_juni_nd_001060)]) if count(missing_r_juni_nd_001060) > 0

else := "JUNI-ND-001060: not attested — input.attest.software_install_restricted_by_class must be true (only explicitly privileged classes can install software)"

finding_r_juni_nd_001060 := {
	"vuln_id": "V-217336",
	"stig_id": "JUNI-ND-001060",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to prohibit installation of software without explicit privileged status.",
	"check_type": "attestation",
	"status": status_r_juni_nd_001060,
	"detail": detail_r_juni_nd_001060,
}

# JUNI-ND-001120 | V-217337 | CAT II | machine
# reads: snmp.community, snmp.trap-group, snmp.v3.usm.local-engine.user[].authentication-*
missing_r_juni_nd_001120 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_001120 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_001120 := _hidden_in_groups({"snmp", "snmp/community", "snmp/trap-group", "snmp/v3/target-parameters", "snmp/v3/usm/local-engine/user"})

r_juni_nd_001120 if {
	count(missing_r_juni_nd_001120) == 0
	_full
	_snmp_v3_sha
	count(groups_r_juni_nd_001120) == 0
}

default fna_r_juni_nd_001120 := false

fna_r_juni_nd_001120 if {
	_na_evidence
	_snmp_absent
	count(groups_r_juni_nd_001120) == 0
}

status_r_juni_nd_001120 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_nd_001120

else := "Not_a_Finding" if r_juni_nd_001120

else := "Open"

detail_r_juni_nd_001120 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001120", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001120: Not_Applicable — SNMP not configured: requirement not applicable" if fna_r_juni_nd_001120

else := "JUNI-ND-001120: Not_a_Finding" if r_juni_nd_001120

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001120", concat(", ", missing_r_juni_nd_001120)]) if count(missing_r_juni_nd_001120) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-001120", concat(", ", sort([g | some g in groups_r_juni_nd_001120]))]) if count(groups_r_juni_nd_001120) > 0

else := "JUNI-ND-001120: check failed — SNMP must be SNMPv3 only with every USM user on authentication-sha/sha224/256/384/512"

finding_r_juni_nd_001120 := {
	"vuln_id": "V-217337",
	"stig_id": "JUNI-ND-001120",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to authenticate SNMP messages using a FIPS-validated Keyed-Hash Message Authentication Code (HMAC).",
	"check_type": "machine",
	"status": status_r_juni_nd_001120,
	"detail": detail_r_juni_nd_001120,
}

# JUNI-ND-001130 | V-217338 | CAT II | machine
# reads: snmp.community, snmp.v3.usm.local-engine.user[], snmp.v3.target-parameters[]
missing_r_juni_nd_001130 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_001130 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_001130 := _hidden_in_groups({"snmp", "snmp/community", "snmp/trap-group", "snmp/v3/target-parameters", "snmp/v3/usm/local-engine/user"})

r_juni_nd_001130 if {
	count(missing_r_juni_nd_001130) == 0
	_full
	_snmp_v3_priv
	count(groups_r_juni_nd_001130) == 0
}

default fna_r_juni_nd_001130 := false

fna_r_juni_nd_001130 if {
	_na_evidence
	_snmp_absent
	count(groups_r_juni_nd_001130) == 0
}

status_r_juni_nd_001130 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_nd_001130

else := "Not_a_Finding" if r_juni_nd_001130

else := "Open"

detail_r_juni_nd_001130 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001130", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001130: Not_Applicable — SNMP not configured: requirement not applicable" if fna_r_juni_nd_001130

else := "JUNI-ND-001130: Not_a_Finding" if r_juni_nd_001130

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001130", concat(", ", missing_r_juni_nd_001130)]) if count(missing_r_juni_nd_001130) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-001130", concat(", ", sort([g | some g in groups_r_juni_nd_001130]))]) if count(groups_r_juni_nd_001130) > 0

else := "JUNI-ND-001130: check failed — SNMP must be SNMPv3 only with every USM user on SHA authentication and privacy-aes128, every target-parameters at security-level privacy"

finding_r_juni_nd_001130 := {
	"vuln_id": "V-217338",
	"stig_id": "JUNI-ND-001130",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to encrypt SNMP messages using a FIPS 140-2 approved algorithm.",
	"check_type": "machine",
	"status": status_r_juni_nd_001130,
	"detail": detail_r_juni_nd_001130,
}

# JUNI-ND-001140 | V-217339 | CAT II | machine
# reads: system.ntp.server[].key, system.ntp.authentication-key[].type, system.ntp.trusted-key
missing_r_juni_nd_001140 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_001140 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_001140 := _hidden_in_groups({"system/ntp/authentication-key", "system/ntp/server", "system/ntp/trusted-key"})

r_juni_nd_001140 if {
	count(missing_r_juni_nd_001140) == 0
	_full
	_ntp_authenticated({"md5", "sha1", "sha256"})
	count(groups_r_juni_nd_001140) == 0
}

r_juni_nd_001140 if {
	count(missing_r_juni_nd_001140) == 0
	_full
	_ntp_authenticated({"md5"} | {"md5", "sha1", "sha256"})
	input.declared.ntp_fips_auth_unsupported == true
	count(groups_r_juni_nd_001140) == 0
}

status_r_juni_nd_001140 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001140

else := "Open"

detail_r_juni_nd_001140 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001140", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001140: Not_a_Finding" if r_juni_nd_001140

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001140", concat(", ", missing_r_juni_nd_001140)]) if count(missing_r_juni_nd_001140) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-001140", concat(", ", sort([g | some g in groups_r_juni_nd_001140]))]) if count(groups_r_juni_nd_001140) > 0

else := "JUNI-ND-001140: check failed — every NTP server must use an authentication key of type md5, sha1, sha256 that is a trusted-key (md5 only where declared.ntp_fips_auth_unsupported is true)"

finding_r_juni_nd_001140 := {
	"vuln_id": "V-217339",
	"stig_id": "JUNI-ND-001140",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to authenticate NTP sources using authentication that is cryptographically based.",
	"check_type": "machine",
	"status": status_r_juni_nd_001140,
	"detail": detail_r_juni_nd_001140,
}

# JUNI-ND-001190 | V-217340 | CAT I | machine
missing_r_juni_nd_001190 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_001190 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_001190 := _hidden_in_groups({"system/services/ssh/macs", "system/services/ssh/protocol-version"})

r_juni_nd_001190 if {
	count(missing_r_juni_nd_001190) == 0
	_full
	_ssh_v2_only
	_subset_of(["system", "services", "ssh", "macs"], {"hmac-sha2-256", "hmac-sha2-512"})
	count(groups_r_juni_nd_001190) == 0
}

status_r_juni_nd_001190 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001190

else := "Open"

detail_r_juni_nd_001190 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001190", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001190: Not_a_Finding" if r_juni_nd_001190

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001190", concat(", ", missing_r_juni_nd_001190)]) if count(missing_r_juni_nd_001190) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-001190", concat(", ", sort([g | some g in groups_r_juni_nd_001190]))]) if count(groups_r_juni_nd_001190) > 0

else := "JUNI-ND-001190: check failed — system services ssh protocol-version must be [v2] only; ssh macs must be only hmac-sha2-256, hmac-sha2-512"

finding_r_juni_nd_001190 := {
	"vuln_id": "V-217340",
	"stig_id": "JUNI-ND-001190",
	"severity": "CAT I",
	"rule_title": "The Juniper router must be configured to use FIPS-validated Keyed-Hash Message Authentication Code (HMAC) to protect the integrity of remote maintenance sessions.",
	"check_type": "machine",
	"status": status_r_juni_nd_001190,
	"detail": detail_r_juni_nd_001190,
}

# JUNI-ND-001200 | V-217341 | CAT I | machine
missing_r_juni_nd_001200 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_001200 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_001200 := _hidden_in_groups({"system/services/ssh/ciphers", "system/services/ssh/protocol-version"})

r_juni_nd_001200 if {
	count(missing_r_juni_nd_001200) == 0
	_full
	_ssh_v2_only
	_subset_of(["system", "services", "ssh", "ciphers"], {"aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-cbc", "aes192-cbc", "aes256-cbc", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"})
	count(groups_r_juni_nd_001200) == 0
}

status_r_juni_nd_001200 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001200

else := "Open"

detail_r_juni_nd_001200 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001200", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001200: Not_a_Finding" if r_juni_nd_001200

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001200", concat(", ", missing_r_juni_nd_001200)]) if count(missing_r_juni_nd_001200) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-001200", concat(", ", sort([g | some g in groups_r_juni_nd_001200]))]) if count(groups_r_juni_nd_001200) > 0

else := "JUNI-ND-001200: check failed — system services ssh protocol-version must be [v2] only; ssh ciphers must be FIPS-approved AES modes only"

finding_r_juni_nd_001200 := {
	"vuln_id": "V-217341",
	"stig_id": "JUNI-ND-001200",
	"severity": "CAT I",
	"rule_title": "The Juniper router must be configured to implement cryptographic mechanisms to protect the confidentiality of remote maintenance sessions.",
	"check_type": "machine",
	"status": status_r_juni_nd_001200,
	"detail": detail_r_juni_nd_001200,
}

# JUNI-ND-001210 | V-217342 | CAT II | machine+attestation
# reads: lo0 input filter terms, firewall.policer[]
missing_r_juni_nd_001210 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_001210 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_001210 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "firewall/policer", "interfaces/interface"})

r_juni_nd_001210 if {
	count(missing_r_juni_nd_001210) == 0
	_full
	_lo0_policed
	input.attest.copp_policers_appropriate == true
	count(groups_r_juni_nd_001210) == 0
}

status_r_juni_nd_001210 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001210

else := "Open"

detail_r_juni_nd_001210 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001210", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001210: Not_a_Finding" if r_juni_nd_001210

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001210", concat(", ", missing_r_juni_nd_001210)]) if count(missing_r_juni_nd_001210) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-001210", concat(", ", sort([g | some g in groups_r_juni_nd_001210]))]) if count(groups_r_juni_nd_001210) > 0

else := "JUNI-ND-001210: check failed — a lo0 input filter must police traffic with a configured policer; and input.attest.copp_policers_appropriate must be true (the control-plane filter and policers protect against known DoS attacks per organization-defined safeguards)"

finding_r_juni_nd_001210 := {
	"vuln_id": "V-217342",
	"stig_id": "JUNI-ND-001210",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to protect against known types of Denial of Service (DoS) attacks by employing organization-defined security safeguards.",
	"check_type": "machine+attestation",
	"status": status_r_juni_nd_001210,
	"detail": detail_r_juni_nd_001210,
}

# JUNI-ND-001230 | V-217343 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juni_nd_001230 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_001230 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_001230 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_nd_001230 if {
	count(missing_r_juni_nd_001230) == 0
	_full
	_some_dest_logs("change-log")
	count(groups_r_juni_nd_001230) == 0
}

status_r_juni_nd_001230 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001230

else := "Open"

detail_r_juni_nd_001230 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001230", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001230: Not_a_Finding" if r_juni_nd_001230

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001230", concat(", ", missing_r_juni_nd_001230)]) if count(missing_r_juni_nd_001230) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-001230", concat(", ", sort([g | some g in groups_r_juni_nd_001230]))]) if count(groups_r_juni_nd_001230) > 0

else := "JUNI-ND-001230: check failed — a syslog destination must record facility change-log (or any) at info"

finding_r_juni_nd_001230 := {
	"vuln_id": "V-217343",
	"stig_id": "JUNI-ND-001230",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to generate log records when administrator privileges are modified.",
	"check_type": "machine",
	"status": status_r_juni_nd_001230,
	"detail": detail_r_juni_nd_001230,
}

# JUNI-ND-001240 | V-217344 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juni_nd_001240 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_001240 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_001240 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_nd_001240 if {
	count(missing_r_juni_nd_001240) == 0
	_full
	_some_dest_logs("change-log")
	count(groups_r_juni_nd_001240) == 0
}

status_r_juni_nd_001240 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001240

else := "Open"

detail_r_juni_nd_001240 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001240", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001240: Not_a_Finding" if r_juni_nd_001240

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001240", concat(", ", missing_r_juni_nd_001240)]) if count(missing_r_juni_nd_001240) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-001240", concat(", ", sort([g | some g in groups_r_juni_nd_001240]))]) if count(groups_r_juni_nd_001240) > 0

else := "JUNI-ND-001240: check failed — a syslog destination must record facility change-log (or any) at info"

finding_r_juni_nd_001240 := {
	"vuln_id": "V-217344",
	"stig_id": "JUNI-ND-001240",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to generate log records when administrator privileges are deleted.",
	"check_type": "machine",
	"status": status_r_juni_nd_001240,
	"detail": detail_r_juni_nd_001240,
}

# JUNI-ND-001250 | V-217345 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juni_nd_001250 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_001250 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_001250 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_nd_001250 if {
	count(missing_r_juni_nd_001250) == 0
	_full
	_some_dest_logs("authorization")
	count(groups_r_juni_nd_001250) == 0
}

status_r_juni_nd_001250 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001250

else := "Open"

detail_r_juni_nd_001250 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001250", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001250: Not_a_Finding" if r_juni_nd_001250

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001250", concat(", ", missing_r_juni_nd_001250)]) if count(missing_r_juni_nd_001250) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-001250", concat(", ", sort([g | some g in groups_r_juni_nd_001250]))]) if count(groups_r_juni_nd_001250) > 0

else := "JUNI-ND-001250: check failed — a syslog destination must record facility authorization (or any) at info"

finding_r_juni_nd_001250 := {
	"vuln_id": "V-217345",
	"stig_id": "JUNI-ND-001250",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to generate audit records when successful/unsuccessful logon attempts occur.",
	"check_type": "machine",
	"status": status_r_juni_nd_001250,
	"detail": detail_r_juni_nd_001250,
}

# JUNI-ND-001260 | V-217346 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juni_nd_001260 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_001260 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_001260 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_nd_001260 if {
	count(missing_r_juni_nd_001260) == 0
	_full
	_some_dest_logs("change-log")
	_some_dest_logs("interactive-commands")
	count(groups_r_juni_nd_001260) == 0
}

status_r_juni_nd_001260 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001260

else := "Open"

detail_r_juni_nd_001260 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001260", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001260: Not_a_Finding" if r_juni_nd_001260

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001260", concat(", ", missing_r_juni_nd_001260)]) if count(missing_r_juni_nd_001260) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-001260", concat(", ", sort([g | some g in groups_r_juni_nd_001260]))]) if count(groups_r_juni_nd_001260) > 0

else := "JUNI-ND-001260: check failed — syslog must record change-log and interactive-commands (or any) at info"

finding_r_juni_nd_001260 := {
	"vuln_id": "V-217346",
	"stig_id": "JUNI-ND-001260",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to generate log records for privileged activities.",
	"check_type": "machine",
	"status": status_r_juni_nd_001260,
	"detail": detail_r_juni_nd_001260,
}

# JUNI-ND-001280 | V-217347 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juni_nd_001280 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_001280 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_001280 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_nd_001280 if {
	count(missing_r_juni_nd_001280) == 0
	_full
	_some_dest_logs("authorization")
	count(groups_r_juni_nd_001280) == 0
}

status_r_juni_nd_001280 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001280

else := "Open"

detail_r_juni_nd_001280 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001280", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001280: Not_a_Finding" if r_juni_nd_001280

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001280", concat(", ", missing_r_juni_nd_001280)]) if count(missing_r_juni_nd_001280) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-001280", concat(", ", sort([g | some g in groups_r_juni_nd_001280]))]) if count(groups_r_juni_nd_001280) > 0

else := "JUNI-ND-001280: check failed — a syslog destination must record facility authorization (or any) at info"

finding_r_juni_nd_001280 := {
	"vuln_id": "V-217347",
	"stig_id": "JUNI-ND-001280",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to generate log records when concurrent logons from different workstations occur.",
	"check_type": "machine",
	"status": status_r_juni_nd_001280,
	"detail": detail_r_juni_nd_001280,
}

# JUNI-ND-001300 | V-217348 | CAT II | machine
# reads: system.syslog.host[] (other-routing-engine / scc-master excluded)
missing_r_juni_nd_001300 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_001300 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_001300 := _hidden_in_groups({"system/syslog/host"})

r_juni_nd_001300 if {
	count(missing_r_juni_nd_001300) == 0
	_full
	count({_name(h) | some h in _audit_hosts}) >= 1
	count(groups_r_juni_nd_001300) == 0
}

status_r_juni_nd_001300 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001300

else := "Open"

detail_r_juni_nd_001300 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001300", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001300: Not_a_Finding" if r_juni_nd_001300

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001300", concat(", ", missing_r_juni_nd_001300)]) if count(missing_r_juni_nd_001300) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-001300", concat(", ", sort([g | some g in groups_r_juni_nd_001300]))]) if count(groups_r_juni_nd_001300) > 0

else := "JUNI-ND-001300: check failed — an external syslog host must receive the audit facilities at info"

finding_r_juni_nd_001300 := {
	"vuln_id": "V-217348",
	"stig_id": "JUNI-ND-001300",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to off-load log records onto a different system than the system being audited.",
	"check_type": "machine",
	"status": status_r_juni_nd_001300,
	"detail": detail_r_juni_nd_001300,
}

# JUNI-ND-001340 | V-217349 | CAT II | machine+attestation
# reads: system.syslog
missing_r_juni_nd_001340 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_001340 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_001340 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_nd_001340 if {
	count(missing_r_juni_nd_001340) == 0
	_full
	_logging_enabled
	input.attest.audit_events_cover_local_list == true
	count(groups_r_juni_nd_001340) == 0
}

status_r_juni_nd_001340 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001340

else := "Open"

detail_r_juni_nd_001340 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001340", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001340: Not_a_Finding" if r_juni_nd_001340

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001340", concat(", ", missing_r_juni_nd_001340)]) if count(missing_r_juni_nd_001340) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-001340", concat(", ", sort([g | some g in groups_r_juni_nd_001340]))]) if count(groups_r_juni_nd_001340) > 0

else := "JUNI-ND-001340: check failed — a syslog destination must record facility any at info; and input.attest.audit_events_cover_local_list must be true (the logged facilities capture the locally developed list of auditable events)"

finding_r_juni_nd_001340 := {
	"vuln_id": "V-217349",
	"stig_id": "JUNI-ND-001340",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to generate log records for a locally developed list of auditable events.",
	"check_type": "machine+attestation",
	"status": status_r_juni_nd_001340,
	"detail": detail_r_juni_nd_001340,
}

# JUNI-ND-001360 | V-217350 | CAT I | machine
# reads: system.authentication-order, system.radius-server[], system.tacplus-server[]
missing_r_juni_nd_001360 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_001360 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_001360 := _hidden_in_groups({"system/authentication-order", "system/radius-server", "system/tacplus-server"})

r_juni_nd_001360 if {
	count(missing_r_juni_nd_001360) == 0
	_full
	_aaa_first_n(2)
	count(groups_r_juni_nd_001360) == 0
}

status_r_juni_nd_001360 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001360

else := "Open"

detail_r_juni_nd_001360 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001360", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001360: Not_a_Finding" if r_juni_nd_001360

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001360", concat(", ", missing_r_juni_nd_001360)]) if count(missing_r_juni_nd_001360) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-001360", concat(", ", sort([g | some g in groups_r_juni_nd_001360]))]) if count(groups_r_juni_nd_001360) > 0

else := "JUNI-ND-001360: check failed — the first authentication-order method must be radius or tacplus with at least two servers configured"

finding_r_juni_nd_001360 := {
	"vuln_id": "V-217350",
	"stig_id": "JUNI-ND-001360",
	"severity": "CAT I",
	"rule_title": "The Juniper router must be configured to use at least two authentication servers for the purpose of authenticating users prior to granting administrative access.",
	"check_type": "machine",
	"status": status_r_juni_nd_001360,
	"detail": detail_r_juni_nd_001360,
}

# JUNI-ND-001400 | V-217351 | CAT II | machine
# reads: system.archival.configuration
missing_r_juni_nd_001400 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juni_nd_001400 := false

r_juni_nd_001400 if {
	count(missing_r_juni_nd_001400) == 0
	_on(["system", "archival", "configuration", "transfer-on-commit"])
	count(_entries(["system", "archival", "configuration", "archive-sites"])) > 0
}

status_r_juni_nd_001400 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001400

else := "Open"

detail_r_juni_nd_001400 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001400", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001400: Not_a_Finding" if r_juni_nd_001400

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001400", concat(", ", missing_r_juni_nd_001400)]) if count(missing_r_juni_nd_001400) > 0

else := "JUNI-ND-001400: check failed — system archival configuration transfer-on-commit with at least one archive-site"

finding_r_juni_nd_001400 := {
	"vuln_id": "V-217351",
	"stig_id": "JUNI-ND-001400",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to support organizational requirements to conduct backups of the configuration when changes occur.",
	"check_type": "machine",
	"status": status_r_juni_nd_001400,
	"detail": detail_r_juni_nd_001400,
}

# JUNI-ND-001430 | V-217352 | CAT II | machine+attestation
# reads: security.pki.ca-profile[]
missing_r_juni_nd_001430 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juni_nd_001430 := false

r_juni_nd_001430 if {
	count(missing_r_juni_nd_001430) == 0
	count(_entries(["security", "pki", "ca-profile"])) > 0
	input.attest.pki_ca_profile_is_approved_provider == true
}

status_r_juni_nd_001430 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001430

else := "Open"

detail_r_juni_nd_001430 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001430", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001430: Not_a_Finding" if r_juni_nd_001430

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001430", concat(", ", missing_r_juni_nd_001430)]) if count(missing_r_juni_nd_001430) > 0

else := "JUNI-ND-001430: check failed — a security pki ca-profile must be configured; and input.attest.pki_ca_profile_is_approved_provider must be true (the CA profile names an approved DoD certificate service provider)"

finding_r_juni_nd_001430 := {
	"vuln_id": "V-217352",
	"stig_id": "JUNI-ND-001430",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to obtain its public key certificates from an appropriate certificate policy through an approved service provider.",
	"check_type": "machine+attestation",
	"status": status_r_juni_nd_001430,
	"detail": detail_r_juni_nd_001430,
}

# JUNI-ND-001440 | V-220141 | CAT I | machine
# reads: system.syslog.host[] (other-routing-engine / scc-master excluded)
missing_r_juni_nd_001440 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_nd_001440 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_nd_001440 := _hidden_in_groups({"system/syslog/host"})

r_juni_nd_001440 if {
	count(missing_r_juni_nd_001440) == 0
	_full
	count({_name(h) | some h in _audit_hosts}) >= 2
	count(groups_r_juni_nd_001440) == 0
}

status_r_juni_nd_001440 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001440

else := "Open"

detail_r_juni_nd_001440 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001440", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001440: Not_a_Finding" if r_juni_nd_001440

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001440", concat(", ", missing_r_juni_nd_001440)]) if count(missing_r_juni_nd_001440) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-ND-001440", concat(", ", sort([g | some g in groups_r_juni_nd_001440]))]) if count(groups_r_juni_nd_001440) > 0

else := "JUNI-ND-001440: check failed — at least two syslog hosts must receive the audit facilities at info"

finding_r_juni_nd_001440 := {
	"vuln_id": "V-220141",
	"stig_id": "JUNI-ND-001440",
	"severity": "CAT I",
	"rule_title": "The Juniper router must be configured to send log data to at least two syslog servers for the purpose of forwarding alerts to the administrators and the Information System Security Officers (ISSO).",
	"check_type": "machine",
	"status": status_r_juni_nd_001440,
	"detail": detail_r_juni_nd_001440,
}

# JUNI-ND-001460 | V-220142 | CAT II | machine
# reads: system.master-password
missing_r_juni_nd_001460 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juni_nd_001460 := false

r_juni_nd_001460 if {
	count(missing_r_juni_nd_001460) == 0
	_set(["system", "master-password"])
}

status_r_juni_nd_001460 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001460

else := "Open"

detail_r_juni_nd_001460 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001460", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001460: Not_a_Finding" if r_juni_nd_001460

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001460", concat(", ", missing_r_juni_nd_001460)]) if count(missing_r_juni_nd_001460) > 0

else := "JUNI-ND-001460: check failed — system master-password must be configured"

finding_r_juni_nd_001460 := {
	"vuln_id": "V-220142",
	"stig_id": "JUNI-ND-001460",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured with a master password that is used to generate encrypted keys for shared secrets.",
	"check_type": "machine",
	"status": status_r_juni_nd_001460,
	"detail": detail_r_juni_nd_001460,
}

# JUNI-ND-001470 | V-220143 | CAT I | attestation
missing_r_juni_nd_001470 := []

default r_juni_nd_001470 := false

r_juni_nd_001470 if {
	count(missing_r_juni_nd_001470) == 0
	input.attest.junos_release_vendor_supported == true
}

status_r_juni_nd_001470 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_nd_001470

else := "Open"

detail_r_juni_nd_001470 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-ND-001470", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-ND-001470: Not_a_Finding" if r_juni_nd_001470

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-ND-001470", concat(", ", missing_r_juni_nd_001470)]) if count(missing_r_juni_nd_001470) > 0

else := "JUNI-ND-001470: not attested — input.attest.junos_release_vendor_supported must be true (show version reports a Junos release that is not past Juniper's end-of-support date)"

finding_r_juni_nd_001470 := {
	"vuln_id": "V-220143",
	"stig_id": "JUNI-ND-001470",
	"severity": "CAT I",
	"rule_title": "The Juniper router must be running a Junos release that is currently supported by Juniper Networks.",
	"check_type": "attestation",
	"status": status_r_juni_nd_001470,
	"detail": detail_r_juni_nd_001470,
}

findings := [
	finding_r_juni_nd_000010,
	finding_r_juni_nd_000090,
	finding_r_juni_nd_000100,
	finding_r_juni_nd_000110,
	finding_r_juni_nd_000120,
	finding_r_juni_nd_000140,
	finding_r_juni_nd_000150,
	finding_r_juni_nd_000160,
	finding_r_juni_nd_000210,
	finding_r_juni_nd_000250,
	finding_r_juni_nd_000330,
	finding_r_juni_nd_000380,
	finding_r_juni_nd_000390,
	finding_r_juni_nd_000460,
	finding_r_juni_nd_000470,
	finding_r_juni_nd_000490,
	finding_r_juni_nd_000530,
	finding_r_juni_nd_000550,
	finding_r_juni_nd_000570,
	finding_r_juni_nd_000580,
	finding_r_juni_nd_000590,
	finding_r_juni_nd_000600,
	finding_r_juni_nd_000710,
	finding_r_juni_nd_000870,
	finding_r_juni_nd_000930,
	finding_r_juni_nd_000970,
	finding_r_juni_nd_000990,
	finding_r_juni_nd_001020,
	finding_r_juni_nd_001030,
	finding_r_juni_nd_001060,
	finding_r_juni_nd_001120,
	finding_r_juni_nd_001130,
	finding_r_juni_nd_001140,
	finding_r_juni_nd_001190,
	finding_r_juni_nd_001200,
	finding_r_juni_nd_001210,
	finding_r_juni_nd_001230,
	finding_r_juni_nd_001240,
	finding_r_juni_nd_001250,
	finding_r_juni_nd_001260,
	finding_r_juni_nd_001280,
	finding_r_juni_nd_001300,
	finding_r_juni_nd_001340,
	finding_r_juni_nd_001360,
	finding_r_juni_nd_001400,
	finding_r_juni_nd_001430,
	finding_r_juni_nd_001440,
	finding_r_juni_nd_001460,
	finding_r_juni_nd_001470,
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
