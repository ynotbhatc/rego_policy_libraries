# METADATA
# title: "DISA STIG — Juniper SRX Services Gateway ALG Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_juniper_srx_sg_alg
#   source: disa
#   domains: [network]
#   coverage:
#     checks: 24
#     cited: 24
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.juniper_srx_sg_alg.core

# DISA STIG — Juniper SRX Services Gateway ALG Security Technical Implementation Guide
# V3R3 | Release: 3 Benchmark Date: 30 Jan 2025
# 24 rules — every rule in the catalog (4 CAT I): 11 machine-checked,
# 3 machine-checked plus an attestation, 10 attestation-only (DISA's check is a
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
#   SRX ALG declared facts: user_role_firewall_used (bool), inbound_zones, outbound_zones (zone names)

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
	"applications": {"empty object", "flag", "object"},
	"applications/application": {"empty array", "array"},
	"applications/application/0": {"object"},
	"applications/application/0/name": {"number", "string"},
	"applications/application/0/inactivity-timeout": {"number", "string"},
	"applications/application/0/term": {"empty array", "array"},
	"applications/application/0/term/0": {"object"},
	"applications/application/0/term/0/name": {"number", "string"},
	"applications/application/0/term/0/inactivity-timeout": {"number", "string"},
	"security": {"empty object", "flag", "object"},
	"security/log": {"empty object", "flag", "object"},
	"security/log/mode": {"string"},
	"security/policies": {"empty object", "flag", "object"},
	"security/policies/default-policy": {"empty object", "flag", "object"},
	"security/policies/default-policy/default-action": {"string"},
	"security/policies/default-policy/deny-all": {"empty object", "flag", "object", "true"},
	"security/policies/default-policy/permit-all/0": {"number", "object", "string"},
	"security/policies/default-policy/permit-all": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"security/policies/global": {"empty object", "flag", "object"},
	"security/policies/global/policy": {"empty array", "array"},
	"security/policies/global/policy/0": {"object"},
	"security/policies/global/policy/0/name": {"number", "string"},
	"security/policies/global/policy/0/then": {"empty object", "flag", "object"},
	"security/policies/global/policy/0/then/log/0": {"number", "object", "string"},
	"security/policies/global/policy/0/then/log": {"empty object", "flag", "object", "true"},
	"security/policies/policy": {"empty array", "array"},
	"security/policies/policy/0": {"object"},
	"security/policies/policy/0/name": {"number", "string"},
	"security/policies/policy/0/from-zone-name": {"string"},
	"security/policies/policy/0/policy": {"empty array", "array"},
	"security/policies/policy/0/policy/0": {"object"},
	"security/policies/policy/0/policy/0/name": {"number", "string"},
	"security/policies/policy/0/policy/0/match": {"empty object", "flag", "object"},
	"security/policies/policy/0/policy/0/match/source-identity": {"empty array", "array", "string"},
	"security/policies/policy/0/policy/0/match/source-identity/0": {"string"},
	"security/policies/policy/0/policy/0/then": {"empty object", "flag", "object"},
	"security/policies/policy/0/policy/0/then/log/0": {"number", "object", "string"},
	"security/policies/policy/0/policy/0/then/log": {"empty object", "flag", "object", "true"},
	"security/policies/policy/0/to-zone-name": {"string"},
	"security/screen": {"empty object", "flag", "object"},
	"security/screen/ids-option": {"empty array", "array"},
	"security/screen/ids-option/0": {"object"},
	"security/screen/ids-option/0/name": {"number", "string"},
	"security/zones": {"empty object", "flag", "object"},
	"security/zones/security-zone": {"empty array", "array"},
	"security/zones/security-zone/0": {"object"},
	"security/zones/security-zone/0/host-inbound-traffic": {"empty object", "flag", "object"},
	"security/zones/security-zone/0/host-inbound-traffic/system-services": {"empty array", "array"},
	"security/zones/security-zone/0/host-inbound-traffic/system-services/0": {"object"},
	"security/zones/security-zone/0/host-inbound-traffic/system-services/0/except/0": {"number", "object", "string"},
	"security/zones/security-zone/0/host-inbound-traffic/system-services/0/except": {"empty object", "flag", "true"},
	"security/zones/security-zone/0/host-inbound-traffic/system-services/0/name": {"number", "string"},
	"security/zones/security-zone/0/interfaces": {"empty array", "array"},
	"security/zones/security-zone/0/interfaces/0": {"object"},
	"security/zones/security-zone/0/interfaces/0/name": {"number", "string"},
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic": {"empty object", "flag", "object"},
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic/system-services": {"empty array", "array"},
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic/system-services/0": {"object"},
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic/system-services/0/except/0": {"number", "object", "string"},
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic/system-services/0/except": {"empty object", "flag", "true"},
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic/system-services/0/name": {"number", "string"},
	"security/zones/security-zone/0/name": {"number", "string"},
	"security/zones/security-zone/0/screen": {"string"},
	"system": {"empty object", "flag", "object"},
	"system/services": {"empty object", "flag", "object"},
	"system/services/dhcp/0": {"number", "object", "string"},
	"system/services/dhcp": {"empty object", "flag", "object", "true"},
	"system/services/dhcp-local-server/0": {"number", "object", "string"},
	"system/services/dhcp-local-server": {"empty object", "flag", "object", "true"},
	"system/services/dns/0": {"number", "object", "string"},
	"system/services/dns": {"empty object", "flag", "object", "true"},
	"system/syslog": {"empty object", "flag", "object"},
	"system/syslog/file": {"empty array", "array"},
	"system/syslog/file/0": {"object"},
	"system/syslog/file/0/name": {"number", "string"},
	"system/syslog/file/0/contents": {"empty array", "array"},
	"system/syslog/file/0/contents/0": {"object"},
	"system/syslog/file/0/contents/0/any": {"empty object", "flag", "true"},
	"system/syslog/file/0/contents/0/info": {"empty object", "flag", "true"},
	"system/syslog/file/0/contents/0/name": {"number", "string"},
	"system/syslog/file/0/match": {"string"},
	"system/syslog/file/0/match-strings": {"empty array", "array", "string"},
	"system/syslog/file/0/match-strings/0": {"string"},
}

# entries that the rules find by an identifier: path -> the keys that can carry it
_entry_identifiers := {
	"security/screen/ids-option/0": ["name"],
	"security/zones/security-zone/0": ["name"],
	"security/zones/security-zone/0/host-inbound-traffic/system-services/0": ["name"],
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic/system-services/0": ["name"],
	"system/syslog/file/0/contents/0": ["name"],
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

_level_11 := _below(_level_10)

_read_values := [x | some level in [_level_1, _level_2, _level_3, _level_4, _level_5, _level_6, _level_7, _level_8, _level_9, _level_10, _level_11]; some x in level]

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

# ── SRX zones, screens, policies ───────────────────────────────────────────────────────────────
_zones := _entries(["security", "zones", "security-zone"])

_zone_named(n) := z if {
	some z in _zones
	_name(z) == n
}

_screens := {_name(s) | some s in _entries(["security", "screen", "ids-option"])}

_zone_screened(n) if _str_in(_zone_named(n), ["screen"]) in _screens

_contexts := _entries(["security", "policies", "policy"])

# every security policy, with its zone context ("" for global policies)
_policies := array.concat(
	[[_str_in(c, ["from-zone-name"]), _str_in(c, ["to-zone-name"]), p] | some c in _contexts; some p in _entries_in(c, ["policy"])],
	[["", "", p] | some p in _entries(["security", "policies", "global", "policy"])],
)

_policy_logs(p) if _get(p, ["then", "log"])

_zone_has_policy(n, side) if {
	some x in _policies
	x[side] == n
}

_decl_list(k) := v if {
	v := input.declared[k]
	is_array(v)
}

_service_names_in(holder) := {_name(s) | some s in _entries_in(holder, ["host-inbound-traffic", "system-services"])}

# a security zone or one of its interfaces offers system service svc (named, or through "all")
_zone_offers(svc) if {
	some z in _zones
	some h in array.concat([z], _entries_in(z, ["interfaces"]))
	_holder_offers(h, svc)
}

_zone_service_names_all := {n |
	some z in _zones
	some holder in array.concat([z], _entries_in(z, ["interfaces"]))
	some n in _service_names_in(holder)
}

_zone_monitored(n, _) if _zone_screened(n)

_zone_monitored(n, side) if _zone_has_policy(n, side)

_rt_flow_file if {
	some f in _syslog_files
	contains(_str_in(f, ["match"]), "RT_FLOW_SESSION")
}

_rt_flow_file if {
	some f in _syslog_files
	some s in _strs_in(f, ["match-strings"])
	contains(s, "RT_FLOW_SESSION")
}

_rt_flow_file if {
	_str(["security", "log", "mode"]) == "event"
	some f in _syslog_files
	_logs(f, "any")
	not _get(f, ["match"])
	not _get(f, ["match-strings"])
}

_timeout_ok(o) if {
	t := _n_in(o, ["inactivity-timeout"])
	is_number(t)
	t >= 1
	t <= 900
}

_local_apps_timeout_ok if {
	every a in _entries(["applications", "application"]) {
		_app_timeout_ok(a)
	}
}

_app_timeout_ok(a) if {
	count(_entries_in(a, ["term"])) == 0
	_timeout_ok(a)
}

_app_timeout_ok(a) if {
	count(_entries_in(a, ["term"])) > 0
	every t in _entries_in(a, ["term"]) {
		_timeout_ok(t)
	}
}

# JUSX-AG-000019 | V-214518 | CAT II | machine
# reads: security.policies.policy[].policy[].match.source-identity
missing_r_jusx_ag_000019 := [concat(".", p) | some p in [["config"], ["declared", "user_role_firewall_used"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ag_000019 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ag_000019 := _hidden_in_groups({"security/policies/policy"})

r_jusx_ag_000019 if {
	count(missing_r_jusx_ag_000019) == 0
	_full
	input.declared.user_role_firewall_used == true
	count(_contexts) > 0
	every c in _contexts {
		some p in _entries_in(c, ["policy"])
		_strs_in(p, ["match", "source-identity"])
	}
	is_boolean(input.declared.user_role_firewall_used)
	count(groups_r_jusx_ag_000019) == 0
}

default na_r_jusx_ag_000019 := false

na_r_jusx_ag_000019 if {
	input.declared.user_role_firewall_used == false
}

status_r_jusx_ag_000019 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_jusx_ag_000019

else := "Not_a_Finding" if r_jusx_ag_000019

else := "Open"

detail_r_jusx_ag_000019 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000019", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000019: Not_Applicable — declared.user_role_firewall_used is false (user-based firewall policies not used)" if na_r_jusx_ag_000019

else := "JUSX-AG-000019: Not_a_Finding" if r_jusx_ag_000019

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000019", concat(", ", missing_r_jusx_ag_000019)]) if count(missing_r_jusx_ag_000019) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-AG-000019", concat(", ", sort([g | some g in groups_r_jusx_ag_000019]))]) if count(groups_r_jusx_ag_000019) > 0

else := "JUSX-AG-000019: check failed — with a user role firewall, every zone-pair policy context must have a policy matching source-identity"

finding_r_jusx_ag_000019 := {
	"vuln_id": "V-214518",
	"stig_id": "JUSX-AG-000019",
	"severity": "CAT II",
	"rule_title": "For User Role Firewalls, the Juniper SRX Services Gateway Firewall must employ user attribute-based security policies to enforce approved authorizations for logical access to information and system resources.",
	"check_type": "machine",
	"status": status_r_jusx_ag_000019,
	"detail": detail_r_jusx_ag_000019,
}

# JUSX-AG-000036 | V-214519 | CAT II | attestation
missing_r_jusx_ag_000036 := []

default r_jusx_ag_000036 := false

r_jusx_ag_000036 if {
	count(missing_r_jusx_ag_000036) == 0
	input.attest.firewall_log_actions_match_terms == true
}

status_r_jusx_ag_000036 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000036

else := "Open"

detail_r_jusx_ag_000036 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000036", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000036: Not_a_Finding" if r_jusx_ag_000036

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000036", concat(", ", missing_r_jusx_ag_000036)]) if count(missing_r_jusx_ag_000036) > 0

else := "JUSX-AG-000036: not attested — input.attest.firewall_log_actions_match_terms must be true (show firewall log shows the configured term action (A/D) for denied or restricted traffic)"

finding_r_jusx_ag_000036 := {
	"vuln_id": "V-214519",
	"stig_id": "JUSX-AG-000036",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must generate log records when firewall filters, security screens and security policies are invoked and the traffic is denied or restricted.",
	"check_type": "attestation",
	"status": status_r_jusx_ag_000036,
	"detail": detail_r_jusx_ag_000036,
}

# JUSX-AG-000037 | V-214520 | CAT II | attestation
missing_r_jusx_ag_000037 := []

default r_jusx_ag_000037 := false

r_jusx_ag_000037 if {
	count(missing_r_jusx_ag_000037) == 0
	input.attest.firewall_log_records_zone_access_denials == true
}

status_r_jusx_ag_000037 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000037

else := "Open"

detail_r_jusx_ag_000037 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000037", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000037: Not_a_Finding" if r_jusx_ag_000037

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000037", concat(", ", missing_r_jusx_ag_000037)]) if count(missing_r_jusx_ag_000037) > 0

else := "JUSX-AG-000037: not attested — input.attest.firewall_log_records_zone_access_denials must be true (show firewall log records unsuccessful attempts to access security zones with the matching action)"

finding_r_jusx_ag_000037 := {
	"vuln_id": "V-214520",
	"stig_id": "JUSX-AG-000037",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must generate audit records when unsuccessful attempts to access security zones occur.",
	"check_type": "attestation",
	"status": status_r_jusx_ag_000037,
	"detail": detail_r_jusx_ag_000037,
}

# JUSX-AG-000057 | V-214521 | CAT II | attestation
missing_r_jusx_ag_000057 := []

default r_jusx_ag_000057 := false

r_jusx_ag_000057 if {
	count(missing_r_jusx_ag_000057) == 0
	input.attest.traffic_logs_reach_syslog_server == true
}

status_r_jusx_ag_000057 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000057

else := "Open"

detail_r_jusx_ag_000057 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000057", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000057: Not_a_Finding" if r_jusx_ag_000057

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000057", concat(", ", missing_r_jusx_ag_000057)]) if count(missing_r_jusx_ag_000057) > 0

else := "JUSX-AG-000057: not attested — input.attest.traffic_logs_reach_syslog_server must be true (the syslog server files show the SRX traffic logs arriving)"

finding_r_jusx_ag_000057 := {
	"vuln_id": "V-214521",
	"stig_id": "JUSX-AG-000057",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must be configured to support centralized management and configuration of the audit log.",
	"check_type": "attestation",
	"status": status_r_jusx_ag_000057,
	"detail": detail_r_jusx_ag_000057,
}

# JUSX-AG-000063 | V-214522 | CAT II | machine
# reads: system.syslog.file[].match/match-strings/contents, security.log.mode
missing_r_jusx_ag_000063 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ag_000063 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ag_000063 := _hidden_in_groups({"security/log/mode", "system/syslog/file"})

r_jusx_ag_000063 if {
	count(missing_r_jusx_ag_000063) == 0
	_full
	_rt_flow_file
	count(groups_r_jusx_ag_000063) == 0
}

status_r_jusx_ag_000063 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000063

else := "Open"

detail_r_jusx_ag_000063 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000063", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000063: Not_a_Finding" if r_jusx_ag_000063

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000063", concat(", ", missing_r_jusx_ag_000063)]) if count(missing_r_jusx_ag_000063) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-AG-000063", concat(", ", sort([g | some g in groups_r_jusx_ag_000063]))]) if count(groups_r_jusx_ag_000063) > 0

else := "JUSX-AG-000063: check failed — a local syslog file must capture RT_FLOW_SESSION events (match/match-strings RT_FLOW_SESSION, or facility any at info with security log mode event)"

finding_r_jusx_ag_000063 := {
	"vuln_id": "V-214522",
	"stig_id": "JUSX-AG-000063",
	"severity": "CAT II",
	"rule_title": "In the event that communications with the Syslog server is lost, the Juniper SRX Services Gateway must continue to queue traffic log records locally.",
	"check_type": "machine",
	"status": status_r_jusx_ag_000063,
	"detail": detail_r_jusx_ag_000063,
}

# JUSX-AG-000083 | V-214523 | CAT II | attestation
missing_r_jusx_ag_000083 := []

default r_jusx_ag_000083 := false

r_jusx_ag_000083 if {
	count(missing_r_jusx_ag_000083) == 0
	input.attest.services_match_documented_role == true
}

status_r_jusx_ag_000083 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000083

else := "Open"

detail_r_jusx_ag_000083 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000083", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000083: Not_a_Finding" if r_jusx_ag_000083

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000083", concat(", ", missing_r_jusx_ag_000083)]) if count(missing_r_jusx_ag_000083) > 0

else := "JUSX-AG-000083: not attested — input.attest.services_match_documented_role must be true (show system license lists only services that are part of the documented role)"

finding_r_jusx_ag_000083 := {
	"vuln_id": "V-214523",
	"stig_id": "JUSX-AG-000083",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must disable or remove unnecessary network services and functions that are not used as part of its role in the architecture.",
	"check_type": "attestation",
	"status": status_r_jusx_ag_000083,
	"detail": detail_r_jusx_ag_000083,
}

# JUSX-AG-000084 | V-214524 | CAT II | machine
# reads: security.zones host-inbound-traffic
missing_r_jusx_ag_000084 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ag_000084 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ag_000084 := _hidden_in_groups({"security/zones/security-zone"})

r_jusx_ag_000084 if {
	count(missing_r_jusx_ag_000084) == 0
	_full
	_zone_holders_typed(_zones)
	not _zone_offers("ntp")
	count(groups_r_jusx_ag_000084) == 0
}

status_r_jusx_ag_000084 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000084

else := "Open"

detail_r_jusx_ag_000084 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000084", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000084: Not_a_Finding" if r_jusx_ag_000084

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000084", concat(", ", missing_r_jusx_ag_000084)]) if count(missing_r_jusx_ag_000084) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-AG-000084", concat(", ", sort([g | some g in groups_r_jusx_ag_000084]))]) if count(groups_r_jusx_ag_000084) > 0

else := "JUSX-AG-000084: check failed — no security zone or zone interface may list ntp in host-inbound-traffic system-services"

finding_r_jusx_ag_000084 := {
	"vuln_id": "V-214524",
	"stig_id": "JUSX-AG-000084",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must not be configured as an NTP server since providing this network service is unrelated to the role as a firewall.",
	"check_type": "machine",
	"status": status_r_jusx_ag_000084,
	"detail": detail_r_jusx_ag_000084,
}

# JUSX-AG-000085 | V-214525 | CAT II | machine
# reads: system.services.dns
missing_r_jusx_ag_000085 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ag_000085 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ag_000085 := _hidden_in_groups({"system/services/dns"})

r_jusx_ag_000085 if {
	count(missing_r_jusx_ag_000085) == 0
	_full
	not _set(["system", "services", "dns"])
	count(groups_r_jusx_ag_000085) == 0
}

status_r_jusx_ag_000085 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000085

else := "Open"

detail_r_jusx_ag_000085 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000085", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000085: Not_a_Finding" if r_jusx_ag_000085

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000085", concat(", ", missing_r_jusx_ag_000085)]) if count(missing_r_jusx_ag_000085) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-AG-000085", concat(", ", sort([g | some g in groups_r_jusx_ag_000085]))]) if count(groups_r_jusx_ag_000085) > 0

else := "JUSX-AG-000085: check failed — no system services dns stanza may exist"

finding_r_jusx_ag_000085 := {
	"vuln_id": "V-214525",
	"stig_id": "JUSX-AG-000085",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must not be configured as a DNS proxy since providing this network service is unrelated to the role as a Firewall.",
	"check_type": "machine",
	"status": status_r_jusx_ag_000085,
	"detail": detail_r_jusx_ag_000085,
}

# JUSX-AG-000086 | V-214526 | CAT II | machine
# reads: system.services.dhcp, system.services.dhcp-local-server
missing_r_jusx_ag_000086 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ag_000086 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ag_000086 := _hidden_in_groups({"system/services/dhcp", "system/services/dhcp-local-server"})

r_jusx_ag_000086 if {
	count(missing_r_jusx_ag_000086) == 0
	_full
	not _set(["system", "services", "dhcp"])
	not _set(["system", "services", "dhcp-local-server"])
	count(groups_r_jusx_ag_000086) == 0
}

status_r_jusx_ag_000086 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000086

else := "Open"

detail_r_jusx_ag_000086 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000086", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000086: Not_a_Finding" if r_jusx_ag_000086

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000086", concat(", ", missing_r_jusx_ag_000086)]) if count(missing_r_jusx_ag_000086) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-AG-000086", concat(", ", sort([g | some g in groups_r_jusx_ag_000086]))]) if count(groups_r_jusx_ag_000086) > 0

else := "JUSX-AG-000086: check failed — no system services dhcp (or dhcp-local-server) stanza may exist"

finding_r_jusx_ag_000086 := {
	"vuln_id": "V-214526",
	"stig_id": "JUSX-AG-000086",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must not be configured as a DHCP server since providing this network service is unrelated to the role as a Firewall.",
	"check_type": "machine",
	"status": status_r_jusx_ag_000086,
	"detail": detail_r_jusx_ag_000086,
}

# JUSX-AG-000087 | V-214527 | CAT II | attestation
missing_r_jusx_ag_000087 := []

default r_jusx_ag_000087 := false

r_jusx_ag_000087 if {
	count(missing_r_jusx_ag_000087) == 0
	input.attest.security_services_disabled_per_ppsm_cal == true
}

status_r_jusx_ag_000087 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000087

else := "Open"

detail_r_jusx_ag_000087 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000087", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000087: Not_a_Finding" if r_jusx_ag_000087

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000087", concat(", ", missing_r_jusx_ag_000087)]) if count(missing_r_jusx_ag_000087) > 0

else := "JUSX-AG-000087: not attested — input.attest.security_services_disabled_per_ppsm_cal must be true (functions, ports, protocols and services identified on the PPSM CAL are disabled under security services)"

finding_r_jusx_ag_000087 := {
	"vuln_id": "V-214527",
	"stig_id": "JUSX-AG-000087",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must be configured to prohibit or restrict the use of unauthorized functions, ports, protocols, and/or services, as defined in the PPSM CAL, vulnerability assessments.",
	"check_type": "attestation",
	"status": status_r_jusx_ag_000087,
	"detail": detail_r_jusx_ag_000087,
}

# JUSX-AG-000105 | V-214528 | CAT II | machine+attestation
# reads: applications.application[].inactivity-timeout / term[].inactivity-timeout
missing_r_jusx_ag_000105 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ag_000105 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ag_000105 := _hidden_in_groups({"applications/application"})

r_jusx_ag_000105 if {
	count(missing_r_jusx_ag_000105) == 0
	_full
	_local_apps_timeout_ok
	input.attest.predefined_application_timeouts_le_900 == true
	count(groups_r_jusx_ag_000105) == 0
}

status_r_jusx_ag_000105 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000105

else := "Open"

detail_r_jusx_ag_000105 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000105", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000105: Not_a_Finding" if r_jusx_ag_000105

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000105", concat(", ", missing_r_jusx_ag_000105)]) if count(missing_r_jusx_ag_000105) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-AG-000105", concat(", ", sort([g | some g in groups_r_jusx_ag_000105]))]) if count(groups_r_jusx_ag_000105) > 0

else := "JUSX-AG-000105: check failed — every locally created application (and each of its terms) must set inactivity-timeout 1..900 seconds; and input.attest.predefined_application_timeouts_le_900 must be true (show security policy details shows an inactivity timeout of 900 seconds or less for any / junos- applications in use)"

finding_r_jusx_ag_000105 := {
	"vuln_id": "V-214528",
	"stig_id": "JUSX-AG-000105",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must terminate all communications sessions associated with user traffic after 15 minutes or less of inactivity.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_ag_000105,
	"detail": detail_r_jusx_ag_000105,
}

# JUSX-AG-000120 | V-214529 | CAT I | machine
# reads: security.screen.ids-option[], security.zones.security-zone[].screen
missing_r_jusx_ag_000120 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ag_000120 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ag_000120 := _hidden_in_groups({"security/screen/ids-option", "security/zones/security-zone"})

r_jusx_ag_000120 if {
	count(missing_r_jusx_ag_000120) == 0
	_full
	count(_screens) > 0
	count(_zones) > 0
	every z in _zones {
		_zone_screened(_name(z))
	}
	count(groups_r_jusx_ag_000120) == 0
}

status_r_jusx_ag_000120 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000120

else := "Open"

detail_r_jusx_ag_000120 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000120", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000120: Not_a_Finding" if r_jusx_ag_000120

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000120", concat(", ", missing_r_jusx_ag_000120)]) if count(missing_r_jusx_ag_000120) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-AG-000120", concat(", ", sort([g | some g in groups_r_jusx_ag_000120]))]) if count(groups_r_jusx_ag_000120) > 0

else := "JUSX-AG-000120: check failed — security screen ids-option must be configured and every security zone must bind an existing screen"

finding_r_jusx_ag_000120 := {
	"vuln_id": "V-214529",
	"stig_id": "JUSX-AG-000120",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway Firewall providing content filtering must protect against known and unknown types of denial-of-service (DoS) attacks by implementing statistics-based screens.",
	"check_type": "machine",
	"status": status_r_jusx_ag_000120,
	"detail": detail_r_jusx_ag_000120,
}

# JUSX-AG-000121 | V-214530 | CAT II | attestation
missing_r_jusx_ag_000121 := []

default r_jusx_ag_000121 := false

r_jusx_ag_000121 if {
	count(missing_r_jusx_ag_000121) == 0
	input.attest.perimeter_load_balancing_demonstrated == true
}

status_r_jusx_ag_000121 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000121

else := "Open"

detail_r_jusx_ag_000121 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000121", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000121: Not_a_Finding" if r_jusx_ag_000121

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000121", concat(", ", missing_r_jusx_ag_000121)]) if count(missing_r_jusx_ag_000121) > 0

else := "JUSX-AG-000121: not attested — input.attest.perimeter_load_balancing_demonstrated must be true (the site demonstrated load balancing on the perimeter firewall)"

finding_r_jusx_ag_000121 := {
	"vuln_id": "V-214530",
	"stig_id": "JUSX-AG-000121",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must implement load balancing on the perimeter firewall, at a minimum, to limit the effects of known and unknown types of denial-of-service (DoS) attacks on the network.",
	"check_type": "attestation",
	"status": status_r_jusx_ag_000121,
	"detail": detail_r_jusx_ag_000121,
}

# JUSX-AG-000122 | V-214531 | CAT I | machine
# reads: security.screen.ids-option[], security.zones.security-zone[].screen
missing_r_jusx_ag_000122 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ag_000122 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ag_000122 := _hidden_in_groups({"security/screen/ids-option", "security/zones/security-zone"})

r_jusx_ag_000122 if {
	count(missing_r_jusx_ag_000122) == 0
	_full
	count(_screens) > 0
	count(_zones) > 0
	every z in _zones {
		_zone_screened(_name(z))
	}
	count(groups_r_jusx_ag_000122) == 0
}

status_r_jusx_ag_000122 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000122

else := "Open"

detail_r_jusx_ag_000122 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000122", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000122: Not_a_Finding" if r_jusx_ag_000122

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000122", concat(", ", missing_r_jusx_ag_000122)]) if count(missing_r_jusx_ag_000122) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-AG-000122", concat(", ", sort([g | some g in groups_r_jusx_ag_000122]))]) if count(groups_r_jusx_ag_000122) > 0

else := "JUSX-AG-000122: check failed — security screen ids-option must be configured and every security zone must bind an existing screen"

finding_r_jusx_ag_000122 := {
	"vuln_id": "V-214531",
	"stig_id": "JUSX-AG-000122",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway Firewall must protect against known types of denial-of-service (DoS) attacks by implementing signature-based screens.",
	"check_type": "machine",
	"status": status_r_jusx_ag_000122,
	"detail": detail_r_jusx_ag_000122,
}

# JUSX-AG-000124 | V-214532 | CAT II | machine
# reads: security.zones.security-zone[].screen
missing_r_jusx_ag_000124 := [concat(".", p) | some p in [["config"], ["declared", "outbound_zones"]]; not _collected(p)]

default r_jusx_ag_000124 := false

r_jusx_ag_000124 if {
	count(missing_r_jusx_ag_000124) == 0
	count(_decl_list("outbound_zones")) > 0
	every n in _decl_list("outbound_zones") {
		_zone_screened(n)
	}
}

status_r_jusx_ag_000124 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000124

else := "Open"

detail_r_jusx_ag_000124 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000124", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000124: Not_a_Finding" if r_jusx_ag_000124

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000124", concat(", ", missing_r_jusx_ag_000124)]) if count(missing_r_jusx_ag_000124) > 0

else := "JUSX-AG-000124: check failed — every declared outbound zone must bind an existing screen"

finding_r_jusx_ag_000124 := {
	"vuln_id": "V-214532",
	"stig_id": "JUSX-AG-000124",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must block outbound traffic containing known and unknown denial-of-service (DoS) attacks to protect against the use of internal information systems to launch any DoS attacks against other networks or endpoints.",
	"check_type": "machine",
	"status": status_r_jusx_ag_000124,
	"detail": detail_r_jusx_ag_000124,
}

# JUSX-AG-000126 | V-214533 | CAT II | attestation
missing_r_jusx_ag_000126 := []

default r_jusx_ag_000126 := false

r_jusx_ag_000126 if {
	count(missing_r_jusx_ag_000126) == 0
	input.attest.policies_allow_only_authorized_sources_destinations == true
}

status_r_jusx_ag_000126 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000126

else := "Open"

detail_r_jusx_ag_000126 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000126", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000126: Not_a_Finding" if r_jusx_ag_000126

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000126", concat(", ", missing_r_jusx_ag_000126)]) if count(missing_r_jusx_ag_000126) > 0

else := "JUSX-AG-000126: not attested — input.attest.policies_allow_only_authorized_sources_destinations must be true (no security policy permits traffic outside the authorized sources and destinations list)"

finding_r_jusx_ag_000126 := {
	"vuln_id": "V-214533",
	"stig_id": "JUSX-AG-000126",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must only allow inbound communications from organization-defined authorized sources routed to organization-defined authorized destinations.",
	"check_type": "attestation",
	"status": status_r_jusx_ag_000126,
	"detail": detail_r_jusx_ag_000126,
}

# JUSX-AG-000127 | V-214534 | CAT II | attestation
missing_r_jusx_ag_000127 := []

default r_jusx_ag_000127 := false

r_jusx_ag_000127 if {
	count(missing_r_jusx_ag_000127) == 0
	input.attest.srx_fails_closed == true
}

status_r_jusx_ag_000127 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000127

else := "Open"

detail_r_jusx_ag_000127 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000127", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000127: Not_a_Finding" if r_jusx_ag_000127

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000127", concat(", ", missing_r_jusx_ag_000127)]) if count(missing_r_jusx_ag_000127) > 0

else := "JUSX-AG-000127: not attested — input.attest.srx_fails_closed must be true (architecture documentation and configuration show the SRX fails closed)"

finding_r_jusx_ag_000127 := {
	"vuln_id": "V-214534",
	"stig_id": "JUSX-AG-000127",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must be configured to fail securely in the event of an operational failure of the firewall filtering or boundary protection function.",
	"check_type": "attestation",
	"status": status_r_jusx_ag_000127,
	"detail": detail_r_jusx_ag_000127,
}

# JUSX-AG-000128 | V-214535 | CAT II | machine
# reads: security.policies.default-policy
missing_r_jusx_ag_000128 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ag_000128 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ag_000128 := _hidden_in_groups({"security/policies/default-policy", "security/policies/default-policy/default-action", "security/policies/default-policy/deny-all", "security/policies/default-policy/permit-all"})

r_jusx_ag_000128 if {
	count(missing_r_jusx_ag_000128) == 0
	_full
	_on(["security", "policies", "default-policy", "deny-all"])
	not _set(["security", "policies", "default-policy", "default-action"])
	not _set(["security", "policies", "default-policy", "permit-all"])
	count(groups_r_jusx_ag_000128) == 0
}

r_jusx_ag_000128 if {
	count(missing_r_jusx_ag_000128) == 0
	_full
	_str(["security", "policies", "default-policy", "default-action"]) == "deny-all"
	not _set(["security", "policies", "default-policy", "permit-all"])
	count(groups_r_jusx_ag_000128) == 0
}

r_jusx_ag_000128 if {
	count(missing_r_jusx_ag_000128) == 0
	_full
	not _set(["security", "policies", "default-policy"])
	count(groups_r_jusx_ag_000128) == 0
}

status_r_jusx_ag_000128 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000128

else := "Open"

detail_r_jusx_ag_000128 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000128", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000128: Not_a_Finding" if r_jusx_ag_000128

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000128", concat(", ", missing_r_jusx_ag_000128)]) if count(missing_r_jusx_ag_000128) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-AG-000128", concat(", ", sort([g | some g in groups_r_jusx_ag_000128]))]) if count(groups_r_jusx_ag_000128) > 0

else := "JUSX-AG-000128: check failed — security policies default-policy must be deny-all (or unchanged from the deny-all default)"

finding_r_jusx_ag_000128 := {
	"vuln_id": "V-214535",
	"stig_id": "JUSX-AG-000128",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must deny network communications traffic by default and allow network communications traffic by exception (i.e., deny all, permit by exception).",
	"check_type": "machine",
	"status": status_r_jusx_ag_000128,
	"detail": detail_r_jusx_ag_000128,
}

# JUSX-AG-000132 | V-214536 | CAT II | attestation
missing_r_jusx_ag_000132 := []

default r_jusx_ag_000132 := false

r_jusx_ag_000132 if {
	count(missing_r_jusx_ag_000132) == 0
	input.attest.icmp_filtering_meets_dod_requirements == true
}

status_r_jusx_ag_000132 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000132

else := "Open"

detail_r_jusx_ag_000132 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000132", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000132: Not_a_Finding" if r_jusx_ag_000132

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000132", concat(", ", missing_r_jusx_ag_000132)]) if count(missing_r_jusx_ag_000132) > 0

else := "JUSX-AG-000132: not attested — input.attest.icmp_filtering_meets_dod_requirements must be true (firewall family inet ICMP handling meets DoD requirements)"

finding_r_jusx_ag_000132 := {
	"vuln_id": "V-214536",
	"stig_id": "JUSX-AG-000132",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must configure ICMP to meet DoD requirements.",
	"check_type": "attestation",
	"status": status_r_jusx_ag_000132,
	"detail": detail_r_jusx_ag_000132,
}

# JUSX-AG-000144 | V-214537 | CAT I | machine
# reads: security zones screen, security policies contexts
missing_r_jusx_ag_000144 := [concat(".", p) | some p in [["config"], ["declared", "inbound_zones"]]; not _collected(p)]

default r_jusx_ag_000144 := false

r_jusx_ag_000144 if {
	count(missing_r_jusx_ag_000144) == 0
	count(_decl_list("inbound_zones")) > 0
	every n in _decl_list("inbound_zones") {
		_zone_monitored(n, 0)
	}
}

status_r_jusx_ag_000144 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000144

else := "Open"

detail_r_jusx_ag_000144 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000144", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000144: Not_a_Finding" if r_jusx_ag_000144

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000144", concat(", ", missing_r_jusx_ag_000144)]) if count(missing_r_jusx_ag_000144) > 0

else := "JUSX-AG-000144: check failed — every declared inbound zone must bind a screen or be the from-zone of a security policy"

finding_r_jusx_ag_000144 := {
	"vuln_id": "V-214537",
	"stig_id": "JUSX-AG-000144",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway Firewall must continuously monitor all inbound communications traffic for unusual/unauthorized activities or conditions.",
	"check_type": "machine",
	"status": status_r_jusx_ag_000144,
	"detail": detail_r_jusx_ag_000144,
}

# JUSX-AG-000145 | V-214538 | CAT I | machine
# reads: security zones screen, security policies contexts
missing_r_jusx_ag_000145 := [concat(".", p) | some p in [["config"], ["declared", "outbound_zones"]]; not _collected(p)]

default r_jusx_ag_000145 := false

r_jusx_ag_000145 if {
	count(missing_r_jusx_ag_000145) == 0
	count(_decl_list("outbound_zones")) > 0
	every n in _decl_list("outbound_zones") {
		_zone_monitored(n, 1)
	}
}

status_r_jusx_ag_000145 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000145

else := "Open"

detail_r_jusx_ag_000145 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000145", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000145: Not_a_Finding" if r_jusx_ag_000145

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000145", concat(", ", missing_r_jusx_ag_000145)]) if count(missing_r_jusx_ag_000145) > 0

else := "JUSX-AG-000145: check failed — every declared outbound zone must bind a screen or be the to-zone of a security policy"

finding_r_jusx_ag_000145 := {
	"vuln_id": "V-214538",
	"stig_id": "JUSX-AG-000145",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway Firewall must continuously monitor outbound communications traffic for unusual/unauthorized activities or conditions.",
	"check_type": "machine",
	"status": status_r_jusx_ag_000145,
	"detail": detail_r_jusx_ag_000145,
}

# JUSX-AG-000146 | V-214539 | CAT II | machine+attestation
# reads: security.policies ... then.log
missing_r_jusx_ag_000146 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ag_000146 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ag_000146 := _hidden_in_groups({"security/policies/global/policy", "security/policies/policy"})

r_jusx_ag_000146 if {
	count(missing_r_jusx_ag_000146) == 0
	_full
	count(_policies) > 0
	every x in _policies {
		_policy_logs(x[2])
	}
	input.attest.zone_alerts_forwarded_to_isso_issm == true
	count(groups_r_jusx_ag_000146) == 0
}

status_r_jusx_ag_000146 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000146

else := "Open"

detail_r_jusx_ag_000146 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000146", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000146: Not_a_Finding" if r_jusx_ag_000146

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000146", concat(", ", missing_r_jusx_ag_000146)]) if count(missing_r_jusx_ag_000146) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-AG-000146", concat(", ", sort([g | some g in groups_r_jusx_ag_000146]))]) if count(groups_r_jusx_ag_000146) > 0

else := "JUSX-AG-000146: check failed — every security policy must set then log; and input.attest.zone_alerts_forwarded_to_isso_issm must be true (the policy logs/traps for each zone are forwarded as alerts to the ISSO and ISSM)"

finding_r_jusx_ag_000146 := {
	"vuln_id": "V-214539",
	"stig_id": "JUSX-AG-000146",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must generate an alert to, at a minimum, the ISSO and ISSM when unusual/unauthorized activities or conditions are detected during continuous monitoring of communications traffic as it traverses inbound or outbound across internal security boundaries.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_ag_000146,
	"detail": detail_r_jusx_ag_000146,
}

# JUSX-AG-000147 | V-214540 | CAT II | attestation
missing_r_jusx_ag_000147 := []

default r_jusx_ag_000147 := false

r_jusx_ag_000147 if {
	count(missing_r_jusx_ag_000147) == 0
	input.attest.authoritative_threat_alerts_configured == true
}

status_r_jusx_ag_000147 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000147

else := "Open"

detail_r_jusx_ag_000147 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000147", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000147: Not_a_Finding" if r_jusx_ag_000147

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000147", concat(", ", missing_r_jusx_ag_000147)]) if count(missing_r_jusx_ag_000147) > 0

else := "JUSX-AG-000147: not attested — input.attest.authoritative_threat_alerts_configured must be true (each threat on the ISSM/ISSO list has a logging policy, screen or filter whose alert reaches the ISSO and ISSM)"

finding_r_jusx_ag_000147 := {
	"vuln_id": "V-214540",
	"stig_id": "JUSX-AG-000147",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must generate an alert that can be forwarded to, at a minimum, the ISSO and ISSM when threats identified by authoritative sources are detected.",
	"check_type": "attestation",
	"status": status_r_jusx_ag_000147,
	"detail": detail_r_jusx_ag_000147,
}

# JUSX-AG-000150 | V-214541 | CAT II | machine+attestation
# reads: security.screen, zones screen, policies then.log
missing_r_jusx_ag_000150 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ag_000150 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ag_000150 := _hidden_in_groups({"security/policies/global/policy", "security/policies/policy", "security/screen/ids-option", "security/zones/security-zone"})

r_jusx_ag_000150 if {
	count(missing_r_jusx_ag_000150) == 0
	_full
	count(_screens) > 0
	some z in _zones
	_zone_screened(_name(z))
	count(_policies) > 0
	every x in _policies {
		_policy_logs(x[2])
	}
	input.attest.dos_alerts_forwarded_to_isso_issm == true
	count(groups_r_jusx_ag_000150) == 0
}

status_r_jusx_ag_000150 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ag_000150

else := "Open"

detail_r_jusx_ag_000150 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-AG-000150", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-AG-000150: Not_a_Finding" if r_jusx_ag_000150

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-AG-000150", concat(", ", missing_r_jusx_ag_000150)]) if count(missing_r_jusx_ag_000150) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-AG-000150", concat(", ", sort([g | some g in groups_r_jusx_ag_000150]))]) if count(groups_r_jusx_ag_000150) > 0

else := "JUSX-AG-000150: check failed — a DoS screen must be bound to a zone and every security policy must set then log; and input.attest.dos_alerts_forwarded_to_isso_issm must be true (DoS screen/policy alerts are forwarded to the ISSO and ISSM)"

finding_r_jusx_ag_000150 := {
	"vuln_id": "V-214541",
	"stig_id": "JUSX-AG-000150",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway Firewall must generate an alert that can be forwarded to, at a minimum, the ISSO and ISSM when DoS incidents are detected.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_ag_000150,
	"detail": detail_r_jusx_ag_000150,
}

findings := [
	finding_r_jusx_ag_000019,
	finding_r_jusx_ag_000036,
	finding_r_jusx_ag_000037,
	finding_r_jusx_ag_000057,
	finding_r_jusx_ag_000063,
	finding_r_jusx_ag_000083,
	finding_r_jusx_ag_000084,
	finding_r_jusx_ag_000085,
	finding_r_jusx_ag_000086,
	finding_r_jusx_ag_000087,
	finding_r_jusx_ag_000105,
	finding_r_jusx_ag_000120,
	finding_r_jusx_ag_000121,
	finding_r_jusx_ag_000122,
	finding_r_jusx_ag_000124,
	finding_r_jusx_ag_000126,
	finding_r_jusx_ag_000127,
	finding_r_jusx_ag_000128,
	finding_r_jusx_ag_000132,
	finding_r_jusx_ag_000144,
	finding_r_jusx_ag_000145,
	finding_r_jusx_ag_000146,
	finding_r_jusx_ag_000147,
	finding_r_jusx_ag_000150,
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
