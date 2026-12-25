# METADATA
# title: "DISA STIG — Juniper SRX Services Gateway IDPS Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_juniper_srx_sg_idps
#   source: disa
#   domains: [network]
#   coverage:
#     checks: 28
#     cited: 28
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.juniper_srx_sg_idps.core

# DISA STIG — Juniper SRX Services Gateway IDPS Security Technical Implementation Guide
# V2R1 | Release: 1 Benchmark Date: 24 Jul 2024
# 28 rules — every rule in the catalog (1 CAT I): 12 machine-checked,
# 13 machine-checked plus an attestation, 3 attestation-only (DISA's check is a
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
#   SRX IDPS declared facts: outbound_zones (zone names, VPN zones included)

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
	"security": {"empty object", "flag", "object"},
	"security/alarms": {"empty object", "flag", "object"},
	"security/alarms/potential-violation": {"empty object", "flag", "object"},
	"security/alarms/potential-violation/idp": {"empty object", "flag", "true"},
	"security/idp": {"empty object", "flag", "object"},
	"security/idp/active-policy": {"string"},
	"security/idp/custom-attack": {"empty array", "array"},
	"security/idp/custom-attack/0": {"object"},
	"security/idp/custom-attack/0/attack-type": {"empty object", "flag", "object"},
	"security/idp/custom-attack/0/attack-type/anomaly/0": {"number", "object", "string"},
	"security/idp/custom-attack/0/attack-type/anomaly": {"empty object", "flag", "object", "true"},
	"security/idp/custom-attack/0/name": {"number", "string"},
	"security/idp/default-policy": {"string"},
	"security/idp/dynamic-attack-group": {"empty array", "array"},
	"security/idp/dynamic-attack-group/0": {"object"},
	"security/idp/dynamic-attack-group/0/name": {"number", "string"},
	"security/idp/idp-policy": {"empty array", "array"},
	"security/idp/idp-policy/0": {"object"},
	"security/idp/idp-policy/0/name": {"number", "string"},
	"security/idp/idp-policy/0/rulebase-ips": {"empty object", "flag", "object"},
	"security/idp/idp-policy/0/rulebase-ips/rule": {"empty array", "array"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0": {"object"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/name": {"number", "string"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/match": {"empty object", "flag", "object"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/match/attacks": {"empty object", "flag", "object"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/match/attacks/custom-attack-groups/0": {"number", "string"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/match/attacks/custom-attack-groups": {"array", "number", "string"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/match/attacks/custom-attacks": {"empty array", "array", "string"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/match/attacks/custom-attacks/0": {"string"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/match/attacks/dynamic-attack-groups/0": {"number", "string"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/match/attacks/dynamic-attack-groups": {"array", "number", "string"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/match/attacks/predefined-attack-groups": {"empty array", "array", "string"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/match/attacks/predefined-attack-groups/0": {"string"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/match/attacks/predefined-attacks/0": {"number", "string"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/match/attacks/predefined-attacks": {"array", "number", "string"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/then": {"empty object", "flag", "object"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/then/action": {"empty object", "flag", "object"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/then/action/*/0": {"number", "object", "string"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/then/action/*": {"empty object", "flag", "object", "true"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/then/notification": {"empty object", "flag", "object"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/then/notification/log-attacks": {"empty object", "flag", "object"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/then/notification/log-attacks/alert/0": {"number", "object", "string"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/then/notification/log-attacks/alert": {"empty object", "flag", "true"},
	"security/idp/idp-policy/0/rulebase-ips/rule/0/then/severity": {"string"},
	"security/idp/security-package": {"empty object", "flag", "object"},
	"security/idp/security-package/automatic": {"empty object", "flag", "object"},
	"security/idp/security-package/automatic/enable": {"empty object", "flag", "true"},
	"security/policies": {"empty object", "flag", "object"},
	"security/policies/global": {"empty object", "flag", "object"},
	"security/policies/global/policy": {"empty array", "array"},
	"security/policies/global/policy/0": {"object"},
	"security/policies/global/policy/0/name": {"number", "string"},
	"security/policies/global/policy/0/then": {"empty object", "flag", "object"},
	"security/policies/global/policy/0/then/permit": {"empty object", "flag", "object"},
	"security/policies/global/policy/0/then/permit/application-services": {"empty object", "flag", "object"},
	"security/policies/global/policy/0/then/permit/application-services/idp": {"empty object", "flag", "true"},
	"security/policies/global/policy/0/then/permit/application-services/idp-policy": {"string"},
	"security/policies/policy": {"empty array", "array"},
	"security/policies/policy/0": {"object"},
	"security/policies/policy/0/name": {"number", "string"},
	"security/policies/policy/0/from-zone-name": {"string"},
	"security/policies/policy/0/policy": {"empty array", "array"},
	"security/policies/policy/0/policy/0": {"object"},
	"security/policies/policy/0/policy/0/name": {"number", "string"},
	"security/policies/policy/0/policy/0/then": {"empty object", "flag", "object"},
	"security/policies/policy/0/policy/0/then/permit": {"empty object", "flag", "object"},
	"security/policies/policy/0/policy/0/then/permit/application-services": {"empty object", "flag", "object"},
	"security/policies/policy/0/policy/0/then/permit/application-services/idp": {"empty object", "flag", "true"},
	"security/policies/policy/0/policy/0/then/permit/application-services/idp-policy": {"string"},
	"security/policies/policy/0/to-zone-name": {"string"},
	"security/utm": {"empty object", "flag", "object"},
	"security/utm/feature-profile": {"empty object", "flag", "object"},
	"security/utm/feature-profile/anti-virus/0": {"number", "object", "string"},
	"security/utm/feature-profile/anti-virus": {"empty object", "flag", "object", "true"},
	"security/utm/utm-policy": {"empty array", "array"},
	"security/utm/utm-policy/0": {"object"},
	"security/utm/utm-policy/0/name": {"number", "string"},
	"system": {"empty object", "flag", "object"},
}

# entries that the rules find by an identifier: path -> the keys that can carry it
_entry_identifiers := {
	"security/idp/custom-attack/0": ["name"],
	"security/idp/idp-policy/0": ["name"],
}

# objects the rules read under every key: pattern -> {step: the keys it leaves out}
_any_key_steps := {
	"security/idp/idp-policy/0/rulebase-ips/rule/0/then/action": {"*": []},
}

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

_level_12 := _below(_level_11)

_read_values := [x | some level in [_level_1, _level_2, _level_3, _level_4, _level_5, _level_6, _level_7, _level_8, _level_9, _level_10, _level_11, _level_12]; some x in level]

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

# IDP policies in force: security idp active-policy / default-policy, and every idp-policy a security policy applies
_appsvc(p) := _get(p, ["then", "permit", "application-services"])

_policy_idp_names := {n |
	some x in _policies
	n := _str_in(_appsvc(x[2]), ["idp-policy"])
}

_idp_bound(x) if _str_in(_appsvc(x[2]), ["idp-policy"])

_idp_bound(x) if _on_in(_appsvc(x[2]), ["idp"])

_idp_active_names := {n | some k in ["active-policy", "default-policy"]; n := _str(["security", "idp", k])} | _policy_idp_names

_idp_active := [p | some p in _entries(["security", "idp", "idp-policy"]); _name(p) in _idp_active_names]

_idp_rules := [r | some p in _idp_active; some r in _entries_in(p, ["rulebase-ips", "rule"])]

# an active IDP policy with rules exists and some security policy applies IDP (bound to a zone pair)
_idp_in_force if {
	count(_idp_rules) > 0
	some x in _policies
	_idp_bound(x)
}

# the one action in force of a rule; undefined (the rule then fails) when there is none, or more than one
_action(r) := k if {
	a := _get(r, ["then", "action"])
	is_object(a)
	ks := _active_keys(a)
	count(ks) == 1
	some k in ks
}

_blocking := {"drop-packet", "drop-connection", "close-client", "close-server", "close-client-and-server"}

_rule_alerts(r) if _get(r, ["then", "notification", "log-attacks", "alert"])

_rule_signature(r) if {
	some k in ["predefined-attacks", "predefined-attack-groups", "custom-attacks", "custom-attack-groups", "dynamic-attack-groups"]
	_get(r, ["match", "attacks", k])
}

_anomaly_names := {_name(a) | some a in _entries(["security", "idp", "custom-attack"]); _get(a, ["attack-type", "anomaly"])}

_rule_anomaly(r) if {
	some n in _strs_in(r, ["match", "attacks", "custom-attacks"])
	n in _anomaly_names
}

_rule_anomaly(r) if {
	some n in _strs_in(r, ["match", "attacks", "predefined-attack-groups"])
	contains(lower(n), "anomal")
}

_zone_idp(n) if {
	some x in _policies
	x[1] == n
	_idp_bound(x)
}

# JUSX-IP-000001 | V-214610 | CAT II | machine
# reads: security.alarms.potential-violation.idp
missing_r_jusx_ip_000001 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000001 := false

r_jusx_ip_000001 if {
	count(missing_r_jusx_ip_000001) == 0
	_on(["security", "alarms", "potential-violation", "idp"])
}

status_r_jusx_ip_000001 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000001

else := "Open"

detail_r_jusx_ip_000001 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000001", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000001: Not_a_Finding" if r_jusx_ip_000001

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000001", concat(", ", missing_r_jusx_ip_000001)]) if count(missing_r_jusx_ip_000001) > 0

else := "JUSX-IP-000001: check failed — security alarms potential-violation idp must be set"

finding_r_jusx_ip_000001 := {
	"vuln_id": "V-214610",
	"stig_id": "JUSX-IP-000001",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must provide audit record generation capability for detecting events based on implementation of policy filters, rules, and signatures.",
	"check_type": "machine",
	"status": status_r_jusx_ip_000001,
	"detail": detail_r_jusx_ip_000001,
}

# JUSX-IP-000002 | V-214611 | CAT II | attestation
missing_r_jusx_ip_000002 := []

default r_jusx_ip_000002 := false

r_jusx_ip_000002 if {
	count(missing_r_jusx_ip_000002) == 0
	input.attest.idp_policies_block_ppsm_restricted_traffic == true
}

status_r_jusx_ip_000002 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000002

else := "Open"

detail_r_jusx_ip_000002 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000002", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000002: Not_a_Finding" if r_jusx_ip_000002

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000002", concat(", ", missing_r_jusx_ip_000002)]) if count(missing_r_jusx_ip_000002) > 0

else := "JUSX-IP-000002: not attested — input.attest.idp_policies_block_ppsm_restricted_traffic must be true (security/IDP policies block or restrict the traffic the PPSM CAL and vulnerability assessments identify as harmful)"

finding_r_jusx_ip_000002 := {
	"vuln_id": "V-214611",
	"stig_id": "JUSX-IP-000002",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must enforce approved authorizations by restricting or blocking the flow of harmful or suspicious communications traffic within the network as defined in the PPSM CAL and vulnerability assessments.",
	"check_type": "attestation",
	"status": status_r_jusx_ip_000002,
	"detail": detail_r_jusx_ip_000002,
}

# JUSX-IP-000003 | V-214612 | CAT II | machine
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000003 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ip_000003 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ip_000003 := _hidden_in_groups({"security/idp/active-policy", "security/idp/default-policy", "security/idp/idp-policy", "security/policies/global/policy", "security/policies/policy"})

r_jusx_ip_000003 if {
	count(missing_r_jusx_ip_000003) == 0
	_full
	_idp_in_force
	every r in _idp_rules {
		_action(r)
		not _action(r) in {"no-action", "ignore-connection"}
	}
	count(groups_r_jusx_ip_000003) == 0
}

status_r_jusx_ip_000003 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000003

else := "Open"

detail_r_jusx_ip_000003 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000003", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000003: Not_a_Finding" if r_jusx_ip_000003

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000003", concat(", ", missing_r_jusx_ip_000003)]) if count(missing_r_jusx_ip_000003) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-IP-000003", concat(", ", sort([g | some g in groups_r_jusx_ip_000003]))]) if count(groups_r_jusx_ip_000003) > 0

else := "JUSX-IP-000003: check failed — active IDP rulebases must not use no-action or ignore-connection"

finding_r_jusx_ip_000003 := {
	"vuln_id": "V-214612",
	"stig_id": "JUSX-IP-000003",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must restrict or block harmful or suspicious communications traffic between interconnected networks based on attribute- and content-based inspection of the source, destination, headers, and/or content of the communications traffic.",
	"check_type": "machine",
	"status": status_r_jusx_ip_000003,
	"detail": detail_r_jusx_ip_000003,
}

# JUSX-IP-000004 | V-214613 | CAT II | machine
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000004 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ip_000004 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ip_000004 := _hidden_in_groups({"security/idp/active-policy", "security/idp/default-policy", "security/idp/idp-policy", "security/policies/global/policy", "security/policies/policy"})

r_jusx_ip_000004 if {
	count(missing_r_jusx_ip_000004) == 0
	_full
	_idp_in_force
	every r in _idp_rules {
		_str_in(r, ["then", "severity"]) in {"info", "warning", "minor", "major", "critical"}
	}
	count(groups_r_jusx_ip_000004) == 0
}

status_r_jusx_ip_000004 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000004

else := "Open"

detail_r_jusx_ip_000004 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000004", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000004: Not_a_Finding" if r_jusx_ip_000004

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000004", concat(", ", missing_r_jusx_ip_000004)]) if count(missing_r_jusx_ip_000004) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-IP-000004", concat(", ", sort([g | some g in groups_r_jusx_ip_000004]))]) if count(groups_r_jusx_ip_000004) > 0

else := "JUSX-IP-000004: check failed — every active IDP rule must set a severity"

finding_r_jusx_ip_000004 := {
	"vuln_id": "V-214613",
	"stig_id": "JUSX-IP-000004",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must provide audit record generation with a configurable severity and escalation level capability.",
	"check_type": "machine",
	"status": status_r_jusx_ip_000004,
	"detail": detail_r_jusx_ip_000004,
}

# JUSX-IP-000005 | V-214614 | CAT II | machine
# reads: security policies to-zone application-services idp-policy, security.idp
missing_r_jusx_ip_000005 := [concat(".", p) | some p in [["config"], ["declared", "outbound_zones"]]; not _collected(p)]

default r_jusx_ip_000005 := false

r_jusx_ip_000005 if {
	count(missing_r_jusx_ip_000005) == 0
	count(_decl_list("outbound_zones")) > 0
	every n in _decl_list("outbound_zones") {
		_zone_idp(n)
	}
}

status_r_jusx_ip_000005 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000005

else := "Open"

detail_r_jusx_ip_000005 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000005", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000005: Not_a_Finding" if r_jusx_ip_000005

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000005", concat(", ", missing_r_jusx_ip_000005)]) if count(missing_r_jusx_ip_000005) > 0

else := "JUSX-IP-000005: check failed — every declared outbound zone (including VPN zones) must be the to-zone of a security policy applying IDP"

finding_r_jusx_ip_000005 := {
	"vuln_id": "V-214614",
	"stig_id": "JUSX-IP-000005",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must block outbound traffic containing known and unknown DoS attacks by ensuring that rules are applied to outbound communications traffic.",
	"check_type": "machine",
	"status": status_r_jusx_ip_000005,
	"detail": detail_r_jusx_ip_000005,
}

# JUSX-IP-000006 | V-214615 | CAT II | machine
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000006 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000006 := false

r_jusx_ip_000006 if {
	count(missing_r_jusx_ip_000006) == 0
	_idp_in_force
	some r in _idp_rules
	_rule_signature(r)
}

status_r_jusx_ip_000006 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000006

else := "Open"

detail_r_jusx_ip_000006 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000006", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000006: Not_a_Finding" if r_jusx_ip_000006

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000006", concat(", ", missing_r_jusx_ip_000006)]) if count(missing_r_jusx_ip_000006) > 0

else := "JUSX-IP-000006: check failed — an active, zone-bound IDP rule must match signature attack objects"

finding_r_jusx_ip_000006 := {
	"vuln_id": "V-214615",
	"stig_id": "JUSX-IP-000006",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must block outbound traffic containing known and unknown DoS attacks by ensuring that signature-based objects are applied to outbound communications traffic.",
	"check_type": "machine",
	"status": status_r_jusx_ip_000006,
	"detail": detail_r_jusx_ip_000006,
}

# JUSX-IP-000007 | V-214616 | CAT II | machine
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000007 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000007 := false

r_jusx_ip_000007 if {
	count(missing_r_jusx_ip_000007) == 0
	_idp_in_force
	some r in _idp_rules
	_rule_anomaly(r)
}

status_r_jusx_ip_000007 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000007

else := "Open"

detail_r_jusx_ip_000007 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000007", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000007: Not_a_Finding" if r_jusx_ip_000007

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000007", concat(", ", missing_r_jusx_ip_000007)]) if count(missing_r_jusx_ip_000007) > 0

else := "JUSX-IP-000007: check failed — an active, zone-bound IDP rule must match anomaly attack objects"

finding_r_jusx_ip_000007 := {
	"vuln_id": "V-214616",
	"stig_id": "JUSX-IP-000007",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must block outbound traffic containing known and unknown DoS attacks by ensuring that anomaly-based attack objects are applied to outbound communications traffic.",
	"check_type": "machine",
	"status": status_r_jusx_ip_000007,
	"detail": detail_r_jusx_ip_000007,
}

# JUSX-IP-000008 | V-214617 | CAT II | machine
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000008 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000008 := false

r_jusx_ip_000008 if {
	count(missing_r_jusx_ip_000008) == 0
	_idp_in_force
	some r in _idp_rules
	_rule_signature(r)
}

status_r_jusx_ip_000008 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000008

else := "Open"

detail_r_jusx_ip_000008 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000008", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000008: Not_a_Finding" if r_jusx_ip_000008

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000008", concat(", ", missing_r_jusx_ip_000008)]) if count(missing_r_jusx_ip_000008) > 0

else := "JUSX-IP-000008: check failed — an active, zone-bound IDP rule must match signature attack objects"

finding_r_jusx_ip_000008 := {
	"vuln_id": "V-214617",
	"stig_id": "JUSX-IP-000008",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must detect, at a minimum, mobile code that is unsigned or exhibiting unusual behavior, has not undergone a risk assessment, or is prohibited for use based on a risk assessment.",
	"check_type": "machine",
	"status": status_r_jusx_ip_000008,
	"detail": detail_r_jusx_ip_000008,
}

# JUSX-IP-000009 | V-214618 | CAT II | machine
# reads: security policies to-zone application-services idp-policy, security.idp
missing_r_jusx_ip_000009 := [concat(".", p) | some p in [["config"], ["declared", "outbound_zones"]]; not _collected(p)]

default r_jusx_ip_000009 := false

r_jusx_ip_000009 if {
	count(missing_r_jusx_ip_000009) == 0
	count(_decl_list("outbound_zones")) > 0
	every n in _decl_list("outbound_zones") {
		_zone_idp(n)
	}
	_idp_in_force
	some r in _idp_rules
	_rule_signature(r)
	some r2 in _idp_rules
	_rule_anomaly(r2)
}

status_r_jusx_ip_000009 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000009

else := "Open"

detail_r_jusx_ip_000009 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000009", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000009: Not_a_Finding" if r_jusx_ip_000009

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000009", concat(", ", missing_r_jusx_ip_000009)]) if count(missing_r_jusx_ip_000009) > 0

else := "JUSX-IP-000009: check failed — every declared outbound zone must apply IDP, with signature and anomaly attack objects in force"

finding_r_jusx_ip_000009 := {
	"vuln_id": "V-214618",
	"stig_id": "JUSX-IP-000009",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must block any prohibited mobile code at the enclave boundary when it is detected.",
	"check_type": "machine",
	"status": status_r_jusx_ip_000009,
	"detail": detail_r_jusx_ip_000009,
}

# JUSX-IP-000010 | V-214619 | CAT I | attestation
missing_r_jusx_ip_000010 := []

default r_jusx_ip_000010 := false

r_jusx_ip_000010 if {
	count(missing_r_jusx_ip_000010) == 0
	input.attest.idp_security_package_current == true
}

status_r_jusx_ip_000010 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000010

else := "Open"

detail_r_jusx_ip_000010 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000010", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000010: Not_a_Finding" if r_jusx_ip_000010

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000010", concat(", ", missing_r_jusx_ip_000010)]) if count(missing_r_jusx_ip_000010) > 0

else := "JUSX-IP-000010: not attested — input.attest.idp_security_package_current must be true (show security idp security-package-version matches the latest available and approved release)"

finding_r_jusx_ip_000010 := {
	"vuln_id": "V-214619",
	"stig_id": "JUSX-IP-000010",
	"severity": "CAT I",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must install updates for predefined signature objects, applications signatures, IDPS policy templates, and device software when new releases are available in accordance with organizational configuration management policy and procedures.",
	"check_type": "attestation",
	"status": status_r_jusx_ip_000010,
	"detail": detail_r_jusx_ip_000010,
}

# JUSX-IP-000011 | V-214620 | CAT II | machine+attestation
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000011 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ip_000011 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ip_000011 := _hidden_in_groups({"security/idp/active-policy", "security/idp/default-policy", "security/idp/idp-policy", "security/policies/global/policy", "security/policies/policy"})

r_jusx_ip_000011 if {
	count(missing_r_jusx_ip_000011) == 0
	_full
	_idp_in_force
	every r in _idp_rules {
		_action(r) in _blocking
	}
	input.attest.idp_blocks_db_code_injection == true
	count(groups_r_jusx_ip_000011) == 0
}

status_r_jusx_ip_000011 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000011

else := "Open"

detail_r_jusx_ip_000011 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000011", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000011: Not_a_Finding" if r_jusx_ip_000011

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000011", concat(", ", missing_r_jusx_ip_000011)]) if count(missing_r_jusx_ip_000011) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-IP-000011", concat(", ", sort([g | some g in groups_r_jusx_ip_000011]))]) if count(groups_r_jusx_ip_000011) > 0

else := "JUSX-IP-000011: check failed — active IDP rules must block (drop/close); and input.attest.idp_blocks_db_code_injection must be true (an attack group or rule blocks code injection attacks against databases)"

finding_r_jusx_ip_000011 := {
	"vuln_id": "V-214620",
	"stig_id": "JUSX-IP-000011",
	"severity": "CAT II",
	"rule_title": "To protect against unauthorized data mining, the Juniper Networks SRX Series Gateway IDPS must prevent code injection attacks launched against data storage objects, including, at a minimum, databases, database records, queries, and fields.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_ip_000011,
	"detail": detail_r_jusx_ip_000011,
}

# JUSX-IP-000012 | V-214621 | CAT II | machine+attestation
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000012 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ip_000012 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ip_000012 := _hidden_in_groups({"security/idp/active-policy", "security/idp/default-policy", "security/idp/idp-policy", "security/policies/global/policy", "security/policies/policy"})

r_jusx_ip_000012 if {
	count(missing_r_jusx_ip_000012) == 0
	_full
	_idp_in_force
	every r in _idp_rules {
		_action(r) in _blocking
	}
	input.attest.idp_blocks_app_code_injection == true
	count(groups_r_jusx_ip_000012) == 0
}

status_r_jusx_ip_000012 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000012

else := "Open"

detail_r_jusx_ip_000012 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000012", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000012: Not_a_Finding" if r_jusx_ip_000012

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000012", concat(", ", missing_r_jusx_ip_000012)]) if count(missing_r_jusx_ip_000012) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-IP-000012", concat(", ", sort([g | some g in groups_r_jusx_ip_000012]))]) if count(groups_r_jusx_ip_000012) > 0

else := "JUSX-IP-000012: check failed — active IDP rules must block (drop/close); and input.attest.idp_blocks_app_code_injection must be true (an attack group or rule blocks code injection attacks against applications)"

finding_r_jusx_ip_000012 := {
	"vuln_id": "V-214621",
	"stig_id": "JUSX-IP-000012",
	"severity": "CAT II",
	"rule_title": "To protect against unauthorized data mining, the Juniper Networks SRX Series Gateway IDPS must prevent code injection attacks launched against application objects, including, at a minimum, application URLs and application code.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_ip_000012,
	"detail": detail_r_jusx_ip_000012,
}

# JUSX-IP-000013 | V-214622 | CAT II | machine+attestation
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000013 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ip_000013 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ip_000013 := _hidden_in_groups({"security/idp/active-policy", "security/idp/default-policy", "security/idp/idp-policy", "security/policies/global/policy", "security/policies/policy"})

r_jusx_ip_000013 if {
	count(missing_r_jusx_ip_000013) == 0
	_full
	_idp_in_force
	every r in _idp_rules {
		_action(r) in _blocking
	}
	input.attest.idp_blocks_sql_injection == true
	count(groups_r_jusx_ip_000013) == 0
}

status_r_jusx_ip_000013 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000013

else := "Open"

detail_r_jusx_ip_000013 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000013", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000013: Not_a_Finding" if r_jusx_ip_000013

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000013", concat(", ", missing_r_jusx_ip_000013)]) if count(missing_r_jusx_ip_000013) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-IP-000013", concat(", ", sort([g | some g in groups_r_jusx_ip_000013]))]) if count(groups_r_jusx_ip_000013) > 0

else := "JUSX-IP-000013: check failed — active IDP rules must block (drop/close); and input.attest.idp_blocks_sql_injection must be true (an attack group or rule blocks SQL injection attacks against data storage objects)"

finding_r_jusx_ip_000013 := {
	"vuln_id": "V-214622",
	"stig_id": "JUSX-IP-000013",
	"severity": "CAT II",
	"rule_title": "To protect against unauthorized data mining, the Juniper Networks SRX Series Gateway IDPS must prevent SQL injection attacks launched against data storage objects, including, at a minimum, databases, database records, and database fields.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_ip_000013,
	"detail": detail_r_jusx_ip_000013,
}

# JUSX-IP-000014 | V-214623 | CAT II | machine+attestation
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000014 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000014 := false

r_jusx_ip_000014 if {
	count(missing_r_jusx_ip_000014) == 0
	_idp_in_force
	some r in _idp_rules
	_rule_signature(r)
	input.attest.idp_detects_db_code_injection == true
}

status_r_jusx_ip_000014 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000014

else := "Open"

detail_r_jusx_ip_000014 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000014", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000014: Not_a_Finding" if r_jusx_ip_000014

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000014", concat(", ", missing_r_jusx_ip_000014)]) if count(missing_r_jusx_ip_000014) > 0

else := "JUSX-IP-000014: check failed — an active, zone-bound IDP rule must match attack objects; and input.attest.idp_detects_db_code_injection must be true (an attack group or rule monitors code injection against data storage objects)"

finding_r_jusx_ip_000014 := {
	"vuln_id": "V-214623",
	"stig_id": "JUSX-IP-000014",
	"severity": "CAT II",
	"rule_title": "To protect against unauthorized data mining, the Juniper Networks SRX Series Gateway IDPS must detect code injection attacks launched against data storage objects, including, at a minimum, databases, database records, queries, and fields.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_ip_000014,
	"detail": detail_r_jusx_ip_000014,
}

# JUSX-IP-000015 | V-214624 | CAT II | machine+attestation
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000015 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000015 := false

r_jusx_ip_000015 if {
	count(missing_r_jusx_ip_000015) == 0
	_idp_in_force
	some r in _idp_rules
	_rule_signature(r)
	input.attest.idp_detects_app_code_injection == true
}

status_r_jusx_ip_000015 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000015

else := "Open"

detail_r_jusx_ip_000015 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000015", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000015: Not_a_Finding" if r_jusx_ip_000015

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000015", concat(", ", missing_r_jusx_ip_000015)]) if count(missing_r_jusx_ip_000015) > 0

else := "JUSX-IP-000015: check failed — an active, zone-bound IDP rule must match attack objects; and input.attest.idp_detects_app_code_injection must be true (an attack group or rule monitors code injection against application objects)"

finding_r_jusx_ip_000015 := {
	"vuln_id": "V-214624",
	"stig_id": "JUSX-IP-000015",
	"severity": "CAT II",
	"rule_title": "To protect against unauthorized data mining, the Juniper Networks SRX Series Gateway IDPS must detect code injection attacks launched against application objects, including, at a minimum, application URLs and application code.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_ip_000015,
	"detail": detail_r_jusx_ip_000015,
}

# JUSX-IP-000016 | V-214625 | CAT II | machine+attestation
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000016 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000016 := false

r_jusx_ip_000016 if {
	count(missing_r_jusx_ip_000016) == 0
	_idp_in_force
	some r in _idp_rules
	_rule_signature(r)
	input.attest.idp_detects_sql_injection == true
}

status_r_jusx_ip_000016 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000016

else := "Open"

detail_r_jusx_ip_000016 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000016", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000016: Not_a_Finding" if r_jusx_ip_000016

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000016", concat(", ", missing_r_jusx_ip_000016)]) if count(missing_r_jusx_ip_000016) > 0

else := "JUSX-IP-000016: check failed — an active, zone-bound IDP rule must match attack objects; and input.attest.idp_detects_sql_injection must be true (an attack group or rule monitors SQL injection against data storage objects)"

finding_r_jusx_ip_000016 := {
	"vuln_id": "V-214625",
	"stig_id": "JUSX-IP-000016",
	"severity": "CAT II",
	"rule_title": "To protect against unauthorized data mining, the Juniper Networks SRX Series Gateway IDPS must detect SQL injection attacks launched against data storage objects, including, at a minimum, databases, database records, and database fields.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_ip_000016,
	"detail": detail_r_jusx_ip_000016,
}

# JUSX-IP-000017 | V-214626 | CAT II | machine
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000017 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000017 := false

r_jusx_ip_000017 if {
	count(missing_r_jusx_ip_000017) == 0
	_idp_in_force
	some r in _idp_rules
	_rule_anomaly(r)
}

status_r_jusx_ip_000017 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000017

else := "Open"

detail_r_jusx_ip_000017 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000017", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000017: Not_a_Finding" if r_jusx_ip_000017

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000017", concat(", ", missing_r_jusx_ip_000017)]) if count(missing_r_jusx_ip_000017) > 0

else := "JUSX-IP-000017: check failed — an active, zone-bound IDP rule must match anomaly attack objects"

finding_r_jusx_ip_000017 := {
	"vuln_id": "V-214626",
	"stig_id": "JUSX-IP-000017",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must protect against or limit the effects of known and unknown types of Denial of Service (DoS) attacks by employing rate-based attack prevention behavior analysis.",
	"check_type": "machine",
	"status": status_r_jusx_ip_000017,
	"detail": detail_r_jusx_ip_000017,
}

# JUSX-IP-000018 | V-214627 | CAT II | machine
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000018 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000018 := false

r_jusx_ip_000018 if {
	count(missing_r_jusx_ip_000018) == 0
	_idp_in_force
	some r in _idp_rules
	_rule_anomaly(r)
}

status_r_jusx_ip_000018 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000018

else := "Open"

detail_r_jusx_ip_000018 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000018", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000018: Not_a_Finding" if r_jusx_ip_000018

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000018", concat(", ", missing_r_jusx_ip_000018)]) if count(missing_r_jusx_ip_000018) > 0

else := "JUSX-IP-000018: check failed — an active, zone-bound IDP rule must match anomaly attack objects"

finding_r_jusx_ip_000018 := {
	"vuln_id": "V-214627",
	"stig_id": "JUSX-IP-000018",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must protect against or limit the effects of known and unknown types of Denial of Service (DoS) attacks by employing anomaly-based detection.",
	"check_type": "machine",
	"status": status_r_jusx_ip_000018,
	"detail": detail_r_jusx_ip_000018,
}

# JUSX-IP-000019 | V-214628 | CAT II | machine+attestation
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000019 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000019 := false

r_jusx_ip_000019 if {
	count(missing_r_jusx_ip_000019) == 0
	_idp_in_force
	some r in _idp_rules
	_rule_signature(r)
	input.attest.idp_detects_flood_and_dos == true
}

status_r_jusx_ip_000019 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000019

else := "Open"

detail_r_jusx_ip_000019 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000019", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000019: Not_a_Finding" if r_jusx_ip_000019

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000019", concat(", ", missing_r_jusx_ip_000019)]) if count(missing_r_jusx_ip_000019) > 0

else := "JUSX-IP-000019: check failed — an active, zone-bound IDP rule must match attack objects; and input.attest.idp_detects_flood_and_dos must be true (an attack group or rule detects flood and DoS attacks)"

finding_r_jusx_ip_000019 := {
	"vuln_id": "V-214628",
	"stig_id": "JUSX-IP-000019",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must protect against or limit the effects of known types of Denial of Service (DoS) attacks by employing signatures.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_ip_000019,
	"detail": detail_r_jusx_ip_000019,
}

# JUSX-IP-000023 | V-214629 | CAT II | machine+attestation
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000023 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000023 := false

r_jusx_ip_000023 if {
	count(missing_r_jusx_ip_000023) == 0
	_idp_in_force
	some r in _idp_rules
	_rule_signature(r)
	_rule_alerts(r)
	input.attest.idp_detects_compromise_with_alert == true
}

status_r_jusx_ip_000023 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000023

else := "Open"

detail_r_jusx_ip_000023 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000023", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000023: Not_a_Finding" if r_jusx_ip_000023

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000023", concat(", ", missing_r_jusx_ip_000023)]) if count(missing_r_jusx_ip_000023) > 0

else := "JUSX-IP-000023: check failed — an active IDP rule matching attack objects must raise an alert (notification log-attacks alert); and input.attest.idp_detects_compromise_with_alert must be true (the alerting rules cover intrusion events indicating compromise)"

finding_r_jusx_ip_000023 := {
	"vuln_id": "V-214629",
	"stig_id": "JUSX-IP-000023",
	"severity": "CAT II",
	"rule_title": "The IDPS must send an alert to, at a minimum, the ISSO and ISSM when intrusion detection events are detected that indicate a compromise or potential for compromise.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_ip_000023,
	"detail": detail_r_jusx_ip_000023,
}

# JUSX-IP-000024 | V-214630 | CAT II | machine+attestation
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000024 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000024 := false

r_jusx_ip_000024 if {
	count(missing_r_jusx_ip_000024) == 0
	_idp_in_force
	some r in _idp_rules
	_rule_signature(r)
	_rule_alerts(r)
	input.attest.idp_detects_root_level_intrusion_with_alert == true
}

status_r_jusx_ip_000024 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000024

else := "Open"

detail_r_jusx_ip_000024 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000024", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000024: Not_a_Finding" if r_jusx_ip_000024

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000024", concat(", ", missing_r_jusx_ip_000024)]) if count(missing_r_jusx_ip_000024) > 0

else := "JUSX-IP-000024: check failed — an active IDP rule matching attack objects must raise an alert (notification log-attacks alert); and input.attest.idp_detects_root_level_intrusion_with_alert must be true (the alerting rules cover root-level intrusion attacks)"

finding_r_jusx_ip_000024 := {
	"vuln_id": "V-214630",
	"stig_id": "JUSX-IP-000024",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must generate an alert to, at a minimum, the ISSO and ISSM when root-level intrusion events that provide unauthorized privileged access are detected.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_ip_000024,
	"detail": detail_r_jusx_ip_000024,
}

# JUSX-IP-000025 | V-214631 | CAT II | machine+attestation
# reads: security.alarms.potential-violation.idp
missing_r_jusx_ip_000025 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000025 := false

r_jusx_ip_000025 if {
	count(missing_r_jusx_ip_000025) == 0
	_on(["security", "alarms", "potential-violation", "idp"])
	input.attest.idp_alarms_notify_isso_issm == true
}

status_r_jusx_ip_000025 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000025

else := "Open"

detail_r_jusx_ip_000025 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000025", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000025: Not_a_Finding" if r_jusx_ip_000025

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000025", concat(", ", missing_r_jusx_ip_000025)]) if count(missing_r_jusx_ip_000025) > 0

else := "JUSX-IP-000025: check failed — security alarms potential-violation idp must be set; and input.attest.idp_alarms_notify_isso_issm must be true (potential-violation IDP alarms notify the ISSO and ISSM)"

finding_r_jusx_ip_000025 := {
	"vuln_id": "V-214631",
	"stig_id": "JUSX-IP-000025",
	"severity": "CAT II",
	"rule_title": "The IDPS must send an alert to, at a minimum, the ISSO and ISSM when DoS incidents are detected.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_ip_000025,
	"detail": detail_r_jusx_ip_000025,
}

# JUSX-IP-000026 | V-214632 | CAT II | machine
# reads: security.idp.security-package.automatic
missing_r_jusx_ip_000026 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000026 := false

r_jusx_ip_000026 if {
	count(missing_r_jusx_ip_000026) == 0
	_on(["security", "idp", "security-package", "automatic", "enable"])
}

status_r_jusx_ip_000026 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000026

else := "Open"

detail_r_jusx_ip_000026 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000026", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000026: Not_a_Finding" if r_jusx_ip_000026

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000026", concat(", ", missing_r_jusx_ip_000026)]) if count(missing_r_jusx_ip_000026) > 0

else := "JUSX-IP-000026: check failed — security idp security-package automatic enable must be set"

finding_r_jusx_ip_000026 := {
	"vuln_id": "V-214632",
	"stig_id": "JUSX-IP-000026",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must automatically install updates to signature definitions.",
	"check_type": "machine",
	"status": status_r_jusx_ip_000026,
	"detail": detail_r_jusx_ip_000026,
}

# JUSX-IP-000027 | V-214633 | CAT II | machine+attestation
# reads: security.idp.dynamic-attack-group[]
missing_r_jusx_ip_000027 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000027 := false

r_jusx_ip_000027 if {
	count(missing_r_jusx_ip_000027) == 0
	count(_entries(["security", "idp", "dynamic-attack-group"])) > 0
	input.attest.dynamic_attack_group_covers_malicious_code_files == true
}

status_r_jusx_ip_000027 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000027

else := "Open"

detail_r_jusx_ip_000027 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000027", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000027: Not_a_Finding" if r_jusx_ip_000027

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000027", concat(", ", missing_r_jusx_ip_000027)]) if count(missing_r_jusx_ip_000027) > 0

else := "JUSX-IP-000027: check failed — a security idp dynamic-attack-group must be configured; and input.attest.dynamic_attack_group_covers_malicious_code_files must be true (the dynamic attack group includes malicious-code attack categories for files from external sources)"

finding_r_jusx_ip_000027 := {
	"vuln_id": "V-214633",
	"stig_id": "JUSX-IP-000027",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must perform real-time monitoring of files from external sources at network entry/exit points.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_ip_000027,
	"detail": detail_r_jusx_ip_000027,
}

# JUSX-IP-000028 | V-214634 | CAT II | machine+attestation
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000028 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_ip_000028 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_ip_000028 := _hidden_in_groups({"security/idp/active-policy", "security/idp/default-policy", "security/idp/idp-policy", "security/policies/global/policy", "security/policies/policy"})

r_jusx_ip_000028 if {
	count(missing_r_jusx_ip_000028) == 0
	_full
	_idp_in_force
	some r in _idp_rules
	_action(r) in _blocking
	input.attest.malicious_code_rules_drop_or_terminate == true
	count(groups_r_jusx_ip_000028) == 0
}

status_r_jusx_ip_000028 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000028

else := "Open"

detail_r_jusx_ip_000028 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000028", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000028: Not_a_Finding" if r_jusx_ip_000028

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000028", concat(", ", missing_r_jusx_ip_000028)]) if count(missing_r_jusx_ip_000028) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-IP-000028", concat(", ", sort([g | some g in groups_r_jusx_ip_000028]))]) if count(groups_r_jusx_ip_000028) > 0

else := "JUSX-IP-000028: check failed — an active IDP rule must drop the packet/connection or close the session; and input.attest.malicious_code_rules_drop_or_terminate must be true (every rule detecting malicious code uses drop-packet, drop-connection or session termination)"

finding_r_jusx_ip_000028 := {
	"vuln_id": "V-214634",
	"stig_id": "JUSX-IP-000028",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must drop packets or disconnect the connection when malicious code is detected.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_ip_000028,
	"detail": detail_r_jusx_ip_000028,
}

# JUSX-IP-000029 | V-214635 | CAT II | machine+attestation
# reads: security.idp, security policies application-services
missing_r_jusx_ip_000029 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000029 := false

r_jusx_ip_000029 if {
	count(missing_r_jusx_ip_000029) == 0
	_idp_in_force
	some r in _idp_rules
	_rule_alerts(r)
	input.attest.malicious_code_rules_alert == true
}

status_r_jusx_ip_000029 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000029

else := "Open"

detail_r_jusx_ip_000029 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000029", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000029: Not_a_Finding" if r_jusx_ip_000029

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000029", concat(", ", missing_r_jusx_ip_000029)]) if count(missing_r_jusx_ip_000029) > 0

else := "JUSX-IP-000029: check failed — an active IDP rule must carry the alert option; and input.attest.malicious_code_rules_alert must be true (every rule detecting malicious code carries the alert option)"

finding_r_jusx_ip_000029 := {
	"vuln_id": "V-214635",
	"stig_id": "JUSX-IP-000029",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must send an immediate alert to, at a minimum, the Security Control Auditor (SCA) when malicious code is detected.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_ip_000029,
	"detail": detail_r_jusx_ip_000029,
}

# JUSX-IP-000030 | V-214636 | CAT II | attestation
missing_r_jusx_ip_000030 := []

default r_jusx_ip_000030 := false

r_jusx_ip_000030 if {
	count(missing_r_jusx_ip_000030) == 0
	input.attest.all_licenses_active == true
}

status_r_jusx_ip_000030 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000030

else := "Open"

detail_r_jusx_ip_000030 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000030", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000030: Not_a_Finding" if r_jusx_ip_000030

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000030", concat(", ", missing_r_jusx_ip_000030)]) if count(missing_r_jusx_ip_000030) > 0

else := "JUSX-IP-000030: not attested — input.attest.all_licenses_active must be true (show system license shows idp-sig and every other license unexpired)"

finding_r_jusx_ip_000030 := {
	"vuln_id": "V-214636",
	"stig_id": "JUSX-IP-000030",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must have only active Juniper Networks licenses.",
	"check_type": "attestation",
	"status": status_r_jusx_ip_000030,
	"detail": detail_r_jusx_ip_000030,
}

# JUSX-IP-000031 | V-214637 | CAT II | machine
# reads: security.utm
missing_r_jusx_ip_000031 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_ip_000031 := false

r_jusx_ip_000031 if {
	count(missing_r_jusx_ip_000031) == 0
	count(_entries(["security", "utm", "utm-policy"])) > 0
	_set(["security", "utm", "feature-profile", "anti-virus"])
}

r_jusx_ip_000031 if {
	count(missing_r_jusx_ip_000031) == 0
	input.attest.inbound_traffic_forwarded_for_av_utm_inspection == true
}

status_r_jusx_ip_000031 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_ip_000031

else := "Open"

detail_r_jusx_ip_000031 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-IP-000031", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-IP-000031: Not_a_Finding" if r_jusx_ip_000031

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-IP-000031", concat(", ", missing_r_jusx_ip_000031)]) if count(missing_r_jusx_ip_000031) > 0

else := "JUSX-IP-000031: check failed — at least one UTM policy and an anti-virus profile, or inbound traffic attested as forwarded for AV/UTM inspection"

finding_r_jusx_ip_000031 := {
	"vuln_id": "V-214637",
	"stig_id": "JUSX-IP-000031",
	"severity": "CAT II",
	"rule_title": "The Juniper Networks SRX Series Gateway IDPS must either forward the traffic from inbound connections to be more deeply inspected for malicious code and Layer 7 threats, or the Antivirus and Unified Threat Management (UTM) license must be installed, active, and policies and rules configured.",
	"check_type": "machine",
	"status": status_r_jusx_ip_000031,
	"detail": detail_r_jusx_ip_000031,
}

findings := [
	finding_r_jusx_ip_000001,
	finding_r_jusx_ip_000002,
	finding_r_jusx_ip_000003,
	finding_r_jusx_ip_000004,
	finding_r_jusx_ip_000005,
	finding_r_jusx_ip_000006,
	finding_r_jusx_ip_000007,
	finding_r_jusx_ip_000008,
	finding_r_jusx_ip_000009,
	finding_r_jusx_ip_000010,
	finding_r_jusx_ip_000011,
	finding_r_jusx_ip_000012,
	finding_r_jusx_ip_000013,
	finding_r_jusx_ip_000014,
	finding_r_jusx_ip_000015,
	finding_r_jusx_ip_000016,
	finding_r_jusx_ip_000017,
	finding_r_jusx_ip_000018,
	finding_r_jusx_ip_000019,
	finding_r_jusx_ip_000023,
	finding_r_jusx_ip_000024,
	finding_r_jusx_ip_000025,
	finding_r_jusx_ip_000026,
	finding_r_jusx_ip_000027,
	finding_r_jusx_ip_000028,
	finding_r_jusx_ip_000029,
	finding_r_jusx_ip_000030,
	finding_r_jusx_ip_000031,
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
