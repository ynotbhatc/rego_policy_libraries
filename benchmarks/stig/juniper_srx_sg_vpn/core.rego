# METADATA
# title: "DISA STIG — Juniper SRX Services Gateway VPN Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_juniper_srx_sg_vpn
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
package stig.juniper_srx_sg_vpn.core

# DISA STIG — Juniper SRX Services Gateway VPN Security Technical Implementation Guide
# V3R2 | Release: 2 Benchmark Date: 30 Jan 2025
# 28 rules — every rule in the catalog (8 CAT I): 19 machine-checked,
# 2 machine-checked plus an attestation, 7 attestation-only (DISA's check is a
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
#   SRX VPN declared facts: vpn_access_profile (access profile name), vpn_connections_limit (number),
#   classified_over_unclassified (bool)
# FEATURE-ABSENT NOT_APPLICABLE (the library's reading; DISA's text for these rules states no N/A
# clause for the absent feature, though some carry DISA's DoDIN-backbone clause, which still decides
# first): a control is not evidenced by the absence of the feature it governs, so where the
# feature, protocol or role is absent the rule is Not_Applicable, not Not_a_Finding. This needs a
# whole-tree fetch (collection_status.config == "ok") of a real Junos tree and, where scope is
# declared, a present, correctly typed declaration; otherwise the rule stays Open. Rules:
#   JUSX-VN-000001 (remote-access (dynamic) IKE gateway), JUSX-VN-000012 (PKI (certificate) authentication), JUSX-VN-000028 (dynamic VPN (remote-access client VPN))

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
	"access": {"empty object", "flag", "object"},
	"access/profile": {"empty array", "array"},
	"access/profile/0": {"object"},
	"access/profile/0/authentication-order": {"empty array", "array", "string"},
	"access/profile/0/authentication-order/0": {"string"},
	"access/profile/0/name": {"number", "string"},
	"security": {"empty object", "flag", "object"},
	"security/dynamic-vpn": {"empty object", "flag", "object"},
	"security/dynamic-vpn/clients": {"empty array", "array"},
	"security/dynamic-vpn/clients/0": {"object"},
	"security/dynamic-vpn/clients/0/name": {"number", "string"},
	"security/dynamic-vpn/clients/0/remote-protected-resources": {"empty array", "array"},
	"security/dynamic-vpn/clients/0/remote-protected-resources/0": {"object"},
	"security/dynamic-vpn/clients/0/remote-protected-resources/0/name": {"number", "string"},
	"security/ike": {"empty object", "flag", "object"},
	"security/ike/gateway": {"empty array", "array"},
	"security/ike/gateway/0": {"object"},
	"security/ike/gateway/0/dead-peer-detection/0": {"number", "object", "string"},
	"security/ike/gateway/0/dead-peer-detection": {"empty object", "flag", "object", "true"},
	"security/ike/gateway/0/dynamic": {"empty object", "flag", "object"},
	"security/ike/gateway/0/dynamic/connections-limit": {"number", "string"},
	"security/ike/gateway/0/external-interface": {"string"},
	"security/ike/gateway/0/name": {"number", "string"},
	"security/ike/gateway/0/version": {"string"},
	"security/ike/policy": {"empty array", "array"},
	"security/ike/policy/0": {"object"},
	"security/ike/policy/0/name": {"number", "string"},
	"security/ike/policy/0/certificate/0": {"number", "object", "string"},
	"security/ike/policy/0/certificate": {"empty object", "flag", "object", "true"},
	"security/ike/policy/0/proposal-set": {"number", "string"},
	"security/ike/policy/0/proposals": {"empty array", "array", "string"},
	"security/ike/policy/0/proposals/0": {"string"},
	"security/ike/proposal": {"empty array", "array"},
	"security/ike/proposal/0": {"object"},
	"security/ike/proposal/0/name": {"number", "string"},
	"security/ike/proposal/0/authentication-algorithm": {"string"},
	"security/ike/proposal/0/authentication-method": {"string"},
	"security/ike/proposal/0/dh-group": {"string"},
	"security/ike/proposal/0/encryption-algorithm": {"string"},
	"security/ike/proposal/0/lifetime-seconds": {"number", "string"},
	"security/ipsec": {"empty object", "flag", "object"},
	"security/ipsec/policy": {"empty array", "array"},
	"security/ipsec/policy/0": {"object"},
	"security/ipsec/policy/0/name": {"number", "string"},
	"security/ipsec/policy/0/perfect-forward-secrecy": {"empty object", "flag", "object"},
	"security/ipsec/policy/0/perfect-forward-secrecy/keys": {"string"},
	"security/ipsec/policy/0/proposal-set/0": {"number", "object", "string"},
	"security/ipsec/policy/0/proposal-set": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"security/ipsec/policy/0/proposals": {"empty array", "array", "string"},
	"security/ipsec/policy/0/proposals/0": {"string"},
	"security/ipsec/proposal": {"empty array", "array"},
	"security/ipsec/proposal/0": {"object"},
	"security/ipsec/proposal/0/name": {"number", "string"},
	"security/ipsec/proposal/0/authentication-algorithm": {"string"},
	"security/ipsec/proposal/0/encryption-algorithm": {"string"},
	"security/ipsec/proposal/0/lifetime-seconds": {"number", "string"},
	"security/ipsec/proposal/0/protocol": {"string"},
	"security/ipsec/vpn": {"empty array", "array"},
	"security/ipsec/vpn/0": {"object"},
	"security/ipsec/vpn/0/name": {"number", "string"},
	"security/ipsec/vpn/0/ike": {"empty object", "flag", "object"},
	"security/ipsec/vpn/0/ike/gateway": {"string"},
	"security/ipsec/vpn/0/ike/ipsec-policy": {"string"},
	"security/ipsec/vpn/0/ike/no-anti-replay/0": {"number", "object", "string"},
	"security/ipsec/vpn/0/ike/no-anti-replay": {"empty object", "flag", "true"},
	"security/ipsec/vpn/0/manual/0": {"number", "object", "string"},
	"security/ipsec/vpn/0/manual": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"security/ipsec/vpn/0/no-anti-replay/0": {"number", "object", "string"},
	"security/ipsec/vpn/0/no-anti-replay": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"security/pki": {"empty object", "flag", "object"},
	"security/pki/ca-profile": {"empty array", "array"},
	"security/pki/ca-profile/0": {"object"},
	"security/pki/ca-profile/0/name": {"number", "string"},
	"security/pki/ca-profile/0/revocation-check": {"empty object", "flag", "object"},
	"security/pki/ca-profile/0/revocation-check/crl/0": {"number", "object", "string"},
	"security/pki/ca-profile/0/revocation-check/crl": {"empty object", "flag", "object", "true"},
	"security/pki/ca-profile/0/revocation-check/disable/0": {"number", "object", "string"},
	"security/pki/ca-profile/0/revocation-check/disable": {"empty object", "flag", "true"},
	"security/pki/ca-profile/0/revocation-check/ocsp/0": {"number", "object", "string"},
	"security/pki/ca-profile/0/revocation-check/ocsp": {"empty object", "flag", "object", "true"},
	"security/pki/ca-profile/0/revocation-check/use-crl/0": {"number", "object", "string"},
	"security/pki/ca-profile/0/revocation-check/use-crl": {"empty object", "flag", "true"},
	"security/pki/ca-profile/0/revocation-check/use-ocsp/0": {"number", "object", "string"},
	"security/pki/ca-profile/0/revocation-check/use-ocsp": {"empty object", "flag", "true"},
	"security/remote-access/0": {"number", "object", "string"},
	"security/remote-access": {"empty object", "flag", "object", "true"},
	"security/zones": {"empty object", "flag", "object"},
	"security/zones/security-zone": {"empty array", "array"},
	"security/zones/security-zone/0": {"object"},
	"security/zones/security-zone/0/name": {"number", "string"},
	"security/zones/security-zone/0/host-inbound-traffic": {"empty object", "flag", "object"},
	"security/zones/security-zone/0/host-inbound-traffic/system-services": {"empty array", "array"},
	"security/zones/security-zone/0/host-inbound-traffic/system-services/0": {"object"},
	"security/zones/security-zone/0/host-inbound-traffic/system-services/0/except/0": {"number", "object", "string"},
	"security/zones/security-zone/0/host-inbound-traffic/system-services/0/except": {"empty object", "flag", "true"},
	"security/zones/security-zone/0/host-inbound-traffic/system-services/0/name": {"number", "string"},
	"security/zones/security-zone/0/interfaces": {"empty array", "array"},
	"security/zones/security-zone/0/interfaces/0": {"object"},
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic": {"empty object", "flag", "object"},
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic/system-services": {"empty array", "array"},
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic/system-services/0": {"object"},
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic/system-services/0/except/0": {"number", "object", "string"},
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic/system-services/0/except": {"empty object", "flag", "true"},
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic/system-services/0/name": {"number", "string"},
	"security/zones/security-zone/0/interfaces/0/name": {"number", "string"},
	"system": {"empty object", "flag", "object"},
}

# entries that the rules find by an identifier: path -> the keys that can carry it
_entry_identifiers := {
	"access/profile/0": ["name"],
	"security/dynamic-vpn/clients/0/remote-protected-resources/0": ["name"],
	"security/ike/gateway/0": ["name"],
	"security/ipsec/policy/0": ["name"],
	"security/zones/security-zone/0/host-inbound-traffic/system-services/0": ["name"],
	"security/zones/security-zone/0/interfaces/0": ["name"],
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic/system-services/0": ["name"],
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

_ike_props := _entries(["security", "ike", "proposal"])

_ipsec_props := _entries(["security", "ipsec", "proposal"])

_ike_gws := _entries(["security", "ike", "gateway"])

_ipsec_vpns := _entries(["security", "ipsec", "vpn"])

_ipsec_pols := _entries(["security", "ipsec", "policy"])

# every entry of a non-empty list satisfies leaf in allowed
_all_in(es, leaf, allowed) if {
	count(es) > 0
	every e in es {
		_str_in(e, [leaf]) in allowed
	}
}

_gcm := {"aes-128-gcm", "aes-256-gcm"}

_ipsec_auth_ok(p) if _str_in(p, ["authentication-algorithm"]) in {"hmac-sha-256-128", "hmac-sha-384-192", "hmac-sha-512-256"}

_ipsec_auth_ok(p) if {
	_str_in(p, ["encryption-algorithm"]) in _gcm
	not _get(p, ["authentication-algorithm"])
}

_ike_auth_ok(p) if _str_in(p, ["authentication-algorithm"]) in {"sha1", "sha-256", "sha-384", "sha-512"}

_ike_auth_ok(p) if {
	_str_in(p, ["encryption-algorithm"]) in _gcm
	not _get(p, ["authentication-algorithm"])
}

_pki_used if {
	some p in _ike_props
	_str_in(p, ["authentication-method"]) in {"rsa-signatures", "dsa-signatures", "ecdsa-signatures-256", "ecdsa-signatures-384"}
}

_revocation_on(ca) if {
	rc := _get(ca, ["revocation-check"])
	not _get(rc, ["disable"])
	some k in ["crl", "ocsp", "use-crl", "use-ocsp"]
	_get(rc, [k])
}

_vpn_profile := p if {
	some p in _entries(["access", "profile"])
	_name(p) == input.declared.vpn_access_profile
}

_vpn_order := _strs_in(_vpn_profile, ["authentication-order"])

_ike_inbound(gw) if {
	ifn := _str_in(gw, ["external-interface"])
	some z in _zones
	some i in _entries_in(z, ["interfaces"])
	_name(i) == ifn
	some holder in [z, i]
	_holder_offers(holder, "ike")
}

_vpn_conn_limit_ok(n) if n in {1, 3}

_vpn_conn_limit_ok(n) if {
	is_number(n)
	n >= 1
	n == input.declared.vpn_connections_limit
}

_gw_limit_ok(g) if not _get(g, ["dynamic"])

_gw_limit_ok(g) if _vpn_conn_limit_ok(_n_in(g, ["dynamic", "connections-limit"]))

_explicit_proposals(kind) if {
	pols := _entries(["security", kind, "policy"])
	count(pols) > 0
	every p in pols {
		not _get(p, ["proposal-set"])
		count(_strs_in(p, ["proposals"])) > 0
	}
}

# lifetime-seconds not configured: the Junos default (28800) applies. A value that is there but boolean false is not
# "not configured" (`not` alone is true on false) and fails below with any other non-number.
_ike_life_ok(p) if {
	not _get(p, ["lifetime-seconds"])
	object.get(p, ["lifetime-seconds"], null) != false
}

_ike_life_ok(p) if {
	t := _n_in(p, ["lifetime-seconds"])
	is_number(t)
	t >= 1
	t <= 86400
}

# JUSX-VN-000001 | V-214668 | CAT II | machine
# reads: security.ike.gateway[].dynamic.connections-limit
missing_r_jusx_vn_000001 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000001 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000001 := _hidden_in_groups({"security/ike/gateway"})

r_jusx_vn_000001 if {
	count(missing_r_jusx_vn_000001) == 0
	_full
	some g0 in _ike_gws
	_get(g0, ["dynamic"])
	every g in _ike_gws {
		_gw_limit_ok(g)
	}
	count(groups_r_jusx_vn_000001) == 0
}

default fna_r_jusx_vn_000001 := false

fna_r_jusx_vn_000001 if {
	_na_evidence
	is_array(_ike_gws)
	count([g | some g in _ike_gws; _get(g, ["dynamic"])]) == 0
	count(groups_r_jusx_vn_000001) == 0
}

status_r_jusx_vn_000001 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_jusx_vn_000001

else := "Not_a_Finding" if r_jusx_vn_000001

else := "Open"

detail_r_jusx_vn_000001 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000001", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000001: Not_Applicable — remote-access (dynamic) IKE gateway not configured: requirement not applicable" if fna_r_jusx_vn_000001

else := "JUSX-VN-000001: Not_a_Finding" if r_jusx_vn_000001

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000001", concat(", ", missing_r_jusx_vn_000001)]) if count(missing_r_jusx_vn_000001) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000001", concat(", ", sort([g | some g in groups_r_jusx_vn_000001]))]) if count(groups_r_jusx_vn_000001) > 0

else := "JUSX-VN-000001: check failed — every dynamic (remote access) IKE gateway must set connections-limit 1 (users) or 3 (administrators), or declared.vpn_connections_limit"

finding_r_jusx_vn_000001 := {
	"vuln_id": "V-214668",
	"stig_id": "JUSX-VN-000001",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN must limit the number of concurrent sessions for user accounts to one (1) and administrative accounts to three (3), or set to an organization-defined number.",
	"check_type": "machine",
	"status": status_r_jusx_vn_000001,
	"detail": detail_r_jusx_vn_000001,
}

# JUSX-VN-000002 | V-214669 | CAT II | machine
# reads: security.ipsec.proposal[].lifetime-seconds
missing_r_jusx_vn_000002 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000002 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000002 := _hidden_in_groups({"security/ipsec/policy", "security/ipsec/proposal"})

r_jusx_vn_000002 if {
	count(missing_r_jusx_vn_000002) == 0
	_full
	count(_ipsec_props) > 0
	every p in _ipsec_props {
		t := _n_in(p, ["lifetime-seconds"])
		is_number(t)
		t >= 1
		t <= 28800
	}
	_explicit_proposals("ipsec")
	count(groups_r_jusx_vn_000002) == 0
}

status_r_jusx_vn_000002 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000002

else := "Open"

detail_r_jusx_vn_000002 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000002", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000002: Not_a_Finding" if r_jusx_vn_000002

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000002", concat(", ", missing_r_jusx_vn_000002)]) if count(missing_r_jusx_vn_000002) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000002", concat(", ", sort([g | some g in groups_r_jusx_vn_000002]))]) if count(groups_r_jusx_vn_000002) > 0

else := "JUSX-VN-000002: check failed — every IPsec proposal must set lifetime-seconds of 28800 (8 hours) or less; every ipsec policy must name explicit proposals (no proposal-set)"

finding_r_jusx_vn_000002 := {
	"vuln_id": "V-214669",
	"stig_id": "JUSX-VN-000002",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN must renegotiate the IPsec security association after 8 hours or less.",
	"check_type": "machine",
	"status": status_r_jusx_vn_000002,
	"detail": detail_r_jusx_vn_000002,
}

# JUSX-VN-000003 | V-214670 | CAT II | machine
# reads: security.ike.proposal[].lifetime-seconds
missing_r_jusx_vn_000003 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000003 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000003 := _hidden_in_groups({"security/ike/policy", "security/ike/proposal"})

r_jusx_vn_000003 if {
	count(missing_r_jusx_vn_000003) == 0
	_full
	count(_ike_props) > 0
	every p in _ike_props {
		_ike_life_ok(p)
	}
	_explicit_proposals("ike")
	count(groups_r_jusx_vn_000003) == 0
}

status_r_jusx_vn_000003 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000003

else := "Open"

detail_r_jusx_vn_000003 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000003", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000003: Not_a_Finding" if r_jusx_vn_000003

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000003", concat(", ", missing_r_jusx_vn_000003)]) if count(missing_r_jusx_vn_000003) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000003", concat(", ", sort([g | some g in groups_r_jusx_vn_000003]))]) if count(groups_r_jusx_vn_000003) > 0

else := "JUSX-VN-000003: check failed — every IKE proposal lifetime-seconds must be 86400 (24 hours) or less (unset = 28800 default, compliant); every ike policy must name explicit proposals (no proposal-set)"

finding_r_jusx_vn_000003 := {
	"vuln_id": "V-214670",
	"stig_id": "JUSX-VN-000003",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN must renegotiate the IKE security association after 24 hours or less.",
	"check_type": "machine",
	"status": status_r_jusx_vn_000003,
	"detail": detail_r_jusx_vn_000003,
}

# JUSX-VN-000004 | V-214671 | CAT II | attestation
missing_r_jusx_vn_000004 := []

default r_jusx_vn_000004 := false

r_jusx_vn_000004 if {
	count(missing_r_jusx_vn_000004) == 0
	input.attest.vpn_traffic_inspected_per_idps_stig == true
}

status_r_jusx_vn_000004 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000004

else := "Open"

detail_r_jusx_vn_000004 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000004", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000004: Not_a_Finding" if r_jusx_vn_000004

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000004", concat(", ", missing_r_jusx_vn_000004)]) if count(missing_r_jusx_vn_000004) > 0

else := "JUSX-VN-000004: not attested — input.attest.vpn_traffic_inspected_per_idps_stig must be true (documentation shows the SRX inspects VPN traffic per the SRX IDPS STIG)"

finding_r_jusx_vn_000004 := {
	"vuln_id": "V-214671",
	"stig_id": "JUSX-VN-000004",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN device also fulfills the role of IDPS in the architecture, the device must inspect the VPN traffic in compliance with DoD IDPS requirements.",
	"check_type": "attestation",
	"status": status_r_jusx_vn_000004,
	"detail": detail_r_jusx_vn_000004,
}

# JUSX-VN-000005 | V-214672 | CAT I | machine
# reads: security.ipsec.proposal[].encryption-algorithm
missing_r_jusx_vn_000005 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000005 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000005 := _hidden_in_groups({"security/ipsec/policy", "security/ipsec/proposal"})

r_jusx_vn_000005 if {
	count(missing_r_jusx_vn_000005) == 0
	_full
	_all_in(_ipsec_props, "encryption-algorithm", {"aes-256-cbc", "aes-256-gcm"})
	_explicit_proposals("ipsec")
	count(groups_r_jusx_vn_000005) == 0
}

status_r_jusx_vn_000005 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000005

else := "Open"

detail_r_jusx_vn_000005 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000005", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000005: Not_a_Finding" if r_jusx_vn_000005

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000005", concat(", ", missing_r_jusx_vn_000005)]) if count(missing_r_jusx_vn_000005) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000005", concat(", ", sort([g | some g in groups_r_jusx_vn_000005]))]) if count(groups_r_jusx_vn_000005) > 0

else := "JUSX-VN-000005: check failed — every IPsec proposal encryption-algorithm must be AES-256 (aes-256-cbc or aes-256-gcm); every ipsec policy must name explicit proposals (no proposal-set)"

finding_r_jusx_vn_000005 := {
	"vuln_id": "V-214672",
	"stig_id": "JUSX-VN-000005",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway VPN must use AES256 for the IPsec proposal to protect the confidentiality of remote access sessions.",
	"check_type": "machine",
	"status": status_r_jusx_vn_000005,
	"detail": detail_r_jusx_vn_000005,
}

# JUSX-VN-000006 | V-214673 | CAT I | machine
# reads: security.ike.proposal[].encryption-algorithm
missing_r_jusx_vn_000006 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000006 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000006 := _hidden_in_groups({"security/ike/policy", "security/ike/proposal"})

r_jusx_vn_000006 if {
	count(missing_r_jusx_vn_000006) == 0
	_full
	_all_in(_ike_props, "encryption-algorithm", {"aes-256-cbc", "aes-256-gcm"})
	_explicit_proposals("ike")
	count(groups_r_jusx_vn_000006) == 0
}

status_r_jusx_vn_000006 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000006

else := "Open"

detail_r_jusx_vn_000006 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000006", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000006: Not_a_Finding" if r_jusx_vn_000006

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000006", concat(", ", missing_r_jusx_vn_000006)]) if count(missing_r_jusx_vn_000006) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000006", concat(", ", sort([g | some g in groups_r_jusx_vn_000006]))]) if count(groups_r_jusx_vn_000006) > 0

else := "JUSX-VN-000006: check failed — every IKE proposal encryption-algorithm must be AES-256; every ike policy must name explicit proposals (no proposal-set)"

finding_r_jusx_vn_000006 := {
	"vuln_id": "V-214673",
	"stig_id": "JUSX-VN-000006",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway VPN must use AES256 encryption for the Internet Key Exchange (IKE) proposal to protect the confidentiality of remote access sessions.",
	"check_type": "machine",
	"status": status_r_jusx_vn_000006,
	"detail": detail_r_jusx_vn_000006,
}

# JUSX-VN-000007 | V-214674 | CAT I | machine
# reads: security.ike.proposal[].dh-group
missing_r_jusx_vn_000007 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000007 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000007 := _hidden_in_groups({"security/ike/policy", "security/ike/proposal"})

r_jusx_vn_000007 if {
	count(missing_r_jusx_vn_000007) == 0
	_full
	_all_in(_ike_props, "dh-group", {"group15", "group16", "group19", "group20", "group21", "group24"})
	_explicit_proposals("ike")
	count(groups_r_jusx_vn_000007) == 0
}

status_r_jusx_vn_000007 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000007

else := "Open"

detail_r_jusx_vn_000007 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000007", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000007: Not_a_Finding" if r_jusx_vn_000007

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000007", concat(", ", missing_r_jusx_vn_000007)]) if count(missing_r_jusx_vn_000007) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000007", concat(", ", sort([g | some g in groups_r_jusx_vn_000007]))]) if count(groups_r_jusx_vn_000007) > 0

else := "JUSX-VN-000007: check failed — every IKE proposal dh-group must be group 15 or higher (group15, 16, 19, 20, 21, 24); every ike policy must name explicit proposals (no proposal-set)"

finding_r_jusx_vn_000007 := {
	"vuln_id": "V-214674",
	"stig_id": "JUSX-VN-000007",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway VPN must be configured to use Diffie-Hellman (DH) group 15 or higher.",
	"check_type": "machine",
	"status": status_r_jusx_vn_000007,
	"detail": detail_r_jusx_vn_000007,
}

# JUSX-VN-000008 | V-214675 | CAT II | machine
# reads: security.ipsec.proposal[].authentication-algorithm
missing_r_jusx_vn_000008 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000008 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000008 := _hidden_in_groups({"security/ipsec/policy", "security/ipsec/proposal"})

r_jusx_vn_000008 if {
	count(missing_r_jusx_vn_000008) == 0
	_full
	count(_ipsec_props) > 0
	every p in _ipsec_props {
		_ipsec_auth_ok(p)
	}
	_explicit_proposals("ipsec")
	count(groups_r_jusx_vn_000008) == 0
}

status_r_jusx_vn_000008 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000008

else := "Open"

detail_r_jusx_vn_000008 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000008", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000008: Not_a_Finding" if r_jusx_vn_000008

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000008", concat(", ", missing_r_jusx_vn_000008)]) if count(missing_r_jusx_vn_000008) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000008", concat(", ", sort([g | some g in groups_r_jusx_vn_000008]))]) if count(groups_r_jusx_vn_000008) > 0

else := "JUSX-VN-000008: check failed — every IPsec proposal must use hmac-sha-256-128 or stronger (or AES-GCM); every ipsec policy must name explicit proposals (no proposal-set)"

finding_r_jusx_vn_000008 := {
	"vuln_id": "V-214675",
	"stig_id": "JUSX-VN-000008",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN must be configured to use IPsec with SHA256 or greater to negotiate hashing to protect the integrity of remote access sessions.",
	"check_type": "machine",
	"status": status_r_jusx_vn_000008,
	"detail": detail_r_jusx_vn_000008,
}

# JUSX-VN-000009 | V-214676 | CAT II | machine
# reads: security.ipsec.vpn[].ike.ipsec-policy, security.ipsec.policy[]
missing_r_jusx_vn_000009 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000009 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000009 := _hidden_in_groups({"security/ipsec/policy", "security/ipsec/vpn"})

r_jusx_vn_000009 if {
	count(missing_r_jusx_vn_000009) == 0
	_full
	count(_ipsec_vpns) > 0
	every v in _ipsec_vpns {
		_str_in(v, ["ike", "ipsec-policy"]) in {_name(p) | some p in _ipsec_pols}
	}
	count(groups_r_jusx_vn_000009) == 0
}

status_r_jusx_vn_000009 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000009

else := "Open"

detail_r_jusx_vn_000009 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000009", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000009: Not_a_Finding" if r_jusx_vn_000009

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000009", concat(", ", missing_r_jusx_vn_000009)]) if count(missing_r_jusx_vn_000009) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000009", concat(", ", sort([g | some g in groups_r_jusx_vn_000009]))]) if count(groups_r_jusx_vn_000009) > 0

else := "JUSX-VN-000009: check failed — every IPsec VPN must reference a configured IPsec policy"

finding_r_jusx_vn_000009 := {
	"vuln_id": "V-214676",
	"stig_id": "JUSX-VN-000009",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN must ensure inbound and outbound traffic is configured with a security policy in compliance with information flow control policies.",
	"check_type": "machine",
	"status": status_r_jusx_vn_000009,
	"detail": detail_r_jusx_vn_000009,
}

# JUSX-VN-000010 | V-214677 | CAT I | machine
# reads: security.ipsec.vpn[].ike.gateway / manual
missing_r_jusx_vn_000010 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000010 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000010 := _hidden_in_groups({"security/ike/gateway", "security/ipsec/vpn"})

r_jusx_vn_000010 if {
	count(missing_r_jusx_vn_000010) == 0
	_full
	count(_ipsec_vpns) > 0
	every v in _ipsec_vpns {
		_str_in(v, ["ike", "gateway"]) in {_name(g) | some g in _ike_gws}
		not _get(v, ["manual"])
	}
	count(groups_r_jusx_vn_000010) == 0
}

status_r_jusx_vn_000010 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000010

else := "Open"

detail_r_jusx_vn_000010 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000010", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000010: Not_a_Finding" if r_jusx_vn_000010

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000010", concat(", ", missing_r_jusx_vn_000010)]) if count(missing_r_jusx_vn_000010) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000010", concat(", ", sort([g | some g in groups_r_jusx_vn_000010]))]) if count(groups_r_jusx_vn_000010) > 0

else := "JUSX-VN-000010: check failed — every IPsec VPN must use IKE (ike gateway configured, no manual SA)"

finding_r_jusx_vn_000010 := {
	"vuln_id": "V-214677",
	"stig_id": "JUSX-VN-000010",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway VPN must use Internet Key Exchange (IKE) for IPsec VPN Security Associations (SAs).",
	"check_type": "machine",
	"status": status_r_jusx_vn_000010,
	"detail": detail_r_jusx_vn_000010,
}

# JUSX-VN-000011 | V-214678 | CAT II | attestation
missing_r_jusx_vn_000011 := []

default r_jusx_vn_000011 := false

r_jusx_vn_000011 if {
	count(missing_r_jusx_vn_000011) == 0
	input.attest.vpn_traffic_routed_to_idps == true
}

status_r_jusx_vn_000011 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000011

else := "Open"

detail_r_jusx_vn_000011 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000011", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000011: Not_a_Finding" if r_jusx_vn_000011

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000011", concat(", ", missing_r_jusx_vn_000011)]) if count(missing_r_jusx_vn_000011) > 0

else := "JUSX-VN-000011: not attested — input.attest.vpn_traffic_routed_to_idps must be true (configuration or architecture drawings show all inbound VPN traffic routed to the IDPS)"

finding_r_jusx_vn_000011 := {
	"vuln_id": "V-214678",
	"stig_id": "JUSX-VN-000011",
	"severity": "CAT II",
	"rule_title": "If IDPS inspection is performed separately from the Juniper SRX Services Gateway VPN device, the VPN must route sessions to an IDPS for inspection.",
	"check_type": "attestation",
	"status": status_r_jusx_vn_000011,
	"detail": detail_r_jusx_vn_000011,
}

# JUSX-VN-000012 | V-214679 | CAT I | machine
# reads: security.pki.ca-profile[].revocation-check, security.ike.proposal[].authentication-method
missing_r_jusx_vn_000012 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000012 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000012 := _hidden_in_groups({"security/ike/policy", "security/ike/proposal", "security/pki", "security/pki/ca-profile"})

r_jusx_vn_000012 if {
	count(missing_r_jusx_vn_000012) == 0
	_full
	count(_entries(["security", "pki", "ca-profile"])) > 0
	every ca in _entries(["security", "pki", "ca-profile"]) {
		_revocation_on(ca)
	}
	count(groups_r_jusx_vn_000012) == 0
}

default fna_r_jusx_vn_000012 := false

fna_r_jusx_vn_000012 if {
	_na_evidence
	is_array(_ike_props)
	not _pki_used
	not _set(["security", "pki"])
	every p in _entries(["security", "ike", "policy"]) {
		not _get(p, ["certificate"])
		not regex.match("^suiteb", sprintf("%v", [object.get(p, "proposal-set", "")]))
	}
	count(groups_r_jusx_vn_000012) == 0
}

status_r_jusx_vn_000012 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_jusx_vn_000012

else := "Not_a_Finding" if r_jusx_vn_000012

else := "Open"

detail_r_jusx_vn_000012 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000012", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000012: Not_Applicable — PKI (certificate) authentication not configured: requirement not applicable" if fna_r_jusx_vn_000012

else := "JUSX-VN-000012: Not_a_Finding" if r_jusx_vn_000012

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000012", concat(", ", missing_r_jusx_vn_000012)]) if count(missing_r_jusx_vn_000012) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000012", concat(", ", sort([g | some g in groups_r_jusx_vn_000012]))]) if count(groups_r_jusx_vn_000012) > 0

else := "JUSX-VN-000012: check failed — with PKI authentication, every CA profile must enable revocation-check (crl or ocsp, not disable)"

finding_r_jusx_vn_000012 := {
	"vuln_id": "V-214679",
	"stig_id": "JUSX-VN-000012",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway VPN must not accept certificates that have been revoked when using PKI for authentication.",
	"check_type": "machine",
	"status": status_r_jusx_vn_000012,
	"detail": detail_r_jusx_vn_000012,
}

# JUSX-VN-000013 | V-214680 | CAT II | machine
# reads: security.ipsec.policy[].perfect-forward-secrecy
missing_r_jusx_vn_000013 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000013 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000013 := _hidden_in_groups({"security/ipsec/policy"})

r_jusx_vn_000013 if {
	count(missing_r_jusx_vn_000013) == 0
	_full
	count(_ipsec_pols) > 0
	every p in _ipsec_pols {
		_str_in(p, ["perfect-forward-secrecy", "keys"])
	}
	count(groups_r_jusx_vn_000013) == 0
}

status_r_jusx_vn_000013 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000013

else := "Open"

detail_r_jusx_vn_000013 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000013", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000013: Not_a_Finding" if r_jusx_vn_000013

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000013", concat(", ", missing_r_jusx_vn_000013)]) if count(missing_r_jusx_vn_000013) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000013", concat(", ", sort([g | some g in groups_r_jusx_vn_000013]))]) if count(groups_r_jusx_vn_000013) > 0

else := "JUSX-VN-000013: check failed — every IPsec policy must set perfect-forward-secrecy keys"

finding_r_jusx_vn_000013 := {
	"vuln_id": "V-214680",
	"stig_id": "JUSX-VN-000013",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN must specify Perfect Forward Secrecy (PFS).",
	"check_type": "machine",
	"status": status_r_jusx_vn_000013,
	"detail": detail_r_jusx_vn_000013,
}

# JUSX-VN-000014 | V-214681 | CAT II | machine
# reads: security.ipsec.proposal[].protocol, security.ike.gateway[].external-interface, zones host-inbound-traffic
missing_r_jusx_vn_000014 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000014 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000014 := _hidden_in_groups({"security/ike/gateway", "security/ipsec/proposal", "security/zones/security-zone"})

r_jusx_vn_000014 if {
	count(missing_r_jusx_vn_000014) == 0
	_full
	_all_in(_ipsec_props, "protocol", {"esp"})
	count(_ike_gws) > 0
	every g in _ike_gws {
		_ike_inbound(g)
	}
	count(groups_r_jusx_vn_000014) == 0
}

status_r_jusx_vn_000014 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000014

else := "Open"

detail_r_jusx_vn_000014 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000014", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000014: Not_a_Finding" if r_jusx_vn_000014

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000014", concat(", ", missing_r_jusx_vn_000014)]) if count(missing_r_jusx_vn_000014) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000014", concat(", ", sort([g | some g in groups_r_jusx_vn_000014]))]) if count(groups_r_jusx_vn_000014) > 0

else := "JUSX-VN-000014: check failed — every IPsec proposal must use protocol esp, and each IKE gateway's external interface must be in a zone allowing host-inbound-traffic system-services ike"

finding_r_jusx_vn_000014 := {
	"vuln_id": "V-214681",
	"stig_id": "JUSX-VN-000014",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN must use Encapsulating Security Payload (ESP) in tunnel mode.",
	"check_type": "machine",
	"status": status_r_jusx_vn_000014,
	"detail": detail_r_jusx_vn_000014,
}

# JUSX-VN-000015 | V-214682 | CAT II | attestation
missing_r_jusx_vn_000015 := []

default r_jusx_vn_000015 := false

r_jusx_vn_000015 if {
	count(missing_r_jusx_vn_000015) == 0
	input.attest.services_match_documented_role == true
}

status_r_jusx_vn_000015 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000015

else := "Open"

detail_r_jusx_vn_000015 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000015", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000015: Not_a_Finding" if r_jusx_vn_000015

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000015", concat(", ", missing_r_jusx_vn_000015)]) if count(missing_r_jusx_vn_000015) > 0

else := "JUSX-VN-000015: not attested — input.attest.services_match_documented_role must be true (show system license lists only services that are part of the documented role)"

finding_r_jusx_vn_000015 := {
	"vuln_id": "V-214682",
	"stig_id": "JUSX-VN-000015",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must disable or remove unnecessary network services and functions that are not used as part of its role in the architecture.",
	"check_type": "attestation",
	"status": status_r_jusx_vn_000015,
	"detail": detail_r_jusx_vn_000015,
}

# JUSX-VN-000016 | V-214683 | CAT II | machine
# reads: security.ike.gateway[].version
missing_r_jusx_vn_000016 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000016 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000016 := _hidden_in_groups({"security/ike/gateway"})

r_jusx_vn_000016 if {
	count(missing_r_jusx_vn_000016) == 0
	_full
	_all_in(_ike_gws, "version", {"v2-only"})
	count(groups_r_jusx_vn_000016) == 0
}

status_r_jusx_vn_000016 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000016

else := "Open"

detail_r_jusx_vn_000016 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000016", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000016: Not_a_Finding" if r_jusx_vn_000016

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000016", concat(", ", missing_r_jusx_vn_000016)]) if count(missing_r_jusx_vn_000016) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000016", concat(", ", sort([g | some g in groups_r_jusx_vn_000016]))]) if count(groups_r_jusx_vn_000016) > 0

else := "JUSX-VN-000016: check failed — every IKE gateway must set version v2-only"

finding_r_jusx_vn_000016 := {
	"vuln_id": "V-214683",
	"stig_id": "JUSX-VN-000016",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN must use IKEv2 for IPsec VPN security associations.",
	"check_type": "machine",
	"status": status_r_jusx_vn_000016,
	"detail": detail_r_jusx_vn_000016,
}

# JUSX-VN-000017 | V-214684 | CAT II | attestation
missing_r_jusx_vn_000017 := []

default r_jusx_vn_000017 := false

r_jusx_vn_000017 if {
	count(missing_r_jusx_vn_000017) == 0
	input.attest.security_services_disabled_per_ppsm_cal == true
}

status_r_jusx_vn_000017 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000017

else := "Open"

detail_r_jusx_vn_000017 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000017", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000017: Not_a_Finding" if r_jusx_vn_000017

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000017", concat(", ", missing_r_jusx_vn_000017)]) if count(missing_r_jusx_vn_000017) > 0

else := "JUSX-VN-000017: not attested — input.attest.security_services_disabled_per_ppsm_cal must be true (functions, ports, protocols and services identified on the PPSM CAL are disabled)"

finding_r_jusx_vn_000017 := {
	"vuln_id": "V-214684",
	"stig_id": "JUSX-VN-000017",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN must be configured to prohibit or restrict the use of functions, ports, protocols, and/or services, as defined in the PPSM CAL and vulnerability assessments.",
	"check_type": "attestation",
	"status": status_r_jusx_vn_000017,
	"detail": detail_r_jusx_vn_000017,
}

# JUSX-VN-000018 | V-214685 | CAT II | machine+attestation
# reads: access.profile[declared].authentication-order
missing_r_jusx_vn_000018 := [concat(".", p) | some p in [["config"], ["declared", "vpn_access_profile"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000018 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000018 := _hidden_in_groups({"access/profile"})

r_jusx_vn_000018 if {
	count(missing_r_jusx_vn_000018) == 0
	_full
	_vpn_order[0] == "ldap"
	input.attest.vpn_group_accounts_not_allowed == true
	count(groups_r_jusx_vn_000018) == 0
}

status_r_jusx_vn_000018 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000018

else := "Open"

detail_r_jusx_vn_000018 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000018", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000018: Not_a_Finding" if r_jusx_vn_000018

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000018", concat(", ", missing_r_jusx_vn_000018)]) if count(missing_r_jusx_vn_000018) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000018", concat(", ", sort([g | some g in groups_r_jusx_vn_000018]))]) if count(groups_r_jusx_vn_000018) > 0

else := "JUSX-VN-000018: check failed — the declared VPN access profile must list ldap first in authentication-order; and input.attest.vpn_group_accounts_not_allowed must be true (group accounts are neither allowed nor configured for VPN logon)"

finding_r_jusx_vn_000018 := {
	"vuln_id": "V-214685",
	"stig_id": "JUSX-VN-000018",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN must uniquely identify and authenticate organizational users (or processes acting on behalf of organizational users).",
	"check_type": "machine+attestation",
	"status": status_r_jusx_vn_000018,
	"detail": detail_r_jusx_vn_000018,
}

# JUSX-VN-000019 | V-214686 | CAT I | machine+attestation
# reads: access.profile[declared].authentication-order
missing_r_jusx_vn_000019 := [concat(".", p) | some p in [["config"], ["declared", "vpn_access_profile"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000019 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000019 := _hidden_in_groups({"access/profile"})

r_jusx_vn_000019 if {
	count(missing_r_jusx_vn_000019) == 0
	_full
	_vpn_order[0] == "ldap"
	not "password" in _vpn_order
	input.attest.vpn_ldap_uses_pki_authentication == true
	count(groups_r_jusx_vn_000019) == 0
}

status_r_jusx_vn_000019 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000019

else := "Open"

detail_r_jusx_vn_000019 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000019", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000019: Not_a_Finding" if r_jusx_vn_000019

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000019", concat(", ", missing_r_jusx_vn_000019)]) if count(missing_r_jusx_vn_000019) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000019", concat(", ", sort([g | some g in groups_r_jusx_vn_000019]))]) if count(groups_r_jusx_vn_000019) > 0

else := "JUSX-VN-000019: check failed — the declared VPN access profile must list ldap first in authentication-order and must not include password; and input.attest.vpn_ldap_uses_pki_authentication must be true (the LDAP server used by the VPN access profile authenticates users through DoD PKI)"

finding_r_jusx_vn_000019 := {
	"vuln_id": "V-214686",
	"stig_id": "JUSX-VN-000019",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway VPN must use multifactor authentication (e.g., DoD PKI) for network access to non-privileged accounts.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_vn_000019,
	"detail": detail_r_jusx_vn_000019,
}

# JUSX-VN-000021 | V-214688 | CAT II | machine
# reads: access.profile[declared].authentication-order
missing_r_jusx_vn_000021 := [concat(".", p) | some p in [["config"], ["declared", "vpn_access_profile"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000021 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000021 := _hidden_in_groups({"access/profile"})

r_jusx_vn_000021 if {
	count(missing_r_jusx_vn_000021) == 0
	_full
	_vpn_order[0] == "ldap"
	count(groups_r_jusx_vn_000021) == 0
}

status_r_jusx_vn_000021 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000021

else := "Open"

detail_r_jusx_vn_000021 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000021", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000021: Not_a_Finding" if r_jusx_vn_000021

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000021", concat(", ", missing_r_jusx_vn_000021)]) if count(missing_r_jusx_vn_000021) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000021", concat(", ", sort([g | some g in groups_r_jusx_vn_000021]))]) if count(groups_r_jusx_vn_000021) > 0

else := "JUSX-VN-000021: check failed — the declared VPN access profile must list ldap first in authentication-order"

finding_r_jusx_vn_000021 := {
	"vuln_id": "V-214688",
	"stig_id": "JUSX-VN-000021",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN must uniquely identify and authenticate non-organizational users (or processes acting on behalf of non-organizational users).",
	"check_type": "machine",
	"status": status_r_jusx_vn_000021,
	"detail": detail_r_jusx_vn_000021,
}

# JUSX-VN-000022 | V-214689 | CAT II | machine
# reads: security.ike.gateway[].dead-peer-detection
missing_r_jusx_vn_000022 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000022 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000022 := _hidden_in_groups({"security/ike/gateway"})

r_jusx_vn_000022 if {
	count(missing_r_jusx_vn_000022) == 0
	_full
	count(_ike_gws) > 0
	every g in _ike_gws {
		_get(g, ["dead-peer-detection"])
	}
	count(groups_r_jusx_vn_000022) == 0
}

status_r_jusx_vn_000022 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000022

else := "Open"

detail_r_jusx_vn_000022 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000022", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000022: Not_a_Finding" if r_jusx_vn_000022

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000022", concat(", ", missing_r_jusx_vn_000022)]) if count(missing_r_jusx_vn_000022) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000022", concat(", ", sort([g | some g in groups_r_jusx_vn_000022]))]) if count(groups_r_jusx_vn_000022) > 0

else := "JUSX-VN-000022: check failed — every IKE gateway must configure dead-peer-detection"

finding_r_jusx_vn_000022 := {
	"vuln_id": "V-214689",
	"stig_id": "JUSX-VN-000022",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN must terminate all network connections associated with a communications session at the end of the session.",
	"check_type": "machine",
	"status": status_r_jusx_vn_000022,
	"detail": detail_r_jusx_vn_000022,
}

# JUSX-VN-000023 | V-214690 | CAT I | attestation
missing_r_jusx_vn_000023 := [concat(".", p) | some p in [["declared", "classified_over_unclassified"]]; not _collected(p)]

default r_jusx_vn_000023 := false

r_jusx_vn_000023 if {
	count(missing_r_jusx_vn_000023) == 0
	input.attest.ike_proposals_csfc_compliant == true
	is_boolean(input.declared.classified_over_unclassified)
}

default na_r_jusx_vn_000023 := false

na_r_jusx_vn_000023 if {
	input.declared.classified_over_unclassified == false
}

status_r_jusx_vn_000023 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_jusx_vn_000023

else := "Not_a_Finding" if r_jusx_vn_000023

else := "Open"

detail_r_jusx_vn_000023 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000023", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000023: Not_Applicable — declared.classified_over_unclassified is false (no classified traffic over an unclassified network)" if na_r_jusx_vn_000023

else := "JUSX-VN-000023: Not_a_Finding" if r_jusx_vn_000023

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000023", concat(", ", missing_r_jusx_vn_000023)]) if count(missing_r_jusx_vn_000023) > 0

else := "JUSX-VN-000023: not attested — input.attest.ike_proposals_csfc_compliant must be true (IKE proposals comply with CSfC)"

finding_r_jusx_vn_000023 := {
	"vuln_id": "V-214690",
	"stig_id": "JUSX-VN-000023",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway VPN Internet Key Exchange (IKE) must be configured to use an approved Commercial Solution for Classified (CSfC) when transporting classified traffic across an unclassified network.",
	"check_type": "attestation",
	"status": status_r_jusx_vn_000023,
	"detail": detail_r_jusx_vn_000023,
}

# JUSX-VN-000024 | V-214691 | CAT II | machine
# reads: security.ike.proposal[].encryption-algorithm, authentication-method
missing_r_jusx_vn_000024 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000024 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000024 := _hidden_in_groups({"security/ike/policy", "security/ike/proposal"})

r_jusx_vn_000024 if {
	count(missing_r_jusx_vn_000024) == 0
	_full
	_all_in(_ike_props, "encryption-algorithm", {"aes-256-cbc", "aes-256-gcm"})
	_all_in(_ike_props, "authentication-method", {"rsa-signatures", "ecdsa-signatures-256", "ecdsa-signatures-384"})
	_explicit_proposals("ike")
	count(groups_r_jusx_vn_000024) == 0
}

status_r_jusx_vn_000024 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000024

else := "Open"

detail_r_jusx_vn_000024 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000024", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000024: Not_a_Finding" if r_jusx_vn_000024

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000024", concat(", ", missing_r_jusx_vn_000024)]) if count(missing_r_jusx_vn_000024) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000024", concat(", ", sort([g | some g in groups_r_jusx_vn_000024]))]) if count(groups_r_jusx_vn_000024) > 0

else := "JUSX-VN-000024: check failed — every IKE proposal must use AES-256 and a FIPS-validated certificate authentication-method (rsa / ecdsa signatures); every ike policy must name explicit proposals (no proposal-set)"

finding_r_jusx_vn_000024 := {
	"vuln_id": "V-214691",
	"stig_id": "JUSX-VN-000024",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN IKE must use NIST FIPS-validated cryptography to implement encryption services for unclassified VPN traffic.",
	"check_type": "machine",
	"status": status_r_jusx_vn_000024,
	"detail": detail_r_jusx_vn_000024,
}

# JUSX-VN-000025 | V-214692 | CAT I | machine
# reads: security.ike.proposal[].authentication-algorithm
missing_r_jusx_vn_000025 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000025 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000025 := _hidden_in_groups({"security/ike/policy", "security/ike/proposal"})

r_jusx_vn_000025 if {
	count(missing_r_jusx_vn_000025) == 0
	_full
	count(_ike_props) > 0
	every p in _ike_props {
		_ike_auth_ok(p)
	}
	_explicit_proposals("ike")
	count(groups_r_jusx_vn_000025) == 0
}

status_r_jusx_vn_000025 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000025

else := "Open"

detail_r_jusx_vn_000025 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000025", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000025: Not_a_Finding" if r_jusx_vn_000025

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000025", concat(", ", missing_r_jusx_vn_000025)]) if count(missing_r_jusx_vn_000025) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000025", concat(", ", sort([g | some g in groups_r_jusx_vn_000025]))]) if count(groups_r_jusx_vn_000025) > 0

else := "JUSX-VN-000025: check failed — every IKE proposal authentication-algorithm must be sha1 or stronger (sha-256/384/512); every ike policy must name explicit proposals (no proposal-set)"

finding_r_jusx_vn_000025 := {
	"vuln_id": "V-214692",
	"stig_id": "JUSX-VN-000025",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway VPN must configure Internet Key Exchange (IKE) with SHA1 or greater to protect the authenticity of communications sessions.",
	"check_type": "machine",
	"status": status_r_jusx_vn_000025,
	"detail": detail_r_jusx_vn_000025,
}

# JUSX-VN-000026 | V-214693 | CAT II | attestation
missing_r_jusx_vn_000026 := []

default r_jusx_vn_000026 := false

r_jusx_vn_000026 if {
	count(missing_r_jusx_vn_000026) == 0
	input.attest.vpn_trusts_only_dod_pki_cas == true
}

status_r_jusx_vn_000026 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000026

else := "Open"

detail_r_jusx_vn_000026 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000026", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000026: Not_a_Finding" if r_jusx_vn_000026

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000026", concat(", ", missing_r_jusx_vn_000026)]) if count(missing_r_jusx_vn_000026) > 0

else := "JUSX-VN-000026: not attested — input.attest.vpn_trusts_only_dod_pki_cas must be true (the VPN validates peers only against DoD PKI established certificate authorities)"

finding_r_jusx_vn_000026 := {
	"vuln_id": "V-214693",
	"stig_id": "JUSX-VN-000026",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN must only allow the use of DoD PKI established certificate authorities for verification of the establishment of protected sessions.",
	"check_type": "attestation",
	"status": status_r_jusx_vn_000026,
	"detail": detail_r_jusx_vn_000026,
}

# JUSX-VN-000027 | V-214694 | CAT II | attestation
missing_r_jusx_vn_000027 := []

default r_jusx_vn_000027 := false

r_jusx_vn_000027 if {
	count(missing_r_jusx_vn_000027) == 0
	input.attest.vpn_zones_allow_only_authorized_flows == true
}

status_r_jusx_vn_000027 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000027

else := "Open"

detail_r_jusx_vn_000027 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000027", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000027: Not_a_Finding" if r_jusx_vn_000027

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000027", concat(", ", missing_r_jusx_vn_000027)]) if count(missing_r_jusx_vn_000027) > 0

else := "JUSX-VN-000027: not attested — input.attest.vpn_zones_allow_only_authorized_flows must be true (per the configuration drawings, VPN zones pass only authorized sources to authorized destinations)"

finding_r_jusx_vn_000027 := {
	"vuln_id": "V-214694",
	"stig_id": "JUSX-VN-000027",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN must only allow incoming VPN communications from organization-defined authorized sources routed to organization-defined authorized destinations.",
	"check_type": "attestation",
	"status": status_r_jusx_vn_000027,
	"detail": detail_r_jusx_vn_000027,
}

# JUSX-VN-000028 | V-214695 | CAT II | machine
# reads: security.dynamic-vpn.clients[].remote-protected-resources[]
missing_r_jusx_vn_000028 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000028 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000028 := _hidden_in_groups({"security/dynamic-vpn", "security/dynamic-vpn/clients", "security/remote-access"})

r_jusx_vn_000028 if {
	count(missing_r_jusx_vn_000028) == 0
	_full
	clients := _entries(["security", "dynamic-vpn", "clients"])
	count(clients) > 0
	every c in clients {
		"0.0.0.0/0" in {_name(x) | some x in _entries_in(c, ["remote-protected-resources"])}
	}
	count(groups_r_jusx_vn_000028) == 0
}

default fna_r_jusx_vn_000028 := false

fna_r_jusx_vn_000028 if {
	_na_evidence
	not _set(["security", "dynamic-vpn"])
	not _set(["security", "remote-access"])
	count(groups_r_jusx_vn_000028) == 0
}

status_r_jusx_vn_000028 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_jusx_vn_000028

else := "Not_a_Finding" if r_jusx_vn_000028

else := "Open"

detail_r_jusx_vn_000028 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000028", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000028: Not_Applicable — dynamic VPN (remote-access client VPN) not configured: requirement not applicable" if fna_r_jusx_vn_000028

else := "JUSX-VN-000028: Not_a_Finding" if r_jusx_vn_000028

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000028", concat(", ", missing_r_jusx_vn_000028)]) if count(missing_r_jusx_vn_000028) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000028", concat(", ", sort([g | some g in groups_r_jusx_vn_000028]))]) if count(groups_r_jusx_vn_000028) > 0

else := "JUSX-VN-000028: check failed — every dynamic-vpn client configuration must list remote-protected-resources 0.0.0.0/0 (no split tunnel)"

finding_r_jusx_vn_000028 := {
	"vuln_id": "V-214695",
	"stig_id": "JUSX-VN-000028",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN must disable split-tunneling for remote clients VPNs.",
	"check_type": "machine",
	"status": status_r_jusx_vn_000028,
	"detail": detail_r_jusx_vn_000028,
}

# JUSX-VN-000031 | V-214696 | CAT II | machine
# reads: security.ipsec.vpn[].ike.no-anti-replay
missing_r_jusx_vn_000031 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_vn_000031 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_vn_000031 := _hidden_in_groups({"security/ipsec/vpn"})

r_jusx_vn_000031 if {
	count(missing_r_jusx_vn_000031) == 0
	_full
	count(_ipsec_vpns) > 0
	every v in _ipsec_vpns {
		not _get(v, ["no-anti-replay"])
		not _get(v, ["ike", "no-anti-replay"])
	}
	count(groups_r_jusx_vn_000031) == 0
}

status_r_jusx_vn_000031 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_vn_000031

else := "Open"

detail_r_jusx_vn_000031 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-VN-000031", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-VN-000031: Not_a_Finding" if r_jusx_vn_000031

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-VN-000031", concat(", ", missing_r_jusx_vn_000031)]) if count(missing_r_jusx_vn_000031) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-VN-000031", concat(", ", sort([g | some g in groups_r_jusx_vn_000031]))]) if count(groups_r_jusx_vn_000031) > 0

else := "JUSX-VN-000031: check failed — no IPsec VPN may set no-anti-replay (anti-replay is on by default)"

finding_r_jusx_vn_000031 := {
	"vuln_id": "V-214696",
	"stig_id": "JUSX-VN-000031",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway VPN must use anti-replay mechanisms for security associations.",
	"check_type": "machine",
	"status": status_r_jusx_vn_000031,
	"detail": detail_r_jusx_vn_000031,
}

findings := [
	finding_r_jusx_vn_000001,
	finding_r_jusx_vn_000002,
	finding_r_jusx_vn_000003,
	finding_r_jusx_vn_000004,
	finding_r_jusx_vn_000005,
	finding_r_jusx_vn_000006,
	finding_r_jusx_vn_000007,
	finding_r_jusx_vn_000008,
	finding_r_jusx_vn_000009,
	finding_r_jusx_vn_000010,
	finding_r_jusx_vn_000011,
	finding_r_jusx_vn_000012,
	finding_r_jusx_vn_000013,
	finding_r_jusx_vn_000014,
	finding_r_jusx_vn_000015,
	finding_r_jusx_vn_000016,
	finding_r_jusx_vn_000017,
	finding_r_jusx_vn_000018,
	finding_r_jusx_vn_000019,
	finding_r_jusx_vn_000021,
	finding_r_jusx_vn_000022,
	finding_r_jusx_vn_000023,
	finding_r_jusx_vn_000024,
	finding_r_jusx_vn_000025,
	finding_r_jusx_vn_000026,
	finding_r_jusx_vn_000027,
	finding_r_jusx_vn_000028,
	finding_r_jusx_vn_000031,
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
