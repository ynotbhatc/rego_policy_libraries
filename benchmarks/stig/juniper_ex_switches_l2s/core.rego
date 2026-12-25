# METADATA
# title: "DISA STIG — Juniper EX Series Switches Layer 2 Switch Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_juniper_ex_switches_l2s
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
#     as_of: v2.8.0
package stig.juniper_ex_switches_l2s.core

# DISA STIG — Juniper EX Series Switches Layer 2 Switch Security Technical Implementation Guide
# V2R5 | Release: 5 Benchmark Date: 01 Jul 2026
# 24 rules — every rule in the catalog (2 CAT I): 20 machine-checked,
# 4 machine-checked plus an attestation, 0 attestation-only (DISA's check is a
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
#   Most L2S checks depend on the site's topology, which the configuration does not reveal. Those facts are
#   declared (input.declared.<key>) and a rule that needs one is Open with "evidence missing" until it is given:
#     user_facing_interfaces       : physical names of host-/user-facing or untrusted access interfaces (LAN outlets,
#                                    devices outside telecom rooms, wiring closets, equipment rooms)
#     user_vlans                   : names of user-facing or untrusted VLANs with active access interfaces
#     active_session_monitoring_required (bool)    stp_required (bool)
#     access_switch_stp_ports      : interfaces connecting to access-layer switches (Root Protection)
#     non_designated_stp_ports     : non-designated STP ports (Loop Protection)
#     fiber_interswitch_interfaces : interfaces with fiber interconnections to neighbors ([] if none)
#     l2_control_vlans             : VLAN names used for L2 control traffic
#     unused_vlan                  : the VLAN name designated for disabled access interfaces
#     trunks_requiring_default_vlan: trunk interfaces that must carry the default VLAN ([] if none)
#   Interface ranges (interfaces.interface-range[]) count as interfaces; a declared interface may be a range member
#   (member[] names; collectors expand member-range into member names).
# FEATURE-ABSENT NOT_APPLICABLE (the library's reading; DISA's text for these rules states no N/A
# clause for the absent feature, though some carry DISA's DoDIN-backbone clause, which still decides
# first): a control is not evidenced by the absence of the feature it governs, so where the
# feature, protocol or role is absent the rule is Not_Applicable, not Not_a_Finding. This needs a
# whole-tree fetch (collection_status.config == "ok") of a real Junos tree and, where scope is
# declared, a present, correctly typed declaration; otherwise the rule stays Open. Rules:
#   JUEX-L2-000020 (user-facing access interface (declared.user_facing_interfaces empty)), JUEX-L2-000070 (user-facing access interface (declared.user_facing_interfaces empty)), JUEX-L2-000080 (STP port to an access-layer switch (declared.access_switch_stp_ports empty)), JUEX-L2-000100 (non-designated STP port (declared.non_designated_stp_ports empty)), JUEX-L2-000150 (user-facing access interface (declared.user_facing_interfaces empty))
#   JUEX-L2-000170 (STP (declared.stp_required false)), JUEX-L2-000180 (fiber interswitch link (declared.fiber_interswitch_interfaces empty)), JUEX-L2-000200 (L2 control-traffic VLAN (declared.l2_control_vlans empty)), JUEX-L2-000210 (trunk interface), JUEX-L2-000230 (user-facing access interface (declared.user_facing_interfaces empty))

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
	"access/profile/0/name": {"number", "string"},
	"access/profile/0/radius": {"empty object", "flag", "object"},
	"access/profile/0/radius/authentication-server": {"empty array", "array", "string"},
	"access/profile/0/radius/authentication-server/0": {"string"},
	"access/profile/0/radius-server": {"empty array", "array"},
	"access/profile/0/radius-server/0": {"object"},
	"access/profile/0/radius-server/0/name": {"number", "string"},
	"access/radius-server": {"empty array", "array"},
	"access/radius-server/0": {"object"},
	"access/radius-server/0/name": {"number", "string"},
	"class-of-service": {"empty object", "flag", "object"},
	"class-of-service/interfaces": {"empty array", "empty object", "flag", "array", "object"},
	"class-of-service/interfaces/0": {"object"},
	"class-of-service/interfaces/0/name": {"number", "string"},
	"class-of-service/interfaces/0/scheduler-map": {"string"},
	"class-of-service/interfaces/interface": {"empty array", "array"},
	"class-of-service/interfaces/interface/0": {"object"},
	"class-of-service/interfaces/interface/0/name": {"number", "string"},
	"class-of-service/interfaces/interface/0/scheduler-map": {"string"},
	"class-of-service/scheduler-maps": {"empty array", "array"},
	"class-of-service/scheduler-maps/0": {"object"},
	"class-of-service/scheduler-maps/0/name": {"number", "string"},
	"class-of-service/schedulers": {"empty array", "array"},
	"class-of-service/schedulers/0": {"object"},
	"class-of-service/schedulers/0/name": {"number", "string"},
	"forwarding-options": {"empty object", "flag", "object"},
	"forwarding-options/analyzer": {"empty array", "array"},
	"forwarding-options/analyzer/0": {"object"},
	"forwarding-options/analyzer/0/name": {"number", "string"},
	"forwarding-options/analyzer/0/input": {"empty object", "flag", "object"},
	"forwarding-options/analyzer/0/input/egress": {"empty object", "flag", "object"},
	"forwarding-options/analyzer/0/input/egress/interface/0": {"number", "object", "string"},
	"forwarding-options/analyzer/0/input/egress/interface": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"forwarding-options/analyzer/0/input/ingress": {"empty object", "flag", "object"},
	"forwarding-options/analyzer/0/input/ingress/interface/0": {"number", "object", "string"},
	"forwarding-options/analyzer/0/input/ingress/interface": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"forwarding-options/analyzer/0/output": {"empty object", "flag", "object"},
	"forwarding-options/analyzer/0/output/interface/0": {"number", "object", "string"},
	"forwarding-options/analyzer/0/output/interface": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"forwarding-options/analyzer/0/output/vlan/0": {"number", "object", "string"},
	"forwarding-options/analyzer/0/output/vlan": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"forwarding-options/storm-control-profiles": {"empty array", "array"},
	"forwarding-options/storm-control-profiles/0": {"object"},
	"forwarding-options/storm-control-profiles/0/all": {"empty object", "flag", "object"},
	"forwarding-options/storm-control-profiles/0/all/bandwidth-level": {"number", "string"},
	"forwarding-options/storm-control-profiles/0/all/bandwidth-percentage": {"number", "string"},
	"forwarding-options/storm-control-profiles/0/all/no-broadcast/0": {"number", "object", "string"},
	"forwarding-options/storm-control-profiles/0/all/no-broadcast": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"forwarding-options/storm-control-profiles/0/name": {"number", "string"},
	"interfaces": {"empty object", "flag", "object"},
	"interfaces/interface": {"empty array", "array"},
	"interfaces/interface/0": {"object"},
	"interfaces/interface/0/disable": {"empty object", "flag", "object", "true"},
	"interfaces/interface/0/ether-options": {"empty object", "flag", "object"},
	"interfaces/interface/0/ether-options/802.3ad": {"empty object", "flag", "object", "string"},
	"interfaces/interface/0/ether-options/802.3ad/bundle": {"string"},
	"interfaces/interface/0/ether-options/ieee-802.3ad": {"empty object", "flag", "object"},
	"interfaces/interface/0/ether-options/ieee-802.3ad/bundle": {"string"},
	"interfaces/interface/0/gigether-options": {"empty object", "flag", "object"},
	"interfaces/interface/0/gigether-options/802.3ad": {"empty object", "flag", "object"},
	"interfaces/interface/0/gigether-options/802.3ad/bundle": {"string"},
	"interfaces/interface/0/gigether-options/ieee-802.3ad": {"empty object", "flag", "object"},
	"interfaces/interface/0/gigether-options/ieee-802.3ad/bundle": {"string"},
	"interfaces/interface/0/member": {"empty array", "array"},
	"interfaces/interface/0/member/0": {"object"},
	"interfaces/interface/0/member/0/name": {"number", "string"},
	"interfaces/interface/0/name": {"number", "string"},
	"interfaces/interface/0/native-vlan-id": {"number", "string"},
	"interfaces/interface/0/unit": {"empty array", "array"},
	"interfaces/interface/0/unit/0": {"object"},
	"interfaces/interface/0/unit/0/name": {"number", "string"},
	"interfaces/interface/0/unit/0/family": {"empty object", "flag", "object"},
	"interfaces/interface/0/unit/0/family/ethernet-switching": {"empty object", "flag", "object"},
	"interfaces/interface/0/unit/0/family/ethernet-switching/interface-mode": {"string"},
	"interfaces/interface/0/unit/0/family/ethernet-switching/port-mode": {"string"},
	"interfaces/interface/0/unit/0/family/ethernet-switching/storm-control": {"empty object", "flag", "object", "string"},
	"interfaces/interface/0/unit/0/family/ethernet-switching/storm-control/profile-name": {"string"},
	"interfaces/interface/0/unit/0/family/ethernet-switching/vlan": {"empty object", "flag", "object"},
	"interfaces/interface/0/unit/0/family/ethernet-switching/vlan/members": {"empty array", "array", "number", "string"},
	"interfaces/interface/0/unit/0/family/ethernet-switching/vlan/members/0": {"number", "string"},
	"interfaces/interface-range": {"empty array", "array"},
	"interfaces/interface-range/0": {"object"},
	"interfaces/interface-range/0/disable": {"empty object", "flag", "object", "true"},
	"interfaces/interface-range/0/ether-options": {"empty object", "flag", "object"},
	"interfaces/interface-range/0/ether-options/802.3ad": {"empty object", "flag", "object", "string"},
	"interfaces/interface-range/0/ether-options/802.3ad/bundle": {"string"},
	"interfaces/interface-range/0/ether-options/ieee-802.3ad": {"empty object", "flag", "object"},
	"interfaces/interface-range/0/ether-options/ieee-802.3ad/bundle": {"string"},
	"interfaces/interface-range/0/gigether-options": {"empty object", "flag", "object"},
	"interfaces/interface-range/0/gigether-options/802.3ad": {"empty object", "flag", "object"},
	"interfaces/interface-range/0/gigether-options/802.3ad/bundle": {"string"},
	"interfaces/interface-range/0/gigether-options/ieee-802.3ad": {"empty object", "flag", "object"},
	"interfaces/interface-range/0/gigether-options/ieee-802.3ad/bundle": {"string"},
	"interfaces/interface-range/0/member": {"empty array", "array"},
	"interfaces/interface-range/0/member/0": {"object"},
	"interfaces/interface-range/0/member/0/name": {"number", "string"},
	"interfaces/interface-range/0/name": {"number", "string"},
	"interfaces/interface-range/0/native-vlan-id": {"number", "string"},
	"interfaces/interface-range/0/unit": {"empty array", "array"},
	"interfaces/interface-range/0/unit/0": {"object"},
	"interfaces/interface-range/0/unit/0/name": {"number", "string"},
	"interfaces/interface-range/0/unit/0/family": {"empty object", "flag", "object"},
	"interfaces/interface-range/0/unit/0/family/ethernet-switching": {"empty object", "flag", "object"},
	"interfaces/interface-range/0/unit/0/family/ethernet-switching/interface-mode": {"string"},
	"interfaces/interface-range/0/unit/0/family/ethernet-switching/port-mode": {"string"},
	"interfaces/interface-range/0/unit/0/family/ethernet-switching/storm-control": {"empty object", "flag", "object", "string"},
	"interfaces/interface-range/0/unit/0/family/ethernet-switching/storm-control/profile-name": {"string"},
	"interfaces/interface-range/0/unit/0/family/ethernet-switching/vlan": {"empty object", "flag", "object"},
	"interfaces/interface-range/0/unit/0/family/ethernet-switching/vlan/members": {"empty array", "array", "number", "string"},
	"interfaces/interface-range/0/unit/0/family/ethernet-switching/vlan/members/0": {"number", "string"},
	"protocols": {"empty object", "flag", "object"},
	"protocols/dot1x": {"empty object", "flag", "object"},
	"protocols/dot1x/authenticator": {"empty object", "flag", "object"},
	"protocols/dot1x/authenticator/authentication-profile-name": {"string"},
	"protocols/dot1x/authenticator/interface": {"empty array", "array"},
	"protocols/dot1x/authenticator/interface/0": {"object"},
	"protocols/dot1x/authenticator/interface/0/name": {"number", "string"},
	"protocols/dot1x/authenticator/static": {"empty array", "array"},
	"protocols/dot1x/authenticator/static/0": {"object"},
	"protocols/dot1x/authenticator/static/0/name": {"number", "string"},
	"protocols/dot1x/authenticator/static/0/interface": {"string"},
	"protocols/igmp-snooping": {"empty object", "flag", "object"},
	"protocols/igmp-snooping/vlan": {"empty array", "array"},
	"protocols/igmp-snooping/vlan/0": {"object"},
	"protocols/igmp-snooping/vlan/0/name": {"number", "string"},
	"protocols/mld-snooping": {"empty object", "flag", "object"},
	"protocols/mld-snooping/vlan": {"empty array", "array"},
	"protocols/mld-snooping/vlan/0": {"object"},
	"protocols/mld-snooping/vlan/0/name": {"number", "string"},
	"protocols/mstp": {"empty object", "flag", "object"},
	"protocols/mstp/bpdu-block-on-edge": {"empty object", "flag", "object", "true"},
	"protocols/mstp/interface": {"empty array", "array"},
	"protocols/mstp/interface/0": {"object"},
	"protocols/mstp/interface/0/bpdu-timeout-action": {"empty object", "flag", "object"},
	"protocols/mstp/interface/0/bpdu-timeout-action/block/0": {"number", "object", "string"},
	"protocols/mstp/interface/0/bpdu-timeout-action/block": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/mstp/interface/0/edge/0": {"number", "object", "string"},
	"protocols/mstp/interface/0/edge": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/mstp/interface/0/name": {"number", "string"},
	"protocols/mstp/interface/0/no-root-port/0": {"number", "object", "string"},
	"protocols/mstp/interface/0/no-root-port": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/mvrp/0": {"number", "object", "string"},
	"protocols/mvrp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/oam": {"empty object", "flag", "object"},
	"protocols/oam/ethernet": {"empty object", "flag", "object"},
	"protocols/oam/ethernet/link-fault-management": {"empty object", "flag", "object"},
	"protocols/oam/ethernet/link-fault-management/interface": {"empty array", "array"},
	"protocols/oam/ethernet/link-fault-management/interface/0": {"object"},
	"protocols/oam/ethernet/link-fault-management/interface/0/name": {"number", "string"},
	"protocols/rstp": {"empty object", "flag", "object"},
	"protocols/rstp/bpdu-block-on-edge": {"empty object", "flag", "object", "true"},
	"protocols/rstp/interface": {"empty array", "array"},
	"protocols/rstp/interface/0": {"object"},
	"protocols/rstp/interface/0/bpdu-timeout-action": {"empty object", "flag", "object"},
	"protocols/rstp/interface/0/bpdu-timeout-action/block/0": {"number", "object", "string"},
	"protocols/rstp/interface/0/bpdu-timeout-action/block": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/rstp/interface/0/edge/0": {"number", "object", "string"},
	"protocols/rstp/interface/0/edge": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/rstp/interface/0/name": {"number", "string"},
	"protocols/rstp/interface/0/no-root-port/0": {"number", "object", "string"},
	"protocols/rstp/interface/0/no-root-port": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/vstp": {"empty object", "flag", "object"},
	"protocols/vstp/bpdu-block-on-edge": {"empty object", "flag", "object", "true"},
	"protocols/vstp/interface": {"empty array", "array"},
	"protocols/vstp/interface/0": {"object"},
	"protocols/vstp/interface/0/bpdu-timeout-action": {"empty object", "flag", "object"},
	"protocols/vstp/interface/0/bpdu-timeout-action/block/0": {"number", "object", "string"},
	"protocols/vstp/interface/0/bpdu-timeout-action/block": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/vstp/interface/0/edge/0": {"number", "object", "string"},
	"protocols/vstp/interface/0/edge": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/vstp/interface/0/name": {"number", "string"},
	"protocols/vstp/interface/0/no-root-port/0": {"number", "object", "string"},
	"protocols/vstp/interface/0/no-root-port": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/vstp/vlan": {"empty array", "array"},
	"protocols/vstp/vlan/0": {"object"},
	"protocols/vstp/vlan/0/name": {"number", "string"},
	"protocols/vstp/vlan/0/interface": {"empty array", "array"},
	"protocols/vstp/vlan/0/interface/0": {"object"},
	"protocols/vstp/vlan/0/interface/0/bpdu-timeout-action": {"empty object", "flag", "object"},
	"protocols/vstp/vlan/0/interface/0/bpdu-timeout-action/block/0": {"number", "object", "string"},
	"protocols/vstp/vlan/0/interface/0/bpdu-timeout-action/block": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/vstp/vlan/0/interface/0/edge/0": {"number", "object", "string"},
	"protocols/vstp/vlan/0/interface/0/edge": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/vstp/vlan/0/interface/0/name": {"number", "string"},
	"protocols/vstp/vlan/0/interface/0/no-root-port/0": {"number", "object", "string"},
	"protocols/vstp/vlan/0/interface/0/no-root-port": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system": {"empty object", "flag", "object"},
	"system/services": {"empty object", "flag", "object"},
	"system/services/finger/0": {"number", "object", "string"},
	"system/services/finger": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services/ftp/0": {"number", "object", "string"},
	"system/services/ftp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services/rest": {"empty object", "flag", "object"},
	"system/services/rest/http/0": {"number", "object", "string"},
	"system/services/rest/http": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services/rlogin/0": {"number", "object", "string"},
	"system/services/rlogin": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services/telnet/0": {"number", "object", "string"},
	"system/services/telnet": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services/tftp/0": {"number", "object", "string"},
	"system/services/tftp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services/tftp-server/0": {"number", "object", "string"},
	"system/services/tftp-server": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services/web-management/0": {"number", "object", "string"},
	"system/services/web-management": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services/xnm-clear-text/0": {"number", "object", "string"},
	"system/services/xnm-clear-text": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"vlans": {"empty object", "flag", "object"},
	"vlans/vlan": {"empty array", "array"},
	"vlans/vlan/0": {"object"},
	"vlans/vlan/0/forwarding-options": {"empty object", "flag", "object"},
	"vlans/vlan/0/forwarding-options/dhcp-security": {"empty object", "flag", "object"},
	"vlans/vlan/0/forwarding-options/dhcp-security/arp-inspection/0": {"number", "object", "string"},
	"vlans/vlan/0/forwarding-options/dhcp-security/arp-inspection": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"vlans/vlan/0/forwarding-options/dhcp-security/ip-source-guard/0": {"number", "object", "string"},
	"vlans/vlan/0/forwarding-options/dhcp-security/ip-source-guard": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"vlans/vlan/0/l3-interface/0": {"number", "object", "string"},
	"vlans/vlan/0/l3-interface": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"vlans/vlan/0/name": {"number", "string"},
	"vlans/vlan/0/vlan-id": {"number", "string"},
}

# entries that the rules find by an identifier: path -> the keys that can carry it
_entry_identifiers := {
	"access/profile/0": ["name"],
	"forwarding-options/storm-control-profiles/0": ["name"],
	"interfaces/interface/0": ["name"],
	"interfaces/interface/0/member/0": ["name"],
	"interfaces/interface-range/0": ["name"],
	"interfaces/interface-range/0/member/0": ["name"],
	"protocols/dot1x/authenticator/interface/0": ["name"],
	"protocols/igmp-snooping/vlan/0": ["name"],
	"protocols/mld-snooping/vlan/0": ["name"],
	"protocols/mstp/interface/0": ["name"],
	"protocols/oam/ethernet/link-fault-management/interface/0": ["name"],
	"protocols/rstp/interface/0": ["name"],
	"protocols/vstp/interface/0": ["name"],
	"protocols/vstp/vlan/0/interface/0": ["name"],
	"vlans/vlan/0": ["name"],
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

# ── layer 2 ────────────────────────────────────────────────────────────────────────────────────
_l2_ifaces := array.concat(_ifaces, _entries(["interfaces", "interface-range"]))

_decl_list(k) := v if {
	v := input.declared[k]
	is_array(v)
}

# physical name of an interface or a dot1x/unit reference ("ge-0/0/1.0" -> "ge-0/0/1")
_phys(n) := split(sprintf("%v", [n]), ".")[0]

# configuration objects that configure physical interface n (the interface, or a range listing it)
_if_objs(n) := [i |
	some i in _l2_ifaces
	_if_covers(i, n)
]

_if_covers(i, n) if _name(i) == n

_if_covers(i, n) if {
	some m in _entries_in(i, ["member"])
	_name(m) == n
}

_esw(u) := e if {
	e := _get(u, ["family", "ethernet-switching"])
	is_object(e)
}

_mode(e) := m if {
	m := _str_in(e, ["interface-mode"])
} else := m if {
	m := _str_in(e, ["port-mode"])
} else := "access"

_members(e) := [sprintf("%v", [x]) | some x in _member_list(e)]

_member_list(e) := v if {
	v := _get(e, ["vlan", "members"])
	is_array(v)
} else := [v] if {
	v := _get(e, ["vlan", "members"])
	not is_array(v)
} else := []

_vlans := _entries(["vlans", "vlan"])

# names and ids a member reference can mean
_vlan_id(v) := sprintf("%v", [_get(v, ["vlan-id"])])

_member_is(mem, vname) if mem == vname

_member_is(mem, vname) if {
	some v in _vlans
	_name(v) == vname
	mem == _vlan_id(v)
}

# every ethernet-switching unit: [obj, unit, esw]
_esw_units := [[i, u, e] | some i in _l2_ifaces; some u in _units(i); e := _esw(u)]

_access_units := [x | some x in _esw_units; _mode(x[2]) == "access"]

_trunk_units := [x | some x in _esw_units; _mode(x[2]) == "trunk"]

_stp_protos := ["rstp", "mstp", "vstp"]

# interface n carries flag path p under an STP protocol (rstp/mstp/vstp interface entry)
_stp_if_has(n, p) if {
	some proto in _stp_protos
	some ie in _entries(["protocols", proto, "interface"])
	_phys(_name(ie)) == n
	_get(ie, p)
}

_stp_if_has(n, p) if {
	some ve in _entries(["protocols", "vstp", "vlan"])
	some ie in _entries_in(ve, ["interface"])
	_phys(_name(ie)) == n
	_get(ie, p)
}

# 802.1X / MAC RADIUS / static MAC bypass on interface n
_dot1x_if(n) if {
	some ie in _entries(["protocols", "dot1x", "authenticator", "interface"])
	_phys(_name(ie)) == n
}

_dot1x_static_if(n) if {
	some se in _entries(["protocols", "dot1x", "authenticator", "static"])
	_phys(_str_in(se, ["interface"])) == n
}

_radius_for_dot1x if count(_entries(["access", "radius-server"])) > 0

_radius_for_dot1x if {
	pn := _str(["protocols", "dot1x", "authenticator", "authentication-profile-name"])
	some p in _entries(["access", "profile"])
	_name(p) == pn
	count(array.concat(_entries_in(p, ["radius-server"]), _strs_or_empty(p, ["radius", "authentication-server"]))) > 0
}

_endpoint_auth(n) if {
	_dot1x_if(n)
	_radius_for_dot1x
}

_endpoint_auth(n) if _dot1x_static_if(n)

_vlan_named(n) := v if {
	some v in _vlans
	_name(v) == n
}

_dhcp_sec(n, leaf) if _get(_vlan_named(n), array.concat(["forwarding-options", "dhcp-security"], leaf))

# storm control: every ethernet-switching unit of interface n names a profile that exists (all, broadcast not
# excluded) or the implicit "default" profile
_storm_ok(n) if {
	units := [e | some i in _if_objs(n); some u in _units(i); e := _esw(u)]
	count(units) > 0
	every e in units {
		_storm_profile_ok(_storm_profile(e))
	}
}

# storm-control <profile> is {"profile-name": ...} in display json, the name itself in the simplified form
_storm_profile(e) := p if {
	p := _str_in(e, ["storm-control", "profile-name"])
} else := _str_in(e, ["storm-control"])

_storm_profile_ok(p) if p == "default"

_storm_profile_ok(p) if {
	some sp in _entries(["forwarding-options", "storm-control-profiles"])
	_name(sp) == p
	a := _get(sp, ["all"])
	not _get(a, ["no-broadcast"])
	_bw_set(a)
}

_bw_set(a) if _n_in(a, ["bandwidth-percentage"]) > 0

_bw_set(a) if _n_in(a, ["bandwidth-level"]) > 0

_snoop_covers(proto, vname) if {
	some v in _entries(["protocols", proto, "vlan"])
	_name(v) in {"all", vname}
}

_oam_or_lag(n) if {
	some ie in _entries(["protocols", "oam", "ethernet", "link-fault-management", "interface"])
	_name(ie) == n
}

_oam_or_lag(n) if {
	some i in _if_objs(n)
	some opts in ["ether-options", "gigether-options"] # the statement 802.3ad is ieee-802.3ad in display json
	some lag in ["ieee-802.3ad", "802.3ad"]
	startswith(_str_in(i, [opts, lag, "bundle"]), "ae")
}

_oam_or_lag(n) if {
	some i in _if_objs(n)
	startswith(_str_in(i, ["ether-options", "802.3ad"]), "ae")
}

_native_ids := {sprintf("%v", [_get(i, ["native-vlan-id"])]) | some i in _l2_ifaces; _get(i, ["native-vlan-id"])}

_vlan_has_id(vname, id) if {
	some v in _vlans
	_name(v) == vname
	_vlan_id(v) == id
}

_unit_in_vlan_id(e, id) if {
	some m in _members(e)
	m == id
}

_unit_in_vlan_id(e, id) if {
	some m in _members(e)
	_vlan_has_id(m, id)
}

_default_vlan_member(e) if {
	some m in _members(e)
	m in {"default", "1", "all"}
}

_default_vlan_member(e) if {
	some m in _members(e)
	_vlan_has_id(m, "1")
}

_iface_disabled(i) if _on_in(i, ["disable"])

_analyzer_ok if {
	some a in _entries(["forwarding-options", "analyzer"])
	_get(a, ["input", "ingress", "interface"])
	_get(a, ["input", "egress", "interface"])
	_analyzer_out(a)
}

_analyzer_out(a) if _get(a, ["output", "interface"])

_analyzer_out(a) if _get(a, ["output", "vlan"])

_member_in_list(m, names) if {
	some n in names
	_member_is(m, n)
}

_trunk_default_ok(x) if _name(x[0]) in {_phys(n) | some n in _decl_list("trunks_requiring_default_vlan")}

_trunk_default_ok(x) if not _default_vlan_member(x[2])

_default_l3(v) if {
	_name(v) == "default"
	_get(v, ["l3-interface"])
}

_default_l3(v) if {
	_vlan_id(v) == "1"
	_get(v, ["l3-interface"])
}

# a declared user-facing interface: configured, and none of its ethernet-switching units is a trunk
_no_trunk(n) if {
	units := [e | some i in _if_objs(n); some u in _units(i); e := _esw(u)]
	count(units) > 0
	every e in units {
		_mode(e) == "access"
	}
}

_disabled_access_ok if {
	uv := input.declared.unused_vlan
	is_string(uv)
	every x in _access_units {
		_disabled_unit_ok(x, uv)
	}
	every x in _trunk_units {
		every m in _members(x[2]) {
			not _member_is(m, uv)
		}
	}
}

_disabled_unit_ok(x, _) if not _iface_disabled(x[0])

_disabled_unit_ok(x, _) if {
	_iface_disabled(x[0])
	_dot1x_if(_name(x[0]))
}

_disabled_unit_ok(x, uv) if {
	_iface_disabled(x[0])
	ms := _members(x[2])
	count(ms) > 0
	every m in ms {
		_member_is(m, uv)
	}
}

# JUEX-L2-000010 | V-253948 | CAT I | machine+attestation
# reads: system.services.*
missing_r_juex_l2_000010 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_l2_000010 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_l2_000010 := _hidden_in_groups({"system/services/finger", "system/services/ftp", "system/services/rest/http", "system/services/rlogin", "system/services/telnet", "system/services/tftp", "system/services/tftp-server", "system/services/web-management", "system/services/xnm-clear-text"})

r_juex_l2_000010 if {
	count(missing_r_juex_l2_000010) == 0
	_full
	not _set(["system", "services", "finger"])
	not _set(["system", "services", "ftp"])
	not _set(["system", "services", "rlogin"])
	not _set(["system", "services", "telnet"])
	not _set(["system", "services", "xnm-clear-text"])
	not _set(["system", "services", "tftp"])
	not _set(["system", "services", "tftp-server"])
	not _set(["system", "services", "rest", "http"])
	not _set(["system", "services", "web-management"])
	input.attest.unnecessary_services_disabled == true
	count(groups_r_juex_l2_000010) == 0
}

status_r_juex_l2_000010 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_l2_000010

else := "Open"

detail_r_juex_l2_000010 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000010", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000010: Not_a_Finding" if r_juex_l2_000010

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000010", concat(", ", missing_r_juex_l2_000010)]) if count(missing_r_juex_l2_000010) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-L2-000010", concat(", ", sort([g | some g in groups_r_juex_l2_000010]))]) if count(groups_r_juex_l2_000010) > 0

else := "JUEX-L2-000010: check failed — finger, ftp, rlogin, telnet, xnm-clear-text, tftp, rest http and web-management (J-Web) must not be enabled (an inactive stanza is not enabled); and input.attest.unnecessary_services_disabled must be true (no other unnecessary service is enabled)"

finding_r_juex_l2_000010 := {
	"vuln_id": "V-253948",
	"stig_id": "JUEX-L2-000010",
	"severity": "CAT I",
	"rule_title": "The Juniper EX switch must be configured to disable non-essential capabilities.",
	"check_type": "machine+attestation",
	"status": status_r_juex_l2_000010,
	"detail": detail_r_juex_l2_000010,
}

# JUEX-L2-000020 | V-253949 | CAT I | machine
# reads: protocols.dot1x.authenticator, access.radius-server / profile
missing_r_juex_l2_000020 := [concat(".", p) | some p in [["config"], ["declared", "user_facing_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_l2_000020 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_l2_000020 := _hidden_in_groups({"access/profile", "access/radius-server", "protocols/dot1x/authenticator/authentication-profile-name", "protocols/dot1x/authenticator/interface", "protocols/dot1x/authenticator/static"})

r_juex_l2_000020 if {
	count(missing_r_juex_l2_000020) == 0
	_full
	count(_decl_list("user_facing_interfaces")) > 0
	every n in _decl_list("user_facing_interfaces") {
		_endpoint_auth(n)
	}
	count(groups_r_juex_l2_000020) == 0
}

default fna_r_juex_l2_000020 := false

fna_r_juex_l2_000020 if {
	_na_evidence
	is_array(input.declared.user_facing_interfaces)
	count(input.declared.user_facing_interfaces) == 0
}

status_r_juex_l2_000020 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_l2_000020

else := "Not_a_Finding" if r_juex_l2_000020

else := "Open"

detail_r_juex_l2_000020 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000020", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000020: Not_Applicable — user-facing access interface (declared.user_facing_interfaces empty) not configured: requirement not applicable" if fna_r_juex_l2_000020

else := "JUEX-L2-000020: Not_a_Finding" if r_juex_l2_000020

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000020", concat(", ", missing_r_juex_l2_000020)]) if count(missing_r_juex_l2_000020) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-L2-000020", concat(", ", sort([g | some g in groups_r_juex_l2_000020]))]) if count(groups_r_juex_l2_000020) > 0

else := "JUEX-L2-000020: check failed — every declared user-facing interface must have 802.1X or MAC RADIUS (with a RADIUS server) or a static MAC bypass entry"

finding_r_juex_l2_000020 := {
	"vuln_id": "V-253949",
	"stig_id": "JUEX-L2-000020",
	"severity": "CAT I",
	"rule_title": "The Juniper EX switch must be configured to uniquely identify all network-connected endpoint devices before establishing any connection.",
	"check_type": "machine",
	"status": status_r_juex_l2_000020,
	"detail": detail_r_juex_l2_000020,
}

# JUEX-L2-000030 | V-253950 | CAT II | machine
# reads: protocols.mvrp
missing_r_juex_l2_000030 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_l2_000030 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_l2_000030 := _hidden_in_groups({"protocols/mvrp"})

r_juex_l2_000030 if {
	count(missing_r_juex_l2_000030) == 0
	_full
	not _set(["protocols", "mvrp"])
	count(groups_r_juex_l2_000030) == 0
}

status_r_juex_l2_000030 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_l2_000030

else := "Open"

detail_r_juex_l2_000030 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000030", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000030: Not_a_Finding" if r_juex_l2_000030

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000030", concat(", ", missing_r_juex_l2_000030)]) if count(missing_r_juex_l2_000030) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-L2-000030", concat(", ", sort([g | some g in groups_r_juex_l2_000030]))]) if count(groups_r_juex_l2_000030) > 0

else := "JUEX-L2-000030: check failed — MVRP (the only dynamic VLAN registration protocol on Junos; it has no message authentication) must not be configured"

finding_r_juex_l2_000030 := {
	"vuln_id": "V-253950",
	"stig_id": "JUEX-L2-000030",
	"severity": "CAT II",
	"rule_title": "The Juniper layer 2 switch must be configured to disable all dynamic VLAN registration protocols.",
	"check_type": "machine",
	"status": status_r_juex_l2_000030,
	"detail": detail_r_juex_l2_000030,
}

# JUEX-L2-000040 | V-253951 | CAT II | machine+attestation
# reads: class-of-service
missing_r_juex_l2_000040 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_l2_000040 := false

r_juex_l2_000040 if {
	count(missing_r_juex_l2_000040) == 0
	count(_entries(["class-of-service", "schedulers"])) > 0
	count(_entries(["class-of-service", "scheduler-maps"])) > 0
	some ci in _cos_interfaces
	_str_in(ci, ["scheduler-map"])
	input.attest.qos_policy_meets_mission_priorities == true
}

status_r_juex_l2_000040 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_l2_000040

else := "Open"

detail_r_juex_l2_000040 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000040", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000040: Not_a_Finding" if r_juex_l2_000040

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000040", concat(", ", missing_r_juex_l2_000040)]) if count(missing_r_juex_l2_000040) > 0

else := "JUEX-L2-000040: check failed — class-of-service schedulers and scheduler-maps must be configured and a scheduler-map applied to an interface; and input.attest.qos_policy_meets_mission_priorities must be true (the CoS queues and rates enforce the traffic priorities specified by the Combatant Commanders/Services/Agencies)"

finding_r_juex_l2_000040 := {
	"vuln_id": "V-253951",
	"stig_id": "JUEX-L2-000040",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to manage excess bandwidth to limit the effects of packet flooding types of denial-of-service (DoS) attacks.",
	"check_type": "machine+attestation",
	"status": status_r_juex_l2_000040,
	"detail": detail_r_juex_l2_000040,
}

# JUEX-L2-000050 | V-253952 | CAT II | machine
# reads: forwarding-options.analyzer[]
missing_r_juex_l2_000050 := [concat(".", p) | some p in [["config"], ["declared", "active_session_monitoring_required"]]; not _collected(p)]

default r_juex_l2_000050 := false

r_juex_l2_000050 if {
	count(missing_r_juex_l2_000050) == 0
	input.declared.active_session_monitoring_required == false
}

r_juex_l2_000050 if {
	count(missing_r_juex_l2_000050) == 0
	input.declared.active_session_monitoring_required == true
	_analyzer_ok
}

status_r_juex_l2_000050 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_l2_000050

else := "Open"

detail_r_juex_l2_000050 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000050", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000050: Not_a_Finding" if r_juex_l2_000050

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000050", concat(", ", missing_r_juex_l2_000050)]) if count(missing_r_juex_l2_000050) > 0

else := "JUEX-L2-000050: check failed — with active monitoring required, a forwarding-options analyzer must take ingress and egress input and an output"

finding_r_juex_l2_000050 := {
	"vuln_id": "V-253952",
	"stig_id": "JUEX-L2-000050",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to permit authorized users to select a user session to capture.",
	"check_type": "machine",
	"status": status_r_juex_l2_000050,
	"detail": detail_r_juex_l2_000050,
}

# JUEX-L2-000060 | V-253953 | CAT II | machine
# reads: forwarding-options.analyzer[]
missing_r_juex_l2_000060 := [concat(".", p) | some p in [["config"], ["declared", "active_session_monitoring_required"]]; not _collected(p)]

default r_juex_l2_000060 := false

r_juex_l2_000060 if {
	count(missing_r_juex_l2_000060) == 0
	input.declared.active_session_monitoring_required == false
}

r_juex_l2_000060 if {
	count(missing_r_juex_l2_000060) == 0
	input.declared.active_session_monitoring_required == true
	_analyzer_ok
}

status_r_juex_l2_000060 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_l2_000060

else := "Open"

detail_r_juex_l2_000060 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000060", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000060: Not_a_Finding" if r_juex_l2_000060

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000060", concat(", ", missing_r_juex_l2_000060)]) if count(missing_r_juex_l2_000060) > 0

else := "JUEX-L2-000060: check failed — with active monitoring required, an analyzer must mirror ingress and egress to an output interface or remote VLAN"

finding_r_juex_l2_000060 := {
	"vuln_id": "V-253953",
	"stig_id": "JUEX-L2-000060",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to permit authorized users to remotely view, in real time, all content related to an established user session from a component separate from the layer 2 switch.",
	"check_type": "machine",
	"status": status_r_juex_l2_000060,
	"detail": detail_r_juex_l2_000060,
}

# JUEX-L2-000070 | V-253954 | CAT II | machine
# reads: protocols.dot1x.authenticator, access.radius-server / profile
missing_r_juex_l2_000070 := [concat(".", p) | some p in [["config"], ["declared", "user_facing_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_l2_000070 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_l2_000070 := _hidden_in_groups({"access/profile", "access/radius-server", "protocols/dot1x/authenticator/authentication-profile-name", "protocols/dot1x/authenticator/interface", "protocols/dot1x/authenticator/static"})

r_juex_l2_000070 if {
	count(missing_r_juex_l2_000070) == 0
	_full
	count(_decl_list("user_facing_interfaces")) > 0
	every n in _decl_list("user_facing_interfaces") {
		_endpoint_auth(n)
	}
	count(groups_r_juex_l2_000070) == 0
}

default fna_r_juex_l2_000070 := false

fna_r_juex_l2_000070 if {
	_na_evidence
	is_array(input.declared.user_facing_interfaces)
	count(input.declared.user_facing_interfaces) == 0
}

status_r_juex_l2_000070 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_l2_000070

else := "Not_a_Finding" if r_juex_l2_000070

else := "Open"

detail_r_juex_l2_000070 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000070", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000070: Not_Applicable — user-facing access interface (declared.user_facing_interfaces empty) not configured: requirement not applicable" if fna_r_juex_l2_000070

else := "JUEX-L2-000070: Not_a_Finding" if r_juex_l2_000070

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000070", concat(", ", missing_r_juex_l2_000070)]) if count(missing_r_juex_l2_000070) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-L2-000070", concat(", ", sort([g | some g in groups_r_juex_l2_000070]))]) if count(groups_r_juex_l2_000070) > 0

else := "JUEX-L2-000070: check failed — every declared user-facing interface must have 802.1X or MAC RADIUS (with a RADIUS server) or a static MAC bypass entry"

finding_r_juex_l2_000070 := {
	"vuln_id": "V-253954",
	"stig_id": "JUEX-L2-000070",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to authenticate all network-connected endpoint devices before establishing any connection.",
	"check_type": "machine",
	"status": status_r_juex_l2_000070,
	"detail": detail_r_juex_l2_000070,
}

# JUEX-L2-000080 | V-253955 | CAT III | machine
# reads: protocols.rstp/mstp/vstp interface[].no-root-port
missing_r_juex_l2_000080 := [concat(".", p) | some p in [["config"], ["declared", "access_switch_stp_ports"]]; not _collected(p)]

default r_juex_l2_000080 := false

r_juex_l2_000080 if {
	count(missing_r_juex_l2_000080) == 0
	count(_decl_list("access_switch_stp_ports")) > 0
	every n in _decl_list("access_switch_stp_ports") {
		_stp_if_has(n, ["no-root-port"])
	}
}

default fna_r_juex_l2_000080 := false

fna_r_juex_l2_000080 if {
	_na_evidence
	is_array(input.declared.access_switch_stp_ports)
	count(input.declared.access_switch_stp_ports) == 0
}

status_r_juex_l2_000080 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_l2_000080

else := "Not_a_Finding" if r_juex_l2_000080

else := "Open"

detail_r_juex_l2_000080 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000080", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000080: Not_Applicable — STP port to an access-layer switch (declared.access_switch_stp_ports empty) not configured: requirement not applicable" if fna_r_juex_l2_000080

else := "JUEX-L2-000080: Not_a_Finding" if r_juex_l2_000080

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000080", concat(", ", missing_r_juex_l2_000080)]) if count(missing_r_juex_l2_000080) > 0

else := "JUEX-L2-000080: check failed — every declared interface to an access-layer switch must have no-root-port (Root Protection)"

finding_r_juex_l2_000080 := {
	"vuln_id": "V-253955",
	"stig_id": "JUEX-L2-000080",
	"severity": "CAT III",
	"rule_title": "The Juniper EX switch must be configured to enable Root Protection on STP switch ports connecting to access layer switches.",
	"check_type": "machine",
	"status": status_r_juex_l2_000080,
	"detail": detail_r_juex_l2_000080,
}

# JUEX-L2-000090 | V-253956 | CAT II | machine
# reads: protocols.rstp/mstp/vstp bpdu-block-on-edge, interface[].edge
missing_r_juex_l2_000090 := [concat(".", p) | some p in [["config"], ["declared", "user_facing_interfaces"]]; not _collected(p)]

default r_juex_l2_000090 := false

r_juex_l2_000090 if {
	count(missing_r_juex_l2_000090) == 0
	some proto in _stp_protos
	_on(["protocols", proto, "bpdu-block-on-edge"])
	every n in _decl_list("user_facing_interfaces") {
		_stp_if_has(n, ["edge"])
	}
}

status_r_juex_l2_000090 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_l2_000090

else := "Open"

detail_r_juex_l2_000090 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000090", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000090: Not_a_Finding" if r_juex_l2_000090

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000090", concat(", ", missing_r_juex_l2_000090)]) if count(missing_r_juex_l2_000090) > 0

else := "JUEX-L2-000090: check failed — bpdu-block-on-edge must be set and every declared user-facing interface configured edge"

finding_r_juex_l2_000090 := {
	"vuln_id": "V-253956",
	"stig_id": "JUEX-L2-000090",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to enable BPDU Protection on all user-facing or untrusted access switch ports.",
	"check_type": "machine",
	"status": status_r_juex_l2_000090,
	"detail": detail_r_juex_l2_000090,
}

# JUEX-L2-000100 | V-253957 | CAT II | machine
# reads: protocols.rstp/mstp/vstp interface[].bpdu-timeout-action.block
missing_r_juex_l2_000100 := [concat(".", p) | some p in [["config"], ["declared", "non_designated_stp_ports"]]; not _collected(p)]

default r_juex_l2_000100 := false

r_juex_l2_000100 if {
	count(missing_r_juex_l2_000100) == 0
	count(_decl_list("non_designated_stp_ports")) > 0
	every n in _decl_list("non_designated_stp_ports") {
		_stp_if_has(n, ["bpdu-timeout-action", "block"])
	}
}

default fna_r_juex_l2_000100 := false

fna_r_juex_l2_000100 if {
	_na_evidence
	is_array(input.declared.non_designated_stp_ports)
	count(input.declared.non_designated_stp_ports) == 0
}

status_r_juex_l2_000100 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_l2_000100

else := "Not_a_Finding" if r_juex_l2_000100

else := "Open"

detail_r_juex_l2_000100 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000100", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000100: Not_Applicable — non-designated STP port (declared.non_designated_stp_ports empty) not configured: requirement not applicable" if fna_r_juex_l2_000100

else := "JUEX-L2-000100: Not_a_Finding" if r_juex_l2_000100

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000100", concat(", ", missing_r_juex_l2_000100)]) if count(missing_r_juex_l2_000100) > 0

else := "JUEX-L2-000100: check failed — every declared non-designated STP port must have bpdu-timeout-action block (Loop Protection)"

finding_r_juex_l2_000100 := {
	"vuln_id": "V-253957",
	"stig_id": "JUEX-L2-000100",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to enable STP Loop Protection on all non-designated STP switch ports.",
	"check_type": "machine",
	"status": status_r_juex_l2_000100,
	"detail": detail_r_juex_l2_000100,
}

# JUEX-L2-000120 | V-253959 | CAT II | machine
# reads: vlans.vlan[].forwarding-options.dhcp-security
missing_r_juex_l2_000120 := [concat(".", p) | some p in [["config"], ["declared", "user_vlans"]]; not _collected(p)]

default r_juex_l2_000120 := false

r_juex_l2_000120 if {
	count(missing_r_juex_l2_000120) == 0
	count(_decl_list("user_vlans")) > 0
	every v in _decl_list("user_vlans") {
		_dhcp_sec(v, [])
	}
}

default na_r_juex_l2_000120 := false

na_r_juex_l2_000120 if {
	input.declared.user_vlans == []
}

status_r_juex_l2_000120 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_l2_000120

else := "Not_a_Finding" if r_juex_l2_000120

else := "Open"

detail_r_juex_l2_000120 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000120", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000120: Not_Applicable — declared.user_vlans is empty: no user-facing VLAN has active access interfaces" if na_r_juex_l2_000120

else := "JUEX-L2-000120: Not_a_Finding" if r_juex_l2_000120

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000120", concat(", ", missing_r_juex_l2_000120)]) if count(missing_r_juex_l2_000120) > 0

else := "JUEX-L2-000120: check failed — every declared user-facing VLAN with access interfaces must have forwarding-options dhcp-security"

finding_r_juex_l2_000120 := {
	"vuln_id": "V-253959",
	"stig_id": "JUEX-L2-000120",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to enable DHCP snooping for all user VLANs with active access interfaces to validate DHCP messages from untrusted sources.",
	"check_type": "machine",
	"status": status_r_juex_l2_000120,
	"detail": detail_r_juex_l2_000120,
}

# JUEX-L2-000130 | V-253960 | CAT II | machine
# reads: vlans.vlan[].forwarding-options.dhcp-security.ip-source-guard
missing_r_juex_l2_000130 := [concat(".", p) | some p in [["config"], ["declared", "user_vlans"]]; not _collected(p)]

default r_juex_l2_000130 := false

r_juex_l2_000130 if {
	count(missing_r_juex_l2_000130) == 0
	count(_decl_list("user_vlans")) > 0
	every v in _decl_list("user_vlans") {
		_dhcp_sec(v, ["ip-source-guard"])
	}
}

default na_r_juex_l2_000130 := false

na_r_juex_l2_000130 if {
	input.declared.user_vlans == []
}

status_r_juex_l2_000130 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_l2_000130

else := "Not_a_Finding" if r_juex_l2_000130

else := "Open"

detail_r_juex_l2_000130 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000130", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000130: Not_Applicable — declared.user_vlans is empty: user-facing VLANs only ride trunks, no active access interfaces" if na_r_juex_l2_000130

else := "JUEX-L2-000130: Not_a_Finding" if r_juex_l2_000130

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000130", concat(", ", missing_r_juex_l2_000130)]) if count(missing_r_juex_l2_000130) > 0

else := "JUEX-L2-000130: check failed — every declared user-facing VLAN must have dhcp-security ip-source-guard"

finding_r_juex_l2_000130 := {
	"vuln_id": "V-253960",
	"stig_id": "JUEX-L2-000130",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to enable IP Source Guard on all user-facing or untrusted access VLANs with active access interfaces.",
	"check_type": "machine",
	"status": status_r_juex_l2_000130,
	"detail": detail_r_juex_l2_000130,
}

# JUEX-L2-000140 | V-253961 | CAT II | machine
# reads: vlans.vlan[].forwarding-options.dhcp-security.arp-inspection
missing_r_juex_l2_000140 := [concat(".", p) | some p in [["config"], ["declared", "user_vlans"]]; not _collected(p)]

default r_juex_l2_000140 := false

r_juex_l2_000140 if {
	count(missing_r_juex_l2_000140) == 0
	count(_decl_list("user_vlans")) > 0
	every v in _decl_list("user_vlans") {
		_dhcp_sec(v, ["arp-inspection"])
	}
}

default na_r_juex_l2_000140 := false

na_r_juex_l2_000140 if {
	input.declared.user_vlans == []
}

status_r_juex_l2_000140 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_l2_000140

else := "Not_a_Finding" if r_juex_l2_000140

else := "Open"

detail_r_juex_l2_000140 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000140", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000140: Not_Applicable — declared.user_vlans is empty: user-facing VLANs only ride trunks, no active access interfaces" if na_r_juex_l2_000140

else := "JUEX-L2-000140: Not_a_Finding" if r_juex_l2_000140

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000140", concat(", ", missing_r_juex_l2_000140)]) if count(missing_r_juex_l2_000140) > 0

else := "JUEX-L2-000140: check failed — every declared user VLAN must have dhcp-security arp-inspection"

finding_r_juex_l2_000140 := {
	"vuln_id": "V-253961",
	"stig_id": "JUEX-L2-000140",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to enable Dynamic Address Resolution Protocol (ARP) Inspection (DAI) on all user VLANs with active access interfaces.",
	"check_type": "machine",
	"status": status_r_juex_l2_000140,
	"detail": detail_r_juex_l2_000140,
}

# JUEX-L2-000150 | V-253962 | CAT III | machine+attestation
# reads: interfaces ... ethernet-switching.storm-control, forwarding-options.storm-control-profiles
missing_r_juex_l2_000150 := [concat(".", p) | some p in [["config"], ["declared", "user_facing_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_l2_000150 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_l2_000150 := _hidden_in_groups({"forwarding-options/storm-control-profiles", "interfaces/interface", "interfaces/interface-range"})

r_juex_l2_000150 if {
	count(missing_r_juex_l2_000150) == 0
	_full
	count(_decl_list("user_facing_interfaces")) > 0
	every n in _decl_list("user_facing_interfaces") {
		_storm_ok(n)
	}
	input.attest.storm_control_thresholds_appropriate == true
	count(groups_r_juex_l2_000150) == 0
}

default fna_r_juex_l2_000150 := false

fna_r_juex_l2_000150 if {
	_na_evidence
	is_array(input.declared.user_facing_interfaces)
	count(input.declared.user_facing_interfaces) == 0
}

status_r_juex_l2_000150 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_l2_000150

else := "Not_a_Finding" if r_juex_l2_000150

else := "Open"

detail_r_juex_l2_000150 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000150", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000150: Not_Applicable — user-facing access interface (declared.user_facing_interfaces empty) not configured: requirement not applicable" if fna_r_juex_l2_000150

else := "JUEX-L2-000150: Not_a_Finding" if r_juex_l2_000150

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000150", concat(", ", missing_r_juex_l2_000150)]) if count(missing_r_juex_l2_000150) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-L2-000150", concat(", ", sort([g | some g in groups_r_juex_l2_000150]))]) if count(groups_r_juex_l2_000150) > 0

else := "JUEX-L2-000150: check failed — every ethernet-switching unit of each declared user-facing interface must apply a storm-control profile (configured with a bandwidth level/percentage for all traffic, broadcast not excluded, or the default profile); and input.attest.storm_control_thresholds_appropriate must be true (the storm-control thresholds suit the target network)"

finding_r_juex_l2_000150 := {
	"vuln_id": "V-253962",
	"stig_id": "JUEX-L2-000150",
	"severity": "CAT III",
	"rule_title": "The Juniper EX switch must be configured to enable Storm Control on all host-facing access interfaces.",
	"check_type": "machine+attestation",
	"status": status_r_juex_l2_000150,
	"detail": detail_r_juex_l2_000150,
}

# JUEX-L2-000160 | V-253963 | CAT III | machine
# reads: protocols.igmp-snooping/mld-snooping vlan[], vlans.vlan[]
missing_r_juex_l2_000160 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_l2_000160 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_l2_000160 := _hidden_in_groups({"protocols/igmp-snooping/vlan", "protocols/mld-snooping/vlan", "vlans/vlan"})

r_juex_l2_000160 if {
	count(missing_r_juex_l2_000160) == 0
	_full
	count(_vlans) > 0
	every v in _vlans {
		some p in ["igmp-snooping", "mld-snooping"]
		_snoop_covers(p, _name(v))
	}
	count(groups_r_juex_l2_000160) == 0
}

status_r_juex_l2_000160 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_l2_000160

else := "Open"

detail_r_juex_l2_000160 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000160", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000160: Not_a_Finding" if r_juex_l2_000160

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000160", concat(", ", missing_r_juex_l2_000160)]) if count(missing_r_juex_l2_000160) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-L2-000160", concat(", ", sort([g | some g in groups_r_juex_l2_000160]))]) if count(groups_r_juex_l2_000160) > 0

else := "JUEX-L2-000160: check failed — every VLAN must be covered by igmp-snooping or mld-snooping (vlan all, or the VLAN by name)"

finding_r_juex_l2_000160 := {
	"vuln_id": "V-253963",
	"stig_id": "JUEX-L2-000160",
	"severity": "CAT III",
	"rule_title": "The Juniper EX switch must be configured to enable IGMP or MLD Snooping on all VLANs.",
	"check_type": "machine",
	"status": status_r_juex_l2_000160,
	"detail": detail_r_juex_l2_000160,
}

# JUEX-L2-000170 | V-253964 | CAT II | machine
# reads: protocols.rstp / protocols.mstp
missing_r_juex_l2_000170 := [concat(".", p) | some p in [["config"], ["declared", "stp_required"]]; not _collected(p)]

default r_juex_l2_000170 := false

r_juex_l2_000170 if {
	count(missing_r_juex_l2_000170) == 0
	input.declared.stp_required == true
	some p in ["rstp", "mstp"]
	_set(["protocols", p])
}

default fna_r_juex_l2_000170 := false

fna_r_juex_l2_000170 if {
	_na_evidence
	input.declared.stp_required == false
}

status_r_juex_l2_000170 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_l2_000170

else := "Not_a_Finding" if r_juex_l2_000170

else := "Open"

detail_r_juex_l2_000170 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000170", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000170: Not_Applicable — STP (declared.stp_required false) not configured: requirement not applicable" if fna_r_juex_l2_000170

else := "JUEX-L2-000170: Not_a_Finding" if r_juex_l2_000170

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000170", concat(", ", missing_r_juex_l2_000170)]) if count(missing_r_juex_l2_000170) > 0

else := "JUEX-L2-000170: check failed — where STP is required (declared), RSTP or MSTP must be configured"

finding_r_juex_l2_000170 := {
	"vuln_id": "V-253964",
	"stig_id": "JUEX-L2-000170",
	"severity": "CAT II",
	"rule_title": "If STP is used, the Juniper EX switch must be configured to implement Rapid STP, or Multiple STP, where VLANs span multiple switches with redundant links.",
	"check_type": "machine",
	"status": status_r_juex_l2_000170,
	"detail": detail_r_juex_l2_000170,
}

# JUEX-L2-000180 | V-253965 | CAT II | machine
# reads: protocols.oam.ethernet.link-fault-management.interface[], interfaces[].ether-options.802.3ad
missing_r_juex_l2_000180 := [concat(".", p) | some p in [["config"], ["declared", "fiber_interswitch_interfaces"]]; not _collected(p)]

default r_juex_l2_000180 := false

r_juex_l2_000180 if {
	count(missing_r_juex_l2_000180) == 0
	count(_decl_list("fiber_interswitch_interfaces")) > 0
	every n in _decl_list("fiber_interswitch_interfaces") {
		_oam_or_lag(n)
	}
}

default fna_r_juex_l2_000180 := false

fna_r_juex_l2_000180 if {
	_na_evidence
	is_array(input.declared.fiber_interswitch_interfaces)
	count(input.declared.fiber_interswitch_interfaces) == 0
}

status_r_juex_l2_000180 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_l2_000180

else := "Not_a_Finding" if r_juex_l2_000180

else := "Open"

detail_r_juex_l2_000180 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000180", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000180: Not_Applicable — fiber interswitch link (declared.fiber_interswitch_interfaces empty) not configured: requirement not applicable" if fna_r_juex_l2_000180

else := "JUEX-L2-000180: Not_a_Finding" if r_juex_l2_000180

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000180", concat(", ", missing_r_juex_l2_000180)]) if count(missing_r_juex_l2_000180) > 0

else := "JUEX-L2-000180: check failed — every declared fiber interswitch interface must run OAM link-fault-management or be a LAG member"

finding_r_juex_l2_000180 := {
	"vuln_id": "V-253965",
	"stig_id": "JUEX-L2-000180",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to verify two-way connectivity on all interswitch trunked interfaces.",
	"check_type": "machine",
	"status": status_r_juex_l2_000180,
	"detail": detail_r_juex_l2_000180,
}

# JUEX-L2-000190 | V-253966 | CAT II | machine
# reads: interfaces / interface-range disable + ethernet-switching vlan members
missing_r_juex_l2_000190 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "unused_vlan"]]; not _collected(p)]

default r_juex_l2_000190 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_l2_000190 := _hidden_in_groups({"interfaces/interface", "interfaces/interface-range", "protocols/dot1x/authenticator/interface", "vlans/vlan"})

r_juex_l2_000190 if {
	count(missing_r_juex_l2_000190) == 0
	_full
	_disabled_access_ok
	count(groups_r_juex_l2_000190) == 0
}

status_r_juex_l2_000190 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_l2_000190

else := "Open"

detail_r_juex_l2_000190 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000190", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000190: Not_a_Finding" if r_juex_l2_000190

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000190", concat(", ", missing_r_juex_l2_000190)]) if count(missing_r_juex_l2_000190) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-L2-000190", concat(", ", sort([g | some g in groups_r_juex_l2_000190]))]) if count(groups_r_juex_l2_000190) > 0

else := "JUEX-L2-000190: check failed — every disabled access interface not configured for 802.1X must be only in the declared unused VLAN, and that VLAN must not be on any trunk"

finding_r_juex_l2_000190 := {
	"vuln_id": "V-253966",
	"stig_id": "JUEX-L2-000190",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to assign all explicitly disabled access interfaces to an unused VLAN.",
	"check_type": "machine",
	"status": status_r_juex_l2_000190,
	"detail": detail_r_juex_l2_000190,
}

# JUEX-L2-000200 | V-253967 | CAT II | machine
# reads: access-mode ethernet-switching vlan members
missing_r_juex_l2_000200 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "l2_control_vlans"]]; not _collected(p)]

default r_juex_l2_000200 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_l2_000200 := _hidden_in_groups({"interfaces/interface", "interfaces/interface-range", "vlans/vlan"})

r_juex_l2_000200 if {
	count(missing_r_juex_l2_000200) == 0
	count(_decl_list("l2_control_vlans")) > 0
	_full
	every x in _access_units {
		every m in _members(x[2]) {
			not _member_in_list(m, _decl_list("l2_control_vlans"))
		}
	}
	count(groups_r_juex_l2_000200) == 0
}

default fna_r_juex_l2_000200 := false

fna_r_juex_l2_000200 if {
	_na_evidence
	is_array(input.declared.l2_control_vlans)
	count(input.declared.l2_control_vlans) == 0
}

status_r_juex_l2_000200 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_l2_000200

else := "Not_a_Finding" if r_juex_l2_000200

else := "Open"

detail_r_juex_l2_000200 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000200", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000200: Not_Applicable — L2 control-traffic VLAN (declared.l2_control_vlans empty) not configured: requirement not applicable" if fna_r_juex_l2_000200

else := "JUEX-L2-000200: Not_a_Finding" if r_juex_l2_000200

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000200", concat(", ", missing_r_juex_l2_000200)]) if count(missing_r_juex_l2_000200) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-L2-000200", concat(", ", sort([g | some g in groups_r_juex_l2_000200]))]) if count(groups_r_juex_l2_000200) > 0

else := "JUEX-L2-000200: check failed — no access interface may be a member of a declared L2 control-traffic VLAN"

finding_r_juex_l2_000200 := {
	"vuln_id": "V-253967",
	"stig_id": "JUEX-L2-000200",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must not be configured with VLANs used for L2 control traffic assigned to any host-facing access interface.",
	"check_type": "machine",
	"status": status_r_juex_l2_000200,
	"detail": detail_r_juex_l2_000200,
}

# JUEX-L2-000210 | V-253968 | CAT II | machine
# reads: trunk-mode ethernet-switching vlan members
missing_r_juex_l2_000210 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "trunks_requiring_default_vlan"]]; not _collected(p)]

default r_juex_l2_000210 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_l2_000210 := _hidden_in_groups({"interfaces/interface", "interfaces/interface-range", "vlans/vlan"})

r_juex_l2_000210 if {
	count(missing_r_juex_l2_000210) == 0
	count(_trunk_units) > 0
	_full
	every x in _trunk_units {
		_trunk_default_ok(x)
	}
	count(groups_r_juex_l2_000210) == 0
}

default fna_r_juex_l2_000210 := false

fna_r_juex_l2_000210 if {
	_na_evidence
	is_array(_l2_ifaces)
	every i in _l2_ifaces {
		is_array(_units(i))
	}
	count(_trunk_units) == 0
	count(groups_r_juex_l2_000210) == 0
}

status_r_juex_l2_000210 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_l2_000210

else := "Not_a_Finding" if r_juex_l2_000210

else := "Open"

detail_r_juex_l2_000210 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000210", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000210: Not_Applicable — trunk interface not configured: requirement not applicable" if fna_r_juex_l2_000210

else := "JUEX-L2-000210: Not_a_Finding" if r_juex_l2_000210

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000210", concat(", ", missing_r_juex_l2_000210)]) if count(missing_r_juex_l2_000210) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-L2-000210", concat(", ", sort([g | some g in groups_r_juex_l2_000210]))]) if count(groups_r_juex_l2_000210) > 0

else := "JUEX-L2-000210: check failed — trunks not declared as needing the default VLAN must not carry it (default, VLAN 1 or all)"

finding_r_juex_l2_000210 := {
	"vuln_id": "V-253968",
	"stig_id": "JUEX-L2-000210",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to prune the default VLAN from all trunked interfaces that do not require it.",
	"check_type": "machine",
	"status": status_r_juex_l2_000210,
	"detail": detail_r_juex_l2_000210,
}

# JUEX-L2-000220 | V-253969 | CAT II | machine
# reads: vlans.vlan[].l3-interface
missing_r_juex_l2_000220 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_l2_000220 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_l2_000220 := _hidden_in_groups({"vlans/vlan"})

r_juex_l2_000220 if {
	count(missing_r_juex_l2_000220) == 0
	_full
	every v in _vlans {
		not _default_l3(v)
	}
	count(groups_r_juex_l2_000220) == 0
}

status_r_juex_l2_000220 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_l2_000220

else := "Open"

detail_r_juex_l2_000220 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000220", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000220: Not_a_Finding" if r_juex_l2_000220

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000220", concat(", ", missing_r_juex_l2_000220)]) if count(missing_r_juex_l2_000220) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-L2-000220", concat(", ", sort([g | some g in groups_r_juex_l2_000220]))]) if count(groups_r_juex_l2_000220) > 0

else := "JUEX-L2-000220: check failed — the default VLAN (default / vlan-id 1) must not have an l3-interface (management access)"

finding_r_juex_l2_000220 := {
	"vuln_id": "V-253969",
	"stig_id": "JUEX-L2-000220",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must not use the default VLAN for management traffic.",
	"check_type": "machine",
	"status": status_r_juex_l2_000220,
	"detail": detail_r_juex_l2_000220,
}

# JUEX-L2-000230 | V-253970 | CAT II | machine
# reads: interfaces[].unit[].family.ethernet-switching.interface-mode
missing_r_juex_l2_000230 := [concat(".", p) | some p in [["config"], ["declared", "user_facing_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_l2_000230 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_l2_000230 := _hidden_in_groups({"interfaces/interface", "interfaces/interface-range"})

r_juex_l2_000230 if {
	count(missing_r_juex_l2_000230) == 0
	_full
	count(_decl_list("user_facing_interfaces")) > 0
	every n in _decl_list("user_facing_interfaces") {
		_no_trunk(n)
	}
	count(groups_r_juex_l2_000230) == 0
}

default fna_r_juex_l2_000230 := false

fna_r_juex_l2_000230 if {
	_na_evidence
	is_array(input.declared.user_facing_interfaces)
	count(input.declared.user_facing_interfaces) == 0
}

status_r_juex_l2_000230 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_l2_000230

else := "Not_a_Finding" if r_juex_l2_000230

else := "Open"

detail_r_juex_l2_000230 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000230", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000230: Not_Applicable — user-facing access interface (declared.user_facing_interfaces empty) not configured: requirement not applicable" if fna_r_juex_l2_000230

else := "JUEX-L2-000230: Not_a_Finding" if r_juex_l2_000230

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000230", concat(", ", missing_r_juex_l2_000230)]) if count(missing_r_juex_l2_000230) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-L2-000230", concat(", ", sort([g | some g in groups_r_juex_l2_000230]))]) if count(groups_r_juex_l2_000230) > 0

else := "JUEX-L2-000230: check failed — no declared user-facing interface may be configured as a trunk"

finding_r_juex_l2_000230 := {
	"vuln_id": "V-253970",
	"stig_id": "JUEX-L2-000230",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to set all enabled user-facing or untrusted ports as access interfaces.",
	"check_type": "machine",
	"status": status_r_juex_l2_000230,
	"detail": detail_r_juex_l2_000230,
}

# JUEX-L2-000240 | V-253971 | CAT II | machine+attestation
# reads: interfaces[].native-vlan-id, vlans.vlan[]
missing_r_juex_l2_000240 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_l2_000240 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_l2_000240 := _hidden_in_groups({"interfaces/interface", "interfaces/interface-range", "vlans/vlan"})

r_juex_l2_000240 if {
	count(missing_r_juex_l2_000240) == 0
	_full
	count(_native_ids) == 0
	count(groups_r_juex_l2_000240) == 0
}

r_juex_l2_000240 if {
	count(missing_r_juex_l2_000240) == 0
	_full
	every id in _native_ids {
		id != "1"
		some v in _vlans
		_vlan_id(v) == id
	}
	input.attest.native_vlan_ids_unique == true
	count(groups_r_juex_l2_000240) == 0
}

status_r_juex_l2_000240 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_l2_000240

else := "Open"

detail_r_juex_l2_000240 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000240", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000240: Not_a_Finding" if r_juex_l2_000240

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000240", concat(", ", missing_r_juex_l2_000240)]) if count(missing_r_juex_l2_000240) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-L2-000240", concat(", ", sort([g | some g in groups_r_juex_l2_000240]))]) if count(groups_r_juex_l2_000240) > 0

else := "JUEX-L2-000240: check failed — no native-vlan-id on trunks, or each native VLAN is configured, is not VLAN 1, and is attested unique"

finding_r_juex_l2_000240 := {
	"vuln_id": "V-253971",
	"stig_id": "JUEX-L2-000240",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must not have a native VLAN ID assigned, or have a unique native VLAN ID, for all 802.1q trunk links.",
	"check_type": "machine+attestation",
	"status": status_r_juex_l2_000240,
	"detail": detail_r_juex_l2_000240,
}

# JUEX-L2-000250 | V-253972 | CAT III | machine
# reads: interfaces[].native-vlan-id, access-mode vlan members, vlans.vlan[].vlan-id
missing_r_juex_l2_000250 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_l2_000250 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_l2_000250 := _hidden_in_groups({"interfaces/interface", "interfaces/interface-range", "vlans/vlan"})

r_juex_l2_000250 if {
	count(missing_r_juex_l2_000250) == 0
	_full
	every id in _native_ids {
		every x in _access_units {
			not _unit_in_vlan_id(x[2], id)
		}
	}
	count(groups_r_juex_l2_000250) == 0
}

status_r_juex_l2_000250 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_l2_000250

else := "Open"

detail_r_juex_l2_000250 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-L2-000250", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-L2-000250: Not_a_Finding" if r_juex_l2_000250

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-L2-000250", concat(", ", missing_r_juex_l2_000250)]) if count(missing_r_juex_l2_000250) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-L2-000250", concat(", ", sort([g | some g in groups_r_juex_l2_000250]))]) if count(groups_r_juex_l2_000250) > 0

else := "JUEX-L2-000250: check failed — no access interface may be in a VLAN configured as native on any trunk"

finding_r_juex_l2_000250 := {
	"vuln_id": "V-253972",
	"stig_id": "JUEX-L2-000250",
	"severity": "CAT III",
	"rule_title": "The Juniper EX switch must not have any access interfaces assigned to a VLAN configured as native for any trunked interface.",
	"check_type": "machine",
	"status": status_r_juex_l2_000250,
	"detail": detail_r_juex_l2_000250,
}

findings := [
	finding_r_juex_l2_000010,
	finding_r_juex_l2_000020,
	finding_r_juex_l2_000030,
	finding_r_juex_l2_000040,
	finding_r_juex_l2_000050,
	finding_r_juex_l2_000060,
	finding_r_juex_l2_000070,
	finding_r_juex_l2_000080,
	finding_r_juex_l2_000090,
	finding_r_juex_l2_000100,
	finding_r_juex_l2_000120,
	finding_r_juex_l2_000130,
	finding_r_juex_l2_000140,
	finding_r_juex_l2_000150,
	finding_r_juex_l2_000160,
	finding_r_juex_l2_000170,
	finding_r_juex_l2_000180,
	finding_r_juex_l2_000190,
	finding_r_juex_l2_000200,
	finding_r_juex_l2_000210,
	finding_r_juex_l2_000220,
	finding_r_juex_l2_000230,
	finding_r_juex_l2_000240,
	finding_r_juex_l2_000250,
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
