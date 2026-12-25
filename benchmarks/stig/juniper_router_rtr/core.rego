# METADATA
# title: "DISA STIG — Juniper Router RTR Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_juniper_router_rtr
#   source: disa
#   domains: [network]
#   coverage:
#     checks: 96
#     cited: 96
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.8.0
package stig.juniper_router_rtr.core

# DISA STIG — Juniper Router RTR Security Technical Implementation Guide
# V3R2 | Release: 2 Benchmark Date: 30 Jan 2025
# 96 rules — every rule in the catalog (10 CAT I): 78 machine-checked,
# 18 machine-checked plus an attestation, 0 attestation-only (DISA's check is a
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
#   RTR scope. Protocol use is read from the configuration (protocols and every routing-instances.instance[].protocols);
#   roles and interface scope the configuration cannot reveal are declared (input.declared.<key>, absent = evidence missing):
#     dodin_backbone (bool; true gives Not_Applicable where DISA states the clause), router_roles (list: perimeter, pe, p,
#     oobm_gateway, multicast_edge), external_interfaces, internal_interfaces, ce_facing_interfaces, gateway_interfaces,
#     oobm_interfaces, unused_interfaces, multicast_interfaces (logical names, ge-0/0/0.0; a bare name means unit 0),
#     gateway_provider_as, alternate_gateway_next_hops, ce_bgp_neighbors (lists), jweb_used, dhcp_server_deployed,
#     multicast_asm (bools), vrf_plan {instance: {interfaces, route_target, route_distinguisher, vpls_id}},
#     l2circuit_plan {interface: {neighbor, vc_id}}, oobm_transport (ipsec | dedicated_circuit | mpls_vpn), true_oobm (bool),
#     local_prefixes, core_prefixes, core_facing_interfaces (lists); router_roles may also hold noc_inband.
#   Attestations (input.attest.<key>): flow_control_policy_enforced, routing_keys_replaced_within_180_days, no_unnecessary_services,
#     aux_port_secured_modem, interconnection_flow_policy_enforced, inbound_sources_destinations_authorized, isp_full_bogons_current,
#     gateway_filter_site_space, dod_8551_ppsm_filtering, all_outbound_management_blocked, oobm_transport_dedicated_or_mpls_vpn,
#     oobm_forwards_only_management, lo0_sources_oobm_or_noc, all_inband_mgmt_via_ipsec, bgp_keys_unique_per_as,
#     ce_prefix_lists_match_allocation, export_lists_local_and_customer, ce_as_path_matches_customer, qos_per_gtp_0009.
#   Shapes (display json): firewall.family.<fam>.filter[] (and legacy firewall.filter[]) with term[] {from, then};
#   policy-options.policy-statement[] with term[] (or from/then on the statement), prefix-list[].prefix-list-item[];
#   route-filter / source-address-filter entries are objects with address; routing-instances.instance[];
#   security.authentication-key-chains.key-chain[].key[] with start-time "YYYY-M-D.HH:MM:SS +0000".
# FEATURE-ABSENT NOT_APPLICABLE (the library's reading; DISA's text for these rules states no N/A
# clause for the absent feature, though some carry DISA's DoDIN-backbone clause, which still decides
# first): a control is not evidenced by the absence of the feature it governs, so where the
# feature, protocol or role is absent the rule is Not_Applicable, not Not_a_Finding. This needs a
# whole-tree fetch (collection_status.config == "ok") of a real Junos tree and, where scope is
# declared, a present, correctly typed declaration; otherwise the rule stays Open. Rules:
#   JUNI-RT-000020 (routing protocol (BGP, OSPF, OSPFv3, IS-IS, LDP, RIP)), JUNI-RT-000040 (routing protocol (BGP, OSPF, OSPFv3, IS-IS, LDP, RIP)), JUNI-RT-000050 (routing protocol (BGP, OSPF, OSPFv3, IS-IS, LDP, RIP)), JUNI-RT-000060 (unused interface (declared.unused_interfaces empty)), JUNI-RT-000390 (OOBM gateway role (declared))
#   JUNI-RT-000400 (OOBM gateway role (declared)), JUNI-RT-000410 (OOBM gateway role (declared)), JUNI-RT-000420 (OOBM gateway role (declared)), JUNI-RT-000430 (OOBM gateway role (declared)), JUNI-RT-000450 (in-band NOC connectivity role (declared))
#   JUNI-RT-000460 (eBGP neighbor), JUNI-RT-000470 (eBGP neighbor), JUNI-RT-000480 (eBGP neighbor), JUNI-RT-000490 (eBGP neighbor), JUNI-RT-000500 (CE BGP neighbor (declared.ce_bgp_neighbors empty))
#   JUNI-RT-000510 (eBGP neighbor), JUNI-RT-000520 (eBGP neighbor), JUNI-RT-000530 (eBGP neighbor), JUNI-RT-000535 (CE BGP neighbor (declared.ce_bgp_neighbors empty)), JUNI-RT-000540 (eBGP neighbor)
#   JUNI-RT-000550 (eBGP neighbor), JUNI-RT-000560 (iBGP neighbor), JUNI-RT-000570 (LDP), JUNI-RT-000580 (LDP), JUNI-RT-000590 (RSVP)
#   JUNI-RT-000600 (MPLS), JUNI-RT-000610 (PE role (declared pe, VPN instances or l2circuit)), JUNI-RT-000620 (PE role (declared pe, VPN instances or l2circuit)), JUNI-RT-000630 (PE role (declared pe, VPN instances or l2circuit)), JUNI-RT-000640 (targeted LDP peer (l2circuit / LDP VPLS))
#   JUNI-RT-000650 (PE role (declared pe, VPN instances or l2circuit)), JUNI-RT-000660 (PE role (declared pe, VPN instances or l2circuit)), JUNI-RT-000680 (VPLS instance), JUNI-RT-000690 (VPLS instance), JUNI-RT-000700 (VPLS instance)
#   JUNI-RT-000710 (PE role (declared pe, VPN instances or l2circuit)), JUNI-RT-000720 (PE role (declared pe, VPN instances or l2circuit)), JUNI-RT-000730 (PE role (declared pe, VPN instances or l2circuit)), JUNI-RT-000740 (PE role (declared pe, VPN instances or l2circuit)), JUNI-RT-000750 (P role (declared))
#   JUNI-RT-000770 (PE or P role), JUNI-RT-000790 (PIM), JUNI-RT-000800 (multicast domain edge role (declared)), JUNI-RT-000810 (PIM rendezvous point (pim rp local)), JUNI-RT-000820 (PIM rendezvous point (pim rp local))
#   JUNI-RT-000830 (PIM rendezvous point (pim rp local)), JUNI-RT-000840 (PIM rendezvous point (pim rp local)), JUNI-RT-000850 (IGMP/MLD interface (and PIM)), JUNI-RT-000860 (IGMP/MLD interface (and PIM)), JUNI-RT-000870 (IGMP/MLD interface (and PIM))
#   JUNI-RT-000880 (PIM), JUNI-RT-000890 (MSDP), JUNI-RT-000900 (MSDP peer), JUNI-RT-000910 (MSDP peer), JUNI-RT-000920 (MSDP peer)
#   JUNI-RT-000930 (MSDP peer), JUNI-RT-000940 (MSDP peer)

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
	"class-of-service": {"empty object", "flag", "object"},
	"class-of-service/classifiers": {"empty object", "flag", "object"},
	"class-of-service/classifiers/dscp": {"empty array", "array"},
	"class-of-service/classifiers/dscp/0": {"object"},
	"class-of-service/classifiers/dscp/0/forwarding-class": {"empty array", "array"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0": {"object"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority": {"empty array", "array"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0": {"object"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/name": {"number", "string"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/code-point": {"empty array", "array", "number", "object", "string"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/code-point/0": {"number", "object", "string"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/code-point/0/list_name": {"number", "string"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/code-point/0/name": {"number", "string"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/code-point/list_name": {"number", "string"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/code-point/name": {"number", "string"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/code-points": {"empty array", "array", "number", "object", "string"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/code-points/0": {"number", "object", "string"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/code-points/0/list_name": {"number", "string"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/code-points/0/name": {"number", "string"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/code-points/list_name": {"number", "string"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/code-points/name": {"number", "string"},
	"class-of-service/classifiers/dscp/0/forwarding-class/0/name": {"number", "string"},
	"class-of-service/classifiers/dscp/0/name": {"number", "string"},
	"class-of-service/forwarding-classes": {"empty object", "flag", "object"},
	"class-of-service/forwarding-classes/class": {"empty array", "array"},
	"class-of-service/forwarding-classes/class/0": {"object"},
	"class-of-service/forwarding-classes/class/0/name": {"number", "string"},
	"class-of-service/forwarding-classes/queue": {"empty array", "array"},
	"class-of-service/forwarding-classes/queue/0": {"object"},
	"class-of-service/forwarding-classes/queue/0/name": {"number", "string"},
	"class-of-service/interfaces": {"empty array", "empty object", "flag", "array", "object"},
	"class-of-service/interfaces/0": {"object"},
	"class-of-service/interfaces/0/name": {"number", "string"},
	"class-of-service/interfaces/0/scheduler-map": {"string"},
	"class-of-service/interfaces/0/unit": {"empty array", "array"},
	"class-of-service/interfaces/0/unit/0": {"object"},
	"class-of-service/interfaces/0/unit/0/classifiers": {"empty object", "flag", "object"},
	"class-of-service/interfaces/0/unit/0/classifiers/dscp": {"empty array", "array", "number", "object", "string"},
	"class-of-service/interfaces/0/unit/0/classifiers/dscp/0": {"number", "object", "string"},
	"class-of-service/interfaces/0/unit/0/classifiers/dscp/0/list_name": {"number", "string"},
	"class-of-service/interfaces/0/unit/0/classifiers/dscp/0/name": {"number", "string"},
	"class-of-service/interfaces/0/unit/0/classifiers/dscp/list_name": {"number", "string"},
	"class-of-service/interfaces/0/unit/0/classifiers/dscp/name": {"number", "string"},
	"class-of-service/interfaces/0/unit/0/classifiers/dscp-ipv6/0": {"number", "object", "string"},
	"class-of-service/interfaces/0/unit/0/classifiers/dscp-ipv6": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/0/unit/0/classifiers/exp/0": {"number", "object", "string"},
	"class-of-service/interfaces/0/unit/0/classifiers/exp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/0/unit/0/classifiers/ieee-802.1/0": {"number", "object", "string"},
	"class-of-service/interfaces/0/unit/0/classifiers/ieee-802.1": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/0/unit/0/classifiers/inet-precedence/0": {"number", "object", "string"},
	"class-of-service/interfaces/0/unit/0/classifiers/inet-precedence": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/0/unit/0/name": {"number", "string"},
	"class-of-service/interfaces/0/unit/0/rewrite-rules": {"empty object", "flag", "object"},
	"class-of-service/interfaces/0/unit/0/rewrite-rules/dscp": {"empty array", "array", "number", "object", "string"},
	"class-of-service/interfaces/0/unit/0/rewrite-rules/dscp/0": {"number", "object", "string"},
	"class-of-service/interfaces/0/unit/0/rewrite-rules/dscp/0/list_name": {"number", "string"},
	"class-of-service/interfaces/0/unit/0/rewrite-rules/dscp/0/name": {"number", "string"},
	"class-of-service/interfaces/0/unit/0/rewrite-rules/dscp/list_name": {"number", "string"},
	"class-of-service/interfaces/0/unit/0/rewrite-rules/dscp/name": {"number", "string"},
	"class-of-service/interfaces/interface": {"empty array", "array"},
	"class-of-service/interfaces/interface/0": {"object"},
	"class-of-service/interfaces/interface/0/name": {"number", "string"},
	"class-of-service/interfaces/interface/0/scheduler-map": {"string"},
	"class-of-service/interfaces/interface/0/unit": {"empty array", "array"},
	"class-of-service/interfaces/interface/0/unit/0": {"object"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers": {"empty object", "flag", "object"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/dscp": {"empty array", "array", "number", "object", "string"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/dscp/0": {"number", "object", "string"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/dscp/0/list_name": {"number", "string"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/dscp/0/name": {"number", "string"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/dscp/list_name": {"number", "string"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/dscp/name": {"number", "string"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/dscp-ipv6/0": {"number", "object", "string"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/dscp-ipv6": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/exp/0": {"number", "object", "string"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/exp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/ieee-802.1/0": {"number", "object", "string"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/ieee-802.1": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/inet-precedence/0": {"number", "object", "string"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/inet-precedence": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/interface/0/unit/0/name": {"number", "string"},
	"class-of-service/interfaces/interface/0/unit/0/rewrite-rules": {"empty object", "flag", "object"},
	"class-of-service/interfaces/interface/0/unit/0/rewrite-rules/dscp": {"empty array", "array", "number", "object", "string"},
	"class-of-service/interfaces/interface/0/unit/0/rewrite-rules/dscp/0": {"number", "object", "string"},
	"class-of-service/interfaces/interface/0/unit/0/rewrite-rules/dscp/0/list_name": {"number", "string"},
	"class-of-service/interfaces/interface/0/unit/0/rewrite-rules/dscp/0/name": {"number", "string"},
	"class-of-service/interfaces/interface/0/unit/0/rewrite-rules/dscp/list_name": {"number", "string"},
	"class-of-service/interfaces/interface/0/unit/0/rewrite-rules/dscp/name": {"number", "string"},
	"class-of-service/rewrite-rules": {"empty object", "flag", "object"},
	"class-of-service/rewrite-rules/dscp": {"empty array", "array"},
	"class-of-service/rewrite-rules/dscp/0": {"object"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class": {"empty array", "array"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0": {"object"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority": {"empty array", "array"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0": {"object"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/name": {"number", "string"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/code-point": {"empty array", "array", "number", "object", "string"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/code-point/0": {"number", "object", "string"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/code-point/0/list_name": {"number", "string"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/code-point/0/name": {"number", "string"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/code-point/list_name": {"number", "string"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/code-point/name": {"number", "string"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/code-points": {"empty array", "array", "number", "object", "string"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/code-points/0": {"number", "object", "string"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/code-points/0/list_name": {"number", "string"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/code-points/0/name": {"number", "string"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/code-points/list_name": {"number", "string"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/code-points/name": {"number", "string"},
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/name": {"number", "string"},
	"class-of-service/rewrite-rules/dscp/0/name": {"number", "string"},
	"class-of-service/scheduler-maps": {"empty array", "array"},
	"class-of-service/scheduler-maps/0": {"object"},
	"class-of-service/scheduler-maps/0/forwarding-class": {"empty array", "array"},
	"class-of-service/scheduler-maps/0/forwarding-class/0": {"object"},
	"class-of-service/scheduler-maps/0/forwarding-class/0/name": {"number", "string"},
	"class-of-service/scheduler-maps/0/forwarding-class/0/scheduler": {"string"},
	"class-of-service/scheduler-maps/0/name": {"number", "string"},
	"class-of-service/schedulers": {"empty array", "array"},
	"class-of-service/schedulers/0": {"object"},
	"class-of-service/schedulers/0/name": {"number", "string"},
	"firewall": {"empty object", "flag", "object"},
	"firewall/family": {"empty object", "flag", "object"},
	"firewall/family/*": {"empty object", "flag", "object"},
	"firewall/family/*/filter": {"empty array", "array"},
	"firewall/family/*/filter/0": {"object"},
	"firewall/family/*/filter/0/name": {"number", "string"},
	"firewall/family/*/filter/0/term": {"empty array", "array"},
	"firewall/family/*/filter/0/term/0": {"object"},
	"firewall/family/*/filter/0/term/0/name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/from": {"empty object", "flag", "object"},
	"firewall/family/*/filter/0/term/0/from/destination-port": {"empty array", "array", "number", "object", "string"},
	"firewall/family/*/filter/0/term/0/from/destination-port/0": {"number", "object", "string"},
	"firewall/family/*/filter/0/term/0/from/destination-port/0/list_name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/from/destination-port/0/name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/from/destination-port/list_name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/from/destination-port/name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/from/dscp": {"empty array", "array", "number", "object", "string"},
	"firewall/family/*/filter/0/term/0/from/dscp/0": {"number", "object", "string"},
	"firewall/family/*/filter/0/term/0/from/dscp/0/list_name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/from/dscp/0/name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/from/dscp/list_name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/from/dscp/name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/from/port": {"empty array", "array", "number", "object", "string"},
	"firewall/family/*/filter/0/term/0/from/port/0": {"number", "object", "string"},
	"firewall/family/*/filter/0/term/0/from/port/0/list_name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/from/port/0/name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/from/port/list_name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/from/port/name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/from/source-port": {"empty array", "array", "number", "object", "string"},
	"firewall/family/*/filter/0/term/0/from/source-port/0": {"number", "object", "string"},
	"firewall/family/*/filter/0/term/0/from/source-port/0/list_name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/from/source-port/0/name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/from/source-port/list_name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/from/source-port/name": {"number", "string"},
	"firewall/family/*/filter/0/term/0/then": {"empty object", "flag", "object"},
	"firewall/family/*/filter/0/term/0/then/discard": {"empty object", "flag", "object", "true"},
	"firewall/family/*/filter/0/term/0/then/forwarding-class": {"string"},
	"firewall/family/*/filter/0/term/0/then/ipsec-sa": {"string"},
	"firewall/family/*/filter/0/term/0/then/log": {"empty object", "flag", "object", "true"},
	"firewall/family/*/filter/0/term/0/then/reject/0": {"number", "object", "string"},
	"firewall/family/*/filter/0/term/0/then/reject": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/*/filter/0/term/0/then/syslog": {"empty object", "flag", "object", "true"},
	"firewall/family/inet": {"empty object", "flag", "object"},
	"firewall/family/inet/filter": {"empty array", "array"},
	"firewall/family/inet/filter/0": {"object"},
	"firewall/family/inet/filter/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term": {"empty array", "array"},
	"firewall/family/inet/filter/0/term/0": {"object"},
	"firewall/family/inet/filter/0/term/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from": {"empty object", "flag", "object"},
	"firewall/family/inet/filter/0/term/0/from/*/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/*": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet/filter/0/term/0/from/address": {"empty array", "array", "object"},
	"firewall/family/inet/filter/0/term/0/from/address/0": {"object"},
	"firewall/family/inet/filter/0/term/0/from/address/0/except/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/address/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet/filter/0/term/0/from/address/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/address/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/address/except/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/address/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet/filter/0/term/0/from/address/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/address/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-address": {"empty array", "array", "object"},
	"firewall/family/inet/filter/0/term/0/from/destination-address/0": {"object"},
	"firewall/family/inet/filter/0/term/0/from/destination-address/0/except/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-address/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet/filter/0/term/0/from/destination-address/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-address/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-address/except/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-address/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet/filter/0/term/0/from/destination-address/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-address/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-port": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-port/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-port/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-port/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-port/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-port/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/dscp": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/dscp/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/dscp/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/dscp/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/dscp/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/dscp/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/icmp-type": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/icmp-type/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/icmp-type/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/icmp-type/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/icmp-type/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/icmp-type/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/ip-options": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/ip-options/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/ip-options/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/ip-options/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/ip-options/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/ip-options/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/is-fragment": {"empty object", "flag", "object", "true"},
	"firewall/family/inet/filter/0/term/0/from/port": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/port/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/port/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/port/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/port/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/port/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/protocol": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/protocol/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/protocol/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/protocol/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/protocol/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/protocol/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-address": {"empty array", "array", "object"},
	"firewall/family/inet/filter/0/term/0/from/source-address/0": {"object"},
	"firewall/family/inet/filter/0/term/0/from/source-address/0/except/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-address/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet/filter/0/term/0/from/source-address/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-address/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-address/except/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-address/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet/filter/0/term/0/from/source-address/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-address/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-port": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-port/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-port/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-port/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-port/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-port/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl-except": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl-except/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl-except/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl-except/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl-except/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl-except/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/then": {"empty object", "flag", "object"},
	"firewall/family/inet/filter/0/term/0/then/discard": {"empty object", "flag", "object", "true"},
	"firewall/family/inet/filter/0/term/0/then/forwarding-class": {"string"},
	"firewall/family/inet/filter/0/term/0/then/ipsec-sa": {"string"},
	"firewall/family/inet/filter/0/term/0/then/log": {"empty object", "flag", "object", "true"},
	"firewall/family/inet/filter/0/term/0/then/next/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/then/next": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet/filter/0/term/0/then/policer": {"string"},
	"firewall/family/inet/filter/0/term/0/then/reject/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/then/reject": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet/filter/0/term/0/then/syslog": {"empty object", "flag", "object", "true"},
	"firewall/family/inet6": {"empty object", "flag", "object"},
	"firewall/family/inet6/filter": {"empty array", "array"},
	"firewall/family/inet6/filter/0": {"object"},
	"firewall/family/inet6/filter/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term": {"empty array", "array"},
	"firewall/family/inet6/filter/0/term/0": {"object"},
	"firewall/family/inet6/filter/0/term/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from": {"empty object", "flag", "object"},
	"firewall/family/inet6/filter/0/term/0/from/*/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/*": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet6/filter/0/term/0/from/address": {"empty array", "array", "object"},
	"firewall/family/inet6/filter/0/term/0/from/address/0": {"object"},
	"firewall/family/inet6/filter/0/term/0/from/address/0/except/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/address/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet6/filter/0/term/0/from/address/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/address/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/address/except/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/address/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet6/filter/0/term/0/from/address/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/address/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-address": {"empty array", "array", "object"},
	"firewall/family/inet6/filter/0/term/0/from/destination-address/0": {"object"},
	"firewall/family/inet6/filter/0/term/0/from/destination-address/0/except/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-address/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet6/filter/0/term/0/from/destination-address/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-address/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-address/except/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-address/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet6/filter/0/term/0/from/destination-address/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-address/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/extension-header": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/extension-header/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/extension-header/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/extension-header/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/extension-header/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/extension-header/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/next-header": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/next-header/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/next-header/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/next-header/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/next-header/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/next-header/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/protocol": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/protocol/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/protocol/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/protocol/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/protocol/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/protocol/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-address": {"empty array", "array", "object"},
	"firewall/family/inet6/filter/0/term/0/from/source-address/0": {"object"},
	"firewall/family/inet6/filter/0/term/0/from/source-address/0/except/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-address/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet6/filter/0/term/0/from/source-address/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-address/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-address/except/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-address/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet6/filter/0/term/0/from/source-address/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-address/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/then": {"empty object", "flag", "object"},
	"firewall/family/inet6/filter/0/term/0/then/discard": {"empty object", "flag", "object", "true"},
	"firewall/family/inet6/filter/0/term/0/then/next/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/then/next": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet6/filter/0/term/0/then/reject/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/then/reject": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/vpls": {"empty object", "flag", "object"},
	"firewall/family/vpls/filter": {"empty array", "array"},
	"firewall/family/vpls/filter/0": {"object"},
	"firewall/family/vpls/filter/0/name": {"number", "string"},
	"firewall/family/vpls/filter/0/term": {"empty array", "array"},
	"firewall/family/vpls/filter/0/term/0": {"object"},
	"firewall/family/vpls/filter/0/term/0/name": {"number", "string"},
	"firewall/family/vpls/filter/0/term/0/from": {"empty object", "flag", "object"},
	"firewall/family/vpls/filter/0/term/0/from/traffic-type": {"empty array", "array", "number", "object", "string"},
	"firewall/family/vpls/filter/0/term/0/from/traffic-type/0": {"number", "object", "string"},
	"firewall/family/vpls/filter/0/term/0/from/traffic-type/0/list_name": {"number", "string"},
	"firewall/family/vpls/filter/0/term/0/from/traffic-type/0/name": {"number", "string"},
	"firewall/family/vpls/filter/0/term/0/from/traffic-type/list_name": {"number", "string"},
	"firewall/family/vpls/filter/0/term/0/from/traffic-type/name": {"number", "string"},
	"firewall/family/vpls/filter/0/term/0/then": {"empty object", "flag", "object"},
	"firewall/family/vpls/filter/0/term/0/then/policer": {"string"},
	"firewall/filter": {"empty array", "array"},
	"firewall/filter/0": {"object"},
	"firewall/filter/0/name": {"number", "string"},
	"firewall/filter/0/term": {"empty array", "array"},
	"firewall/filter/0/term/0": {"object"},
	"firewall/filter/0/term/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from": {"empty object", "flag", "object"},
	"firewall/filter/0/term/0/from/*/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/*": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/filter/0/term/0/from/address": {"empty array", "array", "object"},
	"firewall/filter/0/term/0/from/address/0": {"object"},
	"firewall/filter/0/term/0/from/address/0/except/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/address/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/filter/0/term/0/from/address/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/address/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/address/except/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/address/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/filter/0/term/0/from/address/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/address/name": {"number", "string"},
	"firewall/filter/0/term/0/from/destination-address": {"empty array", "array", "object"},
	"firewall/filter/0/term/0/from/destination-address/0": {"object"},
	"firewall/filter/0/term/0/from/destination-address/0/except/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/destination-address/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/filter/0/term/0/from/destination-address/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/destination-address/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/destination-address/except/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/destination-address/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/filter/0/term/0/from/destination-address/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/destination-address/name": {"number", "string"},
	"firewall/filter/0/term/0/from/destination-port": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/destination-port/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/destination-port/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/destination-port/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/destination-port/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/destination-port/name": {"number", "string"},
	"firewall/filter/0/term/0/from/destination-prefix-list": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/destination-prefix-list/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/destination-prefix-list/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/destination-prefix-list/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/destination-prefix-list/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/destination-prefix-list/name": {"number", "string"},
	"firewall/filter/0/term/0/from/dscp": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/dscp/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/dscp/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/dscp/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/dscp/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/dscp/name": {"number", "string"},
	"firewall/filter/0/term/0/from/icmp-type": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/icmp-type/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/icmp-type/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/icmp-type/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/icmp-type/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/icmp-type/name": {"number", "string"},
	"firewall/filter/0/term/0/from/ip-options": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/ip-options/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/ip-options/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/ip-options/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/ip-options/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/ip-options/name": {"number", "string"},
	"firewall/filter/0/term/0/from/is-fragment": {"empty object", "flag", "object", "true"},
	"firewall/filter/0/term/0/from/port": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/port/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/port/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/port/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/port/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/port/name": {"number", "string"},
	"firewall/filter/0/term/0/from/protocol": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/protocol/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/protocol/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/protocol/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/protocol/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/protocol/name": {"number", "string"},
	"firewall/filter/0/term/0/from/source-address": {"empty array", "array", "object"},
	"firewall/filter/0/term/0/from/source-address/0": {"object"},
	"firewall/filter/0/term/0/from/source-address/0/except/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/source-address/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/filter/0/term/0/from/source-address/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/source-address/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/source-address/except/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/source-address/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/filter/0/term/0/from/source-address/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/source-address/name": {"number", "string"},
	"firewall/filter/0/term/0/from/source-port": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/source-port/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/source-port/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/source-port/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/source-port/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/source-port/name": {"number", "string"},
	"firewall/filter/0/term/0/from/source-prefix-list": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/source-prefix-list/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/source-prefix-list/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/source-prefix-list/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/source-prefix-list/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/source-prefix-list/name": {"number", "string"},
	"firewall/filter/0/term/0/from/ttl-except": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/ttl-except/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/ttl-except/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/ttl-except/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/ttl-except/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/ttl-except/name": {"number", "string"},
	"firewall/filter/0/term/0/then": {"empty object", "flag", "object"},
	"firewall/filter/0/term/0/then/discard": {"empty object", "flag", "object", "true"},
	"firewall/filter/0/term/0/then/forwarding-class": {"string"},
	"firewall/filter/0/term/0/then/ipsec-sa": {"string"},
	"firewall/filter/0/term/0/then/log": {"empty object", "flag", "object", "true"},
	"firewall/filter/0/term/0/then/next/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/then/next": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/filter/0/term/0/then/policer": {"string"},
	"firewall/filter/0/term/0/then/reject/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/then/reject": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/filter/0/term/0/then/syslog": {"empty object", "flag", "object", "true"},
	"firewall/policer": {"empty array", "array"},
	"firewall/policer/0": {"object"},
	"firewall/policer/0/if-exceeding": {"empty object", "flag", "object"},
	"firewall/policer/0/if-exceeding/bandwidth-limit/0": {"number", "object", "string"},
	"firewall/policer/0/if-exceeding/bandwidth-limit": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/policer/0/name": {"number", "string"},
	"interfaces": {"empty object", "flag", "object"},
	"interfaces/interface": {"empty array", "array"},
	"interfaces/interface/0": {"object"},
	"interfaces/interface/0/disable": {"empty object", "flag", "object", "true"},
	"interfaces/interface/0/gratuitous-arp-reply": {"empty object", "flag", "object", "true"},
	"interfaces/interface/0/name": {"number", "string"},
	"interfaces/interface/0/unit": {"empty array", "array"},
	"interfaces/interface/0/unit/0": {"object"},
	"interfaces/interface/0/unit/0/family": {"empty object", "flag", "object"},
	"interfaces/interface/0/unit/0/family/inet": {"empty object", "flag", "object"},
	"interfaces/interface/0/unit/0/family/inet/address": {"empty array", "array", "number", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet/address/0": {"number", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet/address/0/list_name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet/address/0/name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet/address/list_name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet/address/name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet/filter": {"empty object", "flag", "object"},
	"interfaces/interface/0/unit/0/family/inet/filter/input": {"empty object", "flag", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet/filter/input/filter-name": {"string"},
	"interfaces/interface/0/unit/0/family/inet/filter/input-list": {"empty array", "array", "number", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet/filter/input-list/0": {"number", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet/filter/input-list/0/list_name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet/filter/input-list/0/name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet/filter/input-list/list_name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet/filter/input-list/name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet/filter/output": {"empty object", "flag", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet/filter/output/filter-name": {"string"},
	"interfaces/interface/0/unit/0/family/inet/filter/output-list": {"empty array", "array", "number", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet/filter/output-list/0": {"number", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet/filter/output-list/0/list_name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet/filter/output-list/0/name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet/filter/output-list/list_name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet/filter/output-list/name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet/no-redirects": {"empty object", "flag", "object", "true"},
	"interfaces/interface/0/unit/0/family/inet/rpf-check": {"empty object", "flag", "object"},
	"interfaces/interface/0/unit/0/family/inet/rpf-check/mode": {"empty object", "flag", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet/rpf-check/mode/loose": {"empty object", "flag", "object", "true"},
	"interfaces/interface/0/unit/0/family/inet6": {"empty object", "flag", "object"},
	"interfaces/interface/0/unit/0/family/inet6/address": {"empty array", "array", "number", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet6/address/0": {"number", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet6/address/0/list_name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet6/address/0/name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet6/address/list_name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet6/address/name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet6/filter": {"empty object", "flag", "object"},
	"interfaces/interface/0/unit/0/family/inet6/filter/input": {"empty object", "flag", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/input/filter-name": {"string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/input-list": {"empty array", "array", "number", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/input-list/0": {"number", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/input-list/0/list_name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/input-list/0/name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/input-list/list_name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/input-list/name": {"number", "string"},
	"interfaces/interface/0/unit/0/name": {"number", "string"},
	"interfaces/interface/0/unit/0/proxy-arp/0": {"number", "object", "string"},
	"interfaces/interface/0/unit/0/proxy-arp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options": {"empty object", "flag", "object"},
	"policy-options/policy-statement": {"empty array", "array"},
	"policy-options/policy-statement/0": {"object"},
	"policy-options/policy-statement/0/from": {"empty object", "flag", "object"},
	"policy-options/policy-statement/0/from/*/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/from/*": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/policy-statement/0/from/as-path": {"empty array", "array", "number", "object", "string"},
	"policy-options/policy-statement/0/from/as-path/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/from/as-path/0/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/as-path/0/name": {"number", "string"},
	"policy-options/policy-statement/0/from/as-path/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/as-path/name": {"number", "string"},
	"policy-options/policy-statement/0/from/prefix-list": {"empty array", "array", "number", "object", "string"},
	"policy-options/policy-statement/0/from/prefix-list/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/from/prefix-list/0/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/prefix-list/0/name": {"number", "string"},
	"policy-options/policy-statement/0/from/prefix-list/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/prefix-list/name": {"number", "string"},
	"policy-options/policy-statement/0/from/protocol": {"empty array", "array", "number", "object", "string"},
	"policy-options/policy-statement/0/from/protocol/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/from/protocol/0/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/protocol/0/name": {"number", "string"},
	"policy-options/policy-statement/0/from/protocol/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/protocol/name": {"number", "string"},
	"policy-options/policy-statement/0/from/route-filter": {"empty array", "array", "object"},
	"policy-options/policy-statement/0/from/route-filter/0": {"object"},
	"policy-options/policy-statement/0/from/route-filter/0/name": {"number", "string"},
	"policy-options/policy-statement/0/from/route-filter/0/address": {"string"},
	"policy-options/policy-statement/0/from/route-filter/0/prefix-length-range": {"string"},
	"policy-options/policy-statement/0/from/route-filter/0/reject": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/from/route-filter/address": {"string"},
	"policy-options/policy-statement/0/from/route-filter/prefix-length-range": {"string"},
	"policy-options/policy-statement/0/from/route-filter/reject": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/from/source-address-filter": {"empty array", "empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/policy-statement/0/from/source-address-filter/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/from/source-address-filter/0/name": {"number", "string"},
	"policy-options/policy-statement/0/name": {"number", "string"},
	"policy-options/policy-statement/0/term": {"empty array", "array"},
	"policy-options/policy-statement/0/term/0": {"object"},
	"policy-options/policy-statement/0/term/0/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from": {"empty object", "flag", "object"},
	"policy-options/policy-statement/0/term/0/from/*/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/*": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/policy-statement/0/term/0/from/as-path": {"empty array", "array", "number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/as-path/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/as-path/0/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/as-path/0/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/as-path/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/as-path/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list": {"empty array", "array", "number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list/0/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list/0/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/protocol": {"empty array", "array", "number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/protocol/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/protocol/0/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/protocol/0/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/protocol/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/protocol/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/route-filter": {"empty array", "array", "object"},
	"policy-options/policy-statement/0/term/0/from/route-filter/0": {"object"},
	"policy-options/policy-statement/0/term/0/from/route-filter/0/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/0/address": {"string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/0/prefix-length-range": {"string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/0/reject": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/term/0/from/route-filter/address": {"string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/prefix-length-range": {"string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/reject": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/term/0/from/source-address-filter": {"empty array", "empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/policy-statement/0/term/0/from/source-address-filter/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/source-address-filter/0/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/then": {"empty object", "flag", "object"},
	"policy-options/policy-statement/0/term/0/then/accept": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/term/0/then/reject": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/then": {"empty object", "flag", "object"},
	"policy-options/policy-statement/0/then/accept": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/then/reject": {"empty object", "flag", "object", "true"},
	"policy-options/prefix-list": {"empty array", "array"},
	"policy-options/prefix-list/0": {"object"},
	"policy-options/prefix-list/0/name": {"number", "string"},
	"policy-options/prefix-list/0/prefix-list-item": {"empty array", "array", "number", "object", "string"},
	"policy-options/prefix-list/0/prefix-list-item/0": {"number", "object", "string"},
	"policy-options/prefix-list/0/prefix-list-item/0/list_name": {"number", "string"},
	"policy-options/prefix-list/0/prefix-list-item/0/name": {"number", "string"},
	"policy-options/prefix-list/0/prefix-list-item/list_name": {"number", "string"},
	"policy-options/prefix-list/0/prefix-list-item/name": {"number", "string"},
	"protocols": {"empty object", "flag", "object"},
	"protocols/bgp": {"empty object", "flag", "object"},
	"protocols/bgp/authentication-algorithm": {"string"},
	"protocols/bgp/authentication-key/0": {"number", "object", "string"},
	"protocols/bgp/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/bgp/authentication-key-chain": {"number", "string"},
	"protocols/bgp/enforce-first-as": {"empty object", "flag", "object", "true"},
	"protocols/bgp/export": {"empty array", "array", "number", "object", "string"},
	"protocols/bgp/export/0": {"number", "object", "string"},
	"protocols/bgp/export/0/list_name": {"number", "string"},
	"protocols/bgp/export/0/name": {"number", "string"},
	"protocols/bgp/export/list_name": {"number", "string"},
	"protocols/bgp/export/name": {"number", "string"},
	"protocols/bgp/family": {"empty object", "flag", "object"},
	"protocols/bgp/family/inet": {"empty object", "flag", "object"},
	"protocols/bgp/family/inet/unicast": {"empty object", "flag", "object"},
	"protocols/bgp/family/inet/unicast/accepted-prefix-limit": {"empty object", "flag", "object"},
	"protocols/bgp/family/inet/unicast/accepted-prefix-limit/maximum": {"number", "string"},
	"protocols/bgp/family/inet/unicast/prefix-limit": {"empty object", "flag", "object"},
	"protocols/bgp/family/inet/unicast/prefix-limit/maximum": {"number", "string"},
	"protocols/bgp/family/inet6": {"empty object", "flag", "object"},
	"protocols/bgp/family/inet6/unicast": {"empty object", "flag", "object"},
	"protocols/bgp/family/inet6/unicast/accepted-prefix-limit": {"empty object", "flag", "object"},
	"protocols/bgp/family/inet6/unicast/accepted-prefix-limit/maximum": {"number", "string"},
	"protocols/bgp/family/inet6/unicast/prefix-limit": {"empty object", "flag", "object"},
	"protocols/bgp/family/inet6/unicast/prefix-limit/maximum": {"number", "string"},
	"protocols/bgp/group": {"empty array", "array"},
	"protocols/bgp/group/0": {"object"},
	"protocols/bgp/group/0/name": {"number", "string"},
	"protocols/bgp/group/0/authentication-algorithm": {"string"},
	"protocols/bgp/group/0/authentication-key/0": {"number", "object", "string"},
	"protocols/bgp/group/0/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/bgp/group/0/authentication-key-chain": {"number", "string"},
	"protocols/bgp/group/0/enforce-first-as": {"empty object", "flag", "object", "true"},
	"protocols/bgp/group/0/export": {"empty array", "array", "number", "object", "string"},
	"protocols/bgp/group/0/export/0": {"number", "object", "string"},
	"protocols/bgp/group/0/export/0/list_name": {"number", "string"},
	"protocols/bgp/group/0/export/0/name": {"number", "string"},
	"protocols/bgp/group/0/export/list_name": {"number", "string"},
	"protocols/bgp/group/0/export/name": {"number", "string"},
	"protocols/bgp/group/0/family": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/family/inet": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/family/inet/unicast": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/family/inet/unicast/accepted-prefix-limit": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/family/inet/unicast/accepted-prefix-limit/maximum": {"number", "string"},
	"protocols/bgp/group/0/family/inet/unicast/prefix-limit": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/family/inet/unicast/prefix-limit/maximum": {"number", "string"},
	"protocols/bgp/group/0/family/inet6": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/family/inet6/unicast": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/family/inet6/unicast/accepted-prefix-limit": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/family/inet6/unicast/accepted-prefix-limit/maximum": {"number", "string"},
	"protocols/bgp/group/0/family/inet6/unicast/prefix-limit": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/family/inet6/unicast/prefix-limit/maximum": {"number", "string"},
	"protocols/bgp/group/0/import": {"empty array", "array", "number", "object", "string"},
	"protocols/bgp/group/0/import/0": {"number", "object", "string"},
	"protocols/bgp/group/0/import/0/list_name": {"number", "string"},
	"protocols/bgp/group/0/import/0/name": {"number", "string"},
	"protocols/bgp/group/0/import/list_name": {"number", "string"},
	"protocols/bgp/group/0/import/name": {"number", "string"},
	"protocols/bgp/group/0/local-address": {"number", "string"},
	"protocols/bgp/group/0/neighbor": {"empty array", "array"},
	"protocols/bgp/group/0/neighbor/0": {"object"},
	"protocols/bgp/group/0/neighbor/0/authentication-algorithm": {"string"},
	"protocols/bgp/group/0/neighbor/0/authentication-key/0": {"number", "object", "string"},
	"protocols/bgp/group/0/neighbor/0/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/bgp/group/0/neighbor/0/authentication-key-chain": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/enforce-first-as": {"empty object", "flag", "object", "true"},
	"protocols/bgp/group/0/neighbor/0/export": {"empty array", "array", "number", "object", "string"},
	"protocols/bgp/group/0/neighbor/0/export/0": {"number", "object", "string"},
	"protocols/bgp/group/0/neighbor/0/export/0/list_name": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/export/0/name": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/export/list_name": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/export/name": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/family": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/neighbor/0/family/inet": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/neighbor/0/family/inet/unicast": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/neighbor/0/family/inet/unicast/accepted-prefix-limit": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/neighbor/0/family/inet/unicast/accepted-prefix-limit/maximum": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/family/inet/unicast/prefix-limit": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/neighbor/0/family/inet/unicast/prefix-limit/maximum": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/family/inet6": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/neighbor/0/family/inet6/unicast": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/neighbor/0/family/inet6/unicast/accepted-prefix-limit": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/neighbor/0/family/inet6/unicast/accepted-prefix-limit/maximum": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/family/inet6/unicast/prefix-limit": {"empty object", "flag", "object"},
	"protocols/bgp/group/0/neighbor/0/family/inet6/unicast/prefix-limit/maximum": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/import": {"empty array", "array", "number", "object", "string"},
	"protocols/bgp/group/0/neighbor/0/import/0": {"number", "object", "string"},
	"protocols/bgp/group/0/neighbor/0/import/0/list_name": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/import/0/name": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/import/list_name": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/import/name": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/local-address": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/name": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/peer-as": {"number", "object", "string"},
	"protocols/bgp/group/0/neighbor/0/peer-as/list_name": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/peer-as/name": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/type": {"string"},
	"protocols/bgp/group/0/peer-as": {"number", "object", "string"},
	"protocols/bgp/group/0/peer-as/list_name": {"number", "string"},
	"protocols/bgp/group/0/peer-as/name": {"number", "string"},
	"protocols/bgp/group/0/type": {"string"},
	"protocols/bgp/import": {"empty array", "array", "number", "object", "string"},
	"protocols/bgp/import/0": {"number", "object", "string"},
	"protocols/bgp/import/0/list_name": {"number", "string"},
	"protocols/bgp/import/0/name": {"number", "string"},
	"protocols/bgp/import/list_name": {"number", "string"},
	"protocols/bgp/import/name": {"number", "string"},
	"protocols/bgp/local-address": {"number", "string"},
	"protocols/bgp/peer-as": {"number", "object", "string"},
	"protocols/bgp/peer-as/list_name": {"number", "string"},
	"protocols/bgp/peer-as/name": {"number", "string"},
	"protocols/bgp/type": {"string"},
	"protocols/igmp": {"empty object", "flag", "object"},
	"protocols/igmp/interface": {"empty array", "array"},
	"protocols/igmp/interface/0": {"object"},
	"protocols/igmp/interface/0/name": {"number", "string"},
	"protocols/igmp/interface/0/disable": {"empty object", "flag", "object", "true"},
	"protocols/igmp/interface/0/group-limit": {"number", "string"},
	"protocols/igmp/interface/0/group-policy": {"empty array", "array", "number", "object", "string"},
	"protocols/igmp/interface/0/group-policy/0": {"number", "object", "string"},
	"protocols/igmp/interface/0/group-policy/0/list_name": {"number", "string"},
	"protocols/igmp/interface/0/group-policy/0/name": {"number", "string"},
	"protocols/igmp/interface/0/group-policy/list_name": {"number", "string"},
	"protocols/igmp/interface/0/group-policy/name": {"number", "string"},
	"protocols/isis": {"empty object", "flag", "object"},
	"protocols/isis/export": {"empty array", "array", "number", "object", "string"},
	"protocols/isis/export/0": {"number", "object", "string"},
	"protocols/isis/export/0/list_name": {"number", "string"},
	"protocols/isis/export/0/name": {"number", "string"},
	"protocols/isis/export/list_name": {"number", "string"},
	"protocols/isis/export/name": {"number", "string"},
	"protocols/isis/interface": {"empty array", "array"},
	"protocols/isis/interface/0": {"object"},
	"protocols/isis/interface/0/ldp-synchronization/0": {"number", "object", "string"},
	"protocols/isis/interface/0/ldp-synchronization": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/isis/interface/0/name": {"number", "string"},
	"protocols/isis/level": {"empty array", "array"},
	"protocols/isis/level/0": {"object"},
	"protocols/isis/level/0/authentication-key/0": {"number", "object", "string"},
	"protocols/isis/level/0/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/isis/level/0/authentication-key-chain": {"string"},
	"protocols/isis/level/0/authentication-type": {"string"},
	"protocols/isis/level/0/disable": {"empty object", "flag", "object", "true"},
	"protocols/isis/level/0/name": {"number", "string"},
	"protocols/isis/level/0/name/list_name": {"number", "string"},
	"protocols/isis/level/0/name/name": {"number", "string"},
	"protocols/l2circuit": {"empty object", "flag", "object"},
	"protocols/l2circuit/neighbor": {"empty array", "array"},
	"protocols/l2circuit/neighbor/0": {"object"},
	"protocols/l2circuit/neighbor/0/interface": {"empty array", "array"},
	"protocols/l2circuit/neighbor/0/interface/0": {"object"},
	"protocols/l2circuit/neighbor/0/interface/0/name": {"number", "string"},
	"protocols/l2circuit/neighbor/0/interface/0/virtual-circuit-id": {"number", "object", "string"},
	"protocols/l2circuit/neighbor/0/interface/0/virtual-circuit-id/list_name": {"number", "string"},
	"protocols/l2circuit/neighbor/0/interface/0/virtual-circuit-id/name": {"number", "string"},
	"protocols/l2circuit/neighbor/0/name": {"number", "string"},
	"protocols/ldp": {"empty object", "flag", "object"},
	"protocols/ldp/interface": {"empty array", "array"},
	"protocols/ldp/interface/0": {"object"},
	"protocols/ldp/interface/0/name": {"number", "string"},
	"protocols/ldp/session": {"empty array", "array"},
	"protocols/ldp/session/0": {"object"},
	"protocols/ldp/session/0/authentication-algorithm": {"string"},
	"protocols/ldp/session/0/authentication-key/0": {"number", "object", "string"},
	"protocols/ldp/session/0/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/ldp/session/0/authentication-key-chain": {"string"},
	"protocols/ldp/session/0/name": {"number", "string"},
	"protocols/ldp/transport-address": {"empty object", "flag", "object", "string"},
	"protocols/ldp/transport-address/address": {"string"},
	"protocols/ldp/transport-address/interface/0": {"number", "object", "string"},
	"protocols/ldp/transport-address/interface": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/ldp/transport-address/router-id": {"empty object", "flag", "object", "true"},
	"protocols/lldp": {"empty object", "flag", "object"},
	"protocols/lldp/disable": {"empty object", "flag", "object", "true"},
	"protocols/lldp/interface": {"empty array", "array"},
	"protocols/lldp/interface/0": {"object"},
	"protocols/lldp/interface/0/disable": {"empty object", "flag", "object", "true"},
	"protocols/lldp/interface/0/name": {"number", "string"},
	"protocols/mld": {"empty object", "flag", "object"},
	"protocols/mld/interface": {"empty array", "array"},
	"protocols/mld/interface/0": {"object"},
	"protocols/mld/interface/0/name": {"number", "string"},
	"protocols/mld/interface/0/disable": {"empty object", "flag", "object", "true"},
	"protocols/mld/interface/0/group-limit": {"number", "string"},
	"protocols/mld/interface/0/group-policy": {"empty array", "array", "number", "object", "string"},
	"protocols/mld/interface/0/group-policy/0": {"number", "object", "string"},
	"protocols/mld/interface/0/group-policy/0/list_name": {"number", "string"},
	"protocols/mld/interface/0/group-policy/0/name": {"number", "string"},
	"protocols/mld/interface/0/group-policy/list_name": {"number", "string"},
	"protocols/mld/interface/0/group-policy/name": {"number", "string"},
	"protocols/mpls": {"empty object", "flag", "object"},
	"protocols/mpls/no-propagate-ttl": {"empty object", "flag", "object", "true"},
	"protocols/msdp": {"empty object", "flag", "object"},
	"protocols/msdp/active-source-limit": {"empty object", "flag", "object"},
	"protocols/msdp/active-source-limit/maximum": {"number", "string"},
	"protocols/msdp/authentication-key/0": {"number", "object", "string"},
	"protocols/msdp/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/msdp/export": {"empty array", "array", "number", "object", "string"},
	"protocols/msdp/export/0": {"number", "object", "string"},
	"protocols/msdp/export/0/list_name": {"number", "string"},
	"protocols/msdp/export/0/name": {"number", "string"},
	"protocols/msdp/export/list_name": {"number", "string"},
	"protocols/msdp/export/name": {"number", "string"},
	"protocols/msdp/group": {"empty array", "array"},
	"protocols/msdp/group/0": {"object"},
	"protocols/msdp/group/0/name": {"number", "string"},
	"protocols/msdp/group/0/active-source-limit": {"empty object", "flag", "object"},
	"protocols/msdp/group/0/active-source-limit/maximum": {"number", "string"},
	"protocols/msdp/group/0/authentication-key/0": {"number", "object", "string"},
	"protocols/msdp/group/0/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/msdp/group/0/export": {"empty array", "array", "number", "object", "string"},
	"protocols/msdp/group/0/export/0": {"number", "object", "string"},
	"protocols/msdp/group/0/export/0/list_name": {"number", "string"},
	"protocols/msdp/group/0/export/0/name": {"number", "string"},
	"protocols/msdp/group/0/export/list_name": {"number", "string"},
	"protocols/msdp/group/0/export/name": {"number", "string"},
	"protocols/msdp/group/0/import": {"empty array", "array", "number", "object", "string"},
	"protocols/msdp/group/0/import/0": {"number", "object", "string"},
	"protocols/msdp/group/0/import/0/list_name": {"number", "string"},
	"protocols/msdp/group/0/import/0/name": {"number", "string"},
	"protocols/msdp/group/0/import/list_name": {"number", "string"},
	"protocols/msdp/group/0/import/name": {"number", "string"},
	"protocols/msdp/group/0/local-address": {"number", "string"},
	"protocols/msdp/group/0/peer": {"empty array", "array"},
	"protocols/msdp/group/0/peer/0": {"object"},
	"protocols/msdp/group/0/peer/0/active-source-limit": {"empty object", "flag", "object"},
	"protocols/msdp/group/0/peer/0/active-source-limit/maximum": {"number", "string"},
	"protocols/msdp/group/0/peer/0/authentication-key/0": {"number", "object", "string"},
	"protocols/msdp/group/0/peer/0/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/msdp/group/0/peer/0/export": {"empty array", "array", "number", "object", "string"},
	"protocols/msdp/group/0/peer/0/export/0": {"number", "object", "string"},
	"protocols/msdp/group/0/peer/0/export/0/list_name": {"number", "string"},
	"protocols/msdp/group/0/peer/0/export/0/name": {"number", "string"},
	"protocols/msdp/group/0/peer/0/export/list_name": {"number", "string"},
	"protocols/msdp/group/0/peer/0/export/name": {"number", "string"},
	"protocols/msdp/group/0/peer/0/import": {"empty array", "array", "number", "object", "string"},
	"protocols/msdp/group/0/peer/0/import/0": {"number", "object", "string"},
	"protocols/msdp/group/0/peer/0/import/0/list_name": {"number", "string"},
	"protocols/msdp/group/0/peer/0/import/0/name": {"number", "string"},
	"protocols/msdp/group/0/peer/0/import/list_name": {"number", "string"},
	"protocols/msdp/group/0/peer/0/import/name": {"number", "string"},
	"protocols/msdp/group/0/peer/0/local-address": {"number", "string"},
	"protocols/msdp/group/0/peer/0/name": {"number", "string"},
	"protocols/msdp/import": {"empty array", "array", "number", "object", "string"},
	"protocols/msdp/import/0": {"number", "object", "string"},
	"protocols/msdp/import/0/list_name": {"number", "string"},
	"protocols/msdp/import/0/name": {"number", "string"},
	"protocols/msdp/import/list_name": {"number", "string"},
	"protocols/msdp/import/name": {"number", "string"},
	"protocols/msdp/local-address": {"number", "string"},
	"protocols/msdp/peer": {"empty array", "array"},
	"protocols/msdp/peer/0": {"object"},
	"protocols/msdp/peer/0/active-source-limit": {"empty object", "flag", "object"},
	"protocols/msdp/peer/0/active-source-limit/maximum": {"number", "string"},
	"protocols/msdp/peer/0/authentication-key/0": {"number", "object", "string"},
	"protocols/msdp/peer/0/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/msdp/peer/0/export": {"empty array", "array", "number", "object", "string"},
	"protocols/msdp/peer/0/export/0": {"number", "object", "string"},
	"protocols/msdp/peer/0/export/0/list_name": {"number", "string"},
	"protocols/msdp/peer/0/export/0/name": {"number", "string"},
	"protocols/msdp/peer/0/export/list_name": {"number", "string"},
	"protocols/msdp/peer/0/export/name": {"number", "string"},
	"protocols/msdp/peer/0/import": {"empty array", "array", "number", "object", "string"},
	"protocols/msdp/peer/0/import/0": {"number", "object", "string"},
	"protocols/msdp/peer/0/import/0/list_name": {"number", "string"},
	"protocols/msdp/peer/0/import/0/name": {"number", "string"},
	"protocols/msdp/peer/0/import/list_name": {"number", "string"},
	"protocols/msdp/peer/0/import/name": {"number", "string"},
	"protocols/msdp/peer/0/local-address": {"number", "string"},
	"protocols/msdp/peer/0/name": {"number", "string"},
	"protocols/ospf": {"empty object", "flag", "object"},
	"protocols/ospf/area": {"empty array", "array"},
	"protocols/ospf/area/0": {"object"},
	"protocols/ospf/area/0/name": {"number", "string"},
	"protocols/ospf/area/0/interface": {"empty array", "array"},
	"protocols/ospf/area/0/interface/0": {"object"},
	"protocols/ospf/area/0/interface/0/authentication": {"empty object", "flag", "object"},
	"protocols/ospf/area/0/interface/0/authentication/keychain": {"string"},
	"protocols/ospf/area/0/interface/0/authentication/md5/0": {"number", "object", "string"},
	"protocols/ospf/area/0/interface/0/authentication/md5": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/ospf/area/0/interface/0/authentication/simple-password/0": {"number", "object", "string"},
	"protocols/ospf/area/0/interface/0/authentication/simple-password": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/ospf/area/0/interface/0/ipsec-sa": {"string"},
	"protocols/ospf/area/0/interface/0/ldp-synchronization/0": {"number", "object", "string"},
	"protocols/ospf/area/0/interface/0/ldp-synchronization": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/ospf/area/0/interface/0/name": {"number", "string"},
	"protocols/ospf/area/0/interface/0/passive": {"empty object", "flag", "object", "true"},
	"protocols/ospf/export": {"empty array", "array", "number", "object", "string"},
	"protocols/ospf/export/0": {"number", "object", "string"},
	"protocols/ospf/export/0/list_name": {"number", "string"},
	"protocols/ospf/export/0/name": {"number", "string"},
	"protocols/ospf/export/list_name": {"number", "string"},
	"protocols/ospf/export/name": {"number", "string"},
	"protocols/ospf3": {"empty object", "flag", "object"},
	"protocols/ospf3/area": {"empty array", "array"},
	"protocols/ospf3/area/0": {"object"},
	"protocols/ospf3/area/0/name": {"number", "string"},
	"protocols/ospf3/area/0/interface": {"empty array", "array"},
	"protocols/ospf3/area/0/interface/0": {"object"},
	"protocols/ospf3/area/0/interface/0/authentication": {"empty object", "flag", "object"},
	"protocols/ospf3/area/0/interface/0/authentication/keychain": {"string"},
	"protocols/ospf3/area/0/interface/0/authentication/md5/0": {"number", "object", "string"},
	"protocols/ospf3/area/0/interface/0/authentication/md5": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/ospf3/area/0/interface/0/authentication/simple-password/0": {"number", "object", "string"},
	"protocols/ospf3/area/0/interface/0/authentication/simple-password": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/ospf3/area/0/interface/0/ipsec-sa": {"string"},
	"protocols/ospf3/area/0/interface/0/name": {"number", "string"},
	"protocols/ospf3/area/0/interface/0/passive": {"empty object", "flag", "object", "true"},
	"protocols/ospf3/export": {"empty array", "array", "number", "object", "string"},
	"protocols/ospf3/export/0": {"number", "object", "string"},
	"protocols/ospf3/export/0/list_name": {"number", "string"},
	"protocols/ospf3/export/0/name": {"number", "string"},
	"protocols/ospf3/export/list_name": {"number", "string"},
	"protocols/ospf3/export/name": {"number", "string"},
	"protocols/pim": {"empty object", "flag", "object"},
	"protocols/pim/import": {"empty array", "array", "number", "object", "string"},
	"protocols/pim/import/0": {"number", "object", "string"},
	"protocols/pim/import/0/list_name": {"number", "string"},
	"protocols/pim/import/0/name": {"number", "string"},
	"protocols/pim/import/list_name": {"number", "string"},
	"protocols/pim/import/name": {"number", "string"},
	"protocols/pim/interface": {"empty array", "array"},
	"protocols/pim/interface/0": {"object"},
	"protocols/pim/interface/0/disable": {"empty object", "flag", "object", "true"},
	"protocols/pim/interface/0/name": {"number", "string"},
	"protocols/pim/interface/0/neighbor-policy": {"empty array", "array", "number", "object", "string"},
	"protocols/pim/interface/0/neighbor-policy/0": {"number", "object", "string"},
	"protocols/pim/interface/0/neighbor-policy/0/list_name": {"number", "string"},
	"protocols/pim/interface/0/neighbor-policy/0/name": {"number", "string"},
	"protocols/pim/interface/0/neighbor-policy/list_name": {"number", "string"},
	"protocols/pim/interface/0/neighbor-policy/name": {"number", "string"},
	"protocols/pim/rp": {"empty object", "flag", "object"},
	"protocols/pim/rp/local/0": {"number", "object", "string"},
	"protocols/pim/rp/local": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/pim/rp/register-limit": {"empty object", "flag", "object"},
	"protocols/pim/rp/register-limit/maximum": {"number", "string"},
	"protocols/pim/rp/rp-register-policy": {"empty array", "array", "number", "object", "string"},
	"protocols/pim/rp/rp-register-policy/0": {"number", "object", "string"},
	"protocols/pim/rp/rp-register-policy/0/list_name": {"number", "string"},
	"protocols/pim/rp/rp-register-policy/0/name": {"number", "string"},
	"protocols/pim/rp/rp-register-policy/list_name": {"number", "string"},
	"protocols/pim/rp/rp-register-policy/name": {"number", "string"},
	"protocols/pim/rp/static/0": {"number", "object", "string"},
	"protocols/pim/rp/static": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/pim/spt-threshold": {"empty object", "flag", "object"},
	"protocols/pim/spt-threshold/infinity": {"empty array", "array", "number", "object", "string"},
	"protocols/pim/spt-threshold/infinity/0": {"number", "object", "string"},
	"protocols/pim/spt-threshold/infinity/0/list_name": {"number", "string"},
	"protocols/pim/spt-threshold/infinity/0/name": {"number", "string"},
	"protocols/pim/spt-threshold/infinity/list_name": {"number", "string"},
	"protocols/pim/spt-threshold/infinity/name": {"number", "string"},
	"protocols/rip": {"empty object", "flag", "object"},
	"protocols/rip/authentication-key/0": {"number", "object", "string"},
	"protocols/rip/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/rip/authentication-type": {"string"},
	"protocols/rip/export": {"empty array", "array", "number", "object", "string"},
	"protocols/rip/export/0": {"number", "object", "string"},
	"protocols/rip/export/0/list_name": {"number", "string"},
	"protocols/rip/export/0/name": {"number", "string"},
	"protocols/rip/export/list_name": {"number", "string"},
	"protocols/rip/export/name": {"number", "string"},
	"protocols/rip/group": {"empty array", "array"},
	"protocols/rip/group/0": {"object"},
	"protocols/rip/group/0/name": {"number", "string"},
	"protocols/rip/group/0/authentication-key/0": {"number", "object", "string"},
	"protocols/rip/group/0/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/rip/group/0/authentication-type": {"string"},
	"protocols/rip/interface": {"empty array", "array"},
	"protocols/rip/interface/0": {"object"},
	"protocols/rip/interface/0/name": {"number", "string"},
	"protocols/router-advertisement": {"empty object", "flag", "object"},
	"protocols/router-advertisement/interface": {"empty array", "array"},
	"protocols/router-advertisement/interface/0": {"object"},
	"protocols/router-advertisement/interface/0/name": {"number", "string"},
	"protocols/rsvp": {"empty object", "flag", "object"},
	"protocols/rsvp/interface": {"empty array", "array"},
	"protocols/rsvp/interface/0": {"object"},
	"protocols/rsvp/interface/0/name": {"number", "string"},
	"protocols/rsvp/interface/0/aggregate": {"empty object", "flag", "object", "true"},
	"protocols/rsvp/interface/0/reliable": {"empty object", "flag", "object", "true"},
	"routing-instances": {"empty object", "flag", "object"},
	"routing-instances/instance": {"empty array", "array"},
	"routing-instances/instance/0": {"object"},
	"routing-instances/instance/0/forwarding-options": {"empty object", "flag", "object"},
	"routing-instances/instance/0/forwarding-options/family": {"empty object", "flag", "object"},
	"routing-instances/instance/0/forwarding-options/family/vpls": {"empty object", "flag", "object"},
	"routing-instances/instance/0/forwarding-options/family/vpls/flood": {"empty object", "flag", "object"},
	"routing-instances/instance/0/forwarding-options/family/vpls/flood/input": {"string"},
	"routing-instances/instance/0/instance-type": {"string"},
	"routing-instances/instance/0/interface": {"empty array", "array"},
	"routing-instances/instance/0/interface/0": {"object"},
	"routing-instances/instance/0/interface/0/name": {"number", "string"},
	"routing-instances/instance/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/authentication-algorithm": {"string"},
	"routing-instances/instance/0/protocols/bgp/authentication-key/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/bgp/authentication-key-chain": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/enforce-first-as": {"empty object", "flag", "object", "true"},
	"routing-instances/instance/0/protocols/bgp/export": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/export/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/export/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/export/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/export/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/export/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/family": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/family/inet": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/family/inet/unicast": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/family/inet/unicast/accepted-prefix-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/family/inet/unicast/accepted-prefix-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/family/inet/unicast/prefix-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/family/inet/unicast/prefix-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/family/inet6": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/family/inet6/unicast": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/family/inet6/unicast/accepted-prefix-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/family/inet6/unicast/accepted-prefix-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/family/inet6/unicast/prefix-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/family/inet6/unicast/prefix-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group": {"empty array", "array"},
	"routing-instances/instance/0/protocols/bgp/group/0": {"object"},
	"routing-instances/instance/0/protocols/bgp/group/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/authentication-algorithm": {"string"},
	"routing-instances/instance/0/protocols/bgp/group/0/authentication-key/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/bgp/group/0/authentication-key-chain": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/enforce-first-as": {"empty object", "flag", "object", "true"},
	"routing-instances/instance/0/protocols/bgp/group/0/export": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/export/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/export/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/export/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/export/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/export/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/family": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/family/inet": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/family/inet/unicast": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/family/inet/unicast/accepted-prefix-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/family/inet/unicast/accepted-prefix-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/family/inet/unicast/prefix-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/family/inet/unicast/prefix-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/family/inet6": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/family/inet6/unicast": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/family/inet6/unicast/accepted-prefix-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/family/inet6/unicast/accepted-prefix-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/family/inet6/unicast/prefix-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/family/inet6/unicast/prefix-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/import": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/import/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/import/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/import/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/import/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/import/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/local-address": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor": {"empty array", "array"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0": {"object"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/authentication-algorithm": {"string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/authentication-key/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/authentication-key-chain": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/enforce-first-as": {"empty object", "flag", "object", "true"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/export": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/export/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/export/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/export/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/export/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/export/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/family": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/family/inet": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/family/inet/unicast": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/family/inet/unicast/accepted-prefix-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/family/inet/unicast/accepted-prefix-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/family/inet/unicast/prefix-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/family/inet/unicast/prefix-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/family/inet6": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/family/inet6/unicast": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/family/inet6/unicast/accepted-prefix-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/family/inet6/unicast/accepted-prefix-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/family/inet6/unicast/prefix-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/family/inet6/unicast/prefix-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/import": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/import/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/import/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/import/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/import/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/import/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/local-address": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/peer-as": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/peer-as/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/peer-as/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/type": {"string"},
	"routing-instances/instance/0/protocols/bgp/group/0/peer-as": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/peer-as/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/peer-as/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/type": {"string"},
	"routing-instances/instance/0/protocols/bgp/import": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/import/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/import/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/import/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/import/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/import/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/local-address": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/peer-as": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/peer-as/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/peer-as/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/type": {"string"},
	"routing-instances/instance/0/protocols/igmp": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/igmp/interface": {"empty array", "array"},
	"routing-instances/instance/0/protocols/igmp/interface/0": {"object"},
	"routing-instances/instance/0/protocols/igmp/interface/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/igmp/interface/0/disable": {"empty object", "flag", "object", "true"},
	"routing-instances/instance/0/protocols/igmp/interface/0/group-limit": {"number", "string"},
	"routing-instances/instance/0/protocols/igmp/interface/0/group-policy": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/igmp/interface/0/group-policy/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/igmp/interface/0/group-policy/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/igmp/interface/0/group-policy/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/igmp/interface/0/group-policy/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/igmp/interface/0/group-policy/name": {"number", "string"},
	"routing-instances/instance/0/protocols/isis": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/isis/export": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/isis/export/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/isis/export/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/isis/export/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/isis/export/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/isis/export/name": {"number", "string"},
	"routing-instances/instance/0/protocols/isis/interface": {"empty array", "array"},
	"routing-instances/instance/0/protocols/isis/interface/0": {"object"},
	"routing-instances/instance/0/protocols/isis/interface/0/ldp-synchronization/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/isis/interface/0/ldp-synchronization": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/isis/interface/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/isis/level": {"empty array", "array"},
	"routing-instances/instance/0/protocols/isis/level/0": {"object"},
	"routing-instances/instance/0/protocols/isis/level/0/authentication-key/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/isis/level/0/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/isis/level/0/authentication-key-chain": {"string"},
	"routing-instances/instance/0/protocols/isis/level/0/authentication-type": {"string"},
	"routing-instances/instance/0/protocols/isis/level/0/disable": {"empty object", "flag", "object", "true"},
	"routing-instances/instance/0/protocols/isis/level/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/isis/level/0/name/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/isis/level/0/name/name": {"number", "string"},
	"routing-instances/instance/0/protocols/l2circuit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/l2circuit/neighbor": {"empty array", "array"},
	"routing-instances/instance/0/protocols/l2circuit/neighbor/0": {"object"},
	"routing-instances/instance/0/protocols/l2circuit/neighbor/0/interface": {"empty array", "array"},
	"routing-instances/instance/0/protocols/l2circuit/neighbor/0/interface/0": {"object"},
	"routing-instances/instance/0/protocols/l2circuit/neighbor/0/interface/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/l2circuit/neighbor/0/interface/0/virtual-circuit-id": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/l2circuit/neighbor/0/interface/0/virtual-circuit-id/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/l2circuit/neighbor/0/interface/0/virtual-circuit-id/name": {"number", "string"},
	"routing-instances/instance/0/protocols/l2circuit/neighbor/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/ldp": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/ldp/interface": {"empty array", "array"},
	"routing-instances/instance/0/protocols/ldp/interface/0": {"object"},
	"routing-instances/instance/0/protocols/ldp/interface/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/ldp/session": {"empty array", "array"},
	"routing-instances/instance/0/protocols/ldp/session/0": {"object"},
	"routing-instances/instance/0/protocols/ldp/session/0/authentication-algorithm": {"string"},
	"routing-instances/instance/0/protocols/ldp/session/0/authentication-key/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/ldp/session/0/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/ldp/session/0/authentication-key-chain": {"string"},
	"routing-instances/instance/0/protocols/ldp/session/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/ldp/transport-address": {"empty object", "flag", "object", "string"},
	"routing-instances/instance/0/protocols/ldp/transport-address/address": {"string"},
	"routing-instances/instance/0/protocols/ldp/transport-address/interface/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/ldp/transport-address/interface": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/ldp/transport-address/router-id": {"empty object", "flag", "object", "true"},
	"routing-instances/instance/0/protocols/mld": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/mld/interface": {"empty array", "array"},
	"routing-instances/instance/0/protocols/mld/interface/0": {"object"},
	"routing-instances/instance/0/protocols/mld/interface/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/mld/interface/0/disable": {"empty object", "flag", "object", "true"},
	"routing-instances/instance/0/protocols/mld/interface/0/group-limit": {"number", "string"},
	"routing-instances/instance/0/protocols/mld/interface/0/group-policy": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/mld/interface/0/group-policy/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/mld/interface/0/group-policy/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/mld/interface/0/group-policy/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/mld/interface/0/group-policy/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/mld/interface/0/group-policy/name": {"number", "string"},
	"routing-instances/instance/0/protocols/mpls": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/mpls/no-propagate-ttl": {"empty object", "flag", "object", "true"},
	"routing-instances/instance/0/protocols/msdp": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/msdp/active-source-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/msdp/active-source-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/authentication-key/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/msdp/export": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/export/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/export/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/export/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/export/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/export/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group": {"empty array", "array"},
	"routing-instances/instance/0/protocols/msdp/group/0": {"object"},
	"routing-instances/instance/0/protocols/msdp/group/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/active-source-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/msdp/group/0/active-source-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/authentication-key/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/msdp/group/0/export": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/export/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/export/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/export/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/export/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/export/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/import": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/import/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/import/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/import/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/import/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/import/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/local-address": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer": {"empty array", "array"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0": {"object"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/active-source-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/active-source-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/authentication-key/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/export": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/export/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/export/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/export/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/export/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/export/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/import": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/import/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/import/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/import/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/import/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/import/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/local-address": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/import": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/import/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/import/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/import/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/import/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/import/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/local-address": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/peer": {"empty array", "array"},
	"routing-instances/instance/0/protocols/msdp/peer/0": {"object"},
	"routing-instances/instance/0/protocols/msdp/peer/0/active-source-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/msdp/peer/0/active-source-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/authentication-key/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/msdp/peer/0/export": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/export/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/export/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/export/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/export/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/export/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/import": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/import/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/import/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/import/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/import/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/import/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/local-address": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/ospf": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/ospf/area": {"empty array", "array"},
	"routing-instances/instance/0/protocols/ospf/area/0": {"object"},
	"routing-instances/instance/0/protocols/ospf/area/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface": {"empty array", "array"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0": {"object"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/authentication": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/authentication/keychain": {"string"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/authentication/md5/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/authentication/md5": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/authentication/simple-password/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/authentication/simple-password": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/ipsec-sa": {"string"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/ldp-synchronization/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/ldp-synchronization": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/passive": {"empty object", "flag", "object", "true"},
	"routing-instances/instance/0/protocols/ospf/export": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/ospf/export/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/ospf/export/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/ospf/export/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/ospf/export/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/ospf/export/name": {"number", "string"},
	"routing-instances/instance/0/protocols/ospf3": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/ospf3/area": {"empty array", "array"},
	"routing-instances/instance/0/protocols/ospf3/area/0": {"object"},
	"routing-instances/instance/0/protocols/ospf3/area/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/ospf3/area/0/interface": {"empty array", "array"},
	"routing-instances/instance/0/protocols/ospf3/area/0/interface/0": {"object"},
	"routing-instances/instance/0/protocols/ospf3/area/0/interface/0/authentication": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/ospf3/area/0/interface/0/authentication/keychain": {"string"},
	"routing-instances/instance/0/protocols/ospf3/area/0/interface/0/authentication/md5/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/ospf3/area/0/interface/0/authentication/md5": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/ospf3/area/0/interface/0/authentication/simple-password/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/ospf3/area/0/interface/0/authentication/simple-password": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/ospf3/area/0/interface/0/ipsec-sa": {"string"},
	"routing-instances/instance/0/protocols/ospf3/area/0/interface/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/ospf3/area/0/interface/0/passive": {"empty object", "flag", "object", "true"},
	"routing-instances/instance/0/protocols/ospf3/export": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/ospf3/export/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/ospf3/export/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/ospf3/export/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/ospf3/export/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/ospf3/export/name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/pim/import": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/pim/import/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/pim/import/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/import/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/import/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/import/name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/interface": {"empty array", "array"},
	"routing-instances/instance/0/protocols/pim/interface/0": {"object"},
	"routing-instances/instance/0/protocols/pim/interface/0/disable": {"empty object", "flag", "object", "true"},
	"routing-instances/instance/0/protocols/pim/interface/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/interface/0/neighbor-policy": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/pim/interface/0/neighbor-policy/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/pim/interface/0/neighbor-policy/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/interface/0/neighbor-policy/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/interface/0/neighbor-policy/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/interface/0/neighbor-policy/name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/rp": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/pim/rp/local/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/pim/rp/local": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/pim/rp/register-limit": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/pim/rp/register-limit/maximum": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/rp/rp-register-policy": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/pim/rp/rp-register-policy/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/pim/rp/rp-register-policy/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/rp/rp-register-policy/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/rp/rp-register-policy/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/rp/rp-register-policy/name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/rp/static/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/pim/rp/static": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/pim/spt-threshold": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/pim/spt-threshold/infinity": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/pim/spt-threshold/infinity/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/pim/spt-threshold/infinity/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/spt-threshold/infinity/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/spt-threshold/infinity/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim/spt-threshold/infinity/name": {"number", "string"},
	"routing-instances/instance/0/protocols/pim-snooping": {"empty object", "flag", "object", "true"},
	"routing-instances/instance/0/protocols/rip": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/rip/authentication-key/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/rip/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/rip/authentication-type": {"string"},
	"routing-instances/instance/0/protocols/rip/export": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/rip/export/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/rip/export/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/rip/export/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/rip/export/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/rip/export/name": {"number", "string"},
	"routing-instances/instance/0/protocols/rip/group": {"empty array", "array"},
	"routing-instances/instance/0/protocols/rip/group/0": {"object"},
	"routing-instances/instance/0/protocols/rip/group/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/rip/group/0/authentication-key/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/rip/group/0/authentication-key": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/rip/group/0/authentication-type": {"string"},
	"routing-instances/instance/0/protocols/router-advertisement": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/router-advertisement/interface": {"empty array", "array"},
	"routing-instances/instance/0/protocols/router-advertisement/interface/0": {"object"},
	"routing-instances/instance/0/protocols/router-advertisement/interface/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/rsvp": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/rsvp/interface": {"empty array", "array"},
	"routing-instances/instance/0/protocols/rsvp/interface/0": {"object"},
	"routing-instances/instance/0/protocols/rsvp/interface/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/rsvp/interface/0/aggregate": {"empty object", "flag", "object", "true"},
	"routing-instances/instance/0/protocols/rsvp/interface/0/reliable": {"empty object", "flag", "object", "true"},
	"routing-instances/instance/0/protocols/vpls": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/vpls/mac-table-size": {"empty object", "flag", "number", "object", "string"},
	"routing-instances/instance/0/protocols/vpls/mac-table-size/limit": {"number", "string"},
	"routing-instances/instance/0/protocols/vpls/neighbor": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/vpls/neighbor/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/vpls/neighbor/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/vpls/neighbor/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/vpls/neighbor/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/vpls/neighbor/name": {"number", "string"},
	"routing-instances/instance/0/protocols/vpls/vpls-id": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/vpls/vpls-id/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/vpls/vpls-id/name": {"number", "string"},
	"routing-instances/instance/0/route-distinguisher": {"empty object", "flag", "object"},
	"routing-instances/instance/0/route-distinguisher/rd-type": {"number", "object", "string"},
	"routing-instances/instance/0/route-distinguisher/rd-type/list_name": {"number", "string"},
	"routing-instances/instance/0/route-distinguisher/rd-type/name": {"number", "string"},
	"routing-instances/instance/0/routing-options": {"empty object", "flag", "object"},
	"routing-instances/instance/0/routing-options/auto-export/0": {"number", "object", "string"},
	"routing-instances/instance/0/routing-options/auto-export": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/routing-options/instance-export/0": {"number", "object", "string"},
	"routing-instances/instance/0/routing-options/instance-export": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/routing-options/instance-import/0": {"number", "object", "string"},
	"routing-instances/instance/0/routing-options/instance-import": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/routing-options/rib-groups": {"empty array", "array"},
	"routing-instances/instance/0/routing-options/rib-groups/0": {"object"},
	"routing-instances/instance/0/routing-options/rib-groups/0/name": {"number", "string"},
	"routing-instances/instance/0/routing-options/rib-groups/0/import-rib": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/routing-options/rib-groups/0/import-rib/0": {"number", "object", "string"},
	"routing-instances/instance/0/routing-options/rib-groups/0/import-rib/0/list_name": {"number", "string"},
	"routing-instances/instance/0/routing-options/rib-groups/0/import-rib/0/name": {"number", "string"},
	"routing-instances/instance/0/routing-options/rib-groups/0/import-rib/list_name": {"number", "string"},
	"routing-instances/instance/0/routing-options/rib-groups/0/import-rib/name": {"number", "string"},
	"routing-instances/instance/0/vrf-target": {"empty object", "flag", "object"},
	"routing-instances/instance/0/vrf-target/community": {"string"},
	"routing-instances/instance/0/vrf-target/export": {"string"},
	"routing-instances/instance/0/vrf-target/import": {"string"},
	"routing-options": {"empty object", "flag", "object"},
	"routing-options/multicast": {"empty object", "flag", "object"},
	"routing-options/multicast/forwarding-cache": {"empty object", "flag", "object"},
	"routing-options/multicast/forwarding-cache/threshold": {"empty object", "flag", "object"},
	"routing-options/multicast/forwarding-cache/threshold/suppress": {"number", "string"},
	"routing-options/multicast/scope": {"empty array", "array"},
	"routing-options/multicast/scope/0": {"object"},
	"routing-options/multicast/scope/0/name": {"number", "string"},
	"routing-options/multicast/scope/0/interface": {"empty array", "array", "number", "object", "string"},
	"routing-options/multicast/scope/0/interface/0": {"number", "object", "string"},
	"routing-options/multicast/scope/0/interface/0/list_name": {"number", "string"},
	"routing-options/multicast/scope/0/interface/0/name": {"number", "string"},
	"routing-options/multicast/scope/0/interface/list_name": {"number", "string"},
	"routing-options/multicast/scope/0/interface/name": {"number", "string"},
	"routing-options/multicast/scope/0/prefix": {"empty array", "array", "number", "object", "string"},
	"routing-options/multicast/scope/0/prefix/0": {"number", "object", "string"},
	"routing-options/multicast/scope/0/prefix/0/list_name": {"number", "string"},
	"routing-options/multicast/scope/0/prefix/0/name": {"number", "string"},
	"routing-options/multicast/scope/0/prefix/list_name": {"number", "string"},
	"routing-options/multicast/scope/0/prefix/name": {"number", "string"},
	"routing-options/rib-groups": {"empty array", "array"},
	"routing-options/rib-groups/0": {"object"},
	"routing-options/rib-groups/0/name": {"number", "string"},
	"routing-options/rib-groups/0/import-rib": {"empty array", "array", "number", "object", "string"},
	"routing-options/rib-groups/0/import-rib/0": {"number", "object", "string"},
	"routing-options/rib-groups/0/import-rib/0/list_name": {"number", "string"},
	"routing-options/rib-groups/0/import-rib/0/name": {"number", "string"},
	"routing-options/rib-groups/0/import-rib/list_name": {"number", "string"},
	"routing-options/rib-groups/0/import-rib/name": {"number", "string"},
	"routing-options/router-id": {"string"},
	"routing-options/static": {"empty object", "flag", "object"},
	"routing-options/static/route": {"empty array", "array"},
	"routing-options/static/route/0": {"object"},
	"routing-options/static/route/0/name": {"number", "string"},
	"routing-options/static/route/0/next-hop": {"empty array", "array", "number", "object", "string"},
	"routing-options/static/route/0/next-hop/0": {"number", "object", "string"},
	"routing-options/static/route/0/next-hop/0/list_name": {"number", "string"},
	"routing-options/static/route/0/next-hop/0/name": {"number", "string"},
	"routing-options/static/route/0/next-hop/list_name": {"number", "string"},
	"routing-options/static/route/0/next-hop/name": {"number", "string"},
	"security": {"empty object", "flag", "object"},
	"security/authentication-key-chains": {"empty object", "flag", "object"},
	"security/authentication-key-chains/key-chain": {"empty array", "array"},
	"security/authentication-key-chains/key-chain/0": {"object"},
	"security/authentication-key-chains/key-chain/0/key": {"empty array", "array"},
	"security/authentication-key-chains/key-chain/0/key/0": {"object"},
	"security/authentication-key-chains/key-chain/0/key/0/name": {"number", "string"},
	"security/authentication-key-chains/key-chain/0/key/0/algorithm": {"string"},
	"security/authentication-key-chains/key-chain/0/key/0/start-time": {"string"},
	"security/authentication-key-chains/key-chain/0/name": {"number", "string"},
	"security/ipsec": {"empty object", "flag", "object"},
	"security/ipsec/security-association": {"empty array", "array"},
	"security/ipsec/security-association/0": {"object"},
	"security/ipsec/security-association/0/manual": {"empty object", "flag", "object"},
	"security/ipsec/security-association/0/manual/direction": {"empty array", "array"},
	"security/ipsec/security-association/0/manual/direction/0": {"object"},
	"security/ipsec/security-association/0/manual/direction/0/name": {"number", "string"},
	"security/ipsec/security-association/0/manual/direction/0/authentication": {"empty object", "flag", "object"},
	"security/ipsec/security-association/0/manual/direction/0/authentication/algorithm": {"string"},
	"security/ipsec/security-association/0/mode": {"string"},
	"security/ipsec/security-association/0/name": {"number", "string"},
	"system": {"empty object", "flag", "object"},
	"system/ddos-protection": {"empty object", "flag", "object"},
	"system/ddos-protection/protocols": {"empty object", "flag", "object"},
	"system/ddos-protection/protocols/*/0": {"number", "object", "string"},
	"system/ddos-protection/protocols/*": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/no-redirects": {"empty object", "flag", "object", "true"},
	"system/ports": {"empty object", "flag", "object"},
	"system/ports/auxiliary": {"empty object", "flag", "object"},
	"system/ports/auxiliary/disable": {"empty object", "flag", "object", "true"},
	"system/services": {"empty object", "flag", "object"},
	"system/services/dhcp-local-server/0": {"number", "object", "string"},
	"system/services/dhcp-local-server": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services/finger/0": {"number", "object", "string"},
	"system/services/finger": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services/ftp/0": {"number", "object", "string"},
	"system/services/ftp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services/telnet/0": {"number", "object", "string"},
	"system/services/telnet": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services/web-management/0": {"number", "object", "string"},
	"system/services/web-management": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/syslog": {"empty object", "flag", "object"},
	"system/syslog/file": {"empty array", "array"},
	"system/syslog/file/0": {"object"},
	"system/syslog/file/0/name": {"number", "string"},
	"system/syslog/file/0/contents": {"empty array", "array"},
	"system/syslog/file/0/contents/0": {"object"},
	"system/syslog/file/0/contents/0/any": {"empty object", "flag", "object", "true"},
	"system/syslog/file/0/contents/0/info": {"empty object", "flag", "object", "true"},
	"system/syslog/file/0/contents/0/name": {"number", "string"},
	"system/syslog/host": {"empty array", "array"},
	"system/syslog/host/0": {"object"},
	"system/syslog/host/0/contents": {"empty array", "array"},
	"system/syslog/host/0/contents/0": {"object"},
	"system/syslog/host/0/contents/0/any": {"empty object", "flag", "object", "true"},
	"system/syslog/host/0/contents/0/info": {"empty object", "flag", "object", "true"},
	"system/syslog/host/0/contents/0/name": {"number", "string"},
	"system/syslog/host/0/name": {"number", "string"},
}

# entries that the rules find by an identifier: path -> the keys that can carry it
_entry_identifiers := {
	"class-of-service/classifiers/dscp/0": ["name"],
	"class-of-service/classifiers/dscp/0/forwarding-class/0": ["name"],
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/code-point": ["name", "list_name"],
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/code-point/0": ["name", "list_name"],
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/code-points": ["name", "list_name"],
	"class-of-service/classifiers/dscp/0/forwarding-class/0/loss-priority/0/code-points/0": ["name", "list_name"],
	"class-of-service/forwarding-classes/class/0": ["name"],
	"class-of-service/forwarding-classes/queue/0": ["name"],
	"class-of-service/interfaces/0": ["name"],
	"class-of-service/interfaces/0/unit/0": ["name"],
	"class-of-service/interfaces/0/unit/0/classifiers/dscp": ["name", "list_name"],
	"class-of-service/interfaces/0/unit/0/classifiers/dscp/0": ["name", "list_name"],
	"class-of-service/interfaces/0/unit/0/rewrite-rules/dscp": ["name", "list_name"],
	"class-of-service/interfaces/0/unit/0/rewrite-rules/dscp/0": ["name", "list_name"],
	"class-of-service/interfaces/interface/0": ["name"],
	"class-of-service/interfaces/interface/0/unit/0": ["name"],
	"class-of-service/interfaces/interface/0/unit/0/classifiers/dscp": ["name", "list_name"],
	"class-of-service/interfaces/interface/0/unit/0/classifiers/dscp/0": ["name", "list_name"],
	"class-of-service/interfaces/interface/0/unit/0/rewrite-rules/dscp": ["name", "list_name"],
	"class-of-service/interfaces/interface/0/unit/0/rewrite-rules/dscp/0": ["name", "list_name"],
	"class-of-service/rewrite-rules/dscp/0": ["name"],
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0": ["name"],
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/code-point": ["name", "list_name"],
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/code-point/0": ["name", "list_name"],
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/code-points": ["name", "list_name"],
	"class-of-service/rewrite-rules/dscp/0/forwarding-class/0/loss-priority/0/code-points/0": ["name", "list_name"],
	"class-of-service/scheduler-maps/0": ["name"],
	"class-of-service/scheduler-maps/0/forwarding-class/0": ["name"],
	"class-of-service/schedulers/0": ["name"],
	"firewall/family/*/filter/0/term/0/from/destination-port": ["name", "list_name"],
	"firewall/family/*/filter/0/term/0/from/destination-port/0": ["name", "list_name"],
	"firewall/family/*/filter/0/term/0/from/dscp": ["name", "list_name"],
	"firewall/family/*/filter/0/term/0/from/dscp/0": ["name", "list_name"],
	"firewall/family/*/filter/0/term/0/from/port": ["name", "list_name"],
	"firewall/family/*/filter/0/term/0/from/port/0": ["name", "list_name"],
	"firewall/family/*/filter/0/term/0/from/source-port": ["name", "list_name"],
	"firewall/family/*/filter/0/term/0/from/source-port/0": ["name", "list_name"],
	"firewall/family/inet/filter/0": ["name"],
	"firewall/family/inet/filter/0/term/0/from/address": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/address/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/destination-address": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/destination-address/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/destination-port": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/destination-port/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/dscp": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/dscp/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/icmp-type": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/icmp-type/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/ip-options": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/ip-options/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/port": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/port/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/protocol": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/protocol/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/source-address": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/source-address/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/source-port": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/source-port/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/ttl-except": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/ttl-except/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0": ["name"],
	"firewall/family/inet6/filter/0/term/0/from/address": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/address/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/destination-address": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/destination-address/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/extension-header": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/extension-header/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/next-header": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/next-header/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/protocol": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/protocol/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/source-address": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/source-address/0": ["name", "list_name"],
	"firewall/family/vpls/filter/0": ["name"],
	"firewall/family/vpls/filter/0/term/0/from/traffic-type": ["name", "list_name"],
	"firewall/family/vpls/filter/0/term/0/from/traffic-type/0": ["name", "list_name"],
	"firewall/filter/0": ["name"],
	"firewall/filter/0/term/0/from/address": ["name", "list_name"],
	"firewall/filter/0/term/0/from/address/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/destination-address": ["name", "list_name"],
	"firewall/filter/0/term/0/from/destination-address/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/destination-port": ["name", "list_name"],
	"firewall/filter/0/term/0/from/destination-port/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/destination-prefix-list": ["name", "list_name"],
	"firewall/filter/0/term/0/from/destination-prefix-list/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/dscp": ["name", "list_name"],
	"firewall/filter/0/term/0/from/dscp/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/icmp-type": ["name", "list_name"],
	"firewall/filter/0/term/0/from/icmp-type/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/ip-options": ["name", "list_name"],
	"firewall/filter/0/term/0/from/ip-options/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/port": ["name", "list_name"],
	"firewall/filter/0/term/0/from/port/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/protocol": ["name", "list_name"],
	"firewall/filter/0/term/0/from/protocol/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/source-address": ["name", "list_name"],
	"firewall/filter/0/term/0/from/source-address/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/source-port": ["name", "list_name"],
	"firewall/filter/0/term/0/from/source-port/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/source-prefix-list": ["name", "list_name"],
	"firewall/filter/0/term/0/from/source-prefix-list/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/ttl-except": ["name", "list_name"],
	"firewall/filter/0/term/0/from/ttl-except/0": ["name", "list_name"],
	"firewall/policer/0": ["name"],
	"interfaces/interface/0": ["name"],
	"interfaces/interface/0/unit/0": ["name"],
	"interfaces/interface/0/unit/0/family/inet/address": ["name", "list_name"],
	"interfaces/interface/0/unit/0/family/inet/address/0": ["name", "list_name"],
	"interfaces/interface/0/unit/0/family/inet/filter/input-list": ["name", "list_name"],
	"interfaces/interface/0/unit/0/family/inet/filter/input-list/0": ["name", "list_name"],
	"interfaces/interface/0/unit/0/family/inet/filter/output-list": ["name", "list_name"],
	"interfaces/interface/0/unit/0/family/inet/filter/output-list/0": ["name", "list_name"],
	"interfaces/interface/0/unit/0/family/inet6/address": ["name", "list_name"],
	"interfaces/interface/0/unit/0/family/inet6/address/0": ["name", "list_name"],
	"interfaces/interface/0/unit/0/family/inet6/filter/input-list": ["name", "list_name"],
	"interfaces/interface/0/unit/0/family/inet6/filter/input-list/0": ["name", "list_name"],
	"policy-options/policy-statement/0": ["name"],
	"policy-options/policy-statement/0/from/as-path": ["name", "list_name"],
	"policy-options/policy-statement/0/from/as-path/0": ["name", "list_name"],
	"policy-options/policy-statement/0/from/prefix-list": ["name", "list_name"],
	"policy-options/policy-statement/0/from/prefix-list/0": ["name", "list_name"],
	"policy-options/policy-statement/0/from/protocol": ["name", "list_name"],
	"policy-options/policy-statement/0/from/protocol/0": ["name", "list_name"],
	"policy-options/policy-statement/0/from/route-filter": ["address"],
	"policy-options/policy-statement/0/from/route-filter/0": ["address"],
	"policy-options/policy-statement/0/term/0/from/as-path": ["name", "list_name"],
	"policy-options/policy-statement/0/term/0/from/as-path/0": ["name", "list_name"],
	"policy-options/policy-statement/0/term/0/from/prefix-list": ["name", "list_name"],
	"policy-options/policy-statement/0/term/0/from/prefix-list/0": ["name", "list_name"],
	"policy-options/policy-statement/0/term/0/from/protocol": ["name", "list_name"],
	"policy-options/policy-statement/0/term/0/from/protocol/0": ["name", "list_name"],
	"policy-options/policy-statement/0/term/0/from/route-filter": ["address"],
	"policy-options/policy-statement/0/term/0/from/route-filter/0": ["address"],
	"policy-options/prefix-list/0": ["name"],
	"policy-options/prefix-list/0/prefix-list-item": ["name", "list_name"],
	"policy-options/prefix-list/0/prefix-list-item/0": ["name", "list_name"],
	"protocols/bgp/export": ["name", "list_name"],
	"protocols/bgp/export/0": ["name", "list_name"],
	"protocols/bgp/group/0/export": ["name", "list_name"],
	"protocols/bgp/group/0/export/0": ["name", "list_name"],
	"protocols/bgp/group/0/import": ["name", "list_name"],
	"protocols/bgp/group/0/import/0": ["name", "list_name"],
	"protocols/bgp/group/0/neighbor/0": ["name"],
	"protocols/bgp/group/0/neighbor/0/export": ["name", "list_name"],
	"protocols/bgp/group/0/neighbor/0/export/0": ["name", "list_name"],
	"protocols/bgp/group/0/neighbor/0/import": ["name", "list_name"],
	"protocols/bgp/group/0/neighbor/0/import/0": ["name", "list_name"],
	"protocols/bgp/group/0/neighbor/0/peer-as": ["name", "list_name"],
	"protocols/bgp/group/0/peer-as": ["name", "list_name"],
	"protocols/bgp/import": ["name", "list_name"],
	"protocols/bgp/import/0": ["name", "list_name"],
	"protocols/bgp/peer-as": ["name", "list_name"],
	"protocols/igmp/interface/0/group-policy": ["name", "list_name"],
	"protocols/igmp/interface/0/group-policy/0": ["name", "list_name"],
	"protocols/isis/export": ["name", "list_name"],
	"protocols/isis/export/0": ["name", "list_name"],
	"protocols/isis/interface/0": ["name"],
	"protocols/isis/level/0": ["name"],
	"protocols/isis/level/0/name": ["name", "list_name"],
	"protocols/l2circuit/neighbor/0": ["name"],
	"protocols/l2circuit/neighbor/0/interface/0": ["name"],
	"protocols/l2circuit/neighbor/0/interface/0/virtual-circuit-id": ["name", "list_name"],
	"protocols/ldp/interface/0": ["name"],
	"protocols/ldp/session/0": ["name"],
	"protocols/lldp/interface/0": ["name"],
	"protocols/mld/interface/0/group-policy": ["name", "list_name"],
	"protocols/mld/interface/0/group-policy/0": ["name", "list_name"],
	"protocols/msdp/export": ["name", "list_name"],
	"protocols/msdp/export/0": ["name", "list_name"],
	"protocols/msdp/group/0/export": ["name", "list_name"],
	"protocols/msdp/group/0/export/0": ["name", "list_name"],
	"protocols/msdp/group/0/import": ["name", "list_name"],
	"protocols/msdp/group/0/import/0": ["name", "list_name"],
	"protocols/msdp/group/0/peer/0": ["name"],
	"protocols/msdp/group/0/peer/0/export": ["name", "list_name"],
	"protocols/msdp/group/0/peer/0/export/0": ["name", "list_name"],
	"protocols/msdp/group/0/peer/0/import": ["name", "list_name"],
	"protocols/msdp/group/0/peer/0/import/0": ["name", "list_name"],
	"protocols/msdp/import": ["name", "list_name"],
	"protocols/msdp/import/0": ["name", "list_name"],
	"protocols/msdp/peer/0": ["name"],
	"protocols/msdp/peer/0/export": ["name", "list_name"],
	"protocols/msdp/peer/0/export/0": ["name", "list_name"],
	"protocols/msdp/peer/0/import": ["name", "list_name"],
	"protocols/msdp/peer/0/import/0": ["name", "list_name"],
	"protocols/ospf/area/0/interface/0": ["name"],
	"protocols/ospf/export": ["name", "list_name"],
	"protocols/ospf/export/0": ["name", "list_name"],
	"protocols/ospf3/area/0/interface/0": ["name"],
	"protocols/ospf3/export": ["name", "list_name"],
	"protocols/ospf3/export/0": ["name", "list_name"],
	"protocols/pim/import": ["name", "list_name"],
	"protocols/pim/import/0": ["name", "list_name"],
	"protocols/pim/interface/0": ["name"],
	"protocols/pim/interface/0/neighbor-policy": ["name", "list_name"],
	"protocols/pim/interface/0/neighbor-policy/0": ["name", "list_name"],
	"protocols/pim/rp/rp-register-policy": ["name", "list_name"],
	"protocols/pim/rp/rp-register-policy/0": ["name", "list_name"],
	"protocols/pim/spt-threshold/infinity": ["name", "list_name"],
	"protocols/pim/spt-threshold/infinity/0": ["name", "list_name"],
	"protocols/rip/export": ["name", "list_name"],
	"protocols/rip/export/0": ["name", "list_name"],
	"protocols/rip/interface/0": ["name"],
	"protocols/router-advertisement/interface/0": ["name"],
	"routing-instances/instance/0": ["name"],
	"routing-instances/instance/0/interface/0": ["name"],
	"routing-instances/instance/0/protocols/bgp/export": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/export/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/export": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/export/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/import": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/import/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0": ["name"],
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/export": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/export/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/import": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/import/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/peer-as": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/peer-as": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/import": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/import/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/peer-as": ["name", "list_name"],
	"routing-instances/instance/0/protocols/igmp/interface/0/group-policy": ["name", "list_name"],
	"routing-instances/instance/0/protocols/igmp/interface/0/group-policy/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/isis/export": ["name", "list_name"],
	"routing-instances/instance/0/protocols/isis/export/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/isis/interface/0": ["name"],
	"routing-instances/instance/0/protocols/isis/level/0": ["name"],
	"routing-instances/instance/0/protocols/isis/level/0/name": ["name", "list_name"],
	"routing-instances/instance/0/protocols/l2circuit/neighbor/0": ["name"],
	"routing-instances/instance/0/protocols/l2circuit/neighbor/0/interface/0": ["name"],
	"routing-instances/instance/0/protocols/l2circuit/neighbor/0/interface/0/virtual-circuit-id": ["name", "list_name"],
	"routing-instances/instance/0/protocols/ldp/interface/0": ["name"],
	"routing-instances/instance/0/protocols/ldp/session/0": ["name"],
	"routing-instances/instance/0/protocols/mld/interface/0/group-policy": ["name", "list_name"],
	"routing-instances/instance/0/protocols/mld/interface/0/group-policy/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/export": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/export/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/group/0/export": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/group/0/export/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/group/0/import": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/group/0/import/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0": ["name"],
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/export": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/export/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/import": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/import/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/import": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/import/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/peer/0": ["name"],
	"routing-instances/instance/0/protocols/msdp/peer/0/export": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/peer/0/export/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/peer/0/import": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/peer/0/import/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0": ["name"],
	"routing-instances/instance/0/protocols/ospf/export": ["name", "list_name"],
	"routing-instances/instance/0/protocols/ospf/export/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/ospf3/area/0/interface/0": ["name"],
	"routing-instances/instance/0/protocols/ospf3/export": ["name", "list_name"],
	"routing-instances/instance/0/protocols/ospf3/export/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/pim/import": ["name", "list_name"],
	"routing-instances/instance/0/protocols/pim/import/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/pim/interface/0": ["name"],
	"routing-instances/instance/0/protocols/pim/interface/0/neighbor-policy": ["name", "list_name"],
	"routing-instances/instance/0/protocols/pim/interface/0/neighbor-policy/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/pim/rp/rp-register-policy": ["name", "list_name"],
	"routing-instances/instance/0/protocols/pim/rp/rp-register-policy/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/pim/spt-threshold/infinity": ["name", "list_name"],
	"routing-instances/instance/0/protocols/pim/spt-threshold/infinity/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/rip/export": ["name", "list_name"],
	"routing-instances/instance/0/protocols/rip/export/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/router-advertisement/interface/0": ["name"],
	"routing-instances/instance/0/protocols/vpls/neighbor": ["name", "list_name"],
	"routing-instances/instance/0/protocols/vpls/neighbor/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/vpls/vpls-id": ["name", "list_name"],
	"routing-instances/instance/0/route-distinguisher/rd-type": ["name", "list_name"],
	"routing-instances/instance/0/routing-options/rib-groups/0/import-rib": ["name", "list_name"],
	"routing-instances/instance/0/routing-options/rib-groups/0/import-rib/0": ["name", "list_name"],
	"routing-options/multicast/scope/0/interface": ["name", "list_name"],
	"routing-options/multicast/scope/0/interface/0": ["name", "list_name"],
	"routing-options/multicast/scope/0/prefix": ["name", "list_name"],
	"routing-options/multicast/scope/0/prefix/0": ["name", "list_name"],
	"routing-options/rib-groups/0/import-rib": ["name", "list_name"],
	"routing-options/rib-groups/0/import-rib/0": ["name", "list_name"],
	"routing-options/static/route/0/next-hop": ["name", "list_name"],
	"routing-options/static/route/0/next-hop/0": ["name", "list_name"],
	"security/authentication-key-chains/key-chain/0": ["name"],
	"security/ipsec/security-association/0": ["name"],
	"system/syslog/file/0/contents/0": ["name"],
	"system/syslog/host/0": ["name"],
	"system/syslog/host/0/contents/0": ["name"],
}

# objects the rules read under every key: pattern -> {step: the keys it leaves out}
_any_key_steps := {
	"firewall/family": {"*": []},
	"firewall/family/inet/filter/0/term/0/from": {"*": []},
	"firewall/family/inet6/filter/0/term/0/from": {"*": []},
	"firewall/filter/0/term/0/from": {"*": []},
	"policy-options/policy-statement/0/from": {"*": []},
	"policy-options/policy-statement/0/term/0/from": {"*": []},
	"system/ddos-protection/protocols": {"*": []},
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

_level_13 := _below(_level_12)

_level_14 := _below(_level_13)

_read_values := [x | some level in [_level_1, _level_2, _level_3, _level_4, _level_5, _level_6, _level_7, _level_8, _level_9, _level_10, _level_11, _level_12, _level_13, _level_14]; some x in level]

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

# ── RTR: declarations and roles ───────────────────────────────────────────────────────────────────
_rt_decl_list(k) := v if {
	v := input.declared[k]
	is_array(v)
}

_rt_role(r) if {
	some x in _rt_decl_list("router_roles")
	x == r
}

# DoDIN backbone (Not_Applicable clause stated by DISA): an explicit true only
_rt_backbone if input.declared.dodin_backbone == true

# ── RTR: interfaces ("ge-0/0/0.0", or "ge-0/0/0" meaning unit 0) ─────────────────────────────────
_rt_split(n) := [p[0], p[1]] if {
	p := split(sprintf("%v", [n]), ".")
	count(p) == 2
}

_rt_split(n) := [sprintf("%v", [n]), "0"] if not contains(sprintf("%v", [n]), ".")

_rt_if(p) := i if {
	some i in _ifaces
	_name(i) == p
}

_rt_unit(n) := u if {
	s := _rt_split(n)
	some u in _units(_rt_if(s[0]))
	_name(u) == s[1]
}

# ── RTR: values as strings (named-list entries by name; one value as a list of one) ─────────────
_rt_raw(obj, path) := [x | some x in v; not _rt_inactive_item(x)] if {
	v := _get(obj, path)
	is_array(v)
} else := [v] if {
	v := _get(obj, path)
} else := []

_rt_items(obj, path) := [_rt_str(x) | some x in _rt_raw(obj, path)]

_rt_inactive_item(x) if {
	is_object(x)
	_entry_inactive(x)
}

_rt_str(x) := sprintf("%v", [x.name]) if is_object(x)

# a list reference in a policy term (prefix-list-filter / route-filter-list) may carry its name as
# list_name (the Junos XML element name); an object with neither name nor list_name is undefined (fails closed)
_rt_str(x) := sprintf("%v", [x.list_name]) if {
	is_object(x)
	not x.name
}

_rt_str(x) := sprintf("%v", [x]) if not is_object(x)

# ── RTR: firewall filters, in the order they are applied ────────────────────────────────────────
_rt_all_filters(fam) := array.concat(_entries(["firewall", "family", fam, "filter"]), _rt_legacy(fam))

_rt_legacy("inet") := _entries(["firewall", "filter"])

_rt_legacy(fam) := [] if fam != "inet"

_rt_filter(fam, nm) := fs[0] if {
	fs := [f | some f in _rt_all_filters(fam); _name(f) == nm]
	count(fs) > 0
}

_rt_one(fl, dir) := [v] if {
	v := _get(fl, [dir, "filter-name"])
	is_string(v)
} else := [v] if {
	v := _get(fl, [dir])
	is_string(v)
} else := []

_rt_fl(u, fam) := v if {
	v := _get(u, ["family", fam, "filter"])
	is_object(v)
} else := {}

# filter names on unit u for family fam, direction "input" / "output" (filter X, then the X-list in order)
_rt_fnames(u, fam, dir) := array.concat(_rt_one(_rt_fl(u, fam), dir), _rt_items(_rt_fl(u, fam), [concat("-", [dir, "list"])]))

# ordered terms of every filter applied on interface n (undefined when nothing is applied or a named
# filter is not configured)
_rt_chain(n, fam, dir) := terms if {
	u := _rt_unit(n)
	names := _rt_fnames(u, fam, dir)
	count(names) > 0
	fs := [f | some nm in names; f := _rt_filter(fam, nm)]
	count(fs) == count(names)
	terms := [t | some f in fs; some t in _entries_in(f, ["term"])]
}

_rt_has_filter(n, fam, dir) if _rt_chain(n, fam, dir)

_rt_then(t) := v if {
	v := _get(t, ["then"])
	is_object(v)
} else := {}

_rt_from(t) := v if {
	v := _get(t, ["from"])
	is_object(v)
} else := {}

_rt_deny(t) if _on_in(_rt_then(t), ["discard"])

_rt_deny(t) if _get(_rt_then(t), ["reject"])

_rt_discard(t) if {
	_on_in(_rt_then(t), ["discard"])
	not _get(_rt_then(t), ["reject"])
}

_rt_logs(t) if _on_in(_rt_then(t), ["syslog"])

_rt_logs(t) if _on_in(_rt_then(t), ["log"])

# a term that lets traffic through: not a discard/reject and not "next term"
_rt_permits(t) if {
	not _rt_deny(t)
	not _get(_rt_then(t), ["next"])
}

# the match conditions of a term: the keys of its `from`, without "@" attributes and deactivated statements
_rt_conditions(t) := _active_keys(_rt_from(t))

_rt_nofrom(t) if count(_rt_conditions(t)) == 0

# a deny term counts for "X is dropped before any permit" only when it matches nothing narrower than X:
# every match condition of the term is one of ks (a term that also matches, say, protocol tcp drops X
# for TCP only)
_rt_only_from(t, ks) if {
	every k in _rt_conditions(t) {
		k in ks
	}
}

# the chain ends in an explicit deny: the first unconditional term (no from, not next term) denies
_rt_ends_deny(terms) if {
	idx := [i | some i, t in terms; _rt_nofrom(t); not _get(_rt_then(t), ["next"])]
	count(idx) > 0
	_rt_deny(terms[min(idx)])
}

# no term before the final deny accepts everything (every permitting term has match conditions)
_rt_specific(terms) if {
	every t in terms {
		not _rt_blanket(t)
	}
}

_rt_blanket(t) if {
	_rt_nofrom(t)
	_rt_permits(t)
}

# a permitting term whose only match conditions are addresses that are all 0.0.0.0/0 or ::/0 (no except) matches everything
_rt_blanket(t) if {
	_rt_permits(t)
	ks := _rt_conditions(t)
	count(ks) > 0
	every k in ks {
		k in {"address", "source-address", "destination-address"}
		_rt_any_addr(t, k)
	}
}

_rt_any_addrs := {"0.0.0.0/0", "::/0"}

_rt_any_addr(t, k) if {
	every a in _rt_raw(_rt_from(t), [k]) {
		_rt_str(a) in _rt_any_addrs
		not _rt_except_entry(a)
	}
}

_rt_except_entry(a) if {
	is_object(a)
	_get(a, ["except"])
}

# deny by default: the first unconditional term denies and no earlier (reachable) term permits everything
_rt_default_deny(terms) if {
	idx := [i | some i, t in terms; _rt_nofrom(t); not _get(_rt_then(t), ["next"])]
	count(idx) > 0
	_rt_deny(terms[min(idx)])
	every i, t in terms {
		_rt_reachable_ok(i, min(idx), t)
	}
}

_rt_reachable_ok(i, d, _) if i >= d

_rt_reachable_ok(i, d, t) if {
	i < d
	not _rt_blanket(t)
}

# protocol of a term may be p (no protocol match means every protocol)
_rt_proto_may(t, _) if count(_rt_items(_rt_from(t), ["protocol"])) == 0

_rt_proto_may(t, p) if p in _rt_protos(t)

# protocols a term matches, numbers normalized to names (Junos keeps "protocol 1" as typed)
_rt_pnum := {"1": "icmp", "6": "tcp", "17": "udp", "58": "icmp6", "89": "ospf", "103": "pim", "2": "igmp", "47": "gre", "50": "esp", "51": "ah"}

_rt_pname(p) := _rt_pnum[p]

_rt_pname(p) := p if not _rt_pnum[p]

_rt_protos(t) := {_rt_pname(p) | some p in _rt_items(_rt_from(t), ["protocol"])}

_rt_proto_may(_, "any")

# term i comes before every permitting term that may carry protocol p ("any": every permitting term)
_rt_before_permit(terms, i, p) if {
	every j, t in terms {
		_rt_ok_order(i, j, t, p)
	}
}

_rt_ok_order(i, j, _, _) if j > i

_rt_ok_order(i, j, t, p) if {
	j <= i
	not _rt_permit_may(t, p)
}

_rt_ok_order(i, j, _, _) if i == j

_rt_permit_may(t, p) if {
	_rt_permits(t)
	_rt_proto_may(t, p)
}

# ── RTR: protocol roots (the global protocols and every routing instance's protocols) ────────────
_rt_ri := _entries(["routing-instances", "instance"])

_rt_roots := array.concat([p | p := _at(["protocols"]); is_object(p)], [p | some ri in _rt_ri; p := _get(ri, ["protocols"]); is_object(p)])

_rt_proto(k) := [x | some r in _rt_roots; x := _get(r, [k]); is_object(x)]

_rt_uses(k) if count(_rt_proto(k)) > 0

# ── RTR: BGP (neighbor setting, else group, else global) ────────────────────────────────────────
_rt_bgp_nbrs := [[b, g, nb] | some b in _rt_proto("bgp"); some g in _entries_in(b, ["group"]); some nb in _entries_in(g, ["neighbor"])]

_rt_eff(x, k) := v if {
	v := _get(x[2], [k])
} else := v if {
	v := _get(x[1], [k])
} else := v if {
	v := _get(x[0], [k])
}

_rt_eff_items(x, k) := [_rt_str(v) | some v in _rt_as_list(_rt_eff(x, k))]

_rt_as_list(v) := v if is_array(v)

_rt_as_list(v) := [v] if not is_array(v)

_rt_ebgp(x) if _rt_eff(x, "type") == "external"

_rt_ibgp(x) if _rt_eff(x, "type") == "internal"

_rt_ebgp_nbrs := [x | some x in _rt_bgp_nbrs; _rt_ebgp(x)]

_rt_ibgp_nbrs := [x | some x in _rt_bgp_nbrs; _rt_ibgp(x)]

_rt_bgp_used if count(_rt_bgp_nbrs) > 0

# the policies a neighbor imports / exports (empty when none is applied)
_rt_pols(x, dir) := _rt_eff_items(x, dir) if _rt_eff(x, dir)

_rt_pols(x, dir) := [] if not _rt_eff(x, dir)

# ── RTR: key chains ────────────────────────────────────────────────────────────────────────────
_rt_chains := _entries(["security", "authentication-key-chains", "key-chain"])

_rt_chain_named(nm) := c if {
	some c in _rt_chains
	_name(c) == nm
}

# ── RTR: policy-options ────────────────────────────────────────────────────────────────────────
_rt_policy(nm) := p if {
	some p in _entries(["policy-options", "policy-statement"])
	_name(p) == nm
}

# terms of a policy-statement; a statement with from/then and no terms is one term
_rt_pterms(p) := ts if {
	ts := _entries_in(p, ["term"])
	count(ts) > 0
} else := [p]

_rt_prefix_items(nm) := {x |
	some pl in _entries(["policy-options", "prefix-list"])
	_name(pl) == nm
	some x in _rt_items(pl, ["prefix-list-item"])
}

_rt_reject(t) if _on_in(_rt_then(t), ["reject"])

_rt_paccept(t) if _on_in(_rt_then(t), ["accept"])

# prefixes a policy term matches by prefix-list / route-filter / source-address-filter
_rt_term_prefixes(t, k) := {x | some pl in _rt_items(_rt_from(t), [k]); some x in _rt_prefix_items(pl)} if k in {"prefix-list", "prefix-list-filter"}

_rt_term_routes(t) := {_rt_rf_addr(r) | some r in _rt_raw(_rt_from(t), ["route-filter"])}

_rt_term_sources(t) := {_rt_rf_addr(r) | some r in _rt_raw(_rt_from(t), ["source-address-filter"])}

_rt_rf_addr(r) := r.address if is_object(r)

_rt_rf_addr(r) := sprintf("%v", [r]) if not is_object(r)

# the first policy in chain pols that has a rejecting term matching prefix-list pl (or a term naming a
# list whose items include every prefix of pl)
_rt_pols_reject_list(pols, pl) if {
	some nm in pols
	some t in _rt_pterms(_rt_policy(nm))
	_rt_reject(t)
	pl in _rt_items(_rt_from(t), ["prefix-list"])
}

# a policy chain that ends by rejecting everything else (default reject), after accept terms that match
_rt_pols_default_reject(pols) if {
	nm := pols[count(pols) - 1]
	ts := _rt_pterms(_rt_policy(nm))
	last := ts[count(ts) - 1]
	_rt_nofrom(last)
	_rt_reject(last)
}

# ── RTR: ports (names and numbers) ─────────────────────────────────────────────────────────────
_rt_port_num := {"bgp": "179", "tacacs": "49", "tacacs-ds": "65", "snmp": "161", "snmptrap": "162", "ssh": "22", "ntp": "123", "syslog": "514", "msdp": "639", "telnet": "23", "http": "80", "https": "443", "ldp": "646"}

_rt_port(x) := _rt_port_num[x]

_rt_port(x) := x if not _rt_port_num[x]

_rt_term_ports(t) := {_rt_port(p) | some k in ["port", "destination-port", "source-port"]; some p in _rt_items(_rt_from(t), [k])}

# ── RTR: loopback ──────────────────────────────────────────────────────────────────────────────
_rt_lo_addrs := {split(a, "/")[0] |
	some u in _units(_rt_if("lo0"))
	some a in _rt_items(u, ["family", "inet", "address"])
}

_rt_lo_chain(fam) := _rt_chain("lo0.0", fam, "input")

_rt_obj_or_absent(o, p) if not _get(o, p)

_rt_obj_or_absent(o, p) if is_object(_get(o, p))

_rt_roots_ok if {
	is_object(_cfg)
	_rt_obj_or_absent(_cfg, ["protocols"])
	is_array(_rt_ri)
	every ri in _rt_ri {
		_rt_obj_or_absent(ri, ["protocols"])
	}
}

# protocol k is absent or an object in every protocol root
_rt_proto_typed(k) if {
	_rt_roots_ok
	every r in _rt_roots {
		_rt_obj_or_absent(r, [k])
	}
}

_rt_routing_protos := ["bgp", "ospf", "ospf3", "isis", "ldp", "rip"]

_rt_routing_used if {
	some k in _rt_routing_protos
	_rt_uses(k)
}

_rt_routing_typed if {
	every k in _rt_routing_protos {
		_rt_proto_typed(k)
	}
}

# BGP group and neighbor lists are well typed
_rt_bgp_typed if {
	_rt_proto_typed("bgp")
	every b in _rt_proto("bgp") {
		gs := _entries_in(b, ["group"])
		every g in gs {
			is_array(_entries_in(g, ["neighbor"]))
		}
	}
}

# every BGP neighbor resolves to type external or internal (else it is in neither list)
_rt_bgp_kinds_known if {
	every x in _rt_bgp_nbrs {
		_rt_eff(x, "type") in {"external", "internal"}
	}
}

# inner named lists that the absence counts read are well typed (a comprehension drops a mistyped list)
_rt_igmp_typed if {
	every k in ["igmp", "mld"] {
		_rt_proto_typed(k)
		every x in _rt_proto(k) {
			is_array(_entries_in(x, ["interface"]))
		}
	}
}

_rt_msdp_typed if {
	_rt_proto_typed("msdp")
	every m in _rt_proto("msdp") {
		is_array(_entries_in(m, ["peer"]))
		gs := _entries_in(m, ["group"])
		every g in gs {
			is_array(_entries_in(g, ["peer"]))
		}
	}
}

_rt_l2c_typed if {
	_rt_proto_typed("l2circuit")
	every x in _rt_proto("l2circuit") {
		ns := _entries_in(x, ["neighbor"])
		every nb in ns {
			is_array(_entries_in(nb, ["interface"]))
		}
	}
}

_rt_pe_or_p if _rt_pe

_rt_pe_or_p if _rt_role("p")

# ── RTR: routing-protocol authentication ───────────────────────────────────────────────────────
# OSPF / OSPFv3 interfaces that form adjacencies (passive and loopback interfaces do not)
_rt_ospf_ifs(k) := [i | some o in _rt_proto(k); some a in _entries_in(o, ["area"]); some i in _entries_in(a, ["interface"]); not _rt_passive(i)]

_rt_passive(i) if _on_in(i, ["passive"])

_rt_passive(i) if startswith(_name(i), "lo0")

_rt_ospf_auth(i) if _get(i, ["authentication", "md5"])

_rt_ospf_auth(i) if _get(i, ["authentication", "simple-password"])

_rt_ospf_auth(i) if _get(i, ["authentication", "keychain"])

_rt_ospf_auth(i) if _get(i, ["ipsec-sa"])

_rt_bgp_auth(x) if _rt_eff(x, "authentication-key")

_rt_bgp_auth(x) if _rt_eff(x, "authentication-key-chain")

# IS-IS: levels 1 and 2 each disabled or authenticated (key or key chain)
_rt_isis_lv(x, lv) := e if {
	some e in _entries_in(x, ["level"])
	_rt_str(e.name) == lv
}

_rt_isis_lv_off(x, lv) if _on_in(_rt_isis_lv(x, lv), ["disable"])

_rt_isis_lv_auth(x, lv) if _get(_rt_isis_lv(x, lv), ["authentication-key"])

_rt_isis_lv_auth(x, lv) if _get(_rt_isis_lv(x, lv), ["authentication-key-chain"])

_rt_isis_ok(x) if {
	every lv in ["1", "2"] {
		_rt_isis_lv_okk(x, lv)
	}
}

_rt_isis_lv_okk(x, lv) if _rt_isis_lv_off(x, lv)

_rt_isis_lv_okk(x, lv) if _rt_isis_lv_auth(x, lv)

# LDP: at least one session is configured and every session is authenticated
_rt_ldp_ok(x) if {
	ss := _entries_in(x, ["session"])
	count(ss) > 0
	every s in ss {
		_rt_key_or_chain(s)
	}
}

_rt_key_or_chain(s) if _get(s, ["authentication-key"])

_rt_key_or_chain(s) if _get(s, ["authentication-key-chain"])

# RIP: authenticated globally, or in every group
_rt_rip_ok(x) if {
	_get(x, ["authentication-key"])
	_str_in(x, ["authentication-type"]) != "none"
}

_rt_rip_ok(x) if {
	gs := _entries_in(x, ["group"])
	count(gs) > 0
	every g in gs {
		_get(g, ["authentication-key"])
		_str_in(g, ["authentication-type"]) != "none"
	}
}

_rt_cp_auth if {
	every x in _rt_bgp_nbrs {
		_rt_bgp_auth(x)
	}
	every k in ["ospf", "ospf3"] {
		every i in _rt_ospf_ifs(k) {
			_rt_ospf_auth(i)
		}
	}
	every x in _rt_proto("isis") {
		_rt_isis_ok(x)
	}
	every x in _rt_proto("ldp") {
		_rt_ldp_ok(x)
	}
	every x in _rt_proto("rip") {
		_rt_rip_ok(x)
	}
}

# the authentication key is never sent in clear (no simple-password / simple authentication-type)
_rt_no_clear_auth if {
	every k in ["ospf", "ospf3"] {
		every i in _rt_ospf_ifs(k) {
			not _get(i, ["authentication", "simple-password"])
		}
	}
	every x in _rt_proto("isis") {
		every e in _entries_in(x, ["level"]) {
			not _rt_simple(e)
		}
	}
	every x in _rt_proto("rip") {
		not _rt_simple(x)
		every g in _entries_in(x, ["group"]) {
			not _rt_simple(g)
		}
	}
}

_rt_simple(o) if _str_in(o, ["authentication-type"]) == "simple"

# FIPS 140-2 message authentication codes
_rt_fips_tcp_alg := {"hmac-sha-1-96", "aes-128-cmac-96"}

_rt_fips_chain(nm) if {
	c := _rt_chain_named(nm)
	ks := _entries_in(c, ["key"])
	count(ks) > 0
	every k in ks {
		regex.match(`^hmac-sha`, _str_in(k, ["algorithm"]))
	}
}

_rt_fips_sa(nm) if {
	some sa in _entries(["security", "ipsec", "security-association"])
	_name(sa) == nm
	dirs := _entries_in(sa, ["manual", "direction"])
	count(dirs) > 0
	every d in dirs {
		regex.match(`^hmac-sha`, _str_in(d, ["authentication", "algorithm"]))
	}
}

_rt_ospf_fips(i) if _rt_fips_sa(_str_in(i, ["ipsec-sa"]))

_rt_ospf_fips(i) if _rt_fips_chain(_str_in(i, ["authentication", "keychain"]))

_rt_tcp_fips(s) if {
	_str_in(s, ["authentication-algorithm"]) in _rt_fips_tcp_alg
	_rt_chain_named(_str_in(s, ["authentication-key-chain"]))
}

_rt_bgp_fips(x) if {
	_rt_eff(x, "authentication-algorithm") in _rt_fips_tcp_alg
	_rt_chain_named(_rt_eff(x, "authentication-key-chain"))
}

_rt_isis_lv_fips(x, lv) if _rt_isis_lv_off(x, lv)

_rt_isis_lv_fips(x, lv) if _rt_fips_chain(_str_in(_rt_isis_lv(x, lv), ["authentication-key-chain"]))

_rt_mac_fips if {
	every x in _rt_bgp_nbrs {
		_rt_bgp_fips(x)
	}
	every k in ["ospf", "ospf3"] {
		every i in _rt_ospf_ifs(k) {
			_rt_ospf_fips(i)
		}
	}
	every x in _rt_proto("isis") {
		every lv in ["1", "2"] {
			_rt_isis_lv_fips(x, lv)
		}
	}
	every x in _rt_proto("ldp") {
		ss := _entries_in(x, ["session"])
		count(ss) > 0
		every s in ss {
			_rt_tcp_fips(s)
		}
	}
	not _rt_uses("rip")
}

# key chains: every key's start-time parses, and consecutive keys start at most 180 days apart
_rt_ns(s) := time.parse_ns("2006-1-2.15:04:05 -0700", s)

_rt_chain_gaps_ok(c) if {
	ks := _entries_in(c, ["key"])
	count(ks) > 0
	ts := sort([_rt_ns(_str_in(k, ["start-time"])) | some k in ks])
	count(ts) == count(ks)
	every i, t in ts {
		_rt_gap_ok(ts, i, t)
	}
}

_rt_gap_ok(_, 0, _)

_rt_gap_ok(ts, i, t) if {
	is_number(i)
	i > 0
	t - ts[i - 1] <= ((180 * 86400) * 1000) * 1000000
}

_rt_key_lifetimes if {
	count(_rt_chains) > 0
	every c in _rt_chains {
		_rt_chain_gaps_ok(c)
	}
}

# ── RTR part A ─────────────────────────────────────────────────────────────────────────────────
_rt_copp if {
	pols := {p |
		some t in _rt_lo_chain("inet")
		p := _str_in(_rt_then(t), ["policer"])
		some po in _entries(["firewall", "policer"])
		_name(po) == p
		_get(po, ["if-exceeding", "bandwidth-limit"])
	}
	count(pols) >= 2
}

_rt_copp if {
	ps := _at(["system", "ddos-protection", "protocols"])
	is_object(ps)
	count(_active_keys(ps)) > 0
}

# lo0 chain: a term dropping fragmented ICMP before any term that may permit ICMP
_rt_icmp_frag_drop if {
	ts := _rt_lo_chain("inet")
	some i, t in ts
	_on_in(_rt_from(t), ["is-fragment"])
	_rt_only_from(t, {"is-fragment", "protocol"})
	_rt_proto_may(t, "icmp")
	_rt_deny(t)
	_rt_before_permit(ts, i, "icmp")
}

# lo0 chain: ICMP mask-request silently discarded before any term that may permit ICMP
_rt_mask_drop if {
	ts := _rt_lo_chain("inet")
	some i, t in ts
	"icmp" in _rt_protos(t)
	some m in _rt_items(_rt_from(t), ["icmp-type"])
	m in {"mask-request", "17"}
	_rt_only_from(t, {"protocol", "icmp-type"})
	_rt_discard(t)
	_rt_before_permit(ts, i, "icmp")
}

_rt_garp_off(n) if {
	i := _rt_if(_rt_split(n)[0])
	not _on_in(i, ["gratuitous-arp-reply"])
}

# inbound filters on interface n drop silently: no reject term (reject returns ICMP unreachable)
_rt_silent(n) if {
	every t in _rt_chain(n, "inet", "input") {
		not _get(_rt_then(t), ["reject"])
	}
	every t in _rt_chain6_or_empty(n) {
		not _get(_rt_then(t), ["reject"])
	}
}

_rt_chain6_or_empty(n) := v if {
	v := _rt_chain(n, "inet6", "input")
} else := []

_rt_no_redirects(n) if _on_in(_rt_unit(n), ["family", "inet", "no-redirects"])

_rt_no_redirects(n) if {
	_rt_unit(n)
	_on(["system", "no-redirects"])
}

_rt_unused_off(n) if _on_in(_rt_if(_rt_split(n)[0]), ["disable"])

# a service stanza is absent, or the site declares the service is used
_rt_allowed_if(svc, _) if not _set(["system", "services", svc])

_rt_allowed_if(_, k) if input.declared[k] == true

# ── RTR part B ─────────────────────────────────────────────────────────────────────────────────
_rt_fams := {f | some f in _active_keys(_get(_cfg, ["firewall", "family"]))} | {"inet"}

_rt_every_term := [t | some fam in _rt_fams; some f in _rt_all_filters(fam); some t in _entries_in(f, ["term"])]

_rt_deny_logged(t) if not _rt_deny(t)

_rt_deny_logged(t) if _rt_logs(t)

# every discard/reject term of every filter logs, and a syslog destination records facility firewall (or any)
_rt_drops_logged if {
	count(_rt_every_term) > 0
	every t in _rt_every_term {
		_rt_deny_logged(t)
	}
	_some_dest_logs("firewall")
}

# an interface with family inet6 has an inet6 inbound filter meeting the same test
_rt_has_inet6(n) if _get(_rt_unit(n), ["family", "inet6"])

_rt_v6_dd(n) if not _rt_has_inet6(n)

_rt_v6_dd(n) if _rt_default_deny(_rt_chain(n, "inet6", "input"))

_rt_ext_dd(n) if {
	_rt_default_deny(_rt_chain(n, "inet", "input"))
	_rt_v6_dd(n)
}

# source / destination addresses a filter term matches (except entries excluded)
_rt_addrs(t, k) := {_rt_str(a) | some a in _rt_raw(_rt_from(t), [k]); not _rt_except(a)}

_rt_except(a) if {
	is_object(a)
	_get(a, ["except"])
}

_rt_excepts(t, k) := {_rt_str(a) | some a in _rt_raw(_rt_from(t), [k]); _rt_except(a)}

_rt_src_set(t) := _rt_addrs(t, "source-address") | {x | some pl in _rt_items(_rt_from(t), ["source-prefix-list"]); some x in _rt_prefix_items(pl)}

_rt_bogons := {"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"}

# inbound chain on n drops every RFC 5735 / RFC 6598 bogon source before any permitting term
_rt_bogon_block(n) if {
	ts := _rt_chain(n, "inet", "input")
	covered := {b | some i, t in ts; _rt_deny(t); _rt_only_from(t, {"source-address", "source-prefix-list"}); _rt_before_permit(ts, i, "any"); some b in _rt_src_set(t); b in _rt_bogons}
	count(_rt_bogons - covered) == 0
}

# gateway inbound filter admits only the site's destinations: a deny of 0.0.0.0/0 except the site space before any
# permit, or every permitting term names destinations and the chain ends in a deny
_rt_dest_restricted(n) if {
	ts := _rt_chain(n, "inet", "input")
	some i, t in ts
	_rt_deny(t)
	_rt_only_from(t, {"destination-address"})
	"0.0.0.0/0" in _rt_addrs(t, "destination-address")
	count(_rt_excepts(t, "destination-address")) > 0
	_rt_before_permit(ts, i, "any")
}

_rt_dest_restricted(n) if {
	ts := _rt_chain(n, "inet", "input")
	_rt_ends_deny(ts)
	every t in ts {
		_rt_names_dest(t)
	}
}

_rt_names_dest(t) if _rt_deny(t)

_rt_names_dest(t) if count(_rt_addrs(t, "destination-address") - _rt_any_addrs) > 0

_rt_names_dest(t) if count(_rt_items(_rt_from(t), ["destination-prefix-list"])) > 0

# static routes toward the alternate gateway are not exported into BGP or an IGP
_rt_alt_statics := [r |
	some r in _entries(["routing-options", "static", "route"])
	some nh in _rt_items(r, ["next-hop"])
	nh in _rt_decl_list("alternate_gateway_next_hops")
]

_rt_exports := ({p | some x in _rt_bgp_nbrs; some p in _rt_pols(x, "export")} | {p | some b in _rt_proto("bgp"); some g in _entries_in(b, ["group"]); some p in _rt_items(g, ["export"])}) | {p | some k in ["bgp", "ospf", "ospf3", "isis", "rip"]; some o in _rt_proto(k); some p in _rt_items(o, ["export"])}

_rt_exports_static if {
	some nm in _rt_exports
	some t in _rt_pterms(_rt_policy(nm))
	"static" in _rt_items(_rt_from(t), ["protocol"])
	_rt_paccept(t)
}

_rt_exports_resolved if {
	every nm in _rt_exports {
		_rt_policy(nm)
	}
}

_rt_no_alt_redist if {
	is_array(input.declared.alternate_gateway_next_hops)
	count(_rt_alt_statics) == 0
}

_rt_no_alt_redist if {
	is_array(input.declared.alternate_gateway_next_hops)
	_rt_exports_resolved
	not _rt_exports_static
}

# uRPF, or an inbound (egress) filter whose permitting terms all match source addresses, ending in a deny
_rt_urpf_or_egress(n) if _get(_rt_unit(n), ["family", "inet", "rpf-check"])

_rt_urpf_or_egress(n) if {
	ts := _rt_chain(n, "inet", "input")
	_rt_ends_deny(ts)
	every t in ts {
		_rt_names_src(t)
	}
}

_rt_names_src(t) if _rt_deny(t)

_rt_names_src(t) if count(_rt_src_set(t) - _rt_any_addrs) > 0

_rt_gw_peer(x) if {
	a := _rt_str(_rt_eff(x, "peer-as"))
	some g in input.declared.gateway_provider_as
	_rt_str(g) == a
}

_rt_no_site_local if {
	every i in _ifaces {
		every u in _units(i) {
			every a in _rt_items(u, ["family", "inet6", "address"]) {
				net.cidr_contains("fec0::/10", lower(a)) == false
			}
		}
	}
}

# ── RTR part C ─────────────────────────────────────────────────────────────────────────────────
_rt_norm(n) := concat(".", _rt_split(n))

# inbound filtering on n: inet input filters configured (and inet6 where the unit runs inet6)
_rt_in_filtered(n) if {
	_rt_has_filter(n, "inet", "input")
	_rt_v6_filtered(n)
}

_rt_v6_filtered(n) if not _rt_has_inet6(n)

_rt_v6_filtered(n) if _rt_has_filter(n, "inet6", "input")

# a deny term before any permitting term in the chain whose from.<k> lists one of vals
_rt_drop_first(ts, k, vals) if {
	some i, t in ts
	_rt_deny(t)
	_rt_only_from(t, {k})
	some v in _rt_items(_rt_from(t), [k])
	v in vals
	_rt_before_permit(ts, i, "any")
}

_rt_ipopt_drop(n) if _rt_drop_first(_rt_chain(n, "inet", "input"), "ip-options", {"any"})

_rt_lldp_ok if not _set(["protocols", "lldp"])

_rt_lldp_ok if _on(["protocols", "lldp", "disable"])

_rt_lldp_ok if {
	_set(["protocols", "lldp"])
	every e in _entries(["protocols", "lldp", "interface"]) {
		_rt_lldp_if_ok(e)
	}
}

_rt_lldp_if_ok(e) if _on_in(e, ["disable"])

_rt_lldp_if_ok(e) if {
	_name(e) != "all"
	not _rt_ext_phys(_name(e))
}

_rt_ext_phys(p) if {
	some n in _rt_decl_list("external_interfaces")
	_rt_split(n)[0] == p
}

_rt_proxy_arp(n) if _get(_rt_unit(n), ["proxy-arp"])

_rt_no_proxy_arp(n) if {
	_rt_unit(n)
	not _rt_proxy_arp(n)
}

# outbound filter on n discards/rejects TACACS+, SNMP and SNMP trap before any permit
_rt_mgmt_blocked(n) if {
	ts := _rt_chain(n, "inet", "output")
	blocked := {p | some i, t in ts; _rt_deny(t); _rt_before_permit(ts, i, "any"); some p in _rt_term_ports(t)}
	count({"49", "161", "162"} - blocked) == 0
}

_rt_ra_on(n) if {
	some r in _rt_proto("router-advertisement")
	some e in _entries_in(r, ["interface"])
	_rt_norm(_name(e)) == _rt_norm(n)
}

# IPv6 extension headers dropped by the external inet6 inbound filter before any permit
_rt_v6_hdrs(n, _) if {
	_rt_unit(n)
	not _rt_has_inet6(n)
}

_rt_v6_hdrs(n, hdrs) if {
	_rt_has_inet6(n)
	ts := _rt_chain(n, "inet6", "input")
	every h in hdrs {
		_rt_v6_hdr_drop(ts, h)
	}
}

_rt_v6_hdr_drop(ts, h) if _rt_drop_first(ts, "next-header", _rt_hdr_names[h])

_rt_v6_hdr_drop(ts, h) if _rt_drop_first(ts, "extension-header", _rt_hdr_names[h])

_rt_hdr_names := {"routing": {"routing", "43"}, "hop-by-hop": {"hop-by-hop", "0"}, "dstopts": {"dstopts", "60"}}

# ── RTR part D ─────────────────────────────────────────────────────────────────────────────────
# a tunnel-mode IPsec SA that a firewall filter term sends management traffic (TACACS+/SNMP/NetFlow/syslog) into
_rt_tunnel_sa(nm) if {
	some sa in _entries(["security", "ipsec", "security-association"])
	_name(sa) == nm
	_str_in(sa, ["mode"]) == "tunnel"
}

_rt_mgmt_ports := {"22", "49", "65", "161", "162", "123", "514", "830", "1812", "1813", "2055", "9995", "9996"}

_rt_ipsec_mgmt if {
	some t in _rt_every_term
	_rt_tunnel_sa(_str_in(_rt_then(t), ["ipsec-sa"]))
	some p in _rt_term_ports(t)
	p in _rt_mgmt_ports
}

# the routing instance that holds interface n
_rt_ri_of(n) := ri if {
	some ri in _rt_ri
	some e in _entries_in(ri, ["interface"])
	_rt_norm(_name(e)) == _rt_norm(n)
}

_rt_igps := ["ospf", "ospf3", "isis", "rip"]

_rt_global_igp_if(n) if {
	some k in ["ospf", "ospf3"]
	some a in _entries(["protocols", k, "area"])
	some e in _entries_in(a, ["interface"])
	_rt_norm(_name(e)) == _rt_norm(n)
}

_rt_global_igp_if(n) if {
	some k in ["isis", "rip"]
	some e in _entries(["protocols", k, "interface"])
	_rt_norm(_name(e)) == _rt_norm(n)
}

# OOBM interface n is in a vrf/virtual-router instance running its own IGP, and not in the global IGP
_rt_oobm_separate(n) if {
	ri := _rt_ri_of(n)
	_str_in(ri, ["instance-type"]) in {"vrf", "virtual-router"}
	some k in _rt_igps
	_get(ri, ["protocols", k])
	not _rt_global_igp_if(n)
}

_rt_oobm_ris := {_name(_rt_ri_of(n)) | some n in _rt_decl_list("oobm_interfaces")}

# no rib-group, instance-import or instance-export joins an OOBM instance's tables with another table
_rt_rib_groups := array.concat(_entries(["routing-options", "rib-groups"]), [g | some ri in _rt_ri; some g in _entries_in(ri, ["routing-options", "rib-groups"])])

_rt_leaks if {
	some g in _rt_rib_groups
	tabs := _rt_items(g, ["import-rib"])
	some r in _rt_oobm_ris
	some t1 in tabs
	startswith(t1, concat("", [r, "."]))
	some t2 in tabs
	not startswith(t2, concat("", [r, "."]))
}

_rt_leaks if {
	some ri in _rt_ri
	_name(ri) in _rt_oobm_ris
	some k in ["instance-import", "instance-export", "auto-export"]
	_get(ri, ["routing-options", k])
}

_rt_no_leak if {
	count(_rt_oobm_ris) == count(_rt_decl_list("oobm_interfaces"))
	not _rt_leaks
}

# lo0 admits only the OOBM network / NOC: a deny of 0.0.0.0/0 except listed sources before any permit, or every
# permitting term names its sources and the chain ends in a deny
_rt_lo_src_restricted if {
	ts := _rt_lo_chain("inet")
	some i, t in ts
	_rt_deny(t)
	"0.0.0.0/0" in _rt_addrs(t, "source-address")
	count(_rt_excepts(t, "source-address")) > 0
	count(_rt_items(_rt_from(t), ["protocol"])) == 0
	_rt_before_permit(ts, i, "any")
}

_rt_lo_src_restricted if {
	ts := _rt_lo_chain("inet")
	_rt_ends_deny(ts)
	every t in ts {
		_rt_names_src(t)
	}
}

# a management-interface filter: ends in a deny and permits only ICMP or management ports
_rt_mgmt_only(ts) if {
	_rt_ends_deny(ts)
	every t in ts {
		_rt_mgmt_term(t)
	}
}

_rt_mgmt_term(t) if _rt_deny(t)

_rt_mgmt_term(t) if {
	_rt_protos(t) == {"icmp"}
	count(_rt_term_ports(t)) == 0
}

_rt_mgmt_term(t) if {
	ps := _rt_term_ports(t)
	count(ps) > 0
	count(ps - _rt_mgmt_ports) == 0
}

_rt_oobm_filtered(n) if {
	_rt_mgmt_only(_rt_chain(n, "inet", "input"))
	_rt_mgmt_only(_rt_chain(n, "inet", "output"))
}

_rt_true_oobm if {
	input.declared.true_oobm == true
	count(_rt_decl_list("oobm_interfaces")) > 0
	every n in _rt_decl_list("oobm_interfaces") {
		regex.match(`^(fxp0|em0|me0|em1)(\.|$)`, n)
	}
}

# ── RTR part E: BGP ────────────────────────────────────────────────────────────────────────────
# interfaces whose inet/inet6 subnet holds the neighbor address
_rt_conn_ifs(ip) := [concat(".", [_name(i), _name(u)]) |
	some i in _ifaces
	some u in _units(i)
	some fam in ["inet", "inet6"]
	some a in _rt_items(u, ["family", fam, "address"])
	net.cidr_contains(a, ip) == true
]

# GTSM: the connecting interface's inbound chain drops BGP with TTL other than 255 before any TCP permit
_rt_gtsm_if(n) if {
	ts := _rt_chain(n, "inet", "input")
	some i, t in ts
	_rt_deny(t)
	"179" in _rt_term_ports(t)
	"255" in _rt_items(_rt_from(t), ["ttl-except"])
	_rt_before_permit(ts, i, "tcp")
}

_rt_gtsm(x) if {
	ifs := _rt_conn_ifs(_name(x[2]))
	count(ifs) > 0
	every n in ifs {
		_rt_gtsm_if(n)
	}
}

# distinct authentication per peer AS: a key chain is not shared across peer ASes
_rt_chain_as := {[c, a] | some x in _rt_ebgp_nbrs; c := _rt_eff(x, "authentication-key-chain"); a := _rt_str(_rt_eff(x, "peer-as"))}

_rt_chain_shared if {
	some p in _rt_chain_as
	some q in _rt_chain_as
	p[0] == q[0]
	p[1] != q[1]
}

# prefixes a policy term matches: prefix-list items and route-filter addresses
_rt_pterm_prefixes(t) := {x | some pl in _rt_items(_rt_from(t), ["prefix-list"]); some x in _rt_prefix_items(pl)} | _rt_term_routes(t)

_rt_chain_terms(pols) := [t | some nm in pols; some t in _rt_pterms(_rt_policy(nm))]

_rt_pols_resolved(pols) if {
	every nm in pols {
		_rt_policy(nm)
	}
}

# some rejecting term in the policy chain covers every prefix of want
_rt_rejects_all(pols, want) if {
	_rt_pols_resolved(pols)
	covered := {p | some t in _rt_chain_terms(pols); _rt_reject(t); some p in _rt_pterm_prefixes(t)}
	count(want - covered) == 0
}

# ... and those rejecting terms come before any accepting term
_rt_rejects_first(pols, want) if {
	_rt_rejects_all(pols, want)
	ts := _rt_chain_terms(pols)
	covered := {p | some i, t in ts; _rt_reject(t); every j, u in ts { _rt_pacc_after(i, j, u) }; some p in _rt_pterm_prefixes(t)}
	count(want - covered) == 0
}

_rt_pacc_after(i, j, _) if j >= i

_rt_pacc_after(i, j, u) if {
	j < i
	not _rt_paccept(u)
}

# a policy in the chain accepts listed prefixes (prefix-list / route-filter / as-path k) and ends rejecting all else
_rt_allow_list_pol(pols, k) if {
	_rt_pols_resolved(pols)
	some nm in pols
	p := _rt_policy(nm)
	some t in _rt_pterms(p)
	_rt_paccept(t)
	count(_rt_items(_rt_from(t), [k])) > 0
	_rt_pols_default_reject([nm])
}

_rt_ce_nbrs := [x | some x in _rt_ebgp_nbrs; _name(x[2]) in {_rt_str(c) | some c in _rt_decl_list("ce_bgp_neighbors")}]

_rt_ce_declared_ok if {
	is_array(input.declared.ce_bgp_neighbors)
	count(_rt_ce_nbrs) == count(input.declared.ce_bgp_neighbors)
}

# prefix limit on every unicast family the neighbor runs (inet when no family stanza)
_rt_plim_ok(x) if {
	fam := _rt_eff(x, "family")
	is_object(fam)
	fs := [f | some f in ["inet", "inet6"]; _get(fam, [f])]
	count(fs) > 0
	every f in fs {
		_rt_plim(fam[f])
	}
}

_rt_plim(f) if {
	some k in ["prefix-limit", "accepted-prefix-limit"]
	_n_in(f, ["unicast", k, "maximum"]) > 0
}

# a route-filter rejecting prefixes longer than /24 (prefix-length-range /N-/32 with N <= 25)
_rt_long_reject(pols) if {
	_rt_pols_resolved(pols)
	some t in _rt_chain_terms(pols)
	some r in _rt_raw(_rt_from(t), ["route-filter"])
	_rt_rf_addr(r) == "0.0.0.0/0"
	rng := regex.find_all_string_submatch_n(`^/([0-9]+)-/32$`, _str_in(r, ["prefix-length-range"]), 1)
	to_number(rng[0][1]) <= 25
	_rt_rf_rejects(t, r)
}

_rt_eff_on(x, k) if _flagval(_rt_eff(x, k))

_rt_rf_rejects(t, _) if _rt_reject(t)

_rt_rf_rejects(_, r) if _on_in(r, ["reject"])

# ── RTR part F: MPLS / PE ──────────────────────────────────────────────────────────────────────
_rt_ldp_lo if {
	count(_rt_lo_addrs) > 0
	_rt_rid_ok
	every x in _rt_proto("ldp") {
		_rt_ldp_transport_ok(x)
	}
}

_rt_rid_ok if not _at(["routing-options", "router-id"])

_rt_rid_ok if _str(["routing-options", "router-id"]) in _rt_lo_addrs

_rt_ldp_transport_ok(x) if not _get(x, ["transport-address"])

# transport-address is {"router-id": [null]}, {"interface": [null]} or {"address": ...} in display json, the word or the
# address itself in the simplified form
_rt_ldp_transport_ok(x) if _str_in(x, ["transport-address"]) in ({"router-id"} | _rt_lo_addrs)

_rt_ldp_transport_ok(x) if {
	not _get(x, ["transport-address", "interface"])
	_str_in(x, ["transport-address", "address"]) in _rt_lo_addrs
}

_rt_ldp_transport_ok(x) if {
	not _get(x, ["transport-address", "interface"])
	_on_in(x, ["transport-address", "router-id"])
}

_rt_ldp_ifs := {_rt_norm(_name(e)) | some x in _rt_proto("ldp"); some e in _entries_in(x, ["interface"])}

_rt_igp_ldp_ifs := array.concat(
	[i | some o in _rt_proto("ospf"); some a in _entries_in(o, ["area"]); some i in _entries_in(a, ["interface"])],
	[i | some o in _rt_proto("isis"); some i in _entries_in(o, ["interface"])],
)

_rt_ldp_sync if {
	every i in _rt_igp_ldp_ifs {
		_rt_sync_if(i)
	}
}

_rt_sync_if(i) if not _rt_norm(_name(i)) in _rt_ldp_ifs

_rt_sync_if(i) if _get(i, ["ldp-synchronization"])

_rt_rsvp_rr if {
	every x in _rt_proto("rsvp") {
		every e in _entries_in(x, ["interface"]) {
			_on_in(e, ["aggregate"])
			_on_in(e, ["reliable"])
		}
	}
}

_rt_mpls_no_ttl if {
	every x in _rt_proto("mpls") {
		_on_in(x, ["no-propagate-ttl"])
	}
}

# ── PE scope: the declared role, or VPN instances in the configuration ───────────────────────────
# every routing instance except the forwarding / no-forwarding types (an unknown or absent type is in scope)
_rt_vpn_ris := [ri | some ri in _rt_ri; not _rt_fwd_instance(ri)]

_rt_fwd_instance(ri) if _str_in(ri, ["instance-type"]) in {"forwarding", "no-forwarding"}

_rt_pe if _rt_role("pe")

_rt_pe if count(_rt_vpn_ris) > 0

_rt_pe if _rt_uses("l2circuit")

_rt_plan := p if {
	p := input.declared.vrf_plan
	is_object(p)
}

_rt_plan_covers if {
	every ri in _rt_vpn_ris {
		is_object(_rt_plan[_name(ri)])
	}
	every k, _ in _rt_plan {
		some ri in _rt_vpn_ris
		_name(ri) == k
	}
}

_rt_ri_ifs(ri) := {_rt_norm(_name(e)) | some e in _entries_in(ri, ["interface"])}

_rt_plan_ifs(k) := {_rt_norm(n) | some n in _rt_plan[k].interfaces}

_rt_vrf_bound if {
	_rt_plan_covers
	every ri in _rt_vpn_ris {
		is_array(_rt_plan[_name(ri)].interfaces)
		_rt_ri_ifs(ri) == _rt_plan_ifs(_name(ri))
		count(_rt_ri_ifs(ri)) > 0
	}
}

_rt_rt_ok(ri) if _str_in(ri, ["vrf-target", "community"]) == _rt_plan[_name(ri)].route_target

_rt_rt_ok(ri) if {
	_str_in(ri, ["vrf-target", "import"]) == _rt_plan[_name(ri)].route_target
	_str_in(ri, ["vrf-target", "export"]) == _rt_plan[_name(ri)].route_target
}

_rt_rd_ok(ri) if _rt_str(_get(ri, ["route-distinguisher", "rd-type"])) == _rt_plan[_name(ri)].route_distinguisher

_rt_vpls_ris := [ri | some ri in _rt_vpn_ris; _str_in(ri, ["instance-type"]) == "vpls"]

_rt_vpls_id_ok(ri) if _rt_str(_get(ri, ["protocols", "vpls", "vpls-id"])) == _rt_str(_rt_plan[_name(ri)].vpls_id)

# ── VPWS / L2VPN ───────────────────────────────────────────────────────────────────────────────
_rt_l2c := [[nb, e] | some x in _rt_proto("l2circuit"); some nb in _entries_in(x, ["neighbor"]); some e in _entries_in(nb, ["interface"])]

_rt_l2c_plan := p if {
	p := input.declared.l2circuit_plan
	is_object(p)
}

_rt_vc_ok if {
	every c in _rt_l2c {
		pl := _rt_l2c_plan[_rt_norm(_name(c[1]))]
		_name(c[0]) == pl.neighbor
		_rt_str(_get(c[1], ["virtual-circuit-id"])) == _rt_str(pl.vc_id)
	}
	every k, _ in _rt_l2c_plan {
		some c in _rt_l2c
		_rt_norm(_name(c[1])) == _rt_norm(k)
	}
}

# targeted LDP peers (l2circuit neighbors, LDP-signalled VPLS neighbors) have FIPS-authenticated LDP sessions
_rt_tldp_peers := {_name(c[0]) | some c in _rt_l2c} | {_rt_str(n) | some ri in _rt_vpls_ris; some n in _rt_items(ri, ["protocols", "vpls", "neighbor"])}

_rt_tldp_auth if {
	every p in _rt_tldp_peers {
		some x in _rt_proto("ldp")
		some s in _entries_in(x, ["session"])
		_name(s) == p
		_rt_tcp_fips(s)
	}
}

# ── VPLS ───────────────────────────────────────────────────────────────────────────────────────
_rt_policer_ok(nm) if {
	some po in _entries(["firewall", "policer"])
	_name(po) == nm
	_get(po, ["if-exceeding", "bandwidth-limit"])
}

_rt_storm(ri) if {
	f := _rt_filter("vpls", _str_in(ri, ["forwarding-options", "family", "vpls", "flood", "input"]))
	every tt in ["broadcast", "multicast", "unknown-unicast"] {
		some t in _entries_in(f, ["term"])
		tt in _rt_items(_rt_from(t), ["traffic-type"])
		_rt_policer_ok(_str_in(_rt_then(t), ["policer"]))
	}
}

_rt_mac_limit(ri) if _n_in(ri, ["protocols", "vpls", "mac-table-size", "limit"]) > 0

_rt_mac_limit(ri) if _n_in(ri, ["protocols", "vpls", "mac-table-size"]) > 0

# ── CE-facing ──────────────────────────────────────────────────────────────────────────────────
_rt_core_blocked(n) if {
	ts := _rt_chain(n, "inet", "input")
	want := {p | some p in _rt_decl_list("core_prefixes")}
	count(want) > 0
	got := {p | some i, t in ts; _rt_deny(t); _rt_logs(t); _rt_only_from(t, {"destination-address", "destination-prefix-list", "protocol-except"}); _rt_before_permit(ts, i, "any"); some p in _rt_dst_set(t)}
	count(want - got) == 0
}

_rt_dst_set(t) := _rt_addrs(t, "destination-address") | {x | some pl in _rt_items(_rt_from(t), ["destination-prefix-list"]); some x in _rt_prefix_items(pl)}

# mode loose is {"loose": [null]} in display json, the word in the simplified form; rpf-check without it is strict mode
_rt_loose(n) if _str_in(_rt_unit(n), ["family", "inet", "rpf-check", "mode"]) == "loose"

_rt_loose(n) if _on_in(_rt_unit(n), ["family", "inet", "rpf-check", "mode", "loose"])

# ── RTR part F: QoS ────────────────────────────────────────────────────────────────────────────
# class-of-service entries covering physical interface p (by name, or "all")
_rt_cos_for(p) := [c | some c in _cos_interfaces; _name(c) in {p, "all"}]

_rt_ba_on(p) if {
	some c in _rt_cos_for(p)
	some u in _entries_in(c, ["unit"])
	some k in ["dscp", "dscp-ipv6", "exp", "inet-precedence", "ieee-802.1"]
	_get(u, ["classifiers", k])
}

# a BA classifier on every configured interface with a unit (loopback and management ports excepted)
_rt_ba_all if {
	ps := [_name(i) | some i in _ifaces; count(_units(i)) > 0; not regex.match(`^(lo0|fxp0|em0|me0)$`, _name(i))]
	count(ps) > 0
	every p in ps {
		_rt_ba_on(p)
	}
}

_rt_cs1_class if {
	some c in array.concat(_entries(["class-of-service", "forwarding-classes", "class"]), _entries(["class-of-service", "forwarding-classes", "queue"]))
	_name(c) == "CS1"
}

_rt_cs1_codes := {"001000", "cs1"}

_rt_cs1_in(kind, nm) if {
	some cl in _entries(["class-of-service", kind, "dscp"])
	_name(cl) == nm
	some fc in _entries_in(cl, ["forwarding-class"])
	_name(fc) == "CS1"
	some lp in _entries_in(fc, ["loss-priority"])
	some cp in array.concat(_rt_items(lp, ["code-points"]), _rt_items(lp, ["code-point"]))
	cp in _rt_cs1_codes
}

_rt_cs1_ba := {_name(cl) | some cl in _entries(["class-of-service", "classifiers", "dscp"]); _rt_cs1_in("classifiers", _name(cl))}

_rt_cs1_rw := {_name(cl) | some cl in _entries(["class-of-service", "rewrite-rules", "dscp"]); _rt_cs1_in("rewrite-rules", _name(cl))}

_rt_cs1_maps := {_name(m) |
	some m in _entries(["class-of-service", "scheduler-maps"])
	some fc in _entries_in(m, ["forwarding-class"])
	_name(fc) == "CS1"
	some s in _entries(["class-of-service", "schedulers"])
	_name(s) == _str_in(fc, ["scheduler"])
}

_rt_mf_cs1 if {
	some t in _rt_every_term
	some d in _rt_items(_rt_from(t), ["dscp"])
	d in _rt_cs1_codes
	_str_in(_rt_then(t), ["forwarding-class"]) == "CS1"
}

# CS1 BA classifier applied to every interface (P router)
_rt_ba_cs1_all if {
	ps := [_name(i) | some i in _ifaces; count(_units(i)) > 0; not regex.match(`^(lo0|fxp0|em0|me0)$`, _name(i))]
	count(ps) > 0
	every p in ps {
		some c in _rt_cos_for(p)
		some u in _entries_in(c, ["unit"])
		some e in _entries_in(u, ["classifiers", "dscp"])
		_str_in(e, ["name"]) in _rt_cs1_ba
	}
}

# PE: scheduler map, rewrite rule and BA classifier (CS1) on every declared core-facing interface
_rt_core_qos(n) if {
	some c in _rt_cos_for(_rt_split(n)[0])
	_str_in(c, ["scheduler-map"]) in _rt_cs1_maps
	some u in _entries_in(c, ["unit"])
	_name(u) in {_rt_split(n)[1], "*"}
	some a in _rt_items(u, ["classifiers", "dscp"])
	a in _rt_cs1_ba
	some b in _rt_items(u, ["rewrite-rules", "dscp"])
	b in _rt_cs1_rw
}

_rt_scavenger_pe if {
	_rt_cs1_class
	_rt_mf_cs1
	count(_rt_decl_list("core_facing_interfaces")) > 0
	every n in _rt_decl_list("core_facing_interfaces") {
		_rt_core_qos(n)
	}
}

_rt_scavenger_p if {
	_rt_cs1_class
	_rt_ba_cs1_all
}

# ── RTR part G: multicast ──────────────────────────────────────────────────────────────────────
_rt_pim_ifs := [e | some p in _rt_proto("pim"); some e in _entries_in(p, ["interface"]); not _on_in(e, ["disable"])]

_rt_pim_if_ok(e) if {
	_name(e) != "all"
	some n in _rt_decl_list("multicast_interfaces")
	_rt_norm(n) == _rt_norm(_name(e))
}

_rt_pim_nbr_pol(e) if {
	pols := _rt_items(e, ["neighbor-policy"])
	count(pols) > 0
	every nm in pols {
		_rt_policy(nm)
	}
}

_rt_admin_scope if {
	some s in _entries(["routing-options", "multicast", "scope"])
	"239.0.0.0/8" in _rt_items(s, ["prefix"])
	count(_rt_items(s, ["interface"])) > 0
}

_rt_rp if {
	some p in _rt_proto("pim")
	_get(p, ["rp", "local"])
}

_rt_rp_any if _rt_rp

_rt_rp_any if {
	some p in _rt_proto("pim")
	_get(p, ["rp", "static"])
}

# a policy has a rejecting term matching k (route-filter = groups, source-address-filter = sources)
_rt_pol_rejects_k(nm, k) if {
	some t in _rt_pterms(_rt_policy(nm))
	_rt_reject(t)
	count(_rt_raw(_rt_from(t), [k])) > 0
}

# ... or accepts only matches of k and rejects everything else
_rt_pol_allows_only_k(nm, k) if {
	some t in _rt_pterms(_rt_policy(nm))
	_rt_paccept(t)
	count(_rt_raw(_rt_from(t), [k])) > 0
	_rt_pols_default_reject([nm])
}

_rt_pol_filters_k(nm, k) if _rt_pol_rejects_k(nm, k)

_rt_pol_filters_k(nm, k) if _rt_pol_allows_only_k(nm, k)

_rt_rp_register_ok if {
	every p in _rt_proto("pim") {
		_rt_rp_register_one(p)
	}
}

_rt_rp_register_one(p) if not _get(p, ["rp", "local"])

_rt_rp_register_one(p) if {
	pols := _rt_items(p, ["rp", "rp-register-policy"])
	count(pols) > 0
	some nm in pols
	_rt_pol_rejects_k(nm, "route-filter")
	_rt_pol_rejects_k(nm, "source-address-filter")
}

_rt_rp_join_one(p) if not _get(p, ["rp", "local"])

_rt_rp_join_one(p) if {
	some nm in _rt_items(p, ["import"])
	_rt_pol_filters_k(nm, "route-filter")
}

_rt_rp_limit_one(p) if not _get(p, ["rp", "local"])

_rt_rp_limit_one(p) if _n_in(p, ["rp", "register-limit", "maximum"]) > 0

_rt_igmp_ifs := [e | some k in ["igmp", "mld"]; some x in _rt_proto(k); some e in _entries_in(x, ["interface"]); not _on_in(e, ["disable"])]

_rt_igmp_filters(k) if {
	every e in _rt_igmp_ifs {
		some nm in _rt_items(e, ["group-policy"])
		_rt_pol_filters_k(nm, k)
	}
}

_rt_spt_inf(p) if {
	some nm in _rt_items(p, ["spt-threshold", "infinity"])
	some t in _rt_pterms(_rt_policy(nm))
	_rt_paccept(t)
	count(_rt_raw(_rt_from(t), ["route-filter"])) + count(_rt_raw(_rt_from(t), ["source-address-filter"])) > 0
}

# ── MSDP (peer setting, else group, else msdp) ─────────────────────────────────────────────────
_rt_msdp_peers := array.concat(
	[[m, {}, p] | some m in _rt_proto("msdp"); some p in _entries_in(m, ["peer"])],
	[[m, g, p] | some m in _rt_proto("msdp"); some g in _entries_in(m, ["group"]); some p in _entries_in(g, ["peer"])],
)

_rt_msdp_addrs := {concat("", [_name(x[2]), "/32"]) | some x in _rt_msdp_peers}

# lo0: MSDP (TCP 639) from anything but the peers is dropped before any TCP permit
_rt_msdp_lo if {
	ts := _rt_lo_chain("inet")
	some i, t in ts
	_rt_deny(t)
	_rt_only_from(t, {"source-address", "protocol", "port", "destination-port"})
	"639" in _rt_term_ports(t)
	"0.0.0.0/0" in _rt_addrs(t, "source-address")
	count(_rt_msdp_addrs - _rt_excepts(t, "source-address")) == 0
	_rt_before_permit(ts, i, "tcp")
}

# ... or every term that may permit MSDP names only peer sources, and the chain ends in a deny
_rt_msdp_lo if {
	ts := _rt_lo_chain("inet")
	_rt_ends_deny(ts)
	every t in ts {
		_rt_msdp_term_ok(t)
	}
}

_rt_msdp_term_ok(t) if not _rt_permit_may(t, "tcp")

_rt_msdp_term_ok(t) if {
	ps := _rt_term_ports(t)
	count(ps) > 0
	not "639" in ps
}

_rt_msdp_term_ok(t) if {
	srcs := _rt_src_set(t)
	count(srcs) > 0
	count(srcs - _rt_msdp_addrs) == 0
}

_rt_msdp_sa(x, dir) if {
	some nm in _rt_eff_items(x, dir)
	_rt_pol_rejects_k(nm, "route-filter")
	_rt_pol_rejects_k(nm, "source-address-filter")
}

# JUNI-RT-000010 | V-217011 | CAT II | machine+attestation
# reads: internal interfaces' inet input filters, firewall filters
missing_r_juni_rt_000010 := [concat(".", p) | some p in [["config"], ["declared", "internal_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000010 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000010 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface"})

r_juni_rt_000010 if {
	count(missing_r_juni_rt_000010) == 0
	_full
	count(_rt_decl_list("internal_interfaces")) > 0
	every n in _rt_decl_list("internal_interfaces") {
		_rt_default_deny(_rt_chain(n, "inet", "input"))
	}
	input.attest.flow_control_policy_enforced == true
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000010) == 0
}

default na_r_juni_rt_000010 := false

na_r_juni_rt_000010 if {
	_rt_backbone
}

status_r_juni_rt_000010 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000010

else := "Not_a_Finding" if r_juni_rt_000010

else := "Open"

detail_r_juni_rt_000010 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000010", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000010: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000010

else := "JUNI-RT-000010: Not_a_Finding" if r_juni_rt_000010

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000010", concat(", ", missing_r_juni_rt_000010)]) if count(missing_r_juni_rt_000010) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000010", concat(", ", sort([g | some g in groups_r_juni_rt_000010]))]) if count(groups_r_juni_rt_000010) > 0

else := "JUNI-RT-000010: check failed — every declared internal interface must have an inbound inet filter with match conditions ending in a deny; and input.attest.flow_control_policy_enforced must be true (the filters implement the organization-defined information flow control policy)"

finding_r_juni_rt_000010 := {
	"vuln_id": "V-217011",
	"stig_id": "JUNI-RT-000010",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to enforce approved authorizations for controlling the flow of information within the network based on organization-defined information flow control policies.",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000010,
	"detail": detail_r_juni_rt_000010,
}

# JUNI-RT-000020 | V-217012 | CAT II | machine
# reads: protocols.{bgp,ospf,ospf3,isis,ldp,rip}, routing-instances.instance[].protocols
missing_r_juni_rt_000020 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000020 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000020 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000020 if {
	count(missing_r_juni_rt_000020) == 0
	_full
	_rt_cp_auth
	_rt_routing_used
	count(groups_r_juni_rt_000020) == 0
}

default fna_r_juni_rt_000020 := false

fna_r_juni_rt_000020 if {
	_na_evidence
	_rt_roots_ok
	_rt_routing_typed
	not _rt_routing_used
	count(groups_r_juni_rt_000020) == 0
}

status_r_juni_rt_000020 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000020

else := "Not_a_Finding" if r_juni_rt_000020

else := "Open"

detail_r_juni_rt_000020 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000020", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000020: Not_Applicable — routing protocol (BGP, OSPF, OSPFv3, IS-IS, LDP, RIP) not configured: requirement not applicable" if fna_r_juni_rt_000020

else := "JUNI-RT-000020: Not_a_Finding" if r_juni_rt_000020

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000020", concat(", ", missing_r_juni_rt_000020)]) if count(missing_r_juni_rt_000020) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000020", concat(", ", sort([g | some g in groups_r_juni_rt_000020]))]) if count(groups_r_juni_rt_000020) > 0

else := "JUNI-RT-000020: check failed — every routing protocol in use must authenticate: BGP neighbors, OSPF/OSPFv3 non-passive interfaces, IS-IS levels (or level disabled), LDP sessions (at least one), RIP"

finding_r_juni_rt_000020 := {
	"vuln_id": "V-217012",
	"stig_id": "JUNI-RT-000020",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to implement message authentication for all control plane protocols.",
	"check_type": "machine",
	"status": status_r_juni_rt_000020,
	"detail": detail_r_juni_rt_000020,
}

# JUNI-RT-000030 | V-217013 | CAT II | machine+attestation
# reads: security.authentication-key-chains.key-chain[].key[].start-time
missing_r_juni_rt_000030 := [concat(".", p) | some p in [["config"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000030 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000030 := _hidden_in_groups({"security/authentication-key-chains/key-chain"})

r_juni_rt_000030 if {
	count(missing_r_juni_rt_000030) == 0
	_full
	_rt_key_lifetimes
	input.attest.routing_keys_replaced_within_180_days == true
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000030) == 0
}

default na_r_juni_rt_000030 := false

na_r_juni_rt_000030 if {
	_rt_backbone
}

status_r_juni_rt_000030 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000030

else := "Not_a_Finding" if r_juni_rt_000030

else := "Open"

detail_r_juni_rt_000030 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000030", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000030: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000030

else := "JUNI-RT-000030: Not_a_Finding" if r_juni_rt_000030

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000030", concat(", ", missing_r_juni_rt_000030)]) if count(missing_r_juni_rt_000030) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000030", concat(", ", sort([g | some g in groups_r_juni_rt_000030]))]) if count(groups_r_juni_rt_000030) > 0

else := "JUNI-RT-000030: check failed — every key chain's key start-times must parse and be at most 180 days apart; and input.attest.routing_keys_replaced_within_180_days must be true (the newest key of each chain and every key outside a chain is replaced within 180 days)"

finding_r_juni_rt_000030 := {
	"vuln_id": "V-217013",
	"stig_id": "JUNI-RT-000030",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to use keys with a duration not exceeding 180 days for authenticating routing protocol messages.",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000030,
	"detail": detail_r_juni_rt_000030,
}

# JUNI-RT-000040 | V-217014 | CAT II | machine
# reads: protocols.{ospf,ospf3}.area[].interface[].authentication, isis.level[], rip
missing_r_juni_rt_000040 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000040 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000040 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000040 if {
	count(missing_r_juni_rt_000040) == 0
	_full
	_rt_cp_auth
	_rt_no_clear_auth
	_rt_routing_used
	count(groups_r_juni_rt_000040) == 0
}

default fna_r_juni_rt_000040 := false

fna_r_juni_rt_000040 if {
	_na_evidence
	_rt_roots_ok
	_rt_routing_typed
	not _rt_routing_used
	count(groups_r_juni_rt_000040) == 0
}

status_r_juni_rt_000040 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000040

else := "Not_a_Finding" if r_juni_rt_000040

else := "Open"

detail_r_juni_rt_000040 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000040", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000040: Not_Applicable — routing protocol (BGP, OSPF, OSPFv3, IS-IS, LDP, RIP) not configured: requirement not applicable" if fna_r_juni_rt_000040

else := "JUNI-RT-000040: Not_a_Finding" if r_juni_rt_000040

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000040", concat(", ", missing_r_juni_rt_000040)]) if count(missing_r_juni_rt_000040) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000040", concat(", ", sort([g | some g in groups_r_juni_rt_000040]))]) if count(groups_r_juni_rt_000040) > 0

else := "JUNI-RT-000040: check failed — every routing protocol in use must authenticate with a hashed key: no OSPF simple-password, no IS-IS or RIP authentication-type simple"

finding_r_juni_rt_000040 := {
	"vuln_id": "V-217014",
	"stig_id": "JUNI-RT-000040",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to use encryption for routing protocol authentication.",
	"check_type": "machine",
	"status": status_r_juni_rt_000040,
	"detail": detail_r_juni_rt_000040,
}

# JUNI-RT-000050 | V-217015 | CAT II | machine
# reads: protocols bgp/ldp authentication-*, isis.level[], ospf ipsec-sa, security.ipsec, key chains
missing_r_juni_rt_000050 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000050 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000050 := _hidden_in_groups({"protocols", "routing-instances/instance", "security/authentication-key-chains/key-chain", "security/ipsec/security-association"})

r_juni_rt_000050 if {
	count(missing_r_juni_rt_000050) == 0
	_full
	_rt_mac_fips
	_rt_routing_used
	count(groups_r_juni_rt_000050) == 0
}

default fna_r_juni_rt_000050 := false

fna_r_juni_rt_000050 if {
	_na_evidence
	_rt_roots_ok
	_rt_routing_typed
	not _rt_routing_used
	count(groups_r_juni_rt_000050) == 0
}

status_r_juni_rt_000050 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000050

else := "Not_a_Finding" if r_juni_rt_000050

else := "Open"

detail_r_juni_rt_000050 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000050", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000050: Not_Applicable — routing protocol (BGP, OSPF, OSPFv3, IS-IS, LDP, RIP) not configured: requirement not applicable" if fna_r_juni_rt_000050

else := "JUNI-RT-000050: Not_a_Finding" if r_juni_rt_000050

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000050", concat(", ", missing_r_juni_rt_000050)]) if count(missing_r_juni_rt_000050) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000050", concat(", ", sort([g | some g in groups_r_juni_rt_000050]))]) if count(groups_r_juni_rt_000050) > 0

else := "JUNI-RT-000050: check failed — BGP and LDP must use a key chain with authentication-algorithm hmac-sha-1-96 or aes-128-cmac-96, IS-IS key chains with hmac-sha keys, OSPF/OSPFv3 an IPsec SA (or key chain) with hmac-sha; RIP must not be used"

finding_r_juni_rt_000050 := {
	"vuln_id": "V-217015",
	"stig_id": "JUNI-RT-000050",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to authenticate all routing protocol messages using NIST-validated FIPS 140-2 message authentication code algorithm.",
	"check_type": "machine",
	"status": status_r_juni_rt_000050,
	"detail": detail_r_juni_rt_000050,
}

# JUNI-RT-000060 | V-217016 | CAT III | machine
# reads: interfaces.interface[].disable
missing_r_juni_rt_000060 := [concat(".", p) | some p in [["config"], ["declared", "unused_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000060 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000060 := _hidden_in_groups({"interfaces/interface"})

r_juni_rt_000060 if {
	count(missing_r_juni_rt_000060) == 0
	_full
	is_array(input.declared.unused_interfaces)
	every n in _rt_decl_list("unused_interfaces") {
		_rt_unused_off(n)
	}
	count(_rt_decl_list("unused_interfaces")) > 0
	count(groups_r_juni_rt_000060) == 0
}

default fna_r_juni_rt_000060 := false

fna_r_juni_rt_000060 if {
	_na_evidence
	is_array(input.declared.unused_interfaces)
	count(input.declared.unused_interfaces) == 0
}

status_r_juni_rt_000060 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000060

else := "Not_a_Finding" if r_juni_rt_000060

else := "Open"

detail_r_juni_rt_000060 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000060", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000060: Not_Applicable — unused interface (declared.unused_interfaces empty) not configured: requirement not applicable" if fna_r_juni_rt_000060

else := "JUNI-RT-000060: Not_a_Finding" if r_juni_rt_000060

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000060", concat(", ", missing_r_juni_rt_000060)]) if count(missing_r_juni_rt_000060) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000060", concat(", ", sort([g | some g in groups_r_juni_rt_000060]))]) if count(groups_r_juni_rt_000060) > 0

else := "JUNI-RT-000060: check failed — every declared unused interface must be configured with disable"

finding_r_juni_rt_000060 := {
	"vuln_id": "V-217016",
	"stig_id": "JUNI-RT-000060",
	"severity": "CAT III",
	"rule_title": "The Juniper router must be configured to have all inactive interfaces disabled.",
	"check_type": "machine",
	"status": status_r_juni_rt_000060,
	"detail": detail_r_juni_rt_000060,
}

# JUNI-RT-000070 | V-217017 | CAT III | machine+attestation
# reads: system.services
missing_r_juni_rt_000070 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "jweb_used"], ["declared", "dhcp_server_deployed"]]; not _collected(p)]

default r_juni_rt_000070 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000070 := _hidden_in_groups({"system/services/dhcp-local-server", "system/services/finger", "system/services/ftp", "system/services/telnet", "system/services/web-management"})

r_juni_rt_000070 if {
	count(missing_r_juni_rt_000070) == 0
	_full
	not _set(["system", "services", "finger"])
	not _set(["system", "services", "ftp"])
	not _set(["system", "services", "telnet"])
	_rt_allowed_if("web-management", "jweb_used")
	_rt_allowed_if("dhcp-local-server", "dhcp_server_deployed")
	is_boolean(input.declared.jweb_used)
	is_boolean(input.declared.dhcp_server_deployed)
	input.attest.no_unnecessary_services == true
	count(groups_r_juni_rt_000070) == 0
}

status_r_juni_rt_000070 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_rt_000070

else := "Open"

detail_r_juni_rt_000070 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000070", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000070: Not_a_Finding" if r_juni_rt_000070

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000070", concat(", ", missing_r_juni_rt_000070)]) if count(missing_r_juni_rt_000070) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000070", concat(", ", sort([g | some g in groups_r_juni_rt_000070]))]) if count(groups_r_juni_rt_000070) > 0

else := "JUNI-RT-000070: check failed — finger, ftp and telnet must not be configured; web-management only with declared.jweb_used, dhcp-local-server only with declared.dhcp_server_deployed; and input.attest.no_unnecessary_services must be true (no other service not required for operation is enabled)"

finding_r_juni_rt_000070 := {
	"vuln_id": "V-217017",
	"stig_id": "JUNI-RT-000070",
	"severity": "CAT III",
	"rule_title": "The Juniper router must be configured to have all non-essential capabilities disabled.",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000070,
	"detail": detail_r_juni_rt_000070,
}

# JUNI-RT-000120 | V-217018 | CAT II | machine
# reads: lo0 unit 0 inet filter, firewall filters and policers, system.ddos-protection
missing_r_juni_rt_000120 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000120 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000120 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "firewall/policer", "interfaces/interface", "system/ddos-protection/protocols"})

r_juni_rt_000120 if {
	count(missing_r_juni_rt_000120) == 0
	_full
	_rt_copp
	count(groups_r_juni_rt_000120) == 0
}

status_r_juni_rt_000120 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_rt_000120

else := "Open"

detail_r_juni_rt_000120 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000120", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000120: Not_a_Finding" if r_juni_rt_000120

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000120", concat(", ", missing_r_juni_rt_000120)]) if count(missing_r_juni_rt_000120) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000120", concat(", ", sort([g | some g in groups_r_juni_rt_000120]))]) if count(groups_r_juni_rt_000120) > 0

else := "JUNI-RT-000120: check failed — the lo0 inbound filter chain must police traffic classes with at least two configured policers (if-exceeding bandwidth-limit), or system ddos-protection protocols must be configured"

finding_r_juni_rt_000120 := {
	"vuln_id": "V-217018",
	"stig_id": "JUNI-RT-000120",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to protect against or limit the effects of denial-of-service (DoS) attacks by employing control plane protection.",
	"check_type": "machine",
	"status": status_r_juni_rt_000120,
	"detail": detail_r_juni_rt_000120,
}

# JUNI-RT-000130 | V-217019 | CAT I | machine
# reads: lo0 unit 0 family inet filter input / input-list, firewall filters
missing_r_juni_rt_000130 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000130 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000130 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface"})

r_juni_rt_000130 if {
	count(missing_r_juni_rt_000130) == 0
	_full
	_rt_default_deny(_rt_lo_chain("inet"))
	count(groups_r_juni_rt_000130) == 0
}

status_r_juni_rt_000130 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_rt_000130

else := "Open"

detail_r_juni_rt_000130 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000130", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000130: Not_a_Finding" if r_juni_rt_000130

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000130", concat(", ", missing_r_juni_rt_000130)]) if count(missing_r_juni_rt_000130) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000130", concat(", ", sort([g | some g in groups_r_juni_rt_000130]))]) if count(groups_r_juni_rt_000130) > 0

else := "JUNI-RT-000130: check failed — lo0 unit 0 must have an inbound inet filter whose permitting terms all have match conditions and which ends in an unconditional discard/reject term"

finding_r_juni_rt_000130 := {
	"vuln_id": "V-217019",
	"stig_id": "JUNI-RT-000130",
	"severity": "CAT I",
	"rule_title": "The Juniper router must be configured to restrict traffic destined to itself.",
	"check_type": "machine",
	"status": status_r_juni_rt_000130,
	"detail": detail_r_juni_rt_000130,
}

# JUNI-RT-000140 | V-217020 | CAT II | machine
# reads: lo0 inbound filter terms
missing_r_juni_rt_000140 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000140 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000140 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface"})

r_juni_rt_000140 if {
	count(missing_r_juni_rt_000140) == 0
	_full
	_rt_icmp_frag_drop
	count(groups_r_juni_rt_000140) == 0
}

status_r_juni_rt_000140 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_rt_000140

else := "Open"

detail_r_juni_rt_000140 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000140", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000140: Not_a_Finding" if r_juni_rt_000140

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000140", concat(", ", missing_r_juni_rt_000140)]) if count(missing_r_juni_rt_000140) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000140", concat(", ", sort([g | some g in groups_r_juni_rt_000140]))]) if count(groups_r_juni_rt_000140) > 0

else := "JUNI-RT-000140: check failed — the lo0 inbound filter must discard/reject is-fragment ICMP before any term that may permit ICMP"

finding_r_juni_rt_000140 := {
	"vuln_id": "V-217020",
	"stig_id": "JUNI-RT-000140",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to drop all fragmented Internet Control Message Protocol (ICMP) packets destined to itself.",
	"check_type": "machine",
	"status": status_r_juni_rt_000140,
	"detail": detail_r_juni_rt_000140,
}

# JUNI-RT-000150 | V-217021 | CAT II | machine
# reads: interfaces.interface[].gratuitous-arp-reply
missing_r_juni_rt_000150 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "external_interfaces"]]; not _collected(p)]

default r_juni_rt_000150 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000150 := _hidden_in_groups({"interfaces/interface"})

r_juni_rt_000150 if {
	count(missing_r_juni_rt_000150) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_garp_off(n)
	}
	count(groups_r_juni_rt_000150) == 0
}

status_r_juni_rt_000150 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_rt_000150

else := "Open"

detail_r_juni_rt_000150 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000150", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000150: Not_a_Finding" if r_juni_rt_000150

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000150", concat(", ", missing_r_juni_rt_000150)]) if count(missing_r_juni_rt_000150) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000150", concat(", ", sort([g | some g in groups_r_juni_rt_000150]))]) if count(groups_r_juni_rt_000150) > 0

else := "JUNI-RT-000150: check failed — no declared external interface may have gratuitous-arp-reply"

finding_r_juni_rt_000150 := {
	"vuln_id": "V-217021",
	"stig_id": "JUNI-RT-000150",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to have Gratuitous ARP disabled on all external interfaces.",
	"check_type": "machine",
	"status": status_r_juni_rt_000150,
	"detail": detail_r_juni_rt_000150,
}

# JUNI-RT-000170 | V-217022 | CAT II | machine
# reads: external interfaces' inbound inet/inet6 filters
missing_r_juni_rt_000170 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000170 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000170 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface"})

r_juni_rt_000170 if {
	count(missing_r_juni_rt_000170) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_silent(n)
	}
	count(groups_r_juni_rt_000170) == 0
}

status_r_juni_rt_000170 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_rt_000170

else := "Open"

detail_r_juni_rt_000170 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000170", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000170: Not_a_Finding" if r_juni_rt_000170

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000170", concat(", ", missing_r_juni_rt_000170)]) if count(missing_r_juni_rt_000170) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000170", concat(", ", sort([g | some g in groups_r_juni_rt_000170]))]) if count(groups_r_juni_rt_000170) > 0

else := "JUNI-RT-000170: check failed — every declared external interface must have inbound filters that drop with discard, never reject"

finding_r_juni_rt_000170 := {
	"vuln_id": "V-217022",
	"stig_id": "JUNI-RT-000170",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to have Internet Control Message Protocol (ICMP) unreachable messages disabled on all external interfaces.",
	"check_type": "machine",
	"status": status_r_juni_rt_000170,
	"detail": detail_r_juni_rt_000170,
}

# JUNI-RT-000180 | V-217023 | CAT II | machine
# reads: lo0 inbound filter terms
missing_r_juni_rt_000180 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000180 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000180 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface"})

r_juni_rt_000180 if {
	count(missing_r_juni_rt_000180) == 0
	_full
	_rt_mask_drop
	count(groups_r_juni_rt_000180) == 0
}

status_r_juni_rt_000180 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_rt_000180

else := "Open"

detail_r_juni_rt_000180 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000180", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000180: Not_a_Finding" if r_juni_rt_000180

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000180", concat(", ", missing_r_juni_rt_000180)]) if count(missing_r_juni_rt_000180) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000180", concat(", ", sort([g | some g in groups_r_juni_rt_000180]))]) if count(groups_r_juni_rt_000180) > 0

else := "JUNI-RT-000180: check failed — the lo0 inbound filter must discard (silently) ICMP mask-request before any term that may permit ICMP"

finding_r_juni_rt_000180 := {
	"vuln_id": "V-217023",
	"stig_id": "JUNI-RT-000180",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to have Internet Control Message Protocol (ICMP) mask reply messages disabled on all external interfaces.",
	"check_type": "machine",
	"status": status_r_juni_rt_000180,
	"detail": detail_r_juni_rt_000180,
}

# JUNI-RT-000190 | V-217024 | CAT II | machine
# reads: interfaces ... family inet no-redirects, system.no-redirects
missing_r_juni_rt_000190 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000190 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000190 := _hidden_in_groups({"interfaces/interface", "system/no-redirects"})

r_juni_rt_000190 if {
	count(missing_r_juni_rt_000190) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_no_redirects(n)
	}
	count(groups_r_juni_rt_000190) == 0
}

status_r_juni_rt_000190 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_rt_000190

else := "Open"

detail_r_juni_rt_000190 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000190", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000190: Not_a_Finding" if r_juni_rt_000190

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000190", concat(", ", missing_r_juni_rt_000190)]) if count(missing_r_juni_rt_000190) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000190", concat(", ", sort([g | some g in groups_r_juni_rt_000190]))]) if count(groups_r_juni_rt_000190) > 0

else := "JUNI-RT-000190: check failed — every declared external interface must have family inet no-redirects (or system no-redirects)"

finding_r_juni_rt_000190 := {
	"vuln_id": "V-217024",
	"stig_id": "JUNI-RT-000190",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to have Internet Control Message Protocol (ICMP) redirect messages disabled on all external interfaces.",
	"check_type": "machine",
	"status": status_r_juni_rt_000190,
	"detail": detail_r_juni_rt_000190,
}

# JUNI-RT-000200 | V-217025 | CAT III | machine
# reads: firewall filters (all families), system.syslog
missing_r_juni_rt_000200 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000200 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000200 := _hidden_in_groups({"firewall/family", "firewall/filter", "system/syslog/file", "system/syslog/host"})

r_juni_rt_000200 if {
	count(missing_r_juni_rt_000200) == 0
	_full
	_rt_drops_logged
	count(groups_r_juni_rt_000200) == 0
}

status_r_juni_rt_000200 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_rt_000200

else := "Open"

detail_r_juni_rt_000200 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000200", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000200: Not_a_Finding" if r_juni_rt_000200

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000200", concat(", ", missing_r_juni_rt_000200)]) if count(missing_r_juni_rt_000200) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000200", concat(", ", sort([g | some g in groups_r_juni_rt_000200]))]) if count(groups_r_juni_rt_000200) > 0

else := "JUNI-RT-000200: check failed — every discard/reject filter term must log (syslog or log) and a syslog file/host must record firewall (or any)"

finding_r_juni_rt_000200 := {
	"vuln_id": "V-217025",
	"stig_id": "JUNI-RT-000200",
	"severity": "CAT III",
	"rule_title": "The Juniper router must be configured to log all packets that have been dropped.",
	"check_type": "machine",
	"status": status_r_juni_rt_000200,
	"detail": detail_r_juni_rt_000200,
}

# JUNI-RT-000210 | V-217026 | CAT II | machine
# reads: system.syslog.file[] / host[] contents
missing_r_juni_rt_000210 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000210 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000210 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_rt_000210 if {
	count(missing_r_juni_rt_000210) == 0
	_full
	_logging_enabled
	count(groups_r_juni_rt_000210) == 0
}

status_r_juni_rt_000210 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_rt_000210

else := "Open"

detail_r_juni_rt_000210 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000210", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000210: Not_a_Finding" if r_juni_rt_000210

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000210", concat(", ", missing_r_juni_rt_000210)]) if count(missing_r_juni_rt_000210) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000210", concat(", ", sort([g | some g in groups_r_juni_rt_000210]))]) if count(groups_r_juni_rt_000210) > 0

else := "JUNI-RT-000210: check failed — a syslog file or host must record facility any (any any / info)"

finding_r_juni_rt_000210 := {
	"vuln_id": "V-217026",
	"stig_id": "JUNI-RT-000210",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to produce audit records containing information to establish where the events occurred.",
	"check_type": "machine",
	"status": status_r_juni_rt_000210,
	"detail": detail_r_juni_rt_000210,
}

# JUNI-RT-000220 | V-217027 | CAT II | machine
# reads: system.syslog.file[] / host[] contents
missing_r_juni_rt_000220 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000220 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000220 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_juni_rt_000220 if {
	count(missing_r_juni_rt_000220) == 0
	_full
	_logging_enabled
	count(groups_r_juni_rt_000220) == 0
}

status_r_juni_rt_000220 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_rt_000220

else := "Open"

detail_r_juni_rt_000220 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000220", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000220: Not_a_Finding" if r_juni_rt_000220

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000220", concat(", ", missing_r_juni_rt_000220)]) if count(missing_r_juni_rt_000220) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000220", concat(", ", sort([g | some g in groups_r_juni_rt_000220]))]) if count(groups_r_juni_rt_000220) > 0

else := "JUNI-RT-000220: check failed — a syslog file or host must record facility any (any any / info)"

finding_r_juni_rt_000220 := {
	"vuln_id": "V-217027",
	"stig_id": "JUNI-RT-000220",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to produce audit records containing information to establish the source of the events.",
	"check_type": "machine",
	"status": status_r_juni_rt_000220,
	"detail": detail_r_juni_rt_000220,
}

# JUNI-RT-000230 | V-217028 | CAT III | machine
# reads: system.ports.auxiliary
missing_r_juni_rt_000230 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juni_rt_000230 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000230 := _hidden_in_groups({"system/ports/auxiliary"})

r_juni_rt_000230 if {
	count(missing_r_juni_rt_000230) == 0
	_on(["system", "ports", "auxiliary", "disable"])
}

r_juni_rt_000230 if {
	count(missing_r_juni_rt_000230) == 0
	_full
	_set(["system", "ports", "auxiliary"])
	not _on(["system", "ports", "auxiliary", "disable"])
	input.attest.aux_port_secured_modem == true
	count(groups_r_juni_rt_000230) == 0
}

default na_r_juni_rt_000230 := false

na_r_juni_rt_000230 if {
	_full
	_collected(["config"])
	not _at(["system", "ports", "auxiliary"])
	count(groups_r_juni_rt_000230) == 0
}

status_r_juni_rt_000230 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000230

else := "Not_a_Finding" if r_juni_rt_000230

else := "Open"

detail_r_juni_rt_000230 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000230", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000230: Not_Applicable — the auxiliary port has never been configured (no system ports auxiliary in the full configuration)" if na_r_juni_rt_000230

else := "JUNI-RT-000230: Not_a_Finding" if r_juni_rt_000230

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000230", concat(", ", missing_r_juni_rt_000230)]) if count(missing_r_juni_rt_000230) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000230", concat(", ", sort([g | some g in groups_r_juni_rt_000230]))]) if count(groups_r_juni_rt_000230) > 0

else := "JUNI-RT-000230: check failed — system ports auxiliary must be disabled, or attested connected to a secured modem with encryption and authentication"

finding_r_juni_rt_000230 := {
	"vuln_id": "V-217028",
	"stig_id": "JUNI-RT-000230",
	"severity": "CAT III",
	"rule_title": "The Juniper router must be configured to disable the auxiliary port unless it is connected to a secured modem providing encryption and authentication.",
	"check_type": "machine",
	"status": status_r_juni_rt_000230,
	"detail": detail_r_juni_rt_000230,
}

# JUNI-RT-000235 | V-233293 | CAT II | machine
# reads: interfaces ... family inet6 address
missing_r_juni_rt_000235 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000235 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000235 := _hidden_in_groups({"interfaces/interface"})

r_juni_rt_000235 if {
	count(missing_r_juni_rt_000235) == 0
	_full
	_rt_no_site_local
	count(groups_r_juni_rt_000235) == 0
}

status_r_juni_rt_000235 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_rt_000235

else := "Open"

detail_r_juni_rt_000235 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000235", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000235: Not_a_Finding" if r_juni_rt_000235

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000235", concat(", ", missing_r_juni_rt_000235)]) if count(missing_r_juni_rt_000235) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000235", concat(", ", sort([g | some g in groups_r_juni_rt_000235]))]) if count(groups_r_juni_rt_000235) > 0

else := "JUNI-RT-000235: check failed — no interface may have an inet6 address in FEC0::/10"

finding_r_juni_rt_000235 := {
	"vuln_id": "V-233293",
	"stig_id": "JUNI-RT-000235",
	"severity": "CAT II",
	"rule_title": "The Juniper router must not be configured to use IPv6 Site Local Unicast addresses.",
	"check_type": "machine",
	"status": status_r_juni_rt_000235,
	"detail": detail_r_juni_rt_000235,
}

# JUNI-RT-000240 | V-217029 | CAT I | machine
# reads: external interfaces' inet (and inet6) input filters, firewall filters
missing_r_juni_rt_000240 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000240 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000240 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface"})

r_juni_rt_000240 if {
	count(missing_r_juni_rt_000240) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_ext_dd(n)
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000240) == 0
}

default na_r_juni_rt_000240 := false

na_r_juni_rt_000240 if {
	_rt_backbone
}

status_r_juni_rt_000240 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000240

else := "Not_a_Finding" if r_juni_rt_000240

else := "Open"

detail_r_juni_rt_000240 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000240", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000240: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000240

else := "JUNI-RT-000240: Not_a_Finding" if r_juni_rt_000240

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000240", concat(", ", missing_r_juni_rt_000240)]) if count(missing_r_juni_rt_000240) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000240", concat(", ", sort([g | some g in groups_r_juni_rt_000240]))]) if count(groups_r_juni_rt_000240) > 0

else := "JUNI-RT-000240: check failed — every declared external interface must have an inbound inet (and inet6 where configured) filter whose permitting terms all match specific traffic, ending in an unconditional deny"

finding_r_juni_rt_000240 := {
	"vuln_id": "V-217029",
	"stig_id": "JUNI-RT-000240",
	"severity": "CAT I",
	"rule_title": "The Juniper perimeter router must be configured to deny network traffic by default and allow network traffic by exception.",
	"check_type": "machine",
	"status": status_r_juni_rt_000240,
	"detail": detail_r_juni_rt_000240,
}

# JUNI-RT-000250 | V-217030 | CAT II | machine+attestation
# reads: external interfaces' inet (and inet6) input filters, firewall filters
missing_r_juni_rt_000250 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000250 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000250 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface"})

r_juni_rt_000250 if {
	count(missing_r_juni_rt_000250) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_ext_dd(n)
	}
	input.attest.interconnection_flow_policy_enforced == true
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000250) == 0
}

default na_r_juni_rt_000250 := false

na_r_juni_rt_000250 if {
	_rt_backbone
}

status_r_juni_rt_000250 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000250

else := "Not_a_Finding" if r_juni_rt_000250

else := "Open"

detail_r_juni_rt_000250 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000250", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000250: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000250

else := "JUNI-RT-000250: Not_a_Finding" if r_juni_rt_000250

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000250", concat(", ", missing_r_juni_rt_000250)]) if count(missing_r_juni_rt_000250) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000250", concat(", ", sort([g | some g in groups_r_juni_rt_000250]))]) if count(groups_r_juni_rt_000250) > 0

else := "JUNI-RT-000250: check failed — every declared external interface must have an inbound filter of specific permits ending in a deny; and input.attest.interconnection_flow_policy_enforced must be true (the external inbound filters permit only the flows approved for the interconnected networks)"

finding_r_juni_rt_000250 := {
	"vuln_id": "V-217030",
	"stig_id": "JUNI-RT-000250",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to enforce approved authorizations for controlling the flow of information between interconnected networks in accordance with applicable policy.",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000250,
	"detail": detail_r_juni_rt_000250,
}

# JUNI-RT-000260 | V-217031 | CAT II | machine+attestation
# reads: external interfaces' inet (and inet6) input filters, firewall filters
missing_r_juni_rt_000260 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000260 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000260 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface"})

r_juni_rt_000260 if {
	count(missing_r_juni_rt_000260) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_ext_dd(n)
	}
	input.attest.inbound_sources_destinations_authorized == true
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000260) == 0
}

default na_r_juni_rt_000260 := false

na_r_juni_rt_000260 if {
	_rt_backbone
}

status_r_juni_rt_000260 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000260

else := "Not_a_Finding" if r_juni_rt_000260

else := "Open"

detail_r_juni_rt_000260 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000260", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000260: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000260

else := "JUNI-RT-000260: Not_a_Finding" if r_juni_rt_000260

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000260", concat(", ", missing_r_juni_rt_000260)]) if count(missing_r_juni_rt_000260) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000260", concat(", ", sort([g | some g in groups_r_juni_rt_000260]))]) if count(groups_r_juni_rt_000260) > 0

else := "JUNI-RT-000260: check failed — every declared external interface must have an inbound filter of specific permits ending in a deny; and input.attest.inbound_sources_destinations_authorized must be true (the permitted source/destination pairs in the external inbound filters are the authorized ones)"

finding_r_juni_rt_000260 := {
	"vuln_id": "V-217031",
	"stig_id": "JUNI-RT-000260",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to only allow incoming communications from authorized sources to be routed to authorized destinations.",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000260,
	"detail": detail_r_juni_rt_000260,
}

# JUNI-RT-000270 | V-217032 | CAT II | machine+attestation
# reads: external inbound filters, policy-options.prefix-list[]
missing_r_juni_rt_000270 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000270 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000270 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list"})

r_juni_rt_000270 if {
	count(missing_r_juni_rt_000270) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_bogon_block(n)
	}
	input.attest.isp_full_bogons_current == true
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000270) == 0
}

default na_r_juni_rt_000270 := false

na_r_juni_rt_000270 if {
	_rt_backbone
}

status_r_juni_rt_000270 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000270

else := "Not_a_Finding" if r_juni_rt_000270

else := "Open"

detail_r_juni_rt_000270 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000270", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000270: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000270

else := "JUNI-RT-000270: Not_a_Finding" if r_juni_rt_000270

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000270", concat(", ", missing_r_juni_rt_000270)]) if count(missing_r_juni_rt_000270) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000270", concat(", ", sort([g | some g in groups_r_juni_rt_000270]))]) if count(groups_r_juni_rt_000270) > 0

else := "JUNI-RT-000270: check failed — every declared external interface's inbound filter must discard/reject all 14 RFC 5735/6598 bogon sources (source-prefix-list or source-address) before any permitting term; and input.attest.isp_full_bogons_current must be true (interfaces to a commercial ISP or non-DoD network also block the current full bogon list)"

finding_r_juni_rt_000270 := {
	"vuln_id": "V-217032",
	"stig_id": "JUNI-RT-000270",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to block inbound packets with source Bogon IP address prefixes.",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000270,
	"detail": detail_r_juni_rt_000270,
}

# JUNI-RT-000280 | V-217033 | CAT I | machine+attestation
# reads: gateway interfaces' inbound filters
missing_r_juni_rt_000280 := [concat(".", p) | some p in [["config"], ["declared", "gateway_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000280 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000280 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface"})

r_juni_rt_000280 if {
	count(missing_r_juni_rt_000280) == 0
	_full
	count(_rt_decl_list("gateway_interfaces")) > 0
	every n in _rt_decl_list("gateway_interfaces") {
		_rt_dest_restricted(n)
	}
	input.attest.gateway_filter_site_space == true
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000280) == 0
}

default na_r_juni_rt_000280 := false

na_r_juni_rt_000280 if {
	_rt_backbone
}

status_r_juni_rt_000280 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000280

else := "Not_a_Finding" if r_juni_rt_000280

else := "Open"

detail_r_juni_rt_000280 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000280", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000280: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000280

else := "JUNI-RT-000280: Not_a_Finding" if r_juni_rt_000280

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000280", concat(", ", missing_r_juni_rt_000280)]) if count(missing_r_juni_rt_000280) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000280", concat(", ", sort([g | some g in groups_r_juni_rt_000280]))]) if count(groups_r_juni_rt_000280) > 0

else := "JUNI-RT-000280: check failed — every declared gateway interface's inbound filter must deny 0.0.0.0/0 except the site space before any permit, or name a destination in every permitting term and end in a deny; and input.attest.gateway_filter_site_space must be true (the permitted destinations are the site's NIPRNet space or the provider-assigned block)"

finding_r_juni_rt_000280 := {
	"vuln_id": "V-217033",
	"stig_id": "JUNI-RT-000280",
	"severity": "CAT I",
	"rule_title": "The Juniper perimeter router must be configured to protect an enclave connected to an approved gateway by using an inbound filter that only permits packets with destination addresses within the site's address space.",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000280,
	"detail": detail_r_juni_rt_000280,
}

# JUNI-RT-000290 | V-217034 | CAT I | machine
# reads: protocols.bgp group/neighbor peer-as
missing_r_juni_rt_000290 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "gateway_provider_as"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juni_rt_000290 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000290 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000290 if {
	count(missing_r_juni_rt_000290) == 0
	_full
	is_array(input.declared.gateway_provider_as)
	every x in _rt_bgp_nbrs {
		not _rt_gw_peer(x)
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000290) == 0
}

default na_r_juni_rt_000290 := false

na_r_juni_rt_000290 if {
	_rt_backbone
}

status_r_juni_rt_000290 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000290

else := "Not_a_Finding" if r_juni_rt_000290

else := "Open"

detail_r_juni_rt_000290 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000290", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000290: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000290

else := "JUNI-RT-000290: Not_a_Finding" if r_juni_rt_000290

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000290", concat(", ", missing_r_juni_rt_000290)]) if count(missing_r_juni_rt_000290) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000290", concat(", ", sort([g | some g in groups_r_juni_rt_000290]))]) if count(groups_r_juni_rt_000290) > 0

else := "JUNI-RT-000290: check failed — no BGP neighbor may peer with an AS in declared.gateway_provider_as"

finding_r_juni_rt_000290 := {
	"vuln_id": "V-217034",
	"stig_id": "JUNI-RT-000290",
	"severity": "CAT I",
	"rule_title": "The Juniper perimeter router must be configured to not be a Border Gateway Protocol (BGP) peer to an approved gateway service provider.",
	"check_type": "machine",
	"status": status_r_juni_rt_000290,
	"detail": detail_r_juni_rt_000290,
}

# JUNI-RT-000300 | V-217035 | CAT III | machine
# reads: routing-options.static.route[], export policies, policy-options.policy-statement[]
missing_r_juni_rt_000300 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "alternate_gateway_next_hops"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juni_rt_000300 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000300 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance", "routing-options/static/route"})

r_juni_rt_000300 if {
	count(missing_r_juni_rt_000300) == 0
	_full
	_rt_no_alt_redist
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000300) == 0
}

default na_r_juni_rt_000300 := false

na_r_juni_rt_000300 if {
	_rt_backbone
}

status_r_juni_rt_000300 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000300

else := "Not_a_Finding" if r_juni_rt_000300

else := "Open"

detail_r_juni_rt_000300 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000300", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000300: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000300

else := "JUNI-RT-000300: Not_a_Finding" if r_juni_rt_000300

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000300", concat(", ", missing_r_juni_rt_000300)]) if count(missing_r_juni_rt_000300) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000300", concat(", ", sort([g | some g in groups_r_juni_rt_000300]))]) if count(groups_r_juni_rt_000300) > 0

else := "JUNI-RT-000300: check failed — no export policy applied to BGP/OSPF/OSPFv3/IS-IS/RIP may accept protocol static while a static route uses a declared alternate gateway next hop (every export policy must be configured)"

finding_r_juni_rt_000300 := {
	"vuln_id": "V-217035",
	"stig_id": "JUNI-RT-000300",
	"severity": "CAT III",
	"rule_title": "The Juniper perimeter router must be configured to not redistribute static routes to an alternate gateway service provider into BGP or an IGP peering with the NIPRNet or to other autonomous systems.",
	"check_type": "machine",
	"status": status_r_juni_rt_000300,
	"detail": detail_r_juni_rt_000300,
}

# JUNI-RT-000310 | V-217036 | CAT I | machine
# reads: internal interfaces' rpf-check and inbound filters
missing_r_juni_rt_000310 := [concat(".", p) | some p in [["config"], ["declared", "internal_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000310 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000310 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list"})

r_juni_rt_000310 if {
	count(missing_r_juni_rt_000310) == 0
	_full
	count(_rt_decl_list("internal_interfaces")) > 0
	every n in _rt_decl_list("internal_interfaces") {
		_rt_urpf_or_egress(n)
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000310) == 0
}

default na_r_juni_rt_000310 := false

na_r_juni_rt_000310 if {
	_rt_backbone
}

status_r_juni_rt_000310 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000310

else := "Not_a_Finding" if r_juni_rt_000310

else := "Open"

detail_r_juni_rt_000310 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000310", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000310: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000310

else := "JUNI-RT-000310: Not_a_Finding" if r_juni_rt_000310

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000310", concat(", ", missing_r_juni_rt_000310)]) if count(missing_r_juni_rt_000310) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000310", concat(", ", sort([g | some g in groups_r_juni_rt_000310]))]) if count(groups_r_juni_rt_000310) > 0

else := "JUNI-RT-000310: check failed — every declared internal interface must have family inet rpf-check, or an inbound filter whose permits all match source addresses and which ends in a deny"

finding_r_juni_rt_000310 := {
	"vuln_id": "V-217036",
	"stig_id": "JUNI-RT-000310",
	"severity": "CAT I",
	"rule_title": "The Juniper perimeter router must be configured to restrict it from accepting outbound IP packets that contain an illegitimate address in the source address field via egress filter or by enabling Unicast Reverse Path Forwarding (uRPF).",
	"check_type": "machine",
	"status": status_r_juni_rt_000310,
	"detail": detail_r_juni_rt_000310,
}

# JUNI-RT-000320 | V-217037 | CAT II | machine+attestation
# reads: external interfaces' inet (and inet6) input filters, firewall filters
missing_r_juni_rt_000320 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000320 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000320 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface"})

r_juni_rt_000320 if {
	count(missing_r_juni_rt_000320) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_ext_dd(n)
	}
	input.attest.dod_8551_ppsm_filtering == true
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000320) == 0
}

default na_r_juni_rt_000320 := false

na_r_juni_rt_000320 if {
	_rt_backbone
}

status_r_juni_rt_000320 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000320

else := "Not_a_Finding" if r_juni_rt_000320

else := "Open"

detail_r_juni_rt_000320 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000320", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000320: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000320

else := "JUNI-RT-000320: Not_a_Finding" if r_juni_rt_000320

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000320", concat(", ", missing_r_juni_rt_000320)]) if count(missing_r_juni_rt_000320) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000320", concat(", ", sort([g | some g in groups_r_juni_rt_000320]))]) if count(groups_r_juni_rt_000320) > 0

else := "JUNI-RT-000320: check failed — every declared external interface must have an inbound filter of specific permits ending in a deny; and input.attest.dod_8551_ppsm_filtering must be true (the external inbound filters follow DoDI 8551.01 (PPSM CAL / vulnerability assessments))"

finding_r_juni_rt_000320 := {
	"vuln_id": "V-217037",
	"stig_id": "JUNI-RT-000320",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to filter traffic destined to the enclave in accordance with the guidelines contained in DoD Instruction 8551.1.",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000320,
	"detail": detail_r_juni_rt_000320,
}

# JUNI-RT-000330 | V-217038 | CAT II | machine
# reads: external interfaces' family inet/inet6 filter input
missing_r_juni_rt_000330 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000330 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000330 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface"})

r_juni_rt_000330 if {
	count(missing_r_juni_rt_000330) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_in_filtered(n)
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000330) == 0
}

default na_r_juni_rt_000330 := false

na_r_juni_rt_000330 if {
	_rt_backbone
}

status_r_juni_rt_000330 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000330

else := "Not_a_Finding" if r_juni_rt_000330

else := "Open"

detail_r_juni_rt_000330 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000330", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000330: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000330

else := "JUNI-RT-000330: Not_a_Finding" if r_juni_rt_000330

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000330", concat(", ", missing_r_juni_rt_000330)]) if count(missing_r_juni_rt_000330) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000330", concat(", ", sort([g | some g in groups_r_juni_rt_000330]))]) if count(groups_r_juni_rt_000330) > 0

else := "JUNI-RT-000330: check failed — every declared external interface must have an inbound inet filter (and inet6 where configured), every named filter configured"

finding_r_juni_rt_000330 := {
	"vuln_id": "V-217038",
	"stig_id": "JUNI-RT-000330",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to filter ingress traffic at the external interface on an inbound direction.",
	"check_type": "machine",
	"status": status_r_juni_rt_000330,
	"detail": detail_r_juni_rt_000330,
}

# JUNI-RT-000340 | V-217039 | CAT II | machine
# reads: internal interfaces' family inet/inet6 filter input
missing_r_juni_rt_000340 := [concat(".", p) | some p in [["config"], ["declared", "internal_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000340 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000340 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface"})

r_juni_rt_000340 if {
	count(missing_r_juni_rt_000340) == 0
	_full
	count(_rt_decl_list("internal_interfaces")) > 0
	every n in _rt_decl_list("internal_interfaces") {
		_rt_in_filtered(n)
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000340) == 0
}

default na_r_juni_rt_000340 := false

na_r_juni_rt_000340 if {
	_rt_backbone
}

status_r_juni_rt_000340 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000340

else := "Not_a_Finding" if r_juni_rt_000340

else := "Open"

detail_r_juni_rt_000340 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000340", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000340: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000340

else := "JUNI-RT-000340: Not_a_Finding" if r_juni_rt_000340

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000340", concat(", ", missing_r_juni_rt_000340)]) if count(missing_r_juni_rt_000340) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000340", concat(", ", sort([g | some g in groups_r_juni_rt_000340]))]) if count(groups_r_juni_rt_000340) > 0

else := "JUNI-RT-000340: check failed — every declared internal interface must have an inbound inet filter (and inet6 where configured)"

finding_r_juni_rt_000340 := {
	"vuln_id": "V-217039",
	"stig_id": "JUNI-RT-000340",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to filter egress traffic at the internal interface on an inbound direction.",
	"check_type": "machine",
	"status": status_r_juni_rt_000340,
	"detail": detail_r_juni_rt_000340,
}

# JUNI-RT-000350 | V-217040 | CAT II | machine
# reads: external inbound filters (from ip-options)
missing_r_juni_rt_000350 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000350 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000350 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface"})

r_juni_rt_000350 if {
	count(missing_r_juni_rt_000350) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_ipopt_drop(n)
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000350) == 0
}

default na_r_juni_rt_000350 := false

na_r_juni_rt_000350 if {
	_rt_backbone
}

status_r_juni_rt_000350 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000350

else := "Not_a_Finding" if r_juni_rt_000350

else := "Open"

detail_r_juni_rt_000350 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000350", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000350: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000350

else := "JUNI-RT-000350: Not_a_Finding" if r_juni_rt_000350

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000350", concat(", ", missing_r_juni_rt_000350)]) if count(missing_r_juni_rt_000350) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000350", concat(", ", sort([g | some g in groups_r_juni_rt_000350]))]) if count(groups_r_juni_rt_000350) > 0

else := "JUNI-RT-000350: check failed — every declared external interface's inbound filter must discard/reject ip-options any before any permitting term"

finding_r_juni_rt_000350 := {
	"vuln_id": "V-217040",
	"stig_id": "JUNI-RT-000350",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to block all packets with any IP options.",
	"check_type": "machine",
	"status": status_r_juni_rt_000350,
	"detail": detail_r_juni_rt_000350,
}

# JUNI-RT-000360 | V-217041 | CAT III | machine
# reads: protocols.lldp
missing_r_juni_rt_000360 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juni_rt_000360 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000360 := _hidden_in_groups({"protocols/lldp"})

r_juni_rt_000360 if {
	count(missing_r_juni_rt_000360) == 0
	_full
	_rt_lldp_ok
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000360) == 0
}

default na_r_juni_rt_000360 := false

na_r_juni_rt_000360 if {
	_rt_backbone
}

status_r_juni_rt_000360 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000360

else := "Not_a_Finding" if r_juni_rt_000360

else := "Open"

detail_r_juni_rt_000360 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000360", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000360: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000360

else := "JUNI-RT-000360: Not_a_Finding" if r_juni_rt_000360

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000360", concat(", ", missing_r_juni_rt_000360)]) if count(missing_r_juni_rt_000360) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000360", concat(", ", sort([g | some g in groups_r_juni_rt_000360]))]) if count(groups_r_juni_rt_000360) > 0

else := "JUNI-RT-000360: check failed — LLDP must not be configured globally (interface all) or on any declared external interface (unless disabled)"

finding_r_juni_rt_000360 := {
	"vuln_id": "V-217041",
	"stig_id": "JUNI-RT-000360",
	"severity": "CAT III",
	"rule_title": "The Juniper perimeter router must be configured to have Link Layer Discovery Protocol (LLDP) disabled on all external interfaces.",
	"check_type": "machine",
	"status": status_r_juni_rt_000360,
	"detail": detail_r_juni_rt_000360,
}

# JUNI-RT-000370 | V-217042 | CAT II | machine
# reads: interfaces ... unit proxy-arp
missing_r_juni_rt_000370 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "external_interfaces"]]; not _collected(p)]

default r_juni_rt_000370 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000370 := _hidden_in_groups({"interfaces/interface"})

r_juni_rt_000370 if {
	count(missing_r_juni_rt_000370) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_no_proxy_arp(n)
	}
	count(groups_r_juni_rt_000370) == 0
}

status_r_juni_rt_000370 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_rt_000370

else := "Open"

detail_r_juni_rt_000370 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000370", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000370: Not_a_Finding" if r_juni_rt_000370

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000370", concat(", ", missing_r_juni_rt_000370)]) if count(missing_r_juni_rt_000370) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000370", concat(", ", sort([g | some g in groups_r_juni_rt_000370]))]) if count(groups_r_juni_rt_000370) > 0

else := "JUNI-RT-000370: check failed — no declared external interface unit may have proxy-arp"

finding_r_juni_rt_000370 := {
	"vuln_id": "V-217042",
	"stig_id": "JUNI-RT-000370",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to have Proxy ARP disabled on all external interfaces.",
	"check_type": "machine",
	"status": status_r_juni_rt_000370,
	"detail": detail_r_juni_rt_000370,
}

# JUNI-RT-000380 | V-217043 | CAT II | machine+attestation
# reads: external interfaces' inet output filters
missing_r_juni_rt_000380 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000380 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000380 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface"})

r_juni_rt_000380 if {
	count(missing_r_juni_rt_000380) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_mgmt_blocked(n)
	}
	input.attest.all_outbound_management_blocked == true
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000380) == 0
}

default na_r_juni_rt_000380 := false

na_r_juni_rt_000380 if {
	_rt_backbone
}

status_r_juni_rt_000380 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000380

else := "Not_a_Finding" if r_juni_rt_000380

else := "Open"

detail_r_juni_rt_000380 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000380", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000380: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000380

else := "JUNI-RT-000380: Not_a_Finding" if r_juni_rt_000380

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000380", concat(", ", missing_r_juni_rt_000380)]) if count(missing_r_juni_rt_000380) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000380", concat(", ", sort([g | some g in groups_r_juni_rt_000380]))]) if count(groups_r_juni_rt_000380) > 0

else := "JUNI-RT-000380: check failed — every declared external interface must have an outbound inet filter discarding/rejecting TACACS+ (49), SNMP (161) and SNMP trap (162) before any permit; and input.attest.all_outbound_management_blocked must be true (every other management protocol (e.g. NetFlow, syslog) is blocked outbound too)"

finding_r_juni_rt_000380 := {
	"vuln_id": "V-217043",
	"stig_id": "JUNI-RT-000380",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to block all outbound management traffic.",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000380,
	"detail": detail_r_juni_rt_000380,
}

# JUNI-RT-000381 | V-233292 | CAT II | machine
# reads: protocols.router-advertisement.interface[]
missing_r_juni_rt_000381 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juni_rt_000381 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000381 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000381 if {
	count(missing_r_juni_rt_000381) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		not _rt_ra_on(n)
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000381) == 0
}

default na_r_juni_rt_000381 := false

na_r_juni_rt_000381 if {
	_rt_backbone
}

status_r_juni_rt_000381 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000381

else := "Not_a_Finding" if r_juni_rt_000381

else := "Open"

detail_r_juni_rt_000381 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000381", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000381: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000381

else := "JUNI-RT-000381: Not_a_Finding" if r_juni_rt_000381

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000381", concat(", ", missing_r_juni_rt_000381)]) if count(missing_r_juni_rt_000381) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000381", concat(", ", sort([g | some g in groups_r_juni_rt_000381]))]) if count(groups_r_juni_rt_000381) > 0

else := "JUNI-RT-000381: check failed — no declared external interface may be listed under protocols router-advertisement"

finding_r_juni_rt_000381 := {
	"vuln_id": "V-233292",
	"stig_id": "JUNI-RT-000381",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to suppress Router Advertisements on all external IPv6-enabled interfaces.",
	"check_type": "machine",
	"status": status_r_juni_rt_000381,
	"detail": detail_r_juni_rt_000381,
}

# JUNI-RT-000382 | V-233294 | CAT II | machine
# reads: external interfaces' family inet6 input filters (next-header / extension-header)
missing_r_juni_rt_000382 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juni_rt_000382 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000382 := _hidden_in_groups({"firewall/family/inet6/filter", "interfaces/interface"})

r_juni_rt_000382 if {
	count(missing_r_juni_rt_000382) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_v6_hdrs(n, ["routing"])
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000382) == 0
}

default na_r_juni_rt_000382 := false

na_r_juni_rt_000382 if {
	_rt_backbone
}

status_r_juni_rt_000382 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000382

else := "Not_a_Finding" if r_juni_rt_000382

else := "Open"

detail_r_juni_rt_000382 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000382", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000382: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000382

else := "JUNI-RT-000382: Not_a_Finding" if r_juni_rt_000382

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000382", concat(", ", missing_r_juni_rt_000382)]) if count(missing_r_juni_rt_000382) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000382", concat(", ", sort([g | some g in groups_r_juni_rt_000382]))]) if count(groups_r_juni_rt_000382) > 0

else := "JUNI-RT-000382: check failed — every declared external IPv6-enabled interface's inet6 inbound filter must drop next-header routing before any permit"

finding_r_juni_rt_000382 := {
	"vuln_id": "V-233294",
	"stig_id": "JUNI-RT-000382",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured drop IPv6 packets with a Routing Header type 0, 1, or 3255.",
	"check_type": "machine",
	"status": status_r_juni_rt_000382,
	"detail": detail_r_juni_rt_000382,
}

# JUNI-RT-000383 | V-233295 | CAT II | machine
# reads: external interfaces' family inet6 input filters (next-header / extension-header)
missing_r_juni_rt_000383 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juni_rt_000383 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000383 := _hidden_in_groups({"firewall/family/inet6/filter", "interfaces/interface"})

r_juni_rt_000383 if {
	count(missing_r_juni_rt_000383) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_v6_hdrs(n, ["hop-by-hop"])
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000383) == 0
}

default na_r_juni_rt_000383 := false

na_r_juni_rt_000383 if {
	_rt_backbone
}

status_r_juni_rt_000383 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000383

else := "Not_a_Finding" if r_juni_rt_000383

else := "Open"

detail_r_juni_rt_000383 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000383", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000383: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000383

else := "JUNI-RT-000383: Not_a_Finding" if r_juni_rt_000383

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000383", concat(", ", missing_r_juni_rt_000383)]) if count(missing_r_juni_rt_000383) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000383", concat(", ", sort([g | some g in groups_r_juni_rt_000383]))]) if count(groups_r_juni_rt_000383) > 0

else := "JUNI-RT-000383: check failed — every declared external IPv6-enabled interface's inet6 inbound filter must drop next-header hop-by-hop before any permit"

finding_r_juni_rt_000383 := {
	"vuln_id": "V-233295",
	"stig_id": "JUNI-RT-000383",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to drop IPv6 packets containing a Hop-by-Hop header with invalid option type values.",
	"check_type": "machine",
	"status": status_r_juni_rt_000383,
	"detail": detail_r_juni_rt_000383,
}

# JUNI-RT-000384 | V-233296 | CAT II | machine
# reads: external interfaces' family inet6 input filters (next-header / extension-header)
missing_r_juni_rt_000384 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juni_rt_000384 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000384 := _hidden_in_groups({"firewall/family/inet6/filter", "interfaces/interface"})

r_juni_rt_000384 if {
	count(missing_r_juni_rt_000384) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_v6_hdrs(n, ["dstopts"])
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000384) == 0
}

default na_r_juni_rt_000384 := false

na_r_juni_rt_000384 if {
	_rt_backbone
}

status_r_juni_rt_000384 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000384

else := "Not_a_Finding" if r_juni_rt_000384

else := "Open"

detail_r_juni_rt_000384 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000384", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000384: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000384

else := "JUNI-RT-000384: Not_a_Finding" if r_juni_rt_000384

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000384", concat(", ", missing_r_juni_rt_000384)]) if count(missing_r_juni_rt_000384) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000384", concat(", ", sort([g | some g in groups_r_juni_rt_000384]))]) if count(groups_r_juni_rt_000384) > 0

else := "JUNI-RT-000384: check failed — every declared external IPv6-enabled interface's inet6 inbound filter must drop next-header dstopts before any permit"

finding_r_juni_rt_000384 := {
	"vuln_id": "V-233296",
	"stig_id": "JUNI-RT-000384",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to drop IPv6 packets containing a Destination Option header with invalid option type values.",
	"check_type": "machine",
	"status": status_r_juni_rt_000384,
	"detail": detail_r_juni_rt_000384,
}

# JUNI-RT-000385 | V-233297 | CAT II | machine
# reads: external interfaces' family inet6 input filters (next-header / extension-header)
missing_r_juni_rt_000385 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juni_rt_000385 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000385 := _hidden_in_groups({"firewall/family/inet6/filter", "interfaces/interface"})

r_juni_rt_000385 if {
	count(missing_r_juni_rt_000385) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_v6_hdrs(n, ["hop-by-hop", "dstopts"])
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000385) == 0
}

default na_r_juni_rt_000385 := false

na_r_juni_rt_000385 if {
	_rt_backbone
}

status_r_juni_rt_000385 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000385

else := "Not_a_Finding" if r_juni_rt_000385

else := "Open"

detail_r_juni_rt_000385 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000385", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000385: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000385

else := "JUNI-RT-000385: Not_a_Finding" if r_juni_rt_000385

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000385", concat(", ", missing_r_juni_rt_000385)]) if count(missing_r_juni_rt_000385) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000385", concat(", ", sort([g | some g in groups_r_juni_rt_000385]))]) if count(groups_r_juni_rt_000385) > 0

else := "JUNI-RT-000385: check failed — every declared external IPv6-enabled interface's inet6 inbound filter must drop hop-by-hop and dstopts headers before any permit"

finding_r_juni_rt_000385 := {
	"vuln_id": "V-233297",
	"stig_id": "JUNI-RT-000385",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to drop IPv6 packets containing an extension header with the Endpoint Identification option.",
	"check_type": "machine",
	"status": status_r_juni_rt_000385,
	"detail": detail_r_juni_rt_000385,
}

# JUNI-RT-000386 | V-233298 | CAT II | machine
# reads: external interfaces' family inet6 input filters (next-header / extension-header)
missing_r_juni_rt_000386 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juni_rt_000386 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000386 := _hidden_in_groups({"firewall/family/inet6/filter", "interfaces/interface"})

r_juni_rt_000386 if {
	count(missing_r_juni_rt_000386) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_v6_hdrs(n, ["dstopts"])
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000386) == 0
}

default na_r_juni_rt_000386 := false

na_r_juni_rt_000386 if {
	_rt_backbone
}

status_r_juni_rt_000386 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000386

else := "Not_a_Finding" if r_juni_rt_000386

else := "Open"

detail_r_juni_rt_000386 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000386", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000386: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000386

else := "JUNI-RT-000386: Not_a_Finding" if r_juni_rt_000386

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000386", concat(", ", missing_r_juni_rt_000386)]) if count(missing_r_juni_rt_000386) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000386", concat(", ", sort([g | some g in groups_r_juni_rt_000386]))]) if count(groups_r_juni_rt_000386) > 0

else := "JUNI-RT-000386: check failed — every declared external IPv6-enabled interface's inet6 inbound filter must drop next-header dstopts before any permit"

finding_r_juni_rt_000386 := {
	"vuln_id": "V-233298",
	"stig_id": "JUNI-RT-000386",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to drop IPv6 packets containing the NSAP address option within Destination Option header.",
	"check_type": "machine",
	"status": status_r_juni_rt_000386,
	"detail": detail_r_juni_rt_000386,
}

# JUNI-RT-000387 | V-233299 | CAT II | machine
# reads: external interfaces' family inet6 input filters (next-header / extension-header)
missing_r_juni_rt_000387 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juni_rt_000387 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000387 := _hidden_in_groups({"firewall/family/inet6/filter", "interfaces/interface"})

r_juni_rt_000387 if {
	count(missing_r_juni_rt_000387) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_v6_hdrs(n, ["hop-by-hop", "dstopts"])
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000387) == 0
}

default na_r_juni_rt_000387 := false

na_r_juni_rt_000387 if {
	_rt_backbone
}

status_r_juni_rt_000387 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000387

else := "Not_a_Finding" if r_juni_rt_000387

else := "Open"

detail_r_juni_rt_000387 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000387", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000387: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000387

else := "JUNI-RT-000387: Not_a_Finding" if r_juni_rt_000387

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000387", concat(", ", missing_r_juni_rt_000387)]) if count(missing_r_juni_rt_000387) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000387", concat(", ", sort([g | some g in groups_r_juni_rt_000387]))]) if count(groups_r_juni_rt_000387) > 0

else := "JUNI-RT-000387: check failed — every declared external IPv6-enabled interface's inet6 inbound filter must drop hop-by-hop and dstopts headers before any permit"

finding_r_juni_rt_000387 := {
	"vuln_id": "V-233299",
	"stig_id": "JUNI-RT-000387",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to drop IPv6 packets containing a Hop-by-Hop or Destination Option extension header with an undefined option type.",
	"check_type": "machine",
	"status": status_r_juni_rt_000387,
	"detail": detail_r_juni_rt_000387,
}

# JUNI-RT-000390 | V-217044 | CAT II | machine
# reads: security.ipsec.security-association[], firewall filter terms then ipsec-sa
missing_r_juni_rt_000390 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "oobm_transport"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juni_rt_000390 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000390 := _hidden_in_groups({"firewall/family", "firewall/filter", "security/ipsec/security-association"})

r_juni_rt_000390 if {
	count(missing_r_juni_rt_000390) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_role("oobm_gateway")
	input.declared.oobm_transport == "ipsec"
	_rt_ipsec_mgmt
	_rt_role("oobm_gateway")
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000390) == 0
}

r_juni_rt_000390 if {
	count(missing_r_juni_rt_000390) == 0
	is_array(input.declared.router_roles)
	_rt_role("oobm_gateway")
	input.declared.oobm_transport in {"dedicated_circuit", "mpls_vpn"}
	input.attest.oobm_transport_dedicated_or_mpls_vpn == true
	_rt_role("oobm_gateway")
	is_boolean(input.declared.dodin_backbone)
}

default na_r_juni_rt_000390 := false

na_r_juni_rt_000390 if {
	_rt_backbone
}

default fna_r_juni_rt_000390 := false

fna_r_juni_rt_000390 if {
	_na_evidence
	is_array(input.declared.router_roles)
	not _rt_role("oobm_gateway")
}

status_r_juni_rt_000390 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000390

else := "Not_Applicable" if fna_r_juni_rt_000390

else := "Not_a_Finding" if r_juni_rt_000390

else := "Open"

detail_r_juni_rt_000390 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000390", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000390: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000390

else := "JUNI-RT-000390: Not_Applicable — OOBM gateway role (declared) not configured: requirement not applicable" if fna_r_juni_rt_000390

else := "JUNI-RT-000390: Not_a_Finding" if r_juni_rt_000390

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000390", concat(", ", missing_r_juni_rt_000390)]) if count(missing_r_juni_rt_000390) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000390", concat(", ", sort([g | some g in groups_r_juni_rt_000390]))]) if count(groups_r_juni_rt_000390) > 0

else := "JUNI-RT-000390: check failed — an OOBM gateway must carry management traffic to the NOC over a declared dedicated circuit or MPLS/VPN (attested), or IPsec: a filter term sending management ports into a tunnel-mode security association"

finding_r_juni_rt_000390 := {
	"vuln_id": "V-217044",
	"stig_id": "JUNI-RT-000390",
	"severity": "CAT II",
	"rule_title": "The Juniper out-of-band management (OOBM) gateway router must be configured to transport management traffic to the Network Operations Center (NOC) via dedicated circuit, MPLS/VPN service, or IPsec tunnel.",
	"check_type": "machine",
	"status": status_r_juni_rt_000390,
	"detail": detail_r_juni_rt_000390,
}

# JUNI-RT-000400 | V-217045 | CAT II | machine+attestation
# reads: OOBM interfaces' outbound filters
missing_r_juni_rt_000400 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "oobm_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000400 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000400 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface"})

r_juni_rt_000400 if {
	count(missing_r_juni_rt_000400) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_role("oobm_gateway")
	count(_rt_decl_list("oobm_interfaces")) > 0
	every n in _rt_decl_list("oobm_interfaces") {
		_rt_default_deny(_rt_chain(n, "inet", "output"))
	}
	input.attest.oobm_forwards_only_management == true
	_rt_role("oobm_gateway")
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000400) == 0
}

default na_r_juni_rt_000400 := false

na_r_juni_rt_000400 if {
	_rt_backbone
}

default fna_r_juni_rt_000400 := false

fna_r_juni_rt_000400 if {
	_na_evidence
	is_array(input.declared.router_roles)
	not _rt_role("oobm_gateway")
}

status_r_juni_rt_000400 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000400

else := "Not_Applicable" if fna_r_juni_rt_000400

else := "Not_a_Finding" if r_juni_rt_000400

else := "Open"

detail_r_juni_rt_000400 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000400", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000400: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000400

else := "JUNI-RT-000400: Not_Applicable — OOBM gateway role (declared) not configured: requirement not applicable" if fna_r_juni_rt_000400

else := "JUNI-RT-000400: Not_a_Finding" if r_juni_rt_000400

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000400", concat(", ", missing_r_juni_rt_000400)]) if count(missing_r_juni_rt_000400) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000400", concat(", ", sort([g | some g in groups_r_juni_rt_000400]))]) if count(groups_r_juni_rt_000400) > 0

else := "JUNI-RT-000400: check failed — every declared OOBM interface of an OOBM gateway must have an outbound filter of specific permits ending in a deny; and input.attest.oobm_forwards_only_management must be true (the OOBM outbound filter (or IPsec tunnel filter) permits only authorized management traffic)"

finding_r_juni_rt_000400 := {
	"vuln_id": "V-217045",
	"stig_id": "JUNI-RT-000400",
	"severity": "CAT II",
	"rule_title": "The Juniper out-of-band management (OOBM) gateway router must be configured to forward only authorized management traffic to the Network Operations Center (NOC).",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000400,
	"detail": detail_r_juni_rt_000400,
}

# JUNI-RT-000410 | V-217046 | CAT II | machine
# reads: routing-instances.instance[], protocols IGP interfaces
missing_r_juni_rt_000410 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "oobm_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000410 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000410 := _hidden_in_groups({"protocols/isis/interface", "protocols/ospf/area", "protocols/ospf3/area", "protocols/rip/interface", "routing-instances/instance"})

r_juni_rt_000410 if {
	count(missing_r_juni_rt_000410) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_role("oobm_gateway")
	count(_rt_decl_list("oobm_interfaces")) > 0
	every n in _rt_decl_list("oobm_interfaces") {
		_rt_oobm_separate(n)
	}
	_rt_role("oobm_gateway")
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000410) == 0
}

default na_r_juni_rt_000410 := false

na_r_juni_rt_000410 if {
	_rt_backbone
}

default fna_r_juni_rt_000410 := false

fna_r_juni_rt_000410 if {
	_na_evidence
	is_array(input.declared.router_roles)
	not _rt_role("oobm_gateway")
}

status_r_juni_rt_000410 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000410

else := "Not_Applicable" if fna_r_juni_rt_000410

else := "Not_a_Finding" if r_juni_rt_000410

else := "Open"

detail_r_juni_rt_000410 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000410", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000410: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000410

else := "JUNI-RT-000410: Not_Applicable — OOBM gateway role (declared) not configured: requirement not applicable" if fna_r_juni_rt_000410

else := "JUNI-RT-000410: Not_a_Finding" if r_juni_rt_000410

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000410", concat(", ", missing_r_juni_rt_000410)]) if count(missing_r_juni_rt_000410) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000410", concat(", ", sort([g | some g in groups_r_juni_rt_000410]))]) if count(groups_r_juni_rt_000410) > 0

else := "JUNI-RT-000410: check failed — every declared OOBM interface must be in a vrf/virtual-router instance running its own IGP and absent from the global IGP"

finding_r_juni_rt_000410 := {
	"vuln_id": "V-217046",
	"stig_id": "JUNI-RT-000410",
	"severity": "CAT II",
	"rule_title": "The Juniper out-of-band management (OOBM) gateway router must be configured to have separate IGP instances for the managed network and management network.",
	"check_type": "machine",
	"status": status_r_juni_rt_000410,
	"detail": detail_r_juni_rt_000410,
}

# JUNI-RT-000420 | V-217047 | CAT II | machine
# reads: routing-options.rib-groups, routing-instances
missing_r_juni_rt_000420 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "router_roles"], ["declared", "oobm_interfaces"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juni_rt_000420 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000420 := _hidden_in_groups({"routing-instances/instance", "routing-options/rib-groups"})

r_juni_rt_000420 if {
	count(missing_r_juni_rt_000420) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_role("oobm_gateway")
	_rt_no_leak
	_rt_role("oobm_gateway")
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000420) == 0
}

default na_r_juni_rt_000420 := false

na_r_juni_rt_000420 if {
	_rt_backbone
}

default fna_r_juni_rt_000420 := false

fna_r_juni_rt_000420 if {
	_na_evidence
	is_array(input.declared.router_roles)
	not _rt_role("oobm_gateway")
}

status_r_juni_rt_000420 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000420

else := "Not_Applicable" if fna_r_juni_rt_000420

else := "Not_a_Finding" if r_juni_rt_000420

else := "Open"

detail_r_juni_rt_000420 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000420", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000420: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000420

else := "JUNI-RT-000420: Not_Applicable — OOBM gateway role (declared) not configured: requirement not applicable" if fna_r_juni_rt_000420

else := "JUNI-RT-000420: Not_a_Finding" if r_juni_rt_000420

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000420", concat(", ", missing_r_juni_rt_000420)]) if count(missing_r_juni_rt_000420) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000420", concat(", ", sort([g | some g in groups_r_juni_rt_000420]))]) if count(groups_r_juni_rt_000420) > 0

else := "JUNI-RT-000420: check failed — no rib-group may import an OOBM instance's table together with another table, and the OOBM instance must have no instance-import/instance-export/auto-export"

finding_r_juni_rt_000420 := {
	"vuln_id": "V-217047",
	"stig_id": "JUNI-RT-000420",
	"severity": "CAT II",
	"rule_title": "The Juniper out-of-band management (OOBM) gateway router must be configured to not redistribute routes between the management network routing domain and the managed network routing domain.",
	"check_type": "machine",
	"status": status_r_juni_rt_000420,
	"detail": detail_r_juni_rt_000420,
}

# JUNI-RT-000430 | V-217048 | CAT II | machine+attestation
# reads: lo0 inbound filter
missing_r_juni_rt_000430 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000430 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000430 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list"})

r_juni_rt_000430 if {
	count(missing_r_juni_rt_000430) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_role("oobm_gateway")
	_rt_lo_src_restricted
	input.attest.lo0_sources_oobm_or_noc == true
	_rt_role("oobm_gateway")
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000430) == 0
}

default na_r_juni_rt_000430 := false

na_r_juni_rt_000430 if {
	_rt_backbone
}

default fna_r_juni_rt_000430 := false

fna_r_juni_rt_000430 if {
	_na_evidence
	is_array(input.declared.router_roles)
	not _rt_role("oobm_gateway")
}

status_r_juni_rt_000430 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000430

else := "Not_Applicable" if fna_r_juni_rt_000430

else := "Not_a_Finding" if r_juni_rt_000430

else := "Open"

detail_r_juni_rt_000430 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000430", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000430: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000430

else := "JUNI-RT-000430: Not_Applicable — OOBM gateway role (declared) not configured: requirement not applicable" if fna_r_juni_rt_000430

else := "JUNI-RT-000430: Not_a_Finding" if r_juni_rt_000430

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000430", concat(", ", missing_r_juni_rt_000430)]) if count(missing_r_juni_rt_000430) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000430", concat(", ", sort([g | some g in groups_r_juni_rt_000430]))]) if count(groups_r_juni_rt_000430) > 0

else := "JUNI-RT-000430: check failed — the lo0 inbound filter must deny 0.0.0.0/0 except the allowed sources (any protocol) before any permit, or name sources in every permitting term and end in a deny; and input.attest.lo0_sources_oobm_or_noc must be true (the sources the lo0 filter admits are the OOBM network and the NOC)"

finding_r_juni_rt_000430 := {
	"vuln_id": "V-217048",
	"stig_id": "JUNI-RT-000430",
	"severity": "CAT II",
	"rule_title": "The Juniper out-of-band management (OOBM) gateway router must be configured to block any traffic destined to itself that is not sourced from the OOBM network or the NOC.",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000430,
	"detail": detail_r_juni_rt_000430,
}

# JUNI-RT-000440 | V-217049 | CAT II | machine
# reads: management interfaces' inbound/outbound filters
missing_r_juni_rt_000440 := [concat(".", p) | some p in [["config"], ["declared", "oobm_interfaces"], ["declared", "true_oobm"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000440 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000440 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface"})

r_juni_rt_000440 if {
	count(missing_r_juni_rt_000440) == 0
	_full
	count(_rt_decl_list("oobm_interfaces")) > 0
	every n in _rt_decl_list("oobm_interfaces") {
		_rt_oobm_filtered(n)
	}
	is_boolean(input.declared.true_oobm)
	count(groups_r_juni_rt_000440) == 0
}

default na_r_juni_rt_000440 := false

na_r_juni_rt_000440 if {
	_rt_true_oobm
}

status_r_juni_rt_000440 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000440

else := "Not_a_Finding" if r_juni_rt_000440

else := "Open"

detail_r_juni_rt_000440 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000440", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000440: Not_Applicable — declared.true_oobm is true and every management interface is a dedicated management port (fxp0/em0/me0)" if na_r_juni_rt_000440

else := "JUNI-RT-000440: Not_a_Finding" if r_juni_rt_000440

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000440", concat(", ", missing_r_juni_rt_000440)]) if count(missing_r_juni_rt_000440) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000440", concat(", ", sort([g | some g in groups_r_juni_rt_000440]))]) if count(groups_r_juni_rt_000440) > 0

else := "JUNI-RT-000440: check failed — every declared management interface must have inbound and outbound filters permitting only ICMP or management ports and ending in a deny"

finding_r_juni_rt_000440 := {
	"vuln_id": "V-217049",
	"stig_id": "JUNI-RT-000440",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to only permit management traffic that ingresses and egresses the OOBM interface.",
	"check_type": "machine",
	"status": status_r_juni_rt_000440,
	"detail": detail_r_juni_rt_000440,
}

# JUNI-RT-000450 | V-217050 | CAT II | machine+attestation
# reads: security.ipsec, firewall filter terms then ipsec-sa
missing_r_juni_rt_000450 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000450 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000450 := _hidden_in_groups({"firewall/family", "firewall/filter", "security/ipsec/security-association"})

r_juni_rt_000450 if {
	count(missing_r_juni_rt_000450) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_role("noc_inband")
	_rt_ipsec_mgmt
	input.attest.all_inband_mgmt_via_ipsec == true
	_rt_role("noc_inband")
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000450) == 0
}

default na_r_juni_rt_000450 := false

na_r_juni_rt_000450 if {
	_rt_backbone
}

default fna_r_juni_rt_000450 := false

fna_r_juni_rt_000450 if {
	_na_evidence
	is_array(input.declared.router_roles)
	not _rt_role("noc_inband")
}

status_r_juni_rt_000450 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000450

else := "Not_Applicable" if fna_r_juni_rt_000450

else := "Not_a_Finding" if r_juni_rt_000450

else := "Open"

detail_r_juni_rt_000450 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000450", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000450: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000450

else := "JUNI-RT-000450: Not_Applicable — in-band NOC connectivity role (declared) not configured: requirement not applicable" if fna_r_juni_rt_000450

else := "JUNI-RT-000450: Not_a_Finding" if r_juni_rt_000450

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000450", concat(", ", missing_r_juni_rt_000450)]) if count(missing_r_juni_rt_000450) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000450", concat(", ", sort([g | some g in groups_r_juni_rt_000450]))]) if count(groups_r_juni_rt_000450) > 0

else := "JUNI-RT-000450: check failed — a router providing in-band NOC connectivity must send management traffic into a tunnel-mode IPsec SA by filter; and input.attest.all_inband_mgmt_via_ipsec must be true (all management traffic between the managed and management networks uses the tunnel)"

finding_r_juni_rt_000450 := {
	"vuln_id": "V-217050",
	"stig_id": "JUNI-RT-000450",
	"severity": "CAT II",
	"rule_title": "The Juniper router providing connectivity to the NOC must be configured to forward all in-band management traffic via an IPsec tunnel.",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000450,
	"detail": detail_r_juni_rt_000450,
}

# JUNI-RT-000460 | V-217051 | CAT III | machine
# reads: eBGP neighbors, interfaces' addresses and inbound filters
missing_r_juni_rt_000460 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000460 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000460 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface", "protocols", "routing-instances/instance"})

r_juni_rt_000460 if {
	count(missing_r_juni_rt_000460) == 0
	_full
	every x in _rt_ebgp_nbrs {
		_rt_gtsm(x)
	}
	count(_rt_ebgp_nbrs) > 0
	count(groups_r_juni_rt_000460) == 0
}

default fna_r_juni_rt_000460 := false

fna_r_juni_rt_000460 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ebgp_nbrs) == 0
	count(groups_r_juni_rt_000460) == 0
}

status_r_juni_rt_000460 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000460

else := "Not_a_Finding" if r_juni_rt_000460

else := "Open"

detail_r_juni_rt_000460 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000460", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000460: Not_Applicable — eBGP neighbor not configured: requirement not applicable" if fna_r_juni_rt_000460

else := "JUNI-RT-000460: Not_a_Finding" if r_juni_rt_000460

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000460", concat(", ", missing_r_juni_rt_000460)]) if count(missing_r_juni_rt_000460) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000460", concat(", ", sort([g | some g in groups_r_juni_rt_000460]))]) if count(groups_r_juni_rt_000460) > 0

else := "JUNI-RT-000460: check failed — every eBGP neighbor's connecting interface must drop BGP (port 179) with ttl-except 255 before any TCP permit"

finding_r_juni_rt_000460 := {
	"vuln_id": "V-217051",
	"stig_id": "JUNI-RT-000460",
	"severity": "CAT III",
	"rule_title": "The Juniper BGP router must be configured to enable the Generalized TTL Security Mechanism (GTSM).",
	"check_type": "machine",
	"status": status_r_juni_rt_000460,
	"detail": detail_r_juni_rt_000460,
}

# JUNI-RT-000470 | V-217052 | CAT II | machine+attestation
# reads: protocols.bgp authentication-key / authentication-key-chain, peer-as
missing_r_juni_rt_000470 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000470 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000470 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000470 if {
	count(missing_r_juni_rt_000470) == 0
	_full
	every x in _rt_ebgp_nbrs {
		_rt_bgp_auth(x)
	}
	not _rt_chain_shared
	input.attest.bgp_keys_unique_per_as == true
	count(_rt_ebgp_nbrs) > 0
	count(groups_r_juni_rt_000470) == 0
}

default fna_r_juni_rt_000470 := false

fna_r_juni_rt_000470 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ebgp_nbrs) == 0
	count(groups_r_juni_rt_000470) == 0
}

status_r_juni_rt_000470 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000470

else := "Not_a_Finding" if r_juni_rt_000470

else := "Open"

detail_r_juni_rt_000470 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000470", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000470: Not_Applicable — eBGP neighbor not configured: requirement not applicable" if fna_r_juni_rt_000470

else := "JUNI-RT-000470: Not_a_Finding" if r_juni_rt_000470

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000470", concat(", ", missing_r_juni_rt_000470)]) if count(missing_r_juni_rt_000470) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000470", concat(", ", sort([g | some g in groups_r_juni_rt_000470]))]) if count(groups_r_juni_rt_000470) > 0

else := "JUNI-RT-000470: check failed — every eBGP neighbor must authenticate and no key chain may be shared across peer ASes; and input.attest.bgp_keys_unique_per_as must be true (each peer AS uses a unique key (salted secrets cannot be compared from the configuration))"

finding_r_juni_rt_000470 := {
	"vuln_id": "V-217052",
	"stig_id": "JUNI-RT-000470",
	"severity": "CAT II",
	"rule_title": "The Juniper BGP router must be configured to use a unique key for each autonomous system (AS) that it peers with.",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000470,
	"detail": detail_r_juni_rt_000470,
}

# JUNI-RT-000480 | V-217053 | CAT II | machine
# reads: eBGP import policies, policy-options
missing_r_juni_rt_000480 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000480 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000480 := _hidden_in_groups({"policy-options/policy-statement", "policy-options/prefix-list", "protocols", "routing-instances/instance"})

r_juni_rt_000480 if {
	count(missing_r_juni_rt_000480) == 0
	_full
	every x in _rt_ebgp_nbrs {
		_rt_rejects_all(_rt_pols(x, "import"), _rt_bogons)
	}
	count(_rt_ebgp_nbrs) > 0
	count(groups_r_juni_rt_000480) == 0
}

default fna_r_juni_rt_000480 := false

fna_r_juni_rt_000480 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ebgp_nbrs) == 0
	count(groups_r_juni_rt_000480) == 0
}

status_r_juni_rt_000480 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000480

else := "Not_a_Finding" if r_juni_rt_000480

else := "Open"

detail_r_juni_rt_000480 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000480", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000480: Not_Applicable — eBGP neighbor not configured: requirement not applicable" if fna_r_juni_rt_000480

else := "JUNI-RT-000480: Not_a_Finding" if r_juni_rt_000480

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000480", concat(", ", missing_r_juni_rt_000480)]) if count(missing_r_juni_rt_000480) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000480", concat(", ", sort([g | some g in groups_r_juni_rt_000480]))]) if count(groups_r_juni_rt_000480) > 0

else := "JUNI-RT-000480: check failed — every eBGP neighbor's import policy chain must reject (prefix-list or route-filter) all 14 bogon prefixes"

finding_r_juni_rt_000480 := {
	"vuln_id": "V-217053",
	"stig_id": "JUNI-RT-000480",
	"severity": "CAT II",
	"rule_title": "The Juniper BGP router must be configured to reject inbound route advertisements for any Bogon prefixes.",
	"check_type": "machine",
	"status": status_r_juni_rt_000480,
	"detail": detail_r_juni_rt_000480,
}

# JUNI-RT-000490 | V-217054 | CAT II | machine
# reads: eBGP import policies, declared.local_prefixes
missing_r_juni_rt_000490 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "local_prefixes"]]; not _collected(p)]

default r_juni_rt_000490 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000490 := _hidden_in_groups({"policy-options/policy-statement", "policy-options/prefix-list", "protocols", "routing-instances/instance"})

r_juni_rt_000490 if {
	count(missing_r_juni_rt_000490) == 0
	_full
	every x in _rt_ebgp_nbrs {
		_rt_rejects_all(_rt_pols(x, "import"), {p | some p in _rt_decl_list("local_prefixes")})
	}
	count(_rt_ebgp_nbrs) > 0
	count(groups_r_juni_rt_000490) == 0
}

default fna_r_juni_rt_000490 := false

fna_r_juni_rt_000490 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ebgp_nbrs) == 0
	count(groups_r_juni_rt_000490) == 0
}

status_r_juni_rt_000490 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000490

else := "Not_a_Finding" if r_juni_rt_000490

else := "Open"

detail_r_juni_rt_000490 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000490", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000490: Not_Applicable — eBGP neighbor not configured: requirement not applicable" if fna_r_juni_rt_000490

else := "JUNI-RT-000490: Not_a_Finding" if r_juni_rt_000490

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000490", concat(", ", missing_r_juni_rt_000490)]) if count(missing_r_juni_rt_000490) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000490", concat(", ", sort([g | some g in groups_r_juni_rt_000490]))]) if count(groups_r_juni_rt_000490) > 0

else := "JUNI-RT-000490: check failed — every eBGP neighbor's import policy chain must reject every declared local-AS prefix"

finding_r_juni_rt_000490 := {
	"vuln_id": "V-217054",
	"stig_id": "JUNI-RT-000490",
	"severity": "CAT II",
	"rule_title": "The Juniper BGP router must be configured to reject inbound route advertisements for any prefixes belonging to the local autonomous system (AS).",
	"check_type": "machine",
	"status": status_r_juni_rt_000490,
	"detail": detail_r_juni_rt_000490,
}

# JUNI-RT-000500 | V-217055 | CAT II | machine+attestation
# reads: CE neighbors' import policies
missing_r_juni_rt_000500 := [concat(".", p) | some p in [["config"], ["declared", "ce_bgp_neighbors"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000500 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000500 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juni_rt_000500 if {
	count(missing_r_juni_rt_000500) == 0
	_full
	_rt_ce_declared_ok
	every x in _rt_ce_nbrs {
		_rt_allow_list_pol(_rt_pols(x, "import"), "prefix-list")
	}
	input.attest.ce_prefix_lists_match_allocation == true
	count(_rt_decl_list("ce_bgp_neighbors")) > 0
	count(groups_r_juni_rt_000500) == 0
}

default fna_r_juni_rt_000500 := false

fna_r_juni_rt_000500 if {
	_na_evidence
	is_array(input.declared.ce_bgp_neighbors)
	count(input.declared.ce_bgp_neighbors) == 0
}

status_r_juni_rt_000500 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000500

else := "Not_a_Finding" if r_juni_rt_000500

else := "Open"

detail_r_juni_rt_000500 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000500", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000500: Not_Applicable — CE BGP neighbor (declared.ce_bgp_neighbors empty) not configured: requirement not applicable" if fna_r_juni_rt_000500

else := "JUNI-RT-000500: Not_a_Finding" if r_juni_rt_000500

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000500", concat(", ", missing_r_juni_rt_000500)]) if count(missing_r_juni_rt_000500) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000500", concat(", ", sort([g | some g in groups_r_juni_rt_000500]))]) if count(groups_r_juni_rt_000500) > 0

else := "JUNI-RT-000500: check failed — every declared CE BGP neighbor (an eBGP neighbor) must import through a policy that accepts listed prefixes and rejects all else; and input.attest.ce_prefix_lists_match_allocation must be true (each CE's accepted prefix list holds only that customer's allocation)"

finding_r_juni_rt_000500 := {
	"vuln_id": "V-217055",
	"stig_id": "JUNI-RT-000500",
	"severity": "CAT II",
	"rule_title": "The Juniper BGP router must be configured to reject inbound route advertisements from a customer edge (CE) Juniper router for prefixes that are not allocated to that customer.",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000500,
	"detail": detail_r_juni_rt_000500,
}

# JUNI-RT-000510 | V-217056 | CAT II | machine+attestation
# reads: eBGP export policies
missing_r_juni_rt_000510 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juni_rt_000510 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000510 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juni_rt_000510 if {
	count(missing_r_juni_rt_000510) == 0
	_full
	every x in _rt_ebgp_nbrs {
		_rt_allow_list_pol(_rt_pols(x, "export"), "prefix-list")
	}
	input.attest.export_lists_local_and_customer == true
	count(_rt_ebgp_nbrs) > 0
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000510) == 0
}

default na_r_juni_rt_000510 := false

na_r_juni_rt_000510 if {
	_rt_backbone
}

default fna_r_juni_rt_000510 := false

fna_r_juni_rt_000510 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ebgp_nbrs) == 0
	count(groups_r_juni_rt_000510) == 0
}

status_r_juni_rt_000510 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000510

else := "Not_Applicable" if fna_r_juni_rt_000510

else := "Not_a_Finding" if r_juni_rt_000510

else := "Open"

detail_r_juni_rt_000510 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000510", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000510: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000510

else := "JUNI-RT-000510: Not_Applicable — eBGP neighbor not configured: requirement not applicable" if fna_r_juni_rt_000510

else := "JUNI-RT-000510: Not_a_Finding" if r_juni_rt_000510

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000510", concat(", ", missing_r_juni_rt_000510)]) if count(missing_r_juni_rt_000510) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000510", concat(", ", sort([g | some g in groups_r_juni_rt_000510]))]) if count(groups_r_juni_rt_000510) > 0

else := "JUNI-RT-000510: check failed — every eBGP neighbor's export chain must hold a policy accepting listed prefixes and rejecting all else; and input.attest.export_lists_local_and_customer must be true (the exported prefix lists hold only local-AS and customer prefixes)"

finding_r_juni_rt_000510 := {
	"vuln_id": "V-217056",
	"stig_id": "JUNI-RT-000510",
	"severity": "CAT II",
	"rule_title": "The Juniper BGP router must be configured to reject outbound route advertisements for any prefixes that do not belong to any customers or the local autonomous system (AS).",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000510,
	"detail": detail_r_juni_rt_000510,
}

# JUNI-RT-000520 | V-217057 | CAT II | machine
# reads: eBGP export policies, declared.core_prefixes
missing_r_juni_rt_000520 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "core_prefixes"]]; not _collected(p)]

default r_juni_rt_000520 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000520 := _hidden_in_groups({"policy-options/policy-statement", "policy-options/prefix-list", "protocols", "routing-instances/instance"})

r_juni_rt_000520 if {
	count(missing_r_juni_rt_000520) == 0
	_full
	every x in _rt_ebgp_nbrs {
		_rt_rejects_first(_rt_pols(x, "export"), {p | some p in _rt_decl_list("core_prefixes")})
	}
	count(_rt_ebgp_nbrs) > 0
	count(groups_r_juni_rt_000520) == 0
}

default fna_r_juni_rt_000520 := false

fna_r_juni_rt_000520 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ebgp_nbrs) == 0
	count(groups_r_juni_rt_000520) == 0
}

status_r_juni_rt_000520 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000520

else := "Not_a_Finding" if r_juni_rt_000520

else := "Open"

detail_r_juni_rt_000520 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000520", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000520: Not_Applicable — eBGP neighbor not configured: requirement not applicable" if fna_r_juni_rt_000520

else := "JUNI-RT-000520: Not_a_Finding" if r_juni_rt_000520

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000520", concat(", ", missing_r_juni_rt_000520)]) if count(missing_r_juni_rt_000520) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000520", concat(", ", sort([g | some g in groups_r_juni_rt_000520]))]) if count(groups_r_juni_rt_000520) > 0

else := "JUNI-RT-000520: check failed — every eBGP neighbor's export chain must reject every declared IP-core prefix before any accepting term"

finding_r_juni_rt_000520 := {
	"vuln_id": "V-217057",
	"stig_id": "JUNI-RT-000520",
	"severity": "CAT II",
	"rule_title": "The Juniper BGP router must be configured to reject outbound route advertisements for any prefixes belonging to the IP core.",
	"check_type": "machine",
	"status": status_r_juni_rt_000520,
	"detail": detail_r_juni_rt_000520,
}

# JUNI-RT-000530 | V-217058 | CAT III | machine
# reads: protocols.bgp enforce-first-as
missing_r_juni_rt_000530 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000530 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000530 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000530 if {
	count(missing_r_juni_rt_000530) == 0
	_full
	every x in _rt_ebgp_nbrs {
		_rt_eff_on(x, "enforce-first-as")
	}
	count(_rt_ebgp_nbrs) > 0
	count(groups_r_juni_rt_000530) == 0
}

default fna_r_juni_rt_000530 := false

fna_r_juni_rt_000530 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ebgp_nbrs) == 0
	count(groups_r_juni_rt_000530) == 0
}

status_r_juni_rt_000530 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000530

else := "Not_a_Finding" if r_juni_rt_000530

else := "Open"

detail_r_juni_rt_000530 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000530", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000530: Not_Applicable — eBGP neighbor not configured: requirement not applicable" if fna_r_juni_rt_000530

else := "JUNI-RT-000530: Not_a_Finding" if r_juni_rt_000530

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000530", concat(", ", missing_r_juni_rt_000530)]) if count(missing_r_juni_rt_000530) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000530", concat(", ", sort([g | some g in groups_r_juni_rt_000530]))]) if count(groups_r_juni_rt_000530) > 0

else := "JUNI-RT-000530: check failed — enforce-first-as must be set (bgp, group or neighbor) for every eBGP neighbor"

finding_r_juni_rt_000530 := {
	"vuln_id": "V-217058",
	"stig_id": "JUNI-RT-000530",
	"severity": "CAT III",
	"rule_title": "The Juniper BGP router must be configured to reject route advertisements from BGP peers that do not list their autonomous system (AS) number as the first AS in the AS_PATH attribute.",
	"check_type": "machine",
	"status": status_r_juni_rt_000530,
	"detail": detail_r_juni_rt_000530,
}

# JUNI-RT-000535 | V-217059 | CAT III | machine+attestation
# reads: CE neighbors' import policies, policy-options.as-path
missing_r_juni_rt_000535 := [concat(".", p) | some p in [["config"], ["declared", "ce_bgp_neighbors"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000535 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000535 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juni_rt_000535 if {
	count(missing_r_juni_rt_000535) == 0
	_full
	_rt_ce_declared_ok
	every x in _rt_ce_nbrs {
		_rt_allow_list_pol(_rt_pols(x, "import"), "as-path")
	}
	input.attest.ce_as_path_matches_customer == true
	count(_rt_decl_list("ce_bgp_neighbors")) > 0
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000535) == 0
}

default na_r_juni_rt_000535 := false

na_r_juni_rt_000535 if {
	_rt_backbone
}

default fna_r_juni_rt_000535 := false

fna_r_juni_rt_000535 if {
	_na_evidence
	is_array(input.declared.ce_bgp_neighbors)
	count(input.declared.ce_bgp_neighbors) == 0
}

status_r_juni_rt_000535 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000535

else := "Not_Applicable" if fna_r_juni_rt_000535

else := "Not_a_Finding" if r_juni_rt_000535

else := "Open"

detail_r_juni_rt_000535 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000535", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000535: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000535

else := "JUNI-RT-000535: Not_Applicable — CE BGP neighbor (declared.ce_bgp_neighbors empty) not configured: requirement not applicable" if fna_r_juni_rt_000535

else := "JUNI-RT-000535: Not_a_Finding" if r_juni_rt_000535

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000535", concat(", ", missing_r_juni_rt_000535)]) if count(missing_r_juni_rt_000535) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000535", concat(", ", sort([g | some g in groups_r_juni_rt_000535]))]) if count(groups_r_juni_rt_000535) > 0

else := "JUNI-RT-000535: check failed — every declared CE BGP neighbor must import through a policy accepting from an as-path and rejecting all else; and input.attest.ce_as_path_matches_customer must be true (each as-path expression matches only that customer's AS)"

finding_r_juni_rt_000535 := {
	"vuln_id": "V-217059",
	"stig_id": "JUNI-RT-000535",
	"severity": "CAT III",
	"rule_title": "The Juniper BGP router must be configured to reject route advertisements from CE routers with an originating AS in the AS_PATH attribute that does not belong to that customer.",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000535,
	"detail": detail_r_juni_rt_000535,
}

# JUNI-RT-000540 | V-217060 | CAT II | machine
# reads: protocols.bgp family inet/inet6 unicast prefix-limit
missing_r_juni_rt_000540 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000540 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000540 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000540 if {
	count(missing_r_juni_rt_000540) == 0
	_full
	every x in _rt_ebgp_nbrs {
		_rt_plim_ok(x)
	}
	count(_rt_ebgp_nbrs) > 0
	count(groups_r_juni_rt_000540) == 0
}

default fna_r_juni_rt_000540 := false

fna_r_juni_rt_000540 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ebgp_nbrs) == 0
	count(groups_r_juni_rt_000540) == 0
}

status_r_juni_rt_000540 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000540

else := "Not_a_Finding" if r_juni_rt_000540

else := "Open"

detail_r_juni_rt_000540 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000540", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000540: Not_Applicable — eBGP neighbor not configured: requirement not applicable" if fna_r_juni_rt_000540

else := "JUNI-RT-000540: Not_a_Finding" if r_juni_rt_000540

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000540", concat(", ", missing_r_juni_rt_000540)]) if count(missing_r_juni_rt_000540) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000540", concat(", ", sort([g | some g in groups_r_juni_rt_000540]))]) if count(groups_r_juni_rt_000540) > 0

else := "JUNI-RT-000540: check failed — every eBGP neighbor must have prefix-limit or accepted-prefix-limit maximum on each unicast family"

finding_r_juni_rt_000540 := {
	"vuln_id": "V-217060",
	"stig_id": "JUNI-RT-000540",
	"severity": "CAT II",
	"rule_title": "The Juniper BGP router must be configured to use the maximum prefixes feature to protect against route table flooding and prefix de-aggregation attacks.",
	"check_type": "machine",
	"status": status_r_juni_rt_000540,
	"detail": detail_r_juni_rt_000540,
}

# JUNI-RT-000550 | V-217061 | CAT III | machine
# reads: eBGP import policies route-filter
missing_r_juni_rt_000550 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juni_rt_000550 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000550 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juni_rt_000550 if {
	count(missing_r_juni_rt_000550) == 0
	_full
	every x in _rt_ebgp_nbrs {
		_rt_long_reject(_rt_pols(x, "import"))
	}
	count(_rt_ebgp_nbrs) > 0
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000550) == 0
}

default na_r_juni_rt_000550 := false

na_r_juni_rt_000550 if {
	_rt_backbone
}

default fna_r_juni_rt_000550 := false

fna_r_juni_rt_000550 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ebgp_nbrs) == 0
	count(groups_r_juni_rt_000550) == 0
}

status_r_juni_rt_000550 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000550

else := "Not_Applicable" if fna_r_juni_rt_000550

else := "Not_a_Finding" if r_juni_rt_000550

else := "Open"

detail_r_juni_rt_000550 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000550", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000550: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000550

else := "JUNI-RT-000550: Not_Applicable — eBGP neighbor not configured: requirement not applicable" if fna_r_juni_rt_000550

else := "JUNI-RT-000550: Not_a_Finding" if r_juni_rt_000550

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000550", concat(", ", missing_r_juni_rt_000550)]) if count(missing_r_juni_rt_000550) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000550", concat(", ", sort([g | some g in groups_r_juni_rt_000550]))]) if count(groups_r_juni_rt_000550) > 0

else := "JUNI-RT-000550: check failed — every eBGP neighbor's import chain must reject route-filter 0.0.0.0/0 prefix-length-range /N-/32 with N <= 25"

finding_r_juni_rt_000550 := {
	"vuln_id": "V-217061",
	"stig_id": "JUNI-RT-000550",
	"severity": "CAT III",
	"rule_title": "The Juniper BGP router must be configured to limit the prefix size on any inbound route advertisement to /24 or the least significant prefixes issued to the customer.",
	"check_type": "machine",
	"status": status_r_juni_rt_000550,
	"detail": detail_r_juni_rt_000550,
}

# JUNI-RT-000560 | V-217062 | CAT III | machine
# reads: protocols.bgp internal groups local-address, lo0 addresses
missing_r_juni_rt_000560 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000560 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000560 := _hidden_in_groups({"interfaces/interface", "protocols", "routing-instances/instance"})

r_juni_rt_000560 if {
	count(missing_r_juni_rt_000560) == 0
	_full
	every x in _rt_ibgp_nbrs {
		_rt_eff(x, "local-address") in _rt_lo_addrs
	}
	count(_rt_ibgp_nbrs) > 0
	count(groups_r_juni_rt_000560) == 0
}

default fna_r_juni_rt_000560 := false

fna_r_juni_rt_000560 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ibgp_nbrs) == 0
	count(groups_r_juni_rt_000560) == 0
}

status_r_juni_rt_000560 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000560

else := "Not_a_Finding" if r_juni_rt_000560

else := "Open"

detail_r_juni_rt_000560 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000560", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000560: Not_Applicable — iBGP neighbor not configured: requirement not applicable" if fna_r_juni_rt_000560

else := "JUNI-RT-000560: Not_a_Finding" if r_juni_rt_000560

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000560", concat(", ", missing_r_juni_rt_000560)]) if count(missing_r_juni_rt_000560) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000560", concat(", ", sort([g | some g in groups_r_juni_rt_000560]))]) if count(groups_r_juni_rt_000560) > 0

else := "JUNI-RT-000560: check failed — every iBGP neighbor's local-address must be a lo0 address"

finding_r_juni_rt_000560 := {
	"vuln_id": "V-217062",
	"stig_id": "JUNI-RT-000560",
	"severity": "CAT III",
	"rule_title": "The Juniper BGP router must be configured to use its loopback address as the source address for iBGP peering sessions.",
	"check_type": "machine",
	"status": status_r_juni_rt_000560,
	"detail": detail_r_juni_rt_000560,
}

# JUNI-RT-000570 | V-217063 | CAT III | machine
# reads: protocols.ldp, routing-options.router-id, lo0 addresses
missing_r_juni_rt_000570 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000570 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000570 := _hidden_in_groups({"interfaces/interface", "protocols", "routing-instances/instance", "routing-options/router-id"})

r_juni_rt_000570 if {
	count(missing_r_juni_rt_000570) == 0
	_full
	_rt_ldp_lo
	_rt_uses("ldp")
	count(groups_r_juni_rt_000570) == 0
}

default fna_r_juni_rt_000570 := false

fna_r_juni_rt_000570 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("ldp")
	not _rt_uses("ldp")
	count(groups_r_juni_rt_000570) == 0
}

status_r_juni_rt_000570 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000570

else := "Not_a_Finding" if r_juni_rt_000570

else := "Open"

detail_r_juni_rt_000570 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000570", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000570: Not_Applicable — LDP not configured: requirement not applicable" if fna_r_juni_rt_000570

else := "JUNI-RT-000570: Not_a_Finding" if r_juni_rt_000570

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000570", concat(", ", missing_r_juni_rt_000570)]) if count(missing_r_juni_rt_000570) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000570", concat(", ", sort([g | some g in groups_r_juni_rt_000570]))]) if count(groups_r_juni_rt_000570) > 0

else := "JUNI-RT-000570: check failed — with LDP: lo0 has an inet address, router-id (if set) is a lo0 address, and LDP transport-address is router-id or a lo0 address"

finding_r_juni_rt_000570 := {
	"vuln_id": "V-217063",
	"stig_id": "JUNI-RT-000570",
	"severity": "CAT III",
	"rule_title": "The Juniper MPLS router must be configured to use its loopback address as the source address for LDP peering sessions.",
	"check_type": "machine",
	"status": status_r_juni_rt_000570,
	"detail": detail_r_juni_rt_000570,
}

# JUNI-RT-000580 | V-217064 | CAT III | machine
# reads: protocols ospf/isis interfaces, ldp interfaces
missing_r_juni_rt_000580 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000580 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000580 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000580 if {
	count(missing_r_juni_rt_000580) == 0
	_full
	_rt_ldp_sync
	_rt_uses("ldp")
	count(groups_r_juni_rt_000580) == 0
}

default fna_r_juni_rt_000580 := false

fna_r_juni_rt_000580 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("ldp")
	not _rt_uses("ldp")
	count(groups_r_juni_rt_000580) == 0
}

status_r_juni_rt_000580 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000580

else := "Not_a_Finding" if r_juni_rt_000580

else := "Open"

detail_r_juni_rt_000580 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000580", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000580: Not_Applicable — LDP not configured: requirement not applicable" if fna_r_juni_rt_000580

else := "JUNI-RT-000580: Not_a_Finding" if r_juni_rt_000580

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000580", concat(", ", missing_r_juni_rt_000580)]) if count(missing_r_juni_rt_000580) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000580", concat(", ", sort([g | some g in groups_r_juni_rt_000580]))]) if count(groups_r_juni_rt_000580) > 0

else := "JUNI-RT-000580: check failed — every OSPF/IS-IS interface that also runs LDP must have ldp-synchronization"

finding_r_juni_rt_000580 := {
	"vuln_id": "V-217064",
	"stig_id": "JUNI-RT-000580",
	"severity": "CAT III",
	"rule_title": "The Juniper MPLS router must be configured to synchronize IGP and LDP to minimize packet loss when an IGP adjacency is established prior to LDP peers completing label exchange.",
	"check_type": "machine",
	"status": status_r_juni_rt_000580,
	"detail": detail_r_juni_rt_000580,
}

# JUNI-RT-000590 | V-217065 | CAT III | machine
# reads: protocols.rsvp.interface[]
missing_r_juni_rt_000590 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000590 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000590 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000590 if {
	count(missing_r_juni_rt_000590) == 0
	_full
	_rt_rsvp_rr
	_rt_uses("rsvp")
	count(groups_r_juni_rt_000590) == 0
}

default fna_r_juni_rt_000590 := false

fna_r_juni_rt_000590 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("rsvp")
	not _rt_uses("rsvp")
	count(groups_r_juni_rt_000590) == 0
}

status_r_juni_rt_000590 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000590

else := "Not_a_Finding" if r_juni_rt_000590

else := "Open"

detail_r_juni_rt_000590 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000590", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000590: Not_Applicable — RSVP not configured: requirement not applicable" if fna_r_juni_rt_000590

else := "JUNI-RT-000590: Not_a_Finding" if r_juni_rt_000590

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000590", concat(", ", missing_r_juni_rt_000590)]) if count(missing_r_juni_rt_000590) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000590", concat(", ", sort([g | some g in groups_r_juni_rt_000590]))]) if count(groups_r_juni_rt_000590) > 0

else := "JUNI-RT-000590: check failed — every RSVP interface must have aggregate and reliable"

finding_r_juni_rt_000590 := {
	"vuln_id": "V-217065",
	"stig_id": "JUNI-RT-000590",
	"severity": "CAT III",
	"rule_title": "The Juniper MPLS router with RSVP-TE enabled must be configured to enable refresh reduction features.",
	"check_type": "machine",
	"status": status_r_juni_rt_000590,
	"detail": detail_r_juni_rt_000590,
}

# JUNI-RT-000600 | V-217066 | CAT II | machine
# reads: protocols.mpls.no-propagate-ttl
missing_r_juni_rt_000600 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000600 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000600 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000600 if {
	count(missing_r_juni_rt_000600) == 0
	_full
	_rt_mpls_no_ttl
	_rt_uses("mpls")
	count(groups_r_juni_rt_000600) == 0
}

default fna_r_juni_rt_000600 := false

fna_r_juni_rt_000600 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("mpls")
	not _rt_uses("mpls")
	count(groups_r_juni_rt_000600) == 0
}

status_r_juni_rt_000600 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000600

else := "Not_a_Finding" if r_juni_rt_000600

else := "Open"

detail_r_juni_rt_000600 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000600", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000600: Not_Applicable — MPLS not configured: requirement not applicable" if fna_r_juni_rt_000600

else := "JUNI-RT-000600: Not_a_Finding" if r_juni_rt_000600

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000600", concat(", ", missing_r_juni_rt_000600)]) if count(missing_r_juni_rt_000600) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000600", concat(", ", sort([g | some g in groups_r_juni_rt_000600]))]) if count(groups_r_juni_rt_000600) > 0

else := "JUNI-RT-000600: check failed — every MPLS stanza must have no-propagate-ttl"

finding_r_juni_rt_000600 := {
	"vuln_id": "V-217066",
	"stig_id": "JUNI-RT-000600",
	"severity": "CAT II",
	"rule_title": "The Juniper MPLS router must be configured to have TTL Propagation disabled.",
	"check_type": "machine",
	"status": status_r_juni_rt_000600,
	"detail": detail_r_juni_rt_000600,
}

# JUNI-RT-000610 | V-217067 | CAT I | machine
# reads: routing-instances.instance[].interface, declared.vrf_plan
missing_r_juni_rt_000610 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "vrf_plan"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000610 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000610 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000610 if {
	count(missing_r_juni_rt_000610) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_pe
	_rt_vrf_bound
	_rt_pe
	count(groups_r_juni_rt_000610) == 0
}

default fna_r_juni_rt_000610 := false

fna_r_juni_rt_000610 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _rt_pe
	count(groups_r_juni_rt_000610) == 0
}

status_r_juni_rt_000610 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000610

else := "Not_a_Finding" if r_juni_rt_000610

else := "Open"

detail_r_juni_rt_000610 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000610", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000610: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juni_rt_000610

else := "JUNI-RT-000610: Not_a_Finding" if r_juni_rt_000610

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000610", concat(", ", missing_r_juni_rt_000610)]) if count(missing_r_juni_rt_000610) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000610", concat(", ", sort([g | some g in groups_r_juni_rt_000610]))]) if count(groups_r_juni_rt_000610) > 0

else := "JUNI-RT-000610: check failed — every VPN instance must be in declared.vrf_plan, every planned instance configured, interfaces equal to the plan"

finding_r_juni_rt_000610 := {
	"vuln_id": "V-217067",
	"stig_id": "JUNI-RT-000610",
	"severity": "CAT I",
	"rule_title": "The Juniper PE router must be configured to have each Virtual Routing and Forwarding (VRF) instance bound to the appropriate physical or logical interfaces to maintain traffic separation between all MPLS L3VPNs.",
	"check_type": "machine",
	"status": status_r_juni_rt_000610,
	"detail": detail_r_juni_rt_000610,
}

# JUNI-RT-000620 | V-217068 | CAT I | machine
# reads: routing-instances.instance[].vrf-target
missing_r_juni_rt_000620 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "vrf_plan"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000620 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000620 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000620 if {
	count(missing_r_juni_rt_000620) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_pe
	_rt_plan_covers
	every ri in _rt_vpn_ris {
		_rt_rt_ok(ri)
	}
	_rt_pe
	count(groups_r_juni_rt_000620) == 0
}

default fna_r_juni_rt_000620 := false

fna_r_juni_rt_000620 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _rt_pe
	count(groups_r_juni_rt_000620) == 0
}

status_r_juni_rt_000620 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000620

else := "Not_a_Finding" if r_juni_rt_000620

else := "Open"

detail_r_juni_rt_000620 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000620", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000620: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juni_rt_000620

else := "JUNI-RT-000620: Not_a_Finding" if r_juni_rt_000620

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000620", concat(", ", missing_r_juni_rt_000620)]) if count(missing_r_juni_rt_000620) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000620", concat(", ", sort([g | some g in groups_r_juni_rt_000620]))]) if count(groups_r_juni_rt_000620) > 0

else := "JUNI-RT-000620: check failed — every VPN instance's vrf-target must equal its declared route_target"

finding_r_juni_rt_000620 := {
	"vuln_id": "V-217068",
	"stig_id": "JUNI-RT-000620",
	"severity": "CAT I",
	"rule_title": "The Juniper PE router must be configured to have each Virtual Routing and Forwarding (VRF) instance with the appropriate Route Target (RT).",
	"check_type": "machine",
	"status": status_r_juni_rt_000620,
	"detail": detail_r_juni_rt_000620,
}

# JUNI-RT-000630 | V-217069 | CAT II | machine
# reads: routing-instances.instance[].route-distinguisher
missing_r_juni_rt_000630 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "vrf_plan"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000630 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000630 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000630 if {
	count(missing_r_juni_rt_000630) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_pe
	_rt_plan_covers
	every ri in _rt_vpn_ris {
		_rt_rd_ok(ri)
	}
	_rt_pe
	count(groups_r_juni_rt_000630) == 0
}

default fna_r_juni_rt_000630 := false

fna_r_juni_rt_000630 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _rt_pe
	count(groups_r_juni_rt_000630) == 0
}

status_r_juni_rt_000630 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000630

else := "Not_a_Finding" if r_juni_rt_000630

else := "Open"

detail_r_juni_rt_000630 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000630", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000630: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juni_rt_000630

else := "JUNI-RT-000630: Not_a_Finding" if r_juni_rt_000630

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000630", concat(", ", missing_r_juni_rt_000630)]) if count(missing_r_juni_rt_000630) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000630", concat(", ", sort([g | some g in groups_r_juni_rt_000630]))]) if count(groups_r_juni_rt_000630) > 0

else := "JUNI-RT-000630: check failed — every VPN instance's route-distinguisher must equal its declared route_distinguisher"

finding_r_juni_rt_000630 := {
	"vuln_id": "V-217069",
	"stig_id": "JUNI-RT-000630",
	"severity": "CAT II",
	"rule_title": "The Juniper PE router must be configured to have each VRF with the appropriate Route Distinguisher (RD).",
	"check_type": "machine",
	"status": status_r_juni_rt_000630,
	"detail": detail_r_juni_rt_000630,
}

# JUNI-RT-000640 | V-217070 | CAT II | machine
# reads: protocols.l2circuit, vpls neighbors, ldp sessions
missing_r_juni_rt_000640 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000640 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000640 := _hidden_in_groups({"protocols", "routing-instances/instance", "security/authentication-key-chains/key-chain"})

r_juni_rt_000640 if {
	count(missing_r_juni_rt_000640) == 0
	_full
	_rt_tldp_auth
	count(_rt_tldp_peers) > 0
	count(groups_r_juni_rt_000640) == 0
}

default fna_r_juni_rt_000640 := false

fna_r_juni_rt_000640 if {
	_na_evidence
	_rt_roots_ok
	_rt_l2c_typed
	count(_rt_tldp_peers) == 0
	count(groups_r_juni_rt_000640) == 0
}

status_r_juni_rt_000640 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000640

else := "Not_a_Finding" if r_juni_rt_000640

else := "Open"

detail_r_juni_rt_000640 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000640", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000640: Not_Applicable — targeted LDP peer (l2circuit / LDP VPLS) not configured: requirement not applicable" if fna_r_juni_rt_000640

else := "JUNI-RT-000640: Not_a_Finding" if r_juni_rt_000640

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000640", concat(", ", missing_r_juni_rt_000640)]) if count(missing_r_juni_rt_000640) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000640", concat(", ", sort([g | some g in groups_r_juni_rt_000640]))]) if count(groups_r_juni_rt_000640) > 0

else := "JUNI-RT-000640: check failed — every targeted LDP peer (l2circuit / LDP VPLS neighbor) must have an LDP session with a key chain and authentication-algorithm hmac-sha-1-96 or aes-128-cmac-96"

finding_r_juni_rt_000640 := {
	"vuln_id": "V-217070",
	"stig_id": "JUNI-RT-000640",
	"severity": "CAT II",
	"rule_title": "The Juniper PE router providing MPLS Layer 2 Virtual Private Network (L2VPN) services must be configured to authenticate targeted Label Distribution Protocol (LDP) sessions used to exchange virtual circuit (VC) information using a FIPS-approved message authentication code algorithm.",
	"check_type": "machine",
	"status": status_r_juni_rt_000640,
	"detail": detail_r_juni_rt_000640,
}

# JUNI-RT-000650 | V-217071 | CAT I | machine
# reads: protocols.l2circuit, declared.l2circuit_plan
missing_r_juni_rt_000650 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "router_roles"], ["declared", "l2circuit_plan"]]; not _collected(p)]

default r_juni_rt_000650 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000650 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000650 if {
	count(missing_r_juni_rt_000650) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_pe
	_rt_l2c_plan
	_rt_vc_ok
	_rt_pe
	count(groups_r_juni_rt_000650) == 0
}

default fna_r_juni_rt_000650 := false

fna_r_juni_rt_000650 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _rt_pe
	count(groups_r_juni_rt_000650) == 0
}

status_r_juni_rt_000650 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000650

else := "Not_a_Finding" if r_juni_rt_000650

else := "Open"

detail_r_juni_rt_000650 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000650", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000650: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juni_rt_000650

else := "JUNI-RT-000650: Not_a_Finding" if r_juni_rt_000650

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000650", concat(", ", missing_r_juni_rt_000650)]) if count(missing_r_juni_rt_000650) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000650", concat(", ", sort([g | some g in groups_r_juni_rt_000650]))]) if count(groups_r_juni_rt_000650) > 0

else := "JUNI-RT-000650: check failed — every l2circuit interface must match declared.l2circuit_plan (neighbor, VC ID) and every planned circuit be configured"

finding_r_juni_rt_000650 := {
	"vuln_id": "V-217071",
	"stig_id": "JUNI-RT-000650",
	"severity": "CAT I",
	"rule_title": "The Juniper PE router providing MPLS Virtual Private Wire Service (VPWS) must be configured to have the appropriate virtual circuit identification (VC ID) for each attachment circuit.",
	"check_type": "machine",
	"status": status_r_juni_rt_000650,
	"detail": detail_r_juni_rt_000650,
}

# JUNI-RT-000660 | V-217072 | CAT I | machine
# reads: routing-instances vpls vpls-id, interface
missing_r_juni_rt_000660 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "vrf_plan"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000660 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000660 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000660 if {
	count(missing_r_juni_rt_000660) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_pe
	_rt_plan_covers
	every ri in _rt_vpls_ris {
		_rt_vpls_id_ok(ri)
		_rt_ri_ifs(ri) == _rt_plan_ifs(_name(ri))
	}
	_rt_pe
	count(groups_r_juni_rt_000660) == 0
}

default fna_r_juni_rt_000660 := false

fna_r_juni_rt_000660 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _rt_pe
	count(groups_r_juni_rt_000660) == 0
}

status_r_juni_rt_000660 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000660

else := "Not_a_Finding" if r_juni_rt_000660

else := "Open"

detail_r_juni_rt_000660 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000660", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000660: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juni_rt_000660

else := "JUNI-RT-000660: Not_a_Finding" if r_juni_rt_000660

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000660", concat(", ", missing_r_juni_rt_000660)]) if count(missing_r_juni_rt_000660) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000660", concat(", ", sort([g | some g in groups_r_juni_rt_000660]))]) if count(groups_r_juni_rt_000660) > 0

else := "JUNI-RT-000660: check failed — every VPLS instance's vpls-id and attachment interfaces must equal the declared plan"

finding_r_juni_rt_000660 := {
	"vuln_id": "V-217072",
	"stig_id": "JUNI-RT-000660",
	"severity": "CAT I",
	"rule_title": "The Juniper PE router providing Virtual Private LAN Services (VPLS) must be configured to have all attachment circuits defined to the routing instance with the globally unique VPLS ID assigned for each customer VLAN.",
	"check_type": "machine",
	"status": status_r_juni_rt_000660,
	"detail": detail_r_juni_rt_000660,
}

# JUNI-RT-000680 | V-217073 | CAT II | machine
# reads: routing-instances vpls forwarding-options, firewall family vpls, policers
missing_r_juni_rt_000680 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000680 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000680 := _hidden_in_groups({"firewall/family/vpls/filter", "firewall/policer", "protocols", "routing-instances/instance"})

r_juni_rt_000680 if {
	count(missing_r_juni_rt_000680) == 0
	_full
	every ri in _rt_vpls_ris {
		_rt_storm(ri)
	}
	count(_rt_vpls_ris) > 0
	count(groups_r_juni_rt_000680) == 0
}

default fna_r_juni_rt_000680 := false

fna_r_juni_rt_000680 if {
	_na_evidence
	_rt_roots_ok
	count(_rt_vpls_ris) == 0
	count(groups_r_juni_rt_000680) == 0
}

status_r_juni_rt_000680 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000680

else := "Not_a_Finding" if r_juni_rt_000680

else := "Open"

detail_r_juni_rt_000680 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000680", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000680: Not_Applicable — VPLS instance not configured: requirement not applicable" if fna_r_juni_rt_000680

else := "JUNI-RT-000680: Not_a_Finding" if r_juni_rt_000680

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000680", concat(", ", missing_r_juni_rt_000680)]) if count(missing_r_juni_rt_000680) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000680", concat(", ", sort([g | some g in groups_r_juni_rt_000680]))]) if count(groups_r_juni_rt_000680) > 0

else := "JUNI-RT-000680: check failed — every VPLS instance must have a flood input filter policing broadcast, multicast and unknown-unicast with configured policers"

finding_r_juni_rt_000680 := {
	"vuln_id": "V-217073",
	"stig_id": "JUNI-RT-000680",
	"severity": "CAT II",
	"rule_title": "The Juniper PE router providing Virtual Private LAN Services (VPLS) must be configured to have traffic storm control thresholds on CE-facing interfaces.",
	"check_type": "machine",
	"status": status_r_juni_rt_000680,
	"detail": detail_r_juni_rt_000680,
}

# JUNI-RT-000690 | V-217074 | CAT III | machine
# reads: routing-instances vpls protocols pim-snooping
missing_r_juni_rt_000690 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000690 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000690 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000690 if {
	count(missing_r_juni_rt_000690) == 0
	_full
	every ri in _rt_vpls_ris {
		_on_in(ri, ["protocols", "pim-snooping"])
	}
	count(_rt_vpls_ris) > 0
	count(groups_r_juni_rt_000690) == 0
}

default fna_r_juni_rt_000690 := false

fna_r_juni_rt_000690 if {
	_na_evidence
	_rt_roots_ok
	count(_rt_vpls_ris) == 0
	count(groups_r_juni_rt_000690) == 0
}

status_r_juni_rt_000690 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000690

else := "Not_a_Finding" if r_juni_rt_000690

else := "Open"

detail_r_juni_rt_000690 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000690", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000690: Not_Applicable — VPLS instance not configured: requirement not applicable" if fna_r_juni_rt_000690

else := "JUNI-RT-000690: Not_a_Finding" if r_juni_rt_000690

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000690", concat(", ", missing_r_juni_rt_000690)]) if count(missing_r_juni_rt_000690) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000690", concat(", ", sort([g | some g in groups_r_juni_rt_000690]))]) if count(groups_r_juni_rt_000690) > 0

else := "JUNI-RT-000690: check failed — every VPLS instance must have protocols pim-snooping"

finding_r_juni_rt_000690 := {
	"vuln_id": "V-217074",
	"stig_id": "JUNI-RT-000690",
	"severity": "CAT III",
	"rule_title": "The Juniper PE router must be configured to implement Protocol Independent Multicast (PIM) snooping for each Virtual Private LAN Services (VPLS) bridge domain.",
	"check_type": "machine",
	"status": status_r_juni_rt_000690,
	"detail": detail_r_juni_rt_000690,
}

# JUNI-RT-000700 | V-217075 | CAT II | machine
# reads: routing-instances vpls mac-table-size
missing_r_juni_rt_000700 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000700 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000700 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000700 if {
	count(missing_r_juni_rt_000700) == 0
	_full
	every ri in _rt_vpls_ris {
		_rt_mac_limit(ri)
	}
	count(_rt_vpls_ris) > 0
	count(groups_r_juni_rt_000700) == 0
}

default fna_r_juni_rt_000700 := false

fna_r_juni_rt_000700 if {
	_na_evidence
	_rt_roots_ok
	count(_rt_vpls_ris) == 0
	count(groups_r_juni_rt_000700) == 0
}

status_r_juni_rt_000700 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000700

else := "Not_a_Finding" if r_juni_rt_000700

else := "Open"

detail_r_juni_rt_000700 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000700", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000700: Not_Applicable — VPLS instance not configured: requirement not applicable" if fna_r_juni_rt_000700

else := "JUNI-RT-000700: Not_a_Finding" if r_juni_rt_000700

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000700", concat(", ", missing_r_juni_rt_000700)]) if count(missing_r_juni_rt_000700) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000700", concat(", ", sort([g | some g in groups_r_juni_rt_000700]))]) if count(groups_r_juni_rt_000700) > 0

else := "JUNI-RT-000700: check failed — every VPLS instance must set protocols vpls mac-table-size"

finding_r_juni_rt_000700 := {
	"vuln_id": "V-217075",
	"stig_id": "JUNI-RT-000700",
	"severity": "CAT II",
	"rule_title": "The Juniper PE router must be configured to limit the number of MAC addresses it can learn for each Virtual Private LAN Services (VPLS) bridge domain.",
	"check_type": "machine",
	"status": status_r_juni_rt_000700,
	"detail": detail_r_juni_rt_000700,
}

# JUNI-RT-000710 | V-217076 | CAT I | machine
# reads: CE-facing inbound filters, declared.core_prefixes
missing_r_juni_rt_000710 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "ce_facing_interfaces"], ["declared", "core_prefixes"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000710 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000710 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list", "protocols", "routing-instances/instance"})

r_juni_rt_000710 if {
	count(missing_r_juni_rt_000710) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_pe
	count(_rt_decl_list("ce_facing_interfaces")) > 0
	every n in _rt_decl_list("ce_facing_interfaces") {
		_rt_core_blocked(n)
	}
	_rt_pe
	count(groups_r_juni_rt_000710) == 0
}

default fna_r_juni_rt_000710 := false

fna_r_juni_rt_000710 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _rt_pe
	count(groups_r_juni_rt_000710) == 0
}

status_r_juni_rt_000710 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000710

else := "Not_a_Finding" if r_juni_rt_000710

else := "Open"

detail_r_juni_rt_000710 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000710", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000710: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juni_rt_000710

else := "JUNI-RT-000710: Not_a_Finding" if r_juni_rt_000710

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000710", concat(", ", missing_r_juni_rt_000710)]) if count(missing_r_juni_rt_000710) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000710", concat(", ", sort([g | some g in groups_r_juni_rt_000710]))]) if count(groups_r_juni_rt_000710) > 0

else := "JUNI-RT-000710: check failed — every declared CE-facing interface's inbound filter must discard and log destinations covering every declared core prefix before any permit"

finding_r_juni_rt_000710 := {
	"vuln_id": "V-217076",
	"stig_id": "JUNI-RT-000710",
	"severity": "CAT I",
	"rule_title": "The Juniper PE router must be configured to block any traffic that is destined to IP core infrastructure.",
	"check_type": "machine",
	"status": status_r_juni_rt_000710,
	"detail": detail_r_juni_rt_000710,
}

# JUNI-RT-000720 | V-217077 | CAT II | machine
# reads: CE-facing family inet rpf-check
missing_r_juni_rt_000720 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "ce_facing_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000720 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000720 := _hidden_in_groups({"interfaces/interface", "protocols", "routing-instances/instance"})

r_juni_rt_000720 if {
	count(missing_r_juni_rt_000720) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_pe
	count(_rt_decl_list("ce_facing_interfaces")) > 0
	every n in _rt_decl_list("ce_facing_interfaces") {
		_rt_loose(n)
	}
	_rt_pe
	count(groups_r_juni_rt_000720) == 0
}

default fna_r_juni_rt_000720 := false

fna_r_juni_rt_000720 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _rt_pe
	count(groups_r_juni_rt_000720) == 0
}

status_r_juni_rt_000720 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000720

else := "Not_a_Finding" if r_juni_rt_000720

else := "Open"

detail_r_juni_rt_000720 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000720", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000720: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juni_rt_000720

else := "JUNI-RT-000720: Not_a_Finding" if r_juni_rt_000720

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000720", concat(", ", missing_r_juni_rt_000720)]) if count(missing_r_juni_rt_000720) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000720", concat(", ", sort([g | some g in groups_r_juni_rt_000720]))]) if count(groups_r_juni_rt_000720) > 0

else := "JUNI-RT-000720: check failed — every declared CE-facing interface must have rpf-check mode loose"

finding_r_juni_rt_000720 := {
	"vuln_id": "V-217077",
	"stig_id": "JUNI-RT-000720",
	"severity": "CAT II",
	"rule_title": "The Juniper PE router must be configured with Unicast Reverse Path Forwarding (uRPF) loose mode enabled on all CE-facing interfaces.",
	"check_type": "machine",
	"status": status_r_juni_rt_000720,
	"detail": detail_r_juni_rt_000720,
}

# JUNI-RT-000730 | V-217078 | CAT II | machine
# reads: CE-facing inbound filters
missing_r_juni_rt_000730 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "ce_facing_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000730 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000730 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface", "protocols", "routing-instances/instance"})

r_juni_rt_000730 if {
	count(missing_r_juni_rt_000730) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_pe
	count(_rt_decl_list("ce_facing_interfaces")) > 0
	every n in _rt_decl_list("ce_facing_interfaces") {
		_rt_ipopt_drop(n)
	}
	_rt_pe
	count(groups_r_juni_rt_000730) == 0
}

default fna_r_juni_rt_000730 := false

fna_r_juni_rt_000730 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _rt_pe
	count(groups_r_juni_rt_000730) == 0
}

status_r_juni_rt_000730 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000730

else := "Not_a_Finding" if r_juni_rt_000730

else := "Open"

detail_r_juni_rt_000730 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000730", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000730: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juni_rt_000730

else := "JUNI-RT-000730: Not_a_Finding" if r_juni_rt_000730

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000730", concat(", ", missing_r_juni_rt_000730)]) if count(missing_r_juni_rt_000730) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000730", concat(", ", sort([g | some g in groups_r_juni_rt_000730]))]) if count(groups_r_juni_rt_000730) > 0

else := "JUNI-RT-000730: check failed — every declared CE-facing interface's inbound filter must discard/reject ip-options any before any permit"

finding_r_juni_rt_000730 := {
	"vuln_id": "V-217078",
	"stig_id": "JUNI-RT-000730",
	"severity": "CAT II",
	"rule_title": "The Juniper PE router must be configured to ignore or block all packets with any IP options.",
	"check_type": "machine",
	"status": status_r_juni_rt_000730,
	"detail": detail_r_juni_rt_000730,
}

# JUNI-RT-000740 | V-217079 | CAT III | machine+attestation
# reads: class-of-service.interfaces
missing_r_juni_rt_000740 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000740 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000740 := _hidden_in_groups({"class-of-service/interfaces", "interfaces/interface", "protocols", "routing-instances/instance"})

r_juni_rt_000740 if {
	count(missing_r_juni_rt_000740) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_pe
	_rt_ba_all
	input.attest.qos_per_gtp_0009 == true
	_rt_pe
	count(groups_r_juni_rt_000740) == 0
}

default fna_r_juni_rt_000740 := false

fna_r_juni_rt_000740 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _rt_pe
	count(groups_r_juni_rt_000740) == 0
}

status_r_juni_rt_000740 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000740

else := "Not_a_Finding" if r_juni_rt_000740

else := "Open"

detail_r_juni_rt_000740 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000740", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000740: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juni_rt_000740

else := "JUNI-RT-000740: Not_a_Finding" if r_juni_rt_000740

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000740", concat(", ", missing_r_juni_rt_000740)]) if count(missing_r_juni_rt_000740) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000740", concat(", ", sort([g | some g in groups_r_juni_rt_000740]))]) if count(groups_r_juni_rt_000740) > 0

else := "JUNI-RT-000740: check failed — every interface must have a BA classifier (class-of-service interfaces, or all); and input.attest.qos_per_gtp_0009 must be true (the QoS policy follows the QoS GIG Technical Profile (GTP-0009))"

finding_r_juni_rt_000740 := {
	"vuln_id": "V-217079",
	"stig_id": "JUNI-RT-000740",
	"severity": "CAT III",
	"rule_title": "The Juniper PE router must be configured to enforce a Quality-of-Service (QoS) policy in accordance with the QoS GIG Technical Profile.",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000740,
	"detail": detail_r_juni_rt_000740,
}

# JUNI-RT-000750 | V-217080 | CAT III | machine+attestation
# reads: class-of-service.interfaces
missing_r_juni_rt_000750 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000750 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000750 := _hidden_in_groups({"class-of-service/interfaces", "interfaces/interface"})

r_juni_rt_000750 if {
	count(missing_r_juni_rt_000750) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_role("p")
	_rt_ba_all
	input.attest.qos_per_gtp_0009 == true
	_rt_role("p")
	count(groups_r_juni_rt_000750) == 0
}

default fna_r_juni_rt_000750 := false

fna_r_juni_rt_000750 if {
	_na_evidence
	is_array(input.declared.router_roles)
	not _rt_role("p")
}

status_r_juni_rt_000750 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000750

else := "Not_a_Finding" if r_juni_rt_000750

else := "Open"

detail_r_juni_rt_000750 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000750", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000750: Not_Applicable — P role (declared) not configured: requirement not applicable" if fna_r_juni_rt_000750

else := "JUNI-RT-000750: Not_a_Finding" if r_juni_rt_000750

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000750", concat(", ", missing_r_juni_rt_000750)]) if count(missing_r_juni_rt_000750) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000750", concat(", ", sort([g | some g in groups_r_juni_rt_000750]))]) if count(groups_r_juni_rt_000750) > 0

else := "JUNI-RT-000750: check failed — a P router must have a BA classifier on every interface; and input.attest.qos_per_gtp_0009 must be true (the QoS policy follows the QoS GIG Technical Profile (GTP-0009))"

finding_r_juni_rt_000750 := {
	"vuln_id": "V-217080",
	"stig_id": "JUNI-RT-000750",
	"severity": "CAT III",
	"rule_title": "The Juniper P router must be configured to enforce a Quality-of-Service (QoS) policy in accordance with the QoS GIG Technical Profile.",
	"check_type": "machine+attestation",
	"status": status_r_juni_rt_000750,
	"detail": detail_r_juni_rt_000750,
}

# JUNI-RT-000770 | V-217081 | CAT II | machine
# reads: class-of-service, firewall MF classifier
missing_r_juni_rt_000770 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "core_facing_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000770 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000770 := _hidden_in_groups({"class-of-service/classifiers/dscp", "class-of-service/forwarding-classes/class", "class-of-service/forwarding-classes/queue", "class-of-service/interfaces", "class-of-service/rewrite-rules/dscp", "class-of-service/scheduler-maps", "class-of-service/schedulers", "firewall/family", "firewall/filter", "interfaces/interface", "protocols", "routing-instances/instance"})

r_juni_rt_000770 if {
	count(missing_r_juni_rt_000770) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_pe
	_rt_scavenger_pe
	_rt_pe_or_p
	count(groups_r_juni_rt_000770) == 0
}

r_juni_rt_000770 if {
	count(missing_r_juni_rt_000770) == 0
	_full
	is_array(input.declared.router_roles)
	not _rt_pe
	_rt_role("p")
	_rt_scavenger_p
	_rt_pe_or_p
	count(groups_r_juni_rt_000770) == 0
}

default fna_r_juni_rt_000770 := false

fna_r_juni_rt_000770 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _rt_pe_or_p
	count(groups_r_juni_rt_000770) == 0
}

status_r_juni_rt_000770 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000770

else := "Not_a_Finding" if r_juni_rt_000770

else := "Open"

detail_r_juni_rt_000770 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000770", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000770: Not_Applicable — PE or P role not configured: requirement not applicable" if fna_r_juni_rt_000770

else := "JUNI-RT-000770: Not_a_Finding" if r_juni_rt_000770

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000770", concat(", ", missing_r_juni_rt_000770)]) if count(missing_r_juni_rt_000770) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000770", concat(", ", sort([g | some g in groups_r_juni_rt_000770]))]) if count(groups_r_juni_rt_000770) > 0

else := "JUNI-RT-000770: check failed — forwarding class CS1; PE: MF classifier (dscp cs1 -> CS1), CS1 BA classifier, scheduler-map and rewrite rule on every declared core-facing interface; P: CS1 BA classifier on every interface"

finding_r_juni_rt_000770 := {
	"vuln_id": "V-217081",
	"stig_id": "JUNI-RT-000770",
	"severity": "CAT II",
	"rule_title": "The Juniper PE router must be configured to enforce a Quality-of-Service (QoS) policy to limit the effects of packet flooding denial-of-service (DoS) attacks.",
	"check_type": "machine",
	"status": status_r_juni_rt_000770,
	"detail": detail_r_juni_rt_000770,
}

# JUNI-RT-000780 | V-217082 | CAT II | machine
# reads: protocols.pim.interface[]
missing_r_juni_rt_000780 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "multicast_interfaces"]]; not _collected(p)]

default r_juni_rt_000780 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000780 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000780 if {
	count(missing_r_juni_rt_000780) == 0
	_full
	every e in _rt_pim_ifs {
		_rt_pim_if_ok(e)
	}
	count(groups_r_juni_rt_000780) == 0
}

status_r_juni_rt_000780 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juni_rt_000780

else := "Open"

detail_r_juni_rt_000780 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000780", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000780: Not_a_Finding" if r_juni_rt_000780

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000780", concat(", ", missing_r_juni_rt_000780)]) if count(missing_r_juni_rt_000780) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000780", concat(", ", sort([g | some g in groups_r_juni_rt_000780]))]) if count(groups_r_juni_rt_000780) > 0

else := "JUNI-RT-000780: check failed — PIM may be enabled only on declared multicast interfaces (no interface all)"

finding_r_juni_rt_000780 := {
	"vuln_id": "V-217082",
	"stig_id": "JUNI-RT-000780",
	"severity": "CAT II",
	"rule_title": "The Juniper multicast router must be configured to disable Protocol Independent Multicast (PIM) on all interfaces that are not required to support multicast routing.",
	"check_type": "machine",
	"status": status_r_juni_rt_000780,
	"detail": detail_r_juni_rt_000780,
}

# JUNI-RT-000790 | V-217083 | CAT II | machine
# reads: protocols.pim.interface[].neighbor-policy
missing_r_juni_rt_000790 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juni_rt_000790 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000790 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juni_rt_000790 if {
	count(missing_r_juni_rt_000790) == 0
	_full
	every e in _rt_pim_ifs {
		_rt_pim_nbr_pol(e)
	}
	_rt_uses("pim")
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juni_rt_000790) == 0
}

default na_r_juni_rt_000790 := false

na_r_juni_rt_000790 if {
	_rt_backbone
}

default fna_r_juni_rt_000790 := false

fna_r_juni_rt_000790 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("pim")
	not _rt_uses("pim")
	count(groups_r_juni_rt_000790) == 0
}

status_r_juni_rt_000790 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000790

else := "Not_Applicable" if fna_r_juni_rt_000790

else := "Not_a_Finding" if r_juni_rt_000790

else := "Open"

detail_r_juni_rt_000790 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000790", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000790: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juni_rt_000790

else := "JUNI-RT-000790: Not_Applicable — PIM not configured: requirement not applicable" if fna_r_juni_rt_000790

else := "JUNI-RT-000790: Not_a_Finding" if r_juni_rt_000790

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000790", concat(", ", missing_r_juni_rt_000790)]) if count(missing_r_juni_rt_000790) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000790", concat(", ", sort([g | some g in groups_r_juni_rt_000790]))]) if count(groups_r_juni_rt_000790) > 0

else := "JUNI-RT-000790: check failed — every enabled PIM interface must have a neighbor-policy naming a configured policy"

finding_r_juni_rt_000790 := {
	"vuln_id": "V-217083",
	"stig_id": "JUNI-RT-000790",
	"severity": "CAT II",
	"rule_title": "The Juniper multicast router must be configured to bind a Protocol Independent Multicast (PIM) neighbor filter to interfaces that have PIM enabled.",
	"check_type": "machine",
	"status": status_r_juni_rt_000790,
	"detail": detail_r_juni_rt_000790,
}

# JUNI-RT-000800 | V-217084 | CAT III | machine
# reads: routing-options.multicast.scope[]
missing_r_juni_rt_000800 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000800 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000800 := _hidden_in_groups({"routing-options/multicast/scope"})

r_juni_rt_000800 if {
	count(missing_r_juni_rt_000800) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_role("multicast_edge")
	_rt_admin_scope
	_rt_role("multicast_edge")
	count(groups_r_juni_rt_000800) == 0
}

default fna_r_juni_rt_000800 := false

fna_r_juni_rt_000800 if {
	_na_evidence
	is_array(input.declared.router_roles)
	not _rt_role("multicast_edge")
}

status_r_juni_rt_000800 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000800

else := "Not_a_Finding" if r_juni_rt_000800

else := "Open"

detail_r_juni_rt_000800 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000800", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000800: Not_Applicable — multicast domain edge role (declared) not configured: requirement not applicable" if fna_r_juni_rt_000800

else := "JUNI-RT-000800: Not_a_Finding" if r_juni_rt_000800

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000800", concat(", ", missing_r_juni_rt_000800)]) if count(missing_r_juni_rt_000800) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000800", concat(", ", sort([g | some g in groups_r_juni_rt_000800]))]) if count(groups_r_juni_rt_000800) > 0

else := "JUNI-RT-000800: check failed — a multicast domain edge router must have a routing-options multicast scope for 239.0.0.0/8 on interfaces"

finding_r_juni_rt_000800 := {
	"vuln_id": "V-217084",
	"stig_id": "JUNI-RT-000800",
	"severity": "CAT III",
	"rule_title": "The Juniper multicast edge router must be configured to establish boundaries for administratively scoped multicast traffic.",
	"check_type": "machine",
	"status": status_r_juni_rt_000800,
	"detail": detail_r_juni_rt_000800,
}

# JUNI-RT-000810 | V-217085 | CAT III | machine
# reads: protocols.pim.rp.local, routing-options.multicast.forwarding-cache
missing_r_juni_rt_000810 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000810 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000810 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000810 if {
	count(missing_r_juni_rt_000810) == 0
	_full
	_rt_rp
	_n(["routing-options", "multicast", "forwarding-cache", "threshold", "suppress"]) > 0
	_rt_rp
}

default fna_r_juni_rt_000810 := false

fna_r_juni_rt_000810 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("pim")
	not _rt_rp
	count(groups_r_juni_rt_000810) == 0
}

status_r_juni_rt_000810 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000810

else := "Not_a_Finding" if r_juni_rt_000810

else := "Open"

detail_r_juni_rt_000810 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000810", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000810: Not_Applicable — PIM rendezvous point (pim rp local) not configured: requirement not applicable" if fna_r_juni_rt_000810

else := "JUNI-RT-000810: Not_a_Finding" if r_juni_rt_000810

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000810", concat(", ", missing_r_juni_rt_000810)]) if count(missing_r_juni_rt_000810) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000810", concat(", ", sort([g | some g in groups_r_juni_rt_000810]))]) if count(groups_r_juni_rt_000810) > 0

else := "JUNI-RT-000810: check failed — an RP (pim rp local) must set routing-options multicast forwarding-cache threshold suppress"

finding_r_juni_rt_000810 := {
	"vuln_id": "V-217085",
	"stig_id": "JUNI-RT-000810",
	"severity": "CAT III",
	"rule_title": "The Juniper multicast Rendezvous Point (RP) router must be configured to limit the multicast forwarding cache so that its resources are not saturated by managing an overwhelming number of Protocol Independent Multicast (PIM) and Multicast Source Discovery Protocol (MSDP) source-active entries.",
	"check_type": "machine",
	"status": status_r_juni_rt_000810,
	"detail": detail_r_juni_rt_000810,
}

# JUNI-RT-000820 | V-217086 | CAT III | machine
# reads: protocols.pim.rp.rp-register-policy, policy-options
missing_r_juni_rt_000820 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000820 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000820 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juni_rt_000820 if {
	count(missing_r_juni_rt_000820) == 0
	_full
	_rt_rp_register_ok
	_rt_rp
	count(groups_r_juni_rt_000820) == 0
}

default fna_r_juni_rt_000820 := false

fna_r_juni_rt_000820 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("pim")
	not _rt_rp
	count(groups_r_juni_rt_000820) == 0
}

status_r_juni_rt_000820 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000820

else := "Not_a_Finding" if r_juni_rt_000820

else := "Open"

detail_r_juni_rt_000820 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000820", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000820: Not_Applicable — PIM rendezvous point (pim rp local) not configured: requirement not applicable" if fna_r_juni_rt_000820

else := "JUNI-RT-000820: Not_a_Finding" if r_juni_rt_000820

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000820", concat(", ", missing_r_juni_rt_000820)]) if count(missing_r_juni_rt_000820) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000820", concat(", ", sort([g | some g in groups_r_juni_rt_000820]))]) if count(groups_r_juni_rt_000820) > 0

else := "JUNI-RT-000820: check failed — an RP must have an rp-register-policy rejecting bad groups (route-filter) and bad sources (source-address-filter)"

finding_r_juni_rt_000820 := {
	"vuln_id": "V-217086",
	"stig_id": "JUNI-RT-000820",
	"severity": "CAT III",
	"rule_title": "The Juniper multicast Rendezvous Point (RP) router must be configured to filter Protocol Independent Multicast (PIM) Register messages received from the Designated Router (DR) for any undesirable multicast groups and sources.",
	"check_type": "machine",
	"status": status_r_juni_rt_000820,
	"detail": detail_r_juni_rt_000820,
}

# JUNI-RT-000830 | V-217087 | CAT III | machine
# reads: protocols.pim.import, policy-options
missing_r_juni_rt_000830 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000830 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000830 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juni_rt_000830 if {
	count(missing_r_juni_rt_000830) == 0
	_full
	every p in _rt_proto("pim") {
		_rt_rp_join_one(p)
	}
	_rt_rp
	count(groups_r_juni_rt_000830) == 0
}

default fna_r_juni_rt_000830 := false

fna_r_juni_rt_000830 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("pim")
	not _rt_rp
	count(groups_r_juni_rt_000830) == 0
}

status_r_juni_rt_000830 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000830

else := "Not_a_Finding" if r_juni_rt_000830

else := "Open"

detail_r_juni_rt_000830 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000830", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000830: Not_Applicable — PIM rendezvous point (pim rp local) not configured: requirement not applicable" if fna_r_juni_rt_000830

else := "JUNI-RT-000830: Not_a_Finding" if r_juni_rt_000830

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000830", concat(", ", missing_r_juni_rt_000830)]) if count(missing_r_juni_rt_000830) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000830", concat(", ", sort([g | some g in groups_r_juni_rt_000830]))]) if count(groups_r_juni_rt_000830) > 0

else := "JUNI-RT-000830: check failed — an RP must have a pim import policy rejecting undesirable groups (route-filter)"

finding_r_juni_rt_000830 := {
	"vuln_id": "V-217087",
	"stig_id": "JUNI-RT-000830",
	"severity": "CAT III",
	"rule_title": "The Juniper multicast Rendezvous Point (RP) router must be configured to filter Protocol Independent Multicast (PIM) Join messages received from the Designated Juniper router (DR) for any undesirable multicast groups.",
	"check_type": "machine",
	"status": status_r_juni_rt_000830,
	"detail": detail_r_juni_rt_000830,
}

# JUNI-RT-000840 | V-217088 | CAT II | machine
# reads: protocols.pim.rp.register-limit
missing_r_juni_rt_000840 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000840 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000840 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000840 if {
	count(missing_r_juni_rt_000840) == 0
	_full
	every p in _rt_proto("pim") {
		_rt_rp_limit_one(p)
	}
	_rt_rp
	count(groups_r_juni_rt_000840) == 0
}

default fna_r_juni_rt_000840 := false

fna_r_juni_rt_000840 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("pim")
	not _rt_rp
	count(groups_r_juni_rt_000840) == 0
}

status_r_juni_rt_000840 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000840

else := "Not_a_Finding" if r_juni_rt_000840

else := "Open"

detail_r_juni_rt_000840 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000840", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000840: Not_Applicable — PIM rendezvous point (pim rp local) not configured: requirement not applicable" if fna_r_juni_rt_000840

else := "JUNI-RT-000840: Not_a_Finding" if r_juni_rt_000840

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000840", concat(", ", missing_r_juni_rt_000840)]) if count(missing_r_juni_rt_000840) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000840", concat(", ", sort([g | some g in groups_r_juni_rt_000840]))]) if count(groups_r_juni_rt_000840) > 0

else := "JUNI-RT-000840: check failed — an RP must set pim rp register-limit maximum"

finding_r_juni_rt_000840 := {
	"vuln_id": "V-217088",
	"stig_id": "JUNI-RT-000840",
	"severity": "CAT II",
	"rule_title": "The Juniper multicast Rendezvous Point (RP) must be configured to rate limit the number of Protocol Independent Multicast (PIM) Register messages.",
	"check_type": "machine",
	"status": status_r_juni_rt_000840,
	"detail": detail_r_juni_rt_000840,
}

# JUNI-RT-000850 | V-217089 | CAT III | machine
# reads: protocols.igmp/mld interface group-policy
missing_r_juni_rt_000850 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "multicast_asm"]]; not _collected(p)]

default r_juni_rt_000850 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000850 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juni_rt_000850 if {
	count(missing_r_juni_rt_000850) == 0
	_full
	_rt_igmp_filters("route-filter")
	count(_rt_igmp_ifs) > 0
	is_boolean(input.declared.multicast_asm)
	count(groups_r_juni_rt_000850) == 0
}

default na_r_juni_rt_000850 := false

na_r_juni_rt_000850 if {
	input.declared.multicast_asm == true
	_rt_rp_any
}

default fna_r_juni_rt_000850 := false

fna_r_juni_rt_000850 if {
	_na_evidence
	_rt_roots_ok
	_rt_igmp_typed
	_rt_proto_typed("pim")
	count(_rt_igmp_ifs) == 0
	not _rt_uses("pim")
	count(groups_r_juni_rt_000850) == 0
}

status_r_juni_rt_000850 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000850

else := "Not_Applicable" if fna_r_juni_rt_000850

else := "Not_a_Finding" if r_juni_rt_000850

else := "Open"

detail_r_juni_rt_000850 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000850", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000850: Not_Applicable — declared.multicast_asm is true and an RP is configured: Any Source Multicast, filtering is done by the RP" if na_r_juni_rt_000850

else := "JUNI-RT-000850: Not_Applicable — IGMP/MLD interface (and PIM) not configured: requirement not applicable" if fna_r_juni_rt_000850

else := "JUNI-RT-000850: Not_a_Finding" if r_juni_rt_000850

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000850", concat(", ", missing_r_juni_rt_000850)]) if count(missing_r_juni_rt_000850) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000850", concat(", ", sort([g | some g in groups_r_juni_rt_000850]))]) if count(groups_r_juni_rt_000850) > 0

else := "JUNI-RT-000850: check failed — every IGMP/MLD interface must have a group-policy that rejects unapproved groups (route-filter) or accepts only approved ones"

finding_r_juni_rt_000850 := {
	"vuln_id": "V-217089",
	"stig_id": "JUNI-RT-000850",
	"severity": "CAT III",
	"rule_title": "The Juniper multicast Designated Router (DR) must be configured to filter the Internet Group Management Protocol (IGMP) and Multicast Listener Discovery (MLD) Report messages to allow hosts to join only multicast groups that have been approved by the organization.",
	"check_type": "machine",
	"status": status_r_juni_rt_000850,
	"detail": detail_r_juni_rt_000850,
}

# JUNI-RT-000860 | V-217090 | CAT II | machine
# reads: protocols.igmp/mld interface group-policy
missing_r_juni_rt_000860 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "multicast_asm"]]; not _collected(p)]

default r_juni_rt_000860 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000860 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juni_rt_000860 if {
	count(missing_r_juni_rt_000860) == 0
	_full
	_rt_igmp_filters("source-address-filter")
	count(_rt_igmp_ifs) > 0
	is_boolean(input.declared.multicast_asm)
	count(groups_r_juni_rt_000860) == 0
}

default na_r_juni_rt_000860 := false

na_r_juni_rt_000860 if {
	input.declared.multicast_asm == true
	_rt_rp_any
}

default fna_r_juni_rt_000860 := false

fna_r_juni_rt_000860 if {
	_na_evidence
	_rt_roots_ok
	_rt_igmp_typed
	_rt_proto_typed("pim")
	count(_rt_igmp_ifs) == 0
	not _rt_uses("pim")
	count(groups_r_juni_rt_000860) == 0
}

status_r_juni_rt_000860 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juni_rt_000860

else := "Not_Applicable" if fna_r_juni_rt_000860

else := "Not_a_Finding" if r_juni_rt_000860

else := "Open"

detail_r_juni_rt_000860 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000860", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000860: Not_Applicable — declared.multicast_asm is true and an RP is configured: Any Source Multicast, filtering is done by the RP" if na_r_juni_rt_000860

else := "JUNI-RT-000860: Not_Applicable — IGMP/MLD interface (and PIM) not configured: requirement not applicable" if fna_r_juni_rt_000860

else := "JUNI-RT-000860: Not_a_Finding" if r_juni_rt_000860

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000860", concat(", ", missing_r_juni_rt_000860)]) if count(missing_r_juni_rt_000860) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000860", concat(", ", sort([g | some g in groups_r_juni_rt_000860]))]) if count(groups_r_juni_rt_000860) > 0

else := "JUNI-RT-000860: check failed — every IGMP/MLD interface must have a group-policy that rejects unapproved sources (source-address-filter) or accepts only approved ones"

finding_r_juni_rt_000860 := {
	"vuln_id": "V-217090",
	"stig_id": "JUNI-RT-000860",
	"severity": "CAT II",
	"rule_title": "The Juniper multicast Designated Router (DR) must be configured to filter the Internet Group Management Protocol (IGMP) and Multicast Listener Discovery (MLD) Report messages to allow hosts to join a multicast group only from sources that have been approved by the organization.",
	"check_type": "machine",
	"status": status_r_juni_rt_000860,
	"detail": detail_r_juni_rt_000860,
}

# JUNI-RT-000870 | V-217091 | CAT II | machine
# reads: protocols.igmp/mld interface group-limit
missing_r_juni_rt_000870 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000870 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000870 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000870 if {
	count(missing_r_juni_rt_000870) == 0
	_full
	every e in _rt_igmp_ifs {
		_n_in(e, ["group-limit"]) > 0
	}
	count(_rt_igmp_ifs) > 0
	count(groups_r_juni_rt_000870) == 0
}

default fna_r_juni_rt_000870 := false

fna_r_juni_rt_000870 if {
	_na_evidence
	_rt_roots_ok
	_rt_igmp_typed
	_rt_proto_typed("pim")
	count(_rt_igmp_ifs) == 0
	not _rt_uses("pim")
	count(groups_r_juni_rt_000870) == 0
}

status_r_juni_rt_000870 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000870

else := "Not_a_Finding" if r_juni_rt_000870

else := "Open"

detail_r_juni_rt_000870 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000870", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000870: Not_Applicable — IGMP/MLD interface (and PIM) not configured: requirement not applicable" if fna_r_juni_rt_000870

else := "JUNI-RT-000870: Not_a_Finding" if r_juni_rt_000870

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000870", concat(", ", missing_r_juni_rt_000870)]) if count(missing_r_juni_rt_000870) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000870", concat(", ", sort([g | some g in groups_r_juni_rt_000870]))]) if count(groups_r_juni_rt_000870) > 0

else := "JUNI-RT-000870: check failed — every IGMP/MLD interface must set group-limit"

finding_r_juni_rt_000870 := {
	"vuln_id": "V-217091",
	"stig_id": "JUNI-RT-000870",
	"severity": "CAT II",
	"rule_title": "The Juniper multicast Designated Router (DR) must be configured to limit the number of mroute states resulting from Internet Group Management Protocol (IGMP) and Multicast Listener Discovery (MLD) Host Membership Reports.",
	"check_type": "machine",
	"status": status_r_juni_rt_000870,
	"detail": detail_r_juni_rt_000870,
}

# JUNI-RT-000880 | V-217092 | CAT II | machine
# reads: protocols.pim.spt-threshold
missing_r_juni_rt_000880 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000880 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000880 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juni_rt_000880 if {
	count(missing_r_juni_rt_000880) == 0
	_full
	every p in _rt_proto("pim") {
		_rt_spt_inf(p)
	}
	_rt_uses("pim")
	count(groups_r_juni_rt_000880) == 0
}

default fna_r_juni_rt_000880 := false

fna_r_juni_rt_000880 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("pim")
	not _rt_uses("pim")
	count(groups_r_juni_rt_000880) == 0
}

status_r_juni_rt_000880 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000880

else := "Not_a_Finding" if r_juni_rt_000880

else := "Open"

detail_r_juni_rt_000880 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000880", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000880: Not_Applicable — PIM not configured: requirement not applicable" if fna_r_juni_rt_000880

else := "JUNI-RT-000880: Not_a_Finding" if r_juni_rt_000880

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000880", concat(", ", missing_r_juni_rt_000880)]) if count(missing_r_juni_rt_000880) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000880", concat(", ", sort([g | some g in groups_r_juni_rt_000880]))]) if count(groups_r_juni_rt_000880) > 0

else := "JUNI-RT-000880: check failed — every PIM stanza must set spt-threshold infinity to a configured policy accepting groups/sources"

finding_r_juni_rt_000880 := {
	"vuln_id": "V-217092",
	"stig_id": "JUNI-RT-000880",
	"severity": "CAT II",
	"rule_title": "The Juniper multicast Designated Router (DR) must be configured to set the shortest-path tree (SPT) threshold to infinity to minimalize source-group (S, G) state within the multicast topology where Any Source Multicast (ASM) is deployed.",
	"check_type": "machine",
	"status": status_r_juni_rt_000880,
	"detail": detail_r_juni_rt_000880,
}

# JUNI-RT-000890 | V-217093 | CAT II | machine
# reads: protocols.msdp peers, lo0 inbound filter
missing_r_juni_rt_000890 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000890 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000890 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list", "protocols", "routing-instances/instance"})

r_juni_rt_000890 if {
	count(missing_r_juni_rt_000890) == 0
	_full
	_rt_uses("msdp")
	_rt_msdp_lo
	_rt_uses("msdp")
	count(groups_r_juni_rt_000890) == 0
}

default fna_r_juni_rt_000890 := false

fna_r_juni_rt_000890 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("msdp")
	_rt_msdp_typed
	not _rt_uses("msdp")
	count(groups_r_juni_rt_000890) == 0
}

status_r_juni_rt_000890 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000890

else := "Not_a_Finding" if r_juni_rt_000890

else := "Open"

detail_r_juni_rt_000890 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000890", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000890: Not_Applicable — MSDP not configured: requirement not applicable" if fna_r_juni_rt_000890

else := "JUNI-RT-000890: Not_a_Finding" if r_juni_rt_000890

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000890", concat(", ", missing_r_juni_rt_000890)]) if count(missing_r_juni_rt_000890) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000890", concat(", ", sort([g | some g in groups_r_juni_rt_000890]))]) if count(groups_r_juni_rt_000890) > 0

else := "JUNI-RT-000890: check failed — with MSDP, the lo0 inbound filter must drop MSDP (639) from any source other than the configured peers before any TCP permit"

finding_r_juni_rt_000890 := {
	"vuln_id": "V-217093",
	"stig_id": "JUNI-RT-000890",
	"severity": "CAT II",
	"rule_title": "The Juniper Multicast Source Discovery Protocol (MSDP) router must be configured to only accept MSDP packets from known MSDP peers.",
	"check_type": "machine",
	"status": status_r_juni_rt_000890,
	"detail": detail_r_juni_rt_000890,
}

# JUNI-RT-000900 | V-217094 | CAT II | machine
# reads: protocols.msdp peers authentication-key
missing_r_juni_rt_000900 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000900 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000900 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000900 if {
	count(missing_r_juni_rt_000900) == 0
	_full
	every x in _rt_msdp_peers {
		_rt_eff(x, "authentication-key")
	}
	count(_rt_msdp_peers) > 0
	count(groups_r_juni_rt_000900) == 0
}

default fna_r_juni_rt_000900 := false

fna_r_juni_rt_000900 if {
	_na_evidence
	_rt_roots_ok
	_rt_msdp_typed
	count(_rt_msdp_peers) == 0
	count(groups_r_juni_rt_000900) == 0
}

status_r_juni_rt_000900 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000900

else := "Not_a_Finding" if r_juni_rt_000900

else := "Open"

detail_r_juni_rt_000900 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000900", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000900: Not_Applicable — MSDP peer not configured: requirement not applicable" if fna_r_juni_rt_000900

else := "JUNI-RT-000900: Not_a_Finding" if r_juni_rt_000900

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000900", concat(", ", missing_r_juni_rt_000900)]) if count(missing_r_juni_rt_000900) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000900", concat(", ", sort([g | some g in groups_r_juni_rt_000900]))]) if count(groups_r_juni_rt_000900) > 0

else := "JUNI-RT-000900: check failed — every MSDP peer must have an authentication-key (peer, group or msdp)"

finding_r_juni_rt_000900 := {
	"vuln_id": "V-217094",
	"stig_id": "JUNI-RT-000900",
	"severity": "CAT II",
	"rule_title": "The Juniper Multicast Source Discovery Protocol (MSDP) router must be configured to authenticate all received MSDP packets.",
	"check_type": "machine",
	"status": status_r_juni_rt_000900,
	"detail": detail_r_juni_rt_000900,
}

# JUNI-RT-000910 | V-217095 | CAT III | machine
# reads: protocols.msdp import, policy-options
missing_r_juni_rt_000910 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000910 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000910 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juni_rt_000910 if {
	count(missing_r_juni_rt_000910) == 0
	_full
	every x in _rt_msdp_peers {
		_rt_msdp_sa(x, "import")
	}
	count(_rt_msdp_peers) > 0
	count(groups_r_juni_rt_000910) == 0
}

default fna_r_juni_rt_000910 := false

fna_r_juni_rt_000910 if {
	_na_evidence
	_rt_roots_ok
	_rt_msdp_typed
	count(_rt_msdp_peers) == 0
	count(groups_r_juni_rt_000910) == 0
}

status_r_juni_rt_000910 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000910

else := "Not_a_Finding" if r_juni_rt_000910

else := "Open"

detail_r_juni_rt_000910 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000910", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000910: Not_Applicable — MSDP peer not configured: requirement not applicable" if fna_r_juni_rt_000910

else := "JUNI-RT-000910: Not_a_Finding" if r_juni_rt_000910

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000910", concat(", ", missing_r_juni_rt_000910)]) if count(missing_r_juni_rt_000910) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000910", concat(", ", sort([g | some g in groups_r_juni_rt_000910]))]) if count(groups_r_juni_rt_000910) > 0

else := "JUNI-RT-000910: check failed — every MSDP peer must import through a policy rejecting bad groups (route-filter) and bad sources (source-address-filter)"

finding_r_juni_rt_000910 := {
	"vuln_id": "V-217095",
	"stig_id": "JUNI-RT-000910",
	"severity": "CAT III",
	"rule_title": "The Juniper Multicast Source Discovery Protocol (MSDP) router must be configured to filter received source-active multicast advertisements for any undesirable multicast groups and sources.",
	"check_type": "machine",
	"status": status_r_juni_rt_000910,
	"detail": detail_r_juni_rt_000910,
}

# JUNI-RT-000920 | V-217096 | CAT III | machine
# reads: protocols.msdp export, policy-options
missing_r_juni_rt_000920 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000920 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000920 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juni_rt_000920 if {
	count(missing_r_juni_rt_000920) == 0
	_full
	every x in _rt_msdp_peers {
		_rt_msdp_sa(x, "export")
	}
	count(_rt_msdp_peers) > 0
	count(groups_r_juni_rt_000920) == 0
}

default fna_r_juni_rt_000920 := false

fna_r_juni_rt_000920 if {
	_na_evidence
	_rt_roots_ok
	_rt_msdp_typed
	count(_rt_msdp_peers) == 0
	count(groups_r_juni_rt_000920) == 0
}

status_r_juni_rt_000920 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000920

else := "Not_a_Finding" if r_juni_rt_000920

else := "Open"

detail_r_juni_rt_000920 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000920", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000920: Not_Applicable — MSDP peer not configured: requirement not applicable" if fna_r_juni_rt_000920

else := "JUNI-RT-000920: Not_a_Finding" if r_juni_rt_000920

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000920", concat(", ", missing_r_juni_rt_000920)]) if count(missing_r_juni_rt_000920) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000920", concat(", ", sort([g | some g in groups_r_juni_rt_000920]))]) if count(groups_r_juni_rt_000920) > 0

else := "JUNI-RT-000920: check failed — every MSDP peer must export through a policy rejecting local-only groups (route-filter) and sources (source-address-filter)"

finding_r_juni_rt_000920 := {
	"vuln_id": "V-217096",
	"stig_id": "JUNI-RT-000920",
	"severity": "CAT III",
	"rule_title": "The Juniper Multicast Source Discovery Protocol (MSDP) router must be configured to filter source-active multicast advertisements to external MSDP peers to avoid global visibility of local-only multicast sources and groups.",
	"check_type": "machine",
	"status": status_r_juni_rt_000920,
	"detail": detail_r_juni_rt_000920,
}

# JUNI-RT-000930 | V-217097 | CAT III | machine
# reads: protocols.msdp peers active-source-limit
missing_r_juni_rt_000930 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000930 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000930 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juni_rt_000930 if {
	count(missing_r_juni_rt_000930) == 0
	_full
	every x in _rt_msdp_peers {
		_n_in(_rt_eff(x, "active-source-limit"), ["maximum"]) > 0
	}
	count(_rt_msdp_peers) > 0
	count(groups_r_juni_rt_000930) == 0
}

default fna_r_juni_rt_000930 := false

fna_r_juni_rt_000930 if {
	_na_evidence
	_rt_roots_ok
	_rt_msdp_typed
	count(_rt_msdp_peers) == 0
	count(groups_r_juni_rt_000930) == 0
}

status_r_juni_rt_000930 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000930

else := "Not_a_Finding" if r_juni_rt_000930

else := "Open"

detail_r_juni_rt_000930 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000930", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000930: Not_Applicable — MSDP peer not configured: requirement not applicable" if fna_r_juni_rt_000930

else := "JUNI-RT-000930: Not_a_Finding" if r_juni_rt_000930

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000930", concat(", ", missing_r_juni_rt_000930)]) if count(missing_r_juni_rt_000930) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000930", concat(", ", sort([g | some g in groups_r_juni_rt_000930]))]) if count(groups_r_juni_rt_000930) > 0

else := "JUNI-RT-000930: check failed — every MSDP peer must have active-source-limit maximum"

finding_r_juni_rt_000930 := {
	"vuln_id": "V-217097",
	"stig_id": "JUNI-RT-000930",
	"severity": "CAT III",
	"rule_title": "The Juniper Multicast Source Discovery Protocol (MSDP) router must be configured to limit the amount of source-active messages it accepts on per-peer basis.",
	"check_type": "machine",
	"status": status_r_juni_rt_000930,
	"detail": detail_r_juni_rt_000930,
}

# JUNI-RT-000940 | V-217098 | CAT III | machine
# reads: protocols.msdp peers local-address, lo0 addresses
missing_r_juni_rt_000940 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juni_rt_000940 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juni_rt_000940 := _hidden_in_groups({"interfaces/interface", "protocols", "routing-instances/instance"})

r_juni_rt_000940 if {
	count(missing_r_juni_rt_000940) == 0
	_full
	every x in _rt_msdp_peers {
		_rt_eff(x, "local-address") in _rt_lo_addrs
	}
	count(_rt_msdp_peers) > 0
	count(groups_r_juni_rt_000940) == 0
}

default fna_r_juni_rt_000940 := false

fna_r_juni_rt_000940 if {
	_na_evidence
	_rt_roots_ok
	_rt_msdp_typed
	count(_rt_msdp_peers) == 0
	count(groups_r_juni_rt_000940) == 0
}

status_r_juni_rt_000940 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juni_rt_000940

else := "Not_a_Finding" if r_juni_rt_000940

else := "Open"

detail_r_juni_rt_000940 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUNI-RT-000940", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUNI-RT-000940: Not_Applicable — MSDP peer not configured: requirement not applicable" if fna_r_juni_rt_000940

else := "JUNI-RT-000940: Not_a_Finding" if r_juni_rt_000940

else := sprintf("%s: evidence missing — %s not collected", ["JUNI-RT-000940", concat(", ", missing_r_juni_rt_000940)]) if count(missing_r_juni_rt_000940) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUNI-RT-000940", concat(", ", sort([g | some g in groups_r_juni_rt_000940]))]) if count(groups_r_juni_rt_000940) > 0

else := "JUNI-RT-000940: check failed — every MSDP peer's local-address must be a lo0 address"

finding_r_juni_rt_000940 := {
	"vuln_id": "V-217098",
	"stig_id": "JUNI-RT-000940",
	"severity": "CAT III",
	"rule_title": "The Juniper Multicast Source Discovery Protocol (MSDP) router must be configured to use its loopback address as the source address when originating MSDP traffic.",
	"check_type": "machine",
	"status": status_r_juni_rt_000940,
	"detail": detail_r_juni_rt_000940,
}

findings := [
	finding_r_juni_rt_000010,
	finding_r_juni_rt_000020,
	finding_r_juni_rt_000030,
	finding_r_juni_rt_000040,
	finding_r_juni_rt_000050,
	finding_r_juni_rt_000060,
	finding_r_juni_rt_000070,
	finding_r_juni_rt_000120,
	finding_r_juni_rt_000130,
	finding_r_juni_rt_000140,
	finding_r_juni_rt_000150,
	finding_r_juni_rt_000170,
	finding_r_juni_rt_000180,
	finding_r_juni_rt_000190,
	finding_r_juni_rt_000200,
	finding_r_juni_rt_000210,
	finding_r_juni_rt_000220,
	finding_r_juni_rt_000230,
	finding_r_juni_rt_000235,
	finding_r_juni_rt_000240,
	finding_r_juni_rt_000250,
	finding_r_juni_rt_000260,
	finding_r_juni_rt_000270,
	finding_r_juni_rt_000280,
	finding_r_juni_rt_000290,
	finding_r_juni_rt_000300,
	finding_r_juni_rt_000310,
	finding_r_juni_rt_000320,
	finding_r_juni_rt_000330,
	finding_r_juni_rt_000340,
	finding_r_juni_rt_000350,
	finding_r_juni_rt_000360,
	finding_r_juni_rt_000370,
	finding_r_juni_rt_000380,
	finding_r_juni_rt_000381,
	finding_r_juni_rt_000382,
	finding_r_juni_rt_000383,
	finding_r_juni_rt_000384,
	finding_r_juni_rt_000385,
	finding_r_juni_rt_000386,
	finding_r_juni_rt_000387,
	finding_r_juni_rt_000390,
	finding_r_juni_rt_000400,
	finding_r_juni_rt_000410,
	finding_r_juni_rt_000420,
	finding_r_juni_rt_000430,
	finding_r_juni_rt_000440,
	finding_r_juni_rt_000450,
	finding_r_juni_rt_000460,
	finding_r_juni_rt_000470,
	finding_r_juni_rt_000480,
	finding_r_juni_rt_000490,
	finding_r_juni_rt_000500,
	finding_r_juni_rt_000510,
	finding_r_juni_rt_000520,
	finding_r_juni_rt_000530,
	finding_r_juni_rt_000535,
	finding_r_juni_rt_000540,
	finding_r_juni_rt_000550,
	finding_r_juni_rt_000560,
	finding_r_juni_rt_000570,
	finding_r_juni_rt_000580,
	finding_r_juni_rt_000590,
	finding_r_juni_rt_000600,
	finding_r_juni_rt_000610,
	finding_r_juni_rt_000620,
	finding_r_juni_rt_000630,
	finding_r_juni_rt_000640,
	finding_r_juni_rt_000650,
	finding_r_juni_rt_000660,
	finding_r_juni_rt_000680,
	finding_r_juni_rt_000690,
	finding_r_juni_rt_000700,
	finding_r_juni_rt_000710,
	finding_r_juni_rt_000720,
	finding_r_juni_rt_000730,
	finding_r_juni_rt_000740,
	finding_r_juni_rt_000750,
	finding_r_juni_rt_000770,
	finding_r_juni_rt_000780,
	finding_r_juni_rt_000790,
	finding_r_juni_rt_000800,
	finding_r_juni_rt_000810,
	finding_r_juni_rt_000820,
	finding_r_juni_rt_000830,
	finding_r_juni_rt_000840,
	finding_r_juni_rt_000850,
	finding_r_juni_rt_000860,
	finding_r_juni_rt_000870,
	finding_r_juni_rt_000880,
	finding_r_juni_rt_000890,
	finding_r_juni_rt_000900,
	finding_r_juni_rt_000910,
	finding_r_juni_rt_000920,
	finding_r_juni_rt_000930,
	finding_r_juni_rt_000940,
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
