# METADATA
# title: "DISA STIG — Juniper EX Series Switches Router Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_juniper_ex_switches_rtr
#   source: disa
#   domains: [network]
#   coverage:
#     checks: 102
#     cited: 102
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.juniper_ex_switches_rtr.core

# DISA STIG — Juniper EX Series Switches Router Security Technical Implementation Guide
# V2R1 | Release: 1 Benchmark Date: 24 Jul 2024
# 102 rules — every rule in the catalog (10 CAT I): 82 machine-checked,
# 18 machine-checked plus an attestation, 2 attestation-only (DISA's check is a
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
#   EX RTR scope. Protocol use is read from the configuration (protocols and every routing-instances.instance[].protocols);
#   roles and interface scope the configuration cannot reveal are declared (input.declared.<key>, absent or wrongly typed =
#     evidence missing / Open): dodin_backbone (bool; true gives Not_Applicable where DISA states the clause), router_roles
#     (list: perimeter, pe, oobm_gateway, multicast_edge), external_interfaces, internal_interfaces, ce_facing_interfaces,
#     gateway_interfaces (interfaces to an alternate gateway), oobm_interfaces, unused_interfaces, multicast_interfaces
#     (logical names, ge-0/0/0.0; a bare name means unit 0), gateway_provider_as, alternate_gateway_next_hops,
#     ce_bgp_neighbors, local_prefixes, core_prefixes (lists), oobm_transport (ipsec | dedicated_circuit | mpls_vpn),
#     true_oobm, multicast_asm, receive_path_filter_unsupported, sdn_provisioned (bools), vrf_plan {instance: {interfaces,
#     route_target, route_distinguisher, vpls_id}}, l2circuit_plan {interface: {neighbor, vc_id}}.
#   Attestations (input.attest.<key>) are named in each rule.
#   Shapes (display json): firewall.family.<fam>.filter[] (legacy firewall.filter[]) with term[] {from, then}; inet6 terms
#     match next-header / extension-header; policy-options.policy-statement[] with term[] (or from/then on the statement),
#     prefix-list[].prefix-list-item[], route-filter-list[] {name, route-filter[] {address, orlonger|upto|prefix-length-range}},
#     prefix-list-filter {list_name, orlonger}; interfaces.interface-range[] {member[], member-range[] {name, end-range}, disable};
#     security.authentication-key-chains.key-chain[].key[] with start-time "YYYY-M-D.HH:MM:SS +0000"; config.version is the
#     Junos release string (e.g. 23.4R2.13).
# FEATURE-ABSENT NOT_APPLICABLE (the library's reading; DISA's text for these rules states no N/A
# clause for the absent feature, though some carry DISA's DoDIN-backbone clause, which still decides
# first): a control is not evidenced by the absence of the feature it governs, so where the
# feature, protocol or role is absent the rule is Not_Applicable, not Not_a_Finding. This needs a
# whole-tree fetch (collection_status.config == "ok") of a real Junos tree and, where scope is
# declared, a present, correctly typed declaration; otherwise the rule stays Open. Rules:
#   JUEX-RT-000020 (eBGP neighbor), JUEX-RT-000030 (eBGP neighbor), JUEX-RT-000040 (CE BGP neighbor (declared.ce_bgp_neighbors empty)), JUEX-RT-000050 (eBGP neighbor), JUEX-RT-000060 (eBGP neighbor)
#   JUEX-RT-000070 (MSDP peer), JUEX-RT-000080 (MSDP peer), JUEX-RT-000090 (MSDP peer), JUEX-RT-000100 (CE BGP neighbor (declared.ce_bgp_neighbors empty)), JUEX-RT-000140 (enabled PIM)
#   JUEX-RT-000150 (multicast domain edge role (declared)), JUEX-RT-000160 (unused interface (declared.unused_interfaces empty)), JUEX-RT-000170 (alternate-gateway interface (declared.gateway_interfaces empty)), JUEX-RT-000200 (OOBM gateway role (declared)), JUEX-RT-000210 (OOBM gateway role (declared))
#   JUEX-RT-000220 (PIM rendezvous point (pim rp local)), JUEX-RT-000230 (PIM rendezvous point (pim rp local)), JUEX-RT-000290 (routing protocol (BGP, OSPF, OSPFv3, IS-IS, LDP, RIP)), JUEX-RT-000300 (routing protocol (BGP, OSPF, OSPFv3, IS-IS, LDP, RIP)), JUEX-RT-000310 (VPLS instance)
#   JUEX-RT-000320 (RSVP), JUEX-RT-000330 (VPLS instance), JUEX-RT-000340 (PE role (declared pe, VPN instances or l2circuit)), JUEX-RT-000350 (PE role (declared pe, VPN instances or l2circuit)), JUEX-RT-000360 (PE role (declared pe, VPN instances or l2circuit))
#   JUEX-RT-000440 (PE role (declared pe, VPN instances or l2circuit)), JUEX-RT-000450 (PE role (declared pe, VPN instances or l2circuit)), JUEX-RT-000460 (OOBM gateway role (declared)), JUEX-RT-000470 (OOBM gateway role (declared)), JUEX-RT-000480 (OOBM gateway role (declared))
#   JUEX-RT-000520 (PE role (declared pe, VPN instances or l2circuit)), JUEX-RT-000530 (routing protocol (BGP, OSPF, OSPFv3, IS-IS, LDP, RIP)), JUEX-RT-000560 (targeted LDP peer (l2circuit / LDP VPLS)), JUEX-RT-000570 (MSDP peer), JUEX-RT-000650 (eBGP neighbor)
#   JUEX-RT-000660 (eBGP neighbor), JUEX-RT-000670 (VPLS instance), JUEX-RT-000680 (PIM rendezvous point (pim rp local)), JUEX-RT-000690 (PIM rendezvous point (pim rp local)), JUEX-RT-000700 (IGMP/MLD interface (and PIM))
#   JUEX-RT-000710 (enabled PIM), JUEX-RT-000720 (eBGP neighbor), JUEX-RT-000780 (IGMP/MLD interface (and PIM)), JUEX-RT-000790 (IGMP/MLD interface (and PIM)), JUEX-RT-000800 (MSDP)
#   JUEX-RT-000880 (iBGP neighbor), JUEX-RT-000890 (LDP), JUEX-RT-000900 (LDP), JUEX-RT-000910 (MPLS), JUEX-RT-000920 (PE role (declared pe, VPN instances or l2circuit))
#   JUEX-RT-000930 (PE role (declared pe, VPN instances or l2circuit)), JUEX-RT-000940 (PE role (declared pe, VPN instances or l2circuit)), JUEX-RT-000950 (PE role (declared pe, VPN instances or l2circuit)), JUEX-RT-000960 (PE role (declared pe, VPN instances or l2circuit)), JUEX-RT-000980 (MSDP peer)
#   JUEX-RT-000990 (IPv6 router advertisement)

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
	"chassis": {"empty object", "flag", "object"},
	"chassis/auto-image-upgrade/0": {"number", "object", "string"},
	"chassis/auto-image-upgrade": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service": {"empty object", "flag", "object"},
	"class-of-service/classifiers": {"empty object", "flag", "object"},
	"class-of-service/classifiers/dscp": {"empty array", "array"},
	"class-of-service/classifiers/dscp/0": {"object"},
	"class-of-service/classifiers/dscp/0/name": {"number", "string"},
	"class-of-service/classifiers/dscp-ipv6": {"empty array", "array"},
	"class-of-service/classifiers/dscp-ipv6/0": {"object"},
	"class-of-service/classifiers/dscp-ipv6/0/name": {"number", "string"},
	"class-of-service/classifiers/exp": {"empty array", "array"},
	"class-of-service/classifiers/exp/0": {"object"},
	"class-of-service/classifiers/exp/0/name": {"number", "string"},
	"class-of-service/classifiers/ieee-802.1": {"empty array", "array"},
	"class-of-service/classifiers/ieee-802.1/0": {"object"},
	"class-of-service/classifiers/ieee-802.1/0/name": {"number", "string"},
	"class-of-service/forwarding-classes": {"empty object", "flag", "object"},
	"class-of-service/forwarding-classes/class": {"empty array", "array"},
	"class-of-service/forwarding-classes/class/0": {"object"},
	"class-of-service/forwarding-classes/class/0/name": {"number", "string"},
	"class-of-service/forwarding-classes/queue": {"empty array", "array"},
	"class-of-service/forwarding-classes/queue/0": {"object"},
	"class-of-service/forwarding-classes/queue/0/name": {"number", "string"},
	"class-of-service/interfaces": {"empty array", "empty object", "flag", "array", "object"},
	"class-of-service/interfaces/0": {"object"},
	"class-of-service/interfaces/0/classifiers": {"empty object", "flag", "object"},
	"class-of-service/interfaces/0/classifiers/dscp/0": {"number", "object", "string"},
	"class-of-service/interfaces/0/classifiers/dscp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/0/classifiers/dscp-ipv6/0": {"number", "object", "string"},
	"class-of-service/interfaces/0/classifiers/dscp-ipv6": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/0/classifiers/exp/0": {"number", "object", "string"},
	"class-of-service/interfaces/0/classifiers/exp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/0/classifiers/ieee-802.1/0": {"number", "object", "string"},
	"class-of-service/interfaces/0/classifiers/ieee-802.1": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/0/forwarding-class-set": {"empty array", "array"},
	"class-of-service/interfaces/0/forwarding-class-set/0": {"object"},
	"class-of-service/interfaces/0/forwarding-class-set/0/name": {"number", "string"},
	"class-of-service/interfaces/0/forwarding-class-set/0/output-traffic-control-profile/0": {"number", "object", "string"},
	"class-of-service/interfaces/0/forwarding-class-set/0/output-traffic-control-profile": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/0/name": {"number", "string"},
	"class-of-service/interfaces/0/scheduler-map": {"string"},
	"class-of-service/interfaces/0/unit": {"empty array", "array"},
	"class-of-service/interfaces/0/unit/0": {"object"},
	"class-of-service/interfaces/0/unit/0/name": {"number", "string"},
	"class-of-service/interfaces/0/unit/0/classifiers": {"empty object", "flag", "object"},
	"class-of-service/interfaces/0/unit/0/classifiers/dscp/0": {"number", "object", "string"},
	"class-of-service/interfaces/0/unit/0/classifiers/dscp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/0/unit/0/classifiers/dscp-ipv6/0": {"number", "object", "string"},
	"class-of-service/interfaces/0/unit/0/classifiers/dscp-ipv6": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/0/unit/0/classifiers/exp/0": {"number", "object", "string"},
	"class-of-service/interfaces/0/unit/0/classifiers/exp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/0/unit/0/classifiers/ieee-802.1/0": {"number", "object", "string"},
	"class-of-service/interfaces/0/unit/0/classifiers/ieee-802.1": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/interface": {"empty array", "array"},
	"class-of-service/interfaces/interface/0": {"object"},
	"class-of-service/interfaces/interface/0/classifiers": {"empty object", "flag", "object"},
	"class-of-service/interfaces/interface/0/classifiers/dscp/0": {"number", "object", "string"},
	"class-of-service/interfaces/interface/0/classifiers/dscp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/interface/0/classifiers/dscp-ipv6/0": {"number", "object", "string"},
	"class-of-service/interfaces/interface/0/classifiers/dscp-ipv6": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/interface/0/classifiers/exp/0": {"number", "object", "string"},
	"class-of-service/interfaces/interface/0/classifiers/exp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/interface/0/classifiers/ieee-802.1/0": {"number", "object", "string"},
	"class-of-service/interfaces/interface/0/classifiers/ieee-802.1": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/interface/0/forwarding-class-set": {"empty array", "array"},
	"class-of-service/interfaces/interface/0/forwarding-class-set/0": {"object"},
	"class-of-service/interfaces/interface/0/forwarding-class-set/0/name": {"number", "string"},
	"class-of-service/interfaces/interface/0/forwarding-class-set/0/output-traffic-control-profile/0": {"number", "object", "string"},
	"class-of-service/interfaces/interface/0/forwarding-class-set/0/output-traffic-control-profile": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/interface/0/name": {"number", "string"},
	"class-of-service/interfaces/interface/0/scheduler-map": {"string"},
	"class-of-service/interfaces/interface/0/unit": {"empty array", "array"},
	"class-of-service/interfaces/interface/0/unit/0": {"object"},
	"class-of-service/interfaces/interface/0/unit/0/name": {"number", "string"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers": {"empty object", "flag", "object"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/dscp/0": {"number", "object", "string"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/dscp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/dscp-ipv6/0": {"number", "object", "string"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/dscp-ipv6": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/exp/0": {"number", "object", "string"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/exp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/ieee-802.1/0": {"number", "object", "string"},
	"class-of-service/interfaces/interface/0/unit/0/classifiers/ieee-802.1": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"class-of-service/rewrite-rules": {"empty object", "flag", "object"},
	"class-of-service/rewrite-rules/dscp": {"empty array", "array"},
	"class-of-service/rewrite-rules/dscp/0": {"object"},
	"class-of-service/rewrite-rules/dscp/0/name": {"number", "string"},
	"class-of-service/rewrite-rules/dscp-ipv6": {"empty array", "array"},
	"class-of-service/rewrite-rules/dscp-ipv6/0": {"object"},
	"class-of-service/rewrite-rules/dscp-ipv6/0/name": {"number", "string"},
	"class-of-service/rewrite-rules/exp": {"empty array", "array"},
	"class-of-service/rewrite-rules/exp/0": {"object"},
	"class-of-service/rewrite-rules/exp/0/name": {"number", "string"},
	"class-of-service/rewrite-rules/ieee-802.1": {"empty array", "array"},
	"class-of-service/rewrite-rules/ieee-802.1/0": {"object"},
	"class-of-service/rewrite-rules/ieee-802.1/0/name": {"number", "string"},
	"class-of-service/scheduler-maps": {"empty array", "array"},
	"class-of-service/scheduler-maps/0": {"object"},
	"class-of-service/scheduler-maps/0/name": {"number", "string"},
	"class-of-service/scheduler-maps/0/forwarding-class": {"empty array", "array"},
	"class-of-service/scheduler-maps/0/forwarding-class/0": {"object"},
	"class-of-service/scheduler-maps/0/forwarding-class/0/name": {"number", "string"},
	"class-of-service/scheduler-maps/0/forwarding-class/0/scheduler": {"string"},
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
	"firewall/family/*/filter/0/term/0/then/ipsec-sa": {"string"},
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
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list": {"empty array", "array", "object"},
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list/0": {"object"},
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list/0/except/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list/except/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/destination-prefix-list/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/extension-header": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/extension-header/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/extension-header/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/extension-header/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/extension-header/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/extension-header/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/fragment-flags": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/fragment-flags/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/fragment-flags/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/fragment-flags/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/fragment-flags/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/fragment-flags/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/hop-limit": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/hop-limit/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/hop-limit/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/hop-limit/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/hop-limit/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/hop-limit/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/hop-limit-except": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/hop-limit-except/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/hop-limit-except/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/hop-limit-except/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/hop-limit-except/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/hop-limit-except/name": {"number", "string"},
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
	"firewall/family/inet/filter/0/term/0/from/next-header": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/next-header/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/next-header/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/next-header/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/next-header/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/next-header/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/payload-protocol": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/payload-protocol/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/payload-protocol/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/payload-protocol/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/payload-protocol/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/payload-protocol/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/port": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/port/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/port/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/port/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/port/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/port/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/prefix-list": {"empty array", "array", "object"},
	"firewall/family/inet/filter/0/term/0/from/prefix-list/0": {"object"},
	"firewall/family/inet/filter/0/term/0/from/prefix-list/0/except/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/prefix-list/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet/filter/0/term/0/from/prefix-list/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/prefix-list/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/prefix-list/except/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/prefix-list/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet/filter/0/term/0/from/prefix-list/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/prefix-list/name": {"number", "string"},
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
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list": {"empty array", "array", "object"},
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list/0": {"object"},
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list/0/except/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list/except/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl-except": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl-except/0": {"number", "object", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl-except/0/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl-except/0/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl-except/list_name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/from/ttl-except/name": {"number", "string"},
	"firewall/family/inet/filter/0/term/0/then": {"empty object", "flag", "object"},
	"firewall/family/inet/filter/0/term/0/then/discard": {"empty object", "flag", "object", "true"},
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
	"firewall/family/inet6/filter/0/term/0/from/destination-port": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-port/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-port/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-port/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-port/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-port/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-prefix-list": {"empty array", "array", "object"},
	"firewall/family/inet6/filter/0/term/0/from/destination-prefix-list/0": {"object"},
	"firewall/family/inet6/filter/0/term/0/from/destination-prefix-list/0/except/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-prefix-list/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet6/filter/0/term/0/from/destination-prefix-list/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-prefix-list/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-prefix-list/except/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-prefix-list/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet6/filter/0/term/0/from/destination-prefix-list/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/destination-prefix-list/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/extension-header": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/extension-header/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/extension-header/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/extension-header/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/extension-header/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/extension-header/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/fragment-flags": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/fragment-flags/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/fragment-flags/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/fragment-flags/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/fragment-flags/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/fragment-flags/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/hop-limit": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/hop-limit/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/hop-limit/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/hop-limit/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/hop-limit/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/hop-limit/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/hop-limit-except": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/hop-limit-except/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/hop-limit-except/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/hop-limit-except/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/hop-limit-except/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/hop-limit-except/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/is-fragment": {"empty object", "flag", "object", "true"},
	"firewall/family/inet6/filter/0/term/0/from/next-header": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/next-header/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/next-header/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/next-header/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/next-header/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/next-header/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/payload-protocol": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/payload-protocol/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/payload-protocol/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/payload-protocol/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/payload-protocol/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/payload-protocol/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/port": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/port/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/port/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/port/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/port/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/port/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/prefix-list": {"empty array", "array", "object"},
	"firewall/family/inet6/filter/0/term/0/from/prefix-list/0": {"object"},
	"firewall/family/inet6/filter/0/term/0/from/prefix-list/0/except/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/prefix-list/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet6/filter/0/term/0/from/prefix-list/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/prefix-list/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/prefix-list/except/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/prefix-list/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet6/filter/0/term/0/from/prefix-list/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/prefix-list/name": {"number", "string"},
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
	"firewall/family/inet6/filter/0/term/0/from/source-port": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-port/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-port/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-port/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-port/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-port/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-prefix-list": {"empty array", "array", "object"},
	"firewall/family/inet6/filter/0/term/0/from/source-prefix-list/0": {"object"},
	"firewall/family/inet6/filter/0/term/0/from/source-prefix-list/0/except/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-prefix-list/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet6/filter/0/term/0/from/source-prefix-list/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-prefix-list/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-prefix-list/except/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-prefix-list/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet6/filter/0/term/0/from/source-prefix-list/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/source-prefix-list/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/ttl": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/ttl/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/ttl/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/ttl/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/ttl/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/ttl/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/ttl-except": {"empty array", "array", "number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/ttl-except/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/from/ttl-except/0/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/ttl-except/0/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/ttl-except/list_name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/from/ttl-except/name": {"number", "string"},
	"firewall/family/inet6/filter/0/term/0/then": {"empty object", "flag", "object"},
	"firewall/family/inet6/filter/0/term/0/then/discard": {"empty object", "flag", "object", "true"},
	"firewall/family/inet6/filter/0/term/0/then/log": {"empty object", "flag", "object", "true"},
	"firewall/family/inet6/filter/0/term/0/then/next/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/then/next": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet6/filter/0/term/0/then/policer": {"string"},
	"firewall/family/inet6/filter/0/term/0/then/reject/0": {"number", "object", "string"},
	"firewall/family/inet6/filter/0/term/0/then/reject": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/family/inet6/filter/0/term/0/then/syslog": {"empty object", "flag", "object", "true"},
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
	"firewall/filter/0/term/0/from/destination-prefix-list": {"empty array", "array", "object"},
	"firewall/filter/0/term/0/from/destination-prefix-list/0": {"object"},
	"firewall/filter/0/term/0/from/destination-prefix-list/0/except/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/destination-prefix-list/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/filter/0/term/0/from/destination-prefix-list/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/destination-prefix-list/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/destination-prefix-list/except/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/destination-prefix-list/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/filter/0/term/0/from/destination-prefix-list/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/destination-prefix-list/name": {"number", "string"},
	"firewall/filter/0/term/0/from/extension-header": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/extension-header/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/extension-header/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/extension-header/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/extension-header/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/extension-header/name": {"number", "string"},
	"firewall/filter/0/term/0/from/fragment-flags": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/fragment-flags/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/fragment-flags/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/fragment-flags/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/fragment-flags/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/fragment-flags/name": {"number", "string"},
	"firewall/filter/0/term/0/from/hop-limit": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/hop-limit/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/hop-limit/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/hop-limit/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/hop-limit/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/hop-limit/name": {"number", "string"},
	"firewall/filter/0/term/0/from/hop-limit-except": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/hop-limit-except/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/hop-limit-except/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/hop-limit-except/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/hop-limit-except/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/hop-limit-except/name": {"number", "string"},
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
	"firewall/filter/0/term/0/from/next-header": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/next-header/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/next-header/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/next-header/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/next-header/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/next-header/name": {"number", "string"},
	"firewall/filter/0/term/0/from/payload-protocol": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/payload-protocol/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/payload-protocol/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/payload-protocol/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/payload-protocol/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/payload-protocol/name": {"number", "string"},
	"firewall/filter/0/term/0/from/port": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/port/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/port/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/port/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/port/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/port/name": {"number", "string"},
	"firewall/filter/0/term/0/from/prefix-list": {"empty array", "array", "object"},
	"firewall/filter/0/term/0/from/prefix-list/0": {"object"},
	"firewall/filter/0/term/0/from/prefix-list/0/except/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/prefix-list/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/filter/0/term/0/from/prefix-list/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/prefix-list/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/prefix-list/except/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/prefix-list/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/filter/0/term/0/from/prefix-list/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/prefix-list/name": {"number", "string"},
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
	"firewall/filter/0/term/0/from/source-prefix-list": {"empty array", "array", "object"},
	"firewall/filter/0/term/0/from/source-prefix-list/0": {"object"},
	"firewall/filter/0/term/0/from/source-prefix-list/0/except/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/source-prefix-list/0/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/filter/0/term/0/from/source-prefix-list/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/source-prefix-list/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/source-prefix-list/except/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/source-prefix-list/except": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"firewall/filter/0/term/0/from/source-prefix-list/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/source-prefix-list/name": {"number", "string"},
	"firewall/filter/0/term/0/from/ttl": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/ttl/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/ttl/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/ttl/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/ttl/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/ttl/name": {"number", "string"},
	"firewall/filter/0/term/0/from/ttl-except": {"empty array", "array", "number", "object", "string"},
	"firewall/filter/0/term/0/from/ttl-except/0": {"number", "object", "string"},
	"firewall/filter/0/term/0/from/ttl-except/0/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/ttl-except/0/name": {"number", "string"},
	"firewall/filter/0/term/0/from/ttl-except/list_name": {"number", "string"},
	"firewall/filter/0/term/0/from/ttl-except/name": {"number", "string"},
	"firewall/filter/0/term/0/then": {"empty object", "flag", "object"},
	"firewall/filter/0/term/0/then/discard": {"empty object", "flag", "object", "true"},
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
	"interfaces/interface/0/no-gratuitous-arp-request": {"empty object", "flag", "object", "true"},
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
	"interfaces/interface/0/unit/0/family/inet/rpf-check/0": {"number", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet/rpf-check": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"interfaces/interface/0/unit/0/family/inet/targeted-broadcast/0": {"number", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet/targeted-broadcast": {"empty object", "flag", "array", "number", "object", "string", "true"},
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
	"interfaces/interface/0/unit/0/family/inet6/filter/output": {"empty object", "flag", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/output/filter-name": {"string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/output-list": {"empty array", "array", "number", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/output-list/0": {"number", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/output-list/0/list_name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/output-list/0/name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/output-list/list_name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/output-list/name": {"number", "string"},
	"interfaces/interface/0/unit/0/family/inet6/no-redirects": {"empty object", "flag", "object", "true"},
	"interfaces/interface/0/unit/0/family/inet6/rpf-check/0": {"number", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet6/rpf-check": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"interfaces/interface/0/unit/0/name": {"number", "string"},
	"interfaces/interface/0/unit/0/proxy-arp/0": {"number", "object", "string"},
	"interfaces/interface/0/unit/0/proxy-arp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"interfaces/interface-range": {"empty array", "array"},
	"interfaces/interface-range/0": {"object"},
	"interfaces/interface-range/0/name": {"number", "string"},
	"interfaces/interface-range/0/disable": {"empty object", "flag", "object", "true"},
	"interfaces/interface-range/0/member": {"empty array", "array", "number", "object", "string"},
	"interfaces/interface-range/0/member/0": {"number", "object", "string"},
	"interfaces/interface-range/0/member/0/list_name": {"number", "string"},
	"interfaces/interface-range/0/member/0/name": {"number", "string"},
	"interfaces/interface-range/0/member/list_name": {"number", "string"},
	"interfaces/interface-range/0/member/name": {"number", "string"},
	"interfaces/interface-range/0/member-range": {"empty array", "array", "object"},
	"interfaces/interface-range/0/member-range/0": {"object"},
	"interfaces/interface-range/0/member-range/0/end-range": {"string"},
	"interfaces/interface-range/0/member-range/0/list_name": {"number", "string"},
	"interfaces/interface-range/0/member-range/0/name": {"number", "string"},
	"interfaces/interface-range/0/member-range/end-range": {"string"},
	"interfaces/interface-range/0/member-range/list_name": {"number", "string"},
	"interfaces/interface-range/0/member-range/name": {"number", "string"},
	"policy-options": {"empty object", "flag", "object"},
	"policy-options/policy-statement": {"empty array", "array"},
	"policy-options/policy-statement/0": {"object"},
	"policy-options/policy-statement/0/from": {"empty object", "flag", "object"},
	"policy-options/policy-statement/0/from/*/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/from/*": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/policy-statement/0/from/as-path": {"empty array", "empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/policy-statement/0/from/as-path/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/from/as-path/0/name": {"number", "string"},
	"policy-options/policy-statement/0/from/neighbor": {"empty array", "empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/policy-statement/0/from/neighbor/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/from/neighbor/0/name": {"number", "string"},
	"policy-options/policy-statement/0/from/prefix-list": {"empty array", "array", "number", "object", "string"},
	"policy-options/policy-statement/0/from/prefix-list/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/from/prefix-list/0/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/prefix-list/0/name": {"number", "string"},
	"policy-options/policy-statement/0/from/prefix-list/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/prefix-list/name": {"number", "string"},
	"policy-options/policy-statement/0/from/prefix-list-filter": {"empty array", "array", "object"},
	"policy-options/policy-statement/0/from/prefix-list-filter/0": {"object"},
	"policy-options/policy-statement/0/from/prefix-list-filter/0/name": {"number", "string"},
	"policy-options/policy-statement/0/from/prefix-list-filter/0/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/prefix-list-filter/0/list_name/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/prefix-list-filter/0/list_name/name": {"number", "string"},
	"policy-options/policy-statement/0/from/prefix-list-filter/0/orlonger": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/from/prefix-list-filter/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/prefix-list-filter/list_name/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/prefix-list-filter/list_name/name": {"number", "string"},
	"policy-options/policy-statement/0/from/prefix-list-filter/orlonger": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/from/protocol": {"empty array", "array", "number", "object", "string"},
	"policy-options/policy-statement/0/from/protocol/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/from/protocol/0/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/protocol/0/name": {"number", "string"},
	"policy-options/policy-statement/0/from/protocol/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/protocol/name": {"number", "string"},
	"policy-options/policy-statement/0/from/route-filter": {"empty array", "array", "object"},
	"policy-options/policy-statement/0/from/route-filter/*/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/from/route-filter/*": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/policy-statement/0/from/route-filter/0": {"object"},
	"policy-options/policy-statement/0/from/route-filter/0/*/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/from/route-filter/0/*": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/policy-statement/0/from/route-filter/0/address": {"string"},
	"policy-options/policy-statement/0/from/route-filter/0/exact": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/from/route-filter/0/name": {"string"},
	"policy-options/policy-statement/0/from/route-filter/0/orlonger": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/from/route-filter/0/prefix-length-range": {"string"},
	"policy-options/policy-statement/0/from/route-filter/0/upto": {"number", "object", "string"},
	"policy-options/policy-statement/0/from/route-filter/0/upto/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/route-filter/0/upto/name": {"number", "string"},
	"policy-options/policy-statement/0/from/route-filter/address": {"string"},
	"policy-options/policy-statement/0/from/route-filter/exact": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/from/route-filter/name": {"string"},
	"policy-options/policy-statement/0/from/route-filter/orlonger": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/from/route-filter/prefix-length-range": {"string"},
	"policy-options/policy-statement/0/from/route-filter/upto": {"number", "object", "string"},
	"policy-options/policy-statement/0/from/route-filter/upto/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/route-filter/upto/name": {"number", "string"},
	"policy-options/policy-statement/0/from/route-filter-list": {"empty array", "array", "number", "object", "string"},
	"policy-options/policy-statement/0/from/route-filter-list/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/from/route-filter-list/0/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/route-filter-list/0/name": {"number", "string"},
	"policy-options/policy-statement/0/from/route-filter-list/list_name": {"number", "string"},
	"policy-options/policy-statement/0/from/route-filter-list/name": {"number", "string"},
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
	"policy-options/policy-statement/0/term/0/from/as-path": {"empty array", "empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/policy-statement/0/term/0/from/as-path/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/as-path/0/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/neighbor": {"empty array", "empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/policy-statement/0/term/0/from/neighbor/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/neighbor/0/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list": {"empty array", "array", "number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list/0/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list/0/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list-filter": {"empty array", "array", "object"},
	"policy-options/policy-statement/0/term/0/from/prefix-list-filter/0": {"object"},
	"policy-options/policy-statement/0/term/0/from/prefix-list-filter/0/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list-filter/0/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list-filter/0/list_name/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list-filter/0/list_name/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list-filter/0/orlonger": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/term/0/from/prefix-list-filter/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list-filter/list_name/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list-filter/list_name/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/prefix-list-filter/orlonger": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/term/0/from/protocol": {"empty array", "array", "number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/protocol/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/protocol/0/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/protocol/0/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/protocol/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/protocol/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/route-filter": {"empty array", "array", "object"},
	"policy-options/policy-statement/0/term/0/from/route-filter/*/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/*": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/policy-statement/0/term/0/from/route-filter/0": {"object"},
	"policy-options/policy-statement/0/term/0/from/route-filter/0/*/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/0/*": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/policy-statement/0/term/0/from/route-filter/0/address": {"string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/0/exact": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/term/0/from/route-filter/0/name": {"string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/0/orlonger": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/term/0/from/route-filter/0/prefix-length-range": {"string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/0/upto": {"number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/0/upto/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/0/upto/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/address": {"string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/exact": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/term/0/from/route-filter/name": {"string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/orlonger": {"empty object", "flag", "object", "true"},
	"policy-options/policy-statement/0/term/0/from/route-filter/prefix-length-range": {"string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/upto": {"number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/upto/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/route-filter/upto/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/route-filter-list": {"empty array", "array", "number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/route-filter-list/0": {"number", "object", "string"},
	"policy-options/policy-statement/0/term/0/from/route-filter-list/0/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/route-filter-list/0/name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/route-filter-list/list_name": {"number", "string"},
	"policy-options/policy-statement/0/term/0/from/route-filter-list/name": {"number", "string"},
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
	"policy-options/route-filter-list": {"empty array", "array"},
	"policy-options/route-filter-list/0": {"object"},
	"policy-options/route-filter-list/0/address": {"empty array", "array", "object"},
	"policy-options/route-filter-list/0/address/*/0": {"number", "object", "string"},
	"policy-options/route-filter-list/0/address/*": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/route-filter-list/0/address/0": {"object"},
	"policy-options/route-filter-list/0/address/0/*/0": {"number", "object", "string"},
	"policy-options/route-filter-list/0/address/0/*": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/route-filter-list/0/address/0/address": {"string"},
	"policy-options/route-filter-list/0/address/0/exact": {"empty object", "flag", "object", "true"},
	"policy-options/route-filter-list/0/address/0/name": {"string"},
	"policy-options/route-filter-list/0/address/0/orlonger": {"empty object", "flag", "object", "true"},
	"policy-options/route-filter-list/0/address/0/prefix-length-range": {"string"},
	"policy-options/route-filter-list/0/address/0/upto": {"number", "object", "string"},
	"policy-options/route-filter-list/0/address/0/upto/list_name": {"number", "string"},
	"policy-options/route-filter-list/0/address/0/upto/name": {"number", "string"},
	"policy-options/route-filter-list/0/address/address": {"string"},
	"policy-options/route-filter-list/0/address/exact": {"empty object", "flag", "object", "true"},
	"policy-options/route-filter-list/0/address/name": {"string"},
	"policy-options/route-filter-list/0/address/orlonger": {"empty object", "flag", "object", "true"},
	"policy-options/route-filter-list/0/address/prefix-length-range": {"string"},
	"policy-options/route-filter-list/0/address/upto": {"number", "object", "string"},
	"policy-options/route-filter-list/0/address/upto/list_name": {"number", "string"},
	"policy-options/route-filter-list/0/address/upto/name": {"number", "string"},
	"policy-options/route-filter-list/0/name": {"number", "string"},
	"policy-options/route-filter-list/0/rf_list": {"empty array", "array", "object"},
	"policy-options/route-filter-list/0/rf_list/*/0": {"number", "object", "string"},
	"policy-options/route-filter-list/0/rf_list/*": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/route-filter-list/0/rf_list/0": {"object"},
	"policy-options/route-filter-list/0/rf_list/0/*/0": {"number", "object", "string"},
	"policy-options/route-filter-list/0/rf_list/0/*": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/route-filter-list/0/rf_list/0/address": {"string"},
	"policy-options/route-filter-list/0/rf_list/0/exact": {"empty object", "flag", "object", "true"},
	"policy-options/route-filter-list/0/rf_list/0/name": {"string"},
	"policy-options/route-filter-list/0/rf_list/0/orlonger": {"empty object", "flag", "object", "true"},
	"policy-options/route-filter-list/0/rf_list/0/prefix-length-range": {"string"},
	"policy-options/route-filter-list/0/rf_list/0/upto": {"number", "object", "string"},
	"policy-options/route-filter-list/0/rf_list/0/upto/list_name": {"number", "string"},
	"policy-options/route-filter-list/0/rf_list/0/upto/name": {"number", "string"},
	"policy-options/route-filter-list/0/rf_list/address": {"string"},
	"policy-options/route-filter-list/0/rf_list/exact": {"empty object", "flag", "object", "true"},
	"policy-options/route-filter-list/0/rf_list/name": {"string"},
	"policy-options/route-filter-list/0/rf_list/orlonger": {"empty object", "flag", "object", "true"},
	"policy-options/route-filter-list/0/rf_list/prefix-length-range": {"string"},
	"policy-options/route-filter-list/0/rf_list/upto": {"number", "object", "string"},
	"policy-options/route-filter-list/0/rf_list/upto/list_name": {"number", "string"},
	"policy-options/route-filter-list/0/rf_list/upto/name": {"number", "string"},
	"policy-options/route-filter-list/0/route-filter": {"empty array", "array"},
	"policy-options/route-filter-list/0/route-filter/0": {"object"},
	"policy-options/route-filter-list/0/route-filter/0/*/0": {"number", "object", "string"},
	"policy-options/route-filter-list/0/route-filter/0/*": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"policy-options/route-filter-list/0/route-filter/0/address": {"string"},
	"policy-options/route-filter-list/0/route-filter/0/exact": {"empty object", "flag", "object", "true"},
	"policy-options/route-filter-list/0/route-filter/0/name": {"string"},
	"policy-options/route-filter-list/0/route-filter/0/orlonger": {"empty object", "flag", "object", "true"},
	"policy-options/route-filter-list/0/route-filter/0/prefix-length-range": {"string"},
	"policy-options/route-filter-list/0/route-filter/0/upto": {"number", "object", "string"},
	"policy-options/route-filter-list/0/route-filter/0/upto/list_name": {"number", "string"},
	"policy-options/route-filter-list/0/route-filter/0/upto/name": {"number", "string"},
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
	"protocols/bgp/group/0/ipsec-sa": {"number", "object", "string"},
	"protocols/bgp/group/0/ipsec-sa/list_name": {"number", "string"},
	"protocols/bgp/group/0/ipsec-sa/name": {"number", "string"},
	"protocols/bgp/group/0/local-address": {"number", "object", "string"},
	"protocols/bgp/group/0/local-address/list_name": {"number", "string"},
	"protocols/bgp/group/0/local-address/name": {"number", "string"},
	"protocols/bgp/group/0/local-interface": {"number", "object", "string"},
	"protocols/bgp/group/0/local-interface/list_name": {"number", "string"},
	"protocols/bgp/group/0/local-interface/name": {"number", "string"},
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
	"protocols/bgp/group/0/neighbor/0/ipsec-sa": {"number", "object", "string"},
	"protocols/bgp/group/0/neighbor/0/ipsec-sa/list_name": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/ipsec-sa/name": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/local-address": {"number", "object", "string"},
	"protocols/bgp/group/0/neighbor/0/local-address/list_name": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/local-address/name": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/local-interface": {"number", "object", "string"},
	"protocols/bgp/group/0/neighbor/0/local-interface/list_name": {"number", "string"},
	"protocols/bgp/group/0/neighbor/0/local-interface/name": {"number", "string"},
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
	"protocols/bgp/ipsec-sa": {"number", "object", "string"},
	"protocols/bgp/ipsec-sa/list_name": {"number", "string"},
	"protocols/bgp/ipsec-sa/name": {"number", "string"},
	"protocols/bgp/local-address": {"number", "object", "string"},
	"protocols/bgp/local-address/list_name": {"number", "string"},
	"protocols/bgp/local-address/name": {"number", "string"},
	"protocols/bgp/local-interface": {"number", "object", "string"},
	"protocols/bgp/local-interface/list_name": {"number", "string"},
	"protocols/bgp/local-interface/name": {"number", "string"},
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
	"protocols/isis/interface/0/passive": {"empty object", "flag", "object", "true"},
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
	"protocols/lldp-med": {"empty object", "flag", "object"},
	"protocols/lldp-med/disable": {"empty object", "flag", "object", "true"},
	"protocols/lldp-med/interface": {"empty array", "array"},
	"protocols/lldp-med/interface/0": {"object"},
	"protocols/lldp-med/interface/0/disable": {"empty object", "flag", "object", "true"},
	"protocols/lldp-med/interface/0/name": {"number", "string"},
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
	"protocols/msdp/group/0/local-address": {"number", "object", "string"},
	"protocols/msdp/group/0/local-address/list_name": {"number", "string"},
	"protocols/msdp/group/0/local-address/name": {"number", "string"},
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
	"protocols/msdp/group/0/peer/0/local-address": {"number", "object", "string"},
	"protocols/msdp/group/0/peer/0/local-address/list_name": {"number", "string"},
	"protocols/msdp/group/0/peer/0/local-address/name": {"number", "string"},
	"protocols/msdp/group/0/peer/0/name": {"number", "string"},
	"protocols/msdp/import": {"empty array", "array", "number", "object", "string"},
	"protocols/msdp/import/0": {"number", "object", "string"},
	"protocols/msdp/import/0/list_name": {"number", "string"},
	"protocols/msdp/import/0/name": {"number", "string"},
	"protocols/msdp/import/list_name": {"number", "string"},
	"protocols/msdp/import/name": {"number", "string"},
	"protocols/msdp/local-address": {"number", "object", "string"},
	"protocols/msdp/local-address/list_name": {"number", "string"},
	"protocols/msdp/local-address/name": {"number", "string"},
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
	"protocols/msdp/peer/0/local-address": {"number", "object", "string"},
	"protocols/msdp/peer/0/local-address/list_name": {"number", "string"},
	"protocols/msdp/peer/0/local-address/name": {"number", "string"},
	"protocols/msdp/peer/0/name": {"number", "string"},
	"protocols/ospf": {"empty object", "flag", "object"},
	"protocols/ospf/area": {"empty array", "array"},
	"protocols/ospf/area/0": {"object"},
	"protocols/ospf/area/0/name": {"number", "string"},
	"protocols/ospf/area/0/interface": {"empty array", "array"},
	"protocols/ospf/area/0/interface/0": {"object"},
	"protocols/ospf/area/0/interface/0/authentication": {"empty object", "flag", "object"},
	"protocols/ospf/area/0/interface/0/authentication/keychain": {"string"},
	"protocols/ospf/area/0/interface/0/authentication/md5": {"empty array", "empty object", "flag", "array", "object"},
	"protocols/ospf/area/0/interface/0/authentication/md5/0": {"object"},
	"protocols/ospf/area/0/interface/0/authentication/md5/0/name": {"number", "string"},
	"protocols/ospf/area/0/interface/0/authentication/md5/0/start-time": {"string"},
	"protocols/ospf/area/0/interface/0/authentication/md5/start-time": {"string"},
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
	"protocols/ospf3/area/0/interface/0/authentication/md5": {"empty array", "empty object", "flag", "array", "object"},
	"protocols/ospf3/area/0/interface/0/authentication/md5/0": {"object"},
	"protocols/ospf3/area/0/interface/0/authentication/md5/0/name": {"number", "string"},
	"protocols/ospf3/area/0/interface/0/authentication/md5/0/start-time": {"string"},
	"protocols/ospf3/area/0/interface/0/authentication/md5/start-time": {"string"},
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
	"protocols/pim/disable": {"empty object", "flag", "object", "true"},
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
	"protocols/router-advertisement/interface/0/current-hop-limit": {"number", "string"},
	"protocols/router-advertisement/interface/0/name": {"number", "string"},
	"protocols/rsvp": {"empty object", "flag", "object"},
	"protocols/rsvp/interface": {"empty array", "array"},
	"protocols/rsvp/interface/0": {"object"},
	"protocols/rsvp/interface/0/name": {"number", "string"},
	"protocols/rsvp/interface/0/aggregate": {"empty object", "flag", "object", "true"},
	"protocols/rsvp/interface/0/no-aggregate/0": {"number", "object", "string"},
	"protocols/rsvp/interface/0/no-aggregate": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"protocols/rsvp/interface/0/no-reliable/0": {"number", "object", "string"},
	"protocols/rsvp/interface/0/no-reliable": {"empty object", "flag", "array", "number", "object", "string", "true"},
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
	"routing-instances/instance/0/protocols/bgp/group/0/ipsec-sa": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/ipsec-sa/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/ipsec-sa/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/local-address": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/local-address/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/local-address/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/local-interface": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/local-interface/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/local-interface/name": {"number", "string"},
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
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/ipsec-sa": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/ipsec-sa/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/ipsec-sa/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/local-address": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/local-address/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/local-address/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/local-interface": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/local-interface/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/local-interface/name": {"number", "string"},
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
	"routing-instances/instance/0/protocols/bgp/ipsec-sa": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/ipsec-sa/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/ipsec-sa/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/local-address": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/local-address/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/local-address/name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/local-interface": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/bgp/local-interface/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/bgp/local-interface/name": {"number", "string"},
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
	"routing-instances/instance/0/protocols/igmp-snooping/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/igmp-snooping": {"empty object", "flag", "array", "number", "object", "string", "true"},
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
	"routing-instances/instance/0/protocols/isis/interface/0/passive": {"empty object", "flag", "object", "true"},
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
	"routing-instances/instance/0/protocols/mld-snooping/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/mld-snooping": {"empty object", "flag", "array", "number", "object", "string", "true"},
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
	"routing-instances/instance/0/protocols/msdp/group/0/local-address": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/local-address/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/local-address/name": {"number", "string"},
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
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/local-address": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/local-address/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/local-address/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/import": {"empty array", "array", "number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/import/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/import/0/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/import/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/import/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/import/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/local-address": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/local-address/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/local-address/name": {"number", "string"},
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
	"routing-instances/instance/0/protocols/msdp/peer/0/local-address": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/local-address/list_name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/local-address/name": {"number", "string"},
	"routing-instances/instance/0/protocols/msdp/peer/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/ospf": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/ospf/area": {"empty array", "array"},
	"routing-instances/instance/0/protocols/ospf/area/0": {"object"},
	"routing-instances/instance/0/protocols/ospf/area/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface": {"empty array", "array"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0": {"object"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/authentication": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/authentication/keychain": {"string"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/authentication/md5": {"empty array", "empty object", "flag", "array", "object"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/authentication/md5/0": {"object"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/authentication/md5/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/authentication/md5/0/start-time": {"string"},
	"routing-instances/instance/0/protocols/ospf/area/0/interface/0/authentication/md5/start-time": {"string"},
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
	"routing-instances/instance/0/protocols/ospf3/area/0/interface/0/authentication/md5": {"empty array", "empty object", "flag", "array", "object"},
	"routing-instances/instance/0/protocols/ospf3/area/0/interface/0/authentication/md5/0": {"object"},
	"routing-instances/instance/0/protocols/ospf3/area/0/interface/0/authentication/md5/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/ospf3/area/0/interface/0/authentication/md5/0/start-time": {"string"},
	"routing-instances/instance/0/protocols/ospf3/area/0/interface/0/authentication/md5/start-time": {"string"},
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
	"routing-instances/instance/0/protocols/pim/disable": {"empty object", "flag", "object", "true"},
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
	"routing-instances/instance/0/protocols/router-advertisement/interface/0/current-hop-limit": {"number", "string"},
	"routing-instances/instance/0/protocols/router-advertisement/interface/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/rsvp": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/rsvp/interface": {"empty array", "array"},
	"routing-instances/instance/0/protocols/rsvp/interface/0": {"object"},
	"routing-instances/instance/0/protocols/rsvp/interface/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/rsvp/interface/0/aggregate": {"empty object", "flag", "object", "true"},
	"routing-instances/instance/0/protocols/rsvp/interface/0/no-aggregate/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/rsvp/interface/0/no-aggregate": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/rsvp/interface/0/no-reliable/0": {"number", "object", "string"},
	"routing-instances/instance/0/protocols/rsvp/interface/0/no-reliable": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"routing-instances/instance/0/protocols/vpls": {"empty object", "flag", "object"},
	"routing-instances/instance/0/protocols/vpls/interface": {"empty array", "array"},
	"routing-instances/instance/0/protocols/vpls/interface/0": {"object"},
	"routing-instances/instance/0/protocols/vpls/interface/0/interface-mac-limit": {"empty object", "flag", "number", "object", "string"},
	"routing-instances/instance/0/protocols/vpls/interface/0/interface-mac-limit/limit": {"number", "string"},
	"routing-instances/instance/0/protocols/vpls/interface/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/vpls/interface-mac-limit": {"empty object", "flag", "number", "object", "string"},
	"routing-instances/instance/0/protocols/vpls/interface-mac-limit/limit": {"number", "string"},
	"routing-instances/instance/0/protocols/vpls/mesh-group": {"empty array", "array"},
	"routing-instances/instance/0/protocols/vpls/mesh-group/0": {"object"},
	"routing-instances/instance/0/protocols/vpls/mesh-group/0/name": {"number", "string"},
	"routing-instances/instance/0/protocols/vpls/mesh-group/0/local-switching": {"empty object", "flag", "object", "true"},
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
	"routing-options/multicast/forwarding-cache/threshold/reuse": {"number", "string"},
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
	"routing-options/multicast/scope-policy": {"empty array", "array", "number", "object", "string"},
	"routing-options/multicast/scope-policy/0": {"number", "object", "string"},
	"routing-options/multicast/scope-policy/0/list_name": {"number", "string"},
	"routing-options/multicast/scope-policy/0/name": {"number", "string"},
	"routing-options/multicast/scope-policy/list_name": {"number", "string"},
	"routing-options/multicast/scope-policy/name": {"number", "string"},
	"routing-options/rib": {"empty array", "array"},
	"routing-options/rib/0": {"object"},
	"routing-options/rib/0/name": {"number", "string"},
	"routing-options/rib/0/static": {"empty object", "flag", "object"},
	"routing-options/rib/0/static/route": {"empty array", "array"},
	"routing-options/rib/0/static/route/0": {"object"},
	"routing-options/rib/0/static/route/0/name": {"number", "string"},
	"routing-options/rib/0/static/route/0/next-hop": {"empty array", "array", "number", "object", "string"},
	"routing-options/rib/0/static/route/0/next-hop/0": {"number", "object", "string"},
	"routing-options/rib/0/static/route/0/next-hop/0/list_name": {"number", "string"},
	"routing-options/rib/0/static/route/0/next-hop/0/name": {"number", "string"},
	"routing-options/rib/0/static/route/0/next-hop/list_name": {"number", "string"},
	"routing-options/rib/0/static/route/0/next-hop/name": {"number", "string"},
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
	"system/auto-configuration/0": {"number", "object", "string"},
	"system/auto-configuration": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/management-instance": {"empty object", "flag", "object", "true"},
	"system/no-redirects": {"empty object", "flag", "object", "true"},
	"system/no-redirects-ipv6": {"empty object", "flag", "object", "true"},
	"system/phone-home/0": {"number", "object", "string"},
	"system/phone-home": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/ports": {"empty object", "flag", "object"},
	"system/ports/auxiliary": {"empty object", "flag", "object"},
	"system/ports/auxiliary/disable": {"empty object", "flag", "object", "true"},
	"system/root-authentication": {"empty object", "flag", "object"},
	"system/root-authentication/encrypted-password/0": {"number", "object", "string"},
	"system/root-authentication/encrypted-password": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services": {"empty object", "flag", "object"},
	"system/services/finger/0": {"number", "object", "string"},
	"system/services/finger": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services/ftp/0": {"number", "object", "string"},
	"system/services/ftp": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services/rlogin/0": {"number", "object", "string"},
	"system/services/rlogin": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services/telnet/0": {"number", "object", "string"},
	"system/services/telnet": {"empty object", "flag", "array", "number", "object", "string", "true"},
	"system/services/tftp-server/0": {"number", "object", "string"},
	"system/services/tftp-server": {"empty object", "flag", "array", "number", "object", "string", "true"},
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
	"version": {"string"},
}

# entries that the rules find by an identifier: path -> the keys that can carry it
_entry_identifiers := {
	"class-of-service/interfaces/0": ["name"],
	"class-of-service/interfaces/interface/0": ["name"],
	"class-of-service/schedulers/0": ["name"],
	"firewall/family/*/filter/0/term/0/from/destination-port": ["name", "list_name"],
	"firewall/family/*/filter/0/term/0/from/destination-port/0": ["name", "list_name"],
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
	"firewall/family/inet/filter/0/term/0/from/extension-header": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/extension-header/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/fragment-flags": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/fragment-flags/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/hop-limit": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/hop-limit/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/hop-limit-except": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/hop-limit-except/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/icmp-type": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/icmp-type/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/ip-options": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/ip-options/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/next-header": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/next-header/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/payload-protocol": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/payload-protocol/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/port": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/port/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/prefix-list": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/prefix-list/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/protocol": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/protocol/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/source-address": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/source-address/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/source-port": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/source-port/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/source-prefix-list/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/ttl": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/ttl/0": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/ttl-except": ["name", "list_name"],
	"firewall/family/inet/filter/0/term/0/from/ttl-except/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0": ["name"],
	"firewall/family/inet6/filter/0/term/0/from/address": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/address/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/destination-address": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/destination-address/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/destination-port": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/destination-port/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/destination-prefix-list": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/destination-prefix-list/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/extension-header": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/extension-header/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/fragment-flags": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/fragment-flags/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/hop-limit": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/hop-limit/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/hop-limit-except": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/hop-limit-except/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/next-header": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/next-header/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/payload-protocol": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/payload-protocol/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/port": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/port/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/prefix-list": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/prefix-list/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/protocol": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/protocol/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/source-address": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/source-address/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/source-port": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/source-port/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/source-prefix-list": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/source-prefix-list/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/ttl": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/ttl/0": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/ttl-except": ["name", "list_name"],
	"firewall/family/inet6/filter/0/term/0/from/ttl-except/0": ["name", "list_name"],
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
	"firewall/filter/0/term/0/from/extension-header": ["name", "list_name"],
	"firewall/filter/0/term/0/from/extension-header/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/fragment-flags": ["name", "list_name"],
	"firewall/filter/0/term/0/from/fragment-flags/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/hop-limit": ["name", "list_name"],
	"firewall/filter/0/term/0/from/hop-limit/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/hop-limit-except": ["name", "list_name"],
	"firewall/filter/0/term/0/from/hop-limit-except/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/icmp-type": ["name", "list_name"],
	"firewall/filter/0/term/0/from/icmp-type/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/ip-options": ["name", "list_name"],
	"firewall/filter/0/term/0/from/ip-options/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/next-header": ["name", "list_name"],
	"firewall/filter/0/term/0/from/next-header/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/payload-protocol": ["name", "list_name"],
	"firewall/filter/0/term/0/from/payload-protocol/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/port": ["name", "list_name"],
	"firewall/filter/0/term/0/from/port/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/prefix-list": ["name", "list_name"],
	"firewall/filter/0/term/0/from/prefix-list/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/protocol": ["name", "list_name"],
	"firewall/filter/0/term/0/from/protocol/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/source-address": ["name", "list_name"],
	"firewall/filter/0/term/0/from/source-address/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/source-port": ["name", "list_name"],
	"firewall/filter/0/term/0/from/source-port/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/source-prefix-list": ["name", "list_name"],
	"firewall/filter/0/term/0/from/source-prefix-list/0": ["name", "list_name"],
	"firewall/filter/0/term/0/from/ttl": ["name", "list_name"],
	"firewall/filter/0/term/0/from/ttl/0": ["name", "list_name"],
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
	"interfaces/interface/0/unit/0/family/inet6/filter/output-list": ["name", "list_name"],
	"interfaces/interface/0/unit/0/family/inet6/filter/output-list/0": ["name", "list_name"],
	"interfaces/interface-range/0/member": ["name", "list_name"],
	"interfaces/interface-range/0/member/0": ["name", "list_name"],
	"interfaces/interface-range/0/member-range": ["name", "list_name"],
	"interfaces/interface-range/0/member-range/0": ["name", "list_name"],
	"policy-options/policy-statement/0": ["name"],
	"policy-options/policy-statement/0/from/prefix-list": ["name", "list_name"],
	"policy-options/policy-statement/0/from/prefix-list/0": ["name", "list_name"],
	"policy-options/policy-statement/0/from/prefix-list-filter": ["list_name"],
	"policy-options/policy-statement/0/from/prefix-list-filter/0": ["list_name"],
	"policy-options/policy-statement/0/from/prefix-list-filter/0/list_name": ["name", "list_name"],
	"policy-options/policy-statement/0/from/prefix-list-filter/list_name": ["name", "list_name"],
	"policy-options/policy-statement/0/from/protocol": ["name", "list_name"],
	"policy-options/policy-statement/0/from/protocol/0": ["name", "list_name"],
	"policy-options/policy-statement/0/from/route-filter": ["name", "address"],
	"policy-options/policy-statement/0/from/route-filter/0": ["name", "address"],
	"policy-options/policy-statement/0/from/route-filter/0/upto": ["name", "list_name"],
	"policy-options/policy-statement/0/from/route-filter/upto": ["name", "list_name"],
	"policy-options/policy-statement/0/from/route-filter-list": ["name", "list_name"],
	"policy-options/policy-statement/0/from/route-filter-list/0": ["name", "list_name"],
	"policy-options/policy-statement/0/term/0/from/prefix-list": ["name", "list_name"],
	"policy-options/policy-statement/0/term/0/from/prefix-list/0": ["name", "list_name"],
	"policy-options/policy-statement/0/term/0/from/prefix-list-filter": ["list_name"],
	"policy-options/policy-statement/0/term/0/from/prefix-list-filter/0": ["list_name"],
	"policy-options/policy-statement/0/term/0/from/prefix-list-filter/0/list_name": ["name", "list_name"],
	"policy-options/policy-statement/0/term/0/from/prefix-list-filter/list_name": ["name", "list_name"],
	"policy-options/policy-statement/0/term/0/from/protocol": ["name", "list_name"],
	"policy-options/policy-statement/0/term/0/from/protocol/0": ["name", "list_name"],
	"policy-options/policy-statement/0/term/0/from/route-filter": ["name", "address"],
	"policy-options/policy-statement/0/term/0/from/route-filter/0": ["name", "address"],
	"policy-options/policy-statement/0/term/0/from/route-filter/0/upto": ["name", "list_name"],
	"policy-options/policy-statement/0/term/0/from/route-filter/upto": ["name", "list_name"],
	"policy-options/policy-statement/0/term/0/from/route-filter-list": ["name", "list_name"],
	"policy-options/policy-statement/0/term/0/from/route-filter-list/0": ["name", "list_name"],
	"policy-options/prefix-list/0": ["name"],
	"policy-options/prefix-list/0/prefix-list-item": ["name", "list_name"],
	"policy-options/prefix-list/0/prefix-list-item/0": ["name", "list_name"],
	"policy-options/route-filter-list/0": ["name"],
	"policy-options/route-filter-list/0/address": ["name", "address"],
	"policy-options/route-filter-list/0/address/0": ["name", "address"],
	"policy-options/route-filter-list/0/address/0/upto": ["name", "list_name"],
	"policy-options/route-filter-list/0/address/upto": ["name", "list_name"],
	"policy-options/route-filter-list/0/rf_list": ["name", "address"],
	"policy-options/route-filter-list/0/rf_list/0": ["name", "address"],
	"policy-options/route-filter-list/0/rf_list/0/upto": ["name", "list_name"],
	"policy-options/route-filter-list/0/rf_list/upto": ["name", "list_name"],
	"policy-options/route-filter-list/0/route-filter/0": ["name", "address"],
	"policy-options/route-filter-list/0/route-filter/0/upto": ["name", "list_name"],
	"protocols/bgp/export": ["name", "list_name"],
	"protocols/bgp/export/0": ["name", "list_name"],
	"protocols/bgp/group/0/export": ["name", "list_name"],
	"protocols/bgp/group/0/export/0": ["name", "list_name"],
	"protocols/bgp/group/0/import": ["name", "list_name"],
	"protocols/bgp/group/0/import/0": ["name", "list_name"],
	"protocols/bgp/group/0/ipsec-sa": ["name", "list_name"],
	"protocols/bgp/group/0/local-address": ["name", "list_name"],
	"protocols/bgp/group/0/local-interface": ["name", "list_name"],
	"protocols/bgp/group/0/neighbor/0": ["name"],
	"protocols/bgp/group/0/neighbor/0/export": ["name", "list_name"],
	"protocols/bgp/group/0/neighbor/0/export/0": ["name", "list_name"],
	"protocols/bgp/group/0/neighbor/0/import": ["name", "list_name"],
	"protocols/bgp/group/0/neighbor/0/import/0": ["name", "list_name"],
	"protocols/bgp/group/0/neighbor/0/ipsec-sa": ["name", "list_name"],
	"protocols/bgp/group/0/neighbor/0/local-address": ["name", "list_name"],
	"protocols/bgp/group/0/neighbor/0/local-interface": ["name", "list_name"],
	"protocols/bgp/group/0/neighbor/0/peer-as": ["name", "list_name"],
	"protocols/bgp/group/0/peer-as": ["name", "list_name"],
	"protocols/bgp/import": ["name", "list_name"],
	"protocols/bgp/import/0": ["name", "list_name"],
	"protocols/bgp/ipsec-sa": ["name", "list_name"],
	"protocols/bgp/local-address": ["name", "list_name"],
	"protocols/bgp/local-interface": ["name", "list_name"],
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
	"protocols/lldp-med/interface/0": ["name"],
	"protocols/mld/interface/0/group-policy": ["name", "list_name"],
	"protocols/mld/interface/0/group-policy/0": ["name", "list_name"],
	"protocols/msdp/export": ["name", "list_name"],
	"protocols/msdp/export/0": ["name", "list_name"],
	"protocols/msdp/group/0/export": ["name", "list_name"],
	"protocols/msdp/group/0/export/0": ["name", "list_name"],
	"protocols/msdp/group/0/import": ["name", "list_name"],
	"protocols/msdp/group/0/import/0": ["name", "list_name"],
	"protocols/msdp/group/0/local-address": ["name", "list_name"],
	"protocols/msdp/group/0/peer/0": ["name"],
	"protocols/msdp/group/0/peer/0/export": ["name", "list_name"],
	"protocols/msdp/group/0/peer/0/export/0": ["name", "list_name"],
	"protocols/msdp/group/0/peer/0/import": ["name", "list_name"],
	"protocols/msdp/group/0/peer/0/import/0": ["name", "list_name"],
	"protocols/msdp/group/0/peer/0/local-address": ["name", "list_name"],
	"protocols/msdp/import": ["name", "list_name"],
	"protocols/msdp/import/0": ["name", "list_name"],
	"protocols/msdp/local-address": ["name", "list_name"],
	"protocols/msdp/peer/0": ["name"],
	"protocols/msdp/peer/0/export": ["name", "list_name"],
	"protocols/msdp/peer/0/export/0": ["name", "list_name"],
	"protocols/msdp/peer/0/import": ["name", "list_name"],
	"protocols/msdp/peer/0/import/0": ["name", "list_name"],
	"protocols/msdp/peer/0/local-address": ["name", "list_name"],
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
	"routing-instances/instance/0/protocols/bgp/group/0/ipsec-sa": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/local-address": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/local-interface": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0": ["name"],
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/export": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/export/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/import": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/import/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/ipsec-sa": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/local-address": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/local-interface": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/neighbor/0/peer-as": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/group/0/peer-as": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/import": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/import/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/ipsec-sa": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/local-address": ["name", "list_name"],
	"routing-instances/instance/0/protocols/bgp/local-interface": ["name", "list_name"],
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
	"routing-instances/instance/0/protocols/msdp/group/0/local-address": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0": ["name"],
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/export": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/export/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/import": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/import/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/group/0/peer/0/local-address": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/import": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/import/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/local-address": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/peer/0": ["name"],
	"routing-instances/instance/0/protocols/msdp/peer/0/export": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/peer/0/export/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/peer/0/import": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/peer/0/import/0": ["name", "list_name"],
	"routing-instances/instance/0/protocols/msdp/peer/0/local-address": ["name", "list_name"],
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
	"routing-instances/instance/0/protocols/vpls/interface/0": ["name"],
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
	"routing-options/multicast/scope-policy": ["name", "list_name"],
	"routing-options/multicast/scope-policy/0": ["name", "list_name"],
	"routing-options/rib/0/static/route/0/next-hop": ["name", "list_name"],
	"routing-options/rib/0/static/route/0/next-hop/0": ["name", "list_name"],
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
	"policy-options/policy-statement/0/from/route-filter": {"*": []},
	"policy-options/policy-statement/0/from/route-filter/0": {"*": []},
	"policy-options/policy-statement/0/term/0/from": {"*": []},
	"policy-options/policy-statement/0/term/0/from/route-filter": {"*": []},
	"policy-options/policy-statement/0/term/0/from/route-filter/0": {"*": []},
	"policy-options/route-filter-list/0/address": {"*": []},
	"policy-options/route-filter-list/0/address/0": {"*": []},
	"policy-options/route-filter-list/0/rf_list": {"*": []},
	"policy-options/route-filter-list/0/rf_list/0": {"*": []},
	"policy-options/route-filter-list/0/route-filter/0": {"*": []},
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

# ── EX: protocols (protocol, next-header, payload-protocol; numbers normalised to names) ────────
_ex_pnum := {"1": "icmp", "6": "tcp", "17": "udp", "58": "icmp6", "icmpv6": "icmp6", "89": "ospf", "103": "pim", "2": "igmp", "47": "gre", "50": "esp", "51": "ah"}

_ex_pname(p) := _ex_pnum[p]

_ex_pname(p) := p if not _ex_pnum[p]

_ex_protos(t) := {_ex_pname(p) | some k in ["protocol", "next-header", "payload-protocol"]; some p in _rt_items(_rt_from(t), [k])}

# a term may carry protocol p (no protocol match means every protocol; "any" matches every term)
_ex_proto_may(t, _) if count(_ex_protos(t)) == 0

_ex_proto_may(t, p) if p in _ex_protos(t)

_ex_proto_may(_, "any")

# ports by direction ("port" matches either direction), names normalised to numbers
_ex_ports(t, k) := {_rt_port(p) | some p in _rt_items(_rt_from(t), [k])}

_ex_dports(t) := _ex_ports(t, "destination-port") | _ex_ports(t, "port")

_ex_sports(t) := _ex_ports(t, "source-port") | _ex_ports(t, "port")

# ── EX: address matches ─────────────────────────────────────────────────────────────────────────
_ex_v6(a) if contains(a, ":")

_ex_same_fam(a, b) if contains(a, ":") == contains(b, ":")

# prefix s contains prefix b (same family only; an unparseable prefix contains nothing)
_ex_contains(s, b) if {
	_ex_same_fam(s, b)
	net.cidr_contains(s, b) == true
}

_ex_list_items(t, k) := {x | some e in _rt_raw(_rt_from(t), [k]); not _rt_except(e); some x in _rt_prefix_items(_rt_str(e))}

_ex_srcs(t) := _rt_addrs(t, "source-address") | _ex_list_items(t, "source-prefix-list")

_ex_dsts(t) := _rt_addrs(t, "destination-address") | _ex_list_items(t, "destination-prefix-list")

_ex_names_src(t) if count(_ex_srcs(t) - _rt_any_addrs) > 0

_ex_names_dst(t) if count(_ex_dsts(t) - _rt_any_addrs) > 0

# holes cut by except entries (addresses and prefix lists)
_ex_holes(t, k, pk) := _rt_excepts(t, k) | {x | some e in _rt_raw(_rt_from(t), [pk]); _rt_except(e); some x in _rt_prefix_items(_rt_str(e))}

# the term's only match conditions are among ks
_ex_pure(t, ks) if {
	every k in _rt_conditions(t) {
		k in ks
	}
}

# ── EX: blanket permits (no match, or only "any" addresses / lists holding only 0.0.0.0/0 or ::/0) ─
_ex_addr_keys := {"address", "source-address", "destination-address", "prefix-list", "source-prefix-list", "destination-prefix-list"}

_ex_blanket(t) if {
	_rt_permits(t)
	_rt_nofrom(t)
}

_ex_blanket(t) if {
	_rt_permits(t)
	ks := _rt_conditions(t)
	count(ks) > 0
	every k in ks {
		k in _ex_addr_keys
		_ex_any_only(t, k)
	}
}

_ex_any_only(t, k) if {
	k in {"address", "source-address", "destination-address"}
	_rt_any_addr(t, k)
}

_ex_any_only(t, k) if {
	k in {"prefix-list", "source-prefix-list", "destination-prefix-list"}
	every e in _rt_raw(_rt_from(t), [k]) {
		not _rt_except(e)
		every x in _rt_prefix_items(_rt_str(e)) {
			x in _rt_any_addrs
		}
	}
}

# ── EX: deny by default ─────────────────────────────────────────────────────────────────────────
# Every applied Junos filter ends in an implicit discard (DISA, JUEX-RT-000370), so a single filter needs no explicit final
# term; with a filter list DISA requires the final list item to be a deny-all filter. Reachable permits must be specific.
_ex_uncond(ts) := [i | some i, t in ts; _rt_nofrom(t); not _get(_rt_then(t), ["next"])]

_ex_no_blanket(ts) if {
	count(_ex_uncond(ts)) == 0
	every t in ts {
		not _ex_blanket(t)
	}
}

_ex_no_blanket(ts) if {
	ix := _ex_uncond(ts)
	count(ix) > 0
	_rt_deny(ts[min(ix)])
	every i, t in ts {
		_ex_reach_ok(i, min(ix), t)
	}
}

_ex_reach_ok(i, d, _) if i >= d

_ex_reach_ok(i, d, t) if {
	i < d
	not _ex_blanket(t)
}

_ex_fnames(n, fam, dir) := _rt_fnames(_rt_unit(n), fam, dir)

_ex_list_end_ok(n, fam, dir) if count(_ex_fnames(n, fam, dir)) == 1

_ex_list_end_ok(n, fam, dir) if {
	names := _ex_fnames(n, fam, dir)
	count(names) > 1
	ts := _entries_in(_rt_filter(fam, names[count(names) - 1]), ["term"])
	some t in ts
	_rt_nofrom(t)
	_rt_deny(t)
	every u in ts {
		not _rt_permits(u)
	}
}

_ex_dd(n, fam, dir) if {
	ts := _rt_chain(n, fam, dir)
	count(ts) > 0
	_ex_list_end_ok(n, fam, dir)
	_ex_no_blanket(ts)
}

# families configured on the unit (inet, inet6); a check "for each family" needs at least one
_ex_ufams(n) := {f | some f in ["inet", "inet6"]; _get(_rt_unit(n), ["family", f])}

_ex_dd_all(n, dir) if {
	fs := _ex_ufams(n)
	count(fs) > 0
	every f in fs {
		_ex_dd(n, f, dir)
	}
}

# a filter of the direction is applied for every configured family, every named filter configured, list ending deny-all
_ex_filtered(n, dir) if {
	fs := _ex_ufams(n)
	count(fs) > 0
	every f in fs {
		_rt_has_filter(n, f, dir)
		_ex_list_end_ok(n, f, dir)
	}
}

# every permitting term of every family's chain names a source / a destination
_ex_permits_name(n, dir, "src") if {
	fs := _ex_ufams(n)
	count(fs) > 0
	every f in fs {
		ts := _rt_chain(n, f, dir)
		every t in ts {
			_ex_src_ok(t)
		}
	}
}

_ex_permits_name(n, dir, "dst") if {
	fs := _ex_ufams(n)
	count(fs) > 0
	every f in fs {
		ts := _rt_chain(n, f, dir)
		every t in ts {
			_ex_dst_ok(t)
		}
	}
}

_ex_src_ok(t) if not _rt_permits(t)

_ex_src_ok(t) if _ex_names_src(t)

_ex_dst_ok(t) if not _rt_permits(t)

_ex_dst_ok(t) if _ex_names_dst(t)

# ── EX: a deny term before any permitting term ─────────────────────────────────────────────────
# bogon b is dropped: a discard/reject term matching only by source covers b (no except hole inside b) before any permit
_ex_src_dropped(ts, b) if {
	some i, t in ts
	_rt_deny(t)
	_ex_pure(t, {"source-address", "source-prefix-list"})
	some s in _ex_srcs(t)
	_ex_contains(s, b)
	every h in _ex_holes(t, "source-address", "source-prefix-list") {
		not net.cidr_intersects(h, b)
	}
	_rt_before_permit(ts, i, "any")
}

_ex_bogons4 := {"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"}

_ex_bogons6 := {"::/128", "::1/128", "::/96", "::ffff:0:0/96", "3ffe::/16", "64:ff9b::/96", "100::/64", "2001:10::/28", "2001:db8::/32", "2001:2::/48", "2001::/32", "2001::/23", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8"}

_ex_bogon_set("inet") := _ex_bogons4

_ex_bogon_set("inet6") := _ex_bogons6

# every configured family's inbound chain drops every minimum bogon source of that family
_ex_bogon_block(n) if {
	fs := _ex_ufams(n)
	count(fs) > 0
	every f in fs {
		ts := _rt_chain(n, f, "input")
		every b in _ex_bogon_set(f) {
			_ex_src_dropped(ts, b)
		}
	}
}

# ── EX: IPv6 extension headers (next-header / extension-header; fragments also by is-fragment / fragment-flags) ─
_ex_hdr := {"routing": {"routing", "43"}, "hop-by-hop": {"hop-by-hop", "0"}, "dstopts": {"dstopts", "60"}, "fragment": {"fragment", "44"}}

_ex_hdr_keys := {"next-header", "extension-header", "is-fragment", "fragment-flags"}

_ex_hdr_match(t, h) if {
	some k in ["next-header", "extension-header"]
	some v in _rt_items(_rt_from(t), [k])
	v in _ex_hdr[h]
}

_ex_hdr_match(t, "fragment") if _on_in(_rt_from(t), ["is-fragment"])

_ex_hdr_match(t, "fragment") if "is-fragment" in _rt_items(_rt_from(t), ["fragment-flags"])

_ex_hdr_dropped(ts, h) if {
	some i, t in ts
	_rt_deny(t)
	_ex_pure(t, _ex_hdr_keys)
	_ex_hdr_match(t, h)
	_rt_before_permit(ts, i, "any")
}

# an external unit without family inet6 carries no IPv6 (nothing in scope); with inet6 every header is dropped
_ex_v6_hdrs(n, _) if {
	_rt_unit(n)
	not _rt_has_inet6(n)
}

_ex_v6_hdrs(n, hdrs) if {
	_rt_has_inet6(n)
	ts := _rt_chain(n, "inet6", "input")
	every h in hdrs {
		_ex_hdr_dropped(ts, h)
	}
}

# ── EX: ICMP types dropped by the OUTPUT inet chain before any term that may permit ICMP ─────────
_ex_icmp_out_dropped(n, types) if {
	ts := _rt_chain(n, "inet", "output")
	some i, t in ts
	_rt_deny(t)
	"icmp" in _ex_protos(t)
	_ex_pure(t, {"protocol", "icmp-type", "source-address", "source-prefix-list"})
	some y in _rt_items(_rt_from(t), ["icmp-type"])
	y in types
	_ex_before_permit(ts, i, "icmp")
}

# term i comes before every permitting term that may carry protocol p (protocol or next-header, numbers normalised)
_ex_before_permit(ts, i, p) if {
	every j, u in ts {
		_ex_order_ok(i, j, u, p)
	}
}

_ex_order_ok(i, j, _, _) if j >= i

_ex_order_ok(i, j, u, p) if {
	j < i
	not _ex_permit_may(u, p)
}

_ex_permit_may(u, p) if {
	_rt_permits(u)
	_ex_proto_may(u, p)
}

# ── EX: outbound management traffic (source AND destination ports; "port" covers both) ───────────
_ex_mgmt_out := {["udp", "161"], ["udp", "162"], ["udp", "2055"], ["udp", "9995"], ["udp", "9996"], ["tcp", "22"], ["tcp", "49"]}

_ex_port_blocked(ts, proto, port, "src") if {
	some i, t in ts
	_rt_deny(t)
	_ex_pure(t, {"protocol", "next-header", "port", "source-port", "destination-port"})
	_ex_proto_may(t, proto)
	port in _ex_sports(t)
	_ex_before_permit(ts, i, proto)
}

_ex_port_blocked(ts, proto, port, "dst") if {
	some i, t in ts
	_rt_deny(t)
	_ex_pure(t, {"protocol", "next-header", "port", "source-port", "destination-port"})
	_ex_proto_may(t, proto)
	port in _ex_dports(t)
	_ex_before_permit(ts, i, proto)
}

_ex_mgmt_blocked(n) if {
	fs := _ex_ufams(n)
	count(fs) > 0
	every f in fs {
		ts := _rt_chain(n, f, "output")
		_ex_list_end_ok(n, f, "output")
		every pp in _ex_mgmt_out {
			_ex_port_blocked(ts, pp[0], pp[1], "src")
			_ex_port_blocked(ts, pp[0], pp[1], "dst")
		}
	}
}

# ── EX: GTSM (ttl-except 255 drop, or the two-term form: permit ttl 255 then drop the rest of BGP) ─
_ex_gtsm_chain(ts) if {
	some i, t in ts
	_rt_deny(t)
	_ex_pure(t, {"protocol", "next-header", "port", "destination-port", "source-port", "ttl-except", "hop-limit-except"})
	_ex_proto_may(t, "tcp")
	"179" in _rt_term_ports(t)
	_ex_gtsm_deny_ttl(t)
	every j, u in ts {
		_ex_gtsm_order(i, j, u)
	}
}

_ex_gtsm_deny_ttl(t) if "255" in _rt_items(_rt_from(t), ["ttl-except"])

_ex_gtsm_deny_ttl(t) if "255" in _rt_items(_rt_from(t), ["hop-limit-except"])

_ex_gtsm_deny_ttl(t) if {
	not _get(_rt_from(t), ["ttl-except"])
	not _get(_rt_from(t), ["hop-limit-except"])
}

_ex_gtsm_order(i, j, _) if j >= i

_ex_gtsm_order(i, j, u) if {
	j < i
	not _ex_bgp_permit_may(u)
}

_ex_gtsm_order(i, j, u) if {
	j < i
	_ex_ttl255(u)
}

_ex_ttl255(u) if _rt_items(_rt_from(u), ["ttl"]) == ["255"]

_ex_ttl255(u) if _rt_items(_rt_from(u), ["hop-limit"]) == ["255"]

_ex_bgp_permit_may(u) if {
	_rt_permits(u)
	_ex_proto_may(u, "tcp")
	_ex_port_may(u, "179")
}

_ex_port_may(u, _) if count(_rt_term_ports(u)) == 0

_ex_port_may(u, p) if p in _rt_term_ports(u)

# every eBGP neighbor's connecting interface(s) carry GTSM in the neighbor's family
_ex_gtsm_nbr(x) if {
	ip := _name(x[2])
	ifs := _rt_conn_ifs(ip)
	count(ifs) > 0
	every n in ifs {
		_ex_gtsm_chain(_rt_chain(n, _ex_ipfam(ip), "input"))
	}
}

_ex_ipfam(ip) := "inet6" if _ex_v6(ip)

_ex_ipfam(ip) := "inet" if not _ex_v6(ip)

# ── EX: policy route matches ───────────────────────────────────────────────────────────────────
# route-filter-list items: policy-options.route-filter-list[] {name, rf_list[] {address, orlonger|...}} in display json
# ("route-filter", or an "address" list of {name, ...}, in the simplified form)
_ex_rfl_items(l) := array.concat(_entries_in(l, ["route-filter"]), [e | some k in ["rf_list", "address"]; some e in _rt_raw(l, [k]); is_object(e)])

_ex_rf_entries(t) := array.concat(
	[e | some e in _rt_raw(_rt_from(t), ["route-filter"]); is_object(e)],
	[e | some nm in _rt_items(_rt_from(t), ["route-filter-list"]); some l in _entries(["policy-options", "route-filter-list"]); _name(l) == nm; some e in _ex_rfl_items(l)],
)

_ex_rf_addr(e) := e.address if is_string(e.address)

_ex_rf_addr(e) := e.name if {
	not e.address
	is_string(e.name)
}

_ex_plen(a) := to_number(split(a, "/")[1])

# a route-filter entry matching its prefix and every longer prefix
_ex_rf_orlonger(e) if _on_in(e, ["orlonger"])

_ex_rf_orlonger(e) if {
	hi := regex.find_all_string_submatch_n(`^/?([0-9]+)$`, _rt_str(_get(e, ["upto"])), 1)
	to_number(hi[0][1]) in {32, 128}
}

_ex_rf_orlonger(e) if {
	rg := regex.find_all_string_submatch_n(`^/([0-9]+)-/([0-9]+)$`, _str_in(e, ["prefix-length-range"]), 1)
	to_number(rg[0][1]) <= _ex_plen(_ex_rf_addr(e))
	to_number(rg[0][2]) in {32, 128}
}

_ex_rf_exact(e) if _on_in(e, ["exact"])

_ex_rf_exact(e) if count([k | some k in _active_keys(e); not k in {"address", "name"}]) == 0

# prefix-list-filter {list_name, orlonger|exact|longer}
_ex_plf(t) := [e | some e in _rt_raw(_rt_from(t), ["prefix-list-filter"]); is_object(e)]

# term t matches every route inside prefix b ("orlonger") / matches prefix b itself or wider ("any")
_ex_cov_or(t, b) if {
	some e in _ex_rf_entries(t)
	_ex_rf_orlonger(e)
	_ex_contains(_ex_rf_addr(e), b)
}

_ex_cov_or(t, b) if {
	some e in _ex_plf(t)
	_on_in(e, ["orlonger"])
	some x in _rt_prefix_items(_rt_str(e.list_name))
	_ex_contains(x, b)
}

_ex_cov(t, b, "orlonger") if _ex_cov_or(t, b)

_ex_cov(t, b, "any") if _ex_cov_or(t, b)

_ex_cov(t, b, "any") if {
	some e in _ex_rf_entries(t)
	_ex_rf_exact(e)
	_ex_rf_addr(e) == b
}

_ex_cov(t, b, "any") if b in {x | some pl in _rt_items(_rt_from(t), ["prefix-list"]); some x in _rt_prefix_items(pl)}

_ex_route_keys := {"route-filter", "route-filter-list", "prefix-list", "prefix-list-filter", "family"}

# every prefix of want is rejected by a term matching only routes, ahead of every accepting term of the chain
_ex_rejects_first(pols, want, mode) if {
	count(pols) > 0
	_rt_pols_resolved(pols)
	ts := _rt_chain_terms(pols)
	every b in want {
		some i, t in ts
		_rt_reject(t)
		_ex_pure(t, _ex_route_keys)
		_ex_cov(t, b, mode)
		every j, u in ts {
			_rt_pacc_after(i, j, u)
		}
	}
}

# allow-list: a policy, reached because no earlier policy accepts anything, whose accepting terms all match one of ks
# and which ends in an unconditional reject
_ex_allow_pol(pols, ks) if {
	count(pols) > 0
	_rt_pols_resolved(pols)
	some k, nm in pols
	ts := _rt_pterms(_rt_policy(nm))
	some a in ts
	_rt_paccept(a)
	every t in ts {
		_ex_acc_matches(t, ks)
	}
	_rt_pols_default_reject([nm])
	every j, nm2 in pols {
		_ex_prior_noaccept(j, k, nm2)
	}
}

_ex_acc_matches(t, _) if not _rt_paccept(t)

_ex_acc_matches(t, ks) if {
	_rt_paccept(t)
	some k in ks
	count(_rt_raw(_rt_from(t), [k])) > 0
}

_ex_prior_noaccept(j, k, _) if j >= k

_ex_prior_noaccept(j, k, nm) if {
	j < k
	every t in _rt_pterms(_rt_policy(nm)) {
		not _rt_paccept(t)
	}
}

# the neighbor runs IPv6 unicast (family inet6 at neighbor, group or global level)
_ex_nbr_v6(x) if _get(_rt_eff(x, "family"), ["inet6"])

_ex_nbr_bogons(x) := _ex_bogons4 | _ex_bogons6 if _ex_nbr_v6(x)

_ex_nbr_bogons(x) := _ex_bogons4 if not _ex_nbr_v6(x)

# ── EX: receive path (lo0 unit 0, every configured family) ─────────────────────────────────────
_ex_lo := "lo0.0"

_ex_lo_dd if _ex_dd_all(_ex_lo, "input")

_ex_lo_src if _ex_permits_name(_ex_lo, "input", "src")

# layer 3 interfaces: units with an inet or inet6 address, loopback and declared OOBM interfaces excepted
_ex_l3 := {concat(".", [_name(i), _name(u)]) |
	some i in _ifaces
	not startswith(_name(i), "lo")
	some u in _units(i)
	some f in ["inet", "inet6"]
	count(_rt_items(u, ["family", f, "address"])) > 0
}

_ex_l3_non_oobm := {n | some n in _ex_l3; not n in {_rt_norm(m) | some m in _rt_decl_list("oobm_interfaces")}}

_ex_rp_unsupported if input.declared.receive_path_filter_unsupported == true

# ── EX: management interface filters (ICMP, IGP or management ports) ───────────────────────────
_ex_mgmt_protos := {"icmp", "icmp6", "ospf", "pim", "vrrp"}

_ex_mgmt_in_term(t) if _rt_deny(t)

_ex_mgmt_in_term(t) if {
	ps := _ex_protos(t)
	count(ps) > 0
	count(ps - _ex_mgmt_protos) == 0
	count(_rt_term_ports(t)) == 0
}

_ex_mgmt_in_term(t) if {
	ps := _rt_term_ports(t)
	count(ps) > 0
	count(ps - (_rt_mgmt_ports | {"520", "521"})) == 0
}

_ex_mgmt_in(n) if {
	_ex_dd_all(n, "input")
	every f in _ex_ufams(n) {
		ts := _rt_chain(n, f, "input")
		every t in ts {
			_ex_mgmt_in_term(t)
		}
	}
}

_ex_true_oobm if {
	input.declared.true_oobm == true
	count(_rt_decl_list("oobm_interfaces")) > 0
	every n in _rt_decl_list("oobm_interfaces") {
		regex.match(`^(fxp0|em0|em1|me0|vme)(\.|$)`, n)
	}
}

# ── EX part A ──────────────────────────────────────────────────────────────────────────────────
_ex_urpf_all(n) if {
	fs := _ex_ufams(n)
	count(fs) > 0
	every f in fs {
		_get(_rt_unit(n), ["family", f, "rpf-check"])
	}
}

# MSDP SA limit: the global, group and peer limits all apply; one must be set and every one set must be 1..1000000
_ex_sa_levels(x) := [l | some o in [x[0], x[1], x[2]]; l := _get(o, ["active-source-limit"])]

_ex_sa_limit(x) if {
	ls := _ex_sa_levels(x)
	count(ls) > 0
	every l in ls {
		m := _n_in(l, ["maximum"])
		is_number(m)
		m >= 1
		m <= 1000000
	}
}

# PIM: a stanza with "disable" runs no PIM; interfaces with "disable" run none
_ex_pim_on := [p | some p in _rt_proto("pim"); not _on_in(p, ["disable"])]

_ex_pim_ifs := [e | some p in _ex_pim_on; some e in _entries_in(p, ["interface"]); not _on_in(e, ["disable"])]

# ── EX part B ──────────────────────────────────────────────────────────────────────────────────
# PIM neighbor policy: every named policy configured, with an accepting term matching neighbor addresses, no blanket accept
_ex_nbr_pol(e) if {
	pols := _rt_items(e, ["neighbor-policy"])
	count(pols) > 0
	every nm in pols {
		ts := _rt_pterms(_rt_policy(nm))
		some a in ts
		_rt_paccept(a)
		every t in ts {
			_ex_nbr_term(t)
		}
	}
}

_ex_nbr_term(t) if not _rt_paccept(t)

_ex_nbr_term(t) if {
	_rt_paccept(t)
	some k in ["prefix-list", "route-filter", "route-filter-list", "prefix-list-filter", "neighbor"]
	count(_rt_raw(_rt_from(t), [k])) > 0
}

# administratively scoped multicast boundary: a scope with interfaces, or a scope-policy rejecting the prefix (orlonger)
_ex_scope(pfx) if {
	some s in _entries(["routing-options", "multicast", "scope"])
	pfx in _rt_items(s, ["prefix"])
	count(_rt_items(s, ["interface"])) > 0
}

_ex_scope(pfx) if {
	some nm in _rt_items(_cfg, ["routing-options", "multicast", "scope-policy"])
	some t in _rt_pterms(_rt_policy(nm))
	_rt_reject(t)
	_ex_cov(t, pfx, "orlonger")
}

_ex_v6_mcast if _rt_uses("mld")

_ex_admin_scope if {
	_ex_scope("239.0.0.0/8")
	not _ex_v6_mcast
}

_ex_admin_scope if {
	_ex_scope("239.0.0.0/8")
	_ex_scope("ff08::/16")
}

# unused interfaces: disabled directly or by an interface-range, or not configured at all (implicitly disabled) and in no
# enabled interface-range
_ex_ranges := _entries(["interfaces", "interface-range"])

_ex_in_range(r, p) if {
	some m in _rt_items(r, ["member"])
	glob.match(m, [], p)
}

_ex_in_range(r, p) if {
	some mr in _rt_raw(r, ["member-range"])
	a := regex.find_all_string_submatch_n(`^(.*/)([0-9]+)$`, _rt_str(mr), 1)
	b := regex.find_all_string_submatch_n(`^(.*/)([0-9]+)$`, _str_in(mr, ["end-range"]), 1)
	c := regex.find_all_string_submatch_n(`^(.*/)([0-9]+)$`, p, 1)
	a[0][1] == c[0][1]
	b[0][1] == c[0][1]
	to_number(c[0][2]) >= to_number(a[0][2])
	to_number(c[0][2]) <= to_number(b[0][2])
}

_ex_ranges_of(p) := [r | some r in _ex_ranges; _ex_in_range(r, p)]

_ex_off(p) if _on_in(_rt_if(p), ["disable"])

_ex_off(p) if {
	_full
	not _rt_if(p)
}

_ex_off(p) if {
	some r in _ex_ranges_of(p)
	_on_in(r, ["disable"])
}

_ex_unused_ok(n) if {
	p := _rt_split(n)[0]
	_ex_off(p)
	every r in _ex_ranges_of(p) {
		_on_in(r, ["disable"])
	}
}

# static routes (routing-options static and rib <table> static) toward a declared alternate gateway next hop
_ex_statics := array.concat(_entries(["routing-options", "static", "route"]), [r | some rb in _entries(["routing-options", "rib"]); some r in _entries_in(rb, ["static", "route"])])

_ex_alt_statics := [r | some r in _ex_statics; some nh in _rt_items(r, ["next-hop"]); nh in {_rt_str(x) | some x in _rt_decl_list("alternate_gateway_next_hops")}]

_ex_no_alt_redist if {
	is_array(input.declared.alternate_gateway_next_hops)
	count(_ex_alt_statics) == 0
}

_ex_no_alt_redist if {
	is_array(input.declared.alternate_gateway_next_hops)
	_rt_exports_resolved
	not _rt_exports_static
}

# OOBM separation: own vrf / virtual-router instance with its IGP, or the mgmt_junos management instance on a dedicated port
_ex_mgmt_junos(n) if {
	_on(["system", "management-instance"])
	some ri in _rt_ri
	_name(ri) == "mgmt_junos"
	regex.match(`^(fxp0|em0|em1|me0|vme)(\.|$)`, n)
}

_ex_oobm_sep(n) if _rt_oobm_separate(n)

_ex_oobm_sep(n) if _ex_mgmt_junos(n)

# an export policy (every name configured, one rejecting term) on every IGP of the default and every OOBM instance
_ex_igp_export_ok(o) if {
	pols := _rt_items(o, ["export"])
	count(pols) > 0
	_rt_pols_resolved(pols)
	some nm in pols
	some t in _rt_pterms(_rt_policy(nm))
	_rt_reject(t)
}

_ex_igp_exports if {
	every k in _rt_igps {
		_ex_igp_glob_ok(k)
	}
	count(_rt_oobm_ris) > 0
	every ri in _rt_ri {
		_ex_oobm_ri_exports(ri)
	}
}

_ex_igp_glob_ok(k) if not _at(["protocols", k])

_ex_igp_glob_ok(k) if _ex_igp_export_ok(_at(["protocols", k]))

_ex_oobm_ri_exports(ri) if not _name(ri) in _rt_oobm_ris

_ex_oobm_ri_exports(ri) if {
	_name(ri) in _rt_oobm_ris
	igps := [o | some k in _rt_igps; o := _get(ri, ["protocols", k])]
	count(igps) > 0
	every o in igps {
		_ex_igp_export_ok(o)
	}
}

# every discarding / rejecting filter term has the syslog action ("log" alone keeps no syslog record)
_ex_drops_syslog if {
	count(_rt_every_term) > 0
	every t in _rt_every_term {
		_ex_deny_syslog(t)
	}
}

_ex_deny_syslog(t) if not _rt_deny(t)

_ex_deny_syslog(t) if _on_in(_rt_then(t), ["syslog"])

# RP join (pim import) policy rejects groups (route-filter) and sources (source-address-filter)
_ex_rp_join(p) if not _get(p, ["rp", "local"])

_ex_rp_join(p) if {
	pols := _rt_items(p, ["import"])
	count(pols) > 0
	some nm in pols
	_rt_pol_rejects_k(nm, "route-filter")
	_rt_pol_rejects_k(nm, "source-address-filter")
}

# ── EX part C ──────────────────────────────────────────────────────────────────────────────────
# routing-protocol authentication (BGP: key, key chain or IPsec SA; OSPF: md5, key chain or IPsec SA; OSPFv3: IPsec SA)
_ex_bgp_auth(x) if _rt_bgp_auth(x)

_ex_bgp_auth(x) if _rt_eff(x, "ipsec-sa")

_ex_ospf3_auth(i) if _get(i, ["ipsec-sa"])

_ex_cp_auth if {
	every x in _rt_bgp_nbrs {
		_ex_bgp_auth(x)
	}
	every i in _rt_ospf_ifs("ospf") {
		_rt_ospf_auth(i)
	}
	every i in _rt_ospf_ifs("ospf3") {
		_ex_ospf3_auth(i)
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

# every stored routing key is in Junos encrypted form ($9$ or $8$)
# read at any depth: authentication-key and secret, and the key of an md5 entry (OSPF authentication md5 <id> key)
_ex_key_vals := [v |
	walk(_cfg, [_, o])
	is_object(o)
	some k in ["authentication-key", "secret"]
	some v in _ex_key_text(object.get(o, [k], []))
]

_ex_md5_key_vals := [v |
	walk(_cfg, [_, o])
	is_object(o)
	some e in _ex_md5_entries(object.get(o, ["md5"], []))
	some v in _ex_md5_text(e)
]

_ex_md5_text(e) := _ex_md5_key(_ex_key_text(object.get(e, ["key"], []))) if is_object(e)

_ex_md5_text(e) := [""] if not is_object(e)

# an md5 entry without a key to judge (also one object with an entry per key id) counts as a key that is not encrypted
_ex_md5_key(texts) := texts if count(texts) > 0

_ex_md5_key(texts) := [""] if count(texts) == 0

# a key is text; authentication-key is also the keyword of a named list (system ntp), whose entries are other statements.
# These readers see every value under these keys, so they judge every kind: what is not text counts as a key that is not
# encrypted ("")
_ex_key_text(v) := [v] if is_string(v)

_ex_key_text(v) := [t | some x in v; some t in _ex_key_entry(x)] if is_array(v)

_ex_key_text(v) := [""] if {
	not is_string(v)
	not is_array(v)
}

_ex_key_entry(x) := [x] if is_string(x)

_ex_key_entry(x) := [] if is_object(x)

_ex_key_entry(x) := [""] if {
	not is_string(x)
	not is_object(x)
}

_ex_md5_entries(v) := v if is_array(v)

_ex_md5_entries(v) := [v] if not is_array(v)

_ex_keys_encrypted if {
	every v in array.concat(_ex_key_vals, _ex_md5_key_vals) {
		regex.match(`^\$[89]\$`, v)
	}
}

# FIPS 198-1 HMAC: BGP key chain (hmac-sha-1-96 / aes-128-cmac-96) or hmac-sha IPsec SA; OSPF/OSPFv3 hmac-sha SA or key
# chain; IS-IS hmac-sha key chains; LDP sessions as BGP; RIP has no FIPS option
_ex_bgp_fips(x) if _rt_bgp_fips(x)

_ex_bgp_fips(x) if _rt_fips_sa(_rt_str(_rt_eff(x, "ipsec-sa")))

_ex_mac_fips if {
	every x in _rt_bgp_nbrs {
		_ex_bgp_fips(x)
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

# VPLS instances: instance-type vpls, or any instance running protocols vpls (virtual-switch on EX9200)
_ex_vpls_ris := [ri | some ri in _rt_ri; _ex_is_vpls(ri)]

_ex_is_vpls(ri) if _str_in(ri, ["instance-type"]) == "vpls"

_ex_is_vpls(ri) if _get(ri, ["protocols", "vpls"])

_ex_maclim(o) if _n_in(o, ["interface-mac-limit", "limit"]) > 0

_ex_maclim(o) if _n_in(o, ["interface-mac-limit"]) > 0

_ex_mac_ok(ri) if _ex_maclim(_get(ri, ["protocols", "vpls"]))

_ex_mac_ok(ri) if {
	ifs := _entries_in(ri, ["interface"])
	count(ifs) > 0
	every e in ifs {
		some v in _entries_in(ri, ["protocols", "vpls", "interface"])
		_rt_norm(_name(v)) == _rt_norm(_name(e))
		_ex_maclim(v)
	}
}

# RSVP refresh reduction by Junos release: before 15.2 every interface needs aggregate; from 15.2 it is the default and
# must not be turned off (no-aggregate), and no-reliable only where reliable delivery is not required (attested)
_ex_ver := [to_number(m[0][1]), to_number(m[0][2])] if {
	m := regex.find_all_string_submatch_n(`^([0-9]+)\.([0-9]+)`, _str(["version"]), 1)
	count(m) == 1
}

_ex_ver_ge(a, _) if _ex_ver[0] > a

_ex_ver_ge(a, b) if {
	_ex_ver[0] == a
	_ex_ver[1] >= b
}

_ex_rsvp_ifs := [e | some x in _rt_proto("rsvp"); some e in _entries_in(x, ["interface"])]

_ex_rsvp_ok if {
	_ex_ver
	not _ex_ver_ge(15, 2)
	every e in _ex_rsvp_ifs {
		_on_in(e, ["aggregate"])
	}
}

_ex_rsvp_ok if {
	_ex_ver_ge(15, 2)
	every e in _ex_rsvp_ifs {
		not _get(e, ["no-aggregate"])
		_ex_no_rel_ok(e)
	}
}

_ex_no_rel_ok(e) if not _get(e, ["no-reliable"])

_ex_no_rel_ok(_) if input.attest.rsvp_reliable_delivery_not_required == true

# VPLS storm control: the flood input filter polices broadcast with a configured policer
_ex_storm(ri) if {
	f := _rt_filter("vpls", _str_in(ri, ["forwarding-options", "family", "vpls", "flood", "input"]))
	some t in _entries_in(f, ["term"])
	"broadcast" in _rt_items(_rt_from(t), ["traffic-type"])
	_rt_policer_ok(_str_in(_rt_then(t), ["policer"]))
}

# ── EX: PE scope (declared role, VPN instances other than mgmt_junos, or l2circuits) ────────────
_ex_vpn_ris := [ri | some ri in _rt_vpn_ris; _name(ri) != "mgmt_junos"]

_ex_pe if _rt_role("pe")

_ex_pe if count(_ex_vpn_ris) > 0

_ex_pe if _rt_uses("l2circuit")

# ── EX: QoS (class-of-service interfaces by name, glob or all; classifiers at interface or unit level) ─
_ex_cos_for(p) := [c | some c in _cos_interfaces; _ex_cos_match(_name(c), p)]

_ex_cos_match(nm, _) if nm == "all"

_ex_cos_match(nm, p) if glob.match(nm, [], p)

_ex_cls_kinds := ["dscp", "dscp-ipv6", "exp", "ieee-802.1"]

_ex_cls_on(c) if {
	some k in _ex_cls_kinds
	_get(c, ["classifiers", k])
}

_ex_cls_on(c) if {
	some u in _entries_in(c, ["unit"])
	some k in _ex_cls_kinds
	_get(u, ["classifiers", k])
}

_ex_sched_on(c) if _str_in(c, ["scheduler-map"])

_ex_sched_on(c) if {
	some s in _entries_in(c, ["forwarding-class-set"])
	_get(s, ["output-traffic-control-profile"])
}

_ex_qos_ports := [_name(i) | some i in _ifaces; count(_units(i)) > 0; not regex.match(`^(lo0|fxp0|em0|em1|me0|vme)$`, _name(i))]

_ex_cls_all if {
	count(_ex_qos_ports) > 0
	every p in _ex_qos_ports {
		some c in _ex_cos_for(p)
		_ex_cls_on(c)
	}
}

_ex_sched_all if {
	count(_ex_qos_ports) > 0
	every p in _ex_qos_ports {
		some c in _ex_cos_for(p)
		_ex_sched_on(c)
	}
}

_ex_cls_any if {
	some p in _ex_qos_ports
	some c in _ex_cos_for(p)
	_ex_cls_on(c)
}

_ex_sched_any if {
	some p in _ex_qos_ports
	some c in _ex_cos_for(p)
	_ex_sched_on(c)
}

_ex_fc_defined if count(array.concat(_entries(["class-of-service", "forwarding-classes", "class"]), _entries(["class-of-service", "forwarding-classes", "queue"]))) > 0

_ex_cls_defined if {
	some k in _ex_cls_kinds
	count(_entries(["class-of-service", "classifiers", k])) > 0
}

_ex_rw_defined if {
	some k in _ex_cls_kinds
	count(_entries(["class-of-service", "rewrite-rules", k])) > 0
}

_ex_sched_defined if {
	some m in _entries(["class-of-service", "scheduler-maps"])
	some fc in _entries_in(m, ["forwarding-class"])
	some s in _entries(["class-of-service", "schedulers"])
	_name(s) == _str_in(fc, ["scheduler"])
}

# ICMP fragments dropped before any term that may permit ICMP (destination match allowed: router addresses)
_ex_frag_icmp(ts) if {
	some i, t in ts
	_rt_deny(t)
	_ex_hdr_match(t, "fragment")
	"icmp" in _ex_protos(t)
	_ex_pure(t, {"is-fragment", "fragment-flags", "protocol", "destination-address", "destination-prefix-list"})
	_ex_before_permit(ts, i, "icmp")
}

# ── EX part D ──────────────────────────────────────────────────────────────────────────────────
_ex_pfam(p) := "inet6" if _ex_v6(p)

_ex_pfam(p) := "inet" if not _ex_v6(p)

# CE-facing: traffic to every declared core prefix is discarded and logged before any permit other than ICMP (DISA lets
# ICMP echo and traceroute reach the edge)
_ex_core_blocked(n) if {
	core := _rt_decl_list("core_prefixes")
	count(core) > 0
	every c in core {
		ts := _rt_chain(n, _ex_pfam(c), "input")
		some i, t in ts
		_rt_deny(t)
		_rt_logs(t)
		_ex_pure(t, {"destination-address", "destination-prefix-list"})
		some d in _ex_dsts(t)
		_ex_contains(d, c)
		every h in _ex_holes(t, "destination-address", "destination-prefix-list") {
			not net.cidr_intersects(h, c)
		}
		every j, u in ts {
			_ex_icmp_ok_before(i, j, u)
		}
	}
}

_ex_icmp_ok_before(i, j, _) if j >= i

_ex_icmp_ok_before(i, j, u) if {
	j < i
	not _rt_permits(u)
}

_ex_icmp_ok_before(i, j, u) if {
	j < i
	ps := _ex_protos(u)
	count(ps) > 0
	count(ps - {"icmp", "icmp6"}) == 0
}

# uRPF, or an inbound deny-by-default filter permitting only named sources, on every configured family
_ex_urpf_or_src(n) if {
	fs := _ex_ufams(n)
	count(fs) > 0
	every f in fs {
		_ex_urpf_or_src_f(n, f)
	}
}

_ex_urpf_or_src_f(n, f) if _get(_rt_unit(n), ["family", f, "rpf-check"])

_ex_urpf_or_src_f(n, f) if {
	_ex_dd(n, f, "input")
	every t in _rt_chain(n, f, "input") {
		_ex_src_ok(t)
	}
}

# IP options: a discard/reject of ip-options any (no other match) before any permit
_ex_ipopt(n) if {
	ts := _rt_chain(n, "inet", "input")
	some i, t in ts
	_rt_deny(t)
	_ex_pure(t, {"ip-options"})
	"any" in _rt_items(_rt_from(t), ["ip-options"])
	_rt_before_permit(ts, i, "any")
}

# OOBM transport over IPsec: a filter term sending management into a tunnel-mode SA, or a route over a tunnel interface
_ex_tunnel_route if {
	some r in _ex_statics
	some nh in _rt_items(r, ["next-hop"])
	regex.match(`^(st0|gr-|ip-)`, nh)
}

_ex_ipsec_transport if _rt_ipsec_mgmt

_ex_ipsec_transport if _ex_tunnel_route

# ── EX part E ──────────────────────────────────────────────────────────────────────────────────
# key lifetimes: every key chain's start-times parse and lie at most 180 days apart; inline OSPF md5 key sets likewise
_ex_md5_sets := [ks | some k in ["ospf", "ospf3"]; some i in _rt_ospf_ifs(k); ks := _rt_raw(i, ["authentication", "md5"]); count(ks) > 1]

_ex_md5_set_ok(ks) if {
	ts := sort([_rt_ns(_str_in(k, ["start-time"])) | some k in ks])
	count(ts) == count(ks)
	every i, t in ts {
		_rt_gap_ok(ts, i, t)
	}
}

_ex_key_lifetimes if {
	every c in _rt_chains {
		_rt_chain_gaps_ok(c)
	}
	every ks in _ex_md5_sets {
		_ex_md5_set_ok(ks)
	}
}

# targeted LDP peers (l2circuit neighbors, VPLS neighbors of every VPLS instance) have FIPS-authenticated LDP sessions
_ex_tldp_peers := {_name(c[0]) | some c in _rt_l2c} | {_rt_str(n) | some ri in _ex_vpls_ris; some n in _rt_items(ri, ["protocols", "vpls", "neighbor"])}

_ex_tldp_auth if {
	every p in _ex_tldp_peers {
		some x in _rt_proto("ldp")
		some s in _entries_in(x, ["session"])
		_name(s) == p
		_rt_tcp_fips(s)
	}
}

# CoPP on the receive path: every lo0 family filter is deny by default and every permitting term is policed by a configured
# policer (if-exceeding bandwidth-limit), with at least two policers (traffic classes by importance)
_ex_copp_f(f) if {
	ts := _rt_chain(_ex_lo, f, "input")
	_ex_dd(_ex_lo, f, "input")
	every t in ts {
		_ex_policed(t)
	}
	count({p | some t in ts; _rt_permits(t); p := _str_in(_rt_then(t), ["policer"])}) >= 2
}

_ex_policed(t) if not _rt_permits(t)

_ex_policed(t) if _rt_policer_ok(_str_in(_rt_then(t), ["policer"]))

_ex_copp if {
	fs := _ex_ufams(_ex_lo)
	count(fs) > 0
	every f in fs {
		_ex_copp_f(f)
	}
}

# gratuitous ARP off on the physical interface: no-gratuitous-arp-request, and replies not enabled
_ex_garp_off(n) if {
	_rt_unit(n)
	i := _rt_if(_rt_split(n)[0])
	_on_in(i, ["no-gratuitous-arp-request"])
	not _on_in(i, ["gratuitous-arp-reply"])
}

_ex_no_tbcast if {
	every i in _ifaces {
		every u in _units(i) {
			not _get(u, ["family", "inet", "targeted-broadcast"])
		}
	}
}

# ICMP redirects off for every configured family of the unit (system no-redirects covers both per DISA)
_ex_noredir(n) if {
	fs := _ex_ufams(n)
	count(fs) > 0
	every f in fs {
		_ex_noredir_f(n, f)
	}
}

_ex_noredir_f(_, _) if _on(["system", "no-redirects"])

_ex_noredir_f(_, "inet6") if _on(["system", "no-redirects-ipv6"])

_ex_noredir_f(n, f) if _on_in(_rt_unit(n), ["family", f, "no-redirects"])

_ex_factory if not _get(_cfg, ["system", "root-authentication", "encrypted-password"])

# ── EX part F ──────────────────────────────────────────────────────────────────────────────────
# a route-only term rejecting 0.0.0.0/0 prefix-length-range /N-/32 (N <= 25) ahead of any accepting term
_ex_long_rej(pols) if {
	count(pols) > 0
	_rt_pols_resolved(pols)
	ts := _rt_chain_terms(pols)
	some i, t in ts
	_rt_reject(t)
	_ex_pure(t, _ex_route_keys)
	some e in _ex_rf_entries(t)
	_ex_rf_addr(e) == "0.0.0.0/0"
	rg := regex.find_all_string_submatch_n(`^/([0-9]+)-/32$`, _str_in(e, ["prefix-length-range"]), 1)
	to_number(rg[0][1]) <= 25
	every j, u in ts {
		_rt_pacc_after(i, j, u)
	}
}

# ... or, for a declared CE neighbor, an allow-list of the customer's issued prefixes matched exactly (prefix-list)
_ex_long_ok(x) if _ex_long_rej(_rt_pols(x, "import"))

_ex_long_ok(x) if {
	_name(x[2]) in {_rt_str(c) | some c in _rt_decl_list("ce_bgp_neighbors")}
	_ex_allow_pol(_rt_pols(x, "import"), {"prefix-list"})
}

_ex_snoop(ri) if _get(ri, ["protocols", "igmp-snooping"])

_ex_snoop(ri) if _get(ri, ["protocols", "mld-snooping"])

_ex_between(v, lo, hi) if {
	n := _num(v)
	n >= lo
	n <= hi
}

_ex_fc_ok if {
	_ex_between(_at(["routing-options", "multicast", "forwarding-cache", "threshold", "suppress"]), 1, 200000)
	_ex_reuse_ok
}

_ex_reuse_ok if not _at(["routing-options", "multicast", "forwarding-cache", "threshold", "reuse"])

_ex_reuse_ok if _ex_between(_at(["routing-options", "multicast", "forwarding-cache", "threshold", "reuse"]), 1, 200000)

_ex_reg_limit(p) if not _get(p, ["rp", "local"])

_ex_reg_limit(p) if _ex_between(_get(p, ["rp", "register-limit", "maximum"]), 1, 65535)

_ex_spt_inf(p) if {
	some nm in _rt_items(p, ["spt-threshold", "infinity"])
	some t in _rt_pterms(_rt_policy(nm))
	_rt_paccept(t)
	count(_ex_rf_entries(t)) > 0
}

# LLDP / LLDP-MED: absent, disabled, or no enabled "interface all" and no enabled entry for an external interface
_ex_lldp_ok(k) if not _set(["protocols", k])

_ex_lldp_ok(k) if _on(["protocols", k, "disable"])

_ex_lldp_ok(k) if {
	_set(["protocols", k])
	every e in _entries(["protocols", k, "interface"]) {
		_rt_lldp_if_ok(e)
	}
}

# ── EX part G ──────────────────────────────────────────────────────────────────────────────────
# MSDP accepted only from the configured peers: every family's inbound chain is deny by default and every term that may
# permit TCP 639 (either direction) names only peer host sources
_ex_msdp_hosts := ({a | some x in _rt_msdp_peers; a := _name(x[2])} | _rt_msdp_addrs) | {concat("", [_name(x[2]), "/128"]) | some x in _rt_msdp_peers}

_ex_msdp_term_ok(t) if not _rt_permits(t)

_ex_msdp_term_ok(t) if not _ex_proto_may(t, "tcp")

_ex_msdp_term_ok(t) if {
	ps := _rt_term_ports(t)
	count(ps) > 0
	not "639" in ps
}

_ex_msdp_term_ok(t) if {
	srcs := _ex_srcs(t)
	count(srcs) > 0
	count(srcs - _ex_msdp_hosts) == 0
}

_ex_msdp_if(n) if {
	fs := _ex_ufams(n)
	count(fs) > 0
	every f in fs {
		_ex_dd(n, f, "input")
		every t in _rt_chain(n, f, "input") {
			_ex_msdp_term_ok(t)
		}
	}
}

# loopback addresses (every lo0 unit, inet and inet6, mask stripped)
_ex_lo_addrs := {split(a, "/")[0] |
	some u in _units(_rt_if("lo0"))
	some f in ["inet", "inet6"]
	some a in _rt_items(u, ["family", f, "address"])
}

_ex_ibgp_lo(x) if _rt_str(_rt_eff(x, "local-address")) in _ex_lo_addrs

_ex_ibgp_lo(x) if startswith(_rt_str(_rt_eff(x, "local-interface")), "lo0.")

# IGP / LDP synchronization on every OSPF / IS-IS interface that also runs LDP (LDP interface all covers every one)
_ex_ldp_all if {
	some x in _rt_proto("ldp")
	some e in _entries_in(x, ["interface"])
	_name(e) == "all"
}

_ex_sync_if(i) if _rt_passive(i)

_ex_sync_if(i) if _get(i, ["ldp-synchronization"])

_ex_sync_if(i) if {
	not _ex_ldp_all
	not _rt_norm(_name(i)) in _rt_ldp_ifs
}

# ── EX part H ──────────────────────────────────────────────────────────────────────────────────
# the declared VPN plan names exactly the VPN instances (every type but forwarding / no-forwarding, mgmt_junos excepted)
_ex_plan_covers if {
	every ri in _ex_vpn_ris {
		is_object(_rt_plan[_name(ri)])
	}
	every k, _ in _rt_plan {
		some ri in _ex_vpn_ris
		_name(ri) == k
	}
}

_ex_bound(ri) if {
	is_array(_rt_plan[_name(ri)].interfaces)
	count(_rt_ri_ifs(ri)) > 0
	_rt_ri_ifs(ri) == _rt_plan_ifs(_name(ri))
}

# instances that carry route targets and distinguishers (a virtual-router, VRF-lite, has neither)
_ex_rt_ris := [ri | some ri in _ex_vpn_ris; _str_in(ri, ["instance-type"]) != "virtual-router"]

# VC IDs unique per neighbor
_ex_vc_unique if count({[_name(c[0]), _rt_str(_get(c[1], ["virtual-circuit-id"]))] | some c in _rt_l2c}) == count(_rt_l2c)

_ex_vpls_ok(ri) if {
	_rt_vpls_id_ok(ri)
	_ex_bound(ri)
}

_ex_no_local_switching if {
	every ri in _ex_vpls_ris {
		every mg in _entries_in(ri, ["protocols", "vpls", "mesh-group"]) {
			not _on_in(mg, ["local-switching"])
		}
	}
}

_ex_ra_ifs := [e | some r in _rt_proto("router-advertisement"); some e in _entries_in(r, ["interface"])]

# current-hop-limit not configured: the Junos default (64) applies. Boolean false is not "not configured".
_ex_hop_ok(e) if {
	not _get(e, ["current-hop-limit"])
	object.get(e, ["current-hop-limit"], null) != false
}

_ex_hop_ok(e) if {
	h := _n_in(e, ["current-hop-limit"])
	is_number(h)
	h >= 32
	h <= 255
}

# JUEX-RT-000010 | V-253973 | CAT II | machine+attestation
# reads: internal interfaces' family inet/inet6 filter input / input-list, firewall filters
missing_r_juex_rt_000010 := [concat(".", p) | some p in [["config"], ["declared", "internal_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000010 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000010 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list"})

r_juex_rt_000010 if {
	count(missing_r_juex_rt_000010) == 0
	_full
	count(_rt_decl_list("internal_interfaces")) > 0
	every n in _rt_decl_list("internal_interfaces") {
		_ex_dd_all(n, "input")
	}
	input.attest.flow_control_policy_enforced == true
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000010) == 0
}

default na_r_juex_rt_000010 := false

na_r_juex_rt_000010 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000010 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000010

else := "Not_a_Finding" if r_juex_rt_000010

else := "Open"

detail_r_juex_rt_000010 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000010", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000010: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000010

else := "JUEX-RT-000010: Not_a_Finding" if r_juex_rt_000010

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000010", concat(", ", missing_r_juex_rt_000010)]) if count(missing_r_juex_rt_000010) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000010", concat(", ", sort([g | some g in groups_r_juex_rt_000010]))]) if count(groups_r_juex_rt_000010) > 0

else := "JUEX-RT-000010: check failed — every declared internal interface must have an inbound filter for each configured family (inet, inet6) whose reachable permits all match specific traffic; a filter list must end in a deny-all filter; and input.attest.flow_control_policy_enforced must be true (the permitted addresses, ports and protocols implement the organization's flow control policy)"

finding_r_juex_rt_000010 := {
	"vuln_id": "V-253973",
	"stig_id": "JUEX-RT-000010",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to enforce approved authorizations for controlling the flow of information within the network based on organization-defined information flow control policies.",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000010,
	"detail": detail_r_juex_rt_000010,
}

# JUEX-RT-000020 | V-253974 | CAT II | machine
# reads: eBGP neighbors' effective import (neighbor, else group, else global), policy-options
missing_r_juex_rt_000020 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000020 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000020 := _hidden_in_groups({"policy-options/policy-statement", "policy-options/prefix-list", "policy-options/route-filter-list", "protocols", "routing-instances/instance"})

r_juex_rt_000020 if {
	count(missing_r_juex_rt_000020) == 0
	_full
	every x in _rt_ebgp_nbrs {
		_ex_rejects_first(_rt_pols(x, "import"), _ex_nbr_bogons(x), "orlonger")
	}
	count(_rt_ebgp_nbrs) > 0
	count(groups_r_juex_rt_000020) == 0
}

default fna_r_juex_rt_000020 := false

fna_r_juex_rt_000020 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ebgp_nbrs) == 0
	count(groups_r_juex_rt_000020) == 0
}

status_r_juex_rt_000020 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000020

else := "Not_a_Finding" if r_juex_rt_000020

else := "Open"

detail_r_juex_rt_000020 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000020", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000020: Not_Applicable — eBGP neighbor not configured: requirement not applicable" if fna_r_juex_rt_000020

else := "JUEX-RT-000020: Not_a_Finding" if r_juex_rt_000020

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000020", concat(", ", missing_r_juex_rt_000020)]) if count(missing_r_juex_rt_000020) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000020", concat(", ", sort([g | some g in groups_r_juex_rt_000020]))]) if count(groups_r_juex_rt_000020) > 0

else := "JUEX-RT-000020: check failed — every eBGP neighbor's effective import policy chain must reject, orlonger, every minimum bogon prefix (15 IPv4; 17 IPv6 where the neighbor runs inet6) in a route-only term ahead of any accepting term"

finding_r_juex_rt_000020 := {
	"vuln_id": "V-253974",
	"stig_id": "JUEX-RT-000020",
	"severity": "CAT II",
	"rule_title": "The Juniper BGP router must be configured to reject inbound route advertisements for any Bogon prefixes.",
	"check_type": "machine",
	"status": status_r_juex_rt_000020,
	"detail": detail_r_juex_rt_000020,
}

# JUEX-RT-000030 | V-253975 | CAT II | machine
# reads: eBGP import policies, declared.local_prefixes
missing_r_juex_rt_000030 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "local_prefixes"]]; not _collected(p)]

default r_juex_rt_000030 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000030 := _hidden_in_groups({"policy-options/policy-statement", "policy-options/prefix-list", "policy-options/route-filter-list", "protocols", "routing-instances/instance"})

r_juex_rt_000030 if {
	count(missing_r_juex_rt_000030) == 0
	_full
	count(_rt_decl_list("local_prefixes")) > 0
	every x in _rt_ebgp_nbrs {
		_ex_rejects_first(_rt_pols(x, "import"), {p | some p in _rt_decl_list("local_prefixes")}, "orlonger")
	}
	count(_rt_ebgp_nbrs) > 0
	count(groups_r_juex_rt_000030) == 0
}

default fna_r_juex_rt_000030 := false

fna_r_juex_rt_000030 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ebgp_nbrs) == 0
	count(groups_r_juex_rt_000030) == 0
}

status_r_juex_rt_000030 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000030

else := "Not_a_Finding" if r_juex_rt_000030

else := "Open"

detail_r_juex_rt_000030 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000030", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000030: Not_Applicable — eBGP neighbor not configured: requirement not applicable" if fna_r_juex_rt_000030

else := "JUEX-RT-000030: Not_a_Finding" if r_juex_rt_000030

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000030", concat(", ", missing_r_juex_rt_000030)]) if count(missing_r_juex_rt_000030) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000030", concat(", ", sort([g | some g in groups_r_juex_rt_000030]))]) if count(groups_r_juex_rt_000030) > 0

else := "JUEX-RT-000030: check failed — every eBGP neighbor's effective import chain must reject, orlonger, every declared local-AS prefix ahead of any accept"

finding_r_juex_rt_000030 := {
	"vuln_id": "V-253975",
	"stig_id": "JUEX-RT-000030",
	"severity": "CAT II",
	"rule_title": "The Juniper BGP router must be configured to reject inbound route advertisements for any prefixes belonging to the local autonomous system (AS).",
	"check_type": "machine",
	"status": status_r_juex_rt_000030,
	"detail": detail_r_juex_rt_000030,
}

# JUEX-RT-000040 | V-253976 | CAT II | machine+attestation
# reads: CE neighbors' effective import policies, policy-options
missing_r_juex_rt_000040 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "ce_bgp_neighbors"]]; not _collected(p)]

default r_juex_rt_000040 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000040 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juex_rt_000040 if {
	count(missing_r_juex_rt_000040) == 0
	_full
	_rt_ce_declared_ok
	every x in _rt_ce_nbrs {
		_ex_allow_pol(_rt_pols(x, "import"), {"prefix-list", "route-filter", "route-filter-list", "prefix-list-filter"})
	}
	input.attest.ce_prefix_lists_match_allocation == true
	count(_rt_decl_list("ce_bgp_neighbors")) > 0
	count(groups_r_juex_rt_000040) == 0
}

default fna_r_juex_rt_000040 := false

fna_r_juex_rt_000040 if {
	_na_evidence
	is_array(input.declared.ce_bgp_neighbors)
	count(input.declared.ce_bgp_neighbors) == 0
}

status_r_juex_rt_000040 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000040

else := "Not_a_Finding" if r_juex_rt_000040

else := "Open"

detail_r_juex_rt_000040 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000040", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000040: Not_Applicable — CE BGP neighbor (declared.ce_bgp_neighbors empty) not configured: requirement not applicable" if fna_r_juex_rt_000040

else := "JUEX-RT-000040: Not_a_Finding" if r_juex_rt_000040

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000040", concat(", ", missing_r_juex_rt_000040)]) if count(missing_r_juex_rt_000040) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000040", concat(", ", sort([g | some g in groups_r_juex_rt_000040]))]) if count(groups_r_juex_rt_000040) > 0

else := "JUEX-RT-000040: check failed — every declared CE BGP neighbor (an eBGP neighbor) must import through a policy, not preceded by any accepting policy, whose accepting terms all match listed prefixes and which ends in an unconditional reject; and input.attest.ce_prefix_lists_match_allocation must be true (each CE's accepted prefixes are only those allocated to that customer)"

finding_r_juex_rt_000040 := {
	"vuln_id": "V-253976",
	"stig_id": "JUEX-RT-000040",
	"severity": "CAT II",
	"rule_title": "The Juniper BGP router must be configured to reject inbound route advertisements from a customer edge (CE) router for prefixes that are not allocated to that customer.",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000040,
	"detail": detail_r_juex_rt_000040,
}

# JUEX-RT-000050 | V-253977 | CAT II | machine+attestation
# reads: eBGP export policies, policy-options
missing_r_juex_rt_000050 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juex_rt_000050 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000050 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juex_rt_000050 if {
	count(missing_r_juex_rt_000050) == 0
	_full
	every x in _rt_ebgp_nbrs {
		_ex_allow_pol(_rt_pols(x, "export"), {"prefix-list", "route-filter", "route-filter-list", "prefix-list-filter"})
	}
	input.attest.export_lists_local_and_customer == true
	count(_rt_ebgp_nbrs) > 0
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000050) == 0
}

default na_r_juex_rt_000050 := false

na_r_juex_rt_000050 if {
	_full
	_collected(["config"])
	_rt_backbone
}

default fna_r_juex_rt_000050 := false

fna_r_juex_rt_000050 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ebgp_nbrs) == 0
	count(groups_r_juex_rt_000050) == 0
}

status_r_juex_rt_000050 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000050

else := "Not_Applicable" if fna_r_juex_rt_000050

else := "Not_a_Finding" if r_juex_rt_000050

else := "Open"

detail_r_juex_rt_000050 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000050", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000050: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000050

else := "JUEX-RT-000050: Not_Applicable — eBGP neighbor not configured: requirement not applicable" if fna_r_juex_rt_000050

else := "JUEX-RT-000050: Not_a_Finding" if r_juex_rt_000050

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000050", concat(", ", missing_r_juex_rt_000050)]) if count(missing_r_juex_rt_000050) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000050", concat(", ", sort([g | some g in groups_r_juex_rt_000050]))]) if count(groups_r_juex_rt_000050) > 0

else := "JUEX-RT-000050: check failed — every eBGP neighbor's effective export chain must hold a reached policy whose accepting terms all match listed prefixes and which ends in an unconditional reject; and input.attest.export_lists_local_and_customer must be true (the exported prefixes are only the local AS's and its customers')"

finding_r_juex_rt_000050 := {
	"vuln_id": "V-253977",
	"stig_id": "JUEX-RT-000050",
	"severity": "CAT II",
	"rule_title": "The Juniper BGP router must be configured to reject outbound route advertisements for any prefixes that do not belong to any customers or the local autonomous system (AS).",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000050,
	"detail": detail_r_juex_rt_000050,
}

# JUEX-RT-000060 | V-253978 | CAT III | machine
# reads: protocols.bgp enforce-first-as
missing_r_juex_rt_000060 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000060 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000060 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000060 if {
	count(missing_r_juex_rt_000060) == 0
	_full
	every x in _rt_ebgp_nbrs {
		_rt_eff_on(x, "enforce-first-as")
	}
	count(_rt_ebgp_nbrs) > 0
	count(groups_r_juex_rt_000060) == 0
}

default fna_r_juex_rt_000060 := false

fna_r_juex_rt_000060 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ebgp_nbrs) == 0
	count(groups_r_juex_rt_000060) == 0
}

status_r_juex_rt_000060 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000060

else := "Not_a_Finding" if r_juex_rt_000060

else := "Open"

detail_r_juex_rt_000060 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000060", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000060: Not_Applicable — eBGP neighbor not configured: requirement not applicable" if fna_r_juex_rt_000060

else := "JUEX-RT-000060: Not_a_Finding" if r_juex_rt_000060

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000060", concat(", ", missing_r_juex_rt_000060)]) if count(missing_r_juex_rt_000060) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000060", concat(", ", sort([g | some g in groups_r_juex_rt_000060]))]) if count(groups_r_juex_rt_000060) > 0

else := "JUEX-RT-000060: check failed — enforce-first-as must apply to every eBGP neighbor (bgp or group level)"

finding_r_juex_rt_000060 := {
	"vuln_id": "V-253978",
	"stig_id": "JUEX-RT-000060",
	"severity": "CAT III",
	"rule_title": "The Juniper BGP router must be configured to reject route advertisements from BGP peers that do not list their autonomous system (AS) number as the first AS in the AS_PATH attribute.",
	"check_type": "machine",
	"status": status_r_juex_rt_000060,
	"detail": detail_r_juex_rt_000060,
}

# JUEX-RT-000070 | V-253979 | CAT III | machine
# reads: protocols.msdp import (peer, group, msdp), policy-options
missing_r_juex_rt_000070 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000070 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000070 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juex_rt_000070 if {
	count(missing_r_juex_rt_000070) == 0
	_full
	every x in _rt_msdp_peers {
		_rt_msdp_sa(x, "import")
	}
	count(_rt_msdp_peers) > 0
	count(groups_r_juex_rt_000070) == 0
}

default fna_r_juex_rt_000070 := false

fna_r_juex_rt_000070 if {
	_na_evidence
	_rt_roots_ok
	_rt_msdp_typed
	count(_rt_msdp_peers) == 0
	count(groups_r_juex_rt_000070) == 0
}

status_r_juex_rt_000070 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000070

else := "Not_a_Finding" if r_juex_rt_000070

else := "Open"

detail_r_juex_rt_000070 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000070", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000070: Not_Applicable — MSDP peer not configured: requirement not applicable" if fna_r_juex_rt_000070

else := "JUEX-RT-000070: Not_a_Finding" if r_juex_rt_000070

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000070", concat(", ", missing_r_juex_rt_000070)]) if count(missing_r_juex_rt_000070) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000070", concat(", ", sort([g | some g in groups_r_juex_rt_000070]))]) if count(groups_r_juex_rt_000070) > 0

else := "JUEX-RT-000070: check failed — every MSDP peer's effective import policy must reject undesirable groups (route-filter) and sources (source-address-filter)"

finding_r_juex_rt_000070 := {
	"vuln_id": "V-253979",
	"stig_id": "JUEX-RT-000070",
	"severity": "CAT III",
	"rule_title": "The Juniper router configured for Multicast Source Discovery Protocol (MSDP) must filter received source-active multicast advertisements for any undesirable multicast groups and sources.",
	"check_type": "machine",
	"status": status_r_juex_rt_000070,
	"detail": detail_r_juex_rt_000070,
}

# JUEX-RT-000080 | V-253980 | CAT III | machine
# reads: protocols.msdp export (peer, group, msdp), policy-options
missing_r_juex_rt_000080 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000080 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000080 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juex_rt_000080 if {
	count(missing_r_juex_rt_000080) == 0
	_full
	every x in _rt_msdp_peers {
		_rt_msdp_sa(x, "export")
	}
	count(_rt_msdp_peers) > 0
	count(groups_r_juex_rt_000080) == 0
}

default fna_r_juex_rt_000080 := false

fna_r_juex_rt_000080 if {
	_na_evidence
	_rt_roots_ok
	_rt_msdp_typed
	count(_rt_msdp_peers) == 0
	count(groups_r_juex_rt_000080) == 0
}

status_r_juex_rt_000080 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000080

else := "Not_a_Finding" if r_juex_rt_000080

else := "Open"

detail_r_juex_rt_000080 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000080", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000080: Not_Applicable — MSDP peer not configured: requirement not applicable" if fna_r_juex_rt_000080

else := "JUEX-RT-000080: Not_a_Finding" if r_juex_rt_000080

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000080", concat(", ", missing_r_juex_rt_000080)]) if count(missing_r_juex_rt_000080) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000080", concat(", ", sort([g | some g in groups_r_juex_rt_000080]))]) if count(groups_r_juex_rt_000080) > 0

else := "JUEX-RT-000080: check failed — every MSDP peer's effective export policy must reject local-only groups (route-filter) and sources (source-address-filter)"

finding_r_juex_rt_000080 := {
	"vuln_id": "V-253980",
	"stig_id": "JUEX-RT-000080",
	"severity": "CAT III",
	"rule_title": "The Juniper router configured for Multicast Source Discovery Protocol (MSDP) must filter source-active multicast advertisements to external MSDP peers to avoid global visibility of local-only multicast sources and groups.",
	"check_type": "machine",
	"status": status_r_juex_rt_000080,
	"detail": detail_r_juex_rt_000080,
}

# JUEX-RT-000090 | V-253981 | CAT III | machine
# reads: protocols.msdp active-source-limit
missing_r_juex_rt_000090 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000090 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000090 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000090 if {
	count(missing_r_juex_rt_000090) == 0
	_full
	every x in _rt_msdp_peers {
		_ex_sa_limit(x)
	}
	count(_rt_msdp_peers) > 0
	count(groups_r_juex_rt_000090) == 0
}

default fna_r_juex_rt_000090 := false

fna_r_juex_rt_000090 if {
	_na_evidence
	_rt_roots_ok
	_rt_msdp_typed
	count(_rt_msdp_peers) == 0
	count(groups_r_juex_rt_000090) == 0
}

status_r_juex_rt_000090 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000090

else := "Not_a_Finding" if r_juex_rt_000090

else := "Open"

detail_r_juex_rt_000090 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000090", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000090: Not_Applicable — MSDP peer not configured: requirement not applicable" if fna_r_juex_rt_000090

else := "JUEX-RT-000090: Not_a_Finding" if r_juex_rt_000090

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000090", concat(", ", missing_r_juex_rt_000090)]) if count(missing_r_juex_rt_000090) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000090", concat(", ", sort([g | some g in groups_r_juex_rt_000090]))]) if count(groups_r_juex_rt_000090) > 0

else := "JUEX-RT-000090: check failed — every MSDP peer must be limited by an active-source-limit maximum of 1..1000000 (msdp, group or peer level; every level set must be valid)"

finding_r_juex_rt_000090 := {
	"vuln_id": "V-253981",
	"stig_id": "JUEX-RT-000090",
	"severity": "CAT III",
	"rule_title": "The Juniper router configured for MSDP must limit the amount of source-active messages it accepts on per-peer basis.",
	"check_type": "machine",
	"status": status_r_juex_rt_000090,
	"detail": detail_r_juex_rt_000090,
}

# JUEX-RT-000100 | V-253982 | CAT III | machine+attestation
# reads: CE neighbors' import policies, policy-options.as-path
missing_r_juex_rt_000100 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "ce_bgp_neighbors"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juex_rt_000100 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000100 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juex_rt_000100 if {
	count(missing_r_juex_rt_000100) == 0
	_full
	_rt_ce_declared_ok
	every x in _rt_ce_nbrs {
		_ex_allow_pol(_rt_pols(x, "import"), {"as-path"})
	}
	input.attest.ce_as_path_matches_customer == true
	count(_rt_decl_list("ce_bgp_neighbors")) > 0
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000100) == 0
}

default na_r_juex_rt_000100 := false

na_r_juex_rt_000100 if {
	_full
	_collected(["config"])
	_rt_backbone
}

default fna_r_juex_rt_000100 := false

fna_r_juex_rt_000100 if {
	_na_evidence
	is_array(input.declared.ce_bgp_neighbors)
	count(input.declared.ce_bgp_neighbors) == 0
}

status_r_juex_rt_000100 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000100

else := "Not_Applicable" if fna_r_juex_rt_000100

else := "Not_a_Finding" if r_juex_rt_000100

else := "Open"

detail_r_juex_rt_000100 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000100", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000100: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000100

else := "JUEX-RT-000100: Not_Applicable — CE BGP neighbor (declared.ce_bgp_neighbors empty) not configured: requirement not applicable" if fna_r_juex_rt_000100

else := "JUEX-RT-000100: Not_a_Finding" if r_juex_rt_000100

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000100", concat(", ", missing_r_juex_rt_000100)]) if count(missing_r_juex_rt_000100) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000100", concat(", ", sort([g | some g in groups_r_juex_rt_000100]))]) if count(groups_r_juex_rt_000100) > 0

else := "JUEX-RT-000100: check failed — every declared CE BGP neighbor must import through a reached policy whose accepting terms all match an as-path and which ends in an unconditional reject; and input.attest.ce_as_path_matches_customer must be true (each as-path regular expression matches only that customer's originating AS)"

finding_r_juex_rt_000100 := {
	"vuln_id": "V-253982",
	"stig_id": "JUEX-RT-000100",
	"severity": "CAT III",
	"rule_title": "The Juniper router configured for BGP must reject route advertisements from CE routers with an originating AS in the AS_PATH attribute that does not belong to that customer.",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000100,
	"detail": detail_r_juex_rt_000100,
}

# JUEX-RT-000110 | V-253983 | CAT III | machine
# reads: system.ports.auxiliary
missing_r_juex_rt_000110 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_rt_000110 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000110 := _hidden_in_groups({"system/ports/auxiliary"})

r_juex_rt_000110 if {
	count(missing_r_juex_rt_000110) == 0
	_full
	not _set(["system", "ports", "auxiliary"])
	count(groups_r_juex_rt_000110) == 0
}

r_juex_rt_000110 if {
	count(missing_r_juex_rt_000110) == 0
	_on(["system", "ports", "auxiliary", "disable"])
}

r_juex_rt_000110 if {
	count(missing_r_juex_rt_000110) == 0
	_full
	_set(["system", "ports", "auxiliary"])
	not _on(["system", "ports", "auxiliary", "disable"])
	input.attest.aux_port_secured_modem == true
	count(groups_r_juex_rt_000110) == 0
}

status_r_juex_rt_000110 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000110

else := "Open"

detail_r_juex_rt_000110 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000110", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000110: Not_a_Finding" if r_juex_rt_000110

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000110", concat(", ", missing_r_juex_rt_000110)]) if count(missing_r_juex_rt_000110) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000110", concat(", ", sort([g | some g in groups_r_juex_rt_000110]))]) if count(groups_r_juex_rt_000110) > 0

else := "JUEX-RT-000110: check failed — system ports auxiliary must be absent or disabled, or attested connected to a secured modem with encryption and authentication"

finding_r_juex_rt_000110 := {
	"vuln_id": "V-253983",
	"stig_id": "JUEX-RT-000110",
	"severity": "CAT III",
	"rule_title": "The Juniper router must be configured to disable the auxiliary port unless it is connected to a secured modem providing encryption and authentication.",
	"check_type": "machine",
	"status": status_r_juex_rt_000110,
	"detail": detail_r_juex_rt_000110,
}

# JUEX-RT-000120 | V-253984 | CAT II | machine+attestation
# reads: external interfaces' family inet/inet6 rpf-check and filter input
missing_r_juex_rt_000120 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000120 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000120 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface"})

r_juex_rt_000120 if {
	count(missing_r_juex_rt_000120) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_urpf_all(n)
		_ex_filtered(n, "input")
	}
	input.attest.interconnection_flow_policy_enforced == true
	count(groups_r_juex_rt_000120) == 0
}

status_r_juex_rt_000120 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000120

else := "Open"

detail_r_juex_rt_000120 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000120", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000120: Not_a_Finding" if r_juex_rt_000120

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000120", concat(", ", missing_r_juex_rt_000120)]) if count(missing_r_juex_rt_000120) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000120", concat(", ", sort([g | some g in groups_r_juex_rt_000120]))]) if count(groups_r_juex_rt_000120) > 0

else := "JUEX-RT-000120: check failed — every declared external interface must have rpf-check and an inbound filter (every named filter configured) on each configured family (inet, inet6); and input.attest.interconnection_flow_policy_enforced must be true (the filters and uRPF enforce the approved flows between the interconnected networks)"

finding_r_juex_rt_000120 := {
	"vuln_id": "V-253984",
	"stig_id": "JUEX-RT-000120",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to enforce approved authorizations for controlling the flow of information between interconnected networks in accordance with applicable policy.",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000120,
	"detail": detail_r_juex_rt_000120,
}

# JUEX-RT-000130 | V-253985 | CAT II | machine
# reads: protocols.pim (and routing instances), declared.multicast_interfaces
missing_r_juex_rt_000130 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000130 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000130 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000130 if {
	count(missing_r_juex_rt_000130) == 0
	_full
	every e in _ex_pim_ifs {
		_rt_pim_if_ok(e)
	}
	count(groups_r_juex_rt_000130) == 0
}

status_r_juex_rt_000130 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000130

else := "Open"

detail_r_juex_rt_000130 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000130", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000130: Not_a_Finding" if r_juex_rt_000130

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000130", concat(", ", missing_r_juex_rt_000130)]) if count(missing_r_juex_rt_000130) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000130", concat(", ", sort([g | some g in groups_r_juex_rt_000130]))]) if count(groups_r_juex_rt_000130) > 0

else := "JUEX-RT-000130: check failed — PIM may be enabled (not disabled globally or per interface) only on declared multicast interfaces, never on interface all"

finding_r_juex_rt_000130 := {
	"vuln_id": "V-253985",
	"stig_id": "JUEX-RT-000130",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to disable Protocol Independent Multicast (PIM) on all interfaces that are not required to support multicast routing.",
	"check_type": "machine",
	"status": status_r_juex_rt_000130,
	"detail": detail_r_juex_rt_000130,
}

# JUEX-RT-000140 | V-253986 | CAT II | machine
# reads: protocols.pim.interface[].neighbor-policy, policy-options
missing_r_juex_rt_000140 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juex_rt_000140 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000140 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juex_rt_000140 if {
	count(missing_r_juex_rt_000140) == 0
	_full
	every e in _ex_pim_ifs {
		_ex_nbr_pol(e)
	}
	count(_ex_pim_on) > 0
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000140) == 0
}

default na_r_juex_rt_000140 := false

na_r_juex_rt_000140 if {
	_full
	_collected(["config"])
	_rt_backbone
}

default fna_r_juex_rt_000140 := false

fna_r_juex_rt_000140 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("pim")
	count(_ex_pim_on) == 0
	count(groups_r_juex_rt_000140) == 0
}

status_r_juex_rt_000140 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000140

else := "Not_Applicable" if fna_r_juex_rt_000140

else := "Not_a_Finding" if r_juex_rt_000140

else := "Open"

detail_r_juex_rt_000140 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000140", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000140: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000140

else := "JUEX-RT-000140: Not_Applicable — enabled PIM not configured: requirement not applicable" if fna_r_juex_rt_000140

else := "JUEX-RT-000140: Not_a_Finding" if r_juex_rt_000140

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000140", concat(", ", missing_r_juex_rt_000140)]) if count(missing_r_juex_rt_000140) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000140", concat(", ", sort([g | some g in groups_r_juex_rt_000140]))]) if count(groups_r_juex_rt_000140) > 0

else := "JUEX-RT-000140: check failed — every enabled PIM interface must have a neighbor-policy naming configured policies that accept only matched neighbor addresses"

finding_r_juex_rt_000140 := {
	"vuln_id": "V-253986",
	"stig_id": "JUEX-RT-000140",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to bind a Protocol Independent Multicast (PIM) neighbor filter to interfaces that have PIM enabled.",
	"check_type": "machine",
	"status": status_r_juex_rt_000140,
	"detail": detail_r_juex_rt_000140,
}

# JUEX-RT-000150 | V-253987 | CAT III | machine
# reads: routing-options.multicast scope / scope-policy
missing_r_juex_rt_000150 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000150 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000150 := _hidden_in_groups({"policy-options/policy-statement", "policy-options/prefix-list", "policy-options/route-filter-list", "protocols", "routing-instances/instance", "routing-options/multicast/scope", "routing-options/multicast/scope-policy"})

r_juex_rt_000150 if {
	count(missing_r_juex_rt_000150) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_role("multicast_edge")
	_ex_admin_scope
	_rt_role("multicast_edge")
	count(groups_r_juex_rt_000150) == 0
}

default fna_r_juex_rt_000150 := false

fna_r_juex_rt_000150 if {
	_na_evidence
	is_array(input.declared.router_roles)
	not _rt_role("multicast_edge")
}

status_r_juex_rt_000150 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000150

else := "Not_a_Finding" if r_juex_rt_000150

else := "Open"

detail_r_juex_rt_000150 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000150", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000150: Not_Applicable — multicast domain edge role (declared) not configured: requirement not applicable" if fna_r_juex_rt_000150

else := "JUEX-RT-000150: Not_a_Finding" if r_juex_rt_000150

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000150", concat(", ", missing_r_juex_rt_000150)]) if count(missing_r_juex_rt_000150) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000150", concat(", ", sort([g | some g in groups_r_juex_rt_000150]))]) if count(groups_r_juex_rt_000150) > 0

else := "JUEX-RT-000150: check failed — a multicast edge router must bound 239.0.0.0/8 (and ff08::/16 when MLD runs) with routing-options multicast scope on interfaces or a scope-policy rejecting it"

finding_r_juex_rt_000150 := {
	"vuln_id": "V-253987",
	"stig_id": "JUEX-RT-000150",
	"severity": "CAT III",
	"rule_title": "The Juniper multicast edge router must be configured to establish boundaries for administratively scoped multicast traffic.",
	"check_type": "machine",
	"status": status_r_juex_rt_000150,
	"detail": detail_r_juex_rt_000150,
}

# JUEX-RT-000160 | V-253988 | CAT III | machine
# reads: interfaces.interface[].disable, interfaces.interface-range[]
missing_r_juex_rt_000160 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "unused_interfaces"]]; not _collected(p)]

default r_juex_rt_000160 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000160 := _hidden_in_groups({"interfaces/interface", "interfaces/interface-range"})

r_juex_rt_000160 if {
	count(missing_r_juex_rt_000160) == 0
	_full
	is_array(input.declared.unused_interfaces)
	every n in _rt_decl_list("unused_interfaces") {
		_ex_unused_ok(n)
	}
	count(_rt_decl_list("unused_interfaces")) > 0
	count(groups_r_juex_rt_000160) == 0
}

default fna_r_juex_rt_000160 := false

fna_r_juex_rt_000160 if {
	_na_evidence
	is_array(input.declared.unused_interfaces)
	count(input.declared.unused_interfaces) == 0
}

status_r_juex_rt_000160 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000160

else := "Not_a_Finding" if r_juex_rt_000160

else := "Open"

detail_r_juex_rt_000160 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000160", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000160: Not_Applicable — unused interface (declared.unused_interfaces empty) not configured: requirement not applicable" if fna_r_juex_rt_000160

else := "JUEX-RT-000160: Not_a_Finding" if r_juex_rt_000160

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000160", concat(", ", missing_r_juex_rt_000160)]) if count(missing_r_juex_rt_000160) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000160", concat(", ", sort([g | some g in groups_r_juex_rt_000160]))]) if count(groups_r_juex_rt_000160) > 0

else := "JUEX-RT-000160: check failed — every declared unused interface must be disabled, directly or through an interface-range with disable, or be absent from the configuration and from every interface-range without disable"

finding_r_juex_rt_000160 := {
	"vuln_id": "V-253988",
	"stig_id": "JUEX-RT-000160",
	"severity": "CAT III",
	"rule_title": "The Juniper router must be configured to have all inactive interfaces disabled.",
	"check_type": "machine",
	"status": status_r_juex_rt_000160,
	"detail": detail_r_juex_rt_000160,
}

# JUEX-RT-000170 | V-253989 | CAT I | machine+attestation
# reads: alternate-gateway interfaces' inbound filters
missing_r_juex_rt_000170 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "gateway_interfaces"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juex_rt_000170 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000170 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list"})

r_juex_rt_000170 if {
	count(missing_r_juex_rt_000170) == 0
	_full
	is_array(input.declared.gateway_interfaces)
	every n in _rt_decl_list("gateway_interfaces") {
		_ex_filtered(n, "input")
		_ex_permits_name(n, "input", "dst")
	}
	input.attest.gateway_filter_site_space == true
	count(_rt_decl_list("gateway_interfaces")) > 0
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000170) == 0
}

default na_r_juex_rt_000170 := false

na_r_juex_rt_000170 if {
	_full
	_collected(["config"])
	_rt_backbone
}

default fna_r_juex_rt_000170 := false

fna_r_juex_rt_000170 if {
	_na_evidence
	is_array(input.declared.gateway_interfaces)
	count(input.declared.gateway_interfaces) == 0
}

status_r_juex_rt_000170 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000170

else := "Not_Applicable" if fna_r_juex_rt_000170

else := "Not_a_Finding" if r_juex_rt_000170

else := "Open"

detail_r_juex_rt_000170 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000170", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000170: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000170

else := "JUEX-RT-000170: Not_Applicable — alternate-gateway interface (declared.gateway_interfaces empty) not configured: requirement not applicable" if fna_r_juex_rt_000170

else := "JUEX-RT-000170: Not_a_Finding" if r_juex_rt_000170

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000170", concat(", ", missing_r_juex_rt_000170)]) if count(missing_r_juex_rt_000170) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000170", concat(", ", sort([g | some g in groups_r_juex_rt_000170]))]) if count(groups_r_juex_rt_000170) > 0

else := "JUEX-RT-000170: check failed — every declared alternate-gateway interface must have an inbound filter on each configured family whose every permitting term names destination-address or destination-prefix-list (not 0.0.0.0/0 or ::/0); and input.attest.gateway_filter_site_space must be true (the permitted destinations are the site's NIPRNet space or the alternate provider's block)"

finding_r_juex_rt_000170 := {
	"vuln_id": "V-253989",
	"stig_id": "JUEX-RT-000170",
	"severity": "CAT I",
	"rule_title": "The Juniper perimeter router must be configured to protect an enclave connected to an alternate gateway by using an inbound filter that only permits packets with destination addresses within the site's address space.",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000170,
	"detail": detail_r_juex_rt_000170,
}

# JUEX-RT-000180 | V-253990 | CAT I | machine
# reads: protocols.bgp group/neighbor peer-as
missing_r_juex_rt_000180 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "gateway_provider_as"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juex_rt_000180 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000180 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000180 if {
	count(missing_r_juex_rt_000180) == 0
	_full
	is_array(input.declared.gateway_provider_as)
	every x in _rt_bgp_nbrs {
		not _rt_gw_peer(x)
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000180) == 0
}

default na_r_juex_rt_000180 := false

na_r_juex_rt_000180 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000180 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000180

else := "Not_a_Finding" if r_juex_rt_000180

else := "Open"

detail_r_juex_rt_000180 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000180", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000180: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000180

else := "JUEX-RT-000180: Not_a_Finding" if r_juex_rt_000180

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000180", concat(", ", missing_r_juex_rt_000180)]) if count(missing_r_juex_rt_000180) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000180", concat(", ", sort([g | some g in groups_r_juex_rt_000180]))]) if count(groups_r_juex_rt_000180) > 0

else := "JUEX-RT-000180: check failed — no BGP neighbor may peer with an AS in declared.gateway_provider_as"

finding_r_juex_rt_000180 := {
	"vuln_id": "V-253990",
	"stig_id": "JUEX-RT-000180",
	"severity": "CAT I",
	"rule_title": "The Juniper perimeter router must not be configured to be a Border Gateway Protocol (BGP) peer to an alternate gateway service provider.",
	"check_type": "machine",
	"status": status_r_juex_rt_000180,
	"detail": detail_r_juex_rt_000180,
}

# JUEX-RT-000190 | V-253991 | CAT III | machine
# reads: routing-options static / rib static, export policies
missing_r_juex_rt_000190 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "alternate_gateway_next_hops"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juex_rt_000190 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000190 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance", "routing-options/rib", "routing-options/static/route"})

r_juex_rt_000190 if {
	count(missing_r_juex_rt_000190) == 0
	_full
	_ex_no_alt_redist
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000190) == 0
}

default na_r_juex_rt_000190 := false

na_r_juex_rt_000190 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000190 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000190

else := "Not_a_Finding" if r_juex_rt_000190

else := "Open"

detail_r_juex_rt_000190 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000190", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000190: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000190

else := "JUEX-RT-000190: Not_a_Finding" if r_juex_rt_000190

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000190", concat(", ", missing_r_juex_rt_000190)]) if count(missing_r_juex_rt_000190) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000190", concat(", ", sort([g | some g in groups_r_juex_rt_000190]))]) if count(groups_r_juex_rt_000190) > 0

else := "JUEX-RT-000190: check failed — while a static route (routing-options static or rib static) uses a declared alternate gateway next hop, no export policy of BGP/OSPF/OSPFv3/IS-IS/RIP may accept protocol static, and every export policy must be configured"

finding_r_juex_rt_000190 := {
	"vuln_id": "V-253991",
	"stig_id": "JUEX-RT-000190",
	"severity": "CAT III",
	"rule_title": "The Juniper perimeter router must not be configured to redistribute static routes to an alternate gateway service provider into BGP or an IGP peering with the NIPRNet or to other autonomous systems.",
	"check_type": "machine",
	"status": status_r_juex_rt_000190,
	"detail": detail_r_juex_rt_000190,
}

# JUEX-RT-000200 | V-253992 | CAT II | machine
# reads: routing-instances, protocols IGP interfaces, system.management-instance
missing_r_juex_rt_000200 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "oobm_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000200 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000200 := _hidden_in_groups({"protocols/isis/interface", "protocols/ospf/area", "protocols/ospf3/area", "protocols/rip/interface", "routing-instances/instance", "system/management-instance"})

r_juex_rt_000200 if {
	count(missing_r_juex_rt_000200) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_role("oobm_gateway")
	count(_rt_decl_list("oobm_interfaces")) > 0
	every n in _rt_decl_list("oobm_interfaces") {
		_ex_oobm_sep(n)
	}
	_rt_role("oobm_gateway")
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000200) == 0
}

default na_r_juex_rt_000200 := false

na_r_juex_rt_000200 if {
	_full
	_collected(["config"])
	_rt_backbone
}

default fna_r_juex_rt_000200 := false

fna_r_juex_rt_000200 if {
	_na_evidence
	is_array(input.declared.router_roles)
	not _rt_role("oobm_gateway")
}

status_r_juex_rt_000200 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000200

else := "Not_Applicable" if fna_r_juex_rt_000200

else := "Not_a_Finding" if r_juex_rt_000200

else := "Open"

detail_r_juex_rt_000200 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000200", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000200: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000200

else := "JUEX-RT-000200: Not_Applicable — OOBM gateway role (declared) not configured: requirement not applicable" if fna_r_juex_rt_000200

else := "JUEX-RT-000200: Not_a_Finding" if r_juex_rt_000200

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000200", concat(", ", missing_r_juex_rt_000200)]) if count(missing_r_juex_rt_000200) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000200", concat(", ", sort([g | some g in groups_r_juex_rt_000200]))]) if count(groups_r_juex_rt_000200) > 0

else := "JUEX-RT-000200: check failed — every declared OOBM interface must be in a vrf/virtual-router instance running its own IGP and absent from the default instance's IGP, or be a dedicated management port in mgmt_junos with system management-instance"

finding_r_juex_rt_000200 := {
	"vuln_id": "V-253992",
	"stig_id": "JUEX-RT-000200",
	"severity": "CAT II",
	"rule_title": "The Juniper out-of-band management (OOBM) gateway router must be configured to have separate IGP instances for the managed network and management network.",
	"check_type": "machine",
	"status": status_r_juex_rt_000200,
	"detail": detail_r_juex_rt_000200,
}

# JUEX-RT-000210 | V-253993 | CAT II | machine+attestation
# reads: rib-groups, routing-instances, IGP export policies
missing_r_juex_rt_000210 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "router_roles"], ["declared", "oobm_interfaces"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juex_rt_000210 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000210 := _hidden_in_groups({"policy-options/policy-statement", "protocols/isis", "protocols/ospf", "protocols/ospf3", "protocols/rip", "routing-instances/instance", "routing-options/rib-groups"})

r_juex_rt_000210 if {
	count(missing_r_juex_rt_000210) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_role("oobm_gateway")
	_rt_no_leak
	_ex_igp_exports
	input.attest.mgmt_managed_no_redistribution == true
	_rt_role("oobm_gateway")
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000210) == 0
}

default na_r_juex_rt_000210 := false

na_r_juex_rt_000210 if {
	_full
	_collected(["config"])
	_rt_backbone
}

default fna_r_juex_rt_000210 := false

fna_r_juex_rt_000210 if {
	_na_evidence
	is_array(input.declared.router_roles)
	not _rt_role("oobm_gateway")
}

status_r_juex_rt_000210 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000210

else := "Not_Applicable" if fna_r_juex_rt_000210

else := "Not_a_Finding" if r_juex_rt_000210

else := "Open"

detail_r_juex_rt_000210 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000210", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000210: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000210

else := "JUEX-RT-000210: Not_Applicable — OOBM gateway role (declared) not configured: requirement not applicable" if fna_r_juex_rt_000210

else := "JUEX-RT-000210: Not_a_Finding" if r_juex_rt_000210

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000210", concat(", ", missing_r_juex_rt_000210)]) if count(missing_r_juex_rt_000210) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000210", concat(", ", sort([g | some g in groups_r_juex_rt_000210]))]) if count(groups_r_juex_rt_000210) > 0

else := "JUEX-RT-000210: check failed — no rib-group/instance-import/instance-export/auto-export may join the OOBM instance with another table, and every IGP of the default and OOBM instances must apply a configured export policy with a rejecting term; and input.attest.mgmt_managed_no_redistribution must be true (the export policies keep management and managed routes from being redistributed)"

finding_r_juex_rt_000210 := {
	"vuln_id": "V-253993",
	"stig_id": "JUEX-RT-000210",
	"severity": "CAT II",
	"rule_title": "The Juniper out-of-band management (OOBM) gateway router must not be configured to redistribute routes between the management network routing domain and the managed network routing domain.",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000210,
	"detail": detail_r_juex_rt_000210,
}

# JUEX-RT-000220 | V-253994 | CAT III | machine
# reads: protocols.pim.rp, policy-options
missing_r_juex_rt_000220 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000220 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000220 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juex_rt_000220 if {
	count(missing_r_juex_rt_000220) == 0
	_full
	_rt_rp_register_ok
	_rt_rp
	count(groups_r_juex_rt_000220) == 0
}

default fna_r_juex_rt_000220 := false

fna_r_juex_rt_000220 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("pim")
	not _rt_rp
	count(groups_r_juex_rt_000220) == 0
}

status_r_juex_rt_000220 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000220

else := "Not_a_Finding" if r_juex_rt_000220

else := "Open"

detail_r_juex_rt_000220 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000220", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000220: Not_Applicable — PIM rendezvous point (pim rp local) not configured: requirement not applicable" if fna_r_juex_rt_000220

else := "JUEX-RT-000220: Not_a_Finding" if r_juex_rt_000220

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000220", concat(", ", missing_r_juex_rt_000220)]) if count(missing_r_juex_rt_000220) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000220", concat(", ", sort([g | some g in groups_r_juex_rt_000220]))]) if count(groups_r_juex_rt_000220) > 0

else := "JUEX-RT-000220: check failed — an RP (pim rp local) must have an rp-register-policy rejecting undesirable groups (route-filter) and sources (source-address-filter)"

finding_r_juex_rt_000220 := {
	"vuln_id": "V-253994",
	"stig_id": "JUEX-RT-000220",
	"severity": "CAT III",
	"rule_title": "The Juniper multicast Rendezvous Point (RP) router must be configured to filter Protocol Independent Multicast (PIM) Register messages received from the Designated Router (DR) for any undesirable multicast groups and sources.",
	"check_type": "machine",
	"status": status_r_juex_rt_000220,
	"detail": detail_r_juex_rt_000220,
}

# JUEX-RT-000230 | V-253995 | CAT III | machine
# reads: protocols.pim import, policy-options
missing_r_juex_rt_000230 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000230 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000230 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juex_rt_000230 if {
	count(missing_r_juex_rt_000230) == 0
	_full
	every p in _rt_proto("pim") {
		_ex_rp_join(p)
	}
	_rt_rp
	count(groups_r_juex_rt_000230) == 0
}

r_juex_rt_000230 if {
	count(missing_r_juex_rt_000230) == 0
	_full
	input.attest.all_drs_filter_igmp_reports == true
	_rt_rp
}

default fna_r_juex_rt_000230 := false

fna_r_juex_rt_000230 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("pim")
	not _rt_rp
	count(groups_r_juex_rt_000230) == 0
}

status_r_juex_rt_000230 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000230

else := "Not_a_Finding" if r_juex_rt_000230

else := "Open"

detail_r_juex_rt_000230 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000230", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000230: Not_Applicable — PIM rendezvous point (pim rp local) not configured: requirement not applicable" if fna_r_juex_rt_000230

else := "JUEX-RT-000230: Not_a_Finding" if r_juex_rt_000230

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000230", concat(", ", missing_r_juex_rt_000230)]) if count(missing_r_juex_rt_000230) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000230", concat(", ", sort([g | some g in groups_r_juex_rt_000230]))]) if count(groups_r_juex_rt_000230) > 0

else := "JUEX-RT-000230: check failed — an RP must have a pim import policy rejecting undesirable groups (route-filter) and sources (source-address-filter), or every designated router must be attested to filter IGMP membership reports"

finding_r_juex_rt_000230 := {
	"vuln_id": "V-253995",
	"stig_id": "JUEX-RT-000230",
	"severity": "CAT III",
	"rule_title": "The Juniper multicast Rendezvous Point (RP) router must be configured to filter Protocol Independent Multicast (PIM) Join messages received from the Designated Router (DR) for any undesirable multicast groups.",
	"check_type": "machine",
	"status": status_r_juex_rt_000230,
	"detail": detail_r_juex_rt_000230,
}

# JUEX-RT-000240 | V-253996 | CAT II | machine
# reads: firewall filters (every family), system.syslog
missing_r_juex_rt_000240 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000240 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000240 := _hidden_in_groups({"firewall/family", "firewall/filter", "system/syslog/file", "system/syslog/host"})

r_juex_rt_000240 if {
	count(missing_r_juex_rt_000240) == 0
	_full
	_ex_drops_syslog
	_some_dest_logs("firewall")
	count(groups_r_juex_rt_000240) == 0
}

status_r_juex_rt_000240 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000240

else := "Open"

detail_r_juex_rt_000240 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000240", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000240: Not_a_Finding" if r_juex_rt_000240

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000240", concat(", ", missing_r_juex_rt_000240)]) if count(missing_r_juex_rt_000240) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000240", concat(", ", sort([g | some g in groups_r_juex_rt_000240]))]) if count(groups_r_juex_rt_000240) > 0

else := "JUEX-RT-000240: check failed — every discarding/rejecting firewall filter term must have the syslog action and a syslog file or host must record facility firewall or any at info"

finding_r_juex_rt_000240 := {
	"vuln_id": "V-253996",
	"stig_id": "JUEX-RT-000240",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to produce audit records containing information to establish where the events occurred.",
	"check_type": "machine",
	"status": status_r_juex_rt_000240,
	"detail": detail_r_juex_rt_000240,
}

# JUEX-RT-000250 | V-253997 | CAT II | machine
# reads: firewall filters (every family), system.syslog
missing_r_juex_rt_000250 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000250 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000250 := _hidden_in_groups({"firewall/family", "firewall/filter", "system/syslog/file", "system/syslog/host"})

r_juex_rt_000250 if {
	count(missing_r_juex_rt_000250) == 0
	_full
	_ex_drops_syslog
	_some_dest_logs("firewall")
	count(groups_r_juex_rt_000250) == 0
}

status_r_juex_rt_000250 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000250

else := "Open"

detail_r_juex_rt_000250 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000250", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000250: Not_a_Finding" if r_juex_rt_000250

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000250", concat(", ", missing_r_juex_rt_000250)]) if count(missing_r_juex_rt_000250) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000250", concat(", ", sort([g | some g in groups_r_juex_rt_000250]))]) if count(groups_r_juex_rt_000250) > 0

else := "JUEX-RT-000250: check failed — every discarding/rejecting firewall filter term must have the syslog action and a syslog file or host must record facility firewall or any at info"

finding_r_juex_rt_000250 := {
	"vuln_id": "V-253997",
	"stig_id": "JUEX-RT-000250",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to produce audit records containing information to establish the source of the events.",
	"check_type": "machine",
	"status": status_r_juex_rt_000250,
	"detail": detail_r_juex_rt_000250,
}

# JUEX-RT-000260 | V-253998 | CAT III | machine
# reads: firewall filters (every family)
missing_r_juex_rt_000260 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000260 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000260 := _hidden_in_groups({"firewall/family", "firewall/filter"})

r_juex_rt_000260 if {
	count(missing_r_juex_rt_000260) == 0
	_full
	_ex_drops_syslog
	count(groups_r_juex_rt_000260) == 0
}

status_r_juex_rt_000260 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000260

else := "Open"

detail_r_juex_rt_000260 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000260", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000260: Not_a_Finding" if r_juex_rt_000260

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000260", concat(", ", missing_r_juex_rt_000260)]) if count(missing_r_juex_rt_000260) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000260", concat(", ", sort([g | some g in groups_r_juex_rt_000260]))]) if count(groups_r_juex_rt_000260) > 0

else := "JUEX-RT-000260: check failed — every discarding/rejecting firewall filter term must have the syslog action"

finding_r_juex_rt_000260 := {
	"vuln_id": "V-253998",
	"stig_id": "JUEX-RT-000260",
	"severity": "CAT III",
	"rule_title": "The Juniper router must be configured to log all packets that have been dropped.",
	"check_type": "machine",
	"status": status_r_juex_rt_000260,
	"detail": detail_r_juex_rt_000260,
}

# JUEX-RT-000270 | V-253999 | CAT III | machine+attestation
# reads: system.services
missing_r_juex_rt_000270 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000270 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000270 := _hidden_in_groups({"system/services/finger", "system/services/ftp", "system/services/rlogin", "system/services/telnet", "system/services/tftp-server", "system/services/web-management"})

r_juex_rt_000270 if {
	count(missing_r_juex_rt_000270) == 0
	_full
	not _set(["system", "services", "finger"])
	not _set(["system", "services", "ftp"])
	not _set(["system", "services", "rlogin"])
	not _set(["system", "services", "telnet"])
	not _set(["system", "services", "tftp-server"])
	not _set(["system", "services", "web-management"])
	input.attest.no_unnecessary_services == true
	count(groups_r_juex_rt_000270) == 0
}

status_r_juex_rt_000270 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000270

else := "Open"

detail_r_juex_rt_000270 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000270", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000270: Not_a_Finding" if r_juex_rt_000270

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000270", concat(", ", missing_r_juex_rt_000270)]) if count(missing_r_juex_rt_000270) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000270", concat(", ", sort([g | some g in groups_r_juex_rt_000270]))]) if count(groups_r_juex_rt_000270) > 0

else := "JUEX-RT-000270: check failed — system services finger, ftp, rlogin, telnet, tftp-server and web-management must not be configured (active); and input.attest.no_unnecessary_services must be true (no other service or function not required for operation (DNS, mail, FTP or web server) is enabled)"

finding_r_juex_rt_000270 := {
	"vuln_id": "V-253999",
	"stig_id": "JUEX-RT-000270",
	"severity": "CAT III",
	"rule_title": "The Juniper router must be configured to have all nonessential capabilities disabled.",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000270,
	"detail": detail_r_juex_rt_000270,
}

# JUEX-RT-000280 | V-254000 | CAT II | machine
# reads: system.phone-home
missing_r_juex_rt_000280 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000280 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000280 := _hidden_in_groups({"system/phone-home"})

r_juex_rt_000280 if {
	count(missing_r_juex_rt_000280) == 0
	_full
	not _set(["system", "phone-home"])
	count(groups_r_juex_rt_000280) == 0
}

status_r_juex_rt_000280 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000280

else := "Open"

detail_r_juex_rt_000280 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000280", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000280: Not_a_Finding" if r_juex_rt_000280

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000280", concat(", ", missing_r_juex_rt_000280)]) if count(missing_r_juex_rt_000280) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000280", concat(", ", sort([g | some g in groups_r_juex_rt_000280]))]) if count(groups_r_juex_rt_000280) > 0

else := "JUEX-RT-000280: check failed — system phone-home must not be configured"

finding_r_juex_rt_000280 := {
	"vuln_id": "V-254000",
	"stig_id": "JUEX-RT-000280",
	"severity": "CAT II",
	"rule_title": "The Juniper router must not be configured to have any feature enabled that calls home to the vendor.",
	"check_type": "machine",
	"status": status_r_juex_rt_000280,
	"detail": detail_r_juex_rt_000280,
}

# JUEX-RT-000290 | V-254001 | CAT II | machine
# reads: protocols bgp/ospf/ospf3/isis/ldp/rip/msdp authentication, key chains
missing_r_juex_rt_000290 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000290 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000290 := _hidden_in_groups({"", "protocols", "routing-instances/instance"})

r_juex_rt_000290 if {
	count(missing_r_juex_rt_000290) == 0
	_full
	_ex_cp_auth
	_rt_no_clear_auth
	_ex_keys_encrypted
	_rt_routing_used
	count(groups_r_juex_rt_000290) == 0
}

default fna_r_juex_rt_000290 := false

fna_r_juex_rt_000290 if {
	_na_evidence
	_rt_roots_ok
	_rt_routing_typed
	not _rt_routing_used
	count(groups_r_juex_rt_000290) == 0
}

status_r_juex_rt_000290 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000290

else := "Not_a_Finding" if r_juex_rt_000290

else := "Open"

detail_r_juex_rt_000290 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000290", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000290: Not_Applicable — routing protocol (BGP, OSPF, OSPFv3, IS-IS, LDP, RIP) not configured: requirement not applicable" if fna_r_juex_rt_000290

else := "JUEX-RT-000290: Not_a_Finding" if r_juex_rt_000290

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000290", concat(", ", missing_r_juex_rt_000290)]) if count(missing_r_juex_rt_000290) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000290", concat(", ", sort([g | some g in groups_r_juex_rt_000290]))]) if count(groups_r_juex_rt_000290) > 0

else := "JUEX-RT-000290: check failed — every routing protocol in use must authenticate (BGP key/key chain/IPsec SA, OSPF md5/IPsec SA, OSPFv3 IPsec SA, IS-IS, LDP, RIP) without simple passwords, and every stored key must be in encrypted ($9$/$8$) form"

finding_r_juex_rt_000290 := {
	"vuln_id": "V-254001",
	"stig_id": "JUEX-RT-000290",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to use encryption for routing protocol authentication.",
	"check_type": "machine",
	"status": status_r_juex_rt_000290,
	"detail": detail_r_juex_rt_000290,
}

# JUEX-RT-000300 | V-254002 | CAT II | machine
# reads: routing protocol authentication, security.ipsec, key chains
missing_r_juex_rt_000300 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000300 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000300 := _hidden_in_groups({"protocols", "routing-instances/instance", "security/authentication-key-chains/key-chain", "security/ipsec/security-association"})

r_juex_rt_000300 if {
	count(missing_r_juex_rt_000300) == 0
	_full
	_ex_mac_fips
	_rt_routing_used
	count(groups_r_juex_rt_000300) == 0
}

default fna_r_juex_rt_000300 := false

fna_r_juex_rt_000300 if {
	_na_evidence
	_rt_roots_ok
	_rt_routing_typed
	not _rt_routing_used
	count(groups_r_juex_rt_000300) == 0
}

status_r_juex_rt_000300 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000300

else := "Not_a_Finding" if r_juex_rt_000300

else := "Open"

detail_r_juex_rt_000300 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000300", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000300: Not_Applicable — routing protocol (BGP, OSPF, OSPFv3, IS-IS, LDP, RIP) not configured: requirement not applicable" if fna_r_juex_rt_000300

else := "JUEX-RT-000300: Not_a_Finding" if r_juex_rt_000300

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000300", concat(", ", missing_r_juex_rt_000300)]) if count(missing_r_juex_rt_000300) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000300", concat(", ", sort([g | some g in groups_r_juex_rt_000300]))]) if count(groups_r_juex_rt_000300) > 0

else := "JUEX-RT-000300: check failed — BGP/LDP must use a key chain with hmac-sha-1-96 or aes-128-cmac-96 (or BGP an hmac-sha IPsec SA), OSPF/OSPFv3 an hmac-sha IPsec SA or key chain, IS-IS hmac-sha key chains; RIP must not run"

finding_r_juex_rt_000300 := {
	"vuln_id": "V-254002",
	"stig_id": "JUEX-RT-000300",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to authenticate all routing protocol messages using NIST-validated FIPS 198-1 message authentication code algorithm.",
	"check_type": "machine",
	"status": status_r_juex_rt_000300,
	"detail": detail_r_juex_rt_000300,
}

# JUEX-RT-000310 | V-254003 | CAT II | machine
# reads: routing-instances protocols vpls interface-mac-limit
missing_r_juex_rt_000310 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000310 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000310 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000310 if {
	count(missing_r_juex_rt_000310) == 0
	_full
	every ri in _ex_vpls_ris {
		_ex_mac_ok(ri)
	}
	count(_ex_vpls_ris) > 0
	count(groups_r_juex_rt_000310) == 0
}

default fna_r_juex_rt_000310 := false

fna_r_juex_rt_000310 if {
	_na_evidence
	_rt_roots_ok
	count(_ex_vpls_ris) == 0
	count(groups_r_juex_rt_000310) == 0
}

status_r_juex_rt_000310 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000310

else := "Not_a_Finding" if r_juex_rt_000310

else := "Open"

detail_r_juex_rt_000310 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000310", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000310: Not_Applicable — VPLS instance not configured: requirement not applicable" if fna_r_juex_rt_000310

else := "JUEX-RT-000310: Not_a_Finding" if r_juex_rt_000310

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000310", concat(", ", missing_r_juex_rt_000310)]) if count(missing_r_juex_rt_000310) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000310", concat(", ", sort([g | some g in groups_r_juex_rt_000310]))]) if count(groups_r_juex_rt_000310) > 0

else := "JUEX-RT-000310: check failed — every VPLS instance must set protocols vpls interface-mac-limit (> 0), globally or on every interface of the instance"

finding_r_juex_rt_000310 := {
	"vuln_id": "V-254003",
	"stig_id": "JUEX-RT-000310",
	"severity": "CAT II",
	"rule_title": "The Juniper PE router must be configured to limit the number of MAC addresses it can learn for each Virtual Private LAN Services (VPLS) bridge domain.",
	"check_type": "machine",
	"status": status_r_juex_rt_000310,
	"detail": detail_r_juex_rt_000310,
}

# JUEX-RT-000320 | V-254004 | CAT III | machine
# reads: protocols.rsvp.interface[], version
missing_r_juex_rt_000320 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000320 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000320 := _hidden_in_groups({"protocols", "routing-instances/instance", "version"})

r_juex_rt_000320 if {
	count(missing_r_juex_rt_000320) == 0
	_full
	_rt_uses("rsvp")
	_ex_rsvp_ok
	_rt_uses("rsvp")
	count(groups_r_juex_rt_000320) == 0
}

default fna_r_juex_rt_000320 := false

fna_r_juex_rt_000320 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("rsvp")
	not _rt_uses("rsvp")
	count(groups_r_juex_rt_000320) == 0
}

status_r_juex_rt_000320 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000320

else := "Not_a_Finding" if r_juex_rt_000320

else := "Open"

detail_r_juex_rt_000320 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000320", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000320: Not_Applicable — RSVP not configured: requirement not applicable" if fna_r_juex_rt_000320

else := "JUEX-RT-000320: Not_a_Finding" if r_juex_rt_000320

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000320", concat(", ", missing_r_juex_rt_000320)]) if count(missing_r_juex_rt_000320) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000320", concat(", ", sort([g | some g in groups_r_juex_rt_000320]))]) if count(groups_r_juex_rt_000320) > 0

else := "JUEX-RT-000320: check failed — with RSVP: Junos before 15.2 needs aggregate on every RSVP interface; 15.2 and later must not set no-aggregate, and no-reliable only where attested not required; the release (config.version) must parse"

finding_r_juex_rt_000320 := {
	"vuln_id": "V-254004",
	"stig_id": "JUEX-RT-000320",
	"severity": "CAT III",
	"rule_title": "The Juniper MPLS router with RSVP-TE enabled must be configured to enable refresh reduction features.",
	"check_type": "machine",
	"status": status_r_juex_rt_000320,
	"detail": detail_r_juex_rt_000320,
}

# JUEX-RT-000330 | V-254005 | CAT II | machine
# reads: routing-instances forwarding-options family vpls flood, firewall family vpls, policers
missing_r_juex_rt_000330 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000330 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000330 := _hidden_in_groups({"firewall/family/vpls/filter", "firewall/policer", "protocols", "routing-instances/instance"})

r_juex_rt_000330 if {
	count(missing_r_juex_rt_000330) == 0
	_full
	every ri in _ex_vpls_ris {
		_ex_storm(ri)
	}
	count(_ex_vpls_ris) > 0
	count(groups_r_juex_rt_000330) == 0
}

default fna_r_juex_rt_000330 := false

fna_r_juex_rt_000330 if {
	_na_evidence
	_rt_roots_ok
	count(_ex_vpls_ris) == 0
	count(groups_r_juex_rt_000330) == 0
}

status_r_juex_rt_000330 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000330

else := "Not_a_Finding" if r_juex_rt_000330

else := "Open"

detail_r_juex_rt_000330 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000330", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000330: Not_Applicable — VPLS instance not configured: requirement not applicable" if fna_r_juex_rt_000330

else := "JUEX-RT-000330: Not_a_Finding" if r_juex_rt_000330

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000330", concat(", ", missing_r_juex_rt_000330)]) if count(missing_r_juex_rt_000330) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000330", concat(", ", sort([g | some g in groups_r_juex_rt_000330]))]) if count(groups_r_juex_rt_000330) > 0

else := "JUEX-RT-000330: check failed — every VPLS instance must have a family vpls flood input filter whose broadcast term uses a configured policer"

finding_r_juex_rt_000330 := {
	"vuln_id": "V-254005",
	"stig_id": "JUEX-RT-000330",
	"severity": "CAT II",
	"rule_title": "The Juniper PE router providing Virtual Private LAN Services (VPLS) must be configured to have traffic storm control thresholds on CE-facing interfaces.",
	"check_type": "machine",
	"status": status_r_juex_rt_000330,
	"detail": detail_r_juex_rt_000330,
}

# JUEX-RT-000340 | V-254006 | CAT II | machine+attestation
# reads: class-of-service
missing_r_juex_rt_000340 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000340 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000340 := _hidden_in_groups({"class-of-service/classifiers/dscp", "class-of-service/classifiers/dscp-ipv6", "class-of-service/classifiers/exp", "class-of-service/classifiers/ieee-802.1", "class-of-service/forwarding-classes/class", "class-of-service/forwarding-classes/queue", "class-of-service/interfaces", "class-of-service/scheduler-maps", "class-of-service/schedulers", "interfaces/interface", "protocols", "routing-instances/instance"})

r_juex_rt_000340 if {
	count(missing_r_juex_rt_000340) == 0
	_full
	is_array(input.declared.router_roles)
	_ex_pe
	_ex_fc_defined
	_ex_cls_defined
	_ex_sched_defined
	_ex_cls_any
	_ex_sched_any
	input.attest.qos_capacity_mission_critical == true
	_ex_pe
	count(groups_r_juex_rt_000340) == 0
}

default fna_r_juex_rt_000340 := false

fna_r_juex_rt_000340 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _ex_pe
	count(groups_r_juex_rt_000340) == 0
}

status_r_juex_rt_000340 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000340

else := "Not_a_Finding" if r_juex_rt_000340

else := "Open"

detail_r_juex_rt_000340 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000340", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000340: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juex_rt_000340

else := "JUEX-RT-000340: Not_a_Finding" if r_juex_rt_000340

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000340", concat(", ", missing_r_juex_rt_000340)]) if count(missing_r_juex_rt_000340) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000340", concat(", ", sort([g | some g in groups_r_juex_rt_000340]))]) if count(groups_r_juex_rt_000340) > 0

else := "JUEX-RT-000340: check failed — a PE must define forwarding classes, a classifier and a scheduler map, and apply classifiers and scheduling to interfaces; and input.attest.qos_capacity_mission_critical must be true (the scheme reserves capacity for mission-critical traffic per the priorities set (interview))"

finding_r_juex_rt_000340 := {
	"vuln_id": "V-254006",
	"stig_id": "JUEX-RT-000340",
	"severity": "CAT II",
	"rule_title": "The Juniper PE router must be configured to enforce a Quality-of-Service (QoS) policy to limit the effects of packet flooding denial-of-service (DoS) attacks.",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000340,
	"detail": detail_r_juex_rt_000340,
}

# JUEX-RT-000350 | V-254007 | CAT III | machine+attestation
# reads: class-of-service
missing_r_juex_rt_000350 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000350 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000350 := _hidden_in_groups({"class-of-service/classifiers/dscp", "class-of-service/classifiers/dscp-ipv6", "class-of-service/classifiers/exp", "class-of-service/classifiers/ieee-802.1", "class-of-service/interfaces", "class-of-service/rewrite-rules/dscp", "class-of-service/rewrite-rules/dscp-ipv6", "class-of-service/rewrite-rules/exp", "class-of-service/rewrite-rules/ieee-802.1", "interfaces/interface", "protocols", "routing-instances/instance"})

r_juex_rt_000350 if {
	count(missing_r_juex_rt_000350) == 0
	_full
	is_array(input.declared.router_roles)
	_ex_pe
	_ex_cls_defined
	_ex_rw_defined
	_ex_sched_all
	input.attest.qos_per_gtp_0009 == true
	_ex_pe
	count(groups_r_juex_rt_000350) == 0
}

default fna_r_juex_rt_000350 := false

fna_r_juex_rt_000350 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _ex_pe
	count(groups_r_juex_rt_000350) == 0
}

status_r_juex_rt_000350 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000350

else := "Not_a_Finding" if r_juex_rt_000350

else := "Open"

detail_r_juex_rt_000350 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000350", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000350: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juex_rt_000350

else := "JUEX-RT-000350: Not_a_Finding" if r_juex_rt_000350

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000350", concat(", ", missing_r_juex_rt_000350)]) if count(missing_r_juex_rt_000350) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000350", concat(", ", sort([g | some g in groups_r_juex_rt_000350]))]) if count(groups_r_juex_rt_000350) > 0

else := "JUEX-RT-000350: check failed — a PE must define a DSCP (or EXP / 802.1) classifier and rewrite rule and apply a scheduler map or forwarding-class-set to every interface; and input.attest.qos_per_gtp_0009 must be true (the QoS policy follows the QoS GIG Technical Profile (GTP-0009))"

finding_r_juex_rt_000350 := {
	"vuln_id": "V-254007",
	"stig_id": "JUEX-RT-000350",
	"severity": "CAT III",
	"rule_title": "The Juniper PE router must be configured to enforce a Quality-of-Service (QoS) policy in accordance with the QoS DODIN Technical Profile.",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000350,
	"detail": detail_r_juex_rt_000350,
}

# JUEX-RT-000360 | V-254008 | CAT III | machine+attestation
# reads: class-of-service
missing_r_juex_rt_000360 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000360 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000360 := _hidden_in_groups({"class-of-service/classifiers/dscp", "class-of-service/classifiers/dscp-ipv6", "class-of-service/classifiers/exp", "class-of-service/classifiers/ieee-802.1", "class-of-service/interfaces", "interfaces/interface", "protocols", "routing-instances/instance"})

r_juex_rt_000360 if {
	count(missing_r_juex_rt_000360) == 0
	_full
	is_array(input.declared.router_roles)
	_ex_pe
	_ex_cls_defined
	_ex_cls_all
	input.attest.qos_per_gtp_0009 == true
	_ex_pe
	count(groups_r_juex_rt_000360) == 0
}

default fna_r_juex_rt_000360 := false

fna_r_juex_rt_000360 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _ex_pe
	count(groups_r_juex_rt_000360) == 0
}

status_r_juex_rt_000360 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000360

else := "Not_a_Finding" if r_juex_rt_000360

else := "Open"

detail_r_juex_rt_000360 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000360", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000360: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juex_rt_000360

else := "JUEX-RT-000360: Not_a_Finding" if r_juex_rt_000360

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000360", concat(", ", missing_r_juex_rt_000360)]) if count(missing_r_juex_rt_000360) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000360", concat(", ", sort([g | some g in groups_r_juex_rt_000360]))]) if count(groups_r_juex_rt_000360) > 0

else := "JUEX-RT-000360: check failed — a PE must define a classifier and apply one (interface or unit level) to every interface; and input.attest.qos_per_gtp_0009 must be true (the QoS policy follows the QoS GIG Technical Profile (GTP-0009))"

finding_r_juex_rt_000360 := {
	"vuln_id": "V-254008",
	"stig_id": "JUEX-RT-000360",
	"severity": "CAT III",
	"rule_title": "The Juniper PE router must be configured to enforce a Quality-of-Service (QoS) policy in accordance with the QoS GIG Technical Profile.",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000360,
	"detail": detail_r_juex_rt_000360,
}

# JUEX-RT-000370 | V-254009 | CAT I | machine
# reads: external interfaces' inbound filters
missing_r_juex_rt_000370 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000370 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000370 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list"})

r_juex_rt_000370 if {
	count(missing_r_juex_rt_000370) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_dd_all(n, "input")
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000370) == 0
}

default na_r_juex_rt_000370 := false

na_r_juex_rt_000370 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000370 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000370

else := "Not_a_Finding" if r_juex_rt_000370

else := "Open"

detail_r_juex_rt_000370 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000370", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000370: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000370

else := "JUEX-RT-000370: Not_a_Finding" if r_juex_rt_000370

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000370", concat(", ", missing_r_juex_rt_000370)]) if count(missing_r_juex_rt_000370) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000370", concat(", ", sort([g | some g in groups_r_juex_rt_000370]))]) if count(groups_r_juex_rt_000370) > 0

else := "JUEX-RT-000370: check failed — every declared external interface must have an inbound filter on each configured family whose reachable permits are all specific (Junos ends every filter with an implicit discard); a filter list must end in a deny-all filter"

finding_r_juex_rt_000370 := {
	"vuln_id": "V-254009",
	"stig_id": "JUEX-RT-000370",
	"severity": "CAT I",
	"rule_title": "The Juniper perimeter router must be configured to deny network traffic by default and allow network traffic by exception.",
	"check_type": "machine",
	"status": status_r_juex_rt_000370,
	"detail": detail_r_juex_rt_000370,
}

# JUEX-RT-000380 | V-254010 | CAT I | machine
# reads: lo0 unit 0 family inet/inet6 filter, firewall filters
missing_r_juex_rt_000380 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000380 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000380 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list"})

r_juex_rt_000380 if {
	count(missing_r_juex_rt_000380) == 0
	_full
	_ex_lo_dd
	_ex_lo_src
	count(groups_r_juex_rt_000380) == 0
}

r_juex_rt_000380 if {
	count(missing_r_juex_rt_000380) == 0
	_full
	_ex_rp_unsupported
	count(_ex_l3) > 0
	every n in _ex_l3 {
		_ex_dd_all(n, "input")
	}
	count(groups_r_juex_rt_000380) == 0
}

status_r_juex_rt_000380 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000380

else := "Open"

detail_r_juex_rt_000380 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000380", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000380: Not_a_Finding" if r_juex_rt_000380

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000380", concat(", ", missing_r_juex_rt_000380)]) if count(missing_r_juex_rt_000380) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000380", concat(", ", sort([g | some g in groups_r_juex_rt_000380]))]) if count(groups_r_juex_rt_000380) > 0

else := "JUEX-RT-000380: check failed — lo0 must have an inbound filter on each configured family whose permits all name specific sources, denying all else (or, declared receive_path_filter_unsupported, every layer 3 interface an inbound deny-by-default filter)"

finding_r_juex_rt_000380 := {
	"vuln_id": "V-254010",
	"stig_id": "JUEX-RT-000380",
	"severity": "CAT I",
	"rule_title": "The Juniper router must be configured to restrict traffic destined to itself.",
	"check_type": "machine",
	"status": status_r_juex_rt_000380,
	"detail": detail_r_juex_rt_000380,
}

# JUEX-RT-000390 | V-254011 | CAT II | machine
# reads: lo0 inbound filter terms
missing_r_juex_rt_000390 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000390 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000390 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface"})

r_juex_rt_000390 if {
	count(missing_r_juex_rt_000390) == 0
	_full
	_ex_frag_icmp(_rt_chain(_ex_lo, "inet", "input"))
	count(groups_r_juex_rt_000390) == 0
}

r_juex_rt_000390 if {
	count(missing_r_juex_rt_000390) == 0
	_full
	_ex_rp_unsupported
	count(_ex_l3) > 0
	every n in _ex_l3 {
		_ex_frag_icmp(_rt_chain(n, "inet", "input"))
	}
	count(groups_r_juex_rt_000390) == 0
}

status_r_juex_rt_000390 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000390

else := "Open"

detail_r_juex_rt_000390 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000390", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000390: Not_a_Finding" if r_juex_rt_000390

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000390", concat(", ", missing_r_juex_rt_000390)]) if count(missing_r_juex_rt_000390) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000390", concat(", ", sort([g | some g in groups_r_juex_rt_000390]))]) if count(groups_r_juex_rt_000390) > 0

else := "JUEX-RT-000390: check failed — the lo0 inbound inet filter (or, declared receive_path_filter_unsupported, every layer 3 interface's) must discard is-fragment ICMP before any term that may permit ICMP"

finding_r_juex_rt_000390 := {
	"vuln_id": "V-254011",
	"stig_id": "JUEX-RT-000390",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to drop all fragmented Internet Control Message Protocol (ICMP) packets destined to itself.",
	"check_type": "machine",
	"status": status_r_juex_rt_000390,
	"detail": detail_r_juex_rt_000390,
}

# JUEX-RT-000400 | V-254012 | CAT II | machine+attestation
# reads: external interfaces' inbound filters
missing_r_juex_rt_000400 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000400 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000400 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list"})

r_juex_rt_000400 if {
	count(missing_r_juex_rt_000400) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_dd_all(n, "input")
	}
	input.attest.dod_8551_ppsm_filtering == true
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000400) == 0
}

default na_r_juex_rt_000400 := false

na_r_juex_rt_000400 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000400 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000400

else := "Not_a_Finding" if r_juex_rt_000400

else := "Open"

detail_r_juex_rt_000400 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000400", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000400: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000400

else := "JUEX-RT-000400: Not_a_Finding" if r_juex_rt_000400

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000400", concat(", ", missing_r_juex_rt_000400)]) if count(missing_r_juex_rt_000400) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000400", concat(", ", sort([g | some g in groups_r_juex_rt_000400]))]) if count(groups_r_juex_rt_000400) > 0

else := "JUEX-RT-000400: check failed — every declared external interface must have an inbound deny-by-default filter of specific permits on each family; and input.attest.dod_8551_ppsm_filtering must be true (the permitted ports, protocols and services follow DoDI 8551.01 (PPSM CAL))"

finding_r_juex_rt_000400 := {
	"vuln_id": "V-254012",
	"stig_id": "JUEX-RT-000400",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to filter traffic destined to the enclave in accordance with the guidelines contained in DoD Instruction 8551.1.",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000400,
	"detail": detail_r_juex_rt_000400,
}

# JUEX-RT-000410 | V-254013 | CAT II | machine
# reads: external interfaces' filter input / input-list
missing_r_juex_rt_000410 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000410 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000410 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface"})

r_juex_rt_000410 if {
	count(missing_r_juex_rt_000410) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_filtered(n, "input")
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000410) == 0
}

default na_r_juex_rt_000410 := false

na_r_juex_rt_000410 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000410 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000410

else := "Not_a_Finding" if r_juex_rt_000410

else := "Open"

detail_r_juex_rt_000410 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000410", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000410: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000410

else := "JUEX-RT-000410: Not_a_Finding" if r_juex_rt_000410

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000410", concat(", ", missing_r_juex_rt_000410)]) if count(missing_r_juex_rt_000410) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000410", concat(", ", sort([g | some g in groups_r_juex_rt_000410]))]) if count(groups_r_juex_rt_000410) > 0

else := "JUEX-RT-000410: check failed — every declared external interface must have an inbound filter on each configured family (inet, inet6), every named filter configured; a filter list must end in a deny-all filter"

finding_r_juex_rt_000410 := {
	"vuln_id": "V-254013",
	"stig_id": "JUEX-RT-000410",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to filter ingress traffic at the external interface on an inbound direction.",
	"check_type": "machine",
	"status": status_r_juex_rt_000410,
	"detail": detail_r_juex_rt_000410,
}

# JUEX-RT-000420 | V-254014 | CAT II | machine
# reads: internal interfaces' filter input / input-list
missing_r_juex_rt_000420 := [concat(".", p) | some p in [["config"], ["declared", "internal_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000420 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000420 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface"})

r_juex_rt_000420 if {
	count(missing_r_juex_rt_000420) == 0
	_full
	count(_rt_decl_list("internal_interfaces")) > 0
	every n in _rt_decl_list("internal_interfaces") {
		_ex_filtered(n, "input")
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000420) == 0
}

default na_r_juex_rt_000420 := false

na_r_juex_rt_000420 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000420 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000420

else := "Not_a_Finding" if r_juex_rt_000420

else := "Open"

detail_r_juex_rt_000420 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000420", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000420: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000420

else := "JUEX-RT-000420: Not_a_Finding" if r_juex_rt_000420

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000420", concat(", ", missing_r_juex_rt_000420)]) if count(missing_r_juex_rt_000420) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000420", concat(", ", sort([g | some g in groups_r_juex_rt_000420]))]) if count(groups_r_juex_rt_000420) > 0

else := "JUEX-RT-000420: check failed — every declared internal interface must have an inbound filter on each configured family (inet, inet6), every named filter configured; a filter list must end in a deny-all filter"

finding_r_juex_rt_000420 := {
	"vuln_id": "V-254014",
	"stig_id": "JUEX-RT-000420",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to filter egress traffic at the internal interface on an inbound direction.",
	"check_type": "machine",
	"status": status_r_juex_rt_000420,
	"detail": detail_r_juex_rt_000420,
}

# JUEX-RT-000430 | V-254015 | CAT II | machine
# reads: eBGP export policies, declared.core_prefixes
missing_r_juex_rt_000430 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "core_prefixes"]]; not _collected(p)]

default r_juex_rt_000430 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000430 := _hidden_in_groups({"policy-options/policy-statement", "policy-options/prefix-list", "policy-options/route-filter-list", "protocols", "routing-instances/instance"})

r_juex_rt_000430 if {
	count(missing_r_juex_rt_000430) == 0
	_full
	count(_rt_decl_list("core_prefixes")) > 0
	every x in _rt_ebgp_nbrs {
		_ex_rejects_first(_rt_pols(x, "export"), {p | some p in _rt_decl_list("core_prefixes")}, "any")
	}
	count(groups_r_juex_rt_000430) == 0
}

status_r_juex_rt_000430 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000430

else := "Open"

detail_r_juex_rt_000430 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000430", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000430: Not_a_Finding" if r_juex_rt_000430

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000430", concat(", ", missing_r_juex_rt_000430)]) if count(missing_r_juex_rt_000430) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000430", concat(", ", sort([g | some g in groups_r_juex_rt_000430]))]) if count(groups_r_juex_rt_000430) > 0

else := "JUEX-RT-000430: check failed — every eBGP neighbor's effective export chain must reject every declared IP-core prefix (prefix-list, route-filter or route-filter-list) in a route-only term ahead of any accepting term"

finding_r_juex_rt_000430 := {
	"vuln_id": "V-254015",
	"stig_id": "JUEX-RT-000430",
	"severity": "CAT II",
	"rule_title": "The Juniper BGP router must be configured to reject outbound route advertisements for any prefixes belonging to the IP core.",
	"check_type": "machine",
	"status": status_r_juex_rt_000430,
	"detail": detail_r_juex_rt_000430,
}

# JUEX-RT-000440 | V-254016 | CAT I | machine
# reads: CE-facing inbound filters, declared.core_prefixes
missing_r_juex_rt_000440 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "ce_facing_interfaces"], ["declared", "core_prefixes"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000440 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000440 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list", "protocols", "routing-instances/instance"})

r_juex_rt_000440 if {
	count(missing_r_juex_rt_000440) == 0
	_full
	is_array(input.declared.router_roles)
	_ex_pe
	count(_rt_decl_list("ce_facing_interfaces")) > 0
	every n in _rt_decl_list("ce_facing_interfaces") {
		_ex_core_blocked(n)
	}
	_ex_pe
	count(groups_r_juex_rt_000440) == 0
}

default fna_r_juex_rt_000440 := false

fna_r_juex_rt_000440 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _ex_pe
	count(groups_r_juex_rt_000440) == 0
}

status_r_juex_rt_000440 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000440

else := "Not_a_Finding" if r_juex_rt_000440

else := "Open"

detail_r_juex_rt_000440 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000440", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000440: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juex_rt_000440

else := "JUEX-RT-000440: Not_a_Finding" if r_juex_rt_000440

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000440", concat(", ", missing_r_juex_rt_000440)]) if count(missing_r_juex_rt_000440) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000440", concat(", ", sort([g | some g in groups_r_juex_rt_000440]))]) if count(groups_r_juex_rt_000440) > 0

else := "JUEX-RT-000440: check failed — every declared CE-facing interface's inbound filter (inet6 for IPv6 core prefixes) must discard/reject and log traffic to every declared core prefix before any permit other than ICMP"

finding_r_juex_rt_000440 := {
	"vuln_id": "V-254016",
	"stig_id": "JUEX-RT-000440",
	"severity": "CAT I",
	"rule_title": "The Juniper PE router must be configured to block any traffic that is destined to IP core infrastructure.",
	"check_type": "machine",
	"status": status_r_juex_rt_000440,
	"detail": detail_r_juex_rt_000440,
}

# JUEX-RT-000450 | V-254017 | CAT II | machine
# reads: CE-facing rpf-check and inbound filters
missing_r_juex_rt_000450 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "ce_facing_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000450 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000450 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list", "protocols", "routing-instances/instance"})

r_juex_rt_000450 if {
	count(missing_r_juex_rt_000450) == 0
	_full
	is_array(input.declared.router_roles)
	_ex_pe
	count(_rt_decl_list("ce_facing_interfaces")) > 0
	every n in _rt_decl_list("ce_facing_interfaces") {
		_ex_urpf_or_src(n)
	}
	_ex_pe
	count(groups_r_juex_rt_000450) == 0
}

default fna_r_juex_rt_000450 := false

fna_r_juex_rt_000450 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _ex_pe
	count(groups_r_juex_rt_000450) == 0
}

status_r_juex_rt_000450 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000450

else := "Not_a_Finding" if r_juex_rt_000450

else := "Open"

detail_r_juex_rt_000450 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000450", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000450: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juex_rt_000450

else := "JUEX-RT-000450: Not_a_Finding" if r_juex_rt_000450

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000450", concat(", ", missing_r_juex_rt_000450)]) if count(missing_r_juex_rt_000450) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000450", concat(", ", sort([g | some g in groups_r_juex_rt_000450]))]) if count(groups_r_juex_rt_000450) > 0

else := "JUEX-RT-000450: check failed — every declared CE-facing interface must have rpf-check, or an inbound deny-by-default filter whose permits all name sources, on each configured family"

finding_r_juex_rt_000450 := {
	"vuln_id": "V-254017",
	"stig_id": "JUEX-RT-000450",
	"severity": "CAT II",
	"rule_title": "The Juniper PE router must be configured with Unicast Reverse Path Forwarding (uRPF) loose mode, or a firewall filter, enabled on all CE-facing interfaces.",
	"check_type": "machine",
	"status": status_r_juex_rt_000450,
	"detail": detail_r_juex_rt_000450,
}

# JUEX-RT-000460 | V-254018 | CAT II | machine
# reads: security.ipsec, filter terms then ipsec-sa, static routes
missing_r_juex_rt_000460 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "oobm_transport"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juex_rt_000460 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000460 := _hidden_in_groups({"firewall/family", "firewall/filter", "routing-options/rib", "routing-options/static/route", "security/ipsec/security-association"})

r_juex_rt_000460 if {
	count(missing_r_juex_rt_000460) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_role("oobm_gateway")
	input.declared.oobm_transport == "ipsec"
	_ex_ipsec_transport
	_rt_role("oobm_gateway")
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000460) == 0
}

r_juex_rt_000460 if {
	count(missing_r_juex_rt_000460) == 0
	is_array(input.declared.router_roles)
	_rt_role("oobm_gateway")
	input.declared.oobm_transport in {"dedicated_circuit", "mpls_vpn"}
	input.attest.oobm_transport_dedicated_or_mpls_vpn == true
	_rt_role("oobm_gateway")
	is_boolean(input.declared.dodin_backbone)
}

default na_r_juex_rt_000460 := false

na_r_juex_rt_000460 if {
	_full
	_collected(["config"])
	_rt_backbone
}

default fna_r_juex_rt_000460 := false

fna_r_juex_rt_000460 if {
	_na_evidence
	is_array(input.declared.router_roles)
	not _rt_role("oobm_gateway")
}

status_r_juex_rt_000460 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000460

else := "Not_Applicable" if fna_r_juex_rt_000460

else := "Not_a_Finding" if r_juex_rt_000460

else := "Open"

detail_r_juex_rt_000460 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000460", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000460: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000460

else := "JUEX-RT-000460: Not_Applicable — OOBM gateway role (declared) not configured: requirement not applicable" if fna_r_juex_rt_000460

else := "JUEX-RT-000460: Not_a_Finding" if r_juex_rt_000460

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000460", concat(", ", missing_r_juex_rt_000460)]) if count(missing_r_juex_rt_000460) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000460", concat(", ", sort([g | some g in groups_r_juex_rt_000460]))]) if count(groups_r_juex_rt_000460) > 0

else := "JUEX-RT-000460: check failed — an OOBM gateway must carry management traffic to the NOC over IPsec (a filter term into a tunnel-mode SA, or a route over a tunnel interface), or a declared dedicated circuit / MPLS VPN that is attested"

finding_r_juex_rt_000460 := {
	"vuln_id": "V-254018",
	"stig_id": "JUEX-RT-000460",
	"severity": "CAT II",
	"rule_title": "The Juniper out-of-band management (OOBM) gateway must be configured to transport management traffic to the Network Operations Center (NOC) via dedicated circuit, MPLS/VPN service, or IPsec tunnel.",
	"check_type": "machine",
	"status": status_r_juex_rt_000460,
	"detail": detail_r_juex_rt_000460,
}

# JUEX-RT-000470 | V-254019 | CAT II | machine+attestation
# reads: OOBM interfaces' outbound filters
missing_r_juex_rt_000470 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "oobm_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000470 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000470 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list"})

r_juex_rt_000470 if {
	count(missing_r_juex_rt_000470) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_role("oobm_gateway")
	count(_rt_decl_list("oobm_interfaces")) > 0
	every n in _rt_decl_list("oobm_interfaces") {
		_ex_dd_all(n, "output")
		_ex_permits_name(n, "output", "dst")
	}
	input.attest.oobm_forwards_only_management == true
	_rt_role("oobm_gateway")
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000470) == 0
}

default na_r_juex_rt_000470 := false

na_r_juex_rt_000470 if {
	_full
	_collected(["config"])
	_rt_backbone
}

default fna_r_juex_rt_000470 := false

fna_r_juex_rt_000470 if {
	_na_evidence
	is_array(input.declared.router_roles)
	not _rt_role("oobm_gateway")
}

status_r_juex_rt_000470 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000470

else := "Not_Applicable" if fna_r_juex_rt_000470

else := "Not_a_Finding" if r_juex_rt_000470

else := "Open"

detail_r_juex_rt_000470 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000470", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000470: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000470

else := "JUEX-RT-000470: Not_Applicable — OOBM gateway role (declared) not configured: requirement not applicable" if fna_r_juex_rt_000470

else := "JUEX-RT-000470: Not_a_Finding" if r_juex_rt_000470

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000470", concat(", ", missing_r_juex_rt_000470)]) if count(missing_r_juex_rt_000470) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000470", concat(", ", sort([g | some g in groups_r_juex_rt_000470]))]) if count(groups_r_juex_rt_000470) > 0

else := "JUEX-RT-000470: check failed — every declared OOBM interface must have an outbound deny-by-default filter on each family whose permits all name destinations; and input.attest.oobm_forwards_only_management must be true (the permitted traffic is only authorized management traffic to the NOC)"

finding_r_juex_rt_000470 := {
	"vuln_id": "V-254019",
	"stig_id": "JUEX-RT-000470",
	"severity": "CAT II",
	"rule_title": "The Juniper out-of-band management (OOBM) gateway router must be configured to forward only authorized management traffic to the Network Operations Center (NOC).",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000470,
	"detail": detail_r_juex_rt_000470,
}

# JUEX-RT-000480 | V-254020 | CAT II | machine+attestation
# reads: lo0 inbound filters
missing_r_juex_rt_000480 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000480 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000480 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list"})

r_juex_rt_000480 if {
	count(missing_r_juex_rt_000480) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_role("oobm_gateway")
	_ex_lo_dd
	_ex_lo_src
	input.attest.lo0_sources_oobm_or_noc == true
	_rt_role("oobm_gateway")
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000480) == 0
}

r_juex_rt_000480 if {
	count(missing_r_juex_rt_000480) == 0
	_full
	is_array(input.declared.router_roles)
	_rt_role("oobm_gateway")
	_ex_rp_unsupported
	count(_ex_l3_non_oobm) > 0
	every n in _ex_l3_non_oobm {
		_ex_dd_all(n, "input")
		_ex_permits_name(n, "input", "src")
	}
	input.attest.lo0_sources_oobm_or_noc == true
	_rt_role("oobm_gateway")
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000480) == 0
}

default na_r_juex_rt_000480 := false

na_r_juex_rt_000480 if {
	_full
	_collected(["config"])
	_rt_backbone
}

default fna_r_juex_rt_000480 := false

fna_r_juex_rt_000480 if {
	_na_evidence
	is_array(input.declared.router_roles)
	not _rt_role("oobm_gateway")
}

status_r_juex_rt_000480 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000480

else := "Not_Applicable" if fna_r_juex_rt_000480

else := "Not_a_Finding" if r_juex_rt_000480

else := "Open"

detail_r_juex_rt_000480 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000480", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000480: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000480

else := "JUEX-RT-000480: Not_Applicable — OOBM gateway role (declared) not configured: requirement not applicable" if fna_r_juex_rt_000480

else := "JUEX-RT-000480: Not_a_Finding" if r_juex_rt_000480

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000480", concat(", ", missing_r_juex_rt_000480)]) if count(missing_r_juex_rt_000480) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000480", concat(", ", sort([g | some g in groups_r_juex_rt_000480]))]) if count(groups_r_juex_rt_000480) > 0

else := "JUEX-RT-000480: check failed — lo0 must have an inbound deny-by-default filter on each family whose permits all name sources (or, declared receive_path_filter_unsupported, every non-OOBM layer 3 interface); and input.attest.lo0_sources_oobm_or_noc must be true (the admitted sources are the OOBM network and the NOC)"

finding_r_juex_rt_000480 := {
	"vuln_id": "V-254020",
	"stig_id": "JUEX-RT-000480",
	"severity": "CAT II",
	"rule_title": "The Juniper out-of-band management (OOBM) gateway router must be configured to block any traffic destined to itself that is not sourced from the OOBM network or the NOC.",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000480,
	"detail": detail_r_juex_rt_000480,
}

# JUEX-RT-000490 | V-254021 | CAT II | machine
# reads: management interfaces' inbound/outbound filters
missing_r_juex_rt_000490 := [concat(".", p) | some p in [["config"], ["declared", "oobm_interfaces"], ["declared", "true_oobm"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000490 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000490 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list"})

r_juex_rt_000490 if {
	count(missing_r_juex_rt_000490) == 0
	_full
	count(_rt_decl_list("oobm_interfaces")) > 0
	every n in _rt_decl_list("oobm_interfaces") {
		_ex_mgmt_in(n)
		_ex_dd_all(n, "output")
	}
	is_boolean(input.declared.true_oobm)
	count(groups_r_juex_rt_000490) == 0
}

default na_r_juex_rt_000490 := false

na_r_juex_rt_000490 if {
	_full
	_collected(["config"])
	_ex_true_oobm
}

status_r_juex_rt_000490 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000490

else := "Not_a_Finding" if r_juex_rt_000490

else := "Open"

detail_r_juex_rt_000490 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000490", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000490: Not_Applicable — declared.true_oobm is true and every management interface is a dedicated management port" if na_r_juex_rt_000490

else := "JUEX-RT-000490: Not_a_Finding" if r_juex_rt_000490

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000490", concat(", ", missing_r_juex_rt_000490)]) if count(missing_r_juex_rt_000490) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000490", concat(", ", sort([g | some g in groups_r_juex_rt_000490]))]) if count(groups_r_juex_rt_000490) > 0

else := "JUEX-RT-000490: check failed — every declared management interface must have an inbound deny-by-default filter permitting only ICMP, IGP or management ports, and an outbound deny-by-default filter, on each family"

finding_r_juex_rt_000490 := {
	"vuln_id": "V-254021",
	"stig_id": "JUEX-RT-000490",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to only permit management traffic that ingresses and egresses the OOBM interface.",
	"check_type": "machine",
	"status": status_r_juex_rt_000490,
	"detail": detail_r_juex_rt_000490,
}

# JUEX-RT-000500 | V-254022 | CAT I | machine
# reads: internal interfaces' rpf-check and inbound filters
missing_r_juex_rt_000500 := [concat(".", p) | some p in [["config"], ["declared", "internal_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000500 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000500 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list"})

r_juex_rt_000500 if {
	count(missing_r_juex_rt_000500) == 0
	_full
	count(_rt_decl_list("internal_interfaces")) > 0
	every n in _rt_decl_list("internal_interfaces") {
		_ex_urpf_or_src(n)
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000500) == 0
}

default na_r_juex_rt_000500 := false

na_r_juex_rt_000500 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000500 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000500

else := "Not_a_Finding" if r_juex_rt_000500

else := "Open"

detail_r_juex_rt_000500 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000500", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000500: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000500

else := "JUEX-RT-000500: Not_a_Finding" if r_juex_rt_000500

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000500", concat(", ", missing_r_juex_rt_000500)]) if count(missing_r_juex_rt_000500) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000500", concat(", ", sort([g | some g in groups_r_juex_rt_000500]))]) if count(groups_r_juex_rt_000500) > 0

else := "JUEX-RT-000500: check failed — every declared internal interface must have rpf-check, or an inbound deny-by-default filter whose permits all name sources, on each configured family"

finding_r_juex_rt_000500 := {
	"vuln_id": "V-254022",
	"stig_id": "JUEX-RT-000500",
	"severity": "CAT I",
	"rule_title": "The Juniper perimeter router must be configured to restrict it from accepting outbound IP packets that contain an illegitimate address in the source address field via egress filter or by enabling Unicast Reverse Path Forwarding (uRPF).",
	"check_type": "machine",
	"status": status_r_juex_rt_000500,
	"detail": detail_r_juex_rt_000500,
}

# JUEX-RT-000510 | V-254023 | CAT II | machine
# reads: external inbound filters (ip-options)
missing_r_juex_rt_000510 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000510 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000510 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface"})

r_juex_rt_000510 if {
	count(missing_r_juex_rt_000510) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_ipopt(n)
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000510) == 0
}

default na_r_juex_rt_000510 := false

na_r_juex_rt_000510 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000510 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000510

else := "Not_a_Finding" if r_juex_rt_000510

else := "Open"

detail_r_juex_rt_000510 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000510", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000510: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000510

else := "JUEX-RT-000510: Not_a_Finding" if r_juex_rt_000510

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000510", concat(", ", missing_r_juex_rt_000510)]) if count(missing_r_juex_rt_000510) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000510", concat(", ", sort([g | some g in groups_r_juex_rt_000510]))]) if count(groups_r_juex_rt_000510) > 0

else := "JUEX-RT-000510: check failed — every declared external interface's inbound inet filter must discard ip-options any (no other match) before any permit"

finding_r_juex_rt_000510 := {
	"vuln_id": "V-254023",
	"stig_id": "JUEX-RT-000510",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to block all packets with any IP options.",
	"check_type": "machine",
	"status": status_r_juex_rt_000510,
	"detail": detail_r_juex_rt_000510,
}

# JUEX-RT-000520 | V-254024 | CAT II | machine
# reads: CE-facing inbound filters
missing_r_juex_rt_000520 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "ce_facing_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000520 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000520 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface", "protocols", "routing-instances/instance"})

r_juex_rt_000520 if {
	count(missing_r_juex_rt_000520) == 0
	_full
	is_array(input.declared.router_roles)
	_ex_pe
	count(_rt_decl_list("ce_facing_interfaces")) > 0
	every n in _rt_decl_list("ce_facing_interfaces") {
		_ex_ipopt(n)
	}
	_ex_pe
	count(groups_r_juex_rt_000520) == 0
}

default fna_r_juex_rt_000520 := false

fna_r_juex_rt_000520 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _ex_pe
	count(groups_r_juex_rt_000520) == 0
}

status_r_juex_rt_000520 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000520

else := "Not_a_Finding" if r_juex_rt_000520

else := "Open"

detail_r_juex_rt_000520 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000520", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000520: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juex_rt_000520

else := "JUEX-RT-000520: Not_a_Finding" if r_juex_rt_000520

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000520", concat(", ", missing_r_juex_rt_000520)]) if count(missing_r_juex_rt_000520) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000520", concat(", ", sort([g | some g in groups_r_juex_rt_000520]))]) if count(groups_r_juex_rt_000520) > 0

else := "JUEX-RT-000520: check failed — every declared CE-facing interface's inbound inet filter must discard ip-options any (no other match) before any permit"

finding_r_juex_rt_000520 := {
	"vuln_id": "V-254024",
	"stig_id": "JUEX-RT-000520",
	"severity": "CAT II",
	"rule_title": "The Juniper PE router must be configured to ignore or block all packets with any IP options.",
	"check_type": "machine",
	"status": status_r_juex_rt_000520,
	"detail": detail_r_juex_rt_000520,
}

# JUEX-RT-000530 | V-254025 | CAT II | machine
# reads: routing protocol authentication (global and routing instances)
missing_r_juex_rt_000530 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000530 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000530 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000530 if {
	count(missing_r_juex_rt_000530) == 0
	_full
	_ex_cp_auth
	_rt_routing_used
	count(groups_r_juex_rt_000530) == 0
}

default fna_r_juex_rt_000530 := false

fna_r_juex_rt_000530 if {
	_na_evidence
	_rt_roots_ok
	_rt_routing_typed
	not _rt_routing_used
	count(groups_r_juex_rt_000530) == 0
}

status_r_juex_rt_000530 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000530

else := "Not_a_Finding" if r_juex_rt_000530

else := "Open"

detail_r_juex_rt_000530 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000530", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000530: Not_Applicable — routing protocol (BGP, OSPF, OSPFv3, IS-IS, LDP, RIP) not configured: requirement not applicable" if fna_r_juex_rt_000530

else := "JUEX-RT-000530: Not_a_Finding" if r_juex_rt_000530

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000530", concat(", ", missing_r_juex_rt_000530)]) if count(missing_r_juex_rt_000530) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000530", concat(", ", sort([g | some g in groups_r_juex_rt_000530]))]) if count(groups_r_juex_rt_000530) > 0

else := "JUEX-RT-000530: check failed — every routing protocol in use must authenticate: BGP neighbors (key, key chain or IPsec SA), OSPF interfaces (md5, key chain or IPsec SA), OSPFv3 interfaces (IPsec SA), IS-IS levels, LDP sessions, RIP"

finding_r_juex_rt_000530 := {
	"vuln_id": "V-254025",
	"stig_id": "JUEX-RT-000530",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to implement message authentication for all control plane protocols.",
	"check_type": "machine",
	"status": status_r_juex_rt_000530,
	"detail": detail_r_juex_rt_000530,
}

# JUEX-RT-000540 | V-254026 | CAT II | attestation
missing_r_juex_rt_000540 := []

default r_juex_rt_000540 := false

r_juex_rt_000540 if {
	count(missing_r_juex_rt_000540) == 0
	input.attest.bgp_keys_unique_per_as == true
}

status_r_juex_rt_000540 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000540

else := "Open"

detail_r_juex_rt_000540 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000540", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000540: Not_a_Finding" if r_juex_rt_000540

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000540", concat(", ", missing_r_juex_rt_000540)]) if count(missing_r_juex_rt_000540) > 0

else := "JUEX-RT-000540: not attested — input.attest.bgp_keys_unique_per_as must be true (the ISSM and administrator confirm a unique key (MD5 PSK or SA) for each peer AS)"

finding_r_juex_rt_000540 := {
	"vuln_id": "V-254026",
	"stig_id": "JUEX-RT-000540",
	"severity": "CAT II",
	"rule_title": "The Juniper BGP router must be configured to use a unique key for each autonomous system (AS) that it peers with.",
	"check_type": "attestation",
	"status": status_r_juex_rt_000540,
	"detail": detail_r_juex_rt_000540,
}

# JUEX-RT-000550 | V-254027 | CAT II | machine+attestation
# reads: security.authentication-key-chains, ospf interface authentication md5
missing_r_juex_rt_000550 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juex_rt_000550 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000550 := _hidden_in_groups({"protocols", "routing-instances/instance", "security/authentication-key-chains/key-chain"})

r_juex_rt_000550 if {
	count(missing_r_juex_rt_000550) == 0
	_full
	_ex_key_lifetimes
	input.attest.routing_keys_replaced_within_180_days == true
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000550) == 0
}

default na_r_juex_rt_000550 := false

na_r_juex_rt_000550 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000550 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000550

else := "Not_a_Finding" if r_juex_rt_000550

else := "Open"

detail_r_juex_rt_000550 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000550", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000550: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000550

else := "JUEX-RT-000550: Not_a_Finding" if r_juex_rt_000550

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000550", concat(", ", missing_r_juex_rt_000550)]) if count(missing_r_juex_rt_000550) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000550", concat(", ", sort([g | some g in groups_r_juex_rt_000550]))]) if count(groups_r_juex_rt_000550) > 0

else := "JUEX-RT-000550: check failed — every key chain's (and every multi-key OSPF md5 set's) start-times must parse and lie at most 180 days apart; and input.attest.routing_keys_replaced_within_180_days must be true (the newest key of each set and every single static key is replaced within 180 days)"

finding_r_juex_rt_000550 := {
	"vuln_id": "V-254027",
	"stig_id": "JUEX-RT-000550",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to use keys with a duration not exceeding 180 days for authenticating routing protocol messages.",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000550,
	"detail": detail_r_juex_rt_000550,
}

# JUEX-RT-000560 | V-254028 | CAT II | machine
# reads: protocols.l2circuit, VPLS neighbors, protocols.ldp.session[]
missing_r_juex_rt_000560 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000560 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000560 := _hidden_in_groups({"protocols", "routing-instances/instance", "security/authentication-key-chains/key-chain"})

r_juex_rt_000560 if {
	count(missing_r_juex_rt_000560) == 0
	_full
	_ex_tldp_auth
	count(_ex_tldp_peers) > 0
	count(groups_r_juex_rt_000560) == 0
}

default fna_r_juex_rt_000560 := false

fna_r_juex_rt_000560 if {
	_na_evidence
	_rt_roots_ok
	_rt_l2c_typed
	count(_ex_tldp_peers) == 0
	count(groups_r_juex_rt_000560) == 0
}

status_r_juex_rt_000560 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000560

else := "Not_a_Finding" if r_juex_rt_000560

else := "Open"

detail_r_juex_rt_000560 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000560", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000560: Not_Applicable — targeted LDP peer (l2circuit / LDP VPLS) not configured: requirement not applicable" if fna_r_juex_rt_000560

else := "JUEX-RT-000560: Not_a_Finding" if r_juex_rt_000560

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000560", concat(", ", missing_r_juex_rt_000560)]) if count(missing_r_juex_rt_000560) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000560", concat(", ", sort([g | some g in groups_r_juex_rt_000560]))]) if count(groups_r_juex_rt_000560) > 0

else := "JUEX-RT-000560: check failed — every targeted LDP peer (l2circuit neighbor, VPLS neighbor) must have an LDP session with a key chain and authentication-algorithm aes-128-cmac-96 or hmac-sha-1-96"

finding_r_juex_rt_000560 := {
	"vuln_id": "V-254028",
	"stig_id": "JUEX-RT-000560",
	"severity": "CAT II",
	"rule_title": "The router providing MPLS L2VPN services must be configured to authenticate targeted LDP sessions used to exchange VC information using a FIPS-approved message authentication code algorithm.",
	"check_type": "machine",
	"status": status_r_juex_rt_000560,
	"detail": detail_r_juex_rt_000560,
}

# JUEX-RT-000570 | V-254029 | CAT II | machine
# reads: protocols.msdp peers authentication-key
missing_r_juex_rt_000570 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000570 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000570 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000570 if {
	count(missing_r_juex_rt_000570) == 0
	_full
	every x in _rt_msdp_peers {
		_rt_eff(x, "authentication-key")
	}
	count(_rt_msdp_peers) > 0
	count(groups_r_juex_rt_000570) == 0
}

default fna_r_juex_rt_000570 := false

fna_r_juex_rt_000570 if {
	_na_evidence
	_rt_roots_ok
	_rt_msdp_typed
	count(_rt_msdp_peers) == 0
	count(groups_r_juex_rt_000570) == 0
}

status_r_juex_rt_000570 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000570

else := "Not_a_Finding" if r_juex_rt_000570

else := "Open"

detail_r_juex_rt_000570 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000570", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000570: Not_Applicable — MSDP peer not configured: requirement not applicable" if fna_r_juex_rt_000570

else := "JUEX-RT-000570: Not_a_Finding" if r_juex_rt_000570

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000570", concat(", ", missing_r_juex_rt_000570)]) if count(missing_r_juex_rt_000570) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000570", concat(", ", sort([g | some g in groups_r_juex_rt_000570]))]) if count(groups_r_juex_rt_000570) > 0

else := "JUEX-RT-000570: check failed — every MSDP peer must have an authentication-key (peer, group or msdp level)"

finding_r_juex_rt_000570 := {
	"vuln_id": "V-254029",
	"stig_id": "JUEX-RT-000570",
	"severity": "CAT II",
	"rule_title": "The Juniper Multicast Source Discovery Protocol (MSDP) router must be configured to authenticate all received MSDP packets.",
	"check_type": "machine",
	"status": status_r_juex_rt_000570,
	"detail": detail_r_juex_rt_000570,
}

# JUEX-RT-000580 | V-254030 | CAT II | machine
# reads: system.auto-configuration, system.phone-home, chassis.auto-image-upgrade, system.root-authentication
missing_r_juex_rt_000580 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "sdn_provisioned"]]; not _collected(p)]

default r_juex_rt_000580 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000580 := _hidden_in_groups({"chassis/auto-image-upgrade", "system/auto-configuration", "system/phone-home", "system/root-authentication/encrypted-password"})

r_juex_rt_000580 if {
	count(missing_r_juex_rt_000580) == 0
	_full
	not _set(["system", "auto-configuration"])
	not _set(["system", "phone-home"])
	not _set(["chassis", "auto-image-upgrade"])
	not _ex_factory
	is_boolean(input.declared.sdn_provisioned)
	count(groups_r_juex_rt_000580) == 0
}

default na_r_juex_rt_000580 := false

na_r_juex_rt_000580 if {
	_full
	_collected(["config"])
	input.declared.sdn_provisioned == true
}

status_r_juex_rt_000580 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000580

else := "Not_a_Finding" if r_juex_rt_000580

else := "Open"

detail_r_juex_rt_000580 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000580", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000580: Not_Applicable — declared.sdn_provisioned is true (DISA: not applicable to provisioning via an SDN orchestration system)" if na_r_juex_rt_000580

else := "JUEX-RT-000580: Not_a_Finding" if r_juex_rt_000580

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000580", concat(", ", missing_r_juex_rt_000580)]) if count(missing_r_juex_rt_000580) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000580", concat(", ", sort([g | some g in groups_r_juex_rt_000580]))]) if count(groups_r_juex_rt_000580) > 0

else := "JUEX-RT-000580: check failed — system auto-configuration, system phone-home and chassis auto-image-upgrade must be absent and a root password set (not the factory-default configuration that ZTP needs)"

finding_r_juex_rt_000580 := {
	"vuln_id": "V-254030",
	"stig_id": "JUEX-RT-000580",
	"severity": "CAT II",
	"rule_title": "The Juniper router must not be configured to have any zero-touch deployment feature enabled when connected to an operational network.",
	"check_type": "machine",
	"status": status_r_juex_rt_000580,
	"detail": detail_r_juex_rt_000580,
}

# JUEX-RT-000590 | V-254031 | CAT II | machine
# reads: lo0 inbound filters, firewall policers
missing_r_juex_rt_000590 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000590 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000590 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "firewall/policer", "interfaces/interface", "policy-options/prefix-list"})

r_juex_rt_000590 if {
	count(missing_r_juex_rt_000590) == 0
	_full
	_ex_copp
	count(groups_r_juex_rt_000590) == 0
}

status_r_juex_rt_000590 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000590

else := "Open"

detail_r_juex_rt_000590 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000590", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000590: Not_a_Finding" if r_juex_rt_000590

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000590", concat(", ", missing_r_juex_rt_000590)]) if count(missing_r_juex_rt_000590) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000590", concat(", ", sort([g | some g in groups_r_juex_rt_000590]))]) if count(groups_r_juex_rt_000590) > 0

else := "JUEX-RT-000590: check failed — every lo0 family's inbound filter must be deny by default and police every permitting term with a configured policer (if-exceeding bandwidth-limit), using at least two policers"

finding_r_juex_rt_000590 := {
	"vuln_id": "V-254031",
	"stig_id": "JUEX-RT-000590",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to protect against or limit the effects of denial-of-service (DoS) attacks by employing control plane protection.",
	"check_type": "machine",
	"status": status_r_juex_rt_000590,
	"detail": detail_r_juex_rt_000590,
}

# JUEX-RT-000600 | V-254032 | CAT II | machine
# reads: interfaces.interface[] no-gratuitous-arp-request / -reply
missing_r_juex_rt_000600 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000600 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000600 := _hidden_in_groups({"interfaces/interface"})

r_juex_rt_000600 if {
	count(missing_r_juex_rt_000600) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_garp_off(n)
	}
	count(groups_r_juex_rt_000600) == 0
}

status_r_juex_rt_000600 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000600

else := "Open"

detail_r_juex_rt_000600 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000600", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000600: Not_a_Finding" if r_juex_rt_000600

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000600", concat(", ", missing_r_juex_rt_000600)]) if count(missing_r_juex_rt_000600) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000600", concat(", ", sort([g | some g in groups_r_juex_rt_000600]))]) if count(groups_r_juex_rt_000600) > 0

else := "JUEX-RT-000600: check failed — every declared external interface must have no-gratuitous-arp-request and no gratuitous-arp-reply"

finding_r_juex_rt_000600 := {
	"vuln_id": "V-254032",
	"stig_id": "JUEX-RT-000600",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to have Gratuitous ARP disabled on all external interfaces.",
	"check_type": "machine",
	"status": status_r_juex_rt_000600,
	"detail": detail_r_juex_rt_000600,
}

# JUEX-RT-000610 | V-254033 | CAT III | machine
# reads: interfaces ... family inet targeted-broadcast
missing_r_juex_rt_000610 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000610 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000610 := _hidden_in_groups({"interfaces/interface"})

r_juex_rt_000610 if {
	count(missing_r_juex_rt_000610) == 0
	_full
	_ex_no_tbcast
	count(groups_r_juex_rt_000610) == 0
}

status_r_juex_rt_000610 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000610

else := "Open"

detail_r_juex_rt_000610 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000610", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000610: Not_a_Finding" if r_juex_rt_000610

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000610", concat(", ", missing_r_juex_rt_000610)]) if count(missing_r_juex_rt_000610) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000610", concat(", ", sort([g | some g in groups_r_juex_rt_000610]))]) if count(groups_r_juex_rt_000610) > 0

else := "JUEX-RT-000610: check failed — no interface unit (irb included) may have family inet targeted-broadcast"

finding_r_juex_rt_000610 := {
	"vuln_id": "V-254033",
	"stig_id": "JUEX-RT-000610",
	"severity": "CAT III",
	"rule_title": "The Juniper router must be configured to have IP directed broadcast disabled on all interfaces.",
	"check_type": "machine",
	"status": status_r_juex_rt_000610,
	"detail": detail_r_juex_rt_000610,
}

# JUEX-RT-000620 | V-254034 | CAT II | machine
# reads: external interfaces' inet output filters
missing_r_juex_rt_000620 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000620 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000620 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface"})

r_juex_rt_000620 if {
	count(missing_r_juex_rt_000620) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_icmp_out_dropped(n, {"unreachable", "3"})
	}
	count(groups_r_juex_rt_000620) == 0
}

status_r_juex_rt_000620 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000620

else := "Open"

detail_r_juex_rt_000620 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000620", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000620: Not_a_Finding" if r_juex_rt_000620

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000620", concat(", ", missing_r_juex_rt_000620)]) if count(missing_r_juex_rt_000620) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000620", concat(", ", sort([g | some g in groups_r_juex_rt_000620]))]) if count(groups_r_juex_rt_000620) > 0

else := "JUEX-RT-000620: check failed — every declared external interface's outbound inet filter must discard ICMP unreachable before any term that may permit ICMP"

finding_r_juex_rt_000620 := {
	"vuln_id": "V-254034",
	"stig_id": "JUEX-RT-000620",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to have Internet Control Message Protocol (ICMP) unreachable notifications disabled on all external interfaces.",
	"check_type": "machine",
	"status": status_r_juex_rt_000620,
	"detail": detail_r_juex_rt_000620,
}

# JUEX-RT-000630 | V-254035 | CAT II | machine
# reads: external interfaces' inet output filters
missing_r_juex_rt_000630 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000630 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000630 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/filter", "interfaces/interface"})

r_juex_rt_000630 if {
	count(missing_r_juex_rt_000630) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_icmp_out_dropped(n, {"mask-reply", "18"})
	}
	count(groups_r_juex_rt_000630) == 0
}

status_r_juex_rt_000630 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000630

else := "Open"

detail_r_juex_rt_000630 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000630", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000630: Not_a_Finding" if r_juex_rt_000630

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000630", concat(", ", missing_r_juex_rt_000630)]) if count(missing_r_juex_rt_000630) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000630", concat(", ", sort([g | some g in groups_r_juex_rt_000630]))]) if count(groups_r_juex_rt_000630) > 0

else := "JUEX-RT-000630: check failed — every declared external interface's outbound inet filter must discard ICMP mask-reply before any term that may permit ICMP"

finding_r_juex_rt_000630 := {
	"vuln_id": "V-254035",
	"stig_id": "JUEX-RT-000630",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to have Internet Control Message Protocol (ICMP) mask replies disabled on all external interfaces.",
	"check_type": "machine",
	"status": status_r_juex_rt_000630,
	"detail": detail_r_juex_rt_000630,
}

# JUEX-RT-000640 | V-254036 | CAT II | machine
# reads: unit family inet/inet6 no-redirects, system no-redirects
missing_r_juex_rt_000640 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000640 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000640 := _hidden_in_groups({"interfaces/interface", "system/no-redirects", "system/no-redirects-ipv6"})

r_juex_rt_000640 if {
	count(missing_r_juex_rt_000640) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_noredir(n)
	}
	count(groups_r_juex_rt_000640) == 0
}

status_r_juex_rt_000640 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000640

else := "Open"

detail_r_juex_rt_000640 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000640", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000640: Not_a_Finding" if r_juex_rt_000640

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000640", concat(", ", missing_r_juex_rt_000640)]) if count(missing_r_juex_rt_000640) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000640", concat(", ", sort([g | some g in groups_r_juex_rt_000640]))]) if count(groups_r_juex_rt_000640) > 0

else := "JUEX-RT-000640: check failed — every declared external interface must have no-redirects on each configured family (or system no-redirects; inet6 also system no-redirects-ipv6)"

finding_r_juex_rt_000640 := {
	"vuln_id": "V-254036",
	"stig_id": "JUEX-RT-000640",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured to have Internet Control Message Protocol (ICMP) redirects disabled on all external interfaces.",
	"check_type": "machine",
	"status": status_r_juex_rt_000640,
	"detail": detail_r_juex_rt_000640,
}

# JUEX-RT-000650 | V-254037 | CAT II | machine
# reads: protocols.bgp family inet/inet6 unicast prefix-limit
missing_r_juex_rt_000650 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000650 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000650 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000650 if {
	count(missing_r_juex_rt_000650) == 0
	_full
	every x in _rt_ebgp_nbrs {
		_rt_plim_ok(x)
	}
	count(_rt_ebgp_nbrs) > 0
	count(groups_r_juex_rt_000650) == 0
}

default fna_r_juex_rt_000650 := false

fna_r_juex_rt_000650 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ebgp_nbrs) == 0
	count(groups_r_juex_rt_000650) == 0
}

status_r_juex_rt_000650 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000650

else := "Not_a_Finding" if r_juex_rt_000650

else := "Open"

detail_r_juex_rt_000650 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000650", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000650: Not_Applicable — eBGP neighbor not configured: requirement not applicable" if fna_r_juex_rt_000650

else := "JUEX-RT-000650: Not_a_Finding" if r_juex_rt_000650

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000650", concat(", ", missing_r_juex_rt_000650)]) if count(missing_r_juex_rt_000650) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000650", concat(", ", sort([g | some g in groups_r_juex_rt_000650]))]) if count(groups_r_juex_rt_000650) > 0

else := "JUEX-RT-000650: check failed — every eBGP neighbor must have prefix-limit (or accepted-prefix-limit) maximum on each unicast family it runs"

finding_r_juex_rt_000650 := {
	"vuln_id": "V-254037",
	"stig_id": "JUEX-RT-000650",
	"severity": "CAT II",
	"rule_title": "The Juniper BGP router must be configured to use the prefix limit feature to protect against route table flooding and prefix deaggregation attacks.",
	"check_type": "machine",
	"status": status_r_juex_rt_000650,
	"detail": detail_r_juex_rt_000650,
}

# JUEX-RT-000660 | V-254038 | CAT III | machine
# reads: eBGP import policies route-filter
missing_r_juex_rt_000660 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juex_rt_000660 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000660 := _hidden_in_groups({"policy-options/policy-statement", "policy-options/route-filter-list", "protocols", "routing-instances/instance"})

r_juex_rt_000660 if {
	count(missing_r_juex_rt_000660) == 0
	_full
	every x in _rt_ebgp_nbrs {
		_ex_long_ok(x)
	}
	count(_rt_ebgp_nbrs) > 0
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000660) == 0
}

default na_r_juex_rt_000660 := false

na_r_juex_rt_000660 if {
	_full
	_collected(["config"])
	_rt_backbone
}

default fna_r_juex_rt_000660 := false

fna_r_juex_rt_000660 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ebgp_nbrs) == 0
	count(groups_r_juex_rt_000660) == 0
}

status_r_juex_rt_000660 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000660

else := "Not_Applicable" if fna_r_juex_rt_000660

else := "Not_a_Finding" if r_juex_rt_000660

else := "Open"

detail_r_juex_rt_000660 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000660", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000660: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000660

else := "JUEX-RT-000660: Not_Applicable — eBGP neighbor not configured: requirement not applicable" if fna_r_juex_rt_000660

else := "JUEX-RT-000660: Not_a_Finding" if r_juex_rt_000660

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000660", concat(", ", missing_r_juex_rt_000660)]) if count(missing_r_juex_rt_000660) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000660", concat(", ", sort([g | some g in groups_r_juex_rt_000660]))]) if count(groups_r_juex_rt_000660) > 0

else := "JUEX-RT-000660: check failed — every eBGP neighbor's effective import chain must reject route-filter 0.0.0.0/0 prefix-length-range /N-/32 (N <= 25) ahead of any accept, or (a declared CE) accept only an exact prefix-list of the customer's prefixes"

finding_r_juex_rt_000660 := {
	"vuln_id": "V-254038",
	"stig_id": "JUEX-RT-000660",
	"severity": "CAT III",
	"rule_title": "The Juniper BGP router must be configured to limit the prefix size on any inbound route advertisement to /24 or the least significant prefixes issued to the customer.",
	"check_type": "machine",
	"status": status_r_juex_rt_000660,
	"detail": detail_r_juex_rt_000660,
}

# JUEX-RT-000670 | V-254039 | CAT III | machine
# reads: routing-instances protocols igmp-snooping / mld-snooping
missing_r_juex_rt_000670 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000670 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000670 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000670 if {
	count(missing_r_juex_rt_000670) == 0
	_full
	every ri in _ex_vpls_ris {
		_ex_snoop(ri)
	}
	count(_ex_vpls_ris) > 0
	count(groups_r_juex_rt_000670) == 0
}

default fna_r_juex_rt_000670 := false

fna_r_juex_rt_000670 if {
	_na_evidence
	_rt_roots_ok
	count(_ex_vpls_ris) == 0
	count(groups_r_juex_rt_000670) == 0
}

status_r_juex_rt_000670 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000670

else := "Not_a_Finding" if r_juex_rt_000670

else := "Open"

detail_r_juex_rt_000670 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000670", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000670: Not_Applicable — VPLS instance not configured: requirement not applicable" if fna_r_juex_rt_000670

else := "JUEX-RT-000670: Not_a_Finding" if r_juex_rt_000670

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000670", concat(", ", missing_r_juex_rt_000670)]) if count(missing_r_juex_rt_000670) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000670", concat(", ", sort([g | some g in groups_r_juex_rt_000670]))]) if count(groups_r_juex_rt_000670) > 0

else := "JUEX-RT-000670: check failed — every VPLS instance must configure protocols igmp-snooping or mld-snooping"

finding_r_juex_rt_000670 := {
	"vuln_id": "V-254039",
	"stig_id": "JUEX-RT-000670",
	"severity": "CAT III",
	"rule_title": "The Juniper PE router must be configured to implement Internet Group Management Protocol (IGMP) or Multicast Listener Discovery (MLD) snooping for each Virtual Private LAN Services (VPLS) bridge domain.",
	"check_type": "machine",
	"status": status_r_juex_rt_000670,
	"detail": detail_r_juex_rt_000670,
}

# JUEX-RT-000680 | V-254040 | CAT III | machine
# reads: protocols.pim.rp.local, routing-options.multicast.forwarding-cache
missing_r_juex_rt_000680 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000680 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000680 := _hidden_in_groups({"protocols", "routing-instances/instance", "routing-options/multicast/forwarding-cache/threshold/reuse", "routing-options/multicast/forwarding-cache/threshold/suppress"})

r_juex_rt_000680 if {
	count(missing_r_juex_rt_000680) == 0
	_full
	_rt_rp
	_ex_fc_ok
	_rt_rp
	count(groups_r_juex_rt_000680) == 0
}

default fna_r_juex_rt_000680 := false

fna_r_juex_rt_000680 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("pim")
	not _rt_rp
	count(groups_r_juex_rt_000680) == 0
}

status_r_juex_rt_000680 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000680

else := "Not_a_Finding" if r_juex_rt_000680

else := "Open"

detail_r_juex_rt_000680 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000680", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000680: Not_Applicable — PIM rendezvous point (pim rp local) not configured: requirement not applicable" if fna_r_juex_rt_000680

else := "JUEX-RT-000680: Not_a_Finding" if r_juex_rt_000680

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000680", concat(", ", missing_r_juex_rt_000680)]) if count(missing_r_juex_rt_000680) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000680", concat(", ", sort([g | some g in groups_r_juex_rt_000680]))]) if count(groups_r_juex_rt_000680) > 0

else := "JUEX-RT-000680: check failed — an RP (pim rp local) must set routing-options multicast forwarding-cache threshold suppress 1..200000 (reuse, if set, 1..200000)"

finding_r_juex_rt_000680 := {
	"vuln_id": "V-254040",
	"stig_id": "JUEX-RT-000680",
	"severity": "CAT III",
	"rule_title": "The Juniper multicast RP router must be configured to limit the multicast forwarding cache so that its resources are not saturated by managing an overwhelming number of PIM and MSDP source-active entries.",
	"check_type": "machine",
	"status": status_r_juex_rt_000680,
	"detail": detail_r_juex_rt_000680,
}

# JUEX-RT-000690 | V-254041 | CAT II | machine
# reads: protocols.pim.rp.register-limit
missing_r_juex_rt_000690 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000690 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000690 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000690 if {
	count(missing_r_juex_rt_000690) == 0
	_full
	every p in _rt_proto("pim") {
		_ex_reg_limit(p)
	}
	_rt_rp
	count(groups_r_juex_rt_000690) == 0
}

default fna_r_juex_rt_000690 := false

fna_r_juex_rt_000690 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("pim")
	not _rt_rp
	count(groups_r_juex_rt_000690) == 0
}

status_r_juex_rt_000690 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000690

else := "Not_a_Finding" if r_juex_rt_000690

else := "Open"

detail_r_juex_rt_000690 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000690", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000690: Not_Applicable — PIM rendezvous point (pim rp local) not configured: requirement not applicable" if fna_r_juex_rt_000690

else := "JUEX-RT-000690: Not_a_Finding" if r_juex_rt_000690

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000690", concat(", ", missing_r_juex_rt_000690)]) if count(missing_r_juex_rt_000690) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000690", concat(", ", sort([g | some g in groups_r_juex_rt_000690]))]) if count(groups_r_juex_rt_000690) > 0

else := "JUEX-RT-000690: check failed — an RP must set pim rp register-limit maximum 1..65535"

finding_r_juex_rt_000690 := {
	"vuln_id": "V-254041",
	"stig_id": "JUEX-RT-000690",
	"severity": "CAT II",
	"rule_title": "The Juniper multicast Rendezvous Point (RP) must be configured to rate limit the number of Protocol Independent Multicast (PIM) Register messages.",
	"check_type": "machine",
	"status": status_r_juex_rt_000690,
	"detail": detail_r_juex_rt_000690,
}

# JUEX-RT-000700 | V-254042 | CAT II | machine
# reads: protocols.igmp / mld interface group-limit
missing_r_juex_rt_000700 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000700 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000700 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000700 if {
	count(missing_r_juex_rt_000700) == 0
	_full
	every e in _rt_igmp_ifs {
		_ex_between(_get(e, ["group-limit"]), 1, 32767)
	}
	count(_rt_igmp_ifs) > 0
	count(groups_r_juex_rt_000700) == 0
}

default fna_r_juex_rt_000700 := false

fna_r_juex_rt_000700 if {
	_na_evidence
	_rt_roots_ok
	_rt_igmp_typed
	_rt_proto_typed("pim")
	count(_rt_igmp_ifs) == 0
	not _rt_uses("pim")
	count(groups_r_juex_rt_000700) == 0
}

status_r_juex_rt_000700 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000700

else := "Not_a_Finding" if r_juex_rt_000700

else := "Open"

detail_r_juex_rt_000700 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000700", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000700: Not_Applicable — IGMP/MLD interface (and PIM) not configured: requirement not applicable" if fna_r_juex_rt_000700

else := "JUEX-RT-000700: Not_a_Finding" if r_juex_rt_000700

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000700", concat(", ", missing_r_juex_rt_000700)]) if count(missing_r_juex_rt_000700) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000700", concat(", ", sort([g | some g in groups_r_juex_rt_000700]))]) if count(groups_r_juex_rt_000700) > 0

else := "JUEX-RT-000700: check failed — every IGMP/MLD interface must set group-limit 1..32767"

finding_r_juex_rt_000700 := {
	"vuln_id": "V-254042",
	"stig_id": "JUEX-RT-000700",
	"severity": "CAT II",
	"rule_title": "The Juniper multicast Designated Router (DR) must be configured to limit the number of mroute states resulting from Internet Group Management Protocol (IGMP) and Multicast Listener Discovery (MLD) Host Membership Reports.",
	"check_type": "machine",
	"status": status_r_juex_rt_000700,
	"detail": detail_r_juex_rt_000700,
}

# JUEX-RT-000710 | V-254043 | CAT II | machine
# reads: protocols.pim.spt-threshold, policy-options
missing_r_juex_rt_000710 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000710 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000710 := _hidden_in_groups({"policy-options/policy-statement", "policy-options/route-filter-list", "protocols", "routing-instances/instance"})

r_juex_rt_000710 if {
	count(missing_r_juex_rt_000710) == 0
	_full
	every p in _ex_pim_on {
		_ex_spt_inf(p)
	}
	count(_ex_pim_on) > 0
	count(groups_r_juex_rt_000710) == 0
}

default fna_r_juex_rt_000710 := false

fna_r_juex_rt_000710 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("pim")
	count(_ex_pim_on) == 0
	count(groups_r_juex_rt_000710) == 0
}

status_r_juex_rt_000710 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000710

else := "Not_a_Finding" if r_juex_rt_000710

else := "Open"

detail_r_juex_rt_000710 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000710", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000710: Not_Applicable — enabled PIM not configured: requirement not applicable" if fna_r_juex_rt_000710

else := "JUEX-RT-000710: Not_a_Finding" if r_juex_rt_000710

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000710", concat(", ", missing_r_juex_rt_000710)]) if count(missing_r_juex_rt_000710) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000710", concat(", ", sort([g | some g in groups_r_juex_rt_000710]))]) if count(groups_r_juex_rt_000710) > 0

else := "JUEX-RT-000710: check failed — every enabled PIM stanza must set spt-threshold infinity to a configured policy accepting groups (route-filter)"

finding_r_juex_rt_000710 := {
	"vuln_id": "V-254043",
	"stig_id": "JUEX-RT-000710",
	"severity": "CAT II",
	"rule_title": "The Juniper multicast Designated Router (DR) must be configured to increase the shortest-path tree (SPT) threshold or set it to infinity to minimalize source-group (S, G) state within the multicast topology where Any Source Multicast (ASM) is deployed.",
	"check_type": "machine",
	"status": status_r_juex_rt_000710,
	"detail": detail_r_juex_rt_000710,
}

# JUEX-RT-000720 | V-254044 | CAT III | machine
# reads: eBGP neighbors, interfaces' addresses and inbound filters
missing_r_juex_rt_000720 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000720 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000720 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface", "protocols", "routing-instances/instance"})

r_juex_rt_000720 if {
	count(missing_r_juex_rt_000720) == 0
	_full
	every x in _rt_ebgp_nbrs {
		_ex_gtsm_nbr(x)
	}
	count(_rt_ebgp_nbrs) > 0
	count(groups_r_juex_rt_000720) == 0
}

default fna_r_juex_rt_000720 := false

fna_r_juex_rt_000720 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ebgp_nbrs) == 0
	count(groups_r_juex_rt_000720) == 0
}

status_r_juex_rt_000720 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000720

else := "Not_a_Finding" if r_juex_rt_000720

else := "Open"

detail_r_juex_rt_000720 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000720", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000720: Not_Applicable — eBGP neighbor not configured: requirement not applicable" if fna_r_juex_rt_000720

else := "JUEX-RT-000720: Not_a_Finding" if r_juex_rt_000720

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000720", concat(", ", missing_r_juex_rt_000720)]) if count(missing_r_juex_rt_000720) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000720", concat(", ", sort([g | some g in groups_r_juex_rt_000720]))]) if count(groups_r_juex_rt_000720) > 0

else := "JUEX-RT-000720: check failed — every eBGP neighbor's connecting interface must drop BGP not at TTL 255 (ttl-except 255, or a ttl 255 permit followed by a BGP drop) before any other permit that may carry BGP"

finding_r_juex_rt_000720 := {
	"vuln_id": "V-254044",
	"stig_id": "JUEX-RT-000720",
	"severity": "CAT III",
	"rule_title": "The Juniper BGP router must be configured to enable the Generalized TTL Security Mechanism (GTSM).",
	"check_type": "machine",
	"status": status_r_juex_rt_000720,
	"detail": detail_r_juex_rt_000720,
}

# JUEX-RT-000730 | V-254045 | CAT II | machine+attestation
# reads: external and internal interfaces' inbound filters
missing_r_juex_rt_000730 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "internal_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000730 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000730 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list"})

r_juex_rt_000730 if {
	count(missing_r_juex_rt_000730) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_dd_all(n, "input")
		_ex_permits_name(n, "input", "dst")
	}
	count(_rt_decl_list("internal_interfaces")) > 0
	every n in _rt_decl_list("internal_interfaces") {
		_ex_dd_all(n, "input")
		_ex_permits_name(n, "input", "src")
	}
	input.attest.inbound_sources_destinations_authorized == true
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000730) == 0
}

default na_r_juex_rt_000730 := false

na_r_juex_rt_000730 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000730 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000730

else := "Not_a_Finding" if r_juex_rt_000730

else := "Open"

detail_r_juex_rt_000730 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000730", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000730: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000730

else := "JUEX-RT-000730: Not_a_Finding" if r_juex_rt_000730

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000730", concat(", ", missing_r_juex_rt_000730)]) if count(missing_r_juex_rt_000730) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000730", concat(", ", sort([g | some g in groups_r_juex_rt_000730]))]) if count(groups_r_juex_rt_000730) > 0

else := "JUEX-RT-000730: check failed — every declared external interface's inbound filters must permit only named destinations and every internal interface's only named sources, deny by default, on each family; and input.attest.inbound_sources_destinations_authorized must be true (the named sources and destinations are the authorized ones)"

finding_r_juex_rt_000730 := {
	"vuln_id": "V-254045",
	"stig_id": "JUEX-RT-000730",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to only allow incoming communications from authorized sources to be routed to authorized destinations.",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000730,
	"detail": detail_r_juex_rt_000730,
}

# JUEX-RT-000740 | V-254046 | CAT II | machine+attestation
# reads: external inbound filters, policy-options.prefix-list[]
missing_r_juex_rt_000740 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000740 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000740 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list"})

r_juex_rt_000740 if {
	count(missing_r_juex_rt_000740) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_bogon_block(n)
	}
	input.attest.isp_full_bogons_current == true
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000740) == 0
}

default na_r_juex_rt_000740 := false

na_r_juex_rt_000740 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000740 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000740

else := "Not_a_Finding" if r_juex_rt_000740

else := "Open"

detail_r_juex_rt_000740 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000740", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000740: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000740

else := "JUEX-RT-000740: Not_a_Finding" if r_juex_rt_000740

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000740", concat(", ", missing_r_juex_rt_000740)]) if count(missing_r_juex_rt_000740) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000740", concat(", ", sort([g | some g in groups_r_juex_rt_000740]))]) if count(groups_r_juex_rt_000740) > 0

else := "JUEX-RT-000740: check failed — every declared external interface's inbound filter must discard every minimum bogon source (15 IPv4; 17 IPv6 on inet6) in a source-only term before any permit; and input.attest.isp_full_bogons_current must be true (interfaces to a commercial ISP or non-DoD network also block the current full bogon list)"

finding_r_juex_rt_000740 := {
	"vuln_id": "V-254046",
	"stig_id": "JUEX-RT-000740",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to block inbound packets with source Bogon IP address prefixes.",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000740,
	"detail": detail_r_juex_rt_000740,
}

# JUEX-RT-000750 | V-254047 | CAT III | machine
# reads: protocols.lldp, protocols.lldp-med
missing_r_juex_rt_000750 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juex_rt_000750 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000750 := _hidden_in_groups({"protocols/lldp", "protocols/lldp-med"})

r_juex_rt_000750 if {
	count(missing_r_juex_rt_000750) == 0
	_full
	is_array(input.declared.external_interfaces)
	_ex_lldp_ok("lldp")
	_ex_lldp_ok("lldp-med")
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000750) == 0
}

default na_r_juex_rt_000750 := false

na_r_juex_rt_000750 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000750 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000750

else := "Not_a_Finding" if r_juex_rt_000750

else := "Open"

detail_r_juex_rt_000750 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000750", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000750: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000750

else := "JUEX-RT-000750: Not_a_Finding" if r_juex_rt_000750

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000750", concat(", ", missing_r_juex_rt_000750)]) if count(missing_r_juex_rt_000750) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000750", concat(", ", sort([g | some g in groups_r_juex_rt_000750]))]) if count(groups_r_juex_rt_000750) > 0

else := "JUEX-RT-000750: check failed — LLDP and LLDP-MED must be absent, disabled, or enabled only on non-external interfaces (no enabled interface all)"

finding_r_juex_rt_000750 := {
	"vuln_id": "V-254047",
	"stig_id": "JUEX-RT-000750",
	"severity": "CAT III",
	"rule_title": "The Juniper perimeter router must be configured to have Link Layer Discovery Protocols (LLDPs) disabled on all external interfaces.",
	"check_type": "machine",
	"status": status_r_juex_rt_000750,
	"detail": detail_r_juex_rt_000750,
}

# JUEX-RT-000760 | V-254048 | CAT II | machine
# reads: interfaces ... unit proxy-arp
missing_r_juex_rt_000760 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juex_rt_000760 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000760 := _hidden_in_groups({"interfaces/interface"})

r_juex_rt_000760 if {
	count(missing_r_juex_rt_000760) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_no_proxy_arp(n)
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000760) == 0
}

default na_r_juex_rt_000760 := false

na_r_juex_rt_000760 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000760 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000760

else := "Not_a_Finding" if r_juex_rt_000760

else := "Open"

detail_r_juex_rt_000760 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000760", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000760: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000760

else := "JUEX-RT-000760: Not_a_Finding" if r_juex_rt_000760

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000760", concat(", ", missing_r_juex_rt_000760)]) if count(missing_r_juex_rt_000760) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000760", concat(", ", sort([g | some g in groups_r_juex_rt_000760]))]) if count(groups_r_juex_rt_000760) > 0

else := "JUEX-RT-000760: check failed — no declared external interface unit may have proxy-arp"

finding_r_juex_rt_000760 := {
	"vuln_id": "V-254048",
	"stig_id": "JUEX-RT-000760",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to have Proxy ARP disabled on all external interfaces.",
	"check_type": "machine",
	"status": status_r_juex_rt_000760,
	"detail": detail_r_juex_rt_000760,
}

# JUEX-RT-000770 | V-254049 | CAT II | machine+attestation
# reads: external interfaces' outbound filters
missing_r_juex_rt_000770 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000770 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000770 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface"})

r_juex_rt_000770 if {
	count(missing_r_juex_rt_000770) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_mgmt_blocked(n)
	}
	input.attest.all_outbound_management_blocked == true
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000770) == 0
}

default na_r_juex_rt_000770 := false

na_r_juex_rt_000770 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000770 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000770

else := "Not_a_Finding" if r_juex_rt_000770

else := "Open"

detail_r_juex_rt_000770 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000770", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000770: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000770

else := "JUEX-RT-000770: Not_a_Finding" if r_juex_rt_000770

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000770", concat(", ", missing_r_juex_rt_000770)]) if count(missing_r_juex_rt_000770) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000770", concat(", ", sort([g | some g in groups_r_juex_rt_000770]))]) if count(groups_r_juex_rt_000770) > 0

else := "JUEX-RT-000770: check failed — every declared external interface's outbound filter on each family must discard UDP snmp/snmptrap/2055/9995/9996 and TCP ssh/tacacs, as source and destination port, before any permit; and input.attest.all_outbound_management_blocked must be true (every other management protocol (e.g. syslog) is blocked outbound too)"

finding_r_juex_rt_000770 := {
	"vuln_id": "V-254049",
	"stig_id": "JUEX-RT-000770",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to block all outbound management traffic.",
	"check_type": "machine+attestation",
	"status": status_r_juex_rt_000770,
	"detail": detail_r_juex_rt_000770,
}

# JUEX-RT-000780 | V-254050 | CAT III | machine
# reads: protocols.igmp / mld interface group-policy
missing_r_juex_rt_000780 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "multicast_asm"]]; not _collected(p)]

default r_juex_rt_000780 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000780 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juex_rt_000780 if {
	count(missing_r_juex_rt_000780) == 0
	_full
	_rt_igmp_filters("route-filter")
	count(_rt_igmp_ifs) > 0
	is_boolean(input.declared.multicast_asm)
	count(groups_r_juex_rt_000780) == 0
}

default na_r_juex_rt_000780 := false

na_r_juex_rt_000780 if {
	input.declared.multicast_asm == true
	_rt_rp_any
}

default fna_r_juex_rt_000780 := false

fna_r_juex_rt_000780 if {
	_na_evidence
	_rt_roots_ok
	_rt_igmp_typed
	_rt_proto_typed("pim")
	count(_rt_igmp_ifs) == 0
	not _rt_uses("pim")
	count(groups_r_juex_rt_000780) == 0
}

status_r_juex_rt_000780 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000780

else := "Not_Applicable" if fna_r_juex_rt_000780

else := "Not_a_Finding" if r_juex_rt_000780

else := "Open"

detail_r_juex_rt_000780 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000780", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000780: Not_Applicable — declared.multicast_asm is true and an RP is configured (DISA: not applicable to ASM, the RP filters)" if na_r_juex_rt_000780

else := "JUEX-RT-000780: Not_Applicable — IGMP/MLD interface (and PIM) not configured: requirement not applicable" if fna_r_juex_rt_000780

else := "JUEX-RT-000780: Not_a_Finding" if r_juex_rt_000780

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000780", concat(", ", missing_r_juex_rt_000780)]) if count(missing_r_juex_rt_000780) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000780", concat(", ", sort([g | some g in groups_r_juex_rt_000780]))]) if count(groups_r_juex_rt_000780) > 0

else := "JUEX-RT-000780: check failed — every IGMP/MLD interface must have a group-policy rejecting unapproved groups (route-filter) or accepting only approved ones"

finding_r_juex_rt_000780 := {
	"vuln_id": "V-254050",
	"stig_id": "JUEX-RT-000780",
	"severity": "CAT III",
	"rule_title": "The Juniper multicast Designated Router (DR) must be configured to filter the IGMP and MLD Report messages to allow hosts to join only multicast groups that have been approved by the organization.",
	"check_type": "machine",
	"status": status_r_juex_rt_000780,
	"detail": detail_r_juex_rt_000780,
}

# JUEX-RT-000790 | V-254051 | CAT II | machine
# reads: protocols.igmp / mld interface group-policy
missing_r_juex_rt_000790 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "multicast_asm"]]; not _collected(p)]

default r_juex_rt_000790 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000790 := _hidden_in_groups({"policy-options/policy-statement", "protocols", "routing-instances/instance"})

r_juex_rt_000790 if {
	count(missing_r_juex_rt_000790) == 0
	_full
	_rt_igmp_filters("source-address-filter")
	count(_rt_igmp_ifs) > 0
	is_boolean(input.declared.multicast_asm)
	count(groups_r_juex_rt_000790) == 0
}

default na_r_juex_rt_000790 := false

na_r_juex_rt_000790 if {
	input.declared.multicast_asm == true
	_rt_rp_any
}

default fna_r_juex_rt_000790 := false

fna_r_juex_rt_000790 if {
	_na_evidence
	_rt_roots_ok
	_rt_igmp_typed
	_rt_proto_typed("pim")
	count(_rt_igmp_ifs) == 0
	not _rt_uses("pim")
	count(groups_r_juex_rt_000790) == 0
}

status_r_juex_rt_000790 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000790

else := "Not_Applicable" if fna_r_juex_rt_000790

else := "Not_a_Finding" if r_juex_rt_000790

else := "Open"

detail_r_juex_rt_000790 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000790", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000790: Not_Applicable — declared.multicast_asm is true and an RP is configured (DISA: not applicable to ASM, the RP filters)" if na_r_juex_rt_000790

else := "JUEX-RT-000790: Not_Applicable — IGMP/MLD interface (and PIM) not configured: requirement not applicable" if fna_r_juex_rt_000790

else := "JUEX-RT-000790: Not_a_Finding" if r_juex_rt_000790

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000790", concat(", ", missing_r_juex_rt_000790)]) if count(missing_r_juex_rt_000790) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000790", concat(", ", sort([g | some g in groups_r_juex_rt_000790]))]) if count(groups_r_juex_rt_000790) > 0

else := "JUEX-RT-000790: check failed — every IGMP/MLD interface must have a group-policy rejecting unapproved sources (source-address-filter) or accepting only approved ones"

finding_r_juex_rt_000790 := {
	"vuln_id": "V-254051",
	"stig_id": "JUEX-RT-000790",
	"severity": "CAT II",
	"rule_title": "The Juniper multicast Designated Router (DR) must be configured to filter the IGMP and MLD Report messages to allow hosts to join a multicast group only from sources that have been approved by the organization.",
	"check_type": "machine",
	"status": status_r_juex_rt_000790,
	"detail": detail_r_juex_rt_000790,
}

# JUEX-RT-000800 | V-254052 | CAT II | machine
# reads: protocols.msdp peers, lo0 / external inbound filters
missing_r_juex_rt_000800 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000800 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000800 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface", "policy-options/prefix-list", "protocols", "routing-instances/instance"})

r_juex_rt_000800 if {
	count(missing_r_juex_rt_000800) == 0
	_full
	_rt_uses("msdp")
	_ex_msdp_if(_ex_lo)
	_rt_uses("msdp")
	count(groups_r_juex_rt_000800) == 0
}

r_juex_rt_000800 if {
	count(missing_r_juex_rt_000800) == 0
	_full
	_rt_uses("msdp")
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_msdp_if(n)
	}
	_rt_uses("msdp")
	count(groups_r_juex_rt_000800) == 0
}

default fna_r_juex_rt_000800 := false

fna_r_juex_rt_000800 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("msdp")
	_rt_msdp_typed
	not _rt_uses("msdp")
	count(groups_r_juex_rt_000800) == 0
}

status_r_juex_rt_000800 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000800

else := "Not_a_Finding" if r_juex_rt_000800

else := "Open"

detail_r_juex_rt_000800 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000800", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000800: Not_Applicable — MSDP not configured: requirement not applicable" if fna_r_juex_rt_000800

else := "JUEX-RT-000800: Not_a_Finding" if r_juex_rt_000800

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000800", concat(", ", missing_r_juex_rt_000800)]) if count(missing_r_juex_rt_000800) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000800", concat(", ", sort([g | some g in groups_r_juex_rt_000800]))]) if count(groups_r_juex_rt_000800) > 0

else := "JUEX-RT-000800: check failed — with MSDP, the lo0 (or every external interface's) inbound filters must be deny by default and every term that may permit TCP 639 must name only MSDP peer sources"

finding_r_juex_rt_000800 := {
	"vuln_id": "V-254052",
	"stig_id": "JUEX-RT-000800",
	"severity": "CAT II",
	"rule_title": "The Juniper Multicast Source Discovery Protocol (MSDP) router must be configured to only accept MSDP packets from known MSDP peers.",
	"check_type": "machine",
	"status": status_r_juex_rt_000800,
	"detail": detail_r_juex_rt_000800,
}

# JUEX-RT-000810 | V-254053 | CAT II | machine
# reads: external interfaces' family inet6 input filters (next-header / extension-header)
missing_r_juex_rt_000810 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000810 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000810 := _hidden_in_groups({"firewall/family/inet6/filter", "interfaces/interface"})

r_juex_rt_000810 if {
	count(missing_r_juex_rt_000810) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_v6_hdrs(n, ["fragment"])
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000810) == 0
}

default na_r_juex_rt_000810 := false

na_r_juex_rt_000810 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000810 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000810

else := "Not_a_Finding" if r_juex_rt_000810

else := "Open"

detail_r_juex_rt_000810 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000810", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000810: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000810

else := "JUEX-RT-000810: Not_a_Finding" if r_juex_rt_000810

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000810", concat(", ", missing_r_juex_rt_000810)]) if count(missing_r_juex_rt_000810) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000810", concat(", ", sort([g | some g in groups_r_juex_rt_000810]))]) if count(groups_r_juex_rt_000810) > 0

else := "JUEX-RT-000810: check failed — every declared external IPv6-enabled interface's inet6 inbound filter must drop fragments (next-header fragment, is-fragment or fragment-flags) in a header-only term before any permit"

finding_r_juex_rt_000810 := {
	"vuln_id": "V-254053",
	"stig_id": "JUEX-RT-000810",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to drop fragmented IPv6 packets where the first fragment does not include the entire IPv6 header chain.",
	"check_type": "machine",
	"status": status_r_juex_rt_000810,
	"detail": detail_r_juex_rt_000810,
}

# JUEX-RT-000820 | V-254054 | CAT II | machine
# reads: external interfaces' family inet6 input filters (next-header / extension-header)
missing_r_juex_rt_000820 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000820 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000820 := _hidden_in_groups({"firewall/family/inet6/filter", "interfaces/interface"})

r_juex_rt_000820 if {
	count(missing_r_juex_rt_000820) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_v6_hdrs(n, ["routing"])
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000820) == 0
}

default na_r_juex_rt_000820 := false

na_r_juex_rt_000820 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000820 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000820

else := "Not_a_Finding" if r_juex_rt_000820

else := "Open"

detail_r_juex_rt_000820 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000820", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000820: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000820

else := "JUEX-RT-000820: Not_a_Finding" if r_juex_rt_000820

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000820", concat(", ", missing_r_juex_rt_000820)]) if count(missing_r_juex_rt_000820) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000820", concat(", ", sort([g | some g in groups_r_juex_rt_000820]))]) if count(groups_r_juex_rt_000820) > 0

else := "JUEX-RT-000820: check failed — every declared external IPv6-enabled interface's inet6 inbound filter must drop next-header routing before any permit"

finding_r_juex_rt_000820 := {
	"vuln_id": "V-254054",
	"stig_id": "JUEX-RT-000820",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured drop IPv6 packets with a Routing Header type 0, 1, or 3255.",
	"check_type": "machine",
	"status": status_r_juex_rt_000820,
	"detail": detail_r_juex_rt_000820,
}

# JUEX-RT-000830 | V-254055 | CAT II | machine
# reads: external interfaces' family inet6 input filters (next-header / extension-header)
missing_r_juex_rt_000830 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000830 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000830 := _hidden_in_groups({"firewall/family/inet6/filter", "interfaces/interface"})

r_juex_rt_000830 if {
	count(missing_r_juex_rt_000830) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_v6_hdrs(n, ["hop-by-hop"])
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000830) == 0
}

default na_r_juex_rt_000830 := false

na_r_juex_rt_000830 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000830 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000830

else := "Not_a_Finding" if r_juex_rt_000830

else := "Open"

detail_r_juex_rt_000830 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000830", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000830: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000830

else := "JUEX-RT-000830: Not_a_Finding" if r_juex_rt_000830

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000830", concat(", ", missing_r_juex_rt_000830)]) if count(missing_r_juex_rt_000830) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000830", concat(", ", sort([g | some g in groups_r_juex_rt_000830]))]) if count(groups_r_juex_rt_000830) > 0

else := "JUEX-RT-000830: check failed — every declared external IPv6-enabled interface's inet6 inbound filter must drop hop-by-hop headers before any permit"

finding_r_juex_rt_000830 := {
	"vuln_id": "V-254055",
	"stig_id": "JUEX-RT-000830",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to drop IPv6 packets containing a Hop-by-Hop header with invalid option type values.",
	"check_type": "machine",
	"status": status_r_juex_rt_000830,
	"detail": detail_r_juex_rt_000830,
}

# JUEX-RT-000840 | V-254056 | CAT II | machine
# reads: external interfaces' family inet6 input filters (next-header / extension-header)
missing_r_juex_rt_000840 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000840 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000840 := _hidden_in_groups({"firewall/family/inet6/filter", "interfaces/interface"})

r_juex_rt_000840 if {
	count(missing_r_juex_rt_000840) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_v6_hdrs(n, ["dstopts"])
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000840) == 0
}

default na_r_juex_rt_000840 := false

na_r_juex_rt_000840 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000840 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000840

else := "Not_a_Finding" if r_juex_rt_000840

else := "Open"

detail_r_juex_rt_000840 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000840", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000840: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000840

else := "JUEX-RT-000840: Not_a_Finding" if r_juex_rt_000840

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000840", concat(", ", missing_r_juex_rt_000840)]) if count(missing_r_juex_rt_000840) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000840", concat(", ", sort([g | some g in groups_r_juex_rt_000840]))]) if count(groups_r_juex_rt_000840) > 0

else := "JUEX-RT-000840: check failed — every declared external IPv6-enabled interface's inet6 inbound filter must drop destination-options headers before any permit"

finding_r_juex_rt_000840 := {
	"vuln_id": "V-254056",
	"stig_id": "JUEX-RT-000840",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to drop IPv6 packets containing a Destination Option header with invalid option type values.",
	"check_type": "machine",
	"status": status_r_juex_rt_000840,
	"detail": detail_r_juex_rt_000840,
}

# JUEX-RT-000850 | V-254057 | CAT II | machine
# reads: external interfaces' family inet6 input filters (next-header / extension-header)
missing_r_juex_rt_000850 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000850 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000850 := _hidden_in_groups({"firewall/family/inet6/filter", "interfaces/interface"})

r_juex_rt_000850 if {
	count(missing_r_juex_rt_000850) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_v6_hdrs(n, ["hop-by-hop", "dstopts"])
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000850) == 0
}

default na_r_juex_rt_000850 := false

na_r_juex_rt_000850 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000850 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000850

else := "Not_a_Finding" if r_juex_rt_000850

else := "Open"

detail_r_juex_rt_000850 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000850", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000850: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000850

else := "JUEX-RT-000850: Not_a_Finding" if r_juex_rt_000850

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000850", concat(", ", missing_r_juex_rt_000850)]) if count(missing_r_juex_rt_000850) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000850", concat(", ", sort([g | some g in groups_r_juex_rt_000850]))]) if count(groups_r_juex_rt_000850) > 0

else := "JUEX-RT-000850: check failed — every declared external IPv6-enabled interface's inet6 inbound filter must drop hop-by-hop and destination-options headers before any permit"

finding_r_juex_rt_000850 := {
	"vuln_id": "V-254057",
	"stig_id": "JUEX-RT-000850",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to drop IPv6 packets containing an extension header with the Endpoint Identification option.",
	"check_type": "machine",
	"status": status_r_juex_rt_000850,
	"detail": detail_r_juex_rt_000850,
}

# JUEX-RT-000860 | V-254058 | CAT II | machine
# reads: external interfaces' family inet6 input filters (next-header / extension-header)
missing_r_juex_rt_000860 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000860 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000860 := _hidden_in_groups({"firewall/family/inet6/filter", "interfaces/interface"})

r_juex_rt_000860 if {
	count(missing_r_juex_rt_000860) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_v6_hdrs(n, ["dstopts"])
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000860) == 0
}

default na_r_juex_rt_000860 := false

na_r_juex_rt_000860 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000860 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000860

else := "Not_a_Finding" if r_juex_rt_000860

else := "Open"

detail_r_juex_rt_000860 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000860", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000860: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000860

else := "JUEX-RT-000860: Not_a_Finding" if r_juex_rt_000860

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000860", concat(", ", missing_r_juex_rt_000860)]) if count(missing_r_juex_rt_000860) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000860", concat(", ", sort([g | some g in groups_r_juex_rt_000860]))]) if count(groups_r_juex_rt_000860) > 0

else := "JUEX-RT-000860: check failed — every declared external IPv6-enabled interface's inet6 inbound filter must drop destination-options headers before any permit"

finding_r_juex_rt_000860 := {
	"vuln_id": "V-254058",
	"stig_id": "JUEX-RT-000860",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to drop IPv6 packets containing the NSAP address option within Destination Option header.",
	"check_type": "machine",
	"status": status_r_juex_rt_000860,
	"detail": detail_r_juex_rt_000860,
}

# JUEX-RT-000870 | V-254059 | CAT II | machine
# reads: external interfaces' family inet6 input filters (next-header / extension-header)
missing_r_juex_rt_000870 := [concat(".", p) | some p in [["config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000870 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000870 := _hidden_in_groups({"firewall/family/inet6/filter", "interfaces/interface"})

r_juex_rt_000870 if {
	count(missing_r_juex_rt_000870) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_ex_v6_hdrs(n, ["hop-by-hop", "dstopts"])
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000870) == 0
}

default na_r_juex_rt_000870 := false

na_r_juex_rt_000870 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_000870 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000870

else := "Not_a_Finding" if r_juex_rt_000870

else := "Open"

detail_r_juex_rt_000870 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000870", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000870: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000870

else := "JUEX-RT-000870: Not_a_Finding" if r_juex_rt_000870

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000870", concat(", ", missing_r_juex_rt_000870)]) if count(missing_r_juex_rt_000870) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000870", concat(", ", sort([g | some g in groups_r_juex_rt_000870]))]) if count(groups_r_juex_rt_000870) > 0

else := "JUEX-RT-000870: check failed — every declared external IPv6-enabled interface's inet6 inbound filter must drop hop-by-hop and destination-options headers before any permit"

finding_r_juex_rt_000870 := {
	"vuln_id": "V-254059",
	"stig_id": "JUEX-RT-000870",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to drop IPv6 packets containing a Hop-by-Hop or Destination Option extension header with an undefined option type.",
	"check_type": "machine",
	"status": status_r_juex_rt_000870,
	"detail": detail_r_juex_rt_000870,
}

# JUEX-RT-000880 | V-254060 | CAT III | machine
# reads: protocols.bgp internal groups local-address / local-interface, lo0 addresses
missing_r_juex_rt_000880 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000880 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000880 := _hidden_in_groups({"interfaces/interface", "protocols", "routing-instances/instance"})

r_juex_rt_000880 if {
	count(missing_r_juex_rt_000880) == 0
	_full
	every x in _rt_ibgp_nbrs {
		_ex_ibgp_lo(x)
	}
	count(_rt_ibgp_nbrs) > 0
	count(groups_r_juex_rt_000880) == 0
}

default fna_r_juex_rt_000880 := false

fna_r_juex_rt_000880 if {
	_na_evidence
	_rt_roots_ok
	_rt_bgp_typed
	_rt_bgp_kinds_known
	count(_rt_ibgp_nbrs) == 0
	count(groups_r_juex_rt_000880) == 0
}

status_r_juex_rt_000880 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000880

else := "Not_a_Finding" if r_juex_rt_000880

else := "Open"

detail_r_juex_rt_000880 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000880", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000880: Not_Applicable — iBGP neighbor not configured: requirement not applicable" if fna_r_juex_rt_000880

else := "JUEX-RT-000880: Not_a_Finding" if r_juex_rt_000880

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000880", concat(", ", missing_r_juex_rt_000880)]) if count(missing_r_juex_rt_000880) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000880", concat(", ", sort([g | some g in groups_r_juex_rt_000880]))]) if count(groups_r_juex_rt_000880) > 0

else := "JUEX-RT-000880: check failed — every iBGP neighbor's local-address must be a lo0 address (or local-interface a lo0 unit)"

finding_r_juex_rt_000880 := {
	"vuln_id": "V-254060",
	"stig_id": "JUEX-RT-000880",
	"severity": "CAT III",
	"rule_title": "The Juniper BGP router must be configured to use its loopback address as the source address for iBGP peering sessions.",
	"check_type": "machine",
	"status": status_r_juex_rt_000880,
	"detail": detail_r_juex_rt_000880,
}

# JUEX-RT-000890 | V-254061 | CAT III | machine
# reads: protocols.ldp, routing-options.router-id, lo0 addresses
missing_r_juex_rt_000890 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000890 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000890 := _hidden_in_groups({"interfaces/interface", "protocols", "routing-instances/instance", "routing-options/router-id"})

r_juex_rt_000890 if {
	count(missing_r_juex_rt_000890) == 0
	_full
	_rt_uses("ldp")
	_rt_ldp_lo
	_rt_uses("ldp")
	count(groups_r_juex_rt_000890) == 0
}

default fna_r_juex_rt_000890 := false

fna_r_juex_rt_000890 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("ldp")
	not _rt_uses("ldp")
	count(groups_r_juex_rt_000890) == 0
}

status_r_juex_rt_000890 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000890

else := "Not_a_Finding" if r_juex_rt_000890

else := "Open"

detail_r_juex_rt_000890 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000890", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000890: Not_Applicable — LDP not configured: requirement not applicable" if fna_r_juex_rt_000890

else := "JUEX-RT-000890: Not_a_Finding" if r_juex_rt_000890

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000890", concat(", ", missing_r_juex_rt_000890)]) if count(missing_r_juex_rt_000890) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000890", concat(", ", sort([g | some g in groups_r_juex_rt_000890]))]) if count(groups_r_juex_rt_000890) > 0

else := "JUEX-RT-000890: check failed — with LDP: lo0 must have an inet address, routing-options router-id (if set) must be a lo0 address and LDP transport-address (if set) router-id or a lo0 address"

finding_r_juex_rt_000890 := {
	"vuln_id": "V-254061",
	"stig_id": "JUEX-RT-000890",
	"severity": "CAT III",
	"rule_title": "The Juniper MPLS router must be configured to use its loopback address as the source address for LDP peering sessions.",
	"check_type": "machine",
	"status": status_r_juex_rt_000890,
	"detail": detail_r_juex_rt_000890,
}

# JUEX-RT-000900 | V-254062 | CAT III | machine
# reads: protocols ospf / isis interfaces, protocols.ldp.interface[]
missing_r_juex_rt_000900 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000900 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000900 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000900 if {
	count(missing_r_juex_rt_000900) == 0
	_full
	every i in _rt_igp_ldp_ifs {
		_ex_sync_if(i)
	}
	_rt_uses("ldp")
	count(groups_r_juex_rt_000900) == 0
}

default fna_r_juex_rt_000900 := false

fna_r_juex_rt_000900 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("ldp")
	not _rt_uses("ldp")
	count(groups_r_juex_rt_000900) == 0
}

status_r_juex_rt_000900 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000900

else := "Not_a_Finding" if r_juex_rt_000900

else := "Open"

detail_r_juex_rt_000900 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000900", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000900: Not_Applicable — LDP not configured: requirement not applicable" if fna_r_juex_rt_000900

else := "JUEX-RT-000900: Not_a_Finding" if r_juex_rt_000900

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000900", concat(", ", missing_r_juex_rt_000900)]) if count(missing_r_juex_rt_000900) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000900", concat(", ", sort([g | some g in groups_r_juex_rt_000900]))]) if count(groups_r_juex_rt_000900) > 0

else := "JUEX-RT-000900: check failed — every OSPF / IS-IS interface that also runs LDP (or every one with LDP interface all) must have ldp-synchronization"

finding_r_juex_rt_000900 := {
	"vuln_id": "V-254062",
	"stig_id": "JUEX-RT-000900",
	"severity": "CAT III",
	"rule_title": "The Juniper MPLS router must be configured to synchronize IGP and LDP to minimize packet loss when an IGP adjacency is established prior to LDP peers completing label exchange.",
	"check_type": "machine",
	"status": status_r_juex_rt_000900,
	"detail": detail_r_juex_rt_000900,
}

# JUEX-RT-000910 | V-254063 | CAT II | machine
# reads: protocols.mpls.no-propagate-ttl
missing_r_juex_rt_000910 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000910 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000910 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000910 if {
	count(missing_r_juex_rt_000910) == 0
	_full
	_rt_mpls_no_ttl
	_rt_uses("mpls")
	count(groups_r_juex_rt_000910) == 0
}

default fna_r_juex_rt_000910 := false

fna_r_juex_rt_000910 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("mpls")
	not _rt_uses("mpls")
	count(groups_r_juex_rt_000910) == 0
}

status_r_juex_rt_000910 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000910

else := "Not_a_Finding" if r_juex_rt_000910

else := "Open"

detail_r_juex_rt_000910 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000910", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000910: Not_Applicable — MPLS not configured: requirement not applicable" if fna_r_juex_rt_000910

else := "JUEX-RT-000910: Not_a_Finding" if r_juex_rt_000910

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000910", concat(", ", missing_r_juex_rt_000910)]) if count(missing_r_juex_rt_000910) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000910", concat(", ", sort([g | some g in groups_r_juex_rt_000910]))]) if count(groups_r_juex_rt_000910) > 0

else := "JUEX-RT-000910: check failed — every MPLS stanza must have no-propagate-ttl"

finding_r_juex_rt_000910 := {
	"vuln_id": "V-254063",
	"stig_id": "JUEX-RT-000910",
	"severity": "CAT II",
	"rule_title": "The Juniper MPLS router must be configured to have TTL Propagation disabled.",
	"check_type": "machine",
	"status": status_r_juex_rt_000910,
	"detail": detail_r_juex_rt_000910,
}

# JUEX-RT-000920 | V-254064 | CAT I | machine
# reads: routing-instances.instance[].interface, declared.vrf_plan
missing_r_juex_rt_000920 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "vrf_plan"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000920 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000920 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000920 if {
	count(missing_r_juex_rt_000920) == 0
	_full
	is_array(input.declared.router_roles)
	_ex_pe
	_ex_plan_covers
	every ri in _ex_vpn_ris {
		_ex_bound(ri)
	}
	_ex_pe
	count(groups_r_juex_rt_000920) == 0
}

default fna_r_juex_rt_000920 := false

fna_r_juex_rt_000920 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _ex_pe
	count(groups_r_juex_rt_000920) == 0
}

status_r_juex_rt_000920 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000920

else := "Not_a_Finding" if r_juex_rt_000920

else := "Open"

detail_r_juex_rt_000920 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000920", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000920: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juex_rt_000920

else := "JUEX-RT-000920: Not_a_Finding" if r_juex_rt_000920

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000920", concat(", ", missing_r_juex_rt_000920)]) if count(missing_r_juex_rt_000920) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000920", concat(", ", sort([g | some g in groups_r_juex_rt_000920]))]) if count(groups_r_juex_rt_000920) > 0

else := "JUEX-RT-000920: check failed — every VPN instance (any type but forwarding/no-forwarding; mgmt_junos excepted) must be in declared.vrf_plan, every planned instance configured, and its interfaces equal the plan"

finding_r_juex_rt_000920 := {
	"vuln_id": "V-254064",
	"stig_id": "JUEX-RT-000920",
	"severity": "CAT I",
	"rule_title": "The Juniper PE router must be configured to have each Virtual Routing and Forwarding (VRF) instance bound to the appropriate physical or logical interfaces to maintain traffic separation between all MPLS L3VPNs.",
	"check_type": "machine",
	"status": status_r_juex_rt_000920,
	"detail": detail_r_juex_rt_000920,
}

# JUEX-RT-000930 | V-254065 | CAT I | machine
# reads: routing-instances.instance[].vrf-target
missing_r_juex_rt_000930 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "vrf_plan"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000930 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000930 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000930 if {
	count(missing_r_juex_rt_000930) == 0
	_full
	is_array(input.declared.router_roles)
	_ex_pe
	_ex_plan_covers
	every ri in _ex_rt_ris {
		_rt_rt_ok(ri)
	}
	_ex_pe
	count(groups_r_juex_rt_000930) == 0
}

default fna_r_juex_rt_000930 := false

fna_r_juex_rt_000930 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _ex_pe
	count(groups_r_juex_rt_000930) == 0
}

status_r_juex_rt_000930 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000930

else := "Not_a_Finding" if r_juex_rt_000930

else := "Open"

detail_r_juex_rt_000930 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000930", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000930: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juex_rt_000930

else := "JUEX-RT-000930: Not_a_Finding" if r_juex_rt_000930

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000930", concat(", ", missing_r_juex_rt_000930)]) if count(missing_r_juex_rt_000930) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000930", concat(", ", sort([g | some g in groups_r_juex_rt_000930]))]) if count(groups_r_juex_rt_000930) > 0

else := "JUEX-RT-000930: check failed — every VPN instance's vrf-target (community, or import and export) must equal its declared route_target"

finding_r_juex_rt_000930 := {
	"vuln_id": "V-254065",
	"stig_id": "JUEX-RT-000930",
	"severity": "CAT I",
	"rule_title": "The Juniper PE router must be configured to have each Virtual Routing and Forwarding (VRF) instance with the appropriate Route Target (RT).",
	"check_type": "machine",
	"status": status_r_juex_rt_000930,
	"detail": detail_r_juex_rt_000930,
}

# JUEX-RT-000940 | V-254066 | CAT II | machine
# reads: routing-instances.instance[].route-distinguisher
missing_r_juex_rt_000940 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "vrf_plan"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000940 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000940 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000940 if {
	count(missing_r_juex_rt_000940) == 0
	_full
	is_array(input.declared.router_roles)
	_ex_pe
	_ex_plan_covers
	every ri in _ex_rt_ris {
		_rt_rd_ok(ri)
	}
	_ex_pe
	count(groups_r_juex_rt_000940) == 0
}

default fna_r_juex_rt_000940 := false

fna_r_juex_rt_000940 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _ex_pe
	count(groups_r_juex_rt_000940) == 0
}

status_r_juex_rt_000940 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000940

else := "Not_a_Finding" if r_juex_rt_000940

else := "Open"

detail_r_juex_rt_000940 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000940", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000940: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juex_rt_000940

else := "JUEX-RT-000940: Not_a_Finding" if r_juex_rt_000940

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000940", concat(", ", missing_r_juex_rt_000940)]) if count(missing_r_juex_rt_000940) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000940", concat(", ", sort([g | some g in groups_r_juex_rt_000940]))]) if count(groups_r_juex_rt_000940) > 0

else := "JUEX-RT-000940: check failed — every VPN instance's route-distinguisher must equal its declared route_distinguisher"

finding_r_juex_rt_000940 := {
	"vuln_id": "V-254066",
	"stig_id": "JUEX-RT-000940",
	"severity": "CAT II",
	"rule_title": "The Juniper PE router must be configured to have each VRF with the appropriate Route Distinguisher (RD).",
	"check_type": "machine",
	"status": status_r_juex_rt_000940,
	"detail": detail_r_juex_rt_000940,
}

# JUEX-RT-000950 | V-254067 | CAT I | machine
# reads: protocols.l2circuit, declared.l2circuit_plan
missing_r_juex_rt_000950 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "router_roles"], ["declared", "l2circuit_plan"]]; not _collected(p)]

default r_juex_rt_000950 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000950 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000950 if {
	count(missing_r_juex_rt_000950) == 0
	_full
	is_array(input.declared.router_roles)
	_ex_pe
	_rt_l2c_plan
	_rt_vc_ok
	_ex_vc_unique
	_ex_pe
	count(groups_r_juex_rt_000950) == 0
}

default fna_r_juex_rt_000950 := false

fna_r_juex_rt_000950 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _ex_pe
	count(groups_r_juex_rt_000950) == 0
}

status_r_juex_rt_000950 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000950

else := "Not_a_Finding" if r_juex_rt_000950

else := "Open"

detail_r_juex_rt_000950 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000950", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000950: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juex_rt_000950

else := "JUEX-RT-000950: Not_a_Finding" if r_juex_rt_000950

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000950", concat(", ", missing_r_juex_rt_000950)]) if count(missing_r_juex_rt_000950) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000950", concat(", ", sort([g | some g in groups_r_juex_rt_000950]))]) if count(groups_r_juex_rt_000950) > 0

else := "JUEX-RT-000950: check failed — every l2circuit interface must match declared.l2circuit_plan (neighbor, VC ID), every planned circuit be configured and no VC ID repeat for a neighbor"

finding_r_juex_rt_000950 := {
	"vuln_id": "V-254067",
	"stig_id": "JUEX-RT-000950",
	"severity": "CAT I",
	"rule_title": "The Juniper PE router providing MPLS Virtual Private Wire Service (VPWS) must be configured to have the appropriate virtual circuit identification (VC ID) for each attachment circuit.",
	"check_type": "machine",
	"status": status_r_juex_rt_000950,
	"detail": detail_r_juex_rt_000950,
}

# JUEX-RT-000960 | V-254068 | CAT I | machine
# reads: routing-instances vpls vpls-id, interface
missing_r_juex_rt_000960 := [concat(".", p) | some p in [["config"], ["declared", "router_roles"], ["declared", "vrf_plan"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000960 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000960 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000960 if {
	count(missing_r_juex_rt_000960) == 0
	_full
	is_array(input.declared.router_roles)
	_ex_pe
	_ex_plan_covers
	every ri in _ex_vpls_ris {
		_ex_vpls_ok(ri)
	}
	_ex_pe
	count(groups_r_juex_rt_000960) == 0
}

default fna_r_juex_rt_000960 := false

fna_r_juex_rt_000960 if {
	_na_evidence
	is_array(input.declared.router_roles)
	_rt_roots_ok
	_rt_l2c_typed
	not _ex_pe
	count(groups_r_juex_rt_000960) == 0
}

status_r_juex_rt_000960 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000960

else := "Not_a_Finding" if r_juex_rt_000960

else := "Open"

detail_r_juex_rt_000960 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000960", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000960: Not_Applicable — PE role (declared pe, VPN instances or l2circuit) not configured: requirement not applicable" if fna_r_juex_rt_000960

else := "JUEX-RT-000960: Not_a_Finding" if r_juex_rt_000960

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000960", concat(", ", missing_r_juex_rt_000960)]) if count(missing_r_juex_rt_000960) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000960", concat(", ", sort([g | some g in groups_r_juex_rt_000960]))]) if count(groups_r_juex_rt_000960) > 0

else := "JUEX-RT-000960: check failed — every VPLS instance's vpls-id and attachment interfaces must equal the declared plan"

finding_r_juex_rt_000960 := {
	"vuln_id": "V-254068",
	"stig_id": "JUEX-RT-000960",
	"severity": "CAT I",
	"rule_title": "The Juniper PE router providing Virtual Private LAN Services (VPLS) must be configured to have all attachment circuits defined to the virtual forwarding instance (VFI) with the globally unique VPN ID assigned for each customer VLAN.",
	"check_type": "machine",
	"status": status_r_juex_rt_000960,
	"detail": detail_r_juex_rt_000960,
}

# JUEX-RT-000970 | V-254069 | CAT III | machine
# reads: routing-instances protocols vpls mesh-group
missing_r_juex_rt_000970 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000970 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000970 := _hidden_in_groups({"routing-instances/instance"})

r_juex_rt_000970 if {
	count(missing_r_juex_rt_000970) == 0
	_full
	_ex_no_local_switching
	count(groups_r_juex_rt_000970) == 0
}

r_juex_rt_000970 if {
	count(missing_r_juex_rt_000970) == 0
	_full
	input.attest.vpls_local_switching_required == true
}

status_r_juex_rt_000970 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_000970

else := "Open"

detail_r_juex_rt_000970 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000970", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000970: Not_a_Finding" if r_juex_rt_000970

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000970", concat(", ", missing_r_juex_rt_000970)]) if count(missing_r_juex_rt_000970) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000970", concat(", ", sort([g | some g in groups_r_juex_rt_000970]))]) if count(groups_r_juex_rt_000970) > 0

else := "JUEX-RT-000970: check failed — no VPLS mesh-group may set local-switching unless attested required (H-VPLS)"

finding_r_juex_rt_000970 := {
	"vuln_id": "V-254069",
	"stig_id": "JUEX-RT-000970",
	"severity": "CAT III",
	"rule_title": "The Juniper PE router must be configured to enforce the split-horizon rule for all pseudowires within a Virtual Private LAN Services (VPLS) bridge domain.",
	"check_type": "machine",
	"status": status_r_juex_rt_000970,
	"detail": detail_r_juex_rt_000970,
}

# JUEX-RT-000980 | V-254070 | CAT III | machine
# reads: protocols.msdp local-address, lo0 addresses
missing_r_juex_rt_000980 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_000980 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000980 := _hidden_in_groups({"interfaces/interface", "protocols", "routing-instances/instance"})

r_juex_rt_000980 if {
	count(missing_r_juex_rt_000980) == 0
	_full
	every x in _rt_msdp_peers {
		_rt_str(_rt_eff(x, "local-address")) in _ex_lo_addrs
	}
	count(_rt_msdp_peers) > 0
	count(groups_r_juex_rt_000980) == 0
}

default fna_r_juex_rt_000980 := false

fna_r_juex_rt_000980 if {
	_na_evidence
	_rt_roots_ok
	_rt_msdp_typed
	count(_rt_msdp_peers) == 0
	count(groups_r_juex_rt_000980) == 0
}

status_r_juex_rt_000980 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_rt_000980

else := "Not_a_Finding" if r_juex_rt_000980

else := "Open"

detail_r_juex_rt_000980 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000980", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000980: Not_Applicable — MSDP peer not configured: requirement not applicable" if fna_r_juex_rt_000980

else := "JUEX-RT-000980: Not_a_Finding" if r_juex_rt_000980

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000980", concat(", ", missing_r_juex_rt_000980)]) if count(missing_r_juex_rt_000980) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000980", concat(", ", sort([g | some g in groups_r_juex_rt_000980]))]) if count(groups_r_juex_rt_000980) > 0

else := "JUEX-RT-000980: check failed — every MSDP peer's effective local-address (peer, group or msdp) must be a lo0 address"

finding_r_juex_rt_000980 := {
	"vuln_id": "V-254070",
	"stig_id": "JUEX-RT-000980",
	"severity": "CAT III",
	"rule_title": "The Juniper Multicast Source Discovery Protocol (MSDP) router must be configured to use its loopback address as the source address when originating MSDP traffic.",
	"check_type": "machine",
	"status": status_r_juex_rt_000980,
	"detail": detail_r_juex_rt_000980,
}

# JUEX-RT-000990 | V-254071 | CAT III | machine
# reads: protocols.router-advertisement.interface[].current-hop-limit
missing_r_juex_rt_000990 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juex_rt_000990 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_000990 := _hidden_in_groups({"protocols", "routing-instances/instance"})

r_juex_rt_000990 if {
	count(missing_r_juex_rt_000990) == 0
	_full
	every e in _ex_ra_ifs {
		_ex_hop_ok(e)
	}
	_rt_uses("router-advertisement")
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_000990) == 0
}

default na_r_juex_rt_000990 := false

na_r_juex_rt_000990 if {
	_full
	_collected(["config"])
	_rt_backbone
}

default fna_r_juex_rt_000990 := false

fna_r_juex_rt_000990 if {
	_na_evidence
	_rt_roots_ok
	_rt_proto_typed("router-advertisement")
	not _rt_uses("router-advertisement")
	count(groups_r_juex_rt_000990) == 0
}

status_r_juex_rt_000990 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_000990

else := "Not_Applicable" if fna_r_juex_rt_000990

else := "Not_a_Finding" if r_juex_rt_000990

else := "Open"

detail_r_juex_rt_000990 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-000990", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-000990: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_000990

else := "JUEX-RT-000990: Not_Applicable — IPv6 router advertisement not configured: requirement not applicable" if fna_r_juex_rt_000990

else := "JUEX-RT-000990: Not_a_Finding" if r_juex_rt_000990

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-000990", concat(", ", missing_r_juex_rt_000990)]) if count(missing_r_juex_rt_000990) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-000990", concat(", ", sort([g | some g in groups_r_juex_rt_000990]))]) if count(groups_r_juex_rt_000990) > 0

else := "JUEX-RT-000990: check failed — every router-advertisement interface's current-hop-limit must be 32..255 (absent means the Junos default 64)"

finding_r_juex_rt_000990 := {
	"vuln_id": "V-254071",
	"stig_id": "JUEX-RT-000990",
	"severity": "CAT III",
	"rule_title": "The Juniper router must be configured to advertise a hop limit of at least 32 in Router Advertisement messages for IPv6 stateless auto-configuration deployments.",
	"check_type": "machine",
	"status": status_r_juex_rt_000990,
	"detail": detail_r_juex_rt_000990,
}

# JUEX-RT-001000 | V-254072 | CAT II | machine
# reads: interfaces ... family inet6 address
missing_r_juex_rt_001000 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_rt_001000 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_001000 := _hidden_in_groups({"interfaces/interface"})

r_juex_rt_001000 if {
	count(missing_r_juex_rt_001000) == 0
	_full
	_rt_no_site_local
	count(groups_r_juex_rt_001000) == 0
}

status_r_juex_rt_001000 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_001000

else := "Open"

detail_r_juex_rt_001000 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-001000", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-001000: Not_a_Finding" if r_juex_rt_001000

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-001000", concat(", ", missing_r_juex_rt_001000)]) if count(missing_r_juex_rt_001000) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-001000", concat(", ", sort([g | some g in groups_r_juex_rt_001000]))]) if count(groups_r_juex_rt_001000) > 0

else := "JUEX-RT-001000: check failed — no interface may have an inet6 address in FEC0::/10"

finding_r_juex_rt_001000 := {
	"vuln_id": "V-254072",
	"stig_id": "JUEX-RT-001000",
	"severity": "CAT II",
	"rule_title": "The Juniper router must not be configured to use IPv6 Site Local Unicast addresses.",
	"check_type": "machine",
	"status": status_r_juex_rt_001000,
	"detail": detail_r_juex_rt_001000,
}

# JUEX-RT-001010 | V-254073 | CAT II | machine
# reads: protocols.router-advertisement.interface[]
missing_r_juex_rt_001010 := [concat(".", p) | some p in [["config"], ["collection_status", "config"], ["declared", "external_interfaces"], ["declared", "dodin_backbone"]]; not _collected(p)]

default r_juex_rt_001010 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_juex_rt_001010 := _hidden_in_groups({"interfaces/interface", "protocols", "routing-instances/instance"})

r_juex_rt_001010 if {
	count(missing_r_juex_rt_001010) == 0
	_full
	count(_rt_decl_list("external_interfaces")) > 0
	every n in _rt_decl_list("external_interfaces") {
		_rt_unit(n)
		not _rt_ra_on(n)
	}
	is_boolean(input.declared.dodin_backbone)
	count(groups_r_juex_rt_001010) == 0
}

default na_r_juex_rt_001010 := false

na_r_juex_rt_001010 if {
	_full
	_collected(["config"])
	_rt_backbone
}

status_r_juex_rt_001010 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_rt_001010

else := "Not_a_Finding" if r_juex_rt_001010

else := "Open"

detail_r_juex_rt_001010 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-001010", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-001010: Not_Applicable — declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)" if na_r_juex_rt_001010

else := "JUEX-RT-001010: Not_a_Finding" if r_juex_rt_001010

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-001010", concat(", ", missing_r_juex_rt_001010)]) if count(missing_r_juex_rt_001010) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUEX-RT-001010", concat(", ", sort([g | some g in groups_r_juex_rt_001010]))]) if count(groups_r_juex_rt_001010) > 0

else := "JUEX-RT-001010: check failed — no declared external interface may be listed under protocols router-advertisement (and each must be configured)"

finding_r_juex_rt_001010 := {
	"vuln_id": "V-254073",
	"stig_id": "JUEX-RT-001010",
	"severity": "CAT II",
	"rule_title": "The Juniper perimeter router must be configured to suppress Router Advertisements on all external IPv6-enabled interfaces.",
	"check_type": "machine",
	"status": status_r_juex_rt_001010,
	"detail": detail_r_juex_rt_001010,
}

# JUEX-RT-001020 | V-254074 | CAT II | attestation
missing_r_juex_rt_001020 := []

default r_juex_rt_001020 := false

r_juex_rt_001020 if {
	count(missing_r_juex_rt_001020) == 0
	input.attest.dod_security_guidance_applied == true
}

status_r_juex_rt_001020 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_rt_001020

else := "Open"

detail_r_juex_rt_001020 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-RT-001020", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-RT-001020: Not_a_Finding" if r_juex_rt_001020

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-RT-001020", concat(", ", missing_r_juex_rt_001020)]) if count(missing_r_juex_rt_001020) > 0

else := "JUEX-RT-001020: not attested — input.attest.dod_security_guidance_applied must be true (the configuration follows the applicable DoD guidance: STIGs, NSA configuration guides, CTOs and DTMs)"

finding_r_juex_rt_001020 := {
	"vuln_id": "V-254074",
	"stig_id": "JUEX-RT-001020",
	"severity": "CAT II",
	"rule_title": "The Juniper router must be configured in accordance with the security configuration settings based on DoD security configuration or implementation guidance, including STIGs, NSA configuration guides, CTOs, and DTMs.",
	"check_type": "attestation",
	"status": status_r_juex_rt_001020,
	"detail": detail_r_juex_rt_001020,
}

findings := [
	finding_r_juex_rt_000010,
	finding_r_juex_rt_000020,
	finding_r_juex_rt_000030,
	finding_r_juex_rt_000040,
	finding_r_juex_rt_000050,
	finding_r_juex_rt_000060,
	finding_r_juex_rt_000070,
	finding_r_juex_rt_000080,
	finding_r_juex_rt_000090,
	finding_r_juex_rt_000100,
	finding_r_juex_rt_000110,
	finding_r_juex_rt_000120,
	finding_r_juex_rt_000130,
	finding_r_juex_rt_000140,
	finding_r_juex_rt_000150,
	finding_r_juex_rt_000160,
	finding_r_juex_rt_000170,
	finding_r_juex_rt_000180,
	finding_r_juex_rt_000190,
	finding_r_juex_rt_000200,
	finding_r_juex_rt_000210,
	finding_r_juex_rt_000220,
	finding_r_juex_rt_000230,
	finding_r_juex_rt_000240,
	finding_r_juex_rt_000250,
	finding_r_juex_rt_000260,
	finding_r_juex_rt_000270,
	finding_r_juex_rt_000280,
	finding_r_juex_rt_000290,
	finding_r_juex_rt_000300,
	finding_r_juex_rt_000310,
	finding_r_juex_rt_000320,
	finding_r_juex_rt_000330,
	finding_r_juex_rt_000340,
	finding_r_juex_rt_000350,
	finding_r_juex_rt_000360,
	finding_r_juex_rt_000370,
	finding_r_juex_rt_000380,
	finding_r_juex_rt_000390,
	finding_r_juex_rt_000400,
	finding_r_juex_rt_000410,
	finding_r_juex_rt_000420,
	finding_r_juex_rt_000430,
	finding_r_juex_rt_000440,
	finding_r_juex_rt_000450,
	finding_r_juex_rt_000460,
	finding_r_juex_rt_000470,
	finding_r_juex_rt_000480,
	finding_r_juex_rt_000490,
	finding_r_juex_rt_000500,
	finding_r_juex_rt_000510,
	finding_r_juex_rt_000520,
	finding_r_juex_rt_000530,
	finding_r_juex_rt_000540,
	finding_r_juex_rt_000550,
	finding_r_juex_rt_000560,
	finding_r_juex_rt_000570,
	finding_r_juex_rt_000580,
	finding_r_juex_rt_000590,
	finding_r_juex_rt_000600,
	finding_r_juex_rt_000610,
	finding_r_juex_rt_000620,
	finding_r_juex_rt_000630,
	finding_r_juex_rt_000640,
	finding_r_juex_rt_000650,
	finding_r_juex_rt_000660,
	finding_r_juex_rt_000670,
	finding_r_juex_rt_000680,
	finding_r_juex_rt_000690,
	finding_r_juex_rt_000700,
	finding_r_juex_rt_000710,
	finding_r_juex_rt_000720,
	finding_r_juex_rt_000730,
	finding_r_juex_rt_000740,
	finding_r_juex_rt_000750,
	finding_r_juex_rt_000760,
	finding_r_juex_rt_000770,
	finding_r_juex_rt_000780,
	finding_r_juex_rt_000790,
	finding_r_juex_rt_000800,
	finding_r_juex_rt_000810,
	finding_r_juex_rt_000820,
	finding_r_juex_rt_000830,
	finding_r_juex_rt_000840,
	finding_r_juex_rt_000850,
	finding_r_juex_rt_000860,
	finding_r_juex_rt_000870,
	finding_r_juex_rt_000880,
	finding_r_juex_rt_000890,
	finding_r_juex_rt_000900,
	finding_r_juex_rt_000910,
	finding_r_juex_rt_000920,
	finding_r_juex_rt_000930,
	finding_r_juex_rt_000940,
	finding_r_juex_rt_000950,
	finding_r_juex_rt_000960,
	finding_r_juex_rt_000970,
	finding_r_juex_rt_000980,
	finding_r_juex_rt_000990,
	finding_r_juex_rt_001000,
	finding_r_juex_rt_001010,
	finding_r_juex_rt_001020,
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
