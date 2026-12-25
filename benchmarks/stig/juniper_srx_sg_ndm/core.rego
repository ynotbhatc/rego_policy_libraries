# METADATA
# title: "DISA STIG — Juniper SRX Services Gateway NDM Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_juniper_srx_sg_ndm
#   source: disa
#   domains: [network]
#   coverage:
#     checks: 68
#     cited: 68
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.juniper_srx_sg_ndm.core

# DISA STIG — Juniper SRX Services Gateway NDM Security Technical Implementation Guide
# V3R3 | Release: 3 Benchmark Date: 30 Jan 2025
# 68 rules — every rule in the catalog (8 CAT I): 58 machine-checked,
# 4 machine-checked plus an attestation, 6 attestation-only (DISA's check is a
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
#   SRX NDM declared facts: triggered_logout_required (bool), ssh_connection_limit (number),
#   service_redundancy_required (bool), management_interfaces
# FEATURE-ABSENT NOT_APPLICABLE (the library's reading; DISA's text for these rules states no N/A
# clause for the absent feature, though some carry DISA's DoDIN-backbone clause, which still decides
# first): a control is not evidenced by the absence of the feature it governs, so where the
# feature, protocol or role is absent the rule is Not_Applicable, not Not_a_Finding. This needs a
# whole-tree fetch (collection_status.config == "ok") of a real Junos tree and, where scope is
# declared, a present, correctly typed declaration; otherwise the rule stays Open. Rules:
#   JUSX-DM-000146 (SNMP), JUSX-DM-000149 (SNMP)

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
	"chassis": {"empty object", "flag", "object"},
	"chassis/cluster/0": {"number", "object", "string"},
	"chassis/cluster": {"empty object", "flag", "object", "true"},
	"firewall": {"empty object", "flag", "object"},
	"firewall/family": {"empty object", "flag", "object"},
	"firewall/family/inet": {"empty object", "flag", "object"},
	"firewall/family/inet/filter": {"empty array", "array"},
	"firewall/family/inet/filter/0": {"object"},
	"firewall/family/inet/filter/0/name": {"number", "string"},
	"firewall/family/inet6": {"empty object", "flag", "object"},
	"firewall/family/inet6/filter": {"empty array", "array"},
	"firewall/family/inet6/filter/0": {"object"},
	"firewall/family/inet6/filter/0/name": {"number", "string"},
	"firewall/filter": {"empty array", "array"},
	"firewall/filter/0": {"object"},
	"firewall/filter/0/name": {"number", "string"},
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
	"interfaces/interface/0/unit/0/family/inet6": {"empty object", "flag", "object"},
	"interfaces/interface/0/unit/0/family/inet6/filter": {"empty object", "flag", "object"},
	"interfaces/interface/0/unit/0/family/inet6/filter/input": {"empty object", "flag", "object", "string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/input/filter-name": {"string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/input-list": {"empty array", "array", "string"},
	"interfaces/interface/0/unit/0/family/inet6/filter/input-list/0": {"string"},
	"security": {"empty object", "flag", "object"},
	"security/zones": {"empty object", "flag", "object"},
	"security/zones/functional-zone": {"empty object", "flag", "object"},
	"security/zones/functional-zone/management": {"empty object", "flag", "object"},
	"security/zones/functional-zone/management/host-inbound-traffic": {"empty object", "flag", "object"},
	"security/zones/functional-zone/management/host-inbound-traffic/system-services": {"empty array", "array"},
	"security/zones/functional-zone/management/host-inbound-traffic/system-services/0": {"object"},
	"security/zones/functional-zone/management/host-inbound-traffic/system-services/0/name": {"number", "string"},
	"security/zones/functional-zone/management/interfaces": {"empty array", "array"},
	"security/zones/functional-zone/management/interfaces/0": {"object"},
	"security/zones/functional-zone/management/interfaces/0/name": {"number", "string"},
	"security/zones/functional-zone/management/interfaces/0/host-inbound-traffic": {"empty object", "flag", "object"},
	"security/zones/functional-zone/management/interfaces/0/host-inbound-traffic/system-services": {"empty array", "array"},
	"security/zones/functional-zone/management/interfaces/0/host-inbound-traffic/system-services/0": {"object"},
	"security/zones/functional-zone/management/interfaces/0/host-inbound-traffic/system-services/0/name": {"number", "string"},
	"security/zones/security-zone": {"empty array", "array"},
	"security/zones/security-zone/0": {"object"},
	"security/zones/security-zone/0/name": {"number", "string"},
	"security/zones/security-zone/0/host-inbound-traffic": {"empty object", "flag", "object"},
	"security/zones/security-zone/0/host-inbound-traffic/system-services": {"empty array", "array"},
	"security/zones/security-zone/0/host-inbound-traffic/system-services/0": {"object"},
	"security/zones/security-zone/0/host-inbound-traffic/system-services/0/name": {"number", "string"},
	"security/zones/security-zone/0/interfaces": {"empty array", "array"},
	"security/zones/security-zone/0/interfaces/0": {"object"},
	"security/zones/security-zone/0/interfaces/0/name": {"number", "string"},
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic": {"empty object", "flag", "object"},
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic/system-services": {"empty array", "array"},
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic/system-services/0": {"object"},
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic/system-services/0/name": {"number", "string"},
	"snmp": {"empty object", "flag", "object"},
	"snmp/community": {"empty array", "array"},
	"snmp/community/0": {"object"},
	"snmp/community/0/name": {"number", "string"},
	"snmp/trap-group": {"empty array", "array"},
	"snmp/trap-group/0": {"object"},
	"snmp/trap-group/0/name": {"number", "string"},
	"snmp/trap-group/0/categories": {"empty object", "flag", "object"},
	"snmp/trap-group/0/categories/chassis": {"empty object", "flag", "true"},
	"snmp/v3": {"empty object", "flag", "object"},
	"snmp/v3/notify-filter": {"empty array", "array"},
	"snmp/v3/notify-filter/0": {"object"},
	"snmp/v3/notify-filter/0/name": {"number", "string"},
	"snmp/v3/notify-filter/0/oid": {"empty array", "array"},
	"snmp/v3/notify-filter/0/oid/0": {"object"},
	"snmp/v3/notify-filter/0/oid/0/include": {"empty object", "flag", "true"},
	"snmp/v3/notify-filter/0/oid/0/name": {"number", "string"},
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
	"system/authentication-order": {"empty array", "array", "string"},
	"system/authentication-order/0": {"string"},
	"system/internet-options": {"empty object", "flag", "object"},
	"system/internet-options/icmpv4-rate-limit": {"empty object", "flag", "object"},
	"system/internet-options/icmpv4-rate-limit/packet-rate": {"number", "string"},
	"system/internet-options/icmpv6-rate-limit": {"empty object", "flag", "object"},
	"system/internet-options/icmpv6-rate-limit/packet-rate": {"number", "string"},
	"system/internet-options/no-ipip-path-mtu-discovery": {"empty object", "flag", "true"},
	"system/internet-options/no-ipv6-path-mtu-discovery": {"empty object", "flag", "true"},
	"system/internet-options/no-source-quench": {"empty object", "flag", "true"},
	"system/internet-options/no-tcp-reset": {"empty object", "flag", "object", "string"},
	"system/internet-options/no-tcp-reset/drop-all-tcp": {"empty object", "flag", "object", "true"},
	"system/internet-options/tcp-drop-synfin-set": {"empty object", "flag", "true"},
	"system/login": {"empty object", "flag", "object"},
	"system/login/class": {"empty array", "array"},
	"system/login/class/0": {"object"},
	"system/login/class/0/deny-commands": {"string"},
	"system/login/class/0/idle-timeout": {"number", "string"},
	"system/login/class/0/name": {"number", "string"},
	"system/login/class/0/permissions": {"empty array", "array"},
	"system/login/class/0/permissions/0": {"string"},
	"system/login/message": {"string"},
	"system/login/password": {"empty object", "flag", "object"},
	"system/login/password/change-type": {"string"},
	"system/login/password/format": {"string"},
	"system/login/password/minimum-length": {"number", "string"},
	"system/login/password/minimum-lower-cases": {"number", "string"},
	"system/login/password/minimum-numerics": {"number", "string"},
	"system/login/password/minimum-punctuations": {"number", "string"},
	"system/login/password/minimum-upper-cases": {"number", "string"},
	"system/login/retry-options": {"empty object", "flag", "object"},
	"system/login/retry-options/tries-before-disconnect": {"number", "string"},
	"system/login/user": {"empty array", "array"},
	"system/login/user/0": {"object"},
	"system/login/user/0/authentication/0": {"number", "object", "string"},
	"system/login/user/0/authentication": {"empty object", "flag", "object", "true"},
	"system/login/user/0/class": {"string"},
	"system/login/user/0/name": {"number", "string"},
	"system/max-configuration-rollbacks": {"number", "string"},
	"system/no-ping-record-route": {"empty object", "flag", "true"},
	"system/no-ping-time-stamp": {"empty object", "flag", "true"},
	"system/no-redirects": {"empty object", "flag", "true"},
	"system/ntp": {"empty object", "flag", "object"},
	"system/ntp/server": {"empty array", "array"},
	"system/ntp/server/0": {"object"},
	"system/ntp/server/0/name": {"number", "string"},
	"system/radius-server": {"empty array", "array"},
	"system/radius-server/0": {"object"},
	"system/radius-server/0/name": {"number", "string"},
	"system/services": {"empty object", "flag", "object"},
	"system/services/ftp/0": {"number", "object", "string"},
	"system/services/ftp": {"empty object", "flag", "object", "true"},
	"system/services/ssh": {"empty object", "flag", "object"},
	"system/services/ssh/ciphers": {"empty array", "array", "string"},
	"system/services/ssh/ciphers/0": {"string"},
	"system/services/ssh/client-alive-count-max": {"number", "string"},
	"system/services/ssh/client-alive-interval": {"number", "string"},
	"system/services/ssh/connection-limit": {"number", "string"},
	"system/services/ssh/key-exchange": {"empty array", "array", "string"},
	"system/services/ssh/key-exchange/0": {"string"},
	"system/services/ssh/macs": {"empty array", "array", "string"},
	"system/services/ssh/macs/0": {"string"},
	"system/services/ssh/no-tcp-forwarding": {"empty object", "flag", "true"},
	"system/services/ssh/protocol-version": {"empty array", "array", "string"},
	"system/services/ssh/protocol-version/0": {"string"},
	"system/services/ssh/root-login": {"string"},
	"system/services/telnet/0": {"number", "object", "string"},
	"system/services/telnet": {"empty object", "flag", "object", "true"},
	"system/services/web-management/0": {"number", "object", "string"},
	"system/services/web-management": {"empty object", "flag", "object", "true"},
	"system/syslog": {"empty object", "flag", "object"},
	"system/syslog/archive": {"empty object", "flag", "object"},
	"system/syslog/archive/size": {"number", "string"},
	"system/syslog/console": {"empty array", "array", "object"},
	"system/syslog/console/0": {"object"},
	"system/syslog/console/0/alert": {"empty object", "flag", "true"},
	"system/syslog/console/0/any": {"empty object", "flag", "true"},
	"system/syslog/console/0/critical": {"empty object", "flag", "true"},
	"system/syslog/console/0/emergency": {"empty object", "flag", "true"},
	"system/syslog/console/0/error": {"empty object", "flag", "true"},
	"system/syslog/console/0/info": {"empty object", "flag", "true"},
	"system/syslog/console/0/name": {"number", "string"},
	"system/syslog/console/0/notice": {"empty object", "flag", "true"},
	"system/syslog/console/0/warning": {"empty object", "flag", "true"},
	"system/syslog/console/contents": {"empty array", "array"},
	"system/syslog/console/contents/0": {"object"},
	"system/syslog/console/contents/0/alert": {"empty object", "flag", "object", "true"},
	"system/syslog/console/contents/0/any": {"empty object", "flag", "object", "true"},
	"system/syslog/console/contents/0/critical": {"empty object", "flag", "object", "true"},
	"system/syslog/console/contents/0/emergency": {"empty object", "flag", "object", "true"},
	"system/syslog/console/contents/0/error": {"empty object", "flag", "object", "true"},
	"system/syslog/console/contents/0/info": {"empty object", "flag", "object", "true"},
	"system/syslog/console/contents/0/name": {"number", "string"},
	"system/syslog/console/contents/0/notice": {"empty object", "flag", "object", "true"},
	"system/syslog/console/contents/0/warning": {"empty object", "flag", "object", "true"},
	"system/syslog/file": {"empty array", "array"},
	"system/syslog/file/0": {"object"},
	"system/syslog/file/0/name": {"number", "string"},
	"system/syslog/file/0/archive": {"empty object", "flag", "object"},
	"system/syslog/file/0/archive/size": {"number", "string"},
	"system/syslog/file/0/contents": {"empty array", "array"},
	"system/syslog/file/0/contents/0": {"object"},
	"system/syslog/file/0/contents/0/alert": {"empty object", "flag", "true"},
	"system/syslog/file/0/contents/0/any": {"empty object", "flag", "true"},
	"system/syslog/file/0/contents/0/critical": {"empty object", "flag", "true"},
	"system/syslog/file/0/contents/0/emergency": {"empty object", "flag", "true"},
	"system/syslog/file/0/contents/0/error": {"empty object", "flag", "true"},
	"system/syslog/file/0/contents/0/info": {"empty object", "flag", "true"},
	"system/syslog/file/0/contents/0/name": {"number", "string"},
	"system/syslog/file/0/contents/0/notice": {"empty object", "flag", "true"},
	"system/syslog/file/0/contents/0/warning": {"empty object", "flag", "true"},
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
	"system/syslog/user": {"empty array", "array"},
	"system/syslog/user/0": {"object"},
	"system/syslog/user/0/contents": {"empty array", "array"},
	"system/syslog/user/0/contents/0": {"object"},
	"system/syslog/user/0/contents/0/alert": {"empty object", "flag", "true"},
	"system/syslog/user/0/contents/0/any": {"empty object", "flag", "true"},
	"system/syslog/user/0/contents/0/critical": {"empty object", "flag", "true"},
	"system/syslog/user/0/contents/0/emergency": {"empty object", "flag", "true"},
	"system/syslog/user/0/contents/0/error": {"empty object", "flag", "true"},
	"system/syslog/user/0/contents/0/info": {"empty object", "flag", "true"},
	"system/syslog/user/0/contents/0/name": {"number", "string"},
	"system/syslog/user/0/contents/0/notice": {"empty object", "flag", "true"},
	"system/syslog/user/0/contents/0/warning": {"empty object", "flag", "true"},
	"system/syslog/user/0/name": {"number", "string"},
	"system/tacplus-server": {"empty array", "array"},
	"system/tacplus-server/0": {"object"},
	"system/tacplus-server/0/name": {"number", "string"},
	"system/time-zone": {"string"},
	"version": {"string"},
}

# entries that the rules find by an identifier: path -> the keys that can carry it
_entry_identifiers := {
	"firewall/family/inet/filter/0": ["name"],
	"firewall/family/inet6/filter/0": ["name"],
	"firewall/filter/0": ["name"],
	"interfaces/interface/0": ["name"],
	"security/zones/functional-zone/management/host-inbound-traffic/system-services/0": ["name"],
	"security/zones/functional-zone/management/interfaces/0/host-inbound-traffic/system-services/0": ["name"],
	"security/zones/security-zone/0/host-inbound-traffic/system-services/0": ["name"],
	"security/zones/security-zone/0/interfaces/0/host-inbound-traffic/system-services/0": ["name"],
	"snmp/v3/notify-filter/0/oid/0": ["name"],
	"system/login/class/0": ["name"],
	"system/login/user/0": ["name"],
	"system/syslog/console/0": ["name"],
	"system/syslog/console/contents/0": ["name"],
	"system/syslog/file/0/contents/0": ["name"],
	"system/syslog/host/0": ["name"],
	"system/syslog/host/0/contents/0": ["name"],
	"system/syslog/user/0": ["name"],
	"system/syslog/user/0/contents/0": ["name"],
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

_sev_rank := {"emergency": 0, "alert": 1, "critical": 2, "error": 3, "warning": 4, "notice": 5, "info": 6, "any": 7}

# destination d records facility fac (exactly, or "any") at a severity at least as verbose as <floor>
_logs_at(d, fac, floor) if {
	some c in _entries_in(d, ["contents"])
	_name(c) in {fac, "any"}
	some s in object.keys(_sev_rank)
	_on_in(c, [s])
	_sev_rank[s] >= _sev_rank[floor]
}

# facility any at severity any (every event)
_logs_any_any(d) if {
	some c in _entries_in(d, ["contents"])
	_name(c) == "any"
	_on_in(c, ["any"])
}

_host_logs(fac, floor) if {
	some h in _syslog_hosts
	_logs_at(h, fac, floor)
}

_file_logs(fac, floor) if {
	some f in _syslog_files
	_logs_at(f, fac, floor)
}

# the management console: syslog user * (every logged-in administrator) or the console destination
_console_dests := array.concat(
	[u | some u in _entries(["system", "syslog", "user"]); _name(u) == "*"],
	[c | c := _at(["system", "syslog", "console"]); is_object(c)],
)

_console_logs(fac, floor) if {
	some d in _console_dests
	_logs_at(d, fac, floor)
}

_console_logs(fac, floor) if {
	# console written as a bare facility list
	cl := _at(["system", "syslog", "console"])
	is_array(cl)
	_logs_at({"contents": cl}, fac, floor)
}

_users_on_defined_classes if {
	_has_statement(_at(["system", "login"]))
	every u in _users {
		_user_class_ok(u)
	}
}

_user_class_ok(u) if _str_in(u, ["class"]) in _class_names

_user_class_ok(u) if {
	_name(u) == "remote"
	_str_in(u, ["class"]) == "unauthorized"
}

# every class that could reach the shell (permissions all or shell) denies "start shell"
_shell_denied if {
	count(_classes) > 0
	every c in _classes {
		_class_no_shell(c)
	}
}

_class_no_shell(c) if {
	perms := object.get(c, "permissions", []) # a deactivated list still counts: the finding stays
	not "all" in perms
	not "shell" in perms
}

_class_no_shell(c) if regex.match(_str_in(c, ["deny-commands"]), "start shell")

_every_file_sized if {
	count(_syslog_files) > 0
	every f in _syslog_files {
		_file_sized(f)
	}
}

_file_sized(f) if _n_in(f, ["archive", "size"]) > 0

_file_sized(_) if _n(["system", "syslog", "archive", "size"]) > 0

_lo0_units := [u | some i in _ifaces; _name(i) == "lo0"; some u in _units(i)]

_lo0_dual_filtered if {
	count(_lo0_units) > 0
	every u in _lo0_units {
		some a in _in_filters(u, "inet")
		a in _fw_filters("inet")
		some b in _in_filters(u, "inet6")
		b in _fw_filters("inet6")
	}
}

# lo0 is absent as the configuration shows it (decision 9): a readable, non-empty interface list without lo0. A tree
# without an interface list (dropped, null or empty) does not show the loopback absent: it is Open.
_lo0_absent if {
	_na_evidence
	is_array(_at(["interfaces", "interface"]))
	count(_ifaces) > 0
	count([i | some i in _ifaces; _name(i) == "lo0"]) == 0
}

# host-inbound-traffic system-services anywhere in the zones (zone level and per interface) is ssh only
_zone_objs := array.concat(
	_entries(["security", "zones", "security-zone"]),
	[z | z := _at(["security", "zones", "functional-zone", "management"]); is_object(z)],
)

_zone_service_names := [_name(s) |
	some z in _zone_objs
	some holder in array.concat([z], _entries_in(z, ["interfaces"]))
	some s in _entries_in(holder, ["host-inbound-traffic", "system-services"])
]

_zone_services_ssh_only if {
	_zone_holders_typed(_zone_objs)
	every n in _zone_service_names {
		n == "ssh"
	}
}

_snmp_v3_sha256 if {
	_snmp_no_v1v2
	users := _entries(["snmp", "v3", "usm", "local-engine", "user"])
	count(users) > 0
	every u in users {
		some k in {"authentication-sha256", "authentication-sha384", "authentication-sha512"}
		_get(u, [k])
	}
}

_snmp_v3_aes if {
	_snmp_no_v1v2
	users := _entries(["snmp", "v3", "usm", "local-engine", "user"])
	count(users) > 0
	every u in users {
		_get(u, ["privacy-aes128"])
	}
}

_chassis_traps if {
	some f in _entries(["snmp", "v3", "notify-filter"])
	some o in _entries_in(f, ["oid"])
	_name(o) in {"jnxChassisTraps", ".1.3.6.1.4.1.2636.4.1", ".1"}
	_on_in(o, ["include"])
}

_chassis_traps if {
	some g in _entries(["snmp", "trap-group"])
	_on_in(g, ["categories", "chassis"])
}

# Junos release at least 12.1X46 (read from the configuration "version" leaf)
_ver_parts := p if {
	m := regex.find_all_string_submatch_n(`^([0-9]+)\.([0-9]+)(X([0-9]+))?`, _str(["version"]), 1)
	count(m) == 1
	p := m[0]
}

_ver_ok if to_number(_ver_parts[1]) > 12

_ver_ok if {
	to_number(_ver_parts[1]) == 12
	to_number(_ver_parts[2]) > 1
}

_ver_ok if {
	to_number(_ver_parts[1]) == 12
	to_number(_ver_parts[2]) == 1
	_ver_parts[4] != ""
	to_number(_ver_parts[4]) >= 46
}

# no-tcp-reset is the word drop-all-tcp or drop-tcp-with-syn-only in display json, an object in the simplified form
_no_tcp_reset_all if _str(["system", "internet-options", "no-tcp-reset"]) == "drop-all-tcp"

_no_tcp_reset_all if _on(["system", "internet-options", "no-tcp-reset", "drop-all-tcp"])

_dos_options if {
	every p in [
		["system", "no-redirects"], ["system", "no-ping-record-route"], ["system", "no-ping-time-stamp"],
		["system", "internet-options", "no-ipip-path-mtu-discovery"], ["system", "internet-options", "no-source-quench"],
		["system", "internet-options", "tcp-drop-synfin-set"], ["system", "internet-options", "no-ipv6-path-mtu-discovery"],
	] {
		_on(p)
	}
	_no_tcp_reset_all
	_n(["system", "internet-options", "icmpv4-rate-limit", "packet-rate"]) > 0
	_n(["system", "internet-options", "icmpv6-rate-limit", "packet-rate"]) > 0
}

_ssh_v2_only_or_default if not _at(["system", "services", "ssh", "protocol-version"])

_ssh_v2_only_or_default if _ssh_v2_only

_ssh_limit_ok(n) if n == 4

_ssh_limit_ok(n) if {
	is_number(n)
	n >= 1
	n == input.declared.ssh_connection_limit
}

# JUSX-DM-000001 | V-223180 | CAT III | machine
# reads: system.services.ssh.connection-limit
missing_r_jusx_dm_000001 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000001 := false

r_jusx_dm_000001 if {
	count(missing_r_jusx_dm_000001) == 0
	_n(["system", "services", "ssh", "connection-limit"]) >= 1
	_n(["system", "services", "ssh", "connection-limit"]) <= 10
}

status_r_jusx_dm_000001 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000001

else := "Open"

detail_r_jusx_dm_000001 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000001", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000001: Not_a_Finding" if r_jusx_dm_000001

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000001", concat(", ", missing_r_jusx_dm_000001)]) if count(missing_r_jusx_dm_000001) > 0

else := "JUSX-DM-000001: check failed — system services ssh connection-limit must be 10 or less"

finding_r_jusx_dm_000001 := {
	"vuln_id": "V-223180",
	"stig_id": "JUSX-DM-000001",
	"severity": "CAT III",
	"rule_title": "The Juniper SRX Services Gateway must limit the number of concurrent sessions to a maximum of 10 or less for remote access using SSH.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000001,
	"detail": detail_r_jusx_dm_000001,
}

# JUSX-DM-000007 | V-229014 | CAT II | attestation
missing_r_jusx_dm_000007 := [concat(".", p) | some p in [["declared", "triggered_logout_required"]]; not _collected(p)]

default r_jusx_dm_000007 := false

r_jusx_dm_000007 if {
	count(missing_r_jusx_dm_000007) == 0
	input.declared.triggered_logout_required == false
}

r_jusx_dm_000007 if {
	count(missing_r_jusx_dm_000007) == 0
	input.declared.triggered_logout_required == true
	input.attest.triggered_automated_logout_configured == true
}

status_r_jusx_dm_000007 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000007

else := "Open"

detail_r_jusx_dm_000007 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000007", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000007: Not_a_Finding" if r_jusx_dm_000007

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000007", concat(", ", missing_r_jusx_dm_000007)]) if count(missing_r_jusx_dm_000007) > 0

else := "JUSX-DM-000007: not attested — declared.triggered_logout_required false, or input.attest.triggered_automated_logout_configured true (the organization-defined triggered automated logout requirements are configured)"

finding_r_jusx_dm_000007 := {
	"vuln_id": "V-229014",
	"stig_id": "JUSX-DM-000007",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must automatically terminate a network administrator session after organization-defined conditions or trigger events requiring session disconnect.",
	"check_type": "attestation",
	"status": status_r_jusx_dm_000007,
	"detail": detail_r_jusx_dm_000007,
}

# JUSX-DM-000015 | V-223181 | CAT II | machine
# reads: system.syslog.host[].contents
missing_r_jusx_dm_000015 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000015 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000015 := _hidden_in_groups({"system/syslog/host"})

r_jusx_dm_000015 if {
	count(missing_r_jusx_dm_000015) == 0
	_full
	_host_logs("change-log", "info")
	count(groups_r_jusx_dm_000015) == 0
}

status_r_jusx_dm_000015 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000015

else := "Open"

detail_r_jusx_dm_000015 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000015", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000015: Not_a_Finding" if r_jusx_dm_000015

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000015", concat(", ", missing_r_jusx_dm_000015)]) if count(missing_r_jusx_dm_000015) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000015", concat(", ", sort([g | some g in groups_r_jusx_dm_000015]))]) if count(groups_r_jusx_dm_000015) > 0

else := "JUSX-DM-000015: check failed — an external syslog host must log facility change-log (or any) at severity info or any"

finding_r_jusx_dm_000015 := {
	"vuln_id": "V-223181",
	"stig_id": "JUSX-DM-000015",
	"severity": "CAT II",
	"rule_title": "For local accounts created on the device, the Juniper SRX Services Gateway must automatically generate log records for account creation events.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000015,
	"detail": detail_r_jusx_dm_000015,
}

# JUSX-DM-000016 | V-223182 | CAT II | machine
# reads: system.syslog.host[].contents
missing_r_jusx_dm_000016 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000016 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000016 := _hidden_in_groups({"system/syslog/host"})

r_jusx_dm_000016 if {
	count(missing_r_jusx_dm_000016) == 0
	_full
	_host_logs("change-log", "info")
	count(groups_r_jusx_dm_000016) == 0
}

status_r_jusx_dm_000016 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000016

else := "Open"

detail_r_jusx_dm_000016 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000016", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000016: Not_a_Finding" if r_jusx_dm_000016

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000016", concat(", ", missing_r_jusx_dm_000016)]) if count(missing_r_jusx_dm_000016) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000016", concat(", ", sort([g | some g in groups_r_jusx_dm_000016]))]) if count(groups_r_jusx_dm_000016) > 0

else := "JUSX-DM-000016: check failed — an external syslog host must log facility change-log (or any) at severity info or any"

finding_r_jusx_dm_000016 := {
	"vuln_id": "V-223182",
	"stig_id": "JUSX-DM-000016",
	"severity": "CAT II",
	"rule_title": "For local accounts created on the device, the Juniper SRX Services Gateway must automatically generate log records for account modification events.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000016,
	"detail": detail_r_jusx_dm_000016,
}

# JUSX-DM-000017 | V-223183 | CAT II | machine
# reads: system.syslog.host[].contents
missing_r_jusx_dm_000017 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000017 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000017 := _hidden_in_groups({"system/syslog/host"})

r_jusx_dm_000017 if {
	count(missing_r_jusx_dm_000017) == 0
	_full
	_host_logs("change-log", "info")
	count(groups_r_jusx_dm_000017) == 0
}

status_r_jusx_dm_000017 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000017

else := "Open"

detail_r_jusx_dm_000017 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000017", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000017: Not_a_Finding" if r_jusx_dm_000017

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000017", concat(", ", missing_r_jusx_dm_000017)]) if count(missing_r_jusx_dm_000017) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000017", concat(", ", sort([g | some g in groups_r_jusx_dm_000017]))]) if count(groups_r_jusx_dm_000017) > 0

else := "JUSX-DM-000017: check failed — an external syslog host must log facility change-log (or any) at severity info or any"

finding_r_jusx_dm_000017 := {
	"vuln_id": "V-223183",
	"stig_id": "JUSX-DM-000017",
	"severity": "CAT II",
	"rule_title": "For local accounts created on the device, the Juniper SRX Services Gateway must automatically generate log records for account disabling events.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000017,
	"detail": detail_r_jusx_dm_000017,
}

# JUSX-DM-000018 | V-223184 | CAT II | machine
# reads: system.syslog.host[].contents
missing_r_jusx_dm_000018 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000018 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000018 := _hidden_in_groups({"system/syslog/host"})

r_jusx_dm_000018 if {
	count(missing_r_jusx_dm_000018) == 0
	_full
	_host_logs("change-log", "info")
	count(groups_r_jusx_dm_000018) == 0
}

status_r_jusx_dm_000018 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000018

else := "Open"

detail_r_jusx_dm_000018 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000018", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000018: Not_a_Finding" if r_jusx_dm_000018

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000018", concat(", ", missing_r_jusx_dm_000018)]) if count(missing_r_jusx_dm_000018) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000018", concat(", ", sort([g | some g in groups_r_jusx_dm_000018]))]) if count(groups_r_jusx_dm_000018) > 0

else := "JUSX-DM-000018: check failed — an external syslog host must log facility change-log (or any) at severity info or any"

finding_r_jusx_dm_000018 := {
	"vuln_id": "V-223184",
	"stig_id": "JUSX-DM-000018",
	"severity": "CAT II",
	"rule_title": "For local accounts created on the device, the Juniper SRX Services Gateway must automatically generate log records for account removal events.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000018,
	"detail": detail_r_jusx_dm_000018,
}

# JUSX-DM-000019 | V-229015 | CAT II | machine
# reads: system.syslog.user[*]/console, host[], file[] contents
missing_r_jusx_dm_000019 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000019 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000019 := _hidden_in_groups({"system/syslog/console", "system/syslog/file", "system/syslog/host", "system/syslog/user"})

r_jusx_dm_000019 if {
	count(missing_r_jusx_dm_000019) == 0
	_full
	_console_logs("change-log", "info")
	_host_logs("change-log", "info")
	_file_logs("change-log", "info")
	count(groups_r_jusx_dm_000019) == 0
}

status_r_jusx_dm_000019 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000019

else := "Open"

detail_r_jusx_dm_000019 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000019", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000019: Not_a_Finding" if r_jusx_dm_000019

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000019", concat(", ", missing_r_jusx_dm_000019)]) if count(missing_r_jusx_dm_000019) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000019", concat(", ", sort([g | some g in groups_r_jusx_dm_000019]))]) if count(groups_r_jusx_dm_000019) > 0

else := "JUSX-DM-000019: check failed — account creation: change-log (or any) at info must go to the management console (syslog user * or console), an external syslog host and a local file"

finding_r_jusx_dm_000019 := {
	"vuln_id": "V-229015",
	"stig_id": "JUSX-DM-000019",
	"severity": "CAT II",
	"rule_title": "For local accounts, the Juniper SRX Services Gateway must generate an alert message to the management console and generate a log event record that can be forwarded to the ISSO and designated system administrators when local accounts are created.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000019,
	"detail": detail_r_jusx_dm_000019,
}

# JUSX-DM-000020 | V-229016 | CAT II | machine
# reads: system.syslog.user[*]/console, host[], file[] contents
missing_r_jusx_dm_000020 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000020 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000020 := _hidden_in_groups({"system/syslog/console", "system/syslog/file", "system/syslog/host", "system/syslog/user"})

r_jusx_dm_000020 if {
	count(missing_r_jusx_dm_000020) == 0
	_full
	_console_logs("change-log", "info")
	_host_logs("change-log", "info")
	_file_logs("change-log", "info")
	count(groups_r_jusx_dm_000020) == 0
}

status_r_jusx_dm_000020 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000020

else := "Open"

detail_r_jusx_dm_000020 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000020", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000020: Not_a_Finding" if r_jusx_dm_000020

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000020", concat(", ", missing_r_jusx_dm_000020)]) if count(missing_r_jusx_dm_000020) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000020", concat(", ", sort([g | some g in groups_r_jusx_dm_000020]))]) if count(groups_r_jusx_dm_000020) > 0

else := "JUSX-DM-000020: check failed — account modification: change-log (or any) at info must go to the management console (syslog user * or console), an external syslog host and a local file"

finding_r_jusx_dm_000020 := {
	"vuln_id": "V-229016",
	"stig_id": "JUSX-DM-000020",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must generate an alert message to the management console and generate a log event record that can be forwarded to the ISSO and designated system administrators when the local accounts (i.e., the account of last resort or root account) are modified.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000020,
	"detail": detail_r_jusx_dm_000020,
}

# JUSX-DM-000021 | V-229017 | CAT II | machine
# reads: system.syslog.user[*]/console, host[], file[] contents
missing_r_jusx_dm_000021 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000021 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000021 := _hidden_in_groups({"system/syslog/console", "system/syslog/file", "system/syslog/host", "system/syslog/user"})

r_jusx_dm_000021 if {
	count(missing_r_jusx_dm_000021) == 0
	_full
	_console_logs("change-log", "info")
	_host_logs("change-log", "info")
	_file_logs("change-log", "info")
	count(groups_r_jusx_dm_000021) == 0
}

status_r_jusx_dm_000021 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000021

else := "Open"

detail_r_jusx_dm_000021 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000021", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000021: Not_a_Finding" if r_jusx_dm_000021

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000021", concat(", ", missing_r_jusx_dm_000021)]) if count(missing_r_jusx_dm_000021) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000021", concat(", ", sort([g | some g in groups_r_jusx_dm_000021]))]) if count(groups_r_jusx_dm_000021) > 0

else := "JUSX-DM-000021: check failed — account disabling: change-log (or any) at info must go to the management console (syslog user * or console), an external syslog host and a local file"

finding_r_jusx_dm_000021 := {
	"vuln_id": "V-229017",
	"stig_id": "JUSX-DM-000021",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must generate an alert message to the management console and generate a log event record that can be forwarded to the ISSO and designated system administrators when accounts are disabled.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000021,
	"detail": detail_r_jusx_dm_000021,
}

# JUSX-DM-000022 | V-229018 | CAT II | machine
# reads: system.syslog.user[*]/console, host[], file[] contents
missing_r_jusx_dm_000022 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000022 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000022 := _hidden_in_groups({"system/syslog/console", "system/syslog/file", "system/syslog/host", "system/syslog/user"})

r_jusx_dm_000022 if {
	count(missing_r_jusx_dm_000022) == 0
	_full
	_console_logs("change-log", "info")
	_host_logs("change-log", "info")
	_file_logs("change-log", "info")
	count(groups_r_jusx_dm_000022) == 0
}

status_r_jusx_dm_000022 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000022

else := "Open"

detail_r_jusx_dm_000022 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000022", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000022: Not_a_Finding" if r_jusx_dm_000022

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000022", concat(", ", missing_r_jusx_dm_000022)]) if count(missing_r_jusx_dm_000022) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000022", concat(", ", sort([g | some g in groups_r_jusx_dm_000022]))]) if count(groups_r_jusx_dm_000022) > 0

else := "JUSX-DM-000022: check failed — account deletion: change-log (or any) at info must go to the management console (syslog user * or console), an external syslog host and a local file"

finding_r_jusx_dm_000022 := {
	"vuln_id": "V-229018",
	"stig_id": "JUSX-DM-000022",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must generate alerts to the management console and generate a log record that can be forwarded to the ISSO and designated system administrators when the local accounts (i.e., the account of last resort or root account) are deleted.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000022,
	"detail": detail_r_jusx_dm_000022,
}

# JUSX-DM-000023 | V-223185 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_jusx_dm_000023 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000023 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000023 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_jusx_dm_000023 if {
	count(missing_r_jusx_dm_000023) == 0
	_full
	_some_dest_logs("change-log")
	count(groups_r_jusx_dm_000023) == 0
}

status_r_jusx_dm_000023 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000023

else := "Open"

detail_r_jusx_dm_000023 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000023", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000023: Not_a_Finding" if r_jusx_dm_000023

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000023", concat(", ", missing_r_jusx_dm_000023)]) if count(missing_r_jusx_dm_000023) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000023", concat(", ", sort([g | some g in groups_r_jusx_dm_000023]))]) if count(groups_r_jusx_dm_000023) > 0

else := "JUSX-DM-000023: check failed — a syslog destination must record facility change-log (or any) at info"

finding_r_jusx_dm_000023 := {
	"vuln_id": "V-223185",
	"stig_id": "JUSX-DM-000023",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must automatically generate a log event when accounts are enabled.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000023,
	"detail": detail_r_jusx_dm_000023,
}

# JUSX-DM-000024 | V-229019 | CAT II | machine
# reads: system.syslog.user[*] / console contents
missing_r_jusx_dm_000024 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000024 := false

r_jusx_dm_000024 if {
	count(missing_r_jusx_dm_000024) == 0
	_console_logs("change-log", "info")
}

status_r_jusx_dm_000024 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000024

else := "Open"

detail_r_jusx_dm_000024 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000024", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000024: Not_a_Finding" if r_jusx_dm_000024

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000024", concat(", ", missing_r_jusx_dm_000024)]) if count(missing_r_jusx_dm_000024) > 0

else := "JUSX-DM-000024: check failed — the management console (syslog user * or console) must show change-log (or any) at info"

finding_r_jusx_dm_000024 := {
	"vuln_id": "V-229019",
	"stig_id": "JUSX-DM-000024",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must generate an immediate alert message to the management console for account enabling actions.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000024,
	"detail": detail_r_jusx_dm_000024,
}

# JUSX-DM-000025 | V-223186 | CAT II | machine+attestation
# reads: system.login.user[].class, system.login.class[]
missing_r_jusx_dm_000025 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000025 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000025 := _hidden_in_groups({"system/login"})

r_jusx_dm_000025 if {
	count(missing_r_jusx_dm_000025) == 0
	_full
	_users_on_defined_classes
	input.attest.login_classes_appropriate_and_local_accounts_documented == true
	count(groups_r_jusx_dm_000025) == 0
}

status_r_jusx_dm_000025 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000025

else := "Open"

detail_r_jusx_dm_000025 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000025", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000025: Not_a_Finding" if r_jusx_dm_000025

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000025", concat(", ", missing_r_jusx_dm_000025)]) if count(missing_r_jusx_dm_000025) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000025", concat(", ", sort([g | some g in groups_r_jusx_dm_000025]))]) if count(groups_r_jusx_dm_000025) > 0

else := "JUSX-DM-000025: check failed — every account must use a user-defined login class (user remote may use unauthorized); and input.attest.login_classes_appropriate_and_local_accounts_documented must be true (login class permissions are appropriate and any local account beyond the last-resort account is documented)"

finding_r_jusx_dm_000025 := {
	"vuln_id": "V-223186",
	"stig_id": "JUSX-DM-000025",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must enforce the assigned privilege level for each administrator and authorizations for access to all commands by assigning a login class to all AAA-authenticated users.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_dm_000025,
	"detail": detail_r_jusx_dm_000025,
}

# JUSX-DM-000029 | V-223187 | CAT III | machine
# reads: system.syslog.host[]/file[].contents
missing_r_jusx_dm_000029 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000029 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000029 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_jusx_dm_000029 if {
	count(missing_r_jusx_dm_000029) == 0
	_full
	some h in _syslog_hosts
	_logs_any_any(h)
	some f in _syslog_files
	_logs_any_any(f)
	count(groups_r_jusx_dm_000029) == 0
}

status_r_jusx_dm_000029 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000029

else := "Open"

detail_r_jusx_dm_000029 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000029", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000029: Not_a_Finding" if r_jusx_dm_000029

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000029", concat(", ", missing_r_jusx_dm_000029)]) if count(missing_r_jusx_dm_000029) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000029", concat(", ", sort([g | some g in groups_r_jusx_dm_000029]))]) if count(groups_r_jusx_dm_000029) > 0

else := "JUSX-DM-000029: check failed — a syslog host and a syslog file must each capture facility \"any\" severity \"any\""

finding_r_jusx_dm_000029 := {
	"vuln_id": "V-223187",
	"stig_id": "JUSX-DM-000029",
	"severity": "CAT III",
	"rule_title": "The Juniper SRX Services Gateway must generate a log event when privileged commands are executed.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000029,
	"detail": detail_r_jusx_dm_000029,
}

# JUSX-DM-000030 | V-223188 | CAT III | machine
# reads: system.login.retry-options
missing_r_jusx_dm_000030 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000030 := false

r_jusx_dm_000030 if {
	count(missing_r_jusx_dm_000030) == 0
	_n(["system", "login", "retry-options", "tries-before-disconnect"]) == 3
}

status_r_jusx_dm_000030 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000030

else := "Open"

detail_r_jusx_dm_000030 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000030", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000030: Not_a_Finding" if r_jusx_dm_000030

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000030", concat(", ", missing_r_jusx_dm_000030)]) if count(missing_r_jusx_dm_000030) > 0

else := "JUSX-DM-000030: check failed — system login retry-options tries-before-disconnect must be 3"

finding_r_jusx_dm_000030 := {
	"vuln_id": "V-223188",
	"stig_id": "JUSX-DM-000030",
	"severity": "CAT III",
	"rule_title": "For local accounts created on the device, the Juniper SRX Services Gateway must enforce the limit of three consecutive invalid logon attempts by a user during a 15-minute time period.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000030,
	"detail": detail_r_jusx_dm_000030,
}

# JUSX-DM-000032 | V-223189 | CAT III | machine
# reads: system.login.message
missing_r_jusx_dm_000032 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000032 := false

r_jusx_dm_000032 if {
	count(missing_r_jusx_dm_000032) == 0
	_banner_ok(["system", "login", "message"])
}

status_r_jusx_dm_000032 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000032

else := "Open"

detail_r_jusx_dm_000032 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000032", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000032: Not_a_Finding" if r_jusx_dm_000032

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000032", concat(", ", missing_r_jusx_dm_000032)]) if count(missing_r_jusx_dm_000032) > 0

else := "JUSX-DM-000032: check failed — system login message must be the Standard Mandatory DoD Notice and Consent Banner"

finding_r_jusx_dm_000032 := {
	"vuln_id": "V-223189",
	"stig_id": "JUSX-DM-000032",
	"severity": "CAT III",
	"rule_title": "The Juniper SRX Services Gateway must display the Standard Mandatory DoD Notice and Consent Banner before granting access.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000032,
	"detail": detail_r_jusx_dm_000032,
}

# JUSX-DM-000039 | V-229021 | CAT III | attestation
missing_r_jusx_dm_000039 := []

default r_jusx_dm_000039 := false

r_jusx_dm_000039 if {
	count(missing_r_jusx_dm_000039) == 0
	input.attest.audit_selection_limited_to_issm_roles == true
}

status_r_jusx_dm_000039 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000039

else := "Open"

detail_r_jusx_dm_000039 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000039", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000039: Not_a_Finding" if r_jusx_dm_000039

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000039", concat(", ", missing_r_jusx_dm_000039)]) if count(missing_r_jusx_dm_000039) > 0

else := "JUSX-DM-000039: not attested — input.attest.audit_selection_limited_to_issm_roles must be true (only the ISSM or ISSM-appointed roles can select the audited events)"

finding_r_jusx_dm_000039 := {
	"vuln_id": "V-229021",
	"stig_id": "JUSX-DM-000039",
	"severity": "CAT III",
	"rule_title": "The Juniper SRX Services Gateway must allow only the information system security manager (ISSM) (or administrators/roles appointed by the ISSM) to select which auditable events are to be generated and forwarded to the syslog and/or local logs.",
	"check_type": "attestation",
	"status": status_r_jusx_dm_000039,
	"detail": detail_r_jusx_dm_000039,
}

# JUSX-DM-000040 | V-223191 | CAT III | machine
# reads: system.syslog.host[]/file[].contents
missing_r_jusx_dm_000040 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000040 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000040 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_jusx_dm_000040 if {
	count(missing_r_jusx_dm_000040) == 0
	_full
	some h in _syslog_hosts
	_logs_any_any(h)
	some f in _syslog_files
	_logs_any_any(f)
	count(groups_r_jusx_dm_000040) == 0
}

status_r_jusx_dm_000040 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000040

else := "Open"

detail_r_jusx_dm_000040 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000040", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000040: Not_a_Finding" if r_jusx_dm_000040

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000040", concat(", ", missing_r_jusx_dm_000040)]) if count(missing_r_jusx_dm_000040) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000040", concat(", ", sort([g | some g in groups_r_jusx_dm_000040]))]) if count(groups_r_jusx_dm_000040) > 0

else := "JUSX-DM-000040: check failed — a syslog host and a syslog file must each capture facility \"any\" severity \"any\""

finding_r_jusx_dm_000040 := {
	"vuln_id": "V-223191",
	"stig_id": "JUSX-DM-000040",
	"severity": "CAT III",
	"rule_title": "The Juniper SRX Services Gateway must generate log records when successful attempts to configure the device and use commands occur.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000040,
	"detail": detail_r_jusx_dm_000040,
}

# JUSX-DM-000041 | V-223192 | CAT III | machine
# reads: system.syslog.host[].contents
missing_r_jusx_dm_000041 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000041 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000041 := _hidden_in_groups({"system/syslog/host"})

r_jusx_dm_000041 if {
	count(missing_r_jusx_dm_000041) == 0
	_full
	_host_logs("change-log", "info")
	count(groups_r_jusx_dm_000041) == 0
}

status_r_jusx_dm_000041 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000041

else := "Open"

detail_r_jusx_dm_000041 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000041", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000041: Not_a_Finding" if r_jusx_dm_000041

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000041", concat(", ", missing_r_jusx_dm_000041)]) if count(missing_r_jusx_dm_000041) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000041", concat(", ", sort([g | some g in groups_r_jusx_dm_000041]))]) if count(groups_r_jusx_dm_000041) > 0

else := "JUSX-DM-000041: check failed — an external syslog host must log facility change-log (or any) at severity info or any"

finding_r_jusx_dm_000041 := {
	"vuln_id": "V-223192",
	"stig_id": "JUSX-DM-000041",
	"severity": "CAT III",
	"rule_title": "The Juniper SRX Services Gateway must generate log records when changes are made to administrator privileges.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000041,
	"detail": detail_r_jusx_dm_000041,
}

# JUSX-DM-000042 | V-223193 | CAT III | machine
# reads: system.syslog.host[].contents
missing_r_jusx_dm_000042 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000042 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000042 := _hidden_in_groups({"system/syslog/host"})

r_jusx_dm_000042 if {
	count(missing_r_jusx_dm_000042) == 0
	_full
	_host_logs("change-log", "info")
	count(groups_r_jusx_dm_000042) == 0
}

status_r_jusx_dm_000042 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000042

else := "Open"

detail_r_jusx_dm_000042 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000042", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000042: Not_a_Finding" if r_jusx_dm_000042

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000042", concat(", ", missing_r_jusx_dm_000042)]) if count(missing_r_jusx_dm_000042) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000042", concat(", ", sort([g | some g in groups_r_jusx_dm_000042]))]) if count(groups_r_jusx_dm_000042) > 0

else := "JUSX-DM-000042: check failed — an external syslog host must log facility change-log (or any) at severity info or any"

finding_r_jusx_dm_000042 := {
	"vuln_id": "V-223193",
	"stig_id": "JUSX-DM-000042",
	"severity": "CAT III",
	"rule_title": "The Juniper SRX Services Gateway must generate log records when administrator privileges are deleted.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000042,
	"detail": detail_r_jusx_dm_000042,
}

# JUSX-DM-000043 | V-223194 | CAT III | machine
# reads: system.syslog.host[].contents
missing_r_jusx_dm_000043 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000043 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000043 := _hidden_in_groups({"system/syslog/host"})

r_jusx_dm_000043 if {
	count(missing_r_jusx_dm_000043) == 0
	_full
	_host_logs("any", "info")
	count(groups_r_jusx_dm_000043) == 0
}

status_r_jusx_dm_000043 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000043

else := "Open"

detail_r_jusx_dm_000043 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000043", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000043: Not_a_Finding" if r_jusx_dm_000043

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000043", concat(", ", missing_r_jusx_dm_000043)]) if count(missing_r_jusx_dm_000043) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000043", concat(", ", sort([g | some g in groups_r_jusx_dm_000043]))]) if count(groups_r_jusx_dm_000043) > 0

else := "JUSX-DM-000043: check failed — an external syslog host must log facility any at severity info or any"

finding_r_jusx_dm_000043 := {
	"vuln_id": "V-223194",
	"stig_id": "JUSX-DM-000043",
	"severity": "CAT III",
	"rule_title": "The Juniper SRX Services Gateway must generate log records when logon events occur.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000043,
	"detail": detail_r_jusx_dm_000043,
}

# JUSX-DM-000044 | V-223195 | CAT III | machine
# reads: system.syslog.host[].contents
missing_r_jusx_dm_000044 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000044 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000044 := _hidden_in_groups({"system/syslog/host"})

r_jusx_dm_000044 if {
	count(missing_r_jusx_dm_000044) == 0
	_full
	some h in _syslog_hosts
	_logs_any_any(h)
	count(groups_r_jusx_dm_000044) == 0
}

status_r_jusx_dm_000044 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000044

else := "Open"

detail_r_jusx_dm_000044 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000044", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000044: Not_a_Finding" if r_jusx_dm_000044

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000044", concat(", ", missing_r_jusx_dm_000044)]) if count(missing_r_jusx_dm_000044) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000044", concat(", ", sort([g | some g in groups_r_jusx_dm_000044]))]) if count(groups_r_jusx_dm_000044) > 0

else := "JUSX-DM-000044: check failed — an external syslog host must log facility any severity any"

finding_r_jusx_dm_000044 := {
	"vuln_id": "V-223195",
	"stig_id": "JUSX-DM-000044",
	"severity": "CAT III",
	"rule_title": "The Juniper SRX Services Gateway must generate log records when privileged commands are executed.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000044,
	"detail": detail_r_jusx_dm_000044,
}

# JUSX-DM-000046 | V-223196 | CAT III | machine
# reads: system.syslog.host[].contents
missing_r_jusx_dm_000046 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000046 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000046 := _hidden_in_groups({"system/syslog/host"})

r_jusx_dm_000046 if {
	count(missing_r_jusx_dm_000046) == 0
	_full
	some h in _syslog_hosts
	_logs_any_any(h)
	count(groups_r_jusx_dm_000046) == 0
}

status_r_jusx_dm_000046 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000046

else := "Open"

detail_r_jusx_dm_000046 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000046", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000046: Not_a_Finding" if r_jusx_dm_000046

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000046", concat(", ", missing_r_jusx_dm_000046)]) if count(missing_r_jusx_dm_000046) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000046", concat(", ", sort([g | some g in groups_r_jusx_dm_000046]))]) if count(groups_r_jusx_dm_000046) > 0

else := "JUSX-DM-000046: check failed — an external syslog host must log facility any severity any"

finding_r_jusx_dm_000046 := {
	"vuln_id": "V-223196",
	"stig_id": "JUSX-DM-000046",
	"severity": "CAT III",
	"rule_title": "The Juniper SRX Services Gateway must generate log records when concurrent logons from different workstations occur.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000046,
	"detail": detail_r_jusx_dm_000046,
}

# JUSX-DM-000055 | V-223197 | CAT III | machine
# reads: system.syslog.host[]/file[].contents
missing_r_jusx_dm_000055 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000055 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000055 := _hidden_in_groups({"system/syslog/file", "system/syslog/host"})

r_jusx_dm_000055 if {
	count(missing_r_jusx_dm_000055) == 0
	_full
	some h in _syslog_hosts
	_logs_any_any(h)
	some f in _syslog_files
	_logs_any_any(f)
	count(groups_r_jusx_dm_000055) == 0
}

status_r_jusx_dm_000055 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000055

else := "Open"

detail_r_jusx_dm_000055 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000055", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000055: Not_a_Finding" if r_jusx_dm_000055

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000055", concat(", ", missing_r_jusx_dm_000055)]) if count(missing_r_jusx_dm_000055) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000055", concat(", ", sort([g | some g in groups_r_jusx_dm_000055]))]) if count(groups_r_jusx_dm_000055) > 0

else := "JUSX-DM-000055: check failed — a syslog host and a syslog file must each capture facility \"any\" severity \"any\""

finding_r_jusx_dm_000055 := {
	"vuln_id": "V-223197",
	"stig_id": "JUSX-DM-000055",
	"severity": "CAT III",
	"rule_title": "The Juniper SRX Services Gateway must generate log records containing the full-text recording of privileged commands.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000055,
	"detail": detail_r_jusx_dm_000055,
}

# JUSX-DM-000056 | V-223198 | CAT II | machine+attestation
# reads: system.syslog.file[].archive.size, system.syslog.archive.size
missing_r_jusx_dm_000056 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000056 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000056 := _hidden_in_groups({"system/syslog/archive/size", "system/syslog/file"})

r_jusx_dm_000056 if {
	count(missing_r_jusx_dm_000056) == 0
	_full
	_every_file_sized
	input.attest.local_log_size_meets_org_requirement == true
	count(groups_r_jusx_dm_000056) == 0
}

status_r_jusx_dm_000056 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000056

else := "Open"

detail_r_jusx_dm_000056 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000056", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000056: Not_a_Finding" if r_jusx_dm_000056

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000056", concat(", ", missing_r_jusx_dm_000056)]) if count(missing_r_jusx_dm_000056) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000056", concat(", ", sort([g | some g in groups_r_jusx_dm_000056]))]) if count(groups_r_jusx_dm_000056) > 0

else := "JUSX-DM-000056: check failed — every local syslog file must have an archive size (per file or global archive); and input.attest.local_log_size_meets_org_requirement must be true (the archive size is the organization-defined value)"

finding_r_jusx_dm_000056 := {
	"vuln_id": "V-223198",
	"stig_id": "JUSX-DM-000056",
	"severity": "CAT II",
	"rule_title": "For local log files, the Juniper SRX Services Gateway must allocate log storage capacity in accordance with organization-defined log record storage requirements so that the log files do not grow to a size that causes operational issues.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_dm_000056,
	"detail": detail_r_jusx_dm_000056,
}

# JUSX-DM-000059 | V-223199 | CAT II | machine
# reads: system.syslog.user[*] / console contents
missing_r_jusx_dm_000059 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000059 := false

r_jusx_dm_000059 if {
	count(missing_r_jusx_dm_000059) == 0
	_console_logs("daemon", "critical")
}

status_r_jusx_dm_000059 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000059

else := "Open"

detail_r_jusx_dm_000059 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000059", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000059: Not_a_Finding" if r_jusx_dm_000059

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000059", concat(", ", missing_r_jusx_dm_000059)]) if count(missing_r_jusx_dm_000059) > 0

else := "JUSX-DM-000059: check failed — the management console (syslog user * or console) must show facility daemon at emergency and critical (severity critical or more verbose)"

finding_r_jusx_dm_000059 := {
	"vuln_id": "V-223199",
	"stig_id": "JUSX-DM-000059",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must generate an immediate system alert message to the management console when a log processing failure is detected.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000059,
	"detail": detail_r_jusx_dm_000059,
}

# JUSX-DM-000060 | V-229022 | CAT III | machine
# reads: system.syslog.user[*] / console contents
missing_r_jusx_dm_000060 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000060 := false

r_jusx_dm_000060 if {
	count(missing_r_jusx_dm_000060) == 0
	_console_logs("daemon", "alert")
}

status_r_jusx_dm_000060 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000060

else := "Open"

detail_r_jusx_dm_000060 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000060", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000060: Not_a_Finding" if r_jusx_dm_000060

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000060", concat(", ", missing_r_jusx_dm_000060)]) if count(missing_r_jusx_dm_000060) > 0

else := "JUSX-DM-000060: check failed — the management console (syslog user * or console) must show facility daemon at emergency and alert (severity alert or more verbose)"

finding_r_jusx_dm_000060 := {
	"vuln_id": "V-229022",
	"stig_id": "JUSX-DM-000060",
	"severity": "CAT III",
	"rule_title": "For local logging, the Juniper SRX Services Gateway must generate a message to the system management console when a log processing failure occurs.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000060,
	"detail": detail_r_jusx_dm_000060,
}

# JUSX-DM-000061 | V-229023 | CAT II | machine
# reads: system.syslog.file[].contents
missing_r_jusx_dm_000061 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000061 := false

r_jusx_dm_000061 if {
	count(missing_r_jusx_dm_000061) == 0
	_file_logs("any", "info")
}

status_r_jusx_dm_000061 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000061

else := "Open"

detail_r_jusx_dm_000061 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000061", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000061: Not_a_Finding" if r_jusx_dm_000061

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000061", concat(", ", missing_r_jusx_dm_000061)]) if count(missing_r_jusx_dm_000061) > 0

else := "JUSX-DM-000061: check failed — a local syslog file must capture events (facility any at info or more)"

finding_r_jusx_dm_000061 := {
	"vuln_id": "V-229023",
	"stig_id": "JUSX-DM-000061",
	"severity": "CAT II",
	"rule_title": "In the event that communications with the events server is lost, the Juniper SRX Services Gateway must continue to queue log records locally.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000061,
	"detail": detail_r_jusx_dm_000061,
}

# JUSX-DM-000065 | V-223201 | CAT II | machine
# reads: system.time-zone
missing_r_jusx_dm_000065 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000065 := false

r_jusx_dm_000065 if {
	count(missing_r_jusx_dm_000065) == 0
	_str(["system", "time-zone"]) in {"UTC"}
}

status_r_jusx_dm_000065 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000065

else := "Open"

detail_r_jusx_dm_000065 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000065", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000065: Not_a_Finding" if r_jusx_dm_000065

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000065", concat(", ", missing_r_jusx_dm_000065)]) if count(missing_r_jusx_dm_000065) > 0

else := "JUSX-DM-000065: check failed — system time-zone must be set to UTC"

finding_r_jusx_dm_000065 := {
	"vuln_id": "V-223201",
	"stig_id": "JUSX-DM-000065",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must record time stamps for log records using Coordinated Universal Time (UTC).",
	"check_type": "machine",
	"status": status_r_jusx_dm_000065,
	"detail": detail_r_jusx_dm_000065,
}

# JUSX-DM-000077 | V-223202 | CAT II | attestation
missing_r_jusx_dm_000077 := []

default r_jusx_dm_000077 := false

r_jusx_dm_000077 if {
	count(missing_r_jusx_dm_000077) == 0
	input.attest.software_install_classes_authorized == true
}

status_r_jusx_dm_000077 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000077

else := "Open"

detail_r_jusx_dm_000077 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000077", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000077: Not_a_Finding" if r_jusx_dm_000077

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000077", concat(", ", missing_r_jusx_dm_000077)]) if count(missing_r_jusx_dm_000077) > 0

else := "JUSX-DM-000077: not attested — input.attest.software_install_classes_authorized must be true (only login classes for roles authorized to install software hold maintenance / request system software add)"

finding_r_jusx_dm_000077 := {
	"vuln_id": "V-223202",
	"stig_id": "JUSX-DM-000077",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must implement logon roles to ensure only authorized roles are allowed to install software and updates.",
	"check_type": "attestation",
	"status": status_r_jusx_dm_000077,
	"detail": detail_r_jusx_dm_000077,
}

# JUSX-DM-000084 | V-223203 | CAT II | machine
# reads: interfaces.interface[lo0].unit[].family.inet/inet6.filter.input, firewall filters
missing_r_jusx_dm_000084 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000084 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000084 := _hidden_in_groups({"firewall/family/inet/filter", "firewall/family/inet6/filter", "firewall/filter", "interfaces/interface"})

r_jusx_dm_000084 if {
	count(missing_r_jusx_dm_000084) == 0
	_full
	_lo0_dual_filtered
	count(groups_r_jusx_dm_000084) == 0
}

default na_r_jusx_dm_000084 := false

na_r_jusx_dm_000084 if {
	_full
	count(missing_r_jusx_dm_000084) == 0
	_lo0_absent
	count(groups_r_jusx_dm_000084) == 0
}

status_r_jusx_dm_000084 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_jusx_dm_000084

else := "Not_a_Finding" if r_jusx_dm_000084

else := "Open"

detail_r_jusx_dm_000084 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000084", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000084: Not_Applicable — the loopback interface is not configured (whole configuration collected)" if na_r_jusx_dm_000084

else := "JUSX-DM-000084: Not_a_Finding" if r_jusx_dm_000084

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000084", concat(", ", missing_r_jusx_dm_000084)]) if count(missing_r_jusx_dm_000084) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000084", concat(", ", sort([g | some g in groups_r_jusx_dm_000084]))]) if count(groups_r_jusx_dm_000084) > 0

else := "JUSX-DM-000084: check failed — every lo0 unit must carry existing inet and inet6 input firewall filters"

finding_r_jusx_dm_000084 := {
	"vuln_id": "V-223203",
	"stig_id": "JUSX-DM-000084",
	"severity": "CAT II",
	"rule_title": "If the loopback interface is used, the Juniper SRX Services Gateway must protect the loopback interface with firewall filters for known attacks that may exploit this interface.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000084,
	"detail": detail_r_jusx_dm_000084,
}

# JUSX-DM-000087 | V-223204 | CAT III | machine
# reads: system.max-configuration-rollbacks
missing_r_jusx_dm_000087 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000087 := false

r_jusx_dm_000087 if {
	count(missing_r_jusx_dm_000087) == 0
	_n(["system", "max-configuration-rollbacks"]) >= 5
}

status_r_jusx_dm_000087 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000087

else := "Open"

detail_r_jusx_dm_000087 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000087", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000087: Not_a_Finding" if r_jusx_dm_000087

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000087", concat(", ", missing_r_jusx_dm_000087)]) if count(missing_r_jusx_dm_000087) > 0

else := "JUSX-DM-000087: check failed — system max-configuration-rollbacks must be 5 or more"

finding_r_jusx_dm_000087 := {
	"vuln_id": "V-223204",
	"stig_id": "JUSX-DM-000087",
	"severity": "CAT III",
	"rule_title": "The Juniper SRX Services Gateway must have the number of rollbacks set to 5 or more.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000087,
	"detail": detail_r_jusx_dm_000087,
}

# JUSX-DM-000094 | V-223205 | CAT II | machine
# reads: system.ntp.server[]
missing_r_jusx_dm_000094 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000094 := false

r_jusx_dm_000094 if {
	count(missing_r_jusx_dm_000094) == 0
	count(_ntp_servers) >= 1
}

status_r_jusx_dm_000094 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000094

else := "Open"

detail_r_jusx_dm_000094 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000094", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000094: Not_a_Finding" if r_jusx_dm_000094

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000094", concat(", ", missing_r_jusx_dm_000094)]) if count(missing_r_jusx_dm_000094) > 0

else := "JUSX-DM-000094: check failed — an NTP server must be configured"

finding_r_jusx_dm_000094 := {
	"vuln_id": "V-223205",
	"stig_id": "JUSX-DM-000094",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must be configured to synchronize internal information system clocks with the primary and secondary NTP servers for the network.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000094,
	"detail": detail_r_jusx_dm_000094,
}

# JUSX-DM-000095 | V-223206 | CAT II | machine
# reads: system.radius-server[], system.tacplus-server[]
missing_r_jusx_dm_000095 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000095 := false

r_jusx_dm_000095 if {
	count(missing_r_jusx_dm_000095) == 0
	count(array.concat(_entries(["system", "radius-server"]), _entries(["system", "tacplus-server"]))) >= 1
}

status_r_jusx_dm_000095 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000095

else := "Open"

detail_r_jusx_dm_000095 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000095", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000095: Not_a_Finding" if r_jusx_dm_000095

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000095", concat(", ", missing_r_jusx_dm_000095)]) if count(missing_r_jusx_dm_000095) > 0

else := "JUSX-DM-000095: check failed — at least one RADIUS or TACACS+ server must be configured"

finding_r_jusx_dm_000095 := {
	"vuln_id": "V-223206",
	"stig_id": "JUSX-DM-000095",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must be configured to use an authentication server to centrally manage authentication and logon settings for remote and nonlocal access.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000095,
	"detail": detail_r_jusx_dm_000095,
}

# JUSX-DM-000096 | V-229024 | CAT II | machine
# reads: system.radius-server[], system.tacplus-server[]
missing_r_jusx_dm_000096 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000096 := false

r_jusx_dm_000096 if {
	count(missing_r_jusx_dm_000096) == 0
	count(array.concat(_entries(["system", "radius-server"]), _entries(["system", "tacplus-server"]))) >= 1
}

status_r_jusx_dm_000096 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000096

else := "Open"

detail_r_jusx_dm_000096 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000096", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000096: Not_a_Finding" if r_jusx_dm_000096

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000096", concat(", ", missing_r_jusx_dm_000096)]) if count(missing_r_jusx_dm_000096) > 0

else := "JUSX-DM-000096: check failed — at least one RADIUS or TACACS+ server must be configured"

finding_r_jusx_dm_000096 := {
	"vuln_id": "V-229024",
	"stig_id": "JUSX-DM-000096",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must be configured to use an authentication server to centrally apply authentication and logon settings for remote and nonlocal access for device management.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000096,
	"detail": detail_r_jusx_dm_000096,
}

# JUSX-DM-000097 | V-229025 | CAT I | machine
# reads: system.radius-server[], system.tacplus-server[]
missing_r_jusx_dm_000097 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000097 := false

r_jusx_dm_000097 if {
	count(missing_r_jusx_dm_000097) == 0
	count(array.concat(_entries(["system", "radius-server"]), _entries(["system", "tacplus-server"]))) >= 1
}

status_r_jusx_dm_000097 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000097

else := "Open"

detail_r_jusx_dm_000097 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000097", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000097: Not_a_Finding" if r_jusx_dm_000097

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000097", concat(", ", missing_r_jusx_dm_000097)]) if count(missing_r_jusx_dm_000097) > 0

else := "JUSX-DM-000097: check failed — at least one RADIUS or TACACS+ server must be configured"

finding_r_jusx_dm_000097 := {
	"vuln_id": "V-229025",
	"stig_id": "JUSX-DM-000097",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway must be configured to use a centralized authentication server to authenticate privileged users for remote and nonlocal access for device management.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000097,
	"detail": detail_r_jusx_dm_000097,
}

# JUSX-DM-000098 | V-229026 | CAT III | machine
# reads: system.authentication-order
missing_r_jusx_dm_000098 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000098 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000098 := _hidden_in_groups({"system/authentication-order", "system/radius-server", "system/tacplus-server"})

r_jusx_dm_000098 if {
	count(missing_r_jusx_dm_000098) == 0
	_full
	_aaa_first
	not "password" in _strs(["system", "authentication-order"])
	count(groups_r_jusx_dm_000098) == 0
}

status_r_jusx_dm_000098 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000098

else := "Open"

detail_r_jusx_dm_000098 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000098", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000098: Not_a_Finding" if r_jusx_dm_000098

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000098", concat(", ", missing_r_jusx_dm_000098)]) if count(missing_r_jusx_dm_000098) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000098", concat(", ", sort([g | some g in groups_r_jusx_dm_000098]))]) if count(groups_r_jusx_dm_000098) > 0

else := "JUSX-DM-000098: check failed — authentication-order must list radius/tacplus (configured) and must not include password"

finding_r_jusx_dm_000098 := {
	"vuln_id": "V-229026",
	"stig_id": "JUSX-DM-000098",
	"severity": "CAT III",
	"rule_title": "The Juniper SRX Services Gateway must specify the order in which authentication servers are used.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000098,
	"detail": detail_r_jusx_dm_000098,
}

# JUSX-DM-000099 | V-229027 | CAT III | machine
# reads: snmp.v3.notify-filter / trap-group
missing_r_jusx_dm_000099 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000099 := false

r_jusx_dm_000099 if {
	count(missing_r_jusx_dm_000099) == 0
	_chassis_traps
}

r_jusx_dm_000099 if {
	count(missing_r_jusx_dm_000099) == 0
	input.attest.component_addition_alert_by_other_method == true
}

status_r_jusx_dm_000099 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000099

else := "Open"

detail_r_jusx_dm_000099 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000099", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000099: Not_a_Finding" if r_jusx_dm_000099

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000099", concat(", ", missing_r_jusx_dm_000099)]) if count(missing_r_jusx_dm_000099) > 0

else := "JUSX-DM-000099: check failed — SNMP notify-filter/trap-group must include chassis traps, or another immediate alert method must be attested"

finding_r_jusx_dm_000099 := {
	"vuln_id": "V-229027",
	"stig_id": "JUSX-DM-000099",
	"severity": "CAT III",
	"rule_title": "The Juniper SRX Services Gateway must detect the addition of components and issue a priority 1 alert to the ISSM and SA, at a minimum.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000099,
	"detail": detail_r_jusx_dm_000099,
}

# JUSX-DM-000105 | V-223207 | CAT II | attestation
missing_r_jusx_dm_000105 := []

default r_jusx_dm_000105 := false

r_jusx_dm_000105 if {
	count(missing_r_jusx_dm_000105) == 0
	input.attest.device_certificates_dod_pki_issued == true
}

status_r_jusx_dm_000105 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000105

else := "Open"

detail_r_jusx_dm_000105 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000105", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000105: Not_a_Finding" if r_jusx_dm_000105

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000105", concat(", ", missing_r_jusx_dm_000105)]) if count(missing_r_jusx_dm_000105) > 0

else := "JUSX-DM-000105: not attested — input.attest.device_certificates_dod_pki_issued must be true (show security pki local-certificate shows only DoD-approved issuers)"

finding_r_jusx_dm_000105 := {
	"vuln_id": "V-223207",
	"stig_id": "JUSX-DM-000105",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must use DOD-approved PKI rather than proprietary or self-signed device certificates.",
	"check_type": "attestation",
	"status": status_r_jusx_dm_000105,
	"detail": detail_r_jusx_dm_000105,
}

# JUSX-DM-000106 | V-229028 | CAT II | machine
# reads: system.syslog.user[*] / console contents
missing_r_jusx_dm_000106 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000106 := false

r_jusx_dm_000106 if {
	count(missing_r_jusx_dm_000106) == 0
	_console_logs("daemon", "critical")
}

status_r_jusx_dm_000106 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000106

else := "Open"

detail_r_jusx_dm_000106 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000106", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000106: Not_a_Finding" if r_jusx_dm_000106

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000106", concat(", ", missing_r_jusx_dm_000106)]) if count(missing_r_jusx_dm_000106) > 0

else := "JUSX-DM-000106: check failed — the management console (syslog user * or console) must show facility daemon at emergency and critical (severity critical or more verbose)"

finding_r_jusx_dm_000106 := {
	"vuln_id": "V-229028",
	"stig_id": "JUSX-DM-000106",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must generate an alarm or send an alert message to the management console when a component failure is detected.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000106,
	"detail": detail_r_jusx_dm_000106,
}

# JUSX-DM-000108 | V-223208 | CAT II | attestation
missing_r_jusx_dm_000108 := []

default r_jusx_dm_000108 := false

r_jusx_dm_000108 if {
	count(missing_r_jusx_dm_000108) == 0
	input.attest.services_disabled_per_ppsm_cal == true
}

status_r_jusx_dm_000108 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000108

else := "Open"

detail_r_jusx_dm_000108 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000108", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000108: Not_a_Finding" if r_jusx_dm_000108

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000108", concat(", ", missing_r_jusx_dm_000108)]) if count(missing_r_jusx_dm_000108) > 0

else := "JUSX-DM-000108: not attested — input.attest.services_disabled_per_ppsm_cal must be true (services identified on the PPSM CAL and vulnerability assessments are disabled)"

finding_r_jusx_dm_000108 := {
	"vuln_id": "V-223208",
	"stig_id": "JUSX-DM-000108",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must be configured to prohibit the use of unnecessary and/or nonsecure functions, ports, protocols, and/or services, as defined in the PPSM CAL and vulnerability assessments.",
	"check_type": "attestation",
	"status": status_r_jusx_dm_000108,
	"detail": detail_r_jusx_dm_000108,
}

# JUSX-DM-000109 | V-223209 | CAT II | machine
# reads: system.services.telnet/ftp, snmp.community[], system.services.ssh.protocol-version
missing_r_jusx_dm_000109 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000109 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000109 := _hidden_in_groups({"snmp/community", "snmp/trap-group", "snmp/v3/target-parameters", "system/services/ftp", "system/services/ssh/protocol-version", "system/services/telnet"})

r_jusx_dm_000109 if {
	count(missing_r_jusx_dm_000109) == 0
	_full
	not _set(["system", "services", "telnet"])
	not _set(["system", "services", "ftp"])
	_snmp_no_v1v2
	_ssh_v2_only_or_default
	count(groups_r_jusx_dm_000109) == 0
}

status_r_jusx_dm_000109 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000109

else := "Open"

detail_r_jusx_dm_000109 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000109", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000109: Not_a_Finding" if r_jusx_dm_000109

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000109", concat(", ", missing_r_jusx_dm_000109)]) if count(missing_r_jusx_dm_000109) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000109", concat(", ", sort([g | some g in groups_r_jusx_dm_000109]))]) if count(groups_r_jusx_dm_000109) > 0

else := "JUSX-DM-000109: check failed — telnet, ftp, SNMPv1/v2c communities and SSHv1 must not be enabled"

finding_r_jusx_dm_000109 := {
	"vuln_id": "V-223209",
	"stig_id": "JUSX-DM-000109",
	"severity": "CAT II",
	"rule_title": "For nonlocal maintenance sessions, the Juniper SRX Services Gateway must remove or explicitly deny the use of nonsecure protocols.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000109,
	"detail": detail_r_jusx_dm_000109,
}

# JUSX-DM-000111 | V-223211 | CAT I | machine
# reads: snmp
missing_r_jusx_dm_000111 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000111 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000111 := _hidden_in_groups({"snmp", "snmp/community", "snmp/trap-group", "snmp/v3/target-parameters", "snmp/v3/usm/local-engine/user"})

r_jusx_dm_000111 if {
	count(missing_r_jusx_dm_000111) == 0
	_full
	not _set(["snmp"])
	count(groups_r_jusx_dm_000111) == 0
}

r_jusx_dm_000111 if {
	count(missing_r_jusx_dm_000111) == 0
	_full
	_snmp_v3_sha
	count(groups_r_jusx_dm_000111) == 0
}

status_r_jusx_dm_000111 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000111

else := "Open"

detail_r_jusx_dm_000111 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000111", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000111: Not_a_Finding" if r_jusx_dm_000111

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000111", concat(", ", missing_r_jusx_dm_000111)]) if count(missing_r_jusx_dm_000111) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000111", concat(", ", sort([g | some g in groups_r_jusx_dm_000111]))]) if count(groups_r_jusx_dm_000111) > 0

else := "JUSX-DM-000111: check failed — with an snmp stanza: SNMPv3 only (no community) with SHA-authenticated USM users"

finding_r_jusx_dm_000111 := {
	"vuln_id": "V-223211",
	"stig_id": "JUSX-DM-000111",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway must use and securely configure SNMPv3 if SNMP is enabled.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000111,
	"detail": detail_r_jusx_dm_000111,
}

# JUSX-DM-000112 | V-223212 | CAT II | machine
# reads: system.services.ssh.root-login
missing_r_jusx_dm_000112 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000112 := false

r_jusx_dm_000112 if {
	count(missing_r_jusx_dm_000112) == 0
	_str(["system", "services", "ssh", "root-login"]) in {"deny"}
}

status_r_jusx_dm_000112 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000112

else := "Open"

detail_r_jusx_dm_000112 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000112", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000112: Not_a_Finding" if r_jusx_dm_000112

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000112", concat(", ", missing_r_jusx_dm_000112)]) if count(missing_r_jusx_dm_000112) > 0

else := "JUSX-DM-000112: check failed — system services ssh root-login must be deny"

finding_r_jusx_dm_000112 := {
	"vuln_id": "V-223212",
	"stig_id": "JUSX-DM-000112",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must ensure SSH is disabled for root user logon to prevent remote access using the root account.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000112,
	"detail": detail_r_jusx_dm_000112,
}

# JUSX-DM-000113 | V-223213 | CAT II | machine
# reads: system.login.class[].permissions, deny-commands
missing_r_jusx_dm_000113 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000113 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000113 := _hidden_in_groups({"system/login/class"})

r_jusx_dm_000113 if {
	count(missing_r_jusx_dm_000113) == 0
	_full
	_shell_denied
	count(groups_r_jusx_dm_000113) == 0
}

status_r_jusx_dm_000113 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000113

else := "Open"

detail_r_jusx_dm_000113 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000113", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000113: Not_a_Finding" if r_jusx_dm_000113

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000113", concat(", ", missing_r_jusx_dm_000113)]) if count(missing_r_jusx_dm_000113) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000113", concat(", ", sort([g | some g in groups_r_jusx_dm_000113]))]) if count(groups_r_jusx_dm_000113) > 0

else := "JUSX-DM-000113: check failed — every login class with all/shell permission must deny-commands matching \"start shell\""

finding_r_jusx_dm_000113 := {
	"vuln_id": "V-223213",
	"stig_id": "JUSX-DM-000113",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must ensure access to start a UNIX-level shell is restricted to only the root account.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000113,
	"detail": detail_r_jusx_dm_000113,
}

# JUSX-DM-000114 | V-223214 | CAT II | machine
# reads: system.services.ssh.no-tcp-forwarding
missing_r_jusx_dm_000114 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000114 := false

r_jusx_dm_000114 if {
	count(missing_r_jusx_dm_000114) == 0
	_on(["system", "services", "ssh", "no-tcp-forwarding"])
}

status_r_jusx_dm_000114 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000114

else := "Open"

detail_r_jusx_dm_000114 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000114", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000114: Not_a_Finding" if r_jusx_dm_000114

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000114", concat(", ", missing_r_jusx_dm_000114)]) if count(missing_r_jusx_dm_000114) > 0

else := "JUSX-DM-000114: check failed — system services ssh no-tcp-forwarding must be set"

finding_r_jusx_dm_000114 := {
	"vuln_id": "V-223214",
	"stig_id": "JUSX-DM-000114",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must ensure TCP forwarding is disabled for SSH to prevent unauthorized access.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000114,
	"detail": detail_r_jusx_dm_000114,
}

# JUSX-DM-000115 | V-223215 | CAT II | machine
# reads: system.login.user[].authentication
missing_r_jusx_dm_000115 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000115 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000115 := _hidden_in_groups({"system/login/user"})

r_jusx_dm_000115 if {
	count(missing_r_jusx_dm_000115) == 0
	_full
	count(_local_users) == 1
	count(groups_r_jusx_dm_000115) == 0
}

r_jusx_dm_000115 if {
	count(missing_r_jusx_dm_000115) == 0
	count(_local_users) > 0
	input.attest.additional_local_accounts_documented == true
}

status_r_jusx_dm_000115 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000115

else := "Open"

detail_r_jusx_dm_000115 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000115", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000115: Not_a_Finding" if r_jusx_dm_000115

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000115", concat(", ", missing_r_jusx_dm_000115)]) if count(missing_r_jusx_dm_000115) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000115", concat(", ", sort([g | some g in groups_r_jusx_dm_000115]))]) if count(groups_r_jusx_dm_000115) > 0

else := "JUSX-DM-000115: check failed — exactly one account with an authentication stanza, or at least one and the additional local accounts documented (attested)"

finding_r_jusx_dm_000115 := {
	"vuln_id": "V-223215",
	"stig_id": "JUSX-DM-000115",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must be configured with only one local user account to be used as the account of last resort.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000115,
	"detail": detail_r_jusx_dm_000115,
}

# JUSX-DM-000124 | V-223216 | CAT II | machine
# reads: system.services.ssh.macs
missing_r_jusx_dm_000124 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000124 := false

r_jusx_dm_000124 if {
	count(missing_r_jusx_dm_000124) == 0
	count(_strs(["system", "services", "ssh", "macs"])) > 0
}

status_r_jusx_dm_000124 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000124

else := "Open"

detail_r_jusx_dm_000124 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000124", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000124: Not_a_Finding" if r_jusx_dm_000124

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000124", concat(", ", missing_r_jusx_dm_000124)]) if count(missing_r_jusx_dm_000124) > 0

else := "JUSX-DM-000124: check failed — system services ssh macs must be configured"

finding_r_jusx_dm_000124 := {
	"vuln_id": "V-223216",
	"stig_id": "JUSX-DM-000124",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must implement replay-resistant authentication mechanisms for network access to privileged accounts.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000124,
	"detail": detail_r_jusx_dm_000124,
}

# JUSX-DM-000128 | V-223217 | CAT II | machine
# reads: system.login.password.minimum-length
missing_r_jusx_dm_000128 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000128 := false

r_jusx_dm_000128 if {
	count(missing_r_jusx_dm_000128) == 0
	_n(["system", "login", "password", "minimum-length"]) >= 15
}

status_r_jusx_dm_000128 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000128

else := "Open"

detail_r_jusx_dm_000128 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000128", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000128: Not_a_Finding" if r_jusx_dm_000128

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000128", concat(", ", missing_r_jusx_dm_000128)]) if count(missing_r_jusx_dm_000128) > 0

else := "JUSX-DM-000128: check failed — system login password minimum-length must be at least 15 (15-character minimum)"

finding_r_jusx_dm_000128 := {
	"vuln_id": "V-223217",
	"stig_id": "JUSX-DM-000128",
	"severity": "CAT II",
	"rule_title": "For local accounts using password authentication (i.e., the root account and the account of last resort), the Juniper SRX Services Gateway must enforce a minimum 15-character password length.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000128,
	"detail": detail_r_jusx_dm_000128,
}

# JUSX-DM-000129 | V-223218 | CAT II | machine
# reads: system.login.password.change-type
missing_r_jusx_dm_000129 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000129 := false

r_jusx_dm_000129 if {
	count(missing_r_jusx_dm_000129) == 0
	_str(["system", "login", "password", "change-type"]) in {"character-sets"}
}

status_r_jusx_dm_000129 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000129

else := "Open"

detail_r_jusx_dm_000129 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000129", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000129: Not_a_Finding" if r_jusx_dm_000129

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000129", concat(", ", missing_r_jusx_dm_000129)]) if count(missing_r_jusx_dm_000129) > 0

else := "JUSX-DM-000129: check failed — system login password change-type must be character-sets"

finding_r_jusx_dm_000129 := {
	"vuln_id": "V-223218",
	"stig_id": "JUSX-DM-000129",
	"severity": "CAT II",
	"rule_title": "For local accounts using password authentication (i.e., the root account and the account of last resort), the Juniper SRX Services Gateway must enforce password complexity by setting the password change type to character sets.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000129,
	"detail": detail_r_jusx_dm_000129,
}

# JUSX-DM-000130 | V-223219 | CAT II | machine
# reads: system.login.password.minimum-upper-cases
missing_r_jusx_dm_000130 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000130 := false

r_jusx_dm_000130 if {
	count(missing_r_jusx_dm_000130) == 0
	_n(["system", "login", "password", "minimum-upper-cases"]) >= 1
}

status_r_jusx_dm_000130 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000130

else := "Open"

detail_r_jusx_dm_000130 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000130", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000130: Not_a_Finding" if r_jusx_dm_000130

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000130", concat(", ", missing_r_jusx_dm_000130)]) if count(missing_r_jusx_dm_000130) > 0

else := "JUSX-DM-000130: check failed — system login password minimum-upper-cases must be at least 1 (one uppercase)"

finding_r_jusx_dm_000130 := {
	"vuln_id": "V-223219",
	"stig_id": "JUSX-DM-000130",
	"severity": "CAT II",
	"rule_title": "For local accounts using password authentication (i.e., the root account and the account of last resort), the Juniper SRX Services Gateway must enforce password complexity by requiring at least one uppercase character be used.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000130,
	"detail": detail_r_jusx_dm_000130,
}

# JUSX-DM-000131 | V-223220 | CAT II | machine
# reads: system.login.password.minimum-lower-cases
missing_r_jusx_dm_000131 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000131 := false

r_jusx_dm_000131 if {
	count(missing_r_jusx_dm_000131) == 0
	_n(["system", "login", "password", "minimum-lower-cases"]) >= 1
}

status_r_jusx_dm_000131 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000131

else := "Open"

detail_r_jusx_dm_000131 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000131", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000131: Not_a_Finding" if r_jusx_dm_000131

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000131", concat(", ", missing_r_jusx_dm_000131)]) if count(missing_r_jusx_dm_000131) > 0

else := "JUSX-DM-000131: check failed — system login password minimum-lower-cases must be at least 1 (one lowercase)"

finding_r_jusx_dm_000131 := {
	"vuln_id": "V-223220",
	"stig_id": "JUSX-DM-000131",
	"severity": "CAT II",
	"rule_title": "For local accounts using password authentication (i.e., the root account and the account of last resort), the Juniper SRX Services Gateway must enforce password complexity by requiring at least one lowercase character be used.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000131,
	"detail": detail_r_jusx_dm_000131,
}

# JUSX-DM-000132 | V-223221 | CAT II | machine
# reads: system.login.password.minimum-numerics
missing_r_jusx_dm_000132 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000132 := false

r_jusx_dm_000132 if {
	count(missing_r_jusx_dm_000132) == 0
	_n(["system", "login", "password", "minimum-numerics"]) >= 1
}

status_r_jusx_dm_000132 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000132

else := "Open"

detail_r_jusx_dm_000132 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000132", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000132: Not_a_Finding" if r_jusx_dm_000132

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000132", concat(", ", missing_r_jusx_dm_000132)]) if count(missing_r_jusx_dm_000132) > 0

else := "JUSX-DM-000132: check failed — system login password minimum-numerics must be at least 1 (one numeric)"

finding_r_jusx_dm_000132 := {
	"vuln_id": "V-223221",
	"stig_id": "JUSX-DM-000132",
	"severity": "CAT II",
	"rule_title": "For local accounts using password authentication (i.e., the root account and the account of last resort), the Juniper SRX Services Gateway must enforce password complexity by requiring at least one numeric character be used.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000132,
	"detail": detail_r_jusx_dm_000132,
}

# JUSX-DM-000133 | V-223222 | CAT II | machine
# reads: system.login.password.minimum-punctuations
missing_r_jusx_dm_000133 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000133 := false

r_jusx_dm_000133 if {
	count(missing_r_jusx_dm_000133) == 0
	_n(["system", "login", "password", "minimum-punctuations"]) >= 1
}

status_r_jusx_dm_000133 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000133

else := "Open"

detail_r_jusx_dm_000133 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000133", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000133: Not_a_Finding" if r_jusx_dm_000133

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000133", concat(", ", missing_r_jusx_dm_000133)]) if count(missing_r_jusx_dm_000133) > 0

else := "JUSX-DM-000133: check failed — system login password minimum-punctuations must be at least 1 (one special character)"

finding_r_jusx_dm_000133 := {
	"vuln_id": "V-223222",
	"stig_id": "JUSX-DM-000133",
	"severity": "CAT II",
	"rule_title": "For local accounts using password authentication (i.e., the root account and the account of last resort), the Juniper SRX Services Gateway must enforce password complexity by requiring at least one special character be used.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000133,
	"detail": detail_r_jusx_dm_000133,
}

# JUSX-DM-000136 | V-223223 | CAT I | machine
# reads: system.login.password.format
missing_r_jusx_dm_000136 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000136 := false

r_jusx_dm_000136 if {
	count(missing_r_jusx_dm_000136) == 0
	_str(["system", "login", "password", "format"]) in {"sha256", "sha512"}
}

status_r_jusx_dm_000136 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000136

else := "Open"

detail_r_jusx_dm_000136 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000136", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000136: Not_a_Finding" if r_jusx_dm_000136

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000136", concat(", ", missing_r_jusx_dm_000136)]) if count(missing_r_jusx_dm_000136) > 0

else := "JUSX-DM-000136: check failed — system login password format must be sha256 or sha512"

finding_r_jusx_dm_000136 := {
	"vuln_id": "V-223223",
	"stig_id": "JUSX-DM-000136",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway must use the SHA256 or later protocol for password authentication for local accounts using password authentication (i.e., the root account and the account of last resort).",
	"check_type": "machine",
	"status": status_r_jusx_dm_000136,
	"detail": detail_r_jusx_dm_000136,
}

# JUSX-DM-000146 | V-223224 | CAT I | machine
# reads: snmp.v3.usm.local-engine.user[]
missing_r_jusx_dm_000146 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000146 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000146 := _hidden_in_groups({"snmp", "snmp/community", "snmp/trap-group", "snmp/v3/target-parameters", "snmp/v3/usm/local-engine/user"})

r_jusx_dm_000146 if {
	count(missing_r_jusx_dm_000146) == 0
	_full
	_snmp_v3_sha256
	count(groups_r_jusx_dm_000146) == 0
}

default fna_r_jusx_dm_000146 := false

fna_r_jusx_dm_000146 if {
	_na_evidence
	_snmp_absent
	count(groups_r_jusx_dm_000146) == 0
}

status_r_jusx_dm_000146 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_jusx_dm_000146

else := "Not_a_Finding" if r_jusx_dm_000146

else := "Open"

detail_r_jusx_dm_000146 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000146", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000146: Not_Applicable — SNMP not configured: requirement not applicable" if fna_r_jusx_dm_000146

else := "JUSX-DM-000146: Not_a_Finding" if r_jusx_dm_000146

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000146", concat(", ", missing_r_jusx_dm_000146)]) if count(missing_r_jusx_dm_000146) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000146", concat(", ", sort([g | some g in groups_r_jusx_dm_000146]))]) if count(groups_r_jusx_dm_000146) > 0

else := "JUSX-DM-000146: check failed — SNMP must be SNMPv3 with every USM user on authentication-sha256/384/512"

finding_r_jusx_dm_000146 := {
	"vuln_id": "V-223224",
	"stig_id": "JUSX-DM-000146",
	"severity": "CAT I",
	"rule_title": "For nonlocal maintenance sessions using SNMP, the Juniper SRX Services Gateway must use and securely configure SNMPv3 with SHA256 or higher to protect the integrity of maintenance and diagnostic communications.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000146,
	"detail": detail_r_jusx_dm_000146,
}

# JUSX-DM-000147 | V-223225 | CAT I | machine
missing_r_jusx_dm_000147 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000147 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000147 := _hidden_in_groups({"system/services/ssh/macs", "system/services/ssh/protocol-version"})

r_jusx_dm_000147 if {
	count(missing_r_jusx_dm_000147) == 0
	_full
	_ssh_v2_only
	_subset_of(["system", "services", "ssh", "macs"], {"hmac-sha2-512", "hmac-sha2-256"})
	count(groups_r_jusx_dm_000147) == 0
}

status_r_jusx_dm_000147 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000147

else := "Open"

detail_r_jusx_dm_000147 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000147", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000147: Not_a_Finding" if r_jusx_dm_000147

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000147", concat(", ", missing_r_jusx_dm_000147)]) if count(missing_r_jusx_dm_000147) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000147", concat(", ", sort([g | some g in groups_r_jusx_dm_000147]))]) if count(groups_r_jusx_dm_000147) > 0

else := "JUSX-DM-000147: check failed — system services ssh protocol-version must be [v2] only; ssh macs must be only hmac-sha2-512, hmac-sha2-256"

finding_r_jusx_dm_000147 := {
	"vuln_id": "V-223225",
	"stig_id": "JUSX-DM-000147",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway must securely configure SSHv2 FIPS 140-2/140-3 validated Keyed-Hash Message Authentication Code (HMAC) to protect the integrity of maintenance and diagnostic communications for nonlocal maintenance sessions.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000147,
	"detail": detail_r_jusx_dm_000147,
}

# JUSX-DM-000149 | V-223226 | CAT I | machine
# reads: snmp.v3.usm.local-engine.user[].privacy-*
missing_r_jusx_dm_000149 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000149 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000149 := _hidden_in_groups({"snmp", "snmp/community", "snmp/trap-group", "snmp/v3/target-parameters", "snmp/v3/usm/local-engine/user"})

r_jusx_dm_000149 if {
	count(missing_r_jusx_dm_000149) == 0
	_full
	_snmp_v3_aes
	count(groups_r_jusx_dm_000149) == 0
}

default fna_r_jusx_dm_000149 := false

fna_r_jusx_dm_000149 if {
	_na_evidence
	_snmp_absent
	count(groups_r_jusx_dm_000149) == 0
}

status_r_jusx_dm_000149 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_jusx_dm_000149

else := "Not_a_Finding" if r_jusx_dm_000149

else := "Open"

detail_r_jusx_dm_000149 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000149", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000149: Not_Applicable — SNMP not configured: requirement not applicable" if fna_r_jusx_dm_000149

else := "JUSX-DM-000149: Not_a_Finding" if r_jusx_dm_000149

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000149", concat(", ", missing_r_jusx_dm_000149)]) if count(missing_r_jusx_dm_000149) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000149", concat(", ", sort([g | some g in groups_r_jusx_dm_000149]))]) if count(groups_r_jusx_dm_000149) > 0

else := "JUSX-DM-000149: check failed — SNMP must be SNMPv3 with every USM user on privacy-aes128"

finding_r_jusx_dm_000149 := {
	"vuln_id": "V-223226",
	"stig_id": "JUSX-DM-000149",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway must securely configure SNMPv3 with privacy options to protect the confidentiality of nonlocal maintenance and diagnostic communications using SNMP.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000149,
	"detail": detail_r_jusx_dm_000149,
}

# JUSX-DM-000150 | V-223227 | CAT I | machine
missing_r_jusx_dm_000150 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000150 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000150 := _hidden_in_groups({"system/services/ssh/ciphers", "system/services/ssh/key-exchange", "system/services/ssh/protocol-version"})

r_jusx_dm_000150 if {
	count(missing_r_jusx_dm_000150) == 0
	_full
	_ssh_v2_only
	_subset_of(["system", "services", "ssh", "ciphers"], {"aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-cbc", "aes192-cbc", "aes256-cbc", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"})
	_subset_of(["system", "services", "ssh", "key-exchange"], {"ecdh-sha2-nistp521", "ecdh-sha2-nistp384", "ecdh-sha2-nistp256"})
	count(groups_r_jusx_dm_000150) == 0
}

status_r_jusx_dm_000150 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000150

else := "Open"

detail_r_jusx_dm_000150 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000150", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000150: Not_a_Finding" if r_jusx_dm_000150

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000150", concat(", ", missing_r_jusx_dm_000150)]) if count(missing_r_jusx_dm_000150) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000150", concat(", ", sort([g | some g in groups_r_jusx_dm_000150]))]) if count(groups_r_jusx_dm_000150) > 0

else := "JUSX-DM-000150: check failed — system services ssh protocol-version must be [v2] only; ssh ciphers must be AES only; ssh key-exchange must be set to ecdh-sha2-nistp521, ecdh-sha2-nistp384, ecdh-sha2-nistp256 only"

finding_r_jusx_dm_000150 := {
	"vuln_id": "V-223227",
	"stig_id": "JUSX-DM-000150",
	"severity": "CAT I",
	"rule_title": "The Juniper SRX Services Gateway must use SSHv2 with privacy options to protect the confidentiality of maintenance and diagnostic communications for nonlocal maintenance sessions using SSH.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000150,
	"detail": detail_r_jusx_dm_000150,
}

# JUSX-DM-000152 | V-223228 | CAT II | machine+attestation
# reads: security.zones.security-zone[] / functional-zone management host-inbound-traffic system-services
missing_r_jusx_dm_000152 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000152 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000152 := _hidden_in_groups({"security/zones/functional-zone/management", "security/zones/security-zone"})

r_jusx_dm_000152 if {
	count(missing_r_jusx_dm_000152) == 0
	_full
	_zone_services_ssh_only
	input.attest.system_services_only_in_management_zones == true
	count(groups_r_jusx_dm_000152) == 0
}

status_r_jusx_dm_000152 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000152

else := "Open"

detail_r_jusx_dm_000152 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000152", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000152: Not_a_Finding" if r_jusx_dm_000152

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000152", concat(", ", missing_r_jusx_dm_000152)]) if count(missing_r_jusx_dm_000152) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000152", concat(", ", sort([g | some g in groups_r_jusx_dm_000152]))]) if count(groups_r_jusx_dm_000152) > 0

else := "JUSX-DM-000152: check failed — host-inbound-traffic system-services in every zone (and zone interface) must be ssh only; and input.attest.system_services_only_in_management_zones must be true (only zones where management is authorized carry host-inbound-traffic system-services)"

finding_r_jusx_dm_000152 := {
	"vuln_id": "V-223228",
	"stig_id": "JUSX-DM-000152",
	"severity": "CAT II",
	"rule_title": "For nonlocal maintenance sessions, the Juniper SRX Services Gateway must ensure only zones where management functionality is desired have host-inbound-traffic system-services configured.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_dm_000152,
	"detail": detail_r_jusx_dm_000152,
}

# JUSX-DM-000156 | V-223231 | CAT II | machine
# reads: system.login.class[].idle-timeout, system.login.user[].class
missing_r_jusx_dm_000156 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000156 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000156 := _hidden_in_groups({"system/login/class", "system/login/user"})

r_jusx_dm_000156 if {
	count(missing_r_jusx_dm_000156) == 0
	_full
	_idle_timeout_le(10)
	count(groups_r_jusx_dm_000156) == 0
}

status_r_jusx_dm_000156 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000156

else := "Open"

detail_r_jusx_dm_000156 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000156", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000156: Not_a_Finding" if r_jusx_dm_000156

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000156", concat(", ", missing_r_jusx_dm_000156)]) if count(missing_r_jusx_dm_000156) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000156", concat(", ", sort([g | some g in groups_r_jusx_dm_000156]))]) if count(groups_r_jusx_dm_000156) > 0

else := "JUSX-DM-000156: check failed — every login class must set idle-timeout 1..10 minutes and every account must use a configured class"

finding_r_jusx_dm_000156 := {
	"vuln_id": "V-223231",
	"stig_id": "JUSX-DM-000156",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must terminate a device management session after 10 minutes of inactivity, except to fulfill documented and validated mission requirements.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000156,
	"detail": detail_r_jusx_dm_000156,
}

# JUSX-DM-000157 | V-223232 | CAT II | machine+attestation
# reads: system.services.ssh.client-alive-*
missing_r_jusx_dm_000157 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000157 := false

r_jusx_dm_000157 if {
	count(missing_r_jusx_dm_000157) == 0
	_n(["system", "services", "ssh", "client-alive-count-max"]) >= 1
	_n(["system", "services", "ssh", "client-alive-interval"]) >= 1
	input.attest.ssh_keepalive_values_org_defined == true
}

status_r_jusx_dm_000157 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000157

else := "Open"

detail_r_jusx_dm_000157 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000157", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000157: Not_a_Finding" if r_jusx_dm_000157

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000157", concat(", ", missing_r_jusx_dm_000157)]) if count(missing_r_jusx_dm_000157) > 0

else := "JUSX-DM-000157: check failed — system services ssh client-alive-count-max and client-alive-interval must be set; and input.attest.ssh_keepalive_values_org_defined must be true (the keep-alive count and interval are the organization-defined values)"

finding_r_jusx_dm_000157 := {
	"vuln_id": "V-223232",
	"stig_id": "JUSX-DM-000157",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must terminate a device management session if the keep-alive count is exceeded.",
	"check_type": "machine+attestation",
	"status": status_r_jusx_dm_000157,
	"detail": detail_r_jusx_dm_000157,
}

# JUSX-DM-000162 | V-223233 | CAT II | machine
# reads: system.*, system.internet-options
missing_r_jusx_dm_000162 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000162 := false

r_jusx_dm_000162 if {
	count(missing_r_jusx_dm_000162) == 0
	_dos_options
}

status_r_jusx_dm_000162 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000162

else := "Open"

detail_r_jusx_dm_000162 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000162", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000162: Not_a_Finding" if r_jusx_dm_000162

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000162", concat(", ", missing_r_jusx_dm_000162)]) if count(missing_r_jusx_dm_000162) > 0

else := "JUSX-DM-000162: check failed — system no-redirects, no-ping-record-route, no-ping-time-stamp and internet-options icmpv4/icmpv6-rate-limit, no-ipip-path-mtu-discovery, no-source-quench, tcp-drop-synfin-set, no-ipv6-path-mtu-discovery, no-tcp-reset drop-all-tcp"

finding_r_jusx_dm_000162 := {
	"vuln_id": "V-223233",
	"stig_id": "JUSX-DM-000162",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must configure the control plane to protect against or limit the effects of common types of Denial of Service (DoS) attacks on the device itself by configuring applicable system options and internet-options.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000162,
	"detail": detail_r_jusx_dm_000162,
}

# JUSX-DM-000163 | V-223234 | CAT II | machine
# reads: system.services.ssh.connection-limit
missing_r_jusx_dm_000163 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_jusx_dm_000163 := false

r_jusx_dm_000163 if {
	count(missing_r_jusx_dm_000163) == 0
	_ssh_limit_ok(_n(["system", "services", "ssh", "connection-limit"]))
}

status_r_jusx_dm_000163 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000163

else := "Open"

detail_r_jusx_dm_000163 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000163", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000163: Not_a_Finding" if r_jusx_dm_000163

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000163", concat(", ", missing_r_jusx_dm_000163)]) if count(missing_r_jusx_dm_000163) > 0

else := "JUSX-DM-000163: check failed — system services ssh connection-limit must be 4 or declared.ssh_connection_limit (organization-defined)"

finding_r_jusx_dm_000163 := {
	"vuln_id": "V-223234",
	"stig_id": "JUSX-DM-000163",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must limit the number of sessions per minute to an organization-defined number for SSH to protect remote access management from unauthorized access.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000163,
	"detail": detail_r_jusx_dm_000163,
}

# JUSX-DM-000164 | V-223235 | CAT III | machine
# reads: chassis.cluster, declared.service_redundancy_required
missing_r_jusx_dm_000164 := [concat(".", p) | some p in [["config"], ["declared", "service_redundancy_required"]]; not _collected(p)]

default r_jusx_dm_000164 := false

r_jusx_dm_000164 if {
	count(missing_r_jusx_dm_000164) == 0
	input.declared.service_redundancy_required == false
}

r_jusx_dm_000164 if {
	count(missing_r_jusx_dm_000164) == 0
	input.declared.service_redundancy_required == true
	_set(["chassis", "cluster"])
}

status_r_jusx_dm_000164 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000164

else := "Open"

detail_r_jusx_dm_000164 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000164", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000164: Not_a_Finding" if r_jusx_dm_000164

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000164", concat(", ", missing_r_jusx_dm_000164)]) if count(missing_r_jusx_dm_000164) > 0

else := "JUSX-DM-000164: check failed — chassis cluster must be configured when declared.service_redundancy_required is true"

finding_r_jusx_dm_000164 := {
	"vuln_id": "V-223235",
	"stig_id": "JUSX-DM-000164",
	"severity": "CAT III",
	"rule_title": "The Juniper SRX Services Gateway must implement service redundancy to protect against or limit the effects of common types of Denial of Service (DoS) attacks on the device itself.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000164,
	"detail": detail_r_jusx_dm_000164,
}

# JUSX-DM-000165 | V-229029 | CAT II | attestation
missing_r_jusx_dm_000165 := []

default r_jusx_dm_000165 := false

r_jusx_dm_000165 if {
	count(missing_r_jusx_dm_000165) == 0
	input.attest.log_access_limited_to_isso_issm_sa == true
}

status_r_jusx_dm_000165 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000165

else := "Open"

detail_r_jusx_dm_000165 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000165", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000165: Not_a_Finding" if r_jusx_dm_000165

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000165", concat(", ", missing_r_jusx_dm_000165)]) if count(missing_r_jusx_dm_000165) > 0

else := "JUSX-DM-000165: not attested — input.attest.log_access_limited_to_isso_issm_sa must be true (only ISSO, ISSM and SA classes/users can view logs and console alerts)"

finding_r_jusx_dm_000165 := {
	"vuln_id": "V-229029",
	"stig_id": "JUSX-DM-000165",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must reveal log messages or management console alerts only to the ISSO, ISSM, and SA roles).",
	"check_type": "attestation",
	"status": status_r_jusx_dm_000165,
	"detail": detail_r_jusx_dm_000165,
}

# JUSX-DM-000166 | V-223236 | CAT II | machine
# reads: version
missing_r_jusx_dm_000166 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000166 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000166 := _hidden_in_groups({"version"})

r_jusx_dm_000166 if {
	count(missing_r_jusx_dm_000166) == 0
	_full
	_ver_ok
	count(groups_r_jusx_dm_000166) == 0
}

status_r_jusx_dm_000166 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000166

else := "Open"

detail_r_jusx_dm_000166 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000166", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000166: Not_a_Finding" if r_jusx_dm_000166

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000166", concat(", ", missing_r_jusx_dm_000166)]) if count(missing_r_jusx_dm_000166) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000166", concat(", ", sort([g | some g in groups_r_jusx_dm_000166]))]) if count(groups_r_jusx_dm_000166) > 0

else := "JUSX-DM-000166: check failed — the Junos release (configuration version) must be 12.1X46 or later"

finding_r_jusx_dm_000166 := {
	"vuln_id": "V-223236",
	"stig_id": "JUSX-DM-000166",
	"severity": "CAT II",
	"rule_title": "The Juniper SRX Services Gateway must be configured to use Junos 12.1 X46 or later to meet the minimum required version for DoD.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000166,
	"detail": detail_r_jusx_dm_000166,
}

# JUSX-DM-000167 | V-223237 | CAT I | machine
# reads: system.services.web-management
missing_r_jusx_dm_000167 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_jusx_dm_000167 := false

# what an applied configuration group must not say anything about for this rule to pass or not apply
groups_r_jusx_dm_000167 := _hidden_in_groups({"system/services/web-management"})

r_jusx_dm_000167 if {
	count(missing_r_jusx_dm_000167) == 0
	_full
	not _set(["system", "services", "web-management"])
	count(groups_r_jusx_dm_000167) == 0
}

status_r_jusx_dm_000167 := "Open" if not _config_readable

else := "Not_a_Finding" if r_jusx_dm_000167

else := "Open"

detail_r_jusx_dm_000167 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUSX-DM-000167", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUSX-DM-000167: Not_a_Finding" if r_jusx_dm_000167

else := sprintf("%s: evidence missing — %s not collected", ["JUSX-DM-000167", concat(", ", missing_r_jusx_dm_000167)]) if count(missing_r_jusx_dm_000167) > 0

else := sprintf("%s: evidence incomplete — applied configuration group(s) %s not resolved (fetch the configuration with inheritance)", ["JUSX-DM-000167", concat(", ", sort([g | some g in groups_r_jusx_dm_000167]))]) if count(groups_r_jusx_dm_000167) > 0

else := "JUSX-DM-000167: check failed — no system services web-management stanza may exist"

finding_r_jusx_dm_000167 := {
	"vuln_id": "V-223237",
	"stig_id": "JUSX-DM-000167",
	"severity": "CAT I",
	"rule_title": "For nonlocal maintenance sessions, the Juniper SRX Services Gateway must explicitly deny the use of J-Web.",
	"check_type": "machine",
	"status": status_r_jusx_dm_000167,
	"detail": detail_r_jusx_dm_000167,
}

findings := [
	finding_r_jusx_dm_000001,
	finding_r_jusx_dm_000007,
	finding_r_jusx_dm_000015,
	finding_r_jusx_dm_000016,
	finding_r_jusx_dm_000017,
	finding_r_jusx_dm_000018,
	finding_r_jusx_dm_000019,
	finding_r_jusx_dm_000020,
	finding_r_jusx_dm_000021,
	finding_r_jusx_dm_000022,
	finding_r_jusx_dm_000023,
	finding_r_jusx_dm_000024,
	finding_r_jusx_dm_000025,
	finding_r_jusx_dm_000029,
	finding_r_jusx_dm_000030,
	finding_r_jusx_dm_000032,
	finding_r_jusx_dm_000039,
	finding_r_jusx_dm_000040,
	finding_r_jusx_dm_000041,
	finding_r_jusx_dm_000042,
	finding_r_jusx_dm_000043,
	finding_r_jusx_dm_000044,
	finding_r_jusx_dm_000046,
	finding_r_jusx_dm_000055,
	finding_r_jusx_dm_000056,
	finding_r_jusx_dm_000059,
	finding_r_jusx_dm_000060,
	finding_r_jusx_dm_000061,
	finding_r_jusx_dm_000065,
	finding_r_jusx_dm_000077,
	finding_r_jusx_dm_000084,
	finding_r_jusx_dm_000087,
	finding_r_jusx_dm_000094,
	finding_r_jusx_dm_000095,
	finding_r_jusx_dm_000096,
	finding_r_jusx_dm_000097,
	finding_r_jusx_dm_000098,
	finding_r_jusx_dm_000099,
	finding_r_jusx_dm_000105,
	finding_r_jusx_dm_000106,
	finding_r_jusx_dm_000108,
	finding_r_jusx_dm_000109,
	finding_r_jusx_dm_000111,
	finding_r_jusx_dm_000112,
	finding_r_jusx_dm_000113,
	finding_r_jusx_dm_000114,
	finding_r_jusx_dm_000115,
	finding_r_jusx_dm_000124,
	finding_r_jusx_dm_000128,
	finding_r_jusx_dm_000129,
	finding_r_jusx_dm_000130,
	finding_r_jusx_dm_000131,
	finding_r_jusx_dm_000132,
	finding_r_jusx_dm_000133,
	finding_r_jusx_dm_000136,
	finding_r_jusx_dm_000146,
	finding_r_jusx_dm_000147,
	finding_r_jusx_dm_000149,
	finding_r_jusx_dm_000150,
	finding_r_jusx_dm_000152,
	finding_r_jusx_dm_000156,
	finding_r_jusx_dm_000157,
	finding_r_jusx_dm_000162,
	finding_r_jusx_dm_000163,
	finding_r_jusx_dm_000164,
	finding_r_jusx_dm_000165,
	finding_r_jusx_dm_000166,
	finding_r_jusx_dm_000167,
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
