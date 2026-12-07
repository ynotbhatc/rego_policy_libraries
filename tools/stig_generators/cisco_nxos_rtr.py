"""Cisco NX-OS Switch RTR STIG V3R4 logic table for gen_cisco.py (every rule against its own check text).

Role-scoped rules (BGP, MPLS, PE, multicast, MSDP) carry no Not Applicable clause in DISA's text, so they are evaluated
over what is configured: a switch with no BGP neighbors has nothing to filter and the rule is Not_a_Finding.
"""
from cisco_na_selectors import typed_selectors
from gen_cisco import R, both, attest, plus_attest, top_line, no_top, cfg, CFG_LINES, CFG_SECS, feature_na, decl_na
from cisco_nxos_rules import NX_HELPERS, NX_CONTRACT, COPP_SPEC

RTR_HELPERS = r'''
# ── RTR helpers ────────────────────────────────────────────────────────────────────────────────
_decl_obj(name) := v if {
	v := input.declared[name]
	is_object(v)
}

_decl_bool(name) := v if {
	v := input.declared[name]
	is_boolean(v)
}

# interfaces running a protocol (child matching re)
_intfs_with(re) := [h | some h in _intf_headers; _kid_has(h, re)]

# every interface running <run> also has a child matching <need>
_all_with_have(run, need) if {
	every h in _intfs_with(run) {
		_kid_has(h, need)
	}
}

# ACL bound to every declared interface of <decl> in <dir>, defined; <test> applied by the caller
_decl_acls(decl, dir) := [a |
	some n in _decl(decl)
	a := _intf_acl(_intf_key(n), dir)
]

_decl_acls_ok(decl, dir) if {
	names := _decl(decl)
	acls := _decl_acls(decl, dir)
	count(acls) == count(names)
	every a in acls {
		_acl_defined(a)
	}
}

# ACL index helpers
_first_idx(es, re) := min([i | some i, e in es; regex.match(re, e)])

# a deny for <re> appears before the first entry matching <permit_re> (or there is no such permit)
_deny_before(es, deny_re, permit_re) if {
	d := _first_idx(es, deny_re)
	ps := [i | some i, e in es; regex.match(permit_re, e)]
	every p in ps {
		d < p
	}
}

# ── BGP ──
_bgp_key := ks[0] if {
	ks := [l | some l in _top; regex.match(`^router bgp [0-9.]+$`, l)]
	count(ks) == 1
}

_bgp_as := _cap(`^router bgp ([0-9.]+)$`, _bgp_key)

# neighbors: path key, address, remote AS (from the header "neighbor A remote-as N" or a "remote-as N" child)
_bgp_nbrs := [{"key": k, "ip": _cap(`> neighbor (\S+)`, k), "ras": _nbr_ras(k)} |
	some k in _sec_keys(`^router bgp [0-9.]+ > neighbor \S+( remote-as \S+)?$`)
]

_bgp_nbr_keys := {k |
	some h in _kids(_bgp_key)
	regex.match(`^neighbor \S+`, h)
	k := concat(" > ", [_bgp_key, h])
}

_nbr_ras(k) := _cap(`remote-as (\S+)$`, k) if regex.match(`remote-as \S+$`, k)

_nbr_ras(k) := _cap(`^remote-as (\S+)$`, _kids_matching(k, `^remote-as \S+$`)[0]) if not regex.match(`remote-as \S+$`, k)

_ebgp := [n | some n in _bgp_nbrs; n.ras != _bgp_as]

_ibgp := [n | some n in _bgp_nbrs; n.ras == _bgp_as]

# every neighbor block has a remote AS (a neighbor without one is unreadable and fails the BGP rules)
_bgp_readable if {
	every k in _bgp_nbr_keys {
		_nbr_ras(k)
	}
	count(_bgp_nbrs) == count(_bgp_nbr_keys)
}

_no_bgp if _top_none(`^router bgp `)

_af(n) := concat(" > ", [n.key, "address-family ipv4 unicast"])

# prefix-list entries "<action> <prefix>[ ge n][ le n]" in sequence order
_plist(name) := [e.rest |
	some e in _sort_by_seq([{"seq": _plist_seq(l), "rest": _plist_rest(l, name)} |
		some l in _top
		startswith(l, concat("", ["ip prefix-list ", name, " "]))
	])
]

_plist_seq(l) := _num(_cap(`\sseq ([0-9]+)\s`, l)) if regex.match(`\sseq [0-9]+\s`, l)

_plist_seq(l) := 0 if not regex.match(`\sseq [0-9]+\s`, l)

_plist_rest(l, name) := regex.replace(substring(l, count(name) + 16, -1), `^seq [0-9]+\s+`, "")

_sort_by_seq(xs) := [x | some s in sort({e.seq | some e in xs}); some x in xs; x.seq == s]

# does prefix-list entry e match the route r/rl? (ge/le as IOS / NX-OS read them)
_opt(w, k) := _num(w[i + 1]) if {
	some i, x in w
	x == k
}

_pl_match(e, r, rl) if {
	w := _words(e)
	q := w[1]
	net.cidr_contains(q, sprintf("%s/%d", [r, rl]))
	ql := _num(split(q, "/")[1])
	_len_ok(w, ql, rl)
}

_len_ok(w, ql, rl) if {
	not _opt(w, "ge")
	not _opt(w, "le")
	rl == ql
}

_len_ok(w, ql, rl) if {
	not _opt(w, "le")
	rl >= _opt(w, "ge")
	rl >= ql
}

_len_ok(w, ql, rl) if {
	not _opt(w, "ge")
	rl >= ql
	rl <= _opt(w, "le")
}

_len_ok(w, _, rl) if {
	rl >= _opt(w, "ge")
	rl <= _opt(w, "le")
}

# the action of the first matching entry; "deny" when nothing matches (implicit deny)
_pl_action(name, r, rl) := _words(ms[0])[0] if {
	ms := [e | some e in _plist(name); _pl_match(e, r, rl)]
	count(ms) > 0
} else := "deny"

_pl_permits(name, r, rl) if _pl_action(name, r, rl) == "permit"

# a route-map as a filter: first clause whose prefix-list matches decides; no clause -> deny
_rm_clauses(rm) := [{"act": _cap(`\s(permit|deny)( [0-9]+)?$`, k), "seq": _rm_seq(k), "pls": [_cap(`^match ip address prefix-list (\S+)$`, m) | some m in _kids_matching(k, `^match ip address prefix-list \S+$`)]} |
	some k in _sec_keys(sprintf(`^route-map %s (permit|deny)( [0-9]+)?$`, [rm]))
]

_rm_seq(k) := _num(_cap(`\s([0-9]+)$`, k)) if regex.match(`\s[0-9]+$`, k)

_rm_seq(k) := 0 if not regex.match(`\s[0-9]+$`, k)

_rm_hit(c, _, _) if count(c.pls) == 0

_rm_hit(c, r, rl) if {
	some pl in c.pls
	_pl_permits(pl, r, rl)
}

_rm_permits(rm, r, rl) if {
	cs := _sort_by_seq(_rm_clauses(rm))
	hits := [c | some c in cs; _rm_hit(c, r, rl)]
	count(hits) > 0
	hits[0].act == "permit"
}

# the filters a neighbor applies in <dir>: prefix-lists and route-maps
_nbr_filter_lines(n, dir) := [c |
	some c in array.concat(_kids(_af(n)), _kids(n.key))
	regex.match(sprintf(`^(prefix-list|route-map) \S+ %s$`, [dir]), c)
]

# the route r/rl is rejected by the neighbor's filters (at least one filter, and one of them denies it)
_nbr_rejects(n, dir, r, rl) if {
	fs := _nbr_filter_lines(n, dir)
	count(fs) > 0
	some f in fs
	_filter_denies(f, r, rl)
}

_filter_denies(f, r, rl) if {
	startswith(f, "prefix-list ")
	not _pl_permits(_words(f)[1], r, rl)
}

_filter_denies(f, r, rl) if {
	startswith(f, "route-map ")
	not _rm_permits(_words(f)[1], r, rl)
}

# a prefix P/len is rejected at its own length, at /24 and at /32 (more-specifics of a bogon count too)
_nbr_rejects_prefix(n, dir, p) if {
	parts := split(p, "/")
	pl := _num(parts[1])
	every rl in {pl, max([pl, 24]), 32} {
		_nbr_rejects(n, dir, parts[0], rl)
	}
}

# every eBGP neighbor rejects, in <dir>, every prefix in ps
_ebgp_filters(dir, ps) if {
	_bgp_readable
	every n in _ebgp {
		every p in ps {
			_nbr_rejects_prefix(n, dir, p)
		}
	}
}

# every permit entry reachable from a neighbor's inbound filters limits prefix length to /24
_permits_le24(name) if {
	every e in _plist(name) {
		_entry_le24(e)
	}
}

_entry_le24(e) if startswith(e, "deny ")

_entry_le24(e) if {
	w := _words(e)
	w[0] == "permit"
	ql := _num(split(w[1], "/")[1])
	ql <= 24
	not _opt(w, "ge")
	not _opt(w, "le")
}

_entry_le24(e) if {
	w := _words(e)
	w[0] == "permit"
	_opt(w, "le") <= 24
}

_nbr_in_plists(n) := {pl |
	some f in _nbr_filter_lines(n, "in")
	some pl in _filter_plists(f)
}

_filter_plists(f) := {_words(f)[1]} if startswith(f, "prefix-list ")

_filter_plists(f) := {pl |
	some c in _rm_clauses(_words(f)[1])
	c.act == "permit"
	some pl in c.pls
} if startswith(f, "route-map ")

# ── routing-protocol authentication ──
_rp_auth_ok if {
	_bgp_auth_ok
	_all_with_have(`^ip router ospf `, `^ip ospf authentication( message-digest)?$`)
	_all_with_have(`^ip router ospf `, `^ip ospf (authentication key-chain|message-digest-key) `)
	every h in _intfs_with(`^ip router eigrp \S+`) {
		_eigrp_auth(h)
	}
	_all_with_have(`^ip router isis `, `^isis authentication-type \S+`)
	_all_with_have(`^ip router rip `, `^ip rip authentication mode md5$`)
}

_bgp_auth_ok if _no_bgp

_bgp_auth_ok if {
	_bgp_readable
	every k in _bgp_nbr_keys {
		_kid_has(k, `^password `)
	}
}

_eigrp_auth(h) if _kid_has(h, `^ip authentication mode eigrp \S+ md5$`)

_eigrp_auth(h) if {
	_kid_none(h, `^ip authentication mode eigrp `)
	inst := _cap(`^ip router eigrp (\S+)$`, _kids_matching(h, `^ip router eigrp \S+$`)[0])
	_kid_has(concat(" ", ["router eigrp", inst]), `^authentication mode md5$`)
}

# authentication keys protected by a cryptographic algorithm (MD5 / HMAC key chain), never clear text
_rp_crypto_ok if {
	_bgp_crypto_ok
	_all_with_have(`^ip router ospf `, `^ip ospf (authentication message-digest|authentication key-chain \S+)$`)
	every h in _intfs_with(`^ip router eigrp \S+`) {
		_eigrp_auth(h)
	}
	_all_with_have(`^ip router isis `, `^isis authentication-type md5`)
	_all_with_have(`^ip router rip `, `^ip rip authentication mode md5$`)
}

_bgp_crypto_ok if _no_bgp

_bgp_crypto_ok if {
	_bgp_readable
	every k in _bgp_nbr_keys {
		_kid_has(k, `^password (3|7) \S+$`)
	}
}

# key chains: every key has accept and send lifetimes with an end, each at most 180 days long
_key_chain_keys := _sec_keys(`^key chain \S+ > key [0-9]+$`)

_lifetime_days(c, kind) := (time.parse_ns(_kl, e) - time.parse_ns(_kl, s)) / 86400000000000 if {
	m := regex.find_all_string_submatch_n(
		sprintf(`^%s-lifetime ([0-9]{2}:[0-9]{2}:[0-9]{2} [A-Z][a-z]{2} [0-9]{2} [0-9]{4}) ([0-9]{2}:[0-9]{2}:[0-9]{2} [A-Z][a-z]{2} [0-9]{2} [0-9]{4})$`, [kind]),
		c, 1,
	)
	count(m) == 1
	s := m[0][1]
	e := m[0][2]
}

_kl := "15:04:05 Jan 02 2006"

_key_lifetimes_ok(k) if {
	every kind in ["accept", "send"] {
		cs := _kids_matching(k, sprintf(`^%s-lifetime `, [kind]))
		count(cs) == 1
		d := _lifetime_days(cs[0], kind)
		is_number(d)
		d > 0
		d <= 180
	}
}

# ── interfaces with an IPv6 address ──
_has_v6(h) if _kid_has(h, `^ipv6 address `)

# ── loopbacks ──
_loopback_with_ip if {
	some h in _intf_headers
	regex.match(`(?i)^interface loopback[0-9]+$`, h)
	_kid_has(h, `^ip address `)
}

# ── MPLS ──
_mpls_ldp if _top_has(`^(feature mpls ldp|mpls ldp configuration)$`)

_mpls if _top_has(`^feature mpls `)

_mpls if count(_intfs_with(`^mpls ip$`)) > 0

# ── multicast / MSDP ──
_msdp_peers := {_cap(`^ip msdp peer (\S+)`, l) | some l in _top_matching(`^ip msdp peer \S+`)}

_msdp_conn(p) := _cap(sprintf(`^ip msdp peer %s connect-source (\S+)`, [p]), ls[0]) if {
	ls := _top_matching(sprintf(`^ip msdp peer %s connect-source \S+`, [p]))
	count(ls) == 1
}

_pim_intfs := _intfs_with(`^ip pim sparse-mode$`)

# route-map <name> exists
_route_map(name) if count(_sec_keys(sprintf(`^route-map %s (permit|deny)`, [name]))) > 0

# QoS: an output service policy on every declared interface; the policy's classes match DSCP and reserve bandwidth
_qos_policy_ok(p) if {
	key := concat(" ", ["policy-map type qos", p])
	cs := _kids_matching(key, `^class \S+$`)
	count(cs) > 1
	every c in cs {
		_kid_has(concat(" > ", [key, c]), `^(priority|bandwidth)( percent)? [0-9]+$`)
	}
	some c in cs
	c != "class class-default"
	cm := concat(" ", ["class-map type qos match-all", trim_prefix(c, "class ")])
	_kid_has(cm, `^match dscp \S+`)
}

_qos_out(h) := _cap(`^service-policy type qos output (\S+)$`, _kids_matching(h, `^service-policy type qos output \S+$`)[0])
'''

BOGON_ACL = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
             "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
             "224.0.0.0/3"]
BOGON_PFX = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
             "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
             "224.0.0.0/4", "240.0.0.0/4"]
LOCAL_AS_PFX = ["203.0.113.0/24"]     # declared local AS space in the fixture (RFC 5737)
CORE_PFX = ["192.0.2.0/24"]           # declared IP core space in the fixture

EXT, INT, CE, OOB, LO = ("interface Ethernet2/2", "interface Ethernet2/4", "interface Ethernet2/1",
                         "interface Ethernet2/7", "interface loopback0")
EXT_ACL = ["5 deny ip any 239.0.0.0/8 log"] + [f"{10 * (i + 1)} deny ip {p} any log" for i, p in enumerate(BOGON_ACL)] + [
    "140 deny icmp any 203.0.113.2/32 fragments log", "150 permit tcp any any established",
    "160 permit tcp 203.0.113.1/32 eq bgp 203.0.113.2/32", "170 permit icmp 203.0.113.1/32 203.0.113.2/32 echo",
    "175 permit tcp 203.0.113.1/32 203.0.113.2/32 eq 639", "180 deny tcp any 203.0.113.2/32 eq 639 log", "190 deny ip any any log"]
EXT_OUT_ACL = ["5 deny ip any 239.0.0.0/8 log", "10 deny tcp any any eq tacacs log", "20 deny tcp any any eq 22 log", "30 deny udp any any eq snmp log",
               "40 deny udp any any eq snmptrap log", "50 deny udp any any eq syslog log",
               "60 permit tcp any any eq www log", "70 deny ip any any log"]
INT_ACL = ["10 deny icmp any 192.0.2.1/32 fragments log", "20 permit udp 192.0.2.0/24 any eq domain",
           "30 permit tcp 192.0.2.0/24 any eq www", "40 permit icmp 192.0.2.0/24 any", "50 deny ip any any log"]
CE_ACL = ["10 deny ip any 192.0.2.0/24 log", "20 permit ip any any"]
BGP = "router bgp 65000"
EBGP = f"{BGP} > neighbor 203.0.113.1"
IBGP = f"{BGP} > neighbor 192.0.2.5"
CEBGP = f"{BGP} > neighbor 198.51.100.2"

RTR_DECL = {"external_interfaces": ["Ethernet2/2"], "internal_interfaces": ["Ethernet2/4"],
            "ce_facing_interfaces": ["Ethernet2/1"], "flow_control_interfaces": ["Ethernet2/4"],
            "inactive_interfaces": ["Ethernet4/12"], "vrf_ngfw_segmentation": False,
            "local_as_prefixes": LOCAL_AS_PFX, "core_prefixes": CORE_PFX, "ce_bgp_neighbors": ["198.51.100.2"],
            "oobm_link_interfaces": ["Ethernet2/7"], "ce_interface_vrfs": {"Ethernet2/1": "CUST1"},
            "vrf_route_targets": {"CUST1": {"import": ["13:13"], "export": ["13:13"]}},
            "vrf_route_distinguishers": {"CUST1": "13:13"}, "vpws_vcids": {}, "vpls_vpn_ids": {},
            "vpls_ce_interfaces": [], "qos_interfaces": ["Ethernet2/2", "Ethernet2/4"], "pim_interfaces": ["Ethernet2/4"],
            "multicast_boundary_interfaces": ["Ethernet2/2"], "multicast_rp": True, "multicast_mode": "asm",
            "multicast_host_interfaces": ["Ethernet2/4"],
            "msdp_peering_interfaces": ["Ethernet2/2"]}


def d(*names):
    return {"declared": {n: RTR_DECL[n] for n in names}}


def ev(*decls):
    return [CFG_LINES, CFG_SECS] + [("declared", x) for x in decls]


INTF_EXT = cfg((EXT, ["no switchport", "ip address 203.0.113.2/30", "ip access-group EXTERNAL_ACL in",
                      "ip access-group EXTERNAL_ACL_OUTBOUND out"]),
               ("ip access-list EXTERNAL_ACL", EXT_ACL), ("ip access-list EXTERNAL_ACL_OUTBOUND", EXT_OUT_ACL))
INTF_INT = cfg((INT, ["no switchport", "ip address 192.0.2.1/24", "ip access-group EGRESS_FILTER in"]),
               ("ip access-list EGRESS_FILTER", INT_ACL))
INTF_CE = cfg((CE, ["no switchport", "vrf member CUST1", "ip address 198.51.100.1/30", "ip access-group BLOCK_TO_CORE in",
                    "ip verify unicast source reachable-via any"]), ("ip access-list BLOCK_TO_CORE", CE_ACL))
BGP_CFG = cfg((BGP, ["router-id 192.0.2.250"]),
              (EBGP, ["remote-as 65001", "password 3 3ec66c90c104ad13"]),
              (f"{EBGP} > address-family ipv4 unicast", ["prefix-list PREFIX_FILTER in", "prefix-list FILTER_CORE_PREFIXES out",
                                                       "maximum-prefix 100000"]),
              (IBGP, ["remote-as 65000", "password 3 7b07d1b3023056a9", "update-source loopback0"]),
              (CEBGP, ["remote-as 64514", "password 3 f07a10cb41db8bb6f8f0a340049a9b02"]),
              (f"{CEBGP} > address-family ipv4 unicast", ["prefix-list PREFIX_FILTER_CUST1 in", "prefix-list CE_PREFIX_ADVERTISEMENTS out",
                                                        "filter-list AS_PATH_CUST1 in", "maximum-prefix 1000"]),
              *[f"ip prefix-list PREFIX_FILTER seq {5 * (i + 1)} deny {p} le 32" for i, p in enumerate(BOGON_PFX + LOCAL_AS_PFX)],
              "ip prefix-list PREFIX_FILTER seq 100 permit 0.0.0.0/0 ge 8 le 24",
              "ip prefix-list FILTER_CORE_PREFIXES seq 5 deny 192.0.2.0/24 le 32",
              "ip prefix-list FILTER_CORE_PREFIXES seq 10 permit 0.0.0.0/0 ge 8 le 24",
              "ip prefix-list PREFIX_FILTER_CUST1 seq 5 permit 192.0.0.0/24",
              "ip prefix-list PREFIX_FILTER_CUST1 seq 10 deny 0.0.0.0/0 le 32",
              "ip prefix-list CE_PREFIX_ADVERTISEMENTS seq 5 permit 192.0.0.0/24",
              "ip prefix-list CE_PREFIX_ADVERTISEMENTS seq 10 permit 203.0.113.0/24",
              "ip prefix-list CE_PREFIX_ADVERTISEMENTS seq 80 deny 0.0.0.0/0 le 32",
              "ip as-path access-list AS_PATH_CUST1 seq 10 permit ^64514$",
              (LO, ["ip address 192.0.2.250/32"]))

RTR_HELPERS += r'''
# internal interface: strict uRPF, or an inbound egress filter naming specific sources
_internal_src_ok(k) if _kid_has(k, `^ip verify unicast source reachable-via rx$`)

_internal_src_ok(k) if _specific_sources(_intf_acl(k, "in"))

# router advertisements suppressed on an IPv6-enabled interface (an interface without IPv6 has none to send)
_ra_ok(k) if _kid_none(k, `^ipv6 address `)

_ra_ok(k) if {
	_kid_has(k, `^ipv6 address `)
	_kid_has(k, `^ipv6 nd suppress-ra$`)
}

# CE neighbors: every declared CE peer is a configured neighbor
_ce_nbrs := ns if {
	ips := _decl("ce_bgp_neighbors")
	_bgp_readable
	ns := [n | some n in _bgp_nbrs; n.ip in ips]
	count(ns) == count(ips)
}

# an interface ACL (in) denies ICMP fragments to the device before any ICMP / IP permit
_icmp_frag_first(a) if _deny_before(_acl(a), `^deny icmp any \S+ fragments( log)?$`, `^permit (icmp|ip) `)

# ACL drops are logged: every deny logs, and the ACL ends with a logged deny-all or a permit-all
_drops_logged(a) if {
	_acl_denies_log(a)
	es := _acl(a)
	regex.match(`^(deny ip any any log|permit ip any any)$`, es[count(es) - 1])
}

# "any" written either way (NX-OS also accepts 0.0.0.0/0)
_any_addr(w) if w in {"any", "0.0.0.0/0"}

# inbound ACL that permits only specific traffic and denies the rest: no entry permits all IP from anywhere to
# anywhere, whatever options follow (log, ...)
_default_deny(a) if {
	_acl_ends_deny_all(a)
	every e in _acl(a) {
		not _permit_all(e)
	}
}

_permit_all(e) if {
	ws := _words(e)
	ws[0] == "permit"
	ws[1] == "ip"
	_any_addr(ws[2])
	_any_addr(ws[3])
}

# egress filter: every permit names a source other than "any"
_specific_sources(a) if {
	_acl_ends_deny_all(a)
	every e in _acl(a) {
		_src_specific(e)
	}
}

_src_specific(e) if not startswith(e, "permit ")

_src_specific(e) if {
	startswith(e, "permit ")
	not _any_addr(_words(e)[2])
}

# outbound ACL drops management traffic: a deny for each port precedes any permit of that port or of all IP
_blocks_mgmt(a) if {
	es := _acl(a)
	every p in ["tacacs", "22", "snmp", "snmptrap", "syslog"] {
		_deny_before(es, sprintf(`^deny (tcp|udp) any any eq %s( log)?$`, [p]), sprintf(`^permit (ip |(tcp|udp) .*eq %s(\s|$))`, [p]))
	}
}

# OOBM ingress ACL: only management protocols and ICMP permitted, everything else denied
_mgmt_only(a) if {
	_acl_ends_deny_all(a)
	every e in _acl(a) {
		_mgmt_entry(e)
	}
}

_mgmt_entry(e) if startswith(e, "deny ")

_mgmt_entry(e) if regex.match(`^permit (tcp .* eq (tacacs|22)|udp .* eq (snmp|snmptrap|ntp)|icmp .*)$`, e)

_deny_all_only(a) if {
	es := _acl(a)
	count(es) > 0
	every e in es {
		regex.match(`^deny ip any any( log)?$`, e)
	}
}

# a multicast boundary ACL denies 239.0.0.0/8 before any permit
_admin_scope_blocked(a) if _deny_before(_acl(a), `^deny ip any 239\.0\.0\.0/8( log)?$`, `^permit `)

'''

ACL_IN = r'_intf_acl(_intf_key(n), "in")'


def each_decl(decl, body, *lines):
    """every declared interface n of <decl>: body lines (with k := interface key)"""
    import re as _re
    head = ["\tk := _intf_key(n)"] if any(_re.search(r"\bk\b", b) for b in body) else []
    return [f'names := _decl("{decl}")', "every n in names {"] + head + ["\t" + b for b in body] + ["}", *lines]


RTR = {
    "CISC-RT-000010": plus_attest(R([each_decl("flow_control_interfaces", ['some dir in ["in", "out"]', "a := _intf_acl(k, dir)", "_acl_ends_deny_all(a)"])],
                                    ev("flow_control_interfaces"), INTF_INT,
                                    [("delc", INT, "ip access-group EGRESS_FILTER in")],
                                    "every declared flow-control interface has an ACL applied (in or out) that ends by "
                                    "denying all other traffic", obj=d("flow_control_interfaces")),
                                  "acls_match_information_flow_policy",
                                  "the ACLs allow and deny traffic per the organization-defined information flow control policy"),
}
RTR["CISC-RT-000010"].update(
    na=['_decl_bool("vrf_ngfw_segmentation") == true'], na_ev=[("declared", "vrf_ngfw_segmentation")],
    na_case=[("obj", {"declared": {"vrf_ngfw_segmentation": True}})],
    na_expect="VRFs segment traffic and force it through next-generation firewalls with ACLs "
              "(input.declared.vrf_ngfw_segmentation)")
RTR["CISC-RT-000010"]["obj"]["declared"]["vrf_ngfw_segmentation"] = False
RTR.update({
    "CISC-RT-000020": R([["_rp_auth_ok"]], [CFG_LINES, CFG_SECS],
                        cfg(BGP_CFG, ("interface Ethernet2/3", ["no switchport", "ip address 192.0.2.9/30",
                                                                 "ip ospf authentication message-digest",
                                                                 "ip ospf authentication key-chain OSPF_KEY",
                                                                 "ip router ospf 1 area 0.0.0.0"]),
                            ("router ospf 1", ["router-id 192.0.2.250"])),
                        [("delc", "interface Ethernet2/3", "ip ospf authentication message-digest")],
                        "every BGP neighbor has a password; every OSPF, EIGRP, IS-IS and RIP interface authenticates "
                        "(OSPF authentication with a key chain or message-digest key, EIGRP/RIP md5, IS-IS authentication-type)"),
    "CISC-RT-000030": R([["count(_key_chain_keys) > 0", "every k in _key_chain_keys {", "\t_key_lifetimes_ok(k)", "}"]],
                        [CFG_SECS],
                        cfg(("key chain OSPF_KEY > key 1", ["key-string 7 070d2e4e4c10",
                                                            "accept-lifetime 00:00:00 Oct 01 2026 01:05:00 Jan 01 2027",
                                                            "send-lifetime 00:00:00 Oct 01 2026 23:59:59 Dec 31 2026",
                                                            "cryptographic-algorithm hmac-sha-256"])),
                        [("sub", "key chain OSPF_KEY > key 1", "send-lifetime 00:00:00 Oct 01 2026 23:59:59 Dec 31 2026",
                          "send-lifetime 00:00:00 Oct 01 2026 23:59:59 Dec 31 2027")],
                        "every key of every key chain has accept-lifetime and send-lifetime with an end, each at most "
                        "180 days (infinite / no end is a finding)"),
    "CISC-RT-000040": R([["_rp_crypto_ok"]], [CFG_LINES, CFG_SECS], BGP_CFG,
                        [("sub", EBGP, "password 3 3ec66c90c104ad13", "password 0 cleartextkey")],
                        "BGP neighbor passwords stored encrypted (type 3/7, MD5 authentication); OSPF message-digest or "
                        "key-chain, EIGRP / RIP md5, IS-IS md5 authentication"),
    "CISC-RT-000050": R([["_no_bgp", "_top_none(`^router (eigrp|isis|rip) `)",
                          "every h in _intfs_with(`^ip router ospf `) {",
                          "\tkc := _cap(`^ip ospf authentication key-chain (\\S+)$`, _kids_matching(h, `^ip ospf authentication key-chain \\S+$`)[0])",
                          '\tks := _sec_keys(sprintf(`^key chain %s > key [0-9]+$`, [kc]))', "\tcount(ks) > 0", "\tevery k in ks {",
                          "\t\t_kid_has(k, `^cryptographic-algorithm hmac-sha-(256|384|512)$`)", "\t}", "}"]],
                        [CFG_LINES, CFG_SECS], {}, [("delc", "key chain OSPF_KEY > key 1", "cryptographic-algorithm hmac-sha-256")],
                        "routing protocol messages authenticated with a FIPS 198-1 HMAC: OSPF with key chains whose keys use "
                        "hmac-sha-256/384/512; BGP, EIGRP, IS-IS and RIP support none, so running any of them is a finding",
                        pass_case=[("del", BGP)],
                        comment="DISA: BGP, RIP, EIGRP and IS-IS support no FIPS 198-1 HMAC, so a switch running them has this\n"
                                "finding; the shared fixture runs BGP (for the BGP rules), so this rule is Open there."),
    "CISC-RT-000060": R([each_decl("inactive_interfaces", ["_kid_has(k, `^shutdown$`)"])], ev("inactive_interfaces"),
                        cfg(("interface Ethernet4/12", ["shutdown", "no switchport"])),
                        [("delc", "interface Ethernet4/12", "shutdown")],
                        "every declared inactive layer 3 interface is shut down", obj=d("inactive_interfaces")),
    "CISC-RT-000080": R([['_kid_none("callhome", `^enable$`)']], [CFG_LINES, CFG_SECS], {},
                        [("set", "callhome", ["email-contact noc@example.com", "enable"])],
                        "call home not enabled (no callhome block with enable)"),
    "CISC-RT-000120": plus_attest(COPP_SPEC, "copp_classification_and_rates_reviewed",
                                  "the CoPP class-map ACLs classify traffic appropriately and each class is policed at an "
                                  "appropriate rate (Steps 2 and 3)"),
    "CISC-RT-000140": R([['every decl in ["external_interfaces", "internal_interfaces"] {', '\tnames := _decl(decl)',
                          "\tevery n in names {", f"\t\t_icmp_frag_first({ACL_IN})", "\t}", "}"]],
                        ev("external_interfaces", "internal_interfaces"), cfg(INTF_EXT, INTF_INT),
                        [("delc", "ip access-list EGRESS_FILTER", INT_ACL[0])],
                        "the inbound ACL of every external and internal interface denies ICMP fragments to the switch "
                        "before any ICMP or IP permit", obj=d("external_interfaces", "internal_interfaces")),
    "CISC-RT-000150": R([each_decl("external_interfaces", ["_kid_has(k, `^no ip arp gratuitous request$`)"])],
                        ev("external_interfaces"), cfg((EXT, ["no ip arp gratuitous request"])),
                        [("delc", EXT, "no ip arp gratuitous request")],
                        "no ip arp gratuitous request on every external interface (enabled by default)",
                        obj=d("external_interfaces")),
    "CISC-RT-000160": R([["every h in _intf_headers {", "\t_kid_none(h, `^ip directed-broadcast(\\s|$)`)", "}"]],
                        [CFG_LINES, CFG_SECS], {}, [("addc", INT, "ip directed-broadcast")],
                        "no interface has ip directed-broadcast"),
    "CISC-RT-000170": R([['_decl_intfs_lack("external_interfaces", `^ip unreachables$`)']], ev("external_interfaces"), {},
                        [("addc", EXT, "ip unreachables")], "no external interface has ip unreachables",
                        obj=d("external_interfaces")),
    "CISC-RT-000190": R([each_decl("external_interfaces", ["_kid_has(k, `^no ip redirects$`)"])], ev("external_interfaces"),
                        cfg((EXT, ["no ip redirects"])), [("delc", EXT, "no ip redirects")],
                        "no ip redirects on every external interface", obj=d("external_interfaces")),
    "CISC-RT-000200": R([["every h in _intf_headers {", "\tevery c in _kids_matching(h, `^ip access-group \\S+ (in|out)$`) {",
                          "\t\t_drops_logged(_words(c)[2])", "\t}", "}"]], [CFG_LINES, CFG_SECS], cfg(INTF_EXT, INTF_INT),
                        [("sub", "ip access-list EXTERNAL_ACL", "190 deny ip any any log", "190 deny ip any any")],
                        "every ACL applied to an interface logs its denies and ends with deny ip any any log (or permit ip "
                        "any any), so every dropped packet is logged"),
    "CISC-RT-000240": R([each_decl("external_interfaces", [f"_default_deny({ACL_IN})"])], ev("external_interfaces"), INTF_EXT,
                        [("delc", EXT, "ip access-group EXTERNAL_ACL in")],
                        "every external interface has an inbound ACL that permits specific traffic only (no permit ip "
                        "any any) and ends with deny ip any any", obj=d("external_interfaces")),
})

EXT_IN = R([each_decl("external_interfaces", [f"_default_deny({ACL_IN})"])], ev("external_interfaces"), INTF_EXT,
           [("delc", EXT, "ip access-group EXTERNAL_ACL in")],
           "every external interface has an inbound ACL that ends with deny ip any any and has no permit ip any any",
           obj=d("external_interfaces"))


def ext_in_attest(key, what):
    return plus_attest(EXT_IN, key, what)


def ce_spec(body, green, bad, expect, kind_attest=None):
    s = R([['ns := _ce_nbrs'] + body], ev("ce_bgp_neighbors"), cfg(BGP_CFG, green), bad, expect, obj=d("ce_bgp_neighbors"))
    return plus_attest(s, *kind_attest) if kind_attest else s


RTR.update({
    "CISC-RT-000250": ext_in_attest("external_acl_matches_interconnection_policy",
                                    "the external inbound ACL permits only the traffic approved between the interconnected "
                                    "networks (destinations, ports, protocols)"),
    "CISC-RT-000260": ext_in_attest("external_acl_sources_and_destinations_authorized",
                                    "every permit in the external inbound ACL names an authorized source and destination"),
    "CISC-RT-000270": R([each_decl("external_interfaces", [f"a := {ACL_IN}", "es := _acl(a)", "every p in " +
                                                           "[" + ", ".join(f'"{x}"' for x in BOGON_ACL) + "] {",
                                                           '\t_deny_before(es, sprintf(`^deny ip %s any( log)?$`, [p]), `^permit `)', "}"])],
                        ev("external_interfaces"), INTF_EXT,
                        [("delc", "ip access-list EXTERNAL_ACL", "20 deny ip 10.0.0.0/8 any log")],
                        "the inbound ACL of every external interface denies each Bogon source prefix DISA lists "
                        f"({', '.join(BOGON_ACL)}) before any permit", obj=d("external_interfaces")),
    "CISC-RT-000310": R([each_decl("internal_interfaces", ["_internal_src_ok(k)"])], ev("internal_interfaces"), INTF_INT,
                        [("delc", INT, "ip access-group EGRESS_FILTER in")],
                        "every internal interface runs strict uRPF (ip verify unicast source reachable-via rx) or has an "
                        "inbound egress ACL whose permits name specific sources and which ends by denying all",
                        obj=d("internal_interfaces")),
    "CISC-RT-000320": ext_in_attest("external_acl_per_dodi_8551_1",
                                    "the external inbound ACL filters traffic per DoD Instruction 8551.1 (PPSM)"),
    "CISC-RT-000330": R([each_decl("external_interfaces", [f"_acl_defined({ACL_IN})"])], ev("external_interfaces"), INTF_EXT,
                        [("delc", EXT, "ip access-group EXTERNAL_ACL in")],
                        "an inbound ACL (defined) on every external interface", obj=d("external_interfaces")),
    "CISC-RT-000340": R([each_decl("internal_interfaces", [f"_acl_defined({ACL_IN})"])], ev("internal_interfaces"), INTF_INT,
                        [("delc", INT, "ip access-group EGRESS_FILTER in")],
                        "an inbound (egress-filter) ACL on every internal interface", obj=d("internal_interfaces")),
    "CISC-RT-000350": top_line(r"^no ip source-route$", "no ip source-route",
                               "no ip source-route (NX-OS drops every other IP option)"),
    "CISC-RT-000360": R([["_top_none(`^feature lldp$`)"],
                         ['_decl_intfs_have("external_interfaces", `^no lldp transmit$`)']],
                        ev("external_interfaces"), {}, [("set", "feature lldp", [])],
                        "LLDP not enabled (no feature lldp), or no lldp transmit on every external interface",
                        obj=d("external_interfaces")),
    "CISC-RT-000370": R([["_top_has(`^no cdp enable$`)"],
                         ['_decl_intfs_have("external_interfaces", `^no cdp enable$`)']],
                        ev("external_interfaces"), cfg((EXT, ["no cdp enable"])), [("delc", EXT, "no cdp enable")],
                        "CDP disabled globally (no cdp enable) or on every external interface (enabled by default)",
                        obj=d("external_interfaces")),
    "CISC-RT-000380": R([['_decl_intfs_lack("external_interfaces", `^ip proxy-arp$`)']], ev("external_interfaces"), {},
                        [("addc", EXT, "ip proxy-arp")], "no external interface has ip proxy-arp",
                        obj=d("external_interfaces")),
    "CISC-RT-000390": R([each_decl("external_interfaces", ['_blocks_mgmt(_intf_acl(k, "out"))'])], ev("external_interfaces"),
                        INTF_EXT, [("delc", "ip access-list EXTERNAL_ACL_OUTBOUND", "20 deny tcp any any eq 22 log")],
                        "every external interface has an outbound ACL denying TACACS+, SSH (22), SNMP, SNMP trap and "
                        "syslog before any permit of them", obj=d("external_interfaces")),
    "CISC-RT-000391": R([['names := _decl("external_interfaces")', "every n in names {", "\tk := _intf_key(n)",
                          "\t_ra_ok(k)", "}"]], ev("external_interfaces"),
                        cfg((EXT, ["ipv6 address 2001:db8:0:1::2/64", "ipv6 nd suppress-ra"])),
                        [("delc", EXT, "ipv6 nd suppress-ra")],
                        "ipv6 nd suppress-ra on every IPv6-enabled external interface", obj=d("external_interfaces")),
    "CISC-RT-000236": R([["every h in _intf_headers {", "\tevery c in _kids_matching(h, `^ipv6 nd hop-limit `) {",
                          "\t\t_num(_cap(`^ipv6 nd hop-limit ([0-9]+)$`, c)) >= 32", "\t}", "}"]],
                        [CFG_LINES, CFG_SECS], cfg((INT, ["ipv6 address 2001:db8:0:2::1/64", "ipv6 nd hop-limit 32"])),
                        [("sub", INT, "ipv6 nd hop-limit 32", "ipv6 nd hop-limit 16")],
                        "every configured ipv6 nd hop-limit is at least 32 (only configured values are checked)"),
    "CISC-RT-000237": R([["every h in _intf_headers {", "\t_kid_none(h, `(?i)^ipv6 address fe[c-f][0-9a-f]:`)", "}"]],
                        [CFG_LINES, CFG_SECS], {}, [("addc", INT, "ipv6 address fec0::1/64")],
                        "no FEC0::/10 (site-local) IPv6 address on any interface"),
    "CISC-RT-000450": R([['names := _decl("oobm_link_interfaces")', "count(names) > 0", "every n in names {",
                          "\tk := _intf_key(n)", '\t_mgmt_only(_intf_acl(k, "in"))', '\t_deny_all_only(_intf_acl(k, "out"))', "}"]],
                        ev("oobm_link_interfaces"),
                        cfg((OOB, ["no switchport", "ip address 192.0.2.22/24", "ip access-group INGRESS_MANAGEMENT_ACL in",
                                   "ip access-group EGRESS_MANAGEMENT_ACL out"]),
                            ("ip access-list INGRESS_MANAGEMENT_ACL", ["10 permit tcp any 192.0.2.22/32 eq tacacs",
                                                                       "20 permit tcp any 192.0.2.22/32 eq 22",
                                                                       "30 permit udp any 192.0.2.22/32 eq snmp",
                                                                       "40 permit udp any 192.0.2.22/32 eq ntp",
                                                                       "50 permit icmp any 192.0.2.22/32",
                                                                       "60 deny ip any any log"]),
                            ("ip access-list EGRESS_MANAGEMENT_ACL", ["10 deny ip any any log"])),
                        [("delc", OOB, "ip access-group EGRESS_MANAGEMENT_ACL out")],
                        "the interface to the OOBM network has an inbound ACL permitting only management protocols and "
                        "ICMP (then deny all) and an outbound ACL denying all transit traffic",
                        obj=d("oobm_link_interfaces"),
                        na=['names := _decl("oobm_link_interfaces")', "count(names) == 0"], na_ev=[("declared", "oobm_link_interfaces")],
                        na_case=[("obj", {"declared": {"oobm_link_interfaces": []}})],
                        na_expect="management access is not through an OOBM interface that is not a true OOBM interface "
                                  "(input.declared.oobm_link_interfaces is [])"),
    "CISC-RT-000470": R([["every k in _sec_keys(`^router bgp `) {", "\t_kid_none(k, `^disable-connected-check$`)", "}"]],
                        [CFG_LINES, CFG_SECS], BGP_CFG, [("addc", EBGP, "disable-connected-check")],
                        "no BGP neighbor has disable-connected-check"),
    "CISC-RT-000480": attest("bgp_unique_key_per_peer_as",
                             "the ISSM and switch administrator confirm a unique key is used for each autonomous system peered with"),
    "CISC-RT-000490": R([[f'_ebgp_filters("in", [{", ".join(chr(34) + x + chr(34) for x in BOGON_PFX)}])']],
                        [CFG_LINES, CFG_SECS], BGP_CFG,
                        [("delc", f"{EBGP} > address-family ipv4 unicast", "prefix-list PREFIX_FILTER in")],
                        "every eBGP neighbor's inbound prefix-list / route-map rejects every Bogon prefix DISA lists "
                        f"({', '.join(BOGON_PFX)}), at its own length, /24 and /32"),
    "CISC-RT-000500": R([['_ebgp_filters("in", _decl("local_as_prefixes"))']], ev("local_as_prefixes"), BGP_CFG,
                        [("delre", r"^ip prefix-list PREFIX_FILTER seq (60|75) ")],
                        "every eBGP neighbor's inbound filter rejects the local AS prefixes (input.declared.local_as_prefixes)",
                        obj=d("local_as_prefixes")),
    "CISC-RT-000510": ce_spec(["every n in ns {", "\tpls := _nbr_in_plists(n)", "\tcount(pls) > 0", "\tevery pl in pls {",
                               '\t\t_pl_action(pl, "0.0.0.0", 0) == "deny"', '\t\tnot _pl_permits(pl, "0.0.0.0", 8)', "\t}", "}"],
                              {}, [("delc", f"{CEBGP} > address-family ipv4 unicast", "prefix-list PREFIX_FILTER_CUST1 in")],
                              "every declared CE neighbor has an inbound prefix-list filter that does not accept arbitrary "
                              "prefixes (only the customer's)",
                              ("ce_inbound_prefix_lists_match_customer_allocations",
                               "each CE neighbor's inbound prefix list permits only the prefixes allocated to that customer")),
    "CISC-RT-000520": ce_spec(["every n in ns {", '\tfs := _nbr_filter_lines(n, "out")', "\tcount(fs) > 0", "\tevery f in fs {",
                               '\t\t_filter_denies(f, "0.0.0.0", 8)', "\t}", "}"],
                              {}, [("delc", f"{CEBGP} > address-family ipv4 unicast", "prefix-list CE_PREFIX_ADVERTISEMENTS out")],
                              "every declared CE neighbor has an outbound prefix filter that does not advertise arbitrary "
                              "prefixes",
                              ("ce_outbound_prefix_lists_customer_and_local_as_only",
                               "the outbound prefix lists to CE peers permit only customer and local AS prefixes")),
    "CISC-RT-000530": R([['_ebgp_filters("out", _decl("core_prefixes"))']], ev("core_prefixes"), BGP_CFG,
                        [("delc", f"{EBGP} > address-family ipv4 unicast", "prefix-list FILTER_CORE_PREFIXES out")],
                        "every eBGP neighbor's outbound filter rejects the IP core prefixes (input.declared.core_prefixes)",
                        obj=d("core_prefixes")),
    "CISC-RT-000540": R([['every k in _sec_keys(`^router bgp `) {', "\t_kid_none(k, `^no enforce-first-as$`)", "}"]],
                        [CFG_LINES, CFG_SECS], BGP_CFG, [("addc", BGP, "no enforce-first-as")],
                        "no enforce-first-as is not configured (enforced by default)"),
    "CISC-RT-000550": ce_spec(["every n in ns {",
                               "\tfl := _cap(`^filter-list (\\S+) in$`, _kids_matching(_af(n), `^filter-list \\S+ in$`)[0])",
                               "\tps := [l | some l in _top_matching(sprintf(`^ip as-path access-list %s (seq [0-9]+ )?permit `, [fl]))]",
                               "\tcount(ps) == 1",
                               '\tregex.match(sprintf(`^ip as-path access-list %s (seq [0-9]+ )?permit "?\\^?%s\\$?"?$`, [fl, n.ras]), ps[0])',
                               "}"],
                              {}, [("delc", f"{CEBGP} > address-family ipv4 unicast", "filter-list AS_PATH_CUST1 in")],
                              "every declared CE neighbor has an inbound filter-list whose as-path access-list permits only "
                              "paths originated by that customer's AS (^<remote-as>$)"),
    "CISC-RT-000560": R([["_bgp_readable", "every n in _ebgp {", "\tc := _kids_matching(_af(n), `^maximum-prefix [0-9]+`)",
                          "\tcount(c) == 1", "\t_num(_cap(`^maximum-prefix ([0-9]+)`, c[0])) > 0", "}"]],
                        [CFG_LINES, CFG_SECS], BGP_CFG,
                        [("delc", f"{EBGP} > address-family ipv4 unicast", "maximum-prefix 100000")],
                        "maximum-prefix <n> (n > 0) for every eBGP neighbor"),
    "CISC-RT-000570": R([["_bgp_readable", "every n in _ebgp {", "\tpls := _nbr_in_plists(n)", "\tcount(pls) > 0",
                          "\tevery pl in pls {", "\t\t_permits_le24(pl)", "\t}", "}"]],
                        [CFG_LINES, CFG_SECS], BGP_CFG,
                        [("del", "ip prefix-list PREFIX_FILTER seq 100 permit 0.0.0.0/0 ge 8 le 24"),
                         ("set", "ip prefix-list PREFIX_FILTER seq 100 permit 0.0.0.0/0 ge 8", [])],
                        "every eBGP neighbor's inbound prefix-lists permit no prefix longer than /24"),
    "CISC-RT-000580": R([["_bgp_readable", "_loopback_with_ip", "every n in _ibgp {",
                          "\t_kid_has(n.key, `(?i)^update-source loopback[0-9]+$`)", "}"]], [CFG_LINES, CFG_SECS], BGP_CFG,
                        [("delc", IBGP, "update-source loopback0")],
                        "a loopback with an IP address, used as update-source for every iBGP neighbor"),
    "CISC-RT-000590": R([["not _mpls_ldp"],
                         ["_mpls_ldp", "_loopback_with_ip",
                          '_kid_none("mpls ldp configuration", `^router-id `)'],
                         ["_mpls_ldp", "_loopback_with_ip",
                          '_kid_has("mpls ldp configuration", `(?i)^router-id (lo|loopback)[0-9]+( force)?$`)']],
                        [CFG_LINES, CFG_SECS], cfg("feature mpls ldp", ("mpls ldp configuration", ["router-id lo0"]),
                                                   (LO, ["ip address 192.0.2.250/32"])),
                        [("sub", "mpls ldp configuration", "router-id lo0", "router-id Ethernet2/4")],
                        "with LDP configured: a loopback with an address, and any LDP router-id is a loopback"),
    "CISC-RT-000600": R([["not _mpls_ldp"],
                         ["_mpls_ldp", "ks := _sec_keys(`^router (ospf|isis)( \\S+)?$`)", "every k in ks {",
                          "\t_kid_has(k, `^mpls ldp sync$`)", "}"]],
                        [CFG_LINES, CFG_SECS], cfg(("router ospf 1", ["mpls ldp sync"])),
                        [("delc", "router ospf 1", "mpls ldp sync")],
                        "with LDP configured: mpls ldp sync under every OSPF and IS-IS process"),
    "CISC-RT-000610": R([["count(_intfs_with(`^mpls traffic-eng tunnels$`)) == 0"],
                         ['_kid_has("ip rsvp", `^signaling refresh reduction`)']],
                        [CFG_LINES, CFG_SECS], {}, [("addc", INT, "mpls traffic-eng tunnels")],
                        "with MPLS TE on any interface: ip rsvp signaling refresh reduction (message pacing) configured"),
    "CISC-RT-000620": R([["not _mpls"], ["_top_has(`^no mpls ip propagate-ttl( (forwarded|local))?$`)"]],
                        [CFG_LINES, CFG_SECS], cfg("no mpls ip propagate-ttl", (INT, ["mpls ip"])),
                        [("del", "no mpls ip propagate-ttl")],
                        "with MPLS configured: no mpls ip propagate-ttl"),
})

RTR_HELPERS += r'''
# VRF route targets of a VRF context (address-family ipv4 unicast), by direction
_vrf_rts(v, dir) := {_cap(sprintf(`^route-target %s (\S+)$`, [dir]), c) |
	some c in _kids(concat(" > ", [concat(" ", ["vrf context", v]), "address-family ipv4 unicast"]))
	regex.match(sprintf(`^route-target %s \S+$`, [dir]), c)
}

_vrfs := [trim_prefix(l, "vrf context ") | some l in _top_matching(`^vrf context \S+$`); l != "vrf context management"]

# the VC ID a pseudowire interface names: "neighbor <ip> <vcid>"
_pw_vcid(pw) := _cap(`^neighbor \S+ ([0-9]+)$`, cs[0]) if {
	cs := _kids_matching(concat(" ", ["interface", pw]), `^neighbor \S+ [0-9]+$`)
	count(cs) == 1
}

_xconnects := [trim_prefix(k, "l2vpn xconnect context ") | some k in _sec_keys(`^l2vpn xconnect context \S+$`)]

_vfis := [trim_prefix(k, "l2vpn vfi context ") | some k in _sec_keys(`^l2vpn vfi context \S+$`)]

_rp_role if _decl_bool("multicast_rp") == true

# the inbound ACL of every MSDP peering interface permits TCP 639 from each MSDP peer and denies it from any other source
_msdp_acls_ok if {
	names := _decl("msdp_peering_interfaces")
	count(names) > 0
	every n in names {
		es := _acl(_intf_acl(_intf_key(n), "in"))
		every p in _msdp_peers {
			_deny_before(es, `^deny tcp any \S+ eq 639( log)?$`, `^permit (ip any any|tcp any \S+ eq 639)`)
			some e in es
			regex.match(sprintf(`^permit tcp %s(/32)? \S+ eq 639$`, [p]), e)
		}
	}
}
'''

QOS = cfg(("class-map type qos match-all C2_VOICE", ["match dscp 47"]), ("class-map type qos match-all VOICE", ["match dscp 46"]),
          ("class-map type qos match-all SCAVENGER", ["match dscp 8"]),
          ("policy-map type qos QOS_POLICY", ["class C2_VOICE", "class VOICE", "class SCAVENGER", "class class-default"]),
          ("policy-map type qos QOS_POLICY > class C2_VOICE", ["priority percent 10"]),
          ("policy-map type qos QOS_POLICY > class VOICE", ["priority percent 15"]),
          ("policy-map type qos QOS_POLICY > class SCAVENGER", ["bandwidth percent 5"]),
          ("policy-map type qos QOS_POLICY > class class-default", ["bandwidth percent 15"]),
          (EXT, ["service-policy type qos output QOS_POLICY"]), (INT, ["service-policy type qos output QOS_POLICY"]))
QOS_SPEC = R([['names := _decl("qos_interfaces")', "every n in names {", "\t_qos_policy_ok(_qos_out(_intf_key(n)))", "}"]],
             ev("qos_interfaces"), QOS, [("delc", INT, "service-policy type qos output QOS_POLICY")],
             "an output QoS service policy on every declared interface whose classes match DSCP values and reserve "
             "priority / bandwidth", obj=d("qos_interfaces"))
MSDP = cfg("feature msdp", "ip msdp peer 203.0.113.1 connect-source loopback0 remote-as 65001",
           "ip msdp password 203.0.113.1 3 3ec66c90c104ad13",
           "ip msdp sa-policy 203.0.113.1 INBOUND_MSDP_SA_FILTER in", "ip msdp sa-policy 203.0.113.1 OUTBOUND_MSDP_SA_FILTER out",
           "ip msdp sa-limit 203.0.113.1 500",
           "ip prefix-list INBOUND_MSDP_SA_FILTER seq 10 deny 224.0.1.39/32",
           "ip prefix-list INBOUND_MSDP_SA_FILTER seq 15 deny 224.0.1.40/32",
           "ip prefix-list INBOUND_MSDP_SA_FILTER seq 20 deny 232.0.0.0/8 le 32",
           "ip prefix-list INBOUND_MSDP_SA_FILTER seq 25 deny 239.0.0.0/8 le 32",
           "ip prefix-list INBOUND_MSDP_SA_FILTER seq 75 permit 0.0.0.0/0 ge 8",
           "ip prefix-list OUTBOUND_MSDP_SA_FILTER seq 10 deny 192.0.2.0/24 le 32",
           "ip prefix-list OUTBOUND_MSDP_SA_FILTER seq 20 permit 0.0.0.0/0 ge 8",
           (LO, ["ip address 192.0.2.250/32"]))
PIM = cfg("feature pim", "ip pim register-policy PIM_REGISTER_FILTER",
          "ip pim spt-threshold infinity group-list prefix-list SPT_GROUPS",
          ("route-map PIM_REGISTER_FILTER deny 10", ["match ip multicast group 239.5.0.0/16"]),
          ("route-map PIM_REGISTER_FILTER permit 20", ["match ip multicast source 192.0.2.6/32"]),
          ("route-map PIM_JOIN_FILTER deny 10", ["match ip multicast group 239.0.0.0/8"]),
          ("route-map PIM_JOIN_FILTER permit 20", ["match ip multicast group 224.0.0.0/4"]),
          (INT, ["ip pim sparse-mode", "ip pim neighbor-policy prefix-list PIM_NEIGHBOR", "ip pim jp-policy PIM_JOIN_FILTER in",
                 "ip igmp version 3", "ip igmp state-limit 500"]))
MSDP_EACH = "every p in _msdp_peers {"

RTR.update({
    "CISC-RT-000630": R([['m := _decl_obj("ce_interface_vrfs")', "count(m) > 0", "every n, v in m {",
                          '\t_kid_has(_intf_key(n), sprintf(`^vrf member %s$`, [v]))', "}"],
                         ['m := _decl_obj("ce_interface_vrfs")', "count(m) == 0", "count(_vrfs) == 0"]],
                        ev("ce_interface_vrfs"), INTF_CE, [("sub", CE, "vrf member CUST1", "vrf member CUST2")],
                        "every CE-facing interface is bound to the VRF the design plan assigns it "
                        "(input.declared.ce_interface_vrfs: interface -> VRF)", obj=d("ce_interface_vrfs")),
    "CISC-RT-000640": R([['m := _decl_obj("vrf_route_targets")', "every v in _vrfs {", "\tm[v]", "}", "every v, rt in m {",
                          '\t_vrf_rts(v, "import") == {x | some x in rt["import"]}',
                          '\t_vrf_rts(v, "export") == {x | some x in rt["export"]}', "}"]],
                        ev("vrf_route_targets"),
                        cfg(("vrf context CUST1", ["rd 13:13", "address-family ipv4 unicast"]),
                            ("vrf context CUST1 > address-family ipv4 unicast", ["route-target import 13:13", "route-target export 13:13"])),
                        [("sub", "vrf context CUST1 > address-family ipv4 unicast", "route-target import 13:13", "route-target import 14:14")],
                        "every VRF's import / export route targets equal the design plan's (input.declared.vrf_route_targets)",
                        obj=d("vrf_route_targets")),
    "CISC-RT-000650": R([['m := _decl_obj("vrf_route_distinguishers")', "every v in _vrfs {",
                          '\t_kid_has(concat(" ", ["vrf context", v]), sprintf(`^rd %s$`, [m[v]]))', "}"]],
                        [CFG_LINES, CFG_SECS, ("declared", "vrf_route_distinguishers")],
                        cfg("feature mpls l3vpn", ("vrf context CUST1", ["rd 13:13"])),
                        [("sub", "vrf context CUST1", "rd 13:13", "rd 99:99")],
                        "every VRF's rd equals the design plan's (input.declared.vrf_route_distinguishers)",
                        obj=d("vrf_route_distinguishers"),
                        na=["_top_none(`^feature mpls l3vpn$`)"], na_ev=[CFG_LINES],
                        na_case=[("del", "feature mpls l3vpn")],
                        na_expect="not an MPLS L3VPN implementation (no feature mpls l3vpn)"),
    "CISC-RT-000660": R([], [CFG_LINES, CFG_SECS],
                        expect="Cisco NX-OS cannot authenticate targeted LDP sessions with a FIPS-approved MAC; DISA's check "
                               "states a finding (CAT III when targeted LDP is authenticated with MD5, else CAT II)",
                        permanent=True,
                        sev_tests=[([("set", "mpls ldp configuration", ["router-id lo0", "password required for LDP_NBR1",
                                                                         "password option 1 for LDP_NBR1 key-chain LDP_KEY"])],
                                    "CAT III"), ([], "CAT II")],
                        sev=['_kid_has("mpls ldp configuration", `^password required( for \\S+)?$`)',
                             '_kid_has("mpls ldp configuration", `^password option [0-9]+ for \\S+ key-chain \\S+$`)',
                             's := "CAT III"']),
    "CISC-RT-000670": plus_attest(R([['m := _decl_obj("vpws_vcids")', "every x in _xconnects {",
                                      '\tpws := [trim_prefix(c, "member ") | some c in _kids(concat(" ", ["l2vpn xconnect context", x])); regex.match(`^member (?i)pseudowire[0-9]+$`, c)]',
                                      "\tcount(pws) > 0", "\tevery pw in pws {", "\t\t_pw_vcid(pw) == m[x]", "\t}", "}"]],
                                    ev("vpws_vcids"), {}, [("set", "l2vpn xconnect context VC55", ["member Ethernet2/9", "member Pseudowire55"]),
                                                           ("set", "interface Pseudowire55", ["neighbor 192.0.2.40 56"])],
                                    "every VPWS xconnect's pseudowire names the VC ID the design assigns "
                                    "(input.declared.vpws_vcids: context -> VC ID)", obj=d("vpws_vcids")),
                                  "vpws_vcids_match_remote_pe",
                                  "the same VC IDs are configured on the remote PE switch of every VPWS attachment circuit"),
    "CISC-RT-000680": R([['m := _decl_obj("vpls_vpn_ids")', "every v in _vfis {",
                          '\t_kid_has(concat(" ", ["l2vpn vfi context", v]), sprintf(`^vpn id %v$`, [m[v]]))', "}",
                          "every k in _sec_keys(`^bridge-domain [0-9]+$`) {", "\tsome c in _kids_matching(k, `^member vfi \\S+$`)",
                          '\ttrim_prefix(c, "member vfi ") in _vfis', "}"]],
                        ev("vpls_vpn_ids"), {}, [("set", "l2vpn vfi context CUST1_VPLS", ["vpn id 999"]),
                                                 ("set", "bridge-domain 100", ["member vfi CUST1_VPLS"])],
                        "every VFI carries the VPN ID the implementation plan assigns (input.declared.vpls_vpn_ids) and "
                        "every bridge domain binds its attachment circuits to a configured VFI", obj=d("vpls_vpn_ids")),
    "CISC-RT-000700": R([['names := _decl("vpls_ce_interfaces")', "every n in names {", "\t_nx_storm_ok(_intf_key(n))", "}"]],
                        ev("vpls_ce_interfaces"), {}, [("set", "interface Ethernet2/5", ["no switchport"]),
                                                       ("obj", {"declared": {"vpls_ce_interfaces": ["Ethernet2/5"]}})],
                        "storm-control broadcast level below 100 on every CE-facing VPLS interface "
                        "(input.declared.vpls_ce_interfaces)", obj=d("vpls_ce_interfaces")),
    "CISC-RT-000710": R([["_top_none(`^no ip igmp snooping$`)", "every k in _sec_keys(`^bridge-domain [0-9]+$`) {",
                          "\t_kid_none(k, `^no ip igmp snooping$`)", "}"]], [CFG_LINES, CFG_SECS], {},
                        [("set", "bridge-domain 100", ["no ip igmp snooping"])],
                        "IGMP snooping not disabled globally or for any VPLS bridge domain"),
    "CISC-RT-000720": R([["every k in _sec_keys(`^bridge-domain [0-9]+$`) {",
                          "\tcs := _kids_matching(k, `^mac limit maximum addresses [0-9]+$`)", "\tcount(cs) == 1",
                          "\t_num(_cap(`([0-9]+)$`, cs[0])) > 0", "}"]], [CFG_LINES, CFG_SECS], {},
                        [("set", "bridge-domain 100", ["member vfi CUST1_VPLS"])],
                        "mac limit maximum addresses <n> on every VPLS bridge domain"),
    "CISC-RT-000730": R([['ps := _decl("core_prefixes")', 'names := _decl("ce_facing_interfaces")', "every n in names {",
                          f"\tes := _acl({ACL_IN})", "\tevery p in ps {",
                          '\t\t_deny_before(es, sprintf(`^deny ip any %s log$`, [p]), `^permit `)', "\t}", "}"]],
                        ev("core_prefixes", "ce_facing_interfaces"), INTF_CE,
                        [("delc", "ip access-list BLOCK_TO_CORE", "10 deny ip any 192.0.2.0/24 log")],
                        "the inbound ACL of every CE-facing / external interface denies and logs traffic to every IP core "
                        "prefix before any permit", obj=d("core_prefixes", "ce_facing_interfaces")),
    "CISC-RT-000740": R([each_decl("ce_facing_interfaces", ["_kid_has(k, `^ip verify unicast source reachable-via any$`)"])],
                        ev("ce_facing_interfaces"), INTF_CE,
                        [("delc", CE, "ip verify unicast source reachable-via any")],
                        "uRPF loose mode (reachable-via any) on every CE-facing interface", obj=d("ce_facing_interfaces")),
    "CISC-RT-000750": top_line(r"^no ip source-route$", "no ip source-route",
                               "no ip source-route (NX-OS drops every other IP option)"),
    "CISC-RT-000760": plus_attest(QOS_SPEC, "qos_policy_per_gig_technical_profile",
                                  "the QoS policy treats mission-critical traffic per the QoS GIG Technical Profile (GTP-0009)"),
    "CISC-RT-000770": plus_attest(dict(QOS_SPEC), "qos_policy_per_gig_technical_profile",
                                  "the QoS policy treats mission-critical traffic per the QoS GIG Technical Profile (GTP-0009)"),
    "CISC-RT-000780": R([['names := _decl("qos_interfaces")', "every n in names {", "\t_scavenger_low(_qos_out(_intf_key(n)))", "}"]],
                        ev("qos_interfaces"), QOS,
                        [("sub", "policy-map type qos QOS_POLICY > class SCAVENGER", "bandwidth percent 5", "priority percent 30")],
                        "the output QoS policy on every declared interface has a class matching DSCP CS1 (scavenger) with "
                        "the smallest bandwidth reservation and no priority", obj=d("qos_interfaces")),
    "CISC-RT-000790": R([['allowed := _decl("pim_interfaces")', "every h in _pim_intfs {",
                          '\tlower(trim_prefix(h, "interface ")) in {lower(x) | some x in allowed}', "}"]],
                        ev("pim_interfaces"), PIM, [("addc", EXT, "ip pim sparse-mode")],
                        "PIM enabled only on the interfaces the multicast topology requires (input.declared.pim_interfaces)",
                        obj=d("pim_interfaces")),
    "CISC-RT-000800": R([["every h in _pim_intfs {", "\t_kid_has(h, `^ip pim neighbor-policy (prefix-list )?\\S+$`)", "}"]],
                        [CFG_LINES, CFG_SECS], cfg(PIM, "ip prefix-list PIM_NEIGHBOR seq 5 permit 192.0.2.2/32",
                                                    "ip prefix-list PIM_NEIGHBOR seq 10 deny 0.0.0.0/0 le 32"),
                        [("delc", INT, "ip pim neighbor-policy prefix-list PIM_NEIGHBOR")],
                        "ip pim neighbor-policy on every PIM interface"),
    "CISC-RT-000810": R([each_decl("multicast_boundary_interfaces", ["_kid_has(k, `^ip pim border$`)",
                                                                     '_admin_scope_blocked(_intf_acl(k, "in"))',
                                                                     '_admin_scope_blocked(_intf_acl(k, "out"))'])],
                        ev("multicast_boundary_interfaces"),
                        cfg(INTF_EXT, (EXT, ["ip pim border"])),
                        [("delc", EXT, "ip pim border")],
                        "every multicast-domain edge interface has ip pim border and inbound and outbound ACLs that deny "
                        "239.0.0.0/8 before any permit", obj=d("multicast_boundary_interfaces")),
    "CISC-RT-000820": R([['_decl_bool("multicast_rp") == false'],
                         ["_rp_role", "rm := _cap(`^ip pim register-policy (\\S+)$`, _top_matching(`^ip pim register-policy \\S+$`)[0])",
                          "_route_map(rm)", "_msdp_acls_ok"]],
                        [CFG_LINES, CFG_SECS, ("declared", "multicast_rp"), ("declared", "msdp_peering_interfaces")],
                        cfg(PIM, MSDP, INTF_EXT),
                        [("del", "ip pim register-policy PIM_REGISTER_FILTER")],
                        "on an RP (input.declared.multicast_rp): ip pim register-policy naming a defined route-map, and the "
                        "MSDP peering interfaces' inbound ACLs permit MSDP (TCP 639) from each peer and deny it from any other "
                        "source (input.declared.msdp_peering_interfaces)", obj=d("multicast_rp", "msdp_peering_interfaces")),
    "CISC-RT-000830": R([['_decl_bool("multicast_rp") == false'],
                         ["_rp_role", "rm := _cap(`^ip pim register-policy (\\S+)$`, _top_matching(`^ip pim register-policy \\S+$`)[0])",
                          "_route_map(rm)"]],
                        [CFG_LINES, CFG_SECS, ("declared", "multicast_rp")], PIM,
                        [("del", "ip pim register-policy PIM_REGISTER_FILTER")],
                        "on an RP: ip pim register-policy naming a defined route-map", obj=d("multicast_rp")),
    "CISC-RT-000840": R([['_decl_bool("multicast_rp") == false'],
                         ["_rp_role", "count(_pim_intfs) > 0", "every h in _pim_intfs {",
                          "\trm := _cap(`^ip pim jp-policy (\\S+)( in)?$`, _kids_matching(h, `^ip pim jp-policy \\S+( in)?$`)[0])",
                          "\t_route_map(rm)", "}"]],
                        [CFG_LINES, CFG_SECS, ("declared", "multicast_rp")], PIM,
                        [("delc", INT, "ip pim jp-policy PIM_JOIN_FILTER in")],
                        "on an RP: ip pim jp-policy (a defined route-map) on every PIM interface", obj=d("multicast_rp")),
})

RTR_HELPERS += r'''
# QoS scavenger class (DSCP CS1 = 8): present, bandwidth-limited and the smallest reservation of the policy
_scavenger_low(p) if {
	key := concat(" ", ["policy-map type qos", p])
	cs := _kids_matching(key, `^class \S+$`)
	some c in cs
	cm := concat(" ", ["class-map type qos match-all", trim_prefix(c, "class ")])
	_kid_has(cm, `^match dscp (8|cs1)$`)
	bw := _bw(concat(" > ", [key, c]))
	_kid_none(concat(" > ", [key, c]), `^priority\b`)
	every o in cs {
		_bw_ge(concat(" > ", [key, o]), bw)
	}
}

_bw(k) := _num(_cap(`^bandwidth percent ([0-9]+)$`, _kids_matching(k, `^bandwidth percent [0-9]+$`)[0]))

_bw_ge(k, _) if _kid_has(k, `^priority\b`)

_bw_ge(k, bw) if _bw(k) >= bw

# IGMP report-policy on every declared multicast host interface, naming a defined route-map
_report_policy_ok if {
	names := _decl("multicast_host_interfaces")
	every n in names {
		k := _intf_key(n)
		rm := _cap(`^ip igmp report-policy (\S+)$`, _kids_matching(k, `^ip igmp report-policy \S+$`)[0])
		_route_map(rm)
	}
}

_ssm_na if {
	m := input.declared.multicast_mode
	m in {"asm", "none"}
}
'''

SSM = ("multicast_mode", )


def ssm_rule(expect):
    return R([['input.declared.multicast_mode == "ssm"', "_report_policy_ok"]],
             ev("multicast_host_interfaces", "multicast_mode"),
             cfg((INT, ["ip igmp report-policy ALLOWED_GROUPS"]),
                 ("route-map ALLOWED_GROUPS permit 10", ["match ip multicast group 233.252.0.0/24"]),
                 ("route-map ALLOWED_GROUPS deny 40", ["match ip multicast group 224.0.0.0/4"])),
             [("delc", INT, "ip igmp report-policy ALLOWED_GROUPS")],
             expect, obj=d("multicast_host_interfaces", "multicast_mode"),
             na=["_ssm_na"], na_ev=[("declared", "multicast_mode")], na_case=[],
             na_expect="Any Source Multicast (or no multicast) is deployed; the check applies to SSM only",
             pass_case=[("obj", {"declared": {"multicast_mode": "ssm"}})], green_na=True)


RTR.update({
    "CISC-RT-000860": ssm_rule("with SSM: ip igmp report-policy (a defined route-map admitting approved groups) on every "
                               "multicast host-facing interface (input.declared.multicast_host_interfaces)"),
    "CISC-RT-000870": ssm_rule("with SSM: ip igmp report-policy (a defined route-map admitting approved sources) on every "
                               "multicast host-facing interface"),
    "CISC-RT-000880": R([['names := _decl("multicast_host_interfaces")', "every n in names {",
                          "\tcs := _kids_matching(_intf_key(n), `^ip igmp state-limit [0-9]+`)", "\tcount(cs) == 1",
                          "\t_num(_cap(`^ip igmp state-limit ([0-9]+)`, cs[0])) > 0", "}"]],
                        ev("multicast_host_interfaces"), PIM, [("delc", INT, "ip igmp state-limit 500")],
                        "ip igmp state-limit <n> on every multicast host-facing interface", obj=d("multicast_host_interfaces")),
    "CISC-RT-000890": R([["_top_none(`^feature pim$`)"], ["_top_has(`^ip pim spt-threshold infinity group-list \\S+`)"]],
                        [CFG_LINES], PIM, [("del", "ip pim spt-threshold infinity group-list prefix-list SPT_GROUPS")],
                        "with PIM enabled: ip pim spt-threshold infinity group-list <list>"),
    "CISC-RT-000900": R([["count(_msdp_peers) == 0"], ["count(_msdp_peers) > 0", "_msdp_acls_ok"]],
                        [CFG_LINES, CFG_SECS, ("declared", "msdp_peering_interfaces")], cfg(MSDP, INTF_EXT),
                        [("delc", "ip access-list EXTERNAL_ACL", "175 permit tcp 203.0.113.1/32 203.0.113.2/32 eq 639")],
                        "the inbound ACL of every MSDP peering interface permits TCP 639 only from the MSDP peers and denies "
                        "it from any other source", obj=d("msdp_peering_interfaces")),
    "CISC-RT-000910": R([[MSDP_EACH, '\t_top_has(sprintf(`^ip msdp password %s \\S+`, [p]))', "}"]],
                        [CFG_LINES], MSDP, [("del", "ip msdp password 203.0.113.1 3 3ec66c90c104ad13")],
                        "ip msdp password for every MSDP peer"),
    "CISC-RT-000920": plus_attest(R([[MSDP_EACH,
                                      "\tpl := _cap(sprintf(`^ip msdp sa-policy %s (\\S+) in$`, [p]), _top_matching(sprintf(`^ip msdp sa-policy %s \\S+ in$`, [p]))[0])",
                                      '\tevery g in [["224.0.1.39", 32], ["224.0.1.40", 32], ["232.0.0.0", 8], ["239.0.0.0", 8]] {',
                                      "\t\tnot _pl_permits(pl, g[0], g[1])", "\t}", "}"]],
                                    [CFG_LINES], MSDP, [("del", "ip prefix-list INBOUND_MSDP_SA_FILTER seq 15 deny 224.0.1.40/32")],
                                    "an inbound ip msdp sa-policy on every MSDP peer whose prefix-list blocks Auto-RP "
                                    "(224.0.1.39, 224.0.1.40), SSM (232/8) and administratively scoped (239/8) groups"),
                                  "msdp_sa_import_policy_blocks_undesirable_sources",
                                  "the SA import filter also blocks the organization's undesirable groups and sources"),
    "CISC-RT-000930": plus_attest(R([[MSDP_EACH, '\t_top_has(sprintf(`^ip msdp sa-policy %s \\S+ out$`, [p]))', "}"]],
                                    [CFG_LINES], MSDP, [("del", "ip msdp sa-policy 203.0.113.1 OUTBOUND_MSDP_SA_FILTER out")],
                                    "an outbound ip msdp sa-policy on every MSDP peer"),
                                  "msdp_sa_export_policy_filters_local_sources",
                                  "the SA export filter blocks local-only multicast sources and groups"),
    "CISC-RT-000940": R([[MSDP_EACH, "\tls := _top_matching(sprintf(`^ip msdp sa-limit %s [0-9]+$`, [p]))", "\tcount(ls) == 1",
                          "\t_num(_cap(`([0-9]+)$`, ls[0])) > 0", "}"]],
                        [CFG_LINES], MSDP, [("del", "ip msdp sa-limit 203.0.113.1 500")], "ip msdp sa-limit <n> for every MSDP peer"),
    "CISC-RT-000950": R([["_loopback_with_ip", MSDP_EACH, "\tregex.match(`(?i)^loopback[0-9]+$`, _msdp_conn(p))", "}"]],
                        [CFG_LINES, CFG_SECS], MSDP,
                        [("del", "ip msdp peer 203.0.113.1 connect-source loopback0 remote-as 65001"),
                         ("set", "ip msdp peer 203.0.113.1 connect-source Ethernet2/2 remote-as 65001", [])],
                        "every MSDP peer uses a loopback (with an address) as connect-source"),
})

# ── Not_Applicable by the library's reading (DISA's text states no N/A clause): the governed feature, protocol or role
# is absent from the well-formed running config, or a correctly typed declaration says the device has none ──
RTR_HELPERS += r"""
# any routing protocol configured (a router process or an interface running one)
_rp_present if _top_has(`^router (bgp|ospf|ospfv3|eigrp|isis|rip) `)

_rp_present if count(_intfs_with(`^ip(v6)? router `)) > 0

_vpls_bds := _sec_keys(`^bridge-domain [0-9]+$`)
"""

_BOTH = [CFG_LINES, CFG_SECS]


def _drop_alts(sid, *absent_lines):
    """remove the alternatives that passed on the feature's absence (the N/A clause takes their place)"""
    RTR[sid]["alts"] = [a for a in RTR[sid]["alts"] if not any(x in a for x in absent_lines)]


def _fna(sid, feature, absent, present, ev=None):
    RTR[sid] = feature_na(RTR[sid], feature, absent, ev or [e for e in _BOTH if e in RTR[sid]["ev"]], present)


_RP_ABSENT = ["_top_none(`^router (bgp|ospf|ospfv3|eigrp|isis|rip) `)", "count(_intfs_with(`^ip(v6)? router `)) == 0"]
for _r in ("CISC-RT-000020", "CISC-RT-000040", "CISC-RT-000050"):
    _fna(_r, "routing protocol", _RP_ABSENT, ["_rp_present"], _BOTH)
    # a routing protocol the checks do not read (OSPFv3, IPv6 interface routing) cannot pass unexamined: fail closed
    RTR[_r]["alts"] = [a + ["_top_none(`^router ospfv3 `)", "count(_intfs_with(`^ipv6 router `)) == 0"]
                       for a in RTR[_r]["alts"]]
    RTR[_r]["expect"] += "; OSPFv3 / IPv6 interface routing is not read by this check and fails it (review by hand)"
for _r in ("CISC-RT-000470", "CISC-RT-000540"):
    _fna(_r, "BGP", ["_no_bgp"], ["_top_has(`^router bgp `)"])
for _r in ("CISC-RT-000490", "CISC-RT-000500", "CISC-RT-000530", "CISC-RT-000560", "CISC-RT-000570"):
    _fna(_r, "eBGP peer", ["_bgp_readable", "count(_ebgp) == 0"], ["count(_ebgp) > 0"], _BOTH)
_drop_alts("CISC-RT-000590", "not _mpls_ldp")
_drop_alts("CISC-RT-000600", "not _mpls_ldp")
for _r in ("CISC-RT-000590", "CISC-RT-000600"):
    _fna(_r, "MPLS LDP", ["not _mpls_ldp"], ["_mpls_ldp"], _BOTH)
_drop_alts("CISC-RT-000610", "count(_intfs_with(`^mpls traffic-eng tunnels$`)) == 0")
_fna("CISC-RT-000610", "MPLS RSVP-TE", ["count(_intfs_with(`^mpls traffic-eng tunnels$`)) == 0"],
     ["count(_intfs_with(`^mpls traffic-eng tunnels$`)) > 0"], _BOTH)
_drop_alts("CISC-RT-000620", "not _mpls")
_fna("CISC-RT-000620", "MPLS", ["not _mpls"], ["_mpls"], _BOTH)
_drop_alts("CISC-RT-000630", "count(_vrfs) == 0")
for _r in ("CISC-RT-000630", "CISC-RT-000640"):
    _fna(_r, "VRF", ["count(_vrfs) == 0"], ["count(_vrfs) > 0"], _BOTH)
_fna("CISC-RT-000670", "VPWS (l2vpn xconnect)", ["count(_xconnects) == 0"], ["count(_xconnects) > 0"], _BOTH)
_fna("CISC-RT-000680", "VPLS (l2vpn vfi)", ["count(_vfis) == 0"], ["count(_vfis) > 0"], _BOTH)
for _r in ("CISC-RT-000710", "CISC-RT-000720"):
    _fna(_r, "VPLS bridge domain", ["count(_vpls_bds) == 0"], ["count(_vpls_bds) > 0"], _BOTH)
_fna("CISC-RT-000800", "PIM", ["count(_pim_intfs) == 0"], ["count(_pim_intfs) > 0"], _BOTH)
_drop_alts("CISC-RT-000890", "_top_none(`^feature pim$`)")
_fna("CISC-RT-000890", "PIM", ["_top_none(`^feature pim$`)"], ["_top_has(`^feature pim$`)"], [CFG_LINES])
_drop_alts("CISC-RT-000900", "count(_msdp_peers) == 0")
for _r in ("CISC-RT-000900", "CISC-RT-000910", "CISC-RT-000920", "CISC-RT-000930", "CISC-RT-000940", "CISC-RT-000950"):
    _fna(_r, "MSDP", ["count(_msdp_peers) == 0"], ["count(_msdp_peers) > 0"],
         [e for e in _BOTH if e in RTR[_r]["ev"]] or [CFG_LINES])
# the shared fixture has no MPLS TE, VPWS, VPLS: those rules are Not_Applicable on it and tested with their own passing case
_PC = {
    "CISC-RT-000610": ([("addc", INT, "mpls traffic-eng tunnels"), ("set", "ip rsvp", ["signaling refresh reduction"])],
                       [("del", "ip rsvp")]),
    "CISC-RT-000670": ([("set", "l2vpn xconnect context VC55", ["member Ethernet2/9", "member Pseudowire55"]),
                        ("set", "interface Pseudowire55", ["neighbor 192.0.2.40 55"]),
                        ("obj", {"declared": {"vpws_vcids": {"VC55": "55"}}})],
                       [("sub", "interface Pseudowire55", "neighbor 192.0.2.40 55", "neighbor 192.0.2.40 56")]),
    "CISC-RT-000680": ([("set", "l2vpn vfi context CUST1_VPLS", ["vpn id 100"]), ("set", "bridge-domain 100", ["member vfi CUST1_VPLS"]),
                        ("obj", {"declared": {"vpls_vpn_ids": {"CUST1_VPLS": 100}}})],
                       [("sub", "l2vpn vfi context CUST1_VPLS", "vpn id 100", "vpn id 999")]),
    "CISC-RT-000700": ([("set", "interface Ethernet2/5", ["no switchport", "storm-control broadcast level 50.00"]),
                        ("obj", {"declared": {"vpls_ce_interfaces": ["Ethernet2/5"]}})],
                       [("delc", "interface Ethernet2/5", "storm-control broadcast level 50.00")]),
    "CISC-RT-000710": ([("set", "bridge-domain 100", ["member vfi CUST1_VPLS"])],
                       [("addc", "bridge-domain 100", "no ip igmp snooping")]),
    "CISC-RT-000720": ([("set", "bridge-domain 100", ["member vfi CUST1_VPLS", "mac limit maximum addresses 1000"])],
                       [("delc", "bridge-domain 100", "mac limit maximum addresses 1000")]),
}
for _r, (_pc, _bad) in _PC.items():
    RTR[_r].update(pass_case=_pc, bad=_bad, green_na=True)
# the multicast RP role declared not held
for _r in ("CISC-RT-000820", "CISC-RT-000830", "CISC-RT-000840"):
    _drop_alts(_r, '_decl_bool("multicast_rp") == false')
    RTR[_r] = feature_na(RTR[_r], "multicast RP role (input.declared.multicast_rp false)",
                         ['_decl_bool("multicast_rp") == false'],
                         [e for e in _BOTH if e in RTR[_r]["ev"]] + [("declared", "multicast_rp")], ["_rp_role"],
                         [("obj", {"declared": {"multicast_rp": False}})])
# a declared list the whole requirement ranges over, declared empty
for _d, _f, _rs in (
        ("external_interfaces", "external (perimeter) interface",
         ("CISC-RT-000150", "CISC-RT-000170", "CISC-RT-000190", "CISC-RT-000240", "CISC-RT-000250", "CISC-RT-000260",
          "CISC-RT-000270", "CISC-RT-000320", "CISC-RT-000330", "CISC-RT-000360", "CISC-RT-000370", "CISC-RT-000380",
          "CISC-RT-000390", "CISC-RT-000391")),
        ("internal_interfaces", "internal (perimeter) interface", ("CISC-RT-000310", "CISC-RT-000340")),
        ("ce_bgp_neighbors", "CE BGP neighbor", ("CISC-RT-000510", "CISC-RT-000520", "CISC-RT-000550")),
        ("ce_facing_interfaces", "CE-facing interface", ("CISC-RT-000730", "CISC-RT-000740")),
        ("vpls_ce_interfaces", "VPLS CE-facing interface", ("CISC-RT-000700",)),
        ("qos_interfaces", "QoS-governed interface", ("CISC-RT-000760", "CISC-RT-000770", "CISC-RT-000780")),
        ("multicast_boundary_interfaces", "multicast boundary interface", ("CISC-RT-000810",)),
        ("multicast_host_interfaces", "multicast host-facing interface", ("CISC-RT-000880",))):
    for _r in _rs:
        RTR[_r] = decl_na(RTR[_r], _d, _f)
# ICMP fragments to the device: the perimeter interfaces it ranges over, both declared empty
RTR["CISC-RT-000140"] = feature_na(
    RTR["CISC-RT-000140"], "external or internal (perimeter) interface",
    ['count(_decl("external_interfaces")) == 0', 'count(_decl("internal_interfaces")) == 0'],
    _BOTH + [("declared", "external_interfaces"), ("declared", "internal_interfaces")],
    ['count(_decl("external_interfaces")) + count(_decl("internal_interfaces")) > 0'],
    [("obj", {"declared": {"external_interfaces": [], "internal_interfaces": []}})])

PLATFORMS = {
    "cisco_nx_os_switch_rtr": {"pkg": "cisco_nx_os_switch_rtr", "platform": "Cisco NX-OS Switch (RTR)",
                               "domains": "[network, cisco]", "unit": "  ", "rules": typed_selectors(RTR), "contract": NX_CONTRACT,
                               "helpers": NX_HELPERS + RTR_HELPERS, "probes": []},
}

EMPTY = [("emptycfg",)]
RTR_PROBES = [(r, EMPTY, "Open") for r in ("CISC-RT-000080", "CISC-RT-000160", "CISC-RT-000237", "CISC-RT-000240",
                                           "CISC-RT-000310", "CISC-RT-000470", "CISC-RT-000540", "CISC-RT-000630",
                                           "CISC-RT-000640", "CISC-RT-000680", "CISC-RT-000710", "CISC-RT-000730",
                                           "CISC-RT-000236", "CISC-RT-000020")] + [
    ("CISC-RT-000240", [("addc", "ip access-list EXTERNAL_ACL", "200 permit ip any any")], "Open"),
    ("CISC-RT-000020", [("set", "router ospfv3 1", [])], "Open"),       # an unchecked protocol cannot pass
    ("CISC-RT-000040", [("set", "router ospfv3 1", [])], "Open"),
    ("CISC-RT-000050", [("set", "router ospfv3 1", [])], "Open"),
    ("CISC-RT-000740", [("sub", CE, "ip verify unicast source reachable-via any",
                         "ip verify unicast source reachable-via any allow-default")], "Open"),   # default route passes all
    ("CISC-RT-000240", [("sub", "ip access-list EXTERNAL_ACL", "170 permit icmp 203.0.113.1/32 203.0.113.2/32 echo",
                         "170 permit ip any any log")], "Open"),                               # permit-all with log
    ("CISC-RT-000240", [("sub", "ip access-list EXTERNAL_ACL", "170 permit icmp 203.0.113.1/32 203.0.113.2/32 echo",
                         "170 permit ip 0.0.0.0/0 any")], "Open"),                             # permit-all spelled 0/0
    ("CISC-RT-000310", [("sub", "ip access-list EGRESS_FILTER", "40 permit icmp 192.0.2.0/24 any",
                         "40 permit icmp 0.0.0.0/0 any")], "Open"),
    ("CISC-RT-000240", [("obj", {"declared": {"external_interfaces": ["Ethernet9/9"]}})], "Open"),
    ("CISC-RT-000310", [("delc", INT, "ip access-group EGRESS_FILTER in"),
                        ("addc", INT, "ip verify unicast source reachable-via rx")], "Not_a_Finding"),
    ("CISC-RT-000310", [("delc", INT, "ip access-group EGRESS_FILTER in"),
                        ("addc", INT, "ip verify unicast source reachable-via any")], "Open"),     # loose mode
    ("CISC-RT-000310", [("delc", INT, "ip access-group EGRESS_FILTER in"),
                        ("addc", INT, "ip verify unicast source reachable-via rx allow-default")], "Open"),
    ("CISC-RT-000310", [("sub", "ip access-list EGRESS_FILTER", "40 permit icmp 192.0.2.0/24 any", "40 permit icmp any any")], "Open"),
    ("CISC-RT-000630", [("obj", {"declared": {"ce_interface_vrfs": ["Ethernet2/1"]}})], "Open"),    # wrong type
    ("CISC-RT-000630", [("delc", CE, "vrf member CUST1")], "Open"),
    ("CISC-RT-000640", [("addc", "vrf context CUST1 > address-family ipv4 unicast", "route-target import 99:99")], "Open"),
    ("CISC-RT-000640", [("set", "vrf context CUST2", ["rd 14:14"])], "Open"),                     # undeclared VRF
    ("CISC-RT-000730", [("sub", "ip access-list BLOCK_TO_CORE", "10 deny ip any 192.0.2.0/24 log", "30 deny ip any 192.0.2.0/24 log"),
                        ("sub", "ip access-list BLOCK_TO_CORE", "20 permit ip any any", "20 permit ip any any")], "Not_a_Finding"),
    ("CISC-RT-000730", [("set", "ip access-list BLOCK_TO_CORE", ["20 permit ip any any", "30 deny ip any 192.0.2.0/24 log"])], "Open"),
    ("CISC-RT-000030", [("sub", "key chain OSPF_KEY > key 1", "accept-lifetime 00:00:00 Oct 01 2026 01:05:00 Jan 01 2027",
                         "accept-lifetime 00:00:00 Oct 01 2026 infinite")], "Open"),
    ("CISC-RT-000030", [("sub", "key chain OSPF_KEY > key 1", "accept-lifetime 00:00:00 Oct 01 2026 01:05:00 Jan 01 2027",
                         "accept-lifetime 00:00:00 Oct 01 2026 00:00:01 Mar 30 2027")], "Open"),     # 180 days + 1 s
    ("CISC-RT-000030", [("sub", "key chain OSPF_KEY > key 1", "accept-lifetime 00:00:00 Oct 01 2026 01:05:00 Jan 01 2027",
                         "accept-lifetime 00:00:00 Oct 01 2026 00:00:00 Mar 30 2027"),
                        ("sub", "key chain OSPF_KEY > key 1", "accept-lifetime 00:00:00 Oct 01 2026 00:00:00 Mar 30 2027",
                         "accept-lifetime 00:00:00 Oct 01 2026 00:00:00 Mar 29 2027")], "Not_a_Finding"),   # exactly 179
    ("CISC-RT-000490", [("sub", f"{EBGP} > address-family ipv4 unicast", "prefix-list PREFIX_FILTER in",
                         "route-map FILTER_PREFIX_MAP in"),
                        ("set", "route-map FILTER_PREFIX_MAP permit 10", ["match ip address prefix-list PREFIX_FILTER"])],
     "Not_a_Finding"),                                                                            # route-map alternative
    ("CISC-RT-000490", [("del", "ip prefix-list PREFIX_FILTER seq 100 permit 0.0.0.0/0 ge 8 le 24"),
                        ("set", "ip prefix-list PREFIX_FILTER seq 1 permit 0.0.0.0/0 ge 8 le 24", [])], "Open"),  # permit first
    ("CISC-RT-000490", [("set", "router bgp 65000 > neighbor 203.0.113.9", ["password 3 0123456789abcdef"])], "Open"),  # no remote-as
    ("CISC-RT-000570", [("del", "ip prefix-list PREFIX_FILTER seq 100 permit 0.0.0.0/0 ge 8 le 24"),
                        ("set", "ip prefix-list PREFIX_FILTER seq 100 permit 0.0.0.0/0 ge 8 le 25", [])], "Open"),
    ("CISC-RT-000040", [("sub", IBGP, "password 3 7b07d1b3023056a9", "password cleartext")], "Open"),
    ("CISC-RT-000020", [("delc", CEBGP, "password 3 f07a10cb41db8bb6f8f0a340049a9b02")], "Open"),
    ("CISC-RT-000236", [("sub", INT, "ipv6 nd hop-limit 32", "ipv6 nd hop-limit 64")], "Not_a_Finding"),
    ("CISC-RT-000237", [("addc", EXT, "ipv6 address FEC0::2/64")], "Open"),
    ("CISC-RT-000550", [("set", "ip as-path access-list AS_PATH_CUST1 seq 20 permit .*", [])], "Open"),
    ("CISC-RT-000590", [("delc", "mpls ldp configuration", "router-id lo0")], "Not_a_Finding"),
    ("CISC-RT-000620", [("del", "no mpls ip propagate-ttl"), ("delc", INT, "mpls ip"), ("delre", r"^feature mpls ")], "Not_Applicable"),
    ("CISC-RT-000660", [("set", "mpls ldp configuration", ["router-id lo0"])], "Open"),
    ("CISC-RT-000860", [("obj", {"declared": {"multicast_mode": "SSM"}})], "Open"),              # unknown mode value
    ("CISC-RT-000450", [("obj", {"declared": {"oobm_link_interfaces": "Ethernet2/7"}})], "Open"),
    ("CISC-RT-000450", [("obj", {"declared": {"oobm_link_interfaces": ""}})], "Open"),
    ("CISC-RT-000010", [("obj", {"declared": {"vrf_ngfw_segmentation": "true"}})], "Not_a_Finding"),  # mistyped: no N/A, rule evaluated
]
PLATFORMS["cisco_nx_os_switch_rtr"]["probes"] = RTR_PROBES
