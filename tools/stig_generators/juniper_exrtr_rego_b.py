"""Rego helpers for the Juniper EX RTR STIG, part 2: what a filter drops (bogons, IPv6 headers, ICMP, management ports,
GTSM, MSDP sources, receive path)."""

EX_DROPS = r'''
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
'''
