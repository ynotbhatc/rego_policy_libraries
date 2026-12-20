"""Rego helpers for the Juniper EX Series Switches Router (RTR) STIG, part 1: firewall filters.

Emitted after the Router RTR helpers (RT_FILTERS, RT_ROUTING and every juniper_rtr_router_* HELPERS string), so _rt_*
helpers are callable here; every name defined here is prefixed _ex_ and no _rt_ name is redefined.
"""

EX_FILTERS = r'''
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
'''
