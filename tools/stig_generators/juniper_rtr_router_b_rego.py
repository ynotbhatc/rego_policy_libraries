"""Rego helpers for juniper_rtr_router_b (logging, perimeter filters, bogons, gateway, static redistribution, uRPF)."""

HELPERS = r'''
# ── RTR part B ─────────────────────────────────────────────────────────────────────────────────
_rt_fams := {f | some f in object.keys(object.get(_cfg, ["firewall", "family"], {}))} | {"inet"}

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
_rt_addrs(t, k) := {_rt_str(a) | some a in _rt_raw(_rt_from(t), [k]); not _rt_except(a)} if _rt_all_readable(t, k)

_rt_all_readable(t, k) if {
	every a in _rt_raw(_rt_from(t), [k]) { _rt_str(a) }
}

_rt_except(a) if {
	is_object(a)
	_get(a, ["except"])
}

_rt_excepts(t, k) := {_rt_str(a) | some a in _rt_raw(_rt_from(t), [k]); _rt_except(a)} if _rt_all_readable(t, k)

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
'''
