"""Rego helpers for juniper_rtr_router_f (MPLS, LDP, RSVP, PE VRF/VPLS/VPWS, CE-facing, QoS)."""

HELPERS = r'''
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
'''
