"""Rego helpers for the Juniper RTR STIGs, part B: routing protocols, policies, prefix lists, ports."""

RT_ROUTING_BASE = r'''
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

_rt_eff_items(x, k) := [_rt_str(v) | some v in vs] if {
	vs := _rt_as_list(_rt_eff(x, k))
	every v in vs { _rt_str(v) }
}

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
'''

# ── RTR: well-typed protocol roots (a feature-absent Not_Applicable needs them; a wrongly typed stanza or
# list is never read as "feature absent") ──────────────────────────────────────────────────────────
RT_TYPED = r'''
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
'''

RT_ROUTING = RT_ROUTING_BASE + RT_TYPED
