"""Rego helpers for the Juniper EX RTR STIG, part 3: BGP policies (route-filter, route-filter-list, prefix-list-filter),
receive path, management interface."""

EX_POLICY = r'''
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
'''
