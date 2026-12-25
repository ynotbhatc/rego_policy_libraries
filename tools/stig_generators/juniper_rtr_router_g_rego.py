"""Rego helpers for juniper_rtr_router_g (PIM, IGMP/MLD, RP, MSDP)."""

HELPERS = r'''
# ── RTR part G: multicast ──────────────────────────────────────────────────────────────────────
_rt_pim_ifs := [e | some p in _rt_proto("pim"); some e in _entries_in(p, ["interface"]); not _on_in(e, ["disable"])]

_rt_pim_if_ok(e) if {
	_name(e) != "all"
	some n in _rt_decl_list("multicast_interfaces")
	_rt_norm(n) == _rt_norm(_name(e))
}

# every named policy is configured and accepts by some term: a policy without an accept action (a term with no then)
# selects no neighbor, and PIM keeps its default for every neighbor (2026-12-25; it used to pass on existence)
_rt_pim_nbr_pol(e) if {
	pols := _rt_items(e, ["neighbor-policy"])
	count(pols) > 0
	every nm in pols {
		some t in _rt_pterms(_rt_policy(nm))
		_rt_paccept(t)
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
'''
