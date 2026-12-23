"""Rego helpers for the Juniper RTR STIGs (Router RTR, EX switch RTR); emitted through each platform's "helpers"
field, never through gen_juniper_lib.HELPERS (that string is shared by the other seven Juniper modules).
Every name is prefixed _rt_ so it cannot collide with the shared helpers.
"""

RT_FILTERS = r'''
# ── RTR: declarations and roles ───────────────────────────────────────────────────────────────────
# a declared list holds values only: one null, "", object or list in it leaves the whole declaration unread (a role or an
# interface that cannot be read is not "not held"); router_roles holds the roles the module header names
_rt_decl_list(k) := v if {
	v := input.declared[k]
	is_array(v)
	every x in v {
		_rt_decl_value(k, x)
	}
}

_rt_decl_value(k, x) if {
	k != "router_roles"
	is_string(x)
	x != ""
}

_rt_decl_value(k, x) if {
	k != "router_roles"
	is_number(x)
}

_rt_decl_value("router_roles", x) if x in {"perimeter", "pe", "p", "oobm_gateway", "multicast_edge", "noc_inband"}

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
'''
