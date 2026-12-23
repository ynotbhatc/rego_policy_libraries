"""Juniper Router RTR V3R2, part E: JUNI-RT-000460 .. 000560 (BGP)."""
from gen_juniper_lib import D, Fx, M, MA, S, seq
from juniper_rtr_common import BB, DEL, DM, decl

N = [None]
G = "protocols.bgp.group"
PS = "policy-options.policy-statement"

HELPERS = r'''
# ── RTR part E: BGP ────────────────────────────────────────────────────────────────────────────
# interfaces whose inet/inet6 subnet holds the neighbor address
_rt_conn_ifs(ip) := [concat(".", [_name(i), _name(u)]) |
	some i in _ifaces
	some u in _units(i)
	some fam in ["inet", "inet6"]
	some a in _rt_items(u, ["family", fam, "address"])
	net.cidr_contains(a, ip) == true
]

# GTSM: the connecting interface's inbound chain drops BGP with TTL other than 255 before any TCP permit
_rt_gtsm_if(n) if {
	ts := _rt_chain(n, "inet", "input")
	some i, t in ts
	_rt_deny(t)
	"179" in _rt_term_ports(t)
	"255" in _rt_items(_rt_from(t), ["ttl-except"])
	_rt_before_permit(ts, i, "tcp")
}

_rt_gtsm(x) if {
	ifs := _rt_conn_ifs(_name(x[2]))
	count(ifs) > 0
	every n in ifs {
		_rt_gtsm_if(n)
	}
}

# distinct authentication per peer AS: a key chain is not shared across peer ASes
_rt_chain_as := {[c, a] | some x in _rt_ebgp_nbrs; c := _rt_eff(x, "authentication-key-chain"); a := _rt_str(_rt_eff(x, "peer-as"))}

_rt_chain_shared if {
	some p in _rt_chain_as
	some q in _rt_chain_as
	p[0] == q[0]
	p[1] != q[1]
}

# prefixes a policy term matches: prefix-list items and route-filter addresses
_rt_pterm_prefixes(t) := {x | some pl in _rt_items(_rt_from(t), ["prefix-list"]); some x in _rt_prefix_items(pl)} | _rt_term_routes(t)

_rt_chain_terms(pols) := [t | some nm in pols; some t in _rt_pterms(_rt_policy(nm))]

_rt_pols_resolved(pols) if {
	every nm in pols {
		_rt_policy(nm)
	}
}

# some rejecting term in the policy chain covers every prefix of want
_rt_rejects_all(pols, want) if {
	_rt_pols_resolved(pols)
	covered := {p | some t in _rt_chain_terms(pols); _rt_reject(t); some p in _rt_pterm_prefixes(t)}
	count(want - covered) == 0
}

# ... and those rejecting terms come before any accepting term
_rt_rejects_first(pols, want) if {
	_rt_rejects_all(pols, want)
	ts := _rt_chain_terms(pols)
	covered := {p | some i, t in ts; _rt_reject(t); every j, u in ts { _rt_pacc_after(i, j, u) }; some p in _rt_pterm_prefixes(t)}
	count(want - covered) == 0
}

_rt_pacc_after(i, j, _) if j >= i

_rt_pacc_after(i, j, u) if {
	j < i
	not _rt_paccept(u)
}

# a policy in the chain accepts listed prefixes (prefix-list / route-filter / as-path k) and ends rejecting all else
_rt_allow_list_pol(pols, k) if {
	_rt_pols_resolved(pols)
	some nm in pols
	p := _rt_policy(nm)
	some t in _rt_pterms(p)
	_rt_paccept(t)
	count(_rt_items(_rt_from(t), [k])) > 0
	_rt_pols_default_reject([nm])
}

_rt_ce_nbrs := [x | some x in _rt_ebgp_nbrs; _name(x[2]) in {_rt_str(c) | some c in _rt_decl_list("ce_bgp_neighbors")}]

_rt_ce_declared_ok if {
	is_array(input.declared.ce_bgp_neighbors)
	count(_rt_ce_nbrs) == count(input.declared.ce_bgp_neighbors)
}

# prefix limit on every unicast family the neighbor runs (inet when no family stanza)
_rt_plim_ok(x) if {
	fam := _rt_eff(x, "family")
	is_object(fam)
	fs := [f | some f in ["inet", "inet6"]; _get(fam, [f])]
	count(fs) > 0
	every f in fs {
		_rt_plim(fam[f])
	}
}

_rt_plim(f) if {
	some k in ["prefix-limit", "accepted-prefix-limit"]
	_n_in(f, ["unicast", k, "maximum"]) > 0
}

# a route-filter rejecting prefixes longer than /24 (prefix-length-range /N-/32 with N <= 25)
_rt_long_reject(pols) if {
	_rt_pols_resolved(pols)
	some t in _rt_chain_terms(pols)
	some r in _rt_raw(_rt_from(t), ["route-filter"])
	_rt_rf_addr(r) == "0.0.0.0/0"
	rng := regex.find_all_string_submatch_n(`^/([0-9]+)-/32$`, _str_in(r, ["prefix-length-range"]), 1)
	to_number(rng[0][1]) <= 25
	_rt_rf_rejects(t, r)
}

_rt_eff_on(x, k) if _flagval(_rt_eff(x, k))

_rt_rf_rejects(t, _) if _rt_reject(t)

_rt_rf_rejects(_, r) if _on_in(r, ["reject"])
'''

EXT, CUST = f"{G}.EXT", f"{G}.CUST1"


def ebgp_all(cond, expect, bads, decls=(), **kw):
    return DM([[f"every x in _rt_ebgp_nbrs {{\n\t\t{cond}\n\t}}"]], expect, bads, list(decls), full=True, **kw)


RULES = {
    "JUNI-RT-000460": ebgp_all("_rt_gtsm(x)", "every eBGP neighbor's connecting interface must drop BGP (port 179) with ttl-except 255 before any TCP permit",
                               [DEL("firewall.family.inet.filter.EXT_IN.term", "GTSM"),
                                S("firewall.family.inet.filter.CE_IN.term.GTSM.from.ttl-except", [254]),
                                S(f"{EXT}.neighbor", [{"name": "198.18.0.1"}])],
                               reads="eBGP neighbors, interfaces' addresses and inbound filters"),
    "JUNI-RT-000470": MA(DM([["every x in _rt_ebgp_nbrs {\n\t\t_rt_bgp_auth(x)\n\t}", "not _rt_chain_shared"]], "every eBGP neighbor must authenticate and no key chain may be shared across peer ASes",
                                  [D(f"{EXT}.authentication-key-chain"), S(f"{CUST}.authentication-key-chain", "BGP_KEY")],
                                  [], full=True, reads="protocols.bgp authentication-key / authentication-key-chain, peer-as"),
                         "bgp_keys_unique_per_as", "each peer AS uses a unique key (salted secrets cannot be compared from the configuration)"),
    "JUNI-RT-000480": ebgp_all("_rt_rejects_all(_rt_pols(x, \"import\"), _rt_bogons)",
                               "every eBGP neighbor's import policy chain must reject (prefix-list or route-filter) all 14 bogon prefixes",
                               [DEL("policy-options.prefix-list.BOGONS.prefix-list-item", "240.0.0.0/4"), D(f"{EXT}.import"),
                                S(f"{EXT}.import", ["NO_SUCH_POLICY", "EBGP_IN"])],
                               reads="eBGP import policies, policy-options"),
    "JUNI-RT-000490": ebgp_all("count(_rt_decl_list(\"local_prefixes\")) > 0\n\t\t_rt_rejects_all(_rt_pols(x, \"import\"), {p | some p in _rt_decl_list(\"local_prefixes\")})",
                               "every eBGP neighbor's import policy chain must reject every declared local-AS prefix",
                               [DEL(f"{PS}.EBGP_IN.term", "REJECT_OURS"), decl(local_prefixes=["203.0.113.0/25", "203.0.113.128/25"]),
                                decl(local_prefixes="203.0.113.0/25"), decl(local_prefixes=[]), decl(local_prefixes=["203.0.113.0/25", None])],
                               decls=["local_prefixes"], reads="eBGP import policies, declared.local_prefixes"),
    "JUNI-RT-000500": MA(DM([["_rt_ce_declared_ok", "every x in _rt_ce_nbrs {\n\t\t_rt_allow_list_pol(_rt_pols(x, \"import\"), \"prefix-list\")\n\t}"]],
                            "every declared CE BGP neighbor (an eBGP neighbor) must import through a policy that accepts listed prefixes and rejects all else",
                            [DEL(f"{PS}.FILTER_CUST1.term", "REJECT_OTHER"), S(f"{CUST}.import", ["EBGP_IN"]),
                             decl(ce_bgp_neighbors=["192.0.2.99"])], ["ce_bgp_neighbors"], reads="CE neighbors' import policies"),
                         "ce_prefix_lists_match_allocation", "each CE's accepted prefix list holds only that customer's allocation"),
    "JUNI-RT-000510": BB(MA(ebgp_all("_rt_allow_list_pol(_rt_pols(x, \"export\"), \"prefix-list\")",
                                     "every eBGP neighbor's export chain must hold a policy accepting listed prefixes and rejecting all else",
                                     [DEL(f"{PS}.EBGP_OUT.term", "REJECT_OTHER"), D(f"{EXT}.export")], reads="eBGP export policies"),
                            "export_lists_local_and_customer", "the exported prefix lists hold only local-AS and customer prefixes")),
    "JUNI-RT-000520": ebgp_all("_rt_rejects_first(_rt_pols(x, \"export\"), {p | some p in _rt_decl_list(\"core_prefixes\")})",
                               "every eBGP neighbor's export chain must reject every declared IP-core prefix before any accepting term",
                               [DEL(f"{PS}.EBGP_OUT.term", "EXCLUDE_CORE"),
                                Fx(lambda c: [p for p in c["policy-options"]["policy-statement"] if p["name"] == "EBGP_OUT"][0]["term"].reverse())],
                               decls=["core_prefixes"], reads="eBGP export policies, declared.core_prefixes"),
    "JUNI-RT-000530": ebgp_all("_rt_eff_on(x, \"enforce-first-as\")",
                               "enforce-first-as must be set (bgp, group or neighbor) for every eBGP neighbor",
                               [D("protocols.bgp.enforce-first-as")], reads="protocols.bgp enforce-first-as",
                               pass_cases=[seq(D("protocols.bgp.enforce-first-as"), S(f"{EXT}.enforce-first-as", N), S(f"{CUST}.enforce-first-as", N))]),
    "JUNI-RT-000535": BB(MA(DM([["_rt_ce_declared_ok", "every x in _rt_ce_nbrs {\n\t\t_rt_allow_list_pol(_rt_pols(x, \"import\"), \"as-path\")\n\t}"]],
                               "every declared CE BGP neighbor must import through a policy accepting from an as-path and rejecting all else",
                               [S(f"{CUST}.import", ["FILTER_CUST1", "EBGP_IN"]), DEL(f"{PS}.FILTER_AS_CUST1.term", "ELSE_REJECT")],
                               ["ce_bgp_neighbors"], reads="CE neighbors' import policies, policy-options.as-path"),
                            "ce_as_path_matches_customer", "each as-path expression matches only that customer's AS")),
    "JUNI-RT-000540": ebgp_all("_rt_plim_ok(x)", "every eBGP neighbor must have prefix-limit or accepted-prefix-limit maximum on each unicast family",
                               [D(f"{EXT}.family"), S(f"{EXT}.family.inet.unicast.prefix-limit.maximum", 0),
                                S(f"{EXT}.family.inet6", {"unicast": N})], reads="protocols.bgp family inet/inet6 unicast prefix-limit",
                               pass_cases=[S(f"{EXT}.family", {"inet": {"unicast": {"accepted-prefix-limit": {"maximum": "500"}}}})]),
    "JUNI-RT-000550": BB(ebgp_all("_rt_long_reject(_rt_pols(x, \"import\"))",
                                  "every eBGP neighbor's import chain must reject route-filter 0.0.0.0/0 prefix-length-range /N-/32 with N <= 25",
                                  [DEL(f"{PS}.EBGP_IN.term", "NO_LONG"),
                                   S(f"{PS}.EBGP_IN.term.NO_LONG.from.route-filter", [{"address": "0.0.0.0/0", "prefix-length-range": "/26-/32"}])],
                                  reads="eBGP import policies route-filter")),
    "JUNI-RT-000560": M([["every x in _rt_ibgp_nbrs {\n\t\t_rt_eff(x, \"local-address\") in _rt_lo_addrs\n\t}"]],
                        "every iBGP neighbor's local-address must be a lo0 address",
                        [D(f"{G}.IBGP.local-address"), S(f"{G}.IBGP.local-address", "192.0.2.1")],
                        full=True, reads="protocols.bgp internal groups local-address, lo0 addresses"),
}

PROBES = [
    ("JUNI-RT-000480", S(f"{PS}.EBGP_IN.term.REJECT_BOGONS.then", {"accept": N}), "Open"),
    ("JUNI-RT-000530", seq(D("protocols.bgp.enforce-first-as"), S(f"{EXT}.enforce-first-as", N)), "Open"),
]
