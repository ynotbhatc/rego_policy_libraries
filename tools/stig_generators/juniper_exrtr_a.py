"""Juniper EX RTR V2R1, part A: JUEX-RT-000010 .. 000130 (each written against its own EX check text)."""
from gen_juniper_lib import D, Fx, M, MA, S, seq
from juniper_rtr_common import DEL, DM, decl, every_decl
from juniper_exrtr_common import BB

N = [None]
G = "protocols.bgp.group"
EXT, CUST = f"{G}.EXT", f"{G}.CUST1"
PS = "policy-options.policy-statement"
INTIF = "interfaces.interface.ge-0/1/0.unit.0.family"
EXTIF = "interfaces.interface.ge-0/0/0.unit.0.family"
MS = "protocols.msdp.group.MSDP.peer.192.0.2.251"
AUX = "system.ports.auxiliary"
ROUTE_KEYS = '{"prefix-list", "route-filter", "route-filter-list", "prefix-list-filter"}'

HELPERS = r'''
# ── EX part A ──────────────────────────────────────────────────────────────────────────────────
_ex_urpf_all(n) if {
	fs := _ex_ufams(n)
	count(fs) > 0
	every f in fs {
		_get(_rt_unit(n), ["family", f, "rpf-check"])
	}
}

# MSDP SA limit: the global, group and peer limits all apply; one must be set and every one set must be 1..1000000
_ex_sa_levels(x) := [l | some o in [x[0], x[1], x[2]]; l := _get(o, ["active-source-limit"])]

_ex_sa_limit(x) if {
	ls := _ex_sa_levels(x)
	count(ls) > 0
	every l in ls {
		m := _n_in(l, ["maximum"])
		is_number(m)
		m >= 1
		m <= 1000000
	}
}

# PIM: a stanza with "disable" runs no PIM; interfaces with "disable" run none
_ex_pim_on := [p | some p in _rt_proto("pim"); not _on_in(p, ["disable"])]

_ex_pim_ifs := [e | some p in _ex_pim_on; some e in _entries_in(p, ["interface"]); not _on_in(e, ["disable"])]
'''


def _rfl_drop(name, addr):
    def f(c):
        lst = [x for x in c["policy-options"]["route-filter-list"] if x["name"] == name][0]["route-filter"]
        lst[:] = [e for e in lst if e["address"] != addr]
    return Fx(f)


def _exact(name):
    """route-filter-list entries matched exact instead of orlonger (more-specific bogons would be accepted)"""
    def f(c):
        for e in [x for x in c["policy-options"]["route-filter-list"] if x["name"] == name][0]["route-filter"]:
            e.pop("orlonger", None)
            e["exact"] = N
    return f


def ebgp(cond, expect, bads, decls=(), pre=(), **kw):
    return DM([list(pre) + [f"every x in _rt_ebgp_nbrs {{\n\t\t{cond}\n\t}}"]], expect, bads, list(decls), full=True, **kw)


NO_TN3 = _rfl_drop("EX_BOGON4", "203.0.113.0/24")
V6FAM = S(f"{EXT}.family.inet6", {"unicast": {"prefix-limit": {"maximum": 100}}})

RULES = {
    # 010: stateless filters allow/deny by address, port and protocol; filter on the ingress of internal interfaces, list ends deny-all.
    "JUEX-RT-000010": BB(MA(DM([every_decl("internal_interfaces", '_ex_dd_all(n, "input")')],
                               "every declared internal interface must have an inbound filter for each configured family (inet, inet6) "
                               "whose reachable permits all match specific traffic; a filter list must end in a deny-all filter",
                               [D(f"{INTIF}.inet.filter"), S("firewall.family.inet.filter.INT_IN.term.DENY_ALL", {"name": "DENY_ALL", "then": {"accept": N}}),
                                S(f"{INTIF}.inet6", {"address": [{"name": "2001:db8:5::1/64"}]}), decl(internal_interfaces=[]),
                                S(f"{INTIF}.inet.filter", {"input-list": ["INT_IN", "INT_IN"]})],
                               ["internal_interfaces"], reads="internal interfaces' family inet/inet6 filter input / input-list, firewall filters",
                               pass_cases=[Fx(lambda c: [f for f in c["firewall"]["family"]["inet"]["filter"] if f["name"] == "INT_IN"][0]["term"].pop())]),
                            "flow_control_policy_enforced", "the permitted addresses, ports and protocols implement the organization's flow control policy")),
    # 020: every eBGP neighbor's effective import chain rejects (route-filter-list / route-filter / prefix-list-filter, orlonger) every
    # minimum bogon prefix (IPv6 too where the neighbor runs inet6) before any accepting term.
    "JUEX-RT-000020": ebgp('_ex_rejects_first(_rt_pols(x, "import"), _ex_nbr_bogons(x), "orlonger")',
                           "every eBGP neighbor's effective import policy chain must reject, orlonger, every minimum bogon prefix (15 IPv4; "
                           "17 IPv6 where the neighbor runs inet6) in a route-only term ahead of any accepting term",
                           [_rfl_drop("EX_BOGON4", "192.88.99.0/24"), D(f"{EXT}.import"), S(f"{EXT}.import", ["EX_EXT_ACCEPT", "EX_BGP_DISCARD"]),
                            S(f"{EXT}.import", ["NO_SUCH", "EX_BGP_DISCARD", "EX_EXT_ACCEPT"]),
                            seq(V6FAM, S(f"{PS}.EX_BGP_DISCARD.term.BOGONS.from", {"route-filter-list": [{"name": "EX_BOGON4"}]})),
                            Fx(_exact("EX_BOGON4")),
                            S(f"{PS}.EX_BGP_DISCARD.term.BOGONS.from", {"route-filter-list": [{"name": "EX_BOGON4"}, {"name": "EX_BOGON6"}],
                                                                       "protocol": ["static"]})],
                           reads="eBGP neighbors' effective import (neighbor, else group, else global), policy-options",
                           pass_cases=[V6FAM]),
    # 030: every eBGP neighbor's effective import chain rejects every declared local-AS prefix (orlonger) before any accept.
    "JUEX-RT-000030": ebgp('_ex_rejects_first(_rt_pols(x, "import"), {p | some p in _rt_decl_list("local_prefixes")}, "orlonger")',
                           "every eBGP neighbor's effective import chain must reject, orlonger, every declared local-AS prefix ahead of any accept",
                           # the fixture's local prefix lies in TEST-NET-3, which the bogon term also rejects: drop that bogon entry first
                           [seq(NO_TN3, DEL(f"{PS}.EX_BGP_DISCARD.term", "LOCAL")),
                            seq(NO_TN3, decl(local_prefixes=["203.0.113.0/25", "203.0.113.128/25"])), decl(local_prefixes=[]),
                            decl(local_prefixes="203.0.113.0/25")],
                           decls=["local_prefixes"], pre=['count(_rt_decl_list("local_prefixes")) > 0'],
                           reads="eBGP import policies, declared.local_prefixes"),
    # 040: CE neighbors import through an allow-list (customer prefixes accepted, all else rejected) that is reached.
    "JUEX-RT-000040": MA(DM([["_rt_ce_declared_ok", f"every x in _rt_ce_nbrs {{\n\t\t_ex_allow_pol(_rt_pols(x, \"import\"), {ROUTE_KEYS})\n\t}}"]],
                            "every declared CE BGP neighbor (an eBGP neighbor) must import through a policy, not preceded by any accepting "
                            "policy, whose accepting terms all match listed prefixes and which ends in an unconditional reject",
                            [DEL(f"{PS}.EX_CUST1_IN.term", "ELSE"), S(f"{CUST}.import", ["EX_BGP_DISCARD", "EX_EXT_ACCEPT"]),
                             S(f"{CUST}.import", ["EX_EXT_ACCEPT", "EX_CUST1_IN"]), decl(ce_bgp_neighbors=["192.0.2.99"]),
                             decl(ce_bgp_neighbors="192.0.2.66")],
                            ["ce_bgp_neighbors"], full=True, reads="CE neighbors' effective import policies, policy-options"),
                         "ce_prefix_lists_match_allocation", "each CE's accepted prefixes are only those allocated to that customer"),
    # 050: every eBGP neighbor's effective export chain holds an allow-list (customer / local prefixes accepted, all else rejected).
    "JUEX-RT-000050": BB(MA(ebgp(f'_ex_allow_pol(_rt_pols(x, "export"), {ROUTE_KEYS})',
                                 "every eBGP neighbor's effective export chain must hold a reached policy whose accepting terms all match listed "
                                 "prefixes and which ends in an unconditional reject",
                                 [DEL(f"{PS}.EX_EXPORT.term", "DEFAULT"), D(f"{EXT}.export"), S(f"{EXT}.export", ["EX_EXT_ACCEPT", "EX_EXPORT"])],
                                 reads="eBGP export policies, policy-options"),
                            "export_lists_local_and_customer", "the exported prefixes are only the local AS's and its customers'")),
    # 060: enforce-first-as for every eBGP neighbor (global or group level; a neighbor-level statement is also honoured).
    "JUEX-RT-000060": ebgp('_rt_eff_on(x, "enforce-first-as")', "enforce-first-as must apply to every eBGP neighbor (bgp or group level)",
                           [D("protocols.bgp.enforce-first-as"), S("protocols.bgp.enforce-first-as", {"@": {"inactive": True}})],
                           reads="protocols.bgp enforce-first-as",
                           pass_cases=[seq(D("protocols.bgp.enforce-first-as"), S(f"{EXT}.enforce-first-as", N), S(f"{CUST}.enforce-first-as", N))]),
    # 070 / 080: every MSDP peer's effective SA import / export policy rejects groups (route-filter) and sources (source-address-filter).
    "JUEX-RT-000070": M([['every x in _rt_msdp_peers {\n\t\t_rt_msdp_sa(x, "import")\n\t}']],
                        "every MSDP peer's effective import policy must reject undesirable groups (route-filter) and sources (source-address-filter)",
                        [D("protocols.msdp.import"), DEL(f"{PS}.SA_IMPORT.term", "BAD_SOURCES"), DEL(f"{PS}.SA_IMPORT.term", "BAD_GROUPS")],
                        full=True, reads="protocols.msdp import (peer, group, msdp), policy-options",
                        pass_cases=[seq(D("protocols.msdp.import"), S(f"{MS}.import", ["SA_IMPORT"]))]),
    "JUEX-RT-000080": M([['every x in _rt_msdp_peers {\n\t\t_rt_msdp_sa(x, "export")\n\t}']],
                        "every MSDP peer's effective export policy must reject local-only groups (route-filter) and sources (source-address-filter)",
                        [D("protocols.msdp.export"), DEL(f"{PS}.SA_EXPORT.term", "INTERNAL_ADDR"), S("protocols.msdp.export", ["NO_SUCH"])],
                        full=True, reads="protocols.msdp export (peer, group, msdp), policy-options"),
    # 090: SA limit per peer: the msdp / group / peer active-source-limit maximum (1..1000000) applies to every peer.
    "JUEX-RT-000090": M([["every x in _rt_msdp_peers {\n\t\t_ex_sa_limit(x)\n\t}"]],
                        "every MSDP peer must be limited by an active-source-limit maximum of 1..1000000 (msdp, group or peer level; every level set must be valid)",
                        [D(f"{MS}.active-source-limit"), S(f"{MS}.active-source-limit.maximum", 0), S(f"{MS}.active-source-limit.maximum", 1000001),
                         seq(S("protocols.msdp.active-source-limit", {"maximum": 0}))],
                        full=True, reads="protocols.msdp active-source-limit",
                        pass_cases=[seq(D(f"{MS}.active-source-limit"), S("protocols.msdp.active-source-limit", {"maximum": "1000"}))]),
    # 100: CE neighbors import through a reached policy accepting only an as-path (originating AS) and rejecting all else.
    "JUEX-RT-000100": BB(MA(DM([["_rt_ce_declared_ok", 'every x in _rt_ce_nbrs {\n\t\t_ex_allow_pol(_rt_pols(x, "import"), {"as-path"})\n\t}']],
                               "every declared CE BGP neighbor must import through a reached policy whose accepting terms all match an "
                               "as-path and which ends in an unconditional reject",
                               [D(f"{PS}.EX_CUST1_IN.term.ALLOW.from.as-path"), DEL(f"{PS}.EX_CUST1_IN.term", "ELSE"),
                                S(f"{CUST}.import", ["EX_BGP_DISCARD", "EX_EXT_ACCEPT"])],
                               ["ce_bgp_neighbors"], full=True, reads="CE neighbors' import policies, policy-options.as-path"),
                            "ce_as_path_matches_customer", "each as-path regular expression matches only that customer's originating AS")),
    # 110: auxiliary port not configured (disabled by default) or explicitly disabled; enabled only with a secured modem (attested).
    "JUEX-RT-000110": M([["_full", f'not _set(["system", "ports", "auxiliary"])'], ['_on(["system", "ports", "auxiliary", "disable"])'],
                         ['_set(["system", "ports", "auxiliary"])', 'not _on(["system", "ports", "auxiliary", "disable"])',
                          "input.attest.aux_port_secured_modem == true"]],
                        "system ports auxiliary must be absent or disabled, or attested connected to a secured modem with encryption and authentication",
                        [S(AUX, {"type": "vt100"}), S(AUX, {"disable": N, "@disable": {"inactive": True}})],
                        reads="system.ports.auxiliary",
                        pass_cases=[D(AUX), seq(S(AUX, {"type": "vt100"}), lambda g: {**g, "attest": {**g.get("attest", {}), "aux_port_secured_modem": True}})]),
    # 120: uRPF (rpf-check) and an inbound filter on every family of every declared external interface; policy conformance attested.
    "JUEX-RT-000120": MA(DM([every_decl("external_interfaces", '_ex_urpf_all(n)\n\t\t_ex_filtered(n, "input")')],
                            "every declared external interface must have rpf-check and an inbound filter (every named filter configured) "
                            "on each configured family (inet, inet6)",
                            [D(f"{EXTIF}.inet6.rpf-check"), D(f"{EXTIF}.inet.rpf-check"), D(f"{EXTIF}.inet6.filter.input"),
                             S(f"{EXTIF}.inet.filter.input", {"filter-name": "NO_SUCH"}), decl(external_interfaces=["ge-7/7/7.0"])],
                            ["external_interfaces"], reads="external interfaces' family inet/inet6 rpf-check and filter input"),
                         "interconnection_flow_policy_enforced", "the filters and uRPF enforce the approved flows between the interconnected networks"),
    # 130: PIM enabled only on interfaces documented in the multicast topology (declared); no PIM, a disabled stanza or all disabled pass.
    "JUEX-RT-000130": M([["every e in _ex_pim_ifs {\n\t\t_rt_pim_if_ok(e)\n\t}"]],
                        "PIM may be enabled (not disabled globally or per interface) only on declared multicast interfaces, never on interface all",
                        [S("protocols.pim.interface", [{"name": "all", "mode": "sparse"}]), decl(multicast_interfaces=["ge-0/0/0.0"]),
                         decl(multicast_interfaces="ge-0/1/0.0")],
                        full=True, reads="protocols.pim (and routing instances), declared.multicast_interfaces",
                        pass_cases=[S("protocols.pim.disable", N), S("protocols.pim.interface", [{"name": "ge-0/1/0.0"}, {"name": "all", "disable": N}]),
                                    seq(D("protocols.pim"), decl(multicast_interfaces="x"))]),
}

PROBES = [
    ("JUEX-RT-000010", Fx(lambda c: [f for f in c["firewall"]["family"]["inet"]["filter"] if f["name"] == "INT_IN"][0]["term"].insert(
        0, {"name": "ANY", "from": {"source-address": [{"name": "0.0.0.0/0"}]}, "then": {"accept": N}})), "Open"),
    ("JUEX-RT-000020", S(f"{PS}.EX_BGP_DISCARD.term.BOGONS.then", {"accept": N}), "Open"),
]
