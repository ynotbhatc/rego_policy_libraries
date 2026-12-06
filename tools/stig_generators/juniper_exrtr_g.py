"""Juniper EX RTR V2R1, part G: JUEX-RT-000800 .. 000910 (each written against its own EX check text)."""
from gen_juniper_lib import D, Fx, M, S, seq
from juniper_rtr_common import DEL, DM, decl, every_decl
from juniper_exrtr_common import BB

N = [None]
FI = "firewall.family.inet.filter"
PRE = f"{FI}.EX_PROTECT_RE.term"
EXT6 = "firewall.family.inet6.filter.EXT_IN6.term"
EXTIF = "interfaces.interface.ge-0/0/0.unit.0.family"
LO = "interfaces.interface.lo0.unit.0.family"
G = "protocols.bgp.group"

HELPERS = r'''
# ── EX part G ──────────────────────────────────────────────────────────────────────────────────
# MSDP accepted only from the configured peers: every family's inbound chain is deny by default and every term that may
# permit TCP 639 (either direction) names only peer host sources
_ex_msdp_hosts := {a | some x in _rt_msdp_peers; a := _name(x[2])} | _rt_msdp_addrs | {concat("", [_name(x[2]), "/128"]) | some x in _rt_msdp_peers}

_ex_msdp_term_ok(t) if not _rt_permits(t)

_ex_msdp_term_ok(t) if not _ex_proto_may(t, "tcp")

_ex_msdp_term_ok(t) if {
	ps := _rt_term_ports(t)
	count(ps) > 0
	not "639" in ps
}

_ex_msdp_term_ok(t) if {
	srcs := _ex_srcs(t)
	count(srcs) > 0
	count(srcs - _ex_msdp_hosts) == 0
}

_ex_msdp_if(n) if {
	fs := _ex_ufams(n)
	count(fs) > 0
	every f in fs {
		_ex_dd(n, f, "input")
		every t in _rt_chain(n, f, "input") {
			_ex_msdp_term_ok(t)
		}
	}
}

# loopback addresses (every lo0 unit, inet and inet6, mask stripped)
_ex_lo_addrs := {split(a, "/")[0] |
	some u in _units(_rt_if("lo0"))
	some f in ["inet", "inet6"]
	some a in _rt_items(u, ["family", f, "address"])
}

_ex_ibgp_lo(x) if _rt_str(_rt_eff(x, "local-address")) in _ex_lo_addrs

_ex_ibgp_lo(x) if startswith(_rt_str(_rt_eff(x, "local-interface")), "lo0.")

# IGP / LDP synchronization on every OSPF / IS-IS interface that also runs LDP (LDP interface all covers every one)
_ex_ldp_all if {
	some x in _rt_proto("ldp")
	some e in _entries_in(x, ["interface"])
	_name(e) == "all"
}

_ex_sync_if(i) if _rt_passive(i)

_ex_sync_if(i) if _get(i, ["ldp-synchronization"])

_ex_sync_if(i) if {
	not _ex_ldp_all
	not _rt_norm(_name(i)) in _rt_ldp_ifs
}
'''


def v6(hdrs, expect, bads):
    hs = "[" + ", ".join(f'"{h}"' for h in hdrs) + "]"
    return BB(DM([every_decl("external_interfaces", f"_ex_v6_hdrs(n, {hs})")], expect,
                 bads + [D(f"{EXTIF}.inet6.filter.input"), decl(external_interfaces=["ge-0/0/0.0", "ge-5/5/5.0"])],
                 ["external_interfaces"], reads="external interfaces' family inet6 input filters (next-header / extension-header)",
                 pass_cases=[D(f"{EXTIF}.inet6")]))


ALLOW6_FIRST = Fx(lambda c: [f for f in c["firewall"]["family"]["inet6"]["filter"] if f["name"] == "EXT_IN6"][0]["term"].insert(
    0, {"name": "EARLY", "from": {"next-header": ["tcp"]}, "then": {"accept": N}}))
NARROW = lambda name: S(f"{EXT6}.{name}.from.source-address", [{"name": "2001:db8:9::/48"}])

RULES = {
    # 800: MSDP only from known peers: lo0 (or every external interface) ingress filters, deny by default.
    "JUEX-RT-000800": M([["_full", 'not _rt_uses("msdp")'], ['_rt_uses("msdp")', "_ex_msdp_if(_ex_lo)"],
                         ['_rt_uses("msdp")', 'count(_rt_decl_list("external_interfaces")) > 0',
                          'every n in _rt_decl_list("external_interfaces") {\n\t\t_ex_msdp_if(n)\n\t}']],
                        "with MSDP, the lo0 (or every external interface's) inbound filters must be deny by default and every term that may "
                        "permit TCP 639 must name only MSDP peer sources",
                        [S(f"{PRE}.MSDP.from.source-address", [{"name": "192.0.2.0/24"}]), D(f"{PRE}.MSDP.from.source-address"),
                         Fx(lambda c: [f for f in c["firewall"]["family"]["inet"]["filter"] if f["name"] == "EX_PROTECT_RE"][0]["term"].insert(
                             0, {"name": "TCP", "from": {"protocol": ["6"]}, "then": {"accept": N}})), D(f"{LO}.inet.filter")],
                        reads="protocols.msdp peers, lo0 / external inbound filters",
                        pass_cases=[D("protocols.msdp")]),
    # 810 .. 870: external IPv6 ingress drops the extension headers before any permit (units without inet6 are out of scope).
    "JUEX-RT-000810": v6(["fragment"], "every declared external IPv6-enabled interface's inet6 inbound filter must drop fragments (next-header "
                         "fragment, is-fragment or fragment-flags) in a header-only term before any permit",
                         [DEL(EXT6, "BLOCK_FRAG"), ALLOW6_FIRST, NARROW("BLOCK_FRAG")]),
    "JUEX-RT-000820": v6(["routing"], "every declared external IPv6-enabled interface's inet6 inbound filter must drop next-header routing before any permit",
                         [DEL(EXT6, "ROUTING_HEADER"), ALLOW6_FIRST, NARROW("ROUTING_HEADER")]),
    "JUEX-RT-000830": v6(["hop-by-hop"], "every declared external IPv6-enabled interface's inet6 inbound filter must drop hop-by-hop headers before any permit",
                         [DEL(EXT6, "HOP_BY_HOP"), ALLOW6_FIRST]),
    "JUEX-RT-000840": v6(["dstopts"], "every declared external IPv6-enabled interface's inet6 inbound filter must drop destination-options headers before any permit",
                         [DEL(EXT6, "DEST_OPT"), ALLOW6_FIRST]),
    "JUEX-RT-000850": v6(["hop-by-hop", "dstopts"], "every declared external IPv6-enabled interface's inet6 inbound filter must drop hop-by-hop and "
                         "destination-options headers before any permit", [DEL(EXT6, "HOP_BY_HOP"), DEL(EXT6, "DEST_OPT")]),
    "JUEX-RT-000860": v6(["dstopts"], "every declared external IPv6-enabled interface's inet6 inbound filter must drop destination-options headers before any permit",
                         [DEL(EXT6, "DEST_OPT"), S(f"{EXT6}.DEST_OPT.then", {"accept": N})]),
    "JUEX-RT-000870": v6(["hop-by-hop", "dstopts"], "every declared external IPv6-enabled interface's inet6 inbound filter must drop hop-by-hop and "
                         "destination-options headers before any permit", [DEL(EXT6, "HOP_BY_HOP"), DEL(EXT6, "DEST_OPT"), ALLOW6_FIRST]),
    # 880: every iBGP session sourced from a loopback (local-address a lo0 address, or local-interface lo0.x).
    "JUEX-RT-000880": M([["every x in _rt_ibgp_nbrs {\n\t\t_ex_ibgp_lo(x)\n\t}"]],
                        "every iBGP neighbor's local-address must be a lo0 address (or local-interface a lo0 unit)",
                        [D(f"{G}.IBGP.local-address"), S(f"{G}.IBGP.local-address", "192.0.2.1")], full=True,
                        reads="protocols.bgp internal groups local-address / local-interface, lo0 addresses",
                        pass_cases=[seq(D(f"{G}.IBGP.local-address"), S(f"{G}.IBGP.local-interface", "lo0.0"))]),
    # 890: LDP sourced from the loopback: lo0 has an address, router-id (if set) is a lo0 address, transport-address not elsewhere.
    "JUEX-RT-000890": M([["_full", 'not _rt_uses("ldp")'], ['_rt_uses("ldp")', "_rt_ldp_lo"]],
                        "with LDP: lo0 must have an inet address, routing-options router-id (if set) must be a lo0 address and LDP "
                        "transport-address (if set) router-id or a lo0 address",
                        [S("routing-options.router-id", "192.0.2.1"), D("interfaces.interface.lo0.unit.0.family.inet.address"),
                         S("protocols.ldp.transport-address", "interface")],
                        reads="protocols.ldp, routing-options.router-id, lo0 addresses", pass_cases=[D("routing-options.router-id")]),
    # 900: IGP-LDP synchronization on every OSPF / IS-IS interface that runs LDP.
    "JUEX-RT-000900": M([["every i in _rt_igp_ldp_ifs {\n\t\t_ex_sync_if(i)\n\t}"]],
                        "every OSPF / IS-IS interface that also runs LDP (or every one with LDP interface all) must have ldp-synchronization",
                        [D("protocols.ospf.area.0.0.0.0.interface.ge-0/1/0.0.ldp-synchronization"),
                         S("protocols.isis", {"interface": [{"name": "ge-0/1/0.0"}]}),
                         seq(S("protocols.ldp.interface", [{"name": "all"}]),
                             Fx(lambda c: c["protocols"]["ospf"]["area"][0]["interface"].append({"name": "ge-0/2/0.0"})))],
                        full=True, reads="protocols ospf / isis interfaces, protocols.ldp.interface[]"),
    # 910: TTL propagation disabled (mpls no-propagate-ttl).
    "JUEX-RT-000910": M([["_rt_mpls_no_ttl"]], "every MPLS stanza must have no-propagate-ttl",
                        [D("protocols.mpls.no-propagate-ttl"), S("protocols.mpls.no-propagate-ttl", {"@": {"inactive": True}})],
                        full=True, reads="protocols.mpls.no-propagate-ttl"),
}

PROBES = [
    ("JUEX-RT-000820", S(f"{EXT6}.ROUTING_HEADER.from", {"extension-header": ["43"]}), "Not_a_Finding"),
    ("JUEX-RT-000810", S(f"{EXT6}.BLOCK_FRAG.from", {"is-fragment": N}), "Not_a_Finding"),
]
