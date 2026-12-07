"""Juniper Router RTR V3R2, part C: JUNI-RT-000320 .. 000387 (perimeter filters, LLDP, proxy ARP, RA, IPv6 headers)."""
from gen_juniper_lib import D, Fx, MA, S, seq
from juniper_rtr_common import BB, DEL, DM, decl, every_decl
from juniper_rtr_router_b import EXT, EXTIF, INTIF, _ext_dd

N = [None]
EXT6 = "firewall.family.inet6.filter.EXT_IN6.term"

HELPERS = r'''
# ── RTR part C ─────────────────────────────────────────────────────────────────────────────────
_rt_norm(n) := concat(".", _rt_split(n))

# inbound filtering on n: inet input filters configured (and inet6 where the unit runs inet6)
_rt_in_filtered(n) if {
	_rt_has_filter(n, "inet", "input")
	_rt_v6_filtered(n)
}

_rt_v6_filtered(n) if not _rt_has_inet6(n)

_rt_v6_filtered(n) if _rt_has_filter(n, "inet6", "input")

# a deny term before any permitting term in the chain whose from.<k> lists one of vals
_rt_drop_first(ts, k, vals) if {
	some i, t in ts
	_rt_deny(t)
	_rt_only_from(t, {k})
	some v in _rt_items(_rt_from(t), [k])
	v in vals
	_rt_before_permit(ts, i, "any")
}

_rt_ipopt_drop(n) if _rt_drop_first(_rt_chain(n, "inet", "input"), "ip-options", {"any"})

_rt_lldp_ok if not _set(["protocols", "lldp"])

_rt_lldp_ok if _on(["protocols", "lldp", "disable"])

_rt_lldp_ok if {
	_set(["protocols", "lldp"])
	every e in _entries(["protocols", "lldp", "interface"]) {
		_rt_lldp_if_ok(e)
	}
}

_rt_lldp_if_ok(e) if _on_in(e, ["disable"])

_rt_lldp_if_ok(e) if {
	_name(e) != "all"
	not _rt_ext_phys(_name(e))
}

_rt_ext_phys(p) if {
	some n in _rt_decl_list("external_interfaces")
	_rt_split(n)[0] == p
}

_rt_proxy_arp(n) if _get(_rt_unit(n), ["proxy-arp"])

_rt_no_proxy_arp(n) if {
	_rt_unit(n)
	not _rt_proxy_arp(n)
}

# outbound filter on n discards/rejects TACACS+, SNMP and SNMP trap before any permit
_rt_mgmt_blocked(n) if {
	ts := _rt_chain(n, "inet", "output")
	blocked := {p | some i, t in ts; _rt_deny(t); _rt_before_permit(ts, i, "any"); some p in _rt_term_ports(t)}
	count({"49", "161", "162"} - blocked) == 0
}

_rt_ra_on(n) if {
	some r in _rt_proto("router-advertisement")
	some e in _entries_in(r, ["interface"])
	_rt_norm(_name(e)) == _rt_norm(n)
}

# IPv6 extension headers dropped by the external inet6 inbound filter before any permit
_rt_v6_hdrs(n, _) if {
	_rt_unit(n)
	not _rt_has_inet6(n)
}

_rt_v6_hdrs(n, hdrs) if {
	_rt_has_inet6(n)
	ts := _rt_chain(n, "inet6", "input")
	every h in hdrs {
		_rt_v6_hdr_drop(ts, h)
	}
}

_rt_v6_hdr_drop(ts, h) if _rt_drop_first(ts, "next-header", _rt_hdr_names[h])

_rt_v6_hdr_drop(ts, h) if _rt_drop_first(ts, "extension-header", _rt_hdr_names[h])

_rt_hdr_names := {"routing": {"routing", "43"}, "hop-by-hop": {"hop-by-hop", "0"}, "dstopts": {"dstopts", "60"}}
'''


def v6(sid_hdrs, expect, bads):
    hs = "[" + ", ".join(f'"{h}"' for h in sid_hdrs) + "]"
    return BB(DM([every_decl("external_interfaces", f"_rt_v6_hdrs(n, {hs})")], expect,
                 bads + [D(f"{EXTIF}.inet6.filter"), decl(external_interfaces=[])], ["external_interfaces"], full=True,
                 reads="external interfaces' family inet6 input filters (next-header / extension-header)",
                 pass_cases=[seq(D(f"{EXTIF}.inet6"))]))


MOVE_ALLOW_FIRST = Fx(lambda c: c["firewall"]["family"]["inet6"]["filter"][0]["term"].insert(
    0, c["firewall"]["family"]["inet6"]["filter"][0]["term"].pop(3)))

RULES = {
    "JUNI-RT-000320": BB(MA(_ext_dd("every declared external interface must have an inbound filter of specific permits ending in a deny"),
                            "dod_8551_ppsm_filtering", "the external inbound filters follow DoDI 8551.01 (PPSM CAL / vulnerability assessments)")),
    "JUNI-RT-000330": BB(DM([every_decl("external_interfaces", "_rt_in_filtered(n)")],
                            "every declared external interface must have an inbound inet filter (and inet6 where configured), every named filter configured",
                            [D(f"{EXTIF}.inet.filter"), D(f"{EXTIF}.inet6.filter"), S(f"{EXTIF}.inet.filter", {"input": {"filter-name": "NO_SUCH"}}),
                             decl(external_interfaces=[])], ["external_interfaces"], reads="external interfaces' family inet/inet6 filter input")),
    "JUNI-RT-000340": BB(DM([every_decl("internal_interfaces", "_rt_in_filtered(n)")],
                            "every declared internal interface must have an inbound inet filter (and inet6 where configured)",
                            [D(f"{INTIF}.filter"), decl(internal_interfaces=["ge-0/1/0.5"]), decl(internal_interfaces=[])],
                            ["internal_interfaces"], reads="internal interfaces' family inet/inet6 filter input")),
    "JUNI-RT-000350": BB(DM([every_decl("external_interfaces", "_rt_ipopt_drop(n)")],
                            "every declared external interface's inbound filter must discard/reject ip-options any before any permitting term",
                            [DEL(EXT, "DROP_IP_OPTIONS"), S(f"{EXT}.DROP_IP_OPTIONS.from.ip-options", ["router-alert"]),
                             Fx(lambda c: c["firewall"]["family"]["inet"]["filter"][2]["term"].insert(
                                 0, c["firewall"]["family"]["inet"]["filter"][2]["term"].pop(4)))],
                            ["external_interfaces"], reads="external inbound filters (from ip-options)")),
    "JUNI-RT-000360": BB(DM([["_rt_lldp_ok"]],
                            "LLDP must not be configured globally (interface all) or on any declared external interface (unless disabled)",
                            [S("protocols.lldp.interface", [{"name": "all"}]), S("protocols.lldp.interface", [{"name": "ge-0/0/0"}])],
                            ["external_interfaces"], full=True, reads="protocols.lldp",
                            pass_cases=[S("protocols.lldp", {"disable": N, "interface": [{"name": "all"}]}),
                                        S("protocols.lldp.interface", [{"name": "all", "disable": N}])])),
    "JUNI-RT-000370": DM([every_decl("external_interfaces", "_rt_no_proxy_arp(n)")],
                         "no declared external interface unit may have proxy-arp",
                         [S("interfaces.interface.ge-0/0/0.unit.0.proxy-arp", {"restricted": N}),
                          S("interfaces.interface.ge-0/0/0.unit.0.proxy-arp", N), decl(external_interfaces=["ge-0/0/0.7"])],
                         ["external_interfaces"], full=True, reads="interfaces ... unit proxy-arp"),
    "JUNI-RT-000380": BB(MA(DM([every_decl("external_interfaces", "_rt_mgmt_blocked(n)")],
                               "every declared external interface must have an outbound inet filter discarding/rejecting TACACS+ (49), "
                               "SNMP (161) and SNMP trap (162) before any permit",
                               [D(f"{EXTIF}.inet.filter.output"), DEL("firewall.family.inet.filter.EXT_OUT.term", "BLOCK_SNMP")],
                               ["external_interfaces"], reads="external interfaces' inet output filters"),
                            "all_outbound_management_blocked", "every other management protocol (e.g. NetFlow, syslog) is blocked outbound too")),
    "JUNI-RT-000381": BB(DM([every_decl("external_interfaces", "not _rt_ra_on(n)")],
                            "no declared external interface may be listed under protocols router-advertisement",
                            [S("protocols.router-advertisement.interface", [{"name": "ge-0/0/0.0"}]),
                             S("protocols.router-advertisement.interface", [{"name": "ge-0/0/0"}])],
                            ["external_interfaces"], full=True, reads="protocols.router-advertisement.interface[]")),
    "JUNI-RT-000382": v6(["routing"], "every declared external IPv6-enabled interface's inet6 inbound filter must drop next-header routing before any permit",
                         [DEL(EXT6, "ROUTING_HEADER"), MOVE_ALLOW_FIRST]),
    "JUNI-RT-000383": v6(["hop-by-hop"], "every declared external IPv6-enabled interface's inet6 inbound filter must drop next-header hop-by-hop before any permit",
                         [DEL(EXT6, "HOP_BY_HOP"), MOVE_ALLOW_FIRST]),
    "JUNI-RT-000384": v6(["dstopts"], "every declared external IPv6-enabled interface's inet6 inbound filter must drop next-header dstopts before any permit",
                         [DEL(EXT6, "DEST_OPT"), MOVE_ALLOW_FIRST]),
    "JUNI-RT-000385": v6(["hop-by-hop", "dstopts"], "every declared external IPv6-enabled interface's inet6 inbound filter must drop hop-by-hop and dstopts headers before any permit",
                         [DEL(EXT6, "HOP_BY_HOP"), DEL(EXT6, "DEST_OPT"), MOVE_ALLOW_FIRST]),
    "JUNI-RT-000386": v6(["dstopts"], "every declared external IPv6-enabled interface's inet6 inbound filter must drop next-header dstopts before any permit",
                         [DEL(EXT6, "DEST_OPT"), S(f"{EXT6}.DEST_OPT.then", {"accept": N})]),
    "JUNI-RT-000387": v6(["hop-by-hop", "dstopts"], "every declared external IPv6-enabled interface's inet6 inbound filter must drop hop-by-hop and dstopts headers before any permit",
                         [DEL(EXT6, "HOP_BY_HOP"), DEL(EXT6, "DEST_OPT"), MOVE_ALLOW_FIRST]),
}

PROBES = [
    ("JUNI-RT-000382", S(f"{EXT6}.ROUTING_HEADER.from", {"extension-header": ["routing"]}), "Not_a_Finding"),
    ("JUNI-RT-000382", S(f"{EXT6}.ROUTING_HEADER.from", {"next-header": ["43"]}), "Not_a_Finding"),
]
