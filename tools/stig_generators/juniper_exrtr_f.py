"""Juniper EX RTR V2R1, part F: JUEX-RT-000660 .. 000790 (each written against its own EX check text)."""
import copy

from gen_juniper_lib import D, Fx, M, MA, S, seq
from juniper_rtr_common import DEL, DM, decl, every_decl
from juniper_exrtr_common import BB
from juniper_exrtr_a import ebgp

N = [None]
PS = "policy-options.policy-statement"
VP = "routing-instances.instance.VPLS_CUST2"
PIM = "protocols.pim"
FI = "firewall.family.inet.filter"
EXT, EXT6 = f"{FI}.EXT_IN.term", "firewall.family.inet6.filter.EXT_IN6.term"
EXTIF = "interfaces.interface.ge-0/0/0.unit.0.family"
IGMP_IF = "protocols.igmp.interface.ge-0/2/0.0"

HELPERS = r'''
# ── EX part F ──────────────────────────────────────────────────────────────────────────────────
# a route-only term rejecting 0.0.0.0/0 prefix-length-range /N-/32 (N <= 25) ahead of any accepting term
_ex_long_rej(pols) if {
	count(pols) > 0
	_rt_pols_resolved(pols)
	ts := _rt_chain_terms(pols)
	some i, t in ts
	_rt_reject(t)
	_ex_pure(t, _ex_route_keys)
	some e in _ex_rf_entries(t)
	_ex_rf_addr(e) == "0.0.0.0/0"
	rg := regex.find_all_string_submatch_n(`^/([0-9]+)-/32$`, _str_in(e, ["prefix-length-range"]), 1)
	to_number(rg[0][1]) <= 25
	every j, u in ts {
		_rt_pacc_after(i, j, u)
	}
}

# ... or, for a declared CE neighbor, an allow-list of the customer's issued prefixes matched exactly (prefix-list)
_ex_long_ok(x) if _ex_long_rej(_rt_pols(x, "import"))

_ex_long_ok(x) if {
	_name(x[2]) in {_rt_str(c) | some c in _rt_decl_list("ce_bgp_neighbors")}
	_ex_allow_pol(_rt_pols(x, "import"), {"prefix-list"})
}

_ex_snoop(ri) if _get(ri, ["protocols", "igmp-snooping"])

_ex_snoop(ri) if _get(ri, ["protocols", "mld-snooping"])

_ex_between(v, lo, hi) if {
	n := _num(v)
	n >= lo
	n <= hi
}

_ex_fc_ok if {
	_ex_between(_at(["routing-options", "multicast", "forwarding-cache", "threshold", "suppress"]), 1, 200000)
	_ex_reuse_ok
}

_ex_reuse_ok if not _at(["routing-options", "multicast", "forwarding-cache", "threshold", "reuse"])

_ex_reuse_ok if _ex_between(_at(["routing-options", "multicast", "forwarding-cache", "threshold", "reuse"]), 1, 200000)

_ex_reg_limit(p) if not _get(p, ["rp", "local"])

_ex_reg_limit(p) if _ex_between(_get(p, ["rp", "register-limit", "maximum"]), 1, 65535)

_ex_spt_inf(p) if {
	some nm in _rt_items(p, ["spt-threshold", "infinity"])
	some t in _rt_pterms(_rt_policy(nm))
	_rt_paccept(t)
	count(_ex_rf_entries(t)) > 0
}

# LLDP / LLDP-MED: absent, disabled, or no enabled "interface all" and no enabled entry for an external interface
_ex_lldp_ok(k) if not _set(["protocols", k])

_ex_lldp_ok(k) if _on(["protocols", k, "disable"])

_ex_lldp_ok(k) if {
	_set(["protocols", k])
	every e in _entries(["protocols", k, "interface"]) {
		_rt_lldp_if_ok(e)
	}
}
'''

BOGON_FIRST = Fx(lambda c: [f for f in c["firewall"]["family"]["inet"]["filter"] if f["name"] == "EXT_IN"][0]["term"].insert(
    0, {"name": "ALLOW_TCP", "from": {"protocol": ["tcp"]}, "then": {"accept": N}}))
ASM = lambda s: dict(s, na=[["input.declared.multicast_asm == true", "_rt_rp_any"]],
                     na_expect="declared.multicast_asm is true and an RP is configured (DISA: not applicable to ASM, the RP filters)",
                     na_cases=[decl(multicast_asm=True)], pass_cases=s.get("pass_cases", []) + [decl(multicast_asm=False)])


def _rfl_drop(name, addr):
    def f(c):
        lst = [x for x in c["policy-options"]["prefix-list"] if x["name"] == name][0]["prefix-list-item"]
        lst[:] = [e for e in lst if e["name"] != addr]
    return Fx(f)


RULES = {
    # 660: inbound prefixes longer than /24 rejected (or a CE's exact issued prefixes only) on every eBGP neighbor.
    "JUEX-RT-000660": BB(ebgp("_ex_long_ok(x)",
                              "every eBGP neighbor's effective import chain must reject route-filter 0.0.0.0/0 prefix-length-range /N-/32 (N <= 25) "
                              "ahead of any accept, or (a declared CE) accept only an exact prefix-list of the customer's prefixes",
                              [DEL(f"{PS}.EX_BGP_DISCARD.term", "LONG"),
                               S(f"{PS}.EX_BGP_DISCARD.term.LONG.from.route-filter", [{"address": "0.0.0.0/0", "prefix-length-range": "/26-/32"}]),
                               S("protocols.bgp.group.EXT.import", ["EX_EXT_ACCEPT", "EX_BGP_DISCARD"])],
                              reads="eBGP import policies route-filter")),
    # 670: IGMP or MLD snooping in every VPLS instance.
    "JUEX-RT-000670": M([["every ri in _ex_vpls_ris {\n\t\t_ex_snoop(ri)\n\t}"]], "every VPLS instance must configure protocols igmp-snooping or mld-snooping",
                        [D(f"{VP}.protocols.igmp-snooping"), S(f"{VP}.protocols.igmp-snooping", {"@": {"inactive": True}, "vlan": [{"name": "all"}]})],
                        full=True, reads="routing-instances protocols igmp-snooping / mld-snooping",
                        pass_cases=[seq(D(f"{VP}.protocols.igmp-snooping"), S(f"{VP}.protocols.mld-snooping", {"vlan": [{"name": "all"}]}))]),
    # 680: an RP limits the multicast forwarding cache (threshold suppress 1..200000; reuse, if set, 1..200000).
    "JUEX-RT-000680": M([["_full", "not _rt_rp"], ["_rt_rp", "_ex_fc_ok"]],
                        "an RP (pim rp local) must set routing-options multicast forwarding-cache threshold suppress 1..200000 (reuse, if set, 1..200000)",
                        [D("routing-options.multicast.forwarding-cache"), S("routing-options.multicast.forwarding-cache.threshold.suppress", 0),
                         S("routing-options.multicast.forwarding-cache.threshold.suppress", 200001),
                         S("routing-options.multicast.forwarding-cache.threshold.reuse", 0)],
                        reads="protocols.pim.rp.local, routing-options.multicast.forwarding-cache", pass_cases=[D(f"{PIM}.rp.local")]),
    # 690: an RP rate-limits register messages (register-limit maximum 1..65535).
    "JUEX-RT-000690": M([['every p in _rt_proto("pim") {\n\t\t_ex_reg_limit(p)\n\t}']], "an RP must set pim rp register-limit maximum 1..65535",
                        [D(f"{PIM}.rp.register-limit"), S(f"{PIM}.rp.register-limit.maximum", 0), S(f"{PIM}.rp.register-limit.maximum", 65536)],
                        full=True, reads="protocols.pim.rp.register-limit"),
    # 700: every IGMP / MLD interface limits groups (group-limit 1..32767).
    "JUEX-RT-000700": M([['every e in _rt_igmp_ifs {\n\t\t_ex_between(_get(e, ["group-limit"]), 1, 32767)\n\t}']],
                        "every IGMP/MLD interface must set group-limit 1..32767",
                        [D(f"{IGMP_IF}.group-limit"), S(f"{IGMP_IF}.group-limit", "0"), S(f"{IGMP_IF}.group-limit", 32768),
                         S("protocols.mld", {"interface": [{"name": "ge-0/2/0.0"}]})],
                        full=True, reads="protocols.igmp / mld interface group-limit"),
    # 710: every multicast router sets the SPT threshold to infinity for the groups (policy accepting route-filter groups).
    "JUEX-RT-000710": M([["every p in _ex_pim_on {\n\t\t_ex_spt_inf(p)\n\t}"]],
                        "every enabled PIM stanza must set spt-threshold infinity to a configured policy accepting groups (route-filter)",
                        [D(f"{PIM}.spt-threshold"), S(f"{PIM}.spt-threshold.infinity", ["NO_SUCH"]),
                         S(f"{PS}.SPT_INF.term.ALL_GROUPS.then", {"reject": N})],
                        full=True, reads="protocols.pim.spt-threshold, policy-options"),
    # 720: GTSM on every eBGP neighbor's connecting interface (ttl-except 255 drop, or permit ttl 255 then drop other BGP).
    "JUEX-RT-000720": ebgp("_ex_gtsm_nbr(x)",
                           "every eBGP neighbor's connecting interface must drop BGP not at TTL 255 (ttl-except 255, or a ttl 255 permit followed "
                           "by a BGP drop) before any other permit that may carry BGP",
                           [DEL(EXT, "GTSM"), S("firewall.family.inet.filter.CE_IN.term.GTSM.from.ttl-except", [254]),
                            S("protocols.bgp.group.EXT.neighbor", [{"name": "198.18.0.1"}]),
                            Fx(lambda c: [f for f in c["firewall"]["family"]["inet"]["filter"] if f["name"] == "EXT_IN"][0]["term"].insert(
                                0, {"name": "BGP_ANY", "from": {"protocol": ["6"], "port": ["179"]}, "then": {"accept": N}}))],
                           reads="eBGP neighbors, interfaces' addresses and inbound filters",
                           pass_cases=[Fx(lambda c: [f for f in c["firewall"]["family"]["inet"]["filter"] if f["name"] == "EXT_IN"][0]["term"].insert(
                               0, {"name": "BGP_255", "from": {"protocol": ["tcp"], "ttl": ["255"], "port": ["bgp"]}, "then": {"accept": N}}))]),
    # 730: external ingress permits name destinations, internal ingress permits name sources (deny by default); authorization attested.
    "JUEX-RT-000730": BB(MA(DM([every_decl("external_interfaces", '_ex_dd_all(n, "input")\n\t\t_ex_permits_name(n, "input", "dst")') +
                                every_decl("internal_interfaces", '_ex_dd_all(n, "input")\n\t\t_ex_permits_name(n, "input", "src")')],
                               "every declared external interface's inbound filters must permit only named destinations and every internal "
                               "interface's only named sources, deny by default, on each family",
                               [D(f"{EXT}.ALLOW_BGP.from.destination-address"), D(f"{FI}.INT_IN.term.ALLOW_SITE.from.source-address"),
                                decl(internal_interfaces=[])],
                               ["external_interfaces", "internal_interfaces"], reads="external and internal interfaces' inbound filters"),
                            "inbound_sources_destinations_authorized", "the named sources and destinations are the authorized ones")),
    # 740: external ingress drops every minimum IPv4 (and IPv6, where configured) bogon source; full bogons for ISP links attested.
    "JUEX-RT-000740": BB(MA(DM([every_decl("external_interfaces", "_ex_bogon_block(n)")],
                               "every declared external interface's inbound filter must discard every minimum bogon source (15 IPv4; 17 IPv6 on "
                               "inet6) in a source-only term before any permit",
                               [_rfl_drop("EX_BOGONS4", "192.88.99.0/24"), _rfl_drop("EX_BOGONS6", "3ffe::/16"), BOGON_FIRST,
                                S(f"{EXT}.BLOCK_BOGONS.from.protocol", ["tcp"]), DEL(EXT6, "BLOCK_BOGONS6")],
                               ["external_interfaces"], reads="external inbound filters, policy-options.prefix-list[]"),
                            "isp_full_bogons_current", "interfaces to a commercial ISP or non-DoD network also block the current full bogon list")),
    # 750: LLDP / LLDP-MED not enabled globally (interface all) or on any external interface.
    "JUEX-RT-000750": BB(DM([['is_array(input.declared.external_interfaces)', '_ex_lldp_ok("lldp")', '_ex_lldp_ok("lldp-med")']],
                            "LLDP and LLDP-MED must be absent, disabled, or enabled only on non-external interfaces (no enabled interface all)",
                            [S("protocols.lldp.interface", [{"name": "all"}]), S("protocols.lldp.interface", [{"name": "ge-0/0/0"}]),
                             S("protocols.lldp-med", {"interface": [{"name": "all"}]})],
                            ["external_interfaces"], full=True, reads="protocols.lldp, protocols.lldp-med",
                            pass_cases=[S("protocols.lldp.interface", [{"name": "all", "disable": N}, {"name": "ge-0/1/0"}]),
                                        S("protocols.lldp-med", {"interface": [{"name": "all", "disable": N}, {"name": "ge-0/0/0", "disable": N}]})])),
    # 760: proxy-arp not configured on any external unit.
    "JUEX-RT-000760": BB(DM([every_decl("external_interfaces", "_rt_no_proxy_arp(n)")], "no declared external interface unit may have proxy-arp",
                            [S("interfaces.interface.ge-0/0/0.unit.0.proxy-arp", {"restricted": N}), S("interfaces.interface.ge-0/0/0.unit.0.proxy-arp", N),
                             decl(external_interfaces=["ge-0/0/0.7"])],
                            ["external_interfaces"], full=True, reads="interfaces ... unit proxy-arp")),
    # 770: external egress filters drop management traffic (UDP 161/162/2055/9995/9996, TCP ssh/tacacs) by source and destination port.
    "JUEX-RT-000770": BB(MA(DM([every_decl("external_interfaces", "_ex_mgmt_blocked(n)")],
                               "every declared external interface's outbound filter on each family must discard UDP snmp/snmptrap/2055/9995/9996 "
                               "and TCP ssh/tacacs, as source and destination port, before any permit",
                               [D(f"{EXTIF}.inet6.filter.output"), DEL(f"{FI}.EXT_OUT.term", "BLOCK_TCP_MGT"),
                                S(f"{FI}.EXT_OUT.term.BLOCK_UDP_MGT.from", {"protocol": ["udp"], "destination-port": ["snmp", "snmptrap", "2055", "9995", "9996"]}),
                                S(f"{FI}.EXT_OUT.term.BLOCK_TCP_MGT.from.protocol", ["udp"])],
                               ["external_interfaces"], reads="external interfaces' outbound filters"),
                            "all_outbound_management_blocked", "every other management protocol (e.g. syslog) is blocked outbound too")),
    # 780 / 790 (SSM only): every IGMP/MLD interface filters reports by group / by source.
    "JUEX-RT-000780": ASM(M([['_rt_igmp_filters("route-filter")']],
                            "every IGMP/MLD interface must have a group-policy rejecting unapproved groups (route-filter) or accepting only approved ones",
                            [seq(decl(multicast_asm=False), DEL(f"{PS}.MC_JOIN.term", "BAD_GROUPS")), seq(decl(multicast_asm=False), D(f"{IGMP_IF}.group-policy"))],
                            full=True, reads="protocols.igmp / mld interface group-policy")),
    "JUEX-RT-000790": ASM(M([['_rt_igmp_filters("source-address-filter")']],
                            "every IGMP/MLD interface must have a group-policy rejecting unapproved sources (source-address-filter) or accepting only approved ones",
                            [seq(decl(multicast_asm=False), DEL(f"{PS}.MC_JOIN.term", "BAD_SOURCES")), seq(decl(multicast_asm=False), D(f"{IGMP_IF}.group-policy"))],
                            full=True, reads="protocols.igmp / mld interface group-policy")),
}

PROBES = [
    ("JUEX-RT-000890", S("protocols.ldp.transport-address", {"router-id": N}), "Not_a_Finding"),
    ("JUEX-RT-000890", S("protocols.ldp.transport-address", {"interface": N}), "Open"),
    ("JUEX-RT-000890", S("protocols.ldp.transport-address", {"address": "198.51.100.99"}), "Open"),
    # route-filter-list as display json prints it
    ("JUEX-RT-000020", Fx(lambda c: [x.__setitem__("rf_list", x.pop("route-filter")) for x in c["policy-options"]["route-filter-list"]]), "Not_a_Finding"),
    # a list whose entries are all deactivated configures nothing
    ("JUEX-RT-000670", S(f"{VP}.protocols.igmp-snooping", [{"@": {"inactive": True}, "vlan": [{"name": "all"}]}]), "Open"),
    ("JUEX-RT-000780", seq(decl(multicast_asm=True), Fx(lambda c: c["protocols"]["pim"].pop("rp"))), "Not_a_Finding"),   # no RP: checked, passes
    ("JUEX-RT-000740", Fx(lambda c: [f for f in c["firewall"]["family"]["inet6"]["filter"] if f["name"] == "EXT_IN6"][0]["term"].insert(
        0, {"name": "ICMP6", "from": {"next-header": ["58"]}, "then": {"accept": N}})), "Open"),
]
