"""Juniper Router RTR V3R2, part B: JUNI-RT-000200 .. 000310 and 000235 (each against its own check text)."""
from gen_juniper_lib import D, Fx, M, MA, S, seq
from juniper_rtr_common import BB, DEL, DM, att, decl, every_decl
from juniper_rtr_router_b_rego import HELPERS

N = [None]
EXT = "firewall.family.inet.filter.EXT_IN.term"
EXTIF = "interfaces.interface.ge-0/0/0.unit.0.family"
INTIF = "interfaces.interface.ge-0/1/0.unit.0.family.inet"
AUX = "system.ports.auxiliary"


def _ins(fname, term, at=0, fam="inet"):
    return Fx(lambda c: [f for f in c["firewall"]["family"][fam]["filter"] if f["name"] == fname][0]["term"].insert(at, term))


def _pins(pname, term, at=0):
    return Fx(lambda c: [p for p in c["policy-options"]["policy-statement"] if p["name"] == pname][0]["term"].insert(at, term))


BLANKET = {"name": "ANY", "then": {"accept": N}}
EXT_DD = every_decl("external_interfaces", "_rt_ext_dd(n)")
EXT_DD_BADS = [D(f"{EXTIF}.inet.filter"), S(f"{EXT}.DENY_ALL.then", {"accept": N}), _ins("EXT_IN", BLANKET),
               D(f"{EXTIF}.inet6.filter"), decl(external_interfaces=[])]


def _ext_dd(expect):
    return DM([EXT_DD], expect, list(EXT_DD_BADS), ["external_interfaces"],
              reads="external interfaces' inet (and inet6) input filters, firewall filters")


RULES = {
    # 200: every filter term that discards or rejects logs (syslog/log), and syslog records facility firewall (or any).
    "JUNI-RT-000200": M([["_rt_drops_logged"]],
                        "every discard/reject filter term must log (syslog or log) and a syslog file/host must record firewall (or any)",
                        [S("firewall.family.inet.filter.EXT_OUT.term.BLOCK_TACACS.then", {"discard": N}),
                         S("system.syslog", {"host": [{"name": "192.0.2.10", "contents": [{"name": "change-log", "any": N}]}]}),
                         D("firewall")], reads="firewall filters (all families), system.syslog"),
    # 210 / 220: events logged with where/source information: a syslog destination records facility any.
    "JUNI-RT-000210": M([["_logging_enabled"]], "a syslog file or host must record facility any (any any / info)",
                        [D("system.syslog"), S("system.syslog", {"file": [{"name": "messages", "contents": [{"name": "firewall", "any": N}]}]})],
                        reads="system.syslog.file[] / host[] contents"),
    "JUNI-RT-000220": M([["_logging_enabled"]], "a syslog file or host must record facility any (any any / info)",
                        [D("system.syslog"), S("system.syslog", {"host": [{"name": "192.0.2.10", "contents": [{"name": "any", "error": N}]}]})],
                        reads="system.syslog.file[] / host[] contents"),
    # 230: auxiliary port disabled, or enabled only with a secured modem (attested); never configured -> Not_Applicable.
    "JUNI-RT-000230": dict(M([[f'_on(["system", "ports", "auxiliary", "disable"])'],
                              ['_set(["system", "ports", "auxiliary"])', 'not _on(["system", "ports", "auxiliary", "disable"])',
                               "input.attest.aux_port_secured_modem == true"]],
                             "system ports auxiliary must be disabled, or attested connected to a secured modem with encryption and authentication",
                             [S(AUX, {"type": "xterm"}), seq(S(AUX, {"type": "xterm"}), att(aux_port_secured_modem=False))],
                             reads="system.ports.auxiliary",
                             pass_cases=[seq(S(AUX, {"type": "xterm"}), att(aux_port_secured_modem=True))]),
                           na=[["_full", '_collected(["config"])', 'not _at(["system", "ports", "auxiliary"])']],
                           na_expect="the auxiliary port has never been configured (no system ports auxiliary in the full configuration)",
                           na_cases=[D(AUX)]),
    # 235: no IPv6 site-local (FEC0::/10) address on any interface.
    "JUNI-RT-000235": M([["_rt_no_site_local"]], "no interface may have an inet6 address in FEC0::/10",
                        [S(f"{EXTIF}.inet6.address", [{"name": "fec0::1/64"}]), S(f"{EXTIF}.inet6.address", [{"name": "FEC1:0:0:1::1/64"}]),
                         S(f"{EXTIF}.inet6.address", [{"name": "not-an-address"}])],
                        full=True, reads="interfaces ... family inet6 address"),
    # 240 (CAT I): inbound filter on all external interfaces allows specific traffic and ends denying all other.
    "JUNI-RT-000240": BB(_ext_dd("every declared external interface must have an inbound inet (and inet6 where configured) "
                                 "filter whose permitting terms all match specific traffic, ending in an unconditional deny")),
    # 250: the same filter structure, enforcing the approved interconnection policy (attested).
    "JUNI-RT-000250": BB(MA(_ext_dd("every declared external interface must have an inbound filter of specific permits ending in a deny"),
                            "interconnection_flow_policy_enforced",
                            "the external inbound filters permit only the flows approved for the interconnected networks")),
    # 260: only authorized sources routed to authorized destinations (filters machine-checked, authorization attested).
    "JUNI-RT-000260": BB(MA(_ext_dd("every declared external interface must have an inbound filter of specific permits ending in a deny"),
                            "inbound_sources_destinations_authorized",
                            "the permitted source/destination pairs in the external inbound filters are the authorized ones")),
    # 270: the external inbound filters drop every RFC 5735/6598 bogon source before any permit; commercial ISP links
    # also block the full (RIR-unassigned) bogon list (attested: that list changes).
    "JUNI-RT-000270": BB(MA(DM([every_decl("external_interfaces", "_rt_bogon_block(n)")],
                               "every declared external interface's inbound filter must discard/reject all 14 RFC 5735/6598 bogon sources "
                               "(source-prefix-list or source-address) before any permitting term",
                               [DEL("policy-options.prefix-list.BOGONS.prefix-list-item", "100.64.0.0/10"), DEL(EXT, "BLOCK_BOGONS"),
                                Fx(lambda c: c["firewall"]["family"]["inet"]["filter"][2]["term"].insert(
                                    0, c["firewall"]["family"]["inet"]["filter"][2]["term"].pop(4)))],
                               ["external_interfaces"], reads="external inbound filters, policy-options.prefix-list[]"),
                            "isp_full_bogons_current", "interfaces to a commercial ISP or non-DoD network also block the current full bogon list")),
    # 280 (CAT I): the gateway-facing inbound filter permits only destinations in the site's address space.
    "JUNI-RT-000280": BB(MA(DM([every_decl("gateway_interfaces", "_rt_dest_restricted(n)")],
                               "every declared gateway interface's inbound filter must deny 0.0.0.0/0 except the site space before any permit, "
                               "or name a destination in every permitting term and end in a deny",
                               [DEL(EXT, "RESTRICT_DEST"), S(f"{EXT}.RESTRICT_DEST.from.destination-address", [{"name": "0.0.0.0/0"}]),
                                decl(gateway_interfaces=[])],
                               ["gateway_interfaces"], reads="gateway interfaces' inbound filters"),
                            "gateway_filter_site_space", "the permitted destinations are the site's NIPRNet space or the provider-assigned block")),
    # 290 (CAT I): no BGP neighbor in the peer AS of the approved gateway service provider.
    "JUNI-RT-000290": BB(DM([['is_array(input.declared.gateway_provider_as)',
                              'every x in _rt_bgp_nbrs {\n\t\tnot _rt_gw_peer(x)\n\t}']],
                            "no BGP neighbor may peer with an AS in declared.gateway_provider_as",
                            [decl(gateway_provider_as=["64501"]), decl(gateway_provider_as=[64502]),
                             Fx(lambda c: c["protocols"]["bgp"]["group"].append({"name": "GW", "type": "external", "peer-as": "64496",
                                                                                 "neighbor": [{"name": "198.51.100.5"}]}))],
                            ["gateway_provider_as"], full=True, reads="protocols.bgp group/neighbor peer-as")),
    # 300: static routes to the alternate gateway are not redistributed into BGP or an IGP.
    "JUNI-RT-000300": BB(DM([["_rt_no_alt_redist"]],
                            "no export policy applied to BGP/OSPF/OSPFv3/IS-IS/RIP may accept protocol static while a static route "
                            "uses a declared alternate gateway next hop (every export policy must be configured)",
                            [seq(Fx(lambda c: c["routing-options"]["static"]["route"].append({"name": "0.0.0.0/1", "next-hop": ["198.51.100.9"]})),
                                 _pins("EBGP_OUT", {"name": "EXPORT_STATIC", "from": {"protocol": ["static"]}, "then": {"accept": N}})),
                             seq(Fx(lambda c: c["routing-options"]["static"]["route"].append({"name": "0.0.0.0/1", "next-hop": ["198.51.100.9"]})),
                                 S("protocols.ospf.export", ["UNDEFINED_POLICY"]))],
                            ["alternate_gateway_next_hops"], full=True,
                            reads="routing-options.static.route[], export policies, policy-options.policy-statement[]",
                            pass_cases=[_pins("EBGP_OUT", {"name": "EXPORT_STATIC", "from": {"protocol": ["static"]}, "then": {"accept": N}})])),
    # 310 (CAT I): uRPF or an egress filter (inbound, by source address) on every internal interface.
    "JUNI-RT-000310": BB(DM([every_decl("internal_interfaces", "_rt_urpf_or_egress(n)")],
                            "every declared internal interface must have family inet rpf-check, or an inbound filter whose permits all "
                            "match source addresses and which ends in a deny",
                            [seq(D(f"{INTIF}.rpf-check"), S("firewall.family.inet.filter.INT_IN.term.ALLOW_SITE.from", {"protocol": ["tcp"]})),
                             seq(D(f"{INTIF}.rpf-check"), D(f"{INTIF}.filter")), decl(internal_interfaces=[])],
                            ["internal_interfaces"], reads="internal interfaces' rpf-check and inbound filters",
                            pass_cases=[D(f"{INTIF}.rpf-check"), D(f"{INTIF}.filter")])),
}

def _narrow(fname, term, fam="inet"):
    """a deny term that also matches protocol tcp drops its traffic for TCP only"""
    return Fx(lambda c: [t for f in c["firewall"]["family"][fam]["filter"] if f["name"] == fname
                         for t in f["term"] if t["name"] == term][0]["from"].__setitem__("protocol", ["tcp"]))


def _bgp_types(v):
    return Fx(lambda c: [g.__setitem__("type", v) for g in c["protocols"]["bgp"]["group"]])


PROBES = [
    # IGMP runs on PIM interfaces without an igmp stanza: no IGMP stanza with PIM kept is not "feature absent"
    ("JUNI-RT-000870", Fx(lambda c: c["protocols"].pop("igmp")), "Open"),
    # a BGP neighbor whose type does not resolve is in neither the eBGP nor the iBGP list: not "no eBGP"
    ("JUNI-RT-000530", _bgp_types(["external"]), "Open"),
    ("JUNI-RT-000560", _bgp_types("confederation"), "Open"),
    ("JUNI-RT-000270", _narrow("EXT_IN", "BLOCK_BOGONS"), "Open"),
    ("JUNI-RT-000280", _narrow("EXT_IN", "RESTRICT_DEST"), "Open"),
    ("JUNI-RT-000350", _narrow("EXT_IN", "DROP_IP_OPTIONS"), "Open"),
    ("JUNI-RT-000140", Fx(lambda c: [t for f in c["firewall"]["family"]["inet"]["filter"] if f["name"] == "PROTECT_RE"
                                     for t in f["term"] if t["name"] == "BLOCK_ICMP_FRAG"][0]["from"].__setitem__(
                                         "source-address", [{"name": "192.0.2.0/24"}])), "Open"),
    ("JUNI-RT-000240", _ins("EXT_IN", {"name": "LOG_ONLY", "then": {"syslog": N}}), "Open"),   # no-from term without action accepts
    ("JUNI-RT-000230", S(AUX, {"disable": N, "@disable": {"inactive": True}}), "Open"),
]
