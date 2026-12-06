"""Juniper EX RTR V2R1, part D: JUEX-RT-000400 .. 000520 (each written against its own EX check text)."""
from gen_juniper_lib import D, Fx, MA, S, seq
from juniper_rtr_common import DEL, DM, att, decl, every_decl
from juniper_exrtr_common import BB, role_scope
from juniper_exrtr_a import ebgp
from juniper_exrtr_b import NOT_ROLE
from juniper_exrtr_c import NOT_PE, PE

N = [None]
PS = "policy-options.policy-statement"
EXTIF = "interfaces.interface.ge-0/0/0.unit.0.family"
INTIF = "interfaces.interface.ge-0/1/0.unit.0.family"
CEIF = "interfaces.interface.ge-0/2/0.unit.0.family"
OOBM_IF = "interfaces.interface.ge-0/3/0.unit.0.family.inet"
LO = "interfaces.interface.lo0.unit.0.family"
FI = "firewall.family.inet.filter"
EXT, CE = f"{FI}.EXT_IN.term", f"{FI}.CE_IN.term"
PRE = f"{FI}.EX_PROTECT_RE.term"

HELPERS = r'''
# ── EX part D ──────────────────────────────────────────────────────────────────────────────────
_ex_pfam(p) := "inet6" if _ex_v6(p)

_ex_pfam(p) := "inet" if not _ex_v6(p)

# CE-facing: traffic to every declared core prefix is discarded and logged before any permit other than ICMP (DISA lets
# ICMP echo and traceroute reach the edge)
_ex_core_blocked(n) if {
	core := _rt_decl_list("core_prefixes")
	count(core) > 0
	every c in core {
		ts := _rt_chain(n, _ex_pfam(c), "input")
		some i, t in ts
		_rt_deny(t)
		_rt_logs(t)
		_ex_pure(t, {"destination-address", "destination-prefix-list"})
		some d in _ex_dsts(t)
		_ex_contains(d, c)
		every h in _ex_holes(t, "destination-address", "destination-prefix-list") {
			not net.cidr_intersects(h, c)
		}
		every j, u in ts {
			_ex_icmp_ok_before(i, j, u)
		}
	}
}

_ex_icmp_ok_before(i, j, _) if j >= i

_ex_icmp_ok_before(i, j, u) if {
	j < i
	not _rt_permits(u)
}

_ex_icmp_ok_before(i, j, u) if {
	j < i
	ps := _ex_protos(u)
	count(ps) > 0
	count(ps - {"icmp", "icmp6"}) == 0
}

# uRPF, or an inbound deny-by-default filter permitting only named sources, on every configured family
_ex_urpf_or_src(n) if {
	fs := _ex_ufams(n)
	count(fs) > 0
	every f in fs {
		_ex_urpf_or_src_f(n, f)
	}
}

_ex_urpf_or_src_f(n, f) if _get(_rt_unit(n), ["family", f, "rpf-check"])

_ex_urpf_or_src_f(n, f) if {
	_ex_dd(n, f, "input")
	every t in _rt_chain(n, f, "input") {
		_ex_src_ok(t)
	}
}

# IP options: a discard/reject of ip-options any (no other match) before any permit
_ex_ipopt(n) if {
	ts := _rt_chain(n, "inet", "input")
	some i, t in ts
	_rt_deny(t)
	_ex_pure(t, {"ip-options"})
	"any" in _rt_items(_rt_from(t), ["ip-options"])
	_rt_before_permit(ts, i, "any")
}

# OOBM transport over IPsec: a filter term sending management into a tunnel-mode SA, or a route over a tunnel interface
_ex_tunnel_route if {
	some r in _ex_statics
	some nh in _rt_items(r, ["next-hop"])
	regex.match(`^(st0|gr-|ip-)`, nh)
}

_ex_ipsec_transport if _rt_ipsec_mgmt

_ex_ipsec_transport if _ex_tunnel_route
'''

ALLOW_FIRST = Fx(lambda c: [f for f in c["firewall"]["family"]["inet"]["filter"] if f["name"] == "EXT_IN"][0]["term"].insert(
    0, {"name": "ANY_TCP", "from": {"protocol": ["tcp"]}, "then": {"accept": N}}))
CE_ALLOW_FIRST = Fx(lambda c: [f for f in c["firewall"]["family"]["inet"]["filter"] if f["name"] == "CE_IN"][0]["term"].insert(
    0, {"name": "ANY_TCP", "from": {"protocol": ["tcp"]}, "then": {"accept": N}}))
CE_ICMP_FIRST = Fx(lambda c: [f for f in c["firewall"]["family"]["inet"]["filter"] if f["name"] == "CE_IN"][0]["term"].insert(
    0, {"name": "ECHO", "from": {"protocol": ["icmp"], "icmp-type": ["echo-request"]}, "then": {"accept": N}}))
EXT_DD = every_decl("external_interfaces", '_ex_dd_all(n, "input")')

RULES = {
    # 400: the external ingress filters (inet, inet6) permit specific traffic and deny the rest; DoDI 8551.01 conformance attested.
    "JUEX-RT-000400": BB(MA(DM([EXT_DD], "every declared external interface must have an inbound deny-by-default filter of specific permits on each family",
                               [D(f"{EXTIF}.inet.filter.input"),
                                Fx(lambda c: c["firewall"]["family"]["inet"]["filter"][2]["term"].insert(0, {"name": "A", "then": {"accept": N}}))],
                               ["external_interfaces"], reads="external interfaces' inbound filters"),
                            "dod_8551_ppsm_filtering", "the permitted ports, protocols and services follow DoDI 8551.01 (PPSM CAL)")),
    # 410 / 420: an inbound filter on every configured family of the external / internal interfaces (lists end deny-all).
    "JUEX-RT-000410": BB(DM([every_decl("external_interfaces", '_ex_filtered(n, "input")')],
                            "every declared external interface must have an inbound filter on each configured family (inet, inet6), every named "
                            "filter configured; a filter list must end in a deny-all filter",
                            [D(f"{EXTIF}.inet6.filter.input"), S(f"{EXTIF}.inet.filter.input", {"filter-name": "NO_SUCH"}),
                             S(f"{EXTIF}.inet.filter", {"input-list": ["EXT_IN", "INT_IN"]}), decl(external_interfaces=["ge-7/7/7.0"])],
                            ["external_interfaces"], reads="external interfaces' filter input / input-list")),
    "JUEX-RT-000420": BB(DM([every_decl("internal_interfaces", '_ex_filtered(n, "input")')],
                            "every declared internal interface must have an inbound filter on each configured family (inet, inet6), every named "
                            "filter configured; a filter list must end in a deny-all filter",
                            [D(f"{INTIF}.inet.filter"), S(f"{INTIF}.inet6", {"address": [{"name": "2001:db8:5::1/64"}]}),
                             decl(internal_interfaces=["ge-0/1/0.5"]), decl(internal_interfaces=[])],
                            ["internal_interfaces"], reads="internal interfaces' filter input / input-list")),
    # 430: every eBGP neighbor's effective export chain rejects each declared IP-core prefix before any accepting term.
    "JUEX-RT-000430": ebgp('_ex_rejects_first(_rt_pols(x, "export"), {p | some p in _rt_decl_list("core_prefixes")}, "any")',
                           "every eBGP neighbor's effective export chain must reject every declared IP-core prefix (prefix-list, route-filter or "
                           "route-filter-list) in a route-only term ahead of any accepting term",
                           [DEL(f"{PS}.EX_EXPORT.term", "EXCLUDE_CORE"), decl(core_prefixes=["192.0.2.192/27", "198.18.0.0/15"]),
                            Fx(lambda c: [p for p in c["policy-options"]["policy-statement"] if p["name"] == "EX_EXPORT"][0]["term"].reverse()),
                            decl(core_prefixes=[]), decl(core_prefixes="192.0.2.192/27")],
                           decls=["core_prefixes"], pre=['count(_rt_decl_list("core_prefixes")) > 0'], reads="eBGP export policies, declared.core_prefixes"),
    # 440 (CAT I): every CE-facing ingress filter discards and logs traffic to every core prefix (IPv6 core in the inet6 chain).
    "JUEX-RT-000440": DM(PE([every_decl("ce_facing_interfaces", "_ex_core_blocked(n)")]),
                         "every declared CE-facing interface's inbound filter (inet6 for IPv6 core prefixes) must discard/reject and log traffic to "
                         "every declared core prefix before any permit other than ICMP",
                         [DEL(f"{CE}", "BLOCK_TO_CORE"), S(f"{CE}.BLOCK_TO_CORE.then", {"discard": N}), CE_ALLOW_FIRST,
                          decl(core_prefixes=["192.0.2.192/27", "2001:db8:c::/48"]), decl(core_prefixes=[])],
                         ["router_roles", "ce_facing_interfaces", "core_prefixes"], reads="CE-facing inbound filters, declared.core_prefixes",
                         pass_cases=[CE_ICMP_FIRST, NOT_PE]),
    # 450: uRPF (any mode) or a source-permitting deny-by-default ingress filter on every family of every CE-facing interface.
    "JUEX-RT-000450": DM(PE([every_decl("ce_facing_interfaces", "_ex_urpf_or_src(n)")]),
                         "every declared CE-facing interface must have rpf-check, or an inbound deny-by-default filter whose permits all name "
                         "sources, on each configured family",
                         [seq(D(f"{CEIF}.inet.rpf-check"), D(f"{CEIF}.inet.filter")), S(f"{CEIF}.inet6", {"address": [{"name": "2001:db8:6::1/64"}]}),
                          decl(ce_facing_interfaces=["ge-0/2/0.9"])],
                         ["router_roles", "ce_facing_interfaces"], reads="CE-facing rpf-check and inbound filters",
                         pass_cases=[seq(D(f"{CEIF}.inet.rpf-check"), S(f"{CE}.ALLOW_TRANSIT.from", {"source-address": [{"name": "192.0.2.64/27"}]}))]),
    # 460: OOBM gateway transport to the NOC: IPsec (tunnel SA filter or route over a tunnel), or a dedicated circuit / MPLS VPN (attested).
    "JUEX-RT-000460": BB(DM(role_scope("oobm_gateway", [['input.declared.oobm_transport == "ipsec"', "_ex_ipsec_transport"],
                                                        ['input.declared.oobm_transport in {"dedicated_circuit", "mpls_vpn"}',
                                                         "input.attest.oobm_transport_dedicated_or_mpls_vpn == true"]]),
                            "an OOBM gateway must carry management traffic to the NOC over IPsec (a filter term into a tunnel-mode SA, or a route "
                            "over a tunnel interface), or a declared dedicated circuit / MPLS VPN that is attested",
                            [Fx(lambda c: c["security"]["ipsec"]["security-association"][1].update({"mode": "transport"})),
                             decl(oobm_transport="internet"), decl(oobm_transport="mpls_vpn")],
                            ["router_roles", "oobm_transport"], reads="security.ipsec, filter terms then ipsec-sa, static routes",
                            pass_cases=[NOT_ROLE("oobm_gateway"), seq(decl(oobm_transport="dedicated_circuit"), att(oobm_transport_dedicated_or_mpls_vpn=True))])),
    # 470: every OOBM interface's outbound filter permits only named destinations, deny by default; authorization attested.
    "JUEX-RT-000470": BB(MA(DM(role_scope("oobm_gateway", [every_decl("oobm_interfaces", '_ex_dd_all(n, "output")\n\t\t_ex_permits_name(n, "output", "dst")')]),
                               "every declared OOBM interface must have an outbound deny-by-default filter on each family whose permits all name destinations",
                               [D(f"{OOBM_IF}.filter.output"), D(f"{FI}.OOBM_OUT.term.ALLOW_SSH.from.destination-prefix-list"),
                                S(f"{FI}.OOBM_OUT.term.DENY_OTHER.then", {"accept": N})],
                               ["router_roles", "oobm_interfaces"], reads="OOBM interfaces' outbound filters"),
                            "oobm_forwards_only_management", "the permitted traffic is only authorized management traffic to the NOC")),
    # 480: the receive path admits only named sources (OOBM / NOC, attested), deny by default; or every non-OOBM L3 interface.
    "JUEX-RT-000480": BB(MA(DM(role_scope("oobm_gateway", [["_ex_lo_dd", "_ex_lo_src"],
                                                           ["_ex_rp_unsupported", "count(_ex_l3_non_oobm) > 0",
                                                            'every n in _ex_l3_non_oobm {\n\t\t_ex_dd_all(n, "input")\n\t\t_ex_permits_name(n, "input", "src")\n\t}']]),
                               "lo0 must have an inbound deny-by-default filter on each family whose permits all name sources (or, declared "
                               "receive_path_filter_unsupported, every non-OOBM layer 3 interface)",
                               [D(f"{LO}.inet.filter"), S(f"{PRE}.ICMP.from", {"protocol": ["icmp"]})],
                               ["router_roles"], reads="lo0 inbound filters"),
                            "lo0_sources_oobm_or_noc", "the admitted sources are the OOBM network and the NOC")),
    # 490: the management interface's inbound filter permits only management, IGP and ICMP and its outbound filter is deny by default.
    "JUEX-RT-000490": dict(DM([every_decl("oobm_interfaces", '_ex_mgmt_in(n)\n\t\t_ex_dd_all(n, "output")')],
                              "every declared management interface must have an inbound deny-by-default filter permitting only ICMP, IGP or "
                              "management ports, and an outbound deny-by-default filter, on each family",
                              [D(f"{OOBM_IF}.filter.input"), D(f"{OOBM_IF}.filter.output"),
                               S(f"{FI}.OOBM_IN.term.ALLOW_SSH.from.port", ["http"]), decl(oobm_interfaces=[])],
                              ["oobm_interfaces"], reads="management interfaces' inbound/outbound filters",
                              pass_cases=[S(f"{FI}.OOBM_IN.term.ALLOW_ICMP.from.protocol", ["icmp", "ospf"])]),
                           na=[["_full", '_collected(["config"])', "_ex_true_oobm"]], na_expect="declared.true_oobm is true and every management interface is a dedicated management port",
                           na_cases=[decl(true_oobm=True, oobm_interfaces=["me0.0"])]),
    # 500 (CAT I): every internal interface has uRPF or a source-permitting deny-by-default ingress filter on each family.
    "JUEX-RT-000500": BB(DM([every_decl("internal_interfaces", "_ex_urpf_or_src(n)")],
                            "every declared internal interface must have rpf-check, or an inbound deny-by-default filter whose permits all name "
                            "sources, on each configured family",
                            [seq(D(f"{INTIF}.inet.rpf-check"), S(f"{FI}.INT_IN.term.ALLOW_SITE.from", {"protocol": ["tcp"]})),
                             seq(D(f"{INTIF}.inet.rpf-check"), D(f"{INTIF}.inet.filter")), S(f"{INTIF}.inet6", {"address": [{"name": "2001:db8:5::1/64"}]}),
                             decl(internal_interfaces=[])],
                            ["internal_interfaces"], reads="internal interfaces' rpf-check and inbound filters",
                            pass_cases=[D(f"{INTIF}.inet.rpf-check"), D(f"{INTIF}.inet.filter")])),
    # 510 / 520: ip-options any discarded before any permit on the external (perimeter) / CE-facing (PE) interfaces.
    "JUEX-RT-000510": BB(DM([every_decl("external_interfaces", "_ex_ipopt(n)")],
                            "every declared external interface's inbound inet filter must discard ip-options any (no other match) before any permit",
                            [DEL(EXT, "DROP_IP_OPTIONS"), S(f"{EXT}.DROP_IP_OPTIONS.from.ip-options", ["router-alert"]), ALLOW_FIRST,
                             S(f"{EXT}.DROP_IP_OPTIONS.from.protocol", ["tcp"])],
                            ["external_interfaces"], reads="external inbound filters (ip-options)")),
    "JUEX-RT-000520": DM(PE([every_decl("ce_facing_interfaces", "_ex_ipopt(n)")]),
                         "every declared CE-facing interface's inbound inet filter must discard ip-options any (no other match) before any permit",
                         [DEL(CE, "BLOCK_IP_OPTIONS"), CE_ALLOW_FIRST], ["router_roles", "ce_facing_interfaces"], reads="CE-facing inbound filters",
                         pass_cases=[NOT_PE]),
}

PROBES = [
    ("JUEX-RT-000440", decl(ce_facing_interfaces=["ge-0/2/0.0", "ge-5/5/5.0"]), "Open"),        # declared but not configured
    ("JUEX-RT-000500", seq(D(f"{INTIF}.inet.rpf-check"), Fx(lambda c: [f for f in c["firewall"]["family"]["inet"]["filter"] if f["name"] == "INT_IN"][0][
        "term"].insert(0, {"name": "ANY", "from": {"source-address": [{"name": "0.0.0.0/0"}]}, "then": {"accept": N}}))), "Open"),
]
