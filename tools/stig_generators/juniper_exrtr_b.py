"""Juniper EX RTR V2R1, part B: JUEX-RT-000140 .. 000260 (each written against its own EX check text)."""
from gen_juniper_lib import A, D, Fx, M, MA, S, seq
from juniper_rtr_common import DEL, DM, att, decl, every_decl, every_decl_or_empty
from juniper_exrtr_common import BB, role_scope

N = [None]
PIM = "protocols.pim"
PS = "policy-options.policy-statement"
EXT = "firewall.family.inet.filter.EXT_IN.term"
EXTIF = "interfaces.interface.ge-0/0/0.unit.0.family"
MGMT_RI = "routing-instances.instance.VRF_MGMT"

HELPERS = r'''
# ── EX part B ──────────────────────────────────────────────────────────────────────────────────
# PIM neighbor policy: every named policy configured, with an accepting term matching neighbor addresses, no blanket accept
_ex_nbr_pol(e) if {
	pols := _rt_items(e, ["neighbor-policy"])
	count(pols) > 0
	every nm in pols {
		ts := _rt_pterms(_rt_policy(nm))
		some a in ts
		_rt_paccept(a)
		every t in ts {
			_ex_nbr_term(t)
		}
	}
}

_ex_nbr_term(t) if not _rt_paccept(t)

_ex_nbr_term(t) if {
	_rt_paccept(t)
	some k in ["prefix-list", "route-filter", "route-filter-list", "prefix-list-filter", "neighbor"]
	count(_rt_raw(_rt_from(t), [k])) > 0
}

# administratively scoped multicast boundary: a scope with interfaces, or a scope-policy rejecting the prefix (orlonger)
_ex_scope(pfx) if {
	some s in _entries(["routing-options", "multicast", "scope"])
	pfx in _rt_items(s, ["prefix"])
	count(_rt_items(s, ["interface"])) > 0
}

_ex_scope(pfx) if {
	some nm in _rt_items(_cfg, ["routing-options", "multicast", "scope-policy"])
	some t in _rt_pterms(_rt_policy(nm))
	_rt_reject(t)
	_ex_cov(t, pfx, "orlonger")
}

_ex_v6_mcast if _rt_uses("mld")

_ex_admin_scope if {
	_ex_scope("239.0.0.0/8")
	not _ex_v6_mcast
}

_ex_admin_scope if {
	_ex_scope("239.0.0.0/8")
	_ex_scope("ff08::/16")
}

# unused interfaces: disabled directly or by an interface-range, or not configured at all (implicitly disabled) and in no
# enabled interface-range
_ex_ranges := _entries(["interfaces", "interface-range"])

_ex_in_range(r, p) if {
	some m in _rt_items(r, ["member"])
	glob.match(m, [], p)
}

_ex_in_range(r, p) if {
	some mr in _rt_raw(r, ["member-range"])
	a := regex.find_all_string_submatch_n(`^(.*/)([0-9]+)$`, _rt_str(mr), 1)
	b := regex.find_all_string_submatch_n(`^(.*/)([0-9]+)$`, _str_in(mr, ["end-range"]), 1)
	c := regex.find_all_string_submatch_n(`^(.*/)([0-9]+)$`, p, 1)
	a[0][1] == c[0][1]
	b[0][1] == c[0][1]
	to_number(c[0][2]) >= to_number(a[0][2])
	to_number(c[0][2]) <= to_number(b[0][2])
}

_ex_ranges_of(p) := [r | some r in _ex_ranges; _ex_in_range(r, p)]

_ex_off(p) if _on_in(_rt_if(p), ["disable"])

_ex_off(p) if {
	_full
	not _rt_if(p)
}

_ex_off(p) if {
	some r in _ex_ranges_of(p)
	_on_in(r, ["disable"])
}

_ex_unused_ok(n) if {
	p := _rt_split(n)[0]
	_ex_off(p)
	every r in _ex_ranges_of(p) {
		_on_in(r, ["disable"])
	}
}

# static routes (routing-options static and rib <table> static) toward a declared alternate gateway next hop
_ex_statics := array.concat(_entries(["routing-options", "static", "route"]), [r | some rb in _entries(["routing-options", "rib"]); some r in _entries_in(rb, ["static", "route"])])

_ex_alt_statics := [r | some r in _ex_statics; some nh in _rt_items(r, ["next-hop"]); nh in {_rt_str(x) | some x in _rt_decl_list("alternate_gateway_next_hops")}]

_ex_no_alt_redist if {
	is_array(input.declared.alternate_gateway_next_hops)
	count(_ex_alt_statics) == 0
}

_ex_no_alt_redist if {
	is_array(input.declared.alternate_gateway_next_hops)
	_rt_exports_resolved
	not _rt_exports_static
}

# OOBM separation: own vrf / virtual-router instance with its IGP, or the mgmt_junos management instance on a dedicated port
_ex_mgmt_junos(n) if {
	_on(["system", "management-instance"])
	some ri in _rt_ri
	_name(ri) == "mgmt_junos"
	regex.match(`^(fxp0|em0|em1|me0|vme)(\.|$)`, n)
}

_ex_oobm_sep(n) if _rt_oobm_separate(n)

_ex_oobm_sep(n) if _ex_mgmt_junos(n)

# an export policy (every name configured, one rejecting term) on every IGP of the default and every OOBM instance
_ex_igp_export_ok(o) if {
	pols := _rt_items(o, ["export"])
	count(pols) > 0
	_rt_pols_resolved(pols)
	some nm in pols
	some t in _rt_pterms(_rt_policy(nm))
	_rt_reject(t)
}

_ex_igp_exports if {
	every k in _rt_igps {
		_ex_igp_glob_ok(k)
	}
	count(_rt_oobm_ris) > 0
	every ri in _rt_ri {
		_ex_oobm_ri_exports(ri)
	}
}

_ex_igp_glob_ok(k) if not _at(["protocols", k])

_ex_igp_glob_ok(k) if _ex_igp_export_ok(_at(["protocols", k]))

_ex_oobm_ri_exports(ri) if not _name(ri) in _rt_oobm_ris

_ex_oobm_ri_exports(ri) if {
	_name(ri) in _rt_oobm_ris
	igps := [o | some k in _rt_igps; o := _get(ri, ["protocols", k])]
	count(igps) > 0
	every o in igps {
		_ex_igp_export_ok(o)
	}
}

# every discarding / rejecting filter term has the syslog action ("log" alone keeps no syslog record)
_ex_drops_syslog if {
	count(_rt_every_term) > 0
	every t in _rt_every_term {
		_ex_deny_syslog(t)
	}
}

_ex_deny_syslog(t) if not _rt_deny(t)

_ex_deny_syslog(t) if _on_in(_rt_then(t), ["syslog"])

# RP join (pim import) policy rejects groups (route-filter) and sources (source-address-filter)
_ex_rp_join(p) if not _get(p, ["rp", "local"])

_ex_rp_join(p) if {
	pols := _rt_items(p, ["import"])
	count(pols) > 0
	some nm in pols
	_rt_pol_rejects_k(nm, "route-filter")
	_rt_pol_rejects_k(nm, "source-address-filter")
}
'''

NOT_ROLE = lambda r: decl(router_roles=[x for x in ["perimeter", "pe", "oobm_gateway", "noc_inband", "multicast_edge"] if x != r])
ADD_GW_STATIC = Fx(lambda c: c["routing-options"]["static"]["route"].append({"name": "0.0.0.0/1", "next-hop": ["198.51.100.9"]}))
EXPORT_STATIC = Fx(lambda c: [p for p in c["policy-options"]["policy-statement"] if p["name"] == "EX_EXPORT"][0]["term"].insert(
    0, {"name": "STATIC", "from": {"protocol": ["static"]}, "then": {"accept": N}}))


def _syslog_rule(expect, bads, facility):
    alts = [["_ex_drops_syslog", '_some_dest_logs("firewall")']] if facility else [["_ex_drops_syslog"]]
    return M(alts, expect, bads, reads="firewall filters (every family)" + (", system.syslog" if facility else ""))


DROP_LOG_ONLY = S("firewall.family.inet.filter.EXT_OUT.term.BLOCK_TCP_MGT.then", {"log": N, "discard": N})
SYSLOG_EXPECT = ("every discarding/rejecting firewall filter term must have the syslog action and a syslog file or host must record "
                 "facility firewall or any at info")

RULES = {
    # 140: every PIM-enabled interface (interface all included) binds a neighbor policy accepting only listed neighbors.
    "JUEX-RT-000140": BB(M([["every e in _ex_pim_ifs {\n\t\t_ex_nbr_pol(e)\n\t}"]],
                           "every enabled PIM interface must have a neighbor-policy naming configured policies that accept only matched neighbor addresses",
                           [D(f"{PIM}.interface.ge-0/1/0.0.neighbor-policy"), S(f"{PIM}.interface.ge-0/1/0.0.neighbor-policy", ["NO_SUCH"]),
                            S(f"{PS}.PIM_NBR_POL", {"name": "PIM_NBR_POL", "then": {"accept": N}}),
                            S(f"{PIM}.interface", [{"name": "ge-0/1/0.0", "neighbor-policy": ["PIM_NBR_POL"]}, {"name": "all"}])],
                           full=True, reads="protocols.pim.interface[].neighbor-policy, policy-options",
                           pass_cases=[S("protocols.pim.disable", N)])),
    # 150: multicast edge router: scope 239.0.0.0/8 on interfaces or a scope-policy rejecting it (and ff08::/16 where MLD runs).
    "JUEX-RT-000150": DM(role_scope("multicast_edge", [["_ex_admin_scope"]]),
                         "a multicast edge router must bound 239.0.0.0/8 (and ff08::/16 when MLD runs) with routing-options multicast scope "
                         "on interfaces or a scope-policy rejecting it",
                         [D("routing-options.multicast.scope"), S("routing-options.multicast.scope", [{"name": "S", "prefix": "239.0.0.0/8"}]),
                          S("protocols.mld", {"interface": [{"name": "ge-0/1/0.0"}]}), decl(router_roles="multicast_edge")],
                         ["router_roles"], reads="routing-options.multicast scope / scope-policy",
                         pass_cases=[NOT_ROLE("multicast_edge"),
                                     seq(D("routing-options.multicast.scope"), S("routing-options.multicast.scope-policy", ["SCOPE_POL"]),
                                         Fx(lambda c: c["policy-options"]["policy-statement"].append(
                                             {"name": "SCOPE_POL", "term": [{"name": "1", "from": {"route-filter": [{"address": "239.0.0.0/8", "orlonger": N}]},
                                                                            "then": {"reject": N}}]})))]),
    # 160: every declared unused interface is disabled (directly or by an interface-range) or not configured and in no enabled range.
    "JUEX-RT-000160": DM([every_decl_or_empty("unused_interfaces", "_ex_unused_ok(n)")],
                         "every declared unused interface must be disabled, directly or through an interface-range with disable, or be "
                         "absent from the configuration and from every interface-range without disable",
                         [D("interfaces.interface.ge-1/1/0.disable"), decl(unused_interfaces="ge-1/1/0"),
                          seq(decl(unused_interfaces=["ge-0/0/9"]), S("interfaces.interface-range", [{"name": "R", "member-range": [{"name": "ge-0/0/5", "end-range": "ge-0/0/10"}]}])),
                          seq(decl(unused_interfaces=["ge-0/0/9"]), S("interfaces.interface-range", [{"name": "R", "member": ["ge-0/0/*"]}]))],
                         ["unused_interfaces"], full=True, reads="interfaces.interface[].disable, interfaces.interface-range[]",
                         pass_cases=[decl(unused_interfaces=[]), decl(unused_interfaces=["ge-0/0/9"]),
                                     seq(decl(unused_interfaces=["ge-0/0/9"]),
                                         S("interfaces.interface-range", [{"name": "R", "member-range": [{"name": "ge-0/0/5", "end-range": "ge-0/0/10"}], "disable": N}]))]),
    # 170 (CAT I): every permit of each alternate-gateway interface's inbound filters names a destination (site space attested).
    "JUEX-RT-000170": BB(MA(DM([every_decl_or_empty("gateway_interfaces", '_ex_filtered(n, "input")\n\t\t_ex_permits_name(n, "input", "dst")')],
                               "every declared alternate-gateway interface must have an inbound filter on each configured family whose every "
                               "permitting term names destination-address or destination-prefix-list (not 0.0.0.0/0 or ::/0)",
                               [D(f"{EXT}.ALLOW_BGP.from.destination-address"), D(f"{EXTIF}.inet6.filter.input"),
                                D("firewall.family.inet6.filter.EXT_IN6.term.ALLOW_EST.from.destination-address"),
                                S(f"{EXT}.ALLOW_WWW.from.destination-address", [{"name": "0.0.0.0/0"}]), decl(gateway_interfaces=["ge-7/7/7.0"]),
                                decl(gateway_interfaces="ge-0/0/0.0")],
                               ["gateway_interfaces"], full=True, reads="alternate-gateway interfaces' inbound filters",
                               pass_cases=[decl(gateway_interfaces=[])]),
                            "gateway_filter_site_space", "the permitted destinations are the site's NIPRNet space or the alternate provider's block")),
    # 180 (CAT I): no BGP neighbor in the alternate gateway provider's AS.
    "JUEX-RT-000180": BB(DM([['is_array(input.declared.gateway_provider_as)', 'every x in _rt_bgp_nbrs {\n\t\tnot _rt_gw_peer(x)\n\t}']],
                            "no BGP neighbor may peer with an AS in declared.gateway_provider_as",
                            [decl(gateway_provider_as=["64501"]), decl(gateway_provider_as=[64502]), decl(gateway_provider_as="64501"),
                             Fx(lambda c: c["protocols"]["bgp"]["group"].append({"name": "GW", "type": "external", "peer-as": "64496",
                                                                                 "neighbor": [{"name": "198.51.100.5"}]}))],
                            ["gateway_provider_as"], full=True, reads="protocols.bgp group/neighbor peer-as")),
    # 190: static routes toward the alternate gateway (static and rib statics) are not exported into BGP or an IGP.
    "JUEX-RT-000190": BB(DM([["_ex_no_alt_redist"]],
                            "while a static route (routing-options static or rib static) uses a declared alternate gateway next hop, no export "
                            "policy of BGP/OSPF/OSPFv3/IS-IS/RIP may accept protocol static, and every export policy must be configured",
                            [seq(ADD_GW_STATIC, EXPORT_STATIC), seq(ADD_GW_STATIC, S("protocols.ospf.export", ["UNDEFINED_POLICY"])),
                             seq(S("routing-options.rib", [{"name": "inet6.0", "static": {"route": [{"name": "::/1", "next-hop": ["198.51.100.9"]}]}}]),
                                 EXPORT_STATIC), decl(alternate_gateway_next_hops="198.51.100.9")],
                            ["alternate_gateway_next_hops"], full=True, reads="routing-options static / rib static, export policies",
                            pass_cases=[EXPORT_STATIC])),
    # 200: OOBM interfaces in their own IGP instance (or the mgmt_junos management instance on a dedicated port).
    "JUEX-RT-000200": BB(DM(role_scope("oobm_gateway", [every_decl("oobm_interfaces", "_ex_oobm_sep(n)")]),
                            "every declared OOBM interface must be in a vrf/virtual-router instance running its own IGP and absent from the "
                            "default instance's IGP, or be a dedicated management port in mgmt_junos with system management-instance",
                            [Fx(lambda c: [r for r in c["routing-instances"]["instance"] if r["name"] == "VRF_MGMT"][0].pop("protocols")),
                             Fx(lambda c: c["protocols"]["ospf"]["area"][0]["interface"].append({"name": "ge-0/3/0.0"})),
                             decl(oobm_interfaces=["ge-0/9/0.0"])],
                            ["router_roles", "oobm_interfaces"], reads="routing-instances, protocols IGP interfaces, system.management-instance",
                            pass_cases=[NOT_ROLE("oobm_gateway"),
                                        seq(decl(oobm_interfaces=["me0.0"]), S("system.management-instance", N),
                                            Fx(lambda c: c["routing-instances"]["instance"].append({"name": "mgmt_junos"})))])),
    # 210: no leak between the management and managed domains, and an export policy on every IGP of both (policy content attested).
    "JUEX-RT-000210": BB(MA(DM(role_scope("oobm_gateway", [["_rt_no_leak", "_ex_igp_exports"]]),
                               "no rib-group/instance-import/instance-export/auto-export may join the OOBM instance with another table, and every "
                               "IGP of the default and OOBM instances must apply a configured export policy with a rejecting term",
                               [S("routing-options.rib-groups", [{"name": "G", "import-rib": ["VRF_MGMT.inet.0", "inet.0"]}]),
                                D("protocols.ospf.export"), D(f"{MGMT_RI}.protocols.ospf.export"), S("protocols.ospf.export", ["NO_SUCH"])],
                               ["router_roles", "oobm_interfaces"], full=True, reads="rib-groups, routing-instances, IGP export policies"),
                            "mgmt_managed_no_redistribution", "the export policies keep management and managed routes from being redistributed")),
    # 220: an RP filters PIM register messages (rp-register-policy rejecting groups and sources).
    "JUEX-RT-000220": M([["_rt_rp_register_ok"]],
                        "an RP (pim rp local) must have an rp-register-policy rejecting undesirable groups (route-filter) and sources (source-address-filter)",
                        [D(f"{PIM}.rp.rp-register-policy"), DEL(f"{PS}.MC_REGISTER.term", "BAD_SOURCES"), DEL(f"{PS}.MC_REGISTER.term", "BAD_GROUPS")],
                        full=True, reads="protocols.pim.rp, policy-options",
                        pass_cases=[D(f"{PIM}.rp.local")]),
    # 230: an RP filters PIM joins (pim import rejecting groups and bogon sources), or every DR filters IGMP reports (attested).
    "JUEX-RT-000230": M([['every p in _rt_proto("pim") {\n\t\t_ex_rp_join(p)\n\t}'], ["input.attest.all_drs_filter_igmp_reports == true"]],
                        "an RP must have a pim import policy rejecting undesirable groups (route-filter) and sources (source-address-filter), "
                        "or every designated router must be attested to filter IGMP membership reports",
                        [D(f"{PIM}.import"), DEL(f"{PS}.MC_JOIN.term", "BAD_GROUPS"), DEL(f"{PS}.MC_JOIN.term", "BAD_SOURCES")],
                        full=True, reads="protocols.pim import, policy-options",
                        pass_cases=[seq(D(f"{PIM}.import"), att(all_drs_filter_igmp_reports=True))]),
    # 240 / 250: drops logged by syslog, and syslog records facility any or firewall (log entries carry interface and addresses).
    "JUEX-RT-000240": _syslog_rule(SYSLOG_EXPECT, [DROP_LOG_ONLY, D("system.syslog"), D("firewall")], True),
    "JUEX-RT-000250": _syslog_rule(SYSLOG_EXPECT, [DROP_LOG_ONLY, S("system.syslog", {"file": [{"name": "m", "contents": [{"name": "firewall", "error": N}]}]})], True),
    # 260: every discarding filter term has (at least) the syslog action.
    "JUEX-RT-000260": _syslog_rule("every discarding/rejecting firewall filter term must have the syslog action",
                                   [DROP_LOG_ONLY, S("firewall.family.inet6.filter.EXT_IN6.term.DENY_ALL.then", {"discard": N}), D("firewall")], False),
}

PROBES = [
    # a role that cannot be read is not a role the router does not hold
    ("JUEX-RT-000200", decl(router_roles=["perimeter", "pe", "p", None, "noc_inband", "multicast_edge"]), "Open"),
    ("JUEX-RT-000200", decl(router_roles=["perimeter", "pe", "p", {}, "noc_inband", "multicast_edge"]), "Open"),
    ("JUEX-RT-000140", S(PIM, {"interface": [{"name": "all"}]}), "Open"),                     # interface all, no neighbor policy
    ("JUEX-RT-000170", S(f"{EXT}.ALLOW_WWW.from.destination-prefix-list", [{"name": "NO_SUCH_LIST"}]), "Not_a_Finding"),  # still names 203.0.113.22/32
]
