"""Juniper Router RTR V3R2, part F: JUNI-RT-000570 .. 000770 (MPLS, PE VPN services, CE-facing, QoS)."""
from gen_juniper_lib import blanket_term, cos_display_json, D, Fx, M, MA, S, seq
from juniper_rtr_common import DEL, DM, decl, every_decl
from juniper_rtr_router_f_rego import HELPERS as _H

N = [None]
VP = "routing-instances.instance.VPLS_CUST2"
CEIF = "interfaces.interface.ge-0/2/0.unit.0.family.inet"
COS = "class-of-service"
ROLES = ["perimeter", "pe", "oobm_gateway", "noc_inband", "multicast_edge"]

HELPERS = _H + r'''
# ── RTR part F: QoS ────────────────────────────────────────────────────────────────────────────
# class-of-service entries covering physical interface p (by name, or "all")
_rt_cos_for(p) := [c | some c in _cos_interfaces; _name(c) in {p, "all"}]

_rt_ba_on(p) if {
	some c in _rt_cos_for(p)
	some u in _entries_in(c, ["unit"])
	some k in ["dscp", "dscp-ipv6", "exp", "inet-precedence", "ieee-802.1"]
	_get(u, ["classifiers", k])
}

# a BA classifier on every configured interface with a unit (loopback and management ports excepted)
_rt_ba_all if {
	ps := [_name(i) | some i in _ifaces; count(_units(i)) > 0; not regex.match(`^(lo0|fxp0|em0|me0)$`, _name(i))]
	count(ps) > 0
	every p in ps {
		_rt_ba_on(p)
	}
}

_rt_cs1_class if {
	some c in array.concat(_entries(["class-of-service", "forwarding-classes", "class"]), _entries(["class-of-service", "forwarding-classes", "queue"]))
	_name(c) == "CS1"
}

_rt_cs1_codes := {"001000", "cs1"}

_rt_cs1_in(kind, nm) if {
	some cl in _entries(["class-of-service", kind, "dscp"])
	_name(cl) == nm
	some fc in _entries_in(cl, ["forwarding-class"])
	_name(fc) == "CS1"
	some lp in _entries_in(fc, ["loss-priority"])
	some cp in array.concat(_rt_items(lp, ["code-points"]), _rt_items(lp, ["code-point"]))
	cp in _rt_cs1_codes
}

_rt_cs1_ba := {_name(cl) | some cl in _entries(["class-of-service", "classifiers", "dscp"]); _rt_cs1_in("classifiers", _name(cl))}

_rt_cs1_rw := {_name(cl) | some cl in _entries(["class-of-service", "rewrite-rules", "dscp"]); _rt_cs1_in("rewrite-rules", _name(cl))}

_rt_cs1_maps := {_name(m) |
	some m in _entries(["class-of-service", "scheduler-maps"])
	some fc in _entries_in(m, ["forwarding-class"])
	_name(fc) == "CS1"
	some s in _entries(["class-of-service", "schedulers"])
	_name(s) == _str_in(fc, ["scheduler"])
}

_rt_mf_cs1 if {
	some t in _rt_every_term
	some d in _rt_items(_rt_from(t), ["dscp"])
	d in _rt_cs1_codes
	_str_in(_rt_then(t), ["forwarding-class"]) == "CS1"
}

# CS1 BA classifier applied to every interface (P router)
_rt_ba_cs1_all if {
	ps := [_name(i) | some i in _ifaces; count(_units(i)) > 0; not regex.match(`^(lo0|fxp0|em0|me0)$`, _name(i))]
	count(ps) > 0
	every p in ps {
		some c in _rt_cos_for(p)
		some u in _entries_in(c, ["unit"])
		some e in _entries_in(u, ["classifiers", "dscp"])
		_str_in(e, ["name"]) in _rt_cs1_ba
	}
}

# PE: scheduler map, rewrite rule and BA classifier (CS1) on every declared core-facing interface
_rt_core_qos(n) if {
	some c in _rt_cos_for(_rt_split(n)[0])
	_str_in(c, ["scheduler-map"]) in _rt_cs1_maps
	some u in _entries_in(c, ["unit"])
	_name(u) in {_rt_split(n)[1], "*"}
	some a in _rt_items(u, ["classifiers", "dscp"])
	a in _rt_cs1_ba
	some b in _rt_items(u, ["rewrite-rules", "dscp"])
	b in _rt_cs1_rw
}

_rt_scavenger_pe if {
	_rt_cs1_class
	_rt_mf_cs1
	count(_rt_decl_list("core_facing_interfaces")) > 0
	every n in _rt_decl_list("core_facing_interfaces") {
		_rt_core_qos(n)
	}
}

_rt_scavenger_p if {
	_rt_cs1_class
	_rt_ba_cs1_all
}
'''

PE_SCOPE = "is_array(input.declared.router_roles)"
MFC = {"config": {"firewall": {"family": {"inet": {"filter": [{"name": "CLASSIFY_TRAFFIC", "term": [
    {"name": "SCAVENGER", "from": {"dscp": ["cs1"]}, "then": {"forwarding-class": "CS1", "accept": N}}]}]}}}}}
NOT_PE = seq(decl(router_roles=["perimeter"]), Fx(lambda c: c.pop("routing-instances")), Fx(lambda c: c["protocols"].pop("l2circuit")))


def pe(alts, expect, bads, decls=(), **kw):
    """PE rule: in scope when the role is declared or VPN instances / l2circuit are configured; otherwise nothing to check"""
    a = [[PE_SCOPE, "not _rt_pe"]] + [[PE_SCOPE, "_rt_pe"] + x for x in alts]
    return DM(a, expect, bads, ["router_roles"] + list(decls), **kw)


RULES = {
    "JUNI-RT-000570": M([["_rt_ldp_lo"]], "with LDP: lo0 has an inet address, router-id (if set) is a lo0 address, and LDP transport-address is "
                        "router-id or a lo0 address", [S("routing-options.router-id", "192.0.2.1"), S("protocols.ldp.transport-address", "interface"),
                                                        D("interfaces.interface.lo0.unit.0.family.inet.address")],
                        full=True, reads="protocols.ldp, routing-options.router-id, lo0 addresses",
                        pass_cases=[D("routing-options.router-id")]),
    "JUNI-RT-000580": M([["_rt_ldp_sync"]], "every OSPF/IS-IS interface that also runs LDP must have ldp-synchronization",
                        [D("protocols.ospf.area.0.0.0.0.interface.ge-0/1/0.0.ldp-synchronization"),
                         S("protocols.isis", {"interface": [{"name": "ge-0/1/0.0"}]})], full=True, reads="protocols ospf/isis interfaces, ldp interfaces"),
    "JUNI-RT-000590": M([["_rt_rsvp_rr"]], "every RSVP interface must have aggregate and reliable", [D("protocols.rsvp.interface.ge-0/1/0.0.reliable"),
                        D("protocols.rsvp.interface.ge-0/1/0.0.aggregate")], full=True, reads="protocols.rsvp.interface[]"),
    "JUNI-RT-000600": M([["_rt_mpls_no_ttl"]], "every MPLS stanza must have no-propagate-ttl", [D("protocols.mpls.no-propagate-ttl")],
                        full=True, reads="protocols.mpls.no-propagate-ttl"),
    "JUNI-RT-000610": pe([["_rt_vrf_bound"]], "every VPN instance must be in declared.vrf_plan, every planned instance configured, interfaces equal to the plan",
                         [decl(vrf_plan={"VRF_CUST1": {"interfaces": ["ge-0/9/0.0"]}}), S(f"{VP}.interface", [{"name": "ge-0/2/0.0"}]),
                          decl(vrf_plan="VRF_CUST1")],
                         ["vrf_plan"], reads="routing-instances.instance[].interface, declared.vrf_plan", pass_cases=[NOT_PE]),
    "JUNI-RT-000620": pe([["_rt_plan_covers", "every ri in _rt_vpn_ris {\n\t\t_rt_rt_ok(ri)\n\t}"]],
                         "every VPN instance's vrf-target must equal its declared route_target",
                         [S(f"{VP}.vrf-target", {"community": "target:64500:99"}), D(f"{VP}.vrf-target")], ["vrf_plan"],
                         reads="routing-instances.instance[].vrf-target",
                         pass_cases=[S(f"{VP}.vrf-target", {"import": "target:64500:2", "export": "target:64500:2"})]),
    "JUNI-RT-000630": pe([["_rt_plan_covers", "every ri in _rt_vpn_ris {\n\t\t_rt_rd_ok(ri)\n\t}"]],
                         "every VPN instance's route-distinguisher must equal its declared route_distinguisher",
                         [S(f"{VP}.route-distinguisher.rd-type", "64500:99"), D(f"{VP}.route-distinguisher")], ["vrf_plan"],
                         reads="routing-instances.instance[].route-distinguisher"),
    "JUNI-RT-000640": M([["_rt_tldp_auth"]], "every targeted LDP peer (l2circuit / LDP VPLS neighbor) must have an LDP session with a key chain "
                        "and authentication-algorithm hmac-sha-1-96 or aes-128-cmac-96",
                        [D("protocols.ldp.session.192.0.2.252.authentication-algorithm"), D("protocols.ldp.session"),
                         S(f"{VP}.protocols.vpls.neighbor", ["192.0.2.253"])], full=True, reads="protocols.l2circuit, vpls neighbors, ldp sessions"),
    "JUNI-RT-000650": pe([["_rt_l2c_plan", "_rt_vc_ok"]], "every l2circuit interface must match declared.l2circuit_plan (neighbor, VC ID) and every planned circuit be configured",
                         [S("protocols.l2circuit.neighbor.192.0.2.252.interface", [{"name": "ge-0/4/0.0", "virtual-circuit-id": 14}]),
                          decl(l2circuit_plan={"ge-0/4/0.0": {"neighbor": "192.0.2.253", "vc_id": 13}}),
                          decl(l2circuit_plan={"ge-0/4/0.0": {"neighbor": "192.0.2.252", "vc_id": 13}, "ge-0/6/0.0": {"neighbor": "192.0.2.252", "vc_id": 15}})],
                         ["l2circuit_plan"], full=True, reads="protocols.l2circuit, declared.l2circuit_plan"),
    "JUNI-RT-000660": pe([["_rt_plan_covers", "every ri in _rt_vpls_ris {\n\t\t_rt_vpls_id_ok(ri)\n\t\t_rt_ri_ifs(ri) == _rt_plan_ifs(_name(ri))\n\t}"]],
                         "every VPLS instance's vpls-id and attachment interfaces must equal the declared plan",
                         [S(f"{VP}.protocols.vpls.vpls-id", 103), S(f"{VP}.interface", [{"name": "ge-0/5/0.0"}, {"name": "ge-0/7/0.0"}])],
                         ["vrf_plan"], reads="routing-instances vpls vpls-id, interface"),
    "JUNI-RT-000680": M([["every ri in _rt_vpls_ris {\n\t\t_rt_storm(ri)\n\t}"]],
                        "every VPLS instance must have a flood input filter policing broadcast, multicast and unknown-unicast with configured policers",
                        [D(f"{VP}.forwarding-options"), DEL("firewall.family.vpls.filter.VPLS_FLOOD.term", "MULTICAST"), D("firewall.policer")],
                        full=True, reads="routing-instances vpls forwarding-options, firewall family vpls, policers"),
    "JUNI-RT-000690": M([["every ri in _rt_vpls_ris {\n\t\t_on_in(ri, [\"protocols\", \"pim-snooping\"])\n\t}"]],
                        "every VPLS instance must have protocols pim-snooping", [D(f"{VP}.protocols.pim-snooping")], full=True,
                        reads="routing-instances vpls protocols pim-snooping"),
    "JUNI-RT-000700": M([["every ri in _rt_vpls_ris {\n\t\t_rt_mac_limit(ri)\n\t}"]], "every VPLS instance must set protocols vpls mac-table-size",
                        [D(f"{VP}.protocols.vpls.mac-table-size"), S(f"{VP}.protocols.vpls.mac-table-size", {"limit": 0})], full=True,
                        reads="routing-instances vpls mac-table-size", pass_cases=[S(f"{VP}.protocols.vpls.mac-table-size", 2000)]),
    "JUNI-RT-000710": pe([every_decl("ce_facing_interfaces", "_rt_core_blocked(n)")],
                         "every declared CE-facing interface's inbound filter must discard and log destinations covering every declared core prefix before any permit",
                         [DEL("firewall.family.inet.filter.CE_IN.term", "BLOCK_TO_CORE"), S("firewall.family.inet.filter.CE_IN.term.BLOCK_TO_CORE.then", {"discard": N}),
                          decl(core_prefixes=["192.0.2.192/27", "198.18.0.0/15"])],
                         ["ce_facing_interfaces", "core_prefixes"], reads="CE-facing inbound filters, declared.core_prefixes"),
    "JUNI-RT-000720": pe([every_decl("ce_facing_interfaces", "_rt_loose(n)")], "every declared CE-facing interface must have rpf-check mode loose",
                         [S(f"{CEIF}.rpf-check", N), D(f"{CEIF}.rpf-check")], ["ce_facing_interfaces"], reads="CE-facing family inet rpf-check"),
    "JUNI-RT-000730": pe([every_decl("ce_facing_interfaces", "_rt_ipopt_drop(n)")],
                         "every declared CE-facing interface's inbound filter must discard/reject ip-options any before any permit",
                         [DEL("firewall.family.inet.filter.CE_IN.term", "BLOCK_IP_OPTIONS")], ["ce_facing_interfaces"], reads="CE-facing inbound filters"),
    "JUNI-RT-000740": MA(pe([["_rt_ba_all"]], "every interface must have a BA classifier (class-of-service interfaces, or all)",
                            [D(f"{COS}.interfaces"), S(f"{COS}.interfaces", [{"name": "ge-0/1/0", "unit": [{"name": "0", "classifiers": {"dscp": [{"name": "CLASSIFIER"}]}}]}])],
                            reads="class-of-service.interfaces"),
                         "qos_per_gtp_0009", "the QoS policy follows the QoS GIG Technical Profile (GTP-0009)"),
    "JUNI-RT-000750": MA(DM([["is_array(input.declared.router_roles)", 'not _rt_role("p")'],
                             ["is_array(input.declared.router_roles)", '_rt_role("p")', "_rt_ba_all"]],
                            "a P router must have a BA classifier on every interface", [seq(decl(router_roles=["p"]), D(f"{COS}.interfaces"))],
                            ["router_roles"], reads="class-of-service.interfaces"),
                         "qos_per_gtp_0009", "the QoS policy follows the QoS GIG Technical Profile (GTP-0009)"),
    "JUNI-RT-000770": DM([[PE_SCOPE, "_rt_pe", "_rt_scavenger_pe"],
                          [PE_SCOPE, "not _rt_pe", '_rt_role("p")', "_rt_scavenger_p"],
                          [PE_SCOPE, "not _rt_pe", 'not _rt_role("p")']],
                         "forwarding class CS1; PE: MF classifier (dscp cs1 -> CS1), CS1 BA classifier, scheduler-map and rewrite rule on every declared core-facing "
                         "interface; P: CS1 BA classifier on every interface",
                         [DEL("firewall.family.inet.filter", "CLASSIFY_TRAFFIC"), D(f"{COS}.forwarding-classes"), D(f"{COS}.rewrite-rules"),
                          decl(core_facing_interfaces=[]), seq(NOT_PE, decl(router_roles=["p"]), D(f"{COS}.classifiers"))],
                         ["router_roles", "core_facing_interfaces"], green=MFC, reads="class-of-service, firewall MF classifier",
                         pass_cases=[seq(NOT_PE, decl(router_roles=["p"]))]),
}
# role-only scope (P router): with the role not declared there is nothing to check, so an empty config may pass
RULES["JUNI-RT-000750"]["partial_exempt"] = True

PROBES = [
    # a declared interface that cannot be read is not an interface in scope
    ("JUNI-RT-000770", decl(core_facing_interfaces=[None]), "Open"),
    ("JUNI-RT-000770", decl(core_facing_interfaces=[""]), "Open"),
    # the documented forms and the simplified ones: loose mode, and strict mode (no mode statement), which is not enough
    ("JUNI-RT-000720", S(f"{CEIF}.rpf-check", {"mode": "loose"}), "Not_a_Finding"),
    ("JUNI-RT-000720", S(f"{CEIF}.rpf-check", {"mode": {"loose": N}, "fail-filter": "RPF_FAIL"}), "Not_a_Finding"),
    ("JUNI-RT-000720", S(f"{CEIF}.rpf-check", {"fail-filter": "RPF_FAIL"}), "Open"),
    ("JUNI-RT-000720", S(f"{CEIF}.rpf-check", {"mode": {"loose": N, "@loose": {"inactive": True}}}), "Open"),
    ("JUNI-RT-000570", S("protocols.ldp.transport-address", {"router-id": N}), "Not_a_Finding"),
    ("JUNI-RT-000570", S("protocols.ldp.transport-address", "router-id"), "Not_a_Finding"),
    ("JUNI-RT-000570", S("protocols.ldp.transport-address", {"interface": N}), "Open"),
    ("JUNI-RT-000570", S("protocols.ldp.transport-address", {"address": "198.51.100.99"}), "Open"),
    # a deactivated match condition does not limit the term, and an attribute is not a condition
    ("JUNI-RT-000250", blanket_term("EXT_IN", {"protocol": ["tcp"], "@protocol": {"inactive": True}}), "Open"),
    ("JUNI-RT-000250", blanket_term("EXT_IN", {"@": {"comment": "/* all */"}}), "Open"),
    # nor does a condition without a value, under its marker in any form, or with every entry of its list deactivated
    ("JUNI-RT-000250", blanket_term("EXT_IN", {"packet-length": None}), "Open"),
    ("JUNI-RT-000250", blanket_term("EXT_IN", {"packet-length": False}), "Open"),
    ("JUNI-RT-000250", blanket_term("EXT_IN", {"packet-length": ""}), "Open"),
    ("JUNI-RT-000250", blanket_term("EXT_IN", {"packet-length": []}), "Open"),
    ("JUNI-RT-000250", blanket_term("EXT_IN", {"packet-length": ["64"], "@packet-length": {"junos-configuration-metadata:inactive": True}}), "Open"),
    ("JUNI-RT-000250", blanket_term("EXT_IN", {"inactive:packet-length": ["64"]}), "Open"),
    ("JUNI-RT-000250", blanket_term("EXT_IN", {"destination-prefix-list": [{"name": "OOBM", "@": {"inactive": True}}]}), "Open"),
    ("JUNI-RT-000740", cos_display_json(), "Not_a_Finding"),
    ("JUNI-RT-000610", seq(decl(router_roles=["perimeter"]), decl(vrf_plan={})), "Open"),   # VRFs configured: a PE whatever the role says
]
