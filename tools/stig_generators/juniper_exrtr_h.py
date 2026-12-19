"""Juniper EX RTR V2R1, part H: JUEX-RT-000920 .. 001020 (each written against its own EX check text), plus bypass probes."""
from gen_juniper_lib import A, D, Fx, M, S, seq
from juniper_rtr_common import DM, att, decl, every_decl
from juniper_exrtr_common import BB
from juniper_exrtr_c import NOT_PE, PE

N = [None]
VP = "routing-instances.instance.VPLS_CUST2"
VRF1 = "routing-instances.instance.VRF_CUST1"
MS = "protocols.msdp.group.MSDP.peer.192.0.2.251"
RA = "protocols.router-advertisement.interface"
EXTIF = "interfaces.interface.ge-0/0/0.unit.0.family"

HELPERS = r'''
# ── EX part H ──────────────────────────────────────────────────────────────────────────────────
# the declared VPN plan names exactly the VPN instances (every type but forwarding / no-forwarding, mgmt_junos excepted)
_ex_plan_covers if {
	every ri in _ex_vpn_ris {
		is_object(_rt_plan[_name(ri)])
	}
	every k, _ in _rt_plan {
		some ri in _ex_vpn_ris
		_name(ri) == k
	}
}

_ex_bound(ri) if {
	is_array(_rt_plan[_name(ri)].interfaces)
	count(_rt_ri_ifs(ri)) > 0
	_rt_ri_ifs(ri) == _rt_plan_ifs(_name(ri))
}

# instances that carry route targets and distinguishers (a virtual-router, VRF-lite, has neither)
_ex_rt_ris := [ri | some ri in _ex_vpn_ris; _str_in(ri, ["instance-type"]) != "virtual-router"]

# VC IDs unique per neighbor
_ex_vc_unique if count({[_name(c[0]), _rt_str(_get(c[1], ["virtual-circuit-id"]))] | some c in _rt_l2c}) == count(_rt_l2c)

_ex_vpls_ok(ri) if {
	_rt_vpls_id_ok(ri)
	_ex_bound(ri)
}

_ex_no_local_switching if {
	every ri in _ex_vpls_ris {
		every mg in _entries_in(ri, ["protocols", "vpls", "mesh-group"]) {
			not _on_in(mg, ["local-switching"])
		}
	}
}

_ex_ra_ifs := [e | some r in _rt_proto("router-advertisement"); some e in _entries_in(r, ["interface"])]

# current-hop-limit not configured: the Junos default (64) applies. Boolean false is not "not configured".
_ex_hop_ok(e) if {
	not _get(e, ["current-hop-limit"])
	object.get(e, ["current-hop-limit"], "~absent") == "~absent"
}

_ex_hop_ok(e) if {
	h := _n_in(e, ["current-hop-limit"])
	is_number(h)
	h >= 32
	h <= 255
}
'''

PLAN = lambda **kv: decl(vrf_plan={**{"VRF_CUST1": {"interfaces": ["ge-0/2/0.0"], "route_target": "target:64500:1", "route_distinguisher": "64500:1"},
                                      "VPLS_CUST2": {"interfaces": ["ge-0/5/0.0"], "route_target": "target:64500:2", "route_distinguisher": "64500:2", "vpls_id": 102},
                                      "VRF_MGMT": {"interfaces": ["ge-0/3/0.0"], "route_target": "target:64500:9", "route_distinguisher": "64500:9"}}, **kv})
MAC_VRF = Fx(lambda c: c["routing-instances"]["instance"].append({"name": "EVPN1", "instance-type": "mac-vrf", "interface": [{"name": "ge-0/8/0.0"}]}))
MGMT_JUNOS = Fx(lambda c: c["routing-instances"]["instance"].append({"name": "mgmt_junos", "routing-options": {"static": {"route": [{"name": "0.0.0.0/0"}]}}}))


def pe(alts, expect, bads, decls, **kw):
    return DM(PE(alts), expect, bads, ["router_roles"] + decls, **kw)


RULES = {
    # 920 (CAT I): every VPN instance bound to exactly the interfaces of the declared plan.
    "JUEX-RT-000920": pe([["_ex_plan_covers", "every ri in _ex_vpn_ris {\n\t\t_ex_bound(ri)\n\t}"]],
                         "every VPN instance (any type but forwarding/no-forwarding; mgmt_junos excepted) must be in declared.vrf_plan, every planned "
                         "instance configured, and its interfaces equal the plan",
                         [PLAN(VRF_CUST1={"interfaces": ["ge-0/9/0.0"]}), S(f"{VP}.interface", [{"name": "ge-0/2/0.0"}]), decl(vrf_plan="VRF_CUST1"),
                          MAC_VRF, PLAN(VRF_NEW={"interfaces": ["ge-0/9/0.0"]})],
                         ["vrf_plan"], reads="routing-instances.instance[].interface, declared.vrf_plan",
                         pass_cases=[NOT_PE, MGMT_JUNOS, Fx(lambda c: c["routing-instances"]["instance"].append({"name": "FBF", "instance-type": "forwarding"}))]),
    # 930 (CAT I) / 940: every VPN instance (virtual-router excepted) carries the planned route target / distinguisher.
    "JUEX-RT-000930": pe([["_ex_plan_covers", "every ri in _ex_rt_ris {\n\t\t_rt_rt_ok(ri)\n\t}"]],
                         "every VPN instance's vrf-target (community, or import and export) must equal its declared route_target",
                         [S(f"{VRF1}.vrf-target", {"community": "target:64500:99"}), D(f"{VRF1}.vrf-target"),
                          S(f"{VRF1}.vrf-target", {"import": "target:64500:1", "export": "target:64500:7"})],
                         ["vrf_plan"], reads="routing-instances.instance[].vrf-target",
                         pass_cases=[S(f"{VRF1}.vrf-target", {"import": "target:64500:1", "export": "target:64500:1"})]),
    "JUEX-RT-000940": pe([["_ex_plan_covers", "every ri in _ex_rt_ris {\n\t\t_rt_rd_ok(ri)\n\t}"]],
                         "every VPN instance's route-distinguisher must equal its declared route_distinguisher",
                         [S(f"{VRF1}.route-distinguisher.rd-type", "64500:99"), D(f"{VRF1}.route-distinguisher")], ["vrf_plan"],
                         reads="routing-instances.instance[].route-distinguisher"),
    # 950 (CAT I): every l2circuit matches the plan (neighbor, VC ID), every planned circuit configured, VC IDs unique per neighbor.
    "JUEX-RT-000950": pe([["_rt_l2c_plan", "_rt_vc_ok", "_ex_vc_unique"]],
                         "every l2circuit interface must match declared.l2circuit_plan (neighbor, VC ID), every planned circuit be configured "
                         "and no VC ID repeat for a neighbor",
                         [S("protocols.l2circuit.neighbor.192.0.2.252.interface", [{"name": "ge-0/4/0.0", "virtual-circuit-id": 14}]),
                          decl(l2circuit_plan={"ge-0/4/0.0": {"neighbor": "192.0.2.253", "vc_id": 13}}),
                          seq(S("protocols.l2circuit.neighbor.192.0.2.252.interface", [{"name": "ge-0/4/0.0", "virtual-circuit-id": 13},
                                                                                       {"name": "ge-0/6/0.0", "virtual-circuit-id": 13}]),
                              decl(l2circuit_plan={"ge-0/4/0.0": {"neighbor": "192.0.2.252", "vc_id": 13}, "ge-0/6/0.0": {"neighbor": "192.0.2.252", "vc_id": 13}})),
                          decl(l2circuit_plan=[])],
                         ["l2circuit_plan"], full=True, reads="protocols.l2circuit, declared.l2circuit_plan"),
    # 960 (CAT I): every VPLS instance (vpls type or running vpls) has the planned VPLS ID and exactly the planned attachment circuits.
    "JUEX-RT-000960": pe([["_ex_plan_covers", "every ri in _ex_vpls_ris {\n\t\t_ex_vpls_ok(ri)\n\t}"]],
                         "every VPLS instance's vpls-id and attachment interfaces must equal the declared plan",
                         [S(f"{VP}.protocols.vpls.vpls-id", 103), S(f"{VP}.interface", [{"name": "ge-0/5/0.0"}, {"name": "ge-0/7/0.0"}]),
                          Fx(lambda c: c["routing-instances"]["instance"].append({"name": "VS1", "instance-type": "virtual-switch",
                                                                                  "interface": [{"name": "ge-0/7/0.0"}], "protocols": {"vpls": {"vpls-id": 9}}}))],
                         ["vrf_plan"], reads="routing-instances vpls vpls-id, interface"),
    # 970: split horizon kept: no VPLS mesh-group local-switching unless attested required (H-VPLS inner mesh).
    "JUEX-RT-000970": M([["_full", "_ex_no_local_switching"], ["_full", "input.attest.vpls_local_switching_required == true"]],
                        "no VPLS mesh-group may set local-switching unless attested required (H-VPLS)",
                        [S(f"{VP}.protocols.vpls.mesh-group", [{"name": "INNER", "local-switching": N}])],
                        reads="routing-instances protocols vpls mesh-group",
                        pass_cases=[seq(S(f"{VP}.protocols.vpls.mesh-group", [{"name": "INNER", "local-switching": N}]), att(vpls_local_switching_required=True))]),
    # 980: MSDP sourced from the loopback (effective local-address a lo0 address).
    "JUEX-RT-000980": M([["every x in _rt_msdp_peers {\n\t\t_rt_str(_rt_eff(x, \"local-address\")) in _ex_lo_addrs\n\t}"]],
                        "every MSDP peer's effective local-address (peer, group or msdp) must be a lo0 address",
                        [D(f"{MS}.local-address"), S(f"{MS}.local-address", "192.0.2.1")], full=True,
                        reads="protocols.msdp local-address, lo0 addresses",
                        pass_cases=[seq(D(f"{MS}.local-address"), S("protocols.msdp.local-address", "192.0.2.250"))]),
    # 990: every RA interface advertises a hop limit of at least 32 (absent = Junos default 64; 0 = unspecified fails).
    "JUEX-RT-000990": BB(M([["every e in _ex_ra_ifs {\n\t\t_ex_hop_ok(e)\n\t}"]],
                           "every router-advertisement interface's current-hop-limit must be 32..255 (absent means the Junos default 64)",
                           [S(f"{RA}.ge-0/1/0.0.current-hop-limit", 31), S(f"{RA}.ge-0/1/0.0.current-hop-limit", 0),
                            S(f"{RA}.ge-0/1/0.0.current-hop-limit", "high"), S(f"{RA}.ge-0/1/0.0.current-hop-limit", False)],
                           full=True, reads="protocols.router-advertisement.interface[].current-hop-limit",
                           pass_cases=[D(f"{RA}.ge-0/1/0.0.current-hop-limit"), S(f"{RA}.ge-0/1/0.0.current-hop-limit", "32")])),
    # 1000: no IPv6 site-local (FEC0::/10) address on any interface.
    "JUEX-RT-001000": M([["_rt_no_site_local"]], "no interface may have an inet6 address in FEC0::/10",
                        [S(f"{EXTIF}.inet6.address", [{"name": "fec0::1/64"}]), S(f"{EXTIF}.inet6.address", [{"name": "FEC1:0:0:1::1/64"}]),
                         S(f"{EXTIF}.inet6.address", [{"name": "not-an-address"}])],
                        full=True, reads="interfaces ... family inet6 address"),
    # 1010: no external interface sends router advertisements.
    "JUEX-RT-001010": BB(DM([every_decl("external_interfaces", "_rt_unit(n)\n\t\tnot _rt_ra_on(n)")],
                            "no declared external interface may be listed under protocols router-advertisement (and each must be configured)",
                            [S("protocols.router-advertisement.interface", [{"name": "ge-0/0/0.0"}]),
                             S("protocols.router-advertisement.interface", [{"name": "ge-0/0/0"}]), decl(external_interfaces=["ge-5/5/5.0"])],
                            ["external_interfaces"], full=True, reads="protocols.router-advertisement.interface[]")),
    # 1020: configured per DoD guidance (STIGs, NSA guides, CTOs, DTMs) — a review of the whole configuration against guidance.
    "JUEX-RT-001020": A("dod_security_guidance_applied", "the configuration follows the applicable DoD guidance: STIGs, NSA configuration guides, CTOs and DTMs"),
}

PROBES = [
    # wrong-typed role declaration is not "role not held"
    ("JUEX-RT-000150", decl(router_roles="perimeter"), "Open"),
    ("JUEX-RT-000920", seq(decl(router_roles="perimeter"), Fx(lambda c: c.pop("routing-instances")), Fx(lambda c: c["protocols"].pop("l2circuit"))), "Open"),
    # VPN instances of other types are in scope; forwarding instances are not
    ("JUEX-RT-000930", MAC_VRF, "Open"),
    # a missing configuration is never Not_Applicable
    # a wrongly typed or null backbone declaration is neither N/A nor a pass (gen_juniper.py typed_selectors)
    ("JUEX-RT-000990", seq(decl(dodin_backbone="true")), "Open"),
    ("JUEX-RT-000990", seq(decl(dodin_backbone=None)), "Open"),
]
PROBES += [
    # Not_Applicable never on a partial fetch
    ("JUEX-RT-000580", lambda g: {**g, "collection_status": {"config": "partial"}, "declared": {**g["declared"], "sdn_provisioned": True}}, "Open"),
    ("JUEX-RT-000490", lambda g: {**g, "collection_status": {"config": "partial"}, "declared": {**g["declared"], "true_oobm": True, "oobm_interfaces": ["me0.0"]}}, "Open"),
]
PROBES += [
    # a permit whose only match is a prefix list holding 0.0.0.0/0 matches everything (explicit-deny branch of deny-by-default)
    ("JUEX-RT-000370", seq(Fx(lambda c: c["policy-options"]["prefix-list"].append({"name": "ANYPL", "prefix-list-item": [{"name": "0.0.0.0/0"}]})),
                           Fx(lambda c: [f for f in c["firewall"]["family"]["inet"]["filter"] if f["name"] == "EXT_IN"][0]["term"].insert(
                               0, {"name": "ANYPL", "from": {"source-prefix-list": [{"name": "ANYPL"}]}, "then": {"accept": N}}))), "Open"),
]

# "nothing in scope" and Not_Applicable branches never pass on a partial fetch (the green declarations kept)
PARTIAL = lambda **d: (lambda g: {**g, "config": {"version": "23.4R2"}, "collection_status": {"config": "partial"},
                                  "declared": {**g["declared"], **d}})
PROBES += [
    ("JUEX-RT-000920", PARTIAL(router_roles=["perimeter"]), "Open"),          # not a PE by role and no VPN instance visible
    ("JUEX-RT-000340", PARTIAL(router_roles=["perimeter"]), "Open"),
    ("JUEX-RT-000150", PARTIAL(router_roles=["perimeter"]), "Open"),          # role not held
    ("JUEX-RT-000460", PARTIAL(router_roles=["perimeter"]), "Open"),
    ("JUEX-RT-000160", PARTIAL(unused_interfaces=[]), "Open"),                # explicitly empty list
    ("JUEX-RT-000170", PARTIAL(gateway_interfaces=[]), "Open"),
    ("JUEX-RT-000370", PARTIAL(dodin_backbone=True), "Open"),                 # DODIN backbone NA needs the full configuration
    ("JUEX-RT-000010", PARTIAL(dodin_backbone=True), "Open"),
    # wrong-typed external_interfaces does not hide LLDP on the external port
    ("JUEX-RT-000750", seq(decl(external_interfaces="ge-0/0/0.0"), S("protocols.lldp.interface", [{"name": "ge-0/0/0"}])), "Open"),
]


# ── wrongly typed inner lists never read as "feature absent" (feature-absent Not_Applicable stays Open) ──
def _ty_pop(*ks):
    def f(c):
        for r in [c.get("protocols", {})] + [ri.get("protocols", {}) for ri in c.get("routing-instances", {}).get("instance", [])]:
            for k in ks:
                r.pop(k, None)
    return f


def _ty_igmp(c):
    _ty_pop("pim")(c)
    c["protocols"]["igmp"]["interface"] = {"name": "ge-0/1/0.0"}


def _ty_msdp(c):
    for k in ("group", "peer"):
        if k in c["protocols"]["msdp"]:
            c["protocols"]["msdp"][k] = {"name": "x"}


def _ty_l2c(c):
    ris = c["routing-instances"]["instance"]
    c["routing-instances"]["instance"] = [ri for ri in ris if ri.get("instance-type") != "vpls" and "vpls" not in ri.get("protocols", {})]
    c["protocols"]["l2circuit"]["neighbor"] = {"name": "192.0.2.252"}


PROBES += [
    ("JUEX-RT-000700", Fx(_ty_igmp), "Open"),
    ("JUEX-RT-000570", Fx(_ty_msdp), "Open"),
    ("JUEX-RT-000560", Fx(_ty_l2c), "Open"),
]
