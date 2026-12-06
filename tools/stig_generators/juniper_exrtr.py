"""Juniper EX Series Switches Router (RTR) STIG V2R1: platform assembly for gen_juniper.py.

Tables: juniper_exrtr_a .. juniper_exrtr_h (each rule written against its own EX check text; the Router RTR check
texts differ, so no Router RTR rule logic is reused, only its Rego helpers and fixture). Rego helpers: the Router RTR
helpers (_rt_*) followed by the EX helpers (_ex_*, juniper_exrtr_rego*.py). Green fixture: juniper_exrtr_base.
JRTR_PARTIAL=1 (gen_juniper_rtr._fill_partial) gives uncovered catalog rules a placeholder while a table is half-written.
"""
import importlib

from juniper_exrtr_base import ex_base
from juniper_exrtr_rego import EX_FILTERS
from juniper_exrtr_rego_b import EX_DROPS
from juniper_exrtr_rego_c import EX_POLICY

KEY = "juniper_ex_switches_rtr"
PARTS = "abcdefgh"

HEADER = [
    "EX RTR scope. Protocol use is read from the configuration (protocols and every routing-instances.instance[].protocols);",
    "roles and interface scope the configuration cannot reveal are declared (input.declared.<key>, absent or wrongly typed =",
    "  evidence missing / Open): dodin_backbone (bool; true gives Not_Applicable where DISA states the clause), router_roles",
    "  (list: perimeter, pe, oobm_gateway, multicast_edge), external_interfaces, internal_interfaces, ce_facing_interfaces,",
    "  gateway_interfaces (interfaces to an alternate gateway), oobm_interfaces, unused_interfaces, multicast_interfaces",
    "  (logical names, ge-0/0/0.0; a bare name means unit 0), gateway_provider_as, alternate_gateway_next_hops,",
    "  ce_bgp_neighbors, local_prefixes, core_prefixes (lists), oobm_transport (ipsec | dedicated_circuit | mpls_vpn),",
    "  true_oobm, multicast_asm, receive_path_filter_unsupported, sdn_provisioned (bools), vrf_plan {instance: {interfaces,",
    "  route_target, route_distinguisher, vpls_id}}, l2circuit_plan {interface: {neighbor, vc_id}}.",
    "Attestations (input.attest.<key>) are named in each rule.",
    "Shapes (display json): firewall.family.<fam>.filter[] (legacy firewall.filter[]) with term[] {from, then}; inet6 terms",
    "  match next-header / extension-header; policy-options.policy-statement[] with term[] (or from/then on the statement),",
    "  prefix-list[].prefix-list-item[], route-filter-list[] {name, route-filter[] {address, orlonger|upto|prefix-length-range}},",
    "  prefix-list-filter {list_name, orlonger}; interfaces.interface-range[] {member[], member-range[] {name, end-range}, disable};",
    "  security.authentication-key-chains.key-chain[].key[] with start-time \"YYYY-M-D.HH:MM:SS +0000\"; config.version is the",
    "  Junos release string (e.g. 23.4R2.13).",
]


def _router_helpers():
    out = ""
    for p in "abcdefgh":
        try:
            out += importlib.import_module(f"juniper_rtr_router_{p}").HELPERS
        except (ModuleNotFoundError, AttributeError):
            pass
    return out


def platform():
    # imported here: gen_juniper_rtr registers this platform when it loads (import cycle otherwise)
    from gen_juniper_rtr import RT_FILTERS, RT_ROUTING, _fill_partial, _tables
    rules = _fill_partial(KEY, _tables("juniper_exrtr", PARTS))
    probes, extra = [], ""
    for p in PARTS:
        try:
            mod = importlib.import_module(f"juniper_exrtr_{p}")
        except ModuleNotFoundError as e:
            if e.name != f"juniper_exrtr_{p}":
                raise
            continue
        probes += getattr(mod, "PROBES", [])
        extra += getattr(mod, "HELPERS", "")
    return {"pkg": KEY, "platform": "Juniper EX Series Switches Router (RTR)", "domains": "[network]",
            "helpers": RT_FILTERS + RT_ROUTING + _router_helpers() + EX_FILTERS + EX_DROPS + EX_POLICY + extra,
            "rules": rules, "base": ex_base(), "probes": probes,
            "partial_exempt": [s for s, r in rules.items() if r.get("partial_exempt")],
            "header": HEADER}
