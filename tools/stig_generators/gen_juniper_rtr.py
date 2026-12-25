"""Juniper RTR STIG logic tables (Router RTR V3R2, EX Series Switches Router V2R1) for gen_juniper.py.

The tables are split by topic (juniper_rtr_router_a..d, juniper_rtr_ex_a..d); Rego helpers are in juniper_rtr_helpers*.py
and are emitted through the platform "helpers" field (prefixed _rt_), not through gen_juniper_lib.HELPERS.
Set JRTR_PARTIAL=1 only while a table is half-written: uncovered catalog rules then get a placeholder entry.
The default run keeps the two-way catalog gate.
"""
import importlib
import json
import os

from gen_juniper_lib import A
from juniper_rtr_helpers import RT_FILTERS
from juniper_rtr_helpers_b import RT_ROUTING

HERE = os.path.dirname(os.path.abspath(__file__))

ROUTER_HEADER = [
    "RTR scope. Protocol use is read from the configuration (protocols and every routing-instances.instance[].protocols);",
    "roles and interface scope the configuration cannot reveal are declared (input.declared.<key>, absent = evidence missing):",
    "  dodin_backbone (bool; true gives Not_Applicable where DISA states the clause), router_roles (list: perimeter, pe, p,",
    "  oobm_gateway, multicast_edge), external_interfaces, internal_interfaces, ce_facing_interfaces, gateway_interfaces,",
    "  oobm_interfaces, unused_interfaces, multicast_interfaces (logical names, ge-0/0/0.0; a bare name means unit 0),",
    "  gateway_provider_as, alternate_gateway_next_hops, ce_bgp_neighbors (lists), jweb_used, dhcp_server_deployed,",
    "  multicast_asm (bools), vrf_plan {instance: {interfaces, route_target, route_distinguisher, vpls_id}},",
    "  l2circuit_plan {interface: {neighbor, vc_id}}, oobm_transport (ipsec | dedicated_circuit | mpls_vpn), true_oobm (bool),",
    "  local_prefixes, core_prefixes, core_facing_interfaces (lists); router_roles may also hold noc_inband.",
    "Attestations (input.attest.<key>): flow_control_policy_enforced, routing_keys_replaced_within_180_days, no_unnecessary_services,",
    "  aux_port_secured_modem, interconnection_flow_policy_enforced, inbound_sources_destinations_authorized, isp_full_bogons_current,",
    "  gateway_filter_site_space, dod_8551_ppsm_filtering, all_outbound_management_blocked, oobm_transport_dedicated_or_mpls_vpn,",
    "  oobm_forwards_only_management, lo0_sources_oobm_or_noc, all_inband_mgmt_via_ipsec, bgp_keys_unique_per_as,",
    "  ce_prefix_lists_match_allocation, export_lists_local_and_customer, ce_as_path_matches_customer, qos_per_gtp_0009.",
    "Shapes (display json): firewall.family.<fam>.filter[] (and legacy firewall.filter[]) with term[] {from, then};",
    "policy-options.policy-statement[] with term[] (or from/then on the statement), prefix-list[].prefix-list-item[];",
    "route-filter / source-address-filter entries are objects with address; routing-instances.instance[];",
    "security.authentication-key-chains.key-chain[].key[] with start-time \"YYYY-M-D.HH:MM:SS +0000\".",
]


def _tables(prefix, parts):
    rules = {}
    for p in parts:
        try:
            mod = importlib.import_module(f"{prefix}_{p}")
        except ModuleNotFoundError as e:
            if e.name != f"{prefix}_{p}":
                raise
            continue
        dup = set(rules) & set(mod.RULES)
        if dup:
            raise SystemExit(f"{prefix}_{p}: duplicate entries {sorted(dup)}")
        rules.update(mod.RULES)
    return rules


def _fill_partial(key, rules):
    if os.environ.get("JRTR_PARTIAL") != "1":
        return rules
    cat = json.load(open(os.path.join(HERE, "catalogs", f"{key}.json")))
    for r in cat["rules"]:
        if r["stig_id"] not in rules:
            rules[r["stig_id"]] = A("placeholder_" + r["stig_id"].replace("-", "_").lower(), "PLACEHOLDER")
    return rules


# rules whose requirement governs a feature, protocol or role: absent (on whole-tree evidence) gives
# Not_Applicable, the library's reading where DISA's text states no N/A clause (juniper_rtr_common.apply_feature_na)
ROUTER_FEATURE_NA = {
    "JUNI-RT-000020": "routing", "JUNI-RT-000040": "routing", "JUNI-RT-000050": "routing",
    "JUNI-RT-000060": ("unused_ifs", [0]),
    "JUNI-RT-000390": ("oobm_gateway", [0]), "JUNI-RT-000400": ("oobm_gateway", [0]), "JUNI-RT-000410": "oobm_gateway",
    "JUNI-RT-000420": "oobm_gateway", "JUNI-RT-000430": "oobm_gateway", "JUNI-RT-000450": "noc_inband",
    "JUNI-RT-000460": "ebgp", "JUNI-RT-000470": "ebgp", "JUNI-RT-000480": "ebgp", "JUNI-RT-000490": "ebgp",
    "JUNI-RT-000510": "ebgp", "JUNI-RT-000520": "ebgp", "JUNI-RT-000530": "ebgp", "JUNI-RT-000540": "ebgp",
    "JUNI-RT-000550": "ebgp", "JUNI-RT-000500": "ce_bgp", "JUNI-RT-000535": "ce_bgp", "JUNI-RT-000560": "ibgp",
    "JUNI-RT-000570": "ldp", "JUNI-RT-000580": "ldp", "JUNI-RT-000590": "rsvp", "JUNI-RT-000600": "mpls",
    "JUNI-RT-000640": "tldp",
    "JUNI-RT-000610": ("pe", [0]), "JUNI-RT-000620": "pe", "JUNI-RT-000630": "pe", "JUNI-RT-000650": "pe", "JUNI-RT-000660": "pe",
    "JUNI-RT-000710": "pe", "JUNI-RT-000720": "pe", "JUNI-RT-000730": "pe", "JUNI-RT-000740": "pe",
    "JUNI-RT-000680": "vpls", "JUNI-RT-000690": "vpls", "JUNI-RT-000700": "vpls",
    "JUNI-RT-000750": "p", "JUNI-RT-000770": "pe_or_p",
    "JUNI-RT-000790": "pim", "JUNI-RT-000880": "pim", "JUNI-RT-000800": ("multicast_edge", [0]),
    "JUNI-RT-000810": "rp", "JUNI-RT-000820": "rp", "JUNI-RT-000830": "rp", "JUNI-RT-000840": "rp",
    "JUNI-RT-000850": "igmp", "JUNI-RT-000860": "igmp", "JUNI-RT-000870": "igmp",
    "JUNI-RT-000890": "msdp", "JUNI-RT-000900": "msdp_peers", "JUNI-RT-000910": "msdp_peers",
    "JUNI-RT-000920": "msdp_peers", "JUNI-RT-000930": "msdp_peers", "JUNI-RT-000940": "msdp_peers",
}


def _router():
    from juniper_rtr_base_b import rtr_base
    rules = _fill_partial("juniper_router_rtr", _tables("juniper_rtr_router", "abcdefgh"))
    probes = []
    for p in "abcdefgh":
        try:
            probes += importlib.import_module(f"juniper_rtr_router_{p}").PROBES
        except (ModuleNotFoundError, AttributeError):
            pass
    extra = ""
    for p in "abcdefgh":
        try:
            extra += importlib.import_module(f"juniper_rtr_router_{p}").HELPERS
        except (ModuleNotFoundError, AttributeError):
            pass
    from juniper_rtr_common import apply_feature_na, typed_decls
    rules = typed_decls(apply_feature_na(rules, ROUTER_FEATURE_NA))
    return {"pkg": "juniper_router_rtr", "platform": "Juniper Router (RTR)", "domains": "[network]",
            "helpers": RT_FILTERS + RT_ROUTING + extra, "rules": rules, "base": rtr_base(), "probes": probes,
            "partial_exempt": [s for s, r in rules.items() if r.get("partial_exempt")],
            "header": ROUTER_HEADER}


PLATFORMS = {"juniper_router_rtr": _router()}
PLATFORMS["juniper_ex_switches_rtr"] = importlib.import_module("juniper_exrtr").platform()   # EX Series Switches Router (RTR) V2R1
