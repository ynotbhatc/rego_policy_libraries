"""Green fixture, part B: policy-options, protocols, routing instances, CoS, security, system, declarations."""
from juniper_rtr_base import BOGONS, N, T, nm, rtr_filters, rtr_interfaces

ACC, REJ = {"accept": N}, {"reject": N}
KC = {"authentication-algorithm": "hmac-sha-1-96"}


def rf(*xs):
    return [{"address": a, "orlonger": N} for a in xs]


def rtr_policy():
    pl = lambda n, *xs: {"name": n, "prefix-list-item": nm(*xs)}
    return {
        "prefix-list": [pl("BOGONS", *BOGONS), pl("OUR_PREFIXES", "203.0.113.0/25"), pl("CUST1_PREFIXES", "192.0.2.64/27"),
                        pl("CORE_PREFIXES", "192.0.2.192/27"), pl("PIM_NBRS", "192.0.2.2/32")],
        "as-path": [{"name": "AS_CUST1", "path": "^64502$"}],
        "policy-statement": [
            {"name": "EBGP_IN", "term": [T("REJECT_BOGONS", REJ, prefix_list=nm("BOGONS")),
                                         T("REJECT_OURS", REJ, prefix_list=nm("OUR_PREFIXES")),
                                         T("NO_LONG", REJ, route_filter=[{"address": "0.0.0.0/0", "prefix-length-range": "/25-/32"}]),
                                         T("ACCEPT_OTHER", ACC)]},
            {"name": "FILTER_AS_CUST1", "term": [T("ALLOW", ACC, as_path=["AS_CUST1"]), T("ELSE_REJECT", REJ)]},
            {"name": "FILTER_CUST1", "term": [T("ACCEPT_ROUTES", ACC, prefix_list=nm("CUST1_PREFIXES")), T("REJECT_OTHER", REJ)]},
            {"name": "EBGP_OUT", "term": [T("EXCLUDE_CORE", REJ, prefix_list=nm("CORE_PREFIXES")),
                                          T("INCLUDE_LOCAL", ACC, prefix_list=nm("OUR_PREFIXES")),
                                          T("INCLUDE_CUST1", ACC, prefix_list=nm("CUST1_PREFIXES")), T("REJECT_OTHER", REJ)]},
            {"name": "PIM_NBR_POL", "from": {"prefix-list": nm("PIM_NBRS")}, "then": ACC},
            {"name": "MC_REGISTER", "term": [T("BAD_SOURCES", REJ, source_address_filter=rf("198.18.0.0/15")),
                                             T("BAD_GROUPS", REJ, route_filter=rf("224.1.1.0/24", "232.0.0.0/8")),
                                             T("ALLOW_OTHER", ACC)]},
            {"name": "MC_JOIN", "term": [T("BAD_SOURCES", REJ, source_address_filter=rf("198.18.0.0/15")),
                                         T("BAD_GROUPS", REJ, route_filter=rf("224.1.1.0/24", "232.0.0.0/8")),
                                         T("ALLOW_APPROVED", ACC)]},
            {"name": "SPT_INF", "term": [T("ALL_GROUPS", ACC, route_filter=rf("224.0.0.0/4"))]},
            {"name": "SA_IMPORT", "term": [T("BAD_GROUPS", REJ, route_filter=rf("224.77.0.0/16")),
                                           T("BAD_SOURCES", REJ, source_address_filter=rf("10.0.0.0/8")), T("ACCEPT", ACC)]},
            {"name": "SA_EXPORT", "term": [T("INTERNAL_GROUP", REJ, route_filter=rf("239.0.0.0/8")),
                                           T("INTERNAL_ADDR", REJ, source_address_filter=rf("192.0.2.0/24")), T("ACCEPT", ACC)]},
        ]}


def rtr_protocols():
    plim = {"inet": {"unicast": {"prefix-limit": {"maximum": 1000, "teardown": N}}}}
    return {
        "bgp": {"enforce-first-as": N, "group": [
            {"name": "EXT", "type": "external", "peer-as": "64501", "import": ["EBGP_IN"], "export": ["EBGP_OUT"],
             "authentication-key-chain": "BGP_KEY", **KC, "family": plim, "neighbor": nm("198.51.100.1")},
            {"name": "CUST1", "type": "external", "peer-as": "64502", "import": ["FILTER_AS_CUST1", "FILTER_CUST1", "EBGP_IN"],
             "export": ["EBGP_OUT"], "authentication-key-chain": "BGP_KEY2", **KC, "family": plim, "neighbor": nm("192.0.2.66")},
            {"name": "IBGP", "type": "internal", "local-address": "192.0.2.250", "authentication-key-chain": "BGP_KEY3", **KC,
             "neighbor": nm("192.0.2.252")}]},
        "ospf": {"area": [{"name": "0.0.0.0", "interface": [
            {"name": "ge-0/1/0.0", "ipsec-sa": "OSPF_SA", "ldp-synchronization": {"hold-time": 10}},
            {"name": "lo0.0", "passive": N}]}]},
        "ldp": {"interface": nm("ge-0/1/0.0"), "session": [{"name": "192.0.2.252", "authentication-key-chain": "LDP_KEY", **KC}]},
        "mpls": {"no-propagate-ttl": N, "interface": nm("ge-0/1/0.0")},
        "rsvp": {"interface": [{"name": "ge-0/1/0.0", "aggregate": N, "reliable": N}]},
        "pim": {"import": ["MC_JOIN"], "spt-threshold": {"infinity": ["SPT_INF"]},
                "rp": {"rp-register-policy": ["MC_REGISTER"], "register-limit": {"maximum": 500},
                       "local": {"address": "192.0.2.250"}},
                "interface": [{"name": "ge-0/1/0.0", "mode": "sparse", "neighbor-policy": ["PIM_NBR_POL"]}]},
        "igmp": {"interface": [{"name": "ge-0/2/0.0", "group-policy": ["MC_JOIN"], "group-limit": 50}]},
        "msdp": {"import": ["SA_IMPORT"], "export": ["SA_EXPORT"], "group": [{"name": "MSDP", "peer": [
            {"name": "192.0.2.251", "authentication-key": "$9$placeholder", "local-address": "192.0.2.250",
             "active-source-limit": {"maximum": 500}}]}]},
        "lldp": {"interface": nm("ge-0/1/0")},
        "router-advertisement": {"interface": nm("ge-0/1/0.0")},
        "l2circuit": {"neighbor": [{"name": "192.0.2.252", "interface": [{"name": "ge-0/4/0.0", "virtual-circuit-id": 13}]}]},
    }


def rtr_instances():
    return {"instance": [
        {"name": "VRF_CUST1", "instance-type": "vrf", "interface": nm("ge-0/2/0.0"),
         "route-distinguisher": {"rd-type": "64500:1"}, "vrf-target": {"community": "target:64500:1"}},
        {"name": "VPLS_CUST2", "instance-type": "vpls", "interface": nm("ge-0/5/0.0"),
         "route-distinguisher": {"rd-type": "64500:2"}, "vrf-target": {"community": "target:64500:2"},
         "forwarding-options": {"family": {"vpls": {"flood": {"input": "VPLS_FLOOD"}}}},
         "protocols": {"vpls": {"vpls-id": 102, "mac-table-size": {"limit": 1000}}, "pim-snooping": N}},
        {"name": "VRF_MGMT", "instance-type": "vrf", "interface": nm("ge-0/3/0.0"),
         "route-distinguisher": {"rd-type": "64500:9"}, "vrf-target": {"community": "target:64500:9"},
         "protocols": {"ospf": {"area": [{"name": "0.0.0.0", "interface": [{"name": "ge-0/3/0.0", "ipsec-sa": "OSPF_SA"}]}]}}},
    ]}


def key(n, start, **kw):
    return {"name": n, "secret": "$9$placeholder", "start-time": start, **kw}


def rtr_base():
    chain = lambda n, **kw: {"name": n, "key": [key(1, "2025-1-1.00:00:00 +0000", **kw), key(2, "2025-6-1.00:00:00 +0000", **kw)]}
    cos_unit = {"name": "*", "classifiers": {"dscp": nm("CLASSIFIER")}, "rewrite-rules": {"dscp": nm("REWRITE_DSCP")}}
    return {"config": {
        "version": "23.4R2",
        "system": {"host-name": "rtr-01", "ports": {"auxiliary": {"disable": N}},
                   "services": {"ssh": {"protocol-version": ["v2"]}, "netconf": {"ssh": N}},
                   "syslog": {"host": [{"name": "192.0.2.10", "contents": [{"name": "any", "any": N}]}],
                              "file": [{"name": "messages", "contents": [{"name": "any", "any": N}, {"name": "firewall", "any": N}]}]}},
        "interfaces": rtr_interfaces(),
        "firewall": rtr_filters(),
        "policy-options": rtr_policy(),
        "protocols": rtr_protocols(),
        "routing-instances": rtr_instances(),
        "routing-options": {"router-id": "192.0.2.250", "autonomous-system": {"as-number": "64500"},
                            "static": {"route": [{"name": "0.0.0.0/0", "next-hop": ["198.51.100.1"]}]},
                            "multicast": {"scope": [{"name": "ADMIN_SCOPE", "prefix": "239.0.0.0/8", "interface": ["ge-0/0/0.0"]}],
                                          "forwarding-cache": {"threshold": {"suppress": 5000, "reuse": 4000}}}},
        "security": {
            "authentication-key-chains": {"key-chain": [chain("BGP_KEY"), chain("BGP_KEY2"), chain("BGP_KEY3"), chain("LDP_KEY"),
                                                        chain("ISIS_KEY", algorithm="hmac-sha-1", options="isis-enhanced")]},
            "ipsec": {"security-association": [
                {"name": "OSPF_SA", "mode": "transport", "manual": {"direction": [{"name": "bidirectional", "protocol": "ah", "spi": 256,
                                                                                   "authentication": {"algorithm": "hmac-sha1-96"}}]}},
                {"name": "MGMT_SA", "mode": "tunnel", "dynamic": {"ipsec-policy": "IPSEC_POL"}}]}},
        "class-of-service": {
            "forwarding-classes": {"class": [{"name": "CS1", "queue-num": 7, "priority": "low"}]},
            "classifiers": {"dscp": [{"name": "CLASSIFIER", "import": "default", "forwarding-class": [
                {"name": "CS1", "loss-priority": [{"name": "high", "code-points": ["001000"]}]}]}]},
            "schedulers": [{"name": "SCAVENGER_SCHED", "transmit-rate": {"percent": 5}, "priority": "low"}],
            "scheduler-maps": [{"name": "QOS_MAP", "forwarding-class": [{"name": "CS1", "scheduler": "SCAVENGER_SCHED"}]}],
            "rewrite-rules": {"dscp": [{"name": "REWRITE_DSCP", "import": "default", "forwarding-class": [
                {"name": "CS1", "loss-priority": [{"name": "high", "code-point": "001000"}]}]}]},
            "interfaces": [{"name": "all", "scheduler-map": "QOS_MAP", "unit": [cos_unit]}]},
    }, "collection_status": {"config": "ok"},
        "declared": {"dodin_backbone": False, "router_roles": ["perimeter", "pe", "p", "oobm_gateway", "noc_inband", "multicast_edge"],
                     "external_interfaces": ["ge-0/0/0.0"], "internal_interfaces": ["ge-0/1/0.0"], "core_facing_interfaces": ["ge-0/1/0.0"],
                     "ce_facing_interfaces": ["ge-0/2/0.0"], "gateway_interfaces": ["ge-0/0/0.0"],
                     "oobm_interfaces": ["ge-0/3/0.0"], "unused_interfaces": ["ge-1/1/0"],
                     "gateway_provider_as": ["64496"], "alternate_gateway_next_hops": ["198.51.100.9"],
                     "jweb_used": False, "dhcp_server_deployed": False, "multicast_interfaces": ["ge-0/1/0.0"],
                     "ce_bgp_neighbors": ["192.0.2.66"], "oobm_transport": "ipsec", "true_oobm": False,
                     "local_prefixes": ["203.0.113.0/25"], "core_prefixes": ["192.0.2.192/27"], "multicast_asm": False,
                     "vrf_plan": {"VRF_CUST1": {"interfaces": ["ge-0/2/0.0"], "route_target": "target:64500:1", "route_distinguisher": "64500:1"},
                                  "VPLS_CUST2": {"interfaces": ["ge-0/5/0.0"], "route_target": "target:64500:2", "route_distinguisher": "64500:2", "vpls_id": 102},
                                  "VRF_MGMT": {"interfaces": ["ge-0/3/0.0"], "route_target": "target:64500:9", "route_distinguisher": "64500:9"}},
                     "l2circuit_plan": {"ge-0/4/0.0": {"neighbor": "192.0.2.252", "vc_id": 13}}}}
