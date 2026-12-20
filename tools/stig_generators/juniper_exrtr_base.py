"""Green (compliant) fixture for the Juniper EX Series Switches Router (RTR) STIG: a deep copy of the Router RTR fixture
(juniper_rtr_base_b.rtr_base, never modified) with the EX edits applied in code. RFC 5737 / RFC 3849 addresses,
private ASNs, placeholder secrets."""
import copy

from juniper_rtr_base import DENY, N, T, nm
from juniper_rtr_base_b import rtr_base

BOGONS4 = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
           "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
           "224.0.0.0/4", "240.0.0.0/4"]
BOGONS6 = ["::/128", "::1/128", "::/96", "::ffff:0:0/96", "3ffe::/16", "64:ff9b::/96", "100::/64", "2001:10::/28", "2001:db8::/32",
           "2001:2::/48", "2001::/32", "2001::/23", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8"]
ACC, REJ = {"accept": N}, {"reject": N}


def _named(lst, name):
    return [x for x in lst if x["name"] == name][0]


def _rfl(name, *xs):
    return {"name": name, "route-filter": [{"address": a, "orlonger": N} for a in xs]}


def _pl(name, *xs):
    return {"name": name, "prefix-list-item": nm(*xs)}


def ex_base():
    g = copy.deepcopy(rtr_base())
    c = g["config"]
    c["system"]["root-authentication"] = {"encrypted-password": "$6$placeholder"}
    # ── interfaces ──
    ifs = c["interfaces"]["interface"]
    ext = _named(ifs, "ge-0/0/0")
    ext.update({"no-gratuitous-arp-request": N, "no-gratuitous-arp-reply": N})
    fam = ext["unit"][0]["family"]
    fam["inet"]["rpf-check"] = N
    fam["inet6"].update({"rpf-check": N, "no-redirects": N})
    fam["inet6"]["filter"]["output"] = {"filter-name": "EXT_OUT6"}
    _named(ifs, "lo0")["unit"][0]["family"]["inet"]["filter"] = {"input": {"filter-name": "EX_PROTECT_RE"}}
    # ── firewall ──
    inet = c["firewall"]["family"]["inet"]["filter"]
    ext_in = _named(inet, "EXT_IN")["term"]
    ext_in[[t["name"] for t in ext_in].index("BLOCK_BOGONS")] = T("BLOCK_BOGONS", DENY, source_prefix_list=nm("EX_BOGONS4"))
    _named(ext_in, "ALLOW_BGP")["from"]["destination-address"] = nm("198.51.100.2/32")
    _named(inet, "EXT_OUT")["term"] = [
        T("BLOCK_UNREACH", DENY, protocol=["icmp"], icmp_type=["unreachable"]),
        T("BLOCK_MASK_REPLY", DENY, protocol=["icmp"], icmp_type=["mask-reply"]),
        T("BLOCK_UDP_MGT", DENY, protocol=["udp"], port=["snmp", "snmptrap", "2055", "9995", "9996"]),
        T("BLOCK_TCP_MGT", DENY, protocol=["tcp"], port=["ssh", "tacacs"]),
        T("ALLOW_OTHER", ACC)]
    for t in _named(inet, "OOBM_OUT")["term"]:
        if t["name"].startswith("ALLOW"):
            t["from"]["destination-prefix-list"] = nm("NOC")
    ctrl = {"policer": "CRIT_POL", "accept": N}
    mgmt = {"policer": "OTHER_POL", "accept": N}
    inet.append({"name": "EX_PROTECT_RE", "term": [
        T("BLOCK_ICMP_FRAG", DENY, is_fragment=N, protocol=["icmp"]),
        T("MSDP", ctrl, source_address=nm("192.0.2.251/32"), protocol=["tcp"], port=["msdp"]),
        T("BGP", ctrl, source_address=nm("198.51.100.1/32", "192.0.2.66/32", "192.0.2.252/32"), protocol=["tcp"], port=["bgp"]),
        T("IGP", ctrl, source_address=nm("192.0.2.0/26"), protocol=["ospf", "pim"]),
        T("LDP", ctrl, source_address=nm("192.0.2.252/32"), protocol=["tcp", "udp"], port=["ldp"]),
        T("SSH", mgmt, source_prefix_list=nm("OOBM"), protocol=["tcp"], destination_port=["ssh"]),
        T("ICMP", mgmt, source_prefix_list=nm("OOBM"), protocol=["icmp"]),
        T("DEFAULT", DENY)]})
    inet6 = c["firewall"]["family"]["inet6"]["filter"]
    ext6 = _named(inet6, "EXT_IN6")["term"]
    ext6[0:0] = [T("BLOCK_BOGONS6", DENY, source_prefix_list=nm("EX_BOGONS6")), T("BLOCK_FRAG", DENY, next_header=["fragment"])]
    _named(ext6, "ALLOW_EST")["from"]["destination-address"] = nm("2001:db8:1::/64")
    inet6.append({"name": "EXT_OUT6", "term": [
        T("BLOCK_UDP_MGT6", DENY, next_header=["udp"], port=["snmp", "snmptrap", "2055", "9995", "9996"]),
        T("BLOCK_TCP_MGT6", DENY, next_header=["tcp"], port=["ssh", "tacacs"]),
        T("ALLOW_OTHER", ACC)]})
    # ── policy-options ──
    po = c["policy-options"]
    po["prefix-list"] += [_pl("EX_BOGONS4", *BOGONS4), _pl("EX_BOGONS6", *BOGONS6), _pl("OOBM", "192.0.2.128/26"),
                          _pl("NOC", "198.51.100.128/25")]
    po["route-filter-list"] = [_rfl("EX_BOGON4", *BOGONS4), _rfl("EX_BOGON6", *BOGONS6), _rfl("EX_LOCAL", "203.0.113.0/25"),
                               _rfl("EX_CUST1", "192.0.2.64/27")]
    rf = lambda *xs: {"route-filter-list": nm(*xs)}
    po["policy-statement"] += [
        {"name": "EX_BGP_DISCARD", "term": [{"name": "BOGONS", "from": rf("EX_BOGON4", "EX_BOGON6"), "then": REJ},
                                            {"name": "LOCAL", "from": rf("EX_LOCAL"), "then": REJ},
                                            T("LONG", REJ, route_filter=[{"address": "0.0.0.0/0", "prefix-length-range": "/25-/32"}])]},
        {"name": "EX_EXT_ACCEPT", "term": [T("ALL", ACC)]},
        {"name": "EX_CUST1_IN", "term": [{"name": "ALLOW", "from": {"as-path": ["AS_CUST1"], **rf("EX_CUST1")}, "then": ACC},
                                         T("ELSE", REJ)]},
        {"name": "EX_EXPORT", "term": [T("EXCLUDE_CORE", REJ, prefix_list=nm("CORE_PREFIXES")),
                                       {"name": "LOCAL", "from": rf("EX_LOCAL"), "then": ACC},
                                       {"name": "CUST1", "from": rf("EX_CUST1"), "then": ACC}, T("DEFAULT", REJ)]},
        {"name": "EX_IGP_EXPORT", "term": [T("NO_STATIC", REJ, protocol=["static"]),
                                           T("NO_MGMT", REJ, route_filter=[{"address": "192.0.2.128/26", "orlonger": N}])]},
        {"name": "EX_MGMT_EXPORT", "term": [T("MGMT", ACC, route_filter=[{"address": "192.0.2.128/26", "orlonger": N}]),
                                            T("DEFAULT", REJ)]},
    ]
    # ── protocols / instances ──
    pr = c["protocols"]
    for grp, imp in (("EXT", ["EX_BGP_DISCARD", "EX_EXT_ACCEPT"]), ("CUST1", ["EX_BGP_DISCARD", "EX_CUST1_IN"])):
        gr = _named(pr["bgp"]["group"], grp)
        gr.update({"import": imp, "export": ["EX_EXPORT"]})
    pr["ospf"]["export"] = ["EX_IGP_EXPORT"]
    pr["router-advertisement"]["interface"][0]["current-hop-limit"] = 64
    ris = c["routing-instances"]["instance"]
    _named(ris, "VRF_MGMT")["protocols"]["ospf"]["export"] = ["EX_MGMT_EXPORT"]
    vp = _named(ris, "VPLS_CUST2")["protocols"]
    vp["vpls"]["interface-mac-limit"] = {"limit": 1000}
    del vp["vpls"]["mac-table-size"]                  # read by the router rule only
    vp["igmp-snooping"] = {"vlan": nm("all")}
    return g
