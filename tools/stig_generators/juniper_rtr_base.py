"""Green (compliant) fixture for the Juniper Router RTR STIG: a perimeter + PE + OOBM gateway + multicast RP/DR
router. RFC 5737 / RFC 3849 addresses, private ASNs, placeholder secrets."""
N = [None]
BOGONS = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
          "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
          "224.0.0.0/4", "240.0.0.0/4"]
DENY = {"syslog": N, "discard": N}


def T(name, then, **frm):
    t = {"name": name, "then": then}
    if frm:
        t["from"] = {k.replace("_", "-"): v for k, v in frm.items()}
    return t


def nm(*xs):
    return [{"name": x} for x in xs]


def unit(fam, **kw):
    return {"name": "0", "family": {fam: kw}}


def rtr_filters():
    inet = [
        {"name": "PROTECT_RE", "term": [
            T("BLOCK_ICMP_FRAG", DENY, is_fragment=N, protocol=["icmp"]),
            T("DENY_MASK_REQUEST", DENY, protocol=["icmp"], icmp_type=["mask-request"]),
            T("NOT_OOBM", DENY, source_address=[{"name": "0.0.0.0/0"}, {"name": "192.0.2.128/26", "except": N}]),
            T("MSDP_PEERS", DENY, source_address=[{"name": "0.0.0.0/0"}, {"name": "192.0.2.251/32", "except": N}],
              protocol=["tcp"], port=["msdp"]),
            T("ALLOW_MGMT", {"accept": N}, source_address=nm("192.0.2.128/26"), protocol=["tcp"], destination_port=["ssh"]),
            T("ALLOW_ICMP", {"accept": N}, protocol=["icmp"]),
            T("DENY_ALL", DENY)]},
        {"name": "COPP", "term": [
            T("CRITICAL", {"policer": "CRIT_POL"}, protocol=["tcp", "ospf"], port=["bgp"]),
            T("ALL_OTHER", {"policer": "OTHER_POL"}, address=nm("0.0.0.0/0"))]},
        {"name": "EXT_IN", "term": [
            T("DROP_IP_OPTIONS", DENY, ip_options=["any"]),
            T("BLOCK_BOGONS", DENY, source_prefix_list=nm("BOGONS")),
            T("RESTRICT_DEST", DENY, destination_address=[{"name": "0.0.0.0/0"}, {"name": "203.0.113.0/24", "except": N}]),
            T("GTSM", DENY, protocol=["tcp"], ttl_except=[255], port=["bgp"]),
            T("ALLOW_BGP", {"accept": N}, source_address=nm("198.51.100.1/32"), protocol=["tcp"], destination_port=["bgp"]),
            T("ALLOW_WWW", {"accept": N}, destination_address=nm("203.0.113.22/32"), protocol=["tcp"], destination_port=["http"]),
            T("DENY_ALL", DENY)]},
        {"name": "EXT_OUT", "term": [
            T("BLOCK_TACACS", DENY, protocol=["tcp"], port=["tacacs"]),
            T("BLOCK_SNMP", DENY, protocol=["udp"], port=["snmp", "snmptrap"]),
            T("ALLOW_OTHER", {"accept": N})]},
        {"name": "INT_IN", "term": [
            T("ALLOW_SITE", {"accept": N}, source_address=nm("192.0.2.0/26")),
            T("DENY_ALL", DENY)]},
        {"name": "CE_IN", "term": [
            T("BLOCK_IP_OPTIONS", DENY, ip_options=["any"]),
            T("GTSM", DENY, protocol=["tcp"], ttl_except=[255], port=["bgp"]),
            T("BLOCK_TO_CORE", DENY, destination_address=nm("192.0.2.192/27")),
            T("ALLOW_TRANSIT", {"accept": N})]},
        {"name": "OOBM_IN", "term": [
            T("ALLOW_SSH", {"accept": N}, protocol=["tcp"], port=["ssh"]),
            T("ALLOW_ICMP", {"accept": N}, protocol=["icmp"]),
            T("DENY_OTHER", DENY)]},
        {"name": "MGMT_TRAFFIC", "term": [
            T("SNMP_TO_NOC", {"ipsec-sa": "MGMT_SA"}, protocol=["udp"], port=["snmp", "snmptrap"]),
            T("TACACS_TO_NOC", {"ipsec-sa": "MGMT_SA"}, protocol=["tcp"], port=["tacacs"]),
            T("OTHER", {"accept": N})]},
        {"name": "OOBM_OUT", "term": [
            T("ALLOW_SNMP", {"accept": N}, protocol=["udp"], port=["snmp", "snmptrap"]),
            T("ALLOW_SSH", {"accept": N}, protocol=["tcp"], port=["ssh"]),
            T("DENY_OTHER", DENY)]},
    ]
    inet6 = [{"name": "EXT_IN6", "term": [
        T("ROUTING_HEADER", DENY, next_header=["routing"]),
        T("HOP_BY_HOP", DENY, next_header=["hop-by-hop"]),
        T("DEST_OPT", DENY, next_header=["dstopts"]),
        T("ALLOW_EST", {"accept": N}, next_header=["tcp"], tcp_established=N),
        T("DENY_ALL", DENY)]}]
    vpls = [{"name": "VPLS_FLOOD", "term": [
        T(f"{x.upper()}", {"policer": "STORM_POL", "accept": N}, traffic_type=[x])
        for x in ("broadcast", "multicast", "unknown-unicast")]}]
    pol = lambda n, bw: {"name": n, "filter-specific": N, "if-exceeding": {"bandwidth-limit": bw, "burst-size-limit": "1500"},
                         "then": {"discard": N}}
    return {"family": {"inet": {"filter": inet}, "inet6": {"filter": inet6}, "vpls": {"filter": vpls}},
            "policer": [pol("CRIT_POL", "3m"), pol("OTHER_POL", "40k"), pol("STORM_POL", "10m")]}


def rtr_interfaces():
    return {"interface": [
        {"name": "ge-0/0/0", "description": "NIPRNet / approved gateway", "unit": [{"name": "0", "family": {
            "inet": {"no-redirects": N, "filter": {"input": {"filter-name": "EXT_IN"}, "output": {"filter-name": "EXT_OUT"}},
                     "address": nm("198.51.100.2/30")},
            "inet6": {"filter": {"input": {"filter-name": "EXT_IN6"}}, "address": nm("2001:db8:1::2/64")}}}]},
        {"name": "ge-0/1/0", "description": "LAN / core link", "unit": [unit(
            "inet", **{"rpf-check": N, "filter": {"input": {"filter-name": "INT_IN"}}, "address": nm("192.0.2.1/26")})]},
        {"name": "ge-0/2/0", "description": "customer 1", "unit": [unit(
            "inet", **{"rpf-check": {"mode": {"loose": N}}, "filter": {"input": {"filter-name": "CE_IN"}}, "address": nm("192.0.2.65/30")})]},
        {"name": "ge-0/3/0", "description": "OOBM", "unit": [unit(
            "inet", filter={"input": {"filter-name": "OOBM_IN"}, "output": {"filter-name": "OOBM_OUT"}}, address=nm("192.0.2.129/26"))]},
        {"name": "ge-0/4/0", "encapsulation": "ethernet-ccc", "unit": [{"name": "0"}]},
        {"name": "ge-0/5/0", "encapsulation": "ethernet-vpls", "unit": [{"name": "0"}]},
        {"name": "ge-1/1/0", "disable": N, "unit": [{"name": "0"}]},
        {"name": "lo0", "unit": [unit("inet", filter={"input-list": ["PROTECT_RE", "COPP"]}, address=nm("192.0.2.250/32"))]},
    ]}
