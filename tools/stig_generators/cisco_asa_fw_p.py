"""Cisco ASA Firewall STIG V2R1: differential probes and the platform registration."""
from cisco_na_selectors import typed_selectors
from gen_cisco import feature_na, CFG_LINES, CFG_SECS
from cisco_asa_rules import ASA_CONTRACT
from cisco_asa_fw_a import INSIDE, INSIDE_LINES
from cisco_asa_fw_b import FW, FW_HELPERS_B

EMPTY = [("emptycfg",)]
BADTYPE = [("obj", {"config": {"lines": "show running-config"}})]
BADSECS = [("obj", {"config": {"sections": ["interface GigabitEthernet0/1"]}})]
IN0 = INSIDE_LINES[0]
ANY = "access-list INSIDE_IN extended permit ip any any"


def first(line):
    """put a line before the first INSIDE_IN entry"""
    return [("del", l) for l in INSIDE_LINES] + [("set", l, []) for l in [line] + INSIDE_LINES]


FW_CONTRACT = ASA_CONTRACT + """
input.declared.internal_interfaces / external_interfaces : nameifs ("inside", "outside")
input.declared.perimeter_device_addresses : addresses outbound management may reach (DISA's exception; [] = none)
input.declared.noc_management_services  : ["udp/161", "tcp/22", ...] the NOC tunnel ACL must carry"""

PROBES = [(r, EMPTY, "Open") for r in ("CASA-FW-000010", "CASA-FW-000020", "CASA-FW-000030", "CASA-FW-000040",
                                        "CASA-FW-000100", "CASA-FW-000230", "CASA-FW-000250", "CASA-FW-000260",
                                        "CASA-FW-000270", "CASA-FW-000280", "CASA-FW-000290", "CASA-FW-000150")] + [
    ("CASA-FW-000040", BADTYPE, "Open"),
    ("CASA-FW-000230", BADSECS, "Open"),
    ("CASA-FW-000280", BADSECS, "Open"),                                  # wrongly typed sections are not N/A
    # first match: permit ip any any before the deny-all makes the ACL unrestricted; after the deny-all it is dead
    ("CASA-FW-000230", first("access-list OUTSIDE_IN extended permit ip any any"), "Not_a_Finding"),
    ("CASA-FW-000010", first(ANY), "Open"),
    ("CASA-FW-000010", [("set", ANY, [])], "Not_a_Finding"),               # after deny ip any any log: never reached
    ("CASA-FW-000010", first("access-list INSIDE_IN extended permit tcp any any"), "Open"),
    ("CASA-FW-000010", first("access-list INSIDE_IN extended permit ip any any time-range WORK"), "Open"),  # timed permit-all
    ("CASA-FW-000010", [("del", "access-group INSIDE_IN in interface inside"),
                        ("set", "access-group INSIDE_IN global", [])], "Not_a_Finding"),   # global ACL applies
    ("CASA-FW-000010", [("obj", {"declared": {"internal_interfaces": ["dmz"]}})], "Open"),  # no such nameif
    ("CASA-FW-000010", [("obj", {"declared": {"internal_interfaces": "inside"}})], "Open"),
    # 000250: a permit of snmp to a host before the deny leaks unless the host is a declared perimeter device
    ("CASA-FW-000250", first("access-list INSIDE_IN extended permit udp any host 192.0.2.9 eq snmp"), "Open"),
    ("CASA-FW-000250", first("access-list INSIDE_IN extended permit udp any host 192.0.2.9 eq snmp")
     + [("obj", {"declared": {"perimeter_device_addresses": ["192.0.2.9"]}})], "Not_a_Finding"),
    ("CASA-FW-000250", first("access-list INSIDE_IN extended permit tcp any any range 1 1024"), "Open"),
    ("CASA-FW-000250", first("access-list INSIDE_IN extended permit object-group MGMT_SVC any any"), "Open"),
    ("CASA-FW-000250", [("del", l) for l in INSIDE_LINES[:6]], "Not_a_Finding"),  # only www/https permitted, then deny all
    ("CASA-FW-000250", [("del", "access-list INSIDE_IN extended deny ip any any log"),
                        ("set", "access-list INSIDE_IN extended permit ip any any", [])] + [("del", IN0)], "Open"),
    ("CASA-FW-000250", [("del", IN0), ("set", IN0 + " inactive", [])], "Not_a_Finding"),  # later deny-all still blocks
    ("CASA-FW-000250", [("del", l) for l in INSIDE_LINES[6:]] + [("set", ANY, [])], "Not_a_Finding"),  # DISA's example
    # 000040: log disable is not logging
    ("CASA-FW-000040", [("del", IN0), ("set", IN0.replace(" log", " log disable"), [])], "Open"),
    # 000030: inheritance from DfltGrpPolicy; vpn-filter none; unrestricted filter
    ("CASA-FW-000030", [("delc", "group-policy VPN_POLICY attributes", "vpn-filter value RESTRICT_VPN")], "Not_a_Finding"),
    ("CASA-FW-000030", [("delc", "group-policy VPN_POLICY attributes", "vpn-filter value RESTRICT_VPN"),
                        ("delc", "group-policy DfltGrpPolicy attributes", "vpn-filter value RESTRICT_VPN")], "Open"),
    ("CASA-FW-000030", [("del", "access-list RESTRICT_VPN extended permit tcp 203.0.113.0 255.255.255.0 host 192.0.2.12 eq https"),
                        ("del", "access-list RESTRICT_VPN extended deny ip any any log"),
                        ("set", "access-list RESTRICT_VPN extended permit ip any any", [])], "Open"),
    # 000090: queue 0 = maximum passes
    ("CASA-FW-000090", [("del", "logging queue 8192"), ("set", "logging queue 0", [])], "Not_a_Finding"),
    ("CASA-FW-000100", [("set", "logging host inside 192.0.2.51 17/514", [])], "Open"),
    ("CASA-FW-000100", [("del", "logging permit-hostdown")], "Open"),
    ("CASA-FW-000210", [("del", "logging recipient-address fwadmin@example.com level warnings"),
                        ("set", "logging recipient-address fwadmin@example.com", [])], "Not_a_Finding"),  # default errors
    ("CASA-FW-000210", [("del", "smtp-server 192.0.2.25")], "Open"),
    ("CASA-FW-000220", [("del", "threat-detection scanning-threat shun"),
                        ("set", "threat-detection scanning-threat shun duration 3600", [])], "Not_a_Finding"),
    # wrongly typed N/A evidence is neither N/A nor a pass: the rule is Open (cisco_na_selectors.py)
    ("CASA-FW-000220", [("obj", {"facts": {"context_mode": "multiple"}, "declared": {"separate_idps": 1}})], "Open"),
    ("CASA-FW-000220", [("obj", {"facts": {"context_mode": None}})], "Open"),
    # 000260: IKEv2 proposal alternative passes; IKEv1 not enabled on the interface fails; no l2l tunnel group fails
    ("CASA-FW-000260", [("del", "crypto map IPSEC_CRYPTO_MAP 1 set ikev1 transform-set IPSEC_TRANSFORM"),
                        ("set", "crypto map IPSEC_CRYPTO_MAP 1 set ikev2 ipsec-proposal NOC_PROP", []),
                        ("set", "crypto ipsec ikev2 ipsec-proposal NOC_PROP", ["protocol esp encryption aes-256"]),
                        ("set", "crypto ikev2 enable outside", []),
                        ("set", "crypto ikev2 policy 10", ["encryption aes-256", "group 14"])], "Not_a_Finding"),
    ("CASA-FW-000260", [("del", "crypto ikev1 enable outside")], "Open"),
    ("CASA-FW-000260", [("del", "tunnel-group 203.0.113.1 type ipsec-l2l")], "Open"),
    ("CASA-FW-000260", [("del", "crypto map IPSEC_CRYPTO_MAP interface outside"),
                        ("set", "crypto map IPSEC_CRYPTO_MAP interface inside", [])], "Open"),
    # 000280: default inspect ipv6 (no map) passes; IPv6 off -> N/A covered by the generated test
    ("CASA-FW-000280", [("sub", "policy-map global_policy > class inspection_default", "inspect ipv6 IPV6_MAP",
                         "inspect ipv6")], "Not_a_Finding"),
    ("CASA-FW-000280", [("del", "policy-map type inspect ipv6 IPV6_MAP")], "Open"),
    # 000290: the ACL alternative needs the attestation and no any-source permit
    ("CASA-FW-000290", [("del", "ip verify reverse-path interface inside"),
                        ("obj", {"attest": {"egress_acl_sources_legitimate": True}})], "Not_a_Finding"),
    ("CASA-FW-000290", [("del", "ip verify reverse-path interface inside")], "Open"),             # no attestation
    ("CASA-FW-000290", [("del", "ip verify reverse-path interface inside")] + first(ANY)
     + [("obj", {"attest": {"egress_acl_sources_legitimate": True}})], "Open"),                  # any-source permit
    ("CASA-FW-000300", [("del", "logging mail warnings"), ("set", "logging mail errors", [])], "Open"),
    ("CASA-FW-000300", [("del", "logging mail warnings"), ("set", "snmp-server enable traps syslog", []),
                        ("set", "logging history warnings", []), ("set", "snmp-server host inside 192.0.2.60 version 3 FWADMIN", []),
                        ("obj", {"attest": {"snmp_trap_siem_monitored": True}})], "Not_a_Finding"),
    ("CASA-FW-000200", [("del", "logging trap notifications"), ("set", "logging trap L1", []),
                        ("set", "logging list L1 level errors", [])], "Open"),                   # list below warnings
    ("CASA-FW-000200", [("del", "logging trap notifications"), ("set", "logging trap L1", []),
                        ("set", "logging list L1 level warnings", [])], "Not_a_Finding"),
    ("CASA-FW-000030", [("set", "webvpn", ["enable outside", "anyconnect enable"]),
                        ("delc", "group-policy DfltGrpPolicy attributes", "vpn-filter value RESTRICT_VPN")], "Open"),
    ("CASA-FW-000030", [("set", "webvpn", ["enable outside", "anyconnect enable"])], "Not_a_Finding"),  # inherits Dflt
    ("CASA-FW-000020", [("set", "asp rule-engine transactional-commit nat", [])], "Not_a_Finding"),
]

# ── Not_Applicable by the library's reading (DISA's text states no N/A clause): no VPN tunnel group configured ──
FW["CASA-FW-000030"] = feature_na(FW["CASA-FW-000030"], "VPN tunnel group", ["count(_asa_vpn_tgs) == 0"],
                                  [CFG_LINES, CFG_SECS], ["count(_asa_vpn_tgs) > 0"])

PLATFORMS = {
    "cisco_asa_firewall": {"pkg": "cisco_asa_firewall", "platform": "Cisco ASA (Firewall)", "domains": "[network, cisco]",
                           "unit": " ", "rules": typed_selectors(FW), "contract": FW_CONTRACT, "helpers": FW_HELPERS_B, "probes": PROBES},
}
