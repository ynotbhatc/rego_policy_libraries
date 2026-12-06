"""Cisco ASA VPN STIG V2R2: differential probes and the platform registration."""
from cisco_na_selectors import typed_selectors
from gen_cisco import feature_na, CFG_LINES, CFG_SECS
from cisco_asa_rules import ASA_CONTRACT
from cisco_asa_vpn_c import P1E
from cisco_asa_vpn_d import VN, VPN_HELPERS_D, GA, WA, SHORT_BANNER

EMPTY = [("emptycfg",)]
BADSECS = [("obj", {"config": {"sections": ["webvpn"]}})]
GP = "group-policy GP_ANYCONNECT attributes"
PROP = "crypto ipsec ikev2 ipsec-proposal IPSEC_TRANS"
V1 = [("set", "crypto ikev1 enable outside", []),
      ("set", "crypto ikev1 policy 10", ["authentication pre-share", "encryption aes-256", "hash sha", "group 14",
                                         "lifetime 86400"])]

VPN_CONTRACT = ASA_CONTRACT + """
input.declared.transports_classified / classified_remote_access : booleans (CNSA rules N/A when false)
input.declared.authorized_split_exclude_domains : domains approved for AnyConnect dynamic split exclusion ([] = none)"""

PROBES = [(r, EMPTY, "Open") for r in ("CASA-VN-000150", "CASA-VN-000170", "CASA-VN-000210", "CASA-VN-000300",
                                        "CASA-VN-000310", "CASA-VN-000440", "CASA-VN-000700", "CASA-VN-000130",
                                        "CASA-VN-000340", "CASA-VN-000650", "CASA-VN-000730")] + [
    (r, BADSECS, "Open") for r in ("CASA-VN-000210", "CASA-VN-000440", "CASA-VN-000130")] + [
    ("CASA-VN-000550", [("obj", {"config_all": {"lines": "ssl server-version tlsv1.2"}})], "Open"),
    # show running-config all without its hostname line is not a running config: Open, never a pass
    ("CASA-VN-000560", [("obj", {"config_all": {"lines": ["ssl server-version tlsv1.2 dtlsv1.2", "ssl cipher tlsv1.2 fips"]}})],
     "Open"),
    # IKEv1 alternative syntax cannot bypass: an enabled IKEv1 policy with group 14 fails the group rule, any IKEv1
    # fails the sha384 rules and the IKEv2-only rule; a defined but disabled IKEv1 policy is not in use
    ("CASA-VN-000210", V1, "Open"),
    ("CASA-VN-000210", V1[1:], "Not_a_Finding"),
    ("CASA-VN-000230", V1, "Open"),
    ("CASA-VN-000160", V1, "Open"),
    ("CASA-VN-000170", V1, "Not_a_Finding"),
    ("CASA-VN-000640", V1, "Not_a_Finding"),
    ("CASA-VN-000170", V1 + [("sub", "crypto ikev1 policy 10", "encryption aes-256", "encryption 3des")], "Open"),
    ("CASA-VN-000150", [("del", "crypto ikev2 policy 1"), ("del", "crypto ikev2 policy 2")], "Open"),
    # a transform set on an entry: IKEv1 SHA-1 HMAC fails SHA-2; esp-sha256-hmac with AES-256 passes
    ("CASA-VN-000240", V1 + [("set", "crypto ipsec ikev1 transform-set TS1 esp-aes-256 esp-sha-hmac", []),
                             ("set", "crypto map IPSEC_MAP 10 set ikev1 transform-set TS1", [])], "Open"),
    ("CASA-VN-000240", V1 + [("set", "crypto ipsec ikev1 transform-set TS1 esp-aes-256 esp-sha256-hmac", []),
                             ("set", "crypto map IPSEC_MAP 10 set ikev1 transform-set TS1", [])], "Not_a_Finding"),
    ("CASA-VN-000240", [("sub", PROP, "protocol esp encryption aes-256", "protocol esp encryption aes-gcm-256"),
                        ("sub", PROP, "protocol esp integrity sha-384", "protocol esp integrity null")], "Not_a_Finding"),
    ("CASA-VN-000240", [("sub", PROP, "protocol esp integrity sha-384", "protocol esp integrity null")], "Open"),
    ("CASA-VN-000240", [("set", "crypto dynamic-map DYN 10 set ikev2 ipsec-proposal WEAK", []),
                        ("set", "crypto ipsec ikev2 ipsec-proposal WEAK", ["protocol esp encryption aes-256",
                                                                           "protocol esp integrity sha-1"])], "Open"),
    ("CASA-VN-000200", [("set", "crypto map IPSEC_MAP 20 set ikev2 ipsec-proposal MISSING", [])], "Open"),
    ("CASA-VN-000210", [("sub", P1E, "group 24", "group 16")], "Not_a_Finding"),
    ("CASA-VN-000210", [("sub", P1E, "group 24", "group 15")], "Open"),
    ("CASA-VN-000210", [("delc", P1E, "group 24")], "Open"),
    ("CASA-VN-000230", [("sub", "crypto ikev2 policy 2", "prf sha384", "prf sha256")], "Open"),
    ("CASA-VN-000360", [("delc", P1E, "lifetime seconds 86400")], "Open"),
    ("CASA-VN-000350", [("del", "crypto map IPSEC_MAP 10 set security-association lifetime seconds 3600")], "Open"),
    ("CASA-VN-000350", [("del", "crypto map IPSEC_MAP 10 set security-association lifetime seconds 3600"),
                        ("set", "crypto ipsec security-association lifetime seconds 28800", [])], "Not_a_Finding"),
    # wrongly typed or null N/A evidence is neither N/A nor a pass (cisco_na_selectors.py)
    ("CASA-VN-000760", [("obj", {"declared": {"classified_remote_access": "false"}})], "Open"),
    ("CASA-VN-000760", [("obj", {"declared": {"classified_remote_access": None}})], "Open"),
    ("CASA-VN-000340", [("obj", {"declared": {"transports_classified": "false"}})], "Open"),
    ("CASA-VN-000340", [("obj", {"declared": {"transports_classified": None}})], "Open"),
    ("CASA-VN-000340", [("sub", PROP, "protocol esp encryption aes-256", "protocol esp encryption aes-256 aes-192")], "Open"),
    ("CASA-VN-000300", [("del", "crypto map IPSEC_MAP 10 match address SITE1_SITE2")], "Open"),
    ("CASA-VN-000310", [("delc", "tunnel-group 203.0.113.1 ipsec-attributes", "ikev2 remote-authentication pre-shared-key *****"),
                        ("delc", "tunnel-group 203.0.113.1 ipsec-attributes", "ikev2 local-authentication pre-shared-key *****"),
                        ("addc", "tunnel-group 203.0.113.1 ipsec-attributes", "ikev1 pre-shared-key *****")], "Not_a_Finding"),
    ("CASA-VN-000130", [("sub", "crypto ca trustpoint CA_X", "revocation-check ocsp", "revocation-check crl none")], "Open"),
    ("CASA-VN-000130", [("sub", "crypto ca trustpoint CA_X", "revocation-check ocsp", "revocation-check ocsp crl")],
     "Not_a_Finding"),
    ("CASA-VN-000130", [("set", "crypto ca trustpoint _SmartCallHome_ServerCA", ["no validation-usage"])], "Not_a_Finding"),
    # remote access: WebVPN enabled brings in DefaultWEBVPNGroup; certificate with aaa passes; inheritance
    ("CASA-VN-000440", [("set", "webvpn", ["enable outside", "anyconnect enable"])], "Open"),
    ("CASA-VN-000440", [("sub", WA, "authentication certificate", "authentication aaa certificate")], "Not_a_Finding"),
    ("CASA-VN-000440", [("del", WA)], "Open"),
    ("CASA-VN-000390", [("sub", GA, "authentication-server-group RA_LDAP", "authentication-server-group LOCAL")], "Open"),
    ("CASA-VN-000400", [("delc", GA, "authorization-required")], "Open"),
    ("CASA-VN-000400", [("set", "aaa-server RA_LDAP (inside) host 192.0.2.41", [])], "Open"),   # host without LDAPS
    ("CASA-VN-000460", [("delc", GP, f"banner value {SHORT_BANNER}"),
                        ("set", "group-policy DfltGrpPolicy attributes", [f"banner value {SHORT_BANNER}"])], "Not_a_Finding"),
    ("CASA-VN-000460", [("sub", GP, f"banner value {SHORT_BANNER}", "banner none"),
                        ("set", "group-policy DfltGrpPolicy attributes", [f"banner value {SHORT_BANNER}"])], "Open"),
    ("CASA-VN-000700", [("delc", GP, "split-tunnel-policy tunnelall")], "Not_a_Finding"),     # DfltGrpPolicy default
    ("CASA-VN-000700", [("delc", GP, "split-tunnel-policy tunnelall"),
                        ("set", "group-policy DfltGrpPolicy attributes", ["split-tunnel-policy excludespecified"])], "Open"),
    ("CASA-VN-000700", [("addc", GP, "anyconnect-custom dynamic-split-exclude-domains value IL5"),
                        ("set", "anyconnect-custom-data dynamic-split-exclude-domains IL5 example.com,example.net", [])], "Open"),
    ("CASA-VN-000700", [("addc", GP, "anyconnect-custom dynamic-split-exclude-domains value IL5"),
                        ("set", "anyconnect-custom-data dynamic-split-exclude-domains IL5 example.com,example.net", []),
                        ("obj", {"declared": {"authorized_split_exclude_domains": ["example.com", "example.net"]}})],
     "Not_a_Finding"),
    ("CASA-VN-000010", [("del", "logging class svc trap notifications"), ("del", "logging trap critical"),
                        ("set", "logging trap VPNLIST", []),
                        ("set", "logging list VPNLIST level notifications", [])], "Not_a_Finding"),
    ("CASA-VN-000010", [("del", "logging class svc trap notifications"), ("del", "logging trap critical"),
                        ("set", "logging trap VPNLIST", []),
                        ("set", "logging list VPNLIST level notifications class vpn", [])], "Open"),   # svc not covered
    ("CASA-VN-000090", [("del", "logging trap critical"), ("set", "logging trap MSGLIST", []),
                        ("set", "logging list MSGLIST message 111008", [])], "Open"),                   # message-only list
    ("CASA-VN-000010", [("del", "logging class webfo trap notifications")], "Open"),
    ("CASA-VN-000080", [("del", "logging permit-hostdown")], "Open"),
    ("CASA-VN-000080", [("del", "logging permit-hostdown"), ("del", "logging host inside 192.0.2.50 6/1514"),
                        ("set", "logging host inside 192.0.2.50", [])], "Not_a_Finding"),   # UDP: hostdown not needed
    ("CASA-VN-000730", [("delc", "crypto ca trustpoint CA_X", "validation-usage ipsec-client ssl-client")], "Not_a_Finding"),
    ("CASA-VN-000560", [("obj", {"config_all": {"lines": ["hostname example", "ssl server-version tlsv1.2 dtlsv1.2",
                                                          "ssl cipher tlsv1.2 high"]}})], "Not_a_Finding"),
    ("CASA-VN-000550", [("obj", {"config_all": {"lines": ["hostname example", "ssl server-version tlsv1.2 dtlsv1", "ssl cipher tlsv1.2 fips"]}})],
     "Open"),
]

# ── Not_Applicable by the library's reading (DISA's text states no N/A clause): no tunnel group of the kind governed ──
for _r in ("CASA-VN-000390", "CASA-VN-000400", "CASA-VN-000410", "CASA-VN-000440", "CASA-VN-000450", "CASA-VN-000460",
           "CASA-VN-000660", "CASA-VN-000700"):
    VN[_r] = feature_na(VN[_r], "remote access VPN tunnel group", ["count(_asa_ra_tgs) == 0"], [CFG_LINES, CFG_SECS],
                        ["count(_asa_ra_tgs) > 0"])
VN["CASA-VN-000310"] = feature_na(VN["CASA-VN-000310"], "site-to-site (ipsec-l2l) tunnel group",
                                  ["count(_asa_l2l_tgs) == 0"], [CFG_LINES, CFG_SECS], ["count(_asa_l2l_tgs) > 0"])

PLATFORMS = {
    "cisco_asa_vpn": {"pkg": "cisco_asa_vpn", "platform": "Cisco ASA (VPN)", "domains": "[network, cisco]", "unit": " ",
                      "rules": typed_selectors(VN), "contract": VPN_CONTRACT, "helpers": VPN_HELPERS_D, "probes": PROBES},
}
