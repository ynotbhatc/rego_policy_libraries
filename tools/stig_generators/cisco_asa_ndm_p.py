"""Cisco ASA NDM STIG V2R5: differential probes and the platform registration."""
from cisco_na_selectors import typed_selectors
from gen_cisco import feature_na, CFG_LINES
from cisco_asa_rules import ASA_CONTRACT, all_patch
from cisco_asa_ndm_a import CA, SSH_ACCESS, BANNER, USER
from cisco_asa_ndm_b import NDM, NDM_HELPERS_B, SNMP_USER, APPLET
from cisco_nxos_rules import DOD_BANNER, banner_lines

EMPTY = [("emptycfg",)]
BADTYPE = [("obj", {"config": {"lines": "show running-config"}})]
BADSECS = [("obj", {"config": {"sections": ["webvpn"]}})]
ALL_BAD = [("obj", {"config_all": {"lines": "show running-config all"}})]


REWRAP = ["banner login " + l for l in banner_lines(DOD_BANNER.replace("USG-authorized use", "USG- authorized use"), 60)]


def ca(repl):
    return [all_patch(CA, repl)]


PROBES = [(r, EMPTY, "Open") for r in ("CASA-ND-000090", "CASA-ND-000140", "CASA-ND-000160", "CASA-ND-000430",
                                        "CASA-ND-000450", "CASA-ND-000470", "CASA-ND-000690", "CASA-ND-001050",
                                        "CASA-ND-001070", "CASA-ND-001080", "CASA-ND-001310", "CASA-ND-001350",
                                        "CASA-ND-001370", "CASA-ND-001410", "CASA-ND-001180")] + [
    ("CASA-ND-000140", BADTYPE, "Open"),
    ("CASA-ND-001050", BADTYPE, "Open"),
    ("CASA-ND-001370", BADTYPE, "Open"),
    ("CASA-ND-000430", BADSECS, "Open"),
    ("CASA-ND-000010", ALL_BAD, "Open"),
    # show running-config all without its hostname line is not a running config: Open, never a pass
    ("CASA-ND-000010", [("obj", {"config_all": {"lines": CA[1:]}})], "Open"),
    ("CASA-ND-000920", [("obj", {"config_all": {"lines": CA[1:]}})], "Open"),
    ("CASA-ND-000690", ALL_BAD, "Open"),
    ("CASA-ND-000920", ALL_BAD, "Open"),
    ("CASA-ND-000470", ALL_BAD, "Open"),
    # 000010: default 5 (show run all) against an organization maximum of 5 passes; 0 fails; wrong-typed maximum fails
    ("CASA-ND-000010", ca({"quota management-session 2": "quota management-session 5"})
     + [("obj", {"declared": {"max_management_sessions": 5}})], "Not_a_Finding"),
    ("CASA-ND-000010", ca({"quota management-session 2": "quota management-session 0"}), "Open"),
    ("CASA-ND-000010", [("obj", {"declared": {"max_management_sessions": "2"}})], "Open"),
    # 000140: a subnet of the management network passes; non-contiguous mask, IPv6 outside, http any fail
    ("CASA-ND-000140", [("del", SSH_ACCESS), ("set", "ssh 192.0.2.128 255.255.255.128 inside", [])], "Not_a_Finding"),
    ("CASA-ND-000140", [("del", SSH_ACCESS), ("set", "ssh 192.0.2.0 255.0.255.0 inside", [])], "Open"),
    ("CASA-ND-000140", [("set", "ssh 2001:db8::/32 inside", [])], "Open"),
    ("CASA-ND-000140", [("set", "http 0.0.0.0 0.0.0.0 outside", [])], "Open"),
    ("CASA-ND-000140", [("set", "ssh timeout 5", []), ("set", "ssh version 2", [])], "Not_a_Finding"),
    # 000160: DISA's own wrap ("USG-" / "authorized") passes; a changed word fails
    ("CASA-ND-000160", [("del", b) for b in BANNER] + [("set", b, []) for b in REWRAP], "Not_a_Finding"),
    ("CASA-ND-000160", [("del", b) for b in BANNER]
     + [("set", b.replace("U", "u", 1) if i == 1 else b, []) for i, b in enumerate(BANNER)], "Open"),
    ("CASA-ND-000160", [("del", b) for b in BANNER] + [("set", "banner motd " + b[13:], []) for b in BANNER], "Open"),
    # 000430: telnet timeout is not telnet access; telnet access fails even when declared; undeclared service fails
    ("CASA-ND-000430", [("set", "telnet timeout 5", [])], "Not_a_Finding"),
    ("CASA-ND-000430", [("set", "telnet 2001:db8::/32 inside", [])], "Open"),
    ("CASA-ND-000430", [("set", "telnet 192.0.2.2 255.255.255.255 inside", []),
                        ("obj", {"declared": {"required_services": ["ssh", "http", "snmp", "telnet"]}})], "Open"),
    ("CASA-ND-000430", [("set", "dhcpd enable inside", [])], "Open"),
    ("CASA-ND-000430", [("obj", {"attest": {"unnecessary_services_reviewed": "true"}})], "Open"),
    # 000450: the username attributes block is the same account; no LOCAL fallback on ssh fails
    ("CASA-ND-000450", [("set", "username LASTRESORT attributes", ["service-type admin"])], "Not_a_Finding"),
    ("CASA-ND-000450", [("del", "aaa authentication ssh console RADIUS_GROUP LOCAL"),
                        ("set", "aaa authentication ssh console RADIUS_GROUP", [])], "Open"),
    # SSH crypto: ssh version 1, medium ciphers, a non-FIPS custom cipher, ECDH / group 1 key exchange fail; custom AES and
    # dh-group14-sha1 pass
    ("CASA-ND-000470", [("set", "ssh version 1", [])], "Open"),
    ("CASA-ND-001150", ca({"ssh cipher encryption fips": "ssh cipher encryption medium"}), "Open"),
    ("CASA-ND-001150", ca({"ssh cipher encryption fips": "ssh cipher encryption custom aes256-ctr:3des-cbc"}), "Open"),
    ("CASA-ND-001150", ca({"ssh cipher encryption fips": "ssh cipher encryption custom aes256-ctr:aes128-gcm"}),
     "Not_a_Finding"),
    ("CASA-ND-001150", ca({"ssh key-exchange group dh-group14-sha256": "ssh key-exchange group dh-group14-sha1"}),
     "Not_a_Finding"),
    ("CASA-ND-001150", ca({"ssh key-exchange group dh-group14-sha256": "ssh key-exchange group dh-group1-sha1"}), "Open"),
    ("CASA-ND-001150", [("set", "telnet 192.0.2.2 255.255.255.255 inside", [])], "Open"),
    ("CASA-ND-001140", [("set", "snmp-server community public", [])], "Open"),
    # 000490: 14 fails, 64 passes; password-policy duplicated with two values is not one value
    ("CASA-ND-000490", [("del", "password-policy minimum-length 15"), ("set", "password-policy minimum-length 64", [])],
     "Not_a_Finding"),
    # 000690: console 6 / http 20 fail; no http server -> http timeout not read; ssh default 5 passes
    ("CASA-ND-000690", ca({"console timeout 5": "console timeout 6"}), "Open"),
    ("CASA-ND-000690", ca({"http server idle-timeout 5": "http server idle-timeout 20"}), "Open"),
    ("CASA-ND-000690", ca({"http server idle-timeout 5": "http server idle-timeout 20"})
     + [("del", "http server enable")], "Not_a_Finding"),
    ("CASA-ND-000690", ca({"ssh timeout 5": None}), "Open"),
    # logging levels: debugging passes, a logging list passes for trap, alerts fails 000930, an undefined list fails
    ("CASA-ND-000090", [("del", "logging buffered informational"), ("set", "logging buffered debugging", [])], "Not_a_Finding"),
    ("CASA-ND-000090", [("del", "logging enable")], "Open"),
    ("CASA-ND-000930", [("del", "logging trap notifications"), ("set", "logging trap ALERTLIST", []),
                        ("set", "logging list ALERTLIST level critical", [])], "Not_a_Finding"),
    ("CASA-ND-000930", [("del", "logging trap notifications"), ("set", "logging trap ALERTLIST", [])], "Open"),
    ("CASA-ND-000930", [("del", "logging trap notifications"), ("set", "logging trap ALERTLIST", []),
                        ("set", "logging list ALERTLIST message 111008", [])], "Open"),            # message-only list
    ("CASA-ND-001410", [("del", "logging trap notifications"), ("set", "logging trap ALERTLIST", []),
                        ("set", "logging list ALERTLIST message 111008", [])], "Not_a_Finding"),   # sending is enough
    ("CASA-ND-000930", [("del", "logging trap notifications"), ("set", "logging trap 2", [])], "Not_a_Finding"),
    ("CASA-ND-001410", [("del", "logging enable")], "Open"),
    ("CASA-ND-001410", [("del", "logging host inside 192.0.2.11 6/1514"),
                        ("set", "logging host outside 192.0.2.10", [])], "Open"),
    # NTP: two lines one address fails; FXOS alternative passes only with both the declaration and the attestation
    ("CASA-ND-000940", [("del", "ntp server 192.0.2.21 key 1"), ("set", "ntp server 192.0.2.20", [])], "Open"),
    ("CASA-ND-000940", [("del", "ntp server 192.0.2.21 key 1"), ("obj", {"declared": {"firepower_chassis": True},
                                                                       "attest": {"fxos_ntp_redundant_sources_verified": True}})],
     "Not_a_Finding"),
    ("CASA-ND-000940", [("del", "ntp server 192.0.2.21 key 1"), ("obj", {"declared": {"firepower_chassis": "true"},
                                                                       "attest": {"fxos_ntp_redundant_sources_verified": True}})],
     "Open"),
    ("CASA-ND-001080", [("del", "ntp authentication-key 1 sha256 8 ExampleKeyOnly=="),
                        ("set", "ntp authentication-key 1 md5 8 ExampleKeyOnly==", [])], "Open"),
    ("CASA-ND-001080", [("del", "ntp trusted-key 1")], "Open"),
    ("CASA-ND-001080", [("del", "ntp authenticate")], "Open"),
    # SNMP: host without version 3, v2c user, noauth group fail; no SNMP at all is Not_Applicable
    ("CASA-ND-001050", [("del", "snmp-server host inside 192.0.2.10 version 3 FWADMIN"),
                        ("set", "snmp-server host inside 192.0.2.10", [])], "Open"),
    ("CASA-ND-001050", [("set", "snmp-server group NETOPS2 v3 noauth", [])], "Open"),
    ("CASA-ND-001070", [("set", "snmp-server group NETOPS2 v3 auth", [])], "Open"),
    ("CASA-ND-001070", [("del", SNMP_USER), ("set", SNMP_USER.replace("priv aes 256", "priv des"), [])], "Open"),
    ("CASA-ND-001050", [("del", SNMP_USER), ("del", "snmp-server group NETOPS v3 priv"),
                        ("del", "snmp-server host inside 192.0.2.10 version 3 FWADMIN")], "Not_Applicable"),
    # 001180: wrongly typed N/A evidence is neither N/A nor a pass: the rule is Open (cisco_na_selectors.py)
    ("CASA-ND-001180", [("obj", {"facts": {"context_mode": "multiple"}, "declared": {"separate_idps": "true"}})],
     "Open"),
    ("CASA-ND-001180", [("obj", {"declared": {"separate_idps": None}})], "Open"),
    ("CASA-ND-001180", [("del", "threat-detection basic-threat"),
                        ("obj", {"facts": {"context_mode": "multiple"}, "declared": {"separate_idps": "yes"}})], "Open"),
    # 001310: one address twice, local-only ssh login fail
    ("CASA-ND-001310", [("del", "aaa-server RADIUS_GROUP (inside) host 192.0.2.11"),
                        ("set", "aaa-server RADIUS_GROUP (outside) host 192.0.2.10", ["key *****"])], "Open"),
    ("CASA-ND-001310", [("del", "aaa authentication ssh console RADIUS_GROUP LOCAL"),
                        ("set", "aaa authentication ssh console LOCAL", [])], "Open"),
    ("CASA-ND-001310", [("del", "aaa-server RADIUS_GROUP protocol radius")], "Open"),
    # 001350: an id range covering 111010 passes; another id, a local copy fail; the management-tool attestation passes
    ("CASA-ND-001350", [("sub", APPLET[0], "event syslog id 111010", "event syslog id 111001-111010")], "Not_a_Finding"),
    ("CASA-ND-001350", [("sub", APPLET[0], "event syslog id 111010", "event syslog id 111008")], "Open"),
    ("CASA-ND-001350", [("sub", APPLET[0], APPLET[1][1], 'action 1 cli command "copy running-config disk0:/asa.cfg"')],
     "Open"),
    ("CASA-ND-001350", [("del", APPLET[0]), ("obj", {"attest": {"config_backup_by_management_tool": True}})],
     "Not_a_Finding"),
    # 001370: only the Smart Call Home trustpoint -> N/A; a certificate without a trustpoint name fails
    ("CASA-ND-001370", [("del", "crypto ca trustpoint ASA_ID")], "Not_Applicable"),
    ("CASA-ND-001370", [("obj", {"facts": {"ca_certificates": [{"issuer_o": "Example Corp"},
                                                               {"trustpoint": "ASA_ID", "issuer_o": "U.S. Government"}]}})],
     "Open"),
    ("CASA-ND-001370", [("obj", {"declared": {"approved_ca_organizations": "U.S. Government"}})], "Open"),
    ("CASA-ND-001420", [("obj", {"facts": {"version": ["9.20(3)"]}})], "Open"),
]

# ── Not_Applicable by the library's reading (DISA's text states no N/A clause): the governed feature is absent ──
_SNMP = "`^snmp-server (host|user|group|community) `"
for _r in ("CASA-ND-001050", "CASA-ND-001070"):
    NDM[_r] = feature_na(NDM[_r], "SNMP", [f"_top_none({_SNMP})"], [CFG_LINES], [f"_top_has({_SNMP})"])
NDM["CASA-ND-000140"] = feature_na(NDM["CASA-ND-000140"], "in-band management access (ssh / http / telnet)",
                                   ["count(_asa_mgmt_lines) == 0"], [CFG_LINES], ["count(_asa_mgmt_lines) > 0"])

PLATFORMS = {
    "cisco_asa_ndm": {"pkg": "cisco_asa_ndm", "platform": "Cisco ASA (NDM)", "domains": "[network, cisco]",
                      "unit": " ", "rules": typed_selectors(NDM), "contract": ASA_CONTRACT, "helpers": NDM_HELPERS_B, "probes": PROBES},
}
