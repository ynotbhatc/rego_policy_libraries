"""Cisco ASA VPN STIG V2R2, part C: fixture and rules VN-000010 .. VN-000360 (each against its own check text)."""
from gen_cisco import R, plus_attest, cfg, CFG_LINES, CFG_SECS

IKE = cfg("crypto ikev2 enable outside",
          ("crypto ikev2 policy 1", ["encryption aes-256", "integrity sha384", "group 24", "prf sha384",
                                     "lifetime seconds 86400"]),
          ("crypto ikev2 policy 2", ["encryption aes-gcm-256", "integrity null", "group 19", "prf sha384",
                                     "lifetime seconds 86400"]),
          ("crypto ipsec ikev2 ipsec-proposal IPSEC_TRANS", ["protocol esp encryption aes-256",
                                                             "protocol esp integrity sha-384"]),
          "crypto map IPSEC_MAP 10 match address SITE1_SITE2", "crypto map IPSEC_MAP 10 set pfs group20",
          "crypto map IPSEC_MAP 10 set peer 203.0.113.1", "crypto map IPSEC_MAP 10 set ikev2 ipsec-proposal IPSEC_TRANS",
          "crypto map IPSEC_MAP 10 set security-association lifetime seconds 3600", "crypto map IPSEC_MAP interface outside",
          "access-list SITE1_SITE2 extended permit ip 192.0.2.0 255.255.255.0 198.51.100.0 255.255.255.0",
          "tunnel-group 203.0.113.1 type ipsec-l2l",
          ("tunnel-group 203.0.113.1 ipsec-attributes", ["ikev2 remote-authentication pre-shared-key *****",
                                                         "ikev2 local-authentication pre-shared-key *****"]))
CLASSES = ["vpn", "vpnc", "vpnfo", "webfo", "webvpn", "svc"]
LOG = cfg("logging enable", "logging timestamp", "logging queue 8192", "logging host inside 192.0.2.50 6/1514",
          "logging permit-hostdown", "logging trap critical", *[f"logging class {c} trap notifications" for c in CLASSES])
PKI = cfg(("crypto ca trustpoint CA_X", ["enrollment terminal", "validation-usage ipsec-client ssl-client",
                                         "revocation-check ocsp"]))
PKI_OBJ = {"facts": {"ca_certificates": [{"trustpoint": "CA_X", "issuer_cn": "DoD Root CA 6",
                                          "issuer_o": "U.S. Government", "issuer_ou": "PKI"}]},
           "declared": {"approved_ca_organizations": ["U.S. Government"]}}
PKI_NA = dict(na=["_cfg_lines", "count(_asa_trustpoints) == 0"], na_ev=[CFG_LINES],
              na_case=[("del", "crypto ca trustpoint CA_X")],
              na_expect="PKI certificates are not implemented (no crypto ca trustpoint other than Cisco's default "
                        "_SmartCallHome_ServerCA)")


def classes(cs, what):
    return R([[f"_asa_classes_ok({cs!r})".replace("'", '"')]], [CFG_LINES], LOG,
             [("del", "logging class svc trap notifications"), ("set", "logging class svc trap errors", [])],
             f"logging enable and logging class {' / '.join(cs)} trap at notifications or a lesser severity (or logging "
             f"trap naming a defined logging list): VPN events are logged with {what}")


def p1(v2, v1):
    """every enabled-version IKE policy passes: v2 / v1 are Rego bodies over k (v1 None: an IKEv1 policy fails)"""
    body = ["_asa_p1_count > 0", "every k in _asa_v2_pols {"] + ["\t" + l for l in v2] + ["}"]
    return body + (["every k in _asa_v1_pols {"] + ["\t" + l for l in v1] + ["}"] if v1 else ["count(_asa_v1_pols) == 0"])


P1E = "crypto ikev2 policy 1"
V2_FIPS_ENC = '_all_in(_v2_enc(k), {"aes", "aes-192", "aes-256", "aes-gcm", "aes-gcm-192", "aes-gcm-256"})'
V1_FIPS_ENC = '_all_in(_v1_enc(k), {"aes", "aes-192", "aes-256"})'
CNSA = ["some k in _asa_v2_pols", '_all_in(_v2_enc(k), {"aes-256", "aes-gcm-256"})',
        '_int_ok(_v2_int(k), _v2_enc(k), {"sha384", "sha512"})', '_all_in(_asa_attr(k, "group"), {"19", "20", "21"})',
        '_all_in(_asa_attr(k, "prf"), {"sha384", "sha512"})',
        "some e in _asa_map_entries", "ps := _asa_entry_props(e)", "count(ps) > 0", "every p in ps {",
        '\t_all_in(_prop_enc(p), {"aes-256", "aes-gcm-256"})', "}"]

VN = {
    "CASA-VN-000010": classes(CLASSES, "their event type"),
    "CASA-VN-000020": R([["_top_has(`^logging enable$`)", "_top_has(`^logging timestamp$`)"]], [CFG_LINES], LOG,
                        [("del", "logging timestamp")], "logging enable and logging timestamp"),
    "CASA-VN-000080": R([["_top_has(`^logging enable$`)", "_asa_queue_ok(_asa_top_num(`^logging queue ([0-9]+)$`))",
                          "_asa_hostdown_ok"]], [CFG_LINES], LOG, [("del", "logging queue 8192"), ("set", "logging queue 512", [])],
                        "logging enable, logging queue above the default 512 (0 = platform maximum), and logging "
                        "permit-hostdown when a logging host uses TCP"),
    "CASA-VN-000090": R([["_top_has(`^logging enable$`)", "_asa_trap_includes(2)", "count(_asa_log_hosts) >= 1"]],
                        [CFG_LINES], LOG, [("del", "logging trap critical"), ("set", "logging trap alerts", [])],
                        "logging enable, logging trap at critical or a lesser severity (or a logging list), and a logging host"),
    "CASA-VN-000120": R([["certs := input.facts.ca_certificates", "is_array(certs)", "count(certs) > 0",
                          'orgs := _decl("approved_ca_organizations")', "tps := _asa_trustpoints",
                          "every tp in tps {", "\tsome c in certs", "\tc.trustpoint == tp", "}",
                          "every c in certs {", "\t_asa_cert_ok(c, tps, orgs)", "}"]],
                        [CFG_LINES, ("facts", "ca_certificates"), ("declared", "approved_ca_organizations")], PKI,
                        [("obj", {"facts": {"ca_certificates": [{"trustpoint": "CA_X", "issuer_cn": "Example Root",
                                                                 "issuer_o": "Example Corp", "issuer_ou": "PKI"}]}})],
                        "every CA trustpoint (Cisco's default _SmartCallHome_ServerCA excepted) has certificates whose "
                        "issuer O is a declared DoD / DoD-approved CA organization", obj=PKI_OBJ, **PKI_NA),
    "CASA-VN-000130": R([["tps := _asa_trustpoints", "every tp in tps {",
                          '\t_kid_has(concat(" ", ["crypto ca trustpoint", tp]), `^revocation-check (crl|ocsp)( (crl|ocsp))?$`)', "}"]],
                        [CFG_LINES, CFG_SECS], PKI, [("sub", "crypto ca trustpoint CA_X", "revocation-check ocsp", "revocation-check none")],
                        "every CA trustpoint checks revocation: revocation-check crl / ocsp (no 'none' fallback, which "
                        "accepts a certificate whose status cannot be read)", **PKI_NA),
    "CASA-VN-000150": R([["_asa_p1_count > 0", "_asa_p2_defined"]], [CFG_LINES, CFG_SECS], IKE,
                        [("del", "crypto ikev2 enable outside")],
                        "IKE (v2 or v1) enabled on an interface with a phase 1 policy, and every crypto map entry sets an "
                        "IKEv2 IPsec proposal or IKEv1 transform set (phase 2) that is defined"),
    "CASA-VN-000160": R([["count(_asa_v2_pols) > 0", "not _asa_v1_on", "every e in _asa_map_entries {",
                          "\tcount(_asa_entry_tsets(e)) == 0", "\tcount(_asa_entry_props(e)) > 0", "}",
                          "_asa_p2_defined"]], [CFG_LINES, CFG_SECS], IKE,
                        [("set", "crypto ikev1 enable outside", [])],
                        "IKEv2 only: IKEv2 enabled with a policy, no crypto ikev1 enable, and every crypto map entry sets "
                        "only IKEv2 IPsec proposals"),
    "CASA-VN-000170": R([p1([V2_FIPS_ENC], [V1_FIPS_ENC])], [CFG_LINES, CFG_SECS], IKE,
                        [("sub", P1E, "encryption aes-256", "encryption aes-256 3des")],
                        "every IKE phase 1 policy in use encrypts only with AES (aes, aes-192, aes-256, AES-GCM); 3des / "
                        "des fail; IKEv1 policies are read when IKEv1 is enabled"),
    "CASA-VN-000180": R([["es := _asa_map_entries", "count(es) > 0", "every e in es {",
                          '\t_asa_entry_list(e, "set pfs")', "}"]], [CFG_LINES], IKE,
                        [("del", "crypto map IPSEC_MAP 10 set pfs group20")],
                        "every crypto map / dynamic-map entry sets pfs"),
    "CASA-VN-000190": R([p1(['_int_ok(_v2_int(k), _v2_enc(k), {"sha", "sha256", "sha384", "sha512"})'],
                            ['_all_in(_asa_attr(k, "hash"), {"sha"})']) + ['_asa_p2_entries_ok("fips")']],
                        [CFG_LINES, CFG_SECS], IKE, [("sub", P1E, "integrity sha384", "integrity md5")],
                        "every IKE phase 1 policy's integrity / hash is SHA (md5 fails; null only with AES-GCM), and every "
                        "IPsec proposal / transform set a crypto map uses has FIPS encryption and SHA integrity"),
    "CASA-VN-000200": R([['_asa_p2_entries_ok("fips")']], [CFG_LINES, CFG_SECS], IKE,
                        [("sub", "crypto ipsec ikev2 ipsec-proposal IPSEC_TRANS", "protocol esp encryption aes-256",
                          "protocol esp encryption aes-256 3des")],
                        "every IPsec proposal / transform set a crypto map uses encrypts only with AES / AES-GCM"),
    "CASA-VN-000210": R([p1(['_nums_ge(_asa_attr(k, "group"), 16)'], ['_nums_ge(_asa_attr(k, "group"), 16)'])],
                        [CFG_LINES, CFG_SECS], IKE, [("sub", P1E, "group 24", "group 24 14")],
                        "every DH group of every IKE phase 1 policy in use is 16 or greater"),
    "CASA-VN-000230": R([p1(['_int_ok(_v2_int(k), _v2_enc(k), {"sha384", "sha512"})',
                             '_int_or_prf_384(k)'], None)], [CFG_LINES, CFG_SECS], IKE,
                        [("sub", P1E, "integrity sha384", "integrity sha256")],
                        "every IKEv2 phase 1 policy in use has integrity sha384 / sha512 (or null with AES-GCM and prf "
                        "sha384 / sha512); an IKEv1 policy in use fails (its hash is SHA-1)"),
    "CASA-VN-000240": R([['_asa_p2_entries_ok("sha2")']], [CFG_LINES, CFG_SECS], IKE,
                        [("sub", "crypto ipsec ikev2 ipsec-proposal IPSEC_TRANS", "protocol esp integrity sha-384",
                          "protocol esp integrity sha-384 sha-1")],
                        "every IPsec proposal / transform set a crypto map uses has SHA-2 integrity only (sha-256 / 384 / "
                        "512; null only with AES-GCM)"),
    "CASA-VN-000300": plus_attest(
        R([["es := _asa_map_entries", "count(es) > 0", "every e in es {", '\tacl := _asa_entry_list(e, "match address")[0]',
            "\tents := _asa_acl(acl)", "\tcount(ents) > 0", "\tnot _asa_unrestricted(_asa_aces(ents))", "}"]],
          [CFG_LINES], IKE,
          [("del", "access-list SITE1_SITE2 extended permit ip 192.0.2.0 255.255.255.0 198.51.100.0 255.255.255.0"),
           ("set", "access-list SITE1_SITE2 extended permit ip any any", [])],
          "every crypto map entry matches an existing ACL that does not permit ip any any (or all tcp / udp)"),
        "tunnel_acl_flow_policy_reviewed", "the crypto map ACLs carry only what the flow control policies allow"),
    "CASA-VN-000310": R([["every tg in _asa_l2l_tgs {", "\t_asa_peer_auth(tg)", "}"]], [CFG_LINES, CFG_SECS], IKE,
                        [("delc", "tunnel-group 203.0.113.1 ipsec-attributes", "ikev2 local-authentication pre-shared-key *****")],
                        "every ipsec-l2l tunnel group authenticates its peer: IKEv2 remote and local authentication by "
                        "pre-shared key or certificate, or IKEv1 pre-shared-key / trust-point"),
    "CASA-VN-000340": R([CNSA], [CFG_LINES, CFG_SECS], IKE, [("sub", "crypto ikev2 policy 2", "group 19", "group 24")],
                        "an IKEv2 policy with aes-256 / aes-gcm-256, integrity null (GCM) or sha384+, group 19 / 20 / 21 "
                        "and prf sha384+, and a crypto map entry whose IPsec proposals encrypt with AES-256 only",
                        obj={"declared": {"transports_classified": True}},
                        na=["input.declared.transports_classified == false"], na_ev=[("declared", "transports_classified")],
                        na_case=[("obj", {"declared": {"transports_classified": False}})],
                        na_expect="the gateway does not transport classified traffic (input.declared.transports_classified)"),
    "CASA-VN-000350": R([["es := _asa_map_entries", "count(es) > 0", "every e in es {", "\tn := _asa_sa_life(e)",
                          "\tn >= 1", "\tn <= 28800", "}"]], [CFG_LINES], IKE,
                        [("del", "crypto map IPSEC_MAP 10 set security-association lifetime seconds 3600"),
                         ("set", "crypto map IPSEC_MAP 10 set security-association lifetime seconds 86400", [])],
                        "every crypto map entry's IPsec SA lifetime (its own, else the global crypto ipsec "
                        "security-association lifetime seconds) is 1 to 28800 seconds"),
    "CASA-VN-000360": R([p1(["n := _num(_asa_attr(k, \"lifetime seconds\")[0])", "n >= 1", "n <= 86400"],
                            ["n := _num(_asa_attr(k, \"lifetime\")[0])", "n >= 1", "n <= 86400"])],
                        [CFG_LINES, CFG_SECS], IKE, [("sub", P1E, "lifetime seconds 86400", "lifetime seconds 172800")],
                        "every IKE phase 1 policy in use sets lifetime seconds 1 to 86400 (24 hours)"),
}
