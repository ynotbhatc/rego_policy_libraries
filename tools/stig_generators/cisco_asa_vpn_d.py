"""Cisco ASA VPN STIG V2R2, part D: rules VN-000390 .. VN-000760 and helpers they and part C need."""
import re
from gen_cisco import R, cfg, CFG_LINES, CFG_SECS, esc
from cisco_asa_rules import ALL_LINES
from cisco_asa_vpn_b import VPN_HELPERS_B
from cisco_asa_vpn_c import VN, IKE, LOG, PKI, CNSA, p1, classes
from cisco_nxos_rules import DOD_BANNER

SHORT_BANNER = "I've read & consent to terms in IS user agreem't."
BANNERS = [re.sub(r"\s+", "", t) for t in (DOD_BANNER, SHORT_BANNER)]

VPN_HELPERS_D = VPN_HELPERS_B + r'''
_asa_hostdown_ok if _top_has(`^logging permit-hostdown$`)

_asa_hostdown_ok if _top_none(`^logging host \S+ \S+ (6|tcp)/`)

_int_or_prf_384(k) if _v2_int(k) != ["null"]

_int_or_prf_384(k) if {
	_v2_int(k) == ["null"]
	_all_in(_asa_attr(k, "prf"), {"sha384", "sha512"})
}

_asa_peer_auth(tg) if {
	_tg_has(tg, "ipsec-attributes", `^ikev2 remote-authentication (pre-shared-key|certificate)(\s|$)`)
	_tg_has(tg, "ipsec-attributes", `^ikev2 local-authentication (pre-shared-key|certificate)(\s|$)`)
}

_asa_peer_auth(tg) if _tg_has(tg, "ipsec-attributes", `^ikev1 (pre-shared-key|trust-point) \S+`)

_asa_sa_life(e) := n if {
	n := _num(_asa_entry_list(e, "set security-association lifetime seconds")[0])
} else := _asa_top_num(`^crypto ipsec security-association lifetime seconds ([0-9]+)$`)

# every map entry references a defined IKEv2 proposal (IKEv2 enabled) or IKEv1 transform set (IKEv1 enabled)
_asa_p2_defined if {
	es := _asa_map_entries
	count(es) > 0
	every e in es {
		count(_asa_entry_props(e)) + count(_asa_entry_tsets(e)) > 0
		every p in _asa_entry_props(e) {
			_asa_v2_on
			_prop_enc(p)
		}
		every t in _asa_entry_tsets(e) {
			_asa_v1_on
			_tset_words(t)
		}
	}
}

# every IPsec proposal and transform set defined encrypts with AES-256
_asa_all_p2_aes256 if {
	count(_all_props) + count(_all_tsets) > 0
	every p in _all_props {
		_prop_ok(p, "aes256")
	}
	every t in _all_tsets {
		_tset_ok(t, "aes256")
	}
}

# RA authentication server separate from the administrative one
_ra_auth_sep(tg) if {
	g := _tg_val(tg, "general-attributes", `^authentication-server-group (\S+)$`)
	hs := _asa_group_hosts(g)
	count(hs) > 0
	count(hs & _asa_admin_hosts) == 0
}

_ra_auth_sep(tg) if {
	not _tg_val(tg, "general-attributes", `^authentication-server-group (\S+)$`)
	_tg_has(tg, "webvpn-attributes", `^authentication certificate$`)
}

_ra_ldaps_authz(tg) if {
	_asa_ldaps_group(_tg_val(tg, "general-attributes", `^authorization-server-group (\S+)$`))
	_tg_has(tg, "general-attributes", `^authorization-required$`)
}

# ssl server-version / cipher from show running-config all
_asa_tls12 if {
	w := _words(_all_val(`^(ssl server-version .+)$`))
	w[2] in {"tlsv1.2", "tlsv1.3"}
	every x in array.slice(w, 3, count(w)) {
		x in {"dtlsv1.2"}
	}
}

# the trustpoint validates TLS: validation-usage includes ssl-client (no line = the default ipsec-client ssl-client)
_tp_ssl(tp) if {
	k := concat(" ", ["crypto ca trustpoint", tp])
	_kid_has(k, `^validation-usage .*\bssl-client\b`)
}

_tp_ssl(tp) if {
	k := concat(" ", ["crypto ca trustpoint", tp])
	count(_kids_matching(k, `^validation-usage `)) == 0
}
'''

RA = cfg("tunnel-group ANY_CONNECT type remote-access",
         ("tunnel-group ANY_CONNECT general-attributes",
          ["authentication-server-group RA_LDAP", "authorization-server-group RA_LDAP", "default-group-policy GP_ANYCONNECT",
           "authorization-required", "username-from-certificate use-entire-name"]),
         ("tunnel-group ANY_CONNECT webvpn-attributes", ["authentication certificate"]),
         "aaa-server RA_LDAP protocol ldap", ("aaa-server RA_LDAP (inside) host 192.0.2.40", ["ldap-over-ssl enable"]),
         "aaa-server RADIUS_GROUP protocol radius", ("aaa-server RADIUS_GROUP (inside) host 192.0.2.10", ["key *****"]),
         "aaa authentication ssh console RADIUS_GROUP LOCAL", "group-policy GP_ANYCONNECT internal",
         ("group-policy GP_ANYCONNECT attributes", [f"banner value {SHORT_BANNER}", "split-tunnel-policy tunnelall"]))
GA = "tunnel-group ANY_CONNECT general-attributes"
WA = "tunnel-group ANY_CONNECT webvpn-attributes"
CA_VPN = ["hostname example", "ssl server-version tlsv1.2 dtlsv1.2", "ssl cipher tlsv1.2 fips"]
CA_OBJ = {"config_all": {"lines": CA_VPN}}
EVERY_RA = ["every tg in _asa_ra_tgs {"]
CERT = R([EVERY_RA + ["\t_tg_cert_auth(tg)", "}"]], [CFG_LINES, CFG_SECS], RA, [("sub", WA, "authentication certificate",
                                                                                  "authentication aaa")],
         "every remote-access tunnel group (DefaultWEBVPNGroup counts when WebVPN is enabled) has webvpn-attributes "
         "authentication certificate (alone or with aaa)")

VN.update({
    "CASA-VN-000390": R([EVERY_RA + ["\t_ra_auth_sep(tg)", "}"]], [CFG_LINES, CFG_SECS], RA,
                        [("sub", GA, "authentication-server-group RA_LDAP", "authentication-server-group RADIUS_GROUP")],
                        "every remote-access tunnel group authenticates against a server group none of whose hosts serves "
                        "administrative login (aaa authentication ... console), or by certificate only"),
    "CASA-VN-000400": R([EVERY_RA + ["\t_ra_ldaps_authz(tg)", "}"]], [CFG_LINES, CFG_SECS], RA,
                        [("delc", "aaa-server RA_LDAP (inside) host 192.0.2.40", "ldap-over-ssl enable")],
                        "every remote-access tunnel group has authorization-server-group <G> and authorization-required, "
                        "G is protocol ldap and every G host has ldap-over-ssl enable"),
    "CASA-VN-000410": CERT,
    "CASA-VN-000440": dict(CERT),
    "CASA-VN-000450": R([EVERY_RA + ['\t_tg_val(tg, "general-attributes", `^authorization-server-group (\\S+)$`)',
                                     '\t_tg_has(tg, "general-attributes", `^authorization-required$`)',
                                     '\t_tg_has(tg, "general-attributes", `^username-from-certificate (use-entire-name|UPN)(\\s|$)`)', "}"]],
                        [CFG_LINES, CFG_SECS], RA, [("delc", GA, "username-from-certificate use-entire-name")],
                        "every remote-access tunnel group maps the certificate's DN (use-entire-name) or UPN to the "
                        "authorization server (authorization-server-group, authorization-required)"),
    "CASA-VN-000460": R([EVERY_RA + [f"\t{b}" for b in [f"_banner_ok(tg)"]] + ["}"]], [CFG_LINES, CFG_SECS], RA,
                        [("sub", "group-policy GP_ANYCONNECT attributes", f"banner value {SHORT_BANNER}", "banner value Welcome")],
                        "every remote-access tunnel group's effective group policy (inheriting from DfltGrpPolicy) shows "
                        "banner value with the DoD Notice and Consent Banner (full text, or DISA's short form)"),
    "CASA-VN-000500": classes(["vpn", "vpnc", "vpnfo", "webfo", "webvpn", "svc"], "the identity of the user"),
    "CASA-VN-000510": classes(["vpn", "vpnc", "vpnfo", "webfo", "webvpn", "svc"], "where events occurred"),
    "CASA-VN-000520": classes(["vpn", "vpnc", "vpnfo", "webfo", "webvpn", "svc"], "the source of events"),
    "CASA-VN-000530": classes(["vpn", "vpnc", "vpnfo", "webfo", "webvpn", "svc"], "the outcome of events"),
    "CASA-VN-000550": R([["_asa_tls12"]], [ALL_LINES], {}, [("obj", {"config_all": {"lines": [CA_VPN[0], "ssl server-version tlsv1 dtlsv1",
                                                                                           CA_VPN[2]]}})],
                        "ssl server-version tlsv1.2 (or tlsv1.3) with only dtlsv1.2 (show running-config all)", obj=CA_OBJ),
    "CASA-VN-000560": R([["_asa_tls12", '_all_val(`^ssl cipher (tlsv1.2 \\S+)$`) in {"tlsv1.2 fips", "tlsv1.2 high"}']],
                        [ALL_LINES], {}, [("obj", {"config_all": {"lines": [CA_VPN[0], CA_VPN[1], "ssl cipher tlsv1.2 medium"]}})],
                        "TLS 1.2 or higher and ssl cipher tlsv1.2 fips (or high, AES-256 only) (show running-config all)",
                        obj=CA_OBJ),
    "CASA-VN-000610": R([["_top_has(`^fips enable$`)"]], [CFG_LINES], cfg("fips enable"), [("del", "fips enable")],
                        "fips enable"),
    "CASA-VN-000630": R([p1(['_int_ok(_v2_int(k), _v2_enc(k), {"sha384", "sha512"})', "_int_or_prf_384(k)"], None)
                         + ['_asa_p2_entries_ok("sha384")']], [CFG_LINES, CFG_SECS], IKE,
                        [("sub", "crypto ipsec ikev2 ipsec-proposal IPSEC_TRANS", "protocol esp integrity sha-384",
                          "protocol esp integrity sha-256")],
                        "IKE phase 1 integrity sha384 / sha512 (IKEv1 fails) and every IPsec proposal / transform set a "
                        "crypto map uses has sha-384 / sha-512 integrity (null only with AES-GCM)"),
    "CASA-VN-000640": R([p1(['_all_in(_v2_enc(k), {"aes-256", "aes-gcm-256"})'], ['_all_in(_v1_enc(k), {"aes-256"})'])],
                        [CFG_LINES, CFG_SECS], IKE, [("sub", "crypto ikev2 policy 1", "encryption aes-256", "encryption aes-192")],
                        "every IKE phase 1 policy in use encrypts only with aes-256 / aes-gcm-256 (the title and the "
                        "check's sentence name phase 1; DISA's example shows the phase 2 proposal)"),
    "CASA-VN-000650": R([["_asa_all_p2_aes256"]], [CFG_LINES, CFG_SECS], IKE,
                        [("set", "crypto ipsec ikev2 ipsec-proposal OLD_TRANS", ["protocol esp encryption aes",
                                                                                "protocol esp integrity sha-256"])],
                        "every defined IPsec proposal and transform set encrypts only with AES-256 / AES-GCM-256"),
    "CASA-VN-000660": dict(CERT),
    "CASA-VN-000700": R([['allowed := _decl("authorized_split_exclude_domains")'] + EVERY_RA +
                         ['\t_tg_split(tg) == "tunnelall"', "\t_tg_excludes_ok(tg, allowed)", "}"]],
                        [CFG_LINES, CFG_SECS, ("declared", "authorized_split_exclude_domains")], RA,
                        [("sub", "group-policy GP_ANYCONNECT attributes", "split-tunnel-policy tunnelall",
                          "split-tunnel-policy tunnelspecified")],
                        "every remote-access tunnel group's effective split-tunnel-policy is tunnelall (the DfltGrpPolicy "
                        "default when no policy sets it), and every dynamic-split-exclude domain is declared authorized "
                        "(input.declared.authorized_split_exclude_domains)",
                        obj={"declared": {"authorized_split_exclude_domains": []}}),
    "CASA-VN-000720": R([["count(_asa_log_hosts) >= 1", '_asa_classes_ok(["svc"])']], [CFG_LINES], LOG,
                        [("del", "logging host inside 192.0.2.50 6/1514")],
                        "a logging host and logging class svc trap at notifications or lesser (or a logging list)"),
    "CASA-VN-000730": R([["tps := _asa_trustpoints", "count(tps) > 0", "some tp in tps", "_tp_ssl(tp)"]],
                        [CFG_LINES, CFG_SECS], PKI,
                        [("sub", "crypto ca trustpoint CA_X", "validation-usage ipsec-client ssl-client",
                          "validation-usage ipsec-client")],
                        "a CA trustpoint (not Cisco's _SmartCallHome_ServerCA) whose validation-usage includes "
                        "ssl-client (the default when no validation-usage line is set)"),
    "CASA-VN-000760": R([CNSA], [CFG_LINES, CFG_SECS], IKE, [("sub", "crypto ikev2 policy 2", "prf sha384", "prf sha256")],
                        "as CASA-VN-000340 for remote access to a classified network",
                        obj={"declared": {"classified_remote_access": True}},
                        na=["input.declared.classified_remote_access == false"],
                        na_ev=[("declared", "classified_remote_access")],
                        na_case=[("obj", {"declared": {"classified_remote_access": False}})],
                        na_expect="no remote access to a classified network (input.declared.classified_remote_access)"),
})

VPN_HELPERS_D += "\n_banner_ok(tg) if " + "\n\n_banner_ok(tg) if ".join(f'_tg_banner(tg) == "{esc(b)}"' for b in BANNERS) + "\n"
