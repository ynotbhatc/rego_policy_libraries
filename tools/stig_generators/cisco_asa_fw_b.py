"""Cisco ASA Firewall STIG V2R1, part B: the rule table (every entry against its own check text)."""
from gen_cisco import R, plus_attest, cfg, CFG_LINES, CFG_SECS
from cisco_asa_fw_a import FW_HELPERS, BASE, DECL, decl, LOGCFG, MAIL, THREAT_NA, INSIDE, OUTSIDE

FW_HELPERS_B = FW_HELPERS + r'''
# IPsec to the NOC: a crypto map bound to a declared external interface whose entry matches an ACL, sets a peer that
# has an ipsec-l2l tunnel group, uses an IKEv1 transform set or an IKEv2 IPsec proposal with that IKE version enabled on
# the interface and an IKE policy defined, and whose ACL carries every declared management service
_asa_noc_tunnel if {
	exts := _decl("external_interfaces")
	svcs := _decl("noc_management_services")
	some b in _top_matching(`^crypto map \S+ interface \S+$`)
	m := _words(b)[2]
	ifn := _words(b)[4]
	ifn in exts
	some ml in _top_matching(sprintf(`^crypto map %s [0-9]+ match address \S+$`, [m]))
	seq := _words(ml)[3]
	peer := _asa_map_val(m, seq, "set peer")
	_top_has(sprintf(`^tunnel-group %s type ipsec-l2l$`, [peer]))
	_asa_map_ike(m, seq, ifn)
	aces := _asa_aces(_asa_acl(_words(ml)[6]))
	every s in svcs {
		_asa_carries(aces, s)
	}
}

_asa_map_val(m, seq, what) := _words(ls[0])[count(_words(what)) + 4] if {
	ls := _top_matching(sprintf(`^crypto map %s %s %s \S+`, [m, seq, what]))
	count(ls) == 1
}

_asa_map_ike(m, seq, ifn) if {
	t := _asa_map_val(m, seq, "set ikev1 transform-set")
	_top_has(sprintf(`^crypto ipsec ikev1 transform-set %s esp-`, [t]))
	_top_has(sprintf(`^crypto ikev1 enable %s$`, [ifn]))
	count(_sec_keys(`^crypto ikev1 policy [0-9]+$`)) > 0
}

_asa_map_ike(m, seq, ifn) if {
	p := _asa_map_val(m, seq, "set ikev2 ipsec-proposal")
	count(_sec_keys(sprintf(`^crypto ipsec ikev2 ipsec-proposal %s$`, [p]))) == 1
	_top_has(sprintf(`^crypto ikev2 enable %s( |$)`, [ifn]))
	count(_sec_keys(`^crypto ikev2 policy [0-9]+$`)) > 0
}

# "udp/161": an active permit entry of that protocol with that port as source or destination port (or no port limit)
_asa_carries(aces, s) if {
	parts := split(s, "/")
	count(parts) == 2
	n := _num(parts[1])
	some a in aces
	a.act == "permit"
	not a.opaque
	not a.inactive
	_proto_covers(a.proto, parts[0])
	_asa_sd_port(a, n)
}

_asa_sd_port(a, n) if {
	a.sport.op != "any"
	_port_covers(a.sport, n)
}

_asa_sd_port(a, n) if {
	a.dport.op != "any"
	_port_covers(a.dport, n)
}

_asa_sd_port(a, _) if {
	a.sport.op == "any"
	a.dport.op == "any"
}
'''

INT_FILTER = R([['ns := _decl("internal_interfaces")', "count(ns) > 0", "every n in ns {", "\t_asa_filtered(n)", "}"]],
               [CFG_LINES, CFG_SECS, ("declared", "internal_interfaces")], BASE,
               [("del", "access-group INSIDE_IN in interface inside")],
               "every declared internal interface (nameif) has an inbound ACL (access-group ... in interface, or "
               "the global access-group) that permits nothing unrestricted (no ip / all-port tcp or udp any any "
               "before a deny-everything entry)", obj=decl("internal_interfaces"))
EXT_FILTER = R([['ns := _decl("external_interfaces")', "count(ns) > 0", "every n in ns {", "\t_asa_filtered(n)", "}"]],
               [CFG_LINES, CFG_SECS, ("declared", "external_interfaces")], BASE,
               [("del", "access-group OUTSIDE_IN in interface outside")],
               "every declared external interface has an inbound ACL that permits nothing unrestricted",
               obj=decl("external_interfaces"))
NOC = cfg("crypto ipsec ikev1 transform-set IPSEC_TRANSFORM esp-aes-256 esp-sha-hmac",
          "crypto map IPSEC_CRYPTO_MAP 1 match address MANAGEMENT_TRAFFIC",
          "crypto map IPSEC_CRYPTO_MAP 1 set peer 203.0.113.1",
          "crypto map IPSEC_CRYPTO_MAP 1 set ikev1 transform-set IPSEC_TRANSFORM",
          "crypto map IPSEC_CRYPTO_MAP interface outside", "crypto ikev1 enable outside",
          ("crypto ikev1 policy 10", ["authentication pre-share", "encryption aes-256", "hash sha", "group 14"]),
          "tunnel-group 203.0.113.1 type ipsec-l2l", ("tunnel-group 203.0.113.1 ipsec-attributes", ["ikev1 pre-shared-key *****"]),
          "access-list MANAGEMENT_TRAFFIC extended permit udp any eq snmp 203.0.113.0 255.255.255.0",
          "access-list MANAGEMENT_TRAFFIC extended permit udp any 203.0.113.0 255.255.255.0 eq snmptrap",
          "access-list MANAGEMENT_TRAFFIC extended permit udp any 203.0.113.0 255.255.255.0 eq syslog",
          "access-list MANAGEMENT_TRAFFIC extended permit tcp any eq ssh 203.0.113.0 255.255.255.0")
VPN = cfg("access-list RESTRICT_VPN extended permit tcp 203.0.113.0 255.255.255.0 host 192.0.2.12 eq https",
          "access-list RESTRICT_VPN extended deny ip any any log",
          ("group-policy DfltGrpPolicy attributes", ["vpn-filter value RESTRICT_VPN"]),
          "group-policy VPN_POLICY internal", ("group-policy VPN_POLICY attributes", ["vpn-filter value RESTRICT_VPN"]),
          "tunnel-group RA_VPN type remote-access",
          ("tunnel-group RA_VPN general-attributes", ["default-group-policy VPN_POLICY"]))
GLOBAL_PM = cfg("service-policy global_policy global", ("policy-map global_policy", ["class inspection_default"]),
                ("policy-map global_policy > class inspection_default", ["inspect dns", "inspect ftp", "inspect ipv6 IPV6_MAP"]),
                ("policy-map type inspect ipv6 IPV6_MAP", ["parameters"]),
                ("policy-map type inspect ipv6 IPV6_MAP > parameters", ["match header hop-by-hop", "drop log"]))
SVC = R([[r"_top_none(`^telnet ([0-9.]+ [0-9.]+|[0-9A-Fa-f:]+/[0-9]+) \S+$`)", 'req := _decl("required_services")',
          "every s in _asa_services {", "\ts in req", "}"]],
        [CFG_LINES, CFG_SECS, ("declared", "required_services")], cfg("http server enable"),
        [("set", "telnet 192.0.2.2 255.255.255.255 inside", [])],
        "no telnet access line, and every service the config enables (http server, ssh, scp server, snmp, dhcpd, "
        "dhcprelay, webvpn, rest-api) is one operations requires (input.declared.required_services)",
        obj={"declared": {"required_services": ["ssh", "http", "snmp"]}})

FW = {
    "CASA-FW-000010": plus_attest(INT_FILTER, "outbound_acl_ppsm_reviewed",
                                  "the internal interfaces' inbound ACLs permit only authorized outbound ports and services"),
    "CASA-FW-000020": R([[r"_top_none(`^asp rule-engine transactional-commit\s.*\baccess-group\b`)"]], [CFG_LINES], {},
                        [("set", "asp rule-engine transactional-commit access-group", [])],
                        "asp rule-engine transactional-commit access-group is not configured"),
    "CASA-FW-000030": plus_attest(
        R([["every tg in _asa_vpn_tgs {", "\t_asa_vpn_filtered(tg)", "}"]], [CFG_LINES, CFG_SECS], VPN,
          [("delc", "group-policy VPN_POLICY attributes", "vpn-filter value RESTRICT_VPN"),
           ("addc", "group-policy VPN_POLICY attributes", "vpn-filter none")],
          "every tunnel group's (typed, and the default RA groups when present or WebVPN is enabled) effective group policy (default-group-policy, else DfltGrpPolicy; unset attributes "
          "inherited from DfltGrpPolicy) has vpn-filter value <ACL> naming an existing ACL with no unrestricted permit"),
        "vpn_filter_rules_reviewed", "the vpn-filter ACLs implement the organization-defined filtering rules"),
    "CASA-FW-000040": R([["_asa_denies_logged", "_top_has(`^logging enable$`)"]], [CFG_LINES], cfg(BASE, "logging enable"),
                        [("del", "access-list INSIDE_IN extended deny ip any any log"),
                         ("set", "access-list INSIDE_IN extended deny ip any any", [])],
                        "every access-list deny entry carries log (not log disable), and logging enable"),
    "CASA-FW-000050": R([["_top_has(`^logging enable$`)", "_top_has(`^logging timestamp$`)"]], [CFG_LINES], LOGCFG,
                        [("del", "logging timestamp")], "logging enable and logging timestamp"),
    "CASA-FW-000090": R([["_top_has(`^logging enable$`)", "_asa_level(_asa_top_val(`^logging buffered (\\S+)$`)) >= 0",
                          "n := _asa_top_num(`^logging queue ([0-9]+)$`)", "_asa_queue_ok(n)"]], [CFG_LINES], LOGCFG,
                        [("del", "logging queue 8192"), ("set", "logging queue 512", [])],
                        "logging enable, logging buffered <level>, and logging queue raised above the default 512 "
                        "(0 = the platform maximum)"),
    "CASA-FW-000100": R([["hs := _top_matching(`^logging host `)", "count(hs) > 0", "every h in hs {",
                          "\t" + r"regex.match(`^logging host \S+ \S+ (6|tcp)/[0-9]+(\s|$)`, h)", "}",
                          "_top_has(`^logging permit-hostdown$`)"]], [CFG_LINES], LOGCFG,
                        [("del", "logging host inside 192.0.2.50 6/1514"), ("set", "logging host inside 192.0.2.50", [])],
                        "every logging host uses TCP (6/<port> or tcp/<port>; no protocol = UDP), and logging "
                        "permit-hostdown (DISA: must also be configured)"),
    "CASA-FW-000130": plus_attest(SVC, "unnecessary_services_reviewed",
                                  "no other unnecessary network service or function is enabled"),
    "CASA-FW-000150": R([["_top_has(`^threat-detection basic-threat$`)", "_top_none(`^no threat-detection basic-threat$`)"]],
                        [CFG_LINES], cfg("threat-detection basic-threat"), [("del", "threat-detection basic-threat")],
                        "threat-detection basic-threat", **THREAT_NA),
    "CASA-FW-000170": plus_attest(EXT_FILTER, "inbound_acl_ppsm_cal_reviewed",
                                  "the external interfaces' inbound ACLs permit only what the PPSM CAL approves"),
    "CASA-FW-000200": R([["_top_has(`^logging enable$`)", "_asa_trap_includes(4)", "count(_asa_log_hosts) >= 1"]],
                        [CFG_LINES], LOGCFG, [("del", "logging trap notifications"), ("set", "logging trap errors", [])],
                        "logging enable, logging trap at warnings (denied-traffic messages are severity 4) or a lesser "
                        "severity, or a logging list, and a logging host"),
    "CASA-FW-000210": R([["_asa_mail_ok(3)", "count(_asa_log_hosts) >= 1"]], [CFG_LINES], MAIL,
                        [("del", "logging mail warnings"), ("set", "logging mail critical", [])],
                        "logging mail at errors (3) or a lesser severity, logging from-address, a logging "
                        "recipient-address whose level (default errors) includes errors, an smtp-server, and a logging host"),
    "CASA-FW-000220": R([[r"_top_has(`^threat-detection scanning-threat shun( duration [0-9]+)?$`)"]], [CFG_LINES],
                        cfg("threat-detection scanning-threat shun"), [("del", "threat-detection scanning-threat shun"),
                                                                       ("set", "threat-detection scanning-threat", [])],
                        "threat-detection scanning-threat shun (shun required by DISA)", **THREAT_NA),
    "CASA-FW-000230": EXT_FILTER,
    "CASA-FW-000240": plus_attest(INT_FILTER, "outbound_acl_ppsm_reviewed",
                                  "the internal interfaces' inbound ACLs permit only authorized outbound ports and services"),
    "CASA-FW-000250": R([['ns := _decl("internal_interfaces")', "count(ns) > 0",
                          'pa := _decl("perimeter_device_addresses")',
                          'ex := {concat(" ", ["host", a]) | some a in pa}', "every n in ns {", "\t_asa_blocks_mgmt(n, ex)", "}"]],
                        [CFG_LINES, CFG_SECS, ("declared", "internal_interfaces"), ("declared", "perimeter_device_addresses")],
                        BASE, [("del", "access-list INSIDE_IN extended deny tcp any any eq 22 log"),
                               ("del", "access-list INSIDE_IN extended deny ip any any log"),
                               ("set", "access-list INSIDE_IN extended permit ip any any", [])],
                        "on every internal interface the inbound ACL denies, by first match, snmp, snmptrap, ntp, syslog, "
                        "ssh (22) and tacacs for every source and destination; permits before the deny only to a "
                        "declared perimeter device (host <addr>, input.declared.perimeter_device_addresses)",
                        obj=decl("internal_interfaces", "perimeter_device_addresses")),
    "CASA-FW-000260": R([["_asa_noc_tunnel"]], [CFG_LINES, CFG_SECS, ("declared", "external_interfaces"),
                                                  ("declared", "noc_management_services")], NOC,
                        [("del", "access-list MANAGEMENT_TRAFFIC extended permit tcp any eq ssh 203.0.113.0 255.255.255.0")],
                        "a crypto map bound to a declared external interface, matching an ACL that permits every declared "
                        "NOC management service (proto/port), with a peer that has an ipsec-l2l tunnel group, an IKEv1 "
                        "transform set or IKEv2 IPsec proposal, IKE enabled on the interface and an IKE policy",
                        obj=decl("external_interfaces", "noc_management_services")),
    "CASA-FW-000270": R([["_asa_inspects"]], [CFG_LINES, CFG_SECS], GLOBAL_PM, [("del", "service-policy global_policy global")],
                        "service-policy <policy-map> global, whose policy-map has a class with inspect commands"),
    "CASA-FW-000280": R([["_asa_ipv6_inspect_ok"]], [CFG_LINES, CFG_SECS], GLOBAL_PM,
                        [("addc", "policy-map type inspect ipv6 IPV6_MAP > parameters", "no verify-header order")],
                        "inspect ipv6 in a class of the global policy-map; a named map has parameters without "
                        "no verify-header order / type",
                        na=["_cfg_lines", "_secs", "not _asa_ipv6_on"], na_ev=[CFG_LINES, CFG_SECS],
                        na_case=[("delc", INSIDE, "ipv6 address 2001:db8::1/64")],
                        na_expect="IPv6 is not enabled on any interface"),
    "CASA-FW-000290": R([['ns := _decl("internal_interfaces")', "count(ns) > 0", "every n in ns {", "\t_asa_antispoof(n)", "}"]],
                        [CFG_LINES, ("declared", "internal_interfaces")], cfg("ip verify reverse-path interface inside"),
                        [("del", "ip verify reverse-path interface inside")],
                        "on every internal interface: ip verify reverse-path interface <nameif>, or an inbound ACL whose "
                        "every permit names a source (not any) with input.attest.egress_acl_sources_legitimate",
                        obj={**decl("internal_interfaces"), "attest": {"egress_acl_sources_legitimate": False}}),
    "CASA-FW-000300": R([["_top_has(`^threat-detection basic-threat$`)", "_top_has(`^threat-detection scanning-threat(\\s|$)`)",
                          "_asa_mail_ok(4)"],
                         ["_top_has(`^threat-detection basic-threat$`)", "_top_has(`^threat-detection scanning-threat(\\s|$)`)",
                          "_asa_snmp_alert", "input.attest.snmp_trap_siem_monitored == true"]],
                        [CFG_LINES], cfg("threat-detection basic-threat", "threat-detection scanning-threat shun", *MAIL),
                        [("del", "logging recipient-address fwadmin@example.com level warnings"),
                         ("set", "logging recipient-address fwadmin@example.com", [])],
                        "basic and scanning threat detection, and e-mail alerts at warnings (733100 / 733101 are "
                        "severity 4): logging mail, from-address, a recipient at warnings or lesser, smtp-server; or, "
                        "DISA's alternative, syslog SNMP traps (snmp-server enable traps syslog, logging history at "
                        "warnings, a trap host) with input.attest.snmp_trap_siem_monitored", **{
                            **THREAT_NA, "obj": {**THREAT_NA["obj"], "attest": {"snmp_trap_siem_monitored": False}}}),
}

FW_HELPERS_B += r'''
_asa_queue_ok(n) if n == 0

_asa_queue_ok(n) if n > 512
'''
