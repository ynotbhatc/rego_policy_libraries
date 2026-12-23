"""Juniper SRX Services Gateway ALG (V3R3), VPN (V3R2) and IDPS (V2R1) STIG logic tables for gen_juniper.py.

Security policies are read from security.policies.policy[] (zone contexts: from-zone-name, to-zone-name,
policy[]) and security.policies.global.policy[]; screens from security.screen.ids-option[] and the
security-zone[].screen binding. Site knowledge is declared (input.declared.<key>); each module header lists its keys.
"""
import copy
from gen_juniper_lib import A, C, D, FULL, Fx, M, MA, NA_FEATURE, S, seq, spec

SRX_FW_HELPERS = r'''
# ── SRX zones, screens, policies ───────────────────────────────────────────────────────────────
_zones := _entries(["security", "zones", "security-zone"])

_zone_named(n) := z if {
	some z in _zones
	_name(z) == n
}

_screens := {_name(s) | some s in _entries(["security", "screen", "ids-option"])}

_zone_screened(n) if _str_in(_zone_named(n), ["screen"]) in _screens

_contexts := _entries(["security", "policies", "policy"])

# every security policy, with its zone context ("" for global policies)
_policies := array.concat(
	[[_str_in(c, ["from-zone-name"]), _str_in(c, ["to-zone-name"]), p] | some c in _contexts; some p in _entries_in(c, ["policy"])],
	[["", "", p] | some p in _entries(["security", "policies", "global", "policy"])],
)

_policy_logs(p) if _get(p, ["then", "log"])

_zone_has_policy(n, side) if {
	some x in _policies
	x[side] == n
}

_decl_list(k) := v if {
	v := input.declared[k]
	is_array(v)
}

_service_names_in(holder) := {_name(s) | some s in _entries_in(holder, ["host-inbound-traffic", "system-services"])}

# a security zone or one of its interfaces offers system service svc (named, or through "all")
_zone_offers(svc) if {
	some z in _zones
	some h in array.concat([z], _entries_in(z, ["interfaces"]))
	_holder_offers(h, svc)
}

_zone_service_names_all := {n |
	some z in _zones
	some holder in array.concat([z], _entries_in(z, ["interfaces"]))
	some n in _service_names_in(holder)
}
'''

POL = {"from-zone-name": "trust", "to-zone-name": "untrust", "policy": [
    {"name": "allow-web", "match": {"source-address": ["any"], "destination-address": ["any"], "application": ["junos-https"],
                                    "source-identity": ["authenticated-user"]},
     "then": {"permit": {}, "log": {"session-init": [None], "session-close": [None]}}}]}
POL_IN = {"from-zone-name": "untrust", "to-zone-name": "trust", "policy": [
    {"name": "deny-in", "match": {"source-address": ["any"], "destination-address": ["any"], "application": ["any"],
                                  "source-identity": ["any"]},
     "then": {"deny": [None], "log": {"session-init": [None]}}}]}


def srx_fw_base():
    return {"config": {
        "version": "21.2R3-S4",
        "system": {"services": {"ssh": {"protocol-version": ["v2"]}},
                   "syslog": {"file": [{"name": "traffic-log", "contents": [{"name": "any", "any": [None]}],
                                        "match": "RT_FLOW_SESSION"}]}},
        "security": {
            "log": {"mode": "event"},
            "screen": {"ids-option": [{"name": "untrust-screen", "icmp": {"ping-death": [None]},
                                       "tcp": {"syn-flood": {"alarm-threshold": 1024}, "land": [None]}}]},
            "zones": {"security-zone": [
                {"name": "trust", "screen": "untrust-screen", "interfaces": [{"name": "ge-0/0/1.0"}]},
                {"name": "untrust", "screen": "untrust-screen", "interfaces": [{"name": "ge-0/0/0.0"}]}]},
            "policies": {"policy": [copy.deepcopy(POL), copy.deepcopy(POL_IN)], "default-policy": {"default-action": "deny-all"}}},
        "applications": {"application": [{"name": "app-tcp-8443", "protocol": "tcp", "destination-port": "8443",
                                          "inactivity-timeout": 900}]},
    }, "collection_status": {"config": "ok"},
        "declared": {"user_role_firewall_used": True, "inbound_zones": ["untrust"], "outbound_zones": ["untrust"]}}


def decl(**kv):
    return lambda g: {**g, "declared": {**g.get("declared", {}), **kv}}


def noatt(key):
    return lambda g: {**g, "attest": {**g.get("attest", {}), key: False}}


def screens_all_zones():
    return M([["count(_screens) > 0", "count(_zones) > 0", "every z in _zones {\n\t\t_zone_screened(_name(z))\n\t}"]],
             "security screen ids-option must be configured and every security zone must bind an existing screen",
             [D("security.screen"), D("security.zones.security-zone.trust.screen")],
             reads="security.screen.ids-option[], security.zones.security-zone[].screen")


def zones_monitored(listkey, side, what):
    idx = 0 if side == "from" else 1
    return M([[f'count(_decl_list("{listkey}")) > 0',
               f'every n in _decl_list("{listkey}") {{\n\t\t_zone_monitored(n, {idx})\n\t}}']],
             f"every declared {what} zone must bind a screen or be the {side}-zone of a security policy",
             [seq(D("security.zones.security-zone.untrust.screen"), D("security.zones.security-zone.trust.screen"),
                  D("security.policies.policy"))],
             extra_ev=[("declared", listkey)], reads="security zones screen, security policies contexts")


def alg_rules():
    r = {
        "JUSX-AG-000019": dict(M([["input.declared.user_role_firewall_used == true", 'count(_contexts) > 0',
                                   'every c in _contexts {\n\t\tsome p in _entries_in(c, ["policy"])\n\t\t_strs_in(p, ["match", "source-identity"])\n\t}']],
                                 "with a user role firewall, every zone-pair policy context must have a policy matching source-identity",
                                 [Fx(lambda c: [p["match"].pop("source-identity") for x in c["security"]["policies"]["policy"]
                                                for p in x["policy"]])],
                                 extra_ev=[("declared", "user_role_firewall_used")],
                                 reads="security.policies.policy[].policy[].match.source-identity"),
                               na=[["input.declared.user_role_firewall_used == false"]],
                               na_expect="declared.user_role_firewall_used is false (user-based firewall policies not used)",
                               na_cases=[decl(user_role_firewall_used=False)]),
        "JUSX-AG-000036": A("firewall_log_actions_match_terms",
                            "show firewall log shows the configured term action (A/D) for denied or restricted traffic"),
        "JUSX-AG-000037": A("firewall_log_records_zone_access_denials",
                            "show firewall log records unsuccessful attempts to access security zones with the matching action"),
        "JUSX-AG-000057": A("traffic_logs_reach_syslog_server", "the syslog server files show the SRX traffic logs arriving"),
        "JUSX-AG-000063": M([["_rt_flow_file"]],
                            "a local syslog file must capture RT_FLOW_SESSION events (match/match-strings RT_FLOW_SESSION, or facility any "
                            "at info with security log mode event)",
                            [D("system.syslog.file"),
                             S("system.syslog.file", [{"name": "traffic-log", "contents": [{"name": "any", "any": [None]}], "match": "UI_COMMIT"}])],
                            reads="system.syslog.file[].match/match-strings/contents, security.log.mode"),
        "JUSX-AG-000083": A("services_match_documented_role", "show system license lists only services that are part of the documented role"),
        "JUSX-AG-000084": M([["_zone_holders_typed(_zones)", 'not _zone_offers("ntp")']],
                            "no security zone or zone interface may list ntp in host-inbound-traffic system-services",
                            [S("security.zones.security-zone.trust.host-inbound-traffic", {"system-services": [{"name": "ntp"}]}),
                             S("security.zones.security-zone.trust.interfaces", [{"name": "ge-0/0/1.0", "host-inbound-traffic": {
                                 "system-services": [{"name": "ntp"}]}}]),
                             # "all" includes NTP; a wrongly typed service list cannot be read as "no NTP"
                             S("security.zones.security-zone.trust.host-inbound-traffic", {"system-services": [{"name": "all"}]}),
                             S("security.zones.security-zone.trust.host-inbound-traffic", {"system-services": {"name": "ntp"}})],
                            full=True, reads="security.zones host-inbound-traffic",
                            pass_cases=[S("security.zones.security-zone.trust.host-inbound-traffic",
                                          {"system-services": [{"name": "all"}, {"name": "ntp", "except": [None]}]})]),
        "JUSX-AG-000085": M([['not _set(["system", "services", "dns"])']], "no system services dns stanza may exist",
                            [S("system.services.dns", {"forwarders": [{"name": "192.0.2.53"}]})], full=True, reads="system.services.dns"),
        "JUSX-AG-000086": M([['not _set(["system", "services", "dhcp"])', 'not _set(["system", "services", "dhcp-local-server"])']],
                            "no system services dhcp (or dhcp-local-server) stanza may exist",
                            [S("system.services.dhcp", {"pool": [{"name": "192.0.2.0/24"}]}),
                             S("system.services.dhcp-local-server", {"group": [{"name": "g"}]})], full=True,
                            reads="system.services.dhcp, system.services.dhcp-local-server"),
        "JUSX-AG-000087": A("security_services_disabled_per_ppsm_cal",
                            "functions, ports, protocols and services identified on the PPSM CAL are disabled under security services"),
        "JUSX-AG-000105": MA(M([["_local_apps_timeout_ok"]],
                                "every locally created application (and each of its terms) must set inactivity-timeout 1..900 seconds",
                                [S("applications.application.app-tcp-8443.inactivity-timeout", 901),
                                 S("applications.application.app-tcp-8443.inactivity-timeout", "never"),
                                 D("applications.application.app-tcp-8443.inactivity-timeout")],
                                full=True, reads="applications.application[].inactivity-timeout / term[].inactivity-timeout"),
                             "predefined_application_timeouts_le_900",
                             "show security policy details shows an inactivity timeout of 900 seconds or less for any / junos- applications in use"),
        "JUSX-AG-000120": screens_all_zones(),
        "JUSX-AG-000121": A("perimeter_load_balancing_demonstrated", "the site demonstrated load balancing on the perimeter firewall"),
        "JUSX-AG-000122": screens_all_zones(),
        "JUSX-AG-000124": M([['count(_decl_list("outbound_zones")) > 0',
                              'every n in _decl_list("outbound_zones") {\n\t\t_zone_screened(n)\n\t}']],
                            "every declared outbound zone must bind an existing screen",
                            [D("security.zones.security-zone.untrust.screen")], extra_ev=[("declared", "outbound_zones")],
                            reads="security.zones.security-zone[].screen"),
        "JUSX-AG-000126": A("policies_allow_only_authorized_sources_destinations",
                            "no security policy permits traffic outside the authorized sources and destinations list"),
        "JUSX-AG-000127": A("srx_fails_closed", "architecture documentation and configuration show the SRX fails closed"),
        # default-policy deny-all is {"default-action": "deny-all"} from Junos 23.1 at the latest, {"deny-all": [null]} before
        "JUSX-AG-000128": M([['_on(["security", "policies", "default-policy", "deny-all"])', 'not _set(["security", "policies", "default-policy", "default-action"])',
                              'not _set(["security", "policies", "default-policy", "permit-all"])'],
                             ['_str(["security", "policies", "default-policy", "default-action"]) == "deny-all"',
                              'not _set(["security", "policies", "default-policy", "permit-all"])'],
                             ["_full", 'not _set(["security", "policies", "default-policy"])']],
                            "security policies default-policy must be deny-all (or unchanged from the deny-all default)",
                            [S("security.policies.default-policy", {"permit-all": [None]}), S("security.policies.default-policy", {"default-action": "permit-all"}),
                             S("security.policies.default-policy", {"deny-all": [None], "permit-all": [None]}), S("security.policies.default-policy", {"default-action": "deny-all", "permit-all": [None]}),
                             seq(D("security.policies.default-policy"), lambda g: {**g, "collection_status": {"config": "partial"}})],
                            reads="security.policies.default-policy", pass_cases=[S("security.policies.default-policy", {"deny-all": [None]}), D("security.policies.default-policy")]),
        "JUSX-AG-000132": A("icmp_filtering_meets_dod_requirements", "firewall family inet ICMP handling meets DoD requirements"),
        "JUSX-AG-000144": zones_monitored("inbound_zones", "from", "inbound"),
        "JUSX-AG-000145": zones_monitored("outbound_zones", "to", "outbound"),
        "JUSX-AG-000146": MA(M([["count(_policies) > 0", "every x in _policies {\n\t\t_policy_logs(x[2])\n\t}"]],
                               "every security policy must set then log",
                               [Fx(lambda c: c["security"]["policies"]["policy"][0]["policy"][0]["then"].pop("log"))],
                               reads="security.policies ... then.log"),
                             "zone_alerts_forwarded_to_isso_issm",
                             "the policy logs/traps for each zone are forwarded as alerts to the ISSO and ISSM"),
        "JUSX-AG-000147": A("authoritative_threat_alerts_configured",
                            "each threat on the ISSM/ISSO list has a logging policy, screen or filter whose alert reaches the ISSO and ISSM"),
        "JUSX-AG-000150": MA(M([["count(_screens) > 0", "some z in _zones", "_zone_screened(_name(z))",
                                 "count(_policies) > 0", "every x in _policies {\n\t\t_policy_logs(x[2])\n\t}"]],
                               "a DoS screen must be bound to a zone and every security policy must set then log",
                               [D("security.screen"), Fx(lambda c: c["security"]["policies"]["policy"][1]["policy"][0]["then"].pop("log"))],
                               reads="security.screen, zones screen, policies then.log"),
                             "dos_alerts_forwarded_to_isso_issm", "DoS screen/policy alerts are forwarded to the ISSO and ISSM"),
    }
    return r


ALG_EXTRA = r'''
_zone_monitored(n, _) if _zone_screened(n)

_zone_monitored(n, side) if _zone_has_policy(n, side)

_rt_flow_file if {
	some f in _syslog_files
	contains(_str_in(f, ["match"]), "RT_FLOW_SESSION")
}

_rt_flow_file if {
	some f in _syslog_files
	some s in _strs_in(f, ["match-strings"])
	contains(s, "RT_FLOW_SESSION")
}

_rt_flow_file if {
	_str(["security", "log", "mode"]) == "event"
	some f in _syslog_files
	_logs(f, "any")
	not _get(f, ["match"])
	not _get(f, ["match-strings"])
}

_timeout_ok(o) if {
	t := _n_in(o, ["inactivity-timeout"])
	is_number(t)
	t >= 1
	t <= 900
}

_local_apps_timeout_ok if {
	every a in _entries(["applications", "application"]) {
		_app_timeout_ok(a)
	}
}

_app_timeout_ok(a) if {
	count(_entries_in(a, ["term"])) == 0
	_timeout_ok(a)
}

_app_timeout_ok(a) if {
	count(_entries_in(a, ["term"])) > 0
	every t in _entries_in(a, ["term"]) {
		_timeout_ok(t)
	}
}
'''


def alg_probes():
    return [
        ("JUSX-AG-000019", decl(user_role_firewall_used="no"), "Open"),
        ("JUSX-AG-000105", S("applications.application.app-tcp-8443.inactivity-timeout", "900"), "Not_a_Finding"),
        ("JUSX-AG-000105", S("applications.application.app-tcp-8443.inactivity-timeout", 0), "Open"),
        ("JUSX-AG-000120", S("security.zones.security-zone.trust.screen", "no-such-screen"), "Open"),
        ("JUSX-AG-000144", decl(inbound_zones=[]), "Open"),
        ("JUSX-AG-000128", Fx(lambda c: c["security"]["policies"]["default-policy"].update({"@": {"inactive": True}})), "Not_a_Finding"),
        ("JUSX-AG-000063", seq(S("security.log.mode", "stream"),
                               S("system.syslog.file", [{"name": "traffic-log", "contents": [{"name": "any", "any": [None]}]}])), "Open"),
    ]


PLATFORMS = {
    "juniper_srx_sg_alg": {"pkg": "juniper_srx_sg_alg", "platform": "Juniper SRX Services Gateway (ALG)",
                           "domains": "[network]", "helpers": SRX_FW_HELPERS + ALG_EXTRA, "rules": alg_rules(),
                           "base": srx_fw_base(), "probes": alg_probes(),
                           "header": ["SRX ALG declared facts: user_role_firewall_used (bool), inbound_zones, outbound_zones (zone names)"]},
}


# ── SRX VPN V3R2 ──────────────────────────────────────────────────────────────────────────────────
VPN_HELPERS = r'''
_ike_props := _entries(["security", "ike", "proposal"])

_ipsec_props := _entries(["security", "ipsec", "proposal"])

_ike_gws := _entries(["security", "ike", "gateway"])

_ipsec_vpns := _entries(["security", "ipsec", "vpn"])

_ipsec_pols := _entries(["security", "ipsec", "policy"])

# every entry of a non-empty list satisfies leaf in allowed
_all_in(es, leaf, allowed) if {
	count(es) > 0
	every e in es {
		_str_in(e, [leaf]) in allowed
	}
}

_gcm := {"aes-128-gcm", "aes-256-gcm"}

_ipsec_auth_ok(p) if _str_in(p, ["authentication-algorithm"]) in {"hmac-sha-256-128", "hmac-sha-384-192", "hmac-sha-512-256"}

_ipsec_auth_ok(p) if {
	_str_in(p, ["encryption-algorithm"]) in _gcm
	not _get(p, ["authentication-algorithm"])
}

_ike_auth_ok(p) if _str_in(p, ["authentication-algorithm"]) in {"sha1", "sha-256", "sha-384", "sha-512"}

_ike_auth_ok(p) if {
	_str_in(p, ["encryption-algorithm"]) in _gcm
	not _get(p, ["authentication-algorithm"])
}

_pki_used if {
	some p in _ike_props
	_str_in(p, ["authentication-method"]) in {"rsa-signatures", "dsa-signatures", "ecdsa-signatures-256", "ecdsa-signatures-384"}
}

_revocation_on(ca) if {
	rc := _get(ca, ["revocation-check"])
	not _get(rc, ["disable"])
	some k in ["crl", "ocsp", "use-crl", "use-ocsp"]
	_get(rc, [k])
}

_vpn_profile := p if {
	some p in _entries(["access", "profile"])
	_name(p) == input.declared.vpn_access_profile
}

_vpn_order := _strs_in(_vpn_profile, ["authentication-order"])

_ike_inbound(gw) if {
	ifn := _str_in(gw, ["external-interface"])
	some z in _zones
	some i in _entries_in(z, ["interfaces"])
	_name(i) == ifn
	some holder in [z, i]
	_holder_offers(holder, "ike")
}

_vpn_conn_limit_ok(n) if n in {1, 3}

_vpn_conn_limit_ok(n) if {
	is_number(n)
	n >= 1
	n == input.declared.vpn_connections_limit
}
'''


def vpn_base():
    b = srx_fw_base()
    c = b["config"]
    c["security"]["ike"] = {
        "proposal": [{"name": "ike-p1", "authentication-method": "rsa-signatures", "dh-group": "group20",
                      "authentication-algorithm": "sha-384", "encryption-algorithm": "aes-256-cbc", "lifetime-seconds": 28800}],
        "policy": [{"name": "ike-pol", "proposals": ["ike-p1"], "certificate": {"local-certificate": "vpn-cert"}}],
        "gateway": [{"name": "gw1", "ike-policy": "ike-pol", "address": ["192.0.2.100"], "external-interface": "ge-0/0/0.0",
                     "version": "v2-only", "dead-peer-detection": {"interval": 10, "threshold": 5},
                     "dynamic": {"hostname": "vpn.example.com", "connections-limit": 3}}]}
    c["security"]["ipsec"] = {
        "proposal": [{"name": "ipsec-p2", "protocol": "esp", "authentication-algorithm": "hmac-sha-256-128",
                      "encryption-algorithm": "aes-256-cbc", "lifetime-seconds": 3600}],
        "policy": [{"name": "ipsec-pol", "perfect-forward-secrecy": {"keys": "group20"}, "proposals": ["ipsec-p2"]}],
        "vpn": [{"name": "vpn1", "bind-interface": "st0.0", "ike": {"gateway": "gw1", "ipsec-policy": "ipsec-pol"},
                 "establish-tunnels": "immediately"}]}
    c["security"]["pki"] = {"ca-profile": [{"name": "DOD_CA", "ca-identity": "ca.example.com",
                                            "revocation-check": {"crl": {"url": "http://crl.example.com/ca.crl"}}}]}
    c["security"]["zones"]["security-zone"][1]["host-inbound-traffic"] = {"system-services": [{"name": "ike"}]}
    c["access"] = {"profile": [{"name": "vpn-users", "authentication-order": ["ldap"],
                                "ldap-server": [{"name": "192.0.2.60"}]}]}
    b["declared"].update({"vpn_access_profile": "vpn-users", "classified_over_unclassified": True})
    return b


def vpn_rules():
    IKEP, IPSP = "security.ike.proposal.ike-p1", "security.ipsec.proposal.ipsec-p2"
    gw = "security.ike.gateway.gw1"
    ldap_first = lambda extra=(): M([['_vpn_order[0] == "ldap"'] + list(extra)],
                                    "the declared VPN access profile must list ldap first in authentication-order"
                                    + ("" if not extra else " and must not include password"),
                                    [S("access.profile.vpn-users.authentication-order", ["password", "ldap"]),
                                     D("access.profile.vpn-users.authentication-order")]
                                    + ([S("access.profile.vpn-users.authentication-order", ["ldap", "password"])] if extra else []),
                                    extra_ev=[("declared", "vpn_access_profile")], reads="access.profile[declared].authentication-order")
    r = {
        "JUSX-VN-000001": M([['some g0 in _ike_gws', '_get(g0, ["dynamic"])', 'every g in _ike_gws {\n\t\t_gw_limit_ok(g)\n\t}']],
                            "every dynamic (remote access) IKE gateway must set connections-limit 1 (users) or 3 (administrators), "
                            "or declared.vpn_connections_limit",
                            [S(f"{gw}.dynamic.connections-limit", 5), D(f"{gw}.dynamic.connections-limit")],
                            full=True, reads="security.ike.gateway[].dynamic.connections-limit",
                            pass_cases=[seq(S(f"{gw}.dynamic.connections-limit", 10), decl(vpn_connections_limit=10))]),
        "JUSX-VN-000002": M([['count(_ipsec_props) > 0', 'every p in _ipsec_props {\n\t\tt := _n_in(p, ["lifetime-seconds"])\n\t\tis_number(t)\n\t\tt >= 1\n\t\tt <= 28800\n\t}']],
                            "every IPsec proposal must set lifetime-seconds of 28800 (8 hours) or less",
                            [S(f"{IPSP}.lifetime-seconds", 28801), D(f"{IPSP}.lifetime-seconds"), S(f"{IPSP}.lifetime-seconds", 0)],
                            reads="security.ipsec.proposal[].lifetime-seconds"),
        "JUSX-VN-000003": M([['count(_ike_props) > 0', 'every p in _ike_props {\n\t\t_ike_life_ok(p)\n\t}']],
                            "every IKE proposal lifetime-seconds must be 86400 (24 hours) or less (unset = 28800 default, compliant)",
                            [S(f"{IKEP}.lifetime-seconds", 86401), S(f"{IKEP}.lifetime-seconds", "x"), S(f"{IKEP}.lifetime-seconds", False)],
                            reads="security.ike.proposal[].lifetime-seconds", pass_cases=[D(f"{IKEP}.lifetime-seconds")]),
        "JUSX-VN-000004": A("vpn_traffic_inspected_per_idps_stig", "documentation shows the SRX inspects VPN traffic per the SRX IDPS STIG"),
        "JUSX-VN-000005": M([['_all_in(_ipsec_props, "encryption-algorithm", {"aes-256-cbc", "aes-256-gcm"})']],
                            "every IPsec proposal encryption-algorithm must be AES-256 (aes-256-cbc or aes-256-gcm)",
                            [S(f"{IPSP}.encryption-algorithm", "aes-128-cbc"), D(f"{IPSP}.encryption-algorithm"), D("security.ipsec.proposal")],
                            reads="security.ipsec.proposal[].encryption-algorithm"),
        "JUSX-VN-000006": M([['_all_in(_ike_props, "encryption-algorithm", {"aes-256-cbc", "aes-256-gcm"})']],
                            "every IKE proposal encryption-algorithm must be AES-256",
                            [S(f"{IKEP}.encryption-algorithm", "3des-cbc"), D(f"{IKEP}.encryption-algorithm")],
                            reads="security.ike.proposal[].encryption-algorithm"),
        "JUSX-VN-000007": M([['_all_in(_ike_props, "dh-group", {"group15", "group16", "group19", "group20", "group21", "group24"})']],
                            "every IKE proposal dh-group must be group 15 or higher (group15, 16, 19, 20, 21, 24)",
                            [S(f"{IKEP}.dh-group", "group14"), S(f"{IKEP}.dh-group", "group2"), D(f"{IKEP}.dh-group")],
                            reads="security.ike.proposal[].dh-group"),
        "JUSX-VN-000008": M([['count(_ipsec_props) > 0', 'every p in _ipsec_props {\n\t\t_ipsec_auth_ok(p)\n\t}']],
                            "every IPsec proposal must use hmac-sha-256-128 or stronger (or AES-GCM)",
                            [S(f"{IPSP}.authentication-algorithm", "hmac-sha1-96"), D(f"{IPSP}.authentication-algorithm")],
                            reads="security.ipsec.proposal[].authentication-algorithm",
                            pass_cases=[seq(S(f"{IPSP}.encryption-algorithm", "aes-256-gcm"), D(f"{IPSP}.authentication-algorithm"))]),
        "JUSX-VN-000009": M([['count(_ipsec_vpns) > 0', 'every v in _ipsec_vpns {\n\t\t_str_in(v, ["ike", "ipsec-policy"]) in {_name(p) | some p in _ipsec_pols}\n\t}']],
                            "every IPsec VPN must reference a configured IPsec policy",
                            [D("security.ipsec.vpn.vpn1.ike.ipsec-policy"), D("security.ipsec.policy")],
                            reads="security.ipsec.vpn[].ike.ipsec-policy, security.ipsec.policy[]"),
        "JUSX-VN-000010": M([['count(_ipsec_vpns) > 0', 'every v in _ipsec_vpns {\n\t\t_str_in(v, ["ike", "gateway"]) in {_name(g) | some g in _ike_gws}\n\t\tnot _get(v, ["manual"])\n\t}']],
                            "every IPsec VPN must use IKE (ike gateway configured, no manual SA)",
                            [D("security.ipsec.vpn.vpn1.ike"), S("security.ipsec.vpn.vpn1.manual", {"spi": 300})],
                            reads="security.ipsec.vpn[].ike.gateway / manual"),
        "JUSX-VN-000011": A("vpn_traffic_routed_to_idps", "configuration or architecture drawings show all inbound VPN traffic routed to the IDPS"),
        "JUSX-VN-000012": M([['count(_entries(["security", "pki", "ca-profile"])) > 0',
                              'every ca in _entries(["security", "pki", "ca-profile"]) {\n\t\t_revocation_on(ca)\n\t}']],
                            "with PKI authentication, every CA profile must enable revocation-check (crl or ocsp, not disable)",
                            [S("security.pki.ca-profile.DOD_CA.revocation-check", {"disable": [None]}),
                             D("security.pki.ca-profile.DOD_CA.revocation-check")],
                            extra_ev=[], reads="security.pki.ca-profile[].revocation-check, security.ike.proposal[].authentication-method",
                            pass_cases=[S("security.pki.ca-profile.DOD_CA.revocation-check", {"ocsp": {"url": ["http://ocsp.example.com"]}})]),
        "JUSX-VN-000013": M([['count(_ipsec_pols) > 0', 'every p in _ipsec_pols {\n\t\t_str_in(p, ["perfect-forward-secrecy", "keys"])\n\t}']],
                            "every IPsec policy must set perfect-forward-secrecy keys",
                            [D("security.ipsec.policy.ipsec-pol.perfect-forward-secrecy")],
                            reads="security.ipsec.policy[].perfect-forward-secrecy"),
        "JUSX-VN-000014": M([['_all_in(_ipsec_props, "protocol", {"esp"})', 'count(_ike_gws) > 0',
                              'every g in _ike_gws {\n\t\t_ike_inbound(g)\n\t}']],
                            "every IPsec proposal must use protocol esp, and each IKE gateway's external interface must be in a zone "
                            "allowing host-inbound-traffic system-services ike",
                            [S(f"{IPSP}.protocol", "ah"), D("security.zones.security-zone.untrust.host-inbound-traffic")],
                            reads="security.ipsec.proposal[].protocol, security.ike.gateway[].external-interface, zones host-inbound-traffic",
                            pass_cases=[S("security.zones.security-zone.untrust.host-inbound-traffic",
                                          {"system-services": [{"name": "all"}]})]),   # "all" includes ike
        "JUSX-VN-000015": A("services_match_documented_role", "show system license lists only services that are part of the documented role"),
        "JUSX-VN-000016": M([['_all_in(_ike_gws, "version", {"v2-only"})']], "every IKE gateway must set version v2-only",
                            [S(f"{gw}.version", "v1-only"), D(f"{gw}.version")], reads="security.ike.gateway[].version"),
        "JUSX-VN-000017": A("security_services_disabled_per_ppsm_cal",
                            "functions, ports, protocols and services identified on the PPSM CAL are disabled"),
        "JUSX-VN-000018": MA(ldap_first(), "vpn_group_accounts_not_allowed", "group accounts are neither allowed nor configured for VPN logon"),
        "JUSX-VN-000019": MA(ldap_first(['not "password" in _vpn_order']), "vpn_ldap_uses_pki_authentication",
                             "the LDAP server used by the VPN access profile authenticates users through DoD PKI"),
        "JUSX-VN-000021": ldap_first(),
        "JUSX-VN-000022": M([['count(_ike_gws) > 0', 'every g in _ike_gws {\n\t\t_get(g, ["dead-peer-detection"])\n\t}']],
                            "every IKE gateway must configure dead-peer-detection",
                            [D(f"{gw}.dead-peer-detection")], reads="security.ike.gateway[].dead-peer-detection"),
        "JUSX-VN-000023": dict(spec([["input.attest.ike_proposals_csfc_compliant == true"]], [("declared", "classified_over_unclassified")],
                                    "input.attest.ike_proposals_csfc_compliant must be true (IKE proposals comply with CSfC)",
                                    [{"attest": {"ike_proposals_csfc_compliant": False}}],
                                    kind="attestation", green={"attest": {"ike_proposals_csfc_compliant": True}}),
                               na=[["input.declared.classified_over_unclassified == false"]],
                               na_expect="declared.classified_over_unclassified is false (no classified traffic over an unclassified network)",
                               na_cases=[decl(classified_over_unclassified=False)]),
        "JUSX-VN-000024": M([['_all_in(_ike_props, "encryption-algorithm", {"aes-256-cbc", "aes-256-gcm"})',
                              '_all_in(_ike_props, "authentication-method", {"rsa-signatures", "ecdsa-signatures-256", "ecdsa-signatures-384"})']],
                            "every IKE proposal must use AES-256 and a FIPS-validated certificate authentication-method (rsa / ecdsa signatures)",
                            [S(f"{IKEP}.encryption-algorithm", "aes-128-cbc"), S(f"{IKEP}.authentication-method", "pre-shared-keys")],
                            reads="security.ike.proposal[].encryption-algorithm, authentication-method"),
        "JUSX-VN-000025": M([['count(_ike_props) > 0', 'every p in _ike_props {\n\t\t_ike_auth_ok(p)\n\t}']],
                            "every IKE proposal authentication-algorithm must be sha1 or stronger (sha-256/384/512)",
                            [S(f"{IKEP}.authentication-algorithm", "md5"), D(f"{IKEP}.authentication-algorithm")],
                            reads="security.ike.proposal[].authentication-algorithm"),
        "JUSX-VN-000026": A("vpn_trusts_only_dod_pki_cas", "the VPN validates peers only against DoD PKI established certificate authorities"),
        "JUSX-VN-000027": A("vpn_zones_allow_only_authorized_flows",
                            "per the configuration drawings, VPN zones pass only authorized sources to authorized destinations"),
        "JUSX-VN-000028": OR(M([["_full", 'not _set(["security", "dynamic-vpn"])']], "x",
                               [S("security.dynamic-vpn", {"clients": [{"name": "all"}]})], reads="security.dynamic-vpn"),
                             A("dynamic_vpn_split_tunneling_disabled", "x"),
                             expect="no dynamic-vpn configured, or split-tunneling attested disabled for the dynamic-vpn access profile",
                             kind="machine"),
        "JUSX-VN-000031": M([['count(_ipsec_vpns) > 0', 'every v in _ipsec_vpns {\n\t\tnot _get(v, ["no-anti-replay"])\n\t\tnot _get(v, ["ike", "no-anti-replay"])\n\t}']],
                            "no IPsec VPN may set no-anti-replay (anti-replay is on by default)",
                            [S("security.ipsec.vpn.vpn1.ike.no-anti-replay", [None]), S("security.ipsec.vpn.vpn1.no-anti-replay", [None])],
                            reads="security.ipsec.vpn[].ike.no-anti-replay"),
    }
    # a proposal-set (standard / compatible / basic / suiteb) brings Junos's built-in proposals, which the per-proposal
    # checks above cannot see: every IKE and IPsec policy must name explicit proposals
    for sid, kind in (("JUSX-VN-000002", "ipsec"), ("JUSX-VN-000005", "ipsec"), ("JUSX-VN-000008", "ipsec"),
                      ("JUSX-VN-000003", "ike"), ("JUSX-VN-000006", "ike"), ("JUSX-VN-000007", "ike"),
                      ("JUSX-VN-000024", "ike"), ("JUSX-VN-000025", "ike")):
        r[sid]["alts"] = [a + [f'_explicit_proposals("{kind}")'] for a in r[sid]["alts"]]
        pol = "security.ike.policy.ike-pol" if kind == "ike" else "security.ipsec.policy.ipsec-pol"
        r[sid]["bads"] = r[sid]["bads"] + [seq(D(f"{pol}.proposals"), S(f"{pol}.proposal-set", "compatible"))]
        r[sid]["expect"] += f"; every {kind} policy must name explicit proposals (no proposal-set)"
    r["JUSX-VN-000012"]["ev"] = [C, FULL]
    r["JUSX-VN-000012"]["green"] = {"collection_status": {"config": "ok"}}
    # feature-absent Not_Applicable (library reading; DISA's text states no N/A clause): no remote-access
    # (dynamic) IKE gateway, no PKI authentication, no dynamic VPN
    r["JUSX-VN-000001"] = NA_FEATURE(r["JUSX-VN-000001"], "remote-access (dynamic) IKE gateway",
                                     ["is_array(_ike_gws)", 'count([g | some g in _ike_gws; _get(g, ["dynamic"])]) == 0'],
                                     [D("security.ike.gateway.gw1.dynamic")])
    # PKI is absent only when no proposal uses signatures, no IKE policy names a certificate or a suiteb
    # proposal-set (ECDSA certificates), and no security pki stanza exists
    r["JUSX-VN-000012"] = NA_FEATURE(r["JUSX-VN-000012"], "PKI (certificate) authentication",
                                     ["is_array(_ike_props)", "not _pki_used", 'not _set(["security", "pki"])',
                                      'every p in _entries(["security", "ike", "policy"]) {\n\t\tnot _get(p, ["certificate"])\n\t\t'
                                      'not regex.match("^suiteb", sprintf("%v", [object.get(p, "proposal-set", "")]))\n\t}'],
                                     [seq(S("security.ike.proposal.ike-p1.authentication-method", "pre-shared-keys"),
                                          D("security.pki"), D("security.ike.policy.ike-pol.certificate"))])
    # split tunneling is read from the configuration: every dynamic-vpn client configuration must protect
    # 0.0.0.0/0 (all client traffic enters the tunnel); a narrower remote-protected-resources list is a split tunnel
    s28 = M([['clients := _entries(["security", "dynamic-vpn", "clients"])', "count(clients) > 0",
              'every c in clients {\n\t\t"0.0.0.0/0" in {_name(x) | some x in _entries_in(c, ["remote-protected-resources"])}\n\t}']],
            "every dynamic-vpn client configuration must list remote-protected-resources 0.0.0.0/0 (no split tunnel)",
            [S("security.dynamic-vpn.clients.all.remote-protected-resources", [{"name": "192.0.2.0/24"}]),
             D("security.dynamic-vpn.clients.all.remote-protected-resources"),
             S("security.dynamic-vpn.clients", {"name": "all"})],
            reads="security.dynamic-vpn.clients[].remote-protected-resources[]",
            green={"config": {"security": {"dynamic-vpn": {"access-profile": "remote-users",
                                                           "clients": [{"name": "all", "remote-protected-resources": [{"name": "0.0.0.0/0"}]}]}}}})
    # absent only with neither dynamic VPN nor Juniper Secure Connect (security remote-access)
    r["JUSX-VN-000028"] = NA_FEATURE(s28, "dynamic VPN (remote-access client VPN)",
                                     ['not _set(["security", "dynamic-vpn"])', 'not _set(["security", "remote-access"])'],
                                     [D("security.dynamic-vpn")])
    return r


VPN_EXTRA = r'''
_gw_limit_ok(g) if not _get(g, ["dynamic"])

_gw_limit_ok(g) if _vpn_conn_limit_ok(_n_in(g, ["dynamic", "connections-limit"]))

_explicit_proposals(kind) if {
	pols := _entries(["security", kind, "policy"])
	count(pols) > 0
	every p in pols {
		not _get(p, ["proposal-set"])
		count(_strs_in(p, ["proposals"])) > 0
	}
}

# lifetime-seconds not configured: the Junos default (28800) applies. A value that is there but boolean false is not
# "not configured" (`not` alone is true on false) and fails below with any other non-number.
_ike_life_ok(p) if {
	not _get(p, ["lifetime-seconds"])
	object.get(p, ["lifetime-seconds"], null) != false
}

_ike_life_ok(p) if {
	t := _n_in(p, ["lifetime-seconds"])
	is_number(t)
	t >= 1
	t <= 86400
}
'''


def vpn_probes():
    return [
        ("JUSX-VN-000002", S("security.ipsec.proposal", [{"name": "ipsec-p2", "protocol": "esp", "lifetime-seconds": 3600,
                                                          "encryption-algorithm": "aes-256-cbc"},
                                                         {"name": "p3", "protocol": "esp", "encryption-algorithm": "aes-256-cbc"}]), "Open"),
        ("JUSX-VN-000005", S("security.ipsec.proposal.ipsec-p2.encryption-algorithm", "aes-256-gcm"), "Not_a_Finding"),
        ("JUSX-VN-000012", seq(S("security.ike.proposal.ike-p1.authentication-method", "pre-shared-keys"),
                               D("security.pki"), D("security.ike.policy.ike-pol.certificate")), "Not_Applicable"),
        # a certificate on the IKE policy (or a suiteb proposal-set) is PKI even with pre-shared-keys proposals
        ("JUSX-VN-000012", seq(S("security.ike.proposal.ike-p1.authentication-method", "pre-shared-keys"),
                               D("security.pki")), "Open"),
        ("JUSX-VN-000012", seq(S("security.ike.proposal.ike-p1.authentication-method", "pre-shared-keys"),
                               D("security.pki"), D("security.ike.policy.ike-pol.certificate"),
                               S("security.ike.policy.ike-pol.proposal-set", "suiteb-gcm-256")), "Open"),
        # a dynamic-vpn client that protects only part of the address space is a split tunnel
        ("JUSX-VN-000028", S("security.dynamic-vpn.clients.all.remote-protected-resources", [{"name": "192.0.2.0/24"}]), "Open"),
        # Juniper Secure Connect (security remote-access) without dynamic-vpn is not "no remote-access VPN"
        ("JUSX-VN-000028", seq(D("security.dynamic-vpn"), S("security.remote-access", {"profile": [{"name": "ra"}]})), "Open"),
        ("JUSX-VN-000023", lambda g: {**g, "declared": {k: v for k, v in g["declared"].items() if k != "classified_over_unclassified"}}, "Open"),
        ("JUSX-VN-000021", decl(vpn_access_profile="missing-profile"), "Open"),
        ("JUSX-VN-000001", D("security.ike.gateway.gw1.dynamic"), "Not_Applicable"),
        # a wrongly typed gateway list is not "no remote-access gateway"
        ("JUSX-VN-000001", S("security.ike.gateway", {"name": "gw1", "dynamic": {"connections-limit": 50}}), "Open"),
        ("JUSX-VN-000006", S("security.ike.policy", [{"name": "ike-pol", "proposals": ["ike-p1"]},
                                                     {"name": "legacy", "proposal-set": "standard"}]), "Open"),
    ]


from gen_juniper_lib import OR  # noqa: E402

PLATFORMS["juniper_srx_sg_vpn"] = {"pkg": "juniper_srx_sg_vpn", "platform": "Juniper SRX Services Gateway (VPN)",
                                   "domains": "[network]", "helpers": SRX_FW_HELPERS + VPN_HELPERS + VPN_EXTRA,
                                   "rules": vpn_rules(), "base": vpn_base(), "probes": vpn_probes(),
                                   "header": ["SRX VPN declared facts: vpn_access_profile (access profile name), vpn_connections_limit (number),",
                                              "classified_over_unclassified (bool)"]}


# ── SRX IDPS V2R1 ─────────────────────────────────────────────────────────────────────────────────
IDP_HELPERS = r'''
# IDP policies in force: security idp active-policy / default-policy, and every idp-policy a security policy applies
_appsvc(p) := _get(p, ["then", "permit", "application-services"])

_policy_idp_names := {n |
	some x in _policies
	n := _str_in(_appsvc(x[2]), ["idp-policy"])
}

_idp_bound(x) if _str_in(_appsvc(x[2]), ["idp-policy"])

_idp_bound(x) if _on_in(_appsvc(x[2]), ["idp"])

_idp_active_names := {n | some k in ["active-policy", "default-policy"]; n := _str(["security", "idp", k])} | _policy_idp_names

_idp_active := [p | some p in _entries(["security", "idp", "idp-policy"]); _name(p) in _idp_active_names]

_idp_rules := [r | some p in _idp_active; some r in _entries_in(p, ["rulebase-ips", "rule"])]

# an active IDP policy with rules exists and some security policy applies IDP (bound to a zone pair)
_idp_in_force if {
	count(_idp_rules) > 0
	some x in _policies
	_idp_bound(x)
}

# the one action in force of a rule; undefined (the rule then fails) when there is none, or more than one
_action(r) := k if {
	a := _get(r, ["then", "action"])
	is_object(a)
	ks := _active_keys(a)
	count(ks) == 1
	some k in ks
}

_blocking := {"drop-packet", "drop-connection", "close-client", "close-server", "close-client-and-server"}

_rule_alerts(r) if _get(r, ["then", "notification", "log-attacks", "alert"])

_rule_signature(r) if {
	some k in ["predefined-attacks", "predefined-attack-groups", "custom-attacks", "custom-attack-groups", "dynamic-attack-groups"]
	_get(r, ["match", "attacks", k])
}

_anomaly_names := {_name(a) | some a in _entries(["security", "idp", "custom-attack"]); _get(a, ["attack-type", "anomaly"])}

_rule_anomaly(r) if {
	some n in _strs_in(r, ["match", "attacks", "custom-attacks"])
	n in _anomaly_names
}

_rule_anomaly(r) if {
	some n in _strs_in(r, ["match", "attacks", "predefined-attack-groups"])
	contains(lower(n), "anomal")
}

_zone_idp(n) if {
	some x in _policies
	x[1] == n
	_idp_bound(x)
}
'''


def idp_base():
    b = srx_fw_base()
    b.pop("collection_status")   # no IDPS rule reads it (no rule needs the whole configuration tree)
    c = b["config"]
    c["security"]["policies"]["policy"][0]["policy"][0]["then"]["permit"] = {"application-services": {"idp-policy": "idp-std"}}
    c["security"]["idp"] = {
        "idp-policy": [{"name": "idp-std", "rulebase-ips": {"rule": [
            {"name": "r1", "match": {"attacks": {"predefined-attack-groups": ["Recommended", "Protocol Anomaly - Critical"],
                                                 "custom-attacks": ["anom-1"]}},
             "then": {"action": {"drop-connection": [None]}, "notification": {"log-attacks": {"alert": [None]}},
                      "severity": "critical"}}]}}],
        "custom-attack": [{"name": "anom-1", "severity": "major", "attack-type": {"anomaly": {"test": "OPTIONS_UNSUPPORTED"}}}],
        "dynamic-attack-group": [{"name": "malware-files", "filters": {"category": {"values": ["TROJAN", "VIRUS"]}}}],
        "security-package": {"url": "https://signatures.example.com/cgi-bin/index.cgi",
                             "automatic": {"enable": [None], "interval": 24}}}
    c["security"]["alarms"] = {"potential-violation": {"idp": [None]}}
    c["security"]["utm"] = {"feature-profile": {"anti-virus": {"profile": [{"name": "av-1"}]}},
                            "utm-policy": [{"name": "utm-1", "anti-virus": {"http-profile": "av-1"}}]}
    return b


def idp_rules():
    RULE = "security.idp.idp-policy.idp-std.rulebase-ips.rule.r1"
    noidp = Fx(lambda c: c["security"]["policies"]["policy"][0]["policy"][0]["then"].__setitem__("permit", {}))
    inforce = lambda extra, expect, bads, key=None, what=None: (
        MA(M([["_idp_in_force"] + extra], expect, [noidp] + bads, reads="security.idp, security policies application-services"), key, what)
        if key else M([["_idp_in_force"] + extra], expect, [noidp] + bads, reads="security.idp, security policies application-services"))
    blocks = ['every r in _idp_rules {\n\t\t_action(r) in _blocking\n\t}']
    any_alert = ["some r in _idp_rules", "_rule_signature(r)", "_rule_alerts(r)"]
    no_alert = Fx(lambda c: c["security"]["idp"]["idp-policy"][0]["rulebase-ips"]["rule"][0]["then"].pop("notification"))
    noaction = S(f"{RULE}.then.action", {"no-action": [None]})
    outbound = lambda extra, expect, bads: M([['count(_decl_list("outbound_zones")) > 0',
                                               'every n in _decl_list("outbound_zones") {\n\t\t_zone_idp(n)\n\t}'] + extra],
                                             expect, [noidp] + bads, extra_ev=[("declared", "outbound_zones")],
                                             reads="security policies to-zone application-services idp-policy, security.idp")
    sig = ["some r in _idp_rules", "_rule_signature(r)"]
    anom = ["some r in _idp_rules", "_rule_anomaly(r)"]
    no_anom = S(f"{RULE}.match.attacks", {"predefined-attack-groups": ["Recommended"]})
    r = {
        "JUSX-IP-000001": M([['_on(["security", "alarms", "potential-violation", "idp"])']],
                            "security alarms potential-violation idp must be set", [D("security.alarms")],
                            reads="security.alarms.potential-violation.idp"),
        "JUSX-IP-000002": A("idp_policies_block_ppsm_restricted_traffic",
                            "security/IDP policies block or restrict the traffic the PPSM CAL and vulnerability assessments identify as harmful"),
        "JUSX-IP-000003": inforce(['every r in _idp_rules {\n\t\t_action(r)\n\t\tnot _action(r) in {"no-action", "ignore-connection"}\n\t}'],
                                  "active IDP rulebases must not use no-action or ignore-connection", [noaction,
                                  S(f"{RULE}.then.action", {"ignore-connection": [None]})]),
        # the severity levels of an IDP rule (Junos 23.1 YANG, junos-es security idp ... rule then severity)
        "JUSX-IP-000004": inforce(['every r in _idp_rules {\n\t\t_str_in(r, ["then", "severity"]) in {"info", "warning", "minor", "major", "critical"}\n\t}'],
                                  "every active IDP rule must set a severity", [D(f"{RULE}.then.severity"), S(f"{RULE}.then.severity", "urgent")]),
        "JUSX-IP-000005": outbound([], "every declared outbound zone (including VPN zones) must be the to-zone of a security policy applying IDP", []),
        "JUSX-IP-000006": inforce(sig, "an active, zone-bound IDP rule must match signature attack objects",
                                  [S(f"{RULE}.match.attacks", {})]),
        "JUSX-IP-000007": inforce(anom, "an active, zone-bound IDP rule must match anomaly attack objects", [no_anom]),
        "JUSX-IP-000008": inforce(sig, "an active, zone-bound IDP rule must match signature attack objects",
                                  [S(f"{RULE}.match.attacks", {})]),
        "JUSX-IP-000009": outbound(["_idp_in_force"] + sig + ["some r2 in _idp_rules", "_rule_anomaly(r2)"],
                                   "every declared outbound zone must apply IDP, with signature and anomaly attack objects in force", [no_anom]),
        "JUSX-IP-000010": A("idp_security_package_current",
                            "show security idp security-package-version matches the latest available and approved release"),
        "JUSX-IP-000011": inforce(blocks, "active IDP rules must block (drop/close)", [noaction], "idp_blocks_db_code_injection",
                                  "an attack group or rule blocks code injection attacks against databases"),
        "JUSX-IP-000012": inforce(blocks, "active IDP rules must block (drop/close)", [noaction], "idp_blocks_app_code_injection",
                                  "an attack group or rule blocks code injection attacks against applications"),
        "JUSX-IP-000013": inforce(blocks, "active IDP rules must block (drop/close)", [noaction], "idp_blocks_sql_injection",
                                  "an attack group or rule blocks SQL injection attacks against data storage objects"),
        "JUSX-IP-000014": inforce(sig, "an active, zone-bound IDP rule must match attack objects", [S(f"{RULE}.match.attacks", {})],
                                  "idp_detects_db_code_injection", "an attack group or rule monitors code injection against data storage objects"),
        "JUSX-IP-000015": inforce(sig, "an active, zone-bound IDP rule must match attack objects", [S(f"{RULE}.match.attacks", {})],
                                  "idp_detects_app_code_injection", "an attack group or rule monitors code injection against application objects"),
        "JUSX-IP-000016": inforce(sig, "an active, zone-bound IDP rule must match attack objects", [S(f"{RULE}.match.attacks", {})],
                                  "idp_detects_sql_injection", "an attack group or rule monitors SQL injection against data storage objects"),
        "JUSX-IP-000017": inforce(anom, "an active, zone-bound IDP rule must match anomaly attack objects", [no_anom]),
        "JUSX-IP-000018": inforce(anom, "an active, zone-bound IDP rule must match anomaly attack objects", [no_anom]),
        "JUSX-IP-000019": inforce(sig, "an active, zone-bound IDP rule must match attack objects", [S(f"{RULE}.match.attacks", {})],
                                  "idp_detects_flood_and_dos", "an attack group or rule detects flood and DoS attacks"),
        "JUSX-IP-000023": inforce(any_alert, "an active IDP rule matching attack objects must raise an alert (notification log-attacks alert)",
                                  [no_alert], "idp_detects_compromise_with_alert", "the alerting rules cover intrusion events indicating compromise"),
        "JUSX-IP-000024": inforce(any_alert, "an active IDP rule matching attack objects must raise an alert (notification log-attacks alert)",
                                  [no_alert], "idp_detects_root_level_intrusion_with_alert", "the alerting rules cover root-level intrusion attacks"),
        "JUSX-IP-000025": MA(M([['_on(["security", "alarms", "potential-violation", "idp"])']],
                               "security alarms potential-violation idp must be set", [D("security.alarms")],
                               reads="security.alarms.potential-violation.idp"),
                             "idp_alarms_notify_isso_issm", "potential-violation IDP alarms notify the ISSO and ISSM"),
        "JUSX-IP-000026": M([['_on(["security", "idp", "security-package", "automatic", "enable"])']],
                            "security idp security-package automatic enable must be set",
                            [D("security.idp.security-package.automatic")], reads="security.idp.security-package.automatic"),
        "JUSX-IP-000027": MA(M([['count(_entries(["security", "idp", "dynamic-attack-group"])) > 0']],
                               "a security idp dynamic-attack-group must be configured",
                               [D("security.idp.dynamic-attack-group")], reads="security.idp.dynamic-attack-group[]"),
                             "dynamic_attack_group_covers_malicious_code_files",
                             "the dynamic attack group includes malicious-code attack categories for files from external sources"),
        "JUSX-IP-000028": inforce(["some r in _idp_rules", "_action(r) in _blocking"],
                                  "an active IDP rule must drop the packet/connection or close the session", [noaction],
                                  "malicious_code_rules_drop_or_terminate",
                                  "every rule detecting malicious code uses drop-packet, drop-connection or session termination"),
        "JUSX-IP-000029": inforce(["some r in _idp_rules", "_rule_alerts(r)"],
                                  "an active IDP rule must carry the alert option", [no_alert],
                                  "malicious_code_rules_alert", "every rule detecting malicious code carries the alert option"),
        "JUSX-IP-000030": A("all_licenses_active", "show system license shows idp-sig and every other license unexpired"),
        "JUSX-IP-000031": OR(M([['count(_entries(["security", "utm", "utm-policy"])) > 0',
                                 '_set(["security", "utm", "feature-profile", "anti-virus"])']], "x",
                               [D("security.utm")], reads="security.utm"),
                             A("inbound_traffic_forwarded_for_av_utm_inspection", "x"),
                             expect="at least one UTM policy and an anti-virus profile, or inbound traffic attested as forwarded for AV/UTM inspection",
                             kind="machine"),
    }
    r["JUSX-IP-000031"]["bads"] = [seq(D("security.utm"), noatt("inbound_traffic_forwarded_for_av_utm_inspection"))]
    return r


def idp_probes():
    return [
        ("JUSX-IP-000003", S("security.idp.active-policy", "unused"), "Not_a_Finding"),     # policy still applied by a security policy
        # an action that is deactivated (marker in any form), has no value, or is one of two is not an action in force
        ("JUSX-IP-000003", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {"drop-connection": [None], "@drop-connection": {"inactive": True}}), "Open"),
        ("JUSX-IP-000003", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {"drop-connection": {"@": {"inactive": True}}}), "Open"),
        ("JUSX-IP-000003", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {"drop-connection": [None], "@drop-connection": {"junos-configuration-metadata:inactive": True}}), "Open"),
        ("JUSX-IP-000003", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {"drop-connection": None}), "Open"),
        ("JUSX-IP-000003", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {"drop-connection": ""}), "Open"),
        ("JUSX-IP-000003", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {"inactive:drop-connection": [None]}), "Open"),
        ("JUSX-IP-000003", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {"drop-connection": [None], "no-action": [None]}), "Open"),
        ("JUSX-IP-000003", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {}), "Open"),
        ("JUSX-IP-000028", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {"drop-connection": [None], "@drop-connection": {"inactive": True}}), "Open"),
        ("JUSX-IP-000028", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {"drop-connection": {"@": {"inactive": True}}}), "Open"),
        ("JUSX-IP-000028", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {"drop-connection": [None], "@drop-connection": {"junos-configuration-metadata:inactive": True}}), "Open"),
        ("JUSX-IP-000028", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {"drop-connection": None}), "Open"),
        ("JUSX-IP-000028", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {"drop-connection": ""}), "Open"),
        ("JUSX-IP-000028", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {"inactive:drop-connection": [None]}), "Open"),
        ("JUSX-IP-000028", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {"drop-connection": [None], "no-action": [None]}), "Open"),
        ("JUSX-IP-000028", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {}), "Open"),
        ("JUSX-IP-000003", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.then.action", {"drop-connection": {}, "no-action": [None], "@no-action": {"inactive": True}}), "Not_a_Finding"),
        # IDP applied by a deactivated permit clause is not applied
        ("JUSX-IP-000003", Fx(lambda c: c["security"]["policies"]["policy"][0]["policy"][0]["then"]["permit"]["application-services"].update(
            {"@": {"inactive": True}})), "Open"),
        ("JUSX-IP-000005", decl(outbound_zones=["trust"]), "Open"),
        ("JUSX-IP-000006", Fx(lambda c: c["security"]["idp"]["idp-policy"][0].update({"@": {"inactive": True}})), "Open"),
        ("JUSX-IP-000007", S("security.idp.idp-policy.idp-std.rulebase-ips.rule.r1.match.attacks",
                             {"custom-attacks": ["anom-1"]}), "Not_a_Finding"),
    ]


PLATFORMS["juniper_srx_sg_idps"] = {"pkg": "juniper_srx_sg_idps", "platform": "Juniper SRX Services Gateway (IDPS)",
                                    "domains": "[network]", "helpers": SRX_FW_HELPERS + IDP_HELPERS,
                                    "rules": idp_rules(), "base": idp_base(), "probes": idp_probes(),
                                    "partial_exempt": ["JUSX-IP-000031"],   # attestation alternative
                                    "header": ["SRX IDPS declared facts: outbound_zones (zone names, VPN zones included)"]}
