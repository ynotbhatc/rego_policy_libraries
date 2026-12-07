"""Cisco ASA Firewall STIG V2R1, part A: helpers and the shared fixture pieces. Rules in cisco_asa_fw_b.py."""
from gen_cisco import cfg
from cisco_asa_ndm_b import NDM_HELPERS_B
from cisco_asa_acl import ACL_HELPERS

FW_HELPERS = NDM_HELPERS_B + ACL_HELPERS + r'''
# ── ASA Firewall helpers ─────────────────────────────────────────────────────────────────────────
# every ACL deny entry logs ("log disable" does not)
_asa_denies_logged if {
	t := _top
	es := [l | some l in t; regex.match(`^access-list \S+ extended deny `, l)]
	every e in es {
		regex.match(`\slog(\s|$)`, e)
		not regex.match(`\slog disable(\s|$)`, e)
	}
}

# a declared interface (nameif) exists and its inbound entries (interface ACL, then global ACL) permit nothing
# unrestricted (ip / all tcp / all udp from any to any before a deny-everything entry)
_asa_filtered(n) if {
	_asa_nameif(n)
	aces := _asa_in_aces(n)
	not _asa_unrestricted(aces)
}

# outbound management traffic DISA lists (snmp, snmptrap, ntp, syslog, ssh 22, tacacs) blocked by first match
_asa_mgmt_svcs := [["udp", 161], ["udp", 162], ["udp", 123], ["udp", 514], ["tcp", 22], ["tcp", 49]]

_asa_blocks_mgmt(n, ex) if {
	_asa_nameif(n)
	aces := _asa_in_aces(n)
	every s in _asa_mgmt_svcs {
		_asa_blocks(aces, s[0], s[1], ex)
	}
}

# anti-spoofing on an internal interface: uRPF, or an inbound ACL whose every permit names a source (not any) and a
# person verified those sources are the legitimate internal ranges
_asa_antispoof(n) if _top_has(sprintf(`^ip verify reverse-path interface %s$`, [n]))

_asa_antispoof(n) if {
	input.attest.egress_acl_sources_legitimate == true
	_asa_nameif(n)
	aces := _asa_in_aces(n)
	every a in aces {
		_asa_src_restricted(a)
	}
}

_asa_src_restricted(a) if a.act != "permit"

_asa_src_restricted(a) if {
	a.act == "permit"
	not a.opaque
	not a.src_any
}

# VPN filter: every tunnel group's effective group policy (its default-group-policy, else DfltGrpPolicy; an attribute
# the policy does not set is inherited from DfltGrpPolicy) has vpn-filter value <ACL>, the ACL exists, permits nothing
# unrestricted
_asa_tgs := [_words(l)[1] | some l in t; regex.match(`^tunnel-group \S+ type (remote-access|ipsec-l2l|webvpn)$`, l)] if t := _top

# typed remote-access groups, the default RA groups when the config names them, and DefaultWEBVPNGroup whenever
# WebVPN / AnyConnect is enabled on an interface (it exists implicitly)
_asa_ra_tgs contains tg if {
	some l in _top_matching(`^tunnel-group \S+ type remote-access$`)
	tg := _words(l)[1]
}

_asa_ra_tgs contains tg if {
	some l in _top_matching(`^tunnel-group (DefaultRAGroup|DefaultWEBVPNGroup) `)
	tg := _words(l)[1]
}

_asa_ra_tgs contains "DefaultWEBVPNGroup" if _kid_has("webvpn", `^enable \S+`)

_asa_vpn_tgs := {tg | some tg in _asa_tgs} | _asa_ra_tgs

_asa_tg_policy(tg) := _cap(`^default-group-policy (\S+)$`, cs[0]) if {
	cs := _kids_matching(concat(" ", ["tunnel-group", tg, "general-attributes"]), `^default-group-policy \S+$`)
	count(cs) == 1
} else := "DfltGrpPolicy"

_asa_gp_attr(gp, attr) := trim_space(trim_prefix(cs[0], attr)) if {
	cs := _kids_matching(concat(" ", ["group-policy", gp, "attributes"]), sprintf(`^%s(\s|$)`, [attr]))
	count(cs) == 1
}

_asa_gp_eff(gp, attr) := _asa_gp_attr(gp, attr)

_asa_gp_eff(gp, attr) := _asa_gp_attr("DfltGrpPolicy", attr) if not _asa_gp_attr(gp, attr)

_asa_vpn_filtered(tg) if {
	v := _asa_gp_eff(_asa_tg_policy(tg), "vpn-filter")
	startswith(v, "value ")
	acl := trim_prefix(v, "value ")
	es := _asa_acl(acl)
	count(es) > 0
	not _asa_unrestricted(_asa_aces(es))
}

# application inspection: the global service policy's policy-map has a class that inspects
_asa_global_pm := _asa_top_val(`^service-policy (\S+) global$`)

_asa_inspects if {
	some k in _sec_keys(sprintf(`^policy-map %s > class \S+$`, [_asa_global_pm]))
	_kid_has(k, `^inspect \S+`)
}

_asa_ipv6_inspect_ok if {
	some k in _sec_keys(sprintf(`^policy-map %s > class \S+$`, [_asa_global_pm]))
	some c in _kids_matching(k, `^inspect ipv6( \S+)?$`)
	_asa_ipv6_map_ok(c)
}

_asa_ipv6_map_ok(c) if c == "inspect ipv6"

_asa_ipv6_map_ok(c) if {
	m := _cap(`^inspect ipv6 (\S+)$`, c)
	key := concat(" ", ["policy-map type inspect ipv6", m])
	_kid_has(key, `^parameters$`)
	_kid_none(concat(" > ", [key, "parameters"]), `^no verify-header (order|type)$`)
}

_asa_ipv6_on if {
	some k in _sec_keys(`^interface \S+$`)
	_kid_has(k, `^ipv6 (address|enable)(\s|$)`)
}

# e-mail alerts: logging mail at severity n or lesser (or a logging list), a from-address, a recipient whose level
# (default errors) includes n, and an smtp-server
_asa_mail_ok(n) if {
	_top_has(`^logging enable$`)
	_asa_mail_level(n)
	_top_has(`^logging from-address \S+@\S+$`)
	some r in _top_matching(`^logging recipient-address \S+@\S+`)
	_asa_rcpt_level(r) >= n
	_top_has(`^smtp-server \S+`)
}

_asa_mail_level(n) if _asa_level(_asa_top_val(`^logging mail (\S+)$`)) >= n

_asa_mail_level(n) if _asa_list_level_ok(_asa_top_val(`^logging mail (\S+)$`), n)

_asa_rcpt_level(r) := _asa_level(_cap(`\slevel (\S+)$`, r))

_asa_rcpt_level(r) := 3 if not regex.match(`\slevel \S+$`, r)

# SNMP trap alternative: syslog traps enabled, logging history at warnings or lesser (or a list), a trap host
_asa_snmp_alert if {
	_top_has(`^snmp-server enable traps .*\bsyslog\b`)
	_asa_hist_ok
	some h in _top_matching(`^snmp-server host `)
	not regex.match(`\spoll(\s|$)`, h)
}

_asa_hist_ok if _asa_level(_asa_top_val(`^logging history (\S+)$`)) >= 4

_asa_hist_ok if _asa_list_level_ok(_asa_top_val(`^logging history (\S+)$`), 4)
'''

INSIDE, OUTSIDE = "interface GigabitEthernet0/1", "interface GigabitEthernet0/0"
INSIDE_ACL = ["deny udp any any eq snmp log", "deny udp any any eq snmptrap log", "deny udp any any eq ntp log",
              "deny udp any any eq syslog log", "deny tcp any any eq 22 log", "deny tcp any any eq tacacs log",
              "permit tcp 192.0.2.0 255.255.255.0 any eq www", "permit tcp 192.0.2.0 255.255.255.0 any eq https",
              "deny ip any any log"]
INSIDE_LINES = [f"access-list INSIDE_IN extended {e}" for e in INSIDE_ACL]
OUTSIDE_LINES = ["access-list OUTSIDE_IN extended permit tcp any host 192.0.2.10 eq https",
                 "access-list OUTSIDE_IN extended deny ip any any log"]
BASE = cfg((OUTSIDE, ["nameif outside", "security-level 0", "ip address 198.51.100.1 255.255.255.0"]),
           (INSIDE, ["nameif inside", "security-level 100", "ip address 192.0.2.1 255.255.255.0",
                     "ipv6 address 2001:db8::1/64"]),
           *INSIDE_LINES, *OUTSIDE_LINES,
           "access-group OUTSIDE_IN in interface outside", "access-group INSIDE_IN in interface inside")
DECL = {"internal_interfaces": ["inside"], "external_interfaces": ["outside"], "perimeter_device_addresses": [],
        "noc_management_services": ["udp/161", "udp/162", "udp/514", "tcp/22"]}


def decl(*names):
    return {"declared": {n: DECL[n] for n in names}}


LOGCFG = cfg("logging enable", "logging timestamp", "logging buffered informational", "logging queue 8192",
             "logging trap notifications", "logging host inside 192.0.2.50 6/1514", "logging permit-hostdown")
MAIL = cfg("logging enable", "logging host inside 192.0.2.50 6/1514", "logging mail warnings",
           "logging from-address firewall@example.com", "logging recipient-address fwadmin@example.com level warnings",
           "smtp-server 192.0.2.25")
THREAT_NA = dict(obj={"facts": {"context_mode": "single"}, "declared": {"separate_idps": False}},
                 na=['input.facts.context_mode == "multiple"', "input.declared.separate_idps == true"],
                 na_ev=[("facts", "context_mode"), ("declared", "separate_idps")],
                 na_case=[("obj", {"facts": {"context_mode": "multiple"}, "declared": {"separate_idps": True}})],
                 na_expect="multi-context mode (show mode) with a separate IDPS (input.declared.separate_idps)")
