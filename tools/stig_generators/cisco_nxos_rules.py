"""Cisco NX-OS switch STIG logic tables (NDM V3R6, L2S V3R4, RTR V3R4) for gen_cisco.py.

Every entry was written against that rule's own check text in catalogs/<key>.json. Fixture addresses are RFC 5737
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24); prefix-list / ACL CONTENTS that DISA names (Bogons, RFC 1918) are
the check's values, not hosts.
"""
from cisco_na_selectors import typed_selectors
from gen_cisco import R, both, attest, plus_attest, top_line, no_top, kid, cfg, CFG_LINES, CFG_SECS, feature_na, decl_na, MINCFG

AAA_ONLINE = ("facts", "aaa_servers_online")

NX_CONTRACT = """REQUIRED COLLECTION COMMAND: `show running-config all` (cisco.nxos.nxos_command). Plain `show running-config` omits
settings left at their default, and rules that read a default-valued line are then Open for missing evidence.
input.config.lines / input.config.sections : `show running-config all` output, see gen_cisco.py
input.facts.aaa_servers_online   : addresses of the AAA servers that answered (`show radius-server statistics` /
                                   `show tacacs-server statistics` via nxos_command, or `test aaa server ...`)
input.facts.version              : NX-OS release (cisco.nxos.nxos_facts ansible_net_version, `show version`)
input.facts.ca_certificates      : [{trustpoint, issuer_cn, issuer_o, issuer_ou}] parsed from `show crypto ca certificates`
input.facts.vtp                  : {password_configured: bool} from `show vtp password` (read only when VTP runs a
                                   mode other than off / transparent)
input.declared.*                 : site declarations (absent or wrongly typed -> Open; [] is a real "none");
                                   interface names exactly as in the config ("Ethernet1/1"). Listed below.
input.attest.<key>               : reviews DISA leaves to a person (design plan, PPSM, ISSM interview)"""

NX_HELPERS = r'''
# ── NX-OS helpers ──────────────────────────────────────────────────────────────────────────────
# AAA accounting to a server group whose servers are defined and online
_nx_acct_group := _cap(`^aaa accounting default group (\S+)`, ls[0]) if {
	ls := _top_matching(`^aaa accounting default group \S+`)
	count(ls) == 1
}

_nx_group_servers(g) := {_cap(`^server (\S+)$`, c) |
	some k in [concat(" ", ["aaa group server radius", g]), concat(" ", ["aaa group server tacacs+", g])]
	some c in _kids(k)
	regex.match(`^server \S+$`, c)
}

_nx_servers_online(ss) if {
	on := input.facts.aaa_servers_online
	is_array(on)
	every s in ss {
		s in on
	}
}

_nx_acct_ok if {
	ss := _nx_group_servers(_nx_acct_group)
	count(ss) > 0
	_nx_servers_online(ss)
}

# the one numeric value of a top-level command (exactly one line matches)
_nx_top_num(re) := _num(_cap(re, ls[0])) if {
	ls := _top_matching(re)
	count(ls) == 1
}

# the one numeric value of a child of a block
_nx_kid_num(key, re) := _num(_cap(re, cs[0])) if {
	cs := _kids_matching(key, re)
	count(cs) == 1
}

# the one list-valued top-level command ("ssh macs a b") as a list of words after the prefix
_nx_top_list(prefix) := array.slice(_words(ls[0]), count(_words(prefix)), count(_words(ls[0]))) if {
	ls := [l | some l in _top; startswith(concat("", [l, " "]), concat("", [prefix, " "]))]
	count(ls) == 1
}

# NX-OS banner motd <d>...<d>: the text between the delimiters
_nx_banner := t if {
	ls := _cfg_lines
	idx := [i | some i, l in ls; startswith(trim_space(l), "banner motd ")]
	count(idx) == 1
	first := trim_prefix(trim_space(ls[idx[0]]), "banner motd ")
	d := substring(first, 0, 1)
	rest := substring(first, 1, -1)
	t := _nx_banner_text(ls, idx[0], d, rest)
}

_nx_banner_text(_, _, d, rest) := split(rest, d)[0] if contains(rest, d)

_nx_banner_text(ls, i, d, rest) := concat(" ", array.concat(array.concat([rest], body), [split(ls[e], d)[0]])) if {
	not contains(rest, d)
	count(ls) > i + 1
	ends := [j | some j in numbers.range(i + 1, count(ls) - 1); contains(ls[j], d)]
	count(ends) > 0
	e := ends[0]
	body := array.slice(ls, i + 1, e)
}
'''

DOD_BANNER = ("You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use "
              "only. By using this IS (which includes any device attached to this IS), you consent to the following "
              "conditions: -The USG routinely intercepts and monitors communications on this IS for purposes including, "
              "but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel "
              "misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations. -At any time, the USG "
              "may inspect and seize data stored on this IS. -Communications using, or data stored on, this IS are not "
              "private, are subject to routine monitoring, interception, and search, and may be disclosed or used for "
              "any USG-authorized purpose. -This IS includes security measures (e.g., authentication and access "
              "controls) to protect USG interests--not for your personal benefit or privacy. -Notwithstanding the "
              "above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring "
              "of the content of privileged communications, or work product, related to personal representation or "
              "services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work "
              "product are private and confidential. See User Agreement for details.")

# ── NDM ─────────────────────────────────────────────────────────────────────────────────────────
ACCT = cfg("aaa accounting default group RADIUS_SERVERS",
           ("aaa group server radius RADIUS_SERVERS", ["server 192.0.2.10", "server 192.0.2.11"]))


def acct(what):
    return R([["_nx_acct_ok"]], [CFG_LINES, CFG_SECS, AAA_ONLINE], ACCT,
             [("del", "aaa accounting default group RADIUS_SERVERS")],
             f"aaa accounting default group <G> sending {what} to a server group whose servers are defined and online "
             "(input.facts.aaa_servers_online)",
             obj={"facts": {"aaa_servers_online": ["192.0.2.10", "192.0.2.11"]}})


def banner_lines(text, width=100):
    words, out, cur = text.split(" "), [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width:
            out.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}".strip()
    return out + [cur]


BANNER = banner_lines(DOD_BANNER)
BANNER_CFG = cfg("banner motd #", *BANNER, "#")
SNMP_USER = "snmp-server user NETOPS network-operator auth sha 0x0123456789abcdef priv aes-128 0x0123456789abcdef localizedkey"
SNMP_HOST = "snmp-server host 192.0.2.10 traps version 3 priv NETOPS"
MGMT_ACL = ("ip access-list MGMT_NET", ["10 permit ip 192.0.2.0/24 any", "20 deny ip any any log"])
COPP = cfg(("control-plane", ["service-policy input CONTROL_PLANE_POLICY"]),
           ("policy-map type control-plane CONTROL_PLANE_POLICY", ["class CoPP_CRITICAL", "class CoPP_DEFAULT"]),
           ("policy-map type control-plane CONTROL_PLANE_POLICY > class CoPP_CRITICAL",
            ["police cir 512000 bps bc 8000 bytes conform transmit violate transmit"]),
           ("policy-map type control-plane CONTROL_PLANE_POLICY > class CoPP_DEFAULT",
            ["police cir 64000 bps bc 1000 bytes conform transmit violate drop"]),
           ("class-map type control-plane match-all CoPP_CRITICAL", ["match access-group name CoPP_CRITICAL"]),
           ("class-map type control-plane match-all CoPP_DEFAULT", ["match access-group name CoPP_DEFAULT"]),
           ("ip access-list CoPP_CRITICAL", ["10 permit ospf 192.0.2.1/32 any", "20 permit tcp 192.0.2.2/32 any eq bgp"]),
           ("ip access-list CoPP_DEFAULT", ["10 permit ip any any"]))

COPP_SPEC = R([["_nx_copp_applied"]], [CFG_LINES, CFG_SECS], COPP,
              [("delc", "control-plane", "service-policy input CONTROL_PLANE_POLICY")],
              "control-plane service-policy input <P> naming a policy-map type control-plane whose classes police")

NX_HELPERS += r'''
# CoPP: control-plane service-policy input P, P is a control-plane policy-map, every class of it polices
_nx_copp_applied if {
	p := _cap(`^service-policy input (\S+)$`, _kids_matching("control-plane", `^service-policy input \S+$`)[0])
	key := concat(" ", ["policy-map type control-plane", p])
	classes := _kids_matching(key, `^class \S+$`)
	count(classes) > 0
	every c in classes {
		_kid_has(concat(" > ", [key, c]), `^police\b`)
	}
}

# management ACL: every permit's source is a declared management prefix and the ACL ends by denying everything
_nx_mgmt_acl_ok(name) if {
	es := _acl(name)
	nets := _decl("management_networks")
	_acl_ends_deny_all(name)
	every e in es {
		_mgmt_entry_ok(e, nets)
	}
}

_mgmt_entry_ok(e, _) if not startswith(e, "permit ")

_mgmt_entry_ok(e, nets) if {
	startswith(e, "permit ")
	_words(e)[2] in nets
}

# ACLs used for CoPP classification (their deny entries are "not this class", not drops)
_nx_copp_acls := {_cap(`^match access-group name (\S+)$`, c) |
	some k in _sec_keys(`^class-map type control-plane `)
	some c in _kids(k)
	regex.match(`^match access-group name \S+$`, c)
}

# every deny entry of every (non-CoPP) ACL logs
_nx_all_denies_logged if {
	ks := _sec_keys(`^ip access-list (extended )?\S+$`)
	every k in ks {
		_nx_acl_denies_logged_or_copp(k)
	}
}

_nx_acl_denies_logged_or_copp(k) if _cap(`(\S+)$`, k) in _nx_copp_acls

_nx_acl_denies_logged_or_copp(k) if {
	not _cap(`(\S+)$`, k) in _nx_copp_acls
	_acl_denies_log(_cap(`(\S+)$`, k))
}

# SNMP: every user authenticates with SHA (and, for priv, encrypts with AES); no community (v1/v2c) access;
# every notification host uses version 3 with the required security level
_nx_snmp_users := _top_matching(`^snmp-server user \S+`)

_nx_snmp_auth_ok if {
	us := _nx_snmp_users
	_top_none(`^snmp-server community `)
	every u in us {
		regex.match(`\sauth (sha|sha-256|sha-384|sha-512)\s`, u)
	}
	every h in _top_matching(`^snmp-server host `) {
		regex.match(`\sversion 3 (auth|priv)\s`, h)
	}
}

_nx_snmp_priv_ok if {
	us := _nx_snmp_users
	_top_none(`^snmp-server community `)
	every u in us {
		regex.match(`\spriv aes-(128|192|256)\s`, u)
	}
	every h in _top_matching(`^snmp-server host `) {
		regex.match(`\sversion 3 priv\s`, h)
	}
}

# the servers of a login authentication group: at least two distinct, each defined as a radius/tacacs host
_nx_login_group(method) := _cap(sprintf(`^aaa authentication login %s group (\S+)`, [method]), ls[0]) if {
	ls := _top_matching(sprintf(`^aaa authentication login %s group \S+`, [method]))
	count(ls) == 1
}

_nx_two_defined_servers(g) if {
	ss := _nx_group_servers(g)
	count(ss) >= 2
	every s in ss {
		_top_has(sprintf(`^(radius|tacacs)-server host %s(\s|$)`, [s]))
	}
}

_distinct_caps(re) := {_cap(re, l) | some l in _top; regex.match(re, l)}
'''

NDM = {
    "CISC-ND-000010": R([['_nx_kid_num("line vty", `^session-limit ([0-9]+)$`) >= 1']], [CFG_SECS],
                        cfg(("line vty", ["session-limit 2"])), [("delc", "line vty", "session-limit 2")],
                        "line vty session-limit <n> (n >= 1, the organization-defined number)"),
    "CISC-ND-000090": acct("account creation records"),
    "CISC-ND-000100": acct("account modification records"),
    "CISC-ND-000110": acct("account disabling records"),
    "CISC-ND-000120": acct("account removal records"),
    "CISC-ND-000140": R([['_nx_mgmt_acl_ok(_cap(`^access-class (\\S+) in$`, _kids_matching("line vty", `^access-class \\S+ in$`)[0]))'],
                         ['_nx_mgmt_acl_ok(_intf_acl("interface mgmt0", "in"))']],
                        [CFG_LINES, CFG_SECS, ("declared", "management_networks")],
                        cfg(("line vty", ["access-class MGMT_NET in"]), MGMT_ACL),
                        [("set", "ip access-list MGMT_NET", ["10 permit ip any any", "20 deny ip any any log"])],
                        "line vty access-class <ACL> in, or interface mgmt0 ip access-group <ACL> in, where every permit's "
                        "source is a declared management network and the ACL ends with deny ip any any",
                        obj={"declared": {"management_networks": ["192.0.2.0/24"]}}),
    "CISC-ND-000150": R([['n := _nx_top_num(`^ssh login-attempts ([0-9]+)$`)', "n >= 1", "n <= 3"]], [CFG_LINES],
                        cfg("ssh login-attempts 3"), [("del", "ssh login-attempts 3"), ("set", "ssh login-attempts 5", [])],
                        "ssh login-attempts <n> with n from 1 to 3"),
    "CISC-ND-000160": R([[f'_norm_ws(_nx_banner) == "{DOD_BANNER}"']], [CFG_LINES], BANNER_CFG,
                        [("del", BANNER[2])], "banner motd carrying the Standard Mandatory DoD Notice and Consent Banner text"),
    "CISC-ND-000210": acct("administrator activity (accounting) records"),
    "CISC-ND-000290": R([["_nx_all_denies_logged", "_top_has(`^logging ip access-list cache entries [0-9]+$`)"]],
                        [CFG_LINES, CFG_SECS],
                        cfg(("ip access-list BLOCK_INBOUND", ["10 deny icmp any any log", "20 permit ip any any"]),
                            "logging ip access-list cache entries 8000"),
                        [("sub", "ip access-list BLOCK_INBOUND", "10 deny icmp any any log", "10 deny icmp any any")],
                        "every deny entry of every ACL (CoPP classification ACLs excepted) carries log, and "
                        "logging ip access-list cache entries <n> is configured",
                        comment="CoPP classification ACLs are excepted: their deny entries mean \"not this class\" (DISA's own\n"
                                "CISC-ND-001220 example has unlogged denies in them)."),
    "CISC-ND-000330": acct("configuration-change (command) records"),
    "CISC-ND-000470": R([["_top_none(`^feature telnet$`)", 'req := _decl("required_features")',
                          "every l in _top_matching(`^feature \\S+$`) {", '\t_cap(`^feature (\\S+)$`, l) in req', "}"]],
                        [CFG_LINES, ("declared", "required_features")], cfg("feature ssh", "feature tacacs+"),
                        [("set", "feature telnet", [])],
                        "no feature telnet, and every enabled feature is one operations requires (input.declared.required_features)",
                        obj={"declared": {"required_features": ["ssh", "tacacs+", "bgp", "ospf", "pim", "msdp", "dot1x",
                                                                "udld", "dhcp", "lacp", "interface-vlan", "mpls l3vpn"]}}),
    "CISC-ND-000490": R([['count(_distinct_caps(`^username (\\S+)`)) == 1',
                          "_top_none(`^no aaa authentication login default fallback error local$`)"]], [CFG_LINES],
                        cfg("username lastresort password 5 $5$ExampleSalt$ExampleHashOnlyForTests role priv-9"),
                        [("set", "username second password 5 $5$OtherSalt$OtherHash role network-operator", [])],
                        "exactly one local account, and the local fallback is not disabled "
                        "(no 'no aaa authentication login default fallback error local')"),
}


def ssh_list(prefix, allowed, green, bad, what):
    s = ", ".join(f'"{a}"' for a in allowed)
    return R([[f'ls := _nx_top_list("{prefix}")', "count(ls) > 0", "every a in ls {", f"\ta in {{{s}}}", "}"]],
             [CFG_LINES], cfg(f"{prefix} {green}"), [("del", f"{prefix} {green}"), ("set", f"{prefix} {bad}", [])],
             f"{prefix} listing only {what} ({', '.join(allowed)})")


MACS = ["hmac-sha2-256", "hmac-sha2-512"]
CIPHERS = ["aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"]
NO_STRENGTH = no_top(r"^no password strength-check$", "no 'no password strength-check' (complexity is on by default)",
                     "no password strength-check")
TIMEOUT = cfg(("line console", ["exec-timeout 5"]), ("line vty", ["exec-timeout 5"]))

NDM.update({
    "CISC-ND-000530": ssh_list("ssh macs", MACS, "hmac-sha2-256 hmac-sha2-512", "hmac-sha2-256 hmac-sha1",
                               "FIPS-validated HMACs"),
    "CISC-ND-000570": NO_STRENGTH,
    "CISC-ND-000580": NO_STRENGTH,
    "CISC-ND-000590": NO_STRENGTH,
    "CISC-ND-000600": NO_STRENGTH,
    "CISC-ND-000720": R([["every k in [\"line console\", \"line vty\"] {",
                          "\tn := _nx_kid_num(k, `^exec-timeout ([0-9]+)$`)", "\tn >= 1", "\tn <= 5", "}"]],
                        [CFG_SECS], TIMEOUT, [("sub", "line vty", "exec-timeout 5", "exec-timeout 0")],
                        "exec-timeout from 1 to 5 minutes on both line console and line vty (0 = never)"),
    "CISC-ND-000880": acct("account enabling records"),
    "CISC-ND-000940": acct("privileged-function (command) records"),
    "CISC-ND-000980": top_line(r"^logging logfile \S+ [0-7] size [0-9]+$", "logging logfile LOGFILE1 6 size 4194304",
                               "logging logfile <name> <level> size <bytes> (audit storage allocated)"),
    "CISC-ND-001000": top_line(r"^logging server \S+( [0-6])?( (use-vrf|facility|port) .*)?$",
                               "logging server 192.0.2.10 2",
                               "logging server <host> at severity 0-6 (2 critical in DISA's example; 3-6 accepted; "
                               "no level = the informational default)",
                               bad=[("del", "logging server 192.0.2.10 2"), ("del", "logging server 192.0.2.11 6"),
                                    ("set", "logging server 192.0.2.10 7", [])]),
    "CISC-ND-001030": R([['count(_distinct_caps(`^ntp server (\\S+)`)) >= 2']], [CFG_LINES],
                        cfg("ntp server 192.0.2.20 key 1", "ntp server 192.0.2.21 key 1"),
                        [("del", "ntp server 192.0.2.21 key 1")], "at least two distinct ntp server entries"),
    "CISC-ND-001050": R([["_top_none(`^clock timezone `)"],
                         ["ls := _top_matching(`^clock timezone `)", "count(ls) == 1",
                          "regex.match(`^clock timezone \\S+ -?[0-9]+ [0-9]+$`, ls[0])"]],
                        [CFG_LINES], {}, [("set", "clock timezone EST", [])],
                        "UTC (no clock timezone, the default) or one clock timezone with a numeric UTC offset"),
    "CISC-ND-001130": R([["_nx_snmp_auth_ok"]], [CFG_LINES], cfg(SNMP_USER, SNMP_HOST),
                        [("set", "snmp-server community public group network-operator", [])],
                        "every snmp-server user authenticates with SHA, every snmp-server host uses version 3 auth/priv, "
                        "and no snmp-server community (v1/v2c) is configured"),
    "CISC-ND-001140": R([["_nx_snmp_priv_ok"]], [CFG_LINES], cfg(SNMP_USER, SNMP_HOST),
                        [("del", SNMP_HOST), ("set", "snmp-server host 192.0.2.10 traps version 3 auth NETOPS", [])],
                        "every snmp-server user has priv aes-128/192/256, every snmp-server host uses version 3 priv, "
                        "and no snmp-server community is configured"),
    "CISC-ND-001150": R([], [CFG_LINES], expect="Cisco NX-OS supports only MD5 for NTP authentication, which is not "
                        "FIPS compliant; DISA's check states a permanent finding", permanent=True),
    "CISC-ND-001200": ssh_list("ssh macs", MACS, "hmac-sha2-256 hmac-sha2-512", "hmac-sha2-512 hmac-md5",
                               "FIPS-validated HMACs"),
    "CISC-ND-001210": ssh_list("ssh ciphers", CIPHERS, "aes128-ctr aes256-ctr", "aes256-ctr aes128-cbc 3des-cbc",
                               "FIPS 140-2 approved ciphers"),
    "CISC-ND-001220": plus_attest(COPP_SPEC, "copp_classification_and_rates_reviewed",
                                  "the CoPP class-map ACLs classify traffic appropriately and each class is policed "
                                  "at an appropriate rate (Steps 2 and 3)"),
    "CISC-ND-001240": acct("privilege-modification records"),
    "CISC-ND-001250": acct("privilege-deletion records"),
    "CISC-ND-001260": R([["_top_has(`^logging logfile \\S+ [67]( size [0-9]+)?$`)", "_top_has(`^logging level authpri [67]$`)"]],
                        [CFG_LINES], cfg("logging logfile LOGFILE1 6 size 4194304", "logging level authpri 6"),
                        [("del", "logging level authpri 6")],
                        "logging logfile at level 6 (or 7) and logging level authpri 6 (or 7), so logon events are recorded"),
    "CISC-ND-001270": acct("privileged-activity records"),
    "CISC-ND-001280": top_line(r"^logging level authpri [67]$", "logging level authpri 6",
                               "logging level authpri 6 (or 7): session start and end are logged"),
    "CISC-ND-001310": top_line(r"^logging server \S+", "logging server 192.0.2.10 2",
                               "at least one logging server (log records off-loaded)",
                               bad=[("del", "logging server 192.0.2.10 2"), ("del", "logging server 192.0.2.11 6")]),
    "CISC-ND-001370": R([['_nx_two_defined_servers(_nx_login_group("default"))',
                          '_nx_two_defined_servers(_nx_login_group("console"))']], [CFG_LINES, CFG_SECS],
                        cfg("aaa authentication login default group RADIUS_SERVERS",
                            "aaa authentication login console group RADIUS_SERVERS",
                            'radius-server host 192.0.2.10 key 7 "testkey" authentication accounting',
                            'radius-server host 192.0.2.11 key 7 "testkey" authentication accounting',
                            ("aaa group server radius RADIUS_SERVERS", ["server 192.0.2.10", "server 192.0.2.11"])),
                        [("delc", "aaa group server radius RADIUS_SERVERS", "server 192.0.2.11")],
                        "aaa authentication login default and console use a server group with at least two distinct "
                        "servers, each defined by radius-server/tacacs-server host"),
    "CISC-ND-001410": R([["some k in _sec_keys(`^event manager applet \\S+$`)",
                          "_kid_has(k, `^event syslog pattern .*CONFIG`)",
                          '_kid_has(k, `^action \\S+ cli (command )?"?copy (running|startup)-config (scp|sftp)://`)']],
                        [CFG_SECS],
                        cfg(("event manager applet BACKUP_CONFIG",
                             ['event syslog pattern "SYSLOG_CONFIG_I"',
                              'action 1 cli "copy startup-config scp://backup@192.0.2.30/nx-config.bak"',
                              'action 2 syslog priority informational msg "Configuration backup was executed"'])),
                        [("del", "event manager applet BACKUP_CONFIG")],
                        "an event manager applet triggered by the configuration-change syslog that copies the "
                        "configuration to an scp/sftp server"),
    "CISC-ND-001440": R([["certs := input.facts.ca_certificates", "is_array(certs)", "count(certs) > 0",
                          'orgs := _decl("approved_ca_organizations")',
                          "tps := {_cap(`^crypto ca trustpoint (\\S+)$`, l) | some l in _top_matching(`^crypto ca trustpoint \\S+$`)}",
                          "every tp in tps {", "\tsome c in certs", "\tc.trustpoint == tp", "}",
                          "every c in certs {", "\tc.issuer_o in orgs", "}"]],
                        [CFG_LINES, ("facts", "ca_certificates"), ("declared", "approved_ca_organizations")],
                        cfg("crypto ca trustpoint CA_X"),
                        [("obj", {"facts": {"ca_certificates": [{"trustpoint": "CA_X", "issuer_cn": "Example Root",
                                                                 "issuer_o": "Example Corp", "issuer_ou": "PKI"}]}})],
                        "every configured CA trustpoint has certificates whose issuer O is a declared DoD / DoD-approved "
                        "CA organization (show crypto ca certificates)",
                        obj={"facts": {"ca_certificates": [{"trustpoint": "CA_X", "issuer_cn": "DoD Root CA 6",
                                                            "issuer_o": "U.S. Government", "issuer_ou": "PKI"}]},
                             "declared": {"approved_ca_organizations": ["U.S. Government"]}},
                        na=["_top_none(`^crypto ca trustpoint `)"], na_ev=[CFG_LINES],
                        na_case=[("del", "crypto ca trustpoint CA_X")],
                        na_expect="PKI certificates are not implemented (no crypto ca trustpoint)"),
    "CISC-ND-001450": R([['count(_distinct_caps(`^logging server (\\S+)`)) >= 2']], [CFG_LINES],
                        cfg("logging server 192.0.2.10 2", "logging server 192.0.2.11 6"),
                        [("del", "logging server 192.0.2.11 6")], "at least two distinct logging server hosts"),
    "CISC-ND-001470": R([["v := input.facts.version", "is_string(v)", 'v in _decl("supported_releases")']],
                        [("facts", "version"), ("declared", "supported_releases")], {},
                        [("obj", {"facts": {"version": "7.0(3)I4(1)"}})],
                        "the running NX-OS release (show version) is one Cisco currently supports (input.declared.supported_releases)",
                        obj={"facts": {"version": "10.3(4a)"}, "declared": {"supported_releases": ["10.3(4a)", "10.4(2)"]}}),
})


# ── L2S ─────────────────────────────────────────────────────────────────────────────────────────
NX_HELPERS += r'''
# declared numbers (whole), else undefined
_decl_nums(name) := v if {
	v := input.declared[name]
	is_array(v)
	every x in v {
		is_number(x)
		x == floor(x)
	}
}

_decl_num(name) := v if {
	v := input.declared[name]
	is_number(v)
	v == floor(v)
}

# VLAN list "1,4,6-10" -> set of numbers; _vlans_ok when every part parses
_vlan_part(p) := [_num(p)] if regex.match(`^[0-9]+$`, p)

_vlan_part(p) := numbers.range(_num(r[0]), _num(r[1])) if {
	r := split(p, "-")
	count(r) == 2
	_num(r[0]) <= _num(r[1])
}

_vlans(s) := {n | some p in split(s, ","); some n in _vlan_part(trim_space(p))}

_vlans_ok(s) if {
	every p in split(s, ",") {
		_vlan_part(trim_space(p))
	}
}

# 802.1x on a port: authenticator, port-control auto and a compliant host-mode; or MAC Authentication Bypass
_nx_dot1x_port(k) if {
	_kid_has(k, `^dot1x pae authenticator$`)
	_kid_has(k, `^dot1x port-control auto$`)
	_kid_has(k, `^dot1x host-mode (single-host|multi-domain|multi-auth)$`)
	_kid_none(k, `^dot1x host-mode multi-host$`)
}

# MAB is the 802.1x fallback: it authenticates only on a port under port-control auto (a port left at the default
# force-authorized forwards everything whatever MAB says), and never in host-mode multi-host
_nx_dot1x_port(k) if {
	_kid_has(k, `^dot1x mac-auth-bypass(\s|$)`)
	_kid_has(k, `^dot1x port-control auto$`)
	_kid_none(k, `^dot1x host-mode multi-host$`)
}

# a port exempt as an 802.1x / MAB port (both need port-control auto to authenticate anything)
_nx_dot1x_exempt(k) if _kid_has(k, `^dot1x port-control auto$`)

_nx_dot1x_global if {
	g := _cap(`^aaa authentication dot1x default group (\S+)$`, _top_matching(`^aaa authentication dot1x default group \S+$`)[0])
	ss := _nx_group_servers(g)
	count(ss) > 0
	every s in ss {
		_top_has(sprintf(`^radius-server host %s(\s|$)`, [s]))
	}
}

_nx_trunks := [h | some h in _intf_headers; _kid_has(h, `^switchport mode trunk$`)]

# the one "switchport access vlan N" of an interface; 1 (the default VLAN) when the port sets none
_nx_access_vlan(k) := _nx_kid_num(k, `^switchport access vlan ([0-9]+)$`)

_nx_access_vlan(k) := 1 if count(_kids_matching(k, `^switchport access vlan `)) == 0

_nx_native_vlan(k) := _nx_kid_num(k, `^switchport trunk native vlan ([0-9]+)$`)

_nx_native_vlan(k) := 1 if count(_kids_matching(k, `^switchport trunk native vlan `)) == 0

# trunk allowed VLAN list (one line, parseable); a trunk with no list carries every VLAN
_nx_trunk_allowed(k) := _vlans(a) if {
	cs := _kids_matching(k, `^switchport trunk allowed vlan \S+$`)
	count(cs) == 1
	a := _cap(`^switchport trunk allowed vlan (\S+)$`, cs[0])
	_vlans_ok(a)
}

_nx_trunk_allowed(k) := numbers.range(1, 4094) if count(_kids_matching(k, `^switchport trunk allowed vlan `)) == 0

# a global "<prefix> <vlan list>" command (one line) covers every VLAN in vs
_nx_vlan_cmd_covers(prefix, vs) if {
	ls := _top_matching(sprintf(`^%s \S+$`, [prefix]))
	count(ls) == 1
	have := _vlans(_cap(sprintf(`^%s (\S+)$`, [prefix]), ls[0]))
	every v in vs {
		v in have
	}
}
'''

E1, E2, E3, E4, E5 = (f"interface Ethernet1/{n}" for n in range(1, 6))
DOT1X = ["dot1x pae authenticator", "dot1x port-control auto", "dot1x host-mode single-host"]
L2_DECL = {"host_facing_interfaces": ["Ethernet1/2"], "untrusted_access_interfaces": ["Ethernet1/2", "Ethernet1/4"],
           "access_layer_interfaces": ["Ethernet1/2", "Ethernet1/4"], "access_interfaces": ["Ethernet1/2", "Ethernet1/4"],
           "fiber_neighbor_interfaces": ["Ethernet1/1"], "unused_interfaces": ["Ethernet1/5"], "inactive_vlan": 999,
           "user_vlans": [10, 11], "trunks_requiring_default_vlan": []}
TRUNK = cfg((E1, ["switchport", "switchport mode trunk", "switchport trunk native vlan 44",
                  "switchport trunk allowed vlan 2-998,1000-4094"]))


def decl(*names):
    return {"declared": {n: L2_DECL[n] for n in names}}


def every_decl_intf(decl_name, regex, green_model, child, bad_intf, expect, extra_ev=()):
    return R([[f'_decl_intfs_have("{decl_name}", `{regex}`)']], [CFG_LINES, CFG_SECS, ("declared", decl_name), *extra_ev],
             green_model, [("delc", bad_intf, child)], expect, obj=decl(decl_name))


L2S = {
    "CISC-L2-000020": None, "CISC-L2-000080": None,
    "CISC-L2-000030": R([["_top_none(`^feature vtp$`)"],
                         ["_top_has(`^feature vtp$`)", "_top_has(`^vtp mode (off|transparent)$`)"],
                         ["_top_has(`^feature vtp$`)", "input.facts.vtp.password_configured == true"]],
                        [CFG_LINES], {}, [("set", "feature vtp", []), ("set", "vtp mode server", [])],
                        "VTP not enabled, or in mode off / transparent, or a VTP password is configured "
                        "(show vtp password, input.facts.vtp.password_configured)"),
    "CISC-L2-000060": None, "CISC-L2-000070": None,
    "CISC-L2-000090": every_decl_intf("access_layer_interfaces", r"^spanning-tree guard root$",
                                      cfg((E2, ["spanning-tree guard root"]), (E4, ["spanning-tree guard root"])),
                                      "spanning-tree guard root", E4,
                                      "spanning-tree guard root on every port to access-layer switches and hosts "
                                      "(input.declared.access_layer_interfaces)"),
    "CISC-L2-000100": every_decl_intf("untrusted_access_interfaces", r"^spanning-tree bpduguard enable$",
                                      cfg((E2, ["spanning-tree bpduguard enable"]), (E4, ["spanning-tree bpduguard enable"])),
                                      "spanning-tree bpduguard enable", E2,
                                      "spanning-tree bpduguard enable on every user-facing / untrusted access port "
                                      "(input.declared.untrusted_access_interfaces)"),
    "CISC-L2-000110": top_line(r"^spanning-tree loopguard default$", "spanning-tree loopguard default",
                               "spanning-tree loopguard default"),
    "CISC-L2-000120": every_decl_intf("access_interfaces", r"^switchport block unicast$",
                                      cfg((E2, ["switchport block unicast"]), (E4, ["switchport block unicast"])),
                                      "switchport block unicast", E4,
                                      "switchport block unicast on every access port (input.declared.access_interfaces)"),
    "CISC-L2-000130": R([["_top_has(`^ip dhcp snooping$`)", 'vs := _decl_nums("user_vlans")',
                          '_nx_vlan_cmd_covers("ip dhcp snooping vlan", vs)']],
                        [CFG_LINES, ("declared", "user_vlans")],
                        cfg("feature dhcp", "ip dhcp snooping", "ip dhcp snooping vlan 10-11"),
                        [("del", "ip dhcp snooping vlan 10-11"), ("set", "ip dhcp snooping vlan 10", [])],
                        "ip dhcp snooping and ip dhcp snooping vlan <list> covering every user VLAN (input.declared.user_vlans)",
                        obj=decl("user_vlans")),
    "CISC-L2-000140": R([['names := _decl("untrusted_access_interfaces")', "every n in names {",
                          "\tk := _intf_key(n)", "\t_nx_ipsg_ok(k)", "}"]],
                        [CFG_LINES, CFG_SECS, ("declared", "untrusted_access_interfaces")],
                        cfg((E2, DOT1X), (E4, ["ip verify source dhcp-snooping-vlan"])),
                        [("delc", E4, "ip verify source dhcp-snooping-vlan")],
                        "ip verify source dhcp-snooping-vlan on every untrusted access port that is not an 802.1x / MAB "
                        "port (those are exempt by the check's note)", obj=decl("untrusted_access_interfaces")),
    "CISC-L2-000150": R([['_nx_vlan_cmd_covers("ip arp inspection vlan", _decl_nums("user_vlans"))']],
                        [CFG_LINES, ("declared", "user_vlans")], cfg("ip arp inspection vlan 10-11"),
                        [("del", "ip arp inspection vlan 10-11"), ("set", "ip arp inspection vlan 11", [])],
                        "ip arp inspection vlan <list> covering every user VLAN", obj=decl("user_vlans")),
    "CISC-L2-000160": R([['names := _decl("host_facing_interfaces")', "every n in names {", "\t_nx_storm_ok(_intf_key(n))", "}"]],
                        [CFG_LINES, CFG_SECS, ("declared", "host_facing_interfaces")],
                        cfg((E2, ["storm-control broadcast level 40.00"])),
                        [("sub", E2, "storm-control broadcast level 40.00", "storm-control broadcast level 100.00")],
                        "storm-control broadcast level <n> below 100 percent, or level pps <n> above 0, on every host-facing port "
                        "(100 percent suppresses nothing)",
                        obj=decl("host_facing_interfaces")),
    "CISC-L2-000170": R([["_top_none(`^no ip igmp snooping(\\s+vlan\\s.*)?$`)",
                          "every k in _sec_keys(`^vlan configuration `) {", "\t_kid_none(k, `^no ip igmp snooping$`)", "}"]],
                        [CFG_LINES, CFG_SECS], {}, [("set", "vlan configuration 11", ["no ip igmp snooping"])],
                        "IGMP snooping not disabled globally or for any VLAN"),
    "CISC-L2-000190": R([['fs := _decl("fiber_neighbor_interfaces")', "count(fs) == 0"],
                         ['fs := _decl("fiber_neighbor_interfaces")', "count(fs) > 0", "every n in fs {", "\t_nx_udld_ok(_intf_key(n))", "}"]],
                        [CFG_LINES, CFG_SECS, ("declared", "fiber_neighbor_interfaces")], cfg("feature udld"),
                        [("set", E1, TRUNK[E1] + ["udld disable"])],
                        "on every fiber interconnection: feature udld and udld not disabled on the port, or the port in "
                        "an LACP (mode active) port-channel", obj=decl("fiber_neighbor_interfaces")),
    "CISC-L2-000210": R([['v := _decl_num("inactive_vlan")', 'names := _decl("unused_interfaces")',
                          "every n in names {", "\t_nx_unused_ok(_intf_key(n), v)", "}",
                          "every t in _nx_trunks {", "\tnot v in _nx_trunk_allowed(t)", "}"]],
                        [CFG_LINES, CFG_SECS, ("declared", "unused_interfaces"), ("declared", "inactive_vlan")],
                        cfg((E5, ["shutdown", "switchport access vlan 999"])),
                        [("sub", E5, "switchport access vlan 999", "switchport access vlan 10")],
                        "every unused access port (not 802.1x) is in the declared inactive VLAN, and no trunk allows it",
                        obj=decl("unused_interfaces", "inactive_vlan")),
    "CISC-L2-000220": R([['names := _decl("access_interfaces")', "every n in names {",
                          "\tk := _intf_key(n)", "\t_kid_none(k, `^switchport mode trunk$`)", "\t_nx_access_vlan(k) != 1", "}",
                          "every h in _intf_headers {", "\t_kid_none(h, `^switchport access vlan 1$`)", "}"]],
                        [CFG_LINES, CFG_SECS, ("declared", "access_interfaces")],
                        cfg((E2, ["switchport access vlan 10"]), (E4, ["switchport access vlan 11"])),
                        [("delc", E4, "switchport access vlan 11")],
                        "no access port in VLAN 1: every declared access port names an access VLAN other than 1 "
                        "(no line = VLAN 1) and no interface sets switchport access vlan 1", obj=decl("access_interfaces")),
    "CISC-L2-000230": R([['keep := _decl("trunks_requiring_default_vlan")', "every t in _nx_trunks {",
                          "\t_nx_trunk_prunes_vlan1(t, keep)", "}"]],
                        [CFG_LINES, CFG_SECS, ("declared", "trunks_requiring_default_vlan")], TRUNK,
                        [("sub", E1, "switchport trunk allowed vlan 2-998,1000-4094", "switchport trunk allowed vlan 1-998,1000-4094")],
                        "every trunk's allowed VLAN list excludes VLAN 1 unless the trunk is declared as requiring it "
                        "(a trunk with no list carries every VLAN)", obj=decl("trunks_requiring_default_vlan")),
    "CISC-L2-000240": R([["_kid_none(\"interface Vlan1\", `^ip(v6)? address `)"]], [CFG_LINES, CFG_SECS],
                        cfg(("interface Vlan44", ["description Management VLAN", "ip address 192.0.2.1/24"])),
                        [("set", "interface Vlan1", ["ip address 192.0.2.2/24"])],
                        "interface Vlan1 has no IP address (the default VLAN is not used for management)"),
    "CISC-L2-000250": R([['_decl_intfs_lack("untrusted_access_interfaces", `^switchport mode (trunk|fex-fabric)$`)']],
                        [CFG_LINES, CFG_SECS, ("declared", "untrusted_access_interfaces")], cfg((E4, ["switchport"])),
                        [("addc", E4, "switchport mode trunk")],
                        "no user-facing / untrusted port is a trunk", obj=decl("untrusted_access_interfaces")),
    "CISC-L2-000260": R([["every t in _nx_trunks {", "\t_nx_native_vlan(t) != 1", "}"],
                         ["_top_has(`^vlan dot1q tag native$`)"]],
                        [CFG_LINES, CFG_SECS], TRUNK,
                        [("delc", E1, "switchport trunk native vlan 44")],
                        "every trunk's native VLAN is not VLAN 1 (no line = 1), or vlan dot1q tag native is configured"),
    "CISC-L2-000270": R([['names := _decl("access_interfaces")',
                          "natives := {_nx_native_vlan(t) | some t in _nx_trunks}", "every n in names {",
                          "\tnot _nx_access_vlan(_intf_key(n)) in natives", "}",
                          "every h in _intf_headers {", "\t_nx_access_not_native(h, natives)", "}"]],
                        [CFG_LINES, CFG_SECS, ("declared", "access_interfaces")], TRUNK,
                        [("sub", E4, "switchport access vlan 11", "switchport access vlan 44")],
                        "no access port is in a trunk's native VLAN", obj=decl("access_interfaces")),
}

NX_HELPERS += r'''
# storm control for broadcast: a level below 100 percent, or a packets-per-second rate above 0 (DISA: PPS or level)
_nx_storm_ok(k) if {
	cs := _kids_matching(k, `^storm-control broadcast level `)
	count(cs) == 1
	_storm_value_ok(trim_prefix(cs[0], "storm-control broadcast level "))
}

_storm_value_ok(v) if {
	regex.match(`^[0-9]+(\.[0-9]+)?$`, v)
	to_number(v) < 100
}

_storm_value_ok(v) if {
	regex.match(`^pps [0-9]+(\.[0-9]+)?[km]?$`, v)
	to_number(regex.replace(trim_prefix(v, "pps "), `[km]$`, "")) > 0
}

_nx_ipsg_ok(k) if _nx_dot1x_exempt(k)

_nx_ipsg_ok(k) if {
	not _nx_dot1x_exempt(k)
	_kid_has(k, `^ip verify source dhcp-snooping-vlan$`)
}

_nx_udld_ok(k) if {
	_top_has(`^feature udld$`)
	_kid_none(k, `^udld disable(d)?$`)
}

_nx_udld_ok(k) if _kid_has(k, `^channel-group [0-9]+ mode active$`)

_nx_unused_ok(k, _) if _nx_dot1x_exempt(k)

_nx_unused_ok(k, v) if {
	not _nx_dot1x_exempt(k)
	_kid_has(k, `^shutdown$`)
	_nx_access_vlan(k) == v
}

_nx_trunk_prunes_vlan1(t, keep) if trim_prefix(t, "interface ") in keep

_nx_trunk_prunes_vlan1(t, keep) if {
	not trim_prefix(t, "interface ") in keep
	not 1 in _nx_trunk_allowed(t)
	_nx_trunk_allowed(t)
}

_nx_access_not_native(h, _) if count(_kids_matching(h, `^switchport access vlan `)) == 0

_nx_access_not_native(h, natives) if {
	count(_kids_matching(h, `^switchport access vlan `)) > 0
	not _nx_access_vlan(h) in natives
}
'''

_8021X = both(R([['names := _decl("host_facing_interfaces")', "every n in names {", "\t_nx_dot1x_port(_intf_key(n))", "}"]],
                [CFG_LINES, CFG_SECS, ("declared", "host_facing_interfaces")], cfg((E2, DOT1X)),
                [("delc", E2, "dot1x port-control auto")], "", obj=decl("host_facing_interfaces")),
              R([["_top_has(`^feature dot1x$`)", "_nx_dot1x_global"]], [CFG_LINES, CFG_SECS],
                cfg("feature dot1x", "aaa authentication dot1x default group RADIUS_SERVERS",
                    'radius-server host 192.0.2.10 key 7 "testkey" authentication accounting',
                    'radius-server host 192.0.2.11 key 7 "testkey" authentication accounting',
                    ("aaa group server radius RADIUS_SERVERS", ["server 192.0.2.10", "server 192.0.2.11"])), [], ""),
              expect="every host-facing port (LAN outlets, devices outside telecom rooms) runs 802.1x as authenticator "
                     "with port-control auto and host-mode single-host / multi-domain / multi-auth, or MAB; feature dot1x; "
                     "aaa authentication dot1x default group <G> whose servers are defined radius-server hosts")
L2S["CISC-L2-000020"] = _8021X
L2S["CISC-L2-000080"] = dict(_8021X)
_SPAN = R([["some k in _sec_keys(`^monitor session [0-9]+$`)", "_kid_has(k, `^source interface \\S+ both$`)",
            "_kid_has(k, `^destination interface \\S+$`)", "_kid_none(k, `^shut(down)?$`)"]], [CFG_SECS],
          cfg(("monitor session 1", ["source interface Ethernet1/66 both", "destination interface Ethernet1/68",
                                     "no shut"])),
          [("delc", "monitor session 1", "source interface Ethernet1/66 both")],
          "a monitor session with a source interface in both directions and a destination interface")
L2S["CISC-L2-000060"] = _SPAN
L2S["CISC-L2-000070"] = dict(_SPAN)


# ── Not_Applicable by the library's reading (DISA's text states no N/A clause): the governed feature or role is absent
_SNMP = "`^snmp-server (user|host|community) `"
for _r in ("CISC-ND-001130", "CISC-ND-001140"):
    NDM[_r] = feature_na(NDM[_r], "SNMP", [f"_top_none({_SNMP})"], [CFG_LINES], [f"_top_has({_SNMP})"])
for _r, _d, _f in (("CISC-L2-000020", "host_facing_interfaces", "host-facing switch port"),
                   ("CISC-L2-000080", "host_facing_interfaces", "host-facing switch port"),
                   ("CISC-L2-000160", "host_facing_interfaces", "host-facing switch port"),
                   ("CISC-L2-000090", "access_layer_interfaces", "port to an access-layer switch or host"),
                   ("CISC-L2-000100", "untrusted_access_interfaces", "user-facing or untrusted access port"),
                   ("CISC-L2-000140", "untrusted_access_interfaces", "user-facing or untrusted access port"),
                   ("CISC-L2-000250", "untrusted_access_interfaces", "user-facing or untrusted access port"),
                   ("CISC-L2-000120", "access_interfaces", "access switch port"),
                   ("CISC-L2-000190", "fiber_neighbor_interfaces", "fiber-optic interconnection with a neighbor")):
    L2S[_r] = decl_na(L2S[_r], _d, _f)
for _r in ("CISC-L2-000130", "CISC-L2-000150"):
    L2S[_r] = decl_na(L2S[_r], "user_vlans", "user VLAN", fn="_decl_nums")
# UDLD: the "no fiber links" alternative becomes the N/A clause
L2S["CISC-L2-000190"]["alts"] = [a for a in L2S["CISC-L2-000190"]["alts"] if "count(fs) == 0" not in a]
# VTP: "feature vtp" absent -> N/A (mode off / transparent and a configured password stay DISA's passing cases)
L2S["CISC-L2-000030"]["alts"] = [a for a in L2S["CISC-L2-000030"]["alts"] if a != ["_top_none(`^feature vtp$`)"]]
L2S["CISC-L2-000030"] = feature_na(L2S["CISC-L2-000030"], "VTP", ["_top_none(`^feature vtp$`)"], [CFG_LINES],
                                   ["_top_has(`^feature vtp$`)"])
L2S["CISC-L2-000030"].update(
    pass_case=[("set", "feature vtp", []), ("obj", {"facts": {"vtp": {"password_configured": True}}})], green_na=True,
    bad=[("set", "feature vtp", []), ("set", "vtp mode server", []), ("obj", {"facts": {"vtp": {"password_configured": False}}})])
for _r in ("CISC-L2-000230", "CISC-L2-000260"):
    L2S[_r] = feature_na(L2S[_r], "802.1q trunk port", ["count(_nx_trunks) == 0"], [CFG_LINES, CFG_SECS],
                         ["count(_nx_trunks) > 0"])

PLATFORMS = {
    "cisco_nx_os_switch_ndm": {"pkg": "cisco_nx_os_switch_ndm", "platform": "Cisco NX-OS Switch (NDM)",
                               "domains": "[network, cisco]", "unit": "  ", "rules": typed_selectors(NDM), "contract": NX_CONTRACT,
                               "helpers": NX_HELPERS, "probes": []},
    "cisco_nx_os_switch_l2s": {"pkg": "cisco_nx_os_switch_l2s", "platform": "Cisco NX-OS Switch (L2S)",
                               "domains": "[network, cisco]", "unit": "  ", "rules": typed_selectors(L2S), "contract": NX_CONTRACT,
                               "helpers": NX_HELPERS, "probes": []},
}

# ── differential probes: (rule, mutations, expected status). ("emptycfg",) = lines [] and sections {} ──
EMPTY = [("emptycfg",)]
BADTYPE = [("obj", {"config": {"lines": "show running-config"}})]
BADSECS = [("obj", {"config": {"sections": ["line vty"]}})]
NDM_PROBES = [(r, EMPTY, "Open") for r in ("CISC-ND-000470", "CISC-ND-000570", "CISC-ND-000720", "CISC-ND-001050",
                                           "CISC-ND-001130", "CISC-ND-001200", "CISC-ND-001210", "CISC-ND-001370",
                                           "CISC-ND-001450", "CISC-ND-000490")] + [
    ("CISC-ND-000570", BADTYPE, "Open"),
    ("CISC-ND-000720", BADSECS, "Open"),
    ("CISC-ND-000720", [("sub", "line console", "exec-timeout 5", "exec-timeout 0")], "Open"),     # 0 = never
    ("CISC-ND-000720", [("sub", "line vty", "exec-timeout 5", "exec-timeout 6")], "Open"),
    ("CISC-ND-000720", [("addc", "line vty", "exec-timeout 3")], "Open"),                         # two values
    ("CISC-ND-000720", [("del", "line console")], "Open"),
    ("CISC-ND-000150", [("del", "ssh login-attempts 3"), ("set", "ssh login-attempts 0", [])], "Open"),
    ("CISC-ND-000150", [("del", "ssh login-attempts 3"), ("set", "ssh login-attempts 2", [])], "Not_a_Finding"),
    ("CISC-ND-001200", [("del", "ssh macs hmac-sha2-256 hmac-sha2-512"), ("set", "ssh macs hmac-sha2-512", [])], "Not_a_Finding"),
    ("CISC-ND-001200", [("del", "ssh macs hmac-sha2-256 hmac-sha2-512")], "Open"),
    ("CISC-ND-001210", [("del", "ssh ciphers aes128-ctr aes256-ctr"), ("set", "ssh ciphers aes256-ctr aes256-cbc", [])], "Open"),
    ("CISC-ND-000470", [("set", "feature nxapi", [])], "Open"),                                     # not required
    ("CISC-ND-001370", [("set", "aaa group server radius RADIUS_SERVERS", ["server 192.0.2.10", "server 192.0.2.10"])], "Open"),
    ("CISC-ND-001370", [("del", "aaa authentication login console group RADIUS_SERVERS")], "Open"),
    ("CISC-ND-001450", [("del", "logging server 192.0.2.11 6"), ("set", "logging server 192.0.2.10 6", [])], "Open"),
    ("CISC-ND-001470", [("obj", {"facts": {"version": ["10.3(4a)"]}})], "Open"),
    ("CISC-ND-000010", [("sub", "line vty", "session-limit 2", "session-limit 0")], "Open"),
    ("CISC-ND-000090", [("obj", {"facts": {"aaa_servers_online": ["192.0.2.10"]}})], "Open"),   # one server offline
    ("CISC-ND-001140", [("del", SNMP_USER), ("set", SNMP_USER.replace("priv aes-128", "priv"), [])], "Open"),
    ("CISC-ND-001130", [("del", SNMP_USER), ("set", SNMP_USER.replace("auth sha", "auth md5"), [])], "Open"),
    ("CISC-ND-001440", [("obj", {"declared": {"approved_ca_organizations": "U.S. Government"}})], "Open"),
]
L2S_PROBES = [(r, EMPTY, "Open") for r in ("CISC-L2-000020", "CISC-L2-000030", "CISC-L2-000170", "CISC-L2-000240",
                                           "CISC-L2-000250", "CISC-L2-000230", "CISC-L2-000260")] + [
    ("CISC-L2-000020", [("sub", E2, "dot1x host-mode single-host", "dot1x host-mode multi-host")], "Open"),
    ("CISC-L2-000020", [("obj", {"declared": {"host_facing_interfaces": ["Ethernet1/9"]}})], "Open"),   # not in config
    ("CISC-L2-000020", [("obj", {"declared": {"host_facing_interfaces": []}})], "Not_Applicable"),
    ("CISC-L2-000020", [("set", E2, ["dot1x port-control auto", "dot1x mac-auth-bypass", "switchport access vlan 10"])],
     "Not_a_Finding"),   # MAB
    ("CISC-L2-000020", [("set", E2, ["dot1x mac-auth-bypass", "switchport access vlan 10"])], "Open"),   # MAB, force-authorized
    ("CISC-L2-000020", [("set", E2, ["dot1x port-control auto", "dot1x mac-auth-bypass", "dot1x host-mode multi-host",
                                     "switchport access vlan 10"])], "Open"),   # MAB, multi-host
    ("CISC-L2-000140", [("delc", E2, "dot1x port-control auto"), ("delc", E2, "dot1x pae authenticator")], "Open"),
    ("CISC-L2-000230", [("delc", E1, "switchport trunk allowed vlan 2-998,1000-4094")], "Open"),   # no list = all VLANs
    ("CISC-L2-000230", [("sub", E1, "switchport trunk allowed vlan 2-998,1000-4094", "switchport trunk allowed vlan 2-x")], "Open"),
    ("CISC-L2-000210", [("sub", E1, "switchport trunk allowed vlan 2-998,1000-4094", "switchport trunk allowed vlan 2-4094")], "Open"),
    ("CISC-L2-000220", [("addc", "interface Ethernet1/7", "switchport access vlan 1")], "Open"),
    ("CISC-L2-000130", [("obj", {"declared": {"user_vlans": ["10", "11"]}})], "Open"),          # wrong type
    ("CISC-L2-000160", [("sub", E2, "storm-control broadcast level 40.00", "storm-control broadcast level abc")], "Open"),
    ("CISC-L2-000160", [("sub", E2, "storm-control broadcast level 40.00", "storm-control broadcast level pps 1000")], "Not_a_Finding"),
    ("CISC-L2-000160", [("sub", E2, "storm-control broadcast level 40.00", "storm-control broadcast level pps 0")], "Open"),
    ("CISC-L2-000190", [("obj", {"declared": {"fiber_neighbor_interfaces": []}}), ("del", "feature udld")], "Not_Applicable"),
    ("CISC-L2-000190", [("obj", {"declared": {"fiber_neighbor_interfaces": "none"}})], "Open"),
    ("CISC-L2-000260", [("delc", E1, "switchport trunk native vlan 44"), ("set", "vlan dot1q tag native", [])], "Not_a_Finding"),
]


def _register_probes():
    PLATFORMS["cisco_nx_os_switch_ndm"]["probes"] = NDM_PROBES
    PLATFORMS["cisco_nx_os_switch_l2s"]["probes"] = L2S_PROBES


_register_probes()
