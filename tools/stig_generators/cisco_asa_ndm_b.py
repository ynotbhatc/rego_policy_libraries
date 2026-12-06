"""Cisco ASA NDM STIG V2R5, part B (CASA-ND-000690 .. 001420) and the platform registration."""
from gen_cisco import R, cfg, CFG_LINES, CFG_SECS
from cisco_asa_rules import ALL_LINES, ASA_CONTRACT, all_patch
from cisco_asa_ndm_a import NDM, NDM_HELPERS, CA, CA_OBJ, SSH_FIPS, log_rule, TELNET_RE

NDM_HELPERS_B = NDM_HELPERS + r'''
# idle timeouts from show running-config all: 1 to 5 minutes (0 = never)
_asa_timeout_ok(re) if {
	n := _all_num(re)
	is_number(n)
	n >= 1
	n <= 5
}

_asa_http_timeout_ok if _top_none(`^http server enable(\s|$)`)

_asa_http_timeout_ok if {
	_top_has(`^http server enable(\s|$)`)
	_asa_timeout_ok(`^http server idle-timeout ([0-9]+)$`)
}

# logging trap at severity n or a lesser severity, or naming a defined logging list (DISA's stated alternative)
_asa_trap_includes(n) if _asa_level(_asa_top_val(`^logging trap (\S+)$`)) >= n

_asa_trap_includes(n) if _asa_list_level_ok(_asa_top_val(`^logging trap (\S+)$`), n)

# sending at all (n = 0): any defined list
_asa_trap_includes(n) if {
	n == 0
	_asa_log_list(_asa_top_val(`^logging trap (\S+)$`))
}

_asa_log_hosts := _asa_distinct(`^logging host \S+ ([0-9A-Fa-f.:]+)(\s|$)`)

# NTP: authentication on; every server carries a key that is trusted and has a FIPS-compliant (non-MD5) algorithm
_asa_ntp_auth_ok if {
	_top_has(`^ntp authenticate$`)
	ss := _top_matching(`^ntp server `)
	count(ss) > 0
	every s in ss {
		k := _cap(`\skey ([0-9]+)(\s|$)`, s)
		_top_has(sprintf(`^ntp trusted-key %s$`, [k]))
		_top_has(sprintf(`^ntp authentication-key %s (sha1|sha256|sha512|cmac) `, [k]))
	}
}

# SNMP: no community, every notification host version 3, every group v3 (auth or priv / priv), every user v3 with
# SHA authentication (and AES privacy)
_asa_snmp_common if {
	_top_none(`^snmp-server community `)
	every h in _top_matching(`^snmp-server host `) {
		regex.match(`\sversion 3\s`, h)
	}
	every u in _top_matching(`^snmp-server user `) {
		regex.match(`^snmp-server user \S+ \S+ v3\s`, u)
		regex.match(`\sauth sha(224|256|384|512)?\s`, u)
	}
}

_asa_snmp_auth_ok if {
	_asa_snmp_common
	every g in _top_matching(`^snmp-server group `) {
		regex.match(`^snmp-server group \S+ v3 (auth|priv)$`, g)
	}
}

_asa_snmp_priv_ok if {
	_asa_snmp_common
	every g in _top_matching(`^snmp-server group `) {
		regex.match(`^snmp-server group \S+ v3 priv$`, g)
	}
	every u in _top_matching(`^snmp-server user `) {
		regex.match(`\spriv aes( (128|192|256))?\s`, u)
	}
}

# administrative login: the server group of "aaa authentication <svc> console <G> [LOCAL]"
_asa_auth_group(svc) := _asa_top_val(sprintf(`^aaa authentication %s console (\S+)( LOCAL)?$`, [svc]))

_asa_two_servers(g) if {
	_top_has(sprintf(`^aaa-server %s protocol (radius|tacacs\+|ldap|kerberos|sdi|nt)$`, [g]))
	hs := _asa_distinct(sprintf(`^aaa-server %s (?:\(\S+\) )?host (\S+)`, [g]))
	count(hs) >= 2
}

# EEM backup applet: triggered by syslog 111010 (configuration change; an id range covering it counts) and copying the
# configuration off the box
_asa_id_part(p, id) if _num(p) == id

_asa_id_part(p, id) if {
	r := split(p, "-")
	count(r) == 2
	_num(r[0]) <= id
	id <= _num(r[1])
}

_asa_backup_applet(k) if {
	some e in _kids_matching(k, `^event syslog id \S+`)
	some p in split(_cap(`^event syslog id (\S+)`, e), ",")
	_asa_id_part(p, 111010)
	_kid_has(k, `^action [0-9]+ cli command "copy (/noconfirm )?(running|startup)-config (scp|ftp|tftp|smb|https?)://`)
}

# CA trustpoints that hold the ASA's own certificates (Cisco's default Smart Call Home CA trustpoint excluded)
_asa_trustpoints := {_cap(`^crypto ca trustpoint (\S+)$`, l) | some l in _top_matching(`^crypto ca trustpoint \S+$`)} - {"_SmartCallHome_ServerCA"}
'''

LOGHOST = cfg("logging enable", "logging trap notifications", "logging host inside 192.0.2.10 6/1514", "logging host inside 192.0.2.11 6/1514")
NTP = cfg("ntp authenticate", "ntp trusted-key 1", "ntp authentication-key 1 sha256 8 ExampleKeyOnly==",
          "ntp server 192.0.2.20 key 1 prefer", "ntp server 192.0.2.21 key 1")
SNMP_USER = ("snmp-server user FWADMIN NETOPS v3 engineID 80000009fe0123456789 encrypted auth sha "
             "00:11:22:33 priv aes 256 44:55:66:77")
SNMP = cfg("snmp-server group NETOPS v3 priv", SNMP_USER, "snmp-server host inside 192.0.2.10 version 3 FWADMIN")
AAA = cfg("aaa authentication serial console RADIUS_GROUP LOCAL", "aaa authentication ssh console RADIUS_GROUP LOCAL",
          "aaa-server RADIUS_GROUP protocol radius", ("aaa-server RADIUS_GROUP (inside) host 192.0.2.10", ["key *****"]),
          ("aaa-server RADIUS_GROUP (inside) host 192.0.2.11", ["key *****"]))
APPLET = ("event manager applet BACKUP_CONFIG",
          ["event syslog id 111010", 'action 1 cli command "copy /noconfirm startup-config scp://backup@192.0.2.30/asa.cfg"',
           'action 2 syslog priority informational msg "Configuration backup was executed"'])
FXOS = ["input.declared.firepower_chassis == true"]

NDM.update({
    "CASA-ND-000690": R([["_asa_timeout_ok(`^console timeout ([0-9]+)$`)", "_asa_timeout_ok(`^ssh timeout ([0-9]+)$`)",
                          "_asa_http_timeout_ok"]], [CFG_LINES, ALL_LINES], cfg("http server enable"),
                        [all_patch(CA, {"console timeout 5": "console timeout 0"})],
                        "console timeout, ssh timeout and (with http server enable) http server idle-timeout each from "
                        "1 to 5 minutes, read from show running-config all (0 = never; console default 0)", obj=CA_OBJ),
    "CASA-ND-000910": log_rule("every configuration change (EXEC-mode command)"),
    "CASA-ND-000920": R([["count(_all_matching(`^logging flash-bufferwrap$`)) == 1",
                          "_all_num(`^logging flash-minimum-free ([0-9]+)$`) >= 0",
                          "_all_num(`^logging flash-maximum-allocation ([0-9]+)$`) >= 1"]], [ALL_LINES], {},
                        [all_patch(CA, {"logging flash-bufferwrap": "no logging flash-bufferwrap"})],
                        "logging flash-bufferwrap, logging flash-minimum-free <n> and logging flash-maximum-allocation "
                        "<n >= 1> (show running-config all)", obj=CA_OBJ),
    "CASA-ND-000930": R([["_top_has(`^logging enable$`)", "_asa_trap_includes(2)", "count(_asa_log_hosts) >= 1"]], [CFG_LINES], LOGHOST,
                        [("del", "logging trap notifications"), ("set", "logging trap alerts", [])],
                        "logging enable; logging trap at critical or a lesser severity (errors ... debugging, 2-7) or naming a defined "
                        "logging list, and a logging host"),
    "CASA-ND-000940": R([[r"count(_asa_distinct(`^ntp server (\S+)`)) >= 2"],
                         FXOS + ["input.attest.fxos_ntp_redundant_sources_verified == true"]], [CFG_LINES], NTP,
                        [("del", "ntp server 192.0.2.21 key 1")],
                        "at least two distinct ntp server entries; or, on Firepower chassis hardware "
                        "(input.declared.firepower_chassis), input.attest.fxos_ntp_redundant_sources_verified "
                        "(NTP lives in the FXOS web UI there)",
                        obj={"declared": {"firepower_chassis": False}, "attest": {"fxos_ntp_redundant_sources_verified": False}}),
    "CASA-ND-000970": R([["_top_has(`^logging timestamp$`)"]], [CFG_LINES], cfg("logging timestamp"),
                        [("del", "logging timestamp")], "logging timestamp (one-second granularity time stamps)"),
    "CASA-ND-001050": R([["_asa_snmp_auth_ok"]], [CFG_LINES], SNMP,
                        [("del", SNMP_USER), ("set", SNMP_USER.replace("auth sha", "auth md5"), [])],
                        "no snmp-server community; every snmp-server group v3 auth/priv; every snmp-server user v3 "
                        "with auth sha (sha224-512); every snmp-server host version 3 (no version = v1)"),
    "CASA-ND-001070": R([["_asa_snmp_priv_ok"]], [CFG_LINES], SNMP,
                        [("del", SNMP_USER), ("set", SNMP_USER.replace("priv aes 256", "priv 3des"), [])],
                        "as CASA-ND-001050, and every group v3 priv and every user priv aes (128/192/256); des / 3des fail"),
    "CASA-ND-001080": R([["_asa_ntp_auth_ok"], FXOS + ["input.attest.fxos_ntp_authentication_verified == true"]],
                        [CFG_LINES], NTP,
                        [("del", "ntp server 192.0.2.21 key 1"), ("set", "ntp server 192.0.2.21", [])],
                        "ntp authenticate, and every ntp server carries key <n> where ntp trusted-key <n> and ntp "
                        "authentication-key <n> sha1/sha256/sha512/cmac (not md5); or, on Firepower chassis hardware, "
                        "input.attest.fxos_ntp_authentication_verified",
                        obj={"declared": {"firepower_chassis": False}, "attest": {"fxos_ntp_authentication_verified": False}}),
    "CASA-ND-001140": R([["_asa_ssh_fips", "_asa_snmp_auth_ok"]], [CFG_LINES, ALL_LINES], cfg("fips enable", *SNMP),
                        [("del", "fips enable")],
                        "SSH: fips enable, no ssh version 1, FIPS ciphers, DH group 14 key exchange (show running-config "
                        "all); SNMP: as CASA-ND-001050 (v3, auth sha)", obj=CA_OBJ),
    "CASA-ND-001150": SSH_FIPS,
    "CASA-ND-001180": R([["_top_has(`^threat-detection basic-threat$`)", "_top_none(`^no threat-detection basic-threat$`)"]],
                        [CFG_LINES], cfg("threat-detection basic-threat"), [("del", "threat-detection basic-threat")],
                        "threat-detection basic-threat",
                        obj={"facts": {"context_mode": "single"}, "declared": {"separate_idps": False}},
                        na=['input.facts.context_mode == "multiple"', "input.declared.separate_idps == true"],
                        na_ev=[("facts", "context_mode"), ("declared", "separate_idps")],
                        na_case=[("obj", {"facts": {"context_mode": "multiple"}, "declared": {"separate_idps": True}})],
                        na_expect="multi-context mode (show mode) with a separate IDPS (input.declared.separate_idps)"),
    "CASA-ND-001200": log_rule("modification of administrator privileges"),
    "CASA-ND-001210": log_rule("deletion of administrator privileges"),
    "CASA-ND-001220": log_rule("successful and unsuccessful logon attempts"),
    "CASA-ND-001230": log_rule("privileged activities"),
    "CASA-ND-001240": R([["_asa_log_info", "_top_has(`^logging timestamp$`)"]], [CFG_LINES],
                        cfg("logging enable", "logging timestamp", "logging buffered informational"),
                        [("del", "logging timestamp")],
                        "logging enable, logging timestamp and logging buffered informational (or debugging)"),
    "CASA-ND-001250": log_rule("logon attempts with the workstation address"),
    "CASA-ND-001310": R([['_asa_two_servers(_asa_auth_group("serial"))', '_asa_two_servers(_asa_auth_group("ssh"))']],
                        [CFG_LINES], AAA, [("del", "aaa-server RADIUS_GROUP (inside) host 192.0.2.11")],
                        "aaa authentication serial console and ssh console each name a server group with a protocol "
                        "line and at least two distinct aaa-server <G> host addresses"),
    "CASA-ND-001350": R([[r"some k in _sec_keys(`^event manager applet \S+$`)", "_asa_backup_applet(k)"],
                         ["input.attest.config_backup_by_management_tool == true"]], [CFG_SECS], cfg(APPLET),
                        [("del", "event manager applet BACKUP_CONFIG")],
                        "an event manager applet on event syslog id 111010 whose action copies the running/startup "
                        "config to a remote server; or input.attest.config_backup_by_management_tool (CSM, Prime, "
                        "Firemon, Tripwire, DISA's stated alternative)",
                        obj={"attest": {"config_backup_by_management_tool": False}}),
    "CASA-ND-001370": R([["certs := input.facts.ca_certificates", "is_array(certs)", "count(certs) > 0",
                          'orgs := _decl("approved_ca_organizations")', "tps := _asa_trustpoints",
                          "every tp in tps {", "\tsome c in certs", "\tc.trustpoint == tp", "}",
                          "every c in certs {", "\t_asa_cert_ok(c, tps, orgs)", "}"]],
                        [CFG_LINES, ("facts", "ca_certificates"), ("declared", "approved_ca_organizations")],
                        cfg("crypto ca trustpoint ASA_ID", "crypto ca trustpoint _SmartCallHome_ServerCA"),
                        [("obj", {"facts": {"ca_certificates": [{"trustpoint": "ASA_ID", "issuer_cn": "Example Root",
                                                                 "issuer_o": "Example Corp", "issuer_ou": "PKI"}]}})],
                        "every CA trustpoint (Cisco's default _SmartCallHome_ServerCA excepted) has certificates whose "
                        "issuer O is a declared DoD / DoD-approved CA organization (show crypto ca certificates)",
                        obj={"facts": {"ca_certificates": [{"trustpoint": "ASA_ID", "issuer_cn": "DoD Root CA 6",
                                                            "issuer_o": "U.S. Government", "issuer_ou": "PKI"}]},
                             "declared": {"approved_ca_organizations": ["U.S. Government"]}},
                        na=["_cfg_lines", "count(_asa_trustpoints) == 0"], na_ev=[CFG_LINES],
                        na_case=[("del", "crypto ca trustpoint ASA_ID")],
                        na_expect="PKI certificates are not implemented (no crypto ca trustpoint other than Cisco's "
                                  "default _SmartCallHome_ServerCA)"),
    "CASA-ND-001410": R([["_top_has(`^logging enable$`)", "_asa_trap_includes(0)", "count(_asa_log_hosts) >= 2"]], [CFG_LINES], LOGHOST,
                        [("del", "logging host inside 192.0.2.11 6/1514")],
                        "logging enable, logging trap <level or logging list> and at least two distinct logging host addresses"),
    "CASA-ND-001420": R([["v := input.facts.version", "is_string(v)", 'v in _decl("supported_releases")']],
                        [("facts", "version"), ("declared", "supported_releases")], {},
                        [("obj", {"facts": {"version": "9.8(4)"}})],
                        "the running ASA release (show version) is one Cisco currently supports "
                        "(input.declared.supported_releases)",
                        obj={"facts": {"version": "9.20(3)"}, "declared": {"supported_releases": ["9.20(3)", "9.22(1)"]}}),
})

NDM_HELPERS_B += r'''
_asa_cert_ok(c, tps, _) if {
	is_string(c.trustpoint)
	not c.trustpoint in tps
}

_asa_cert_ok(c, tps, orgs) if {
	c.trustpoint in tps
	c.issuer_o in orgs
}
'''
