"""Cisco ASA NDM STIG V2R5, part A (CASA-ND-000010 .. 000580). Every entry written against its own check text in
catalogs/cisco_asa_ndm.json. Part B (cisco_asa_ndm_b.py) holds the rest and registers the platform."""
import re
from gen_cisco import R, attest, plus_attest, top_line, cfg, CFG_LINES, CFG_SECS, esc
from cisco_asa_rules import ALL_LINES, HELPERS, all_patch
from cisco_nxos_rules import DOD_BANNER, banner_lines

# `show running-config all` lines the NDM rules read (one list, shared by every rule that reads it)
CA = ["hostname example", "quota management-session 2", "console timeout 5", "http server idle-timeout 5", "http server session-timeout 20",
      "ssh timeout 5", "ssh cipher encryption fips", "ssh cipher integrity fips",
      "ssh key-exchange group dh-group14-sha256", "logging flash-bufferwrap", "logging flash-minimum-free 4096",
      "logging flash-maximum-allocation 8192"]
CA_OBJ = {"config_all": {"lines": CA}}

TELNET_RE = r"^telnet ([0-9.]+ [0-9.]+|[0-9A-Fa-f:]+/[0-9]+) \S+$"

NDM_HELPERS = HELPERS + r'''
# ── ASA NDM helpers ──────────────────────────────────────────────────────────────────────────────
# banner login text: every "banner login" line's text, all whitespace removed (DISA's own example wraps words)
_asa_banner_login := concat("", [regex.replace(substring(l, 12, -1), `\s+`, "") |
	some l in t
	regex.match(`^banner login( |$)`, l)
]) if t := _top

# network services the running config enables (names for input.declared.required_services)
_asa_services contains "http" if _top_has(`^http server enable(\s|$)`)

_asa_services contains "ssh" if _top_has(`^ssh ([0-9.]+ [0-9.]+|[0-9A-Fa-f:]+/[0-9]+) \S+$`)

_asa_services contains "telnet" if _top_has(`^telnet ([0-9.]+ [0-9.]+|[0-9A-Fa-f:]+/[0-9]+) \S+$`)

_asa_services contains "scp-server" if _top_has(`^ssh scopy enable$`)

_asa_services contains "snmp" if _top_has(`^snmp-server (host|community|user) `)

_asa_services contains "dhcp-server" if _top_has(`^dhcpd enable \S+$`)

_asa_services contains "dhcp-relay" if _top_has(`^dhcprelay enable \S+$`)

_asa_services contains "webvpn" if _kid_has("webvpn", `^enable \S+`)

_asa_services contains "rest-api" if _top_has(`^rest-api agent$`)

# local accounts (distinct names; "username X attributes" blocks share the name)
_asa_usernames := {_cap(`^username (\S+)`, l) | some l in t; regex.match(`^username \S+`, l)} if t := _top

# SSH: FIPS mode, no SSHv1, FIPS ciphers only, Diffie-Hellman group 14 key exchange (show running-config all)
_asa_fips_ciphers := {"aes128-cbc", "aes192-cbc", "aes256-cbc", "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm",
	"aes256-gcm"}

_asa_ssh_cipher_ok if _all_val(`^ssh cipher encryption (\S+)$`) in {"fips", "high"}

_asa_ssh_cipher_ok if {
	v := trim(_all_val(`^ssh cipher encryption custom (\S+)$`), "\"")
	every c in split(v, ":") {
		c in _asa_fips_ciphers
	}
}

_asa_ssh_fips if {
	_top_has(`^fips enable$`)
	_top_none(`^ssh version 1$`)
	_asa_ssh_cipher_ok
	_all_val(`^ssh key-exchange group (\S+)$`) in {"dh-group14-sha1", "dh-group14-sha256"}
}
'''

LOG = cfg("logging enable", "logging timestamp", "logging buffered informational")


def log_rule(what):
    return R([["_asa_log_info"]], [CFG_LINES], LOG,
             [("del", "logging buffered informational"), ("set", "logging buffered notifications", [])],
             f"logging enable and logging buffered informational (or debugging): the ASA logs {what}")


def pw(word, n, bad):
    line = f"password-policy minimum-{word} {n}"
    return R([[rf"_asa_top_num(`^password-policy minimum-{word} ([0-9]+)$`) >= {n}"]], [CFG_LINES], cfg(line),
             [("del", line), ("set", f"password-policy minimum-{word} {bad}", [])],
             f"password-policy minimum-{word} <n> with n >= {n} (the default is below it and not shown)")


BANNER_TEXT = re.sub(r"\s+", "", DOD_BANNER)
BANNER = ["banner login " + l for l in banner_lines(DOD_BANNER, 78)]
SSH_ACCESS = "ssh 192.0.2.0 255.255.255.0 inside"
USER = "username LASTRESORT password $sha512$5000$ExampleSaltOnly==$ExampleHashOnlyForTests== pbkdf2 privilege 15"
AAA_FALLBACK = cfg("aaa authentication serial console RADIUS_GROUP LOCAL", "aaa authentication ssh console RADIUS_GROUP LOCAL")
SSH_FIPS = R([["_asa_ssh_fips", f"_top_none(`{TELNET_RE}`)"]], [CFG_LINES, ALL_LINES], cfg("fips enable"),
             [("del", "fips enable")],
             "fips enable; no ssh version 1; only SSH (no telnet access line); ssh cipher encryption fips, high or a "
             "custom list of AES ciphers; ssh key-exchange group dh-group14-sha1 or dh-group14-sha256 "
             "(cipher and key exchange read from show running-config all)", obj=CA_OBJ)

NDM = {
    "CASA-ND-000010": R([['n := _all_num(`^quota management-session ([0-9]+)$`)', "n >= 1",
                          'n <= _asa_decl_num("max_management_sessions")']],
                        [ALL_LINES, ("declared", "max_management_sessions")], {},
                        [all_patch(CA, {"quota management-session 2": "quota management-session 9"})],
                        "quota management-session <n> (show running-config all; default 5) with 1 <= n <= the "
                        "organization-defined maximum (input.declared.max_management_sessions)",
                        obj={**CA_OBJ, "declared": {"max_management_sessions": 2}}),
    "CASA-ND-000090": log_rule("account creation (every EXEC-mode command)"),
    "CASA-ND-000100": log_rule("account modification (every EXEC-mode command)"),
    "CASA-ND-000110": log_rule("account disabling (every EXEC-mode command)"),
    "CASA-ND-000120": log_rule("account removal (every EXEC-mode command)"),
    "CASA-ND-000140": R([['nets := _decl("management_networks")', "every l in _asa_mgmt_lines {",
                          "\t_asa_in_nets(l, nets)", "}"]],
                        [CFG_LINES, ("declared", "management_networks")],
                        cfg(SSH_ACCESS, "http 192.0.2.0 255.255.255.0 inside"),
                        [("set", "ssh 0.0.0.0 0.0.0.0 outside", [])],
                        "every ssh / http (ASDM) / telnet management access line names an address range inside a "
                        "declared management network (input.declared.management_networks, CIDR)",
                        obj={"declared": {"management_networks": ["192.0.2.0/24"]}}),
    "CASA-ND-000160": R([[f'_asa_banner_login == "{esc(BANNER_TEXT)}"']], [CFG_LINES], cfg(*BANNER),
                        [("del", BANNER[3])],
                        "banner login carrying the Standard Mandatory DoD Notice and Consent Banner text "
                        "(compared with whitespace removed)"),
    "CASA-ND-000210": log_rule("administrator activity with the user name"),
    "CASA-ND-000240": log_rule("logon attempts and the user entering enable"),
    "CASA-ND-000260": log_rule("the type of each event"),
    "CASA-ND-000270": top_line(r"^logging timestamp$", "logging timestamp", "logging timestamp"),
    "CASA-ND-000280": log_rule("where events occurred (IP address or console)"),
    "CASA-ND-000290": log_rule("the source of events (IP address or console)"),
    "CASA-ND-000300": log_rule("the outcome of events"),
    "CASA-ND-000320": log_rule("the full text of privileged commands"),
    "CASA-ND-000430": plus_attest(
        R([[f"_top_none(`{TELNET_RE}`)", 'req := _decl("required_services")', "every s in _asa_services {",
            "\ts in req", "}"]],
          [CFG_LINES, CFG_SECS, ("declared", "required_services")], cfg(SSH_ACCESS, "http server enable"),
          [("set", "telnet 192.0.2.2 255.255.255.255 inside", [])],
          "no telnet access line, and every service the config enables (http server, ssh, scp server, snmp, dhcpd, "
          "dhcprelay, webvpn, rest-api) is one operations requires (input.declared.required_services)",
          obj={"declared": {"required_services": ["ssh", "http", "snmp"]}}),
        "unnecessary_services_reviewed",
        "no other unnecessary or non-secure port, protocol or service is enabled"),
    "CASA-ND-000450": R([["count(_asa_usernames) == 1",
                          r"_top_has(`^aaa authentication serial console \S+ LOCAL$`)",
                          r"_top_has(`^aaa authentication ssh console \S+ LOCAL$`)"]],
                        [CFG_LINES], cfg(USER, *AAA_FALLBACK),
                        [("set", "username SECOND password $sha512$5000$OtherSalt==$OtherHash== pbkdf2 privilege 15", [])],
                        "exactly one local username (the account of last resort), and aaa authentication serial console "
                        "and ssh console fall back to LOCAL after the server group"),
    "CASA-ND-000470": SSH_FIPS,
    "CASA-ND-000490": pw("length", 15, 14),
    "CASA-ND-000520": pw("uppercase", 1, 0),
    "CASA-ND-000530": pw("lowercase", 1, 0),
    "CASA-ND-000550": pw("numeric", 1, 0),
    "CASA-ND-000570": pw("special", 1, 0),
    "CASA-ND-000580": pw("changes", 8, 7),
}
