"""Cisco ASA STIG shared pieces (NDM V2R5, Firewall V2R1, VPN V2R2, IPS V2R1) for gen_cisco.py.

The rule tables are cisco_asa_ndm_a.py / _b.py, cisco_asa_fw.py, cisco_asa_vpn_a.py / _b.py and cisco_asa_ips.py; each
platform registers itself in its last table file. This module holds the input contract, the ASA Rego helpers (gen_cisco
ASA_HELPERS plus the ones below) and the one `show running-config all` fixture every rule that reads it shares.
Fixture addresses are RFC 5737; no credentials (hashes and keys are placeholders).
"""
from gen_cisco import ASA_HELPERS

ALL_LINES = ("config_all", "lines")

ASA_CONTRACT = """input.config.lines / input.config.sections : `show running-config` (cisco.asa.asa_command), see gen_cisco.py;
                                   one-space indentation; blocks such as "tunnel-group X general-attributes",
                                   "group-policy X attributes", "crypto ikev2 policy 10", "event manager applet X".
input.config_all.lines           : `show running-config all` (cisco.asa.asa_command), one string per line. Read ONLY
                                   where the running config hides a default that decides the check: quota
                                   management-session, http server idle-timeout, ssh timeout, console timeout, ssh
                                   cipher encryption, ssh key-exchange group, logging flash-* (named per rule below).
input.facts.version              : ASA software release (cisco.asa.asa_facts ansible_net_version, `show version`)
input.facts.context_mode         : "single" / "multiple" from `show mode` (asa_command)
input.facts.ca_certificates      : [{trustpoint, issuer_cn, issuer_o, issuer_ou}] parsed from `show crypto ca certificates`
input.declared.*                 : site declarations (absent or wrongly typed -> Open; [] is a real "none")
input.attest.<key>               : reviews DISA leaves to a person"""

LEVELS = ["emergencies", "alerts", "critical", "errors", "warnings", "notifications", "informational", "debugging"]

HELPERS = ASA_HELPERS + r'''
# ── ASA helpers ──────────────────────────────────────────────────────────────────────────────────
# `show running-config all`: a non-empty list of strings carrying the unindented "hostname <name>" line that every
# ASA running config prints (as for input.config.lines), else undefined; top-level lines trimmed
_all_lines := ls if {
	ls := input.config_all.lines
	is_array(ls)
	count(ls) > 0
	every l in ls {
		is_string(l)
	}
	some h in ls
	regex.match(`^hostname\s+\S+\s*$`, h)
}

_all_top := [trim_space(l) |
	some l in ls
	_indent(l) == 0
	trim_space(l) != ""
	not startswith(trim_space(l), "!")
] if {
	ls := _all_lines
}

_all_matching(re) := [l | some l in t; regex.match(re, l)] if t := _all_top

# the one value of a command in show running-config all (exactly one line matches); capture group 1
_all_val(re) := _cap(re, ls[0]) if {
	ls := _all_matching(re)
	count(ls) == 1
}

_all_num(re) := _num(_all_val(re))

# the one numeric value of a top-level running-config command
_asa_top_num(re) := _num(_cap(re, ls[0])) if {
	ls := _top_matching(re)
	count(ls) == 1
}

_asa_top_val(re) := _cap(re, ls[0]) if {
	ls := _top_matching(re)
	count(ls) == 1
}

# a declared whole number, else undefined
_asa_decl_num(name) := v if {
	v := input.declared[name]
	is_number(v)
	v == floor(v)
}

# distinct capture-group-1 values of top-level lines matching re
_asa_distinct(re) := {_cap(re, l) | some l in t; regex.match(re, l)} if t := _top

# syslog severity: ASA keyword or 0-7
_asa_lvl := {"emergencies": 0, "alerts": 1, "critical": 2, "errors": 3, "warnings": 4, "notifications": 5,
	"informational": 6, "debugging": 7}

_asa_level(s) := _asa_lvl[s]

_asa_level(s) := n if {
	n := _num(s)
	n <= 7
}

# a "logging list <name>" is defined
_asa_log_list(name) if _top_has(sprintf(`^logging list %s (level|message) `, [name]))

# the list carries a "level" line at severity n or a lesser severity (a message-only list does not count)
_asa_list_level_ok(name, n) if {
	some l in _top_matching(sprintf(`^logging list %s level \S+`, [name]))
	_asa_level(_words(l)[4]) >= n
}

# ... and that line covers class c (it names c, or names no class)
_asa_list_class_ok(name, c) if {
	some l in _top_matching(sprintf(`^logging list %s level \S+`, [name]))
	_asa_level(_words(l)[4]) >= 5
	_list_line_class(l, c)
}

_list_line_class(l, _) if not regex.match(`\sclass\s`, l)

_list_line_class(l, c) if regex.match(sprintf(`\sclass %s(\s|$)`, [c]), l)

# logging enable and logging buffered at informational (6) or a lesser severity (debugging, 7)
_asa_log_info if {
	_top_has(`^logging enable$`)
	_asa_level(_asa_top_val(`^logging buffered (\S+)$`)) >= 6
}

# dotted mask -> prefix length (contiguous masks only), else undefined
_mask_bits := {"255": 8, "254": 7, "252": 6, "248": 5, "240": 4, "224": 3, "192": 2, "128": 1, "0": 0}

_prefix(mask) := sum(bs) if {
	os := split(mask, ".")
	count(os) == 4
	bs := [_mask_bits[o] | some o in os]
	count(bs) == 4
	every i in numbers.range(1, 3) {
		_contig(bs[i - 1], bs[i])
	}
}

_contig(_, b) if b == 0

_contig(a, b) if {
	is_number(b)
	b > 0
	a == 8
}

# "<ip> <mask>" or "<v6 prefix>" of an address-form management line -> CIDR
_asa_line_cidr(l) := sprintf("%s/%d", [w[1], _prefix(w[2])]) if {
	w := _words(l)
	count(w) == 4
}

_asa_line_cidr(l) := w[1] if {
	w := _words(l)
	count(w) == 3
	contains(w[1], "/")
}

# management access lines: ssh / http (ASDM) / telnet <addr> <mask> <nameif>  or  <v6/len> <nameif>
_asa_mgmt_re := `^(ssh|http|telnet) ([0-9.]+ [0-9.]+|[0-9A-Fa-f:]+/[0-9]+) \S+$`

_asa_mgmt_lines := _top_matching(_asa_mgmt_re)

_asa_in_nets(l, nets) if {
	c := _asa_line_cidr(l)
	some n in nets
	net.cidr_contains(n, c)
}
'''


def config_all(base, **repl):
    """a copy of a `show running-config all` line list with lines replaced: {old_line: new_line or None (drop)}"""
    out = []
    for l in base:
        if l in repl:
            if repl[l] is not None:
                out.append(repl[l])
        else:
            out.append(l)
    return out


def all_patch(base, repl):
    """("obj", ...) mutation replacing lines of input.config_all.lines; repl = {old: new or None}; new keys appended"""
    out = [repl.get(l, l) for l in base if repl.get(l, l) is not None]
    out += [v for k, v in repl.items() if k not in base and v is not None]
    return ("obj", {"config_all": {"lines": out}})


PLATFORMS = {}
