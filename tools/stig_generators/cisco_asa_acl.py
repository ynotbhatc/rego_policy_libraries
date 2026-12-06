"""ASA extended-ACL first-match evaluation (Rego helpers) shared by the ASA Firewall and VPN tables.

An entry is parsed into {act, proto, src_any, dst, dst_any, sport, dport, inactive, timed, opaque}. Anything the parser
cannot read (object-group service protocols, port groups, unknown port names) is treated as possibly matching: it may
permit, and it never counts as a deny that covers everything (fail closed).
"""

ACL_HELPERS = r'''
# ── ASA ACL evaluation ───────────────────────────────────────────────────────────────────────────
_asa_ports := {"bgp": 179, "chargen": 19, "cifs": 3020, "citrix-ica": 1494, "daytime": 13, "discard": 9, "domain": 53,
	"echo": 7, "exec": 512, "finger": 79, "ftp": 21, "ftp-data": 20, "gopher": 70, "h323": 1720, "http": 80,
	"https": 443, "ident": 113, "imap4": 143, "irc": 194, "isakmp": 500, "kerberos": 750, "ldap": 389, "ldaps": 636,
	"login": 513, "lpd": 515, "netbios-dgm": 138, "netbios-ns": 137, "netbios-ssn": 139, "nfs": 2049, "nntp": 119,
	"ntp": 123, "pop2": 109, "pop3": 110, "pptp": 1723, "radius": 1645, "radius-acct": 1646, "rip": 520, "rsh": 514,
	"rtsp": 554, "sip": 5060, "smtp": 25, "snmp": 161, "snmptrap": 162, "sqlnet": 1521, "ssh": 22, "sunrpc": 111,
	"syslog": 514, "tacacs": 49, "talk": 517, "telnet": 23, "tftp": 69, "time": 37, "uucp": 540, "www": 80,
	"whois": 43, "xdmcp": 177}

_pnum(v) := _num(v)

_pnum(v) := _asa_ports[v]

_ace_proto(w) := {"p": "opaque", "n": 4} if w[2] in {"object-group", "object"}

else := {"p": w[2], "n": 3}

_ace_addr(w, i) := {"any": true, "a": w[i], "n": i + 1} if w[i] in {"any", "any4", "any6"}

else := {"any": false, "a": concat(" ", [w[i], w[i + 1]]), "n": i + 2} if w[i] in {"host", "object", "object-group", "interface"}

else := {"any": false, "a": w[i], "n": i + 1} if contains(w[i], "/")

else := {"any": concat(" ", [w[i], w[i + 1]]) == "0.0.0.0 0.0.0.0", "a": concat(" ", [w[i], w[i + 1]]), "n": i + 2} if {
	count(w) > i + 1
}

_ace_port(w, i) := {"op": w[i], "v": [w[i + 1]], "n": i + 2} if {
	count(w) > i + 1
	w[i] in {"eq", "lt", "gt", "neq"}
}

else := {"op": "range", "v": [w[i + 1], w[i + 2]], "n": i + 3} if {
	count(w) > i + 2
	w[i] == "range"
}

else := {"op": "any", "v": [], "n": i}

_ace_dport(w, i) := {"op": "opaque", "v": [], "n": i + 2} if {
	count(w) > i + 1
	w[i] == "object-group"
}

else := _ace_port(w, i)

_ace(e) := a if {
	w := _words(e)
	w[0] == "extended"
	w[1] in {"permit", "deny"}
	pr := _ace_proto(w)
	s := _ace_addr(w, pr.n)
	sp := _ace_port(w, s.n)
	d := _ace_addr(w, sp.n)
	dp := _ace_dport(w, d.n)
	rest := array.slice(w, dp.n, count(w))
	a := {"act": w[1], "proto": pr.p, "src_any": s.any, "dst": d.a, "dst_any": d.any, "sport": sp, "dport": dp,
		"inactive": "inactive" in rest, "timed": "time-range" in rest, "opaque": false}
}

# an entry the parser cannot read: its action kept, everything else unknown
_ace_or_opaque(e) := a if {
	a := _ace(e)
} else := {"act": _cap(`^\S+ (permit|deny)\s`, e), "opaque": true, "inactive": false} if {
	regex.match(`^\S+ (permit|deny)\s`, e)
} else := {"act": "other", "opaque": true, "inactive": false}

_asa_aces(es) := [_ace_or_opaque(e) | some e in es]

_proto_covers(ep, _) if ep == "ip"

_proto_covers(ep, p) if ep == p

_proto_covers(ep, p) if {
	ep == "6"
	p == "tcp"
}

_proto_covers(ep, p) if {
	ep == "17"
	p == "udp"
}

_proto_maybe(ep, p) if _proto_covers(ep, p)

_proto_maybe(ep, _) if ep == "opaque"

# port spec covers port n for every packet / possibly
_port_covers(sp, _) if sp.op == "any"

_port_covers(sp, n) if {
	sp.op == "eq"
	_pnum(sp.v[0]) == n
}

_port_covers(sp, n) if {
	sp.op == "range"
	_pnum(sp.v[0]) <= n
	n <= _pnum(sp.v[1])
}

_port_covers(sp, n) if {
	sp.op == "lt"
	n < _pnum(sp.v[0])
}

_port_covers(sp, n) if {
	sp.op == "gt"
	n > _pnum(sp.v[0])
}

_port_covers(sp, n) if {
	sp.op == "neq"
	n != _pnum(sp.v[0])
}

_port_maybe(sp, n) if _port_covers(sp, n)

_port_maybe(sp, _) if sp.op == "opaque"

_port_maybe(sp, _) if {
	some v in sp.v
	not _pnum(v)
}

# the entry matches every packet of protocol p to port n (n = -1: any port, protocol "ip": everything)
_ace_full(a, p, n) if {
	not a.opaque
	not a.inactive
	not a.timed
	a.src_any
	a.dst_any
	_proto_covers(a.proto, p)
	a.sport.op == "any"
	_full_port(a, n)
}

_full_port(a, n) if {
	is_number(n)
	n < 0
	a.dport.op == "any"
}

_full_port(a, n) if {
	is_number(n)
	n >= 0
	_port_covers(a.dport, n)
}

# the entry may match some packet of protocol p to port n (n = -1: some port)
_ace_maybe(a, _, _) if a.opaque

_ace_maybe(a, p, n) if {
	not a.opaque
	not a.inactive
	_proto_maybe(a.proto, p)
	_maybe_port(a, n)
}

_maybe_port(_, n) if n < 0

_maybe_port(a, n) if {
	is_number(n)
	n >= 0
	_port_maybe(a.dport, n)
}

# first-match: the entries block protocol p / port n for every source and destination, except permits whose
# destination is one of the exempt "host <addr>" values. The first entry that covers every packet must be a deny
# (none: the implicit deny), and no permit that may match comes before it.
_asa_blocks(aces, p, n, exempt) if {
	fs := [i | some i, a in aces; _ace_full(a, p, n)]
	_first_is_deny(aces, fs)
	f := _first_or_end(fs, count(aces))
	leaks := [i |
		some i, a in aces
		i < f
		a.act == "permit"
		_ace_maybe(a, p, n)
		not a.dst in exempt
	]
	count(leaks) == 0
}

_first_is_deny(_, fs) if count(fs) == 0

_first_is_deny(aces, fs) if {
	count(fs) > 0
	aces[min(fs)].act == "deny"
}

_first_or_end(fs, _) := min(fs) if count(fs) > 0

_first_or_end(fs, e) := e if count(fs) == 0

# an unrestricted permit: before the first deny-everything entry, a permit of ip (or all tcp / all udp) from any to any
_asa_unrestricted(aces) if {
	fs := [i | some i, a in aces; a.act == "deny"; _ace_full(a, "ip", -1)]
	f := _first_or_end(fs, count(aces))
	some i, a in aces
	i < f
	a.act == "permit"
	_ace_full_any_time(a, _wide_proto(a))
}

# a permit bound to a time-range is still unrestricted while the range is active (a timed deny is not a
# deny-everything entry, _ace_full keeps excluding those)
_ace_full_any_time(a, p) if _ace_full(a, p, -1)

_ace_full_any_time(a, p) if {
	a.timed
	_ace_full(object.union(a, {"timed": false}), p, -1)
}

_wide_proto(a) := a.proto if a.proto in {"ip", "tcp", "udp", "6", "17"}

# entries applied inbound on an interface: its access-group ACL, then the global access-group ACL (ASA order)
_asa_if_entries(n) := _asa_acl(_asa_acl_in(n)) if _asa_acl_in(n)

else := []

_asa_glob_entries := _asa_acl(_asa_top_val(`^access-group (\S+) global$`)) if _asa_top_val(`^access-group (\S+) global$`)

else := []

_asa_in_aces(n) := _asa_aces(es) if {
	es := array.concat(_asa_if_entries(n), _asa_glob_entries)
	count(es) > 0
}

# a declared nameif exists on exactly one interface
_asa_nameif(n) if count([k | some k in _sec_keys(`^interface \S+$`); _kid_has(k, sprintf(`^nameif %s$`, [n]))]) == 1
'''
