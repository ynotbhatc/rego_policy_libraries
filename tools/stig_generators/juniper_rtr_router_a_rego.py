"""Rego helpers for juniper_rtr_router_a (routing-protocol authentication, key lifetimes, receive-path checks)."""

HELPERS = r'''
# ── RTR: routing-protocol authentication ───────────────────────────────────────────────────────
# OSPF / OSPFv3 interfaces that form adjacencies (passive and loopback interfaces do not)
_rt_ospf_ifs(k) := [i | some o in _rt_proto(k); some a in _entries_in(o, ["area"]); some i in _entries_in(a, ["interface"]); not _rt_passive(i)]

_rt_passive(i) if _on_in(i, ["passive"])

_rt_passive(i) if startswith(_name(i), "lo0")

_rt_ospf_auth(i) if _get(i, ["authentication", "md5"])

_rt_ospf_auth(i) if _get(i, ["authentication", "simple-password"])

_rt_ospf_auth(i) if _get(i, ["authentication", "keychain"])

_rt_ospf_auth(i) if _get(i, ["ipsec-sa"])

_rt_bgp_auth(x) if _rt_eff(x, "authentication-key")

_rt_bgp_auth(x) if _rt_eff(x, "authentication-key-chain")

# IS-IS: levels 1 and 2 each disabled or authenticated (key or key chain)
_rt_isis_lv(x, lv) := e if {
	some e in _entries_in(x, ["level"])
	_rt_str(e.name) == lv
}

_rt_isis_lv_off(x, lv) if _on_in(_rt_isis_lv(x, lv), ["disable"])

_rt_isis_lv_auth(x, lv) if _get(_rt_isis_lv(x, lv), ["authentication-key"])

_rt_isis_lv_auth(x, lv) if _get(_rt_isis_lv(x, lv), ["authentication-key-chain"])

_rt_isis_ok(x) if {
	every lv in ["1", "2"] {
		_rt_isis_lv_okk(x, lv)
	}
}

_rt_isis_lv_okk(x, lv) if _rt_isis_lv_off(x, lv)

_rt_isis_lv_okk(x, lv) if _rt_isis_lv_auth(x, lv)

# LDP: at least one session is configured and every session is authenticated
_rt_ldp_ok(x) if {
	ss := _entries_in(x, ["session"])
	count(ss) > 0
	every s in ss {
		_rt_key_or_chain(s)
	}
}

_rt_key_or_chain(s) if _get(s, ["authentication-key"])

_rt_key_or_chain(s) if _get(s, ["authentication-key-chain"])

# RIP: authenticated globally, or in every group
_rt_rip_ok(x) if {
	_get(x, ["authentication-key"])
	_str_in(x, ["authentication-type"]) != "none"
}

_rt_rip_ok(x) if {
	gs := _entries_in(x, ["group"])
	count(gs) > 0
	every g in gs {
		_get(g, ["authentication-key"])
		_str_in(g, ["authentication-type"]) != "none"
	}
}

_rt_cp_auth if {
	every x in _rt_bgp_nbrs {
		_rt_bgp_auth(x)
	}
	every k in ["ospf", "ospf3"] {
		every i in _rt_ospf_ifs(k) {
			_rt_ospf_auth(i)
		}
	}
	every x in _rt_proto("isis") {
		_rt_isis_ok(x)
	}
	every x in _rt_proto("ldp") {
		_rt_ldp_ok(x)
	}
	every x in _rt_proto("rip") {
		_rt_rip_ok(x)
	}
}

# the authentication key is never sent in clear (no simple-password / simple authentication-type)
_rt_no_clear_auth if {
	every k in ["ospf", "ospf3"] {
		every i in _rt_ospf_ifs(k) {
			not _get(i, ["authentication", "simple-password"])
		}
	}
	every x in _rt_proto("isis") {
		every e in _entries_in(x, ["level"]) {
			not _rt_simple(e)
		}
	}
	every x in _rt_proto("rip") {
		not _rt_simple(x)
		every g in _entries_in(x, ["group"]) {
			not _rt_simple(g)
		}
	}
}

_rt_simple(o) if _str_in(o, ["authentication-type"]) == "simple"

# FIPS 140-2 message authentication codes
_rt_fips_tcp_alg := {"hmac-sha-1-96", "aes-128-cmac-96"}

_rt_fips_chain(nm) if {
	_rt_keyed_chain(nm)
	every k in _entries_in(_rt_chain_named(nm), ["key"]) {
		regex.match(`^hmac-sha`, _str_in(k, ["algorithm"]))
	}
}

# a key chain authenticates only with keys that hold a secret: a key without one has nothing to sign with
# (2026-12-25; a chain counted when it was configured, whatever its keys held)
_rt_keyed_chain(nm) if {
	ks := _entries_in(_rt_chain_named(nm), ["key"])
	count(ks) > 0
	every k in ks {
		_str_in(k, ["secret"]) != ""
	}
}

_rt_fips_sa(nm) if {
	some sa in _entries(["security", "ipsec", "security-association"])
	_name(sa) == nm
	dirs := _entries_in(sa, ["manual", "direction"])
	count(dirs) > 0
	every d in dirs {
		regex.match(`^hmac-sha`, _str_in(d, ["authentication", "algorithm"]))
	}
}

_rt_ospf_fips(i) if _rt_fips_sa(_str_in(i, ["ipsec-sa"]))

_rt_ospf_fips(i) if _rt_fips_chain(_str_in(i, ["authentication", "keychain"]))

_rt_tcp_fips(s) if {
	_str_in(s, ["authentication-algorithm"]) in _rt_fips_tcp_alg
	_rt_keyed_chain(_str_in(s, ["authentication-key-chain"]))
}

_rt_bgp_fips(x) if {
	_rt_eff(x, "authentication-algorithm") in _rt_fips_tcp_alg
	_rt_keyed_chain(_rt_eff(x, "authentication-key-chain"))
}

_rt_isis_lv_fips(x, lv) if _rt_isis_lv_off(x, lv)

_rt_isis_lv_fips(x, lv) if _rt_fips_chain(_str_in(_rt_isis_lv(x, lv), ["authentication-key-chain"]))

_rt_mac_fips if {
	every x in _rt_bgp_nbrs {
		_rt_bgp_fips(x)
	}
	every k in ["ospf", "ospf3"] {
		every i in _rt_ospf_ifs(k) {
			_rt_ospf_fips(i)
		}
	}
	every x in _rt_proto("isis") {
		every lv in ["1", "2"] {
			_rt_isis_lv_fips(x, lv)
		}
	}
	every x in _rt_proto("ldp") {
		ss := _entries_in(x, ["session"])
		count(ss) > 0
		every s in ss {
			_rt_tcp_fips(s)
		}
	}
	not _rt_uses("rip")
}

# key chains: every key's start-time parses, and consecutive keys start at most 180 days apart
_rt_ns(s) := time.parse_ns("2006-1-2.15:04:05 -0700", s)

_rt_chain_gaps_ok(c) if {
	ks := _entries_in(c, ["key"])
	count(ks) > 0
	ts := sort([_rt_ns(_str_in(k, ["start-time"])) | some k in ks])
	count(ts) == count(ks)
	every i, t in ts {
		_rt_gap_ok(ts, i, t)
	}
}

_rt_gap_ok(_, 0, _)

_rt_gap_ok(ts, i, t) if {
	is_number(i)
	i > 0
	t - ts[i - 1] <= ((180 * 86400) * 1000) * 1000000
}

_rt_key_lifetimes if {
	count(_rt_chains) > 0
	every c in _rt_chains {
		_rt_chain_gaps_ok(c)
	}
}
'''
