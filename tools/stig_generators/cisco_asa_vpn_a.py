"""Cisco ASA VPN STIG V2R2, part A: IKE / IPsec helpers. Tunnel-group helpers in cisco_asa_vpn_b.py, rules in _c/_d."""
from cisco_asa_fw_b import FW_HELPERS_B

VPN_HELPERS = FW_HELPERS_B + r'''
# ── ASA VPN: IKE phase 1 policies (only the IKE versions enabled on an interface are in use) ────────
_asa_v1_on if _top_has(`^crypto ikev1 enable \S+`)

_asa_v2_on if _top_has(`^crypto ikev2 enable \S+`)

_asa_v2_pols := ks if {
	_asa_v2_on
	ks := _sec_keys(`^crypto ikev2 policy [0-9]+$`)
} else := []

_asa_v1_pols := ks if {
	_asa_v1_on
	ks := _sec_keys(`^crypto ikev1 policy [0-9]+$`)
} else := []

_asa_p1_count := count(_asa_v2_pols) + count(_asa_v1_pols)

# words after "<attr>" of the one child of block k starting with it
_asa_attr(k, attr) := array.slice(w, count(_words(attr)), count(w)) if {
	cs := [c | some c in _kids(k); startswith(concat("", [c, " "]), concat("", [attr, " "]))]
	count(cs) == 1
	w := _words(cs[0])
}

# every element of a non-empty list is in an allowed set
_all_in(xs, allowed) if {
	count(xs) > 0
	every x in xs {
		x in allowed
	}
}

_all_gcm(encs) if {
	count(encs) > 0
	every e in encs {
		contains(e, "gcm")
	}
}

_nums_ge(xs, n) if {
	count(xs) > 0
	every x in xs {
		_num(x) >= n
	}
}

# integrity: every algorithm allowed, or "null" with only AES-GCM encryption (GCM authenticates)
_int_ok(ints, _, allowed) if _all_in(ints, allowed)

_int_ok(ints, encs, _) if {
	ints == ["null"]
	_all_gcm(encs)
}

_v2_enc(k) := _asa_attr(k, "encryption")

_v2_int(k) := _asa_attr(k, "integrity")

_v1_enc(k) := _asa_attr(k, "encryption")

# ── IPsec phase 2: crypto map / dynamic-map entries and what they reference ───────────────────────
_asa_map_entries := {[w[1], w[2], w[3]] |
	some l in t
	regex.match(`^crypto (map|dynamic-map) \S+ [0-9]+ `, l)
	w := _words(l)
} if t := _top

_asa_entry_list(e, what) := array.slice(w, count(_words(what)) + 4, count(w)) if {
	p := concat(" ", ["crypto", e[0], e[1], e[2], what, ""])
	ls := [l | some l in _top; startswith(l, p)]
	count(ls) == 1
	w := _words(ls[0])
}

_asa_entry_props(e) := ps if ps := _asa_entry_list(e, "set ikev2 ipsec-proposal")

else := []

_asa_entry_tsets(e) := ts if ts := _asa_entry_list(e, "set ikev1 transform-set")

else := []

_prop_key(p) := concat(" ", ["crypto ipsec ikev2 ipsec-proposal", p])

_prop_enc(p) := _asa_attr(_prop_key(p), "protocol esp encryption")

_prop_int(p) := _asa_attr(_prop_key(p), "protocol esp integrity")

_tset_words(t) := array.slice(w, 4, count(w)) if {
	ls := _top_matching(sprintf(`^crypto ipsec ikev1 transform-set %s `, [t]))
	count(ls) == 1
	w := _words(ls[0])
}

_tset_enc(t) := [x | some x in _tset_words(t); not endswith(x, "-hmac"); x != "esp-none"]

_tset_hash(t) := [x | some x in _tset_words(t); _is_hash(x)]

_is_hash(x) if endswith(x, "-hmac")

_is_hash(x) if x == "esp-none"

_all_props := [trim_prefix(k, "crypto ipsec ikev2 ipsec-proposal ") | some k in _sec_keys(`^crypto ipsec ikev2 ipsec-proposal \S+$`)]

_all_tsets := [_words(l)[4] | some l in _top_matching(`^crypto ipsec ikev1 transform-set \S+ `)]

# every map entry references at least one proposal / transform set, and every one it references passes check c
# (c: "fips", "sha2", "sha384", "aes256")
_asa_p2_entries_ok(c) if {
	es := _asa_map_entries
	count(es) > 0
	every e in es {
		count(_asa_entry_props(e)) + count(_asa_entry_tsets(e)) > 0
		every p in _asa_entry_props(e) {
			_prop_ok(p, c)
		}
		every t in _asa_entry_tsets(e) {
			_tset_ok(t, c)
		}
	}
}

_p2 := {
	"fips": {"enc": {"aes", "aes-192", "aes-256", "aes-gcm", "aes-gcm-192", "aes-gcm-256"},
		"int": {"sha-1", "sha-256", "sha-384", "sha-512"},
		"tenc": {"esp-aes", "esp-aes-192", "esp-aes-256", "esp-aes-gcm", "esp-aes-gcm-192", "esp-aes-gcm-256"},
		"thash": {"esp-sha-hmac", "esp-sha256-hmac", "esp-sha384-hmac", "esp-sha512-hmac"}},
	"sha2": {"int": {"sha-256", "sha-384", "sha-512"}, "thash": {"esp-sha256-hmac", "esp-sha384-hmac", "esp-sha512-hmac"}},
	"sha384": {"int": {"sha-384", "sha-512"}, "thash": {"esp-sha384-hmac", "esp-sha512-hmac"}},
	"aes256": {"enc": {"aes-256", "aes-gcm-256"}, "tenc": {"esp-aes-256", "esp-aes-gcm-256"}},
}

_prop_ok(p, c) if {
	_p2[c].enc
	_all_in(_prop_enc(p), _p2[c].enc)
	not _p2[c].int
}

_prop_ok(p, c) if {
	_p2[c].int
	_int_ok(_prop_int(p), _prop_enc(p), _p2[c].int)
	not _p2[c].enc
}

_prop_ok(p, c) if {
	_p2[c].enc
	_p2[c].int
	_all_in(_prop_enc(p), _p2[c].enc)
	_int_ok(_prop_int(p), _prop_enc(p), _p2[c].int)
}

_tset_ok(t, c) if {
	_p2[c].tenc
	_all_in(_tset_enc(t), _p2[c].tenc)
	not _p2[c].thash
}

_tset_ok(t, c) if {
	_p2[c].thash
	_tset_hash_ok(t, _p2[c].thash)
	not _p2[c].tenc
}

_tset_ok(t, c) if {
	_p2[c].tenc
	_p2[c].thash
	_all_in(_tset_enc(t), _p2[c].tenc)
	_tset_hash_ok(t, _p2[c].thash)
}

_tset_hash_ok(t, allowed) if _all_in(_tset_hash(t), allowed)

_tset_hash_ok(t, _) if {
	_tset_hash(t) == ["esp-none"]
	_all_gcm(_tset_enc(t))
}
'''
