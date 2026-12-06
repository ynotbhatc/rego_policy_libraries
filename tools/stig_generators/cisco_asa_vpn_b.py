"""Cisco ASA VPN STIG V2R2, part B: tunnel-group, group-policy, logging-class and PKI helpers."""
from cisco_asa_vpn_a import VPN_HELPERS

VPN_HELPERS_B = VPN_HELPERS + r'''
# ── remote access tunnel groups ─────────────────────────────────────────────────────────────────
_asa_l2l_tgs := [_words(l)[1] | some l in _top_matching(`^tunnel-group \S+ type ipsec-l2l$`)]

_tg_kids(tg, kind) := _kids(concat(" ", ["tunnel-group", tg, kind]))

_tg_has(tg, kind, re) if {
	some c in _tg_kids(tg, kind)
	regex.match(re, c)
}

_tg_val(tg, kind, re) := _cap(re, cs[0]) if {
	cs := [c | some c in _tg_kids(tg, kind); regex.match(re, c)]
	count(cs) == 1
}

# webvpn-attributes authentication includes certificate
_tg_cert_auth(tg) if _tg_has(tg, "webvpn-attributes", `^authentication (certificate|aaa certificate|certificate aaa|multiple-certificate( aaa)?)$`)

# effective group policy attribute values: the tunnel group's default-group-policy, else DfltGrpPolicy; an attribute the
# policy does not set comes from DfltGrpPolicy
_gp_lines(gp, attr) := [c | some c in _kids(concat(" ", ["group-policy", gp, "attributes"])); regex.match(sprintf(`^%s(\s|$)`, [attr]), c)]

_gp_eff_lines(gp, attr) := ls if {
	ls := _gp_lines(gp, attr)
	count(ls) > 0
} else := _gp_lines("DfltGrpPolicy", attr)

_tg_eff_lines(tg, attr) := _gp_eff_lines(_asa_tg_policy(tg), attr)

# banner: the text of the "banner value" lines (whitespace removed); "banner none" -> no banner
_tg_banner(tg) := concat("", [regex.replace(trim_prefix(l, "banner value"), `\s+`, "") | some l in ls]) if {
	ls := _tg_eff_lines(tg, "banner")
	count(ls) > 0
	every l in ls {
		startswith(l, "banner value")
	}
}

# split tunnelling: effective split-tunnel-policy (DfltGrpPolicy default tunnelall when no policy sets it)
_tg_split(tg) := trim_prefix(ls[0], "split-tunnel-policy ") if {
	ls := _tg_eff_lines(tg, "split-tunnel-policy")
	count(ls) == 1
} else := "tunnelall" if count(_tg_eff_lines(tg, "split-tunnel-policy")) == 0

# dynamic split-exclude domains referenced by the effective policy, all declared as authorized
_tg_excludes_ok(tg, allowed) if {
	every l in _tg_eff_lines(tg, "anyconnect-custom") {
		_exclude_ok(l, allowed)
	}
}

_exclude_ok(l, _) if not regex.match(`^anyconnect-custom dynamic-split-exclude-domains `, l)

_exclude_ok(l, allowed) if {
	regex.match(`^anyconnect-custom dynamic-split-exclude-domains value \S+$`, l)
	name := _words(l)[3]
	ds := [d |
		some c in _asa_custom_data(name)
		some d in split(c, ",")
	]
	count(ds) > 0
	every d in ds {
		d in allowed
	}
}

_asa_custom_data(name) := [_words(l)[3] |
	some l in _top_matching(sprintf(`^anyconnect-custom-data dynamic-split-exclude-domains %s \S+$`, [name]))
]

# AAA server groups
_asa_group_hosts(g) := {_cap(sprintf(`^aaa-server %s (?:\(\S+\) )?host (\S+)`, [g]), l) |
	some l in _top_matching(sprintf(`^aaa-server %s (\(\S+\) )?host \S+`, [g]))
}

_asa_admin_hosts := {h |
	some l in _top_matching(`^aaa authentication (serial|ssh|telnet|http) console \S+`)
	some h in _asa_group_hosts(_words(l)[4])
}

_asa_ldaps_group(g) if {
	_top_has(sprintf(`^aaa-server %s protocol ldap$`, [g]))
	ks := [k | some k in _sec_keys(sprintf(`^aaa-server %s (\(\S+\) )?host \S+$`, [g]))]
	count(ks) > 0
	count(ks) == count(_asa_group_hosts(g))
	every k in ks {
		_kid_has(k, `^ldap-over-ssl enable$`)
	}
}

# ── logging classes: every VPN class sends to trap at notifications or a lesser severity; or logging trap names a
# defined logging list (DISA's stated alternative) ────────────────────────────────────────────────
_asa_class_trap(c) if {
	some l in _top_matching(sprintf(`^logging class %s\s`, [c]))
	_asa_level(_cap(`\strap (\S+)`, l)) >= 5
}

_asa_classes_ok(cs) if {
	_top_has(`^logging enable$`)
	every c in cs {
		_asa_class_trap(c)
	}
}

_asa_classes_ok(cs) if {
	_top_has(`^logging enable$`)
	name := _asa_top_val(`^logging trap (\S+)$`)
	every c in cs {
		_asa_list_class_ok(name, c)
	}
}
'''
