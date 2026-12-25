"""Juniper EX RTR V2R1, part C: JUEX-RT-000270 .. 000390 (each written against its own EX check text)."""
from gen_juniper_lib import blanket_term, cos_display_json, D, Fx, M, MA, S, seq
from juniper_rtr_common import DEL, DM, att, decl, every_decl
from juniper_exrtr_common import BB

N = [None]
VP = "routing-instances.instance.VPLS_CUST2"
COS = "class-of-service"
LO = "interfaces.interface.lo0.unit.0.family"
PRE = "firewall.family.inet.filter.EX_PROTECT_RE.term"
EXTIF = "interfaces.interface.ge-0/0/0.unit.0.family"
PE_SCOPE = "is_array(input.declared.router_roles)"

HELPERS = r'''
# ── EX part C ──────────────────────────────────────────────────────────────────────────────────
# routing-protocol authentication (BGP: key, key chain or IPsec SA; OSPF: md5, key chain or IPsec SA; OSPFv3: IPsec SA)
_ex_bgp_auth(x) if _rt_bgp_auth(x)

_ex_bgp_auth(x) if _rt_eff(x, "ipsec-sa")

_ex_ospf3_auth(i) if _get(i, ["ipsec-sa"])

_ex_cp_auth if {
	every x in _rt_bgp_nbrs {
		_ex_bgp_auth(x)
	}
	every i in _rt_ospf_ifs("ospf") {
		_rt_ospf_auth(i)
	}
	every i in _rt_ospf_ifs("ospf3") {
		_ex_ospf3_auth(i)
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

# every stored routing key is in Junos encrypted form ($9$ or $8$)
# read at any depth: authentication-key and secret, and the key of an md5 entry (OSPF authentication md5 <id> key)
_ex_key_vals := [v |
	walk(_cfg, [_, o])
	is_object(o)
	some k in ["authentication-key", "secret"]
	some v in _ex_key_text(object.get(o, [k], []))
]

_ex_md5_key_vals := [v |
	walk(_cfg, [_, o])
	is_object(o)
	some e in _ex_md5_entries(object.get(o, ["md5"], []))
	some v in _ex_md5_text(e)
]

_ex_md5_text(e) := _ex_md5_key(_ex_key_text(object.get(e, ["key"], []))) if is_object(e)

_ex_md5_text(e) := [""] if not is_object(e)

# an md5 entry without a key to judge (also one object with an entry per key id) counts as a key that is not encrypted
_ex_md5_key(texts) := texts if count(texts) > 0

_ex_md5_key(texts) := [""] if count(texts) == 0

# a key is text; authentication-key is also the keyword of a named list (system ntp), whose entries are other statements.
# These readers see every value under these keys, so they judge every kind: what is not text counts as a key that is not
# encrypted ("")
_ex_key_text(v) := [v] if is_string(v)

_ex_key_text(v) := [t | some x in v; some t in _ex_key_entry(x)] if is_array(v)

_ex_key_text(v) := [""] if {
	not is_string(v)
	not is_array(v)
}

_ex_key_entry(x) := [x] if is_string(x)

_ex_key_entry(x) := [] if is_object(x)

_ex_key_entry(x) := [""] if {
	not is_string(x)
	not is_object(x)
}

_ex_md5_entries(v) := v if is_array(v)

_ex_md5_entries(v) := [v] if not is_array(v)

_ex_keys_encrypted if {
	every v in array.concat(_ex_key_vals, _ex_md5_key_vals) {
		regex.match(`^\$[89]\$`, v)
	}
}

# FIPS 198-1 HMAC: BGP key chain (hmac-sha-1-96 / aes-128-cmac-96) or hmac-sha IPsec SA; OSPF/OSPFv3 hmac-sha SA or key
# chain; IS-IS hmac-sha key chains; LDP sessions as BGP; RIP has no FIPS option
_ex_bgp_fips(x) if _rt_bgp_fips(x)

_ex_bgp_fips(x) if _rt_fips_sa(_rt_str(_rt_eff(x, "ipsec-sa")))

_ex_mac_fips if {
	every x in _rt_bgp_nbrs {
		_ex_bgp_fips(x)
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

# VPLS instances: instance-type vpls, or any instance running protocols vpls (virtual-switch on EX9200)
_ex_vpls_ris := [ri | some ri in _rt_ri; _ex_is_vpls(ri)]

_ex_is_vpls(ri) if _str_in(ri, ["instance-type"]) == "vpls"

_ex_is_vpls(ri) if _get(ri, ["protocols", "vpls"])

_ex_maclim(o) if _n_in(o, ["interface-mac-limit", "limit"]) > 0

_ex_maclim(o) if _n_in(o, ["interface-mac-limit"]) > 0

_ex_mac_ok(ri) if _ex_maclim(_get(ri, ["protocols", "vpls"]))

_ex_mac_ok(ri) if {
	ifs := _entries_in(ri, ["interface"])
	count(ifs) > 0
	every e in ifs {
		some v in _entries_in(ri, ["protocols", "vpls", "interface"])
		_rt_norm(_name(v)) == _rt_norm(_name(e))
		_ex_maclim(v)
	}
}

# RSVP refresh reduction by Junos release: before 15.2 every interface needs aggregate; from 15.2 it is the default and
# must not be turned off (no-aggregate), and no-reliable only where reliable delivery is not required (attested)
_ex_ver := [to_number(m[0][1]), to_number(m[0][2])] if {
	m := regex.find_all_string_submatch_n(`^([0-9]+)\.([0-9]+)`, _str(["version"]), 1)
	count(m) == 1
}

_ex_ver_ge(a, _) if _ex_ver[0] > a

_ex_ver_ge(a, b) if {
	_ex_ver[0] == a
	_ex_ver[1] >= b
}

_ex_rsvp_ifs := [e | some x in _rt_proto("rsvp"); some e in _entries_in(x, ["interface"])]

_ex_rsvp_ok if {
	_ex_ver
	not _ex_ver_ge(15, 2)
	every e in _ex_rsvp_ifs {
		_on_in(e, ["aggregate"])
	}
}

_ex_rsvp_ok if {
	_ex_ver_ge(15, 2)
	every e in _ex_rsvp_ifs {
		not _get(e, ["no-aggregate"])
		_ex_no_rel_ok(e)
	}
}

_ex_no_rel_ok(e) if not _get(e, ["no-reliable"])

_ex_no_rel_ok(_) if input.attest.rsvp_reliable_delivery_not_required == true

# VPLS storm control: the flood input filter polices broadcast with a configured policer
_ex_storm(ri) if {
	f := _rt_filter("vpls", _str_in(ri, ["forwarding-options", "family", "vpls", "flood", "input"]))
	some t in _entries_in(f, ["term"])
	"broadcast" in _rt_items(_rt_from(t), ["traffic-type"])
	_rt_policer_ok(_str_in(_rt_then(t), ["policer"]))
}

# ── EX: PE scope (declared role, VPN instances other than mgmt_junos, or l2circuits) ────────────
_ex_vpn_ris := [ri | some ri in _rt_vpn_ris; _name(ri) != "mgmt_junos"]

_ex_pe if _rt_role("pe")

_ex_pe if count(_ex_vpn_ris) > 0

_ex_pe if _rt_uses("l2circuit")

# ── EX: QoS (class-of-service interfaces by name, glob or all; classifiers at interface or unit level) ─
_ex_cos_for(p) := [c | some c in _cos_interfaces; _ex_cos_match(_name(c), p)]

_ex_cos_match(nm, _) if nm == "all"

_ex_cos_match(nm, p) if glob.match(nm, [], p)

_ex_cls_kinds := ["dscp", "dscp-ipv6", "exp", "ieee-802.1"]

_ex_cls_on(c) if {
	some k in _ex_cls_kinds
	_get(c, ["classifiers", k])
}

_ex_cls_on(c) if {
	some u in _entries_in(c, ["unit"])
	some k in _ex_cls_kinds
	_get(u, ["classifiers", k])
}

_ex_sched_on(c) if _str_in(c, ["scheduler-map"])

_ex_sched_on(c) if {
	some s in _entries_in(c, ["forwarding-class-set"])
	_get(s, ["output-traffic-control-profile"])
}

_ex_qos_ports := [_name(i) | some i in _ifaces; count(_units(i)) > 0; not regex.match(`^(lo0|fxp0|em0|em1|me0|vme)$`, _name(i))]

_ex_cls_all if {
	count(_ex_qos_ports) > 0
	every p in _ex_qos_ports {
		some c in _ex_cos_for(p)
		_ex_cls_on(c)
	}
}

_ex_sched_all if {
	count(_ex_qos_ports) > 0
	every p in _ex_qos_ports {
		some c in _ex_cos_for(p)
		_ex_sched_on(c)
	}
}

_ex_cls_any if {
	some p in _ex_qos_ports
	some c in _ex_cos_for(p)
	_ex_cls_on(c)
}

_ex_sched_any if {
	some p in _ex_qos_ports
	some c in _ex_cos_for(p)
	_ex_sched_on(c)
}

_ex_fc_defined if count(array.concat(_entries(["class-of-service", "forwarding-classes", "class"]), _entries(["class-of-service", "forwarding-classes", "queue"]))) > 0

_ex_cls_defined if {
	some k in _ex_cls_kinds
	count(_entries(["class-of-service", "classifiers", k])) > 0
}

_ex_rw_defined if {
	some k in _ex_cls_kinds
	count(_entries(["class-of-service", "rewrite-rules", k])) > 0
}

_ex_sched_defined if {
	some m in _entries(["class-of-service", "scheduler-maps"])
	some fc in _entries_in(m, ["forwarding-class"])
	some s in _entries(["class-of-service", "schedulers"])
	_name(s) == _str_in(fc, ["scheduler"])
}
'''

HELPERS += r'''
# ICMP fragments dropped before any term that may permit ICMP (destination match allowed: router addresses)
_ex_frag_icmp(ts) if {
	some i, t in ts
	_rt_deny(t)
	_ex_hdr_match(t, "fragment")
	"icmp" in _ex_protos(t)
	_ex_pure(t, {"is-fragment", "fragment-flags", "protocol", "destination-address", "destination-prefix-list"})
	_ex_before_permit(ts, i, "icmp")
}
'''

PE = lambda alts: [[PE_SCOPE, "_full", "not _ex_pe"]] + [[PE_SCOPE, "_ex_pe"] + a for a in alts]
NOT_PE = seq(decl(router_roles=["perimeter"]), Fx(lambda c: c.pop("routing-instances")), Fx(lambda c: c["protocols"].pop("l2circuit")))
ANY_RE = {"name": "ANY", "from": {"protocol": ["tcp"]}, "then": {"accept": N}}
L3_ALT = seq(decl(receive_path_filter_unsupported=True), D(f"{LO}.inet.filter"))


def _ins_re(term, at=0):
    return Fx(lambda c: [f for f in c["firewall"]["family"]["inet"]["filter"] if f["name"] == "EX_PROTECT_RE"][0]["term"].insert(at, term))


def qos(alts, expect, bads, key, what, **kw):
    return MA(DM(PE(alts), expect, bads, ["router_roles"], reads="class-of-service", **kw), key, what)


RULES = {
    # 270: finger, ftp, rlogin, telnet, tftp-server and web-management not enabled (inactive is not enabled); others attested.
    "JUEX-RT-000270": MA(M([[f'not _set(["system", "services", "{s}"])' for s in ("finger", "ftp", "rlogin", "telnet", "tftp-server", "web-management")]],
                           "system services finger, ftp, rlogin, telnet, tftp-server and web-management must not be configured (active)",
                           [S(f"system.services.{s}", N) for s in ("finger", "ftp", "rlogin", "telnet", "tftp-server")] +
                           [S("system.services.web-management", {"https": {"interface": ["ge-0/0/0.0"]}})],
                           full=True, reads="system.services", pass_cases=[S("system.services.telnet", {"@": {"inactive": True}})]),
                         "no_unnecessary_services", "no other service or function not required for operation (DNS, mail, FTP or web server) is enabled"),
    # 280: no call-home (system phone-home).
    "JUEX-RT-000280": M([['not _set(["system", "phone-home"])']], "system phone-home must not be configured",
                        [S("system.phone-home", {"server": ["https://ztp.example.com"], "rfc-compliant": N})], full=True, reads="system.phone-home"),
    # 290: every routing protocol in use authenticates, never with a clear-text password, and every stored key is encrypted.
    "JUEX-RT-000290": M([["_ex_cp_auth", "_rt_no_clear_auth", "_ex_keys_encrypted"]],
                        "every routing protocol in use must authenticate (BGP key/key chain/IPsec SA, OSPF md5/IPsec SA, OSPFv3 IPsec SA, "
                        "IS-IS, LDP, RIP) without simple passwords, and every stored key must be in encrypted ($9$/$8$) form",
                        [seq(D("protocols.ospf.area.0.0.0.0.interface.ge-0/1/0.0.ipsec-sa"),
                             S("protocols.ospf.area.0.0.0.0.interface.ge-0/1/0.0.authentication", {"simple-password": "$9$x"})),
                         S("security.authentication-key-chains.key-chain.BGP_KEY.key.1.secret", "plaintext"),
                         D("protocols.bgp.group.EXT.authentication-key-chain"),
                         S("protocols.ospf3", {"area": [{"name": "0.0.0.0", "interface": [{"name": "ge-0/1/0.0", "authentication": {"md5": [{"name": 1, "key": "$9$x"}]}}]}]})],
                        full=True, reads="protocols bgp/ospf/ospf3/isis/ldp/rip/msdp authentication, key chains",
                        pass_cases=[seq(D("protocols.bgp.group.EXT.authentication-key-chain"), S("protocols.bgp.group.EXT.ipsec-sa", "OSPF_SA"))]),
    # 300: FIPS 198-1 HMAC for every routing protocol (MD5 is a finding; RIP cannot comply).
    "JUEX-RT-000300": M([["_ex_mac_fips"]],
                        "BGP/LDP must use a key chain with hmac-sha-1-96 or aes-128-cmac-96 (or BGP an hmac-sha IPsec SA), OSPF/OSPFv3 an "
                        "hmac-sha IPsec SA or key chain, IS-IS hmac-sha key chains; RIP must not run",
                        [S("protocols.bgp.group.EXT.authentication-algorithm", "md5"),
                         S("security.ipsec.security-association.OSPF_SA.manual.direction.bidirectional.authentication.algorithm", "hmac-md5-96"),
                         S("protocols.rip", {"group": [{"name": "R", "authentication-type": "md5", "authentication-key": "$9$x"}]}),
                         D("protocols.ldp.session.192.0.2.252.authentication-algorithm"),
                         D("security.authentication-key-chains.key-chain.BGP_KEY.key.1.secret")],
                        full=True, reads="routing protocol authentication, security.ipsec, key chains",
                        pass_cases=[seq(D("protocols.bgp.group.EXT.authentication-key-chain"), D("protocols.bgp.group.EXT.authentication-algorithm"),
                                        S("protocols.bgp.group.EXT.ipsec-sa", "OSPF_SA"))]),
    # 310: every VPLS instance limits learned MACs (vpls interface-mac-limit, or on every interface of the instance).
    "JUEX-RT-000310": M([["every ri in _ex_vpls_ris {\n\t\t_ex_mac_ok(ri)\n\t}"]],
                        "every VPLS instance must set protocols vpls interface-mac-limit (> 0), globally or on every interface of the instance",
                        [D(f"{VP}.protocols.vpls.interface-mac-limit"), S(f"{VP}.protocols.vpls.interface-mac-limit", {"limit": 0}),
                         Fx(lambda c: c["routing-instances"]["instance"].append({"name": "VS1", "instance-type": "virtual-switch",
                                                                                 "protocols": {"vpls": {"vpls-id": 9}}}))],
                        full=True, reads="routing-instances protocols vpls interface-mac-limit",
                        pass_cases=[seq(D(f"{VP}.protocols.vpls.interface-mac-limit"),
                                        S(f"{VP}.protocols.vpls.interface", [{"name": "ge-0/5/0.0", "interface-mac-limit": {"limit": 500}}]))]),
    # 320: RSVP refresh reduction by release (aggregate before 15.2; from 15.2 default, not disabled; no-reliable only attested).
    "JUEX-RT-000320": M([["_full", 'not _rt_uses("rsvp")'], ['_rt_uses("rsvp")', "_ex_rsvp_ok"]],
                        "with RSVP: Junos before 15.2 needs aggregate on every RSVP interface; 15.2 and later must not set no-aggregate, and "
                        "no-reliable only where attested not required; the release (config.version) must parse",
                        [seq(S("version", "14.1X53-D47"), D("protocols.rsvp.interface.ge-0/1/0.0.aggregate")), S("version", "unknown"), S("protocols.rsvp.interface.ge-0/1/0.0.no-reliable", N),
                         S("protocols.rsvp.interface.ge-0/1/0.0.no-aggregate", N)],
                        reads="protocols.rsvp.interface[], version",
                        pass_cases=[S("version", "14.1X53-D47"), D("protocols.rsvp.interface.ge-0/1/0.0.aggregate"), D("protocols.rsvp"),
                                    seq(S("protocols.rsvp.interface.ge-0/1/0.0.no-reliable", N), att(rsvp_reliable_delivery_not_required=True))]),
    # 330: every VPLS instance's flood input filter polices broadcast with a configured policer.
    "JUEX-RT-000330": M([["every ri in _ex_vpls_ris {\n\t\t_ex_storm(ri)\n\t}"]],
                        "every VPLS instance must have a family vpls flood input filter whose broadcast term uses a configured policer",
                        [D(f"{VP}.forwarding-options"), DEL("firewall.family.vpls.filter.VPLS_FLOOD.term", "BROADCAST"), D("firewall.policer")],
                        full=True, reads="routing-instances forwarding-options family vpls flood, firewall family vpls, policers"),
    # 340 / 350 / 360: PE QoS (configuration machine-checked, the policy's intent attested).
    "JUEX-RT-000340": qos([["_ex_fc_defined", "_ex_cls_defined", "_ex_sched_defined", "_ex_cls_any", "_ex_sched_any"]],
                          "a PE must define forwarding classes, a classifier and a scheduler map, and apply classifiers and scheduling to interfaces",
                          [D(f"{COS}.forwarding-classes"), D(f"{COS}.classifiers"), D(f"{COS}.scheduler-maps"), D(f"{COS}.interfaces")],
                          "qos_capacity_mission_critical", "the scheme reserves capacity for mission-critical traffic per the priorities set (interview)",
                          pass_cases=[NOT_PE]),
    "JUEX-RT-000350": qos([["_ex_cls_defined", "_ex_rw_defined", "_ex_sched_all"]],
                          "a PE must define a DSCP (or EXP / 802.1) classifier and rewrite rule and apply a scheduler map or forwarding-class-set to every interface",
                          [D(f"{COS}.classifiers"), D(f"{COS}.rewrite-rules"), D(f"{COS}.interfaces.all.scheduler-map"),
                           S(f"{COS}.interfaces", [{"name": "ge-0/0/0", "scheduler-map": "QOS_MAP"}])],
                          "qos_per_gtp_0009", "the QoS policy follows the QoS GIG Technical Profile (GTP-0009)"),
    "JUEX-RT-000360": qos([["_ex_cls_defined", "_ex_cls_all"]],
                          "a PE must define a classifier and apply one (interface or unit level) to every interface",
                          [D(f"{COS}.classifiers"), S(f"{COS}.interfaces", [{"name": "ge-0/0/*", "scheduler-map": "QOS_MAP", "classifiers": {"dscp": "CLASSIFIER"}}])],
                          "qos_per_gtp_0009", "the QoS policy follows the QoS GIG Technical Profile (GTP-0009)",
                          pass_cases=[S(f"{COS}.interfaces", [{"name": "all", "classifiers": {"dscp": "CLASSIFIER"}}])]),
    # 370 (CAT I): every external interface filtered inbound on each family with specific permits (implicit final deny counts).
    "JUEX-RT-000370": BB(DM([every_decl("external_interfaces", '_ex_dd_all(n, "input")')],
                            "every declared external interface must have an inbound filter on each configured family whose reachable permits "
                            "are all specific (Junos ends every filter with an implicit discard); a filter list must end in a deny-all filter",
                            [D(f"{EXTIF}.inet.filter"), D(f"{EXTIF}.inet6.filter.input"),
                             Fx(lambda c: c["firewall"]["family"]["inet"]["filter"][2]["term"].insert(0, {"name": "ANY", "then": {"accept": N}})),
                             S(f"{EXTIF}.inet.filter", {"input-list": ["EXT_IN", "EXT_OUT"]}), decl(external_interfaces=[])],
                            ["external_interfaces"], reads="external interfaces' inbound filters",
                            pass_cases=[DEL("firewall.family.inet.filter.EXT_IN.term", "DENY_ALL")])),
    # 380 (CAT I): receive-path (lo0) filter for every lo0 family: specific permits from named sources, deny by default;
    # where the platform lacks one (declared), every layer 3 interface carries such an inbound filter.
    "JUEX-RT-000380": M([["_ex_lo_dd", "_ex_lo_src"],
                         ["_ex_rp_unsupported", "count(_ex_l3) > 0", 'every n in _ex_l3 {\n\t\t_ex_dd_all(n, "input")\n\t}']],
                        "lo0 must have an inbound filter on each configured family whose permits all name specific sources, denying all else "
                        "(or, declared receive_path_filter_unsupported, every layer 3 interface an inbound deny-by-default filter)",
                        [D(f"{LO}.inet.filter"), _ins_re(ANY_RE), S(f"{LO}.inet6", {"address": [{"name": "2001:db8:ff::1/128"}]}),
                         S(f"{PRE}.SSH.from", {"protocol": ["tcp"], "destination-port": ["ssh"]}), L3_ALT],
                        reads="lo0 unit 0 family inet/inet6 filter, firewall filters"),
    # 390: the receive path drops fragmented ICMP before any term that may permit ICMP (or every L3 interface, declared).
    "JUEX-RT-000390": M([['_ex_frag_icmp(_rt_chain(_ex_lo, "inet", "input"))'],
                         ["_ex_rp_unsupported", "count(_ex_l3) > 0", 'every n in _ex_l3 {\n\t\t_ex_frag_icmp(_rt_chain(n, "inet", "input"))\n\t}']],
                        "the lo0 inbound inet filter (or, declared receive_path_filter_unsupported, every layer 3 interface's) must discard "
                        "is-fragment ICMP before any term that may permit ICMP",
                        [DEL(PRE, "BLOCK_ICMP_FRAG"), _ins_re({"name": "ICMP1", "from": {"protocol": ["1"]}, "then": {"accept": N}}),
                         S(f"{PRE}.BLOCK_ICMP_FRAG.from.source-address", [{"name": "192.0.2.0/24"}]), L3_ALT],
                        reads="lo0 inbound filter terms",
                        pass_cases=[S(f"{PRE}.BLOCK_ICMP_FRAG.from", {"fragment-flags": ["is-fragment"], "protocol": ["icmp"]})]),
}

MD5 = "protocols.ospf.area.0.0.0.0.interface.ge-0/1/0.0.authentication"
PROBES = [
    ("JUEX-RT-000360", cos_display_json(), "Not_a_Finding"),
    # a deactivated match condition does not limit the term, and an attribute is not a condition
    ("JUEX-RT-000370", blanket_term("EXT_IN", {"protocol": ["tcp"], "@protocol": {"inactive": True}}), "Open"),
    # nor does a condition without a value, under its marker in any form, or with every entry of its list deactivated
    ("JUEX-RT-000370", blanket_term("EXT_IN", {"packet-length": None}), "Open"),
    ("JUEX-RT-000370", blanket_term("EXT_IN", {"packet-length": False}), "Open"),
    ("JUEX-RT-000370", blanket_term("EXT_IN", {"packet-length": ""}), "Open"),
    ("JUEX-RT-000370", blanket_term("EXT_IN", {"packet-length": []}), "Open"),
    ("JUEX-RT-000370", blanket_term("EXT_IN", {"packet-length": ["64"], "@packet-length": {"junos-configuration-metadata:inactive": True}}), "Open"),
    ("JUEX-RT-000370", blanket_term("EXT_IN", {"inactive:packet-length": ["64"]}), "Open"),
    ("JUEX-RT-000370", blanket_term("EXT_IN", {"destination-prefix-list": [{"name": "OOBM", "@": {"inactive": True}}]}), "Open"),
    ("JUEX-RT-000370", blanket_term("EXT_IN", {"@": {"comment": "/* all */"}}), "Open"),
    # a clear-text key is found at any depth, also when it stands in a list
    ("JUEX-RT-000290", S("security.authentication-key-chains.key-chain.BGP_KEY.key.1.secret", ["plaintext"]), "Open"),
    ("JUEX-RT-000290", S(MD5, {"md5": {"1": {"key": "plaintext"}}}), "Open"),
    ("JUEX-RT-000290", S(MD5, {"md5": [{"name": 1}]}), "Open"),
    ("JUEX-RT-000290", S(MD5, {"md5": [{"name": 1, "key": "plaintext"}]}), "Open"),
    ("JUEX-RT-000290", S(MD5, {"md5": [{"name": 1, "key": "$9$x"}]}), "Not_a_Finding"),
    ("JUEX-RT-000290", S("system.ntp", {"authentication-key": [{"name": 1, "type": "sha256", "value": "$9$x"}]}), "Not_a_Finding"),
    ("JUEX-RT-000380", _ins_re({"name": "ANY4", "from": {"source-address": [{"name": "0.0.0.0/0"}]}, "then": {"accept": N}}), "Open"),
    ("JUEX-RT-000370", Fx(lambda c: c["firewall"]["family"]["inet6"]["filter"][0]["term"].insert(
        0, {"name": "ANY6", "from": {"source-address": [{"name": "::/0"}]}, "then": {"accept": N}})), "Open"),
]
