"""Juniper EX RTR V2R1, part E: JUEX-RT-000530 .. 000650 (each written against its own EX check text)."""
from gen_juniper_lib import A, D, Fx, M, MA, S, seq
from juniper_rtr_common import DEL, DM, decl, every_decl
from juniper_exrtr_common import BB
from juniper_exrtr_a import ebgp

N = [None]
EXT = "protocols.bgp.group.EXT"
KC = "security.authentication-key-chains.key-chain"
OSPF_IF = "protocols.ospf.area.0.0.0.0.interface.ge-0/1/0.0"
EXTP = "interfaces.interface.ge-0/0/0"
EXTIF = f"{EXTP}.unit.0.family"
LO = "interfaces.interface.lo0.unit.0.family"
FI = "firewall.family.inet.filter"
PRE = f"{FI}.EX_PROTECT_RE.term"
OUT = f"{FI}.EXT_OUT.term"
MS = "protocols.msdp.group.MSDP.peer.192.0.2.251"
VP = "routing-instances.instance.VPLS_CUST2"

HELPERS = r'''
# ── EX part E ──────────────────────────────────────────────────────────────────────────────────
# key lifetimes: every key chain's start-times parse and lie at most 180 days apart; inline OSPF md5 key sets likewise
_ex_md5_sets := [ks | some k in ["ospf", "ospf3"]; some i in _rt_ospf_ifs(k); ks := _rt_raw(i, ["authentication", "md5"]); count(ks) > 1]

_ex_md5_set_ok(ks) if {
	ts := sort([_rt_ns(_str_in(k, ["start-time"])) | some k in ks])
	count(ts) == count(ks)
	every i, t in ts {
		_rt_gap_ok(ts, i, t)
	}
}

_ex_key_lifetimes if {
	every c in _rt_chains {
		_rt_chain_gaps_ok(c)
	}
	every ks in _ex_md5_sets {
		_ex_md5_set_ok(ks)
	}
}

# targeted LDP peers (l2circuit neighbors, VPLS neighbors of every VPLS instance) have FIPS-authenticated LDP sessions
_ex_tldp_peers := {_name(c[0]) | some c in _rt_l2c} | {_rt_str(n) | some ri in _ex_vpls_ris; some n in _rt_items(ri, ["protocols", "vpls", "neighbor"])}

_ex_tldp_auth if {
	every p in _ex_tldp_peers {
		some x in _rt_proto("ldp")
		some s in _entries_in(x, ["session"])
		_name(s) == p
		_rt_tcp_fips(s)
	}
}

# CoPP on the receive path: every lo0 family filter is deny by default and every permitting term is policed by a configured
# policer (if-exceeding bandwidth-limit), with at least two policers (traffic classes by importance)
_ex_copp_f(f) if {
	ts := _rt_chain(_ex_lo, f, "input")
	_ex_dd(_ex_lo, f, "input")
	every t in ts {
		_ex_policed(t)
	}
	count({p | some t in ts; _rt_permits(t); p := _str_in(_rt_then(t), ["policer"])}) >= 2
}

_ex_policed(t) if not _rt_permits(t)

_ex_policed(t) if _rt_policer_ok(_str_in(_rt_then(t), ["policer"]))

_ex_copp if {
	fs := _ex_ufams(_ex_lo)
	count(fs) > 0
	every f in fs {
		_ex_copp_f(f)
	}
}

# gratuitous ARP off on the physical interface: no-gratuitous-arp-request, and replies not enabled
_ex_garp_off(n) if {
	_rt_unit(n)
	i := _rt_if(_rt_split(n)[0])
	_on_in(i, ["no-gratuitous-arp-request"])
	not _on_in(i, ["gratuitous-arp-reply"])
}

_ex_no_tbcast if {
	every i in _ifaces {
		every u in _units(i) {
			not _get(u, ["family", "inet", "targeted-broadcast"])
		}
	}
}

# ICMP redirects off for every configured family of the unit (system no-redirects covers both per DISA)
_ex_noredir(n) if {
	fs := _ex_ufams(n)
	count(fs) > 0
	every f in fs {
		_ex_noredir_f(n, f)
	}
}

_ex_noredir_f(_, _) if _on(["system", "no-redirects"])

_ex_noredir_f(_, "inet6") if _on(["system", "no-redirects-ipv6"])

_ex_noredir_f(n, f) if _on_in(_rt_unit(n), ["family", f, "no-redirects"])

_ex_factory if not _get(_cfg, ["system", "root-authentication", "encrypted-password"])
'''

PRE_ADD = lambda t: Fx(lambda c: [f for f in c["firewall"]["family"]["inet"]["filter"] if f["name"] == "EX_PROTECT_RE"][0]["term"].insert(0, t))
OUT_FIRST = Fx(lambda c: [f for f in c["firewall"]["family"]["inet"]["filter"] if f["name"] == "EXT_OUT"][0]["term"].insert(
    0, {"name": "ICMP_OK", "from": {"protocol": ["1"]}, "then": {"accept": N}}))


def _icmp_out(sid_types, name, expect):
    types = "{" + ", ".join(f'"{t}"' for t in sid_types) + "}"
    return DM([every_decl("external_interfaces", f"_ex_icmp_out_dropped(n, {types})")], expect,
              [DEL(OUT, name), OUT_FIRST, D(f"{EXTIF}.inet.filter.output"), decl(external_interfaces=[])],
              ["external_interfaces"], reads="external interfaces' inet output filters")


RULES = {
    # 530: neighbor authentication for every routing protocol in use (BGP key/key chain/IPsec SA, OSPF md5/IPsec SA, OSPFv3 IPsec SA).
    "JUEX-RT-000530": M([["_ex_cp_auth"]],
                        "every routing protocol in use must authenticate: BGP neighbors (key, key chain or IPsec SA), OSPF interfaces (md5, "
                        "key chain or IPsec SA), OSPFv3 interfaces (IPsec SA), IS-IS levels, LDP sessions, RIP",
                        [D(f"{EXT}.authentication-key-chain"), D(f"{OSPF_IF}.ipsec-sa"), D("protocols.ldp.session"),
                         S("protocols.ospf3", {"area": [{"name": "0.0.0.0", "interface": [{"name": "ge-0/1/0.0"}]}]}),
                         D("routing-instances.instance.VRF_MGMT.protocols.ospf.area.0.0.0.0.interface.ge-0/3/0.0.ipsec-sa")],
                        full=True, reads="routing protocol authentication (global and routing instances)",
                        pass_cases=[seq(D(f"{EXT}.authentication-key-chain"), S(f"{EXT}.ipsec-sa", "OSPF_SA"))]),
    # 540: unique keys per peer AS (interview of the ISSM and administrator).
    "JUEX-RT-000540": A("bgp_keys_unique_per_as", "the ISSM and administrator confirm a unique key (MD5 PSK or SA) for each peer AS"),
    # 550: key lifetimes at most 180 days (key chains and inline OSPF md5 key sets machine-checked; rollover of the newest key attested).
    "JUEX-RT-000550": BB(MA(M([["_ex_key_lifetimes"]],
                              "every key chain's (and every multi-key OSPF md5 set's) start-times must parse and lie at most 180 days apart",
                              [S(f"{KC}.BGP_KEY.key.2.start-time", "2026-1-1.00:00:00 +0000"), S(f"{KC}.BGP_KEY.key.2.start-time", "soon"),
                               S(f"{OSPF_IF}.authentication", {"md5": [{"name": 0, "key": "$9$x", "start-time": "2025-1-1.00:00:00 +0000"},
                                                                       {"name": 1, "key": "$9$y", "start-time": "2025-12-1.00:00:00 +0000"}]})],
                              full=True, reads="security.authentication-key-chains, ospf interface authentication md5",
                              pass_cases=[S(f"{OSPF_IF}.authentication", {"md5": [{"name": 0, "key": "$9$x", "start-time": "2025-1-1.00:00:00 +0000"},
                                                                                  {"name": 1, "key": "$9$y", "start-time": "2025-5-31.00:00:00 +0000"}]})]),
                            "routing_keys_replaced_within_180_days", "the newest key of each set and every single static key is replaced within 180 days")),
    # 560: targeted LDP sessions (l2circuit / VPLS neighbors) authenticated with a key chain and aes-128-cmac-96 or hmac-sha-1-96.
    "JUEX-RT-000560": M([["_ex_tldp_auth"]],
                        "every targeted LDP peer (l2circuit neighbor, VPLS neighbor) must have an LDP session with a key chain and "
                        "authentication-algorithm aes-128-cmac-96 or hmac-sha-1-96",
                        [D("protocols.ldp.session.192.0.2.252.authentication-algorithm"), D("protocols.ldp.session"),
                         S(f"{VP}.protocols.vpls.neighbor", ["192.0.2.253"]), S("protocols.ldp.session.192.0.2.252.authentication-algorithm", "md5")],
                        full=True, reads="protocols.l2circuit, VPLS neighbors, protocols.ldp.session[]"),
    # 570: every MSDP peer authenticated (peer, group or msdp authentication-key).
    "JUEX-RT-000570": M([['every x in _rt_msdp_peers {\n\t\t_rt_eff(x, "authentication-key")\n\t}']],
                        "every MSDP peer must have an authentication-key (peer, group or msdp level)", [D(f"{MS}.authentication-key")],
                        full=True, reads="protocols.msdp peers authentication-key",
                        pass_cases=[seq(D(f"{MS}.authentication-key"), S("protocols.msdp.group.MSDP.authentication-key", "$9$x"))]),
    # 580: no auto-configuration, phone-home or auto-image-upgrade, and not the factory default (root password set).
    "JUEX-RT-000580": dict(M([['not _set(["system", "auto-configuration"])', 'not _set(["system", "phone-home"])',
                               'not _set(["chassis", "auto-image-upgrade"])', "not _ex_factory"]],
                             "system auto-configuration, system phone-home and chassis auto-image-upgrade must be absent and a root password set "
                             "(not the factory-default configuration that ZTP needs)",
                             [S("system.auto-configuration", N), S("system.phone-home", {"server": ["https://ztp.example.com"]}),
                              S("chassis.auto-image-upgrade", N), D("system.root-authentication")],
                             full=True, reads="system.auto-configuration, system.phone-home, chassis.auto-image-upgrade, system.root-authentication"),
                           na=[["_full", '_collected(["config"])', "input.declared.sdn_provisioned == true"]],
                           na_expect="declared.sdn_provisioned is true (DISA: not applicable to provisioning via an SDN orchestration system)",
                           na_cases=[decl(sdn_provisioned=True)]),
    # 590: control plane protection: lo0 filters police every permitted class (two or more policers), deny by default.
    "JUEX-RT-000590": M([["_ex_copp"]],
                        "every lo0 family's inbound filter must be deny by default and police every permitting term with a configured policer "
                        "(if-exceeding bandwidth-limit), using at least two policers",
                        [D(f"{PRE}.SSH.then.policer"), D("firewall.policer"), D(f"{LO}.inet.filter"),
                         PRE_ADD({"name": "ANY", "then": {"policer": "CRIT_POL", "accept": N}}),
                         Fx(lambda c: [t["then"].update({"policer": "CRIT_POL"}) for f in c["firewall"]["family"]["inet"]["filter"]
                                       if f["name"] == "EX_PROTECT_RE" for t in f["term"] if "accept" in t["then"]])],
                        reads="lo0 inbound filters, firewall policers"),
    # 600: gratuitous ARP disabled on every external interface (no-gratuitous-arp-request; gratuitous-arp-reply not enabled).
    "JUEX-RT-000600": DM([every_decl("external_interfaces", "_ex_garp_off(n)")],
                         "every declared external interface must have no-gratuitous-arp-request and no gratuitous-arp-reply",
                         [D(f"{EXTP}.no-gratuitous-arp-request"), seq(D(f"{EXTP}.no-gratuitous-arp-reply"), S(f"{EXTP}.gratuitous-arp-reply", N)),
                          decl(external_interfaces=["ge-7/7/7.0"])],
                         ["external_interfaces"], reads="interfaces.interface[] no-gratuitous-arp-request / -reply",
                         pass_cases=[D(f"{EXTP}.no-gratuitous-arp-reply")]),
    # 610: IP directed broadcast (targeted-broadcast) not enabled on any unit, IRB included.
    "JUEX-RT-000610": M([["_ex_no_tbcast"]], "no interface unit (irb included) may have family inet targeted-broadcast",
                        [S(f"{EXTIF}.inet.targeted-broadcast", N),
                         Fx(lambda c: c["interfaces"]["interface"].append({"name": "irb", "unit": [{"name": "10", "family": {"inet": {"targeted-broadcast": N}}}]}))],
                        full=True, reads="interfaces ... family inet targeted-broadcast"),
    # 620 / 630: external output filters discard ICMP unreachable / mask-reply before any term that may permit ICMP.
    "JUEX-RT-000620": _icmp_out(["unreachable", "3"], "BLOCK_UNREACH",
                                "every declared external interface's outbound inet filter must discard ICMP unreachable before any term that may permit ICMP"),
    "JUEX-RT-000630": _icmp_out(["mask-reply", "18"], "BLOCK_MASK_REPLY",
                                "every declared external interface's outbound inet filter must discard ICMP mask-reply before any term that may permit ICMP"),
    # 640: ICMP redirects off on every family of every external interface (system no-redirects, or per-unit no-redirects).
    "JUEX-RT-000640": DM([every_decl("external_interfaces", "_ex_noredir(n)")],
                         "every declared external interface must have no-redirects on each configured family (or system no-redirects; "
                         "inet6 also system no-redirects-ipv6)",
                         [D(f"{EXTIF}.inet.no-redirects"), D(f"{EXTIF}.inet6.no-redirects"), decl(external_interfaces=["ge-7/7/7.0"])],
                         ["external_interfaces"], reads="unit family inet/inet6 no-redirects, system no-redirects",
                         pass_cases=[seq(D(f"{EXTIF}.inet.no-redirects"), D(f"{EXTIF}.inet6.no-redirects"), S("system.no-redirects", N))]),
    # 650: prefix limit on every unicast family of every eBGP neighbor.
    "JUEX-RT-000650": ebgp("_rt_plim_ok(x)", "every eBGP neighbor must have prefix-limit (or accepted-prefix-limit) maximum on each unicast family it runs",
                           [D(f"{EXT}.family"), S(f"{EXT}.family.inet.unicast.prefix-limit.maximum", 0), S(f"{EXT}.family.inet6", {"unicast": N})],
                           reads="protocols.bgp family inet/inet6 unicast prefix-limit",
                           pass_cases=[S(f"{EXT}.family", {"inet": {"unicast": {"accepted-prefix-limit": {"maximum": "500"}}}})]),
}

PROBES = [
    ("JUEX-RT-000620", OUT_FIRST, "Open"),                                                        # "protocol 1" permit ahead of the drop
    ("JUEX-RT-000640", decl(external_interfaces=["ge-0/0/0.0", "ge-5/5/5.0"]), "Open"),         # declared, not configured
]
