"""Juniper Router RTR V3R2, part A: JUNI-RT-000010 .. 000190 (each written against its own check text)."""
from gen_juniper_lib import A, D, Fx, M, MA, S, seq
from juniper_rtr_common import DEL, BB, DM, decl, every_decl, every_decl_or_empty
from juniper_rtr_router_a_rego import HELPERS as _H

N = [None]
LO = "interfaces.interface.lo0.unit.0.family.inet.filter"
PRE = "firewall.family.inet.filter.PROTECT_RE.term"
EXT = "firewall.family.inet.filter.EXT_IN.term"
G_EXT = "protocols.bgp.group.EXT"

HELPERS = _H + r'''
# ── RTR part A ─────────────────────────────────────────────────────────────────────────────────
_rt_copp if {
	pols := {p |
		some t in _rt_lo_chain("inet")
		p := _str_in(_rt_then(t), ["policer"])
		some po in _entries(["firewall", "policer"])
		_name(po) == p
		_get(po, ["if-exceeding", "bandwidth-limit"])
	}
	count(pols) >= 2
}

_rt_copp if {
	ps := _at(["system", "ddos-protection", "protocols"])
	is_object(ps)
	count(_active_keys(ps)) > 0
}

# lo0 chain: a term dropping fragmented ICMP before any term that may permit ICMP
_rt_icmp_frag_drop if {
	ts := _rt_lo_chain("inet")
	some i, t in ts
	_on_in(_rt_from(t), ["is-fragment"])
	_rt_only_from(t, {"is-fragment", "protocol"})
	_rt_proto_may(t, "icmp")
	_rt_deny(t)
	_rt_before_permit(ts, i, "icmp")
}

# lo0 chain: ICMP mask-request silently discarded before any term that may permit ICMP
_rt_mask_drop if {
	ts := _rt_lo_chain("inet")
	some i, t in ts
	"icmp" in _rt_protos(t)
	some m in _rt_items(_rt_from(t), ["icmp-type"])
	m in {"mask-request", "17"}
	_rt_only_from(t, {"protocol", "icmp-type"})
	_rt_discard(t)
	_rt_before_permit(ts, i, "icmp")
}

_rt_garp_off(n) if {
	i := _rt_if(_rt_split(n)[0])
	not _on_in(i, ["gratuitous-arp-reply"])
}

# inbound filters on interface n drop silently: no reject term (reject returns ICMP unreachable)
_rt_silent(n) if {
	every t in _rt_chain(n, "inet", "input") {
		not _get(_rt_then(t), ["reject"])
	}
	every t in _rt_chain6_or_empty(n) {
		not _get(_rt_then(t), ["reject"])
	}
}

_rt_chain6_or_empty(n) := v if {
	v := _rt_chain(n, "inet6", "input")
} else := []

_rt_no_redirects(n) if _on_in(_rt_unit(n), ["family", "inet", "no-redirects"])

_rt_no_redirects(n) if {
	_rt_unit(n)
	_on(["system", "no-redirects"])
}

_rt_unused_off(n) if _on_in(_rt_if(_rt_split(n)[0]), ["disable"])

# a service stanza is absent, or the site declares the service is used
_rt_allowed_if(svc, _) if not _set(["system", "services", svc])

_rt_allowed_if(_, k) if input.declared[k] == true
'''

RULES = {
    # 010: filters allow/deny by address, port and protocol within the network (example: an inbound filter ending in
    # a deny on an internal interface); the organization-defined policy itself is attested.
    "JUNI-RT-000010": BB(MA(DM([every_decl("internal_interfaces", '_rt_default_deny(_rt_chain(n, "inet", "input"))')],
                                "every declared internal interface must have an inbound inet filter with match conditions ending in a deny",
                                [D("interfaces.interface.ge-0/1/0.unit.0.family.inet.filter"),
                                 S("firewall.family.inet.filter.INT_IN.term.DENY_ALL", {"name": "DENY_ALL", "then": {"accept": N}})],
                                ["internal_interfaces"], reads="internal interfaces' inet input filters, firewall filters"),
                             "flow_control_policy_enforced", "the filters implement the organization-defined information flow control policy")),
    # 020: neighbor authentication for every routing protocol in use (BGP neighbor/group/global, OSPF/OSPFv3 adjacency
    # interfaces, IS-IS levels 1 and 2, LDP sessions, RIP), global and per routing instance.
    "JUNI-RT-000020": M([["_rt_cp_auth"]],
                        "every routing protocol in use must authenticate: BGP neighbors, OSPF/OSPFv3 non-passive interfaces, IS-IS "
                        "levels (or level disabled), LDP sessions (at least one), RIP",
                        [D(f"{G_EXT}.authentication-key-chain"), D("protocols.ospf.area.0.0.0.0.interface.ge-0/1/0.0.ipsec-sa"),
                         D("protocols.ldp.session"), S("protocols.isis", {"interface": [{"name": "ge-0/1/0.0"}]}),
                         S("protocols.rip", {"group": [{"name": "R", "neighbor": [{"name": "ge-0/1/0.0"}]}]}),
                         D("routing-instances.instance.VRF_MGMT.protocols.ospf.area.0.0.0.0.interface.ge-0/3/0.0.ipsec-sa")],
                        full=True, reads="protocols.{bgp,ospf,ospf3,isis,ldp,rip}, routing-instances.instance[].protocols",
                        pass_cases=[seq(D(f"{G_EXT}.authentication-key-chain"), S(f"{G_EXT}.neighbor",
                                                                                     [{"name": "198.51.100.1", "authentication-key": "$9$x"}])),
                                    S("protocols.isis", {"level": [{"name": 1, "disable": N}, {"name": 2, "authentication-key-chain": "ISIS_KEY"}]})]),
    # 030: each key used for routing-protocol authentication has a lifetime of no more than 180 days: key chains'
    # consecutive start-times at most 180 days apart (machine); rollover of the newest key and any key outside a chain (attested).
    "JUNI-RT-000030": BB(MA(M([["_rt_key_lifetimes"]],
                              "every key chain's key start-times must parse and be at most 180 days apart",
                              [S("security.authentication-key-chains.key-chain.BGP_KEY.key.2.start-time", "2026-1-1.00:00:00 +0000"),
                               S("security.authentication-key-chains.key-chain.BGP_KEY.key.2.start-time", "soon"),
                               D("security.authentication-key-chains")],
                              reads="security.authentication-key-chains.key-chain[].key[].start-time",
                              pass_cases=[S("security.authentication-key-chains.key-chain.BGP_KEY.key.2.start-time", "2025-6-30.00:00:00 +0000")]),
                            "routing_keys_replaced_within_180_days",
                            "the newest key of each chain and every key outside a chain is replaced within 180 days")),
    # 040: the authentication key is encrypted (MD5/HMAC, never simple/clear text), for every protocol that authenticates.
    "JUNI-RT-000040": M([["_rt_cp_auth", "_rt_no_clear_auth"]],
                        "every routing protocol in use must authenticate with a hashed key: no OSPF simple-password, no IS-IS or RIP "
                        "authentication-type simple",
                        [seq(D("protocols.ospf.area.0.0.0.0.interface.ge-0/1/0.0.ipsec-sa"),
                             S("protocols.ospf.area.0.0.0.0.interface.ge-0/1/0.0.authentication", {"simple-password": "$9$x"})),
                         S("protocols.isis", {"level": [{"name": 1, "authentication-key": "$9$x", "authentication-type": "simple"},
                                                        {"name": 2, "authentication-key-chain": "ISIS_KEY"}]}),
                         S("protocols.rip", {"authentication-type": "simple", "authentication-key": "$9$x"}),
                         D("protocols.ospf.area.0.0.0.0.interface.ge-0/1/0.0.ipsec-sa")],
                        full=True, reads="protocols.{ospf,ospf3}.area[].interface[].authentication, isis.level[], rip",
                        pass_cases=[S("protocols.isis", {"level": [{"name": 1, "authentication-key-chain": "ISIS_KEY"},
                                                                   {"name": 2, "authentication-key": "$9$x", "authentication-type": "md5"}]}),
                                    S("protocols.rip", {"authentication-type": "md5", "authentication-key": "$9$x"})]),
    # 050: FIPS 140-2 MAC: BGP/LDP key chain + hmac-sha-1-96/aes-128-cmac-96; IS-IS key chains with hmac-sha keys;
    # OSPF/OSPFv3 IPsec SA (or key chain) with an hmac-sha algorithm; RIP cannot (DISA note), so RIP in use is a finding.
    "JUNI-RT-000050": M([["_rt_mac_fips"]],
                        "BGP and LDP must use a key chain with authentication-algorithm hmac-sha-1-96 or aes-128-cmac-96, IS-IS key "
                        "chains with hmac-sha keys, OSPF/OSPFv3 an IPsec SA (or key chain) with hmac-sha; RIP must not be used",
                        [S(f"{G_EXT}.authentication-algorithm", "md5"),
                         S("security.ipsec.security-association.OSPF_SA.manual.direction.bidirectional.authentication.algorithm", "hmac-md5-96"),
                         S("protocols.rip", {"authentication-type": "md5", "authentication-key": "$9$x"}),
                         D("protocols.ldp.session.192.0.2.252.authentication-algorithm"),
                         S("protocols.isis", {"level": [{"name": 1, "authentication-key-chain": "BGP_KEY"}, {"name": 2, "disable": N}]}),
                         D("security.authentication-key-chains.key-chain.BGP_KEY.key.1.secret")],
                        full=True, reads="protocols bgp/ldp authentication-*, isis.level[], ospf ipsec-sa, security.ipsec, key chains",
                        pass_cases=[S("protocols.isis", {"level": [{"name": 1, "authentication-key-chain": "ISIS_KEY"},
                                                                   {"name": 2, "authentication-key-chain": "ISIS_KEY"}]})]),
    # 060: interfaces not in use are disabled (declared unused interfaces; an unconfigured physical interface is enabled).
    "JUNI-RT-000060": DM([every_decl_or_empty("unused_interfaces", "_rt_unused_off(n)")],
                         "every declared unused interface must be configured with disable",
                         [D("interfaces.interface.ge-1/1/0.disable"), decl(unused_interfaces=["ge-9/9/9"]),
                          decl(unused_interfaces="ge-1/1/0")],
                         ["unused_interfaces"], reads="interfaces.interface[].disable",
                         pass_cases=[decl(unused_interfaces=[])]),
    # 070: finger, ftp, telnet never; web-management only where J-Web is used; dhcp-local-server only where DHCP
    # server is deployed; any other unnecessary service attested.
    "JUNI-RT-000070": MA(DM([['not _set(["system", "services", "finger"])', 'not _set(["system", "services", "ftp"])',
                              'not _set(["system", "services", "telnet"])',
                              '_rt_allowed_if("web-management", "jweb_used")', '_rt_allowed_if("dhcp-local-server", "dhcp_server_deployed")',
                              # the two declarations are evidence: only a boolean answers them, configured service or not
                              "is_boolean(input.declared.jweb_used)", "is_boolean(input.declared.dhcp_server_deployed)"]],
                            "finger, ftp and telnet must not be configured; web-management only with declared.jweb_used, dhcp-local-server only with declared.dhcp_server_deployed",
                            [S("system.services.telnet", N), S("system.services.ftp", N), S("system.services.finger", N),
                             S("system.services.web-management", {"https": {"interface": ["ge-0/0/0.0"]}}),
                             S("system.services.dhcp-local-server", {"group": [{"name": "G"}]})],
                            ["jweb_used", "dhcp_server_deployed"], full=True, reads="system.services",
                            pass_cases=[seq(S("system.services.web-management", {"https": {}}), decl(jweb_used=True)),
                                        S("system.services.telnet", {"@": {"inactive": True}})]),
                         "no_unnecessary_services", "no other service not required for operation is enabled"),
    # 120: CoPP: lo0 inbound filters police traffic classes (at least two configured policers with a bandwidth limit),
    # or the DDoS protection feature (DISA note) is configured.
    "JUNI-RT-000120": M([["_rt_copp"]],
                        "the lo0 inbound filter chain must police traffic classes with at least two configured policers (if-exceeding "
                        "bandwidth-limit), or system ddos-protection protocols must be configured",
                        [S(f"{LO}.input-list", ["PROTECT_RE"]), D("firewall.policer"), D(LO)],
                        reads="lo0 unit 0 inet filter, firewall filters and policers, system.ddos-protection",
                        pass_cases=[seq(S(f"{LO}.input-list", ["PROTECT_RE"]),
                                        S("system.ddos-protection", {"protocols": {"bgp": {"aggregate": {"bandwidth": 1000}}}}))]),
    # 130 (CAT I): receive-path filter on lo0: every permitting term matches specific traffic and the chain ends in a deny.
    "JUNI-RT-000130": M([['_rt_default_deny(_rt_lo_chain("inet"))']],
                        "lo0 unit 0 must have an inbound inet filter whose permitting terms all have match conditions and which ends "
                        "in an unconditional discard/reject term",
                        [D(LO), S(f"{PRE}.DENY_ALL", {"name": "DENY_ALL", "then": {"accept": N}}),
                         S(f"{LO}.input-list", ["PROTECT_RE", "MISSING_FILTER"]),
                         Fx(lambda c: c["firewall"]["family"]["inet"]["filter"][0]["term"].insert(0, {"name": "ANY", "then": {"accept": N}}))],
                        reads="lo0 unit 0 family inet filter input / input-list, firewall filters",
                        pass_cases=[S(LO, {"input": {"filter-name": "PROTECT_RE"}})]),
    # 140: the lo0 filter discards fragmented ICMP (is-fragment, ICMP) before any term that may permit ICMP.
    "JUNI-RT-000140": M([["_rt_icmp_frag_drop"]],
                        "the lo0 inbound filter must discard/reject is-fragment ICMP before any term that may permit ICMP",
                        [DEL(PRE, "BLOCK_ICMP_FRAG"), S(f"{PRE}.BLOCK_ICMP_FRAG.then", {"accept": N}),
                         Fx(lambda c: c["firewall"]["family"]["inet"]["filter"][0]["term"].insert(0, {"name": "EARLY_ICMP", "from": {"protocol": ["icmp"]}, "then": {"accept": N}}))],
                        reads="lo0 inbound filter terms"),
    # 150: gratuitous-arp-reply is not set on any external interface.
    "JUNI-RT-000150": DM([every_decl("external_interfaces", "_rt_garp_off(n)")],
                         "no declared external interface may have gratuitous-arp-reply",
                         [S("interfaces.interface.ge-0/0/0.gratuitous-arp-reply", N), decl(external_interfaces=["ge-7/7/7.0"])],
                         ["external_interfaces"], full=True, reads="interfaces.interface[].gratuitous-arp-reply"),
    # 170: packets not permitted are silently dropped (discard, never reject) by the external inbound filters.
    "JUNI-RT-000170": DM([every_decl("external_interfaces", "_rt_silent(n)")],
                         "every declared external interface must have inbound filters that drop with discard, never reject",
                         [S(f"{EXT}.DENY_ALL.then", {"syslog": N, "reject": N}), D("interfaces.interface.ge-0/0/0.unit.0.family.inet.filter"),
                          S("firewall.family.inet6.filter.EXT_IN6.term.DENY_ALL.then", {"reject": N})],
                         ["external_interfaces"], reads="external interfaces' inbound inet/inet6 filters"),
    # 180: the lo0 filter silently discards ICMP mask-request before any term that may permit ICMP.
    "JUNI-RT-000180": M([["_rt_mask_drop"]],
                        "the lo0 inbound filter must discard (silently) ICMP mask-request before any term that may permit ICMP",
                        [DEL(PRE, "DENY_MASK_REQUEST"), S(f"{PRE}.DENY_MASK_REQUEST.then", {"reject": N})],
                        reads="lo0 inbound filter terms"),
    # 190: no ICMP redirects out of any external interface: family inet no-redirects (or system no-redirects).
    "JUNI-RT-000190": DM([every_decl("external_interfaces", "_rt_no_redirects(n)")],
                         "every declared external interface must have family inet no-redirects (or system no-redirects)",
                         [D("interfaces.interface.ge-0/0/0.unit.0.family.inet.no-redirects"), decl(external_interfaces=["ge-7/7/7.0"])],
                         ["external_interfaces"], reads="interfaces ... family inet no-redirects, system.no-redirects",
                         pass_cases=[seq(D("interfaces.interface.ge-0/0/0.unit.0.family.inet.no-redirects"), S("system.no-redirects", N))]),
}

PROBES = [
    # a ddos-protection protocol that is deactivated or has no value protects nothing
    ("JUNI-RT-000120", seq(S(f"{LO}.input-list", ["PROTECT_RE"]), S("system.ddos-protection", {"protocols": {"bgp": {"@": {"inactive": True}, "aggregate": {"bandwidth": 1000}}}})), "Open"),
    ("JUNI-RT-000120", seq(S(f"{LO}.input-list", ["PROTECT_RE"]), S("system.ddos-protection", {"protocols": {"bgp": {"aggregate": {"bandwidth": 1000}}, "@bgp": {"inactive": True}}})), "Open"),
    ("JUNI-RT-000120", seq(S(f"{LO}.input-list", ["PROTECT_RE"]), S("system.ddos-protection", {"protocols": {"bgp": None}})), "Open"),
    ("JUNI-RT-000120", seq(S(f"{LO}.input-list", ["PROTECT_RE"]), S("system.ddos-protection", {"protocols": {"bgp": False}})), "Open"),
    ("JUNI-RT-000120", seq(S(f"{LO}.input-list", ["PROTECT_RE"]), S("system.ddos-protection", {"protocols": {"@": {"comment": "/* none */"}}})), "Open"),
    # the J-Web / DHCP server declarations are evidence: text or null is Open even with the service unconfigured
    ("JUNI-RT-000070", decl(jweb_used="true"), "Open"),
    ("JUNI-RT-000070", decl(dhcp_server_deployed=None), "Open"),
    ("JUNI-RT-000030", S("security.authentication-key-chains.key-chain.BGP_KEY.key.2.start-time", "2025-6-30.00:00:01 +0000"), "Open"),
    ("JUNI-RT-000020", S("protocols.isis", {"level": [{"name": 2, "authentication-key-chain": "ISIS_KEY"}]}), "Open"),
]
