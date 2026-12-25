"""Juniper Router RTR V3R2, part D: JUNI-RT-000390 .. 000450 (OOBM gateway, management plane, in-band NOC)."""
from gen_juniper_lib import D, Fx, M, MA, S, seq
from juniper_rtr_common import BB, DEL, DM, att, decl, every_decl, role_scope

N = [None]
OOBM_IF = "interfaces.interface.ge-0/3/0.unit.0.family.inet"
PRE = "firewall.family.inet.filter.PROTECT_RE.term"

HELPERS = r'''
# ── RTR part D ─────────────────────────────────────────────────────────────────────────────────
# a tunnel-mode IPsec SA that a firewall filter term sends management traffic (TACACS+/SNMP/NetFlow/syslog) into
_rt_tunnel_sa(nm) if {
	some sa in _entries(["security", "ipsec", "security-association"])
	_name(sa) == nm
	_str_in(sa, ["mode"]) == "tunnel"
}

_rt_mgmt_ports := {"22", "49", "65", "161", "162", "123", "514", "830", "1812", "1813", "2055", "9995", "9996"}

_rt_ipsec_mgmt if {
	some t in _rt_every_term
	_rt_tunnel_sa(_str_in(_rt_then(t), ["ipsec-sa"]))
	some p in _rt_term_ports(t)
	p in _rt_mgmt_ports
}

# the routing instance that holds interface n
_rt_ri_of(n) := ri if {
	some ri in _rt_ri
	some e in _entries_in(ri, ["interface"])
	_rt_norm(_name(e)) == _rt_norm(n)
}

_rt_igps := ["ospf", "ospf3", "isis", "rip"]

_rt_global_igp_if(n) if {
	some k in ["ospf", "ospf3"]
	some a in _entries(["protocols", k, "area"])
	some e in _entries_in(a, ["interface"])
	_rt_norm(_name(e)) == _rt_norm(n)
}

_rt_global_igp_if(n) if {
	some k in ["isis", "rip"]
	some e in _entries(["protocols", k, "interface"])
	_rt_norm(_name(e)) == _rt_norm(n)
}

# OOBM interface n is in a vrf/virtual-router instance running its own IGP, and not in the global IGP
_rt_oobm_separate(n) if {
	ri := _rt_ri_of(n)
	_str_in(ri, ["instance-type"]) in {"vrf", "virtual-router"}
	some k in _rt_igps
	_get(ri, ["protocols", k])
	not _rt_global_igp_if(n)
}

_rt_oobm_ris := {_name(_rt_ri_of(n)) | some n in _rt_decl_list("oobm_interfaces")}

# no rib-group, instance-import or instance-export joins an OOBM instance's tables with another table
_rt_rib_groups := array.concat(_entries(["routing-options", "rib-groups"]), [g | some ri in _rt_ri; some g in _entries_in(ri, ["routing-options", "rib-groups"])])

_rt_leaks if {
	some g in _rt_rib_groups
	tabs := _rt_items(g, ["import-rib"])
	some r in _rt_oobm_ris
	some t1 in tabs
	startswith(t1, concat("", [r, "."]))
	some t2 in tabs
	not startswith(t2, concat("", [r, "."]))
}

_rt_leaks if {
	some ri in _rt_ri
	_name(ri) in _rt_oobm_ris
	some k in ["instance-import", "instance-export", "auto-export"]
	_get(ri, ["routing-options", k])
}

_rt_no_leak if {
	count(_rt_oobm_ris) == count(_rt_decl_list("oobm_interfaces"))
	not _rt_leaks
}

# lo0 admits only the OOBM network / NOC: a deny of 0.0.0.0/0 except listed sources before any permit, or every
# permitting term names its sources and the chain ends in a deny
_rt_lo_src_restricted if {
	ts := _rt_lo_chain("inet")
	some i, t in ts
	_rt_deny(t)
	"0.0.0.0/0" in _rt_addrs(t, "source-address")
	count(_rt_excepts(t, "source-address")) > 0
	count(_rt_items(_rt_from(t), ["protocol"])) == 0
	_rt_before_permit(ts, i, "any")
}

_rt_lo_src_restricted if {
	ts := _rt_lo_chain("inet")
	_rt_ends_deny(ts)
	every t in ts {
		_rt_names_src(t)
	}
}

# a management-interface filter: ends in a deny and permits only ICMP or management ports
_rt_mgmt_only(ts) if {
	_rt_ends_deny(ts)
	every t in ts {
		_rt_mgmt_term(t)
	}
}

_rt_mgmt_term(t) if _rt_deny(t)

_rt_mgmt_term(t) if {
	_rt_protos(t) == {"icmp"}
	count(_rt_term_ports(t)) == 0
}

_rt_mgmt_term(t) if {
	ps := _rt_term_ports(t)
	count(ps) > 0
	count(ps - _rt_mgmt_ports) == 0
}

_rt_oobm_filtered(n) if {
	_rt_mgmt_only(_rt_chain(n, "inet", "input"))
	_rt_mgmt_only(_rt_chain(n, "inet", "output"))
}

_rt_true_oobm if {
	input.declared.true_oobm == true
	count(_rt_decl_list("oobm_interfaces")) > 0
	every n in _rt_decl_list("oobm_interfaces") {
		regex.match(`^(fxp0|em0|me0|em1)(\.|$)`, n)
	}
}
'''

NOT_ROLE = lambda r: decl(router_roles=[x for x in ["perimeter", "pe", "oobm_gateway", "noc_inband", "multicast_edge"] if x != r])
NEW_SA_FREE = Fx(lambda c: c["security"]["ipsec"]["security-association"][1].update({"mode": "transport"}))

RULES = {
    "JUNI-RT-000390": BB(DM(role_scope("oobm_gateway", [['input.declared.oobm_transport == "ipsec"', "_rt_ipsec_mgmt"],
                                                        ['input.declared.oobm_transport in {"dedicated_circuit", "mpls_vpn"}',
                                                         "input.attest.oobm_transport_dedicated_or_mpls_vpn == true"]]),
                            "an OOBM gateway must carry management traffic to the NOC over a declared dedicated circuit or MPLS/VPN "
                            "(attested), or IPsec: a filter term sending management ports into a tunnel-mode security association",
                            [NEW_SA_FREE, DEL("firewall.family.inet.filter", "MGMT_TRAFFIC"), decl(oobm_transport="internet"),
                             decl(oobm_transport="mpls_vpn")],
                            ["router_roles", "oobm_transport"], reads="security.ipsec.security-association[], firewall filter terms then ipsec-sa",
                            pass_cases=[NOT_ROLE("oobm_gateway"), seq(decl(oobm_transport="dedicated_circuit"), att(oobm_transport_dedicated_or_mpls_vpn=True))])),
    "JUNI-RT-000400": BB(MA(DM(role_scope("oobm_gateway", [every_decl("oobm_interfaces", '_rt_default_deny(_rt_chain(n, "inet", "output"))')]),
                               "every declared OOBM interface of an OOBM gateway must have an outbound filter of specific permits ending in a deny",
                               [D(f"{OOBM_IF}.filter.output"), S("firewall.family.inet.filter.OOBM_OUT.term.DENY_OTHER.then", {"accept": N})],
                               ["router_roles", "oobm_interfaces"], reads="OOBM interfaces' outbound filters",
                               pass_cases=[seq(NOT_ROLE("oobm_gateway"), D(f"{OOBM_IF}.filter.output"))]),
                            "oobm_forwards_only_management", "the OOBM outbound filter (or IPsec tunnel filter) permits only authorized management traffic")),
    "JUNI-RT-000410": BB(DM(role_scope("oobm_gateway", [every_decl("oobm_interfaces", "_rt_oobm_separate(n)")]),
                            "every declared OOBM interface must be in a vrf/virtual-router instance running its own IGP and absent from the global IGP",
                            [Fx(lambda c: c["routing-instances"]["instance"][2].pop("protocols")),
                             Fx(lambda c: c["routing-instances"]["instance"][2].update({"interface": [{"name": "ge-0/9/0.0"}]})),
                             Fx(lambda c: c["protocols"]["ospf"]["area"][0]["interface"].append({"name": "ge-0/3/0.0"}))],
                            ["router_roles", "oobm_interfaces"], reads="routing-instances.instance[], protocols IGP interfaces")),
    "JUNI-RT-000420": BB(DM(role_scope("oobm_gateway", [["_rt_no_leak"]]),
                            "no rib-group may import an OOBM instance's table together with another table, and the OOBM instance "
                            "must have no instance-import/instance-export/auto-export",
                            [S("routing-options.rib-groups", [{"name": "INET0_GROUP", "import-rib": ["VRF_MGMT.inet.0", "inet.0"]}]),
                             S("routing-instances.instance.VRF_MGMT.routing-options", {"instance-import": ["LEAK"]}),
                             Fx(lambda c: c["routing-instances"]["instance"][2].update({"interface": [{"name": "ge-0/9/0.0"}]}))],
                            ["router_roles", "oobm_interfaces"], full=True, reads="routing-options.rib-groups, routing-instances")),
    "JUNI-RT-000430": BB(MA(DM(role_scope("oobm_gateway", [["_rt_lo_src_restricted"]]),
                               "the lo0 inbound filter must deny 0.0.0.0/0 except the allowed sources (any protocol) before any permit, "
                               "or name sources in every permitting term and end in a deny",
                               [DEL(PRE, "NOT_OOBM"), S(f"{PRE}.NOT_OOBM.from.source-address", [{"name": "0.0.0.0/0"}])],
                               ["router_roles"], reads="lo0 inbound filter"),
                            "lo0_sources_oobm_or_noc", "the sources the lo0 filter admits are the OOBM network and the NOC")),
    "JUNI-RT-000440": dict(DM([every_decl("oobm_interfaces", "_rt_oobm_filtered(n)")],
                              "every declared management interface must have inbound and outbound filters permitting only ICMP or management "
                              "ports and ending in a deny",
                              [D(f"{OOBM_IF}.filter.input"), D(f"{OOBM_IF}.filter.output"),
                               S("firewall.family.inet.filter.OOBM_IN.term.ALLOW_SSH.from.port", ["http"]), decl(oobm_interfaces=[])],
                              ["oobm_interfaces"], reads="management interfaces' inbound/outbound filters"),
                           na=[["_rt_true_oobm"]],
                           na_expect="declared.true_oobm is true and every management interface is a dedicated management port (fxp0/em0/me0)",
                           na_cases=[decl(true_oobm=True, oobm_interfaces=["fxp0.0"])]),
    "JUNI-RT-000450": BB(MA(DM(role_scope("noc_inband", [["_rt_ipsec_mgmt"]]),
                               "a router providing in-band NOC connectivity must send management traffic into a tunnel-mode IPsec SA by filter",
                               [NEW_SA_FREE, DEL("firewall.family.inet.filter", "MGMT_TRAFFIC")], ["router_roles"],
                               reads="security.ipsec, firewall filter terms then ipsec-sa"),
                            "all_inband_mgmt_via_ipsec", "all management traffic between the managed and management networks uses the tunnel")),
}

PROBES = [
    ("JUNI-RT-000440", decl(true_oobm=True), "Not_a_Finding"),                              # ge-0/3/0 is not a dedicated management port
    ("JUNI-RT-000390", decl(router_roles="oobm_gateway"), "Open"),                  # wrong type
    # a role that cannot be read is not a role the router does not hold
    ("JUNI-RT-000390", decl(router_roles=["perimeter", "pe", "p", None, "noc_inband", "multicast_edge"]), "Open"),
    ("JUNI-RT-000390", decl(router_roles=["perimeter", "pe", "p", "", "noc_inband", "multicast_edge"]), "Open"),
    ("JUNI-RT-000390", decl(router_roles=["perimeter", "pe", "p", "oobm-gateway", "noc_inband", "multicast_edge"]), "Open"),
]
