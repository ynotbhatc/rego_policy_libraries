"""Juniper EX Series Switches Layer 2 Switch STIG V2R5 logic table for gen_juniper.py.

Most L2S checks depend on the site's topology, which the configuration does not reveal. Those facts are
declared (input.declared.<key>) and a rule that needs one is Open with "evidence missing" until it is given:
  user_facing_interfaces       : physical names of host-/user-facing or untrusted access interfaces (LAN outlets,
                                 devices outside telecom rooms, wiring closets, equipment rooms)
  user_vlans                   : names of user-facing or untrusted VLANs with active access interfaces
  active_session_monitoring_required (bool)    stp_required (bool)
  access_switch_stp_ports      : interfaces connecting to access-layer switches (Root Protection)
  non_designated_stp_ports     : non-designated STP ports (Loop Protection)
  fiber_interswitch_interfaces : interfaces with fiber interconnections to neighbors ([] if none)
  l2_control_vlans             : VLAN names used for L2 control traffic
  unused_vlan                  : the VLAN name designated for disabled access interfaces
  trunks_requiring_default_vlan: trunk interfaces that must carry the default VLAN ([] if none)
Interface ranges (interfaces.interface-range[]) count as interfaces; a declared interface may be a range member
(member[] names; collectors expand member-range into member names).
"""
import copy
from gen_juniper_lib import cos_display_json, A, C, D, FULL, Fx, M, MA, NA_FEATURE, S, seq, spec

L2_HELPERS = r'''
# ── layer 2 ────────────────────────────────────────────────────────────────────────────────────
_l2_ifaces := array.concat(_ifaces, _entries(["interfaces", "interface-range"]))

_decl_list(k) := v if {
	v := input.declared[k]
	is_array(v)
}

# physical name of an interface or a dot1x/unit reference ("ge-0/0/1.0" -> "ge-0/0/1")
_phys(n) := split(sprintf("%v", [n]), ".")[0]

# configuration objects that configure physical interface n (the interface, or a range listing it)
_if_objs(n) := [i |
	some i in _l2_ifaces
	_if_covers(i, n)
]

_if_covers(i, n) if _name(i) == n

_if_covers(i, n) if {
	some m in _entries_in(i, ["member"])
	_name(m) == n
}

_esw(u) := e if {
	e := _get(u, ["family", "ethernet-switching"])
	is_object(e)
}

_mode(e) := m if {
	m := _str_in(e, ["interface-mode"])
} else := m if {
	m := _str_in(e, ["port-mode"])
} else := "access"

_members(e) := [sprintf("%v", [x]) | some x in _member_list(e)]

_member_list(e) := v if {
	v := _get(e, ["vlan", "members"])
	is_array(v)
} else := [v] if {
	v := _get(e, ["vlan", "members"])
	not is_array(v)
} else := []

_vlans := _entries(["vlans", "vlan"])

# names and ids a member reference can mean
_vlan_id(v) := sprintf("%v", [_get(v, ["vlan-id"])])

_member_is(mem, vname) if mem == vname

_member_is(mem, vname) if {
	some v in _vlans
	_name(v) == vname
	mem == _vlan_id(v)
}

# every ethernet-switching unit: [obj, unit, esw]
_esw_units := [[i, u, e] | some i in _l2_ifaces; some u in _units(i); e := _esw(u)]

_access_units := [x | some x in _esw_units; _mode(x[2]) == "access"]

_trunk_units := [x | some x in _esw_units; _mode(x[2]) == "trunk"]

_stp_protos := ["rstp", "mstp", "vstp"]

# interface n carries flag path p under an STP protocol (rstp/mstp/vstp interface entry)
_stp_if_has(n, p) if {
	some proto in _stp_protos
	some ie in _entries(["protocols", proto, "interface"])
	_phys(_name(ie)) == n
	_get(ie, p)
}

_stp_if_has(n, p) if {
	some ve in _entries(["protocols", "vstp", "vlan"])
	some ie in _entries_in(ve, ["interface"])
	_phys(_name(ie)) == n
	_get(ie, p)
}

# 802.1X / MAC RADIUS / static MAC bypass on interface n
_dot1x_if(n) if {
	some ie in _entries(["protocols", "dot1x", "authenticator", "interface"])
	_phys(_name(ie)) == n
}

_dot1x_static_if(n) if {
	some se in _entries(["protocols", "dot1x", "authenticator", "static"])
	_phys(_str_in(se, ["interface"])) == n
}

_radius_for_dot1x if count(_entries(["access", "radius-server"])) > 0

_radius_for_dot1x if {
	pn := _str(["protocols", "dot1x", "authenticator", "authentication-profile-name"])
	some p in _entries(["access", "profile"])
	_name(p) == pn
	count(array.concat(_entries_in(p, ["radius-server"]), _strs_or_empty(p, ["radius", "authentication-server"]))) > 0
}

_endpoint_auth(n) if {
	_dot1x_if(n)
	_radius_for_dot1x
}

_endpoint_auth(n) if _dot1x_static_if(n)

_vlan_named(n) := v if {
	some v in _vlans
	_name(v) == n
}

_dhcp_sec(n, leaf) if _get(_vlan_named(n), array.concat(["forwarding-options", "dhcp-security"], leaf))

# storm control: every ethernet-switching unit of interface n names a profile that exists (all, broadcast not
# excluded) or the implicit "default" profile
_storm_ok(n) if {
	units := [e | some i in _if_objs(n); some u in _units(i); e := _esw(u)]
	count(units) > 0
	every e in units {
		_storm_profile_ok(_storm_profile(e))
	}
}

# storm-control <profile> is {"profile-name": ...} in display json, the name itself in the simplified form
_storm_profile(e) := p if {
	p := _str_in(e, ["storm-control", "profile-name"])
} else := _str_in(e, ["storm-control"])

_storm_profile_ok(p) if p == "default"

_storm_profile_ok(p) if {
	some sp in _entries(["forwarding-options", "storm-control-profiles"])
	_name(sp) == p
	a := _get(sp, ["all"])
	not _get(a, ["no-broadcast"])
	_bw_set(a)
}

_bw_set(a) if _n_in(a, ["bandwidth-percentage"]) > 0

_bw_set(a) if _n_in(a, ["bandwidth-level"]) > 0

_snoop_covers(proto, vname) if {
	some v in _entries(["protocols", proto, "vlan"])
	_name(v) in {"all", vname}
}

_oam_or_lag(n) if {
	some ie in _entries(["protocols", "oam", "ethernet", "link-fault-management", "interface"])
	_name(ie) == n
}

_oam_or_lag(n) if {
	some i in _if_objs(n)
	some opts in ["ether-options", "gigether-options"] # the statement 802.3ad is ieee-802.3ad in display json
	some lag in ["ieee-802.3ad", "802.3ad"]
	startswith(_str_in(i, [opts, lag, "bundle"]), "ae")
}

_oam_or_lag(n) if {
	some i in _if_objs(n)
	startswith(_str_in(i, ["ether-options", "802.3ad"]), "ae")
}

_native_ids := {sprintf("%v", [_get(i, ["native-vlan-id"])]) | some i in _l2_ifaces; _get(i, ["native-vlan-id"])}

_vlan_has_id(vname, id) if {
	some v in _vlans
	_name(v) == vname
	_vlan_id(v) == id
}

_unit_in_vlan_id(e, id) if {
	some m in _members(e)
	m == id
}

_unit_in_vlan_id(e, id) if {
	some m in _members(e)
	_vlan_has_id(m, id)
}

_default_vlan_member(e) if {
	some m in _members(e)
	m in {"default", "1", "all"}
}

_default_vlan_member(e) if {
	some m in _members(e)
	_vlan_has_id(m, "1")
}

_iface_disabled(i) if _on_in(i, ["disable"])

_analyzer_ok if {
	some a in _entries(["forwarding-options", "analyzer"])
	_get(a, ["input", "ingress", "interface"])
	_get(a, ["input", "egress", "interface"])
	_analyzer_out(a)
}

_analyzer_out(a) if _get(a, ["output", "interface"])

_analyzer_out(a) if _get(a, ["output", "vlan"])
'''


def decl(**kv):
    return lambda g: {**g, "declared": {**g.get("declared", {}), **kv}}


def DM(alts, expect, bads, decls, **kw):
    """machine rule over config plus declared site facts (each declared key is required evidence)"""
    return M(alts, expect, bads, extra_ev=[("declared", k) for k in decls], **kw)


def _unit(c, name):
    return [i for i in c["interfaces"]["interface"] if i["name"] == name][0]["unit"][0]["family"]["ethernet-switching"]


def l2s_base():
    return {"config": {
        "system": {"services": {"ssh": {"protocol-version": ["v2"]}}},
        "access": {"radius-server": [{"name": "192.0.2.21", "secret": "$9$placeholder"}],
                   "profile": [{"name": "dot1x_radius", "authentication-order": ["radius"],
                                "radius": {"authentication-server": ["192.0.2.21"]}}]},
        "vlans": {"vlan": [{"name": "default", "vlan-id": 1},
                           {"name": "users", "vlan-id": 10, "forwarding-options": {"dhcp-security": {
                               "ip-source-guard": [None], "arp-inspection": [None]}}},
                           {"name": "servers", "vlan-id": 20},
                           {"name": "native99", "vlan-id": 99},
                           {"name": "vlan_disabled", "vlan-id": 999},
                           {"name": "mgmt", "vlan-id": 50, "l3-interface": "irb.50"}]},
        "interfaces": {"interface": [
            {"name": "ge-0/0/0", "unit": [{"name": 0, "family": {"ethernet-switching": {
                "interface-mode": "access", "vlan": {"members": ["users"]}, "storm-control": {"profile-name": "sc-level"}}}}]},
            {"name": "ge-0/0/1", "unit": [{"name": 0, "family": {"ethernet-switching": {
                "vlan": {"members": ["users"]}, "storm-control": "sc-level"}}}]},
            {"name": "ge-0/0/5", "disable": [None], "unit": [{"name": 0, "family": {"ethernet-switching": {
                "interface-mode": "access", "vlan": {"members": ["vlan_disabled"]}}}}]},
            {"name": "xe-0/1/0", "ether-options": {"ieee-802.3ad": {"bundle": "ae0"}}},
            {"name": "ae0", "native-vlan-id": 99, "aggregated-ether-options": {"lacp": {"active": [None]}},
             "unit": [{"name": 0, "family": {"ethernet-switching": {
                 "interface-mode": "trunk", "vlan": {"members": ["users", "servers", "mgmt"]}}}}]},
            {"name": "irb", "unit": [{"name": 50, "family": {"inet": {"address": [{"name": "192.0.2.5/24"}]}}}]}]},
        "forwarding-options": {
            "storm-control-profiles": [{"name": "sc-level", "all": {"bandwidth-level": 5000}, "action-shutdown": [None]}],
            "analyzer": [{"name": "session-mon", "input": {"ingress": {"interface": [{"name": "ge-0/0/0.0"}]},
                                                             "egress": {"interface": [{"name": "ge-0/0/0.0"}]}},
                          "output": {"interface": [{"name": "ge-0/0/9.0"}]}}]},
        "protocols": {
            "dot1x": {"authenticator": {"authentication-profile-name": "dot1x_radius", "interface": [
                {"name": "ge-0/0/0.0", "supplicant": "single-secure"},
                {"name": "ge-0/0/1.0", "mac-radius": {"restrict": [None]}}]}},
            "mstp": {"bpdu-block-on-edge": [None], "interface": [
                {"name": "ge-0/0/0", "edge": [None]}, {"name": "ge-0/0/1", "edge": [None]},
                {"name": "ge-0/0/20", "no-root-port": [None]},
                {"name": "ae0", "bpdu-timeout-action": {"block": [None]}}]},
            "igmp-snooping": {"vlan": [{"name": "all"}]},
            "oam": {"ethernet": {"link-fault-management": {"interface": [{"name": "xe-0/1/1"}]}}}},
        "class-of-service": {
            "classifiers": {"dscp": [{"name": "prio", "import": "default"}]},
            "schedulers": [{"name": "ef-scheduler", "priority": "strict-high"}],
            "scheduler-maps": [{"name": "prio-map", "forwarding-class": [{"name": "expedited-forwarding", "scheduler": "ef-scheduler"}]}],
            "interfaces": [{"name": "ae0", "scheduler-map": "prio-map"}]},
    }, "collection_status": {"config": "ok"},
        "declared": {"user_facing_interfaces": ["ge-0/0/0", "ge-0/0/1"], "user_vlans": ["users"],
                     "active_session_monitoring_required": True, "stp_required": True,
                     "access_switch_stp_ports": ["ge-0/0/20"], "non_designated_stp_ports": ["ae0"],
                     "fiber_interswitch_interfaces": ["xe-0/1/0", "xe-0/1/1"], "l2_control_vlans": ["servers"],
                     "unused_vlan": "vlan_disabled", "trunks_requiring_default_vlan": []}}


UF = "_decl_list(\"user_facing_interfaces\")"


def l2s_rules():
    every_uf = lambda cond: [f"every n in {UF} {{\n\t\t{cond}\n\t}}"]
    nonsecure = ["finger", "ftp", "rlogin", "telnet", "xnm-clear-text", "tftp", "tftp-server"]
    r = {
        "JUEX-L2-000010": MA(M([[f'not _set(["system", "services", "{s}"])' for s in nonsecure] +
                                ['not _set(["system", "services", "rest", "http"])',
                                 'not _set(["system", "services", "web-management"])']],
                               "finger, ftp, rlogin, telnet, xnm-clear-text, tftp, rest http and web-management (J-Web) "
                               "must not be enabled (an inactive stanza is not enabled)",
                               [S("system.services.ftp", [None]), S("system.services.rest", {"http": [None]}),
                                S("system.services.web-management", {"https": [None]})], full=True,
                               reads="system.services.*", pass_cases=[S("system.services.ftp", {"@": {"inactive": True}})]),
                             "unnecessary_services_disabled", "no other unnecessary service is enabled"),
        "JUEX-L2-000020": DM([every_uf("_endpoint_auth(n)")],
                             "every declared user-facing interface must have 802.1X or MAC RADIUS (with a RADIUS server) or a static MAC bypass entry",
                             [Fx(lambda c: c["protocols"]["dot1x"]["authenticator"]["interface"].pop(1)),
                              D("access")], ["user_facing_interfaces"],
                             reads="protocols.dot1x.authenticator, access.radius-server / profile"),
        "JUEX-L2-000030": M([['not _set(["protocols", "mvrp"])']],
                            "MVRP (the only dynamic VLAN registration protocol on Junos; it has no message authentication) must not be configured",
                            [S("protocols.mvrp", {"interface": [{"name": "ae0"}]})], full=True, reads="protocols.mvrp"),
        "JUEX-L2-000040": MA(M([['count(_entries(["class-of-service", "schedulers"])) > 0',
                                 'count(_entries(["class-of-service", "scheduler-maps"])) > 0',
                                 'some ci in _cos_interfaces', '_str_in(ci, ["scheduler-map"])']],
                               "class-of-service schedulers and scheduler-maps must be configured and a scheduler-map applied to an interface",
                               [D("class-of-service"), D("class-of-service.interfaces")], reads="class-of-service"),
                             "qos_policy_meets_mission_priorities",
                             "the CoS queues and rates enforce the traffic priorities specified by the Combatant Commanders/Services/Agencies"),
        "JUEX-L2-000050": DM([["input.declared.active_session_monitoring_required == false"],
                              ["input.declared.active_session_monitoring_required == true", "_analyzer_ok"]],
                             "with active monitoring required, a forwarding-options analyzer must take ingress and egress input and an output",
                             [D("forwarding-options.analyzer"), D("forwarding-options.analyzer.session-mon.input.egress")],
                             ["active_session_monitoring_required"], reads="forwarding-options.analyzer[]",
                             pass_cases=[seq(decl(active_session_monitoring_required=False), D("forwarding-options.analyzer"))]),
        "JUEX-L2-000060": DM([["input.declared.active_session_monitoring_required == false"],
                              ["input.declared.active_session_monitoring_required == true", "_analyzer_ok"]],
                             "with active monitoring required, an analyzer must mirror ingress and egress to an output interface or remote VLAN",
                             [D("forwarding-options.analyzer"), D("forwarding-options.analyzer.session-mon.output")],
                             ["active_session_monitoring_required"], reads="forwarding-options.analyzer[]",
                             pass_cases=[S("forwarding-options.analyzer.session-mon.output", {"vlan": [{"name": "remote-span"}]})]),
        "JUEX-L2-000070": DM([every_uf("_endpoint_auth(n)")],
                             "every declared user-facing interface must have 802.1X or MAC RADIUS (with a RADIUS server) or a static MAC bypass entry",
                             [Fx(lambda c: c["protocols"]["dot1x"]["authenticator"]["interface"].pop(0)),
                              D("access")], ["user_facing_interfaces"],
                             reads="protocols.dot1x.authenticator, access.radius-server / profile",
                             pass_cases=[seq(Fx(lambda c: c["protocols"]["dot1x"]["authenticator"].update({"static": [
                                 {"name": "00:00:5e:00:53:01/48", "interface": "ge-0/0/1.0"}]})),
                                 Fx(lambda c: c["protocols"]["dot1x"]["authenticator"]["interface"].pop(1)))]),
        "JUEX-L2-000080": DM([['every n in _decl_list("access_switch_stp_ports") {\n\t\t_stp_if_has(n, ["no-root-port"])\n\t}']],
                             "every declared interface to an access-layer switch must have no-root-port (Root Protection)",
                             [D("protocols.mstp.interface.ge-0/0/20.no-root-port")], ["access_switch_stp_ports"],
                             reads="protocols.rstp/mstp/vstp interface[].no-root-port"),
        "JUEX-L2-000090": DM([['some proto in _stp_protos', '_on(["protocols", proto, "bpdu-block-on-edge"])',
                               every_uf('_stp_if_has(n, ["edge"])')[0]]],
                             "bpdu-block-on-edge must be set and every declared user-facing interface configured edge",
                             [D("protocols.mstp.bpdu-block-on-edge"), D("protocols.mstp.interface.ge-0/0/1.edge")],
                             ["user_facing_interfaces"], reads="protocols.rstp/mstp/vstp bpdu-block-on-edge, interface[].edge"),
        "JUEX-L2-000100": DM([['every n in _decl_list("non_designated_stp_ports") {\n\t\t_stp_if_has(n, ["bpdu-timeout-action", "block"])\n\t}']],
                             "every declared non-designated STP port must have bpdu-timeout-action block (Loop Protection)",
                             [D("protocols.mstp.interface.ae0.bpdu-timeout-action")], ["non_designated_stp_ports"],
                             reads="protocols.rstp/mstp/vstp interface[].bpdu-timeout-action.block"),
        "JUEX-L2-000120": dict(DM([['count(_decl_list("user_vlans")) > 0',
                                    'every v in _decl_list("user_vlans") {\n\t\t_dhcp_sec(v, [])\n\t}']],
                                  "every declared user-facing VLAN with access interfaces must have forwarding-options dhcp-security",
                                  [D("vlans.vlan.users.forwarding-options")], ["user_vlans"],
                                  reads="vlans.vlan[].forwarding-options.dhcp-security"),
                               na=[['input.declared.user_vlans == []']],
                               na_expect="declared.user_vlans is empty: no user-facing VLAN has active access interfaces",
                               na_cases=[decl(user_vlans=[])]),
        "JUEX-L2-000130": dict(DM([['count(_decl_list("user_vlans")) > 0', 'every v in _decl_list("user_vlans") {\n\t\t_dhcp_sec(v, ["ip-source-guard"])\n\t}']],
                             "every declared user-facing VLAN must have dhcp-security ip-source-guard",
                             [D("vlans.vlan.users.forwarding-options.dhcp-security.ip-source-guard")], ["user_vlans"],
                             reads="vlans.vlan[].forwarding-options.dhcp-security.ip-source-guard"),
                               na=[['input.declared.user_vlans == []']],
                               na_expect="declared.user_vlans is empty: user-facing VLANs only ride trunks, no active access interfaces",
                               na_cases=[decl(user_vlans=[])]),
        "JUEX-L2-000140": dict(DM([['count(_decl_list("user_vlans")) > 0', 'every v in _decl_list("user_vlans") {\n\t\t_dhcp_sec(v, ["arp-inspection"])\n\t}']],
                             "every declared user VLAN must have dhcp-security arp-inspection",
                             [D("vlans.vlan.users.forwarding-options.dhcp-security.arp-inspection")], ["user_vlans"],
                             reads="vlans.vlan[].forwarding-options.dhcp-security.arp-inspection"),
                               na=[['input.declared.user_vlans == []']],
                               na_expect="declared.user_vlans is empty: user-facing VLANs only ride trunks, no active access interfaces",
                               na_cases=[decl(user_vlans=[])]),
        "JUEX-L2-000150": MA(DM([every_uf("_storm_ok(n)")],
                                "every ethernet-switching unit of each declared user-facing interface must apply a storm-control profile "
                                "(configured with a bandwidth level/percentage for all traffic, broadcast not excluded, or the default profile)",
                                [Fx(lambda c: _unit(c, "ge-0/0/1").pop("storm-control")),
                                 S("forwarding-options.storm-control-profiles",
                                   [{"name": "sc-level", "all": {"bandwidth-level": 5000, "no-broadcast": [None]}}])],
                                ["user_facing_interfaces"], reads="interfaces ... ethernet-switching.storm-control, forwarding-options.storm-control-profiles"),
                             "storm_control_thresholds_appropriate", "the storm-control thresholds suit the target network"),
        "JUEX-L2-000160": M([['count(_vlans) > 0', 'every v in _vlans {\n\t\tsome p in ["igmp-snooping", "mld-snooping"]\n\t\t_snoop_covers(p, _name(v))\n\t}']],
                            "every VLAN must be covered by igmp-snooping or mld-snooping (vlan all, or the VLAN by name)",
                            [D("protocols.igmp-snooping"), S("protocols.igmp-snooping.vlan", [{"name": "users"}])],
                            reads="protocols.igmp-snooping/mld-snooping vlan[], vlans.vlan[]",
                            pass_cases=[seq(D("protocols.igmp-snooping"), S("protocols.mld-snooping", {"vlan": [{"name": "all"}]}))]),
        "JUEX-L2-000170": DM([["input.declared.stp_required == false"],
                              ["input.declared.stp_required == true", 'some p in ["rstp", "mstp"]', '_set(["protocols", p])']],
                             "where STP is required (declared), RSTP or MSTP must be configured",
                             [seq(D("protocols.mstp"), S("protocols.stp", {"bridge-priority": "32k"}))], ["stp_required"],
                             reads="protocols.rstp / protocols.mstp", pass_cases=[seq(decl(stp_required=False), D("protocols.mstp"))]),
        "JUEX-L2-000180": DM([['every n in _decl_list("fiber_interswitch_interfaces") {\n\t\t_oam_or_lag(n)\n\t}']],
                             "every declared fiber interswitch interface must run OAM link-fault-management or be a LAG member",
                             [D("protocols.oam"), Fx(lambda c: c["interfaces"]["interface"][3].pop("ether-options"))],
                             ["fiber_interswitch_interfaces"],
                             reads="protocols.oam.ethernet.link-fault-management.interface[], interfaces[].ether-options.802.3ad"),
        "JUEX-L2-000190": DM([["_disabled_access_ok"]],
                             "every disabled access interface not configured for 802.1X must be only in the declared unused VLAN, "
                             "and that VLAN must not be on any trunk",
                             [S("interfaces.interface.ge-0/0/5.unit.0.family.ethernet-switching.vlan.members", ["users"]),
                              S("interfaces.interface.ae0.unit.0.family.ethernet-switching.vlan.members", ["users", "vlan_disabled"])],
                             ["unused_vlan"], full=True, reads="interfaces / interface-range disable + ethernet-switching vlan members"),
        "JUEX-L2-000200": DM([['every x in _access_units {\n\t\tevery m in _members(x[2]) {\n\t\t\tnot _member_in_list(m, _decl_list("l2_control_vlans"))\n\t\t}\n\t}']],
                             "no access interface may be a member of a declared L2 control-traffic VLAN",
                             [S("interfaces.interface.ge-0/0/1.unit.0.family.ethernet-switching.vlan.members", ["servers"])],
                             ["l2_control_vlans"], full=True, reads="access-mode ethernet-switching vlan members"),
        "JUEX-L2-000210": DM([['every x in _trunk_units {\n\t\t_trunk_default_ok(x)\n\t}']],
                             "trunks not declared as needing the default VLAN must not carry it (default, VLAN 1 or all)",
                             [S("interfaces.interface.ae0.unit.0.family.ethernet-switching.vlan.members", ["users", "default"]),
                              S("interfaces.interface.ae0.unit.0.family.ethernet-switching.vlan.members", ["all"])],
                             ["trunks_requiring_default_vlan"], full=True, reads="trunk-mode ethernet-switching vlan members",
                             pass_cases=[seq(S("interfaces.interface.ae0.unit.0.family.ethernet-switching.vlan.members", ["users", "default"]),
                                             decl(trunks_requiring_default_vlan=["ae0"]))]),
        "JUEX-L2-000220": M([['every v in _vlans {\n\t\tnot _default_l3(v)\n\t}']],
                            "the default VLAN (default / vlan-id 1) must not have an l3-interface (management access)",
                            [S("vlans.vlan.default", {"name": "default", "vlan-id": 1, "l3-interface": "irb.0"})],
                            full=True, reads="vlans.vlan[].l3-interface"),
        "JUEX-L2-000230": DM([every_uf('_no_trunk(n)')],
                             "no declared user-facing interface may be configured as a trunk",
                             [S("interfaces.interface.ge-0/0/1.unit.0.family.ethernet-switching.interface-mode", "trunk")],
                             ["user_facing_interfaces"], reads="interfaces[].unit[].family.ethernet-switching.interface-mode"),
        "JUEX-L2-000240": M([["count(_native_ids) == 0"],
                             ['every id in _native_ids {\n\t\tid != "1"\n\t\tsome v in _vlans\n\t\t_vlan_id(v) == id\n\t}',
                              "input.attest.native_vlan_ids_unique == true"]],
                            "no native-vlan-id on trunks, or each native VLAN is configured, is not VLAN 1, and is attested unique",
                            [S("interfaces.interface.ae0.native-vlan-id", 1),
                             lambda g: {**g, "attest": {**g.get("attest", {}), "native_vlan_ids_unique": False}}],
                            green={"attest": {"native_vlan_ids_unique": True}}, full=True, reads="interfaces[].native-vlan-id, vlans.vlan[]",
                            pass_cases=[D("interfaces.interface.ae0.native-vlan-id")]),
        "JUEX-L2-000250": M([['every id in _native_ids {\n\t\tevery x in _access_units {\n\t\t\tnot _unit_in_vlan_id(x[2], id)\n\t\t}\n\t}']],
                            "no access interface may be in a VLAN configured as native on any trunk",
                            [S("interfaces.interface.ge-0/0/1.unit.0.family.ethernet-switching.vlan.members", ["native99"]),
                             S("interfaces.interface.ge-0/0/1.unit.0.family.ethernet-switching.vlan.members", ["99"])],
                            full=True, reads="interfaces[].native-vlan-id, access-mode vlan members, vlans.vlan[].vlan-id"),
    }
    r["JUEX-L2-000240"]["kind"] = "machine+attestation"
    # feature-absent Not_Applicable (library reading, DISA states no N/A clause): an explicitly empty declared
    # scope list (or STP declared not required, or no trunk configured) leaves nothing for the rule to govern.
    # The checked alternative then needs a non-empty scope, so a partial fetch cannot pass it vacuously.
    def scope_na(sid, key, feature):
        s = r[sid]
        s["alts"] = [[f'count(_decl_list("{key}")) > 0'] + a for a in s["alts"]]
        r[sid] = NA_FEATURE(s, feature, [f"is_array(input.declared.{key})", f"count(input.declared.{key}) == 0"],
                            [decl(**{key: []})], decl_key=key)
    for sid in ("JUEX-L2-000020", "JUEX-L2-000070", "JUEX-L2-000150", "JUEX-L2-000230"):
        scope_na(sid, "user_facing_interfaces", "user-facing access interface (declared.user_facing_interfaces empty)")
    scope_na("JUEX-L2-000080", "access_switch_stp_ports", "STP port to an access-layer switch (declared.access_switch_stp_ports empty)")
    scope_na("JUEX-L2-000100", "non_designated_stp_ports", "non-designated STP port (declared.non_designated_stp_ports empty)")
    scope_na("JUEX-L2-000180", "fiber_interswitch_interfaces", "fiber interswitch link (declared.fiber_interswitch_interfaces empty)")
    scope_na("JUEX-L2-000200", "l2_control_vlans", "L2 control-traffic VLAN (declared.l2_control_vlans empty)")
    s = r["JUEX-L2-000170"]
    s["alts"] = [a for a in s["alts"] if "input.declared.stp_required == false" not in a]
    s["pass_cases"] = []
    r["JUEX-L2-000170"] = NA_FEATURE(s, "STP (declared.stp_required false)", ["input.declared.stp_required == false"],
                                     [seq(decl(stp_required=False), D("protocols.mstp"))], decl_key="stp_required")
    s = r["JUEX-L2-000210"]
    s["alts"] = [["count(_trunk_units) > 0"] + a for a in s["alts"]]
    r["JUEX-L2-000210"] = NA_FEATURE(s, "trunk interface", ["is_array(_l2_ifaces)", "every i in _l2_ifaces {\n\t\tis_array(_units(i))\n\t}",
                                                            "count(_trunk_units) == 0"],
                                     [Fx(lambda c: c["interfaces"]["interface"].__setitem__(
                                         slice(None), [i for i in c["interfaces"]["interface"] if i["name"] != "ae0"]))])
    return r


L2_EXTRA = r'''
_member_in_list(m, names) if {
	some n in names
	_member_is(m, n)
}

_trunk_default_ok(x) if _name(x[0]) in {_phys(n) | some n in _decl_list("trunks_requiring_default_vlan")}

_trunk_default_ok(x) if not _default_vlan_member(x[2])

_default_l3(v) if {
	_name(v) == "default"
	_get(v, ["l3-interface"])
}

_default_l3(v) if {
	_vlan_id(v) == "1"
	_get(v, ["l3-interface"])
}

# a declared user-facing interface: configured, and none of its ethernet-switching units is a trunk
_no_trunk(n) if {
	units := [e | some i in _if_objs(n); some u in _units(i); e := _esw(u)]
	count(units) > 0
	every e in units {
		_mode(e) == "access"
	}
}

_disabled_access_ok if {
	uv := input.declared.unused_vlan
	is_string(uv)
	every x in _access_units {
		_disabled_unit_ok(x, uv)
	}
	every x in _trunk_units {
		every m in _members(x[2]) {
			not _member_is(m, uv)
		}
	}
}

_disabled_unit_ok(x, _) if not _iface_disabled(x[0])

_disabled_unit_ok(x, _) if {
	_iface_disabled(x[0])
	_dot1x_if(_name(x[0]))
}

_disabled_unit_ok(x, uv) if {
	_iface_disabled(x[0])
	ms := _members(x[2])
	count(ms) > 0
	every m in ms {
		_member_is(m, uv)
	}
}
'''


def l2s_probes():
    return [
        ("JUEX-L2-000040", cos_display_json(), "Not_a_Finding"),
        # telnet only in an applied group that is not merged; a deactivated system stanza is not a whole tree
        ("JUEX-L2-000010", Fx(lambda c: c.update({"groups": [{"name": "G", "system": {"services": {"telnet": [None]}}}], "apply-groups": ["G"]})), "Open"),
        ("JUEX-L2-000010", S("system.@", {"inactive": True}), "Open"),
        # the simplified form of the profile name, the implicit default profile, and a profile that does not exist
        ("JUEX-L2-000150", Fx(lambda c: _unit(c, "ge-0/0/0").update({"storm-control": "sc-level"})), "Not_a_Finding"),
        ("JUEX-L2-000150", Fx(lambda c: _unit(c, "ge-0/0/0").update({"storm-control": {"profile-name": "default"}})), "Not_a_Finding"),
        ("JUEX-L2-000150", Fx(lambda c: _unit(c, "ge-0/0/0").update({"storm-control": {"profile-name": "missing"}})), "Open"),
        # LAG membership in every spelling
        ("JUEX-L2-000180", S("interfaces.interface.xe-0/1/0", {"name": "xe-0/1/0", "gigether-options": {"802.3ad": {"bundle": "ae0"}}}), "Not_a_Finding"),
        ("JUEX-L2-000180", S("interfaces.interface.xe-0/1/0", {"name": "xe-0/1/0", "ether-options": {"802.3ad": "ae0"}}), "Not_a_Finding"),
        ("JUEX-L2-000180", S("interfaces.interface.xe-0/1/0", {"name": "xe-0/1/0"}), "Open"),

        ("JUEX-L2-000020", decl(user_facing_interfaces="ge-0/0/0"), "Open"),           # wrong type
        # a wrongly typed unit list is not "no trunk"
        ("JUEX-L2-000210", Fx(lambda c: [i.__setitem__("unit", i["unit"][0]) for i in c["interfaces"]["interface"] if i["name"] == "ae0"]), "Open"),
        ("JUEX-L2-000020", decl(user_facing_interfaces=["ge-0/0/7"]), "Open"),          # no dot1x on it
        ("JUEX-L2-000120", lambda g: {**g, "declared": {k: v for k, v in g["declared"].items() if k != "user_vlans"}}, "Open"),
        ("JUEX-L2-000230", decl(user_facing_interfaces=["ge-0/0/9"]), "Open"),          # not configured
        ("JUEX-L2-000250", S("interfaces.interface.ae0.native-vlan-id", "10"), "Open"),  # users vlan-id 10 is native
        ("JUEX-L2-000210", S("interfaces.interface.ae0.unit.0.family.ethernet-switching.vlan.members", ["users", "1"]), "Open"),
        ("JUEX-L2-000190", S("interfaces.interface.ge-0/0/5.unit.0.family.ethernet-switching.vlan.members", ["999"]), "Not_a_Finding"),
        ("JUEX-L2-000010", S("system.services.web-management", {"@": {"inactive": True}, "http": [None]}), "Not_a_Finding"),
    ]


PLATFORMS = {
    "juniper_ex_switches_l2s": {"pkg": "juniper_ex_switches_l2s", "platform": "Juniper EX Series Switches (Layer 2 Switch)",
                                "domains": "[network]", "helpers": L2_HELPERS + L2_EXTRA, "rules": l2s_rules(),
                                "base": l2s_base(), "probes": l2s_probes(),
                                "header": [l for l in __doc__.split("\n")[2:16] if l]},
}
