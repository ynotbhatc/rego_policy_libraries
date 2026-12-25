"""Juniper Router RTR V3R2, part G: JUNI-RT-000780 .. 000940 (PIM, RP, DR, MSDP)."""
from gen_juniper_lib import D, Fx, M, S, seq
from juniper_rtr_common import BB, DEL, DM, decl, role_scope
from juniper_rtr_router_g_rego import HELPERS

N = [None]
PIM = "protocols.pim"
MS = "protocols.msdp.group.MSDP.peer.192.0.2.251"
PS = "policy-options.policy-statement"
PRE = "firewall.family.inet.filter.PROTECT_RE.term"


def full(alts, expect, bads, **kw):
    return M(alts, expect, bads, full=True, **kw)


def ssm_na(s):
    s = dict(s)
    s["na"] = [["input.declared.multicast_asm == true", "_rt_rp_any"]]
    s["na_expect"] = "declared.multicast_asm is true and an RP is configured: Any Source Multicast, filtering is done by the RP"
    s["na_cases"] = [decl(multicast_asm=True)]
    s["pass_cases"] = s.get("pass_cases", []) + [decl(multicast_asm=False)]
    return s


def every_pim(cond):
    return [[f"every p in _rt_proto(\"pim\") {{\n\t\t{cond}\n\t}}"]]


RULES = {
    "JUNI-RT-000780": DM([["every e in _rt_pim_ifs {\n\t\t_rt_pim_if_ok(e)\n\t}"]],
                         "PIM may be enabled only on declared multicast interfaces (no interface all)",
                         [S(f"{PIM}.interface", [{"name": "all", "mode": "sparse"}]), decl(multicast_interfaces=["ge-0/0/0.0"])],
                         ["multicast_interfaces"], full=True, reads="protocols.pim.interface[]",
                         pass_cases=[S(f"{PIM}.interface", [{"name": "ge-0/1/0.0", "neighbor-policy": ["PIM_NBR_POL"]},
                                                            {"name": "all", "disable": N}])]),
    "JUNI-RT-000790": BB(full([["every e in _rt_pim_ifs {\n\t\t_rt_pim_nbr_pol(e)\n\t}"]],
                              "every enabled PIM interface must have a neighbor-policy naming a configured policy",
                              [D(f"{PIM}.interface.ge-0/1/0.0.neighbor-policy"), S(f"{PIM}.interface.ge-0/1/0.0.neighbor-policy", ["NO_SUCH"]),
                               D("policy-options.policy-statement.PIM_NBR_POL.then")],
                              reads="protocols.pim.interface[].neighbor-policy")),
    "JUNI-RT-000800": DM(role_scope("multicast_edge", [["_rt_admin_scope"]]),
                         "a multicast domain edge router must have a routing-options multicast scope for 239.0.0.0/8 on interfaces",
                         [D("routing-options.multicast.scope"), S("routing-options.multicast.scope", [{"name": "S", "prefix": "239.0.0.0/8"}])],
                         ["router_roles"], reads="routing-options.multicast.scope[]",
                         pass_cases=[decl(router_roles=["pe"])]),
    "JUNI-RT-000810": full([["not _rt_rp"], ["_rt_rp", '_n(["routing-options", "multicast", "forwarding-cache", "threshold", "suppress"]) > 0']],
                           "an RP (pim rp local) must set routing-options multicast forwarding-cache threshold suppress",
                           [D("routing-options.multicast.forwarding-cache"), S("routing-options.multicast.forwarding-cache.threshold.suppress", 0)],
                           reads="protocols.pim.rp.local, routing-options.multicast.forwarding-cache"),
    "JUNI-RT-000820": full([["_rt_rp_register_ok"]],
                           "an RP must have an rp-register-policy rejecting bad groups (route-filter) and bad sources (source-address-filter)",
                           [D(f"{PIM}.rp.rp-register-policy"), DEL(f"{PS}.MC_REGISTER.term", "BAD_SOURCES")],
                           reads="protocols.pim.rp.rp-register-policy, policy-options"),
    "JUNI-RT-000830": full(every_pim("_rt_rp_join_one(p)"),
                           "an RP must have a pim import policy rejecting undesirable groups (route-filter)",
                           [D(f"{PIM}.import"), DEL(f"{PS}.MC_JOIN.term", "BAD_GROUPS")], reads="protocols.pim.import, policy-options"),
    "JUNI-RT-000840": full(every_pim("_rt_rp_limit_one(p)"), "an RP must set pim rp register-limit maximum",
                           [D(f"{PIM}.rp.register-limit"), S(f"{PIM}.rp.register-limit.maximum", 0)], reads="protocols.pim.rp.register-limit"),
    "JUNI-RT-000850": ssm_na(full([['_rt_igmp_filters("route-filter")']],
                                  "every IGMP/MLD interface must have a group-policy that rejects unapproved groups (route-filter) or accepts only approved ones",
                                  [seq(decl(multicast_asm=False), DEL(f"{PS}.MC_JOIN.term", "BAD_GROUPS")),
                                   seq(decl(multicast_asm=False), D("protocols.igmp.interface.ge-0/2/0.0.group-policy"))],
                                  reads="protocols.igmp/mld interface group-policy")),
    "JUNI-RT-000860": ssm_na(full([['_rt_igmp_filters("source-address-filter")']],
                                  "every IGMP/MLD interface must have a group-policy that rejects unapproved sources (source-address-filter) or accepts only approved ones",
                                  [seq(decl(multicast_asm=False), DEL(f"{PS}.MC_JOIN.term", "BAD_SOURCES")),
                                   seq(decl(multicast_asm=False), D("protocols.igmp.interface.ge-0/2/0.0.group-policy"))],
                                  reads="protocols.igmp/mld interface group-policy")),
    "JUNI-RT-000870": full([["every e in _rt_igmp_ifs {\n\t\t_n_in(e, [\"group-limit\"]) > 0\n\t}"]],
                           "every IGMP/MLD interface must set group-limit", [D("protocols.igmp.interface.ge-0/2/0.0.group-limit"),
                                                                            S("protocols.igmp.interface.ge-0/2/0.0.group-limit", "0")],
                           reads="protocols.igmp/mld interface group-limit"),
    "JUNI-RT-000880": full(every_pim("_rt_spt_inf(p)"), "every PIM stanza must set spt-threshold infinity to a configured policy accepting groups/sources",
                           [D(f"{PIM}.spt-threshold"), S(f"{PIM}.spt-threshold.infinity", ["NO_SUCH"])], reads="protocols.pim.spt-threshold"),
    "JUNI-RT-000890": full([['not _rt_uses("msdp")'], ['_rt_uses("msdp")', "_rt_msdp_lo"]],
                           "with MSDP, the lo0 inbound filter must drop MSDP (639) from any source other than the configured peers before any TCP permit",
                           [DEL(PRE, "MSDP_PEERS"), S(f"{PRE}.MSDP_PEERS.from.source-address", [{"name": "0.0.0.0/0"}])],
                           reads="protocols.msdp peers, lo0 inbound filter"),
    "JUNI-RT-000900": full([["every x in _rt_msdp_peers {\n\t\t_rt_eff(x, \"authentication-key\")\n\t}"]],
                           "every MSDP peer must have an authentication-key (peer, group or msdp)", [D(f"{MS}.authentication-key")],
                           reads="protocols.msdp peers authentication-key",
                           pass_cases=[seq(D(f"{MS}.authentication-key"), S("protocols.msdp.authentication-key", "$9$x"))]),
    "JUNI-RT-000910": full([["every x in _rt_msdp_peers {\n\t\t_rt_msdp_sa(x, \"import\")\n\t}"]],
                           "every MSDP peer must import through a policy rejecting bad groups (route-filter) and bad sources (source-address-filter)",
                           [D("protocols.msdp.import"), DEL(f"{PS}.SA_IMPORT.term", "BAD_SOURCES")], reads="protocols.msdp import, policy-options"),
    "JUNI-RT-000920": full([["every x in _rt_msdp_peers {\n\t\t_rt_msdp_sa(x, \"export\")\n\t}"]],
                           "every MSDP peer must export through a policy rejecting local-only groups (route-filter) and sources (source-address-filter)",
                           [D("protocols.msdp.export"), DEL(f"{PS}.SA_EXPORT.term", "INTERNAL_GROUP")], reads="protocols.msdp export, policy-options"),
    "JUNI-RT-000930": full([["every x in _rt_msdp_peers {\n\t\t_n_in(_rt_eff(x, \"active-source-limit\"), [\"maximum\"]) > 0\n\t}"]],
                           "every MSDP peer must have active-source-limit maximum", [D(f"{MS}.active-source-limit")],
                           reads="protocols.msdp peers active-source-limit"),
    "JUNI-RT-000940": full([["every x in _rt_msdp_peers {\n\t\t_rt_eff(x, \"local-address\") in _rt_lo_addrs\n\t}"]],
                           "every MSDP peer's local-address must be a lo0 address", [D(f"{MS}.local-address"), S(f"{MS}.local-address", "192.0.2.1")],
                           reads="protocols.msdp peers local-address, lo0 addresses"),
}

PROBES = [
    ("JUNI-RT-000850", seq(decl(multicast_asm=True), Fx(lambda c: c["protocols"]["pim"].pop("rp"))), "Not_a_Finding"),  # no RP: not ASM, checked
]
