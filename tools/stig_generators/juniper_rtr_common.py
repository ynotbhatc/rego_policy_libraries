"""Python builders shared by the Juniper RTR tables."""
import copy
import re
from gen_juniper_lib import M


def decl(**kv):
    """mutation: set declared keys"""
    return lambda g: {**g, "declared": {**g.get("declared", {}), **kv}}


def undecl(k):
    return lambda g: {**g, "declared": {x: v for x, v in g.get("declared", {}).items() if x != k}}


def att(**kv):
    return lambda g: {**g, "attest": {**g.get("attest", {}), **kv}}


def DM(alts, expect, bads, decls, **kw):
    """machine rule over config plus declared site facts (each declared key is required evidence)"""
    return M(alts, expect, bads, extra_ev=[("declared", k) for k in decls], **kw)


def BB(s):
    """DISA: "This requirement is not applicable for the DoDIN Backbone." -> Not_Applicable on an explicit
    declared.dodin_backbone == true (never on absence)"""
    s = copy.deepcopy(s)
    s["na"] = [["_rt_backbone"]]
    s["na_expect"] = "declared.dodin_backbone is true (DISA: not applicable for the DoDIN Backbone)"
    s["na_cases"] = s.get("na_cases", []) + [decl(dodin_backbone=True)]
    s["pass_cases"] = s.get("pass_cases", []) + [decl(dodin_backbone=False)]
    return s


def every_decl(k, cond):
    """every declared interface in list k satisfies cond(n); the list must be non-empty"""
    return [f'count(_rt_decl_list("{k}")) > 0', f'every n in _rt_decl_list("{k}") {{\n\t\t{cond}\n\t}}']


def every_decl_or_empty(k, cond):
    """every declared interface in list k satisfies cond(n); an explicitly empty list has nothing in scope"""
    return [f'is_array(input.declared.{k})', f'every n in _rt_decl_list("{k}") {{\n\t\t{cond}\n\t}}']


def role_scope(role, alts):
    """role with no config signal: not holding the declared role is Not_a_Finding (nothing in scope);
    holding it requires the check"""
    t = "is_array(input.declared.router_roles)"
    return [[t, f'not _rt_role("{role}")']] + [[t, f'_rt_role("{role}")'] + a for a in alts]


def DEL(path, name):
    """mutation: remove the entry named name from the named list at config.<path> (gen_juniper_lib.D cannot)"""
    def f(g):
        d = g["config"]
        for k in path.split("."):
            d = [e for e in d if str(e.get("name")) == k][0] if isinstance(d, list) else d[k]
        d[:] = [e for e in d if str(e.get("name")) != str(name)]
        return g
    return f


# ── feature-absent Not_Applicable (library reading; DISA's text states no N/A clause) ───────────────
# kind -> (feature label, presence (Rego), absence evidence (Rego lines, well typed), green-fixture mutation)
def _pop_protos(*ks):
    def f(c):
        roots = [c.get("protocols", {})] + [ri.get("protocols", {}) for ri in c.get("routing-instances", {}).get("instance", [])]
        for r in roots:
            for k in ks:
                r.pop(k, None)
    return f


def _drop_role(r):
    return lambda g: {**g, "declared": {**g["declared"], "router_roles": [x for x in g["declared"]["router_roles"] if x != r]}}


def _no_vpn(g):
    g = _drop_role("pe")(g)
    g["config"].pop("routing-instances", None)
    g["config"].get("protocols", {}).pop("l2circuit", None)
    return g


def _no_vpls(c):
    ris = c.get("routing-instances", {}).get("instance", [])
    c["routing-instances"]["instance"] = [ri for ri in ris if ri.get("instance-type") != "vpls"]


def _no_vpls_ex(c):
    ris = c.get("routing-instances", {}).get("instance", [])
    c["routing-instances"]["instance"] = [ri for ri in ris if ri.get("instance-type") != "vpls"
                                          and "vpls" not in ri.get("protocols", {})]


def FEATURES():
    from gen_juniper_lib import Fx, seq
    R = ["_rt_roots_ok"]
    proto = lambda k, label: (label, f'_rt_uses("{k}")', R + [f'_rt_proto_typed("{k}")'] + (["_rt_msdp_typed"] if k == "msdp" else [])
                              + [f'not _rt_uses("{k}")'],
                              Fx(_pop_protos(k)), [[f'not _rt_uses("{k}")']])
    role = lambda r, label: (label, f'_rt_role("{r}")', ["is_array(input.declared.router_roles)", f'not _rt_role("{r}")'],
                             _drop_role(r), [[f'not _rt_role("{r}")']], "router_roles")
    dlist = lambda k, label: (label, f'count(_rt_decl_list("{k}")) > 0',
                              [f"is_array(input.declared.{k})", f"count(input.declared.{k}) == 0"], decl(**{k: []}), [], k)
    return {
        "routing": ("routing protocol (BGP, OSPF, OSPFv3, IS-IS, LDP, RIP)", "_rt_routing_used",
                    R + ["_rt_routing_typed", "not _rt_routing_used"],
                    Fx(_pop_protos("bgp", "ospf", "ospf3", "isis", "ldp", "rip")), []),
        "ebgp": ("eBGP neighbor", "count(_rt_ebgp_nbrs) > 0", R + ["_rt_bgp_typed", "_rt_bgp_kinds_known", "count(_rt_ebgp_nbrs) == 0"],
                 Fx(_pop_protos("bgp")), []),
        "ibgp": ("iBGP neighbor", "count(_rt_ibgp_nbrs) > 0", R + ["_rt_bgp_typed", "_rt_bgp_kinds_known", "count(_rt_ibgp_nbrs) == 0"],
                 Fx(_pop_protos("bgp")), []),
        "ldp": proto("ldp", "LDP"), "rsvp": proto("rsvp", "RSVP"), "mpls": proto("mpls", "MPLS"),
        "pim": proto("pim", "PIM"), "msdp": proto("msdp", "MSDP"),
        "msdp_peers": ("MSDP peer", "count(_rt_msdp_peers) > 0", R + ["_rt_msdp_typed", "count(_rt_msdp_peers) == 0"],
                       Fx(_pop_protos("msdp")), []),
        "rp": ("PIM rendezvous point (pim rp local)", "_rt_rp", R + ['_rt_proto_typed("pim")', "not _rt_rp"],
               Fx(_pop_protos("pim")), [["not _rt_rp"]]),
        # Junos runs IGMP (and MLD) on every PIM interface without an igmp stanza: absent only without PIM too
        "igmp": ("IGMP/MLD interface (and PIM)", "count(_rt_igmp_ifs) > 0",
                 R + ["_rt_igmp_typed", '_rt_proto_typed("pim")',
                      "count(_rt_igmp_ifs) == 0", 'not _rt_uses("pim")'],
                 Fx(_pop_protos("igmp", "mld", "pim")), []),
        "vpls": ("VPLS instance", "count(_rt_vpls_ris) > 0", R + ["count(_rt_vpls_ris) == 0"], Fx(_no_vpls), []),
        "tldp": ("targeted LDP peer (l2circuit / LDP VPLS)", "count(_rt_tldp_peers) > 0",
                 R + ['_rt_l2c_typed', "count(_rt_tldp_peers) == 0"],
                 seq(Fx(_pop_protos("l2circuit")), Fx(_no_vpls)), []),
        "pe": ("PE role (declared pe, VPN instances or l2circuit)", "_rt_pe",
               ["is_array(input.declared.router_roles)"] + R + ['_rt_l2c_typed', "not _rt_pe"],
               _no_vpn, [["not _rt_pe"]], "router_roles"),
        "pe_or_p": ("PE or P role", "_rt_pe_or_p",
                    ["is_array(input.declared.router_roles)"] + R + ['_rt_l2c_typed', "not _rt_pe_or_p"],
                    seq(_no_vpn, _drop_role("p")), [["not _rt_pe", 'not _rt_role("p")']], "router_roles"),
        "p": role("p", "P role (declared)"),
        "oobm_gateway": role("oobm_gateway", "OOBM gateway role (declared)"),
        "noc_inband": role("noc_inband", "in-band NOC connectivity role (declared)"),
        "multicast_edge": role("multicast_edge", "multicast domain edge role (declared)"),
        "unused_ifs": dlist("unused_interfaces", "unused interface (declared.unused_interfaces empty)"),
        "gw_ifs": dlist("gateway_interfaces", "alternate-gateway interface (declared.gateway_interfaces empty)"),
        "ra": proto("router-advertisement", "IPv6 router advertisement"),
        # EX RTR (its own PE / VPLS / targeted-LDP / enabled-PIM helpers)
        "ex_pe": ("PE role (declared pe, VPN instances or l2circuit)", "_ex_pe",
                  ["is_array(input.declared.router_roles)"] + R + ['_rt_l2c_typed', "not _ex_pe"],
                  _no_vpn, [["not _ex_pe"]], "router_roles"),
        "ex_vpls": ("VPLS instance", "count(_ex_vpls_ris) > 0", R + ["count(_ex_vpls_ris) == 0"], Fx(_no_vpls_ex), []),
        "ex_tldp": ("targeted LDP peer (l2circuit / LDP VPLS)", "count(_ex_tldp_peers) > 0",
                    R + ['_rt_l2c_typed', "count(_ex_tldp_peers) == 0"],
                    seq(Fx(_pop_protos("l2circuit")), Fx(_no_vpls_ex)), []),
        "ex_pim": ("enabled PIM", "count(_ex_pim_on) > 0", R + ['_rt_proto_typed("pim")', "count(_ex_pim_on) == 0"],
                   Fx(_pop_protos("pim")), []),
        "ce_bgp": dlist("ce_bgp_neighbors", "CE BGP neighbor (declared.ce_bgp_neighbors empty)"),
    }


def apply_feature_na(rules, table):
    """table: {sid: feature kind}. Alternatives that pass on the feature's absence are dropped, the presence
    test is added to every remaining alternative (a partial fetch then cannot pass vacuously), and the
    absence, on whole-tree evidence, gives Not_Applicable."""
    from gen_juniper_lib import NA_FEATURE
    F = FEATURES()
    for sid, kind in table.items():
        moved = []
        if isinstance(kind, tuple):                     # (kind, indexes of pass_cases that remove the feature)
            kind, moved = kind
        label, present, absent, case, drops, *dk = F[kind]
        s = rules[sid]
        extra = [s["pass_cases"][i] for i in moved]
        s["pass_cases"] = [x for i, x in enumerate(s.get("pass_cases", [])) if i not in moved]
        alts = [a for a in s["alts"] if not any(all(d in a for d in grp) for grp in drops)]
        if not alts:
            raise SystemExit(f"{sid}: no alternative left after dropping the feature-absent ones")
        s["alts"] = [a + [present] for a in alts]
        rules[sid] = NA_FEATURE(s, label, absent, [case] + extra, decl_key=dk[0] if dk else None)
    return rules


_DECL_ARRAY = re.compile(r'\bis_array\(input\.declared\.(\w+)\)')


def typed_decls(rules):
    """A declared list is read through _rt_decl_list, which holds only lists of values: the guard `is_array(input.declared.k)`
    of a scope or a Not_Applicable clause becomes `_rt_decl_list("k")`, so [null] or ["", ...] is not a list of no roles."""
    def fix(x):
        if isinstance(x, str):
            return _DECL_ARRAY.sub(lambda m: f'_rt_decl_list("{m[1]}")', x)
        return [fix(y) for y in x] if isinstance(x, list) else x
    for spec in rules.values():
        for part in ("alts", "na", "fna"):
            if spec.get(part):
                spec[part] = fix(spec[part])
    return rules
