"""Python builders shared by the Juniper RTR tables."""
import copy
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
