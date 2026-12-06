"""EX RTR builders that tighten the shared juniper_rtr_common ones (which stay untouched for the Router RTR):
Not_Applicable and "nothing in scope" branches require the whole configuration to have been collected."""
import copy

import juniper_rtr_common as RC


def BB(s):
    """DISA: "not applicable for the DODIN Backbone" -> Not_Applicable on an explicit declared.dodin_backbone == true, and only
    when the whole configuration was collected (never on a missing or partial fetch)"""
    s = RC.BB(s)
    s["na"] = [["_full", '_collected(["config"])', "_rt_backbone"]]
    return s


def role_scope(role, alts):
    """not holding the declared role is Not_a_Finding only on a full fetch; holding it requires the check"""
    t = "is_array(input.declared.router_roles)"
    return [[t, "_full", f'not _rt_role("{role}")']] + [[t, f'_rt_role("{role}")'] + a for a in alts]


def with_na_guard(s):
    s = copy.deepcopy(s)
    s["na"] = [["_full", '_collected(["config"])'] + a for a in s["na"]]
    return s
