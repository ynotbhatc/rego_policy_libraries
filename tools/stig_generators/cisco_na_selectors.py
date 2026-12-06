"""N/A selectors of the Cisco ASA and NX-OS tables are evidence (bad-input check, scripts/check_bad_input_fails.py).

A rule's Not Applicable clause may read a declared or collected fact (`input.declared.separate_idps == true`,
`input.facts.context_mode == "multiple"`). gen_cisco.py applies the clause only when those facts are collected, and
otherwise evaluates the rule: a selector that was not collected, or that is not a boolean (or not text, for a
compared string), then let the rule pass on its machine check. Here every such selector joins the rule's own
evidence (absent or null: evidence missing) and every alternative of the rule checks its type, so the rule is Open
until the selector is a real answer. Applied by each table that registers a platform; gen_cisco.py is unchanged.
"""
import re

_EQ = re.compile(r"\binput\.([A-Za-z_][\w.]*) == (true|false|\"[^\"]*\")")


def typed_selectors(rules):
    for spec in rules.values():
        checks, paths = [], []
        for line in spec.get("na") or []:
            for path, val in _EQ.findall(line):
                t = tuple(path.split("."))
                if t[0] not in ("declared", "facts") or t in paths:
                    continue
                paths.append(t)
                checks.append(f"is_boolean(input.{path})" if val in ("true", "false") else f"is_string(input.{path})")
        if not paths:
            continue
        spec["ev"] = list(spec["ev"]) + [p for p in paths if p not in spec["ev"]]
        spec["alts"] = [list(a) + [c for c in checks if c not in a] for a in spec["alts"]]
    return rules
