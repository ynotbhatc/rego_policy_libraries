#!/usr/bin/env python3
"""Damage at every depth of a fixture, the honestly bad values it is judged against, and the inputs a test writes
inline. Pure functions, used by scripts/check_bad_input_fails.py (whose header describes the cases and the verdicts)
and unit-tested in scripts/tests/test_bad_input_shapes.py. No OPA here: what has to be evaluated is returned as a
document or as a query text.

Paths are tuples of object keys (str) and list indexes (int). Two paths are the same place when they differ only in
list indexes (collapse), so a list of 200 rows costs as much as a list of one.
"""
from __future__ import annotations
import json

MARK = "unreadable"      # the text put where an object, a list or a row belongs, and the unknown value of a string
UNKNOWN = "banana"       # a text no enumeration holds
RATINGS = {"low", "moderate", "medium", "high", "critical", "very low", "very high"}      # enumerated wherever they stand
MISSING = object()

# families added by this module. `path` is the node that is damaged; for the add* families it is an empty list.
#   text      the node replaced by a text                        empty     an object, or a row of a list, replaced by {}
#   unknown   a text the code compares with, replaced by a text no enumeration holds
#   object    a list as an object: its one row itself, or        blank     a text in a list replaced by ""
#             {"0": row, "1": row}                                addnull / addtext / addempty
#   bare      a list of one scalar as that scalar                          null, a text or {} put into an empty list
#   list      an object wrapped in a one-element list
RESHAPES = ("object", "bare", "list")
ROW_FAMILIES = {"addnull": None, "addtext": MARK, "addempty": {}}
FAMILIES = ("text", "empty", "blank", "unknown") + RESHAPES + tuple(ROW_FAMILIES)


def collapse(path):
    return tuple("[]" if isinstance(p, int) else p for p in path)


def get(o, path):
    for p in path:
        if isinstance(o, dict) and p in o:
            o = o[p]
        elif isinstance(o, list) and isinstance(p, int) and p < len(o):
            o = o[p]
        else:
            return MISSING
    return o


def put(o, path, value, drop=False):
    """`o` with the node at `path` replaced (or removed). Only the nodes on the way are copied: the rest is shared,
    which is what makes some hundred thousand damaged copies of large fixtures affordable. Do not change the result
    in place."""
    if not path:
        return value
    c = dict(o) if isinstance(o, dict) else list(o)
    k = path[0]
    if len(path) == 1:
        if drop:
            del c[k]
        else:
            c[k] = value
    else:
        c[k] = put(c[k], path[1:], value, drop)
    return c


def containers(o, path=()):
    """(path, value) of every object and list, parents first, keys sorted."""
    if isinstance(o, (dict, list)):
        yield path, o
        for k, v in (sorted(o.items()) if isinstance(o, dict) else enumerate(o)):
            yield from containers(v, path + (k,))


def damage(fx, family, path, v):
    """The fixture with one structural family applied at `path` (v is the value there); None if not one of ours."""
    if family in ROW_FAMILIES:
        return put(fx, path, [ROW_FAMILIES[family]])
    if family in ("text", "empty", "blank", "unknown"):
        return put(fx, path, {"text": MARK, "empty": {}, "blank": "", "unknown": UNKNOWN}[family])
    if family in RESHAPES:
        return put(fx, path, reshape(family, v))
    return None


def reshape(family, v):
    if family == "list":
        return [v]
    if is_single(family, v):
        return v[0]
    return {str(i): x for i, x in enumerate(v)}


def is_single(family, v):
    """Whether reshaping `v` gives its one row itself, not an object of rows."""
    return family != "list" and len(v) == 1 and (family == "bare" or isinstance(v[0], dict))


def same_shape(family, like, value):
    """[(value of the right shape, the same value in the wrong container)] for an honestly bad `value`, the wrong
    container being the one `family` made of `like`: where that was a single row, each row of the value on its own."""
    if family == "list":
        return [(value, [value])]
    if is_single(family, like):
        return [([r], r) for r in value[:6] if isinstance(r, dict) == isinstance(like[0], dict)]
    return [(value, {str(i): x for i, x in enumerate(value)})]


def signature(row):
    """Rows of one list that hold different keys are different rows: each kind is damaged once."""
    return tuple(sorted(row)) if isinstance(row, dict) else type(row).__name__


def structural_specs(fx, readable, is_meta, first_fields=(), skip=lambda p: False, enumerated=lambda p, v: False):
    """[(family, path)]: the damage tried on the containers, the rows and the text leaves of one fixture.
      readable(path)  False when the module cannot name the node (it is not tried)
      is_meta(key)    report metadata: never dropped or nulled
      first_fields    paths whose drop / null the caller already has
      skip(path)      True for a node an earlier fixture holds with the same value
      enumerated(path, text)   True when the code compares the fact with this very text: an unknown one is tried
    One place (collapse) is damaged once, at its first index in document order."""
    out, seen = [], {("drop", collapse(p)) for p in first_fields} | {("null", collapse(p)) for p in first_fields}

    def add(family, path):
        key = (family, collapse(path))
        if key not in seen:
            seen.add(key)
            out.append((family, path))

    rows = set()
    for p, v in containers(fx):
        if not p or not readable(p) or skip(p):
            continue
        row = isinstance(p[-1], int)
        meta = not row and is_meta(p[-1])
        if not row:
            if not meta:
                add("drop", p)
                add("null", p)
            add("text", p)
            if isinstance(v, dict):
                add("list", p)
                if v and not meta:
                    add("empty", p)
        if isinstance(v, list):
            if not v:
                for f in ROW_FAMILIES:
                    add(f, p)
                continue
            add("object", p)
            if len(v) == 1 and not isinstance(v[0], (dict, list)):
                add("bare", p)
            for i, x in enumerate(v):
                key = (collapse(p), signature(x))
                if key in rows:
                    continue
                rows.add(key)
                q = p + (i,)
                for f in ("null", "empty", "blank" if isinstance(x, str) else "text"):
                    if not (f == "blank" and x == "") and not (f == "empty" and x == {}) and not (f == "null" and x is None):
                        out.append((f, q))
    for p, v in text_leaves(fx):
        if isinstance(p[-1], str) and readable(p) and not skip(p) and not is_meta(p[-1]):
            add("drop", p)
            add("null", p)
            if enumerated(p, v):
                add("unknown", p)
    return list(dict.fromkeys(out))


def text_leaves(o, path=()):
    if isinstance(o, (dict, list)):
        for k, v in (sorted(o.items()) if isinstance(o, dict) else enumerate(o)):
            yield from text_leaves(v, path + (k,))
    elif isinstance(o, str) and path:
        yield path, o


def other_rows(fx, path, cap=3):
    """Up to `cap` further paths at the same place, each in a row (of the innermost list) unlike the ones before."""
    found = [()]
    for p in path:
        nxt = []
        for q in found:
            o = get(fx, q)
            if isinstance(p, int) and isinstance(o, list):
                nxt += [q + (i,) for i in range(len(o))]
            elif isinstance(o, dict) and p in o:
                nxt.append(q + (p,))
        found = nxt
    last = max(i for i, p in enumerate(path) if isinstance(p, int)) + 1
    seen, out = {json.dumps(get(fx, path[:last]), sort_keys=True)}, []
    for q in found:
        key = json.dumps(get(fx, q[:last]), sort_keys=True)
        if key not in seen and len(out) < cap:
            seen.add(key)
            out.append(q)
    return out


# ---------------------------------------------------------------- honestly bad values
def is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def swap(v, number=None, text=None):
    """`v` with every boolean flipped and, when given, every number / text replaced. With `text` only the texts."""
    if isinstance(v, dict):
        return {k: swap(x, number, text) for k, x in v.items()}
    if isinstance(v, list):
        return [swap(x, number, text) for x in v]
    if text is not None:
        return text if isinstance(v, str) else v
    if isinstance(v, bool):
        return not v
    return number if number is not None and is_num(v) else v


def probe_values(v, contrasts=(), rows=()):
    """[(name, value)] of the right type and shape that a module depending on this container or text has reason to
    refuse: what the fact looks like when it is honestly bad.
      flipped, huge, tiny, zero   the content with its booleans flipped (and its numbers at 10^9, -10^9, 0)
      unknown texts, empty texts   every text in it another text, or ""
      seen in a test  a value another input of the module's tests holds at the same place (contrasts)
      row added       one more row: the module's own reads of a row (rows), each fact false, true or a text
      emptied         nothing in it"""
    out = []
    if isinstance(v, str):
        out += [("seen in a test", c) for c in contrasts] + [("unknown text", MARK), ("empty text", "")]
    elif isinstance(v, (dict, list)):
        out += [("flipped", swap(v)), ("huge", swap(v, 10**9)), ("tiny", swap(v, -10**9)), ("zero", swap(v, 0)),
                ("unknown texts", swap(v, text=MARK)), ("empty texts", swap(v, text=""))]
        out += [("seen in a test", c) for c in contrasts]
        if isinstance(v, list):
            out += [("row added", v + [r]) for r in rows]
            if not v or all(isinstance(x, str) for x in v):
                out.append(("row added", v + [MARK]))
        out.append(("emptied", type(v)()))
    elif v is None:
        out += [("seen in a test", c) for c in contrasts]
    seen, uniq = [json.dumps(v, sort_keys=True)], []
    for name, x in out:
        key = json.dumps(x, sort_keys=True)
        if key not in seen:
            seen.append(key)
            uniq.append((name, x))
    return uniq


def rows_read(refs, path, any_, document):
    """Rows for the list at `path` built from the input paths the module reads under it."""
    sub = set()
    want = collapse(path)
    for r in refs or ():
        if len(r) > len(want) and all(a == b or b == any_ for a, b in zip(want, r)) and r[len(want)] == any_:
            sub.add(tuple(r[len(want) + 1:]))
    if not sub:
        return []
    keyed = sorted(p for p in sub if p)
    return [document(keyed, leaf) if keyed else leaf for leaf in (False, True, MARK)]


def code_values(v, literals, cap=12):
    """[(name, value)]: the literals the code holds beside a text or a number, as values of that fact."""
    if isinstance(v, str):
        got = [x for x in literals if isinstance(x, str) and x != v]
    elif is_num(v):
        got = [x for x in literals if is_num(x) and x != v]
    else:
        got = []
    return [("a value the code names", x) for x in got[:cap]]


class Contrasts:
    """Values the module's test inputs hold, by place: index once, look up per fact."""

    def __init__(self, docs, cap=6, max_docs=400):
        self.cap, self.at = cap, {}
        for d in docs[:max_docs]:
            self._walk(d, ())

    def _walk(self, o, path):
        if path:
            self.at.setdefault(path, {}).setdefault(json.dumps(o, sort_keys=True), o)
        if isinstance(o, dict):
            for k, v in o.items():
                self._walk(v, path + (k,))
        elif isinstance(o, list):
            for v in o:
                self._walk(v, path + ("[]",))

    def get(self, path, v):
        """Up to `cap` other values of the same type at this place, the smallest first."""
        here = json.dumps(v, sort_keys=True)
        got = [(len(k), k, x) for k, x in self.at.get(collapse(path), {}).items()
               if k != here and (type(x) is type(v) or (v is None and x is not None))]
        return [x for _, _, x in sorted(got, key=lambda t: t[:2])[:self.cap]]


REQUEST_KEY = ("action", "operation")
REQUESTS = {"update": ("delete", "replace"), "UPDATE": ("DELETE",)}


def request_variants(fixtures, inputs):
    """[(candidate, document)]: each allowed update as a delete and as a replace, for the words the module's own test
    inputs use at that place. The document is a fixture only if the gate allows it."""
    used = {}
    for d in inputs:
        for p, v in text_leaves(d):
            if p[-1] in REQUEST_KEY:
                used.setdefault(collapse(p), set()).add(v)
    out = []
    for (pkg, name), d in fixtures:
        for p, v in text_leaves(d):
            for w in REQUESTS.get(v, ()):
                if w in used.get(collapse(p), ()):
                    out.append(((pkg, f"{name}~{w.lower()}"), put(d, p, w)))
    return out


def carries_mark(v):
    return MARK in json.dumps(v)


# ---------------------------------------------------------------- inputs a test writes inline
class Unresolved(Exception):
    pass


def inline_inputs(ast, package, rules, functions):
    """[(name, query text)] for each `with input as <expression>` in the rules of one parsed test file whose verdict
    is asked without other `with` targets. The text is a complete expression (imports and package rules written out
    in full, locals of the same body replaced by what they are assigned), so `/v1/query` can evaluate it: a literal,
    a rule of the test package, or a call such as object.union(base, {...}) or _with(base, {...}).
    Also returns how many expressions could not be written out (a loop variable, a comprehension).
      package     "a.b_test"        rules / functions   names the package defines"""
    imports = {}
    for i in ast.get("imports") or []:
        p = i["path"]["value"]
        if p[0].get("value") == "data":
            imports[i.get("alias") or p[-1]["value"]] = [x["value"] for x in p]
    out, unresolved, of_rule = [], 0, {}          # named by the test rule: test_x, test_x#2, ...

    def text(t, env, depth=0):
        if depth > 40:
            raise Unresolved
        k, v = t["type"], t.get("value")
        if k in ("string", "number", "boolean"):
            return json.dumps(v)
        if k == "null":
            return "null"
        if k == "array":
            return "[" + ", ".join(text(x, env, depth + 1) for x in v) + "]"
        if k == "object":
            return "{" + ", ".join(f"{text(a, env, depth + 1)}: {text(b, env, depth + 1)}" for a, b in v) + "}"
        if k == "set":
            return "{" + ", ".join(text(x, env, depth + 1) for x in v) + "}" if v else "set()"
        if k == "var":
            if v in env:
                return text(env[v], {n: x for n, x in env.items() if n != v}, depth + 1)
            if v in rules:
                return full([package_root, *package.split(".")[1:], v])
            raise Unresolved
        if k == "ref":
            head = v[0]
            if head["type"] != "var" or head["value"] == "input":
                raise Unresolved
            rest = "".join(f"[{text(x, env, depth + 1)}]" for x in v[1:])
            n = head["value"]
            if n == "data":
                return "data" + rest
            if n in imports:
                return full(imports[n][1:]) + rest
            inner = text(head, env, depth + 1)
            return (inner if inner.startswith("data") else f"({inner})") + rest
        if k == "call":
            op = v[0]["value"]
            names = [x.get("value") for x in op]
            args = ", ".join(text(x, env, depth + 1) for x in v[1:])
            if len(names) == 1 and names[0] in functions:
                return f"{full(package.split('.') + names)}({args})"
            if names[0] in imports:
                return f"{full(imports[names[0]][1:] + names[1:])}({args})"
            return f"{'.'.join(names)}({args})"
        raise Unresolved

    package_root = package.split(".")[0]

    def full(parts):
        return "data" + "".join(f"[{json.dumps(p)}]" for p in parts)

    def walk(node, env, name):
        nonlocal unresolved
        if isinstance(node, list):
            if node and all(isinstance(x, dict) and "terms" in x for x in node):      # a body: locals first
                env = dict(env)
                for x in node:
                    ts = x["terms"]
                    if (isinstance(ts, list) and len(ts) == 3 and ts[0].get("type") == "ref"
                            and ts[0]["value"][0].get("value") in ("assign", "eq") and ts[1].get("type") == "var"
                            and not x.get("with")):
                        env.setdefault(ts[1]["value"], ts[2])
            for x in node:
                walk(x, env, name)
            return
        if not isinstance(node, dict):
            return
        withs = node.get("with") or []
        if len(withs) == 1 and [x.get("value") for x in withs[0]["target"]["value"]] == ["input"]:
            try:
                q = text(withs[0]["value"], env)
                of_rule[name] = of_rule.get(name, 0) + 1
                out.append((name if of_rule[name] == 1 else f"{name}#{of_rule[name]}", q))
            except Unresolved:
                unresolved += 1
        for x in node.values():
            walk(x, env, name)

    for r in ast.get("rules") or []:
        ref = r.get("head", {}).get("ref") or [{}]
        walk(r, {}, str(r.get("head", {}).get("name") or ref[0].get("value")))
    return out, unresolved


def names_of(ast):
    """(rules, functions) a parsed file defines."""
    rules, functions = set(), set()
    for r in ast.get("rules") or []:
        h = r.get("head") or {}
        n = h.get("name") or (h.get("ref") or [{}])[0].get("value")
        if n:
            (functions if h.get("args") else rules).add(n)
    return rules, functions
