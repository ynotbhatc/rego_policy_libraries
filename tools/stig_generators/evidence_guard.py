#!/usr/bin/env python3
"""Derive, from a STIG module itself, which of the facts its rules read must be readable, and write that guard.

    python3 tools/stig_generators/evidence_guard.py benchmarks/stig/apache_tomcat_9 [...]            # rewrite the guard
    python3 tools/stig_generators/evidence_guard.py --check benchmarks/stig/apache_tomcat_9 [...]    # change nothing

Needs `opa` (PATH or $OPA), no DISA catalog: it works on the generated module and its tests. The generators call
guard() as their last step, so a fact that a rule reads without a guard stops the build.

No path is listed by hand. The facts come from the module (scripts/input_refs.py follows `input` through every rule,
helper, Not Applicable clause and exemption), the documents from the module's own tests (the green fixture and every
input a test writes). Three sweeps look for a rule that passes BECAUSE evidence is damaged:

  masked    a rule is Open on a test input; each value it reads there is replaced by one that cannot be read (null, text, a
            number, {}, a list or an object around it) or its key is removed. The rule must stay Open.
  sibling   a rule passes on a test input; an entry that cannot be read is put beside the good ones in every list and
            map it looks through. The rule must become Open.
  shape     a rule passes on a test input; each value it reads is replaced by a value of another kind, and each field of an
            entry is removed. The rule must become Open.
  rows      a rule passes on a list of texts and is Open on the empty list; the list of one blank row must be Open too
            (a blank row is no row).
  unknown   a rule is Open on a test input; a text of a field that the module itself names (a value it compares with) is
            replaced by one that no enumeration holds. The rule must stay Open: an unknown word must not hide the fault.
            Only the places listed in ENUMS (evidence_accepted.py) are swept: there the guard gets the documented values.

Every place where a rule passes gets a constraint (the kinds seen there when the rule passes on good evidence; not blank;
required), the module is written again with the constraints and swept again, until nothing passes. A place that no
constraint can settle stops the build. A finding whose rule reads an unreadable fact is Open, "<id>: evidence invalid —
<fact> cannot be read", whichever branch of the rule would have passed.

ACCEPTED holds the places where passing is right: a default the product documents, a list whose members may be any text.
"""
import fnmatch
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import bad_input_shapes as shapes  # noqa: E402
import input_refs  # noqa: E402
from evidence_accepted import ACCEPTED, ENUMS  # noqa: E402

ANY = input_refs.ANY
TREE = "**"                                          # any element of a recursive tree (a parsed XML file)
PASSING = {"Not_a_Finding", "Not_Applicable"}
SKIP = {"_collected", "_unreadable", "_readers", "_judged"}      # they look at a fact to judge it, not to decide a rule
MARK = "zz_unreadable"
SCALAR = {"text": "string", "number": "number"}      # damage that puts another scalar in place of one
SLICE = 15                                           # cases per generated test
BEGIN = "# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──"
END = "# ── end of the evidence guard ──"
KIND = {dict: "object", list: "array", str: "string", bool: "boolean", int: "number", float: "number", type(None): "null"}


def is_json(x):
    try:
        return isinstance(json.loads(x), str)
    except ValueError:
        return False


def kind(v):
    return KIND[type(v)]


def opa(query, doc, files):
    cmd = [os.environ.get("OPA", "opa"), "eval", "-I", "-f", "json"]
    for f in files:
        cmd += ["-d", str(f)]
    r = subprocess.run(cmd + [query], input=json.dumps(doc), capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"evidence_guard: opa eval failed: {r.stderr[:900]}{r.stdout[:900]}")
    res = json.loads(r.stdout).get("result")
    return res[0]["expressions"][0]["value"] if res else None


def name_of(pattern):
    """ad.groups[][].sid"""
    out = ""
    for k in pattern:
        out += ANY if k == ANY else ("." if out else "") + str(k) if re.fullmatch(r"[A-Za-z_][\w-]*", str(k)) else f"[{json.dumps(k)}]"
    return out


def tree_keys(docs):
    """the key sets of recursive nodes (a parsed XML element: an object with a list of objects that have the same keys)"""
    found = set()

    def walk(v):
        if isinstance(v, dict):
            ks = frozenset(v)
            if any(isinstance(x, list) and x and all(isinstance(y, dict) and frozenset(y) == ks for y in x) for x in v.values()):
                found.add(ks)
        for x in v.values() if isinstance(v, dict) else v if isinstance(v, list) else ():
            walk(x)

    for d in docs.values():
        walk(d)
    return found


def nodes(v, at, trees):
    """every element of a recursive tree, with what it holds"""
    if not isinstance(v, dict) or frozenset(v) not in trees:
        return
    yield at, (TREE,)
    for k, x in v.items():
        yield at + (k,), (TREE, k)
        if isinstance(x, dict):
            for a in x:
                yield at + (k, a), (TREE, k, ANY)
        elif isinstance(x, list):
            for i, y in enumerate(x):
                yield from nodes(y, at + (k, i), trees)


def places(doc, paths, trees):
    """{concrete place: pattern} for every value of doc that a read path covers, the containers on the way included"""
    out = {}

    def walk(node, path, at, pat):
        if at:
            out.setdefault((at, pat), None)
        if not path:
            for a, p in nodes(node, at, trees):
                if a != at:
                    out.setdefault((a, pat + p), None)
            return
        k, rest = path[0], path[1:]
        if k == ANY:
            for x in range(len(node)) if isinstance(node, list) else node if isinstance(node, dict) else ():
                walk(node[x], rest, at + (x,), pat + (ANY,))
        elif isinstance(node, dict) and k in node:
            walk(node[k], rest, at + (k,), pat + (k,))

    for p in paths:
        walk(doc, p, (), ())
    return list(out)


def replaced(v, a_map=False):
    """values that cannot be read where v stood; never the same statement in another spelling"""
    yield "null", None
    if isinstance(v, str):
        yield "number", 7
        yield "blank", ""
        yield "in an object", {"name": v}
        yield "in a list", [v]
    elif isinstance(v, (bool, int, float)):
        yield "text", "unreadable"
        yield "in a list", [v]
    else:
        yield "text", "unreadable"
        yield "number", 7
        yield "in a list", [v]
        if isinstance(v, list) and v:
            yield "as an object", {"0": v[0]}
        if isinstance(v, dict) and v and not a_map:    # a map without entries says there are none
            yield "empty object", {}


def siblings(v):
    """the list or map v with one unreadable entry beside the good ones"""
    members = v if isinstance(v, list) else list(v.values())
    good = {kind(x) for x in members}
    for label, x in (("null", None), ("blank", ""), ("text", "unreadable"), ("empty object", {}), ("number", 7), ("object", {"name": MARK})):
        if label in ("text", "object", "number", "null") and (kind(x) in good or not good and label == "text"):
            continue                                   # a text beside texts can be read, an object beside objects as well
        yield label, x, v + [x] if isinstance(v, list) else {**v, MARK: x}


class Module:
    def __init__(self, directory):
        self.dir = pathlib.Path(directory).resolve()
        self.name = self.dir.name
        regos = sorted(self.dir.rglob("*.rego"))
        self.own = self.dir / "tests" / f"test_{self.name}_unreadable_evidence.rego"      # written by guard(), never read
        self.tests = [f for f in regos if ("tests" in f.parts or f.name.startswith("test_")) and f != self.own]
        self.text = {f: f.read_text() for f in regos if f not in self.tests and f != self.own}
        self.bare = {f: strip_guard(t) for f, t in self.text.items()}
        self.literals = {json.loads(x) for t in self.bare.values() for x in re.findall(r'"(?:[^"\\\n]|\\.)*"', t) if is_json(x)}
        self.tmp = tempfile.TemporaryDirectory()
        self.files = self.write(self.bare)
        asts = input_refs.parse_sources({str(f): t for f, t in self.bare.items()})
        self.scan = input_refs.Scan(asts)
        self.scan.run()
        graph = input_refs.rule_graph(self.scan)
        self.graph = {k: {d for d in v if d[1] not in SKIP} for k, v in graph.items() if k[1] not in SKIP}
        self.ids = {}                                  # file -> {stig_id: read paths}
        self.rule_of = {}                              # file -> {stig_id: name of its finding rule}
        self.pkg = {}
        for f, a in asts.items():
            names = {input_refs._rule_name(r) for r in a.get("rules") or []}
            if "findings" not in names or not any(n.startswith("finding_") for n in names):
                continue
            f = pathlib.Path(f)
            p = ".".join(input_refs._pkg(a))
            ids = opa('{o.stig_id: n | some n, o in data.%s; startswith(n, "finding_")}' % p, {}, self.files)
            self.pkg[f] = p
            self.rule_of[f] = ids
            self.ids[f] = {}
            for sid, rule in ids.items():
                paths = input_refs.reachable_paths(self.scan, self.graph, (tuple(p.split(".")), rule))
                self.ids[f][sid] = [x for x in paths if x and x[0] not in ("attest", "system_info")]

        # tests that fail on the module without its guard: their input is evidence that cannot be read
        r = subprocess.run([os.environ.get("OPA", "opa"), "test", "--format", "json", *map(str, self.files + self.tests)], capture_output=True, text=True)
        self.wrong = {x["name"] for x in json.loads(r.stdout or "[]") if x.get("fail")}

    def write(self, texts):
        out = []
        for f, t in texts.items():
            g = pathlib.Path(self.tmp.name) / f.relative_to(self.dir)
            g.parent.mkdir(parents=True, exist_ok=True)
            g.write_text(t)
            out.append(g)
        return out

    def inputs(self):
        """{name: document}: the object rules of the test packages and what each test writes inline"""
        asts = input_refs.parse_sources({str(f): f.read_text() for f in self.tests})
        by_pkg = {}
        for a in asts.values():
            by_pkg.setdefault(".".join(input_refs._pkg(a)), []).append(a)
        out, files = {}, self.files + self.tests
        for p, group in by_pkg.items():
            rules = opa(f"data.{p}", {}, files) or {}
            out.update({n: v for n, v in rules.items() if isinstance(v, dict) and v and not n.startswith("test_")})
            defs, fns, queries = set(), set(), []
            for a in group:
                for r in a.get("rules") or []:
                    (fns if r["head"].get("args") else defs).add(input_refs._rule_name(r))
            for a in group:
                queries += shapes.inline_inputs(a, p, defs, fns)[0]
            for i in range(0, len(queries), 150):
                part = queries[i:i + 150]
                q = "[x | some x in [" + ", ".join(f'object.get({{"v": v | v := {e}}}, "v", null)' for _, e in part) + "]]"
                for (n, _), v in zip(part, opa(q, {}, files) or []):
                    if isinstance(v, dict) and v:
                        out.setdefault(n, v)
        return out

    def statuses(self, f, files, docs):
        out, size = [], 400
        q = ("[s | some d in input.docs; fs := data.%s.findings with input as d; "
             "s := {x.stig_id: x.status | some x in fs}]" % self.pkg[f])
        for i in range(0, len(docs), size):
            got = opa(q, {"docs": docs[i:i + size]}, files)
            if got is None or len(got) != len(docs[i:i + size]):
                raise SystemExit(f"evidence_guard: {self.pkg[f]} gives no findings for some document")
            out += got
        return out


def cases(m, f, docs, base, kinds):
    """the damaged documents: [(rule, sweep, damage, pattern, test input, document)]"""
    out, seen = [], set()

    def add(sid, how, damage, pat, n, doc, v, at=()):
        made = {"in a list": "array", "in an object": "object", "as an object": "object"}.get(damage)
        if made and made != kind(v) and made in kinds.get(pat, ()):
            return                                     # good evidence has that kind there as well: another valid form
        key = (sid, how, damage, pat, json.dumps(v, sort_keys=True)[:200] if how == "masked" else "", at if damage == "unknown" and how == "masked" else ())
        if key not in seen:
            seen.add(key)
            out.append((sid, how, damage, pat, n, doc))

    for n, st in zip(docs, base):
        d = docs[n]
        if len(st) > 3 and sum(s == "Open" for s in st.values()) > len(st) / 2:
            continue                                   # an empty or fragment input shows nothing about one fact
        for sid, s in st.items():
            for at, pat in places(d, m.ids[f][sid], m.trees):
                v = shapes.get(d, at)
                box = isinstance(v, (dict, list))
                through = any(len(p) > len(pat) and p[:len(pat)] == pat and p[len(pat)] == ANY for p in m.ids[f][sid])
                if s == "Open" and (TREE in pat or pat[-1] == ANY and not box) and ident(sid) not in n and n.startswith("test_"):
                    continue                           # a line or element of a parsed file: the inputs written for this rule are enough
                if s == "Open":
                    if v is not None and kind(v) in kinds.get(pat, {kind(v)}):     # a value of the wrong kind is damage already
                        for label, x in replaced(v, through):
                            if TREE in pat and (label == "empty object" or label == "blank" and pat[-1] == ANY):
                                continue               # an element without attributes, an attribute set to ""
                            add(sid, "masked", label, pat, n, shapes.put(d, at, x), v)
                        if enumerable(v, pat, m) and TREE not in pat:
                            add(sid, "masked", "unknown", pat, n, shapes.put(d, at, shapes.UNKNOWN), v, at)     # it hides the fault
                    if pat[-1] not in (ANY, TREE):                 # an entry that is not there is another system, not damage
                        add(sid, "masked", "removed", pat, n, shapes.put(d, at, None, drop=True), v)
                elif s in PASSING and not box and TREE not in pat and n.split("#")[0] not in m.wrong:
                    for label, x in replaced(v):
                        if v is not None and label != "blank" and (sid, "shape", label, pat, "", ()) not in seen:
                            add(sid, "shape", label, pat, n, shapes.put(d, at, x), v)
                    if ANY in pat and pat[-1] != ANY and (sid, "shape", "removed", pat, "", ()) not in seen:
                        add(sid, "shape", "removed", pat, n, shapes.put(d, at, None, drop=True), v)
                elif s in PASSING and box and n.split("#")[0] not in m.wrong:
                    for label, x in replaced(v):
                        if label != "empty object" and (sid, "shape", label, pat, "", ()) not in seen:
                            add(sid, "shape", label, pat, n, shapes.put(d, at, x), v)
                    if isinstance(v, list) and v and all(isinstance(x, str) for x in v) and (sid, "shape", "blank rows", pat + (ANY,), "", ()) not in seen:
                        add(sid, "shape", "blank rows", pat + (ANY,), n, shapes.put(d, at, [""]), v)
                        add(sid, "probe", "no rows", pat + (ANY,), n, shapes.put(d, at, []), v)
                    if through or isinstance(v, list):
                        for label, x, w in siblings(v):
                            if (sid, "sibling", label, pat + (ANY,), "", ()) not in seen:
                                add(sid, "sibling", label, pat + (ANY,), n, shapes.put(d, at, w), v)
    return out


def enumerable(v, pat, m):
    """a text that a field holds, that the module names (a value it compares with) and whose values the product documents
    (ENUMS). A member of a list is a name (a package, a directive, an account), and another name is another thing; a field
    without a documented enumeration is a name as well until someone writes its values down."""
    return isinstance(v, str) and bool(v.strip()) and v in m.literals and pat[-1] not in (ANY, TREE) and enum_of(m.name, pat) is not None


def ident(sid):
    return re.sub(r"\W", "_", sid.lower())


def speaks_for(m, f, n, sid):
    """a test written for one rule says nothing about the facts of another rule that happens to pass on its input"""
    return ident(sid) in n or not any(ident(x) in n for x in m.ids[f])


def observed(m, f, docs, base):
    """{pattern: kinds of the values there when a rule that reads them passes on good evidence}, and the patterns seen blank"""
    kinds, other, blank = {}, {}, set()               # other: seen only where no rule passes (a list that is empty when all is well)
    for n, st in zip(docs, base):
        if n.split("#")[0] in m.wrong:
            continue
        for sid, s in st.items():
            into = kinds if s == "Not_a_Finding" and speaks_for(m, f, n, sid) else other
            for at, pat in places(docs[n], m.ids[f][sid], m.trees):
                v = shapes.get(docs[n], at)
                into.setdefault(pat, set()).add(kind(v))
                if isinstance(v, list):
                    for x in v:
                        into.setdefault(pat + (ANY,), set()).add(kind(x))
                        if into is kinds and isinstance(x, str) and not x.strip():
                            blank.add(pat + (ANY,))
                if into is kinds and (v == {} or isinstance(v, str) and not v.strip()):
                    blank.add(pat)
    return {**{p: k - {"null"} or k for p, k in other.items()}, **kinds}, blank


def shown(m, f, docs, base, kinds, blank, pat, damage, memo):
    """good evidence in the module's own tests has this very shape there (an absent key, a blank text, null), and a rule that
    reads it passes: the test says it is right"""
    if {"text": "string", "number": "number", "null": "null"}.get(damage) in kinds.get(pat, ()):
        return True
    if damage == "removed":
        if TREE in pat:
            return False
        if pat not in memo:
            memo[pat] = always(m, f, docs, base, pat[:-1], pat[-1])
        return not memo[pat]
    return damage in ("blank", "empty object", "blank rows") and pat in blank


def fields_read(m, f, sid, pat):
    """the keys a rule reads of an object at pat"""
    return {p[len(pat)] for p in m.ids[f][sid] if len(p) > len(pat) and p[:len(pat)] == pat and p[len(pat)] != ANY}


def enum_key(platform, pat):
    for k in ENUMS:
        if k[0] == platform and fnmatch.fnmatchcase(name_of(pat).replace("[", "<").replace("]", ">"), k[1].replace("[", "<").replace("]", ">")):
            return k
    return None


def enum_of(platform, pat):
    """the values the product documents for a text at pat (ENUMS), or None"""
    for (p, glob), (values, _why, *sep) in ENUMS.items():
        if p == platform and fnmatch.fnmatchcase(name_of(pat).replace("[", "<").replace("]", ">"), glob.replace("[", "<").replace("]", ">")):
            return (tuple(sorted(values)), sep[0] if sep else None)
    return None


def is_accepted(platform, sid, pat, damage, used):
    for i, (p, s, glob, dmg, _) in enumerate(ACCEPTED):
        if p == platform and s in (sid, "*") and dmg in (damage, "*") and fnmatch.fnmatchcase(name_of(pat).replace("[", "<").replace("]", ">"), glob.replace("[", "<").replace("]", ">")):
            used.add(i)
            return True
    return False


# ── the Rego ──────────────────────────────────────────────────────────────────────────────────────
def step(expr, k):
    return f"{expr}.{k}" if re.fullmatch(r"[A-Za-z_]\w*", k) and k not in REGO_WORDS else f"{expr}[{json.dumps(k)}]"


REGO_WORDS = {"as", "default", "else", "every", "false", "if", "import", "in", "not", "null", "package", "some", "true", "with", "contains", "input", "data"}


def binding(pattern):
    """(lines, expression) that bind every value at pattern"""
    lines, expr, n = [], "input", 0
    for k in pattern:
        if k == ANY:
            n += 1
            lines.append(f"\tsome v{n} in {expr}")
            expr = f"v{n}"
        else:
            expr = step(expr, k)
    return lines, expr


def guard_text(limits, readers):
    out = [BEGIN,
           "# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule",
           "# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.", ""]
    for pat, lim in sorted(limits.items(), key=lambda x: name_of(x[0])):
        head = f"_unreadable contains {json.dumps(name_of(pat))} if {{"
        lines, expr = binding(pat)
        if lim.get("tree"):
            checks = []
            for k, (kd, may_blank, inner) in sorted(lim["tree"].items()):
                checks.append(f'\ttype_name({step("x", k)}) == "{kd}"')
                if kd == "string" and not may_blank:
                    checks.append(f'\ttrim_space({step("x", k)}) != ""')
                if kd == "object" and inner:
                    checks.append(f"\tevery y in {step('x', k)} {{ type_name(y) in {{{', '.join(json.dumps(i) for i in inner)}}} }}")
            fn = "_element_ok" if len({json.dumps(x["tree"], sort_keys=True) for x in limits.values() if x.get("tree")}) == 1 else "_element_ok_" + re.sub(r"\W+", "_", name_of(pat)).strip("_")
            out += [head, *lines, f"\twalk({expr}, [at, x])", "\t_element_place(at)", f"\tnot {fn}(x)", "}", ""]
            if "_element_place([])" not in out:
                out += ["# an element of a parsed file: the root, or a member of a list", "_element_place([])", "",
                        "_element_place(at) if is_number(at[count(at) - 1])", ""]
            if f"{fn}(x) if {{" not in out:
                out += [f"{fn}(x) if {{", *checks, "}", ""]
        if lim.get("kinds"):
            body = lines if pat[-1] == ANY else lines + [f"\tv := {expr}"]
            v = expr if pat[-1] == ANY else "v"
            ks = ", ".join(json.dumps(k) for k in sorted(lim["kinds"]))
            out += [head, *body, f"\tnot type_name({v}) in {{{ks}}}", "}", ""]
        if lim.get("anyof"):
            out += [head, *lines, f"\tcount(object.keys({expr}) & {{{', '.join(json.dumps(k) for k in lim['anyof'])}}}) == 0", "}", ""]
        if lim.get("nonempty"):
            out += [head, *lines, f"\tcount({expr}) == 0", "}", ""]
        if lim.get("nonblank"):
            out += [head, *lines, f'\ttrim_space({expr}) == ""', "}", ""]
        if lim.get("rows"):                            # a list whose only rows are blank texts
            up, xs = binding(pat[:-1])
            out += [head, *up, f"\tcount({xs}) > 0", f"\tevery x in {xs} {{", "\t\tis_string(x)", '\t\ttrim_space(x) == ""', "\t}", "}", ""]
        if lim.get("enum"):                            # a text outside the values the product documents
            body = lines if pat[-1] == ANY else lines + [f"\tv := {expr}"]
            v = expr if pat[-1] == ANY else "v"
            values, sep = lim["enum"]
            each = [f"\tsome w in split({v}, {json.dumps(sep)})", "\tnot trim_space(w) in"] if sep else [f"\tnot {v} in"]
            each[-1] += f" {{{', '.join(json.dumps(x) for x in values)}}}"
            out += [head, *body, f"\tis_string({v})", *each, "}", ""]
        if lim.get("required"):
            lines, expr = binding(pat[:-1])
            out += [head, *lines, f"\tnot {json.dumps(pat[-1])} in object.keys({expr})", "}", ""]
    out += ["# the rules that read each of those places", "_readers := {"]
    for pat in sorted(limits, key=name_of):
        out.append(f"\t{json.dumps(name_of(pat))}: {{{', '.join(json.dumps(s) for s in sorted(readers[pat]))}}},")
    out += ["}", "", "_judged(f) := object.union(f, {", '\t"status": "Open",',
            '\t"detail": sprintf("%s: evidence invalid — %s cannot be read", [f.stig_id, concat(", ", facts)]),', "}) if {",
            '\tf.status in {"Not_a_Finding", "Not_Applicable"}', "\tfacts := [u | some u in _unreadable; f.stig_id in _readers[u]]", "\tcount(facts) > 0", "}", "",
            "else := f", END, ""]
    return "\n".join(out)


LISTS = re.compile(r"^(\w*findings) := \[\n((?:\t\w+,?\n)+)\]$", re.M)
JUDGED = re.compile(r"^(\w*findings) := \[_judged\(f\) \|\n\tsome f in \[\n((?:\t\t\w+,?\n)+)\t\]\n\]$", re.M)


def strip_guard(text):
    if BEGIN in text:
        a, b = text.index(BEGIN), text.index(END) + len(END)
        text = text[:a] + text[b:].lstrip("\n")
        text = JUDGED.sub(lambda k: f"{k.group(1)} := [\n{k.group(2).replace(chr(9) * 2, chr(9))}]", text)
    return text


def with_guard(text, limits, readers):
    if not limits:
        return text
    first = LISTS.search(text)
    if not first:
        raise SystemExit("evidence_guard: the module has no `findings := [...]` list to guard")
    text = LISTS.sub(lambda k: f"{k.group(1)} := [_judged(f) |\n\tsome f in [\n{k.group(2).replace(chr(9), chr(9) * 2)}\t]\n]", text)
    i = LISTS_OR_JUDGED(text)
    return text[:i] + guard_text(limits, readers) + "\n" + text[i:]


def LISTS_OR_JUDGED(text):
    i = JUDGED.search(text).start()
    while text[:i].rstrip("\n").rsplit("\n", 1)[-1].startswith("#"):      # a comment above the list stays with it
        i = text[:i].rstrip("\n").rfind("\n") + 1
    return i


def fmt(text):
    r = subprocess.run([os.environ.get("OPA", "opa"), "fmt"], input=text, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"evidence_guard: opa fmt: {r.stderr[:500]}")
    return r.stdout


def derive(m, f, docs, used, verbose=False):
    """({pattern: limits}, {pattern: rules}, proofs) for one package, or stop when a place cannot be settled"""
    base = m.statuses(f, m.files, list(docs.values()))
    kinds, blank = observed(m, f, docs, base)
    jobs = [j for j in cases(m, f, docs, base, kinds)]
    limits, readers, proofs, files, memo, total = {}, {}, {}, m.files, {}, len(jobs)
    for pat in {p for ps in m.ids[f].values() for p in ps}:   # a documented enumeration holds wherever a rule reads it,
        values = enum_of(m.name, pat)                          # whatever the tests happen to exercise
        if values and pat[-1] != TREE:
            limits.setdefault(pat, {})["enum"] = values
            readers[pat] = {sid for sid, ps in m.ids[f].items() if any(p[:len(pat)] == pat or pat[:len(p)] == p for p in ps)}
            m.enum_used.add(enum_key(m.name, pat))
    for rnd in range(6):
        got = m.statuses(f, files, [j[5] for j in jobs]) if jobs else []
        if rnd == 0:                                   # a list of one blank row is damage only where the empty list is Open
            no_rows = {(j[0], j[3], j[4]) for j, st in zip(jobs, got) if j[1] == "probe" and st.get(j[0]) == "Open"}
            jobs, got = [j for j in jobs if j[1] != "probe"], [st for j, st in zip(jobs, got) if j[1] != "probe"]
            total = len(jobs)
        wrong = [(j, st[j[0]]) for j, st in zip(jobs, got) if st.get(j[0]) in PASSING
                 and (j[2] != "blank rows" or (j[0], j[3], j[4]) in no_rows)
                 and not (j[2] == "object" and "object" in kinds.get(j[3], ()) and not fields_read(m, f, j[0], j[3]))
                 and not shown(m, f, docs, base, kinds, blank, j[3], j[2], memo) and not is_accepted(m.name, j[0], j[3], j[2], used)]
        if verbose:
            print(f"  {m.pkg[f]} round {rnd}: {len(jobs)} damaged documents, {len(wrong)} passes")
        if not wrong:
            return limits, readers, proofs, total
        tried, jobs = jobs, [j for j, _ in wrong]                   # a constraint only ever opens a rule: what is Open stays Open
        if rnd == 0:                                   # a text or a number that the rules refuse by themselves needs no limit:
            passed = {(j[3], SCALAR.get(j[2])) for j, _ in wrong}                  # the rule may read both ("1" and 1)
            refused = {(j[3], SCALAR[j[2]]) for j, _ in zip(tried, got) if j[2] in SCALAR} - passed
        stuck, before = [], json.dumps([[name_of(p), {k: sorted(x) if isinstance(x, set) else x for k, x in l.items()}] for p, l in limits.items()])
        for (sid, how, damage, pat, n, doc), s in wrong:
            if TREE in pat or damage in ("object", "empty object") and tree_at(pat, kinds):
                pat = pat[:pat.index(TREE)] if TREE in pat else pat
                limits.setdefault(pat, {})["tree"] = node_shape(pat, kinds, blank)
                proofs.setdefault(pat, []).append((sid, how, damage, n, doc))
                continue
            lim = limits.setdefault(pat, {})
            ok = kinds.get(pat)
            if not ok and pat[-1] == ANY:              # a list no test fills: entries whose fields are read, else names
                ok = {"object"} if fields_read(m, f, sid, pat) else {"string"}
            if damage == "removed":
                lim["required"] = True
            elif damage == "blank rows":
                lim["rows"] = True
            elif damage == "unknown":
                values = enum_of(m.name, pat)
                if values:
                    lim["enum"] = values
                else:
                    stuck.append((sid, how, damage, pat, n, s))
            elif damage == "blank" and ok and "string" in ok:
                lim["nonblank"] = True
            elif damage == "in a list" and ok and "array" in ok:
                pat = pat + (ANY,)
                lim = limits.setdefault(pat, {})
                lim["kinds"] = set(kinds.get(pat) or {"string"})
            elif damage in ("empty object", "object") and ok and "object" in ok:
                stuck.append((sid, how, damage, pat, n, s))       # settled when a key inside it is required
            elif ok:
                lim["kinds"] = set(ok) | {k for k in SCALAR.values() if (pat, k) in refused and ok & set(SCALAR.values())} | ({"null"} if is_accepted(m.name, sid, pat, "null", used) else set())
            else:
                stuck.append((sid, how, damage, pat, n, s))
            if not lim:
                del limits[pat]
            if sid:
                proofs.setdefault(pat, []).append((sid, how, damage, n, doc))
        for j in stuck:                                # an object without its keys: require the keys every good one has
            keys = [p[len(j[3])] for p in m.ids[f][j[0]] if len(p) > len(j[3]) and p[:len(j[3])] == j[3] and p[len(j[3])] != ANY]
            if j[2] in ("empty object", "object"):
                need = [k for k in sorted(set(keys)) if always(m, f, docs, base, j[3], k)
                        and not is_accepted(m.name, j[0], j[3] + (k,), "removed", used)]
                for k in need:
                    limits.setdefault(j[3] + (k,), {})["required"] = True
                if not need and j[2] == "empty object":
                    limits.setdefault(j[3], {})["nonempty"] = True
                elif not need and keys:                # no field is in every good entry: one of them has to be
                    limits.setdefault(j[3], {})["anyof"] = sorted(set(keys))
        after = json.dumps([[name_of(p), {k: sorted(x) if isinstance(x, set) else x for k, x in l.items()}] for p, l in limits.items()])
        if before == after:
            print(f"evidence_guard {m.name}: these rules pass on evidence that cannot be read, and no constraint settles them:")
            for (sid, how, damage, pat, n, _), s in sorted(wrong, key=lambda x: (x[0][0], name_of(x[0][3]))):
                print(f"  {sid} {how} {name_of(pat)} {damage}: {s} ({n}); good kinds {sorted(kinds.get(pat, []))}")
            raise SystemExit(1)
        for pat in limits:
            readers[pat] = {sid for sid, ps in m.ids[f].items() if any(p[:len(pat)] == pat or pat[:len(p)] == p for p in ps)}
        texts = dict(m.bare)
        src = f
        texts[src] = with_guard(m.bare[src], limits, readers)
        files = m.write(texts)
    raise SystemExit(f"evidence_guard {m.name}: no fixed point")


def tree_at(pat, kinds):
    return any(p[:len(pat) + 1] == pat + (TREE,) for p in kinds)


def node_shape(pat, kinds, blank):
    """{key: (kind, may be blank, kinds of the values inside)} of an element of the tree at pat"""
    out = {}
    for p, ks in kinds.items():
        if p[:len(pat) + 1] == pat + (TREE,) and len(p) == len(pat) + 2:
            if len(ks) != 1:
                raise SystemExit(f"evidence_guard: {name_of(p)} holds {sorted(ks)}; a tree element needs one kind per key")
            out[p[-1]] = (next(iter(ks)), p in blank, sorted(kinds.get(p + (ANY,), [])))
    return out


def always(m, f, docs, base, pat, key):
    """every object at pat that a passing rule reads has the key"""
    seen = False
    for n, st in zip(docs, base):
        if n.split("#")[0] in m.wrong:
            continue
        for sid, s in st.items():
            if s == "Not_a_Finding" and speaks_for(m, f, n, sid):
                for at, p in places(docs[n], m.ids[f][sid], m.trees):
                    v = shapes.get(docs[n], at)
                    if p == pat and isinstance(v, dict) and v:
                        seen = True
                        if key not in v:
                            return False
    return seen


def test_text(m, found, docs):
    """one table-driven test per package: each damaged input, and the rules that must be Open on it"""
    out = [f"package stig.{m.name}_unreadable_evidence_test", "", "import rego.v1", "",
           "# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an",
           "# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open."]
    for f, (limits, _, proofs, _) in found.items():
        rows = []
        for pat in sorted(proofs, key=name_of):
            best = {}
            for sid, how, damage, n, doc in proofs[pat]:
                best.setdefault(damage, (sid, n, doc))
            for damage, (sid, n, doc) in sorted(best.items()):
                rows.append((name_of(pat), damage, sid, n, doc))
        if not rows:
            continue
        green = max((n for n in docs if not n.startswith("test_")), key=lambda n: len(json.dumps(docs[n])))
        sect = m.pkg[f].split(".")[-1]
        out += ["", f"_{sect}_base := {json.dumps(docs[green])}", "", f"_{sect}_cases := ["]
        for pat, damage, sid, n, doc in rows:
            out.append("\t" + json.dumps({"at": pat, "damage": damage, "rule": sid, "finding": m.rule_of[f][sid],
                                           "patch": diff(docs[green], doc)}) + ",")
        out.append("]")
        for k in range(0, len(rows), SLICE):           # each case evaluates the finding of its own rule, not the whole module
            out += ["", f"test_{sect}_unreadable_evidence_is_open_{k // SLICE + 1} if {{", f"\tevery c in array.slice(_{sect}_cases, {k}, {k + SLICE}) {{",
                    f"\t\tf := data.{m.pkg[f]}._judged(data.{m.pkg[f]}[c.finding]) with input as json.patch(_{sect}_base, c.patch)",
                    "\t\tf.stig_id == c.rule", '\t\tf.status == "Open"', "\t}", "}"]
    return "\n".join(out) + "\n"


def diff(a, b, at=""):
    """the JSON patch that turns a into b"""
    esc = lambda k: str(k).replace("~", "~0").replace("/", "~1")
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for k in sorted(set(a) | set(b)):
            if k not in b:
                out.append({"op": "remove", "path": f"{at}/{esc(k)}"})
            elif k not in a:
                out.append({"op": "add", "path": f"{at}/{esc(k)}", "value": b[k]})
            else:
                out += diff(a[k], b[k], f"{at}/{esc(k)}")
        return out
    if isinstance(a, list) and isinstance(b, list) and len(b) >= len(a):
        out = []
        for i, x in enumerate(a):
            out += diff(x, b[i], f"{at}/{i}")
        return out + [{"op": "add", "path": f"{at}/-", "value": x} for x in b[len(a):]]
    return [] if a == b and kind(a) == kind(b) else [{"op": "replace", "path": at, "value": b}]


def guard(directory, check=False, verbose=False):
    if os.environ.get("EVIDENCE_GUARD") == "skip":     # while a table is being written; the --check run then says so
        print(f"evidence_guard {pathlib.Path(directory).name}: SKIPPED (EVIDENCE_GUARD=skip); run evidence_guard.py on it")
        return False
    m = Module(directory)
    m.enum_used = set()
    docs, used, found, ok = m.inputs(), set(), {}, True
    m.trees = tree_keys(docs)
    for f in m.pkg:
        found[f] = derive(m, f, docs, used, verbose)
        src = f
        limits, readers, _, _ = found[f]
        new = fmt(with_guard(m.bare[src], limits, readers))
        if new != m.text[src]:
            ok = False
            if check:
                print(f"evidence_guard {m.name}: {src.name} does not carry the derived guard; run evidence_guard.py on the directory")
            else:
                src.write_text(new)
    t = m.own
    if any(x[2] for x in found.values()):
        new = fmt(test_text(m, found, docs))
        if not t.exists() or t.read_text() != new:
            ok = False
            if not check:
                t.write_text(new)
    elif t.exists():
        ok = False
        if not check:
            t.unlink()
    if not check:
        r = subprocess.run([os.environ.get("OPA", "opa"), "test", str(m.dir)], capture_output=True, text=True)
        if r.returncode:
            print(r.stdout[-3000:])
            raise SystemExit(f"evidence_guard {m.name}: the module's tests fail with the derived guard")
    for k in ENUMS:
        if k[0] == m.name and k not in m.enum_used:
            print(f"evidence_guard {m.name}: the enumeration of {k[1]} matches no place a rule reads")
            ok = False
            if not check:
                raise SystemExit(1)
    for i, a in enumerate(ACCEPTED):
        if a[0] == m.name and i not in used:
            print(f"evidence_guard {m.name}: stale accepted line {a[:4]}")
            ok = False
            if not check:
                raise SystemExit(1)
    print(f"evidence_guard {m.name}: {sum(x[3] for x in found.values())} damaged documents, {sum(len(x[0]) for x in found.values())} guarded places")
    return ok


def P(path, value):
    """The green fixture with the value at <path> (a tuple) replaced: for the probes of the platform tables."""
    ptr = "/" + "/".join(str(x).replace("~", "~0").replace("/", "~1") for x in path)
    return f'json.patch(green_fixture, [{json.dumps({"op": "replace", "path": ptr, "value": value})}])'


if __name__ == "__main__":
    flags = {a for a in sys.argv[1:] if a.startswith("-")}
    done = [guard(d, "--check" in flags, "-v" in flags) for d in sys.argv[1:] if d not in flags]
    sys.exit(0 if all(done) or "--check" not in flags else 1)
