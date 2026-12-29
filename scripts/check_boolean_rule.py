#!/usr/bin/env python3
"""Keep the yes/no evidence rule from drifting (weekly audit 2026-11-24, remaining item).

The rule: only the boolean `true` passes a yes/no fact. Missing / null is "evidence missing ... not collected", any
other type is "evidence invalid ... is not a boolean (got <type>)", boolean false is the plain finding. Each package
carries its own small helper that does this, because the product loads the library one file at a time
(`make check-per-file-load`), so a policy file cannot import a shared helper package. The helper is therefore
copied, and this script keeps the copies from drifting:

  scripts/boolean_rule_templates/*.rego.tmpl   the canonical variants, small reviewed Rego snippets
  scripts/boolean_rule_templates/manifest.json which policy file carries which variant, and which rule is the root

A copy is the helper cluster of a file: a root rule (a function or value rule whose name matches NAME_RE and that
reads a fact as a boolean: it calls is_boolean/type_name or compares with a boolean literal) plus every function or
value rule of the same file it calls, transitively. Its identity is the normalized parse of that cluster
(`opa parse --format json`): local variables are numbered by first use, the cluster's rule names are replaced by
their position (so a copy may name its rules anything), message strings are reduced to the count of their
placeholders; everything else is compared exactly: operators, literals, `not`, `else`, the order of expressions.
A helper whose `== true` becomes a truthiness test, whose is_boolean guard is dropped, or that tests a possibly
undefined path with `not` therefore no longer matches its template.

    python3 scripts/check_boolean_rule.py --check            # exit 1 on drift, an unregistered helper, a dead entry
    python3 scripts/check_boolean_rule.py --list             # variants, their files and root rules
    python3 scripts/check_boolean_rule.py --write            # register new copies; fails on drift of a registered one
    python3 scripts/check_boolean_rule.py --write --accept-changes   # also re-register changed copies (review the diff)
    python3 scripts/check_boolean_rule.py --self-test        # mutate a temp copy three ways: each must be caught

Adding a yes/no fact: CONTRIBUTING.md, "Yes/no facts".
"""
from __future__ import annotations
import argparse, collections, concurrent.futures as cf, hashlib, json, os, pathlib, re, shutil, subprocess, sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "scripts" / "boolean_rule_templates"
MANIFEST = TEMPLATES / "manifest.json"
TREES = ["benchmarks", "frameworks", "governance", "enforcement", "threat_detection", "crosswalk", "golden"]
TEST_RE = re.compile(r"(^|/)(test_[^/]*|[^/]*_test\.rego)$|/tests/")
# names that read as a boolean-evidence helper; the rule must also read a fact as a boolean (SEMANTIC)
NAME_RE = re.compile(r"^_(\w*_)?(bool|boolean|booleans|problem|unmet|finding|attestation_problem|attested|attested_bool|"
                     r"satisfied_bool|applicable_bool|evidence_note|ev_item|typed|mistyped|readable|not_boolean|"
                     r"bool_\w+|\w+_bool|\w+_problem)$")
# the wording an evidence message is recognised by; the normalized text reduces every message to its placeholder
# count, so a copy must also carry the same set of these markers as its template (a message that stops naming the
# problem is drift too)
MARKERS = ("evidence missing", "evidence invalid", "not collected", "not a boolean", "must be true or false",
           "is not an object", "not attested")
PURE_NODES = 120
MAX_NODES = 700          # a callee larger than this is a table or a module body, not part of a helper
# a callee joins the cluster when it reads a fact as a boolean itself or is one of these small generic readers; any
# other rule the helper names (a module's own evidence table, say) is an external reference, numbered by first use
SUPPORT = {"_fact", "_root", "_collected", "_present"}
MSG = re.compile(r"[ %]")
PARSE_WORKERS = max(2, min(16, (os.cpu_count() or 4)))
OPA = os.environ.get("OPA", "opa")


# ---------------------------------------------------------------- parse
def parse(path):
    out = subprocess.run([OPA, "parse", "--format", "json", "--json-include", "locations,-comments", str(path)],
                         capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"opa parse failed for {path}: {out.stderr.strip()[:300]}")
    return json.loads(out.stdout)


def policy_files(root=ROOT):
    for t in TREES:
        for f in sorted((root / t).rglob("*.rego")):
            rel = f.relative_to(root).as_posix()
            if not TEST_RE.search(rel):
                yield rel


def parse_all(root, rels):
    with cf.ThreadPoolExecutor(PARSE_WORKERS) as ex:
        return dict(zip(rels, ex.map(lambda r: parse(root / r), rels)))


# ---------------------------------------------------------------- AST helpers
def walk(o):
    yield o
    if isinstance(o, dict):
        for v in o.values():
            yield from walk(v)
    elif isinstance(o, list):
        for v in o:
            yield from walk(v)


def head_name(r):
    h = r["head"]
    return h.get("name") or h["ref"][0]["value"]


def kind(r):
    h = r["head"]
    if "args" in h:
        return "fn"
    if "key" in h:
        return "obj" if "value" in h else "set"
    return "val"


def groups_of(ast):
    g = collections.OrderedDict()
    for r in ast.get("rules", []):
        g.setdefault(head_name(r), []).append(r)
    return g


def nodes(o):
    """Size of a parse, positions not counted."""
    if isinstance(o, dict):
        return 1 + sum(nodes(v) for k, v in o.items() if k != "location")
    if isinstance(o, list):
        return 1 + sum(nodes(v) for v in o)
    return 1


def is_op_ref(t, names):
    return isinstance(t, dict) and t.get("type") == "ref" and t["value"] and t["value"][0].get("value") in names


def reads_boolean(rules):
    """True when a rule reads a fact as a boolean: calls is_boolean / type_name, or compares with true / false."""
    for r in rules:
        for n in walk(r):
            if isinstance(n, dict) and n.get("type") == "call" and n["value"] and is_op_ref(n["value"][0], ("is_boolean", "type_name")):
                return True
            if isinstance(n, dict) and "terms" in n and isinstance(n["terms"], list) and n["terms"]:
                op = n["terms"][0]
                if is_op_ref(op, ("is_boolean", "type_name")):
                    return True
                if is_op_ref(op, ("equal", "neq")) and any(isinstance(t, dict) and t.get("type") == "boolean" for t in n["terms"][1:]):
                    return True
    return False


def truthy_input_read(rules):
    """True when a rule tests a reference bare (`input.x`, `not input.x`: true for any value but false) and reads
    `input` directly: the shape of the defect the audit found."""
    reads_input = any(isinstance(n, dict) and n.get("type") == "var" and n["value"] == "input" for r in rules for n in walk(r))
    bare = any(isinstance(n, dict) and "terms" in n and "index" in n and isinstance(n["terms"], dict)
               and n["terms"].get("type") in ("ref", "var") for r in rules for n in walk(r))
    return reads_input and bare


def pure(rules, package_rules):
    """A small rule over its own arguments (no `input`, no `data`, no other rule of the file): `_fact(root, path)`
    belongs to the helper that calls it whatever it is named."""
    if nodes(rules) > PURE_NODES:
        return False
    for r in rules:
        for n in walk(r):
            if isinstance(n, dict) and n.get("type") == "var" and (n["value"] in ("input", "data") or n["value"] in package_rules):
                return False
    return True


def callees(rules, names):
    seen = []
    for r in rules:
        for n in walk(r):
            if isinstance(n, dict) and n.get("type") == "var" and n["value"] in names and n["value"] not in seen:
                seen.append(n["value"])
    return seen


# ---------------------------------------------------------------- normalization
class Canon:
    """Serialize the rules of a cluster into a text that is the same for two copies and differs for any change in
    behaviour. rename: {local rule name: canonical name}."""

    def __init__(self, rename, package_rules):
        self.rename = dict(rename)
        self.package_rules = package_rules
        self.locals = {}

    def var(self, name, op):
        if name in self.rename:
            return self.rename[name]
        if name in self.package_rules:
            self.rename[name] = f"E{sum(1 for v in self.rename.values() if v.startswith('E'))}"
            return self.rename[name]
        if name in ("input", "data") or op:
            return name
        if name not in self.locals:
            self.locals[name] = f"v{len(self.locals)}"
        return self.locals[name]

    def ser(self, n, op=False):
        if isinstance(n, dict):
            t = n.get("type")
            if t == "var":
                return "var:" + self.var(n["value"], op)
            if t == "string":
                s = n["value"]
                if MSG.search(s):
                    return f'str:<msg/{s.count("%") - 2 * s.count("%%")}>'
                return "str:" + json.dumps(s)
            if t == "ref":
                v = n["value"]
                segs = [self.seg(x) for x in v[1:]]
                segs = [x for i, x in enumerate(segs) if not (x == "seg" and i and segs[i - 1] == "seg")]
                return "ref(" + ",".join([self.ser(v[0], op)] + segs) + ")"
            if t == "array" and n["value"] and all(isinstance(x, dict) and x.get("type") == "string" for x in n["value"]):
                return f"path<{len(n['value'])}>"
            if t == "call":
                v = n["value"]
                return "call(" + ",".join([self.ser(v[0], True)] + [self.ser(x) for x in v[1:]]) + ")"
            parts = []
            for k in sorted(n):
                if k in ("location", "index"):
                    continue
                if k == "name" and "ref" in n and isinstance(n[k], str):      # a rule head: its name is the rule's
                    parts.append("name=" + self.var(n[k], False))
                elif k == "terms" and isinstance(n[k], list) and n[k]:
                    parts.append("terms=[" + ",".join([self.ser(n[k][0], True)] + [self.ser(x) for x in n[k][1:]]) + "]")
                else:
                    parts.append(k + "=" + self.ser(n[k]))
            return "{" + ",".join(parts) + "}"
        if isinstance(n, list):
            return "[" + ",".join(self.ser(x) for x in n) + "]"
        return json.dumps(n)

    def seg(self, x):
        """A ref segment: a literal key names where a fact lives (a field path), not what the rule does with it."""
        if isinstance(x, dict) and x.get("type") == "string":
            return "seg"
        return self.ser(x)

    def rule(self, r):
        self.locals = {}
        return self.ser(r)


def canonical(groups, order, extra=()):
    """Normalized text of the cluster `order` (rule names, root first) taken from `groups`."""
    rename = {name: f"R{i}" for i, name in enumerate(order)}
    pkg = set(groups) | set(extra)
    c = Canon(rename, pkg)
    canonical.last_external = c
    for name in order:                      # first pass numbers the external rules in a fixed order
        for r in groups[name]:
            c.rule(r)
    out = []
    for name in order:
        rs = groups[name]
        texts = sorted(c.rule(r) for r in rs)
        out.append(f"{rename[name]}:{kind(rs[0])}:\n" + "\n".join(texts))
    return "\n--\n".join(out)


# ---------------------------------------------------------------- units
Unit = collections.namedtuple("Unit", "file root names text lines markers external")


def units_of(rel, ast, extra=(), force=()):
    """The helper units of one file: [Unit]. A unit is a root seed plus its callee closure."""
    groups = groups_of(ast)
    simple = {n for n, rs in groups.items() if all(kind(r) in ("fn", "val") for r in rs)}
    seeds = [n for n in groups if n in simple and ((NAME_RE.match(n) and (reads_boolean(groups[n]) or truthy_input_read(groups[n])))
                                                   or n in force)]
    if not seeds:
        return []
    called_by = {s: set(callees(groups[s], set(groups)) ) - {s} for s in seeds}
    called = set().union(*called_by.values()) if called_by else set()
    roots = [s for s in seeds if s not in called]
    units = []
    for root in roots:
        order, queue = [root], [root]
        while queue:
            n = queue.pop(0)
            for c in callees(groups[n], set(groups)):
                if c in order or c not in simple or nodes(groups[c]) > MAX_NODES:
                    continue
                if not (c in SUPPORT or reads_boolean(groups[c]) or pure(groups[c], set(groups) - {c})):
                    continue
                order.append(c)
                queue.append(c)
        # seeds that are not callees of a root but share a cluster are already roots of their own
        lines = sorted(r["location"]["row"] for n in order for r in groups[n])
        strings = " | ".join(n["value"] for name in order for r in groups[name] for n in walk(r)
                             if isinstance(n, dict) and n.get("type") == "string")
        markers = tuple(m for m in MARKERS if m in strings)
        text = canonical(groups, order, extra)
        ext = sorted((v, k) for k, v in canonical.last_external.rename.items() if v.startswith("E"))
        units.append(Unit(rel, root, tuple(order), text, lines, markers, tuple(k for _, k in ext)))
    return units


def all_units(root, rels, force=None):
    """force: {file: [root rule names]}, registered helpers: they stay units even after an edit made them stop
    reading a fact as a boolean, so the edit is reported as a difference from the template, not as a vanished rule."""
    asts = parse_all(root, rels)
    units = []
    for rel in rels:
        units += units_of(rel, asts[rel], force=(force or {}).get(rel, ()))
    return units, asts


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()[:10]


# ---------------------------------------------------------------- registry
def load_manifest():
    if not MANIFEST.exists():
        return {"variants": {}, "files": {}}
    return json.loads(MANIFEST.read_text())


def template_unit(vid, v):
    """(Unit | None, problem | None) for one registered variant's template snippet."""
    p = TEMPLATES / v["template"]
    if not p.exists():
        return None, f"variant {vid}: template {v['template']} is missing"
    tmp = pathlib.Path(tempfile.mkdtemp()) / (vid + ".rego")
    tmp.write_text(p.read_text())
    ext = re.findall(r"^# external: (.*)$", p.read_text(), re.M)
    try:
        us = units_of(vid, parse(tmp), ext[0].split() if ext else ())
    finally:
        shutil.rmtree(tmp.parent, ignore_errors=True)
    match = [u for u in us if u.root == v["root"]]
    if len(us) != 1 or not match:
        return None, (f"variant {vid}: template {v['template']} must hold exactly one helper unit rooted at {v['root']} "
                      f"(found {[u.root for u in us]})")
    return match[0], None


def template_units(m=None):
    """({variant: Unit}, [problem]) read from the committed template snippets (each must hold exactly one unit)."""
    m = m or load_manifest()
    items = sorted(m["variants"].items())
    with cf.ThreadPoolExecutor(PARSE_WORKERS) as ex:
        res = list(ex.map(lambda kv: template_unit(*kv), items))
    return ({vid: u for (vid, _), (u, _) in zip(items, res) if u}, [pr for _, pr in res if pr])


def check(root=ROOT, rels=None, manifest=None, templates=None):
    """[error message]; empty when every copy matches its template and no helper is unregistered. The tests pass a
    root holding a few files and the manifest cut down to them."""
    m = manifest or load_manifest()
    tpl, errors = template_units(m) if templates is None else (templates, [])
    rels = list(policy_files(root)) if rels is None else rels
    units, _ = all_units(root, rels, {f: [e["root"] for e in es] for f, es in m["files"].items()})
    by_key = {(u.file, u.root): u for u in units}
    registered_names = collections.defaultdict(set)
    for f, entries in m["files"].items():
        for e in entries:
            u = by_key.get((f, e["root"]))
            vid = e["variant"]
            if vid not in m["variants"]:
                errors.append(f"{f}: registered as unknown variant {vid}")
                continue
            if not (root / f).exists():
                errors.append(f"{f}: registered ({e['root']}, {vid}) but the file no longer exists (c)")
                continue
            if u is None:
                errors.append(f"{f}: registered rule {e['root']} ({vid}) is no longer a helper root in this file: renamed, "
                              f"removed, or it stopped reading its fact as a boolean (c)")
                continue
            registered_names[f].update(u.names)
            t = tpl.get(vid)
            if t is not None and u.text != t.text:
                errors.append(f"{f}:{u.lines[0]}: helper {e['root']} no longer matches variant {vid} ({m['variants'][vid]['template']}): "
                              f"{first_difference(t.text, u.text)} (a)")
            elif t is not None and u.markers != t.markers:
                errors.append(f"{f}:{u.lines[0]}: helper {e['root']} matches variant {vid} but its messages changed: "
                              f"template names {list(t.markers)}, copy names {list(u.markers)} (a)")
    for u in units:
        # (b) a helper-named rule that is in no registry entry
        if not any(e["root"] == u.root for e in m["files"].get(u.file, [])):
            errors.append(f"{u.file}:{u.lines[0]}: {u.root} looks like a yes/no evidence helper and is in no registry entry: "
                          f"copy a template from scripts/boolean_rule_templates/, or run --write for a reviewed new variant (b)")
    return errors


def first_difference(want, got):
    wl, gl = want.splitlines(), got.splitlines()
    for i in range(max(len(wl), len(gl))):
        a = wl[i] if i < len(wl) else "<end>"
        b = gl[i] if i < len(gl) else "<end>"
        if a != b:
            return f"template has `{a[:110]}`, copy has `{b[:110]}`"
    return "differs"


# ---------------------------------------------------------------- write
def source_of(root, rel, unit, ast):
    """Source text of the unit's rules, cut by start rows (the end of a rule is where the next one starts)."""
    src = (root / rel).read_text().split("\n")
    groups = groups_of(ast)
    starts = sorted({r["location"]["row"] for rs in groups.values() for r in rs} | {len(src) + 1})
    chunks = []
    for name in unit.names:
        for r in groups[name]:
            a = r["location"]["row"]
            b = next(s for s in starts if s > a)
            seg = src[a - 1:b - 1]
            while seg and (not seg[-1].strip() or seg[-1].lstrip().startswith("#")):
                seg.pop()
            chunks.append("\n".join(seg))
    return "\n\n".join(chunks)


def write(root=ROOT, accept_changes=False):
    m = load_manifest()
    tpl, problems = template_units()
    if problems:
        sys.exit("\n".join(problems))
    rels = list(policy_files(root))
    units, asts = all_units(root, rels)      # no force: a registered helper that stopped reading booleans is reported by --check
    by_text = {(t.text, t.markers): vid for vid, t in tpl.items()}
    files, new, changed = collections.defaultdict(list), [], []
    for u in units:
        vid = by_text.get((u.text, u.markers))
        old = next((e["variant"] for e in m["files"].get(u.file, []) if e["root"] == u.root), None)
        if vid is None:
            if old is not None and not accept_changes:
                changed.append(f"{u.file}: {u.root} no longer matches variant {old}")
                continue
            stem = re.sub(r"[^a-z0-9]+", "_", pathlib.PurePosixPath(u.file).stem.lower()).strip("_")
            vid = f"{u.root.lstrip('_')}__{stem}"
            if vid in m["variants"]:
                vid += "_" + digest(u.text + str(u.markers))[:6]
            if vid not in m["variants"]:
                body = source_of(root, u.file, u, asts[u.file])
                (TEMPLATES / f"{vid}.rego.tmpl").write_text(
                    f"# Variant {vid}: first registered from {u.file} (root rule {u.root}).\n"
                    f"# Review it: only the boolean true passes; missing/null and any other type are evidence problems.\n"
                    f"# external: {' '.join(u.external)}\n"
                    f"package boolean_rule_templates.{re.sub(r'[^a-z0-9_]', '_', vid)}\n\nimport rego.v1\n\n{body}\n")
                m["variants"][vid] = {"template": f"{vid}.rego.tmpl", "root": u.root, "description": f"first registered from {u.file}"}
                tpl[vid] = template_unit(vid, m["variants"][vid])[0]
                by_text[(tpl[vid].text, tpl[vid].markers)] = vid
                new.append(f"{vid} (from {u.file})")
        files[u.file].append({"root": u.root, "variant": vid})
    if changed:
        sys.exit("refusing to re-register changed copies without --accept-changes:\n  " + "\n  ".join(changed))
    m["files"] = {f: sorted(es, key=lambda e: e["root"]) for f, es in sorted(files.items())}
    MANIFEST.write_text(json.dumps(m, indent=1, sort_keys=True) + "\n")
    print(f"manifest: {sum(len(v) for v in m['files'].values())} helper copies in {len(m['files'])} files, "
          f"{len(m['variants'])} variants; new variants: {new or 'none'}")


def list_variants():
    m = load_manifest()
    by = collections.defaultdict(list)
    for f, es in m["files"].items():
        for e in es:
            by[e["variant"]].append(f"{f} ({e['root']})")
    for vid, v in sorted(m["variants"].items(), key=lambda kv: -len(by[kv[0]])):
        print(f"{vid}: root {v['root']}, {len(by[vid])} copies. {v.get('description', '')}")
        for f in sorted(by[vid]):
            print(f"    {f}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--accept-changes", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.write:
        write(accept_changes=a.accept_changes)
    elif a.list:
        list_variants()
    elif a.self_test:
        import unittest
        sys.path.insert(0, str(ROOT / "scripts" / "tests"))
        sys.exit(not unittest.main(module="test_boolean_rule", argv=["self-test"], exit=False).result.wasSuccessful())
    else:
        errs = check()
        if errs:
            print("boolean-rule drift check FAILED:\n  " + "\n  ".join(errs), file=sys.stderr)
            sys.exit(1)
        m = load_manifest()
        print(f"boolean-rule drift check: {sum(len(v) for v in m['files'].values())} helper copies in {len(m['files'])} files "
              f"match their {len(m['variants'])} templates; no unregistered helper")


if __name__ == "__main__":
    main()
