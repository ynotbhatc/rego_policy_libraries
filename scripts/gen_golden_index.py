#!/usr/bin/env python3
"""Keep the golden benchmark (golden/) consistent with the spine, its parameters and its own index.

A golden module (golden/<platform>/<control>.rego) checks what one NIST SP 800-53 control requires on one platform.
It states its checks in a table, CHECKS, with the DISA STIG rules and CIS recommendations each check corresponds to.
golden/CONTRACT.md describes the module; this script holds every module to it.

    python3 scripts/gen_golden_index.py --write       # stamp the shared blocks, write golden/index.json and the README table
    python3 scripts/gen_golden_index.py --check       # exit 1 when anything is stale or inconsistent
    python3 scripts/gen_golden_index.py --self-test   # seed defects in a temporary copy; each must be caught

What --check enforces:
  spine        every cited STIG rule maps to the module's control in crosswalk/stig_800_53 (a STIG's own `overrides`
               are honoured), and every rule of the platform's STIG that maps to the control is either cited by a
               check or listed, with a reason, in the module's NOT_COVERED
  CIS          every cited recommendation exists in the library's CIS module of that platform and is an automated
               one, and golden/editorial/<platform>/data.json assigns it to the control: that assignment is this
               library's own judgement and is data. An assignment no check cites is stale
  parameters   every parameter a check names is in golden/parameters/<platform>/data.json, is read by the module and
               has a control; every parameter in the data is used. The golden default is at least as strict as the
               STIG value and the CIS value the entry records, or the entry carries `deviation` with the reason
  origin       a check of origin "benchmark" cites a STIG rule or a CIS recommendation; a check of origin "aac" cites
               neither, and states a rationale and ATT&CK techniques that crosswalk/attack_800_53 lists for the control
  shape        the package, the file name and CONTROL agree; check ids are <control>.<nn>; the shared blocks equal
               golden/blocks/*.rego.tmpl; the platform's roll-up lists every control module
  index        golden/index.json and the generated table in golden/README.md are what --write produces

Needs `opa` (set OPA to choose a binary): the tables are read by evaluating the modules, not by matching text.
"""
from __future__ import annotations
import argparse, json, os, pathlib, re, shutil, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
OPA = os.environ.get("OPA", "opa")
BLOCK = re.compile(r"# BEGIN golden block: (\w+)[^\n]*\n.*?# END golden block: \1[^\n]*\n", re.S)
TABLE = re.compile(r"(<!-- BEGIN generated: index -->\n).*?(<!-- END generated: index -->)", re.S)
CONTROL = re.compile(r"^[A-Z]{2}-[0-9]+$")
NUMBER_KINDS = {"at_most", "at_least", "zero_or_at_least"}
LIST_KINDS = {"allowed", "required"}
KINDS = NUMBER_KINDS | LIST_KINDS | {"text"}
CHECK_FIELDS = {"title", "requirement", "stig", "cis", "origin", "parameters", "facts"}


class Tree:
    """The files of one checkout (or of the self-test's temporary copy)."""

    def __init__(self, root: pathlib.Path):
        self.root = root
        self.golden = root / "golden"

    def json(self, rel):
        return json.loads((self.root / rel).read_text())

    def platforms(self):
        return sorted(p.name for p in (self.golden / "parameters").iterdir() if (p / "data.json").is_file())

    def modules(self, platform):
        """{control: file}: every file named after a control, such as ac_7.rego."""
        files = sorted((self.golden / platform).glob("*.rego"))
        return {f.stem.upper().replace("_", "-"): f for f in files if re.fullmatch(r"[a-z]{2}_[0-9]+", f.stem)}

    def evaluate(self, query, *dirs):
        cmd = [OPA, "eval", "-f", "json", "--ignore", "tests", "--ignore", "test_*"]
        for d in dirs:
            cmd += ["-d", f"{d}:{d}" if "/" not in d else d]
        out = subprocess.run([*cmd, query], cwd=self.root, capture_output=True, text=True)
        if out.returncode:
            raise SystemExit(f"opa eval failed for {query[:80]}:\n{(out.stderr or out.stdout)[:1500]}")
        res = json.loads(out.stdout).get("result")
        return res[0]["expressions"][0]["value"] if res else None

    def tables(self, platform):
        """{control: {control, checks, not_covered}} as OPA reads them."""
        rows = [f'"{c}": {{"control": data.golden.{platform}.{f.stem}.CONTROL, "checks": data.golden.{platform}.{f.stem}.CHECKS, '
                f'"not_covered": data.golden.{platform}.{f.stem}.NOT_COVERED}}' for c, f in self.modules(platform).items()]
        got = self.evaluate("{" + ", ".join(rows) + "}", "golden")
        if got is None:
            raise SystemExit(f"golden/{platform}: a module lacks CONTROL, CHECKS or NOT_COVERED")
        return got


# ---------------------------------------------------------------- shared blocks
def stamp(tree, platform, text, rel, errs):
    def body(m):
        tmpl = tree.golden / "blocks" / f"{m.group(1)}.rego.tmpl"
        if not tmpl.is_file():
            errs.append(f"{rel}: unknown golden block {m.group(1)!r} (golden/blocks/ has no such template)")
            return m.group(0)
        src = tmpl.read_text().replace("{{PLATFORM}}", platform).strip("\n")
        return (f"# BEGIN golden block: {m.group(1)} (stamped by scripts/gen_golden_index.py; edit golden/blocks/{tmpl.name})\n\n"
                f"{src}\n\n# END golden block: {m.group(1)}\n")
    out = BLOCK.sub(body, text)
    if "# BEGIN golden block: core" not in out:
        errs.append(f"{rel}: the core block is missing (golden/CONTRACT.md)")
    return out


# ---------------------------------------------------------------- parameters
def strict_enough(spec, value):
    """The golden default is at least as strict as `value` (None: the benchmark states none)."""
    d, kind = spec["default"], spec["kind"]
    if value is None:
        return True
    if kind == "at_most":
        return d <= value
    if kind == "at_least":
        return d >= value
    if kind == "zero_or_at_least":
        return d == 0 or (value != 0 and d >= value)
    if kind == "allowed":
        return {x.lower() for x in d} <= {x.lower() for x in value}
    if kind == "required":
        return set(value) <= set(d)
    return d == value


def row_reads(c):
    """The parameters a row hands to a shared block by itself (golden/blocks/windows.rego.tmpl): the last item of a setting,
    or the first parameter of a row that names a right, an audit subcategory or a function."""
    settings = c.get("registry", []) + c.get("user_registry", []) + ([c["policy"]] if "policy" in c else [])
    named = {s[-1] for s in settings if isinstance(s[-1], str)}
    return named | set(c["parameters"][:1] if {"right", "audit", "function"} & set(c) else [])


def parameter_problems(platform, specs, tables, sources):
    errs, where = [], f"golden/parameters/{platform}/data.json"
    users = {}
    for ctl, t in tables.items():
        for cid, c in t["checks"].items():
            for p in c["parameters"]:
                users.setdefault(p, []).append((ctl, cid, c))
                if p not in specs:
                    errs.append(f"{cid}: parameter {p!r} is used but not declared in {where}")
    for ctl, src in sources.items():
        code = src.split("NOT_COVERED :=", 1)[-1]
        named = {p for c in tables[ctl]["checks"].values() for p in c["parameters"]}
        handed = {p for c in tables[ctl]["checks"].values() for p in row_reads(c)}
        for p in named - handed:
            # by its name, or as the parameter of the check at hand (`_p(c.parameters[0])`)
            if f'"{p}"' not in code and "_p(c.parameters[" not in code:
                errs.append(f"{ctl}: a check names parameter {p!r} but the module never reads it")
        for p in specs:
            if f'"{p}"' in code and p not in named:
                errs.append(f"{ctl}: the module reads parameter {p!r} but no check names it in `parameters`")
    for name, s in specs.items():
        at = f"{where}: {name}"
        if name not in users:
            errs.append(f"{at}: no check uses it")
            continue
        missing = {"kind", "default", "controls", "description", "stig", "cis", "stricter", "why"} - set(s)
        if missing:
            errs.append(f"{at}: missing {sorted(missing)}")
            continue
        if s["kind"] not in KINDS:
            errs.append(f"{at}: kind {s['kind']!r} is not one of {sorted(KINDS)}")
            continue
        if s["kind"] in NUMBER_KINDS and not isinstance(s.get("floor"), int):
            errs.append(f"{at}: a number needs a `floor`, the lowest value that still does something")
        if sorted({c for c, _, _ in users[name]}) != sorted(s["controls"]):
            errs.append(f"{at}: controls says {s['controls']}, the checks that use it belong to {sorted({c for c, _, _ in users[name]})}")
        for lane in ("stig", "cis"):
            cited = {i for _, _, c in users[name] for i in c[lane]}
            extra = set(s[lane]["ids"]) - cited
            if extra:
                errs.append(f"{at}: {lane} ids {sorted(extra)} are cited by no check that uses the parameter")
            if bool(s[lane]["ids"]) != (s[lane]["value"] is not None):
                errs.append(f"{at}: {lane} states ids without a value, or a value without ids")
            if not strict_enough(s, s[lane]["value"]) and not s.get("deviation"):
                errs.append(f"{at}: the golden default {s['default']!r} is looser than the {lane.upper()} value {s[lane]['value']!r}")
    return errs


# ---------------------------------------------------------------- checks
def check_problems(tree, platform, tables, ed):
    errs = []
    spine = tree.json("crosswalk/stig_800_53/data.json")
    own = spine.get("overrides", {}).get(ed["stig"]["framework"], {})
    controls_of = {**spine["map"], **own}
    attack = tree.json("crosswalk/attack_800_53/data.json")["map"]
    cis = tree.evaluate(ed["cis"]["controls_ref"], ed["cis"]["path"]) or {}
    cited_cis = {}
    for ctl, t in tables.items():
        cited, rel = set(), f"golden/{platform}/{ctl.lower().replace('-', '_')}.rego"
        if t["control"] != ctl:
            errs.append(f"{rel}: CONTROL is {t['control']!r}, the file name says {ctl!r}")
        if not t["checks"]:
            errs.append(f"{rel}: CHECKS is empty")
        for cid, c in t["checks"].items():
            if not re.fullmatch(re.escape(ctl) + r"\.[0-9]{2}", cid):
                errs.append(f"{rel}: check id {cid!r} is not {ctl}.<two digits>")
            if CHECK_FIELDS - set(c):
                errs.append(f"{cid}: missing {sorted(CHECK_FIELDS - set(c))}")
                continue
            for p in re.findall(r"\{(\w+)\}", c["requirement"]):
                if p not in c["parameters"]:
                    errs.append(f"{cid}: the requirement text names {{{p}}}, which is not one of its parameters")
            if c["origin"] == "aac":
                if c["stig"] or c["cis"]:
                    errs.append(f"{cid}: origin aac is for a check no benchmark states; it cites {c['stig'] + c['cis']}")
                if len(c.get("rationale", "")) < 60:
                    errs.append(f"{cid}: origin aac needs a rationale")
                if not c.get("attack"):
                    errs.append(f"{cid}: origin aac needs the ATT&CK technique(s) it addresses")
                for tech in c.get("attack", []):
                    if tech not in attack.get(ctl, []):
                        errs.append(f"{cid}: crosswalk/attack_800_53 does not list {tech} for {ctl}")
            elif c["origin"] == "benchmark":
                if not c["stig"] and not c["cis"]:
                    errs.append(f"{cid}: origin benchmark, but it cites no STIG rule and no CIS recommendation")
            else:
                errs.append(f"{cid}: origin {c['origin']!r} is neither benchmark nor aac")
            for rule in c["stig"]:
                cited.add(rule)
                if ctl not in controls_of.get(rule, []):
                    errs.append(f"{cid}: {rule} does not map to {ctl} on the spine (it maps to {controls_of.get(rule, 'nothing')})")
            for rec in c["cis"]:
                cited_cis.setdefault(rec, set()).add(ctl)
                if rec not in cis:
                    errs.append(f"{cid}: CIS {rec} is not a recommendation of {ed['cis']['benchmark']}")
                elif cis[rec].get("assessment") != "Automated":
                    errs.append(f"{cid}: CIS {rec} is a manual recommendation; a check decided from facts cannot stand for it")
                if ctl not in ed["by_requirement"].get(rec, []):
                    errs.append(f"{cid}: golden/editorial/{platform}/data.json does not assign CIS {rec} to {ctl}")
        for rule, reason in t["not_covered"].items():
            if rule in cited:
                errs.append(f"{rel}: {rule} is cited by a check and listed in NOT_COVERED")
            if len(reason) < 20:
                errs.append(f"{rel}: NOT_COVERED gives no reason for {rule}")
        on_spine = {r for r, cs in controls_of.items() if r.startswith(ed["stig"]["prefix"]) and ctl in cs}
        for rule in sorted(on_spine - cited - set(t["not_covered"])):
            errs.append(f"{rel}: {rule} maps to {ctl} on the spine and is neither cited nor in NOT_COVERED")
        for rule in sorted(set(t["not_covered"]) - on_spine):
            errs.append(f"{rel}: NOT_COVERED lists {rule}, which does not map to {ctl}")
    for rec, ctls in ed["by_requirement"].items():
        for ctl in ctls:
            if ctl not in cited_cis.get(rec, set()):
                errs.append(f"golden/editorial/{platform}/data.json: CIS {rec} is assigned to {ctl}, and no check of {ctl} cites it")
    return errs


def rollup_problems(tree, platform, tables):
    f = tree.golden / platform / f"golden_{platform}_complete.rego"
    if not f.is_file():
        return [f"golden/{platform}: the roll-up {f.name} is missing"]
    listed = set(tree.evaluate(f"data.golden.{platform}.CONTROLS", "golden") or [])
    src, errs = f.read_text(), []
    if listed != set(tables):
        errs.append(f"golden/{platform}/{f.name}: CONTROLS differs from the modules by {sorted(listed ^ set(tables))}")
    for ctl in tables:
        if f'_reports["{ctl}"] := {ctl.lower().replace("-", "_")}.compliance_report' not in src:
            errs.append(f"golden/{platform}/{f.name}: no _reports row for {ctl}")
    return errs


# ---------------------------------------------------------------- index and README table
def build_index(platform_tables, editorials, specs):
    controls = {}
    for platform, tables in platform_tables.items():
        for ctl, t in tables.items():
            stem = ctl.lower().replace("-", "_")
            controls.setdefault(ctl, {})[platform] = {
                "module": f"golden/{platform}/{stem}.rego",
                "package": f"golden.{platform}.{stem}",
                "checks": {cid: {k: c[k] for k in ("title", "origin", "stig", "cis", "parameters", "attack") if k in c}
                           for cid, c in sorted(t["checks"].items())},
                "stig": sorted({i for c in t["checks"].values() for i in c["stig"]}),
                "cis": sorted({i for c in t["checks"].values() for i in c["cis"]}, key=lambda s: [int(x) for x in s.split(".")]),
                "parameters": sorted({p for c in t["checks"].values() for p in c["parameters"]}),
                "not_covered": t["not_covered"],
            }
    platforms = {p: {"stig": editorials[p]["stig"]["benchmark"], "cis": editorials[p]["cis"]["benchmark"],
                     "cis_to_control": "editorial (golden/editorial/%s/data.json)" % p,
                     "controls": sorted(platform_tables[p], key=order), "parameters": len(specs[p])} for p in platform_tables}
    return {"index": {"note": "generated by scripts/gen_golden_index.py; one top-level key because `opa test .` loads JSON files as data",
                      "platforms": platforms, "controls": {c: controls[c] for c in sorted(controls, key=order)}}}


def order(ctl):
    fam, n = ctl.split("-")
    return fam, int(n)


def readme_table(index):
    rows = ["| Control | Platform | Module | Checks | STIG rules | CIS recommendations | Parameters |", "|---|---|---|---|---|---|---|"]
    for ctl, by in index["index"]["controls"].items():
        for platform, r in by.items():
            name = r["module"].rsplit("/", 1)[1]
            rows.append(f"| {ctl} | {platform} | [`{name}`]({platform}/{name}) | {len(r['checks'])} | {len(r['stig'])} | {len(r['cis'])} | {len(r['parameters'])} |")
    return "\n".join(rows) + "\n"


# ---------------------------------------------------------------- run
def run(tree, write=False):
    """Every problem found; with write=True the generated text is written first."""
    errs, stamped, tables, eds, specs = [], {}, {}, {}, {}
    if not tree.platforms():
        return ["golden/parameters holds no platform"]
    for platform in tree.platforms():
        for f in sorted((tree.golden / platform).glob("*.rego")):
            text = f.read_text()
            if f in tree.modules(platform).values():
                new = stamp(tree, platform, text, f.relative_to(tree.root), errs)
                if new != text:
                    stamped[f] = new
    for f, new in stamped.items():
        if write:
            f.write_text(new)
        else:
            errs.append(f"{f.relative_to(tree.root)}: a shared block differs from golden/blocks/")
    for platform in tree.platforms():
        eds[platform] = tree.json(f"golden/editorial/{platform}/data.json")
        specs[platform] = tree.json(f"golden/parameters/{platform}/data.json")
        if eds[platform].get("status") != "editorial":
            errs.append(f"golden/editorial/{platform}/data.json: status must be \"editorial\"")
        tables[platform] = tree.tables(platform)
        shaped = all(CHECK_FIELDS <= set(c) for t in tables[platform].values() for c in t["checks"].values())
        errs += check_problems(tree, platform, tables[platform], eds[platform])
        if shaped:
            sources = {c: f.read_text() for c, f in tree.modules(platform).items()}
            errs += parameter_problems(platform, specs[platform], tables[platform], sources)
        errs += rollup_problems(tree, platform, tables[platform])
        for ctl, f in tree.modules(platform).items():
            if f"\npackage golden.{platform}.{f.stem}\n" not in f.read_text():
                errs.append(f"{f.relative_to(tree.root)}: the package is not golden.{platform}.{f.stem}")
    index = build_index(tables, eds, specs)
    wanted = {tree.golden / "index.json": json.dumps(index, indent=1, ensure_ascii=False) + "\n"}
    readme = tree.golden / "README.md"
    if not TABLE.search(readme.read_text()):
        errs.append("golden/README.md: the generated table markers are missing")
    wanted[readme] = TABLE.sub(lambda m: m.group(1) + readme_table(index) + m.group(2), readme.read_text())
    for f, text in wanted.items():
        if write:
            f.write_text(text)
        elif not f.is_file() or f.read_text() != text:
            errs.append(f"{f.relative_to(tree.root)} is stale; run: python3 scripts/gen_golden_index.py --write")
    return errs


SEEDS = [  # (what, file, text to find, replacement, text the finding must hold)
    ("a STIG rule of another control", "golden/rhel_9/ac_7.rego", '"stig": ["RHEL-09-411075"]', '"stig": ["RHEL-09-411075", "RHEL-09-255045"]', "RHEL-09-255045 does not map to AC-7"),
    ("a spine rule no check covers", "golden/rhel_9/ac_7.rego", '"stig": ["RHEL-09-412045"]', '"stig": ["RHEL-09-411075"]', "RHEL-09-412045 maps to AC-7 on the spine and is neither"),
    ("an undeclared parameter", "golden/parameters/rhel_9/data.json", '"faillock_deny"', '"faillock_denied"', "'faillock_deny' is used but not declared"),
    ("a default looser than the STIG", "golden/parameters/rhel_9/data.json", None, None, "is looser than the STIG value"),
    ("a CIS id with no editorial row", "golden/editorial/rhel_9/data.json", '"5.3.3.1.1"', '"5.3.3.1.9"', "does not assign CIS 5.3.3.1.1"),
    ("an edited shared block", "golden/rhel_9/ac_7.rego", "\tcount(control_results) > 0\n", "", "a shared block differs"),
    ("a parameter no Windows setting reads", "golden/windows_server_2022/ac_11.rego", '"parameter", "inactivity_limit"', '"number", 900', "a check names parameter 'inactivity_limit' but the module never reads it"),
    ("a manual CIS recommendation", "golden/windows_server_2022/ac_7.rego", '"cis": ["1.2.4"]', '"cis": ["1.2.4", "1.2.3"]', "CIS 1.2.3 is a manual recommendation"),
    ("a Windows STIG rule left out without a reason", "golden/windows_server_2022/ac_12.rego", '_not_implemented := ["WN22-DC-000160"]', "_not_implemented := []", "WN22-DC-000160 maps to AC-12 on the spine and is neither"),
    ("a stale index", "golden/index.json", '"AC-7.01"', '"AC-7.99"', "index.json is stale"),
]


def self_test():
    failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp) / "tree"
        for d in ("golden", "crosswalk"):
            shutil.copytree(ROOT / d, base / d)
        for p in Tree(ROOT).platforms():
            path = Tree(ROOT).json(f"golden/editorial/{p}/data.json")["cis"]["path"]
            shutil.copytree(ROOT / path, base / path, ignore=shutil.ignore_patterns("tests"))
        tree = Tree(base)
        clean = run(tree)
        if clean:
            print("self-test: the unchanged copy has problems:\n  " + "\n  ".join(clean[:10]))
            return 1
        for what, rel, old, new, want in SEEDS:
            f = base / rel
            keep = f.read_text()
            if old is None:
                d = json.loads(keep)
                d["faillock_deny"]["default"] = 4
                seeded = json.dumps(d)
            else:
                seeded = keep.replace(old, new, 1)
            if seeded == keep:
                print(f"self-test: could not seed {what}")
                failed += 1
                continue
            f.write_text(seeded)
            got = run(tree)
            f.write_text(keep)
            ok = any(want in e for e in got)
            print(f"  {'caught' if ok else 'MISSED'}: {what}")
            failed += not ok
    print(f"self-test: {len(SEEDS) - failed} of {len(SEEDS)} seeded defects caught")
    return 1 if failed else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    g.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    errs = run(Tree(ROOT), write=a.write)
    for e in errs:
        print(f"  {e}")
    if errs:
        print(f"golden benchmark: {len(errs)} problem(s)")
        return 1
    idx = json.loads((ROOT / "golden" / "index.json").read_text())["index"]
    mods = [r for by in idx["controls"].values() for r in by.values()]
    print(f"golden benchmark: {len(idx['platforms'])} platform(s), {len(mods)} control modules, {sum(len(r['checks']) for r in mods)} checks; "
          "citations agree with the spine, parameters declared, index current")
    return 0


if __name__ == "__main__":
    sys.exit(main())
