#!/usr/bin/env python3
"""Generate a smoke test for every policy module that has none, then prove the suite is green.

    python3 scripts/gen_tests.py            # write <dir>/tests/test_<stem>_smoke.rego for untested modules, run opa test,
                                            # drop any expectation a module does not meet, re-run until green, and
                                            # write docs/TEST_GENERATION.md saying what each module was proven to do
What every generated test asserts, by what the module exposes:
  loads        data.<pkg> evaluates on empty input without a runtime error (every module)
  wellformed   compliance_report / report is an object on empty input (modules with a report)
  fail_closed  the report is not compliant on empty input (modules with a report)
  violations   violations is non-empty on empty input (modules with a violations rule)
An expectation a module does not meet is removed from its test and listed in the report as a finding (a
module that is compliant on empty input is fail-open; that is worth knowing, not hiding). A module whose
`loads` test fails has a runtime error on empty input and is listed as a defect, with no test written.

    python3 scripts/gen_tests.py --strengthen [test file ...]
                                            # add the fail-closed assertions to generated smoke tests that only
                                            # assert `loads` (and `wellformed`); with no file, every such test

The expectations above are read from fixed rule names in the module's own file. A module whose verdict has another
name (`pci_requirement_3_compliant`, `allow`, `ssp_assessment.ssp_compliant`), or whose package is declared in
several files, got a test that only proves the package loads. `--strengthen` (run on the files a normal run
writes, too) evaluates the package on empty input, with the packages it imports, and writes what it finds:
  fail_closed  every verdict the package exposes is false: boolean rules named compliant, <x>_compliant, allow,
               authorized, <x>_ready, audit_passed, and the same fields of its report objects
  violations   every findings collection that is non-empty: rules named violation(s), <x>_violations, findings,
               <x>_findings, deny, deny_reasons, <x>_deficiencies, <x>_gaps
A verdict that is true on empty input is not asserted and not hidden: the test file gets a
`# NOT MET (found by gen_tests.py --strengthen)` line naming it and the run lists it as fail-open. A verdict rule
the package declares without a `default`, undefined on empty input, gets a `# NOTE` line and is listed too. A package with
no verdict and no findings on empty input (a helper, data or scoring package) keeps the load-only test and gets a
`# NO VERDICT` line; the run lists it. Nothing is run on the whole tree: each package is evaluated with its import
closure only, and each rewritten test is run the same way.
"""
from __future__ import annotations
import json, os, pathlib, re, subprocess, sys, collections
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
OPA = os.environ.get("OPA", "opa")


def gen(rel, pkg, names):
    stem = pathlib.Path(rel).stem
    L = [f"package {pkg}_test", "", "import rego.v1", "",
         f"# Generated smoke test for {rel} (scripts/gen_tests.py). Each rule states one thing the module was proven",
         "# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.", "",
         f"test_{stem}_loads_on_empty_input if {{", f"\tm := data.{pkg} with input as {{}}", "\tis_object(m)", "}", ""]
    entry = "compliance_report" if "compliance_report" in names else ("report" if "report" in names else None)
    if entry:
        L += [f"test_{stem}_report_wellformed_on_empty_input if {{", f"\treport := data.{pkg}.{entry} with input as {{}}", "\tis_object(report)", "\tcount(report) > 0", "}", "",
              f"test_{stem}_fail_closed_on_empty_input if {{", f"\treport := data.{pkg}.{entry} with input as {{}}", "\tobject.get(report, \"compliant\", null) == false", "}", ""]
    elif "compliant" in names:
        # `not <ref>` is true when the ref is undefined, which would pass a module that forgot `compliant`; assert the
        # value is false (an undefined ref makes `== false` undefined, so the test fails and the finding is recorded)
        L += [f"test_{stem}_fail_closed_on_empty_input if {{", f"\tdata.{pkg}.compliant == false with input as {{}}", "}", ""]
    if "violations" in names:
        L += [f"test_{stem}_violations_on_empty_input if {{", f"\tv := data.{pkg}.violations with input as {{}}", "\tcount(v) > 0", "}", ""]
    return "\n".join(L)


def run_tests(paths):
    """opa test on the given dirs; returns (passed, failed set of test names, error text)"""
    out = subprocess.run([OPA, "test", ".", "--ignore", ".github", "--ignore", "converters", "--ignore", "tools"], cwd=ROOT, capture_output=True, text=True)
    text = out.stdout + out.stderr
    # keep the package: sibling platforms reuse rule names (test_ssh_validation_...), so a failure must be
    # attributed to the one file whose package it belongs to
    failed = set(re.findall(r"^(data\.\S+?\.test_\S+?): (?:FAIL|ERROR)", text, re.M))
    m = re.search(r"PASS: (\d+)/(\d+)", text)
    if not m and "error" in text:
        # the suite did not run at all (a compile/type error): surface it instead of reporting zero quietly
        print("opa test did not run:\n" + "\n".join(text.splitlines()[:8]))
        raise SystemExit(2)
    return (int(m.group(1)) if m else 0), failed, text


def main():
    if "--strengthen" in sys.argv[1:]:
        return strengthen([a for a in sys.argv[1:] if a != "--strengthen"])
    from rego_ast import parse_tree, package, rule_name
    import coverage_stamp as cs
    rows = cs.scan()
    asts = parse_tree(ROOT)
    todo = {rel: r for rel, r in rows.items() if not r["tested"]}
    written = {}
    for rel, r in sorted(todo.items()):
        ast = asts[rel]; pkg = package(ast); names = {rule_name(x) for x in ast.get("rules", [])}
        tdir = ROOT / pathlib.Path(rel).parent / "tests"; tdir.mkdir(exist_ok=True)
        tfile = tdir / f"test_{pathlib.Path(rel).stem}_smoke.rego"
        tfile.write_text(gen(rel, pkg, names))
        written[rel] = tfile
    print(f"wrote {len(written)} smoke tests")
    if not written:
        # the report below describes only the modules this run wrote tests for; with none to write it would
        # overwrite docs/TEST_GENERATION.md with all-zero tables
        print("no untested modules: docs/TEST_GENERATION.md left as it is")
        return 0
    findings = collections.defaultdict(list); defects = []
    for attempt in range(4):
        passed, failed, text = run_tests(None)
        print(f"pass {attempt}: {passed} passed, {len(failed)} failing generated/other tests")
        if not failed:
            break
        touched = 0
        for rel, tfile in written.items():
            if not tfile.exists():
                continue
            src = tfile.read_text(); stem = pathlib.Path(rel).stem
            tpkg = re.search(r"^package\s+(\S+)", src, re.M).group(1)
            for kind in ("fail_closed_on_empty_input", "violations_on_empty_input", "report_wellformed_on_empty_input", "loads_on_empty_input"):
                rule = f"test_{stem}_{kind}"
                name = f"data.{tpkg}.{rule}"
                if name in failed:
                    if kind == "loads_on_empty_input":
                        defects.append(rel); tfile.unlink(missing_ok=True); src = ""; touched += 1; break
                    # leave a marker where the expectation was, so the test file itself says what the module does not do
                    src = re.sub(rf"(?ms)^{re.escape(rule)} if \{{.*?^\}}\n\n?", f"# NOT MET (dropped by gen_tests.py): {kind} -- see docs/TEST_GENERATION.md\n\n", src)
                    findings[kind].append(rel); touched += 1
            if src:
                tfile.write_text(src)
        if not touched:
            print("failing tests are not generated ones:", sorted(failed)[:10]); break
    # a test that only proves the package loads says nothing about fail-closed: read the verdict the module has
    strengthen([str(t.relative_to(ROOT)) for t in written.values() if t.exists()])
    passed, failed, text = run_tests(None)
    rep = ["# Test generation — what each untested module was proven to do", "",
           f"`scripts/gen_tests.py` wrote a smoke test for every module without one and kept only the expectations each module meets. Suite: **{passed} tests pass**.", "",
           "| expectation | asserted by | not met by |", "|---|---|---|"]
    kinds = {"loads_on_empty_input": "module evaluates on empty input", "report_wellformed_on_empty_input": "report is an object on empty input",
             "fail_closed_on_empty_input": "report is not compliant on empty input (fail-closed)", "violations_on_empty_input": "violations non-empty on empty input"}
    for k, label in kinds.items():
        asserted = sum(1 for t in written.values() if t.exists() and f"_{k}" in t.read_text())
        rep.append(f"| {label} | {asserted} | {len(findings.get(k, []))} |")
    guard = {rel: r["guard"] for rel, r in rows.items()}
    undefined = set(findings.get("report_wellformed_on_empty_input", []))
    # a module whose report is undefined on empty input cannot be judged compliant or not: it is listed once, below,
    # as a contract defect, not as fail-open
    fo = sorted(rel for rel in findings.get("fail_closed_on_empty_input", []) if rel not in undefined)
    rep += ["", "## Modules that report compliant on empty input", "",
            "Classified by the fail-closed guard the coverage scan measures (`custom.coverage.guard`):", ""]
    for g, label in (("orchestrator", "guarded by their orchestrator (by design for sectioned benchmarks: the orchestrator is fail-closed and references them)"),
                     ("none", "**unguarded — fail-open; the work queue for the library's fail-closed rule**"),
                     ("self", "report defined and compliant on empty input while the module itself emits violations — the report's `compliant` is computed from a subset of the checks; a defect in the report literal"),
                     ("n/a", "no report or violations rule")):
        items_ = [rel for rel in fo if guard.get(rel) == g]
        rep += [f"### {label} ({len(items_)})", ""] + [f"- `{rel}`" for rel in items_] + [""]
    wf = sorted(findings.get("report_wellformed_on_empty_input", []))
    rep += ["## Modules whose report is undefined on empty input", "",
            "The report rule itself does not evaluate without facts (Rego v1 undefined, the `{}` collapse the library's contract forbids): a consumer gets nothing, not a non-compliant report. Each is a defect against the fail-closed contract.", ""] + [f"- `{rel}`" for rel in wf] + [""]
    ev = sorted(rel for rel in findings.get("violations_on_empty_input", []) if rel not in undefined)
    rep += ["## Modules whose violations are empty on empty input", "", "Often by design (the module iterates a list that is absent); classified the same way.", ""]
    for g in ("orchestrator", "none", "self", "n/a"):
        items_ = [rel for rel in ev if guard.get(rel) == g]
        rep += [f"### guard = {g} ({len(items_)})", ""] + [f"- `{rel}`" for rel in items_] + [""]
    rep += ["", "## Modules with a runtime error on empty input (defects; no test written)", ""] + [f"- `{rel}`" for rel in sorted(defects)]
    (ROOT / "docs" / "TEST_GENERATION.md").write_text("\n".join(rep) + "\n")
    print(f"final: {passed} tests pass; findings: fail-open {len(findings.get('fail_closed_on_empty_input', []))}, empty violations {len(findings.get('violations_on_empty_input', []))}, defects {len(defects)}; remaining failures {len(failed)}")
    return 1 if failed else 0


# ---------------------------------------------------------------- --strengthen
VERDICT_RE = re.compile(r"^(compliant|allow|authorized|audit_passed|[a-z0-9][a-z0-9_]*_(compliant|ready))$")
FINDINGS_RE = re.compile(r"^(violations?|findings|deny|deny_reasons|[a-z0-9][a-z0-9_]*_(violations?|findings|deficiencies|gaps))$")
LOADS_RE = re.compile(r"^test_(\w+)_loads_on_empty_input if \{\n\tm := data\.([\w.]+) with input as \{\}", re.M)
ASSERTS_VERDICT_RE = re.compile(r"count\(v\)|count\(.*violations|compliant|violations_on_empty|fail_closed_on_empty")
SKIP_DIRS = {".git", "dist", "node_modules", ".github"}
PROTECTED = ("enforcement/git/",)  # CONTRIBUTING.md: protected paths; the generator reports them and leaves them


def is_test_file(path):
    return "/tests/" in "/" + path or path.rsplit("/", 1)[-1].startswith("test_") or path.endswith("_test.rego")


def package_index():
    """({package: [policy files]}, {file: {packages it references}}) from the source text, no OPA."""
    files, refs = collections.defaultdict(list), {}
    for root, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for n in names:
            rel = (pathlib.Path(root) / n).relative_to(ROOT).as_posix()
            if not n.endswith(".rego") or is_test_file(rel):
                continue
            text = (ROOT / rel).read_text(errors="ignore")
            m = re.search(r"^package\s+([\w.]+)", text, re.M)
            if m:
                files[m.group(1)].append(rel)
                refs[rel] = set(re.findall(r"\bdata\.([\w.]+)", text))
    return files, refs


def import_closure(pkg, files, refs):
    """The files that declare `pkg` and every package they reference, transitively."""
    out, seen, todo = set(), set(), [pkg]
    while todo:
        q = todo.pop()
        if q in seen:
            continue
        seen.add(q)
        for f in files.get(q, []):
            out.add(f)
            for ref in refs[f]:
                parts = ref.split(".")
                for i in range(len(parts), 0, -1):
                    if ".".join(parts[:i]) in files:
                        todo.append(".".join(parts[:i]))
                        break
    return sorted(out)


def load_only(src):
    """A generated smoke test that asserts `loads` and nothing about a verdict or a finding."""
    code = "\n".join(line for line in src.splitlines() if not line.lstrip().startswith("#"))
    return ("Generated smoke test for" in src and "loads_on_empty_input" in code and "is_object(" in code
            and not ASSERTS_VERDICT_RE.search(code))


def empty_input_facts(pkg, sources, pkg_files=()):
    """What data.<pkg> shows on empty input: (verdicts false, verdicts true, findings non-empty, verdict rules
    declared in `pkg_files` and undefined), each a sorted list of reference paths under the package; None when
    the package does not evaluate."""
    cmd = [OPA, "eval", "--format", "json", "--stdin-input", f"data.{pkg}"]
    for f in sources:
        cmd += ["-d", f]
    out = subprocess.run(cmd, cwd=ROOT, input="{}", capture_output=True, text=True)
    try:
        doc = json.loads(out.stdout)["result"][0]["expressions"][0]["value"]
    except (ValueError, KeyError, IndexError):
        return None
    if not isinstance(doc, dict):
        return None
    closed, opened, findings = [], [], []
    # a verdict rule the package declares and that has no value on empty input: undefined is not "not compliant"
    declared = set()
    for f in sources:
        if f in pkg_files:
            declared |= set(re.findall(r"^(?:default\s+)?([a-z][a-z0-9_]*)\s*(?::=|=|if\b)", (ROOT / f).read_text(errors="ignore"), re.M))
    undefined = sorted(n for n in declared if VERDICT_RE.match(n) and n not in doc)
    for name, value in sorted(doc.items()):
        if name.startswith("_") or not re.match(r"^[a-z][a-z0-9_]*$", name):
            continue
        if isinstance(value, bool) and VERDICT_RE.match(name):
            (opened if value else closed).append(name)
        elif isinstance(value, (list, dict)) and FINDINGS_RE.match(name):
            if len(value) > 0:
                findings.append(name)
        elif isinstance(value, dict):
            for field, fv in sorted(value.items()):
                if isinstance(fv, bool) and re.match(r"^[a-z][a-z0-9_]*$", field) and (VERDICT_RE.match(field) or field == "overall_compliant"):
                    (opened if fv else closed).append(f"{name}.{field}")
    return closed, opened, findings, undefined


def strengthened(src, stem, pkg, facts):
    """The test file with the fail-closed assertions the package meets appended."""
    closed, opened, findings, undefined = facts
    add = []
    if opened:
        add += [f"# NOT MET (found by gen_tests.py --strengthen): fail_closed_on_empty_input -- true on empty input: {', '.join(opened)}", ""]
    if undefined:
        add += [f"# NOTE (gen_tests.py --strengthen): declared without a `default` and undefined on empty input, so not asserted: {', '.join(undefined)}", ""]
    if closed and f"test_{stem}_fail_closed_on_empty_input" not in src:
        add += [f"test_{stem}_fail_closed_on_empty_input if {{"] + [f"\tdata.{pkg}.{ref} == false with input as {{}}" for ref in closed] + ["}", ""]
    if findings and f"test_{stem}_violations_on_empty_input" not in src:
        add += [f"test_{stem}_violations_on_empty_input if {{"] + [f"\tcount(data.{pkg}.{ref}) > 0 with input as {{}}" for ref in findings] + ["}", ""]
    if not closed and not opened and not findings and not undefined:
        add += ["# NO VERDICT (gen_tests.py --strengthen): on empty input the package exposes no verdict rule and no findings",
                "# collection, so there is nothing to assert beyond `loads`.", ""]
    return src.rstrip("\n") + "\n\n" + "\n".join(add).rstrip("\n") + "\n"


def strengthen(targets):
    files, refs = package_index()
    if not targets:
        targets = []
        for root, dirs, names in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            targets += [(pathlib.Path(root) / n).relative_to(ROOT).as_posix() for n in names if "smoke" in n and n.endswith(".rego")]
    done, no_verdict, fail_open, undef, protected, errors = [], [], [], [], [], []
    for rel in sorted(targets):
        path = ROOT / rel
        src = path.read_text()
        m = LOADS_RE.search(src)
        if not m or not load_only(src) or "gen_tests.py --strengthen)" in src:
            continue
        if rel.startswith(PROTECTED):
            protected.append(f"{rel}: a change there needs the Approved-By trailer")
            continue
        stem, pkg = m.group(1), m.group(2)
        sources = import_closure(pkg, files, refs)
        facts = empty_input_facts(pkg, sources, files.get(pkg, []))
        if facts is None:
            errors.append(f"{rel}: data.{pkg} did not evaluate on empty input")
            continue
        new = strengthened(src, stem, pkg, facts)
        path.write_text(new)
        subprocess.run([OPA, "fmt", "-w", rel], cwd=ROOT, capture_output=True, text=True)
        run = subprocess.run([OPA, "test", rel, *sources, "--timeout", "60s"], cwd=ROOT, capture_output=True, text=True)
        if run.returncode != 0:
            path.write_text(src)
            errors.append(f"{rel}: the strengthened test does not pass with the package's imports; left as it was\n    "
                          + "\n    ".join((run.stdout + run.stderr).splitlines()[:4]))
            continue
        closed, opened, findings, undefined = facts
        done.append(rel)
        if opened:
            fail_open.append(f"{rel}: data.{pkg} true on empty input: {', '.join(opened)}")
        if undefined:
            undef.append(f"{rel}: data.{pkg} undefined on empty input: {', '.join(undefined)}")
        if not closed and not opened and not findings and not undefined:
            no_verdict.append(f"{rel}: data.{pkg}")
    print(f"strengthen: {len(done)} load-only smoke tests rewritten, {len(done) - len(no_verdict)} now assert a verdict or a finding, "
          f"{len(no_verdict)} have no verdict on empty input, {len(fail_open)} expose a verdict that is true on empty input, "
          f"{len(undef)} declare a verdict that is undefined on empty input")
    for title, items in (("no verdict on empty input (load-only kept)", no_verdict), ("FAIL-OPEN: a verdict is true on empty input", fail_open),
                         ("a declared verdict is undefined on empty input", undef), ("protected path, left as it is", protected),
                         ("not rewritten", errors)):
        if items:
            print(f"  {title}:")
            for i in items:
                print(f"    {i}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
