#!/usr/bin/env python3
"""Generate COVERAGE.md — which policy packages have tests, and which do not.

Run from the repository root:

    python3 scripts/coverage_report.py > COVERAGE.md
    python3 scripts/coverage_report.py --check   # CI (via make check-coverage): fail if COVERAGE.md is stale,
                                                 # a framework key has no entry in scripts/coverage_labels.json,
                                                 # an entry names no key, or a module's METADATA carries a label

The untested list is a work queue, not an accusation. Every entry is a small,
self-contained, verifiable contribution: copy the shape of an existing test,
write cases for the violations the policy defines, and `opa test` either passes
or it does not. See CONTRIBUTING.md for the pattern.

When does a policy file count as tested? When its package is, by either of:

  1. name: a test package is named for it (`x.y_test` tests `x.y`; `pci_dss_tests.x_test` tests `pci_dss.x`);
  2. reference: a test file with at least one `test_*` rule reads a rule that package defines, as
     `data.<package>.<rule>` or through an import of the package or a parent of it.

For 2, comments, strings and `with data.... as` mocks are not reads, and neither is a test package's own fixture.
The library-wide sweeps (SWEEPS below) do not count: they only show that an entrypoint fails on empty input, and
counting them would mark every entrypoint as tested. A package reached only through another package (a section
behind a master report) does not count either. The measure is per package and is not line coverage.
"""

import collections
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKIP = {".git", ".github", "scripts"}
LABELS_FILE = ROOT / "scripts" / "coverage_labels.json"
LABELS = ("validated", "partial", "experimental")
SWEEPS = ("tests/framework_keys/", "tests/no_data/", "benchmarks/cis/_framework_key_tests/")


def is_test(p: pathlib.Path) -> bool:
    return p.name.startswith("test_") or p.name.endswith("_test.rego")


def package_of(p: pathlib.Path) -> str:
    m = re.search(r"^package\s+([\w.]+)", p.read_text(errors="ignore"), re.M)
    return m.group(1) if m else ""


def named_package(test_pkg: str) -> str:
    """Rule 1: `pci_dss_tests.x_test` tests `pci_dss.x`: a test tree kept out of the policy namespace so that
    evaluating `data.pci_dss` does not also run the tests. Only a suffix is removed, so that a name such as
    `security_testing` is left whole."""
    return re.sub(r"_test(?=\.|$)", "", re.sub(r"^(\w+)_tests\.", r"\1.", test_pkg))


NOISE_RE = re.compile(r'"(?:\\.|[^"\\\n])*"|`[^`]*`|#[^\n]*')
IMPORT_RE = re.compile(r"(?m)^import\s+data\.([\w.]+)(?:\s+as\s+(\w+))?[ \t]*$")
MOCK_RE = re.compile(r"\bwith\s+data\.[\w.]+")
RULE_RE = re.compile(r"(?m)^(?:default\s+)?(?!(?:package|import)\b)([A-Za-z_]\w*)")
TEST_RULE_RE = re.compile(r"(?m)^test_\w+")


def referenced_packages(sources: list[str], rules: dict[str, set], packages: set) -> set:
    """Rule 2: the packages in `rules` ({policy package: names of its rules}) that the test sources read.
    `packages` is every package, test packages included, so that a read of `data.x.y_test.fixture` resolves to
    the test package and not to a rule of `x`."""
    found = set()
    for src in sources:
        # strings and comments go; a backslash-escaped quote inside a string is part of the string
        code = NOISE_RE.sub(" ", src)
        if not TEST_RULE_RE.search(code):
            continue
        aliases = {m.group(2) or m.group(1).rsplit(".", 1)[-1]: m.group(1) for m in IMPORT_RE.finditer(code)}
        body = MOCK_RE.sub(" ", IMPORT_RE.sub(" ", code))
        refs = re.findall(r"(?<![\w.])data\.([A-Za-z_][\w.]*)", body)
        for alias, target in aliases.items():
            refs += [f"{target}.{m}" for m in re.findall(rf"(?<![\w.]){alias}\.([A-Za-z_][\w.]*)", body)]
        for ref in refs:
            parts = ref.split(".")
            for i in range(len(parts) - 1, 0, -1):
                pkg = ".".join(parts[:i])
                if pkg in packages:
                    if parts[i] in rules.get(pkg, ()):
                        found.add(pkg)
                    break
    return found


def tree_files(root: pathlib.Path = ROOT) -> tuple[list, list]:
    """(policy files, test files) under `root`. Tracked and new files only, so ignored build output
    (converters/packaging/*/out) never counts; CI sees the same set."""
    listed = subprocess.run(["git", "-C", str(root), "ls-files", "-co", "--exclude-standard", "*.rego"],
                            capture_output=True, text=True, check=True).stdout.split()
    regos = [root / f for f in listed
             if (root / f).is_file() and not any(part in SKIP for part in pathlib.Path(f).parts)]
    return [p for p in regos if not is_test(p)], [p for p in regos if is_test(p)]


def tested_packages(policies: list, tests: list, root: pathlib.Path = ROOT) -> set:
    """The tested policy packages, by the rule at the top of this file. scripts/coverage_stamp.py uses it too."""
    rules = collections.defaultdict(set)
    for p in policies:
        rules[package_of(p)] |= set(RULE_RE.findall(p.read_text(errors="ignore")))
    packages = set(rules) | {package_of(p) for p in tests}
    counted = [p.read_text(errors="ignore") for p in tests
               if not p.relative_to(root).as_posix().startswith(SWEEPS)]
    return {named_package(package_of(p)) for p in tests} | referenced_packages(counted, rules, packages)


def _wasm_build():
    sys.path.insert(0, str(ROOT / "converters" / "packaging" / "wasm"))
    import build as wasm_build  # noqa: E402
    return wasm_build


def _key_of(pkg: str) -> str:
    return (pkg[: -len(".main")] if pkg.endswith(".main") else pkg)


def framework_key_dirs() -> dict[str, str]:
    """{framework key: directory of its compliance_report package}: the package holding a
    compliance_report entrypoint, as the wasm build finds them. The directory is what the site
    (scripts/build_site.py, scripts/gen_pages_catalog.py) uses to put a key's label on its page."""
    wasm_build = _wasm_build()
    eps = set()
    for c in wasm_build.discover().values():
        eps |= {e[: -len("/compliance_report")] for e in c["entrypoints"] if e.endswith("/compliance_report")}
    dirs = {}
    for p, rel in wasm_build.policy_files():
        m = wasm_build.PKG_RE.search(p.read_text(errors="ignore"))
        if m and m.group(1).replace(".", "/") in eps:
            dirs.setdefault(_key_of(m.group(1)), rel.rsplit("/", 1)[0])
    return dict(sorted(dirs.items()))


def framework_keys() -> list[str]:
    """Every framework key (dots for slashes, without the trailing .main)."""
    return list(framework_key_dirs())


# METADATA must not carry its own label: scripts/coverage_labels.json is the single source, so a
# second copy in a module could only drift. (No module carries one today; this keeps it that way.)
METADATA_LABEL_RE = re.compile(
    r"(?m)^#\s+(coverage_label|validation_label|validation_status|maturity|label)\s*:")


def metadata_label_fields() -> list[str]:
    """Modules whose METADATA carries a label-like field; each is an error."""
    found = []
    for p, rel in _wasm_build().policy_files():
        src = p.read_text(errors="ignore")
        if "# METADATA" in src:
            found += [f"{rel}: METADATA field '{m.group(1)}' duplicates scripts/coverage_labels.json; "
                      "put the label there instead" for m in METADATA_LABEL_RE.finditer(src)]
    return found


def coverage_labels(keys: list[str]) -> tuple[dict, list[str], list[str]]:
    """Return ({key: entry}, unlabelled keys, errors). A key without an entry is experimental."""
    data = json.loads(LABELS_FILE.read_text())["coverage_labels"]
    fw = data["frameworks"]
    errors = [f"{k}: label {v.get('label')!r} is not one of {', '.join(LABELS)}"
              for k, v in fw.items() if v.get("label") not in LABELS]
    errors += [f"{k}: label {v['label']} needs an 'evidence' string saying where"
               for k, v in fw.items() if v.get("label") in ("validated", "partial") and not v.get("evidence")]
    errors += [f"{k}: labelled but no such framework key" for k in fw if k not in keys]
    unlabelled = [k for k in keys if k not in fw]
    return fw, unlabelled, errors


def label_of(labels: dict, key: str) -> str:
    return labels.get(key, {}).get("label", "experimental")


def main() -> int:
    policies, tests = tree_files()

    tested = tested_packages(policies, tests)
    untested = sorted(p for p in policies if package_of(p) not in tested)

    total = len(policies)
    covered = total - len(untested)
    pct = round(covered / total * 100) if total else 0

    out = []
    w = out.append
    w("# Test coverage\n")
    w("> **Generated** — do not edit by hand. Refresh with "
      "`python3 scripts/coverage_report.py > COVERAGE.md`\n")
    w(f"**{covered} of {total} policy files have tests ({pct}%).** "
      f"{len(tests)} test files, {len(untested)} policies still uncovered.\n")
    keys = framework_keys()
    labels, unlabelled, errors = coverage_labels(keys)
    errors += metadata_label_fields()
    if "--check" in sys.argv:
        # every framework key needs an explicit entry, so a new key cannot ship unlabelled
        errors += [f"{k}: framework key has no entry; add one (\"label\": \"experimental\" if new)"
                   for k in unlabelled]
    if errors:
        sys.stderr.write("scripts/coverage_labels.json:\n  " + "\n  ".join(errors) + "\n")
        return 1
    counts = collections.Counter(labels.get(k, {}).get("label", "experimental") for k in keys)
    w("## How far each framework has been validated\n")
    w("A passing unit test proves a rule does what its author meant; it does not prove the rule reads what a real")
    w("collector sends. Every framework key carries one label, kept in `scripts/coverage_labels.json`:\n")
    w("- **validated**: run against real host or tenant evidence and the results checked; the evidence column says where.")
    w("- **partial**: rules implemented and unit-tested, but the evidence or collector is incomplete, or the module")
    w("  covers a subset of the benchmark; the evidence column says what is missing.")
    w("- **experimental**: generated or new, not yet run on real evidence. Treat its results as unverified.\n")
    w(f"**{len(keys)} framework keys: {counts['validated']} validated, {counts['partial']} partial, "
      f"{counts['experimental']} experimental.**\n")
    w("| framework key | label | modules | evidence |")
    w("|---|---|---|---|")
    ranked = sorted(keys, key=lambda k: (LABELS.index(labels.get(k, {}).get("label", "experimental")), k))
    for k in ranked:
        e = labels.get(k, {})
        label = e.get("label", "experimental") + ("" if k in labels else " (unlabelled)")
        mods = f"`{e['modules']}`" if e.get("modules") else ""
        w(f"| `{k}` | {label} | {mods} | {e.get('evidence', '')} |")
    w("")

    w("## Why this file exists\n")
    w("This library is maintained on a best-effort basis and it is free. Publishing")
    w("the gap is cheaper than hiding it, and it answers \"where can I help?\"")
    w("directly — every uncovered policy below is a real, bounded,")
    w("mergeable contribution.\n")
    w("A file counts as tested when a test is named for its package, or a test reads a rule of its package;")
    w("the library-wide empty-input sweeps do not count. The exact rule is at the top of")
    w("`scripts/coverage_report.py`.\n")
    w("**Each one is small.** Copy the shape of a test that already exists next to")
    w("a covered policy, write cases for the violations the policy defines, and run")
    w("`opa test`. It passes or it does not — there is no judgement call. See")
    w("[CONTRIBUTING.md](CONTRIBUTING.md).\n")
    w("Pick anything below, open a PR, and say in the description which file you")
    w("took so two people do not write the same test.\n")

    by_area = collections.Counter()
    for p in untested:
        rel = p.relative_to(ROOT)
        by_area["/".join(rel.parts[:2])] += 1

    w("## Where the gaps are\n")
    w("| area | policies without tests |")
    w("|---|---|")
    for area, n in by_area.most_common():
        w(f"| `{area}` | {n} |")
    w("")

    w("## The queue\n")
    grouped = collections.defaultdict(list)
    for p in untested:
        rel = p.relative_to(ROOT)
        grouped["/".join(rel.parts[:-1])].append(rel.name)
    for d in sorted(grouped):
        w(f"<details><summary><code>{d}</code> — {len(grouped[d])} file(s)</summary>\n")
        for name in sorted(grouped[d]):
            w(f"- `{name}`")
        w("\n</details>\n")

    text = "\n".join(out) + "\n"
    if "--check" in sys.argv:
        current = (ROOT / "COVERAGE.md").read_text() if (ROOT / "COVERAGE.md").exists() else ""
        if current != text:
            print("COVERAGE.md is stale; run: python3 scripts/coverage_report.py > COVERAGE.md")
            return 1
        print(f"COVERAGE.md current: {covered} of {total} policy files have tests")
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
