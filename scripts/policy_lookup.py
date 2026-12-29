#!/usr/bin/env python3
"""Find a policy set by standard or version, download just that set, and list the gaps.

    python3 scripts/policy_lookup.py find rhel 9              # every word must match (standard, version, key, publisher)
    python3 scripts/policy_lookup.py find stig --version V2R10
    python3 scripts/policy_lookup.py show stig_rhel_9         # one key in full: versions, entrypoints, files
    python3 scripts/policy_lookup.py get stig_rhel_9 --out ./policies      # copy only the files that key needs
    python3 scripts/policy_lookup.py get pci_dss --tar pci_dss.tar.gz --ref main
    python3 scripts/policy_lookup.py gaps                     # what is missing or unfinished
    python3 scripts/policy_lookup.py build [--check] [--verify]            # regenerate docs/lookup.json and docs/LOOKUP.md

`find`, `show`, `get` and `gaps` need only Python 3.9+ and read docs/lookup.json. The script works on its own,
without a clone: saved anywhere, it fetches the index and the files for one key from GitHub at --ref (a release
tag, or main). Inside a clone it reads the working tree unless --ref is given.

`build` needs the repository, PyYAML and opa. The index has one row per framework key in standards.yaml. A row's
`paths` are the key's own directories plus every file outside them that its modules read (other packages and data
files, followed until nothing is added), so a downloaded set compiles on its own; `build --verify` runs
`opa check` on every row's set to prove it. `make check-generated` runs `build --check --verify`.
"""
from __future__ import annotations

import argparse
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request
from pathlib import Path

REPO = "ynotbhatc/rego_policy_libraries"
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
IN_CLONE = (ROOT / "standards.yaml").is_file() and (ROOT / "benchmarks").is_dir()
LOOKUP_JSON = "docs/lookup.json"
LOOKUP_MD = "docs/LOOKUP.md"
POLICY_TREES = ("benchmarks", "frameworks", "governance", "enforcement", "threat_detection", "crosswalk", "golden")
LABEL_RANK = {"validated": 0, "partial": 1, "experimental": 2}
ROADMAP = "docs/FRAMEWORK_ROADMAP.md"
REQUEST_URL = f"https://github.com/{REPO}/issues/new?template=framework_request.yml"


# ---------------------------------------------------------------------------------------------- build (clone only)

def is_test(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return "/tests/" in f"/{rel}" or name.startswith("test_") or name.endswith("_test.rego")


def tracked(*suffixes: str) -> list[str]:
    out = subprocess.run(["git", "ls-files", "--", *POLICY_TREES], cwd=ROOT, capture_output=True, text=True, check=True)
    return sorted(p for p in out.stdout.splitlines() if p.endswith(suffixes))


def inspect_tree() -> tuple[dict, dict]:
    """({key: {dirs, class, domains}}, {file: package}) from the package METADATA blocks and package lines."""
    keys: dict[str, dict] = {}
    for tree in POLICY_TREES:
        res = subprocess.run(["opa", "inspect", "-a", "-f", "json", tree], cwd=ROOT, capture_output=True, text=True)
        if res.returncode != 0:
            sys.exit(f"opa inspect failed on {tree}:\n{res.stderr}")
        for ann in json.loads(res.stdout).get("annotations") or []:
            a = ann.get("annotations", {})
            custom = a.get("custom") or {}
            fw = custom.get("framework")
            if a.get("scope") != "package" or not isinstance(fw, str):
                continue
            row = keys.setdefault(fw, {"dirs": set(), "class": set(), "domains": set(), "titles": {}})
            row["dirs"].add(str(Path(ann["location"]["file"]).parent))
            if isinstance(a.get("title"), str):
                row["titles"][ann["location"]["file"]] = a["title"].strip()
            if isinstance(custom.get("class"), str):
                row["class"].add(custom["class"])
            row["domains"].update(d for d in custom.get("domains") or [] if isinstance(d, str))
    packages: dict[str, str] = {}
    for rel in tracked(".rego"):
        m = re.search(r"(?m)^package\s+([A-Za-z0-9_.]+)", (ROOT / rel).read_text(errors="replace"))
        if m:
            packages[rel] = m.group(1)
    return keys, packages


REF = re.compile(r"\bdata\.([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)")


def closure(own_files: list[str], packages: dict[str, str], data_files: dict[str, str]) -> list[str]:
    """own_files plus every non-test module and data file they read, followed until nothing is added."""
    by_pkg: dict[str, list[str]] = {}
    for rel, pkg in packages.items():
        if not is_test(rel):
            by_pkg.setdefault(pkg, []).append(rel)
    have = set(own_files)
    queue = [f for f in own_files if f.endswith(".rego") and not is_test(f)]
    while queue:
        rel = queue.pop()
        for ref in set(REF.findall((ROOT / rel).read_text(errors="replace"))):
            parts = ref.split(".")
            # a reference names a package, a rule inside one, or a path under a data file: try every prefix
            for n in range(len(parts), 0, -1):
                prefix = ".".join(parts[:n])
                for dep in by_pkg.get(prefix, []):
                    if dep not in have:
                        have.add(dep)
                        queue.append(dep)
                for dfile, dprefix in data_files.items():
                    if dprefix == prefix and dfile not in have:
                        have.add(dfile)
    return sorted(have)


def collapse(files: list[str], all_files: set[str]) -> list[str]:
    """Directories where every tracked file under them is wanted, single files otherwise."""
    wanted = set(files)
    by_dir: dict[str, set[str]] = {}
    for f in all_files:
        d = f.rsplit("/", 1)[0]
        by_dir.setdefault(d, set()).add(f)
    out, done = [], set()
    for d in sorted({f.rsplit("/", 1)[0] for f in wanted}, key=lambda x: (x.count("/"), x)):
        if any(d == p or d.startswith(p + "/") for p in out if not p.endswith((".rego", ".json", ".yaml", ".yml"))):
            continue
        under = {f for dd, fs in by_dir.items() if dd == d or dd.startswith(d + "/") for f in fs}
        if under <= wanted:
            out.append(d)
            done |= under
    out += sorted(wanted - done)
    return sorted(out)


def build_rows() -> dict:
    import yaml  # noqa: PLC0415 (build only)

    reg = yaml.safe_load((ROOT / "standards.yaml").read_text())["frameworks"]
    labels = json.loads((ROOT / "scripts/coverage_labels.json").read_text())["coverage_labels"]["frameworks"]
    keys, packages = inspect_tree()
    all_files = set(tracked(".rego", ".json", ".yaml", ".yml"))
    data_files = {f: f.rsplit("/", 1)[0].replace("/", ".") for f in all_files
                  if f.rsplit("/", 1)[-1] in ("data.json", "data.yaml", "data.yml")}
    examples: dict[str, str] = {}
    for chk in sorted((ROOT / "examples").glob("*/check.sh")):
        for d in re.findall(r'-d "\$root/([^"]+)"', chk.read_text()):
            examples[d] = f"examples/{chk.parent.name}"
    m = re.search(r"(?m)^## \[(\d+\.\d+\.\d+)\]", (ROOT / "CHANGELOG.md").read_text())
    rows = []
    for key in sorted(reg):
        entry, live = reg[key], keys.get(key)
        if not live:
            continue
        dirs = sorted(live["dirs"])
        own = sorted(f for f in all_files if any(f.startswith(d + "/") for d in dirs))
        files = closure(own, packages, data_files)
        policy = [f for f in files if f.endswith(".rego") and not is_test(f)]
        own_policy = [f for f in own if f.endswith(".rego") and not is_test(f)]
        reports = sorted({packages[f] for f in own_policy if f in packages
                          and re.search(r"(?m)^compliance_report\b", (ROOT / f).read_text(errors="replace"))})
        entrypoints = [f"data.{p}.compliance_report" for p in reports if p.endswith(".main")]
        # no <key>.main: list the reports that no other report in the set sits above (the tree's own top level)
        other = [] if entrypoints else [f"data.{p}.compliance_report" for p in reports
                                        if not any(p.startswith(q + ".") for q in reports)][:8]
        # the module's own name for itself: the title of its <key>.main package, else of its shortest-named file
        titled = sorted(live["titles"], key=lambda f: (not packages.get(f, "").endswith(".main"), len(f), f))
        title = live["titles"][titled[0]] if titled else ""
        if title.startswith("Bridge:"):  # a routing alias describes the route, not the policy
            title = ""
        found = sorted({labels[e[5:-len(".main.compliance_report")]]["label"] for e in entrypoints
                        if e[5:-len(".main.compliance_report")] in labels}, key=LABEL_RANK.get)
        standards = [{"standard": s["standard"], "version": str(s["version"]), "publisher": s.get("publisher", "")}
                     for s in entry.get("standards") or []]
        gaps = []
        if not entry.get("internal"):
            if any(s["version"] == "unknown" for s in standards):
                gaps.append("version-not-stated")
            if not entrypoints:
                gaps.append("no-main-entrypoint")
            if found and found[0] == "experimental":
                gaps.append("not-run-on-real-evidence")
            elif found and found[0] == "partial":
                gaps.append("evidence-incomplete")
        rows.append({
            "key": key,
            "title": title,
            "internal": bool(entry.get("internal")),
            "standards": standards,
            "class": sorted(live["class"]),
            "domains": sorted(live["domains"]),
            "directories": dirs,
            "paths": collapse(files, all_files),
            "depends_on": sorted({f.rsplit("/", 1)[0] for f in files if f not in own}),
            "entrypoints": sorted(set(entrypoints)) or other,
            "policy_files": len(own_policy),
            "label": found[0] if found else None,
            "example": next((examples[d] for d in dirs if d in examples), None),
            "gaps": gaps,
        })
    return {"schema": 1, "library_version": m.group(1) if m else None, "repository": REPO, "rows": rows}


def verify(doc: dict) -> list[str]:
    """`opa check` on each row's own download set (tests left out): a row that needs a file it does not list fails."""
    problems = []
    for row in doc["rows"]:
        files = [f for f in expand(row["paths"]) if not is_test(f) and f.endswith((".rego", "data.json", "data.yaml", "data.yml"))]
        res = subprocess.run(["opa", "check", *files], cwd=ROOT, capture_output=True, text=True)
        if res.returncode != 0:
            problems.append(f"{row['key']}: its download set does not compile on its own\n    " + res.stderr.strip().replace("\n", "\n    ")[:600])
    return problems


def expand(paths: list[str]) -> list[str]:
    out = []
    for p in paths:
        q = ROOT / p
        out += sorted(str(f.relative_to(ROOT)) for f in q.rglob("*") if f.is_file()) if q.is_dir() else [p]
    return out


GAP_TEXT = {
    "version-not-stated": "The module does not state which version of the standard it implements",
    "no-main-entrypoint": "No `<key>.main.compliance_report` entrypoint in the key's own directories",
    "evidence-incomplete": "Label `partial`: run on real evidence, with collector or coverage gaps open",
    "not-run-on-real-evidence": "Label `experimental`: unit-tested, not yet run on real evidence",
}


def std_cell(row: dict) -> tuple[str, str, str]:
    if row["internal"] or not row["standards"]:
        return "AAC policy (no upstream standard)", "", "AAC"
    stds = row["standards"]
    pubs = " + ".join(dict.fromkeys(s["publisher"] for s in stds))
    if len(stds) == 1:
        return stds[0]["standard"], stds[0]["version"], pubs
    # several source documents: each keeps its own version beside its name
    return "; ".join(f"{s['standard']} ({s['version']})" for s in stds), f"{len(stds)} documents", pubs


def render_md(doc: dict) -> str:
    rows = doc["rows"]
    out = [
        "# Find a policy",
        "",
        "<!-- Generated by scripts/policy_lookup.py build from standards.yaml, the package METADATA, scripts/coverage_labels.json",
        "     and examples/. Do not edit: `make check-generated` fails when it is stale. -->",
        "",
        f"One row per policy set at library version {doc['library_version']}: {len(rows)} policy sets. A policy set is one "
        "`framework` entry of `standards.yaml`; its count differs from the framework catalogs on the README and from "
        "the `data.<key>.main` framework keys in COVERAGE.md: [what each count means](GLOSSARY_COUNTS.md). Search this page for a "
        "standard, a version or a platform (Ctrl-F or Cmd-F), use the "
        f"[search page](https://ynotbhatc.github.io/rego_policy_libraries/find.html), or ask the command line:",
        "",
        "```bash",
        "python3 scripts/policy_lookup.py find rhel 9            # every word must match",
        "python3 scripts/policy_lookup.py find stig --version V2R10",
        "python3 scripts/policy_lookup.py show stig_rhel_9       # versions, entrypoints, files",
        "```",
        "",
        "## Download one policy set",
        "",
        "`get` copies only the files one key needs: its own directories and every module and data file they read. "
        "CI checks that each set compiles on its own.",
        "",
        "```bash",
        "# inside a clone",
        "python3 scripts/policy_lookup.py get stig_rhel_9 --out ./policies",
        "",
        "# without a clone: one file, Python 3.9 or later, nothing else to install",
        f"curl -fsSLO https://raw.githubusercontent.com/{REPO}/main/scripts/policy_lookup.py",
        "python3 policy_lookup.py get stig_rhel_9 --ref main --out ./policies",
        "python3 policy_lookup.py get pci_dss --ref main --tar pci_dss.tar.gz",
        "```",
        "",
        "`--ref` is a release tag from the first release that carries this index, or `main`. The command prints the "
        "`opa eval` line for the set it wrote; give `opa` the output directory itself, so data files keep their paths. "
        "Whole-library downloads (the OPA bundle, WASM bundles, OSCAL catalogs) are on the "
        f"[releases page](https://github.com/{REPO}/releases).",
        "",
        "## The index",
        "",
        "**Label** is the [coverage label](COVERAGE.md): `validated` run on real evidence, `partial` evidence or "
        "collector incomplete, `experimental` unit-tested only. **Sample** links a worked input under `examples/`.",
        "",
    ]
    groups: dict[str, list[dict]] = {}
    for r in rows:
        groups.setdefault(std_cell(r)[2] or "Other", []).append(r)
    for pub in sorted(groups, key=lambda p: (p == "AAC", p.lower())):
        out += [f"### {pub}", "", "| Standard | Version | Key | Entrypoint | Label | Sample |", "|---|---|---|---|---|---|"]
        for r in sorted(groups[pub], key=lambda r: (std_cell(r)[0].lower(), r["key"])):
            std, ver, _ = std_cell(r)
            ep = "<br>".join(f"`{e}`" for e in r["entrypoints"]) or "—"
            sample = f"[sample](../{r['example']}/)" if r["example"] else "—"
            name = f"[{std}](../{r['directories'][0]}/)" + (f"<br><sub>{r['title'].replace('|', '/')}</sub>" if r.get("title") else "")
            out.append(f"| {name} | {ver or '—'} | `{r['key']}` | {ep} | {r['label'] or '—'} | {sample} |")
        out.append("")
    out += render_gaps_md(doc)
    return "\n".join(out) + "\n"


def render_gaps_md(doc: dict) -> list[str]:
    rows = [r for r in doc["rows"] if not r["internal"]]
    out = ["## Gaps that can be filled", "",
           "Generated from the same index. Each is a contribution someone can pick up; "
           "[CONTRIBUTING.md](../CONTRIBUTING.md) says how.", ""]
    n_label = {k: sum(1 for r in rows if r["label"] == k) for k in LABEL_RANK}
    with_sample = sum(1 for r in rows if r["example"])
    out += [
        "| Gap | Count | What closes it |",
        "|---|---:|---|",
        f"| A standard that is not in the library | see roadmap | The ranked backlog is [FRAMEWORK_ROADMAP.md](FRAMEWORK_ROADMAP.md); ask for one with a [framework request]({REQUEST_URL}) |",
        f"| A newer upstream version than the one implemented | run the check | `make standards-releases` compares every row with its publisher (network); a newer version is added as a new directory beside the old one |",
        f"| Not yet run on real evidence (`experimental`) | {n_label['experimental']} | Run the key on real facts and record the result in `scripts/coverage_labels.json` |",
        f"| Evidence or collector incomplete (`partial`) | {n_label['partial']} | The missing facts are named in the label's evidence note and the module headers |",
        f"| No worked sample input | {len(rows) - with_sample} | Add `examples/<name>/` with `facts.json`, a README and a `check.sh` ({with_sample} keys have one) |",
        f"| Version of the standard not stated | {sum(1 for r in rows if 'version-not-stated' in r['gaps'])} | State the version in the module header and in `standards.yaml` |",
        f"| No `<key>.main.compliance_report` entrypoint | {sum(1 for r in rows if 'no-main-entrypoint' in r['gaps'])} | Add a `<key>_main.rego` orchestrator that reports fail-closed |",
        "",
    ]
    for gap in ("evidence-incomplete", "version-not-stated", "no-main-entrypoint"):
        hit = [r for r in rows if gap in r["gaps"]]
        if hit:
            out += [f"**{GAP_TEXT[gap]}:** " + ", ".join(f"`{r['key']}`" for r in hit) + ".", ""]
    out += ["`python3 scripts/policy_lookup.py gaps` prints the same list; add `--kind not-run-on-real-evidence` "
            "for the keys still labelled `experimental`.", ""]
    return out


def cmd_build(a) -> int:
    if not IN_CLONE:
        sys.exit("build needs the repository")
    doc = build_rows()
    j = json.dumps(doc, indent=1) + "\n"
    md = render_md(doc)
    problems = []
    if a.check:
        for rel, text in ((LOOKUP_JSON, j), (LOOKUP_MD, md)):
            if not (ROOT / rel).is_file() or (ROOT / rel).read_text() != text:
                problems.append(f"{rel} is stale: run python3 scripts/policy_lookup.py build")
    else:
        (ROOT / LOOKUP_JSON).write_text(j)
        (ROOT / LOOKUP_MD).write_text(md)
    if a.verify:
        problems += verify(doc)
    for p in problems:
        print(p, file=sys.stderr)
    if not problems:
        print(f"policy lookup: {len(doc['rows'])} keys, {'current' if a.check else 'written'}"
              + ("; every download set compiles on its own" if a.verify else ""))
    return 1 if problems else 0


# ---------------------------------------------------------------------------------------- find / show / get / gaps

def fetch(url: str) -> bytes:
    if not url.startswith("https://"):
        sys.exit(f"refusing to fetch {url}")
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "policy-lookup"}), timeout=120) as r:  # noqa: S310
            return r.read()
    except urllib.error.HTTPError as e:
        if e.code == 404 and url.endswith(LOOKUP_JSON):
            sys.exit(f"no index at that ref ({url}): releases up to v2.7.0 do not carry {LOOKUP_JSON}; use --ref main or a later tag")
        sys.exit(f"could not fetch {url}: HTTP {e.code}")
    except urllib.error.URLError as e:
        sys.exit(f"could not fetch {url}: {e.reason}")


def load_index(a) -> dict:
    if a.lookup:
        return json.loads(Path(a.lookup).read_text())
    if IN_CLONE and not a.ref:
        p = ROOT / LOOKUP_JSON
        if not p.is_file():
            sys.exit(f"{LOOKUP_JSON} is missing: run python3 scripts/policy_lookup.py build")
        return json.loads(p.read_text())
    ref = a.ref or "main"
    return json.loads(fetch(f"https://raw.githubusercontent.com/{REPO}/{ref}/{LOOKUP_JSON}"))


def tokens(r: dict) -> set[str]:
    text = " ".join([r["key"], r.get("title", ""), *r["domains"], *r["directories"],
                     *(f"{s['standard']} {s['version']} {s['publisher']}" for s in r["standards"])]).lower()
    return set(re.findall(r"[a-z0-9]+", text))


def word_hit(word: str, toks: set[str]) -> bool:
    """A short word (a version digit, "9", "22") must be a whole token; a longer one may be part of a token."""
    return word in toks if len(word) < 3 else any(word in t for t in toks)


def match(doc: dict, words: list[str], version: str | None) -> list[dict]:
    words = [w for word in words for w in re.findall(r"[a-z0-9]+", word.lower())]
    out = []
    for r in doc["rows"]:
        toks = tokens(r)
        if all(word_hit(w, toks) for w in words) and (
                not version or any(version.lower().lstrip("v") in s["version"].lower() for s in r["standards"])):
            out.append(r)
    return out


def cmd_find(a) -> int:
    doc = load_index(a)
    hits = match(doc, a.words, a.version)
    if not hits:
        print("Nothing in the library matches. The backlog of standards not yet covered is "
              f"{ROADMAP}; ask for one at {REQUEST_URL}")
        return 1
    w = max(len(r["key"]) for r in hits)
    for r in hits:
        std, ver, _ = std_cell(r)
        print(f"{r['key']:<{w}}  {ver or '-':<14}  {r['label'] or '-':<12}  {std}" + (f"  [{r['title']}]" if r.get("title") else ""))
    print(f"\n{len(hits)} of {len(doc['rows'])} keys (library {doc['library_version']}). "
          "Next: policy_lookup.py show <key>, or get <key> --out DIR")
    return 0


def one(doc: dict, key: str) -> dict:
    for r in doc["rows"]:
        if r["key"] == key:
            return r
    near = [r["key"] for r in doc["rows"] if key.lower() in r["key"]]
    sys.exit(f"no key {key!r}" + (f"; did you mean: {', '.join(near[:8])}" if near else "; try: policy_lookup.py find <words>"))


def eval_line(r: dict, base: str = ".") -> str | None:
    if not r["entrypoints"]:
        return None
    # the whole output directory, not its subdirectories: a data file is read at its path from the directory
    # opa is given, and the modules read crosswalk data at data.crosswalk.<...>
    return f"opa eval -d {base.rstrip('/')} --ignore tests -i facts.json -f pretty '{r['entrypoints'][0]}'"


def cmd_show(a) -> int:
    r = one(load_index(a), a.key)
    std, ver, pub = std_cell(r)
    print(f"key          {r['key']}\nmodule       {r.get('title') or '-'}\nstandard     {std}\nversion      {ver or '-'}\npublisher    {pub}")
    print(f"class        {', '.join(r['class']) or '-'}\ndomains      {', '.join(r['domains']) or '-'}")
    print(f"label        {r['label'] or '-'}\npolicy files {r['policy_files']}\nsample       {r['example'] or '-'}")
    print("entrypoints  " + ("\n             ".join(r["entrypoints"]) or "-"))
    print("paths        " + "\n             ".join(r["paths"]))
    if r["depends_on"]:
        print("reads from   " + "\n             ".join(r["depends_on"]))
    for g in r["gaps"]:
        print(f"gap          {GAP_TEXT[g]}")
    return 0


def wanted(rel: str, paths: list[str]) -> bool:
    return any(rel == p or rel.startswith(p + "/") for p in paths)


def cmd_get(a) -> int:
    if bool(a.out) == bool(a.tar):
        sys.exit("give exactly one of --out DIR or --tar FILE")
    r = one(load_index(a), a.key)
    members: list[tuple[str, bytes]] = []
    if a.source_tar or a.ref or not IN_CLONE:
        ref = a.ref or "main"
        blob = Path(a.source_tar).read_bytes() if a.source_tar else fetch(f"https://codeload.github.com/{REPO}/tar.gz/{ref}")
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as tf:
            for m in tf:
                rel = m.name.split("/", 1)[1] if "/" in m.name else ""
                # regular files only, no absolute or parent paths: nothing in the archive can write outside --out
                if m.isfile() and rel and not rel.startswith("/") and ".." not in rel.split("/") and wanted(rel, r["paths"]):
                    members.append((rel, tf.extractfile(m).read()))
        source = a.source_tar or f"{REPO}@{ref}"
    else:
        members = [(rel, (ROOT / rel).read_bytes()) for rel in expand(r["paths"])]
        source = "this clone"
    if not members:
        sys.exit(f"no files found for {a.key} in {source}")
    if a.tar:
        with tarfile.open(a.tar, "w:gz") as tf:
            for rel, data in members:
                info = tarfile.TarInfo(rel)
                info.size, info.mode = len(data), 0o644
                tf.addfile(info, io.BytesIO(data))
        where, base = a.tar, "<extracted dir>"
    else:
        out = Path(a.out)
        for rel, data in members:
            dest = out / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        where, base = str(out), str(out)
    print(f"{a.key}: {len(members)} files from {source} -> {where}")
    line = eval_line(r, base)
    if line:
        print(f"evaluate:\n  {line}")
    return 0


def cmd_gaps(a) -> int:
    doc = load_index(a)
    rows = [r for r in doc["rows"] if not r["internal"]]
    kinds = [a.kind] if a.kind else [k for k in GAP_TEXT if k != "not-run-on-real-evidence"]
    for kind in kinds:
        hit = [r["key"] for r in rows if kind in r["gaps"]]
        print(f"{GAP_TEXT[kind]} ({len(hit)}):")
        for k in hit:
            print(f"  {k}")
    if not a.kind:
        n = sum(1 for r in rows if "not-run-on-real-evidence" in r["gaps"])
        print(f"{GAP_TEXT['not-run-on-real-evidence']}: {n} keys (list them with --kind not-run-on-real-evidence)")
        print(f"No worked sample input: {sum(1 for r in rows if not r['example'])} keys")
        print(f"Standards not in the library: {ROADMAP}; request one at {REQUEST_URL}")
        print("Newer upstream versions: make standards-releases (network)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--ref", help="release tag or branch to read from GitHub (default: the clone, or main)")
    common.add_argument("--lookup", help="read this lookup.json instead (testing)")
    p = sub.add_parser("find", parents=[common], help="search by standard, version, platform or key")
    p.add_argument("words", nargs="*")
    p.add_argument("--version", help="version text to match, e.g. V2R10 or 3.0.0")
    p.set_defaults(fn=cmd_find)
    p = sub.add_parser("show", parents=[common], help="one key in full")
    p.add_argument("key")
    p.set_defaults(fn=cmd_show)
    p = sub.add_parser("get", parents=[common], help="download or copy just one key's files")
    p.add_argument("key")
    p.add_argument("--out", help="directory to write into")
    p.add_argument("--tar", help="write a .tar.gz instead")
    p.add_argument("--source-tar", help="read files from this repository archive instead of GitHub (testing, air gap)")
    p.set_defaults(fn=cmd_get)
    p = sub.add_parser("gaps", parents=[common], help="what is missing or unfinished")
    p.add_argument("--kind", choices=sorted(GAP_TEXT))
    p.set_defaults(fn=cmd_gaps)
    p = sub.add_parser("build", help="regenerate docs/lookup.json and docs/LOOKUP.md (repository only)")
    p.add_argument("--check", action="store_true", help="fail if the committed files are stale; write nothing")
    p.add_argument("--verify", action="store_true", help="opa check every row's download set")
    p.set_defaults(fn=cmd_build)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
