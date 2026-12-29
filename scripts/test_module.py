#!/usr/bin/env python3
"""Run the tests of one module directory, together with the packages its files read.

    python3 scripts/test_module.py frameworks/federal/cmmc            # or: make test-module MODULE=frameworks/federal/cmmc
    python3 scripts/test_module.py benchmarks/cis/rhel_9 -v           # further arguments go to `opa test`

`opa test <directory>` is enough for most modules. About twenty have tests or rules that read another package (the
crosswalk, NIST SP 800-53, a sibling framework); alone they fail although nothing is wrong. This loads the directories of
every package the module refers to, directly or through another, and runs only the module's own tests. The whole library
is not loaded, so it needs far less memory than `make test`.
"""
from __future__ import annotations
import os, pathlib, re, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TREES = ("benchmarks", "frameworks", "governance", "enforcement", "threat_detection", "crosswalk", "golden", "tests")
REF = re.compile(r"\bdata((?:\.[A-Za-z_]\w*)+)")
DATA = ("data.json", "data.yaml")


def packages():
    """{package: directories that define it}, the directories without a trailing tests/."""
    out = {}
    for t in TREES:
        for f in (ROOT / t).rglob("*.rego"):
            m = re.search(r"^package\s+([\w.]+)", f.read_text(errors="ignore"), re.M)
            if m:
                out.setdefault(m[1], set()).add(f.parent.parent if f.parent.name == "tests" else f.parent)
    for t in TREES:  # a data file is a document at its path: crosswalk/framework_maps/data.json -> crosswalk.framework_maps
        for name in DATA:
            for f in (ROOT / t).rglob(name):
                out.setdefault(".".join(f.parent.relative_to(ROOT).parts), set()).add(f.parent)
    return out


def needed(module, pkgs):
    """The module directory and every directory a file in it refers to, transitively."""
    seen, todo = set(), [module]
    while todo:
        d = todo.pop()
        if d in seen:
            continue
        seen.add(d)
        files = list(d.rglob("*.rego")) if d == module else [*d.glob("*.rego"), *d.glob("tests/*.rego")]
        for f in files:
            code = "\n".join(line.split("#", 1)[0] for line in f.read_text(errors="ignore").splitlines())
            for ref in REF.findall(code):
                parts = ref[1:].split(".")
                hit = next((p for p in (".".join(parts[:n]) for n in range(len(parts), 0, -1)) if p in pkgs), None)
                if hit:
                    todo += [x for x in pkgs[hit] if x not in seen]
                else:  # data.stig[x]: a lookup over every package below
                    todo += [x for p, ds in pkgs.items() if p.startswith(ref[1:] + ".") for x in ds if x not in seen]
    # a directory inside another one that is loaded is loaded with it
    return sorted(d for d in seen if not any(o != d and o in d.parents for o in seen))


def main():
    if len(sys.argv) < 2 or sys.argv[1].startswith("-"):
        sys.exit(__doc__)
    module = (ROOT / sys.argv[1]).resolve()
    if not module.is_dir() or not list(module.rglob("*.rego")):
        sys.exit(f"{sys.argv[1]}: not a module directory")
    tests = sorted({m[1] for f in module.rglob("*.rego")
                    if (m := re.search(r"^package\s+([\w.]+)", f.read_text(errors="ignore"), re.M))})
    # <a.b>:<a/b> keeps a data file at its repository path (data.a.b...), as when the whole tree is loaded
    args = [f"{p.replace('/', '.')}:{p}" for p in (d.relative_to(ROOT).as_posix() for d in needed(module, packages()))]
    run = "^data\\.(" + "|".join(re.escape(t) for t in tests) + ")\\.test_"
    print(f"loading: {' '.join(a.split(':')[1] for a in args)}", flush=True)
    return subprocess.run([os.environ.get("OPA", "opa"), "test", "--timeout", "60s", "-r", run, *sys.argv[2:], *args], cwd=ROOT).returncode


if __name__ == "__main__":
    sys.exit(main())
