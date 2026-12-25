#!/usr/bin/env python3
"""Fail when a committed Linux STIG module differs from what gen_rhel9.py makes of its reviewed table.

    python3 tools/stig_generators/check_linux_generated.py [platform ...]     (default: every gen_rhel9.py platform)

gen_rhel9.py rewrites the rule blocks, the shared and section helpers, the aggregator lists and the generated tests
of each module from its table (rhel9_rules.py, ol9_rules.py, ol8_rules.py, rhel10_rules.py, almalinux9_rules.py). A
hand edit to one of those generated parts is lost at the next regeneration; this check finds it first. Each platform
is regenerated in a temporary copy (the working tree is not touched) with EVIDENCE_GUARD=skip, and every file the
generator writes is compared with the committed file as OPA parses it (locations and comments left out), after the
committed file's evidence guard is taken out (evidence_guard.strip_guard; `evidence_guard.py --check` proves the
guard itself).

The generator needs the DISA XCCDF catalogs (tools/stig_generators/catalogs/<platform>.json, made by
parse_xccdf.py from the SRG-STIG library). They are not committed (DISA's files, about 60 MB for the library), so
the check reads them from tools/stig_generators/catalogs/ or from the directory STIG_CATALOGS names. Where a
catalog is missing the platform is SKIPPED with that reason, and the run says so on stderr; set
LINUX_GENERATED_REQUIRED=1 to make a missing catalog a failure instead.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)

from evidence_guard import strip_guard  # noqa: E402
from gen_rhel9 import PLATFORMS  # noqa: E402

OPA = os.environ.get("OPA") or shutil.which("opa") or "opa"
CATS = os.environ.get("STIG_CATALOGS") or os.path.join(HERE, "catalogs")    # STIG_CATALOGS: a catalog dir elsewhere


def ast(text, where):
    """the module as OPA parses it, without locations or comments"""
    with tempfile.NamedTemporaryFile("w", suffix=".rego", delete=False) as f:
        f.write(text)
    try:
        r = subprocess.run([OPA, "parse", "--format", "json", f.name], capture_output=True, text=True)
    finally:
        os.unlink(f.name)
    if r.returncode:
        raise SystemExit(f"check_linux_generated: {where} does not parse: {r.stderr.strip()[:300]}")
    def clean(v):
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items() if k not in ("location", "comments")}
        if isinstance(v, list):
            return [clean(x) for x in v]
        return v
    return clean(json.loads(r.stdout))


def first_difference(a, b, at="$"):
    if type(a) is not type(b):
        return at
    if isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                return f"{at}.{k}"
            d = first_difference(a[k], b[k], f"{at}.{k}")
            if d:
                return d
        return None
    if isinstance(a, list):
        for i, (x, y) in enumerate(zip(a, b)):
            d = first_difference(x, y, f"{at}[{i}]")
            if d:
                return d
        return f"{at} (length {len(a)} vs {len(b)})" if len(a) != len(b) else None
    return None if a == b else f"{at}: {json.dumps(a)[:120]} vs {json.dumps(b)[:120]}"


def rule_name(tree, path):
    """the rule a difference sits in, for the message"""
    try:
        i = int(path.split("rules[", 1)[1].split("]", 1)[0])
        return ".".join(str(t["value"]) for t in tree["rules"][i]["head"]["ref"] if t["type"] in ("var", "string"))
    except (IndexError, KeyError, ValueError):
        return "?"


def check(plat):
    cfg = PLATFORMS[plat]
    cat = os.path.join(CATS, f"{cfg.get('catalog', plat)}.json")
    if not os.path.exists(cat):
        return None, f"{plat}: SKIPPED, no catalog {os.path.relpath(cat, REPO)} (DISA XCCDF, not committed; parse_xccdf.py makes it)"
    src = os.path.join(REPO, "benchmarks", "stig", plat)
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copytree(HERE, os.path.join(tmp, "tools", "stig_generators"),
                        ignore=shutil.ignore_patterns("__pycache__", "catalogs"))
        os.makedirs(os.path.join(tmp, "tools", "stig_generators", "catalogs"))
        shutil.copy(cat, os.path.join(tmp, "tools", "stig_generators", "catalogs"))
        for other in PLATFORMS:      # tables of one platform read the reviewed modules of another (RHEL 9 helpers)
            if os.path.isdir(os.path.join(REPO, "benchmarks", "stig", other)):
                shutil.copytree(os.path.join(REPO, "benchmarks", "stig", other), os.path.join(tmp, "benchmarks", "stig", other))
        shutil.copytree(os.path.join(REPO, "scripts"), os.path.join(tmp, "scripts"),      # evidence_guard's imports
                        ignore=shutil.ignore_patterns("__pycache__"))
        out = os.path.join(tmp, "benchmarks", "stig", plat)
        before = {p: open(os.path.join(r, p)).read() for r, _, fs in os.walk(out) for p in fs}
        env = dict(os.environ, EVIDENCE_GUARD="skip", PATH=os.path.dirname(OPA) + os.pathsep + os.environ["PATH"])
        r = subprocess.run([sys.executable, os.path.join(tmp, "tools", "stig_generators", "gen_rhel9.py"), plat],
                           capture_output=True, text=True, env=env)
        if r.returncode:
            return False, f"{plat}: the generator fails: {(r.stderr or r.stdout).strip()[-400:]}"
        bad = []
        for root, _, files in os.walk(out):
            for f in sorted(files):
                p = os.path.join(root, f)
                rel = os.path.relpath(p, out)
                if not f.endswith(".rego") or f.endswith("_unreadable_evidence.rego"):
                    continue
                made = open(p).read()
                committed_path = os.path.join(src, rel)
                if not os.path.exists(committed_path):
                    bad.append(f"{rel}: written by the generator, not committed")
                    continue
                committed = strip_guard(open(committed_path).read())
                if made == before.get(f) and made == open(committed_path).read():
                    continue
                a, b = ast(committed, f"{plat}/{rel}"), ast(strip_guard(made), f"generated {plat}/{rel}")
                d = first_difference(a, b)
                if d:
                    bad.append(f"{rel}: differs from the generator in {rule_name(a, d)} ({d})")
        if bad:
            return False, f"{plat}: committed files differ from tools/stig_generators/gen_rhel9.py {plat} " \
                          f"(port the change into {cfg['table']}.py or gen_rhel9.py, then regenerate):\n  " + "\n  ".join(bad)
        return True, f"{plat}: committed modules match the generator"


def main(argv):
    plats = argv or list(PLATFORMS)
    failed, skipped = False, []
    for plat in plats:
        if plat not in PLATFORMS:
            raise SystemExit(f"unknown platform {plat!r}; one of {sorted(PLATFORMS)}")
        ok, msg = check(plat)
        if ok is None:
            skipped.append(msg)
            print(msg, file=sys.stderr)
        else:
            print(msg)
            failed |= not ok
    if skipped:
        print(f"check_linux_generated: {len(skipped)} of {len(plats)} platforms NOT CHECKED: the DISA catalogs are not in "
              "this checkout (see the module docstring)", file=sys.stderr)
        if os.environ.get("LINUX_GENERATED_REQUIRED") == "1":
            failed = True
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main(sys.argv[1:])
