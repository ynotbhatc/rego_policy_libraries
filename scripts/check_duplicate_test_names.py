#!/usr/bin/env python3
"""Fail when two test rules in one package share a name.

Rego ORs rules of the same name, and `opa test` reports them as one test. A weak body then hides a strict one that
fails, and a generated test whose name collides with another vanishes from the count. Found twice in the audit of
2026-12-07: a hand-written pair in the CIS M365 v7 tests, and 33 generated no-data tests whose packages differed
only by "." and "_".

Usage: python3 scripts/check_duplicate_test_names.py   (exit 1 and a list when a name is defined twice)
"""
import collections
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(__file__).resolve().parent.parent


def tracked():
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "--", "*.rego"], capture_output=True, text=True, check=True).stdout
        return out.split()
    except Exception:
        return [p.relative_to(root).as_posix() for p in root.rglob("*.rego") if ".git" not in p.parts]


def main():
    seen = collections.defaultdict(list)
    for rel in tracked():
        text = (root / rel).read_text(errors="ignore")
        pkg = re.search(r"^package\s+(\S+)", text, re.M)
        if not pkg:
            continue
        for n, line in enumerate(text.split("\n"), 1):
            m = re.match(r"(test_[A-Za-z0-9_]+)\s*(?:if\b|:=|\{|$)", line)
            if m:
                seen[(pkg.group(1), m.group(1))].append(f"{rel}:{n}")
    dup = {k: v for k, v in seen.items() if len(v) > 1}
    if dup:
        print(f"duplicate test names: {len(dup)} name(s) are defined more than once in one package (the bodies are OR-ed):")
        for (pkg, name), where in sorted(dup.items()):
            print(f"  {pkg}.{name}: {', '.join(where)}")
        return 1
    print(f"duplicate test names: none ({len(seen)} test rules)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
