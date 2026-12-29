#!/usr/bin/env python3
"""Tests for the STIG entrypoint packages that no test package covered under their own name.

Targets: every `benchmarks/stig/<platform>/stig_*_main.rego` (the `stig.<platform>.main` wrapper or a
`<key>.main` framework-key bridge) with no test package `<package>_test` of its own. For each, the script
writes `tests/test_generated_main.rego` or `tests/test_generated_key_main.rego` with three tests, all read at
the module's own path:

- `{}` is not compliant, reports facts_supplied false, a finding, and every control failed
- the platform's green fixture gives the verdict and the open rule ids it gives today
- the fixture with one fact removed is not compliant and names exactly the rules that fact decides

The expected values are read from the policy with OPA when the file is generated, so a test pins behaviour; the
script stops if empty input is compliant, or if no single removed fact opens a rule. Per-rule pass, fail and
missing-evidence cases stay in the platform's rule tests, which also hold the fixtures.

    OPA=opa python3 tools/stig_generators/main_tests.py          # write
    OPA=opa python3 tools/stig_generators/main_tests.py --check  # exit 1 when a file is missing or stale
"""
import json
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
STIG = ROOT / "benchmarks" / "stig"
OPA = os.environ.get("OPA", "opa")
NAMES = ("test_generated_main.rego", "test_generated_key_main.rego")
# green fixtures that are not `data.stig.<platform>_test.green_fixture`
FIXTURES = {
    "openshift_4": "data.stig.openshift_4.core_rules_test.green_fixture",
    "rhel_8": "data.stig.rhel_8.all_pass_test.all_pass_rhel8",
    "rhel_9": "data.stig.rhel_9.green_test.green_fixture",
}


def package_of(p):
    m = re.search(r"^package\s+([\w.]+)", p.read_text(), re.M)
    return m.group(1) if m else ""


def tested_packages():
    return {
        re.sub(r"_test$", "", package_of(p))
        for p in ROOT.rglob("*.rego")
        if (p.name.startswith("test_") or p.name.endswith("_test.rego")) and p.name not in NAMES
    }


def evaluate(directory, query):
    r = subprocess.run([OPA, "eval", "-f", "json", "-d", str(directory), query], capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"{directory.name}: {r.stdout}{r.stderr}")
    return json.loads(r.stdout)["result"][0]["expressions"][0]["value"]


def open_ids(rep):
    return sorted({x["rule"] for x in rep["rule_results"] if x["status"] == "Open"})


def rego_set(ids):
    return "{%s}" % ", ".join(json.dumps(i) for i in ids) if ids else "set()"


def render(main):
    pkg = package_of(main)
    directory = main.parent
    bridge = not pkg.startswith("stig.")
    platform = directory.name
    if bridge:
        platform = re.search(r"^import data\.stig\.(\w+)\.main\b", main.read_text(), re.M).group(1)
        assert platform == directory.name, main
    fixture = FIXTURES.get(platform, f"data.stig.{platform}_test.green_fixture")
    fixture_pkg, fixture_name = fixture.rsplit(".", 1)
    report = f"data.{pkg}.compliance_report"

    empty = evaluate(directory, f"{report} with input as {{}}")
    green = evaluate(directory, f"{report} with input as {fixture}")
    if empty["compliant"] is not False or not empty["violations"] or empty["failed_controls"] != empty["total_controls"]:
        sys.exit(f"DEFECT {pkg}: empty input does not fail closed")

    # one removed fact, two levels deep: the removal that opens the fewest (but some) further rules
    paths = evaluate(directory, (
        f"{{p | some k, v in {fixture}; p := concat(\"/\", [\"\", k])}} | "
        f"{{p | some k, v in {fixture}; is_object(v); some k2, _ in v; p := concat(\"/\", [\"\", k, k2])}}"
    ))
    paths = sorted(paths)[:60]
    reports = evaluate(directory, (
        f"{{p: r | some p in {json.dumps(paths)}; m := json.remove({fixture}, [p]); "
        f"r := {report} with input as m}}"
    ))
    base = set(open_ids(green))
    found = []
    for p, rep in reports.items():
        new = set(open_ids(rep)) - base
        if new and rep["facts_supplied"] and rep["compliant"] is False:
            found.append((len(new), p, open_ids(rep)))
    if not found:
        sys.exit(f"DEFECT {pkg}: no single removed fact opens a rule")
    _, path, mutated = min(found)

    partial = ""
    if not green["compliant"] and not base:
        # nothing open and still not compliant: only a module that assesses part of its STIG may do that
        if not green.get("assessed_controls", 0) < green.get("standard_total", 0):
            sys.exit(f"DEFECT {pkg}: green fixture has no open rule, is not compliant and is not partial")
        partial = "\n\t# assesses part of its STIG, so never compliant\n\tr.assessed_controls < r.standard_total"

    tag = "key_main" if bridge else "main"
    verdict = "true" if green["compliant"] else "false"
    fail_closed = "\n\tsome v in r.violations\n\tcontains(json.marshal(v), \"FAIL-CLOSED\")" if any(
        "FAIL-CLOSED" in json.dumps(v) for v in empty["violations"]) else ""
    key_line = f"\n\tr.framework_key == {json.dumps(empty['framework_key'])}" if "framework_key" in empty else ""
    return f"""# Written by tools/stig_generators/main_tests.py; edit there, not here.
# Entry point {pkg}: empty input, the platform's green fixture, and that fixture with one fact removed.
package {pkg}_test

import {fixture_pkg} as fx
import rego.v1

_open(r) := {{x.rule | some x in r.rule_results; x.status == "Open"}}

# every open rule is also reported as a violation of the entry point
_named(r, ids) if {{
	every id in ids {{
		some v in r.violations
		contains(json.marshal(v), id)
	}}
}}

test_generated_{tag}_empty_input_fails_closed if {{
	r := {report} with input as {{}}
	r.compliant == false
	r.facts_supplied == false{key_line}
	r.total_controls == {empty['total_controls']}
	r.failed_controls == {empty['total_controls']}
	count(r.violations) > 0{fail_closed}
}}

test_generated_{tag}_green_fixture if {{
	r := {report} with input as fx.{fixture_name}
	r.compliant == {verdict}
	r.facts_supplied == true
	r.total_controls == {green['total_controls']}
	_open(r) == {rego_set(sorted(base))}
	count(r.violations) == {len(green['violations'])}{partial}
}}

test_generated_{tag}_removed_fact_opens_named_rules if {{
	r := {report} with input as json.remove(fx.{fixture_name}, [{json.dumps(path)}])
	r.compliant == false
	_open(r) == {rego_set(mutated)}
	_named(r, _open(r))
}}
"""


def main():
    check = "--check" in sys.argv
    only = [a for a in sys.argv[1:] if not a.startswith("-")]
    tested = tested_packages()
    stale, n = [], 0
    for m in sorted(STIG.glob("*/stig_*_main.rego")):
        if only and m.parent.name not in only:
            continue
        pkg = package_of(m)
        if not pkg.endswith(".main") or pkg in tested:
            continue
        out = m.parent / "tests" / NAMES[0 if pkg.startswith("stig.") else 1]
        text = render(m)
        fmt = subprocess.run([OPA, "fmt"], input=text, capture_output=True, text=True, check=True).stdout
        n += 1
        if check:
            if not out.exists() or out.read_text() != fmt:
                stale.append(str(out.relative_to(ROOT)))
        else:
            out.write_text(fmt)
    for s in stale:
        print(f"stale: {s}")
    print(f"main_tests: {n} entry points {'checked' if check else 'written'}")
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
