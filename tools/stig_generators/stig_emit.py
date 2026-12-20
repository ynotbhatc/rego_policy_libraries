#!/usr/bin/env python3
"""Shared emitter for gen_f5.py and gen_macos.py (every-rule platforms, gen_k8s.py rule-spec shape).

Wraps gen_k8s.py's spec machinery (R / allof / anyof / attest / deep_merge / rego_ident / esc / rego_lines,
SEV, MAIN_TMPL) and adds what those two generators need beyond gen_k8s.emit:
  - Not_Applicable, only on an explicit fact: spec["na"] = list of alternative bodies, spec["na_ev"] = the facts
    the N/A clause reads, spec["na_green"] = a patch that puts the green fixture into the N/A state (one
    generated test per N/A rule), spec["na_expect"] = the clause in words;
  - `rule_results` (every rule's DISA status) in the uniform compliance_report;
  - a per-platform helper block, input contract, partial-input test and generator name.
Status: the check passes -> Not_a_Finding; otherwise the N/A clause holds on collected facts -> Not_Applicable;
otherwise Open (detail "evidence missing — <paths> not collected" or "check failed — <expect>").
"""
import json, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_k8s import (R, allof, anyof, attest, deep_merge, rego_ident, esc, rego_lines, SEV,  # noqa: F401
                     MAIN_TMPL, with_line)
from evidence_guard import guard as guard_evidence  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.join(HERE, "..", "..", "benchmarks", "stig")
CATS = os.path.join(HERE, "catalogs")
VERIFIED = "2026-12-05"


def na(spec, alts, ev, green, expect):
    spec["na"], spec["na_ev"], spec["na_green"], spec["na_expect"] = alts, [tuple(e) for e in ev], green, expect
    return spec


def _bind(spec, fn):
    """substitute the rule's per-object predicate name for __FN__ everywhere in the spec's Rego text"""
    s = dict(spec)
    s["alts"] = [[l.replace("__FN__", fn) for l in a] for a in spec["alts"]]
    s["pre"] = [p.replace("__FN__", fn) for p in spec.get("pre", [])]
    if spec.get("who"):
        s["who"] = spec["who"].replace("__FN__", fn)
    return s


def _fail_detail(i, sid, fail_word, spec, notna):
    if spec.get("who"):   # name the failing objects
        return [f"detail_{i} := msg if {{", f"\tnot {i}"] + notna + [f"\tcount(missing_{i}) == 0",
                f"\tbad := {spec['who']}",
                f'\tmsg := sprintf("%s: {fail_word} — %s; failing: %s", ["{sid}", "{esc(spec["expect"])}", '
                f'_names_or_none(bad)])', "}", ""]
    return [f"detail_{i} := \"{sid}: {fail_word} — {esc(spec['expect'])}\" if {{",
            f"\tnot {i}"] + notna + [f"\tcount(missing_{i}) == 0", "}", ""]


def _ev_list(ev):
    return ", ".join(json.dumps(list(e)) for e in ev)


def emit(key, cfg):
    gen = cfg["generator"]
    cat = json.load(open(os.path.join(CATS, f"{key}.json")))
    by = {r["stig_id"]: r for r in cat["rules"]}
    rules = cfg["rules"]
    missing = [s for s in rules if s not in by]
    if missing:
        raise SystemExit(f"{key}: logic entries with no catalog rule: {missing}")
    uncovered = [s for s in by if s not in rules]
    if uncovered:
        raise SystemExit(f"{key}: catalog rules without logic: {uncovered}")
    bench, ver = cat["benchmark"], cat["version"]
    release = f"Release: {cat['release']} Benchmark Date: {cat['release_date']}"
    pkg = cfg["pkg"]
    outdir = os.path.join(REPO, cfg.get("dir", key))
    os.makedirs(os.path.join(outdir, "tests"), exist_ok=True)
    n_att = sum(1 for s in rules.values() if s["kind"] == "attestation")
    n_mix = sum(1 for s in rules.values() if s["kind"] == "machine+attestation")
    n_mac = len(rules) - n_att - n_mix
    n_na = sum(1 for s in rules.values() if s.get("na") and not s.get("na_lib"))
    na_lib = sorted(sid for sid, s in rules.items() if s.get("na_lib"))
    cat1 = sum(1 for s in rules if SEV[by[s]["severity"]] == "CAT I")
    meta = ["# METADATA", f'# title: "DISA STIG — {esc(bench)}"', "# custom:", "#   class: security",
            f"#   framework: stig_{key}", "#   source: disa", f"#   domains: {cfg['domains']}"]
    lines = meta + [f"package stig.{pkg}.core", "",
                    f"# DISA STIG — {bench}", f"# {ver} | {release}",
                    f"# {len(rules)} rules — every rule in the catalog ({cat1} CAT I): {n_mac} machine-checked,",
                    f"# {n_mix} machine-checked plus an attestation, {n_att} attestation-only (DISA's check is a",
                    f"# documentation review or human judgment); {n_na} carry DISA's Not Applicable clause.",
                    f"# IDs/severities/titles verified against the DISA XCCDF on {VERIFIED}",
                    f"# (tools/stig_generators/{gen}; regenerate, don't hand-edit).",
                    "# FAIL-CLOSED: a rule whose evidence is absent is Open with detail",
                    '# "<STIG-ID>: evidence missing — <field> not collected"; attestations are Open until',
                    "# input.attest.<key> is true; Not_Applicable only on an explicit collected fact."]
    if na_lib:   # spec["na_lib"]: the N/A clause is the library's reading, not one DISA's check text states
        lines += ["# Not_Applicable by the library's reading, where DISA's check text states no N/A clause: the rule's",
                  "# precondition (a feature or role) is declared or collected as absent, from evidence that is present and",
                  "# correctly typed. A Not_a_Finding would count toward 'satisfied' on the 800-53 spine although nothing",
                  "# was evidenced; absent or wrongly typed evidence stays Open. Rules: " + ", ".join(na_lib) + "."]
    lines += ["# Input contract:"]
    lines += ["#   " + l.rstrip() if l.strip() else "#" for l in cfg["contract"].strip("\n").split("\n")]
    lines += ["", "import rego.v1", cfg["helpers"].rstrip(), ""]
    finds, green, tests = [], {}, []
    for sid in sorted(rules):
        r = by[sid]
        i, sev = rego_ident(sid), SEV[r["severity"]]
        spec = _bind(rules[sid], f"_ok_{i}")
        deep_merge(green, spec["green"], sid)
        miss = (f'missing_{i} := [concat(".", p) | some p in [{_ev_list(spec["ev"])}]; not _collected(p)]'
                if spec["ev"] else f"missing_{i} := []")
        lines += [f"# {sid} | {r['vuln_id']} | {sev} | {spec['kind']}", miss, "", f"default {i} := false", ""]
        for fn in spec.get("pre", []):
            lines += fn.split("\n") + [""]
        for alt in spec["alts"]:
            lines += [i + " if {", f"\tcount(missing_{i}) == 0"] + rego_lines(alt) + ["}", ""]
        has_na = bool(spec.get("na"))
        if has_na:
            nmiss = (f'na_missing_{i} := [concat(".", p) | some p in [{_ev_list(spec["na_ev"])}]; not _collected(p)]'
                     if spec["na_ev"] else f"na_missing_{i} := []")
            lines += [nmiss, "", f"default na_{i} := false", ""]
            for alt in spec["na"]:
                lines += [f"na_{i} if {{", f"\tcount(na_missing_{i}) == 0", f"\tnot {i}"] + rego_lines(alt) + ["}", ""]
        fail_word = "not attested" if spec["kind"] == "attestation" else "check failed"
        title = esc(" ".join(r["title"].split())[:220])
        notna = [f"\tnot na_{i}"] if has_na else []
        lines += [f'default detail_{i} := ""', "",
                  f'detail_{i} := "{sid}: Not_a_Finding" if {i}', ""]
        if has_na:
            lines += [f'detail_{i} := "{sid}: Not_Applicable — {esc(spec["na_expect"])}" if na_{i}', ""]
        lines += [f"detail_{i} := msg if {{", f"\tnot {i}"] + notna + [
                  f"\tcount(missing_{i}) > 0",
                  f'\tmsg := sprintf("%s: evidence missing — %s not collected", ["{sid}", concat(", ", missing_{i})])',
                  "}", "",
                  ] + _fail_detail(i, sid, fail_word, spec, notna) + [
                  
                  f"finding_{i} := {{",
                  f'\t"vuln_id": "{r["vuln_id"]}",', f'\t"stig_id": "{sid}",', f'\t"severity": "{sev}",',
                  f'\t"rule_title": "{title}",', f'\t"check_type": "{spec["kind"]}",',
                  f'\t"status": status_{i},', f'\t"detail": detail_{i},', "}", "",
                  f'default status_{i} := "Open"', "",
                  f'status_{i} := "Not_a_Finding" if {i}', ""]
        if has_na:
            lines += [f'status_{i} := "Not_Applicable" if na_{i}', ""]
        finds.append(f"finding_{i}")
        base = "green_fixture" if not spec.get("pass_patch") else \
            f"object.union(green_fixture, {json.dumps(spec['pass_patch'])})"   # rule whose pass state differs from the shared fixture
        bad_in = f"object.union({base}, {json.dumps(spec['bad'])})"
        tests += [f"test_{i}_pass if {{", f"\tfs := {pkg}.core.findings with input as {base}",
                  "\tsome f in fs", f'\tf.stig_id == "{sid}"', '\tf.status == "Not_a_Finding"', "}", "",
                  f"test_{i}_fail if {{",
                  f"\tfs := {pkg}.core.findings with input as {bad_in}",
                  "\tsome f in fs", f'\tf.stig_id == "{sid}"', '\tf.status == "Open"',
                  f'\tcontains(f.detail, "{fail_word}")', "}", ""]
        for n, b in enumerate(spec.get("bads", []), 2):      # every further leg of an allof has its own fail test
            tests += [f"test_{i}_fail_{n} if {{",
                      f"\tfs := {pkg}.core.findings with input as object.union({base}, {json.dumps(b)})",
                      "\tsome f in fs", f'\tf.stig_id == "{sid}"', '\tf.status == "Open"', "}", ""]
        for n, (patch, want) in enumerate(spec.get("cases", []), 1):   # boundary values of the rule's numbers
            tests += [f"test_{i}_case_{n:02d} if {{",
                      f"\tfs := {pkg}.core.findings with input as object.union({base}, {json.dumps(patch)})",
                      "\tsome f in fs", f'\tf.stig_id == "{sid}"', f'\tf.status == "{want}"', "}", ""]
        if spec["ev"]:
            tests += [f"test_{i}_evidence_missing if {{",
                      f"\tfs := {pkg}.core.findings with input as json.remove({base}, [\"{'/'.join(spec['ev'][0])}\"])",
                      "\tsome f in fs", f'\tf.stig_id == "{sid}"', '\tf.status == "Open"',
                      '\tcontains(f.detail, "evidence missing")', "}", ""]
        if has_na:
            tests += [f"test_{i}_not_applicable if {{",
                      f"\tfs := {pkg}.core.findings with input as object.union({bad_in}, {json.dumps(spec['na_green'])})",
                      "\tsome f in fs", f'\tf.stig_id == "{sid}"', '\tf.status == "Not_Applicable"', "}", ""]
            if spec["na_ev"]:
                tests += [f"test_{i}_na_fact_missing_is_open if {{",
                          f"\tfs := {pkg}.core.findings with input as json.remove({bad_in}, "
                          f"[\"{'/'.join(spec['na_ev'][0])}\"])",
                          "\tsome f in fs", f'\tf.stig_id == "{sid}"', '\tf.status == "Open"', "}", ""]
    lines += ["findings := ["] + [f"\t{f}," for f in finds] + ["]", "", "default compliant := false", "",
              'compliant if count([f | some f in findings; f.status == "Open"]) == 0']
    open(os.path.join(outdir, "core.rego"), "w").write("\n".join(lines) + "\n")

    o = meta[:1] + [f'# title: "DISA STIG — {esc(bench)} — Master Aggregator"'] + meta[2:] + [
        f"package stig.{pkg}", "",
        f"# DISA STIG — {bench} — Master Aggregator", f"# {ver} | {release}",
        f"# Coverage: {len(rules)} of {len(cat['rules'])} rules ({cat1} CAT I): {n_mac} machine-checked,",
        f"# {n_mix} machine-checked plus an attestation, {n_att} attestation-only.",
        f"# Rule IDs verified against the DISA XCCDF on {VERIFIED} (tools/stig_generators/{gen}).",
        "", "import rego.v1", "", f"import data.stig.{pkg}.core", "",
        "all_findings := core.findings", "",
        'open_findings := [f | some f in all_findings; f.status == "Open"]', "",
        'cat_i_open := [f | some f in open_findings; f.severity == "CAT I"]', "",
        "default overall_compliant := false", "", "overall_compliant if count(cat_i_open) == 0", "",
        "default fully_compliant := false", "", "fully_compliant if count(open_findings) == 0", "",
        "stig_assessment := {", '\t"metadata": {',
        f'\t\t"stig_title": "{esc(bench)}",', f'\t\t"version": "{ver}",', f'\t\t"release": "{esc(release)}",',
        f'\t\t"platform": "{esc(cfg["platform"])}",',
        '\t\t"assessed_host": object.get(input, ["system_info", "hostname"], "unknown"),', "\t},",
        '\t"summary": {', '\t\t"total_findings": count(all_findings),', '\t\t"open": count(open_findings),',
        '\t\t"not_a_finding": count(all_findings) - count(open_findings),', '\t\t"cat_i_open": count(cat_i_open),',
        '\t\t"overall_compliant": overall_compliant,', '\t\t"fully_compliant": fully_compliant,', "\t},",
        '\t"findings": all_findings,', "}", "",
        "# Uniform library entrypoint contract (consumed by the .main alias's",
        "# fail-closed gate): total_controls + open_findings are required.",
        "compliance_report := {",
        "\t# every rule's DISA status (Not_a_Finding, Open, Not_Applicable), for rollups such as",
        "\t# crosswalk.correlation; violations stay the open findings",
        '\t"rule_results": [{"rule": f.stig_id, "status": f.status} | some f in all_findings],',
        '\t"total_controls": count(all_findings),', '\t"open_findings": open_findings,',
        '\t"passed_controls": count(all_findings) - count(open_findings),', '\t"failed_controls": count(open_findings),',
        '\t"compliant": fully_compliant,', "}"]
    open(os.path.join(outdir, f"stig_{key}_complete.rego"), "w").write("\n".join(o) + "\n")

    gs = json.dumps(green, indent="\t").replace("\n", "\n\t")
    t = [f"package stig.{pkg}_test", "", "import rego.v1", "", f"import data.stig.{pkg}", "",
         f"# Generated by tools/stig_generators/{gen} — one pass, one fail and (where the rule reads",
         "# collected evidence) one evidence-missing test per rule, a Not_Applicable test (and an N/A-fact-missing",
         "# test) per rule with DISA's N/A clause, plus empty-input fail-closed tests."] + (
        ["# The library's own feature-absent N/A rules (" + ", ".join(na_lib) + ") get the same N/A and",
         "# N/A-fact-missing tests, plus differential probes for wrongly typed evidence."] if na_lib else []) + ["",
         f"green_fixture := {gs}", "",
         "test_report_wellformed_on_empty_input if {", f"\treport := {pkg}.stig_assessment with input as {{}}",
         "\tis_object(report)", f"\treport.summary.total_findings == {len(rules)}", "}", "",
         "test_every_finding_open_on_empty_input if {", f"\tfs := {pkg}.core.findings with input as {{}}",
         f"\tcount(fs) == {len(rules)}", '\tcount([f | some f in fs; f.status != "Open"]) == 0', "}", "",
         "test_fully_compliant_on_green_fixture if {", f"\treport := {pkg}.stig_assessment with input as green_fixture",
         f"\treport.summary.total_findings == {len(rules)}", "\treport.summary.fully_compliant == true", "}", "",
         "test_rule_results_cover_every_rule if {",
         f"\trep := {pkg}.compliance_report with input as green_fixture",
         f"\tcount(rep.rule_results) == {len(rules)}", "}", "",
         "test_main_fail_closed_on_empty_input if {", f"\trep := data.stig.{pkg}.main.compliance_report with input as {{}}",
         "\trep.compliant == false", "\trep.facts_supplied == false", f"\trep.failed_controls == {len(rules)}", "}", "",
         "test_main_compliant_on_green_fixture if {", f"\trep := data.stig.{pkg}.main.compliance_report with input as green_fixture",
         "\trep.compliant == true", "\trep.violation_count == 0", "}", "",
         "test_key_main_fail_closed_on_empty_input if {",
         f"\trep := data.stig_{key}.main.compliance_report with input as {{}}",
         "\trep.compliant == false", "\trep.facts_supplied == false", "}", "",
         "test_key_main_compliant_on_green_fixture if {",
         f"\trep := data.stig_{key}.main.compliance_report with input as green_fixture",
         "\trep.compliant == true", "\trep.violation_count == 0", "}", "",
         "test_main_partial_input_is_not_compliant if {",
         f"\trep := data.stig.{pkg}.main.compliance_report with input as {json.dumps(cfg['partial'])}",
         "\trep.compliant == false", "\trep.facts_supplied == true", "}", ""] + tests
    for n, (sid, expr, want) in enumerate(cfg.get("probes", []), 1):
        if sid not in rules:
            raise SystemExit(f"{key}: probe for unknown rule {sid}")
        t += [f"test_differential_{n:02d}_{rego_ident(sid)} if {{", f"\tfs := {pkg}.core.findings with input as {expr}",
              "\tsome f in fs", f'\tf.stig_id == "{sid}"', f'\tf.status == "{want}"', "}", ""]
    open(os.path.join(outdir, "tests", f"test_stig_{key}.rego"), "w").write("\n".join(t).rstrip() + "\n")
    mmeta = "\n".join(meta[:1] + [f'# title: "Wrapper exposing the {cfg["platform"]} STIG compliance report at the package path"'] + meta[2:])
    main = MAIN_TMPL.format(name=cfg["platform"], pkg=pkg, meta=mmeta).replace(
        "gen_k8s.py; same contract and fail-closed\n# gate as stig_kubernetes_main.rego.",
        f"{gen}; same contract and fail-closed\n# gate as stig_kubernetes_main.rego.")
    open(os.path.join(outdir, f"stig_{key}_main.rego"), "w").write(main)
    kmeta = "\n".join(meta[:1] + [f'# title: "Bridge: expose stig_{key} under the /v1/data/<framework>/main/compliance_report entrypoint"'] + meta[2:])
    open(os.path.join(outdir, f"stig_{key}_key_main.rego"), "w").write(KEY_TMPL.format(meta=kmeta, key=key, pkg=pkg))
    open(os.path.join(outdir, f"sample_{key}_facts.json"), "w").write(json.dumps(green, indent=2) + "\n")
    subprocess.run(["opa", "fmt", "-w", outdir], check=True)
    guard_evidence(outdir)
    print(f"{key}: {len(rules)} of {len(cat['rules'])} rules ({cat1} CAT I): {n_mac} machine, "
          f"{n_mix} machine+attestation, {n_att} attestation-only, {n_na} with N/A clause; {ver} {cat['release_date']}")


KEY_TMPL = """{meta}
package stig_{key}.main

# Framework-key entrypoint bridge. The product addresses every framework by key at
# /v1/data/<key>/main/compliance_report; this package maps the key stig_{key} onto
# stig.{pkg}.main. Fail-closed: with no facts the report is non-compliant with an
# explicit finding, and the report object is always defined (never {{}}).
# Same shape as stig_openshift_4_key_main.rego; generated by tools/stig_generators/stig_emit.py.

import data.stig.{pkg}.main as _t
import rego.v1

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_finding := {{
\t"control": "FAIL-CLOSED",
\t"title": "no facts supplied for stig_{key} — the assessment could not be evaluated; this is not a passing result",
\t"severity": "high",
\t"status": "open",
}}

default _target_compliant := false

_target_compliant if _t.compliant == true

default _target_violations := []

_target_violations := [v | some v in _t.violations]

_violations := array.concat(_target_violations, [_no_facts_finding]) if not _facts_supplied

_violations := _target_violations if _facts_supplied

default _compliant := false

_compliant if {{
\t_facts_supplied
\t_target_compliant
\tcount(_violations) == 0
}}

default _upstream := {{}}

_upstream := _t.compliance_report

compliance_report := object.union(_upstream, {{
\t"framework_key": "stig_{key}",
\t"compliant": _compliant,
\t"violations": _violations,
\t"violation_count": count(_violations),
\t"facts_supplied": _facts_supplied,
}})

compliant := _compliant

violations := _violations
"""


def U(patch):
    return f"object.union(green_fixture, {json.dumps(patch)})"


def RM(paths, patch=None):
    base = f"json.remove(green_fixture, {json.dumps(paths)})"
    return base if patch is None else f"object.union({base}, {json.dumps(patch)})"
