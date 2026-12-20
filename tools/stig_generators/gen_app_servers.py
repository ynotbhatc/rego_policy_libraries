#!/usr/bin/env python3
"""Application-server STIG modules — hand-authored logic, catalog-verified, two-way gated.

    PATH=<dir with opa>:$PATH python3 tools/stig_generators/gen_app_servers.py [platform ...]
    (default: every platform below)

Platforms (catalog key -> directory under benchmarks/stig/):
  rh_ansible_automation_controller_as  -> ansible_automation_controller_as  (logic: app_servers_rules_aac.py)
  rh_ansible_automation_controller_ws  -> ansible_automation_controller_ws  (logic: app_servers_rules_aac.py)
  apache_tomcat_application_server_9   -> apache_tomcat_9                   (logic: app_servers_rules_tomcat.py)
  jboss_eap_6_3                        -> jboss_eap_6_3                     (logic: app_servers_rules_jboss.py)

Every rule in each catalog has a logic entry and every entry has a catalog rule (two-way gate: either gap
aborts generation). Each entry was written against that rule's own full check text in the catalog.

Shared machinery comes from gen_k8s.py (R/allof/anyof/attest/deep_merge/rego_ident/esc/rego_lines/MAIN_TMPL).
This file wraps gen_k8s.emit rather than calling it, because these platforms need:
  - an output directory that differs from the catalog key (package stig.<dir>, framework stig_<dir>);
  - `rule_results` (every rule's DISA status) in compliance_report, which the 800-53 spine reads;
  - Not_Applicable outcomes ("this requirement is NA") gated on their OWN explicit evidence, and
    not-a-finding exemptions ("if the manager application has been deleted, this is not a finding")
    that are not blocked by the main rule's evidence gate;
  - the stig_<dir>.main framework-key bridge and a sample facts file, as kubernetes has.

Statuses: Not_a_Finding when the rule passes (including DISA's "this is not a finding" exemptions, on explicit
evidence); Not_Applicable only where the check says "NA"/"Not Applicable", on explicit evidence; otherwise
Open. FAIL-CLOSED: absent / null evidence makes the rule Open with "<STIG-ID>: evidence missing — <path> not
collected"; attestations (DISA's check is a documentation review, interview or judgment) are Open "not
attested" until input.attest.<key> is true. Numbers must be JSON whole numbers or decimal-integer strings
(converted explicitly by _int; booleans and other strings never convert). File modes are octal strings and
compare EXACTLY where DISA's command tests an exact mode (stat %a | grep, find ! -perm NNN).
"""
import json, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from gen_k8s import R, allof, anyof, attest, deep_merge, rego_ident, esc, rego_lines, MAIN_TMPL, SEV  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.join(HERE, "..", "..", "benchmarks", "stig")
CATS = os.path.join(HERE, "catalogs")
GEN = "tools/stig_generators/gen_app_servers.py"


# ── spec extensions ───────────────────────────────────────────────────────────────────────────────
def na(spec, alts, ev, case, expect):
    """Not_Applicable when every line of one alt holds and its own evidence is present.
    case: Rego input expression (U()/RM()) that makes the rule Not_Applicable (test)."""
    spec.setdefault("na", []).append({"alts": alts, "ev": [tuple(e) for e in ev]})
    spec["na_case"] = case
    spec["na_expect"] = expect
    return spec


def exempt(spec, alts, case, expect):
    """DISA 'this is not a finding' exemption: Not_a_Finding when one alt holds, independent of the main
    rule's evidence (the exemption's own facts must be explicit in its lines). A flat list of lines is one alt."""
    if alts and isinstance(alts[0], str):
        alts = [alts]
    spec.setdefault("exempt", []).extend(alts)
    spec.setdefault("exempt_cases", []).append(case)
    spec["expect"] += f" (or: {expect})"
    return spec


def fact(lines, ev, green, bad, expect):
    return R([lines], ev, green, bad, expect)


def ran(spec, name):
    """an empty/clean list proves nothing unless the collector reports the query ran"""
    spec["alts"] = [a + [f'input.collection_status["{name}"] == "ok"'] for a in spec["alts"]]
    if ("collection_status", name) not in spec["ev"]:
        spec["ev"].append(("collection_status", name))
    deep_merge(spec["green"], {"collection_status": {name: "ok"}})
    return spec


def nest(path, val):
    d = val
    for p in reversed(path):
        d = {p: d}
    return d


def rpath(path):
    """Rego reference for a path tuple: input.a.b["/x/y"]"""
    out = "input"
    for p in path:
        out += f".{p}" if p.replace("_", "a").isalnum() and not p[0].isdigit() else f"[{json.dumps(p)}]"
    return out


# ── Rego helpers emitted once per module ─────────────────────────────────────────────────────────
HELPERS = r'''
# ── shared helpers ─────────────────────────────────────────────────────────────────────────────
# evidence present: the value exists at the path (an explicit null counts as not collected)
_collected(path) if {
	v := object.get(input, path, null)
	v != null
	_entries_filled(v)
	_not_hollow(v)
	not _holds_unreadable(path)
}

# a non-empty object holds at least one value that is not null
_not_hollow(v) if not is_object(v)

_not_hollow(v) if count(v) == 0

_not_hollow(v) if {
	is_object(v)
	walk(v, [_, x])
	not is_object(x)
	not is_array(x)
	x != null
}

# a list holds no entry without a value: an entry whose every leaf is null (or that is empty) is a slot that was never filled
_entries_filled(v) if not _has_empty_entry(v)

_has_empty_entry(v) if {
	walk(v, [p, x])
	count(p) > 0
	is_number(p[count(p) - 1])
	not _has_leaf(x)
}

_has_leaf(x) if {
	walk(x, [_, y])
	not is_object(y)
	not is_array(y)
	y != null
}

_nonempty(s) if {
	is_string(s)
	trim_space(s) != ""
}

# whole number from a JSON number or a decimal-integer string; anything else (booleans included:
# to_number(true) is 1) is undefined, so the comparison that uses it fails
_int(x) := x if {
	is_number(x)
	x == floor(x)
}

_int(x) := to_number(trim_space(x)) if {
	is_string(x)
	regex.match(`^\s*-?[0-9]+\s*$`, x)
}

# key present in the object with an explicit null value (DISA "= Null"); an absent key is not proof
_is_null_key(obj, k) if {
	is_object(obj)
	k in object.keys(obj)
	obj[k] == null
}

# octal mode string ("0770", "770", "00770") is EXACTLY <want> (3 digits): the last three digits match and
# every leading digit (setuid/setgid/sticky) is 0. A number is ambiguous (decimal 770 or octal?) and fails.
_mode_is(mode, want) if {
	is_string(mode)
	regex.match(`^[0-7]{3,5}$`, mode)
	n := count(mode)
	substring(mode, n - 3, 3) == want
	regex.match(`^0*$`, substring(mode, 0, n - 3))
}

# stat facts for one path: {"mode": "0640", "owner": "root", "group": "tomcat"}
_file_is(f, mode, owner, group) if {
	is_object(f)
	_mode_is(f.mode, mode)
	f.owner == owner
	f.group == group
}

_owned(f, owner, group) if {
	is_object(f)
	f.owner == owner
	f.group == group
}

# login shells that refuse interactive logon
_nologin_shell(s) if s in {"/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false"}

_as_list(x) := x if is_array(x)

_as_list(x) := [x] if not is_array(x)
'''


# ── emitter ───────────────────────────────────────────────────────────────────────────────────────
KEY_BRIDGE = """# METADATA
# title: "Bridge: expose stig_{d} under the /v1/data/<framework>/main/compliance_report entrypoint"
# custom:
#   class: security
#   framework: stig_{d}
#   source: disa
#   domains: {domains}
package stig_{d}.main

# Framework-key entrypoint bridge (generated by {gen}). The product addresses every framework by key at
# /v1/data/<key>/main/compliance_report; this package maps the key stig_{d} onto stig.{d}.main.
# Fail-closed: with no facts the report is non-compliant with an explicit finding, and the report object
# is always defined (never {{}}).

import data.stig.{d}.main as _t
import rego.v1

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_finding := {{
\t"control": "FAIL-CLOSED",
\t"title": "no facts supplied for stig_{d} — the assessment could not be evaluated; this is not a passing result",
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
\t"framework_key": "stig_{d}",
\t"compliant": _compliant,
\t"violations": _violations,
\t"violation_count": count(_violations),
\t"facts_supplied": _facts_supplied,
}})

compliant := _compliant

violations := _violations
"""

# Added for a platform that declares the shape of its evidence (cfg["unreadable"]): an entry that cannot be read is
# never dropped by the rule that looks through the list, the whole fact counts as not collected.
UNREADABLE = r'''
# evidence that was collected and cannot be read (a text where the contract has an entry, an entry without its
# name, text where it has a list) counts as not collected: every rule that lists the fact, or a part of it, is Open
_holds_unreadable(path) if {
	some u in _unreadable
	n := min([count(path), count(u)])
	array.slice(path, 0, n) == array.slice(u, 0, n)
}

_not_a_list(path) if {
	v := object.get(input, path, null)
	v != null
	not is_array(v)
}

# lists of names: a list, and every member a text that is not blank
_bad_name_list(path) if _not_a_list(path)

_bad_name_list(path) if {
	some n in object.get(input, path, [])
	not _nonempty(n)
}
'''


def evlist(ev):
    return "[" + ", ".join(json.dumps(list(e)) for e in ev) + "]"


def emit(key, cfg):
    cat = json.load(open(os.path.join(CATS, f"{key}.json")))
    by = {r["stig_id"]: r for r in cat["rules"]}
    rules = cfg["rules"]
    extra = [s for s in rules if s not in by]
    if extra:
        raise SystemExit(f"{key}: logic entries with no catalog rule: {extra}")
    uncovered = [s for s in by if s not in rules]
    if uncovered:
        raise SystemExit(f"{key}: catalog rules without logic: {uncovered}")
    d = cfg["dir"]
    bench, ver = cat["benchmark"], cat["version"]
    release = f"Release: {cat['release']} Benchmark Date: {cat['release_date']}"
    outdir = os.path.join(REPO, d)
    os.makedirs(os.path.join(outdir, "tests"), exist_ok=True)
    n_att = sum(1 for s in rules.values() if s["kind"] == "attestation")
    n_mix = sum(1 for s in rules.values() if s["kind"] == "machine+attestation")
    n_mac = len(rules) - n_att - n_mix
    cat1 = sum(1 for sid in rules if SEV[by[sid]["severity"]] == "CAT I")
    meta = ["# METADATA", f'# title: "DISA STIG — {esc(bench)}"', "# custom:", "#   class: security",
            f"#   framework: stig_{d}", "#   source: disa", f"#   domains: {cfg['domains']}"]
    lines = meta + [f"package stig.{d}.core", "",
                    f"# DISA STIG — {bench}", f"# {ver} | {release}",
                    f"# {len(rules)} rules — every rule in the catalog ({cat1} CAT I): {n_mac} machine-checked,",
                    f"# {n_mix} machine-checked plus an attestation, {n_att} attestation-only (DISA's check is a",
                    "# documentation review, interview or human judgment). IDs, severities and titles from the DISA",
                    f"# XCCDF catalog; generated by {GEN} — regenerate, do not hand-edit.",
                    "# FAIL-CLOSED: a rule whose evidence is absent is Open with detail",
                    '# "<STIG-ID>: evidence missing — <field> not collected"; attestations are Open until',
                    "# input.attest.<key> is true; Not_Applicable only on the NA clause's own explicit evidence.",
                    "#", "# Input contract:"]
    lines += ["#   " + l.rstrip() if l.strip() else "#" for l in cfg["contract"].strip("\n").split("\n")]
    shared = HELPERS if cfg.get("unreadable") else HELPERS.replace("\tnot _holds_unreadable(path)\n", "")
    lines += ["", "import rego.v1", shared.rstrip(), ""]
    if cfg.get("unreadable"):
        lines += [UNREADABLE.strip("\n"), "", cfg["unreadable"].strip("\n"), ""]
    if cfg.get("helpers"):
        lines += [cfg["helpers"].strip("\n"), ""]
    finds, green, tests = [], json.loads(json.dumps(cfg.get("green_base", {}))), []
    for sid in sorted(rules):
        spec, r = rules[sid], by[sid]
        i, sev = rego_ident(sid), SEV[r["severity"]]
        deep_merge(green, spec["green"], sid)
        miss = (f'missing_{i} := [concat(".", p) | some p in {evlist(spec["ev"])}; not _collected(p)]'
                if spec["ev"] else f"missing_{i} := []")
        lines += [f"# {sid} | {r['vuln_id']} | {sev} | {spec['kind']}", miss, "", f"default {i} := false", ""]
        for alt in spec["alts"]:
            lines += [i + " if {", f"\tcount(missing_{i}) == 0"] + rego_lines(alt) + ["}", ""]
        for alt in spec.get("exempt", []):
            lines += [i + " if {"] + rego_lines(alt) + ["}", ""]
        has_na = bool(spec.get("na"))
        if has_na:
            lines += [f"default na_{i} := false", ""]
            for n in spec["na"]:
                for alt in n["alts"]:
                    lines += [f"na_{i} if {{"] + [f"\t_collected({json.dumps(list(e))})" for e in n["ev"]] + rego_lines(alt) + ["}", ""]
        fail_word = "not attested" if spec["kind"] == "attestation" else "check failed"
        lines += [f'status_{i} := "Not_a_Finding" if {i}', ""]
        if has_na:
            lines += [f'else := "Not_Applicable" if na_{i}', ""]
        lines += ['else := "Open"', "", f'detail_{i} := "{sid}: Not_a_Finding" if {i}', ""]
        if has_na:
            lines += [f'else := "{sid}: Not_Applicable — {esc(spec["na_expect"])}" if na_{i}', ""]
        lines += [f'else := sprintf("%s: evidence missing — %s not collected", ["{sid}", concat(", ", missing_{i})]) if count(missing_{i}) > 0', "",
                  f'else := "{sid}: {fail_word} — {esc(spec["expect"])}"', ""]
        title = esc(" ".join(r["title"].split())[:220])
        lines += [f"finding_{i} := {{", f'\t"vuln_id": "{r["vuln_id"]}",', f'\t"stig_id": "{sid}",',
                  f'\t"severity": "{sev}",', f'\t"rule_title": "{title}",', f'\t"check_type": "{spec["kind"]}",',
                  f'\t"status": status_{i},', f'\t"detail": detail_{i},', "}", ""]
        finds.append(f"finding_{i}")
        m = f"data.stig.{d}.core"
        base = spec.get("pass_case", "green_fixture")   # rules whose green state is Not_Applicable carry a pass case
        tests += [f"test_{i}_pass if {{", f'\t{m}.status_{i} == "Not_a_Finding" with input as {base}', "}", "",
                  f"test_{i}_fail if {{", f"\tf := {m}.finding_{i} with input as " + (spec["bad_expr"] if "bad_expr" in spec else f"object.union({base}, {json.dumps(spec['bad'])})"),
                  '\tf.status == "Open"', f'\tcontains(f.detail, "{sid}: {fail_word}")', "}", ""]
        for n, e in enumerate(spec["ev"], 1):
            tests += [f"test_{i}_evidence_missing_{n} if {{",
                      f"\tf := {m}.finding_{i} with input as json.remove({base}, [{json.dumps(list(e))}])",
                      '\tf.status == "Open"', f'\tcontains(f.detail, "{sid}: evidence missing — {esc(".".join(e))}")', "}", ""]
        if has_na:
            tests += [f"test_{i}_not_applicable if {{",
                      f"\tf := {m}.finding_{i} with input as {spec['na_case']}",
                      '\tf.status == "Not_Applicable"', "}", ""]
        for n, c in enumerate(spec.get("exempt_cases", []), 1):
            tests += [f"test_{i}_exempt_{n} if {{", f'\t{m}.status_{i} == "Not_a_Finding" with input as {c}', "}", ""]
    lines += ["findings := ["] + [f"\t{f}," for f in finds] + ["]", "", "default compliant := false", "",
                                                                 'compliant if count([f | some f in findings; f.status == "Open"]) == 0']
    open(os.path.join(outdir, "core.rego"), "w").write("\n".join(lines) + "\n")

    o = meta[:1] + [f'# title: "DISA STIG — {esc(bench)} — Master Aggregator"'] + meta[2:] + [
        f"package stig.{d}", "",
        f"# DISA STIG — {bench} — Master Aggregator", f"# {ver} | {release}",
        f"# Coverage: {len(rules)} of {len(cat['rules'])} rules ({cat1} CAT I): {n_mac} machine-checked,",
        f"# {n_mix} machine-checked plus an attestation, {n_att} attestation-only. Generated by {GEN}.",
        "", "import rego.v1", "", f"import data.stig.{d}.core", "",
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
        '\t\t"not_a_finding": count([f | some f in all_findings; f.status == "Not_a_Finding"]),',
        '\t\t"not_applicable": count([f | some f in all_findings; f.status == "Not_Applicable"]),',
        '\t\t"cat_i_open": count(cat_i_open),',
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
    open(os.path.join(outdir, f"stig_{d}_complete.rego"), "w").write("\n".join(o) + "\n")

    mmeta = "\n".join(meta[:1] + [f'# title: "Wrapper exposing the {cfg["platform"]} STIG compliance report at the package path"'] + meta[2:])
    open(os.path.join(outdir, f"stig_{d}_main.rego"), "w").write(
        MAIN_TMPL.format(name=cfg["platform"], pkg=d, meta=mmeta).replace("gen_k8s.py", "gen_app_servers.py"))
    open(os.path.join(outdir, f"stig_{d}_key_main.rego"), "w").write(
        KEY_BRIDGE.format(d=d, domains=cfg["domains"], gen=GEN))
    json.dump(green, open(os.path.join(outdir, f"sample_{d}_facts.json"), "w"), indent=2)
    open(os.path.join(outdir, f"sample_{d}_facts.json"), "a").write("\n")

    gs = json.dumps(green, indent="\t").replace("\n", "\n\t")
    n = len(rules)
    t = [f"package stig.{d}_test", "", "import rego.v1", "", f"import data.stig.{d}", "",
         f"# Generated by {GEN}: one pass, one fail and one evidence-missing test per evidence path per rule,",
         "# Not_Applicable and exemption tests where DISA's check has those clauses, empty-input fail-closed tests,",
         "# and differential probes (inputs a collector can produce where a naive check would pass wrongly).", "",
         f"green_fixture := {gs}", "",
         "test_report_wellformed_on_empty_input if {", f"\treport := {d}.stig_assessment with input as {{}}",
         "\tis_object(report)", f"\treport.summary.total_findings == {n}", "}", "",
         "test_every_finding_open_on_empty_input if {", f"\tfs := {d}.core.findings with input as {{}}",
         f"\tcount(fs) == {n}", '\tcount([f | some f in fs; f.status != "Open"]) == 0', "}", "",
         "test_fully_compliant_on_green_fixture if {", f"\treport := {d}.stig_assessment with input as green_fixture",
         f"\treport.summary.total_findings == {n}", "\treport.summary.fully_compliant == true", "}", "",
         "test_rule_results_cover_every_rule if {", f"\trep := {d}.compliance_report with input as green_fixture",
         f"\tcount(rep.rule_results) == {n}", "}", "",
         "test_main_fail_closed_on_empty_input if {", f"\trep := data.stig.{d}.main.compliance_report with input as {{}}",
         "\trep.compliant == false", "\trep.facts_supplied == false", f"\trep.failed_controls == {n}", "}", "",
         "test_main_compliant_on_green_fixture if {", f"\trep := data.stig.{d}.main.compliance_report with input as green_fixture",
         "\trep.compliant == true", "\trep.violation_count == 0", "}", "",
         "test_main_partial_input_is_not_compliant if {",
         f'\trep := data.stig.{d}.main.compliance_report with input as {{"system_info": {{"hostname": "host.example.com"}}}}',
         "\trep.compliant == false", "\trep.facts_supplied == true", "}", "",
         "test_key_bridge_fail_closed_on_empty_input if {", f"\trep := data.stig_{d}.main.compliance_report with input as {{}}",
         "\trep.compliant == false", "\trep.facts_supplied == false", "}", "",
         "test_key_bridge_compliant_on_green_fixture if {", f"\trep := data.stig_{d}.main.compliance_report with input as green_fixture",
         "\trep.compliant == true", "}", ""] + tests
    for k, (sid, expr, want) in enumerate(cfg.get("probes", []), 1):
        if sid not in rules:
            raise SystemExit(f"{key}: probe for unknown rule {sid}")
        t += [f"test_differential_{k:02d}_{rego_ident(sid)} if {{",
              f"\tf := data.stig.{d}.core.finding_{rego_ident(sid)} with input as {expr}",
              f'\tf.status == "{want}"', "}", ""]
    open(os.path.join(outdir, "tests", f"test_stig_{d}.rego"), "w").write("\n".join(t).rstrip() + "\n")
    subprocess.run(["opa", "fmt", "-w", outdir], check=True)
    print(f"{d}: {n} of {len(cat['rules'])} rules ({cat1} CAT I): {n_mac} machine, "
          f"{n_mix} machine+attestation, {n_att} attestation-only; {ver} {cat['release_date']}")


def U(patch):
    return f"object.union(green_fixture, {json.dumps(patch)})"


def P(path, value):
    """The green fixture with the value at <path> (a tuple) replaced."""
    ptr = "/" + "/".join(str(x).replace("~", "~0").replace("/", "~1") for x in path)
    return f'json.patch(green_fixture, [{json.dumps({"op": "replace", "path": ptr, "value": value})}])'


def RM(paths, patch=None):
    base = f"json.remove(green_fixture, {json.dumps([list(p) for p in paths])})"
    return base if patch is None else f"object.union({base}, {json.dumps(patch)})"


def platforms():
    import app_servers_rules_aac as aac
    out = dict(aac.PLATFORMS)
    for mod in ("app_servers_rules_aac_ws", "app_servers_rules_tomcat", "app_servers_rules_jboss"):
        try:
            out.update(__import__(mod).PLATFORMS)
        except ModuleNotFoundError:
            pass
    return out


if __name__ == "__main__":
    known = platforms()
    for key in (sys.argv[1:] or list(known)):
        if key not in known:
            raise SystemExit(f"unknown platform {key}; known: {', '.join(known)}")
        emit(key, known[key])
