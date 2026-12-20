#!/usr/bin/env python3
"""Windows services STIG modules: Active Directory Domain / Forest, Windows Server DNS, IIS 10.0 Server / Site.

    PATH=<dir with opa>:$PATH python3 tools/stig_generators/gen_windows_services.py [key ...]
        keys: active_directory_domain active_directory_forest ms_windows_server_dns
              ms_iis_10_0_server ms_iis_10_0_site            (default: all five)

Same contract as gen_k8s.py (the reference): EVERY rule in the catalog has a reviewed logic entry written
against its own full check text, with a TWO-WAY gate (a catalog rule without an entry, or an entry without a
catalog rule, aborts generation). Each entry carries its evidence paths, a pass fixture (the shared green
fixture of the platform) and a fail mutation, so the tests (pass / fail / evidence-missing per rule, plus a
Not_Applicable test where the check has a Not Applicable clause) are generated with the module.

Statuses: Not_Applicable only where DISA's check has a Not Applicable clause AND explicit evidence says the
clause holds (an absent fact never makes a rule N/A); Not_a_Finding when the check holds; otherwise Open.
FAIL-CLOSED: an absent / null evidence path makes the rule Open with
"<STIG-ID>: evidence missing — <path> not collected"; wrong types fail the comparison (numbers that arrive as
strings are converted explicitly by _num and fail if they do not convert). Attestations (DISA's check is a
documentation, interview or procedure review) read input.attest.<key> == true and are Open "not attested"
otherwise, as in gen_k8s.py.

Per-object rules (each IIS site, each application pool, each DNS zone, each AD trust): the rule is Open if any
object fails, and the detail names the failing objects. A list that must hold objects (IIS sites, application
pools) must be non-empty; a list that may legitimately be empty (DNS zones, AD trusts, query results) counts
as empty only when input.collection_status.<query> == "ok" (the ran() idea of gen_k8s.py).

The rule tables live in wsvc_ad.py, wsvc_dns.py and wsvc_iis.py (each with its platform's input contract).
"""
import copy, json, os, re, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from evidence_guard import guard as guard_evidence  # noqa: E402
from gen_k8s import MAIN_TMPL as _K8S_MAIN, SEV, deep_merge, esc, key_main, key_main_tests, rego_ident, rego_lines  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.join(HERE, "..", "..", "benchmarks", "stig")
CATS = os.path.join(HERE, "catalogs")
VERIFIED = "2026-12-05"
MAIN_TMPL = _K8S_MAIN.replace("gen_k8s.py", "gen_windows_services.py").replace(
    "same contract and fail-closed\n# gate as stig_kubernetes_main.rego.", "same contract and fail-closed\n# gate as stig_kubernetes_main.rego.")


# ── rule specs ─────────────────────────────────────────────────────────────────────────────────
class Spec(dict):
    pass


def R(alts, ev, bad, expect, kind="machine", na=None, na_patch=None, na_expect=None, per=None, green=None, base=None):
    """alts: list of alternative bodies (OR), each a list of Rego lines (AND).
    ev: evidence paths (dotted strings or tuples) that must be present.
    bad: patch (object.union onto the green fixture) that makes the rule Open with evidence present.
    na: list of alternative bodies that make the rule Not_Applicable (explicit facts only).
    per: {"list": "iis.sites", "ok": [[lines over x]], "empty": "nonempty" | "<collection_status key>"}
         every item must satisfy one of the ok bodies; failing items are named in the detail.
    green: patch merged into the platform green fixture (attestations).
    base: patch for this rule's own tests, for a rule whose Not Applicable clause the shared green fixture
          meets (two rules whose N/A clauses exclude each other, e.g. forwarders used / not used); the
          platform lists such rules in "green_na" and the green-fixture test expects them Not_Applicable."""
    ev = [tuple(e.split(".")) if isinstance(e, str) else tuple(e) for e in ev]
    if per:
        p = tuple(per["list"].split("."))
        if p not in ev:
            ev.insert(0, p)
        if per.get("empty", "nonempty") != "nonempty":
            st = ("collection_status", per["empty"])
            if st not in ev:
                ev.append(st)
    return Spec(alts=alts or [[]], ev=ev, bad=bad, expect=expect, kind=kind, na=na, na_patch=na_patch,
                na_expect=na_expect, per=per, green=green or {}, base=base)


# N/A selectors: the yes/no facts a rule's Not Applicable clause reads (a role, a designation, an environment
# flag). Only boolean true / false is an answer: a selector that is absent or null leaves the rule Open as
# evidence missing, and one that is present but not a boolean ("false", "no", 0) leaves it Open as evidence
# invalid, instead of quietly taking the evaluated branch (bad-input check, #301).
SELECTOR_HELPERS = {"_classified": "dns.environment.classified"}
_SEL_EQ = re.compile(r"\binput\.([A-Za-z_][\w.]*) == (?:true|false)\b")
_SEL_ROLE = re.compile(r'\b_role\("(\w+)"\)')


def selectors(spec):
    paths = []
    for alt in spec["na"] or []:
        for line in alt:
            ps = [m[1] for m in _SEL_EQ.finditer(line)] + [f"iis.roles.{m[1]}" for m in _SEL_ROLE.finditer(line)]
            ps += [p for h, p in SELECTOR_HELPERS.items() if re.search(rf"(?<![\w.]){re.escape(h)}\b", line)]
            for p in ps:
                t = tuple(p.split("."))
                if t not in paths:
                    paths.append(t)
    return paths


def attest(key, what, na=None, na_patch=None, na_expect=None, base=None):
    return R([[f"input.attest.{key} == true"]], [], {"attest": {key: False}},
             f"input.attest.{key} must be true ({what})", "attestation", na=na, na_patch=na_patch,
             na_expect=na_expect, green={"attest": {key: True}}, base=base)


def with_attest(spec, key, what):
    """machine check AND an attestation for the part DISA leaves to a person."""
    spec["alts"] = [a + [f"input.attest.{key} == true"] for a in spec["alts"]]
    spec["kind"] = "machine+attestation"
    spec["expect"] += f"; and input.attest.{key} must be true ({what})"
    deep_merge(spec["green"], {"attest": {key: True}})
    return spec


def or_attest(spec, key, what):
    """the machine check, or (where DISA allows another means) an attestation of that other means.
    For a per-object rule the attestation is an alternative for each object (the list must still be collected)."""
    if spec["per"]:
        spec["per"]["ok"] = spec["per"]["ok"] + [[f"input.attest.{key} == true"]]
    else:
        spec["alts"] = spec["alts"] + [[f"input.attest.{key} == true"]]
    spec["expect"] += f" (or input.attest.{key}: {what})"
    if spec["kind"] == "machine":
        spec["kind"] = "machine+attestation"
    return spec


def mutate(green, path, fn):
    """Return a top-level patch: deep copy of green with fn applied at the dotted path (list index allowed)."""
    g = copy.deepcopy(green)
    keys = path.split(".")
    cur = g
    for k in keys[:-1]:
        cur = cur[int(k)] if isinstance(cur, list) else cur[k]
    last = keys[-1]
    if isinstance(cur, list):
        cur[int(last)] = fn(cur[int(last)])
    else:
        cur[last] = fn(cur.get(last))
    return {keys[0]: g[keys[0]]}


def setv(green, path, value):
    return mutate(green, path, lambda _: copy.deepcopy(value))


HELPERS = r'''
# ── shared helpers ─────────────────────────────────────────────────────────────────────────────
# evidence present: the value exists at the path (an explicit null counts as not collected)
_collected(path) if {
	v := object.get(input, path, null)
	v != null
	_entries_filled(v)
	_not_hollow(v)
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

# a number, or a string of decimal digits converted explicitly; anything else is undefined (fails)
_num(v) := v if is_number(v)

_num(v) := to_number(v) if {
	is_string(v)
	regex.match(`^[0-9]+$`, trim_space(v))
}

# the name an object is reported under in a detail
_name(x) := x.name if _nonempty(x.name)

_name(x) := sprintf("%v", [x]) if not _nonempty(x.name)

# comma separated flags ("File, ETW") as a trimmed set
_csv(s) := {trim_space(p) | some p in split(s, ","); trim_space(p) != ""} if is_string(s)

# rights strings ("ReadAndExecute, Synchronize") as a trimmed set
_rights(s) := _csv(s)

# account name without its domain or computer prefix, lower case ("CONTOSO\\Schema Admins" -> "schema admins")
_short(n) := lower(trim_space(p[count(p) - 1])) if {
	is_string(n)
	p := split(n, "\\")
}

# TimeSpan "hh:mm:ss" (or "d.hh:mm:ss") in minutes; undefined when it does not parse
_timespan_min(s) := m if {
	is_string(s)
	regex.match(`^[0-9]+\.[0-9]{1,2}:[0-9]{2}:[0-9]{2}$`, trim_space(s))
	parts := split(trim_space(s), ":")
	dh := split(parts[0], ".")
	m := (((to_number(dh[0]) * 24) + to_number(dh[1])) * 60 + to_number(parts[1])) + to_number(parts[2]) / 60
}

_timespan_min(s) := m if {
	is_string(s)
	regex.match(`^[0-9]{1,2}:[0-9]{2}:[0-9]{2}$`, trim_space(s))
	parts := split(trim_space(s), ":")
	m := (to_number(parts[0]) * 60 + to_number(parts[1])) + to_number(parts[2]) / 60
}
'''


def emit(key, cfg):
    cat = json.load(open(os.path.join(CATS, f"{key}.json")))
    by = {r["stig_id"]: r for r in cat["rules"]}
    rules = cfg["rules"]
    missing = [sid for sid in rules if sid not in by]
    if missing:
        raise SystemExit(f"{key}: rule IDs not in current XCCDF: {missing}")
    uncovered = [sid for sid in by if sid not in rules]
    if uncovered:
        raise SystemExit(f"{key}: catalog rules without logic: {uncovered}")
    bench, ver = cat["benchmark"], cat["version"]
    release = f"Release: {cat['release']} Benchmark Date: {cat['release_date']}"
    pkg, outdir = cfg["pkg"], os.path.join(REPO, cfg["dir"])
    os.makedirs(os.path.join(outdir, "tests"), exist_ok=True)
    n_att = sum(1 for s in rules.values() if s["kind"] == "attestation")
    n_mix = sum(1 for s in rules.values() if s["kind"] == "machine+attestation")
    n_mac = len(rules) - n_att - n_mix
    n_na = sum(1 for s in rules.values() if s["na"])
    cat1 = sum(1 for sid in rules if SEV[by[sid]["severity"]] == "CAT I")
    fw = f"stig_{cfg['dir']}"
    meta = ["# METADATA", f'# title: "DISA STIG — {esc(bench)}"', "# custom:", "#   class: security",
            f"#   framework: {fw}", "#   source: disa", f"#   domains: {cfg['domains']}"]
    lines = meta + [f"package stig.{pkg}.core", "",
                    f"# DISA STIG — {bench}", f"# {ver} | {release}",
                    f"# {len(rules)} rules — every rule in the catalog ({cat1} CAT I): {n_mac} machine-checked,",
                    f"# {n_mix} machine-checked plus an attestation, {n_att} attestation-only (DISA's check is a",
                    f"# documentation review or human judgment); {n_na} carry the check's Not Applicable clause.",
                    f"# IDs/severities/titles verified against the DISA XCCDF on {VERIFIED}",
                    "# (tools/stig_generators/gen_windows_services.py; regenerate, don't hand-edit).",
                    "# FAIL-CLOSED: a rule whose evidence is absent is Open with detail",
                    '# "<STIG-ID>: evidence missing — <field> not collected"; attestations are Open until',
                    "# input.attest.<key> is true; Not_Applicable only on an explicit fact. Input contract:"]
    lines += ["#   " + l.rstrip() if l.strip() else "#" for l in cfg["contract"].strip("\n").split("\n")]
    lines += ["", "import rego.v1", HELPERS.rstrip(), cfg.get("helpers", "").rstrip(), ""]
    green = copy.deepcopy(cfg["green"])
    tests, finds = [], []
    for sid in sorted(rules):
        spec, r = rules[sid], by[sid]
        deep_merge(green, spec["green"], sid)
    for sid in sorted(rules):
        spec, r = rules[sid], by[sid]
        i, sev = rego_ident(sid), SEV[r["severity"]]
        sel = selectors(spec)
        ev = list(spec["ev"]) + [p for p in sel if p not in spec["ev"]]
        evs = ", ".join(json.dumps(list(e)) for e in ev)
        miss = (f"missing_{i} := [concat(\".\", p) | some p in [{evs}]; not _collected(p)]" if ev
                else f"missing_{i} := []")
        if spec.get("ev_unless"):                      # evidence that no single path names: [(what is missing, helper that finds it)]
            extra = ", ".join(f'{json.dumps(label)} | not {helper}' for label, helper in spec["ev_unless"])
            assert len(spec["ev_unless"]) == 1, sid
            miss = miss.replace(f"missing_{i} := ", f"missing_{i} := array.concat(", 1) + f", [{extra}])"
        lines += [f"# {sid} | {r['vuln_id']} | {sev} | {spec['kind']}", miss, ""]
        sel_paths = []
        items = spec.get("typed_items", [])   # (list path, field): a yes/no field of every listed object
        if sel or items:
            parts, ok = [], []
            if sel:
                sels = ", ".join(json.dumps(list(e)) for e in sel)
                parts.append(f"[concat(\".\", p) | some p in [{sels}]; _collected(p); not is_boolean(object.get(input, p, null))]")
                ok.append(f"count([p | some p in [{sels}]; not is_boolean(object.get(input, p, null))]) == 0")
            for lp, fld in items:
                parts.append(f'[sprintf("%s[%d].%s", ["{lp}", n, "{fld}"]) | some n, x in input.{lp}; not is_boolean(object.get(x, "{fld}", null))]')
            assert len(parts) <= 2, sid
            lines += ["# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the",
                      "# clause applies only when every one of them is one",
                      f"untyped_{i} := {parts[0] if len(parts) == 1 else f'array.concat({parts[0]}, {parts[1]})'}", "",
                      f"selectors_ok_{i} if {{"] + [f"\t{c}" for c in ok] + [f"\tcount(untyped_{i}) == 0", "}", ""]
            sel_paths, sel = sel, sel or items
        typed = [f"count(untyped_{i}) == 0"] if sel else []
        lines += [f"default {i} := false", ""]
        per = spec["per"]
        if per:
            lst = "input." + per["list"]
            for ok in per["ok"]:
                arg = "x" if re.search(r"\bx\b", "\n".join(ok)) else "_"
                lines += [f"_ok_{i}({arg}) if {{"] + rego_lines(ok) + ["}", ""]
            lines += [f"bad_{i} := [_name(x) | some x in {lst}; not _ok_{i}(x)] if is_array({lst})", "",
                      f"default bad_{i} := []", ""]
            guard = [f"is_array({lst})"]
            if per.get("empty", "nonempty") == "nonempty":
                guard.append(f"count({lst}) > 0")
            else:
                guard.append(f'input.collection_status["{per["empty"]}"] == "ok"')
            guard.append(f"count(bad_{i}) == 0")
        else:
            guard = []
        for alt in spec["alts"]:
            lines += [i + " if {", f"\tcount(missing_{i}) == 0"] + rego_lines(typed + guard + alt) + ["}", ""]
        lines += [f"default na_{i} := false", ""]
        for alt in (spec["na"] or []):
            lines += [f"na_{i} if {{"] + rego_lines(([f"selectors_ok_{i}"] if sel else []) + alt) + ["}", ""]
        fail_word = "not attested" if spec["kind"] == "attestation" else "check failed"
        title = esc(" ".join(r["title"].split())[:220])
        exp = esc(spec["expect"])
        lines += [f'status_{i} := "Not_Applicable" if na_{i}', "",
                  f'status_{i} := "Not_a_Finding" if {{', f"\tnot na_{i}", f"\t{i}", "}", "",
                  f'status_{i} := "Open" if {{', f"\tnot na_{i}", f"\tnot {i}", "}", "",
                  f'detail_{i} := "{sid}: Not_Applicable — {esc(spec["na_expect"] or "")}" if na_{i}', "",
                  f'detail_{i} := "{sid}: Not_a_Finding" if {{', f"\tnot na_{i}", f"\t{i}", "}", "",
                  f'detail_{i} := sprintf("%s: evidence missing — %s not collected", ["{sid}", concat(", ", missing_{i})]) if {{',
                  f"\tnot na_{i}", f"\tcount(missing_{i}) > 0", "}", ""]
        if sel:
            lines += [f'detail_{i} := sprintf("%s: evidence invalid — %s must be boolean true or false", ["{sid}", concat(", ", untyped_{i})]) if {{',
                      f"\tnot na_{i}", f"\tcount(missing_{i}) == 0", f"\tcount(untyped_{i}) > 0", "}", ""]
        if per:
            lines += [f'detail_{i} := sprintf("%s: {fail_word} — %s; failing: %s", ["{sid}", "{exp}", concat(", ", bad_{i})]) if {{',
                      f"\tnot na_{i}", f"\tcount(missing_{i}) == 0"] + [f"\t{t}" for t in typed] + [f"\tnot {i}", f"\tcount(bad_{i}) > 0", "}", "",
                      f'detail_{i} := "{sid}: {fail_word} — {exp}" if {{',
                      f"\tnot na_{i}", f"\tcount(missing_{i}) == 0"] + [f"\t{t}" for t in typed] + [f"\tnot {i}", f"\tcount(bad_{i}) == 0", "}", ""]
        else:
            lines += [f'detail_{i} := "{sid}: {fail_word} — {exp}" if {{',
                      f"\tnot na_{i}", f"\tcount(missing_{i}) == 0"] + [f"\t{t}" for t in typed] + [f"\tnot {i}", "}", ""]
        lines += [f"finding_{i} := {{", f'\t"vuln_id": "{r["vuln_id"]}",', f'\t"stig_id": "{sid}",',
                  f'\t"severity": "{sev}",', f'\t"rule_title": "{title}",', f'\t"check_type": "{spec["kind"]}",',
                  f'\t"status": status_{i},', f'\t"detail": detail_{i},', "}", ""]
        finds.append(f"finding_{i}")
        gb = obj_union(green, spec["base"]) if spec["base"] else green
        bad = spec["bad"](gb) if callable(spec["bad"]) else spec["bad"]
        G = f"object.union(green_fixture, {json.dumps(spec['base'])})" if spec["base"] else "green_fixture"
        tests += [f"test_{i}_pass if {{", f"\tfs := {pkg}.core.findings with input as {G}",
                  "\tsome f in fs", f'\tf.stig_id == "{sid}"', '\tf.status == "Not_a_Finding"', "}", "",
                  f"test_{i}_fail if {{",
                  f"\tfs := {pkg}.core.findings with input as object.union({G}, {json.dumps(bad)})",
                  "\tsome f in fs", f'\tf.stig_id == "{sid}"', '\tf.status == "Open"',
                  f'\tcontains(f.detail, "{fail_word}")', "}", ""]
        if spec["ev"]:
            tests += [f"test_{i}_evidence_missing if {{",
                      f"\tfs := {pkg}.core.findings with input as json.remove({G}, [{json.dumps('/'.join(spec['ev'][0]))}])",
                      "\tsome f in fs", f'\tf.stig_id == "{sid}"', '\tf.status == "Open"',
                      '\tcontains(f.detail, "evidence missing")', "}", ""]
        if sel:
            def _nest(path, v):
                for k in reversed(path):
                    v = {k: v}
                return v

            def _sel_patch(v):
                if sel_paths:
                    return _nest(sel_paths[0], v)
                lp, fld = spec["typed_items"][0]
                return setv(gb, f"{lp}.0.{fld}", v)
            for case, v, word in (("text", "false", "evidence invalid"),
                                  ("null", None, "evidence missing" if sel_paths else "evidence invalid")):
                tests += [f"test_{i}_selector_{case} if {{",
                          f"\tfs := {pkg}.core.findings with input as object.union({G}, {json.dumps(_sel_patch(v))})",
                          "\tsome f in fs", f'\tf.stig_id == "{sid}"', '\tf.status == "Open"',
                          f'\tcontains(f.detail, "{word}")', "}", ""]
        if spec["na"]:
            nap = spec["na_patch"](gb) if callable(spec["na_patch"]) else spec["na_patch"]
            if not nap:
                raise SystemExit(f"{sid}: N/A clause without a na_patch fixture")
            tests += [f"test_{i}_not_applicable if {{",
                      f"\tfs := {pkg}.core.findings with input as object.union(object.union({G}, {json.dumps(bad)}), {json.dumps(nap)})",
                      "\tsome f in fs", f'\tf.stig_id == "{sid}"', '\tf.status == "Not_Applicable"', "}", ""]
    lines += ["findings := ["] + [f"\t{f}," for f in finds] + ["]", "", "default compliant := false", "",
                                                                'compliant if count([f | some f in findings; f.status == "Open"]) == 0']
    core = os.path.join(outdir, "core.rego")
    open(core, "w").write("\n".join(lines) + "\n")

    o = meta[:1] + [f'# title: "DISA STIG — {esc(bench)} — Master Aggregator"'] + meta[2:] + [
        f"package stig.{pkg}", "", f"# DISA STIG — {bench} — Master Aggregator", f"# {ver} | {release}",
        f"# Coverage: {len(rules)} of {len(cat['rules'])} rules ({cat1} CAT I): {n_mac} machine-checked,",
        f"# {n_mix} machine-checked plus an attestation, {n_att} attestation-only.",
        f"# Rule IDs verified against the DISA XCCDF on {VERIFIED}.",
        "", "import rego.v1", "", f"import data.stig.{pkg}.core", "", "all_findings := core.findings", "",
        'open_findings := [f | some f in all_findings; f.status == "Open"]', "",
        'cat_i_open := [f | some f in open_findings; f.severity == "CAT I"]', "",
        "default overall_compliant := false", "", "overall_compliant if count(cat_i_open) == 0", "",
        "default fully_compliant := false", "", "fully_compliant if count(open_findings) == 0", "",
        "stig_assessment := {", '\t"metadata": {', f'\t\t"stig_title": "{esc(bench)}",', f'\t\t"version": "{ver}",',
        f'\t\t"release": "{esc(release)}",', f'\t\t"platform": "{esc(cfg["platform"])}",',
        '\t\t"assessed_host": object.get(input, ["system_info", "hostname"], "unknown"),', "\t},",
        '\t"summary": {', '\t\t"total_findings": count(all_findings),', '\t\t"open": count(open_findings),',
        '\t\t"not_a_finding": count([f | some f in all_findings; f.status == "Not_a_Finding"]),',
        '\t\t"not_applicable": count([f | some f in all_findings; f.status == "Not_Applicable"]),',
        '\t\t"cat_i_open": count(cat_i_open),', '\t\t"overall_compliant": overall_compliant,',
        '\t\t"fully_compliant": fully_compliant,', "\t},", '\t"findings": all_findings,', "}", "",
        "# Uniform library entrypoint contract (consumed by the .main alias's",
        "# fail-closed gate): total_controls + open_findings are required.",
        "compliance_report := {",
        "\t# every rule's DISA status (Not_a_Finding, Open, Not_Applicable, Not_Reviewed), for rollups such as",
        "\t# crosswalk.correlation; violations stay the open findings",
        '\t"rule_results": [{"rule": f.stig_id, "status": f.status} | some f in all_findings],',
        '\t"total_controls": count(all_findings),', '\t"open_findings": open_findings,',
        '\t"passed_controls": count(all_findings) - count(open_findings),', '\t"failed_controls": count(open_findings),',
        '\t"compliant": fully_compliant,', "}"]
    comp = os.path.join(outdir, f"stig_{cfg['dir']}_complete.rego")
    open(comp, "w").write("\n".join(o) + "\n")

    gs = json.dumps(green, indent="\t").replace("\n", "\n\t")
    t = [f"package stig.{pkg}_test", "", "import rego.v1", "", f"import data.stig.{pkg}", "",
         "# Generated by tools/stig_generators/gen_windows_services.py — one pass, one fail and (where the rule reads",
         "# collected evidence) one evidence-missing test per rule, a Not_Applicable test where the check has a",
         "# Not Applicable clause, plus empty-input fail-closed and per-object probes.", "",
         f"green_fixture := {gs}", ""]
    # one all-pass fixture per rule that is Not Applicable on the green fixture (its `base`): the facts only that
    # rule reads are scored there, so a badly typed one is shown to fail (bad-input check, #301)
    seen = {}
    for sid in sorted(rules):
        if rules[sid]["base"] and sid not in cfg.get("base_not_green", ()):
            seen.setdefault(json.dumps(rules[sid]["base"], sort_keys=True), rego_ident(sid))
    for b_json, ident in seen.items():
        t += [f"# the green fixture where {ident} applies", f"applicable_{ident} := object.union(green_fixture, {b_json})", ""]
    if seen:
        t += ["test_applicable_fixtures_fully_compliant if {"] + [
            f"\tdata.stig.{pkg}.stig_assessment.summary.fully_compliant with input as applicable_{ident}" for ident in seen.values()] + ["}", ""]
    t += [
         "test_report_wellformed_on_empty_input if {", f"\treport := {pkg}.stig_assessment with input as {{}}",
         "\tis_object(report)", f"\treport.summary.total_findings == {len(rules)}", "}", "",
         "test_every_finding_open_on_empty_input if {", f"\tfs := {pkg}.core.findings with input as {{}}",
         f"\tcount(fs) == {len(rules)}", '\tcount([f | some f in fs; f.status != "Open"]) == 0', "}", "",
         "test_fully_compliant_on_green_fixture if {", f"\treport := {pkg}.stig_assessment with input as green_fixture",
         f"\treport.summary.total_findings == {len(rules)}", "\treport.summary.fully_compliant == true",
         f"\treport.summary.not_applicable == {len(cfg.get('green_na', []))}", "}", "",
         "test_green_not_applicable_rules if {", f"\tfs := {pkg}.core.findings with input as green_fixture",
         f"\tna := {{f.stig_id | some f in fs; f.status == \"Not_Applicable\"}}", f"\tna == {json.dumps(sorted(cfg.get('green_na', [])))[1:-1].join('{}') if cfg.get('green_na') else 'set()'}", "}", "",
         "test_rule_results_cover_every_rule if {", f"\trep := {pkg}.compliance_report with input as green_fixture",
         f"\tcount(rep.rule_results) == {len(rules)}", "}", "",
         "test_main_fail_closed_on_empty_input if {", f"\trep := data.stig.{pkg}.main.compliance_report with input as {{}}",
         "\trep.compliant == false", "\trep.facts_supplied == false", f"\trep.failed_controls == {len(rules)}", "}", "",
         "test_main_compliant_on_green_fixture if {", f"\trep := data.stig.{pkg}.main.compliance_report with input as green_fixture",
         "\trep.compliant == true", "\trep.violation_count == 0", "}", ""] + key_main_tests(cfg["dir"]) + [
         "test_main_partial_input_is_not_compliant if {",
         f'\trep := data.stig.{pkg}.main.compliance_report with input as {{"system_info": {{"hostname": "host.example.com"}}}}',
         "\trep.compliant == false", "\trep.facts_supplied == true", "}", ""] + tests
    for n, pr in enumerate(cfg.get("probes", []), 1):
        sid, expr, want = pr[0], pr[1], pr[2]
        if sid not in rules:
            raise SystemExit(f"{key}: probe for unknown rule {sid}")
        expr = expr(green) if callable(expr) else expr
        t += [f"test_probe_{n:02d}_{rego_ident(sid)} if {{", f"\tfs := {pkg}.core.findings with input as {expr}",
              "\tsome f in fs", f'\tf.stig_id == "{sid}"', f'\tf.status == "{want}"']
        if len(pr) > 3:
            t.append(f'\tcontains(f.detail, "{esc(pr[3])}")')
        t += ["}", ""]
    tf = os.path.join(outdir, "tests", f"test_stig_{cfg['dir']}.rego")
    open(tf, "w").write("\n".join(t).rstrip() + "\n")
    mmeta = "\n".join(meta[:1] + [f'# title: "Wrapper exposing the {cfg["platform"]} STIG compliance report at the package path"'] + meta[2:])
    mf = os.path.join(outdir, f"stig_{cfg['dir']}_main.rego")
    open(mf, "w").write(MAIN_TMPL.format(name=cfg["platform"], pkg=pkg, meta=mmeta))
    kf = os.path.join(outdir, f"stig_{cfg['dir']}_key_main.rego")
    open(kf, "w").write(key_main(meta, cfg["dir"], pkg, "gen_windows_services.py"))
    subprocess.run(["opa", "fmt", "-w", core, comp, tf, mf, kf], check=True)
    guard_evidence(outdir)
    print(f"{key} -> {cfg['dir']}: {len(rules)} of {len(cat['rules'])} rules ({cat1} CAT I): {n_mac} machine, "
          f"{n_mix} machine+attestation, {n_att} attestation-only, {n_na} with N/A; {ver} {cat['release_date']}")


def obj_union(a, b):
    """Python mirror of Rego object.union (objects merge recursively, anything else is replaced)."""
    if isinstance(a, dict) and isinstance(b, dict):
        out = copy.deepcopy(a)
        for k, v in b.items():
            out[k] = obj_union(a[k], v) if k in a else copy.deepcopy(v)
        return out
    return copy.deepcopy(b)


def U(patch):
    return f"object.union(green_fixture, {json.dumps(patch)})"


def platforms():
    import wsvc_ad, wsvc_dns, wsvc_iis
    return {**wsvc_ad.PLATFORMS, **wsvc_dns.PLATFORMS, **wsvc_iis.PLATFORMS}


if __name__ == "__main__":
    P = platforms()
    for k in (sys.argv[1:] or list(P)):
        if k not in P:
            raise SystemExit(f"unknown platform {k}; known: {', '.join(P)}")
        emit(k, P[k])
