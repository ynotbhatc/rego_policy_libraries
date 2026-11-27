#!/usr/bin/env python3
"""The named probe of the yes/no evidence rule (weekly audit 2026-11-24): six modules stay non-compliant when every
yes/no fact is a string.

HITRUST, CSA CCM, CCPA, SWIFT CSP, NYDFS and the EU CRA each passed when a yes/no fact arrived as the string "false".
For each of them this check sends, in one run, the same input with EVERY boolean fact replaced by the string "false",
the string "true", the string "no" and null, and asserts, for each case:

  * the report is not compliant (and its score, when it has one, is below 100);
  * it holds at least as many violations / failed controls as the same input with every fact the boolean false
    (a string that clears a finding boolean false produces is the `not input.x` defect: not "false" is false);
  * the findings name the problem: "not a boolean" (or "must be true or false") for a string, "evidence missing" /
    "not collected" for null.

The input is built with the machinery of scripts/check_bad_input_fails.py (nothing is extracted a second time):
  fixture     the module's all-pass test fixture(s), found by evaluation exactly as the harness finds them, with every
              boolean leaf replaced. This is the input a collector would really send, and it reaches facts the
              reference scan cannot name (CSA CCM and HITRUST read their facts through path arguments, so the scan
              finds one and four paths).
  reference   only for a module with no all-pass fixture (the CRA): every input path the module's own sources read,
              as one document (scripts/input_refs.py), each leaf the bad value. The harness runs this document for
              all 90 entrypoints inside `make check-bad-input` as refs_str_false / refs_str_true / refs_str_no /
              refs_null; what it does not make is the findings-text assertion and a failure message that names the
              module, the case and the facts.

    python3 scripts/check_boolean_probe.py             # exit 1 on a failure, naming module, case and facts
    python3 scripts/check_boolean_probe.py --verbose   # per module: documents, facts replaced, findings per case

CONTRIBUTING.md, "Yes/no facts". `make check-boolean-rule` runs this after scripts/check_boolean_rule.py.
"""
from __future__ import annotations
import argparse, collections, json, os, re, sys, time

import concurrent.futures as cf

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check_bad_input_fails as bad  # noqa: E402
import input_refs  # noqa: E402

MODULES = {
    "hitrust/main/compliance_report": "HITRUST",
    "csa_ccm/main/compliance_report": "CSA CCM",
    "ccpa/main/compliance_report": "CCPA",
    "swift_csp/main/compliance_report": "SWIFT CSP",
    "ny_dfs/main/compliance_report": "NYDFS (ny_dfs.main)",
    "cra/main/compliance_report": "EU CRA (incl. vulnerability handling)",
}
CASES = [("str_false", "false"), ("str_true", "true"), ("str_no", "no"), ("null", None)]
NAMES_STRING = ("not a boolean", "must be true or false")
NAMES_NULL = ("evidence missing", "not collected")
CONTROL = "bool_false"
# Findings known to vanish when a fact is a string, outside the six modules the probe is about: (entrypoint, text every
# such finding contains, why). An entry that excuses nothing fails the probe (stale), so the list cannot outlive the
# defect. The fix belongs in the named file; do not widen this list.
KNOWN_LOST = [
    ("cra/main/compliance_report", "(via SLSA)",
     "cra.supply_chain_evidence re-frames the findings of supply_chain.slsa (enforcement/supply_chain/slsa_governance.rego), "
     "which tests `input.sbom.present`, `not input.sbom.document_namespace` and similar facts for truthiness, so the string "
     "\"false\" reads as present. Not a CRA vulnerability-handling rule; reported to the owner of that module."),
]
FINDING_KEYS = {"violations", "findings", "failed_control_ids", "mandatory_violations", "advisory_violations"}
SPLIT = re.compile(r" \u2014 | \[evidence| \(evidence| evidence (?:missing|invalid)")


# a control finding whose own evidence note says the fact is text or a number: a string is a valid value there
NOT_A_BOOLEAN_FACT = re.compile(r"as text|as a number|as a string|non-empty string|not a string|not a number|must be text|must be a number")


def finding_map(o, under=False):
    """{key: [message]}: the findings of a report, each reduced to what it is about (the text before the evidence
    note), so a finding that says the same thing about a string as about a boolean false has the same key. Counts
    alone can hide a lost finding behind an extra one (strings add "not a boolean" notices on facts boolean false
    does not touch)."""
    out = collections.defaultdict(list)
    if isinstance(o, dict):
        for k, v in o.items():
            for kk, vv in finding_map(v, under or k in FINDING_KEYS).items():
                out[kk] += vv
    elif isinstance(o, list):
        for v in o:
            for kk, vv in finding_map(v, under).items():
                out[kk] += vv
    elif isinstance(o, str) and under:
        out[SPLIT.split(o)[0].strip()].append(o)
    return out


def lost_findings(control, case, drop_text_facts):
    """The findings boolean false produces that the case does not."""
    cm, km = finding_map(control), finding_map(case)
    lost = sorted(set(cm) - set(km))
    if drop_text_facts:
        lost = [k for k in lost if not all(NOT_A_BOOLEAN_FACT.search(m) for m in cm[k])]
    return lost


def swap_booleans(o, value):
    """(copy of o with every boolean leaf replaced by value, [paths replaced])."""
    paths = []

    def go(x, path):
        if isinstance(x, bool):
            paths.append(".".join(map(str, path)))
            return value
        if isinstance(x, dict):
            return {k: go(v, path + (k,)) for k, v in x.items()}
        if isinstance(x, list):
            return [go(v, path + (i,)) for i, v in enumerate(x)]
        return x

    return go(o, ()), paths


def fixtures_for(ev, eps, layout):
    """{entrypoint: [(label, fixture)]}: the all-pass test fixtures, found by evaluation as the harness finds them."""
    cands = {e: bad.candidate_rules(layout[e][2]) for e in eps if e in layout}
    allc = sorted({c for v in cands.values() for c in v})
    with cf.ThreadPoolExecutor(bad.WORKERS) as ex:
        vals = dict(zip(allc, ex.map(lambda c: ev.query(f"{c[0]}/{c[1]}", has_input=False), allc)))
    trials = [(e, c, v) for e, cl in cands.items() for c in cl
              for kind, v in [vals[c]] if kind == "ok" and isinstance(v, dict) and v and len(json.dumps(v)) < 2_000_000]
    with cf.ThreadPoolExecutor(bad.WORKERS) as ex:
        res = list(ex.map(lambda t: ev.query(t[0], t[2]), trials))
    passing = collections.defaultdict(list)
    for (e, c, v), (kind, r) in zip(trials, res):
        if kind == "ok" and bad.passes(r):
            passing[e].append((c, v, sum(1 for _ in bad.leaves(v)), bad.score(r), r))
    return {e: [(t[0] or "fixture", t[2]) for t in bad.select_fixtures(p)] for e, p in passing.items()}


def judge(case, label, value, report, control, n_facts, sample, reference, entrypoint="", excused=None):
    """[reason] a case fails for; empty when it holds. reference: the document replaced text and number leaves too
    (a fixture replaces boolean leaves only), and a string is valid text, so a control finding whose note says the
    fact is text or a number is not expected to survive."""
    kind, r = report
    name = f"every yes/no fact is {json.dumps(value)}"
    facts = f"{n_facts} yes/no facts replaced, e.g. {', '.join(sample[:4]) or 'none named'}"
    if kind != "ok":
        return [f"{label} / {case}: {name}: the report is {'undefined' if kind == 'undefined' else 'an error: ' + str(r)} "
                f"({facts})"]
    out = []
    if bad.passes(r):
        out.append(f"{label} / {case}: {name}: the report PASSES (compliant={json.dumps(r.get('compliant'))}, "
                   f"score={json.dumps(bad.score(r))}); {facts}")
    if control[0] == "ok":
        why = bad.fewer(r, control[1])
        if why:
            out.append(f"{label} / {case}: {name}: fewer findings than boolean false: {why}; a string cleared findings "
                       f"(`not input.x` shape); {facts}")
    if control[0] == "ok":
        lost = lost_findings(control[1], r, reference)
        for ep, text, _why in KNOWN_LOST:
            if ep == entrypoint and any(text in k for k in lost):
                excused is not None and excused.add((ep, text))
                lost = [k for k in lost if text not in k]
        if lost:
            out.append(f"{label} / {case}: {name}: {len(lost)} finding(s) boolean false produces are gone, e.g. "
                       f"`{lost[0][:120]}`; a string cleared them; {facts}")
    text = json.dumps(r).lower()
    wanted = NAMES_NULL if value is None else NAMES_STRING
    if not any(w in text for w in wanted):
        out.append(f"{label} / {case}: {name}: no finding says {' or '.join(repr(w) for w in wanted)}; {facts}")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--only", nargs="*", help="entrypoint names, e.g. ccpa/main/compliance_report")
    a = ap.parse_args()
    eps = [e for e in MODULES if not a.only or e in a.only]
    t0 = time.time()
    layout = bad.module_layout(eps)
    missing = [e for e in eps if e not in layout]
    if missing:
        sys.exit(f"boolean probe: no module found for {missing}: an entrypoint was renamed; update MODULES in {__file__}")
    ev = bad.Server(True)
    failures, lines, total = [], [], 0
    try:
        ev.wait()
        refs = bad.module_refs(eps, layout, ev)
        fixtures = fixtures_for(ev, eps, layout)
        jobs = []          # (entrypoint, doc label, case, value, input, n facts, sample)
        for e in eps:
            docs = []
            for label, fx in fixtures.get(e, []):
                docs.append((f"fixture {label}", lambda v, fx=fx: swap_booleans(fx, v)))
            if not docs and refs.get(e):      # no all-pass fixture (the CRA): the paths the module's sources read
                docs.append(("reference input", lambda v, p=refs[e]: (input_refs.document(p, v), p)))
            if not docs:
                failures.append(f"{MODULES[e]}: no reference paths and no all-pass fixture: the probe has nothing to send")
            for label, make in docs:
                for case, value in [(CONTROL, False)] + CASES:
                    doc, paths = make(value)
                    jobs.append((e, label, case, value, doc, len(paths), [str(p) if isinstance(p, str) else ".".join(map(str, p)) for p in paths]))
        with cf.ThreadPoolExecutor(bad.WORKERS) as ex:
            out = list(ex.map(lambda j: ev.query(j[0], j[4]), jobs))
    finally:
        ev.stop()
    results = {(j[0], j[1], j[2]): (j, r) for j, r in zip(jobs, out)}
    excused = set()
    for (e, label, case), (j, r) in results.items():
        if case == CONTROL:
            continue
        total += 1
        control = results[(e, label, CONTROL)][1]
        failures += [f"{MODULES[e]} ({e.split('/')[0]}.main): {msg}" for msg in
                     judge(case, label, j[3], r, control, j[5], j[6], label.startswith("reference"), e, excused)]
        if a.verbose:
            n = bad.findings(r[1]) if r[0] == "ok" else (None, None)
            c = bad.findings(control[1]) if control[0] == "ok" else (None, None)
            lines.append(f"  {MODULES[e]:38} {label:48} {case:10} findings {n[0]}/{n[1]} (bool false {c[0]}/{c[1]}), {j[5]} facts")
    for ep, text, _why in KNOWN_LOST:
        if ep in eps and (ep, text) not in excused:
            failures.append(f"{MODULES[ep]}: KNOWN_LOST entry `{text}` excused nothing: the defect is fixed, remove the entry")
    secs = time.time() - t0
    if a.verbose:
        print("\n".join(lines))
    if failures:
        print(f"boolean-rule probe FAILED ({len(failures)} of {total} cases, {secs:.0f}s):\n  " + "\n  ".join(failures),
              file=sys.stderr)
        sys.exit(1)
    docs = {(j[0], j[1]) for j in jobs}
    print(f"boolean-rule probe: {len(eps)} modules, {len(docs)} input documents "
          f"({sum(1 for d in docs if d[1].startswith('fixture'))} fixtures, {sum(1 for d in docs if d[1].startswith('reference'))} reference), {total} cases, "
          f"every yes/no fact \"false\" / \"true\" / \"no\" / null stays non-compliant, never clears a finding boolean false "
          f"produces, and is named in the findings ({secs:.0f}s)")


if __name__ == "__main__":
    main()
