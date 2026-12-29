#!/usr/bin/env python3
"""Bad input never passes (issue #301): every compliance_report entrypoint, evaluated on input that is empty,
missing fields, null, or carries strings where numbers or booleans belong, must not report a pass.

Three sets of entrypoints, one OPA server for all:
  framework entrypoints  every `<key>/main/compliance_report`, from the wasm build's discovery (the same list
                         `make check-no-data` uses).
  section entrypoints    every other library package that exposes a verdict: `compliance_report`, else
                         `report`, else `compliant` (a bare boolean, read as {"compliant": <value>}; a value that
                         is not a boolean is not a pass). The audit of 2026-11-28 found section modules
                         (supply_chain.slsa, now supply_chain.slsa_governance, cis_m365.exchange, nerc_cip.cip_005, cis.mysql_8) that passed on the
                         string "false" while every framework entrypoint was green: a framework report that
                         imports a section, or does not import it at all, does not show the section's own
                         verdict (nerc_cip.main never read CIP-005 R2). So every such package is evaluated on its
                         own, whether or not a framework entrypoint imports it. A section is scoped to its
                         package: its sources are the files that declare the package (plus what they reference),
                         and its fixture candidates come from the test files that name `data.<package>`. A section
                         gets at most SECTION_FIXTURE_CAP fixtures. For a `compliant`-only package there is no
                         findings count, so the fewer-findings comparison does not apply to it. --no-sections
                         runs the framework entrypoints only.
  gate entrypoints       every rule that only returns a decision (gate_entrypoints): allow, allowed, approved,
                         authorized, valid, decision, *_compliant, a rule whose value is an object with one of those
                         keys as a boolean (aac.aap.policy returns {"allowed": ..., "violations": ...}), else a deny
                         set. corporate.git_approval approved a change it had no facts about and was never evaluated
                         (2026-12-20). The boolean is the verdict; an undefined boolean gate is a refusal. A
                         gate that asks for the weekday or hour of the clock is asked at noon UTC of the last Wednesday (working_hour), so the
                         run does not depend on the day. The name
                         in the lists is `<package>/<rule>`. A gate's evidence is what its own rule reaches: the
                         other gates of its package are judged on their own. Up to GATE_FIXTURE_CAP fixtures, one per
                         kind of request, also for the gates of enforcement/ that have a compliance_report.

Per entrypoint:

  base cases (every entrypoint)
    empty            {}
    no_input         no input document at all
    keys_null        every top-level input key the module's own files read (input.<key>) set to null
    keys_str_true    ... set to the string "true"
    keys_str_num     ... set to the string "1"

  reference cases (every entrypoint whose sources read at least one input path; no fixture needed)
    The module's own source says which facts it reads. scripts/input_refs.py walks OPA's parse of the module's
    files (its directory, plus every package those files reference) and collects each `input.a.b.c` path,
    following local and rule aliases, helper parameters, object.get and keys taken from literal tables. One
    document is built in which every leaf path holds the same bad value; a path the rule iterates
    (`input.items[_].x`) is a one-element list.
    refs_str_false   every leaf the string "false"
    refs_str_true    every leaf the string "true"
    refs_str_no      every leaf the string "no"
    refs_null        every leaf null
    The same document with every leaf the boolean false is evaluated as the control (it is not a case: all
    false is a legitimate answer). A reference case fails when the report passes (kind pass), and also when
    it holds FEWER violations or failed controls than the control does (kind fewer-findings): a string or a
    null made findings that boolean false produces go away, while one or two unrelated findings keep
    `compliant` false. That is the shape `not input.x` leaves behind, since `not "false"` is false. The count
    compared is len(violations), else violation_count; failed_controls / failed is compared as well when the
    report carries it. fewer-findings is a kind of its own, not a pass: the verdict is still "not compliant",
    and what is wrong is the per-control result. A presence test on a fact that really is a string
    (`not input.dpo_contact`) reads the same way; such an entry stays listed until the module types the fact.

  fixture cases (entrypoints whose tests hold an all-pass fixture)
    Fixtures are found by evaluation, not by reading literals: every complete rule of the test packages under
    the module's directory is fetched from an OPA server that has the library and its tests loaded (test
    packages never share a name with a library package), and every object-valued one on which the entrypoint
    reports a pass is an all-pass fixture. Comments and string contents are not read as rules, and a rule that
    only aliases a package (`pkg := data.sentinel.terraform`) is not a candidate.
      primary      the object with the most leaves, taken from rules whose name does not suggest a failing case
                   (BAD_NAME: bad_*, missing_*, invalid_* ...) when there is one. Its cases keep plain names.
      secondaries  up to FIXTURE_CAP - 1 further distinct objects, each chosen for the most (path, value)
                   leaves no chosen fixture holds: a second level or profile (CIS Level 2, FedRAMP Moderate)
                   differs in its selector and in the facts only it carries. A copy or a subset is not run,
                   and neither is an object that is not a variant of the primary (fewer than
                   VARIANT_OVERLAP of its leaf paths are the primary's): a neighbour module's green input
                   that this entrypoint passes as "not applicable" is not a second level of this module.
                   Their cases are named <case>@<rule name>, so adding a fixture renames nothing. A secondary
                   gets cases only for the fields and leaves it holds with a value no earlier fixture has
                   (a second fixture costs what it adds; running every case on every fixture multiplied the
                   run). A fact both hold is judged on the primary, and, when the primary does not depend
                   on it, on the others through the probes below.
    The JSON documents under the module's tests/fixtures/ are candidates as well. For a gate, and for any entrypoint
    those two give no all-pass fixture, so is every input a test writes inline (`with input as {...}`, `with input
    as object.union(base, {...})`), evaluated by the server; an expression that depends on a loop variable is left
    out and counted.
    Single-key wrappers ({"bsi_c5": {...}}) are descended, so "fields" are the keys of the first object with
    more than one key.
    drop:<field>     that field removed
    null:<field>     that field set to null
    boolstr:<path>   one boolean leaf replaced by its string form ("true" / "false")
    boolopp:<path>   ... by the opposite string (true -> "false", false -> "true")
    boolno:<path>    ... by the string "no"
    null:<path>      ... by null (the leaf itself, not its top-level field)
    drop:<path>      ... removed
    numstr:<path>    one number leaf replaced by its string form (90 -> "90")
  structural cases (the same fixtures, every object, list, row and text at every depth: scripts/bad_input_shapes.py)
    drop:<path>      the container, the row's key or the text removed
    null:<path>      ... null, a row of a list included
    text:<path>      ... the text "unreadable"
    list:<path>      an object wrapped in a one-element list
    object:<path>    a list as an object: its only row itself, else {"0": row, "1": row}
    bare:<path>      a list of one scalar as that scalar
    empty:<path>     an object, or one row, replaced by {}           blank:<path>   a text in a list replaced by ""
    addnull: / addtext: / addempty:<path>             a null, a text or {} put into an empty list
    unknown:<path>   a text the code compares the fact with, or a rating (low, moderate, high ...), replaced by
                     "banana" (a text no enumeration holds)
    For a gate, an allowed update is also tried as a delete and a replace when the module's tests know those words
    (`<fixture>~delete`); where the gate allows it, it is one more fixture.
    One place is damaged once: paths that differ only in list indexes are one place, and the case id names the
    first index. Rows that hold different keys are each damaged, and a boolean or number is tried once per value
    it has at a place. There is no cap and no sampling. Three things are not run one by one, and are counted:
      unread    facts that none of the input paths the sources read covers. They are dropped all at once, and
                nulled all at once; only when neither changes the report are they left out.
      bridges   a package that reads no fact itself and refers to one other entrypoint (`stig_rhel9.main` over
                `stig.rhel_9.main`) is damaged in depth at that entrypoint; itself it gets the cases of a stable
                sample of BRIDGE_CAP fields and leaves.
      equal rows   when the row that was damaged shows nothing (below: scoped, unread, undecided, inert), up to
                three other rows of the list are tried, and a failure there is a failure.
    A field or leaf is skipped when the module's code cannot name it (class Names): its key must be an
    identifier in code, a whole string literal, or a segment of a string literal without white space. A word
    in a comment, a title or a message is not a way to read a fact. Report metadata fields (META_FIELD: ids,
    timestamps, names, profile and level selectors) are skipped for drop/null; their leaves are still
    type-swapped and their shape is still damaged.

  does the fixture depend on the fact? (every fixture case that passes)
    A badly typed fact that still passes is a hole only if the fixture depends on the fact. So the same fact is
    tried at an honestly bad value (probes): a boolean at its opposite, a number at 0 and at +/- 10^9. A
    container is tried with its booleans flipped and its numbers at those values, with its texts unknown or empty,
    with the other values the module's own test inputs hold at that place, with one more row (built from what the
    sources read of a row), and emptied; a text at the values other tests hold there, unknown and empty. A container
    whose probes show nothing still depends on its content when removing something inside it is refused. The probes are compared with the fixture's
    own report (output that differs between two evaluations of the unchanged fixture is ignored):
      decisive  a probe fails, or changes any output that is not advisory: the case is a failure (kind pass).
                The detail names the probe: "depends: refused when the fact is honestly bad: <probe>", or
                "changes: ..." when the report changes without a refusal.
      readable  (object:, bare:, list: only) the probe is refused inside the wrong container too: the module reads
                what is in it, so nothing is hidden. Not a failure; counted.
      unscored  every probe passes and only output under a key named advisor* or good_practice* changes
                (`advisories`, `advisory_count`, `good_practice`, `good_practice_count`, `good_practice_met`): the
                module reads the fact and, by its own report, does not score it. Not a
                failure; counted and printed.
      inert     every probe passes and the report does not change: on this fixture nothing reads the fact (its
                level or profile does not evaluate the control, or an alternative already satisfies an
                either-or rule). The same mutation is then tried on every other all-pass fixture of the
                entrypoint that holds the fact. If one of them depends on the fact and fails the mutated
                document, the case is `scoped`: not a failure; counted and printed. If none does, it is an
                unscored fact (below): a fixture to add (the level that reads it), a field to take out of the
                fixture, or a control that should score it. That holds for the primary fixture. On a
                secondary the same finding is `unread` and is not a failure: a secondary is extra coverage,
                often an input written for another purpose (a not-applicable input, another module's green
                input that this entrypoint also passes), and only what it positively shows counts.
                So is a container or a text below the top-level fields (`undecided`): there the probes are the best
                guesses there are, not known bad values, and the booleans and numbers inside it have cases of their
                own. Counted, and listed by --verbose and --json.
                A primary-fixture case is `unread` as well when the parse agrees with the probe: the module's
                sources (its files and every package they reference, per scripts/input_refs.py) read no input
                path at, above or under the fact (source_reads). A directory's tests often share one input
                document across its section packages, so a section's primary fixture carries the facts of its
                siblings; those are not this module's evidence. So is a fact that only an
                imported package names (a control outside the baseline, another section's fact read through a common
                library): that package answers for it at its own entrypoint. A module with no parsed references, or one that
                reads a path through an iterated element (ANY) covering the fact, gets no such excuse.
                What is left is tagged by cause. "unreached": a rule of the module reads the fact, and the
                entrypoint rule depends on no rule that does (input_refs.rule_graph, which over-approximates
                the rules reached). That is a control the verdict leaves out, or dead helper code: wire it in
                or remove it. "inert" without that tag: the entrypoint can reach the fact, and no fixture shows
                it scored.
    This is sound for what the check asserts (bad evidence must not pass where good evidence is required). It
    does not judge whether a control should be scored or should apply at a level: that is the module's design,
    stated by its own output. A report with per-control results but no advisory key is not treated specially:
    any change in it makes the fact decisive.

A report passes if compliant == true, or its score (compliance_percentage / compliance_score / score) is
>= 100, or, with neither field, it has no violations and no failed controls. A mutated fixture also fails
the check if its score rises above the fixture's own (kind score-rise). Undefined reports and evaluation errors are recorded
as their own kinds: they are not passes, but the product drops the row, so they are tracked too.

Kinds: pass, fewer-findings (reference cases), score-rise (fixture cases), undefined, error.

Not a failure, but guarded: UNSCORED FACTS. A passing case whose honestly bad values pass as well is no hole. It says
that a fact the module reads decides nothing: inert (nothing changes), changes (only other output does), unreached.
Before it is called that, the values the code itself names beside the fact are tried, and two ways in which a damaged
fact decides nothing itself and still lets bad evidence through (hides): it selects (a user whose has_password is null
drops out of the password-age check) and it counts ([null] is one access point); both are failures. What is left is
counted per package as distinct facts, under a ceiling that may only go down, in
scripts/bad_input_unscored_ceiling.txt: a new fact nothing scores, or a rule that stops scoring one, fails --check.

The lists, and a case is in one of them at most:
  scripts/bad_input_pending_decision.txt   fail-open and documented, waiting for the owner's decision. Form and checks
      of the accepted list, kept apart so that nobody reads it as reviewed and right.
  scripts/bad_input_known_failures.txt           TO FIX, framework entrypoints.
  scripts/bad_input_section_known_failures.txt   TO FIX, section entrypoints (the debt the section scan found
      when it was added; it may only shrink). Both are generated (--write-known), one `<package> <case> <kind>:
      <detail>` per line, and are a baseline in the sense of scripts/check_undefined_negation.py: --check fails
      on a failure that is not listed (new), AND on a listed entry that no longer fails (stale: the module was
      fixed, the case is gone, or it is now accepted or excused), so a fixed entry must leave the list in the
      same change and the list cannot outlive what it describes.
  scripts/bad_input_accepted.txt         REVIEWED AND RIGHT. Written by hand, one `<package> <case>: <reason>` per
      line (optionally `<package> <case> <kind>: <reason>`). The reason is mandatory, at least MIN_REASON
      characters, and not "by design" / "n/a" / "the harness cannot tell": it says which rule id, procedure or
      collector contract makes the behaviour right. `*` in the case accepts a family (`stig.rhel_9.main numstr:*`)
      and then the reason must cite a document: a URL or the path of a file in this repository. An accepted
      failure is not a failure and is never written to the known list; the count is printed. Only kinds pass,
      fewer-findings and score-rise can be accepted. Under --check an entry is an error when its case no longer
      exists, no longer fails (fixed, or now unscored / scoped), matches nothing (pattern), names a package
      that is no entrypoint, or is also in the known list. The file's header repeats these rules.

    python3 scripts/check_bad_input_fails.py                 # report
    python3 scripts/check_bad_input_fails.py --check         # exit 1 on an unlisted failure, a stale known entry,
                                                             # a bad accepted entry, or (whole run only) fewer
                                                             # entrypoints or cases than MIN_ENTRYPOINTS / MIN_CASES
    python3 scripts/check_bad_input_fails.py --no-sections   # framework entrypoints only
    python3 scripts/check_bad_input_fails.py --check --base origin/main   # the packages whose policy, test or fixture
                                                             # files differ, for a quick local run (not what imports them)
    python3 scripts/check_bad_input_fails.py --only a.main --lower-ceilings   # after a fact became scored or left
    python3 scripts/check_bad_input_fails.py --check --shard 2/8   # one of eight parts, as CI runs it: every check
                                                             # for the packages of that part, and its own floor
    python3 scripts/check_bad_input_fails.py --write-known   # rewrite the known-failures list (accepted left out)
    python3 scripts/check_bad_input_fails.py --lint-accepted # form of the accepted file only; no OPA
    python3 scripts/check_bad_input_fails.py --accepted merged.txt --check   # try a merged accepted list first
    python3 scripts/check_bad_input_fails.py --only cmmc.main --verbose   # fixtures, known entries that still
                                                             # fail, accepted and excused cases with reasons
    python3 scripts/check_bad_input_fails.py --summary new.txt   # unlisted failures per package, by kind
    python3 scripts/check_bad_input_fails.py --json out.json     # everything, for tooling

The logic of this script and of scripts/input_refs.py is unit-tested in scripts/tests/ (`make check-bad-input`
runs those first).
"""
from __future__ import annotations
import argparse, collections, concurrent.futures as cf, functools, hashlib, json, os, pathlib, re, socket, subprocess, sys
import tempfile, time
import urllib.error, urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_no_data_fails as nodata  # noqa: E402
import bad_input_shapes as shapes  # noqa: E402
import input_refs  # noqa: E402

KNOWN = ROOT / "scripts" / "bad_input_known_failures.txt"
SECTION_KNOWN = ROOT / "scripts" / "bad_input_section_known_failures.txt"
# section entrypoints: the verdict rule, in order of preference, and the per-section caps
VERDICT_RULES = ("compliance_report", "report", "compliant")
SECTION_FIXTURE_CAP = 2
# decision entrypoints (gates): a package that only returns a decision. A rule is one when its name says so, or when
# its value is an object that holds one of these keys as a boolean; the key is the verdict (the first of them).
GATE_KEYS = ("allow", "allowed", "approved", "authorized", "valid", "compliant")
GATE_RULE = re.compile(r"^(allow|allowed|approved|authorized|valid|decision)$")
GATE_COMPLIANT = re.compile(r"^[A-Za-z]\w*_compliant$")
GATE_SETS = ("deny", "violation", "violations")      # the gate is open when the set is empty; only when nothing above exists
GATE_FIXTURE_CAP = 30    # a gate has a fixture per kind of request (create, delete, no-op ...), each small
INLINE_CAP = 400         # inline test inputs read from one test file
ACCEPTED = ROOT / "scripts" / "bad_input_accepted.txt"
# fail-open, documented, and waiting for the owner's decision: the form of the accepted list, kept apart from it
PENDING = ROOT / "scripts" / "bad_input_pending_decision.txt"
# facts no verdict depends on, per package: a ceiling that only goes down
UNSCORED_CEILING = ROOT / "scripts" / "bad_input_unscored_ceiling.txt"
CEILING_HEADER = """# Facts an all-pass fixture holds, the module's sources read, and no verdict depends on: an honestly bad value passes as
# well (scripts/check_bad_input_fails.py, verdicts inert, unreached and changes). Not fail-open, so not a failure; but a
# control that should score the fact does not. <package> <number of facts>. --check fails when a package has more (a new
# fact nothing scores, a rule that stopped scoring one) and when it has fewer (lower the line in the same change with
# --lower-ceilings, which never raises one). A higher line takes --raise-ceilings, and the pull request says why.
# See the facts: python3 scripts/check_bad_input_fails.py --only <package> --verbose
"""
TREES = ["benchmarks", "frameworks", "governance", "threat_detection", "crosswalk", "enforcement", "golden"]
TEST_RE = re.compile(r"(^|/)(test_[^/]*|[^/]*_test\.rego)$|/tests/")
SCORE_KEYS = ("compliance_percentage", "compliance_score", "score")
# a bridge entrypoint (bridges()) gets this sample of the leaf and field cases; everything else gets every place
BRIDGE_CAP = 40
# drop/null of report metadata (ids, timestamps, names, profile/level selectors) is not evidence going missing
META_FIELD = re.compile(r"(^|_)(id|time|timestamp|date|as_of|name|hostname|version|profile|level)$", re.I)
WORKERS = max(2, min(16, (os.cpu_count() or 4)))
# reference cases: (case id, value every leaf holds). CONTROL is evaluated for the comparison only.
REF_VALUES = [("refs_str_false", "false"), ("refs_str_true", "true"), ("refs_str_no", "no"), ("refs_null", None)]
CONTROL = "~refs_bool_false"
PARSE_CHUNK = 40
RETRIES = 4          # a query whose connection fails is sent again; an HTTP error from OPA is an answer
# fixtures: the primary plus up to FIXTURE_CAP - 1 further all-pass fixtures get the fixture cases
FIXTURE_CAP = 4
VARIANT_OVERLAP = 0.5
# a test object whose rule name says it is a failing case is not an all-pass fixture when another object passes
BAD_NAME = re.compile(r"(^|_)(bad|fail(s|ed|ing|ure)?|non_?compliant|violat\w*|invalid|missing|broken|wrong|den(y|ied)|"
                      r"insecure|weak|empty|partial|incomplete|negative|without|no|not|malformed|drift\w*)(_|$)", re.I)
# probes: a number leaf is tried at these values; a report key with this in its name is advisory output
# (advisor*, and good_practice*: the CRA's checks with no provision in the regulation, reported beside the verdict)
NUM_PROBES = (0, -10**9, 10**9)
ADVISORY_KEY = re.compile(r"advisor|good_practice", re.I)
# accepted cases
MIN_REASON = 25
# documents that hold no evidence at all: nothing, or every fact null
NO_EVIDENCE = {"empty", "no_input", "unrelated_key", "keys_null", "refs_null"}
ACCEPT_KINDS = ("pass", "fewer-findings", "score-rise", "unassessed-pass")
TRIVIAL_REASON = re.compile(
    r"^\W*(correct |working |works )?(by design|as designed|as intended|n/?a|none|intended|expected( behaviou?r)?|ok(ay)?|fine|"
    r"accepted|reviewed|see (the )?(report|above|below)|todo|tbd|wont ?fix|won't fix|false positive|"
    r"not a (defect|bug|hole))\W*$", re.I)
NO_REASON = re.compile(r"harness (cannot|can ?not|can't|could not|couldn't) (tell|know|see|distinguish)", re.I)


# ---------------------------------------------------------------- discovery
def rego_files():
    for t in TREES:
        for f in sorted((ROOT / t).rglob("*.rego")):
            yield f


VERDICT_RE = re.compile(r"^(?:default\s+)?(" + "|".join(VERDICT_RULES) + r")\b\s*(?::=|=|if\b|\{)", re.M)


def package_files():
    """({package: [library files declaring it]}, {package: {verdict rule names defined}}, [test files])."""
    files, rules, tests = collections.defaultdict(list), collections.defaultdict(set), []
    for f in rego_files():
        rel = f.relative_to(ROOT).as_posix()
        if TEST_RE.search(rel):
            tests.append(f)
            continue
        text = f.read_text(errors="ignore")
        m = re.search(r"^package\s+([\w.]+)", text, re.M)
        if not m:
            continue
        files[m.group(1)].append(f)
        rules[m.group(1)] |= set(VERDICT_RE.findall(strip_rego(text)[0]))
    return files, rules, tests


def section_entrypoints(covered, rules):
    """Entrypoint paths for the library packages that expose a verdict and are not framework entrypoints:
    `<pkg path>/<rule>`, the rule being the first of VERDICT_RULES the package defines."""
    out = []
    for pkg, have in sorted(rules.items()):
        if pkg in covered or not have:
            continue
        rule = next(r for r in VERDICT_RULES if r in have)
        out.append(pkg.replace(".", "/") + "/" + rule)
    return out


def gate_entrypoints(scan, graph, covered, rules, evaluate):
    """Entrypoint paths `<pkg path>/<rule>` for the rules that only return a decision. `covered` is {package: its
    verdict rule}. In a package without a verdict rule: every rule GATE_RULE or GATE_COMPLIANT names, and every rule
    whose value on an empty input is an object with a GATE_KEYS boolean; else its deny / violations set. In a package
    that has one: the GATE_RULE names only, and only a rule that is not connected to the verdict rule (one computed
    from the other is the same decision). Among the gates of one package a gate another one is computed from is left
    out, and so is a rule that reads no input.
      rules      {package: {rule names without arguments}}       evaluate([(path, input)]) -> [(kind, value)]"""
    up = {}

    def reaches(a, b):
        if a not in up:
            seen, todo = set(), list(graph.get(a, ()))
            while todo:
                k = todo.pop()
                if k not in seen:
                    seen.add(k)
                    todo += graph.get(k, ())
            up[a] = seen
        return b in up[a]

    pkgs = sorted(rules)
    values = dict(zip(pkgs, evaluate([(p.replace(".", "/"), {}) for p in pkgs])))
    out = []
    for p in pkgs:
        t = tuple(p.split("."))
        pub = sorted(r for r in rules[p] if not r.startswith(("_", "test_")))
        v = values[p][1] if values[p][0] == "ok" and isinstance(values[p][1], dict) else {}
        if p in covered:
            mine = (t, covered[p])
            got = [r for r in pub if GATE_RULE.match(r) and not (isinstance(v.get(r), dict) and not gate_key(v[r]))
                   and not reaches((t, r), mine) and not reaches(mine, (t, r))]
        else:
            got = [r for r in pub if gate_key(v.get(r)) or GATE_COMPLIANT.match(r)
                   or (GATE_RULE.match(r) and (r != "decision" or r not in v))]
            got = got or [r for r in GATE_SETS if r in pub and isinstance(v.get(r), list)][:1]
        for r in got:
            if any(o != r and reaches((t, o), (t, r)) for o in got):
                continue
            if input_refs.reachable_paths(scan, graph, (t, r)):
                out.append("/".join(t) + "/" + r)
    return out


def bridges(eps, scan, files):
    """{entrypoint: the entrypoint it only relays}. A bridge is a package whose own files read no named input path
    and refer to exactly one other package, itself an entrypoint's (`stig_rhel9.main` over `stig.rhel_9.main`): its
    report is a function of that one. The target may be a bridge too; the end of the chain is returned."""
    by_pkg, one = {}, {}
    for e in eps:
        by_pkg.setdefault(package_of(e), e)
    for e in eps:
        own = [f for f in files.get(package_of(e), ()) if f in scan.asts]
        deps = {".".join(p) for f in own for p in scan.deps[f]} - {package_of(e)}
        named = {p for f in own for p in scan.paths[f] if p and p[0] != input_refs.ANY}
        if own and not named and len(deps) == 1 and next(iter(deps)) in by_pkg:
            one[e] = by_pkg[next(iter(deps))]
    out = {}
    for e in one:
        t, seen = one[e], {e}
        while t in one and t not in seen:
            seen.add(t)
            t = one[t]
        if t not in seen:
            out[e] = t
    return out


def module_layout(eps, sections=(), pf=None):
    """{entrypoint: (module_dir, source_text_of_module_files, [test files], [source files])}.
    A framework entrypoint is its module directory (main/ and lib/ are lifted to their parent). A section
    entrypoint is its package: the files that declare it, and the test files that name data.<package>."""
    files, _, tests = pf if pf is not None else package_files()
    srcs = sorted({f for fs in files.values() for f in fs})
    pkg_file = {pkg: fs[0] for pkg, fs in files.items()}
    sections = set(sections)
    naming = collections.defaultdict(set)      # package, or a prefix of one -> the test files that name data.<it>
    text = functools.lru_cache(None)(lambda f: f.read_text(errors="ignore"))
    out = {}
    if sections:
        for t in tests:
            for ref in set(re.findall(r"\bdata\.(\w+(?:\.\w+)*)", text(t))):
                parts = ref.split(".")
                for i in range(1, len(parts) + 1):
                    naming[".".join(parts[:i])].add(t)
    for e in eps:
        pkg = package_of(e)
        f = pkg_file.get(pkg)
        if f is None:
            continue
        if e in sections:
            own = sorted(files[pkg])
            out[e] = (f.parent, "\n".join(text(s) for s in own), [t for t in tests if t in naming[pkg]], own)
            continue
        d = f.parent
        if d.name in ("main", "lib"):
            d = d.parent
        own = [s for s in srcs if d in s.parents]
        out[e] = (d, "\n".join(text(s) for s in own), [t for t in tests if d in t.parents], own)
    return out


def input_keys(text):
    keys = set(re.findall(r"\binput\.([A-Za-z_][A-Za-z0-9_]*)", text))
    keys |= set(re.findall(r"\binput\[\"([^\"]+)\"\]", text))
    keys |= set(re.findall(r"object\.get\(\s*input\s*,\s*\"([^\"]+)\"", text))
    return sorted(keys)


RULE_RE = re.compile(r"^([a-z_][A-Za-z0-9_]*)\s*(?::=|=)\s*[^=]", re.M)
ALIAS_RE = re.compile(r"^([a-z_][A-Za-z0-9_]*)\s*:?=\s*data((?:\.[A-Za-z_][A-Za-z0-9_]*)+)[ \t]*$", re.M)


_TOKEN = re.compile(r'#[^\n]*|"((?:\\.|[^"\\\n])*)"?|`([^`]*)`?')


def strip_rego(text):
    """(code, strings): the source with comments removed and every string literal blanked to "" (newlines are
    kept, so line anchors still work), and the contents of the string literals."""
    strings = []

    def blank(m):
        tok = m.group(0)
        if tok[0] == "#":
            return ""
        if tok[0] == '"':
            strings.append(re.sub(r"\\(.)", r"\1", m.group(1)))
            return '""'
        strings.append(m.group(2))
        return '""' + "\n" * m.group(2).count("\n")

    return _TOKEN.sub(blank, text), strings


class Names:
    """The names a module's own code can read a fact by: identifiers in code (not in comments, not inside
    titles or messages), string literals taken whole ("net.ipv4.ip_forward", "Audit Logon"), and the segments of
    a string literal that holds no white space ("sshd.permit_root_login", "a/b"). A word that appears only in a
    comment or in the middle of a sentence is not a way to read a fact."""

    def __init__(self, text):
        code, strings = strip_rego(text)
        self.idents = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", code))
        self.strings = set(strings)
        self.segments = {seg for st in strings if st and not re.search(r"\s", st)
                         for seg in re.split(r"[./\[\]]", st) if seg}

    def has(self, name):
        return name in self.idents or name in self.strings or name in self.segments


def as_names(src):
    return src if isinstance(src, Names) else Names(src)


_PACKAGES = None


def all_packages():
    """Every package path in the trees, tests included, and every prefix of one."""
    global _PACKAGES
    if _PACKAGES is None:
        out = set()
        for f in rego_files():
            m = re.search(r"^package\s+([\w.]+)", f.read_text(errors="ignore"), re.M)
            if m:
                parts = m.group(1).split(".")
                out |= {".".join(parts[:i]) for i in range(1, len(parts) + 1)}
        _PACKAGES = out
    return _PACKAGES


def candidate_names(src, packages=()):
    """Names of the complete rules (not tests, not functions) in one test file that can hold a fixture. Comments
    and string contents are not read as rules, and `pkg := data.some.package` is an alias of a package, not an
    object a test wrote."""
    code, _ = strip_rego(src)
    alias = {name for name, ref in ALIAS_RE.findall(code) if ref[1:] in packages}
    return sorted(n for n in set(RULE_RE.findall(code)) if not n.startswith("test_") and n != "default" and n not in alias)


def candidate_rules(test_files, packages=None):
    """[(test_package_path, rule)] for complete rules (not tests, not functions) in these test files."""
    packages = all_packages() if packages is None else packages
    out = []
    for t in test_files:
        src = t.read_text(errors="ignore")
        m = re.search(r"^package\s+([\w.]+)", src, re.M)
        if not m:
            continue
        out += [(m.group(1).replace(".", "/"), name) for name in candidate_names(src, packages)]
    return out


def select_fixtures(passing, cap=None, gate=False):
    """The all-pass fixtures of one entrypoint, primary first. `passing` is [(candidate, value, leaves, score,
    report)] in candidate order, every one an object the entrypoint passes on.
      primary      the object with the most leaves (the first such in candidate order), taken from the rules
                   whose name does not suggest a failing case (BAD_NAME) when there is one
      secondaries  further distinct objects from those rules, each chosen for the most (path, value) leaves no
                   fixture chosen so far holds (a second level or profile differs in its selector and in the
                   facts only it carries); an object that adds nothing is not run. At most cap - 1.
                   A secondary is a variant of the primary: at least VARIANT_OVERLAP of its leaf paths are
                   paths of the primary. A neighbour module's green input that this entrypoint happens to
                   pass (because it says "not applicable") shares almost none and is not a second level.
    For a gate (`gate`) neither the name nor the variant test applies: a delete request shares little with a create
    request, and the name of a test that writes its input inline tells what the gate does, not whether it is open.
    Returns [(label, candidate, value, leaves, score, report)]; the primary's label is "", a secondary's is its
    rule name, qualified by the test package when two chosen rules (the primary included) share a name."""
    cap = FIXTURE_CAP if cap is None else cap
    seen, uniq = set(), []
    for t in sorted(passing, key=lambda t: bool(BAD_NAME.search(t[0][1]))):       # stable: good names first
        key = json.dumps(t[1], sort_keys=True)
        if key not in seen:
            seen.add(key)
            uniq.append(t)
    order = {id(t): i for i, t in enumerate(passing)}
    uniq.sort(key=lambda t: order[id(t)])
    good = [t for t in uniq if gate or not BAD_NAME.search(t[0][1])]
    pool = good or uniq
    if not pool:
        return []
    primary = max(pool, key=lambda t: (t[2], -order[id(t)]))
    chosen = [primary]
    have = {(p, json.dumps(v, sort_keys=True)) for p, v in leaves(primary[1])}
    shape = {p for p, _ in leaves(primary[1])}
    rest = [t for t in good if t is not primary and (gate
            or sum(1 for p, _ in leaves(t[1]) if p in shape) >= VARIANT_OVERLAP * t[2])]
    pairs = {id(t): {(p, json.dumps(v, sort_keys=True)) for p, v in leaves(t[1])} for t in rest}
    while rest and len(chosen) < cap:
        best = max(rest, key=lambda t: (len(pairs[id(t)] - have), t[2], tuple(-ord(ch) for ch in "/".join(t[0]))))
        if not pairs[id(best)] - have:
            break
        chosen.append(best)
        have |= pairs[id(best)]
        rest.remove(best)
    names = collections.Counter(t[0][1] for t in chosen)
    out = [("",) + tuple(primary)]
    for t in chosen[1:]:
        label = t[0][1] if names[t[0][1]] == 1 else f"{t[0][0].replace('/', '.')}.{t[0][1]}"
        out.append((label,) + tuple(t))
    return out


def good_fixtures(passing):
    """Every distinct all-pass object of an entrypoint from a rule whose name does not suggest a failing case."""
    seen, out = set(), []
    for t in passing:
        key = json.dumps(t[1], sort_keys=True)
        if key not in seen and not BAD_NAME.search(t[0][1]):
            seen.add(key)
            out.append(t)
    return out


# ---------------------------------------------------------------- server
def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class External:
    """An already-running OPA server that has the library and its tests loaded (--server URL)."""
    def __init__(self, base):
        self.base = base.rstrip("/")

    def wait(self):
        return self

    def stop(self):
        pass

    def query(self, *a, **k):
        return Server.query(self, *a, **k)

    def query_at(self, *a, **k):
        return Server.query_at(self, *a, **k)

    def parse_modules(self, sources):
        return Server.parse_modules(self, sources)

    def value(self, text):
        return Server.value(self, text)


class Server:
    def __init__(self, with_tests):
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        cmd = [os.environ.get("OPA", "opa"), "run", "--server", "--addr", f"127.0.0.1:{self.port}", "--log-level", "error"]
        if not with_tests:
            cmd += ["--ignore", "tests", "--ignore", "test_*", "--ignore", "*_test.rego"]
        # golden/ is rooted at data.golden, as from the repository root: its modules read data.golden.parameters, and
        # without it no fixture passes and nothing about them is tested
        cmd += [f"golden:{ROOT / t}" if t == "golden" else str(ROOT / t) for t in TREES if (ROOT / t).exists()]
        self.log = tempfile.TemporaryFile()
        self.proc = subprocess.Popen(cmd, stdout=self.log, stderr=subprocess.STDOUT)

    def wait(self):
        deadline = time.time() + float(os.environ.get("BAD_INPUT_START_TIMEOUT", "900"))
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self.log.seek(0)
                sys.exit("OPA server exited early:\n" + self.log.read().decode(errors="replace")[-3000:])
            try:
                with urllib.request.urlopen(f"{self.base}/health", timeout=2) as r:
                    if r.status == 200:
                        return self
            except (urllib.error.URLError, ConnectionError, OSError):
                time.sleep(0.3)
        sys.exit("OPA server did not become healthy")

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def query(self, path, inp=None, has_input=True):
        """('ok', value) | ('undefined', None) | ('error', message)"""
        body = json.dumps({"input": inp} if has_input else {}).encode()
        req = urllib.request.Request(f"{self.base}/v1/data/{path}", data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
        for attempt in range(RETRIES):
            try:
                with urllib.request.urlopen(req, timeout=300) as r:
                    res = json.loads(r.read())
            except urllib.error.HTTPError as e:      # the server answered: an evaluation error, not retried
                try:
                    msg = json.loads(e.read()).get("errors", [{}])[0].get("message") or str(e)
                except Exception:  # noqa: BLE001
                    msg = str(e)
                return "error", msg.splitlines()[0][:160]
            except Exception as e:  # noqa: BLE001   a broken pipe or a reset under load says nothing about the module
                if attempt == RETRIES - 1:
                    return "error", str(e)[:160]
                time.sleep(0.5 * (attempt + 1))
                continue
            return ("ok", res["result"]) if "result" in res else ("undefined", None)

    def query_at(self, path, inp=None, has_input=True, now_ns=0):
        """query() with the clock of the policy fixed."""
        ref = "data" + "".join(f"[{json.dumps(p)}]" for p in path.split("/"))
        body = {"query": f"x = {ref} with time.now_ns as {now_ns}", **({"input": inp} if has_input else {})}
        req = urllib.request.Request(f"{self.base}/v1/query", data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                res = json.loads(r.read()).get("result")
        except urllib.error.HTTPError as e:
            return "error", e.read().decode(errors="replace").splitlines()[0][:160]
        except (urllib.error.URLError, ConnectionError, OSError, ValueError) as e:
            return "error", str(e)[:160]
        return ("ok", res[0]["x"]) if res else ("undefined", None)

    def value(self, text):
        """The value of one Rego expression, or None when it has none."""
        req = urllib.request.Request(f"{self.base}/v1/query", data=json.dumps({"query": "x = " + text}).encode(),
                                     method="POST", headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                res = json.loads(r.read()).get("result")
            return res[0]["x"] if res else None
        except (urllib.error.URLError, ConnectionError, OSError, ValueError, KeyError):
            return None

    def parse_modules(self, sources):
        """{name: AST} through the server's rego.parse_module: the parse `opa parse --format json` prints."""
        body = json.dumps({"query": input_refs.PARSE_QUERY, "input": sources}).encode()
        req = urllib.request.Request(f"{self.base}/v1/query", data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=300) as r:
            return json.loads(r.read())["result"][0]["x"]


def working_hour(now=None):
    """Noon UTC of the last Wednesday, in nanoseconds: the clock of the gates that ask for the weekday. A gate that allows on
    weekdays only (aac.aap.policy/maintenance_window without `created`) must give the same result every day; the
    day stays close to today, so a date a test computes from the real clock keeps its meaning."""
    day = int((time.time() if now is None else now) // 86400)
    return (day - (day - 6) % 7) * 86400 * 10**9 + 12 * 3600 * 10**9        # day 6 of the epoch was a Wednesday


# ---------------------------------------------------------------- verdicts
def score(r):
    for k in SCORE_KEYS:
        v = r.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return v
    return None


def passes(r):
    if not isinstance(r, dict):
        return False
    if r.get("compliant") is True:
        return True
    if partial_coverage_pass(r):
        return True
    s = score(r)
    if s is not None and s >= 100:
        return True
    if "compliant" in r or s is not None:
        return False
    v = r.get("violations")
    n = len(v) if isinstance(v, (list, dict)) else r.get("violation_count", 1)
    return n == 0 and r.get("failed_controls", 0) in (0, None)


def partial_coverage_pass(r):
    """The best verdict of a report that assesses part of its standard (2026-12-25 decision 1): `compliant` stays
    false while assessed_controls < standard_total, so the pass a damaged document must not reach is "nothing failed"."""
    a, t = r.get("assessed_controls"), r.get("standard_total")
    if not (isinstance(a, int) and isinstance(t, int) and not isinstance(a, bool) and 0 < a < t):
        return False
    if r.get("compliant") is not False:
        return False
    v = r.get("violations", r.get("open_findings"))
    n = len(v) if isinstance(v, (list, dict)) else r.get("violation_count", 1)
    return n == 0 and r.get("failed_controls") == 0


def unassessed_passes(r):
    """Controls a report counts as passed. The reference and base cases hold no usable evidence, so there it must
    be none: a total that is larger than what is found missing reads as a score for controls nobody looked at."""
    t, f, p = (r.get(k) for k in ("total_controls", "failed_controls", "passed_controls"))
    if not is_num(t):
        return 0
    return p if is_num(p) else t - f - (r.get("not_applicable_controls") or 0) if is_num(f) else 0


def findings(r):
    """(violations, failed controls) a report holds; None for a count the report does not carry."""
    if not isinstance(r, dict):
        return None, None
    v = r.get("violations")
    n = len(v) if isinstance(v, (list, dict)) else r.get("violation_count")
    f = next((r[k] for k in ("failed_controls", "failed") if k in r), None)
    num = lambda x: x if isinstance(x, (int, float)) and not isinstance(x, bool) else None  # noqa: E731
    return num(n), num(f)


def fewer(case, control):
    """Why a reference case holds fewer findings than its control, or None."""
    (cv, cf_), (bv, bf) = findings(case), findings(control)
    if cv is not None and bv is not None and cv < bv:
        return f"{cv} violations, {bv} with every fact boolean false"
    if cf_ is not None and bf is not None and cf_ < bf:
        return f"{cf_} failed controls, {bf} with every fact boolean false"
    return None


def leaves(o, path=()):
    if isinstance(o, dict):
        if not o:
            return
        for k in sorted(o):
            yield from leaves(o[k], path + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from leaves(v, path + (i,))
    else:
        yield path, o


def fmt(path):
    """Stable case id for a path; spaces and % are percent-encoded so an id is one token in the known list."""
    s = ""
    for p in path:
        s += f"[{p}]" if isinstance(p, int) else (("." if s else "") + str(p))
    return s.replace("%", "%25").replace(" ", "%20")


def field_root(fx):
    """Descend single-key object wrappers; return the path of the first object with more than one key."""
    path, cur = (), fx
    while isinstance(cur, dict) and len(cur) == 1 and isinstance(next(iter(cur.values())), dict):
        k = next(iter(cur))
        path, cur = path + (k,), cur[k]
    return path, cur


def spread(items, cap, key):
    """Up to cap items, chosen by a stable hash of each case id: adding or removing one leaf in a fixture
    changes at most one sampled case, so the known-failures list does not churn."""
    if len(items) <= cap:
        return items
    ranked = sorted(items, key=lambda it: hashlib.sha1(key(it).encode()).hexdigest())[:cap]
    return sorted(ranked, key=key)


def get(o, path):
    """The value at a path, or the sentinel get.MISSING."""
    for p in path:
        if isinstance(o, dict) and p in o:
            o = o[p]
        elif isinstance(o, list) and isinstance(p, int) and p < len(o):
            o = o[p]
        else:
            return get.MISSING
    return o


get.MISSING = object()


def is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def mutate(fx, family, path, v):
    """The fixture with one mutation applied; v is the value the fixture holds at the path."""
    if family in shapes.FAMILIES:
        return shapes.damage(fx, family, path, v)
    if family == "drop":
        return shapes.put(fx, path, None, drop=True)
    if family == "null":
        return shapes.put(fx, path, None)
    if family == "numstr":
        return shapes.put(fx, path, str(v))
    if family == "boolstr":
        return shapes.put(fx, path, "true" if v else "false")
    if family == "boolopp":
        return shapes.put(fx, path, "false" if v else "true")
    if family == "numbool":
        return shapes.put(fx, path, True)
    if family == "numnull":
        return shapes.put(fx, path, None)
    if family == "boolno":
        return shapes.put(fx, path, "no")
    raise ValueError(family)


def same(a, b):
    """Equal as JSON: 1 and true are different facts, also inside a container."""
    return a == b and type(a) is type(b) and (not isinstance(a, (dict, list)) or json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True))


def one_per_place(fx, paths):
    """The first path of each (place, value): rows of one list that hold the same value are one case."""
    seen, out = set(), []
    for p in paths:
        key = (shapes.collapse(p), json.dumps(get(fx, p)))
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def can_name(names, path):
    """Whether code that uses these names can read the fact: the last key of the path is one of them."""
    name = next((k for k in reversed(path) if isinstance(k, str)), None)
    return name is not None and names.has(name)


def case_specs(fx, src, earlier=(), cap=None, deep=True, own=None, enumerated=lambda p, v: False):
    """[(case id, family, path)] for one fixture: which mutation each fixture case applies, and where.
    `earlier` holds the fixtures already given their cases (the primary, for a secondary): a field, container or leaf
    that one of them holds with the same value is not tried again, so a second fixture costs what it adds.
    With `cap` (bridges) a stable sample of the fields and leaves instead of every place; without `deep` no
    structural cases. `own` holds the names the module's own files use when `src` is wider (the packages it imports
    as well): a boolean or number only an imported package names is dropped and nulled here, and its wrong types are
    judged at the entrypoint of that package."""
    names = as_names(src)
    specs = []
    root, obj = field_root(fx)
    old = lambda p: any(same(get(e, p), get(fx, p)) for e in earlier)  # noqa: E731
    pick = (lambda ps: spread(ps, cap, fmt)) if cap else (lambda ps: one_per_place(fx, ps))
    fields = []
    if isinstance(obj, dict):
        fields = [root + (k,) for k in sorted(obj) if names.has(k) and not META_FIELD.search(k) and not old(root + (k,))]
        if cap:
            fields = spread(fields, cap, fmt)
        for p in fields:
            specs.append((f"drop:{fmt(p)}", "drop", p))
            specs.append((f"null:{fmt(p)}", "null", p))

    named = lambda p: can_name(names, p)  # noqa: E731     else the code cannot read it: changing it is no test

    bools, nums = [], []
    for p, v in leaves(fx):
        if not named(p) or old(p):
            continue
        if isinstance(v, bool):
            bools.append(p)
        elif isinstance(v, (int, float)):
            nums.append(p)
    seen = {c for c, _, _ in specs}

    def add(family, p):
        cid = f"{family}:{fmt(p)}"
        if cid not in seen:      # a leaf that is itself a top-level field already has drop: / null:
            seen.add(cid)
            specs.append((cid, family, p))

    for p in pick(nums):
        for family in (("numstr", "numbool") if own is None or can_name(own, p) else ()) + (
                "numnull",) + (("drop",) if deep and isinstance(p[-1], str) else ()):
            add(family, p)
    for p in pick(bools):
        for family in (("boolstr", "boolopp", "boolno") if own is None or can_name(own, p) else ()) + ("null", "drop"):
            add(family, p)
    if deep:
        for family, p in shapes.structural_specs(fx, named, META_FIELD.search, fields, old, enumerated):
            add(family, p)
    return specs


def fixture_cases(fx, src):
    return [(cid, mutate(fx, family, path, get(fx, path))) for cid, family, path in case_specs(fx, src)]


# ---------------------------------------------------------------- probes
def probes(fx, path):
    """Documents that put an honestly bad value where a mutation put a badly typed one, or None when there is no
    such value to try. A boolean becomes its opposite; a number is tried at 0 and at +/- 10^9 (no threshold,
    range or equality holds for all three); an object whose every leaf is a boolean has them all flipped.
    If the report cannot tell these from the fixture, the fixture does not depend on the fact."""
    v = get(fx, path)
    if isinstance(v, bool):
        return [shapes.put(fx, path, not v)]
    if is_num(v):
        return [shapes.put(fx, path, x) for x in NUM_PROBES if x != v]
    if isinstance(v, dict) and v:
        lv = list(leaves(v))
        if lv and all(isinstance(x, bool) for _, x in lv):
            doc = fx
            for sub, x in lv:
                doc = shapes.put(doc, tuple(path) + sub, not x)
            return [doc]
    return None


def diff_paths(a, b, path=()):
    """Paths at which two reports differ. Objects are descended; anything else is compared whole."""
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for k in sorted(set(a) | set(b), key=str):
            if k not in a or k not in b:
                out.append(path + (k,))
            else:
                out += diff_paths(a[k], b[k], path + (k,))
        return out
    return [] if a == b else [path]


def probe_verdict(base, results, volatile=()):
    """What the probes of one fact show about one fixture.
      decisive  a probe fails, errors, or changes the report somewhere that is not advisory output: the fixture
                depends on the fact, so a badly typed value that passes is a hole
      unscored  every probe passes and the only output that changes sits under a key named advisor*: the module
                reads the fact and, by its own report, does not score it
      inert     every probe passes and the report is the same: on this fixture nothing reads the fact (its level
                or profile does not evaluate the control, or an alternative already satisfies the rule)
    `volatile` holds report paths that differ between two evaluations of the unchanged fixture (timestamps)."""
    verdict = "inert"
    for kind, r in results:
        if kind != "ok" or not passes(r):
            return "decisive"
        changed = [d for d in diff_paths(base, r) if not any(d[:len(v)] == v for v in volatile)]
        if not changed:
            continue
        if all(any(ADVISORY_KEY.search(str(k)) for k in d) for d in changed):
            verdict = "unscored"
        else:
            return "decisive"
    return verdict


def ref_cases(paths):
    """[(case id, document)] for the reference cases, the control first; nothing when no path was found."""
    if not paths:
        return []
    return [(CONTROL, input_refs.document(paths, False))] + [(c, input_refs.document(paths, v)) for c, v in REF_VALUES]


def parse_files(files, ev):
    """{file: AST} through the server."""
    chunks = [files[i:i + PARSE_CHUNK] for i in range(0, len(files), PARSE_CHUNK)]
    asts = {}
    with cf.ThreadPoolExecutor(WORKERS) as ex:
        for chunk, res in zip(chunks, ex.map(
                lambda ch: ev.parse_modules({str(f): f.read_text(errors="ignore") for f in ch}), chunks)):
            for f in chunk:
                asts[f] = res[str(f)]
    return asts


def scan_library(ev):
    """(scan, rule graph) of every library file."""
    files = [f for f in rego_files() if not TEST_RE.search(f.relative_to(ROOT).as_posix())]
    scan = input_refs.Scan(parse_files(files, ev)).run()
    return scan, input_refs.rule_graph(scan)


def module_refs(eps, layout, scan, graph, sections=(), gates=()):
    """({entrypoint: [leaf input paths its module's sources read]}, {entrypoint: [those its rule reaches]},
    {entrypoint: [the paths that are its evidence]}). The evidence of a framework is all its sources read: a fact no
    rule of the report reaches is a control the verdict leaves out. A section answers for its own package and what
    its rule reaches in others, and a gate for what its rule reaches: the other gates of its package have verdicts
    of their own."""
    out, reach, evidence = {}, {}, {}
    for e in eps:
        if e not in layout:
            continue
        cl = input_refs.closure(scan, layout[e][3])
        out[e] = input_refs.maximal(set().union(*(scan.paths[f] for f in cl)) if cl else set())
        *pkg, rule = e.split("/")
        reach[e] = input_refs.reachable_paths(scan, graph, (tuple(pkg), rule))
        evidence[e] = out[e] if e not in sections and e not in gates else input_refs.maximal(
            set(reach[e]) | (set() if e in gates else set().union(*(scan.paths[f] for f in layout[e][3] if f in scan.paths))))
    return out, reach, evidence


class TestInputs:
    """The inputs a module's tests hold, beyond the rules of the test packages: the JSON documents under its
    tests/fixtures/, and what each test writes inline (`with input as {...}`, `with input as object.union(base,
    {...})`), evaluated by the server. Read per test file, once."""

    def __init__(self, ev):
        self.ev, self.files, self.unresolved, self.capped, self.undefined = ev, {}, 0, 0, 0

    def load(self, test_files):
        todo = sorted({t for t in test_files if t not in self.files})
        if not todo:
            return
        asts, jobs, defs = parse_files(todo, self.ev), [], {}
        for t in todo:
            pkg = ".".join(x["value"] for x in asts[t]["package"]["path"][1:])
            rules, functions = shapes.names_of(asts[t])
            r, f = defs.setdefault(pkg, (set(), set()))
            r |= rules
            f |= functions
        for t in todo:
            pkg = ".".join(x["value"] for x in asts[t]["package"]["path"][1:])
            got, unresolved = shapes.inline_inputs(asts[t], pkg, *defs[pkg])
            self.unresolved += unresolved
            got = list({q: (n, q) for n, q in reversed(got)}.values())[::-1]      # one of each expression
            self.capped += max(0, len(got) - INLINE_CAP)
            self.files[t] = []
            jobs += [(t, pkg, n, q) for n, q in got[:INLINE_CAP]]
        with cf.ThreadPoolExecutor(WORKERS) as ex:
            for (t, pkg, n, _), v in zip(jobs, ex.map(lambda j: self.ev.value(j[3]), jobs)):
                self.undefined += v is None          # undefined, or the query failed
                if isinstance(v, dict) and v:
                    self.files[t].append(((pkg.replace(".", "/"), n), v))

    def of(self, test_files):
        return [x for t in test_files for x in self.files.get(t, ())]


def json_fixtures(directory):
    """[((directory, name), value)]: the documents under <module>/tests/fixtures/, named by their directory."""
    out = []
    for f in sorted((directory / "tests" / "fixtures").rglob("*.json")):
        name = f.parent.name if f.stem == "input" else f.stem
        try:
            v = json.loads(f.read_text())
        except ValueError:
            continue
        if isinstance(v, dict) and v:
            out.append(((f.parent.parent.relative_to(ROOT).as_posix(), name), v))
    return out


def base_cases(keys):
    cases = [("empty", {}), ("no_input", None), ("unrelated_key", {"unrelated_key_the_module_never_reads": 1})]
    if keys:
        cases += [("keys_null", {k: None for k in keys}), ("keys_str_true", {k: "true" for k in keys}),
                  ("keys_str_num", {k: "1" for k in keys})]
    return cases


# ---------------------------------------------------------------- accepted cases
def glob_re(pattern):
    """`*` is the only wildcard: case ids hold `[0]`, `?` and `.` as plain text."""
    return re.compile("^" + ".*".join(re.escape(x) for x in pattern.split("*")) + "$")


def cites_document(reason, root=ROOT):
    """A reason cites a document when it holds a URL or the path of a file in this repository."""
    if re.search(r"https?://\S+\.\S+", reason):
        return True
    for tok in reason.split():
        tok = re.split(r"[#:]", tok.strip("`'\"()[]<>,;."))[0].rstrip(".,;")
        if "/" in tok and not tok.startswith("/") and ".." not in tok and (root / tok).is_file():
            return True
    return False


def parse_accepted(text, root=ROOT):
    """([(line number, package, case, kind or None, reason)], [error]) from the accepted-cases file."""
    entries, errors, seen = [], [], {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^(\S+) (\S+?)(?: (" + "|".join(ACCEPT_KINDS) + r"))?: (.*)$", line)
        if not m:
            errors.append(f"line {n}: not `<package> <case>: <reason>`: {line[:80]}")
            continue
        pkg, case, kind, reason = m.group(1), m.group(2), m.group(3), m.group(4).strip()
        if len(reason) < MIN_REASON:
            errors.append(f"line {n}: {pkg} {case}: the reason is {len(reason)} characters; say why the behaviour "
                          f"is right, citing the rule id, procedure or contract (at least {MIN_REASON})")
        elif TRIVIAL_REASON.match(reason) or NO_REASON.search(reason):
            errors.append(f"line {n}: {pkg} {case}: `{reason[:60]}` is not a reason; say why the behaviour is right")
        if "*" in pkg:
            errors.append(f"line {n}: the package cannot be a pattern: {pkg}")
        if "*" in case:
            if len(case.replace("*", "")) < 4:
                errors.append(f"line {n}: {pkg} {case}: the pattern is too wide; name the mutation family or the fact")
            if not cites_document(reason, root):
                errors.append(f"line {n}: {pkg} {case}: a pattern accepts a family of cases, so its reason must cite "
                              "a document: a URL, or the path of a file in this repository that states the contract")
        if (pkg, case) in seen:
            errors.append(f"line {n}: {pkg} {case}: already listed on line {seen[(pkg, case)]}")
        seen[(pkg, case)] = n
        entries.append((n, pkg, case, kind, reason))
    return entries, errors


def load_accepted(path=None):
    path = ACCEPTED if path is None else path
    return parse_accepted(path.read_text()) if path.exists() else ([], [])


def kind_of(detail):
    return detail.split(":", 1)[0]


def apply_accepted(entries, failures, cases, scope, excused=None, known=(), source=None):
    """(accepted {(package, case): reason}, [error]). An accepted failure is not a failure. An entry is an error
    when its case is gone, when its case no longer fails (the list must not outlive what it describes), when it
    names an error or an undefined report (those are never correct), when its kind is pinned and differs, when
    its package is not an entrypoint, and when the case is also in the known-failures list.
      failures  {(package, case): "<kind>: <detail>"} as evaluated
      cases     {(package, case)} every case that was run
      scope     packages evaluated in this run (entries for other packages are left alone, for --only)
      excused   {(package, case): why} cases a probe showed not to be failures"""
    excused = excused or {}
    accepted, errors = {}, []
    for n, pkg, case, kind, reason in entries:
        where = f"{(source or ACCEPTED).name} line {n}: {pkg} {case}"
        if pkg not in scope:
            if scope.all or (scope.library and pkg not in scope.library):
                errors.append(f"{where}: no entrypoint has this package")
            continue
        if "*" in case:
            rx = glob_re(case)
            hits = [k for k in failures if k[0] == pkg and rx.match(k[1]) and kind_of(failures[k]) in ACCEPT_KINDS
                    and (kind is None or kind_of(failures[k]) == kind)]
            if not hits:
                errors.append(f"{where}: the pattern matches no failing case; remove the line")
        else:
            k = (pkg, case)
            hits = []
            if k not in cases:
                errors.append(f"{where}: the case no longer exists (fixture or fact changed); remove the line")
            elif k in excused:
                errors.append(f"{where}: the harness no longer counts this as a failure ({excused[k]}); remove the line")
            elif k not in failures:
                errors.append(f"{where}: the case no longer fails; remove the line")
            elif kind_of(failures[k]) not in ACCEPT_KINDS:
                errors.append(f"{where}: {failures[k].split(' (')[0][:90]} cannot be accepted; fix the module")
            elif kind is not None and kind_of(failures[k]) != kind:
                errors.append(f"{where}: accepted as {kind}, now {kind_of(failures[k])}; review it again")
            else:
                hits = [k]
        for k in hits:
            accepted.setdefault(k, reason)
    both = sorted(k for k in accepted if k in known)
    if both:
        errors.append(f"{len(both)} accepted cases are still in {KNOWN.name} (first: {both[0][0]} {both[0][1]}); a case "
                      "is to fix or accepted, not both: run --write-known")
    return accepted, errors


def unscored_facts(unscored):
    """{package: {fact}}: the places (list indexes collapsed) of the unscored cases."""
    out = collections.defaultdict(set)
    for p, c in unscored:
        out[p].add(re.sub(r"\[\d+\]", "[]", c.split(":", 1)[-1].split("@")[0]))
    return out


def read_ceilings(path=None):
    """{package: facts} from UNSCORED_CEILING."""
    path = UNSCORED_CEILING if path is None else path
    rows = [x.split() for x in path.read_text().splitlines() if x.strip() and not x.startswith("#")] if path.exists() else []
    return {p: int(n) for p, n in rows}


def check_ceilings(ceilings, facts, scope):
    """[error]: a package with more unscored facts than its ceiling (a new fact no rule scores, or a rule that stopped
    scoring one), one with fewer (the ceiling goes down in the same change), and a package that is no entrypoint."""
    errors = []
    for p in sorted(set(ceilings) | set(facts)):
        if p not in scope:
            if scope.all or (scope.library and p not in scope.library):
                errors.append(f"{p}: no entrypoint has this package; remove the line")
            continue
        n, top = len(facts.get(p, ())), ceilings.get(p, 0)
        if n > top:
            errors.append(f"{p}: {n} facts that no verdict depends on, ceiling {top}: score the new fact, take it out of the "
                          f"fixture, or accept it with a reason ({', '.join(sorted(facts[p])[:4])}{' ...' if n > 4 else ''})")
        elif n < top:
            errors.append(f"{p}: {n} facts that no verdict depends on, ceiling {top}: lower it (--lower-ceilings)")
    return errors


def lower_ceilings(ceilings, facts, scope, path=None, up=False):
    """Rewrite the file with each evaluated package at its count where that is lower. With `up` (--raise-ceilings) at
    its count whatever the line says."""
    path = UNSCORED_CEILING if path is None else path
    out = {p: n for p, n in ceilings.items() if p not in scope}
    for p in scope:
        n = len(facts.get(p, ()))
        out[p] = n if up else min(n, ceilings.get(p, 0))
    path.write_text(CEILING_HEADER + "".join(f"{p} {n}\n" for p, n in sorted(out.items()) if n))


class Scope(set):
    """The packages of a run; .all is False under --only and --shard, when entries for other packages cannot be
    judged. .library, set by a shard, holds every package of the whole run: an entry for none of them is stale."""
    all = True
    library = frozenset()


# ---------------------------------------------------------------- main
def package_of(e):
    return e.rsplit("/", 1)[0].replace("/", ".")


def pkg_of(e):
    """The name an entrypoint has in case ids and lists: its package, and for a decision rule `<package>/<rule>` (a
    package may hold several gates, aac.aap.policy does)."""
    pkg, rule = package_of(e), e.rsplit("/", 1)[1]
    return pkg if rule in VERDICT_RULES else f"{pkg}/{rule}"


def gate_key(v):
    return next((k for k in GATE_KEYS if isinstance(v.get(k), bool)), None) if isinstance(v, dict) else None


def as_verdict(e, kind, r):
    """A `compliant`-only section is read as {"compliant": <value>}: a boolean true passes, anything else not.
    A decision is read the same way: the boolean itself, the boolean an object holds under one of GATE_KEYS (the
    rest of the object is kept), or "open" for an empty deny set. An undefined boolean gate is a refusal."""
    rule = e.rsplit("/", 1)[1]
    if rule not in VERDICT_RULES:
        if kind == "undefined" and (GATE_RULE.match(rule) or GATE_COMPLIANT.match(rule)) and rule != "decision":
            return "ok", {"compliant": None, "verdict_type": "undefined"}
        if kind != "ok":
            return kind, r
        if rule in GATE_SETS:
            return kind, {"compliant": len(r) == 0 if isinstance(r, list) else None, "violations": r}
        if isinstance(r, dict):
            k = gate_key(r)
            return kind, {**{x: y for x, y in r.items() if x not in SCORE_KEYS}, "compliant": r[k] if k else None}
        return kind, {"compliant": r if isinstance(r, bool) else None}
    if kind == "ok" and e.endswith("/compliant"):
        return kind, {"compliant": r} if isinstance(r, bool) else {"compliant": None, "verdict_type": type(r).__name__}
    return kind, r


def in_shard(e, shard):
    """An entrypoint goes to a shard by a hash of its package: adding a module moves no other one. SHARD_SALT is
    picked so that the slow modules (NIST SP 800-53, CIS Linux) are spread over the CI_SHARDS parts."""
    if not shard:
        return True
    i, n = shard
    return int(hashlib.sha1((SHARD_SALT + pkg_of(e)).encode()).hexdigest(), 16) % n == i - 1


def run(args):
    # one server with the tests loaded: fixtures are test-package rules, and test packages never share a
    # name with a library package, so the entrypoints evaluate as they do under `opa test`
    ev = External(args.server) if args.server else Server(True)

    clocked, noon = set(), working_hour()          # the gates that ask for the weekday or hour, and the time they get

    def ask(e, inp):
        known = inp is not NO_INPUT
        return ev.query_at(e, inp, known, noon) if e in clocked else ev.query(e, inp, has_input=known)

    def raw(jobs):
        with cf.ThreadPoolExecutor(WORKERS) as ex:
            return list(ex.map(lambda j: ask(*j), jobs))

    def evaluate(jobs):
        return [as_verdict(j[0], *a) for j, a in zip(jobs, raw(jobs))]

    try:
        ev.wait()
        t0 = time.time()
        # 1. the entrypoints: framework, section and gate (the last from the parse of the library)
        scan, graph = scan_library(ev)
        frameworks = nodata.entrypoints()
        pf = package_files()
        sections = [] if args.no_sections else section_entrypoints({package_of(e) for e in frameworks}, pf[1])
        gates = []
        if not args.no_sections:
            rules = collections.defaultdict(set)
            for f, a in scan.asts.items():
                rules[".".join(scan.pkg[f])] |= shapes.names_of(a)[0]
            covered = {package_of(e): e.rsplit("/", 1)[1] for e in frameworks + sections}
            gates = gate_entrypoints(scan, graph, covered, rules, raw)
        clocked |= {e for e in gates if input_refs.reads_weekday(scan, graph, (tuple(e.split("/")[:-1]), e.rsplit("/", 1)[1]))}
        every = sorted(frameworks + sections + gates)
        relay = bridges(frameworks + sections, scan, pf[0])
        shard = getattr(args, "shard", None)
        eps = [e for e in every if (not args.only or {pkg_of(e), package_of(e)} & set(args.only)) and in_shard(e, shard)]
        if args.only:                              # a bridge brings the entrypoint it relays, where it is damaged in depth
            eps = sorted(set(eps) | {relay[e] for e in eps if e in relay})
        own = set(sections + gates)
        layout = module_layout(every, own, pf)
        library_gates = len(gates)
        sections, gates = set(sections) & set(eps), set(gates) & set(eps)
        # what a bridge relays is damaged in depth once, at its target, when the target holds the same fixtures
        wanted = sorted(set(eps) | {relay[e] for e in eps if e in relay})
        t_scan = time.time()
        # 2. candidate fixture values (tests loaded): rules, JSON documents, and inline inputs where those give none
        tests = TestInputs(ev)
        cands = {e: candidate_rules(layout[e][2]) for e in wanted if e in layout}
        allc = sorted({c for v in cands.values() for c in v})
        with cf.ThreadPoolExecutor(WORKERS) as ex:
            vals = dict(zip(allc, ex.map(lambda c: ev.query(f"{c[0]}/{c[1]}", has_input=False), allc)))
        objects = {e: [(c, vals[c][1]) for c in cl if vals[c][0] == "ok" and isinstance(vals[c][1], dict) and vals[c][1]
                       and len(json.dumps(vals[c][1])) < 2_000_000] + json_fixtures(layout[e][0]) for e, cl in cands.items()}
        passing = collections.defaultdict(list)

        def try_all(todo):
            trials = [(e, c, v) for e, c, v in todo]
            for (e, c, v), (kind, r) in zip(trials, evaluate([(t[0], t[2]) for t in trials])):
                if kind == "ok" and passes(r):
                    passing[e].append((c, v, sum(1 for _ in leaves(v)), score(r), r))

        def gate_like(e):        # enforcement/: gates that also expose a compliance_report
            return not GATE_COMPLIANT.match(e.rsplit("/", 1)[1]) and (
                e in gates or "enforcement" in layout[e][0].relative_to(ROOT).parts)

        try_all((e, c, v) for e in wanted for c, v in objects.get(e, ()))
        bare = [e for e in wanted if e in layout and (e in gates or not passing.get(e))]
        tests.load(t for e in bare for t in layout[e][2])
        inline = {e: tests.of(layout[e][2]) for e in bare}
        try_all((e, c, v) for e in bare for c, v in inline[e])
        for e in bare:
            objects[e] = objects.get(e, []) + inline[e]
        # an allowed update is not the only request of its kind: the same request as a delete or a replace
        try_all((e, c, v) for e in wanted if e in layout and gate_like(e)
                for c, v in shapes.request_variants([(t[0], t[1]) for t in passing.get(e, ())], [v for _, v in objects[e]]))

        fixtures = {e: select_fixtures(p, GATE_FIXTURE_CAP if gate_like(e) else SECTION_FIXTURE_CAP if e in own
                                       else FIXTURE_CAP, gate_like(e)) for e, p in passing.items() if p}
        t_fix = time.time()
        refs, reach, evidence = module_refs(eps, layout, scan, graph, sections, gates)
        # 3. the cases. A job is (entrypoint, case id, input or None, fixture score, fixture label, family, path)
        jobs, unread, relayed = [], 0, 0
        groups = []                # facts no source reads, per fixture: checked together below
        source = {}                # package closure -> its text: a package that sums up sections names none of their facts

        def closure_names(e):
            files = frozenset(input_refs.closure(scan, layout[e][3]))
            if files not in source:
                source[files] = Names("\n".join(f.read_text(errors="ignore") for f in sorted(files)))
            return source[files]

        code, readers, own_names = input_refs.CodeValues(scan, graph), {}, {}

        def beside(e, path, seen={}):  # noqa: B006      the literals the code holds beside a fact, by place
            key = (e, shapes.collapse(path))
            if key not in seen:
                if e not in readers:
                    readers[e] = code.readers((tuple(e.split("/")[:-1]), e.rsplit("/", 1)[1]))
                seen[key] = code.beside(readers[e], key[1])
            return seen[key]

        def together(e, key):
            beside(e, ())                # fills readers[e]
            return code.together(readers[e], key)

        for e in eps:
            text = layout[e][1] if e in layout else ""
            for cid, inp in base_cases(input_keys(text)):
                jobs.append((e, cid, NO_INPUT if cid == "no_input" else inp, None, None, None, None))
            for cid, inp in ref_cases(refs.get(e)):
                jobs.append((e, cid, inp, None, None, None, None))
            done, mine = [], fixtures.get(e, [])
            target = {json.dumps(t[2], sort_keys=True) for t in fixtures.get(relay.get(e), [])}
            is_bridge = bool(mine) and all(json.dumps(t[2], sort_keys=True) in target for t in mine)
            relayed += is_bridge
            own_names[e] = Names(text)
            names = None if not mine else own_names[e] if is_bridge else closure_names(e)
            for label, _, fx, _, base, rep in mine:
                specs = case_specs(fx, names, done, *((BRIDGE_CAP, False) if is_bridge else ()), own=own_names[e],
                                   enumerated=lambda p, v, e=e: v.lower() in shapes.RATINGS or v in beside(e, p))
                done.append(fx)
                out_of_reach = [x for x in specs if not source_reads(evidence.get(e), x[2])]
                if out_of_reach:
                    groups.append((e, fx, rep, {x[2] for x in out_of_reach}, len(jobs), len(jobs) + len(specs)))
                for cid, family, path in specs:
                    jobs.append((e, cid + (f"@{label}" if label else ""), None, base, label, family, path))
        by_label = {e: {t[0]: t for t in fx} for e, fx in fixtures.items() if e in set(eps)}
        # what differs between two evaluations of the unchanged fixture is not output of a fact (timestamps)
        again = [(e, label) for e, fxs in by_label.items() for label in fxs]
        volatile = {k: [tuple(d) for d in diff_paths(by_label[k[0]][k[1]][5], r)] if kind == "ok" else [()]
                    for k, (kind, r) in zip(again, evaluate([(e, by_label[e][l][2]) for e, l in again]))}
        # 4. facts outside every input path the sources read. All of a fixture's are dropped at once, and nulled at
        #    once: when neither changes the report nothing reads them and their cases are not run one by one.
        docs = [(g[0], d) for g in groups for d in (all_damaged(g[1], g[3], True), all_damaged(g[1], g[3], False))]
        res = evaluate(docs)
        skip = set()
        for i, (e, fx, rep, paths, a, b) in enumerate(groups):
            vol = volatile[(e, jobs[a][4])]
            if all(k == "ok" and not changed(rep, r, vol) for k, r in res[2 * i:2 * i + 2]):
                skip |= {n for n in range(a, b) if jobs[n][6] in paths}
        unread = len(skip)
        jobs = [j for n, j in enumerate(jobs) if n not in skip]
        t_specs = time.time()

        spent = []                 # (entrypoint, seconds) per case; list.append is safe from the worker threads
        # 5. evaluate. A fixture case keeps only what is judged: its report when it passes is compared in place.
        def judge(j):
            t = time.time()
            try:
                return judged(j)
            finally:
                spent.append((j[0], time.time() - t))

        def judged(j):
            e, cid, inp, base, label, family, path = j
            if family is None:
                return as_verdict(e, *ask(e, inp)) + (None,)
            fx = by_label[e][label]
            kind, r = as_verdict(e, *ask(e, mutate(fx[2], family, path, get(fx[2], path))))
            if kind != "ok":
                return kind, r, None
            return kind, {k: r[k] for k in ("compliant", *SCORE_KEYS) if k in r} if isinstance(r, dict) else r, \
                (passes(r),)

        with cf.ThreadPoolExecutor(WORKERS) as ex:
            out = list(ex.map(judge, jobs))
        t_cases = time.time()
        # 6. verdicts
        control = {j[0]: (kind, r) for j, (kind, r, _) in zip(jobs, out) if j[1] == CONTROL}
        failures, spec = verdicts(jobs, out, control)
        # 7. a fixture case that passes: does this fixture depend on the fact at all?
        seen_in_tests, refused = {}, refusals(jobs, out)

        def decide(spec, failures):
            undecided = {e for e, *_ in spec.values()} - set(seen_in_tests)
            tests.load(t for e in undecided for t in layout[e][2])
            for e in undecided:
                seen_in_tests[e] = shapes.Contrasts([v for _, v in objects[e]] + [v for _, v in tests.of(layout[e][2])])
            return excuse(spec, failures, fixtures, passing, evaluate, evidence, reach, seen_in_tests, volatile, refused, own_names, beside, {e for e in eps if e in layout and gate_like(e)}, together)

        excused = decide(spec, failures)
        # 8. where it does not, on the row that was damaged: the other rows of the same list are tried
        more, rows = [], {}
        have = {(j[0], j[1]) for j in jobs}
        for k, (e, label, family, path) in sorted(spec.items()):
            if any(isinstance(x, int) for x in path) and (excused.get(k, "").startswith(("scoped", "unread", "undecided"))
                                                          or "(inert" in failures.get(k, "")):
                fx = by_label[e][label]
                for q in shapes.other_rows(fx[2], path):
                    cid = f"{family}:{fmt(q)}" + (f"@{label}" if label else "")
                    if (e, cid) not in have and applies(family, get(fx[2], q)):
                        have.add((e, cid))
                        more.append((e, cid, None, fx[4], label, family, q))
                        rows[(pkg_of(e), cid)] = k
        with cf.ThreadPoolExecutor(WORKERS) as ex:
            out = list(ex.map(judge, more))
        f2, s2 = verdicts(more, out, control)
        for k, first in rows.items():
            if k not in f2 and first not in excused:
                excused[first] = f"scoped: nothing reads the fact on this row; another row of the list is refused ({k[1]})"
        x2 = decide(s2, f2)
        # a row that shows no more than the first one did is not a second failure
        x2.update({k: "undecided: the same as the first row" for k in f2 if "(inert" in f2[k] or UNREACHED in f2[k]})
        failures.update(f2)
        excused.update(x2)
        jobs += more
    finally:
        ev.stop()
    for k in excused:
        del failures[k]
    unscored = {k: failures.pop(k) for k in [k for k, v in failures.items() if is_unscored(v)]}
    cases = {(pkg_of(j[0]), j[1]) for j in jobs if j[1] != CONTROL}
    families = collections.Counter(j[5] or "base and reference" for j in jobs if j[1] != CONTROL)
    seconds = collections.Counter()
    for e, t in spent:
        seconds[e] += t
    stats = {"entrypoint_seconds": {e: round(t, 1) for e, t in seconds.most_common()}, "entrypoints": len(eps), "sections": len(sections), "gates": len(gates), "bridges": relayed,
             "library_entrypoints": len(every), "library_gates": library_gates,
             "with_fixture": sum(1 for e in eps if fixtures.get(e)), "cases": len(cases), "package_cases": dict(collections.Counter(p for p, _ in cases)), "families": dict(families),
             "fixtures": sum(len(fixtures.get(e, ())) for e in eps), "unread_skipped": unread,
             "inline_unresolved": tests.unresolved, "inline_capped": tests.capped, "inline_undefined": tests.undefined,
             "with_refs": sum(1 for e in eps if refs.get(e)), "leaves": sum(len(v) for v in refs.values()),
             "seconds": round(time.time() - t0, 1), "scan_seconds": round(t_scan - t0, 1),
             "fixture_seconds": round(t_fix - t_scan, 1), "build_seconds": round(t_specs - t_fix, 1),
             "case_seconds": round(t_cases - t_specs, 1), "probe_seconds": round(time.time() - t_cases, 1)}
    return Run(eps, {e: fixtures[e] for e in eps if fixtures.get(e)}, failures, stats, refs, cases, excused,
               {pkg_of(e) for e in sections | gates}, {pkg_of(e) for e in every}, unscored)


def is_unscored(detail):
    """A passing case that is no hole: an honestly bad value of the same fact passes as well."""
    return "(inert" in detail or "(changes" in detail or UNREACHED in detail


def verdicts(jobs, out, control):
    """({(package, case): "<kind>: <detail>"}, {(package, case): (entrypoint, label, family, path)}) for evaluated
    jobs; the second holds the fixture cases that pass and still have to be shown to matter (excuse)."""
    failures, spec = {}, {}
    for (e, cid, _, base, label, family, path), (kind, r, deep) in zip(jobs, out):
        pkg = pkg_of(e)
        if cid == CONTROL:
            continue
        if kind == "error":
            failures[(pkg, cid)] = f"error: {r}"
        elif kind == "undefined":
            failures[(pkg, cid)] = f"undefined: {e.rsplit('/', 1)[1]} is undefined"
        elif deep[0] if deep else passes(r):
            failures[(pkg, cid)] = f"pass: compliant={json.dumps(r.get('compliant'))} score={json.dumps(score(r))}"
            if cid.startswith("refs_") and control.get(e, ("", None))[0] == "ok" and passes(control[e][1]):
                failures[(pkg, cid)] += " (every fact boolean false passes too)"
            elif family is not None:
                spec[(pkg, cid)] = (e, label, family, path)
        elif cid in NO_EVIDENCE and unassessed_passes(r) > 0:
            failures[(pkg, cid)] = (f"unassessed-pass: {unassessed_passes(r)} of {r['total_controls']} controls "
                                    "counted as passed without usable evidence")
        elif base is not None and score(r) is not None and score(r) > base:
            failures[(pkg, cid)] = f"score-rise: {score(r)} > fixture {base}"
        elif cid.startswith("refs_") and control.get(e, ("", None))[0] == "ok" and fewer(r, control[e][1]):
            failures[(pkg, cid)] = f"fewer-findings: {fewer(r, control[e][1])}"
    return failures, spec


def all_damaged(fx, paths, drop):
    """The fixture with every one of these nodes removed (a row of a list: nulled) or nulled; a node under another
    one of them goes with it."""
    paths = set(paths)
    for p in sorted(p for p in paths if not any(p[:i] in paths for i in range(1, len(p)))):
        fx = shapes.put(fx, p, None, drop=drop and isinstance(p[-1], str))
    return fx


def changed(a, b, volatile=()):
    return [d for d in diff_paths(a, b) if not any(d[:len(v)] == tuple(v) for v in volatile)]


NO_INPUT = object()
SHARD_SALT = "s3611:"
Run = collections.namedtuple("Run", "eps fixtures failures stats refs cases excused section_pkgs all_pkgs "
                             "unscored", defaults=(frozenset(), {}))


# Still a failure, with the cause named: a rule of the module reads the fact, and the entrypoint does not depend
# on that rule (input_refs.rule_graph). Either a control the verdict leaves out, or dead helper code to remove.
UNREACHED = " (unreached: a rule of the module reads the fact, but the entrypoint depends on no rule that does)"


def source_reads(refs, path):
    """True when the parsed sources of the module read `path`, a part of it, or something under it. `refs` is
    the module's leaf input paths (input_refs); a list index in `path` and an iterated element in a reference
    (ANY) match anything. No references at all (nothing could be parsed out) counts as read: absence of evidence
    is not evidence here."""
    if not refs:
        return True
    for r in refs:
        if all(a == b or b == input_refs.ANY or isinstance(a, int) for a, b in zip(path, r)):
            return True
    return False


def probe_docs(fx, path, contrasts=None, refs=None):
    """[(name, document, value)]: the fixture with an honestly bad value at `path`. A boolean and a number have the
    values of probes(); a container and a text those of shapes.probe_values, which include the values other test
    inputs of the module hold there and rows built from what the module's sources read."""
    v = get(fx, path)
    if v is get.MISSING:
        return []
    if isinstance(v, bool) or is_num(v):
        return [("flipped" if isinstance(v, bool) else "out of range", d, get(d, path)) for d in probes(fx, path)]
    rows = shapes.rows_read(refs, path, input_refs.ANY, input_refs.document) if isinstance(v, list) else ()
    return [(n, shapes.put(fx, path, x), x) for n, x in shapes.probe_values(v, contrasts.get(path, v) if contrasts else (), rows)]


def probe_result(base, kind, r, volatile, scalar):
    """What one probe shows: "fails" (refused, undefined or an error), "changes" (passes, other output), "unscored"
    (passes, only advisory output changes) or "inert". On a container or text, output that only repeats the text the
    probe put in (a host name copied into the report) is not a change."""
    if kind != "ok" or not passes(r):
        return "fails"
    diff = changed(base, r, volatile)
    if not scalar:
        diff = [d for d in diff if not shapes.carries_mark(v if (v := get(r, d)) is not get.MISSING else None)]
    if not diff:
        return "inert"
    return "unscored" if all(any(ADVISORY_KEY.search(str(k)) for k in d) for d in diff) else "changes"


RANK = ("inert", "unscored", "changes", "fails")
PROBE_BATCH = 4000           # reports held in memory at once while probing
OTHER_FIXTURES = 60          # further all-pass fixtures a mutation is tried on when the chosen one does not depend on the fact


def applies(family, v):
    """Whether a mutation family can be tried on the value another fixture holds at the same path."""
    if v is get.MISSING:
        return False
    if family.startswith("bool"):
        return isinstance(v, bool)
    if family.startswith("num"):
        return is_num(v)
    if family in shapes.ROW_FAMILIES:
        return v == []
    if family in ("object", "bare"):
        return isinstance(v, list) and bool(v) and (family == "object" or len(v) == 1)
    if family == "list":
        return isinstance(v, dict)
    if family == "blank":
        return isinstance(v, str) and v != ""
    return True


PARTS = 12         # facts beside (or inside) a damaged one that are tried with it


def honest_bad(v, literals=()):
    """A few honestly bad values for one boolean, number or text."""
    if isinstance(v, bool):
        return [not v]
    if is_num(v):
        return [x for x in (-10**9, 10**9) if x != v] + [x for _, x in shapes.code_values(v, literals, 2)]
    if isinstance(v, str):
        return [x for x in (shapes.MARK, "") if x != v] + [x for _, x in shapes.code_values(v, literals, 2)]
    return []


def refused_flags(evaluate, docs):
    """[whether (entrypoint, document) is refused], in batches."""
    out = []
    for a in range(0, len(docs), PROBE_BATCH):
        out += [kind == "ok" and not passes(r) for kind, r in evaluate(docs[a:a + PROBE_BATCH])]
    return out


def holder(path):
    """The path of the object a fact sits in; of the object that holds the list, for a row."""
    while path and isinstance(path[-1], int):
        path = path[:-1]
    return path[:-1]


def hides(left, spec, by_label, evaluate, beside, together=None):
    """{case: why} for the cases of `left` in which the damaged fact decides nothing itself and still lets bad evidence
    through, in one of two ways:
      it selects   a fact beside it (in the same object; for a row, in the object that holds the list) is refused when honestly bad, and no longer is once this one
                   is damaged: a user whose `has_password` is null drops out of the password-age check
      it counts    the list is refused when empty and passes when its only row is the damaged one: [null] counts as
                   one access point
    At most PARTS facts beside each damaged one are tried, those first that stand in one rule with it (`together`)."""
    found, near = {}, {}
    docs, rows = [], []
    for k in (k for k in left if isinstance(spec[k][3][-1], int)):
        e, label, family, path = spec[k]
        fx = by_label[e][label][2]
        bad_row = get(mutate(fx, family, path, get(fx, path)), path)
        if bad_row is get.MISSING:                   # a dropped row leaves no row to count: [bad] would be []
            continue
        rows.append(k)
        docs += [(e, shapes.put(fx, path[:-1], [])), (e, shapes.put(fx, path[:-1], [bad_row]))]
    res = refused_flags(evaluate, docs)
    found.update({k: "an unreadable row counts as a row: the empty list is refused, the list of this row alone is not"
                  for k, empty, alone in zip(rows, res[::2], res[1::2]) if empty and not alone})
    for k in left:
        e, label, _, path = spec[k]
        key = next(x for x in reversed(path) if isinstance(x, str))
        parent = (e, label, holder(path), key)
        if k not in found and parent not in near:
            fx = by_label[e][label][2]
            parts = [(parent[2] + q, w) for q, w in leaves(get(fx, parent[2]))]
            parts = [(q, w) for q, w in parts if not META_FIELD.search(str(q[-1]))]
            names = together(e, key) if together else ()
            first = spread([t for t in parts if t[0][-1] in names], PARTS, lambda t: fmt(t[0]))
            rest = spread([t for t in parts if t[0][-1] not in names], PARTS - len(first), lambda t: fmt(t[0])) if len(first) < PARTS else []
            near[parent] = [(q, x) for q, w in first + rest for x in honest_bad(w, beside(e, q))]
    flat = [(parent, q, x) for parent, ps in near.items() for q, x in ps]
    alone = {}                                       # one evaluation of each bad sibling, whoever asks
    for p, q, x in flat:
        alone.setdefault((p[0], p[1], q, json.dumps(x)), (p[0], shapes.put(by_label[p[0]][p[1]][2], q, x)))
    flags = dict(zip(alone, refused_flags(evaluate, list(alone.values()))))
    refused = collections.defaultdict(list)
    for parent, q, x in flat:
        if flags[(parent[0], parent[1], q, json.dumps(x))]:
            refused[parent].append((q, x))
    pairs = []
    for k in left:
        e, label, family, path = spec[k]
        if k not in found:
            key = next(x for x in reversed(path) if isinstance(x, str))
            for q, x in refused.get((e, label, holder(path), key), ()):
                if q[:len(path)] != path:
                    fx = shapes.put(by_label[e][label][2], q, x)
                    pairs.append((k, q, x, (e, mutate(fx, family, path, get(fx, path)))))
    for (k, q, x, _), no in zip(pairs, refused_flags(evaluate, [d for *_, d in pairs])):
        if not no:
            found.setdefault(k, f"hides another fact: {fmt(q)} = {json.dumps(x)[:40]} is refused, and passes once this one is damaged")
    return found


def refusals(jobs, out):
    """{(entrypoint, label, path): (family, inner path)}: for every container and row of a fixture, one fact inside it
    whose removal is refused. Only removal counts: a wrong type can be refused in a fact that is not scored."""
    got = {}
    for (e, _, _, _, label, family, path), (kind, _, deep) in zip(jobs, out):
        if family == "drop" and kind == "ok" and not deep[0]:
            for i in range(1, len(path)):
                got.setdefault((e, label, path[:i]), (family, path))
    return got


def below_fields(fx, path):
    """A container or a text that is not itself a top-level field of the fixture."""
    v = get(fx, path)
    return not isinstance(v, bool) and not is_num(v) and len(path) > len(field_root(fx)[0]) + 1


def excuse(spec, failures, fixtures, passing, evaluate, refs=None, reach=None, contrasts=None, volatile=None,
           refused=None, own_names=None, beside=None, gates=frozenset(), together=None):
    """{(package, case): why} for the passing fixture cases that are not passes on bad evidence.

    Bad evidence that still passes is a hole only if the fixture depends on the fact. Each such case gets probes
    (probe_docs): the same fact at honestly bad values. A probe the module refuses settles it; then, by the strongest
    result:
      fails     the fixture depends on the fact: the case stays a failure, and its detail names the probe. One
                exception, for the reshapes (object, bare, list): when the same probe is refused in the wrong
                container as well, the module still reads what is in it and the case is `readable`, not a pass on
                evidence nobody saw
      changes   no probe is refused but the report changes: unscored facts, not a failure (is_unscored)
      unscored  excused: the module's own report shows the fact feeds advisory output only
      inert     the fact decides nothing on this fixture. The same mutation is then tried on every other
                all-pass fixture of the entrypoint that holds the fact; where one of them refuses the mutated
                document, the case is excused as scoped: the module reads the fact strictly where its level,
                profile or rule calls for it. If no fixture does, a case of the primary fixture is
                an unscored fact: not a failure, but counted under the ceiling of its package. Below the top-level fields that holds for a
                boolean or a number, whose honestly bad values are known. For a container or a text down there the
                probes are the best guesses there are, and its booleans and numbers have cases of their own: it is
                `undecided`; counted, and listed by --json and --verbose. On a secondary fixture the same finding is
                `unread`: a secondary is extra coverage, often written for another purpose (a
                not-applicable input, another module's green input that this entrypoint also passes), and only what
                it positively shows counts.
    A container or a row whose probes show nothing also counts as `fails` when removing something inside it is
    refused on the same fixture: the module does look at its content (`refused`, see refusals).
    Before a case of a primary fixture (or of any fixture of a gate) is called unscored or undecided, three more
    things are tried: the literals the code holds beside the fact (`beside`), the facts beside it, and the list of
    this row alone (hides).
    `evaluate` takes [(entrypoint, input)] and returns [(kind, report)]; `contrasts` is {entrypoint: Contrasts}."""
    by_label = {e: {t[0]: t for t in fx} for e, fx in fixtures.items()}
    keys = sorted({(e, label, path) for e, label, _, path in spec.values()}, key=lambda t: (t[0], t[1], fmt(t[2])))
    if volatile is None:
        again = sorted({(e, label) for e, label, _ in keys})
        volatile = {k: [tuple(d) for d in diff_paths(by_label[k[0]][k[1]][5], r)] if kind == "ok" else [()]
                    for k, (kind, r) in zip(again, evaluate([(e, by_label[e][l][2]) for e, l in again]))}
    best = {}
    for a in range(0, len(keys), PROBE_BATCH):
        todo = {}
        for key in keys[a:a + PROBE_BATCH]:
            e, label, path = key
            best[key] = ("inert", None, None)
            todo[key] = probe_docs(by_label[e][label][2], path, (contrasts or {}).get(e), (refs or {}).get(e))
        n = 0
        while todo:                                  # one probe each per round; a settled fact leaves
            live = [k for k, ps in todo.items() if n < len(ps)]
            res = evaluate([(k[0], todo[k][n][1]) for k in live])
            settled = set()
            for k, (kind, r) in zip(live, res):
                fx = by_label[k[0]][k[1]]
                v = get(fx[2], k[2])
                scalar = isinstance(v, bool) or is_num(v)
                got = probe_result(fx[5], kind, r, volatile[(k[0], k[1])], scalar)
                if RANK.index(got) > RANK.index(best[k][0]):
                    best[k] = (got, todo[k][n][0], todo[k][n][2])
                if got == "fails" or (scalar and got == "changes"):
                    settled.add(k)
            todo = {k: todo[k] for k in live if k not in settled}
            n += 1
    for key, (v, _, _) in best.items():
        if v != "fails" and key in (refused or {}):
            e, label, path = key
            family, inner = refused[key]
            fx = by_label[e][label][2]
            best[key] = ("fails", f"{family}:{fmt(inner)}", get(mutate(fx, family, inner, get(fx, inner)), path))
    excused, inert, reread, advisory = {}, [], [], []
    for k, (e, label, family, path) in sorted(spec.items()):
        v, name, value = best[(e, label, path)]
        if v == "unscored":
            advisory.append(k)                           # excused below, unless it selects a scored fact
        elif v == "inert":
            inert.append(k)
        elif v == "changes":
            failures[k] += f" (changes: an honestly bad value is not refused but changes the report: {name})"
        else:
            failures[k] += f" (depends: refused when the fact is honestly bad: {name})"
            if family in shapes.RESHAPES and value and get(by_label[e][label][2], path):
                reread.append(k)
    docs = []
    for k in reread:
        e, label, family, path = spec[k]
        fx = by_label[e][label][2]
        v = get(fx, path)
        values = [x for _, _, x in probe_docs(fx, path, (contrasts or {}).get(e), (refs or {}).get(e)) if x]
        for q, w in spread([(q, w) for q, w in leaves(v)], PARTS, lambda t: fmt(t[0])):     # and each part on its own
            values += [shapes.put(v, q, x) for x in honest_bad(w, beside(e, path + q) if beside else ())] if q else []
        for value in values:
            for right, wrong in shapes.same_shape(family, v, value):
                docs.append((k, (e, shapes.put(fx, path, right)), (e, shapes.put(fx, path, wrong))))
    # only what is refused in the right container says something about the wrong one
    docs = [d for d, no in zip(docs, refused_flags(evaluate, [d[1] for d in docs])) if no]
    seen = collections.defaultdict(list)
    for (k, *_), no in zip(docs, refused_flags(evaluate, [d[2] for d in docs])):
        seen[k].append(no)
    for k, wrong in seen.items():
        if all(wrong):
            excused[k] = "readable: the wrong container is read all the same: every honestly bad value tried inside it is refused"
    inert_or_changed = {k for k in spec if best[spec[k][0], spec[k][1], spec[k][3]][0] in ("inert", "changes", "unscored")}
    settled_late = set()
    # inert here: is the fact read, and the mutation refused, on another all-pass fixture?
    others = {}
    for k in inert:
        e, label, family, path = spec[k]
        here = json.dumps(by_label[e][label][2], sort_keys=True)
        others[k] = [(c, fx) for c, fx, *_ in good_fixtures(passing[e])
                     if applies(family, get(fx, path)) and json.dumps(fx, sort_keys=True) != here][:OTHER_FIXTURES]
    n = 0
    while True:
        live = [k for k in inert if k not in excused and n < len(others[k])]
        if not live:
            break
        for a in range(0, len(live), PROBE_BATCH):
            batch = live[a:a + PROBE_BATCH]
            docs = []
            for k in batch:
                e, label, family, path = spec[k]
                fx = others[k][n][1]
                docs.append((e, mutate(fx, family, path, get(fx, path))))
            for k, (kind, r) in zip(batch, evaluate(docs)):
                if kind == "ok" and not passes(r):
                    c = others[k][n][0]
                    excused[k] = (f"scoped: nothing reads the fact on this fixture; data.{c[0].replace('/', '.')}.{c[1]} "
                                  "depends on it and fails this mutation")
        n += 1
    # a last look at what would be called unscored or undecided: the values the code itself holds beside the fact (the
    # status it refuses, the port it looks for), and a damaged fact's container when one inside it is refused
    if beside is not None:
        todo = {}
        for k, (e, label, _, path) in spec.items():
            key = (e, label, path)
            if k not in excused and best[key][0] in ("inert", "changes", "unscored") and (not label or e in gates) and key not in todo:
                fx = by_label[e][label][2]
                todo[key] = [(n, shapes.put(fx, path, x)) for n, x in shapes.code_values(get(fx, path), beside(e, path))]
        flat = [(key, n, d) for key, ds in todo.items() for n, d in ds]
        for a in range(0, len(flat), PROBE_BATCH):
            part = flat[a:a + PROBE_BATCH]
            for (key, n, _), (kind, r) in zip(part, evaluate([(key[0], d) for key, _, d in part])):
                if kind == "ok" and not passes(r) and best[key][0] != "fails":
                    best[key] = ("fails", n, None)
        inside = {}
        for (e, label, path), (v, _, _) in best.items():
            if v == "fails":
                for i in range(1, len(path)):
                    inside.setdefault((e, label, path[:i]), path)
        left = []
        for k in sorted(inert_or_changed - set(excused)):
            key = (spec[k][0], spec[k][1], spec[k][3])
            name = best[key][1] if best[key][0] == "fails" else f"in it, {fmt(inside[key])}" if key in inside else None
            if name:
                failures[k] = failures[k].split(" (")[0] + f" (depends: refused when the fact is honestly bad: {name})"
                settled_late.add(k)
            elif (not key[1] or key[0] in gates) and (reach is None or source_reads(reach.get(key[0]), key[2])):
                left.append(k)
        for k, name in hides(left, spec, by_label, evaluate, beside, together).items():
            failures[k] = failures[k].split(" (")[0] + f" (depends: {name})"
            settled_late.add(k)
    excused.update({k: "unscored: the honestly bad value changes advisory output only" for k in advisory if k not in settled_late})
    for k in inert:
        if k in excused or k in settled_late:
            continue
        e, label, _, path = spec[k]
        if label:
            excused[k] = "unread: nothing reads the fact on this secondary fixture or on any other"
        elif refs is not None and not source_reads(refs.get(e), path):
            excused[k] = "unread: the module's sources read no input path at, above or under this fact, and the honestly bad value changes nothing"
        elif reach is not None and reach.get(e) and not source_reads(reach[e], path):
            failures[k] += UNREACHED
        elif own_names is not None and e in own_names and not can_name(own_names[e], path):
            excused[k] = "unread: only an imported package names the fact, and the honestly bad value changes nothing here"
        elif below_fields(by_label[e][label][2], path):
            excused[k] = ("undecided: no honestly bad value tried (its content flipped, emptied, unknown texts, the values "
                          "of other tests) changes the report, here or on another all-pass fixture")
        else:
            failures[k] += " (inert: the honestly bad value passes too, and no all-pass fixture depends on the fact)"
    return excused


def read_known(path):
    known = {}
    if path.exists():
        for line in path.read_text().splitlines():
            if line.strip() and not line.startswith("#"):
                pkg, cid, reason = line.split(" ", 2)
                known[(pkg, cid)] = reason
    return known


def load_known():
    """Both known-failure lists, merged (a package is a framework entrypoint or a section, never both)."""
    known = read_known(KNOWN)
    known.update(read_known(SECTION_KNOWN))
    return known


def write_known(failures, fixtures, eps, stats, accepted=0, section_pkgs=frozenset()):
    """Framework failures to KNOWN, section failures to SECTION_KNOWN, each with its own counts."""
    for path, mine, what in ((KNOWN, lambda p: p not in section_pkgs, "framework entrypoints (<key>/main/compliance_report)"),
                             (SECTION_KNOWN, lambda p: p in section_pkgs, "section entrypoints (packages with compliance_report, report or compliant)")):
        my_eps = [e for e in eps if mine(pkg_of(e))]
        pkgs = {pkg_of(e) for e in my_eps}
        withfx = {pkg_of(e) for e in fixtures if mine(pkg_of(e))}
        fails = {k: v for k, v in failures.items() if mine(k[0])}
        kinds = collections.Counter(kind_of(v) for v in fails.values())
        lines = ["# Generated by scripts/check_bad_input_fails.py --write-known. Known bad-input failures (issue #301)",
                 f"# of the {what}: they pass, go undefined or error on empty / missing / null / string-typed input.",
                 "# `make check-bad-input` fails on a failure NOT listed here, and on a listed entry that no longer fails",
                 "# (stale): fix the module, then regenerate, in the same change. The list only shrinks.",
                 "# This is the list TO FIX. Behaviour that was reviewed and is right is in bad_input_accepted.txt",
                 "# (written by hand, one reason per line) and is never written here.",
                 "# Format: <package> <case> <kind>: <detail>. Kinds: pass, fewer-findings, score-rise, undefined, error.",
                 f"# {len(my_eps)} entrypoints, {len(withfx)} with an all-pass fixture, {len(fails)} failures in "
                 f"{len({p for p, _ in fails})} packages"
                 + (" (" + ", ".join(f"{k} {n}" for k, n in sorted(kinds.items())) + ")" if kinds else "")
                 + (f"; {accepted} accepted across both lists." if path == KNOWN else "."),
                 f"# Entrypoints without an all-pass fixture (base and reference cases only): {len(pkgs - withfx)}", ""]
        lines += [f"{p} {c} {r}" for (p, c), r in sorted(fails.items())]
        path.write_text("\n".join(lines) + "\n")


def changed_packages(base):
    """The entrypoint names to run for what differs from `base`: every package one of whose files changed, and every
    package a changed test file or fixture document names or belongs to, with the framework report (`*.main`) of the
    module directory they sit in. A package that only imports a changed one is
    not in it: the whole run covers that."""
    def git(*a):
        r = subprocess.run(["git", "-C", str(ROOT), *a], capture_output=True, text=True)
        if r.returncode:
            sys.exit(f"git {' '.join(a)}: {r.stderr.strip()}")
        return [x for x in r.stdout.split("\0") if x]

    start = git("merge-base", base, "HEAD")[0].strip()
    changed = [f for f in git("diff", "--name-only", "-z", start) + git("ls-files", "--others", "--exclude-standard", "-z")
               if f.split("/")[0] in TREES]
    files, _, _ = package_files()
    where = {f.relative_to(ROOT).as_posix(): p for p, fs in files.items() for f in fs}
    return sorted(packages_of(changed, where, lambda f: (ROOT / f).read_text(errors="ignore") if (ROOT / f).is_file() else ""))


def packages_of(changed, where, read):
    """{package} for changed files: `where` is {library file: package}, `read(file)` its text."""
    out, dirs = set(), collections.defaultdict(set)
    for f, p in where.items():
        dirs[f.rsplit("/", 1)[0]].add(p)
    for f in changed:
        if f in where:
            out.add(where[f])
        elif f.endswith(".rego"):                         # a test: the packages it names, and those beside it
            refs = re.findall(r"\bdata\.(\w+(?:\.\w+)*)", read(f))
            for r in refs:                                # data.a.b.c: the longest package that fits
                out |= set(sorted((p for p in set(where.values()) if r == p or r.startswith(p + ".")), key=len)[-1:])
        if f not in where and "/tests/" in f:
            out |= dirs.get(f.split("/tests/")[0], set())
    def module(f):                                        # as in module_layout: main/ and lib/ belong to their parent
        d = f.rsplit("/", 1)[0]
        return d.rsplit("/", 1)[0] if d.rsplit("/", 1)[-1] in ("main", "lib") else d

    touched = [module(f) + "/" for f, p in where.items() if p in out]
    mains = [(module(f) + "/", p) for f, p in where.items() if p.endswith(".main")]
    return out | {p for d, p in mains if any(t.startswith(d) for t in touched)}


def shard_arg(text):
    i, n = (int(x) for x in text.split("/"))
    if not 1 <= i <= n:
        raise ValueError(text)
    return i, n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--write-known", action="store_true")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--base", metavar="REF",
                    help="only the entrypoints whose policy or test files differ from REF (git), uncommitted changes included")
    ap.add_argument("--lower-ceilings", action="store_true",
                    help="bring the unscored-fact ceilings of the evaluated packages down to what this run finds")
    ap.add_argument("--raise-ceilings", action="store_true",
                    help="set the ceilings of the evaluated packages to what this run finds, up as well; say why in the pull request")
    ap.add_argument("--no-sections", action="store_true",
                    help="framework entrypoints only (<key>/main/compliance_report); the section packages are skipped")
    ap.add_argument("--shard", type=shard_arg, metavar="I/N",
                    help="evaluate the I-th of N parts of the entrypoints; CI runs them side by side")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--summary", help="write the new failures per package, split by kind, to this file")
    ap.add_argument("--json", help="write every failure, accepted and excused case and the fixtures to this file")
    ap.add_argument("--lint-accepted", action="store_true",
                    help="check the form of the accepted-cases file and stop (no OPA; run it after editing the file)")
    ap.add_argument("--server", help="use this running OPA server (library + tests loaded) instead of starting one")
    ap.add_argument("--accepted", help="read accepted cases from this file instead (to try a merged list before committing it)")
    args = ap.parse_args()
    if args.accepted:
        global ACCEPTED
        ACCEPTED = pathlib.Path(args.accepted).resolve()
        if not ACCEPTED.exists():
            sys.exit(f"no such file: {args.accepted}")
    entries, form_errors = load_accepted()
    for msg in form_errors:
        print(f"  ACCEPTED {ACCEPTED.name} {msg}")
    if args.lint_accepted or form_errors:
        print(f"{ACCEPTED}: {len(entries)} entries, {len(form_errors)} errors" + (
            "; fix the form before the cases can be judged" if form_errors and not args.lint_accepted else ""))
        return 1 if form_errors else 0
    pending, form_errors = load_accepted(PENDING)
    for msg in form_errors:
        print(f"  PENDING {PENDING.name} {msg}")
    if form_errors:
        return 1
    if args.base:
        args.only = (args.only or []) + changed_packages(args.base)
        if not args.only:
            print(f"no policy or test file differs from {args.base}: nothing to check")
            return 0
        print(f"packages whose files differ from {args.base}: {' '.join(args.only)}")
    r = run(args)
    eps, fixtures, stats, refs = r.eps, r.fixtures, r.stats, r.refs
    scope = Scope(pkg_of(e) for e in eps)
    scope.all = not args.only and not args.no_sections and not args.shard   # entries of skipped packages are not judged
    if args.shard and not args.only and not args.no_sections:
        scope.library = r.all_pkgs
    known = {} if args.write_known else load_known()
    passing = {**r.failures, **r.unscored}
    accepted, acc_errors = apply_accepted(entries, passing, r.cases, scope, r.excused, known)
    waiting, errors = apply_accepted(pending, passing, r.cases, scope, r.excused, known, PENDING)
    acc_errors += errors + [f"{PENDING.name}: {p} {c} is accepted as well; a case is in one list" for p, c in sorted(set(accepted) & set(waiting))]
    failures = {k: v for k, v in r.failures.items() if k not in accepted and k not in waiting}
    unscored = {k: v for k, v in r.unscored.items() if k not in accepted and k not in waiting}
    facts, ceilings = unscored_facts(unscored), read_ceilings()
    if args.lower_ceilings or args.raise_ceilings:
        lower_ceilings(ceilings, facts, scope, up=args.raise_ceilings)
        print(f"wrote {UNSCORED_CEILING.relative_to(ROOT)}: {sum(map(len, facts.values()))} facts in this run")
        ceilings = read_ceilings()
    ceiling_errors = check_ceilings(ceilings, facts, scope)
    if args.write_known:
        if args.only or args.no_sections:
            sys.exit("--write-known rewrites both lists and needs the whole run (no --only, no --no-sections)")
        write_known(failures, fixtures, eps, stats, len(accepted), r.section_pkgs)
        nsec = sum(1 for k in failures if k[0] in r.section_pkgs)
        print(f"wrote {KNOWN.relative_to(ROOT)}: {len(failures) - nsec} failures; {SECTION_KNOWN.relative_to(ROOT)}: "
              f"{nsec} failures ({len(accepted)} accepted, not written)")
        for msg in acc_errors:
            print(f"  ACCEPTED {msg}")
        return 1 if acc_errors else 0
    new = {k: v for k, v in failures.items() if k not in known}
    # A known entry whose package is not evaluated in this run is judged only on a whole run (not --only, and
    # not --no-sections for a section entry); one whose package is no entrypoint at all is stale.
    whole = scope.all
    stale = sorted(k for k in known if k not in failures and (
        k[0] in scope or whole or (scope.library and k[0] not in scope.library)))
    why = collections.Counter(v.split(":", 1)[0] for v in r.excused.values())
    print(f"bad input: {stats['entrypoints']} entrypoints ({stats['entrypoints'] - stats['sections'] - stats['gates']} framework, "
          f"{stats['sections']} section, {stats['gates']} gate), {stats['with_fixture']} with an all-pass fixture "
          f"({stats['fixtures']} fixtures), {stats['with_refs']} with reference cases ({stats['leaves']} input paths), "
          f"{stats['cases']} cases in {stats['seconds']}s (source scan {stats['scan_seconds']}s, fixtures "
          f"{stats['fixture_seconds']}s, case building {stats['build_seconds']}s, cases {stats['case_seconds']}s, probes {stats['probe_seconds']}s); "
          f"{len(failures)} failures ({len(failures) - len(new)} known, {len(new)} new); {len(stale)} known entries now hold")
    kinds = collections.Counter(kind_of(v) for v in failures.values())
    print("  by kind: " + (", ".join(f"{k} {n}" for k, n in sorted(kinds.items())) or "none"))
    print(f"  not failures: {len(accepted)} accepted with a reason ({ACCEPTED.name}); {len(r.excused)} passing fixture "
          f"cases where the fixture does not depend on the fact ({why['unscored']} unscored, {why['scoped']} scoped, {why['readable']} readable, "
          f"{why['undecided']} undecided, "
          f"{why['unread']} unread: on a secondary fixture, or no input path of the module's sources covers the fact)")
    print(f"  not tried: {stats.get('unread_skipped', 0)} cases on facts no source reads (dropped and nulled together, the "
          f"report does not change); inline test inputs: {stats.get('inline_unresolved', 0)} hold a loop variable or a "
          f"comprehension, {stats.get('inline_undefined', 0)} have no value, {stats.get('inline_capped', 0)} are over "
          f"the {INLINE_CAP} of one file; {stats.get('bridges', 0)} bridges sampled, damaged in depth at their target")
    print(f"  {len(waiting)} fail-open cases wait for the owner's decision ({PENDING.name})")
    print(f"  {sum(map(len, facts.values()))} facts in {len(facts)} packages that no verdict depends on ({len(unscored)} cases: "
          "an honestly bad value passes too): not failures, under a ceiling per package")
    for msg in ceiling_errors:
        print(f"  CEILING {msg}")
    for (p, c), v in sorted(new.items()):
        print(f"  NEW {p} {c} {v}")
    for msg in acc_errors:
        print(f"  ACCEPTED {msg}")
    if stale:
        print("  STALE known entries (module fixed, case gone, accepted or excused): remove them, run --write-known:")
        for p, c in stale:
            note = " (accepted)" if (p, c) in accepted else f" ({r.excused[(p, c)].split(':')[0]})" if (p, c) in r.excused \
                else "" if (p, c) in r.cases else " (no such case now)"
            print(f"    {p} {c}{note}")
    if args.verbose:
        for (p, c), v in sorted(failures.items()):
            if (p, c) in known:
                print(f"  known {p} {c} {v}")
        for (p, c), v in sorted(accepted.items()):
            print(f"  accepted {p} {c} {kind_of(passing[(p, c)])}: {v}")
        for (p, c), v in sorted(waiting.items()):
            print(f"  pending {p} {c}: {v}")
        for p, fs in sorted(facts.items()):
            print(f"  unscored {p} {len(fs)}: {' '.join(sorted(fs))}")
        for (p, c), v in sorted(r.excused.items()):
            print(f"  excused {p} {c} {v}")
        for e, fxs in sorted(fixtures.items()):
            for label, c, _, n, s, _ in fxs:
                print(f"  fixture {e}{' @' + label if label else ''}: data.{c[0].replace('/', '.')}.{c[1]} ({n} leaves, score {s})"
                      + (" (rule name suggests a failing case; no other object passes)" if BAD_NAME.search(c[1]) else ""))
        for e in eps:
            print(f"  refs {e}: {len(refs.get(e) or [])} input paths")
    if args.summary:
        per = collections.defaultdict(collections.Counter)
        for (pk, _), v in new.items():
            per[pk][kind_of(v)] += 1
        lines = [f"{pk} " + " ".join(f"{k}={n}" for k, n in sorted(c.items())) for pk, c in sorted(per.items())]
        pathlib.Path(args.summary).write_text("\n".join(lines) + "\n")
    if args.json:
        doc = {"stats": stats,
               "fixtures": {e: [{"label": t[0], "rule": f"data.{t[1][0].replace('/', '.')}.{t[1][1]}", "leaves": t[3]}
                                for t in fxs] for e, fxs in sorted(fixtures.items())},
               "failures": {f"{p} {c}": v for (p, c), v in sorted(failures.items())},
               "accepted": {f"{p} {c}": v for (p, c), v in sorted(accepted.items())},
               "excused": {f"{p} {c}": v for (p, c), v in sorted(r.excused.items())},
               "unscored": {f"{p} {c}": v for (p, c), v in sorted(unscored.items())},
               "pending": {f"{p} {c}": v for (p, c), v in sorted(waiting.items())}, "ceiling_errors": ceiling_errors,
               "new": sorted(f"{p} {c}" for p, c in new), "stale": [f"{p} {c}" for p, c in stale],
               "accepted_errors": acc_errors,
               # line numbers of accepted entries that are not needed (fixed, gone, excused, matching nothing)
               "accepted_unneeded_lines": sorted({int(m.group(1)) for m in (re.search(r" line (\d+): .*remove the line", e)
                                                                           for e in acc_errors) if m})}
        pathlib.Path(args.json).write_text(json.dumps(doc, indent=1) + "\n")
    floor_errors = discovery_floor(stats, args.shard) if args.check and (whole or scope.library) else []
    for msg in floor_errors:
        print(f"  FLOOR {msg}")
    return 1 if args.check and (new or acc_errors or stale or floor_errors or ceiling_errors) else 0


# Discovery-collapse tripwire for --check on a whole run or a CI shard (the bad-input twin of MIN_TESTS in
# .github/workflows/opa-test.yml). A harness that finds fewer entrypoints or builds fewer cases reports
# "0 new failures" exactly like a clean run, so the counts themselves are checked. These are floors, not
# expected counts: about a tenth below the run of 2026-12-20 at bd70e8ff (1,215 entrypoints, 79 of them gates;
# 365,020 cases), so losing a tree of entrypoints fails while ordinary growth and small refactors do not. Every
# shard discovers all entrypoints, so each checks MIN_ENTRYPOINTS and MIN_GATES; the cases are checked per shard,
# because the split is fixed (in_shard). Raise them deliberately
# as the library grows; lower them only with the change that removes the entrypoints. A change of CI_SHARDS or
# SHARD_SALT moves entrypoints between shards: run every shard once and set SHARD_MIN_CASES again.
MIN_ENTRYPOINTS = 1090
MIN_GATES = 70
MIN_CASES = 328000
CI_SHARDS = 8
SHARD_MIN_CASES = (41000, 35000, 36000, 30000, 44500, 52000, 43000, 44500)


def discovery_floor(stats, shard=None):
    errs = []
    total = stats.get("library_entrypoints", stats.get("entrypoints", 0))
    if total < MIN_ENTRYPOINTS:
        errs.append(f"{total} entrypoints, floor {MIN_ENTRYPOINTS}: entrypoint discovery lost "
                    "modules (or entrypoints were removed; then lower MIN_ENTRYPOINTS in the same change)")
    if stats.get("library_gates", MIN_GATES) < MIN_GATES:
        errs.append(f"{stats['library_gates']} gates, floor {MIN_GATES}: the discovery of decision rules lost some "
                    "(or they were removed; then lower MIN_GATES in the same change)")
    floor, name = MIN_CASES, "MIN_CASES"
    if shard:
        i, n = shard
        floor, name = (SHARD_MIN_CASES[i - 1], f"SHARD_MIN_CASES[{i - 1}]") if n == CI_SHARDS else (0, "")
    if stats.get("cases", 0) < floor:
        errs.append(f"{stats.get('cases', 0)} cases, floor {floor}: case generation collapsed (or entrypoints "
                    f"were removed; then lower {name} in the same change)")
    return errs


if __name__ == "__main__":
    sys.exit(main())
