#!/usr/bin/env python3
"""DISA STIG for RHEL 9 (and the Linux STIGs built on its reviewed rules): the nine section modules and their
per-rule tests, from a reviewed logic table.

    python3 tools/stig_generators/gen_rhel9.py [rhel_9|oracle_linux_9|oracle_linux_8|rhel_10] ...
        # default rhel_9; writes benchmarks/stig/<platform>/<section>.rego and
        # benchmarks/stig/<platform>/tests/test_<section>_rules.rego (+ the green-fixture test)

Each platform has its own reviewed table (PLATFORMS below): rhel9_rules.py, and for Oracle Linux 9 / 8 and
RHEL 10 a table built against that platform's own check text (linux_stig_table.py: a RHEL 9 spec is reused
only where the check is the same check; every other rule is written from the platform's check text). The
by-title derivation (gen_oracle_linux.py) is retired.

Until 2026-11-18 the RHEL 9 modules were hand-maintained and re-stamped by stamp_catalog.py (a one-shot
re-keying: run again on its own output it retires and collides blocks, so it now refuses rhel_9). An
external audit found them id-accurate but check-inaccurate: a rule's condition did not test what the
rule's V2R10 check procedure tests. Every rule is now a reviewed entry in RULES below, written against
the full check text of the current XCCDF catalog (tools/stig_generators/catalogs/rhel_9.json, made by
parse_xccdf.py); the generator stamps vuln id, severity and title from that catalog and aborts if a rule
id is not in it (catalog id hard-gate).

Principles (each finding carries `check_type`, `detail` and `fix_text`):
  - the policy states the expected value; the collector supplies the OBSERVED value (the raw setting,
    the file content, the list of offenders), so the decision can be audited from the input;
  - FAIL-CLOSED: every rule names its evidence paths; an absent one makes the finding Open with detail
    "<STIG-ID>: evidence missing — <path> not collected";
  - Not_Applicable only where the check text has a Not Applicable clause, and only on explicit evidence
    (the clause's own fact, or an attestation `input.attest.<key> == true`);
  - "ask the SA" / "documented with the ISSO" clauses are attestations that can turn a failed machine
    check into Not_a_Finding; they stay Open until attested;
  - numeric facts are JSON whole numbers only (`_num`); a number sent as text makes the finding Open with detail
    "<STIG-ID>: evidence invalid — <fact> is not a number (got string)" (owner ruling 2026-11-24).

The section files keep the block layout: block header `# <STIG-ID> | <V-ID> | <CAT>`, `finding_rhel_09_<n>` / `status_rhel_09_<n>`, a
one-line "rule_title", the COMPLIANCE AGGREGATION tail. Each file's METADATA (including the coverage
block `make coverage` writes) and the aggregation tail after the lists are carried over from the file.
The input contract is documented per rule (evidence paths) in rhel9_rules.py.
"""
import copy, importlib, json, os, re, shutil, subprocess, sys
from evidence_guard import guard as guard_evidence  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

HERE = os.path.dirname(os.path.abspath(__file__))
STIG = os.path.join(HERE, "..", "..", "benchmarks", "stig")
CATS = os.path.join(HERE, "catalogs")

# One mechanism for every Linux STIG generated from a reviewed table. `table` is the module holding RULES and
# SECTION_HELPERS (Oracle Linux and RHEL 10 tables reuse reviewed RHEL 9 specs only where the platform's own check
# text is the same check, see reuse() in linux_stig_table.py); `forbid` are tokens that must not survive in a
# generated non-RHEL 9 module (a RHEL 9 id or attestation key left in a reused spec).
PLATFORMS = {
    "rhel_9": dict(table="rhel9_rules", typed_orderings=True, green="test_rhel9_green.rego", green_pkg="green_test", forbid=()),
    "oracle_linux_9": dict(table="ol9_rules", typed_orderings=True, green="test_ol9_green.rego", green_pkg="green_test",
                           forbid=("rhel_09", "RHEL-09", "Red Hat")),
    "oracle_linux_8": dict(table="ol8_rules", typed_orderings=True, green="test_ol8_green.rego", green_pkg="green_test",
                           forbid=("rhel_09", "RHEL-09", "ol09", "OL09", "Red Hat")),
    "rhel_10": dict(table="rhel10_rules", typed_orderings=True, green="test_rhel10_green.rego", green_pkg="green_test",
                    forbid=("rhel_09", "RHEL-09", "RHEL 9")),
    # `catalog`: the catalog key where it differs from the directory (parse_xccdf.py names it after DISA's file)
    "almalinux_9": dict(table="almalinux9_rules", green="test_almalinux9_green.rego", green_pkg="green_test",
                        catalog="cl_almalinux_os_9",
                        forbid=("rhel_09", "RHEL-09", "RHEL 9", "Red Hat", "ol09", "OL09", "OL 9", "Oracle")),
}
SEV = {"high": "CAT I", "medium": "CAT II", "low": "CAT III"}
LIBRARY = "October 2026 SRG-STIG library"
VERIFIED = "2026-11-18"
SECTIONS = ["account_auth", "audit_logging", "configuration_management", "file_permissions", "network",
            "pki_crypto", "services", "software_integrity", "ssh_config"]
BAR = "# " + "=" * 77
AGG_MARK = BAR + "\n# COMPLIANCE AGGREGATION"

HELPERS = r'''# evidence present: the value exists at the path (an explicit null counts as not collected)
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

# the value at path as a trimmed string: a string as given, an integer number in decimal
_str(path) := trim_space(v) if {
	v := object.get(input, path, null)
	is_string(v)
}

_str(path) := format_int(v, 10) if {
	v := object.get(input, path, null)
	is_number(v)
	v == floor(v)
}

# a keyword value (sshd, auditd, faillock ...), compared case-insensitively
_kw(path) := lower(s) if s := _str(path)

# the value at path as a number: a whole JSON number only; undefined otherwise. A number sent as text ("900") is
# not read: the collector converts the configured text, and the finding says "evidence invalid" with the type received
# (a fraction such as 3.5 is not a value these settings can hold)
# (in OPA a string compares greater than any number and null <= 60 is true, so never compare raw input)
_num(path) := v if {
	v := object.get(input, path, null)
	_whole_number(v)
}

_whole_number(v) if {
	is_number(v)
	v == floor(v)
}

# what was received where a whole JSON number is required: the JSON type, or "a fraction"
_got(v) := "a fraction" if is_number(v)

_got(v) := type_name(v) if not is_number(v)

# the "evidence invalid" entry for a fact that is collected but is not a whole JSON number
_not_a_number(fact, v) := sprintf("%s is not a number (got %s)", [fact, _got(v)]) if {
	v != null
	not _whole_number(v)
}

# a dnf/yum boolean option as written in the file: "1", "true" or "yes" (letters case-insensitive)
_truthy(v) if v == true

_truthy(v) if v == 1

_truthy(v) if {
	is_string(v)
	lower(trim_space(v)) in {"1", "true", "yes"}
}

# an organizational attestation (SA / ISSO documentation the check text asks for)
_attested(key) if input.attest[key] == true'''


def ident(sid):
    return sid.lower().replace("-", "_")


def esc(s):
    return s.replace("\\", "\\\\").replace('"', '\\"')


def rego_list(paths):
    return "[" + ", ".join(json.dumps(list(p)) for p in paths) + "]"


def indent(lines):
    out = []
    for b in lines:
        first, *rest = b.split("\n")
        out += ["\t" + first] + rest
    return typed_orderings(out) if TYPED_ORDERINGS else out


TYPED_ORDERINGS = False      # set per platform from PLATFORMS[...]["typed_orderings"] by generate()
ORDERING = re.compile(r"^(\t+)([A-Za-z_]\w*) (>=|<=|<|>) ")

# the pooled helpers that compare a parameter: _whole_number(x) already holds, the guard is restated for the lint
HELPER_GUARDS = [("_p4_int_at_most(v, max) if {\n\t_whole_number(v)\n", "\tis_number(v)\n"),
                 ("_system_group(e) if {\n\t_whole_number(e.gid)\n", "\tis_number(e.gid)\n"),
                 ("_maxpoll_ok(p) if {\n\t_whole_number(p)\n", "\tis_number(p)\n")]


def typed_orderings(lines):
    """`is_number(n)` before each ordering comparison of a value bound from _num, _gs_uint or _p4_percent: Rego
    orders values of different types (null < booleans < numbers < strings), so an unguarded `n <= 600` would hold
    for null or false. The readers return numbers only today; the body states it for scripts/check_numeric_guards.py,
    which reads one rule body at a time (audit 2026-11-24, #361; the AlmaLinux table guards its own specs)."""
    bound, out = set(), []
    for line in lines:
        m = re.match(r"^\t+(\w+) := (?:_num|_gs_uint|_p4_percent)\(", line)
        if m:
            bound.add(m.group(1))
        m = ORDERING.match(line)
        if m and m.group(2) in bound and not (out and out[-1].strip() == f"is_number({m.group(2)})"):
            out.append(f"{m.group(1)}is_number({m.group(2)})")
        out.append(line)
    return out


def deep_merge(a, b, where):
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(a.get(k), dict):
            deep_merge(a[k], v, where)
        elif k in a and a[k] != v:
            raise SystemExit(f"green fixture conflict at {k!r} ({where}): {a[k]!r} vs {v!r}")
        else:
            a[k] = json.loads(json.dumps(v))


RE_NUM = re.compile(r'\b_num\(\[((?:"[^"]*"(?:,\s*)?)+)\]\)')


def numeric_paths(spec):
    """the evidence paths a rule's pass and Not Applicable clauses read through _num, in first-use order (JSON whole numbers only)"""
    out = []
    for alt in list(spec["alts"]) + list(spec.get("na", [])):
        for m in RE_NUM.finditer("\n".join(alt)):
            p = tuple(json.loads("[" + m.group(1) + "]"))
            if p not in out:
                out.append(p)
    return out


def has_invalid(spec):
    return bool(numeric_paths(spec) or spec.get("num_items"))


def invalid_expr(spec):
    """rego: the "<fact> is not a number (got <type>)" entries of a rule (its _num paths, then the table's num_items:
    array expressions over numeric record fields, each built with _not_a_number)"""
    parts = []
    nums = numeric_paths(spec)
    if nums:
        parts.append(f'[m | some p in {rego_list(nums)}; m := _not_a_number(concat(".", p), object.get(input, p, null))]')
    parts += list(spec.get("num_items", []))
    expr = parts[0]
    for more in parts[1:]:
        expr = f"array.concat({expr}, {more})"
    return expr


def py_union(a, b):
    """object.union as the generated tests apply it: objects merge key by key, anything else is replaced"""
    if isinstance(a, dict) and isinstance(b, dict):
        out = dict(a)
        for k, v in b.items():
            out[k] = py_union(a[k], v) if k in a else v
        return out
    return b


def py_got(v):
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, (int, float)):
        return None if v == int(v) else "a fraction"
    return {str: "string", list: "array", dict: "object"}.get(type(v), "null")


def bad_detail(sid, spec, bad):
    """the detail a fail mutation must produce: "evidence invalid" when it leaves a numeric fact collected but not a
    whole JSON number, else "check failed". A mutation given as ("invalid", patch, "<fact> is not a number (got
    <type>)") names the entry of a numeric record field (num_items), which this function cannot evaluate."""
    if isinstance(bad, tuple):          # ("invalid", patch, None): the detail is checked up to "evidence invalid"
        return bad[1], f"{sid}: evidence invalid" + (f" — {bad[2]}" if bad[2] else "")
    merged = py_union(spec["green"], bad)
    msgs = []
    for p in numeric_paths(spec):
        v = merged
        for k in p:
            v = v.get(k) if isinstance(v, dict) else None
        if v is not None and py_got(v):
            msgs.append(f'{".".join(p)} is not a number (got {py_got(v)})')
    if msgs:
        return bad, f"{sid}: evidence invalid — " + ", ".join(msgs)
    return bad, f"{sid}: check failed"


def block(sid, r, spec):
    i, sev = ident(sid), SEV[r["severity"]]
    title = esc(" ".join(r["title"].split()))
    o = [f"# {sid} | {r['vuln_id']} | {sev}"]
    if spec.get("comment"):
        o.append("# " + spec["comment"])
    name = spec["name"]
    kind = spec["kind"]
    if spec["ev"]:
        o.append(f'missing_{i} := [concat(".", p) | some p in {rego_list(spec["ev"])}; not _collected(p)]')
    else:
        o.append(f"missing_{i} := []")
    if has_invalid(spec):
        o += ["", f"invalid_{i} := {invalid_expr(spec)}"]
    o += ["", f"default {name} := false", ""]
    for alt in spec["alts"]:
        o += [name + " if {", f"\tcount(missing_{i}) == 0"] + indent(alt) + ["}", ""]
    for alt in spec.get("attest_alts", []):
        o += [name + " if {"] + indent(alt) + ["}", ""]
    if spec.get("na"):
        o += [f"default na_{i} := false", ""]
        for alt in spec["na"]:
            o += [f"na_{i} if {{"] + indent(alt) + ["}", ""]
    o += [f'status_{i} := "Not_a_Finding" if {name}', ""]
    if spec.get("na"):
        o += [f'else := "Not_Applicable" if na_{i}', ""]
    o += ['else := "Not_Reviewed"' if spec.get("manual") else 'else := "Open"', "", f'detail_{i} := "{sid}: Not_a_Finding" if {name}', ""]
    if spec.get("na"):
        o += [f'else := "{sid}: Not_Applicable — {esc(spec["na_expect"])}" if na_{i}', ""]
    o += [f'else := sprintf("%s: evidence missing — %s not collected", ["{sid}", concat(", ", missing_{i})]) if count(missing_{i}) > 0',
          ""]
    if has_invalid(spec):
        o += [f'else := sprintf("%s: evidence invalid — %s", ["{sid}", concat(", ", invalid_{i})]) if count(invalid_{i}) > 0', ""]
    # invalid_when: [(rule, message)], a helper rule that holds when the evidence is collected but cannot be read
    for cond, msg in spec.get("invalid_when", []):
        o += [f'else := sprintf("%s: evidence invalid — {esc(msg)}", ["{sid}"]) if {cond}', ""]
    if spec.get("manual"):
        # a documentation / organizational review the facts cannot decide: Not_Reviewed until attested
        o += [f'else := "{sid}: Not_Reviewed — {esc(spec["expect"])}"', ""]
    else:
        o += [f'else := "{sid}: check failed — {esc(spec["expect"])}"', ""]
    o += [f"finding_{i} := {{", f'\t"vuln_id": "{r["vuln_id"]}",', f'\t"stig_id": "{sid}",',
          f'\t"severity": "{sev}",', f'\t"rule_title": "{title}",', f'\t"check_type": "{kind}",',
          f'\t"status": status_{i},', f'\t"detail": detail_{i},', f'\t"fix_text": "{esc(spec["fix"])}",', "}", ""]
    return sev, f"finding_{i}", "\n".join(o)


def tests_for(plat, sec, sid, spec, green_name):
    i = ident(sid)
    m = f"data.stig.{plat}.{sec}"
    na_name = green_name
    if spec.get("green_na"):
        # the shared fixture holds the rule's Not Applicable state (green_na); its pass fixture is applied on top
        green_name = f"object.union({green_name}, {json.dumps(spec['green'])})"
    t = [f"test_{i}_pass if {{", f'\t{m}.status_{i} == "Not_a_Finding" with input as {green_name}', "}", ""]
    for n, bad in enumerate(spec["bad"], 1):
        bad, detail = bad_detail(sid, spec, bad)
        t += [f"test_{i}_fail_{n} if {{",
              f"\tf := {m}.finding_{i} with input as object.union({green_name}, {json.dumps(bad)})",
              '\tf.status == "Open"', f'\tcontains(f.detail, "{esc(detail)}")', "}", ""]
    # a numeric fact sent as text (the decimal string of its passing value, bare and padded) is an evidence finding
    for n, p in enumerate(numeric_paths(spec), 1):
        g = spec["green"]
        for k in p:
            g = g.get(k) if isinstance(g, dict) else None
        if isinstance(g, bool) or not isinstance(g, int):
            continue
        fact = ".".join(p)
        t += [f"test_{i}_number_as_text_{n} if {{",
              f'\tevery text in ["{g}", " {g} "] {{',
              f"\t\tf := {m}.finding_{i} with input as object.union({green_name}, "
              + "".join(f"{{{json.dumps(k)}: " for k in p) + "text" + "}" * len(p) + ")",
              '\t\tf.status == "Open"',
              f'\t\tf.detail == "{sid}: evidence invalid — {esc(fact)} is not a number (got string)"', "\t}", "}", ""]
    for n, p in enumerate(spec["ev"], 1):
        t += [f"test_{i}_evidence_missing_{n} if {{",
              f"\tf := {m}.finding_{i} with input as json.remove({green_name}, [{json.dumps(list(p))}])",
              '\tf.status == "Open"', f'\tcontains(f.detail, "{sid}: evidence missing — {esc(".".join(p))}")', "}", ""]
    for n, na in enumerate(spec.get("na_cases", []), 1):
        t += [f"test_{i}_not_applicable_{n} if {{",
              f"\tf := {m}.finding_{i} with input as object.union({na_name}, {json.dumps(na)})",
              '\tf.status == "Not_Applicable"', "}", ""]
    for n, ok in enumerate(spec.get("pass_cases", []), 2):
        t += [f"test_{i}_pass_{n} if {{",
              f'\t{m}.status_{i} == "Not_a_Finding" with input as object.union({green_name}, {json.dumps(ok)})', "}", ""]
    return t


def generate(plat):
    global TYPED_ORDERINGS
    cfg = PLATFORMS[plat]
    tbl = importlib.import_module(cfg["table"])
    RULES, SECTION_HELPERS = tbl.RULES, dict(tbl.SECTION_HELPERS)
    TYPED_ORDERINGS = cfg.get("typed_orderings", False)
    if TYPED_ORDERINGS:
        for old, add in HELPER_GUARDS:
            for s, text in SECTION_HELPERS.items():
                if old in text and old + add not in text:
                    SECTION_HELPERS[s] = text.replace(old, old + add)
    OUT = os.path.join(STIG, plat)
    cat = json.load(open(os.path.join(CATS, f"{cfg.get('catalog', plat)}.json")))
    by = {r["stig_id"]: r for r in cat["rules"]}
    missing = [sid for sid in RULES if sid not in by]
    if missing:
        raise SystemExit(f"{plat}: rule ids not in the {cat['version']} catalog: {missing}")
    for sec in SECTIONS:
        names = [s["name"] for s in RULES.values() if s["sec"] == sec]
        dup = sorted({n for n in names if names.count(n) > 1})
        if dup:
            raise SystemExit(f"{plat}/{sec}: rule boolean names used twice: {dup}")
    full_green, n_reviewed = {}, 0
    for sec in SECTIONS:
        path = os.path.join(OUT, f"{sec}.rego")
        text = open(path).read()
        k = "default compliant := false\n"
        header = text[:text.index(k) + len(k)]
        header = re.sub(r"(?m)^# STIG Version: .*$", f"# STIG Version: {cat['version']} | Released: {cat['release_date']}", header)
        header = re.sub(r"(?m)^# Rule ids, vuln ids, severities and titles stamped from[^\n]*\n(?:# \([^\n]*\n)?", "", header)
        header = re.sub(r"(?m)^# Generated by tools/stig_generators/gen_rhel9\.py[^\n]*\n(?:# and titles from the catalog[^\n]*\n)?", "", header)
        # the by-title derivation's note (gen_oracle_linux.py, retired 2026-11-18)
        header = re.sub(r"(?m)^# Derived from stig/[^\n]*\n(?:# ids, vuln ids, severities and titles are the[^\n]*\n)?", "", header)
        note = (f"# Generated by tools/stig_generators/gen_rhel9.py from the {LIBRARY} XCCDF ({VERIFIED}): ids, severities\n"
                f"# and titles from the catalog, logic from the reviewed table in {cfg['table']}.py (regenerate, don't hand-edit).\n")
        header = re.sub(r"(?m)^(# STIG Version: [^\n]*\n)", lambda m: m.group(1) + note, header, count=1)
        rest = text[text.index(AGG_MARK):]
        rest = rest[rest.index("violations contains"):]
        sec_rules = [(sid, s) for sid, s in RULES.items() if s["sec"] == sec]
        section_helpers = SECTION_HELPERS.get(sec, "").strip()
        out = [header.rstrip("\n"), "", BAR, "# SHARED HELPERS (tools/stig_generators/gen_rhel9.py)", BAR, "", HELPERS, ""]
        if section_helpers:
            out += [section_helpers, ""]
        groups = {"CAT I": [], "CAT II": [], "CAT III": []}
        names = {"CAT I": [], "CAT II": [], "CAT III": []}
        green, tests = {}, []
        for sid, spec in sec_rules:
            sev, fname, b = block(sid, by[sid], spec)
            groups[sev].append(b)
            names[sev].append(fname)
            n_reviewed += 1
            deep_merge(green, spec.get("green_na") or spec["green"], sid)
        for sid, spec in sec_rules:
            tests += tests_for(plat, sec, sid, spec, "green_fixture")
        for sev, label in (("CAT I", "HIGH"), ("CAT II", "MEDIUM"), ("CAT III", "LOW")):
            if groups[sev]:
                out += [BAR, f"# {sev} - {label} SEVERITY", BAR, ""] + groups[sev]
        out += [AGG_MARK, BAR, ""]
        for sev, var in (("CAT I", "cat_i_findings"), ("CAT II", "cat_ii_findings"), ("CAT III", "cat_iii_findings")):
            if names[sev]:
                out.append(f"{var} := [\n" + "".join(f"\t{n},\n" for n in names[sev]) + "]\n")
            else:
                out.append(f"# No {sev} rule in this module. array.concat rather than the literal `[]`: OPA >= 1.22 types a literal\n"
                           f"# empty array as having no members and rejects iterating it (scripts/check_per_file_load.py).\n{var} := array.concat([], [])\n")
        out += ["findings := array.concat(cat_i_findings, array.concat(cat_ii_findings, cat_iii_findings))", "", rest.rstrip("\n"), ""]
        body = "\n".join(out)
        for tok in cfg["forbid"]:
            gen = body[body.index(BAR + "\n# SHARED HELPERS"):body.index(AGG_MARK)]
            if tok in gen:
                at = gen.index(tok)
                raise SystemExit(f"{plat}/{sec}: generated rules still contain {tok!r}: ...{gen[max(0, at - 80):at + 40]!r}")
        open(path, "w").write(body)
        tpath = os.path.join(OUT, "tests", f"test_{sec}_rules.rego")
        if tests:
            deep_merge(full_green, green, sec)
            gs = json.dumps(green, indent="\t", sort_keys=True).replace("\n", "\n")
            t = [f"package stig.{plat}.{sec}_rules_test", "", "import rego.v1", "",
                 "# Generated by tools/stig_generators/gen_rhel9.py: for every reviewed rule a pass, a fail per mutation, an",
                 "# evidence-missing test per evidence path and, where the check text has one, the Not Applicable case.", "",
                 f"green_fixture := {gs}", "",
                 "test_every_finding_open_on_empty_input if {",
                 f"\tfs := data.stig.{plat}.{sec}.findings with input as {{}}",
                 '\tcount([f | some f in fs; f.status != "Open"]) == 0', "}", ""]
            t += ["test_section_compliant_on_green_fixture if {",
                  f"\tdata.stig.{plat}.{sec}.compliant with input as green_fixture", "}", ""]
            open(tpath, "w").write("\n".join(t + tests).rstrip() + "\n")
        elif os.path.exists(tpath):
            os.remove(tpath)
    gpath = os.path.join(OUT, "tests", cfg["green"])
    n_na = sum(1 for spec in RULES.values() if spec.get("green_na"))
    if n_reviewed == len(RULES):
        gs = json.dumps(full_green, indent="\t", sort_keys=True)
        t = [f"package stig.{plat}.{cfg['green_pkg']}", "", "import rego.v1", "",
             "# Generated by tools/stig_generators/gen_rhel9.py: the union of the section green fixtures passes every rule"
             + (" (Not Applicable where a rule's green state is its N/A clause)." if n_na else "."), "",
             f"green_fixture := {gs}", "",
             "test_every_rule_not_a_finding_on_green_fixture if {",
             f"\tr := data.stig.{plat}.stig_assessment with input as green_fixture",
             f"\tr.summary.total_findings == {len(RULES)}", f"\tr.summary.not_a_finding == {len(RULES) - n_na}"]
        if n_na:
            t += [f"\tr.summary.not_applicable == {n_na}"]
        t += ["}", "",
             "test_main_compliant_on_green_fixture if {",
             f"\tr := data.stig.{plat}.main.compliance_report with input as green_fixture",
             ]
        # 2026-12-25 decision 1: compliant only when every rule of the release is implemented
        t += (["\tr.compliant == true", "\tr.violation_count == 0", "}"] if len(RULES) == len(cat["rules"]) else
              ["\tr.violation_count == 0", "\tr.failed_controls == 0",
               f"\t# {len(RULES)} of the {len(cat['rules'])} rules are implemented: not compliant until the whole release is assessed",
               "\tr.compliant == false", f"\tr.standard_total == {len(cat['rules'])}", "}"])
        open(gpath, "w").write("\n".join(t) + "\n")
    elif os.path.exists(gpath):
        os.remove(gpath)
    # opa fmt is the canonical layout (fixture literals, wrapped bodies); the output is idempotent under it
    opa = shutil.which("opa")
    if not opa:
        raise SystemExit("opa not on PATH: the generated files must be formatted with opa fmt")
    written = [os.path.join(OUT, f"{s}.rego") for s in SECTIONS]
    written += [os.path.join(OUT, "tests", f) for f in os.listdir(os.path.join(OUT, "tests"))
                if f.endswith("_rules.rego") or f == cfg["green"]]
    subprocess.run([opa, "fmt", "-w"] + written, check=True)
    sev = {}
    for sid in RULES:
        sev[SEV[by[sid]["severity"]]] = sev.get(SEV[by[sid]["severity"]], 0) + 1
    if plat != "rhel_9":
        complete_note(plat, cat, len(RULES), cfg["table"])
        subprocess.run([opa, "fmt", "-w", os.path.join(OUT, f"stig_{plat}_complete.rego")], check=True)
    guard_evidence(OUT)
    print(f"{plat}: {len(RULES)} of {len(cat['rules'])} {cat['version']} rules {sev}; {n_reviewed} with tests")


def complete_note(plat, cat, n, table):
    """The aggregator's coverage note: how many catalog rules the reviewed table implements."""
    path = os.path.join(STIG, plat, f"stig_{plat}_complete.rego")
    text = open(path).read()
    note = (f"# Implemented: {n} of {len(cat['rules'])} {cat['version']} rules, each from the reviewed table {table}.py\n"
            f"# (tools/stig_generators/gen_rhel9.py {plat}). The remaining {len(cat['rules']) - n} are tracked follow-up, not silent absence.\n")
    text = re.sub(r"(?m)^# Implemented: [^\n]*\n(?:# [^\n]*not silent absence\.\n)?", note, text, count=1)
    text = re.sub(r"(?m)^# STIG Version: .*$", f"# STIG Version: {cat['version']} | Released: {cat['release_date']}", text, count=1)
    text = re.sub(r'"version": "V\d+R\d+"', f'"version": "{cat["version"]}"', text)
    # 2026-12-25 decision 1: compliant only when the whole release is assessed (standard_total = catalog rules)
    text = re.sub(r"(?m)^# \S+ \([^)]*\) holds \d+ rules; the rules no module implements are not assessed$",
                  f"# {cat['version']} ({cat['release_date']}) holds {len(cat['rules'])} rules; the rules no module implements are not assessed", text)
    text = re.sub(r"(?m)^standard_total := \d+$", f"standard_total := {len(cat['rules'])}", text)
    open(path, "w").write(text)


def main(argv):
    for plat in argv or ["rhel_9"]:
        if plat not in PLATFORMS:
            raise SystemExit(f"unknown platform {plat!r}; one of {sorted(PLATFORMS)}")
        generate(plat)


if __name__ == "__main__":
    main(sys.argv[1:])
