#!/usr/bin/env python3
"""Cisco NX-OS switch and Cisco ASA STIG modules: every rule, written against each rule's own check text.

    PATH=<dir holding opa>:$PATH python3 tools/stig_generators/gen_cisco.py [platform ...]
    (default: all seven: cisco_nx_os_switch_ndm cisco_nx_os_switch_l2s cisco_nx_os_switch_rtr
     cisco_asa_ndm cisco_asa_firewall cisco_asa_vpn cisco_asa_ips)

Rule tables: cisco_nxos_rules.py (NDM, L2S, RTR) and cisco_asa_rules.py (NDM, FW, VPN, IPS). Two-way catalog gate
as in gen_k8s.py: a catalog rule without an entry, or an entry without a catalog rule, aborts generation.

Each entry is a spec (see R below) carrying its Rego bodies, the evidence paths it needs, its green fixture (as a
running-config model plus other facts), a fail mutation and, where DISA's check text states one, a Not Applicable
clause with its own evidence and its own N/A test. Tests are generated with the module: pass, fail, evidence-missing
for EVERY evidence path, Not Applicable where stated, differential probes, empty-input and green-fixture tests.

Status vocabulary: Not_a_Finding, Open, Not_Applicable (where the check text states it, and, as the library's reading
where it states none, where the feature, protocol or role a rule governs is absent from well-formed collected evidence:
feature_na() / decl_na(); a control is not evidenced by an absent feature, so absence is never Not_a_Finding; each
module header names those rules). An attestation is Open
"not attested" until input.attest.<key> is true (gen_k8s.py convention). Two rules are findings by DISA's own text
(CISC-ND-001150 NX-OS NTP MD5, CISC-RT-000660 targeted LDP): they are always Open; RT-000660's severity is computed.

INPUT CONTRACT (one evaluation per device)
  input.config.lines     : `show running-config` output, one string per line, indentation kept, exactly as
                           cisco.nxos.nxos_command / cisco.asa.asa_command return it (stdout_lines[0]).
                           Global commands are read ONLY from top-level (unindented) lines of this list.
  input.config.sections  : built by the collector from the same text: { <block path>: [<direct child lines, trimmed>] }
                           for every line that has indented children. A nested block's path joins the headers with
                           " > ": "router bgp 65000 > neighbor 192.0.2.2", "key chain OSPF_KEY > key 1",
                           "policy-map global_policy > class inspection_default". A header given twice is merged.
                           Block contents are read ONLY from sections. A block absent from sections has no children.
  input.facts.*          : operational facts read with *_command (see each platform's contract below).
  input.declared.*       : site knowledge the check needs (which interfaces are external, which VLANs are user VLANs,
                           which features are required). Absent or wrongly typed -> the rule is Open, evidence missing.
                           An explicit [] is a real declaration ("there are none").
  input.attest.<key>     : a person verified what the key names (documentation / design-plan / PPSM CAL review).
  ASA IPS only: input.firepower.* : the ASA FirePOWER (SFR) policy read from the FMC REST API
                           (cisco.fmcansible fmc_configuration: accesspolicies, accessrules, intrusionpolicies,
                           filepolicies, syslogalerts, emailalerts, updates); shape in cisco_asa_rules.py.
Fail-closed everywhere: a rule whose evidence is absent is Open with detail "<ID>: evidence missing — <path> not
collected"; config absence checks require input.config.lines to be a non-empty list of strings carrying the
"hostname <name>" line every NX-OS / ASA running config prints (anything else is evidence missing).
"""
import difflib, json, os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_k8s import MAIN_TMPL, deep_merge, esc, key_main, key_main_tests   # noqa: E402  (shared machinery; not edited)
from evidence_guard import guard as guard_evidence  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.join(HERE, "..", "..", "benchmarks", "stig")
CATS = os.path.join(HERE, "catalogs")
SEV = {"high": "CAT I", "medium": "CAT II", "low": "CAT III"}
VERIFIED = "2026-12-05"
CFG_LINES, CFG_SECS = ("config", "lines"), ("config", "sections")


# ── running-config model ────────────────────────────────────────────────────────────────────────
# A model is an ordered dict  block path -> [child lines]. A top-level global command is a key with []. A nested
# block "A > B" requires "B" among A's children (added automatically).
def cfg(*items):
    """cfg("logging timestamp", ("line vty", ["exec-timeout 5"]), ...) -> model"""
    m = {}
    for it in items:
        if isinstance(it, str):
            m.setdefault(it, [])
        elif isinstance(it, dict):
            merge_cfg(m, it)
        else:
            k, kids = it
            m.setdefault(k, [])
            for c in kids:
                if c not in m[k]:
                    m[k].append(c)
    for k in list(m):
        if " > " in k:
            parent, last = k.rsplit(" > ", 1)
            m.setdefault(parent, [])
            if last not in m[parent]:
                m[parent].append(last)
    return m


def merge_cfg(a, b):
    for k, kids in b.items():
        a.setdefault(k, [])
        for c in kids:
            if c not in a[k]:
                a[k].append(c)
    return a


def render(m, unit):
    out = []

    def walk(path, depth):
        for c in m.get(path, []):
            out.append(unit * depth + c)
            sub = f"{path} > {c}"
            if sub in m:
                walk(sub, depth + 1)
    for k in m:
        if " > " in k:
            continue
        out.append(k)
        walk(k, 1)
    return out


def sections(m):
    return {k: [c for c in v] for k, v in m.items() if v}


def _descendants(m, key):
    return [k for k in m if k == key or k.startswith(key + " > ")]


def mutate(m, ops):
    """ops on a copy of the model: ("del", key) | ("delc", key, child) | ("addc", key, child) | ("set", key, kids)
    | ("delre", regex) top-level keys matching | ("sub", key, old, new) replace a child"""
    m = json.loads(json.dumps(m))
    for op in ops:
        kind = op[0]
        if kind == "del":
            for k in _descendants(m, op[1]):
                m.pop(k, None)
            if " > " in op[1]:
                p, last = op[1].rsplit(" > ", 1)
                if p in m and last in m[p]:
                    m[p].remove(last)
        elif kind == "delre":
            for k in [k for k in m if " > " not in k and re.search(op[1], k)]:
                for d in _descendants(m, k):
                    m.pop(d, None)
        elif kind == "delc":
            key, child = op[1], op[2]
            if child in m.get(key, []):
                m[key].remove(child)
            for d in _descendants(m, f"{key} > {child}"):
                m.pop(d, None)
        elif kind == "addc":
            m.setdefault(op[1], [])
            if op[2] not in m[op[1]]:
                m[op[1]].append(op[2])
            if " > " in op[1]:
                p, last = op[1].rsplit(" > ", 1)
                m.setdefault(p, [])
                if last not in m[p]:
                    m[p].append(last)
        elif kind == "set":
            m[op[1]] = list(op[2])
            if " > " in op[1]:
                p, last = op[1].rsplit(" > ", 1)
                m.setdefault(p, [])
                if last not in m[p]:
                    m[p].append(last)
        elif kind == "sub":
            m[op[1]] = [op[3] if c == op[2] else c for c in m[op[1]]]
        else:
            raise SystemExit(f"unknown mutation {op!r}")
    return m


def edit(green_m, new_m, unit):
    """the compact edit the test helper _apply replays: line replacements by index plus section set/delete"""
    a, b = render(green_m, unit), render(new_m, unit)
    rep, add = {}, []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=a, b=b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        new = b[j1:j2]
        if i1 == i2:                        # insertion before a[i1]
            if i1 < len(a):
                rep[str(i1)] = new + rep.get(str(i1), [a[i1]])
            else:
                add += new
        else:
            rep[str(i1)] = new
            for i in range(i1 + 1, i2):
                rep[str(i)] = []
    sa, sb = sections(green_m), sections(new_m)
    sset = {k: v for k, v in sb.items() if sa.get(k) != v}
    sdel = [k for k in sa if k not in sb]
    return {"rep": rep, "add": add, "sset": sset, "sdel": sdel}


# ── rule specs ───────────────────────────────────────────────────────────────────────────────────
def R(alts, ev, green=None, bad=None, expect="", kind="machine", obj=None, na=None, na_ev=None, na_case=None,
      na_expect="", permanent=False, sev=None, comment=None, pass_case=None, green_na=False, sev_tests=None,
      na_lib=False):
    """alts: OR of AND-bodies (Rego lines). ev: evidence paths. green: running-config model (cfg(...)).
    obj: other green facts (declared / facts / attest / firepower). bad: list of model mutations, optionally with
    ("obj", patch) entries (object.union onto the green fixture). na: Rego lines of the Not Applicable clause, read
    from na_ev; na_case: mutations giving the N/A state. permanent: a finding by DISA's own text (no pass).
    sev: Rego lines assigning `s` (severity) when it is computed. pass_case: mutations giving the passing state when
    the shared green fixture cannot (the rule is then expected Open on the green fixture).
    na_lib: the N/A clause is the library's reading (the governed feature, protocol or role is absent), not a clause
    DISA's check text states; see feature_na()."""
    return {"alts": alts, "ev": [tuple(e) for e in ev], "green": green or {}, "obj": obj or {}, "bad": bad or [],
            "expect": expect, "kind": kind, "na": na, "na_ev": [tuple(e) for e in (na_ev or [])],
            "na_case": na_case, "na_expect": na_expect, "permanent": permanent, "sev": sev, "comment": comment,
            "pass_case": pass_case, "green_na": green_na, "sev_tests": sev_tests or [], "na_lib": na_lib}


def both(*specs, expect=None, kind=None):
    """AND of specs (bodies cross-multiplied); green and obj merged; bad = first spec's bad"""
    alts = [[]]
    for s in specs:
        alts = [a + b for a in alts for b in s["alts"]]
    ev = []
    for s in specs:
        ev += [e for e in s["ev"] if e not in ev]
    g, o = {}, {}
    for s in specs:
        merge_cfg(g, s["green"])
        deep_merge(o, s["obj"])
    kinds = {s["kind"] for s in specs}
    k = kind or ("machine+attestation" if len(kinds) > 1 or "machine+attestation" in kinds else kinds.pop())
    return R(alts, ev, g, specs[0]["bad"], expect or "; ".join(s["expect"] for s in specs), k, o)


def attest(key, what):
    return R([[f"input.attest.{key} == true"]], [], obj={"attest": {key: True}},
             bad=[("obj", {"attest": {key: False}})], expect=f"input.attest.{key} must be true ({what})",
             kind="attestation")


def plus_attest(spec, key, what):
    """machine check AND a named attestation for the part DISA leaves to a person"""
    s = both(spec, attest(key, what), kind="machine+attestation")
    s["bad"] = spec["bad"]
    return s


HOSTNAME = "hostname example"
MINCFG = [("mincfg",)]   # na_case: the green fixture with a minimal well-formed running config (no feature at all)
MIN_EXPR = 'object.union(json.remove(green_fixture, ["config"]), {"config": {"lines": ["hostname example"], "sections": {}}})'
EMPTY_EXPR = 'object.union(json.remove(green_fixture, ["config"]), {"config": {"lines": [], "sections": {}}})'


def feature_na(spec, feature, absent, ev, present, case=None):
    """Not_Applicable by the library's reading where DISA's check text states no N/A clause: the rule governs a
    feature, protocol or role (`feature`) and `absent` (Rego lines) reads that it is absent from evidence that was
    collected well formed (`ev`: the config parts and declarations it reads; the emitter adds the well-formedness
    guards). `present` (Rego lines) is prepended to every passing alternative, so absence can never reach
    Not_a_Finding, not even when the N/A clause cannot be evaluated. case: mutations giving the N/A state
    (default: a minimal running config)."""
    s = dict(spec)
    s["alts"] = [list(present) + a for a in spec["alts"]]
    s["na"], s["na_ev"], s["na_case"] = list(absent), [tuple(e) for e in ev], case or MINCFG
    s["na_expect"], s["na_lib"] = f"{feature} not configured: requirement not applicable", True
    return s


def decl_na(spec, decl, feature, fn="_decl"):
    """feature_na for a rule whose whole requirement ranges over the declared list input.declared.<decl>: an
    explicit [] (correctly typed) declares that the device has none -> Not_Applicable; the config must still be
    collected well formed."""
    cfgs = [e for e in (CFG_LINES, CFG_SECS) if e in spec["ev"]]
    return feature_na(spec, feature, [f'count({fn}("{decl}")) == 0'], cfgs + [("declared", decl)],
                      [f'count({fn}("{decl}")) > 0'], [("obj", {"declared": {decl: []}})])


def top_line(regex, line, expect, bad=None):
    """a top-level line matching regex exists"""
    return R([[f"_top_has(`{regex}`)"]], [CFG_LINES], cfg(line), bad or [("del", line)], expect)


def no_top(regex, expect, bad_line):
    """no top-level line matches regex (config collected)"""
    return R([[f"_top_none(`{regex}`)"]], [CFG_LINES], {}, [("set", bad_line, [])], expect)


def kid(section, regex, child, expect, bad=None):
    """the block `section` has a child line matching regex"""
    return R([[f'_kid_has("{esc(section)}", `{regex}`)']], [CFG_SECS], cfg((section, [child])),
             bad or [("delc", section, child)], expect)


def py_union(a, b):
    if isinstance(a, dict) and isinstance(b, dict):
        out = dict(a)
        for k, v in b.items():
            out[k] = py_union(a[k], v) if k in a else v
        return out
    return b


# ── Rego helpers (emitted once per module) ──────────────────────────────────────────────────────
HELPERS = r'''
# ── shared helpers ─────────────────────────────────────────────────────────────────────────────
# evidence present: the value exists at the path (an explicit null counts as not collected)
_collected(path) if object.get(input, path, null) != null

# running config: a non-empty list of strings, else undefined (every check reading it then fails)
# and it must read as `show running-config` output: both NX-OS and ASA print an unindented "hostname <name>" line
# in every running config, so a list without one (a fragment, an error message, another command's output) is not
# a running config and leaves every rule reading it Open
_cfg_lines := ls if {
	ls := input.config.lines
	is_array(ls)
	count(ls) > 0
	every l in ls {
		is_string(l)
	}
	some h in ls
	regex.match(`^hostname\s+\S+\s*$`, h)
}

# a collected input.config.lines that is not a well-formed running config counts as evidence missing
_cfg_unusable := [] if _cfg_lines
else := [] if not _collected(["config", "lines"])
else := ["config.lines (not a well-formed running config: a non-empty list of strings with a hostname line)"]

# block children: only beside a well-formed running config (the sections are parsed from it)
_secs := s if {
	_cfg_lines
	s := input.config.sections
	is_object(s)
	every _, v in s {
		is_array(v)
		every c in v {
			is_string(c)
		}
	}
}

_indent(l) := count(l) - count(trim_left(l, " \t"))

# top-level (unindented) lines, trimmed; comment lines ("!") and blank lines dropped
# (defined only on a valid config: a comprehension over an undefined value would be [], and every absence check
# would then pass on missing evidence)
_top := t if {
	ls := _cfg_lines
	t := [trim_space(l) |
		some l in ls
		_indent(l) == 0
		trim_space(l) != ""
		not startswith(trim_space(l), "!")
	]
}

# "a line matching X exists" / "no line matching X" (the latter only on a collected config)
_top_has(re) if {
	some l in _top
	regex.match(re, l)
}

_top_none(re) if {
	t := _top
	every l in t {
		not regex.match(re, l)
	}
}

_top_matching(re) := [l | some l in t; regex.match(re, l)] if t := _top

# block children (trimmed); a block absent from sections has none (sections must be collected)
_kids(key) := object.get(_secs, key, [])

_kid_has(key, re) if {
	some c in _kids(key)
	regex.match(re, c)
}

_kid_none(key, re) if {
	k := _kids(key)
	every c in k {
		not regex.match(re, c)
	}
}

_kids_matching(key, re) := [c | some c in ks; regex.match(re, c)] if ks := _kids(key)

# section paths matching a regex
_sec_keys(re) := [k | some k in object.keys(ss); regex.match(re, k)] if ss := _secs

# explicit numeric conversion: digits only (no sign, no fraction), else undefined and the check fails
_num(s) := to_number(s) if {
	is_string(s)
	regex.match(`^[0-9]+$`, s)
}

# capture group 1 of the first match
_cap(re, s) := m[0][1] if {
	m := regex.find_all_string_submatch_n(re, s, 1)
	count(m) == 1
}

# whitespace-split words
_words(s) := [w | some w in split(trim_space(s), " "); w != ""]

# declarations: a list of strings, else undefined
_decl(name) := v if {
	v := input.declared[name]
	is_array(v)
	every x in v {
		is_string(x)
	}
}

# interfaces: the "interface <name>" header for a declared name (case-insensitive, must exist in the config)
_intf_key(name) := ks[0] if {
	ks := [h | some h in _top; lower(h) == lower(concat(" ", ["interface", name]))]
	count(ks) == 1
}

# every declared interface of <decl> exists and has a child matching re
_decl_intfs_have(decl, re) if {
	names := _decl(decl)
	every n in names {
		_kid_has(_intf_key(n), re)
	}
}

# every declared interface of <decl> exists and has no child matching re
_decl_intfs_lack(decl, re) if {
	names := _decl(decl)
	every n in names {
		_kid_none(_intf_key(n), re)
	}
}

# every interface block named in the config
_intf_headers := [h | some h in t; startswith(h, "interface ")] if t := _top

# NX-OS ACL entries of "ip access-list <name>" (or "ip access-list extended <name>"), sequence numbers and remarks dropped
_acl(name) := [regex.replace(c, `^[0-9]+\s+`, "") |
	some k in [concat(" ", ["ip access-list", name]), concat(" ", ["ip access-list extended", name])]
	some c in _kids(k)
	not regex.match(`^([0-9]+\s+)?remark\b`, c)
]

_acl_defined(name) if count(_acl(name)) > 0

# the ACL applied to an interface block in a direction ("in" / "out")
_intf_acl(key, dir) := _cap(sprintf(`^ip access-group (\S+) %s$`, [dir]), c) if {
	cs := _kids_matching(key, sprintf(`^ip access-group \S+ %s$`, [dir]))
	count(cs) == 1
	c := cs[0]
}

# the last entry denies everything (and logs, when log is required)
_acl_ends_deny_all(name) if {
	es := _acl(name)
	count(es) > 0
	regex.match(`^deny ip any any(\s|$)`, es[count(es) - 1])
}

_acl_ends_deny_all_log(name) if {
	_acl_ends_deny_all(name)
	es := _acl(name)
	regex.match(`\blog$`, es[count(es) - 1])
}

# every deny entry carries "log"
_acl_denies_log(name) if {
	es := _acl(name)
	count(es) > 0
	every e in es {
		_deny_logged(e)
	}
}

_deny_logged(e) if not startswith(e, "deny ")

_deny_logged(e) if {
	startswith(e, "deny ")
	regex.match(`\blog$`, e)
}

# whitespace-normalised text
_norm_ws(s) := concat(" ", _words(s))
'''


# ASA helpers: not emitted into NX-OS modules; ASA tables pass them through their platform's "helpers".
ASA_HELPERS = r'''
# ASA: entries of "access-list <name> ..." (remarks dropped), text after the name
_asa_acl(name) := [substring(l, count(p), -1) |
	p := concat("", ["access-list ", name, " "])
	some l in _top
	startswith(l, p)
	not regex.match(`^remark\b`, substring(l, count(p), -1))
]

# ASA: the ACL bound inbound to an interface by its nameif
_asa_acl_in(nameif) := _cap(sprintf(`^access-group (\S+) in interface %s$`, [nameif]), ls[0]) if {
	ls := _top_matching(sprintf(`^access-group \S+ in interface %s$`, [nameif]))
	count(ls) == 1
}

_asa_ends_deny_all(name) if {
	es := _asa_acl(name)
	count(es) > 0
	regex.match(`^extended deny ip any(4)? any(4)?(\s|$)`, es[count(es) - 1])
}

_asa_ends_deny_all_log(name) if {
	_asa_ends_deny_all(name)
	es := _asa_acl(name)
	regex.match(`\blog(\s.*)?$`, es[count(es) - 1])
}

# ASA: every deny entry of every ACL carries "log"
_asa_all_denies_logged if {
	t := _top
	es := [l | some l in t; regex.match(`^access-list \S+ extended deny `, l)]
	every e in es {
		regex.match(`\blog(\s.*)?$`, e)
	}
}
'''


# ── emission ─────────────────────────────────────────────────────────────────────────────────────
def rego_ident(sid):
    return "r_" + re.sub(r"[^a-z0-9]+", "_", sid.lower()).strip("_")


def rego_list(paths):
    return "[" + ", ".join(json.dumps(list(p)) for p in paths) + "]"


def ind(body):
    out = []
    for b in body:
        first, *rest = b.split("\n")
        out += ["\t" + first] + rest
    return out


def split_bad(bad):
    ops = [b for b in bad if b[0] != "obj"]
    patch = {}
    for b in bad:
        if b[0] == "obj":
            patch = py_union(patch, b[1])
    return ops, patch


def _typ(v):
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, (int, float)):
        return "whole number"
    if isinstance(v, str):
        return "string"
    if isinstance(v, dict):
        return "object"
    if all(isinstance(x, str) for x in v):
        return "list of strings"
    if all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in v):
        return "list of whole numbers"
    return "list of objects"


def fact_paths(rules):
    """every non-config fact path a rule reads (its evidence paths and its fixture facts), with type and example"""
    out = {}
    for sid in sorted(rules):
        s = rules[sid]
        paths = {".".join(e): None for e in s["ev"] + s["na_ev"] if e[0] != "config"}
        for root, sub in s["obj"].items():
            for k, v in sub.items():
                paths[f"{root}.{k}"] = v
        for pth, v in paths.items():
            if v is None:
                v = s["obj"]
                for k in pth.split("."):
                    v = v.get(k) if isinstance(v, dict) else None
            ex = json.dumps(v) if v is not None else "(see rule)"
            if len(ex) > 60:
                ex = ex[:57] + "..."
            t = _typ(v) if v is not None else "see rule"
            if pth in out:
                out[pth][2].append(sid)
            else:
                out[pth] = (t, ex, [sid])
    return out


def emit(key, P):
    cat = json.load(open(os.path.join(CATS, f"{key}.json")))
    by = {r["stig_id"]: r for r in cat["rules"]}
    rules = P["rules"]
    # the sections are parsed from the running config: a rule (or N/A clause) reading them also needs the config
    # lines, so that its well-formedness test (a hostname line) gates it and their absence is evidence missing
    for s in rules.values():
        for f in ("ev", "na_ev"):
            if CFG_SECS in s[f] and CFG_LINES not in s[f]:
                s[f] = [CFG_LINES] + list(s[f])
    missing = [sid for sid in rules if sid not in by]
    if missing:
        raise SystemExit(f"{key}: rule IDs not in the catalog: {missing}")
    uncovered = [sid for sid in by if sid not in rules]
    if uncovered:
        raise SystemExit(f"{key}: catalog rules without logic: {uncovered}")
    bench, ver = cat["benchmark"], cat["version"]
    release = f"Release: {cat['release']} Benchmark Date: {cat['release_date']}"
    pkg, unit = P["pkg"], P["unit"]
    outdir = os.path.join(REPO, key)
    os.makedirs(os.path.join(outdir, "tests"), exist_ok=True)
    n_att = sum(1 for s in rules.values() if s["kind"] == "attestation")
    n_mix = sum(1 for s in rules.values() if s["kind"] == "machine+attestation")
    n_mac = len(rules) - n_att - n_mix
    n_na = sum(1 for s in rules.values() if s["na"] and not s["na_lib"])
    na_lib = sorted(sid for sid, s in rules.items() if s["na_lib"])
    cat1 = sum(1 for sid in rules if by[sid]["severity"] == "high")
    perm = sorted(sid for sid, s in rules.items() if s["permanent"])
    green_open = sorted(sid for sid, s in rules.items() if s["permanent"] or (s["pass_case"] and not s["green_na"]))
    meta = ["# METADATA", f'# title: "DISA STIG — {esc(bench)}"', "# custom:", "#   class: security",
            f"#   framework: stig_{key}", "#   source: disa", f"#   domains: {P['domains']}"]

    # green fixture
    gm, gobj = cfg(HOSTNAME), {}   # every running config carries its hostname line (the well-formedness test)
    for sid in sorted(rules):
        merge_cfg(gm, rules[sid]["green"])
        deep_merge(gobj, rules[sid]["obj"], sid)
    green = dict(gobj)
    green["config"] = {"lines": render(gm, unit), "sections": sections(gm)}
    for k, v in P.get("base", {}).items():
        green.setdefault(k, v)

    lines = meta + [f"package stig.{pkg}.core", "",
                    f"# DISA STIG — {bench}", f"# {ver} | {release}",
                    f"# {len(rules)} rules — every rule in the catalog ({cat1} CAT I): {n_mac} machine-checked,",
                    f"# {n_mix} machine-checked plus a named attestation, {n_att} attestation-only (DISA's check is a",
                    f"# documentation, design-plan or interview review). {n_na} rules carry the Not Applicable clause",
                    "# their check text states. IDs, severities and titles from the DISA XCCDF, verified " + VERIFIED + ".",
                    "# Generated by tools/stig_generators/gen_cisco.py (tables cisco_nxos_rules.py / cisco_asa_rules.py);",
                    "# regenerate, do not hand-edit.",
                    "# FAIL-CLOSED: a rule whose evidence is absent is Open with detail",
                    '# "<STIG-ID>: evidence missing — <path> not collected"; attestations are Open until',
                    "# input.attest.<key> is true."]
    if na_lib:
        lines += ["# Not_Applicable by the library's reading, where DISA's check text states no N/A clause: the rule governs",
                  "# a feature, protocol or role that the collected, well-formed evidence shows absent (or that a",
                  "# correctly typed declaration says the device does not have). A Not_a_Finding would count toward",
                  "# 'satisfied' on the 800-53 spine although nothing was evidenced; absent, partial or wrongly typed",
                  "# evidence stays Open. Rules: " + ", ".join(na_lib) + "."]
    if perm:
        lines.append(f"# Findings by DISA's own text (always Open): {', '.join(perm)}.")
    if len(green_open) > len(perm):
        lines.append(f"# Open on the shared test fixture by design (tested with their own passing case): "
                     f"{', '.join(x for x in green_open if x not in perm)}.")
    lines += ["#", "# Input contract:"] + ["#   " + l.rstrip() for l in P["contract"].strip("\n").split("\n")]
    lines += ["#", "# Fact paths the rules read (generated from the rule table: type, fixture example, rules):"]
    for path, (typ, ex, sids) in sorted(fact_paths(rules).items()):
        lines.append(f"#   input.{path} : {typ}, e.g. {ex} — {', '.join(sids)}")
    lines += ["", "import rego.v1", HELPERS.rstrip(), ""]
    if P.get("helpers"):
        lines += [P["helpers"].strip("\n"), ""]

    finds, tests = [], []
    for sid in sorted(rules):
        s, r = rules[sid], by[sid]
        i, sev = rego_ident(sid), SEV[r["severity"]]
        title = esc(" ".join(r["title"].split())[:220])
        lines.append(f"# {sid} | {r['vuln_id']} | {sev} | {s['kind']}")
        if s["comment"]:
            lines += ["# " + c for c in s["comment"].split("\n")]
        miss = f'[concat(".", p) | some p in {rego_list(s["ev"])}; not _collected(p)]'
        if CFG_LINES in s["ev"]:
            miss = f"array.concat({miss}, _cfg_unusable)"
        lines += [f"missing_{i} := {miss}" if s["ev"] else f"missing_{i} := []", "", f"default {i} := false", ""]
        # a rule reading the config requires it to be well formed (a list of strings / an object of string
        # lists), not only present, so that no absence or "every" check passes vacuously on malformed evidence
        guard = (["_cfg_lines"] if CFG_LINES in s["ev"] else []) + (["_secs"] if CFG_SECS in s["ev"] else [])
        for alt in ([] if s["permanent"] else s["alts"]):
            lines += [i + " if {", f"\tcount(missing_{i}) == 0"] + ["\t" + g for g in guard] + ind(alt) + ["}", ""]
        if s["na"]:
            # the N/A clause gets the same well-formedness guards as the rule (a comprehension over an undefined
            # helper is [], so an absence test would otherwise hold on malformed or partial config)
            nguard = (["_cfg_lines"] if CFG_LINES in s["na_ev"] else []) + (["_secs"] if CFG_SECS in s["na_ev"] else [])
            lines += [f"default na_{i} := false", "", f"na_{i} if {{"]
            lines += [f"\t_collected({json.dumps(list(p))})" for p in s["na_ev"]] + ["\t" + g for g in nguard]
            lines += ind(s["na"]) + ["}", ""]
            lines += [f'status_{i} := "Not_Applicable" if na_{i}', "", f'else := "Not_a_Finding" if {i}', "",
                      'else := "Open"', "",
                      f'detail_{i} := "{sid}: Not_Applicable — {esc(s["na_expect"])}" if na_{i}', "",
                      f'else := "{sid}: Not_a_Finding" if {i}', ""]
        else:
            lines += [f'status_{i} := "Not_a_Finding" if {i}', "", 'else := "Open"', "",
                      f'detail_{i} := "{sid}: Not_a_Finding" if {i}', ""]
        fail_word = "not attested" if s["kind"] == "attestation" else ("finding by DISA's own text" if s["permanent"] else "check failed")
        lines += [f'else := sprintf("%s: evidence missing — %s not collected", ["{sid}", concat(", ", missing_{i})]) if count(missing_{i}) > 0', "",
                  f'else := "{sid}: {fail_word} — {esc(s["expect"])}"', ""]
        sev_ref = f'"{sev}"'
        if s["sev"]:
            lines += [f"severity_{i} := s if {{"] + ind(s["sev"]) + ["}", "", f'else := "{sev}"', ""]
            sev_ref = f"severity_{i}"
        lines += [f"finding_{i} := {{", f'\t"vuln_id": "{r["vuln_id"]}",', f'\t"stig_id": "{sid}",',
                  f'\t"severity": {sev_ref},', f'\t"rule_title": "{title}",', f'\t"check_type": "{s["kind"]}",',
                  f'\t"status": status_{i},', f'\t"detail": detail_{i},', "}", ""]
        finds.append(f"finding_{i}")

        # tests
        def tcase(name, expr, want, contains=None):
            t = [f"test_{i}_{name} if {{", f"\tfs := {pkg}.core.findings with input as {expr}",
                 "\tsome f in fs", f'\tf.stig_id == "{sid}"', f'\tf.status == "{want}"']
            if contains:
                t.append(f'\tcontains(f.detail, "{esc(contains)}")')
            return t + ["}", ""]

        def mexpr(ops, patch=None):
            e = "green_fixture"
            if ops == MINCFG:
                e = MIN_EXPR
            elif ops:
                nm = mutate(gm, ops)
                ed = edit(gm, nm, unit)
                if ed == {"rep": {}, "add": [], "sset": {}, "sdel": []}:
                    raise SystemExit(f"{key} {sid}: mutation {ops!r} changes nothing")
                e = f"_apply(green_fixture, {json.dumps(ed)})"
            if patch:
                e = f"object.union({e}, {json.dumps(patch)})"
            return e
        if s["permanent"]:
            tests += tcase("open_on_green", "green_fixture", "Open", fail_word)
        else:
            if s["pass_case"]:
                o2, p2 = split_bad(s["pass_case"])
                tests += tcase("na_on_green" if s["green_na"] else "open_on_green", "green_fixture",
                               "Not_Applicable" if s["green_na"] else "Open", None if s["green_na"] else fail_word)
                tests += tcase("pass", mexpr(o2, p2), "Not_a_Finding")
            else:
                tests += tcase("pass", "green_fixture", "Not_a_Finding")
            ops, patch = split_bad(s["bad"])
            if not ops and not patch:
                raise SystemExit(f"{key} {sid}: no fail mutation")
            if s["pass_case"]:
                o2, p2 = split_bad(s["pass_case"])
                ops, patch = o2 + ops, py_union(p2, patch)   # the fail state = the passing state + the fail mutation
            tests += tcase("fail", mexpr(ops, patch), "Open", fail_word)
        base = "green_fixture"
        if s["pass_case"]:
            base = mexpr(*split_bad(s["pass_case"]))
        for n, p in enumerate(s["ev"]):
            tests += tcase(f"evidence_missing_{n}", f'json.remove({base}, ["{"/".join(p)}"])', "Open",
                           "evidence missing")
        for n, (ops, want) in enumerate(s["sev_tests"]):
            o3, p3 = split_bad(ops)
            tests += [f"test_{i}_severity_{n} if {{",
                      f"\tf := {pkg}.core.finding_{i} with input as {mexpr(o3, p3)}", f'\tf.severity == "{want}"', "}", ""]
        if s["na"] and not s["green_na"]:
            ops, patch = split_bad(s["na_case"])
            tests += tcase("not_applicable", mexpr(ops, patch), "Not_Applicable")
        if s["na_lib"]:
            # the library's N/A needs its evidence: each piece removed from the N/A state, an empty running config,
            # and a wrongly typed declaration all stay Open (nothing passes, nothing becomes Not_Applicable)
            nst = "green_fixture" if s["green_na"] else mexpr(*split_bad(s["na_case"]))
            tests += tcase("not_applicable_detail", nst, "Not_Applicable", "not configured: requirement not applicable")
            for n, p in enumerate(s["na_ev"]):
                tests += tcase(f"na_evidence_missing_{n}", f'json.remove({nst}, ["{"/".join(p)}"])', "Open")
            if CFG_LINES in s["na_ev"] or CFG_SECS in s["na_ev"]:
                tests += tcase("empty_config_open", EMPTY_EXPR.replace("green_fixture", nst), "Open")
            for n, p in enumerate(e for e in s["na_ev"] if e[0] == "declared"):
                tests += tcase(f"na_wrong_type_{n}", f'object.union({nst}, {json.dumps(py_union({}, {p[0]: {p[1]: "none"}}))})',
                               "Open")
    for n, (sid, ops, want) in enumerate(P.get("probes", []), 1):
        if sid not in rules:
            raise SystemExit(f"{key}: probe for unknown rule {sid}")
        o, patch = split_bad(ops)
        if o == [("emptycfg",)]:
            expr = EMPTY_EXPR
        elif o == MINCFG:
            expr = MIN_EXPR if not patch else f"object.union({MIN_EXPR}, {json.dumps(patch)})"
        else:
            nm = mutate(gm, o) if o else gm
            ed = edit(gm, nm, unit)
            expr = f"_apply(green_fixture, {json.dumps(ed)})" if o else "green_fixture"
            if patch:
                expr = f"object.union({expr}, {json.dumps(patch)})"
        tests += [f"test_probe_{n:02d}_{rego_ident(sid)} if {{", f"\tfs := {pkg}.core.findings with input as {expr}",
                  "\tsome f in fs", f'\tf.stig_id == "{sid}"', f'\tf.status == "{want}"', "}", ""]

    lines += ["findings := ["] + [f"\t{f}," for f in finds] + ["]", "", "default compliant := false", "",
              'compliant if count([f | some f in findings; f.status == "Open"]) == 0']
    open(os.path.join(outdir, "core.rego"), "w").write("\n".join(lines) + "\n")

    o = meta[:1] + [f'# title: "DISA STIG — {esc(bench)} — Master Aggregator"'] + meta[2:] + [
        f"package stig.{pkg}", "",
        f"# DISA STIG — {bench} — Master Aggregator", f"# {ver} | {release}",
        f"# Coverage: {len(rules)} of {len(cat['rules'])} rules ({cat1} CAT I): {n_mac} machine-checked,",
        f"# {n_mix} machine-checked plus a named attestation, {n_att} attestation-only.",
        f"# Rule IDs verified against the DISA XCCDF on {VERIFIED} (tools/stig_generators/gen_cisco.py).",
        "", "import rego.v1", "", f"import data.stig.{pkg}.core", "",
        "all_findings := core.findings", "",
        'open_findings := [f | some f in all_findings; f.status == "Open"]', "",
        'cat_i_open := [f | some f in open_findings; f.severity == "CAT I"]', "",
        'not_applicable := [f | some f in all_findings; f.status == "Not_Applicable"]', "",
        "default overall_compliant := false", "", "overall_compliant if count(cat_i_open) == 0", "",
        "default fully_compliant := false", "", "fully_compliant if count(open_findings) == 0", "",
        "stig_assessment := {", '\t"metadata": {',
        f'\t\t"stig_title": "{esc(bench)}",', f'\t\t"version": "{ver}",', f'\t\t"release": "{esc(release)}",',
        f'\t\t"platform": "{esc(P["platform"])}",',
        '\t\t"assessed_host": object.get(input, ["system_info", "hostname"], "unknown"),', "\t},",
        '\t"summary": {', '\t\t"total_findings": count(all_findings),', '\t\t"open": count(open_findings),',
        '\t\t"not_applicable": count(not_applicable),',
        '\t\t"not_a_finding": (count(all_findings) - count(open_findings)) - count(not_applicable),',
        '\t\t"cat_i_open": count(cat_i_open),',
        '\t\t"overall_compliant": overall_compliant,', '\t\t"fully_compliant": fully_compliant,', "\t},",
        '\t"findings": all_findings,', "}", "",
        "# Uniform library entrypoint contract (consumed by the .main alias's",
        "# fail-closed gate): total_controls + open_findings are required.",
        "compliance_report := {",
        "\t# every rule's DISA status (Not_a_Finding, Open, Not_Applicable), for rollups such as",
        "\t# crosswalk.correlation; violations stay the open findings",
        '\t"rule_results": [{"rule": f.stig_id, "status": f.status} | some f in all_findings],',
        "\t# Cisco rule ids are shared between STIGs (CISC-ND-* is in the IOS XE and the NX-OS NDM STIG):",
        "\t# crosswalk.correlation reads this to pick the STIG's own 800-53 mapping for a shared id",
        f'\t"benchmark": "stig_{key}",',
        '\t"total_controls": count(all_findings),', '\t"open_findings": open_findings,',
        '\t"passed_controls": count(all_findings) - count(open_findings),', '\t"failed_controls": count(open_findings),',
        '\t"compliant": fully_compliant,', "}"]
    open(os.path.join(outdir, f"stig_{key}_complete.rego"), "w").write("\n".join(o) + "\n")

    # a config without its hostname line is not `show running-config` output: every rule reading the config is Open
    # with evidence missing (unless its N/A clause reads no config), and no feature-absent N/A is granted on it
    cfg_rules = sorted(sid for sid, s in rules.items()
                       if CFG_LINES in s["ev"] and (not s["na"] or CFG_LINES in s["na_ev"]))
    na_cfg = sorted(sid for sid, s in rules.items() if s["na"] and CFG_LINES in s["na_ev"])
    nohost = []
    if cfg_rules:
        nohost += ["# a running config without its hostname line is not well formed: rules reading it are Open, evidence missing",
                   "test_config_without_hostname_line_leaves_config_rules_open if {",
                   '\tg := object.union(green_fixture, {"config": {"lines": [l | some l in green_fixture.config.lines; '
                   'not startswith(l, "hostname ")]}})',
                   f"\tfs := {pkg}.core.findings with input as g",
                   f"\tsids := {json.dumps(cfg_rules)}",
                   "\tevery sid in sids {", "\t\tsome f in fs", "\t\tf.stig_id == sid", '\t\tf.status == "Open"',
                   '\t\tcontains(f.detail, "evidence missing")', "\t}", "}", "",
                   "test_hostname_line_must_name_the_device if {",
                   '\tg := _apply(green_fixture, {"rep": {"0": ["hostname"]}, "add": [], "sset": {}, "sdel": []})',
                   f"\tfs := {pkg}.core.findings with input as g",
                   f"\tsids := {json.dumps(cfg_rules)}",
                   "\tevery sid in sids {", "\t\tsome f in fs", "\t\tf.stig_id == sid", '\t\tf.status == "Open"', "\t}", "}", ""]
    if na_cfg:
        nohost += ["# the minimal N/A state without its hostname line: no rule is Not_Applicable or Not_a_Finding on it",
                   "test_minimal_config_without_hostname_is_never_not_applicable if {",
                   f"\tg := {MIN_EXPR.replace(json.dumps(HOSTNAME), json.dumps('version 9.3(8)'))}",
                   f"\tfs := {pkg}.core.findings with input as g",
                   f"\tsids := {json.dumps(na_cfg)}",
                   "\tevery sid in sids {", "\t\tsome f in fs", "\t\tf.stig_id == sid", '\t\tf.status == "Open"', "\t}", "}", ""]
    gs = json.dumps(green, indent="\t").replace("\n", "\n\t")
    permset = "{" + ", ".join(f'"{p}"' for p in green_open) + "}" if green_open else "set()"
    t = [f"package stig.{pkg}_test", "", "import rego.v1", "", f"import data.stig.{pkg}", "",
         "# Generated by tools/stig_generators/gen_cisco.py: per rule a pass, a fail and an evidence-missing test for",
         "# every evidence path, a Not Applicable test where the check text states the clause (and, for the library's",
         "# own feature-absent N/A, tests that missing, empty or wrongly typed evidence stays Open), differential probes,",
         "# and the empty-input / green-fixture tests.", "",
         f"green_fixture := {gs}", "",
         "# replay a generated edit on the green fixture: config line replacements by index, appended lines, and",
         "# sections set / deleted, so lines and sections stay the same configuration",
         "_apply(g, e) := object.union(object.remove(g, [\"config\"]), {\"config\": {",
         '\t"lines": array.concat([x | some i, l in g.config.lines; some x in _rep(e, i, l)], e.add),',
         '\t"sections": object.union(object.remove(g.config.sections, e.sdel), e.sset),', "}})", "",
         "_rep(e, i, l) := r if {", "\tr := e.rep[format_int(i, 10)]", "}", "", "else := [l]", "",
         "test_report_wellformed_on_empty_input if {", f"\treport := {pkg}.stig_assessment with input as {{}}",
         "\tis_object(report)", f"\treport.summary.total_findings == {len(rules)}", "}", "",
         "test_every_finding_open_on_empty_input if {", f"\tfs := {pkg}.core.findings with input as {{}}",
         f"\tcount(fs) == {len(rules)}", '\tcount([f | some f in fs; f.status != "Open"]) == 0', "}", "",
         "test_green_fixture_closes_every_rule_but_the_permanent_findings if {",
         f"\treport := {pkg}.stig_assessment with input as green_fixture",
         f"\treport.summary.total_findings == {len(rules)}",
         f'\t{{f.stig_id | some f in report.findings; f.status == "Open"}} == {permset}', "}", "",
         "test_main_fail_closed_on_empty_input if {", f"\trep := data.stig.{pkg}.main.compliance_report with input as {{}}",
         "\trep.compliant == false", "\trep.facts_supplied == false", f"\trep.failed_controls == {len(rules)}", "}", "",
         "test_main_on_green_fixture if {", f"\trep := data.stig.{pkg}.main.compliance_report with input as green_fixture",
         f"\trep.compliant == {'false' if green_open else 'true'}", f"\trep.violation_count == {len(green_open)}",
         f"\tcount(rep.rule_results) == {len(rules)}", "}", ""] + key_main_tests(key, len(green_open)) + [
         "test_main_partial_input_is_not_compliant if {",
         f'\trep := data.stig.{pkg}.main.compliance_report with input as {{"declared": {{}}}}',
         "\trep.compliant == false", "\trep.facts_supplied == true", "}", ""] + nohost + tests
    open(os.path.join(outdir, "tests", f"test_stig_{key}.rego"), "w").write("\n".join(t).rstrip() + "\n")

    mmeta = "\n".join(meta[:1] + [f'# title: "Wrapper exposing the {P["platform"]} STIG compliance report at the package path"'] + meta[2:])
    open(os.path.join(outdir, f"stig_{key}_main.rego"), "w").write(
        MAIN_TMPL.format(name=P["platform"], pkg=pkg, meta=mmeta).replace("gen_k8s.py", "gen_cisco.py"))
    open(os.path.join(outdir, f"stig_{key}_key_main.rego"), "w").write(key_main(meta, key, pkg, "gen_cisco.py"))
    subprocess.run(["opa", "fmt", "-w", outdir], check=True)
    guard_evidence(outdir)
    print(f"{key}: {len(rules)} of {len(cat['rules'])} rules ({cat1} CAT I): {n_mac} machine, {n_mix} machine+attestation, "
          f"{n_att} attestation-only, {n_na} with an N/A clause; {ver} {cat['release_date']}")


# Platform registry: every rule-table module listed here (or matching cisco_asa_*.py beside this file) exposes
# PLATFORMS = {<catalog key>: {pkg, platform, domains, unit, rules, contract, helpers, probes}}.
TABLE_MODULES = ["cisco_nxos_rules", "cisco_nxos_rtr", "cisco_asa_rules"]


def platforms():
    import glob, importlib
    mods = list(TABLE_MODULES)
    for f in sorted(glob.glob(os.path.join(HERE, "cisco_asa_*.py"))):
        m = os.path.basename(f)[:-3]
        if m not in mods:
            mods.append(m)
    out = {}
    for m in mods:
        if not os.path.exists(os.path.join(HERE, m + ".py")):
            continue
        for k, v in getattr(importlib.import_module(m), "PLATFORMS", {}).items():
            if k in out:
                raise SystemExit(f"platform {k} registered twice ({m})")
            out[k] = v
    return out


if __name__ == "__main__":
    P = platforms()
    for k in (sys.argv[1:] or list(P)):
        if k not in P:
            raise SystemExit(f"unknown platform {k}; known: {', '.join(P)}")
        emit(k, P[k])
