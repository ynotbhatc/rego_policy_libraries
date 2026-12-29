#!/usr/bin/env python3
"""Google Chrome, Microsoft Edge and Microsoft Office 365 ProPlus STIG modules: every rule in the catalog.

    PATH=<dir holding opa>:$PATH python3 tools/stig_generators/gen_browsers_office.py            # all three
    python3 tools/stig_generators/gen_browsers_office.py google_chrome                           # one (catalog key)

These three STIGs are registry-policy checks written in prose, not in the "Registry Hive / Value Name / Value"
blocks gen_windows.derive() reads (Chrome and Edge describe a policy and a registry path / value in sentences;
Office states the PASSING value per HKCU/HKLM policy key: "If the value X is REG_DWORD = N, this is not a
finding", so anything else is a finding). gen_windows' parser therefore matches nothing here; its emission
helpers are imported (rego_ident, esc, write_module, opa_fmt, COVERAGE handling) and the parsing is this file's.

The logic table below (RULES) is the reviewed source: one entry per catalog rule, written against that rule's
own check text. Two gates run before anything is written:
  - two-way catalog gate: a catalog rule with no entry, or an entry with no catalog rule, aborts;
  - check-text gate: every key path, value name and expected number an entry reads must appear in the rule's
    check text, and each platform's sentence extractor (EXTRACT) re-derives the simple rules: an entry built
    with D() and no `hand=` reason must equal what the extractor reads from the text, and a rule whose text has
    a clause the extractor does not consume (absent allowed, "also acceptable", "both", "installed", Not
    Applicable, notes, optional, bounds, JSON, lists) must be a hand entry with its reason. A rule is never
    half-derived.

Input contract (all three platforms; one evaluation per Windows host):
  input.registry[<key path>] = {"exists": true, "values": {<value name>: <data>}} | {"exists": false}
      HKLM keys, one record per key a rule reads, shaped like ansible.windows.win_reg_stat's result
      (`exists`, and `properties` flattened to name -> value data). REG_DWORD data is a JSON number, REG_SZ a
      string. Keys and value names are matched case-insensitively (as Windows does); a key or value name
      reported twice under different case is evidence invalid. A key the rules read that is not in the map
      was not collected (evidence missing); absence is only ever {"exists": false}.
      List policies (Chrome / Edge allow and block lists) are a subkey whose values are named 1, 2, 3 ...
  input.user_hives = [{"sid": "S-1-5-21-...", "registry": {<HKCU key path>: <record as above>}}]
      Office's User Configuration policies live in each user's hive. The collector reads every interactive
      user profile's hive (win_reg_stat on HKU\\<SID>\\Software\\Policies\\..., loading NTUSER.DAT for users not
      logged on) and reports the keys under their HKCU\\ names. An HKCU rule passes only when the list is
      non-empty and EVERY hive passes; its detail names the failing SIDs.
  input.attest.<key> == true
      a person's verification (only the boolean true counts). Not Applicable clauses read
      input.attest.system_on_siprnet (Chrome / Edge) and input.attest.outlook_client_not_used (Office);
      absence of the attestation is never Not Applicable.
  Platform facts (named per platform in PLATFORMS below): the installed browser version with a supported-version
  floor and its source, and Office's installed programs.
"""
import copy, json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_windows import rego_ident, esc, write_module, opa_fmt  # noqa: E402
from evidence_guard import guard as guard_evidence  # noqa: E402
from gen_k8s import ALIAS_TMPL  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
STIG = os.path.join(HERE, "..", "..", "benchmarks", "stig")
CATS = os.path.join(HERE, "catalogs")
SEV = {"high": "CAT I", "medium": "CAT II", "low": "CAT III"}
VERIFIED = "2026-12-05"

SID1 = "S-1-5-21-1000000000-1000000000-1000000000-1001"
SID2 = "S-1-5-21-1000000000-1000000000-1000000000-1002"


# ── key spelling ───────────────────────────────────────────────────────────────────────────────────
def canon(path):
    """One spelling per key: DISA spells the same key several ways (AC-000001 vs AC-000003). Matching in the
    policy is case-insensitive, so the fixture and the contract use the lower-case path behind an upper-case hive."""
    p = re.sub(r"\s*\\\s*", r"\\", path.strip()).rstrip(".").rstrip("\\")
    hive, _, rest = p.partition("\\")
    hive = {"HKEY_LOCAL_MACHINE": "HKLM", "HKEY_CURRENT_USER": "HKCU"}.get(hive.upper(), hive.upper())
    if hive not in ("HKLM", "HKCU"):
        raise SystemExit(f"unknown hive in {path!r}")
    return hive + "\\" + rest.lower()


def scope_of(key):
    return key.split("\\", 1)[0]


def q(s):
    return json.dumps(s)


# ── spec constructors ──────────────────────────────────────────────────────────────────────────────
# A spec:
#   keys     static registry keys the rule reads (evidence: each must be collected)
#   reads    (key, value name, "dword"|"sz") reads checked for type / duplicates (evidence invalid)
#   m_alts   machine condition, a list of alternative bodies over `reg` (one registry: input.registry for HKLM,
#            each user hive's registry for HKCU); scope None = bodies over input with no registry
#   p_alts   alternative passing bodies over `reg` (applied like m_alts); g_alts: global passing bodies
#   attest   [(key, what the person verified)] required with the machine condition
#   na       (attest key, text) Not Applicable clause
#   extra    non-registry evidence: [(dotted path, rego validity condition on that path, description)]
#   green    {"registry": {key: {name: value} | None(absent)}, "top": {...}} the passing state
#   tests    [(name, input-expression-kind, args..., status, detail substring)]
def spec(kind="machine", **kw):
    s = dict(keys=[], reads=[], m_alts=[], p_alts=[], g_alts=[], attest=[], na=None, extra=[], green={"registry": {}, "top": {}},
             tests=[], hand=None, auto=None, expect="", kind=kind, dyn_keys=None, invalid_expr=None, scope=None, verify=[])
    s.update(kw)
    return s


def _num_tests(key, name, good, bad, absent_ok):
    """pass on the green fixture, the wrong values, the right number as text, the value and the key absent, the key
    not collected"""
    t = []
    for b in bad:
        t.append(("set", key, name, b, "Open", "check failed"))
    t.append(("set", key, name, str(good), "Open", "evidence invalid"))
    t.append(("set", key, name, True, "Open", "evidence invalid"))
    t.append(("del", key, name, None, "Not_a_Finding" if absent_ok else "Open", "Not_a_Finding" if absent_ok else "check failed"))
    t.append(("absent", key, None, None, "Not_a_Finding" if absent_ok else "Open", "Not_a_Finding" if absent_ok else "check failed"))
    t.append(("drop", key, None, None, "Open", "evidence missing"))
    return t


def _dword(key, name, cond, good, bad, expect, hand, absent_ok, passes=()):
    key = canon(key)
    alts = [[f"lib.dword(reg, {q(key)}, {q(name)}) {cond}"]]
    if absent_ok:
        alts.append([f"lib.value_absent(reg, {q(key)}, {q(name)})"])
        expect += " (an absent value, or the key not existing, is not a finding)"
    tests = _num_tests(key, name, good, bad, absent_ok)
    tests += [("set", key, name, p, "Not_a_Finding", "Not_a_Finding") for p in passes]
    return spec(keys=[key], reads=[(key, name, "dword")], m_alts=alts, green={"registry": {key: {name: good}}, "top": {}},
                tests=tests, hand=hand, expect=expect, scope=scope_of(key))


def D(key, name, n, hand=None, absent_ok=False):
    """REG_DWORD == n"""
    s = _dword(key, name, f"== {n}", n, [n + 1] + ([n - 1] if n > 0 else []),
               f"{key}\\{name} must be REG_DWORD {n}", hand, absent_ok)
    s["auto"] = (canon(key), name, n) if not absent_ok else None
    s["verify"] = [n]
    return s


def Din(key, name, nums, hand, absent_ok=False):
    """REG_DWORD one of nums ("A value of 2 or 4 is also acceptable")"""
    nums = sorted(nums)
    bad = sorted({x for x in (nums[0] - 1, nums[-1] + 1, 0, 1) if x >= 0 and x not in nums})
    s = _dword(key, name, "in {" + ", ".join(map(str, nums)) + "}", nums[0], bad,
               f"{key}\\{name} must be REG_DWORD " + " or ".join(map(str, nums)), hand, absent_ok, passes=nums[1:])
    s["verify"] = nums
    return s


def Dge(key, name, n, hand):
    """REG_DWORD >= n ("168 or above")"""
    s = _dword(key, name, f">= {n}", n, [n - 1, 0], f"{key}\\{name} must be REG_DWORD {n} or above", hand, False,
               passes=[n + 1, 256])
    s["verify"] = [n]
    return s


def Dne(key, name, n, hand):
    """present REG_DWORD that is not n ("set to 0 is a finding"; absent is a finding too)"""
    s = _dword(key, name, f"!= {n}", n + 1, [n], f"{key}\\{name} must exist and must not be REG_DWORD {n}", hand, False,
               passes=[n + 2, n + 3])
    s["verify"] = [n]
    return s


def S(key, name, text, hand):
    """REG_SZ exactly text (case and spacing as written)"""
    key = canon(key)
    bad = [b for b in dict.fromkeys(["", text + " ", " " + text, text.upper(), text.lower(), text[:-1], text + "x"]) if b != text]
    tests = [("set", key, name, b, "Open", "check failed") for b in bad]
    tests += [("set", key, name, 1, "Open", "evidence invalid"), ("del", key, name, None, "Open", "check failed"),
              ("absent", key, None, None, "Open", "check failed"), ("drop", key, None, None, "Open", "evidence missing")]
    return spec(keys=[key], reads=[(key, name, "sz")], m_alts=[[f"lib.sz(reg, {q(key)}, {q(name)}) == {q(text)}"]],
                green={"registry": {key: {name: text}}, "top": {}}, tests=tests, hand=hand,
                expect=f"{key}\\{name} must be REG_SZ {q(text)}", scope=scope_of(key), verify=[text])


def na(s, key, text):
    """the check text's Not Applicable clause, selected by the boolean input.attest.<key>: true is Not_Applicable;
    the selector is also the rule's evidence, so absent or null is evidence missing and any other type (text "true",
    1, "", an object) is evidence invalid: Open, never Not_Applicable and never a pass. false evaluates the rule."""
    s["na"] = (key, text)
    s["extra"] = list(s["extra"]) + [(f"attest.{key}", f"is_boolean(input.attest.{key})", "a boolean")]
    s["green"] = dict(s["green"], top=py_merge(s["green"]["top"], {"attest": {key: False}}))
    s["tests"].append(("na", key, None, None, "Not_Applicable", "Not_Applicable"))
    return s


def py_merge(a, b):
    out = copy.deepcopy(a)
    for k, v in b.items():
        out[k] = py_merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else copy.deepcopy(v)
    return out


SIPR = ("system_on_siprnet", "the system is on the SIPRNet: the check text makes this rule Not Applicable")


def sipr(s):
    return na(s, *SIPR)


def optional_list(key, sid, what, hand):
    """An optional allow list ("This requirement is optional"; "If configured, the list ... may be allowlisted"): not
    configured (the key read and holding no numbered entries) passes; a configured list needs the attestation that
    its entries are administrator-approved (Not_Reviewed until then)."""
    key = canon(key)
    att = rego_ident(sid)[2:] + "_allowlist_entries_approved"
    return spec(kind="machine+attestation", keys=[key], m_alts=[[f"_ := lib.entry(reg, {q(key)})"]],
                p_alts=[[f"lib.list_unconfigured(reg, {q(key)})"]], attest=[(att, what)],
                green={"registry": {key: None}, "top": {}}, hand=hand, scope=scope_of(key),
                expect=f"{key} configured: its entries need the attested administrator approval",
                tests=[("entry", key, None, {"exists": True, "values": {}}, "Not_a_Finding", "Not_a_Finding"),
                       ("entry", key, None, {"exists": True, "values": {"1": "example.mil"}}, "Not_Reviewed", "Not_Reviewed"),
                       ("entry_attest", key, att, {"exists": True, "values": {"1": "example.mil"}}, "Not_a_Finding", "Not_a_Finding"),
                       ("entry_attest_word", key, att, {"exists": True, "values": {"1": "example.mil"}}, "Not_Reviewed", "Not_Reviewed"),
                       ("entry", key, None, {"exists": True}, "Open", "evidence invalid"),
                       ("drop", key, None, None, "Open", "evidence missing")])


def version_rule(prod, label, vendor, hand):
    """installed version against the oldest supported version (never a version pinned here: DISA's "74.x.x as of July
    2019" is out of date by construction). The collector supplies the installed version (community.windows.win_file_version
    on the browser executable) and the floor with its source (the vendor's published release / support data)."""
    ev = [(f"{prod}.version", f"lib.version_parts(input.{prod}.version)", "a dotted version of 1 to 4 whole numbers"),
          (f"{prod}.oldest_supported_version", f"lib.version_parts(input.{prod}.oldest_supported_version)",
           "a dotted version of 1 to 4 whole numbers"),
          (f"{prod}.oldest_supported_source", f"lib.nonempty_string(input.{prod}.oldest_supported_source)", "a non-empty string naming the vendor data")]
    top = {prod: {"version": "131.0.6778.86", "oldest_supported_version": "130.0.6723.0",
                  "oldest_supported_source": f"{vendor} published release and support data (example)"}}
    return spec(m_alts=[[f"lib.version_at_least(input.{prod}.version, input.{prod}.oldest_supported_version)"]], extra=ev,
                green={"registry": {}, "top": top}, hand=hand, scope=None,
                expect=f"the installed {label} version must be at or above the oldest version {vendor} supports",
                tests=[("top", {prod: {"version": "129.9.9999.99"}}, "Open", "check failed"),
                       ("top", {prod: {"version": "130.0.6723.0"}}, "Not_a_Finding", "Not_a_Finding"),
                       ("top", {prod: {"version": "1000.0"}}, "Not_a_Finding", "Not_a_Finding"),
                       ("top", {prod: {"version": "99.0.9999.9999", "oldest_supported_version": "100"}}, "Open", "check failed"),
                       ("top", {prod: {"version": "100.0.0.0", "oldest_supported_version": "99.9"}}, "Not_a_Finding", "Not_a_Finding"),
                       ("top", {prod: {"version": "131.x"}}, "Open", "evidence invalid"),
                       ("top", {prod: {"version": 131}}, "Open", "evidence invalid"),
                       ("top", {prod: {"oldest_supported_source": ""}}, "Open", "evidence invalid"),
                       ("rm", [prod, "version"], "Open", "evidence missing"),
                       ("rm", [prod, "oldest_supported_version"], "Open", "evidence missing"),
                       ("rm", [prod, "oldest_supported_source"], "Open", "evidence missing")])


def attestation(key, what, hand):
    return spec(kind="attestation", attest=[(key, what)], m_alts=[["true"]], hand=hand, scope=None, expect=what,
                green={"registry": {}, "top": {"attest": {key: True}}},
                tests=[("rm", ["attest", key], "Not_Reviewed", "Not_Reviewed"),
                       ("top", {"attest": {key: "true"}}, "Not_Reviewed", "Not_Reviewed"),
                       ("top", {"attest": {key: 1}}, "Not_Reviewed", "Not_Reviewed")])


# ── custom specs (the rules whose check is not one value compared with one number) ────────────────
def list_contains(key, entry, hand):
    """a list policy must contain an entry equal to `entry` (exact, not a substring or glob match)"""
    key = canon(key)
    return spec(keys=[key], m_alts=[[f"{q(entry)} in lib.list_entries(reg, {q(key)})"]],
                green={"registry": {key: {"1": entry}}, "top": {}}, hand=hand, scope=scope_of(key),
                expect=f"{key} must hold a numbered entry equal to {q(entry)}",
                tests=[("entry", key, None, {"exists": True, "values": {"1": "file://*", "2": entry}}, "Not_a_Finding", "Not_a_Finding"),
                       ("entry", key, None, {"exists": True, "values": {"1": "file://*"}}, "Open", "check failed"),
                       ("entry", key, None, {"exists": True, "values": {"1": entry.upper()}}, "Open", "check failed"),
                       ("entry", key, None, {"exists": True, "values": {"1": entry + "x"}}, "Open", "check failed"),
                       ("entry", key, None, {"exists": True, "values": {"name": entry}}, "Open", "check failed"),
                       ("entry", key, None, {"exists": True, "values": {}}, "Open", "check failed"),
                       ("absent", key, None, None, "Open", "check failed"),
                       ("drop", key, None, None, "Open", "evidence missing")])


def sz_present_attested(key, name, att, what, cond, good, bad, hand, expect):
    """a REG_SZ value that must be set (machine) to something a person approves (attestation)"""
    key = canon(key)
    tests = [("set", key, name, b, "Open", "check failed") for b in bad]
    tests += [("set", key, name, 7, "Open", "evidence invalid"), ("del", key, name, None, "Open", "check failed"),
              ("absent", key, None, None, "Open", "check failed"), ("drop", key, None, None, "Open", "evidence missing"),
              ("rm", ["attest", att], "Not_Reviewed", "Not_Reviewed"),
              ("top", {"attest": {att: "true"}}, "Not_Reviewed", "Not_Reviewed")]
    return spec(kind="machine+attestation", keys=[key], reads=[(key, name, "sz")],
                m_alts=[[f"v := lib.sz(reg, {q(key)}, {q(name)})"] + cond],
                attest=[(att, what)], green={"registry": {key: {name: good}}, "top": {"attest": {att: True}}},
                tests=tests, hand=hand, scope=scope_of(key), expect=expect)


def both_or_absent(key, first, second, hand):
    """Office "Set document behavior if file validation fails": the first value absent is not a finding; otherwise
    both values must be REG_DWORD 1"""
    key = canon(key)
    e = lambda vals: {"exists": True, "values": vals}
    return spec(keys=[key], reads=[(key, first, "dword"), (key, second, "dword")],
                m_alts=[[f"lib.value_absent(reg, {q(key)}, {q(first)})"],
                        [f"lib.dword(reg, {q(key)}, {q(first)}) == 1", f"lib.dword(reg, {q(key)}, {q(second)}) == 1"]],
                green={"registry": {key: {first: 1, second: 1}}, "top": {}}, hand=hand, scope=scope_of(key),
                expect=f"{key}: {first} absent, or both {first} and {second} REG_DWORD 1",
                tests=[("entry", key, None, e({second: 0}), "Not_a_Finding", "Not_a_Finding"),
                       ("entry", key, None, e({}), "Not_a_Finding", "Not_a_Finding"),
                       ("absent", key, None, None, "Not_a_Finding", "Not_a_Finding"),
                       ("entry", key, None, e({first: 1, second: 0}), "Open", "check failed"),
                       ("entry", key, None, e({first: 1}), "Open", "check failed"),
                       ("entry", key, None, e({first: 0, second: 1}), "Open", "check failed"),
                       ("entry", key, None, e({first: 2, second: 1}), "Open", "check failed"),
                       ("entry", key, None, e({first: "1", second: 1}), "Open", "evidence invalid"),
                       ("entry", key, None, e({first: 1, second: "1"}), "Open", "evidence invalid"),
                       ("drop", key, None, None, "Open", "evidence missing")])


def key_must_not_exist(key, hand):
    key = canon(key)
    return spec(keys=[key], m_alts=[[f"lib.key_absent(reg, {q(key)})"]], green={"registry": {key: None}, "top": {}},
                hand=hand, scope=scope_of(key), expect=f"the key {key} must not exist",
                tests=[("entry", key, None, {"exists": True, "values": {"Level1Remove": ".exe"}}, "Open", "check failed"),
                       ("entry", key, None, {"exists": True, "values": {}}, "Open", "check failed"),
                       ("entry", key, None, {"exists": "false"}, "Open", "evidence invalid"),
                       ("drop", key, None, None, "Open", "evidence missing")])


def json_sz(key, name, conds, good, goods, bads, hand, expect):
    """a REG_SZ holding JSON, parsed and checked as the text states"""
    key = canon(key)
    tests = [("set", key, name, g, "Not_a_Finding", "Not_a_Finding") for g in goods]
    tests += [("set", key, name, b, "Open", "check failed") for b in bads]
    tests += [("set", key, name, {"ProxyMode": "direct"}, "Open", "evidence invalid"), ("del", key, name, None, "Open", "check failed"),
              ("absent", key, None, None, "Open", "check failed"), ("drop", key, None, None, "Open", "evidence missing")]
    return spec(keys=[key], reads=[(key, name, "sz")],
                m_alts=[[f"s := lib.sz(reg, {q(key)}, {q(name)})", "json.is_valid(s)", "doc := json.unmarshal(s)"] + conds],
                green={"registry": {key: {name: good}}, "top": {}}, tests=tests, hand=hand, scope=scope_of(key), expect=expect)


# Office programs: input.office.installed_programs = [{"application": "word", "executable": "winword.exe"}, ...]
# (the collector's inventory of the installed Office applications: the application's policy name and its
# executable file name, e.g. from the Click-to-Run configuration and the install directory).
PROGRAMS_EV = [("office.installed_programs", "lib.programs_valid",
                "a non-empty list of {application, executable} with non-empty strings and an .exe executable")]
GREEN_PROGRAMS = [{"application": "word", "executable": "winword.exe"},
                  {"application": "excel", "executable": "excel.exe"},
                  {"application": "outlook", "executable": "outlook.exe"}]
PPT = {"application": "powerpoint", "executable": "powerpnt.exe"}


def per_program_feature(key, hand):
    """IE Security FeatureControl: the value named for each installed Office program's executable is REG_DWORD 1"""
    key = canon(key)
    vals = {p["executable"]: 1 for p in GREEN_PROGRAMS}
    return spec(keys=[key], extra=PROGRAMS_EV, scope="HKLM",
                m_alts=[["every p in input.office.installed_programs {", f"\tlib.dword(reg, {q(key)}, p.executable) == 1", "}"]],
                invalid_expr=f"[m | some p in input.office.installed_programs; some m in lib.read_problems(input.registry, {q(key)}, p.executable, \"dword\")]",
                green={"registry": {key: vals}, "top": {"office": {"installed_programs": GREEN_PROGRAMS}}}, hand=hand,
                expect=f"{key}: the value named for every installed Office program's executable must be REG_DWORD 1",
                tests=[("set", key, "excel.exe", 0, "Open", "check failed"),
                       ("del", key, "outlook.exe", None, "Open", "check failed"),
                       ("set", key, "winword.exe", "1", "Open", "evidence invalid"),
                       ("absent", key, None, None, "Open", "check failed"),
                       ("drop", key, None, None, "Open", "evidence missing"),
                       ("top", {"office": {"installed_programs": GREEN_PROGRAMS + [PPT]}}, "Open", "check failed"),
                       ("top", {"office": {"installed_programs": []}}, "Open", "evidence invalid"),
                       ("top", {"office": {"installed_programs": [{"application": "word"}]}}, "Open", "evidence invalid"),
                       ("rm", ["office", "installed_programs"], "Open", "evidence missing")])


TOOLBAR_APPS = ["access", "excel", "infopath", "outlook", "powerpoint", "project", "publisher", "visio", "word"]


def toolbars(key, name, hand):
    """Disable UI extending from documents and templates: DISA's key is ...\\common\\toolbars and the policy is
    "Disallow in Word; Excel; PowerPoint; Access; Outlook; Publisher; Project; Visio; InfoPath" with the value "1 for
    all installed Office programs"; the Group Policy writes it per application, under ...\\common\\toolbars\\<application>.
    Every installed program among those nine must have the value 1 in its subkey."""
    key = canon(key)
    green = {f"{key}\\{p['application']}": {name: 1} for p in GREEN_PROGRAMS}
    k0 = f"{key}\\excel"
    return spec(scope="HKCU", extra=PROGRAMS_EV, dyn_keys="lib.toolbar_keys",
                m_alts=[["every k in lib.toolbar_keys {", f"\tlib.dword(reg, k, {q(name)}) == 1", "}"]],
                invalid_expr=f"[sprintf(\"user hive %v: %s\", [h.sid, m]) | some h in input.user_hives; some k in lib.toolbar_keys; some m in lib.read_problems(h.registry, k, {q(name)}, \"dword\")]",
                green={"registry": green, "top": {"office": {"installed_programs": GREEN_PROGRAMS}}}, hand=hand,
                expect=f"{name} must be REG_DWORD 1 under {key}\\<application> for every installed program of: " + ", ".join(TOOLBAR_APPS),
                verify=TOOLBAR_APPS,
                tests=[("set", k0, name, 0, "Open", "check failed"), ("set", k0, name, "1", "Open", "evidence invalid"),
                       ("del", k0, name, None, "Open", "check failed"), ("absent", k0, None, None, "Open", "check failed"),
                       ("drop", k0, None, None, "Open", "evidence missing"),
                       ("top", {"office": {"installed_programs": GREEN_PROGRAMS + [PPT]}}, "Open", "evidence missing"),
                       ("top", {"office": {"installed_programs": GREEN_PROGRAMS + [{"application": "onenote", "executable": "onenote.exe"}]}},
                        "Not_a_Finding", "Not_a_Finding"),
                       ("rm", ["office", "installed_programs"], "Open", "evidence missing")])


# ── the reviewed logic table ───────────────────────────────────────────────────────────────────────
# Chrome: the Windows method is read (its Universal method restates it in chrome://policy terms and is cross-checked:
# false = 0, true = 1). DTBC-0007's Universal method drops a "not" and DTBC-0017's says "and"; the Windows method is
# unambiguous in both.
C = r"HKLM\Software\Policies\Google\Chrome"
CHROME = {
    "DTBC-0001": D(C, "RemoteAccessHostFirewallTraversal", 0),
    "DTBC-0002": D(C, "DefaultGeolocationSetting", 2),
    "DTBC-0004": D(C, "DefaultPopupsSetting", 2, hand="Note: AO-approved exceptions make the rule not a finding"),
    "DTBC-0005": S(C + r"\ExtensionInstallBlocklist", "1", "*", hand="list policy: the value named 1 must be *"),
    "DTBC-0006": None,      # built below (allowlist: that one extension ID, or an attested administrator-approved list)
    "DTBC-0007": sz_present_attested(
        C, "DefaultSearchProviderName", "dtbc_0007_search_provider_name_approved",
        "DefaultSearchProviderName names an organization-approved encrypted search provider corresponding to the one set in DTBC-0008",
        ["trim_space(v) != \"\""], "Example Encrypted", ["", "   "],
        hand="organization-approved provider: a value must exist (machine) and its approval is attested",
        expect=f"{canon(C)}\\DefaultSearchProviderName must exist and name a search provider"),
    "DTBC-0008": sipr(sz_present_attested(
        C, "DefaultSearchProviderSearchURL", "dtbc_0008_search_url_approved",
        "DefaultSearchProviderSearchURL is an organization-approved encrypted search string",
        ["startswith(lower(v), \"https://\")"], "https://search.example.com/search?q={searchTerms}",
        ["", "http://search.example.com/search?q={searchTerms}", "search.example.com/search?q={searchTerms}", "httpsx://search.example.com/"],
        hand="organization-approved encrypted search string (https, attested approval); SIPRNet NA",
        expect=f"{canon(C)}\\DefaultSearchProviderSearchURL must be an encrypted (https://) search string")),
    "DTBC-0009": D(C, "DefaultSearchProviderEnabled", 1, hand="Note: the policy shows in chrome://policy only on domain-joined systems (registry read is unaffected)"),
    "DTBC-0011": D(C, "PasswordManagerEnabled", 0),
    "DTBC-0017": D(C, "BackgroundModeEnabled", 0),
    "DTBC-0020": D(C, "SyncDisabled", 1),
    "DTBC-0021": list_contains(C + r"\URLBlocklist", "javascript://*",
                               hand="list policy: URLBlocklist must contain an entry javascript://* (any numbered entry)"),
    "DTBC-0023": D(C, "CloudPrintProxyEnabled", 0),
    "DTBC-0025": D(C, "NetworkPredictionOptions", 2),
    "DTBC-0026": D(C, "MetricsReportingEnabled", 0, hand="Note: the policy shows in chrome://policy only on domain-joined systems (registry read is unaffected)"),
    "DTBC-0027": D(C, "SearchSuggestEnabled", 0),
    "DTBC-0029": D(C, "ImportSavedPasswords", 0),
    "DTBC-0030": D(C, "IncognitoModeAvailability", 1),
    "DTBC-0037": D(C, "EnableOnlineRevocationChecks", 1),
    "DTBC-0038": Din(C, "SafeBrowsingProtectionLevel", [1, 2], hand="alternatives: 1 or 2"),
    "DTBC-0039": D(C, "SavingBrowserHistoryDisabled", 0),
    "DTBC-0045": D(C, "DefaultCookiesSetting", 4, hand="DISA's path names DefaultCookiesSetting as a key; it is a value under the Chrome key"),
    "DTBC-0050": version_rule("chrome", "Google Chrome", "Google", hand="supported version: installed version against the vendor's oldest supported version"),
    "DTBC-0052": D(C, "AllowDeletingBrowserHistory", 0),
    "DTBC-0053": D(C, "PromptForDownloadLocation", 1),
    "DTBC-0055": sipr(Dne(C, "DownloadRestrictions", 0, hand="finding when absent or 0 (no other value is named); SIPRNet NA")),
    "DTBC-0057": D(C, "SafeBrowsingExtendedReportingEnabled", 0),
    "DTBC-0058": D(C, "DefaultWebUsbGuardSetting", 2),
    "DTBC-0063": D(C, "EnableMediaRouter", 0),
    "DTBC-0064": D(C, "AutoplayAllowed", 0),
    "DTBC-0065": optional_list(C + r"\AutoplayAllowlist", "DTBC-0065", "every URL in AutoplayAllowlist is administrator-approved",
                               hand="optional allow list"),
    "DTBC-0066": D(C, "UrlKeyedAnonymizedDataCollectionEnabled", 0),
    "DTBC-0067": D(C, "WebRtcEventLogCollectionAllowed", 0),
    "DTBC-0068": D(C, "DeveloperToolsAvailability", 2, hand="phrased 'the key DeveloperToolsAvailability does not exist or is not set to 2'"),
    "DTBC-0069": D(C, "BrowserGuestModeEnabled", 0),
    "DTBC-0070": D(C, "AutofillCreditCardEnabled", 0),
    "DTBC-0071": D(C, "AutofillAddressEnabled", 0),
    "DTBC-0072": D(C, "ImportAutofillFormData", 0),
    "DTBC-0073": D(C, "DefaultWebBluetoothGuardSetting", 2),
    "DTBC-0074": D(C, "QuicAllowed", 0),
    "DTBC-0075": D(C, "CreateThemesSettings", 2),
    "DTBC-0076": D(C, "DevToolsGenAiSettings", 2),
    "DTBC-0077": D(C, "GenAILocalFoundationalModelSettings", 1),
    "DTBC-0078": D(C, "HelpMeWriteSettings", 2),
    "DTBC-0079": D(C, "HistorySearchSettings", 2),
    "DTBC-0080": D(C, "TabCompareSettings", 2),
}

# DTBC-0006: "set to oiigbmnaadbkfbmpbfijlflahbdbdgdf or a list of administrator-approved extension IDs"
_CA = canon(C + r"\ExtensionInstallAllowlist")
_CA_ID = "oiigbmnaadbkfbmpbfijlflahbdbdgdf"
_CA_LIST = [f"entries := lib.list_entries(reg, {q(_CA)})", "count(entries) > 0", "every e in entries {", "\tis_string(e)",
            "\ttrim_space(e) != \"\"", "}"]
CHROME["DTBC-0006"] = spec(
    kind="machine+attestation", keys=[_CA], m_alts=[_CA_LIST], scope="HKLM",
    p_alts=[_CA_LIST + ["every e in entries {", f"\te == {q(_CA_ID)}", "}"]],
    attest=[("dtbc_0006_extension_allowlist_approved", "every extension ID in ExtensionInstallAllowlist is administrator-approved")],
    green={"registry": {_CA: {"1": _CA_ID}}, "top": {}}, verify=[_CA_ID], no_green_attest=True,
    hand="allow list: exactly the named extension ID, or a list attested as administrator-approved",
    expect=f"{_CA} must hold at least one extension ID (the named ID, or administrator-approved IDs)",
    tests=[("entry", _CA, None, {"exists": True, "values": {"1": "abcdefghijklmnopabcdefghijklmnop"}}, "Not_Reviewed", "Not_Reviewed"),
           ("entry_attest", _CA, "dtbc_0006_extension_allowlist_approved", {"exists": True, "values": {"1": "abcdefghijklmnopabcdefghijklmnop"}}, "Not_a_Finding", "Not_a_Finding"),
           ("entry_attest_word", _CA, "dtbc_0006_extension_allowlist_approved", {"exists": True, "values": {"1": "abcdefghijklmnopabcdefghijklmnop"}}, "Not_Reviewed", "Not_Reviewed"),
           ("entry", _CA, None, {"exists": True, "values": {"1": _CA_ID, "2": _CA_ID}}, "Not_a_Finding", "Not_a_Finding"),
           ("entry", _CA, None, {"exists": True, "values": {}}, "Open", "check failed"),
           ("entry_attest", _CA, "dtbc_0006_extension_allowlist_approved", {"exists": True, "values": {"1": ""}}, "Open", "check failed"),
           ("entry_attest", _CA, "dtbc_0006_extension_allowlist_approved", {"exists": True, "values": {"1": 5}}, "Open", "check failed"),
           ("absent", _CA, None, None, "Open", "check failed"),
           ("drop", _CA, None, None, "Open", "evidence missing")])

E = r"HKLM\SOFTWARE\Policies\Microsoft\Edge"
_PROXY_MODES = ["direct", "system", "auto_detect", "fixed_servers", "pac_script"]
EDGE = {
    "EDGE-00-000001": json_sz(
        E, "ProxySettings", ["is_object(doc)", "doc.ProxyMode in {" + ", ".join(q(m) for m in _PROXY_MODES) + "}"],
        '{"ProxyMode": "system"}',
        ['{"ProxyMode": "fixed_servers", "ProxyServer": "192.0.2.10:8080"}', '{"ProxyMode": "direct"}', '{"ProxyMode": "pac_script", "ProxyPacUrl": "https://example.com/proxy.pac"}'],
        ["", "{}", '{"ProxyMode": "bogus"}', '{"ProxyMode": "System"}', '{"proxymode": "system"}', "not json", '["ProxyMode"]', '{"ProxyMode": null}'],
        hand="REG_SZ holding JSON: ProxyMode must be one of the five named modes",
        expect=f"{canon(E)}\\ProxySettings must be JSON whose ProxyMode is one of: " + ", ".join(_PROXY_MODES)),
    "EDGE-00-000002": sipr(D(E, "PreventSmartScreenPromptOverride", 1, hand="SIPRNet NA")),
    "EDGE-00-000003": sipr(D(E, "PreventSmartScreenPromptOverrideForFiles", 1, hand="SIPRNet NA")),
    "EDGE-00-000004": sipr(optional_list(E + r"\SmartScreenAllowListDomains", "EDGE-00-000004",
                                         "every domain in SmartScreenAllowListDomains is an allowlisted (approved) domain", hand="optional allow list; SIPRNet NA")),
    "EDGE-00-000005": D(E, "InPrivateModeAvailability", 1),
    "EDGE-00-000006": D(E, "BackgroundModeEnabled", 0),
    "EDGE-00-000008": D(E, "DefaultPopupsSetting", 2),
    "EDGE-00-000009": json_sz(
        E, "ManagedSearchEngines",
        ["is_array(doc)", "urls := [e.search_url | some e in doc; is_object(e); \"search_url\" in object.keys(e)]", "count(urls) > 0",
         "every u in urls {", "\tis_string(u)", "\tstartswith(lower(u), \"https://\")", "}"],
        '[{"allow_search_engine_discovery": false}, {"is_default": true, "name": "Example", "keyword": "example", "search_url": "https://search.example.com/search?q={searchTerms}"}]',
        ['[{"name": "A", "search_url": "https://a.example.com/?q={searchTerms}"}, {"name": "B", "search_url": "HTTPS://b.example.com/?q={searchTerms}"}]'],
        ["", "[]", '[{"allow_search_engine_discovery": false}]',
         '[{"name": "A", "search_url": "https://a.example.com/?q={searchTerms}"}, {"name": "B", "search_url": "http://b.example.com/?q={searchTerms}"}]',
         '[{"name": "A", "search_url": null}]', '{"search_url": "https://a.example.com/"}', "not json"],
        hand="REG_SZ holding JSON: every search_url must begin with https",
        expect=f"{canon(E)}\\ManagedSearchEngines must be a JSON list with at least one search_url, every search_url beginning https://"),
    "EDGE-00-000010": D(E, "SyncDisabled", 1),
    "EDGE-00-000011": D(E, "NetworkPredictionOptions", 2),
    "EDGE-00-000012": D(E, "SearchSuggestEnabled", 0),
    "EDGE-00-000013": D(E, "ImportAutofillFormData", 0),
    "EDGE-00-000014": D(E, "ImportBrowserSettings", 0),
    "EDGE-00-000015": D(E, "ImportCookies", 0),
    "EDGE-00-000016": D(E, "ImportExtensions", 0),
    "EDGE-00-000017": D(E, "ImportHistory", 0),
    "EDGE-00-000018": D(E, "ImportHomepage", 0),
    "EDGE-00-000019": D(E, "ImportOpenTabs", 0),
    "EDGE-00-000020": D(E, "ImportPaymentInfo", 0),
    "EDGE-00-000021": D(E, "ImportSavedPasswords", 0),
    "EDGE-00-000022": D(E, "ImportSearchEngine", 0),
    "EDGE-00-000023": D(E, "ImportShortcuts", 0),
    "EDGE-00-000024": D(E, "AutoplayAllowed", 0),
    "EDGE-00-000025": D(E, "DefaultWebUsbGuardSetting", 2),
    "EDGE-00-000026": D(E, "EnableMediaRouter", 0),
    "EDGE-00-000027": D(E, "DefaultWebBluetoothGuardSetting", 2),
    "EDGE-00-000028": D(E, "AutofillCreditCardEnabled", 0),
    "EDGE-00-000029": D(E, "AutofillAddressEnabled", 0),
    "EDGE-00-000030": D(E, "EnableOnlineRevocationChecks", 1),
    "EDGE-00-000031": D(E, "PersonalizationReportingEnabled", 0),
    "EDGE-00-000032": D(E, "DefaultGeolocationSetting", 2),
    "EDGE-00-000033": D(E, "AllowDeletingBrowserHistory", 0),
    "EDGE-00-000034": D(E, "DeveloperToolsAvailability", 2),
    "EDGE-00-000036": sipr(Dne(E, "DownloadRestrictions", 0, hand="policy must be Enabled (absent is a finding) and 0 is a finding; SIPRNet NA")),
    "EDGE-00-000039": optional_list(E + r"\PopupsAllowedForUrls", "EDGE-00-000039",
                                    "every site in PopupsAllowedForUrls is allowlisted (approved)", hand="optional allow list"),
    "EDGE-00-000041": S(E + r"\ExtensionInstallBlocklist", "1", "*",
                        hand="DISA's key path ends in \\ExtensionInstallBlocklist\\1: read as key ExtensionInstallBlocklist, value 1"),
    "EDGE-00-000042": optional_list(E + r"\ExtensionInstallAllowlist", "EDGE-00-000042",
                                    "every extension ID in ExtensionInstallAllowlist is allowlisted (approved)", hand="optional allow list"),
    "EDGE-00-000043": D(E, "PasswordManagerEnabled", 0),
    "EDGE-00-000045": version_rule("edge", "Microsoft Edge", "Microsoft", hand="supported version: installed version against the vendor's oldest supported version"),
    "EDGE-00-000047": D(E, "SitePerProcess", 1),
    "EDGE-00-000048": S(E, "AuthSchemes", "ntlm,negotiate", hand="REG_SZ"),
    "EDGE-00-000050": sipr(D(E, "SmartScreenEnabled", 1, hand="SIPRNet NA")),
    "EDGE-00-000051": sipr(D(E, "SmartScreenPuaEnabled", 1, hand="SIPRNet NA")),
    "EDGE-00-000052": D(E, "PromptForDownloadLocation", 1),
    "EDGE-00-000054": Din(E, "TrackingPrevention", [2, 3], hand="alternatives: 2 or 3"),
    "EDGE-00-000055": D(E, "PaymentMethodQueryEnabled", 0),
    "EDGE-00-000056": D(E, "AlternateErrorPagesEnabled", 0),
    "EDGE-00-000057": D(E, "UserFeedbackAllowed", 0),
    "EDGE-00-000058": D(E, "EdgeCollectionsEnabled", 0),
    "EDGE-00-000059": D(E, "ConfigureShare", 1),
    "EDGE-00-000060": D(E, "BrowserGuestModeEnabled", 0),
    "EDGE-00-000061": D(E, "RelaunchNotification", 2),
    "EDGE-00-000062": D(E, "BuiltInDnsClientEnabled", 0),
    "EDGE-00-000063": D(E, "QuicAllowed", 0),
    "EDGE-00-000064": sipr(optional_list(E + r"\AutoplayAllowlist", "EDGE-00-000064",
                                         "every domain in AutoplayAllowlist is allowlisted (approved)", hand="optional allow list; SIPRNet NA")),
    "EDGE-00-000065": D(E, "VisualSearchEnabled", 0),
    "EDGE-00-000066": D(E, "HubsSidebarEnabled", 0),
    "EDGE-00-000067": D(E, "DefaultCookiesSetting", 4),
    "EDGE-00-000068": D(E, "ConfigureFriendlyURLFormat", 1),
    "EDGE-00-000069": D(E, "ComposeInlineEnabled", 0),
    "EDGE-00-000070": D(E, "MicrosoftEditorProofingEnabled", 0),
}

# Office: the text states the passing value; everything else (another value, the value absent, the key absent) is a
# finding unless the text says an absent value is not a finding (absent_ok).
O = r"HKCU\Software\Policies\Microsoft\Office\16.0"
OC = r"HKCU\Software\Policies\Microsoft\Office\Common"
FC = r"HKLM\Software\Microsoft\Internet Explorer\Main\FeatureControl"
VBA34 = "alternatives: 3, or 4 'also acceptable'"
OFFICE = {
    "O365-AC-000001": D(O + r"\access\security", "blockcontentexecutionfrominternet", 1),
    "O365-AC-000002": D(O + r"\access\security", "NoTBPromptUnsignedAddin", 1),
    "O365-AC-000003": Din(O + r"\access\security", "vbawarnings", [2, 3, 4], hand="alternatives: 3, or 2 or 4 'also acceptable'"),
    "O365-CO-000001": D(O + r"\common\security", "macroruntimescanscope", 2),
    "O365-CO-000002": D(O + r"\common\security", "DRMEncryptProperty", 1),
    "O365-CO-000003": D(O + r"\common\portal", "linkpublishingdisabled", 1),
    "O365-CO-000004": toolbars(O + r"\common\toolbars", "noextensibilitycustomizationfromdocument",
                               hand="'for all installed Office programs': per application subkey"),
    "O365-CO-000005": D(OC + r"\Security", "UFIControls", 6),
    "O365-CO-000006": D(OC + r"\Security", "AutomationSecurity", 2),
    "O365-CO-000007": D(O + r"\common\trustcenter", "trustbar", 0),
    "O365-CO-000008": S(O + r"\common\security", "defaultencryption12", "Microsoft Enhanced RSA and AES Cryptographic Provider,AES 256,256", hand="REG_SZ"),
    "O365-CO-000009": S(O + r"\common\security", "OpenXMLEncryption", "Microsoft Enhanced RSA and AES Cryptographic Provider,AES 256,256", hand="REG_SZ"),
    "O365-CO-000010": D(O + r"\common\security\trusted locations", "allow user locations", 0),
    "O365-CO-000012": D(OC + r"\smart tag", "neverloadmanifests", 1),
    "O365-CO-000013": D(r"HKCU\Software\Policies\Microsoft\VBA\Security", "LoadControlsInForms", 1, absent_ok=True, hand="absent value is not a finding"),
    "O365-CO-000014": per_program_feature(FC + r"\FEATURE_ADDON_MANAGEMENT", hand="each installed Office program"),
    "O365-CO-000015": per_program_feature(FC + r"\feature_mime_handling", hand="each installed Office program"),
    "O365-CO-000016": per_program_feature(FC + r"\FEATURE_HTTP_USERNAME_PASSWORD_DISABLE", hand="each installed Office program"),
    "O365-CO-000017": per_program_feature(FC + r"\feature_securityband", hand="each installed Office program"),
    "O365-CO-000018": per_program_feature(FC + r"\feature_localmachine_lockdown", hand="each installed Office program"),
    "O365-CO-000019": per_program_feature(FC + r"\feature_mime_sniffing", hand="each installed Office program"),
    "O365-CO-000020": per_program_feature(FC + r"\feature_validate_navigate_url", hand="each installed Office program"),
    "O365-CO-000021": per_program_feature(FC + r"\feature_object_caching", hand="each installed Office program"),
    "O365-CO-000022": per_program_feature(FC + r"\feature_zone_elevation", hand="each installed Office program"),
    "O365-CO-000023": per_program_feature(FC + r"\feature_restrict_activexinstall", hand="each installed Office program"),
    "O365-CO-000024": per_program_feature(FC + r"\feature_restrict_filedownload", hand="each installed Office program"),
    "O365-CO-000025": per_program_feature(FC + r"\feature_unc_savedfilecheck", hand="each installed Office program"),
    "O365-CO-000026": per_program_feature(FC + r"\FEATURE_WINDOW_RESTRICTIONS", hand="each installed Office program"),
    "O365-CO-000027": S(r"HKLM\SOFTWARE\Microsoft\Office\Common\COM Compatibility", "COMMENT", "Block all Flash activation", hand="REG_SZ"),
    "O365-CO-000028": D(OC + r"\clienttelemetry", "SendTelemetry", 3, hand="quoted 'REG_DWORD = 3'; key absent or other value a finding"),
    "O365-EX-000001": D(O + r"\excel\security\trusted locations", "AllowNetworkLocations", 0),
    "O365-EX-000002": Din(O + r"\excel\security", "vbawarnings", [3, 4], hand=VBA34),
    "O365-EX-000003": D(O + r"\excel\security\external content", "disableddeserverlaunch", 1),
    "O365-EX-000004": D(O + r"\excel\security\external content", "disableddeserverlookup", 1),
    "O365-EX-000005": D(O + r"\excel\security\fileblock", "DBaseFiles", 2),
    "O365-EX-000006": D(O + r"\excel\security\fileblock", "DifandSylkFiles", 2),
    "O365-EX-000007": D(O + r"\excel\security\fileblock", "XL2Macros", 2),
    "O365-EX-000008": D(O + r"\excel\security\fileblock", "XL2Worksheets", 2),
    "O365-EX-000009": D(O + r"\excel\security\fileblock", "XL3Macros", 2),
    "O365-EX-000010": D(O + r"\excel\security\fileblock", "XL3Worksheets", 2),
    "O365-EX-000011": D(O + r"\excel\security\fileblock", "XL4Macros", 2),
    "O365-EX-000012": D(O + r"\excel\security\fileblock", "XL4Workbooks", 2),
    "O365-EX-000013": D(O + r"\excel\security\fileblock", "XL4Worksheets", 2),
    "O365-EX-000014": D(O + r"\excel\security\fileblock", "xl95workbooks", 2),
    "O365-EX-000015": D(O + r"\excel\security\fileblock", "XL9597WorkbooksandTemplates", 2),
    "O365-EX-000016": D(O + r"\excel\security\fileblock", "OpenInProtectedView", 0),
    "O365-EX-000017": D(O + r"\excel\security\fileblock", "htmlandxmlssfiles", 2),
    "O365-EX-000018": D(O + r"\excel\options", "extractdatadisableui", 1),
    "O365-EX-000019": D(O + r"\excel\options\binaryoptions", "fupdateext_78_1", 0),
    "O365-EX-000020": D(O + r"\excel\internet", "donotloadpictures", 1, hand="the policy path is split over two lines; one value, REG_DWORD 1"),
    "O365-EX-000021": D(O + r"\excel\options", "disableautorepublish", 1),
    "O365-EX-000022": D(O + r"\excel\options", "disableautorepublishwarning", 0),
    "O365-EX-000023": D(O + r"\excel\security", "extensionhardening", 2),
    "O365-EX-000024": D(O + r"\excel\security", "excelbypassencryptedmacroscan", 0, absent_ok=True, hand="absent value is not a finding"),
    "O365-EX-000025": D(O + r"\excel\security\filevalidation", "enableonload", 1),
    "O365-EX-000026": D(O + r"\excel\security", "webservicefunctionwarnings", 1, absent_ok=True,
                        hand="absent or 1 is not a finding; 2 is a finding; any other value fails closed"),
    "O365-EX-000027": D(O + r"\excel\security", "blockcontentexecutionfrominternet", 1),
    "O365-EX-000028": D(O + r"\excel\security", "notbpromptunsignedaddin", 1),
    "O365-EX-000029": D(O + r"\excel\security\external content", "enableblockunsecurequeryfiles", 1, hand="the value is restated ('should be REG_DWORD = 1'); one value, REG_DWORD 1"),
    "O365-EX-000030": D(O + r"\excel\security\protectedview", "enabledatabasefileprotectedview", 1),
    "O365-EX-000031": D(O + r"\excel\security\protectedview", "DisableInternetFilesInPV", 0, absent_ok=True, hand="absent value is not a finding"),
    "O365-EX-000032": D(O + r"\excel\security\protectedview", "DisableUnsafeLocationsInPV", 0, absent_ok=True, hand="absent value is not a finding"),
    "O365-EX-000033": both_or_absent(O + r"\excel\security\filevalidation", "openinprotectedview", "DisableEditFromPV",
                                     hand="openinprotectedview absent, or both values 1"),
    "O365-EX-000034": D(O + r"\excel\security\protectedview", "DisableAttachmentsInPV", 0),
    "O365-LY-000001": D(r"HKLM\Software\Policies\Microsoft\office\16.0\lync", "enablesiphighsecuritymode", 1),
    "O365-LY-000002": D(r"HKLM\Software\Policies\Microsoft\office\16.0\lync", "disablehttpconnect", 1),
    "O365-OU-000001": D(O + r"\outlook\security", "authenticationservice", 16, hand="'16 (decimal) or 10 (hex)' is the one value 16"),
    "O365-OU-000002": D(O + r"\outlook\rpc", "enablerpcencryption", 1),
    "O365-OU-000003": D(O + r"\outlook\security", "publicfolderscript", 0),
    "O365-OU-000004": D(O + r"\outlook\security", "sharedfolderscript", 0),
    "O365-OU-000005": D(O + r"\outlook\options\general", "msgformat", 0),
    "O365-OU-000006": na(attestation(
        "o365_ou_000006_junk_email_protection_level",
        "Outlook's Junk E-mail protection level was reviewed in the client and meets the check text for the system's mail filtering "
        "(No Automatic Filtering; High when not behind EEMSG, CBII or O365 EOP; at least Low when behind one)",
        hand="UI review with no registry value named; the text's levels conflict, so a person decides"),
        "outlook_client_not_used", "the Outlook client is not used to access Office 365 email (OWA only): Not Applicable"),
    "O365-OU-000007": D(O + r"\outlook\security", "allowactivexoneoffforms", 0),
    "O365-OU-000008": D(O + r"\outlook", "disallowattachmentcustomization", 1),
    "O365-OU-000009": D(O + r"\outlook\options\mail", "Internet", 0),
    "O365-OU-000010": D(O + r"\outlook\security", "publishtogaldisabled", 1),
    "O365-OU-000011": Dge(O + r"\outlook\security", "minenckey", 168, hand="bound: 168 or above"),
    "O365-OU-000012": D(O + r"\outlook\security", "warnaboutinvalid", 1),
    "O365-OU-000013": D(O + r"\outlook\security", "usecrlchasing", 1),
    "O365-OU-000014": D(O + r"\outlook\security", "adminsecuritymode", 3),
    "O365-OU-000015": D(O + r"\outlook\security", "allowuserstolowerattachments", 0),
    "O365-OU-000016": D(O + r"\outlook\security", "ShowLevel1Attach", 0),
    "O365-OU-000017": key_must_not_exist(O + r"\outlook\security\FileExtensionsRemoveLevel1", hand="the key existing is the finding"),
    "O365-OU-000018": key_must_not_exist(O + r"\outlook\security\FileExtensionsRemoveLevel2", hand="the key existing is the finding"),
    "O365-OU-000019": D(O + r"\outlook\security", "EnableOneOffFormScripts", 0),
    "O365-OU-000020": D(O + r"\outlook\security", "promptoomcustomaction", 0),
    "O365-OU-000021": D(O + r"\outlook\security", "promptoomaddressbookaccess", 0),
    "O365-OU-000022": D(O + r"\outlook\security", "PromptOOMFormulaAccess", 0),
    "O365-OU-000023": D(O + r"\outlook\security", "promptoomsaveas", 0),
    "O365-OU-000024": D(O + r"\outlook\security", "promptoomaddressinformationaccess", 0),
    "O365-OU-000025": D(O + r"\outlook\security", "promptoommeetingtaskrequestresponse", 0),
    "O365-OU-000026": D(O + r"\outlook\security", "promptoomsend", 0),
    "O365-OU-000027": D(O + r"\outlook\options\mail", "JunkMailEnableLinks", 0),
    "O365-OU-000028": D(O + r"\outlook\security", "level", 3),
    "O365-PR-000001": D(O + r"\ms project\security\trusted locations", "allownetworklocations", 0),
    "O365-PR-000002": D(O + r"\ms project\security", "notbpromptunsignedaddin", 1),
    "O365-PR-000003": Din(O + r"\ms project\security", "vbawarnings", [3, 4], hand=VBA34),
    "O365-PT-000001": Din(O + r"\powerpoint\security", "vbawarnings", [3, 4], hand=VBA34),
    "O365-PT-000002": D(O + r"\powerpoint\security", "runprograms", 0, absent_ok=True, hand="absent value is not a finding"),
    "O365-PT-000003": D(O + r"\powerpoint\security\fileblock", "binaryfiles", 2),
    "O365-PT-000004": D(O + r"\powerpoint\security\fileblock", "OpenInProtectedView", 0),
    "O365-PT-000005": D(O + r"\powerpoint\security", "PowerPointBypassEncryptedMacroScan", 0, absent_ok=True, hand="absent value is not a finding"),
    "O365-PT-000006": D(O + r"\powerpoint\security\filevalidation", "EnableOnLoad", 1),
    "O365-PT-000007": D(O + r"\powerpoint\security", "blockcontentexecutionfrominternet", 1),
    "O365-PT-000008": D(O + r"\powerpoint\security", "notbpromptunsignedaddin", 1),
    "O365-PT-000009": D(O + r"\powerpoint\security\protectedview", "DisableInternetFilesInPV", 0),
    "O365-PT-000010": D(O + r"\powerpoint\security\protectedview", "DisableAttachmentsInPV", 0),
    "O365-PT-000011": D(O + r"\powerpoint\security\protectedview", "DisableUnsafeLocationsInPV", 0),
    "O365-PT-000012": both_or_absent(O + r"\powerpoint\security\filevalidation", "openinprotectedview", "DisableEditFromPV",
                                     hand="openinprotectedview absent, or both values 1"),
    "O365-PT-000013": D(O + r"\powerpoint\security\trusted locations", "AllowNetworkLocations", 0),
    "O365-PU-000001": D(OC + r"\security", "automationsecuritypublisher", 2),
    "O365-PU-000002": D(O + r"\publisher\security", "notbpromptunsignedaddin", 1),
    "O365-PU-000003": Din(O + r"\publisher\security", "vbawarnings", [3, 4], hand=VBA34),
    "O365-VI-000001": Din(O + r"\visio\security", "vbawarnings", [3, 4], hand=VBA34),
    "O365-VI-000002": D(O + r"\visio\security\trusted locations", "allownetworklocations", 0),
    "O365-VI-000003": D(O + r"\visio\security", "notbpromptunsignedaddin", 1),
    "O365-VI-000004": D(O + r"\visio\security\fileblock", "visio2000files", 2),
    "O365-VI-000005": D(O + r"\visio\security\fileblock", "visio2003files", 2),
    "O365-VI-000006": D(O + r"\visio\security\fileblock", "visio50andearlierfiles", 2),
    "O365-VI-000007": D(O + r"\visio\security", "blockcontentexecutionfrominternet", 1),
    "O365-WD-000001": D(O + r"\word\security", "notbpromptunsignedaddin", 1),
    "O365-WD-000002": D(O + r"\word\security", "WordBypassEncryptedMacroScan", 0, absent_ok=True, hand="absent value is not a finding"),
    "O365-WD-000003": D(O + r"\word\security\protectedview", "disableinternetfilesinpv", 0, absent_ok=True, hand="absent value is not a finding"),
    "O365-WD-000004": D(O + r"\word\security\protectedview", "disableunsafelocationsinpv", 0, absent_ok=True, hand="absent value is not a finding"),
    "O365-WD-000005": both_or_absent(O + r"\word\security\filevalidation", "openinprotectedview", "DisableEditFromPV",
                                     hand="openinprotectedview absent, or both values 1"),
    "O365-WD-000006": D(O + r"\word\security\protectedview", "disableattachmentsinpv", 0),
    "O365-WD-000007": D(O + r"\word\security\fileblock", "OpenInProtectedView", 0),
    "O365-WD-000008": D(O + r"\word\security\fileblock", "Word2Files", 2),
    "O365-WD-000009": D(O + r"\word\security\fileblock", "Word2000Files", 2),
    "O365-WD-000010": D(O + r"\word\security\fileblock", "word2003files", 2),
    "O365-WD-000011": D(O + r"\word\security\fileblock", "word2007files", 2),
    "O365-WD-000012": D(O + r"\word\security\fileblock", "word60files", 2),
    "O365-WD-000013": D(O + r"\word\security\fileblock", "word95files", 2),
    "O365-WD-000014": D(O + r"\word\security\fileblock", "word97files", 2),
    "O365-WD-000015": D(O + r"\word\security\fileblock", "wordxpfiles", 2),
    "O365-WD-000016": D(O + r"\word\security", "blockcontentexecutionfrominternet", 1),
    "O365-WD-000017": D(O + r"\word\security\trusted locations", "allownetworklocations", 0),
    "O365-WD-000018": Din(O + r"\word\security", "vbawarnings", [3, 4], hand=VBA34),
    "O365-WD-000019": D(O + r"\word\security\filevalidation", "enableonload", 1),
}

# DTBC-0004 Note: "If AO Approved exceptions to this rule have been enabled, this is not a finding."
_AO = "dtbc_0004_ao_approved_popup_exceptions"
CHROME["DTBC-0004"]["g_alts"] = [[f"input.attest.{_AO} == true"]]
CHROME["DTBC-0004"]["g_alt_text"] = f"AO-approved exceptions attested (input.attest.{_AO})"
CHROME["DTBC-0004"]["tests"] += [
    ("set_attest", canon(C), "DefaultPopupsSetting", (1, _AO, True), "Not_a_Finding", "Not_a_Finding"),
    ("set_attest", canon(C), "DefaultPopupsSetting", (1, _AO, "true"), "Open", "check failed")]

# catalog key -> platform
PLATFORMS = {
    "google_chrome": dict(dir="google_chrome", label="Google Chrome Current Windows", rules=CHROME, domains="[windows, endpoint]",
                          modules=lambda sid: "rules",
                          facts=["input.registry (HKLM\\Software\\Policies\\Google\\Chrome and its list subkeys)",
                                 "input.chrome.version, input.chrome.oldest_supported_version, input.chrome.oldest_supported_source",
                                 "input.attest.<key>"]),
    "ms_edge": dict(dir="microsoft_edge", label="Microsoft Edge", rules=EDGE, domains="[windows, endpoint]",
                    modules=lambda sid: "rules",
                    facts=["input.registry (HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge and its list subkeys)",
                           "input.edge.version, input.edge.oldest_supported_version, input.edge.oldest_supported_source",
                           "input.attest.<key>"]),
    "ms_office_365_proplus": dict(dir="office_365_proplus", label="Microsoft Office 365 ProPlus", rules=OFFICE, domains="[windows, m365]",
                                  modules=lambda sid: {"CO": "rules_co", "EX": "rules_ex", "OU": "rules_ou", "PT": "rules_pt",
                                                       "WD": "rules_wd"}.get(sid.split("-")[1], "rules_other"),
                                  facts=["input.registry (HKLM: Internet Explorer FeatureControl, Office Common, Lync policies)",
                                         "input.user_hives[].registry (HKCU Office and VBA policies, per interactive user)",
                                         "input.office.installed_programs", "input.attest.<key>"]),
}


# ── check-text gates ───────────────────────────────────────────────────────────────────────────────
def norm_text(t):
    t = t.replace("“", '"').replace("”", '"').replace("’", "'")
    return t


def norm_path_text(t):
    return re.sub(r"\s*\\\s*", r"\\", norm_text(t)).lower()


CHROME_LINES = [r"(?:Universal|Windows) (?:method|registry):", r"\d\. Start \"?regedit\"?\.?", r"\d\. In the omnibox .*chrome:// ?policy\"?\.?",
                r"\d\. Navigate to (?:the key )?\"?HKLM\\[^\s\"]+\"?\.?"]
EDGE_LINES = [r"(?:Verify the|The) policy value for \".*", r"(?:Procedure: )?Use the Windows Registry Editor to navigate to the following key:",
              r"HKLM\\[^\s]+"]
OFFICE_LINES = [r"(?:Verify the|Verify|Set) policy .*", r"Use the Windows Registry(?: Editor)? to navigate to the following key:\s*",
                r"HK(?:CU|LM)\\.+"]


def _consumed(text, patterns, sentence_res):
    """the lines of the check text that no known pattern or the matched sentence accounts for"""
    left = []
    for line in norm_text(text).splitlines():
        line = line.strip()
        if not line:
            continue
        if any(re.fullmatch(p, line) for p in patterns) or any(re.fullmatch(s, line) for s in sentence_res):
            continue
        left.append(line)
    return left


BOOL = {"false": 0, "true": 1}


def extract(cat_key, rule):
    """(canonical key, value name, number) for a rule whose whole check text is one value compared with one number, else
    None with the reason. The extractor is the cross-check, the table is the source."""
    t = norm_text(rule["check"])
    if cat_key == "google_chrome":
        km = re.search(r"Navigate to (?:the key )?\"?(HKLM\\[^\s\"]+?)\.?\"?\.?\s*$", t, re.M)
        win = (r"\d\. If the (?:value name )?\"?(\w+)\"? (?:value name )?does not exist or its value data is not set to "
               r"\"?(\d+),?\"?,?\s+(?:then )?this is a finding\.")
        uni = (r"\d\. If (?:the policy )?['\"]?(\w+)['\"]? (?:is not displayed under the \"?Policy Name\"? column|is not shown) "
               r"(?:or|and) (?:it )?is not set to \"?(\w+)\"?(?: under the \"?Policy Value\"? column)?,?\s+(?:then )?this is a finding\.")
        wm, um = re.search(win, t), re.search(uni, t)
        if not (km and wm and um):
            return None, "Windows or Universal sentence not in the standard form"
        if um.group(1) != wm.group(1) or str(BOOL.get(um.group(2).lower(), um.group(2))) != wm.group(2):
            return None, f"Universal method ({um.group(1)}={um.group(2)}) disagrees with the Windows method"
        left = _consumed(t, CHROME_LINES, [win, uni])
        if left:
            return None, f"unconsumed clause: {left[0][:90]}"
        return (canon(km.group(1)), wm.group(1), int(wm.group(2))), None
    if cat_key == "ms_edge":
        km = re.search(r"^(HKLM\\\S+)\s*$", t, re.M)
        sent = r"If the value for \"?(\w+)\"? is not set to \"REG_DWORD = (\d+)\", this is a finding\."
        sm = re.search(sent, t)
        if not (km and sm):
            return None, "finding sentence not in the standard form"
        left = _consumed(t, EDGE_LINES, [sent])
        if left:
            return None, f"unconsumed clause: {left[0][:90]}"
        return (canon(km.group(1)), sm.group(1), int(sm.group(2))), None
    km = re.search(r"^(HK(?:CU|LM)\\.+?)\.?\s*$", t, re.M)
    sent = (r"If (?:the )?value (?:for )?\"?([\w ]+?)\"? is (?:set to )?\"?REG_DWORD ?= ?\"?(\d+)\"?,? this is not a finding\.")
    sm = re.search(sent, t, re.I)
    if not (km and sm):
        return None, "passing sentence not in the standard form"
    if re.search(r"install|program", sm.group(1), re.I):
        return None, "the value is named per installed program"
    left = _consumed(t, OFFICE_LINES, [sent])
    if left:
        return None, f"unconsumed clause: {left[0][:90]}"
    return (canon(km.group(1)), sm.group(1), int(sm.group(2))), None


def verify(cat_key, sid, s, rule):
    """every key, value name and expected value an entry reads appears in the rule's own check text"""
    t = norm_text(rule["check"])
    tp = norm_path_text(rule["check"])
    errs = []
    for k in s["keys"]:
        kp = k.lower()
        parent, _, leaf = kp.rpartition("\\")
        if kp not in tp and not (parent in tp and leaf in tp):
            errs.append(f"key {k} not in the check text")
    for k, n, _ in s["reads"]:
        if n.lower() not in t.lower():
            errs.append(f"value name {n} not in the check text")
    for v in s["verify"]:
        if isinstance(v, int):
            if not re.search(rf"(?<![\d.]){v}(?![\d.])", t):
                errs.append(f"value {v} not in the check text")
        elif v.lower() not in t.lower():
            errs.append(f"value {v!r} not in the check text")
    if s.get("na") and s["na"][0] == "system_on_siprnet" and "siprnet" not in t.lower():
        errs.append("SIPRNet Not Applicable clause not in the check text")
    if s["kind"] == "machine" and not s["hand"] and not s.get("auto"):
        errs.append("machine entry with neither an extractor match nor a hand reason")
    ex, why = extract(cat_key, rule)
    if s.get("auto") and not s["hand"]:
        if ex is None:
            errs.append(f"the extractor does not read this rule ({why}): write it as a hand entry with its reason")
        elif ex != s["auto"]:
            errs.append(f"entry {s['auto']} differs from the check text {ex}")
    if s["hand"] and ex is not None and s.get("auto") and ex != s["auto"]:
        errs.append(f"hand entry {s['auto']} differs from the extractor {ex}: re-read the text")
    if errs:
        raise SystemExit(f"{cat_key} {sid}: " + "; ".join(errs))
    return ex, why


# ── Rego: the shared helpers (one lib package per platform) ────────────────────────────────────────
LIB = r'''
# Registry reads for the @LABEL@ STIG rules. A registry is a map of key path -> record, the record shaped like
# ansible.windows.win_reg_stat's result: {"exists": true, "values": {<name>: <data>}} or {"exists": false}.
# Key paths and value names are matched case-insensitively, as Windows matches them.

# the key paths in reg that spell `path` (any case)
matches(reg, path) := [k | some k, _ in reg; lower(k) == lower(path)]

# a record the collector produced for a key: exists false, or exists true with a values object
well_formed(e) if {
	is_object(e)
	e.exists == false
}

well_formed(e) if {
	is_object(e)
	e.exists == true
	is_object(e.values)
}

# the one well-formed record for `path`; undefined when the key was not collected, was reported more than once
# (under different case) or is malformed
entry(reg, path) := e if {
	is_object(reg)
	ks := matches(reg, path)
	count(ks) == 1
	e := reg[ks[0]]
	well_formed(e)
}

# the data of every value of `path` named `name` (any case)
values(reg, path, name) := [v |
	e := entry(reg, path)
	e.exists == true
	some n, v in e.values
	lower(n) == lower(name)
]

# a REG_DWORD as the collector sends it: a JSON whole number from 0 to 4294967295. A number sent as text ("1"),
# null or a boolean is not read: to_number(null) is 0 and to_number(true) is 1.
is_dword(v) if {
	is_number(v)
	round(v) == v
	v >= 0
	v <= 4294967295
}

dword(reg, path, name) := v if {
	vs := values(reg, path, name)
	count(vs) == 1
	v := vs[0]
	is_dword(v)
}

sz(reg, path, name) := v if {
	vs := values(reg, path, name)
	count(vs) == 1
	v := vs[0]
	is_string(v)
}

# the value is not there: the key does not exist, or exists without the value. Only on a well-formed record, so a
# key that was not collected is never "absent".
value_absent(reg, path, _) if entry(reg, path).exists == false

value_absent(reg, path, name) if {
	entry(reg, path).exists == true
	count(values(reg, path, name)) == 0
}

key_absent(reg, path) if entry(reg, path).exists == false

# the entries of a list policy: the data of the values named 1, 2, 3 ... under the policy's key
list_entries(reg, path) := [v |
	e := entry(reg, path)
	e.exists == true
	some n, v in e.values
	regex.match(`^[0-9]+$`, n)
]

# a list policy that is not configured: its key read, and holding no numbered entry
list_unconfigured(reg, path) if {
	_ := entry(reg, path)
	count(list_entries(reg, path)) == 0
}

# why a read is not evidence: the key reported twice or malformed, the value reported twice, or the wrong type
read_problems(reg, path, name, kind) := array.concat(key_problems(reg, path), value_problems(reg, path, name, kind))

key_problems(reg, path) := [sprintf("%s reported %d times (key paths are case-insensitive)", [path, count(ks)])] if {
	is_object(reg)
	ks := matches(reg, path)
	count(ks) > 1
} else := [sprintf("%s is not a {exists, values} record", [path])] if {
	is_object(reg)
	ks := matches(reg, path)
	count(ks) == 1
	not well_formed(reg[ks[0]])
} else := []

value_problems(reg, path, name, kind) := [sprintf("%s\\%s reported %d times (value names are case-insensitive)", [path, name, count(vs)])] if {
	vs := values(reg, path, name)
	count(vs) > 1
} else := [sprintf("%s\\%s is not a REG_DWORD whole number (got %v)", [path, name, vs[0]])] if {
	kind == "dword"
	vs := values(reg, path, name)
	count(vs) == 1
	not is_dword(vs[0])
} else := [sprintf("%s\\%s is not a REG_SZ string (got %v)", [path, name, vs[0]])] if {
	kind == "sz"
	vs := values(reg, path, name)
	count(vs) == 1
	not is_string(vs[0])
} else := []

# HKLM keys a rule reads that were not collected. The test is a rule of its own: `not is_object(input.registry)`
# is undefined, not true, when input has no `registry` key at all.
registry_collected if is_object(input.registry)

missing_hklm(paths) := ["registry"] if {
	not registry_collected
} else := [sprintf("registry[%s]", [p]) | some p in paths; count(matches(input.registry, p)) == 0]

# HKCU keys a rule reads, per user hive, that were not collected
hives_listed if {
	is_array(input.user_hives)
	count(input.user_hives) > 0
}

hive_ok(h) if {
	is_object(h)
	is_string(h.sid)
	h.sid != ""
	is_object(h.registry)
}

missing_hkcu(paths) := ["user_hives"] if {
	not hives_listed
} else := [m |
	some i, h in input.user_hives
	some m in hive_missing(i, h, paths)
]

hive_missing(i, h, paths) := [sprintf("user_hives[%d] (sid and registry)", [i])] if {
	not hive_ok(h)
} else := [sprintf("user_hives[%d].registry[%s]", [i, p]) | some p in paths; count(matches(h.registry, p)) == 0]

# a path into input that is absent or null
absent_path(p) if object.get(input, p, null) == null

nonempty_string(s) if {
	is_string(s)
	trim_space(s) != ""
}
'''

LIB_VERSION = r'''
# a dotted version of one to four whole numbers ("131.0.6778.86", "130"), padded with zeros to four parts
version_parts(s) := array.concat(raw, array.slice([0, 0, 0, 0], 0, 4 - count(raw))) if {
	is_string(s)
	regex.match(`^[0-9]{1,9}(\.[0-9]{1,9}){0,3}$`, s)
	raw := [to_number(p) | some p in split(s, ".")]
}

# compared part by part as numbers (100.0 is above 99.9): Rego orders arrays element by element
version_at_least(v, floor) if version_parts(v) >= version_parts(floor)
'''

LIB_OFFICE = r'''
# input.office.installed_programs: [{"application": "word", "executable": "winword.exe"}, ...]
programs_valid if {
	is_array(input.office.installed_programs)
	count(input.office.installed_programs) > 0
	every p in input.office.installed_programs {
		is_object(p)
		nonempty_string(p.application)
		is_string(p.executable)
		endswith(lower(p.executable), ".exe")
		app_matches_executable(p)
	}
}

# The executable of an Office application names it: an entry whose executable is one of these and whose application
# is another name is mislabelled, and the per-application keys would be looked up under the wrong name (2026-12-25).
office_executables := {
	"msaccess.exe": "access", "excel.exe": "excel", "infopath.exe": "infopath", "outlook.exe": "outlook",
	"powerpnt.exe": "powerpoint", "winproj.exe": "project", "mspub.exe": "publisher", "visio.exe": "visio",
	"winword.exe": "word", "onenote.exe": "onenote",
}

app_matches_executable(p) if not lower(p.executable) in object.keys(office_executables)

app_matches_executable(p) if lower(trim_space(p.application)) == office_executables[lower(p.executable)]

# "Disable UI extending from documents and templates" names nine applications; each writes its own subkey
toolbar_apps := {@APPS@}

toolbar_keys := [concat("\\", [@TOOLBARS@, lower(p.application)]) |
	some p in input.office.installed_programs
	is_object(p)
	is_string(p.application)
	lower(p.application) in toolbar_apps
]
'''


# ── Rego: one rule block ───────────────────────────────────────────────────────────────────────────
def indent(lines, n=1):
    return ["\t" * n + l for l in lines]


def rule_block(sid, r, s):
    i = rego_ident(sid)
    n = i[2:]
    sev = SEV[r["severity"]]
    sc = s["scope"]
    o = [f"# {sid} | {r['vuln_id']} | {sev} | {s['kind']}"]
    if s["hand"]:
        o.append(f"# Check text: {s['hand']}.")
    # the machine condition over one registry
    if sc:
        for alt in s["m_alts"]:
            o += [f"_m_{n}(reg) if {{"] + indent(alt) + ["}", ""]
        for alt in s["p_alts"]:
            o += [f"_p_{n}(reg) if {{"] + indent(alt) + ["}", ""]
    # evidence
    keys = s["dyn_keys"] or ("[" + ", ".join(q(k) for k in s["keys"]) + "]")
    reg_missing = {"HKLM": f"lib.missing_hklm({keys})", "HKCU": f"lib.missing_hkcu({keys})", None: "[]"}[sc]
    if s["extra"]:
        o += [f'_x_missing_{n} contains "{p}" if lib.absent_path({json.dumps(p.split("."))})' for p, _, _ in s["extra"]]
        o += [""]
        for p, cond, what in s["extra"]:
            o += [f"_x_invalid_{n} contains {q(p + ' is not ' + what)} if {{", f"\tnot lib.absent_path({json.dumps(p.split('.'))})",
                  f"\tnot {cond}", "}", ""]
        o += [f"missing_{n} := array.concat({reg_missing}, sort([p | some p in _x_missing_{n}]))", ""]
    else:
        o += [f"missing_{n} := {reg_missing}", ""]
    if s["invalid_expr"]:
        inv = s["invalid_expr"]
    elif s["reads"]:
        reads = "[" + ", ".join(f"[{q(k)}, {q(nm)}, {q(kd)}]" for k, nm, kd in s["reads"]) + "]"
        if sc == "HKLM":
            inv = f"[m | some r in {reads}; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]"
        else:
            inv = (f"[sprintf(\"user hive %v: %s\", [h.sid, m]) | some h in input.user_hives; some r in {reads}; "
                   f"some m in lib.read_problems(h.registry, r[0], r[1], r[2])]")
    elif sc:
        k = "[" + ", ".join(q(k) for k in s["keys"]) + "]" if not s["dyn_keys"] else s["dyn_keys"]
        if sc == "HKLM":
            inv = f"[m | some p in {k}; some m in lib.key_problems(input.registry, p)]"
        else:
            inv = f"[sprintf(\"user hive %v: %s\", [h.sid, m]) | some h in input.user_hives; some p in {k}; some m in lib.key_problems(h.registry, p)]"
    else:
        inv = "[]"
    if s["extra"]:
        inv = f"array.concat({inv}, sort([p | some p in _x_invalid_{n}]))"
    o += [f"invalid_{n} := {inv}", ""]
    # the machine condition over the scope
    o += [f"default machine_{n} := false", ""]
    if sc == "HKLM":
        o += [f"machine_{n} if _m_{n}(input.registry)", ""]
    elif sc == "HKCU":
        o += [f"machine_{n} if {{", "\tlib.hives_listed", "\tevery h in input.user_hives {", f"\t\t_m_{n}(h.registry)", "\t}", "}", ""]
    else:
        for alt in s["m_alts"]:
            o += [f"machine_{n} if {{"] + indent(alt) + ["}", ""]
    if s["p_alts"]:
        o += [f"default passalt_{n} := false", ""]
        o += ([f"passalt_{n} if _p_{n}(input.registry)", ""] if sc == "HKLM" else
              [f"passalt_{n} if {{", "\tlib.hives_listed", "\tevery h in input.user_hives {", f"\t\t_p_{n}(h.registry)", "\t}", "}", ""])
    clean = [f"count(missing_{n}) == 0", f"count(invalid_{n}) == 0"]
    o += [f"default pass_{n} := false", "", f"pass_{n} if {{"] + indent(clean + [f"machine_{n}"] +
                                                                     [f"input.attest.{k} == true" for k, _ in s["attest"]]) + ["}", ""]
    if s["p_alts"]:
        o += [f"pass_{n} if {{"] + indent(clean + [f"passalt_{n}"]) + ["}", ""]
    for alt in s["g_alts"]:
        o += [f"pass_{n} if {{"] + indent(alt) + ["}", ""]
    if s["na"]:
        o += [f"default na_{n} := false", "", f"na_{n} if input.attest.{s['na'][0]} == true", ""]
    # status and detail
    exp = s["expect"] + ("; or " + s["g_alt_text"] if s.get("g_alt_text") else "")
    if s["attest"]:
        exp_att = "; ".join(f"input.attest.{k} must be true: {w}" for k, w in s["attest"])
    failed = f'sprintf("%s: check failed — %s", ["{sid}", {q(exp)}])'
    if sc == "HKCU":
        failed = (f'sprintf("%s: check failed — %s (failing user hives: %s)", ["{sid}", {q(exp)}, '
                  f'concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_{n}(h.registry)])])')
    st = [f'status_{n} := "Not_a_Finding" if pass_{n}']
    dt = [f'detail_{n} := "{sid}: Not_a_Finding" if pass_{n}']
    if s["na"]:
        st.append(f'else := "Not_Applicable" if na_{n}')
        dt.append(f'else := {q(sid + ": Not_Applicable — " + s["na"][1])} if na_{n}')
    st += [f'else := "Open" if count(missing_{n}) > 0', f'else := "Open" if count(invalid_{n}) > 0']
    dt += [f'else := sprintf("%s: evidence missing — %s not collected", ["{sid}", concat(", ", missing_{n})]) if count(missing_{n}) > 0',
           f'else := sprintf("%s: evidence invalid — %s", ["{sid}", concat("; ", invalid_{n})]) if count(invalid_{n}) > 0']
    if s["attest"]:
        st += [f'else := "Open" if not machine_{n}', 'else := "Not_Reviewed"']
        dt += [f"else := {failed} if not machine_{n}", f"else := {q(sid + ': Not_Reviewed — ' + exp_att)}"]
    else:
        st += ['else := "Open"']
        dt += [f"else := {failed}"]
    o += st + [""] + dt + [""]
    title = esc(" ".join(r["title"].split()))
    fix = esc(" ".join(r.get("fix", "").split()))
    o += [f"finding_{n} := {{", f'\t"vuln_id": "{r["vuln_id"]}",', f'\t"stig_id": "{sid}",', f'\t"severity": "{sev}",',
          f'\t"rule_title": "{title}",', f'\t"check_type": "{s["kind"]}",', f'\t"status": status_{n},',
          f'\t"detail": detail_{n},', f'\t"fix_text": "{fix}",', "}", ""]
    return f"finding_{n}", o


# ── fixtures and tests ─────────────────────────────────────────────────────────────────────────────
def record(vals):
    return {"exists": False} if vals is None else {"exists": True, "values": dict(vals)}


def deep_merge(a, b, where):
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(a.get(k), dict):
            deep_merge(a[k], v, where)
        elif k in a and a[k] != v:
            raise SystemExit(f"green fixture conflict at {k} ({where})")
        else:
            a[k] = copy.deepcopy(v)


def build_green(rules):
    hklm, hkcu, top = {}, {}, {}
    for sid, s in rules.items():
        for key, vals in s["green"]["registry"].items():
            tgt = hkcu if scope_of(key) == "HKCU" else hklm
            if key in tgt:
                old = tgt[key]
                if (old is None) != (vals is None):
                    raise SystemExit(f"{sid}: green fixture wants {key} both absent and present")
                if vals is not None:
                    for nm, v in vals.items():
                        same = [x for x in old if x.lower() == nm.lower()]
                        if same and (same[0] != nm or old[same[0]] != v):
                            raise SystemExit(f"{sid}: green fixture conflict at {key}\\{nm}")
                        old[nm] = v
            else:
                tgt[key] = None if vals is None else dict(vals)
        deep_merge(top, s["green"]["top"], sid)
        if s["attest"] and not s["p_alts"] and not s.get("no_green_attest"):
            deep_merge(top, {"attest": {k: True for k, _ in s["attest"]}}, sid)
    g = {}
    if hklm or not hkcu:
        g["registry"] = {k: record(v) for k, v in sorted(hklm.items())}
    if hkcu:
        g["user_hives"] = [{"sid": SID1, "registry": {k: record(v) for k, v in sorted(hkcu.items())}}]
    g.update(top)
    # no empty attest object and no system_info: neither is evidence a rule reads (the report names the host from
    # system_info when it is there), so the green fixture carries only what is scored
    return g


def green_record(green, key):
    reg = green["user_hives"][0]["registry"] if scope_of(key) == "HKCU" else green["registry"]
    return copy.deepcopy(reg[key])


def with_rec(key, rec):
    fn = "with_user_entry" if scope_of(key) == "HKCU" else "with_entry"
    return f"fx.{fn}({q(key)}, {json.dumps(rec)})"


def test_input(green, t):
    kind = t[0]
    if kind in ("set", "del", "set_attest"):
        _, key, name, v = t[:4]
        rec = green_record(green, key)
        rec.setdefault("values", {})
        rec["exists"] = True
        if kind == "del":
            rec["values"].pop(name, None)
            return with_rec(key, rec)
        rec["values"][name] = v[0] if kind == "set_attest" else v
        e = with_rec(key, rec)
        return e if kind == "set" else f'object.union({e}, {{"attest": {{{q(v[1])}: {json.dumps(v[2])}}}}})'
    if kind == "absent":
        return with_rec(t[1], {"exists": False})
    if kind == "drop":
        fn = "without_user_entry" if scope_of(t[1]) == "HKCU" else "without_entry"
        return f"fx.{fn}({q(t[1])})"
    if kind == "entry":
        return with_rec(t[1], t[3])
    if kind in ("entry_attest", "entry_attest_word"):
        word = True if kind == "entry_attest" else "true"
        return f'object.union({with_rec(t[1], t[3])}, {{"attest": {{{q(t[2])}: {json.dumps(word)}}}}})'
    if kind == "top":
        return f"object.union(fx.green_fixture, {json.dumps(t[1])})"
    if kind == "rm":
        return f"json.remove(fx.green_fixture, [{json.dumps(t[1])}])"
    raise SystemExit(f"unknown test kind {kind}")


def rule_tests(pkg, mod, sid, s, green):
    n = rego_ident(sid)[2:]
    ref = f"data.stig.{pkg}.{mod}.finding_{n}"
    out = [f"test_{n}_pass if {{", f"\tf := {ref} with input as fx.green_fixture", '\tf.status == "Not_a_Finding"', "}", ""]
    first_open = None
    for idx, t in enumerate(s["tests"], 1):
        if t[0] == "na":
            continue
        status, detail = t[-2], t[-1]
        expr = test_input(green, t)
        if status in ("Open", "Not_Reviewed") and first_open is None:
            first_open = expr
        out += [f"test_{n}_{idx:02d}_{t[0]} if {{", f"\tf := {ref} with input as {expr}", f'\tf.status == "{status}"',
                f"\tcontains(f.detail, {q(detail)})", "}", ""]
    if s["na"]:
        k = s["na"][0]
        base = first_open or "fx.green_fixture"
        out += [f"test_{n}_not_applicable if {{",
                f'\tf := {ref} with input as object.union({base}, {{"attest": {{"{k}": true}}}})',
                '\tf.status == "Not_Applicable"', "}", "",
                f"test_{n}_not_applicable_only_on_true if {{",
                '\tevery word in ["true", 1, null, false] {',
                f'\t\tf := {ref} with input as object.union({base}, {{"attest": {{"{k}": word}}}})',
                '\t\tf.status != "Not_Applicable"', "\t}", "}", "",
                f"# the N/A selector is evidence: on the otherwise passing fixture a badly typed selector is Open, not a pass",
                f"test_{n}_selector_badly_typed_is_open if {{",
                '\tevery word in ["true", "false", 1, 0, "", "  ", {}, []] {',
                f'\t\tf := {ref} with input as object.union(fx.green_fixture, {{"attest": {{"{k}": word}}}})',
                '\t\tf.status == "Open"', '\t\tcontains(f.detail, "evidence invalid")', "\t}", "}", "",
                f"test_{n}_selector_absent_or_null_is_open if {{",
                f'\tf1 := {ref} with input as json.remove(fx.green_fixture, ["attest/{k}"])',
                '\tf1.status == "Open"', '\tcontains(f1.detail, "evidence missing")',
                f'\tf2 := {ref} with input as object.union(fx.green_fixture, {{"attest": {{"{k}": null}}}})',
                '\tf2.status == "Open"', '\tcontains(f2.detail, "evidence missing")', "}", "",
                f"test_{n}_selector_false_evaluates_the_rule if {{",
                f'\tf := {ref} with input as object.union(fx.green_fixture, {{"attest": {{"{k}": false}}}})',
                '\tf.status == "Not_a_Finding"', "}", ""]
    return out


TEST_HELPERS = r'''
# the green fixture with one HKLM key's record replaced / removed
with_entry(key, e) := object.union(object.remove(green_fixture, ["registry"]), {"registry": object.union(object.remove(green_fixture.registry, [key]), {key: e})})

without_entry(key) := object.union(object.remove(green_fixture, ["registry"]), {"registry": object.remove(green_fixture.registry, [key])})

# every key path and value name upper-cased (Windows matches both case-insensitively)
_upper_record(e) := {"exists": true, "values": {upper(n): v | some n, v in e.values}} if e.exists == true

else := e

upper_registry(reg) := {upper(k): _upper_record(e) | some k, e in reg}
'''

TEST_HELPERS_HKCU = r'''
# the green fixture with a second user hive in which one HKCU key's record is replaced / removed: one failing user
# among several must open the rule
with_user_entry(key, e) := object.union(object.remove(green_fixture, ["user_hives"]), {"user_hives": [
	green_fixture.user_hives[0],
	{"sid": "@SID2@", "registry": object.union(object.remove(green_fixture.user_hives[0].registry, [key]), {key: e})},
]})

without_user_entry(key) := object.union(object.remove(green_fixture, ["user_hives"]), {"user_hives": [
	green_fixture.user_hives[0],
	{"sid": "@SID2@", "registry": object.remove(green_fixture.user_hives[0].registry, [key])},
]})

'''


# ── emission ───────────────────────────────────────────────────────────────────────────────────────
def metadata(title, framework, domains):
    return ["# METADATA", f'# title: "{esc(title)}"', "# custom:", "#   class: security", f"#   framework: {framework}",
            "#   source: disa", f"#   domains: {domains}"]


KEY_MAIN = '''package stig_{d}.main

# Framework-key entrypoint bridge. The product addresses every framework by key at
# /v1/data/<key>/main/compliance_report; this package maps the key stig_{d} onto
# stig.{d}.main. Fail-closed: with no facts the report is non-compliant with an
# explicit finding, and the report object is always defined (never {{}}).
# Generated by tools/stig_generators/gen_browsers_office.py.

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
'''


def emit(cat_key):
    cfg = PLATFORMS[cat_key]
    d, rules = cfg["dir"], cfg["rules"]
    cat = json.load(open(os.path.join(CATS, f"{cat_key}.json")))
    by = {r["stig_id"]: r for r in cat["rules"]}
    extra = sorted(set(rules) - set(by))
    lacking = sorted(set(by) - set(rules))
    if extra or lacking:
        raise SystemExit(f"{cat_key}: two-way catalog gate: entries without a catalog rule {extra}; catalog rules without an entry {lacking}")
    if len(by) != len(cat["rules"]):
        raise SystemExit(f"{cat_key}: duplicate stig ids in the catalog")
    derived = hand = 0
    for sid, s in rules.items():
        ex, _ = verify(cat_key, sid, s, by[sid])
        if s["hand"]:
            hand += 1
        else:
            derived += 1
    bench, ver = cat["benchmark"], cat["version"]
    release = f"Release: {cat['release']} Benchmark Date: {cat['release_date']}"
    outdir = os.path.join(STIG, d)
    os.makedirs(os.path.join(outdir, "tests"), exist_ok=True)
    fw = f"stig_{d}"
    green = build_green(rules)
    kinds = {k: sum(1 for s in rules.values() if s["kind"] == k) for k in ("machine", "machine+attestation", "attestation")}
    written = []

    lib = metadata(f"DISA STIG — {bench} — registry and fact helpers", fw, cfg["domains"]) + [
        f"package stig.{d}.lib", "", "# Generated by tools/stig_generators/gen_browsers_office.py — regenerate, don't hand-edit.", "",
        "import rego.v1"] + LIB.replace("@LABEL@", cfg["label"]).split("\n")
    if any("version_at_least" in l for s in rules.values() for alt in s["m_alts"] for l in alt):
        lib += LIB_VERSION.split("\n")
    if cat_key == "ms_office_365_proplus":
        lib += (LIB_OFFICE.replace("@APPS@", ", ".join(q(a) for a in TOOLBAR_APPS))
                .replace("@TOOLBARS@", q(canon(O + r"\common\toolbars")))).split("\n")
    written.append(write_module(os.path.join(outdir, "lib.rego"), lib))

    mods = {}
    for sid in rules:
        mods.setdefault(cfg["modules"](sid), []).append(sid)
    test_files = {}
    for mod, sids in sorted(mods.items()):
        sids = sorted(sids)
        hk = sorted({k for sid in sids for k in rules[sid]["keys"]})
        lines = metadata(f"DISA STIG — {bench} — {mod}", fw, cfg["domains"]) + [
            f"package stig.{d}.{mod}", "", f"# DISA STIG — {bench}", f"# {ver} | {release}",
            f"# {len(sids)} rules, each written against its own check text (tools/stig_generators/gen_browsers_office.py;",
            "# regenerate, don't hand-edit). Input contract: the generator's docstring; the keys these rules read:"]
        lines += [f"#   {k}" for k in hk]
        lines += ["# FAIL-CLOSED: a rule whose evidence was not collected is Open with \"evidence missing\"; evidence of the",
                  "# wrong type or reported twice is Open with \"evidence invalid\"; an attestation is Not_Reviewed until",
                  "# input.attest.<key> is the boolean true.", "", "import rego.v1", "", f"import data.stig.{d}.lib", ""]
        finds = []
        for sid in sids:
            f, blk = rule_block(sid, by[sid], rules[sid])
            finds.append(f)
            lines += blk
        lines += ["findings := ["] + [f"\t{f}," for f in finds] + ["]"]
        written.append(write_module(os.path.join(outdir, f"{mod}.rego"), lines))
        t = [f"package stig.{d}.{mod}_test", "", "# Generated by tools/stig_generators/gen_browsers_office.py: per rule a pass test, the",
             "# failing values its check text names, evidence missing and evidence invalid, Not Applicable and attestation cases.", "",
             "import rego.v1", "", f"import data.stig.{d}_test as fx", ""]
        for sid in sids:
            t += rule_tests(d, mod, sid, rules[sid], green)
        written.append(write_module(os.path.join(outdir, "tests", f"test_{mod}.rego"), t))

    n = len(rules)
    cat1 = sum(1 for sid in rules if by[sid]["severity"] == "high")
    o = metadata(f"DISA STIG — {bench} — Master Aggregator", fw, cfg["domains"]) + [
        f"package stig.{d}", "", f"# DISA STIG — {bench} — Master Aggregator", f"# {ver} | {release}",
        f"# Coverage: {n} of {len(cat['rules'])} rules ({cat1} CAT I): {kinds['machine']} machine-checked, "
        f"{kinds['machine+attestation']} machine-checked plus an attestation,",
        f"# {kinds['attestation']} attestation-only. {derived} rules re-derived from the check text by the generator's extractor,",
        f"# {hand} hand entries with their reason. Rule IDs verified against the DISA XCCDF on {VERIFIED}.",
        "", "import rego.v1", ""] + [f"import data.stig.{d}.{m}" for m in sorted(mods)] + [""]
    names = sorted(mods)
    if len(names) == 1:
        o += [f"all_findings := {names[0]}.findings"]
    else:
        prev = f"{names[0]}.findings"
        for i, m in enumerate(names[1:], 1):
            o += [f"_acc_{i} := array.concat({prev}, {m}.findings)"]
            prev = f"_acc_{i}"
        o += [f"all_findings := {prev}"]
    o += ["", 'open_findings := [f | some f in all_findings; f.status == "Open"]', "",
          'not_reviewed_findings := [f | some f in all_findings; f.status == "Not_Reviewed"]', "",
          "unresolved_findings := array.concat(open_findings, not_reviewed_findings)", "",
          'cat_i_open := [f | some f in open_findings; f.severity == "CAT I"]', "",
          "default overall_compliant := false", "", "overall_compliant if count(cat_i_open) == 0", "",
          "default fully_compliant := false", "", "fully_compliant if count(unresolved_findings) == 0", "",
          "stig_assessment := {", '\t"metadata": {', f'\t\t"stig_title": "{esc(bench)}",', f'\t\t"version": "{ver}",',
          f'\t\t"release": "{esc(release)}",', f'\t\t"platform": "{esc(cfg["label"])}",',
          '\t\t"assessed_host": object.get(input, ["system_info", "hostname"], "unknown"),', "\t},", '\t"summary": {',
          '\t\t"total_findings": count(all_findings),', '\t\t"open": count(open_findings),',
          '\t\t"not_a_finding": count([f | some f in all_findings; f.status == "Not_a_Finding"]),',
          '\t\t"not_applicable": count([f | some f in all_findings; f.status == "Not_Applicable"]),',
          '\t\t"not_reviewed": count(not_reviewed_findings),', '\t\t"cat_i_open": count(cat_i_open),',
          '\t\t"overall_compliant": overall_compliant,', '\t\t"fully_compliant": fully_compliant,', "\t},",
          '\t"findings": all_findings,', "}", "",
          "# Uniform library entrypoint contract (consumed by the .main alias's fail-closed gate).",
          "compliance_report := {",
          "\t# every rule's DISA status (Not_a_Finding, Open, Not_Applicable, Not_Reviewed), for rollups such as",
          "\t# crosswalk.correlation; open_findings are the unresolved ones (Open and Not_Reviewed)",
          '\t"rule_results": [{"rule": f.stig_id, "status": f.status} | some f in all_findings],',
          '\t"total_controls": count(all_findings),', '\t"open_findings": unresolved_findings,',
          '\t"passed_controls": count(all_findings) - count(unresolved_findings),',
          '\t"failed_controls": count(unresolved_findings),', '\t"compliant": fully_compliant,', "}"]
    written.append(write_module(os.path.join(outdir, f"stig_{d}_complete.rego"), o))

    alias = ALIAS_TMPL.format(pkg=d)
    meta = "\n".join(metadata(f"Framework-key entrypoint alias with the fail-closed gate — {bench}", fw, cfg["domains"]))
    alias = alias.replace("package stig.", meta + "\npackage stig.", 1)
    written.append(write_module(os.path.join(outdir, f"stig_{d}_main.rego"), alias.rstrip("\n").split("\n")))
    km = metadata(f"Bridge: expose {fw} under the /v1/data/<framework>/main/compliance_report entrypoint", fw, cfg["domains"])
    written.append(write_module(os.path.join(outdir, f"stig_{d}_key_main.rego"), km + KEY_MAIN.format(d=d).rstrip("\n").split("\n")))

    gs = json.dumps(green, indent="\t").replace("\n", "\n")
    hkcu = "user_hives" in green
    t = [f"package stig.{d}_test", "", "# Generated by tools/stig_generators/gen_browsers_office.py — the green fixture, the input",
         "# helpers the per-rule tests use, and the platform-level fail-closed tests.", "", "import rego.v1", "",
         f"import data.stig.{d}", "", f"green_fixture := {gs}", ""]
    t += TEST_HELPERS.split("\n")
    if hkcu:
        t += TEST_HELPERS_HKCU.replace("@SID2@", SID2).split("\n")
    t += ["test_report_wellformed_on_empty_input if {", f"\treport := {d}.stig_assessment with input as {{}}",
          f"\treport.summary.total_findings == {n}", "}", "",
          "test_nothing_passes_on_empty_input if {", f"\tfs := {d}.all_findings with input as {{}}", f"\tcount(fs) == {n}",
          '\tcount([f | some f in fs; f.status in {"Not_a_Finding", "Not_Applicable"}]) == 0', "}", "",
          "test_every_rule_passes_on_green_fixture if {", f"\treport := {d}.stig_assessment with input as green_fixture",
          f"\treport.summary.total_findings == {n}", f"\treport.summary.not_a_finding == {n}", "\treport.summary.fully_compliant == true", "}", "",
          "test_rule_results_carry_every_rule if {", f"\trep := {d}.compliance_report with input as green_fixture",
          f"\tcount(rep.rule_results) == {n}", f"\trep.total_controls == {n}", "\trep.compliant == true", "}", "",
          "test_main_fail_closed_on_empty_input if {", f"\trep := data.stig.{d}.main.compliance_report with input as {{}}",
          "\trep.compliant == false", "\trep.facts_supplied == false", f"\trep.failed_controls == {n}", "}", "",
          "test_main_compliant_on_green_fixture if {", f"\trep := data.stig.{d}.main.compliance_report with input as green_fixture",
          "\trep.compliant == true", "\trep.violation_count == 0", "}", "",
          "test_key_main_fail_closed_on_empty_input if {", f"\trep := data.stig_{d}.main.compliance_report with input as {{}}",
          "\trep.compliant == false", "\tcount(rep.violations) > 0", "}", "",
          "test_key_main_compliant_on_green_fixture if {", f"\trep := data.stig_{d}.main.compliance_report with input as green_fixture",
          "\trep.compliant == true", "}", "",
          "test_partial_input_is_not_compliant if {",
          f'\trep := data.stig.{d}.main.compliance_report with input as {{"system_info": {{"hostname": "host01.example.com"}}}}',
          "\trep.compliant == false", "\trep.facts_supplied == true", "}", "",
          "# Windows matches key paths and value names case-insensitively: upper-cased, the green fixture still passes",
          "test_key_and_value_names_match_in_any_case if {",
          '\tfacts := object.union(object.remove(green_fixture, ["registry"]), {"registry": upper_registry(green_fixture.registry)})']
    if hkcu:
        t += ['\tfacts2 := object.union(object.remove(facts, ["user_hives"]), {"user_hives": [{"sid": green_fixture.user_hives[0].sid, "registry": upper_registry(green_fixture.user_hives[0].registry)}]})',
              f"\treport := {d}.stig_assessment with input as facts2"]
    else:
        t += [f"\treport := {d}.stig_assessment with input as facts"]
    t += ["\treport.summary.fully_compliant == true", "}", ""]
    k0 = sorted(green["registry"])[0] if green.get("registry") else None
    if k0:
        t += ["# the same key reported twice under different case is not evidence",
              "test_a_key_reported_twice_is_evidence_invalid if {",
              f'\tfacts := object.union(green_fixture, {{"registry": {{{q(k0.upper())}: green_fixture.registry[{q(k0)}]}}}})',
              f"\treport := {d}.stig_assessment with input as facts",
              '\tsome f in report.findings', '\tf.status == "Open"', '\tcontains(f.detail, "reported 2 times")', "}", ""]
    if hkcu:
        t += ["# HKCU rules: no user hive listed is evidence missing; a second passing user changes nothing",
              "test_no_user_hives_is_evidence_missing if {",
              f'\treport := {d}.stig_assessment with input as object.remove(green_fixture, ["user_hives"])',
              '\tcount([f | some f in report.findings; contains(f.detail, "user_hives not collected")]) > 0', "}", "",
              "test_an_empty_user_hive_list_is_evidence_missing if {",
              f'\treport := {d}.stig_assessment with input as object.union(green_fixture, {{"user_hives": []}})',
              '\tcount([f | some f in report.findings; contains(f.detail, "user_hives not collected")]) > 0', "}", "",
              "test_two_passing_user_hives_pass if {",
              f'\treport := {d}.stig_assessment with input as object.union(green_fixture, {{"user_hives": [green_fixture.user_hives[0], {{"sid": "{SID2}", "registry": green_fixture.user_hives[0].registry}}]}})',
              "\treport.summary.fully_compliant == true", "}", ""]
    written.append(write_module(os.path.join(outdir, "tests", f"test_stig_{d}.rego"), t))
    opa_fmt(written)
    guard_evidence(outdir)
    print(f"{cat_key} -> {d}: {ver} ({cat['release_date']}): {n} of {len(cat['rules'])} rules ({cat1} CAT I): "
          f"{kinds['machine']} machine, {kinds['machine+attestation']} machine+attestation, {kinds['attestation']} attestation; "
          f"{derived} extractor-derived, {hand} hand entries")


if __name__ == "__main__":
    for key in (sys.argv[1:] or list(PLATFORMS)):
        if key not in PLATFORMS:
            raise SystemExit(f"unknown catalog key {key}; known: {', '.join(PLATFORMS)}")
        emit(key)
