#!/usr/bin/env python3
"""Keep the written reference policies of policy_documents/ traceable to the 800-53 spine and to library evidence.

Each policy (policy_documents/policies/*.md) starts with YAML front matter and numbers its statements in the body.
Every statement names the NIST SP 800-53 Rev. 5 controls (the spine) it carries out. This script derives, from the
committed crosswalk data and nothing else, what the library holds for each of those controls, and writes it into
the policy, the section README and a machine-readable index.

    python3 scripts/gen_policy_traceability.py --write       # regenerate control blocks, appendices, README table, index.json
    python3 scripts/gen_policy_traceability.py --check       # exit 1 when anything is stale or inconsistent
    python3 scripts/gen_policy_traceability.py --self-test   # seed three defects in a temporary copy; each must be caught
    python3 scripts/gen_policy_traceability.py --docx DIR    # one DOCX per policy in DIR (needs pandoc); not committed

What --check enforces (the first failure message names the file):
  * a spine id in any front matter exists in converters/exports/crosswalk_csv/dist/spine_800_53.csv;
  * the front-matter `statements` match the numbered statements of the body, in order, with the same parameters,
    and every statement says "shall";
  * every control of the policy's family that the 800-53 Moderate baseline selects is referenced by a statement or
    listed, with a reason, under "Controls not addressed by this policy";
  * every bracketed parameter of a statement, [name: value], has a row of the Parameters table with the same
    value, every row is used, and a row's source is either "convention, no library check" or names a file that
    exists in this repository;
  * the generated blocks (document control, traceability appendix), the status table in policy_documents/README.md
    and policy_documents/index.json equal what --write would produce.

Where the library's evidence for a control comes from (all offline, standard library plus PyYAML):
  * STIG rules mapped to the control, per platform prefix: spine_800_53.csv (stig_rule_count, stig_<prefix>);
  * the library's NIST SP 800-53 module: whether it evaluates the control from collected facts or by a signed
    attestation, read from frameworks/federal/nist/sp_800_53/nist_800_53_index.rego (`order`, `attestation_controls`);
    the family module file is named from the control's family;
  * frameworks that cite the control by its own id: spine_800_53.csv (library_controls);
  * authoritative framework maps that select the control: converters/exports/crosswalk_csv/dist/framework_to_800_53.csv,
    with the variants of one family of maps collapsed (fedramp_rev5_* to fedramp, govramp_* to govramp, txramp_* to
    txramp; the identity maps of the 800-53 baselines are left out).
A control with no STIG rule and no evaluation from collected facts reads "attestation only: no automated check in
the library". Deterministic: sorted everywhere, no dates, no network.
"""
from __future__ import annotations

import csv
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("gen_policy_traceability.py needs PyYAML (python3 -m pip install pyyaml)")

ROOT = pathlib.Path(__file__).resolve().parents[1]
PD = "policy_documents"
CSV_DIR = "converters/exports/crosswalk_csv/dist"
NIST_DIR = "frameworks/federal/nist/sp_800_53"
INDEX_REGO = f"{NIST_DIR}/nist_800_53_index.rego"

FAMILY_DIRS = {
    "AC": "access_control", "AT": "awareness_training", "AU": "audit_accountability",
    "CA": "assessment_authorization", "CM": "configuration_management", "CP": "contingency_planning",
    "IA": "identification_authentication", "IR": "incident_response", "MA": "maintenance",
    "MP": "media_protection", "PE": "physical_environmental", "PL": "planning", "PM": "program_management",
    "PS": "personnel_security", "PT": "pii_processing_transparency", "RA": "risk_assessment",
    "SA": "system_services_acquisition", "SC": "system_communications", "SI": "system_information_integrity",
    "SR": "supply_chain_risk",
}

# Families whose written policy is not published yet: (family, title, file name, one-line scope).
PLANNED = [
    ("AT", "Awareness and Training Policy", "awareness-and-training", "Security and privacy awareness, role-based training and training records."),
    ("CA", "Assessment, Authorization and Monitoring Policy", "assessment-authorization-and-monitoring", "Control assessments, system interconnections, remediation plans and continuous monitoring."),
    ("MA", "Maintenance Policy", "maintenance", "Controlled maintenance, maintenance tools and supervised remote and third-party maintenance."),
    ("MP", "Media Protection Policy", "media-protection", "Media access, marking, storage, transport and sanitisation."),
    ("PE", "Physical and Environmental Protection Policy", "physical-and-environmental-protection", "Facility access, visitors, monitoring and environmental safeguards."),
    ("PS", "Personnel Security Policy", "personnel-security", "Position risk, screening, termination and transfer, access agreements and sanctions."),
    ("PT", "Personally Identifiable Information Processing and Transparency Policy", "pii-processing-and-transparency", "Authority and purpose for processing personal data, consent, notices and data subject requests."),
    ("RA", "Risk Assessment Policy", "risk-assessment", "Security categorisation, risk assessment, vulnerability monitoring and scanning."),
    ("SA", "System and Services Acquisition Policy", "system-and-services-acquisition", "Acquisition, system development life cycle, developer testing and external services."),
    ("SC", "System and Communications Protection Policy", "system-and-communications-protection", "Boundary protection, transmission and storage protection, cryptography and network segmentation."),
    ("SR", "Supply Chain Risk Management Policy", "supply-chain-risk-management", "Supply chain risk plan, supplier assessment, provenance and component authenticity."),
]

BEGIN_CTRL, END_CTRL = "<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->", "<!-- END GENERATED DOCUMENT CONTROL -->"
BEGIN_APP, END_APP = "<!-- BEGIN GENERATED TRACEABILITY: do not edit; run make policy-documents -->", "<!-- END GENERATED TRACEABILITY -->"
BEGIN_TAB, END_TAB = "<!-- BEGIN GENERATED POLICY TABLE: do not edit; run make policy-documents -->", "<!-- END GENERATED POLICY TABLE -->"

CONVENTION = "convention, no library check"
ATTEST_ONLY = "attestation only: no automated check in the library"
REQUIRED = ("id", "title", "version", "status", "owner_role", "approver_role", "effective_date", "families",
            "review_cycle_months", "statements")
STMT_RE = re.compile(r"^\*\*([A-Z]{2,4}-\d{2})\*\*\s+(.*\S)\s*$")
PARAM_RE = re.compile(r"\[([a-z][a-z0-9 /-]*): ([^\[\]]+)\](?!\()")
CTRL_RE = re.compile(r"^[A-Z]{2}-\d+$")
NOT_ADDR_HEAD = "### Controls not addressed by this policy"
PARAM_HEAD = "### Parameters"


def natkey(cid: str):
    return [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", cid)]


# ---------------------------------------------------------------------------------------------------- data


class Data:
    """What the library knows about each spine control, read once."""

    def __init__(self, root: pathlib.Path):
        d = root / CSV_DIR
        with open(d / "spine_800_53.csv", newline="", encoding="utf-8") as f:
            self.spine = {r["nist_800_53"]: r for r in csv.DictReader(f)}
        self.prefixes = [k[5:] for k in next(iter(self.spine.values())) if k.startswith("stig_") and k != "stig_rule_count"]
        text = (root / INDEX_REGO).read_text(encoding="utf-8")
        self.attested = set(re.findall(r'"([A-Z]{2}-\d+(?:\(\d+\))?)"', self._block(text, "attestation_controls")))
        self.evaluated = set(re.findall(r'"([A-Z]{2}-\d+(?:\(\d+\))?)"', self._block(text, "order")))
        self.maps: dict[str, set[str]] = {}
        with open(d / "framework_to_800_53.csv", newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                if r["status"] != "authoritative" or r["map"].startswith("nist_800_53b_"):
                    continue
                name = re.sub(r"^(fedramp|govramp|txramp)_.*", r"\1", r["map"])
                for cid in r["nist_800_53"].split(";"):
                    self.maps.setdefault(re.sub(r"\(\d+\)$", "", cid.strip()), set()).add(name)

    @staticmethod
    def _block(text: str, name: str) -> str:
        m = re.search(rf"^{name} := [\[{{](.*?)^[\]}}]", text, re.S | re.M)
        if not m:
            sys.exit(f"{INDEX_REGO}: cannot find `{name}`")
        return m.group(1)

    def baseline(self, cid: str) -> str:
        r = self.spine[cid]
        return " ".join(k for k, col in (("L", "baseline_low"), ("M", "baseline_moderate"), ("H", "baseline_high")) if r[col] == "yes") or "none"

    def moderate(self, family: str) -> list[str]:
        return sorted((c for c, r in self.spine.items() if c.split("-")[0] == family and r["baseline_moderate"] == "yes"), key=natkey)

    def evidence(self, cid: str) -> str:
        r = self.spine[cid]
        parts = []
        n = int(r["stig_rule_count"] or 0)
        plats = sorted(p for p in self.prefixes if r.get("stig_" + p))
        if n:
            parts.append(f"{n} STIG rule{'s' if n != 1 else ''} ({', '.join(plats)})")
        fam = cid.split("-")[0]
        facts = cid in self.evaluated and cid not in self.attested
        if facts:
            parts.append(f"nist_800_53 module reads collected facts ({FAMILY_DIRS[fam]}/{fam.lower()}_controls.rego)")
        elif cid in self.attested:
            parts.append(f"nist_800_53 module takes a signed attestation ({FAMILY_DIRS[fam]}/{fam.lower()}_controls.rego)")
        cited = sorted({a.split(":")[0] for a in r["library_controls"].split(";") if a})
        if cited:
            parts.append("cited by " + ", ".join(cited))
        maps = sorted(self.maps.get(cid, ()))
        if maps:
            parts.append("selected by maps " + ", ".join(maps))
        if not n and not facts:
            parts.insert(0, ATTEST_ONLY)
        return "; ".join(parts)


# ---------------------------------------------------------------------------------------------------- policies


class Policy:
    def __init__(self, path: pathlib.Path, root: pathlib.Path):
        self.path, self.rel = path, str(path.relative_to(root))
        text = path.read_text(encoding="utf-8")
        m = re.match(r"---\n(.*?)\n---\n(.*)\Z", text, re.S)
        if not m:
            raise ValueError(f"{self.rel}: no YAML front matter")
        self.fm = yaml.safe_load(m.group(1)) or {}
        self.front, self.body = m.group(1), m.group(2)

    # the body without the generated blocks: what a person wrote
    def authored(self) -> str:
        b = re.sub(re.escape(BEGIN_CTRL) + r".*?" + re.escape(END_CTRL), "", self.body, flags=re.S)
        return re.sub(re.escape(BEGIN_APP) + r".*", "", b, flags=re.S)

    def statements(self) -> list[tuple[str, str]]:
        out = []
        for line in self.authored().splitlines():
            m = STMT_RE.match(line)
            if m:
                out.append((m.group(1), m.group(2)))
        return out

    def section(self, heading: str) -> list[str]:
        lines, out, on = self.authored().splitlines(), [], False
        for ln in lines:
            if ln.strip() == heading:
                on = True
                continue
            if on and re.match(r"^#{1,3} ", ln):
                break
            if on:
                out.append(ln)
        return out

    def parameters_table(self) -> dict[str, tuple[str, str]]:
        rows = {}
        for ln in self.section(PARAM_HEAD):
            cells = [c.strip() for c in ln.strip().strip("|").split("|")]
            if ln.strip().startswith("|") and len(cells) == 3 and cells[0].lower() != "parameter" and not set(cells[0]) <= set("-: "):
                rows[cells[0]] = (cells[1], cells[2])
        return rows

    def not_addressed(self) -> dict[str, str]:
        out = {}
        for ln in self.section(NOT_ADDR_HEAD):
            m = re.match(r"^- ([A-Z]{2}-\d+): (.+\S)\s*$", ln)
            if m:
                out[m.group(1)] = m.group(2)
        return out


def load_policies(root: pathlib.Path) -> list[Policy]:
    return [Policy(p, root) for p in sorted((root / PD / "policies").glob("*.md"))]


# ---------------------------------------------------------------------------------------------------- generated text


def control_block(p: Policy) -> str:
    fm = p.fm
    rows = [
        ("Title", fm["title"]), ("Policy id", fm["id"]), ("Version", fm["version"]), ("Status", fm["status"]),
        ("Owner", fm["owner_role"]), ("Approver", fm["approver_role"]), ("Effective date", fm["effective_date"]),
        ("Review cycle", f"every {fm['review_cycle_months']} months"),
        ("800-53 families", ", ".join(fm["families"])),
    ]
    t = ["| Field | Value |", "|---|---|"] + [f"| {a} | {b} |" for a, b in rows]
    return BEGIN_CTRL + "\n" + "\n".join(t) + "\n" + END_CTRL


def coverage(p: Policy, data: Data) -> list[tuple[str, list[str], list[str], list[str]]]:
    refd = {c for s in p.fm["statements"] for c in s["spine"]}
    na = p.not_addressed()
    out = []
    for fam in p.fm["families"]:
        mod = data.moderate(fam)
        out.append((fam, mod, [c for c in mod if c in refd], [c for c in mod if c in na and c not in refd]))
    return out


def short_evidence(data: Data, cid: str) -> str:
    """The one-phrase evidence for a control, used in the per-statement table (the full text is in the per-control table)."""
    n = int(data.spine[cid]["stig_rule_count"] or 0)
    parts = [f"{n} STIG rules"] if n else []
    if cid in data.attested:
        parts.append("signed attestation")
    elif cid in data.evaluated:
        parts.append("collected facts")
    facts = cid in data.evaluated and cid not in data.attested
    return ", ".join(parts) if (n or facts) else ATTEST_ONLY


def appendix(p: Policy, data: Data) -> str:
    L = [BEGIN_APP, "", "## Appendix A. Traceability (generated)", "",
         "Generated by `scripts/gen_policy_traceability.py` from the 800-53 spine "
         f"(`{CSV_DIR}/spine_800_53.csv`) and the library's crosswalk data. Do not edit by hand: run `make policy-documents`. "
         "Baseline letters are L (Low), M (Moderate), H (High). \"Evidence\" says how the library checks the control: "
         "STIG rules mapped to it, and whether the library's NIST SP 800-53 module reads collected facts or takes a signed "
         f"attestation. A control with no STIG rule and no evaluation from collected facts is marked \"{ATTEST_ONLY}\".", "",
         "### A.1 Statements and the controls they carry out", "",
         "| Statement | Spine controls (baseline) | Evidence in this library |", "|---|---|---|"]
    used: set[str] = set()
    for s in p.fm["statements"]:
        cs = sorted(s["spine"], key=natkey)
        used |= set(cs)
        L.append(f"| {s['id']} | " + "<br>".join(f"{c} ({data.baseline(c)})" for c in cs) + " | "
                 + "<br>".join(f"{c}: {short_evidence(data, c)}" for c in cs) + " |")
    L += ["", "### A.2 Evidence for each control", "",
          "| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |", "|---|---|---|"]
    for c in sorted(used, key=natkey):
        L.append(f"| {c} | {data.baseline(c)} | {data.evidence(c)} |")
    L += ["", "### A.3 Moderate-baseline coverage", "", "| Family | Moderate controls | Referenced | Not addressed here |", "|---|---|---|---|"]
    for fam, mod, ref, na in coverage(p, data):
        L.append(f"| {fam} | {len(mod)} | {len(ref)} | {', '.join(na) if na else 'none'} |")
    L += ["", END_APP]
    return "\n".join(L)


def render_policy(p: Policy, data: Data) -> str:
    body = p.body
    ctrl = control_block(p)
    if BEGIN_CTRL in body:
        body = re.sub(re.escape(BEGIN_CTRL) + r".*?" + re.escape(END_CTRL), lambda _m: ctrl, body, flags=re.S)
    else:
        body = re.sub(r"(^# .*\n)", lambda m: m.group(1) + "\n" + ctrl + "\n", body, count=1, flags=re.M)
    app = appendix(p, data)
    if BEGIN_APP in body:
        body = re.sub(re.escape(BEGIN_APP) + r".*" , lambda _m: app, body, flags=re.S)
    else:
        body = body.rstrip("\n") + "\n\n" + app
    return f"---\n{p.front}\n---\n{body.rstrip(chr(10))}\n"


def fam_str(fams) -> str:
    return ", ".join(fams)


def status_table(policies: list[Policy]) -> str:
    L = [BEGIN_TAB, "", "| Policy | Families | Version | Status | Statements | Scope |", "|---|---|---|---|---|---|"]
    rows = []
    for p in policies:
        rel = f"policies/{p.path.name}"
        rows.append((0 if p.fm["id"] == "POL-ISP" else 1, p.fm["families"][0], f"| [{p.fm['title']}]({rel}) | {fam_str(p.fm['families'])} | {p.fm['version']} | {p.fm['status']} | {len(p.fm['statements'])} | {p.fm.get('scope', '')} |"))
    for fam, title, name, scope in PLANNED:
        rows.append((2, fam, f"| {title} | {fam} | | planned | | {scope} |"))
    L += [r[2] for r in sorted(rows, key=lambda r: (r[0], r[1]))]
    L += ["", END_TAB]
    return "\n".join(L)


def index_json(policies: list[Policy]) -> str:
    doc = {"policy_documents": {
        "note": "generated by scripts/gen_policy_traceability.py; one top-level key because `opa test .` loads JSON files as data",
        "policies": [{"id": p.fm["id"], "title": p.fm["title"], "version": p.fm["version"], "status": p.fm["status"],
                      "families": p.fm["families"], "file": f"{PD}/policies/{p.path.name}",
                      "statements": [{"id": s["id"], "spine": sorted(s["spine"], key=natkey)} for s in p.fm["statements"]]}
                     for p in policies],
        "planned": [{"family": f, "title": t, "scope": sc} for f, t, _n, sc in PLANNED],
    }}
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def render_readme(root: pathlib.Path, policies: list[Policy]) -> str:
    text = (root / PD / "README.md").read_text(encoding="utf-8")
    tab = status_table(policies)
    if BEGIN_TAB not in text:
        raise ValueError(f"{PD}/README.md has no policy-table markers")
    return re.sub(re.escape(BEGIN_TAB) + r".*?" + re.escape(END_TAB), lambda _m: tab, text, flags=re.S)


# ---------------------------------------------------------------------------------------------------- checks


def check_policy(p: Policy, data: Data, root: pathlib.Path) -> list[str]:
    e, fm = [], p.fm
    miss = [k for k in REQUIRED if k not in fm]
    if miss:
        return [f"{p.rel}: front matter lacks {', '.join(miss)}"]
    if fm["status"] != "published":
        e.append(f"{p.rel}: a file under policies/ must have status published (planned policies have no file)")
    if not re.fullmatch(r"\d+\.\d+", str(fm["version"])):
        e.append(f"{p.rel}: version must read X.Y")
    if not isinstance(fm["review_cycle_months"], int) or fm["review_cycle_months"] <= 0:
        e.append(f"{p.rel}: review_cycle_months must be a positive integer")
    for fam in fm["families"]:
        if fam not in FAMILY_DIRS:
            e.append(f"{p.rel}: unknown 800-53 family {fam}")
    refd = set()
    for s in fm["statements"]:
        if not s.get("spine"):
            e.append(f"{p.rel}: statement {s.get('id')} names no spine control")
        for c in s.get("spine", []):
            refd.add(c)
            if c not in data.spine:
                e.append(f"{p.rel}: statement {s['id']} cites {c}, which is not a row of spine_800_53.csv")
    body_st = p.statements()
    fm_ids = [s["id"] for s in fm["statements"]]
    if [i for i, _ in body_st] != fm_ids:
        e.append(f"{p.rel}: front-matter statements {fm_ids} do not match the numbered statements of the body {[i for i, _ in body_st]}")
    table = p.parameters_table()
    used = set()
    for sid, text in body_st:
        if not re.search(r"\bshall\b", text):
            e.append(f"{p.rel}: statement {sid} does not say \"shall\"")
        found = {m.group(1): m.group(2).strip() for m in PARAM_RE.finditer(text)}
        used |= set(found)
        want = next((s for s in fm["statements"] if s["id"] == sid), None)
        if want is not None and sorted(want.get("parameters", [])) != sorted(found):
            e.append(f"{p.rel}: statement {sid} has parameters {sorted(found)} in the body but {sorted(want.get('parameters', []))} in the front matter")
        for name, val in found.items():
            if name not in table:
                e.append(f"{p.rel}: statement {sid} uses the parameter [{name}] but the Parameters table has no row for it")
            elif table[name][0] != val:
                e.append(f"{p.rel}: parameter [{name}] reads \"{val}\" in {sid} but \"{table[name][0]}\" in the Parameters table")
    for name, (_val, src) in table.items():
        if name not in used:
            e.append(f"{p.rel}: Parameters table row \"{name}\" is not used by any statement")
        paths = re.findall(r"`([^`]+\.rego)`", src)
        if src.strip().startswith(CONVENTION):
            pass
        elif src.strip().lower().startswith("convention"):
            e.append(f"{p.rel}: parameter \"{name}\" source must read \"{CONVENTION}\"")
        elif not paths:
            e.append(f"{p.rel}: parameter \"{name}\" source must be \"{CONVENTION}\" or name a `.rego` file in backticks")
        for q in paths:
            if not (root / q).is_file():
                e.append(f"{p.rel}: parameter \"{name}\" cites {q}, which does not exist")
    na = p.not_addressed()
    out = []
    for fam in p.fm["families"]:
        mod = data.moderate(fam)
        out.append((fam, mod, [c for c in mod if c in refd], [c for c in mod if c in na and c not in refd]))
    return out


def short_evidence(data: Data, cid: str) -> str:
    """The one-phrase evidence for a control, used in the per-statement table (the full text is in the per-control table)."""
    n = int(data.spine[cid]["stig_rule_count"] or 0)
    parts = [f"{n} STIG rules"] if n else []
    if cid in data.attested:
        parts.append("signed attestation")
    elif cid in data.evaluated:
        parts.append("collected facts")
    facts = cid in data.evaluated and cid not in data.attested
    return ", ".join(parts) if (n or facts) else ATTEST_ONLY


def appendix(p: Policy, data: Data) -> str:
    L = [BEGIN_APP, "", "## Appendix A. Traceability (generated)", "",
         "Generated by `scripts/gen_policy_traceability.py` from the 800-53 spine "
         f"(`{CSV_DIR}/spine_800_53.csv`) and the library's crosswalk data. Do not edit by hand: run `make policy-documents`. "
         "Baseline letters are L (Low), M (Moderate), H (High). \"Evidence\" says how the library checks the control: "
         "STIG rules mapped to it, and whether the library's NIST SP 800-53 module reads collected facts or takes a signed "
         f"attestation. A control with no STIG rule and no evaluation from collected facts is marked \"{ATTEST_ONLY}\".", "",
         "### A.1 Statements and the controls they carry out", "",
         "| Statement | Spine controls (baseline) | Evidence in this library |", "|---|---|---|"]
    used: set[str] = set()
    for s in p.fm["statements"]:
        cs = sorted(s["spine"], key=natkey)
        used |= set(cs)
        L.append(f"| {s['id']} | " + "<br>".join(f"{c} ({data.baseline(c)})" for c in cs) + " | "
                 + "<br>".join(f"{c}: {short_evidence(data, c)}" for c in cs) + " |")
    L += ["", "### A.2 Evidence for each control", "",
          "| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |", "|---|---|---|"]
    for c in sorted(used, key=natkey):
        L.append(f"| {c} | {data.baseline(c)} | {data.evidence(c)} |")
    L += ["", "### A.3 Moderate-baseline coverage", "", "| Family | Moderate controls | Referenced | Not addressed here |", "|---|---|---|---|"]
    for fam, mod, ref, na in coverage(p, data):
        L.append(f"| {fam} | {len(mod)} | {len(ref)} | {', '.join(na) if na else 'none'} |")
    L += ["", END_APP]
    return "\n".join(L)


def render_policy(p: Policy, data: Data) -> str:
    body = p.body
    ctrl = control_block(p)
    if BEGIN_CTRL in body:
        body = re.sub(re.escape(BEGIN_CTRL) + r".*?" + re.escape(END_CTRL), lambda _m: ctrl, body, flags=re.S)
    else:
        body = re.sub(r"(^# .*\n)", lambda m: m.group(1) + "\n" + ctrl + "\n", body, count=1, flags=re.M)
    app = appendix(p, data)
    if BEGIN_APP in body:
        body = re.sub(re.escape(BEGIN_APP) + r".*" , lambda _m: app, body, flags=re.S)
    else:
        body = body.rstrip("\n") + "\n\n" + app
    return f"---\n{p.front}\n---\n{body.rstrip(chr(10))}\n"


def fam_str(fams) -> str:
    return ", ".join(fams)


def status_table(policies: list[Policy]) -> str:
    L = [BEGIN_TAB, "", "| Policy | Families | Version | Status | Statements | Scope |", "|---|---|---|---|---|---|"]
    rows = []
    for p in policies:
        rel = f"policies/{p.path.name}"
        rows.append((0 if p.fm["id"] == "POL-ISP" else 1, p.fm["families"][0], f"| [{p.fm['title']}]({rel}) | {fam_str(p.fm['families'])} | {p.fm['version']} | {p.fm['status']} | {len(p.fm['statements'])} | {p.fm.get('scope', '')} |"))
    for fam, title, name, scope in PLANNED:
        rows.append((2, fam, f"| {title} | {fam} | | planned | | {scope} |"))
    L += [r[2] for r in sorted(rows, key=lambda r: (r[0], r[1]))]
    L += ["", END_TAB]
    return "\n".join(L)


def index_json(policies: list[Policy]) -> str:
    doc = {"policy_documents": {
        "note": "generated by scripts/gen_policy_traceability.py; one top-level key because `opa test .` loads JSON files as data",
        "policies": [{"id": p.fm["id"], "title": p.fm["title"], "version": p.fm["version"], "status": p.fm["status"],
                      "families": p.fm["families"], "file": f"{PD}/policies/{p.path.name}",
                      "statements": [{"id": s["id"], "spine": sorted(s["spine"], key=natkey)} for s in p.fm["statements"]]}
                     for p in policies],
        "planned": [{"family": f, "title": t, "scope": sc} for f, t, _n, sc in PLANNED],
    }}
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def render_readme(root: pathlib.Path, policies: list[Policy]) -> str:
    text = (root / PD / "README.md").read_text(encoding="utf-8")
    tab = status_table(policies)
    if BEGIN_TAB not in text:
        raise ValueError(f"{PD}/README.md has no policy-table markers")
    return re.sub(re.escape(BEGIN_TAB) + r".*?" + re.escape(END_TAB), lambda _m: tab, text, flags=re.S)


# ---------------------------------------------------------------------------------------------------- checks


def check_policy(p: Policy, data: Data, root: pathlib.Path) -> list[str]:
    e, fm = [], p.fm
    miss = [k for k in REQUIRED if k not in fm]
    if miss:
        return [f"{p.rel}: front matter lacks {', '.join(miss)}"]
    if fm["status"] != "published":
        e.append(f"{p.rel}: a file under policies/ must have status published (planned policies have no file)")
    if not re.fullmatch(r"\d+\.\d+", str(fm["version"])):
        e.append(f"{p.rel}: version must read X.Y")
    if not isinstance(fm["review_cycle_months"], int) or fm["review_cycle_months"] <= 0:
        e.append(f"{p.rel}: review_cycle_months must be a positive integer")
    for fam in fm["families"]:
        if fam not in FAMILY_DIRS:
            e.append(f"{p.rel}: unknown 800-53 family {fam}")
    refd = set()
    for s in fm["statements"]:
        if not s.get("spine"):
            e.append(f"{p.rel}: statement {s.get('id')} names no spine control")
        for c in s.get("spine", []):
            refd.add(c)
            if c not in data.spine:
                e.append(f"{p.rel}: statement {s['id']} cites {c}, which is not a row of spine_800_53.csv")
    body_st = p.statements()
    fm_ids = [s["id"] for s in fm["statements"]]
    if [i for i, _ in body_st] != fm_ids:
        e.append(f"{p.rel}: front-matter statements {fm_ids} do not match the numbered statements of the body {[i for i, _ in body_st]}")
    table = p.parameters_table()
    used = set()
    for sid, text in body_st:
        if not re.search(r"\bshall\b", text):
            e.append(f"{p.rel}: statement {sid} does not say \"shall\"")
        found = {m.group(1): m.group(2).strip() for m in PARAM_RE.finditer(text)}
        used |= set(found)
        want = next((s for s in fm["statements"] if s["id"] == sid), None)
        if want is not None and sorted(want.get("parameters", [])) != sorted(found):
            e.append(f"{p.rel}: statement {sid} has parameters {sorted(found)} in the body but {sorted(want.get('parameters', []))} in the front matter")
        for name, val in found.items():
            if name not in table:
                e.append(f"{p.rel}: statement {sid} uses the parameter [{name}] but the Parameters table has no row for it")
            elif table[name][0] != val:
                e.append(f"{p.rel}: parameter [{name}] reads \"{val}\" in {sid} but \"{table[name][0]}\" in the Parameters table")
    for name, (_val, src) in table.items():
        if name not in used:
            e.append(f"{p.rel}: Parameters table row \"{name}\" is not used by any statement")
        if src.strip().lower().startswith("convention"):
            if src.strip() != CONVENTION and not src.strip().startswith(CONVENTION):
                e.append(f"{p.rel}: parameter \"{name}\" source must read \"{CONVENTION}\"")
        else:
            paths = re.findall(r"`([^`]+\.rego)`", src)
            if not paths:
                e.append(f"{p.rel}: parameter \"{name}\" source must be \"{CONVENTION}\" or name a `.rego` file in backticks")
            for q in paths:
                if not (root / q).is_file():
                    e.append(f"{p.rel}: parameter \"{name}\" cites {q}, which does not exist")
    na = p.not_addressed()
    for c, why in na.items():
        if c not in data.spine:
            e.append(f"{p.rel}: \"not addressed\" lists {c}, which is not a spine control")
        if c in refd:
            e.append(f"{p.rel}: {c} is both referenced by a statement and listed as not addressed")
    for fam in fm["families"]:
        for c in data.moderate(fam):
            if c not in refd and c not in na:
                e.append(f"{p.rel}: Moderate-baseline control {c} is neither referenced by a statement nor listed under \"Controls not addressed by this policy\"")
    for bad in re.findall(r"\bhonest\w*", p.authored(), re.I):
        e.append(f"{p.rel}: house style forbids the word \"{bad}\"")
    return e


def check_all(root: pathlib.Path) -> list[str]:
    data = Data(root)
    errs: list[str] = []
    try:
        policies = load_policies(root)
    except ValueError as ex:
        return [str(ex)]
    ids = [p.fm.get("id") for p in policies]
    if len(set(ids)) != len(ids):
        errs.append("duplicate policy id")
    for p in policies:
        errs += check_policy(p, data, root)
    if errs:
        return errs
    for p in policies:
        if p.path.read_text(encoding="utf-8") != render_policy(p, data):
            errs.append(f"{p.rel}: generated block is stale; run `make policy-documents`")
    if render_readme(root, policies) != (root / PD / "README.md").read_text(encoding="utf-8"):
        errs.append(f"{PD}/README.md: policy table is stale; run `make policy-documents`")
    ij = root / PD / "index.json"
    if not ij.is_file() or ij.read_text(encoding="utf-8") != index_json(policies):
        errs.append(f"{PD}/index.json is stale; run `make policy-documents`")
    return errs


def write_all(root: pathlib.Path) -> None:
    data = Data(root)
    policies = load_policies(root)
    bad = [m for p in policies for m in check_policy(p, data, root)]
    if bad:
        sys.exit("fix before writing:\n  " + "\n  ".join(bad))
    for p in policies:
        p.path.write_text(render_policy(p, data), encoding="utf-8")
    (root / PD / "README.md").write_text(render_readme(root, policies), encoding="utf-8")
    (root / PD / "index.json").write_text(index_json(policies), encoding="utf-8")
    print(f"wrote {len(policies)} policies, {PD}/README.md and {PD}/index.json")


# ---------------------------------------------------------------------------------------------------- self-test


def self_test() -> int:
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="poldoc-selftest-"))
    try:
        for rel in (CSV_DIR, NIST_DIR, PD):
            src = ROOT / rel
            dst = tmp / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if src.is_dir():
                shutil.copytree(src, dst, ignore=shutil.ignore_patterns("tests", "*_test.rego"))
        # parameter citations are resolved against the temporary root: copy the cited files too
        for p in load_policies(ROOT):
            for q in re.findall(r"`([^`]+\.rego)`", p.path.read_text(encoding="utf-8")):
                if (ROOT / q).is_file():
                    (tmp / q).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(ROOT / q, tmp / q)
        base = check_all(tmp)
        if base:
            print("self-test: the unmodified copy is not clean:\n  " + "\n  ".join(base[:5]))
            return 1
        print("self-test: unmodified copy is clean")
        files = sorted((tmp / PD / "policies").glob("*.md"))
        target = next(f for f in files if "access-control" in f.name)
        original = target.read_text(encoding="utf-8")
        cases = []

        stale = original.replace("## Appendix A. Traceability (generated)", "## Appendix A. Traceability (generated) STALE", 1)
        cases.append(("stale appendix", stale, "generated block is stale"))

        m = re.search(r"spine: \[([A-Z]{2}-\d+)", original)
        unknown = original.replace(m.group(0), "spine: [XX-99", 1)
        cases.append(("unknown spine id", unknown, "not a row of spine_800_53.csv"))

        rows = [ln for ln in original.splitlines() if ln.startswith("| ") and "convention" in ln and not ln.startswith("| Statement")]
        missing = original.replace(rows[0] + "\n", "", 1)
        cases.append(("missing parameter row", missing, "Parameters table has no row"))

        na_gap = re.sub(r"^- AC-\d+: .*\n", "", original, count=1, flags=re.M)
        if na_gap != original:
            cases.append(("dropped 'not addressed' entry", na_gap, "neither referenced"))

        pol = Policy(target, tmp)
        counts: dict[str, int] = {}
        for st in pol.fm["statements"]:
            for c in st["spine"]:
                counts[c] = counts.get(c, 0) + 1
        data = Data(tmp)
        once = [c for c in data.moderate(pol.fm["families"][0]) if counts.get(c) == 1 and c != pol.fm["families"][0] + "-1"][-1]
        head, rest = original.split("\n---\n", 1)
        dropped = re.sub(rf"(?<![A-Z0-9-]){re.escape(once)}(?![0-9(])", pol.fm["families"][0] + "-1", head, count=1) + "\n---\n" + rest
        cases.append((f"Moderate control {once} no longer referenced", dropped, "neither referenced"))

        failed = 0
        for name, text, needle in cases:
            target.write_text(text, encoding="utf-8")
            errs = check_all(tmp)
            hit = [x for x in errs if needle in x]
            print(f"self-test: {name}: {'caught' if hit else 'NOT CAUGHT'}" + (f" ({hit[0][:110]})" if hit else ""))
            failed += 0 if hit else 1
        target.write_text(original, encoding="utf-8")
        return 1 if failed else 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------------------------------- docx


def docx(outdir: pathlib.Path) -> int:
    if not shutil.which("pandoc"):
        print("pandoc is not installed: install it (for example `dnf install pandoc`) to build the Word files", file=sys.stderr)
        return 2
    errs = check_all(ROOT)
    if errs:
        print("\n".join(errs), file=sys.stderr)
        return 1
    outdir.mkdir(parents=True, exist_ok=True)
    for p in load_policies(ROOT):
        # the YAML front matter is dropped; the generated document control block in the body carries its content
        src = outdir / (p.path.stem + ".tmp.md")
        src.write_text(p.body.lstrip("\n"), encoding="utf-8")
        out = outdir / f"{p.path.stem}-v{p.fm['version']}.docx"
        r = subprocess.run(["pandoc", str(src), "-f", "gfm", "-o", str(out)], capture_output=True, text=True)
        src.unlink()
        if r.returncode:
            print(r.stderr, file=sys.stderr)
            return 1
        print(f"wrote {out.relative_to(ROOT) if out.is_relative_to(ROOT) else out}")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[1] == "--docx":
        return docx(pathlib.Path(argv[2]) if len(argv) > 2 else ROOT / "dist" / PD)
    if argv[1:] == ["--write"]:
        write_all(ROOT)
        return 0
    if argv[1:] == ["--check"]:
        errs = check_all(ROOT)
        if errs:
            print("\n".join(errs), file=sys.stderr)
            print(f"{len(errs)} problem(s) in {PD}/", file=sys.stderr)
            return 1
        n = len(load_policies(ROOT))
        print(f"policy documents current: {n} policies, statements traced to the spine, Moderate coverage complete")
        return 0
    if argv[1:] == ["--self-test"]:
        return self_test()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
