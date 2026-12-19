#!/usr/bin/env python3
"""Generate the NIST-published entries of crosswalk/framework_maps/data.json: download -> verify -> parse -> write.

Maps written (each `<framework id> -> [NIST SP 800-53 Rev 5 ids]`, ids as the library writes them: AC-2(3)):

  nist_csf_2_0      CSF 2.0 Subcategory -> 800-53 Rev 5.2.0, from NIST's OLIR informative reference 186 (xlsx).
  nist_800_171_r3   SP 800-171 Rev 3 requirement -> its source controls, from NIST's CPRT export of SP 800-171r3 (JSON).
  iso_27001_2022    ISO/IEC 27001:2022 clause / Annex A control -> 800-53 Rev 5, from NIST's own mapping (OLIR
                    informative reference 155, xlsx). The file maps 800-53 -> ISO; it is inverted here. It carries
                    ISO identifiers only, no ISO text.
  cmmc_l2_via_800_171_r3
                    CMMC Level 2 practice (AC.L2-3.1.1: the SP 800-171 Rev 2 number) -> 800-53 Rev 5, COMPOSED from two
                    NIST statements: the Rev 2 -> Rev 3 change analysis (xlsx) names the Rev 3 requirement(s) each Rev 2
                    requirement is carried into, and nist_800_171_r3 gives their source controls. The per-practice chain
                    (r2, r3, NIST's label) is in the entry's `chain`; the six Rev 2 requirements NIST withdrew with no
                    successor are in `not_joined` with the reason. Withdrawal texts are checked against the CPRT export.
                    Eight practices whose Rev 3 requirement in the same slot states a different duty take the controls
                    NIST gives for the Rev 2 requirement itself (SP 800-171 Rev 2, Appendix D): see R2_DIRECT.

and `catalog_800_53` (top level of data.json): every control and enhancement id of the NIST SP 800-53 Rev 5.2.0
OSCAL catalog, active and withdrawn, so a mapped id can be checked against the catalog. Every mapped id must be an
active catalog id or the build stops.

All six sources are works of NIST (US government, not subject to copyright in the United States). Each is fetched
from a pinned URL and verified against a pinned sha256; a source that no longer matches stops the build, so a change
upstream is reviewed, never taken silently. Downloads are cached outside the repository (default
~/.cache/rego_policy_libraries/framework_maps, or --cache DIR).

NOT written to the shipped file:

  cis_controls_v8   CIS publishes "CIS Controls v8.1 Mapping to NIST SP 800-53 Rev 5" under CC BY-NC-ND 4.0
                    (NonCommercial, NoDerivatives). An id map extracted from it is a derivative and this repository
                    is Apache-2.0, so the map is not vendored. Download the workbook yourself and build a local copy:
                        python3 scripts/gen_nist_framework_maps.py --cis-file <workbook.xlsx> --out <dir>/data.json
                    then load that file at data.crosswalk.framework_maps in place of the shipped one. --out may not
                    be a path inside this repository.
  pci_dss_v4        no source whose licence allows it; stays pending (see the entry's `source`).

Only the keys above are written; every other entry of data.json is left as it is. Deterministic.
    python3 scripts/gen_nist_framework_maps.py            # fetch (or reuse the cache), verify, write
    python3 scripts/gen_nist_framework_maps.py --check    # offline: exit 1 if a generated map was edited by hand
                                                          # (map_sha256), and, when the verified sources are in
                                                          # the cache, if the committed file is not what they build
"""
from __future__ import annotations
import argparse, hashlib, html, json, os, pathlib, re, sys, urllib.request, zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "crosswalk/framework_maps/data.json"
GENERATOR = "scripts/gen_nist_framework_maps.py"
DEFAULT_CACHE = pathlib.Path(os.environ.get("XDG_CACHE_HOME", pathlib.Path.home() / ".cache")) / "rego_policy_libraries/framework_maps"
UA = "Mozilla/5.0 (rego_policy_libraries framework-map generator)"
NIST_LICENCE = "Work of the US government (NIST); not subject to copyright in the United States (17 U.S.C. 105)"
VERIFIED = "2026-11-24"  # the day the pins below were fetched and checked

# The catalog pin is the one converters/exports/oscal/build_profiles.py uses for the baseline profiles.
SOURCES = {
    "catalog": {
        "url": "https://raw.githubusercontent.com/usnistgov/oscal-content/78650f02ad9321bb7b817846f8fbd4f2bcd620de/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json",
        "sha256": "01f37cf90ea99d92242c936cbfbdebcc338eef1f71454e2acac36cc56e9bc062",
        "file": "NIST_SP-800-53_rev5_catalog.json",
        "title": "NIST SP 800-53 Rev 5.2.0 OSCAL catalog (usnistgov/oscal-content, commit 78650f02ad9321bb7b817846f8fbd4f2bcd620de)",
        "published": "2026-05-11",  # catalog metadata last-modified; checked against the file on every build
    },
    "nist_csf_2_0": {
        "url": "https://csrc.nist.gov/csrc/media/projects/olir/documents/submissions/Cybersecurity_Framework_v2-0_Concept_Crosswalk_800-53_5_2_0_draft.xlsx",
        "sha256": "5521fa73ace64d8a3014a7b1e971f0f20d32df5ff5e174632723bda09e7e908f",
        "file": "Cybersecurity_Framework_v2-0_Concept_Crosswalk_800-53_5_2_0_draft.xlsx",
        "title": "Cybersecurity-Framework-v2.0-to-SP-800-53-Rev-5-2-0, version 1.0.0 (NIST OLIR informative reference 186, status Final, developer NIST)",
        "published": "2025-11-17",  # OLIR catalog posted date
        "catalog_page": "https://csrc.nist.gov/projects/olir/informative-reference-catalog/details?referenceId=186",
    },
    "nist_800_171_r3": {
        "url": "https://csrc.nist.gov/extensions/nudp/services/json/nudp/framework/version/sp_800_171_3_0_0/export/json?element=all",
        "sha256": "19d18ef88700e468f273a4bb0a00e76f1dab762f5639e5de75592fda4e61c4fa",
        "file": "cprt-sp_800_171_3_0_0.json",
        "title": "NIST SP 800-171 Rev 3 (version 3.0.0), Cybersecurity and Privacy Reference Tool (CPRT) JSON export, external_reference relationships to SP 800-53 Rev 5.1.1",
        "published": "2024-05",  # SP 800-171 Rev 3 date published (csrc.nist.gov/pubs/sp/800/171/r3/final)
        "catalog_page": "https://csrc.nist.gov/projects/cprt/catalog#/cprt/framework/version/SP_800_171_3_0_0/home",
    },
    "iso_27001_2022": {
        "url": "https://csrc.nist.gov/csrc/media/Projects/olir/documents/submissions/sp800-53r5-to-iso-27001-mapping-2022-OLIR-2023-10-12-UPDATED.xlsx",
        "sha256": "e631de234a1fac057991773f015c221226940540f5602e1b70a3768eaff5cbd9",
        "file": "sp800-53r5-to-iso-27001-mapping-2022-OLIR-2023-10-12-UPDATED.xlsx",
        "title": "800-53-Rev5-to-ISO 27001-2022, version 1.0.0 (NIST OLIR informative reference 155, status Final, developer NIST)",
        "published": "2023-11-13",  # OLIR catalog posted date
        "catalog_page": "https://csrc.nist.gov/projects/olir/informative-reference-catalog/details?referenceId=155",
    },
    "sp800_171_r2_to_r3": {
        "url": "https://csrc.nist.gov/files/pubs/sp/800/171/r3/final/docs/sp800-171r2-to-r3-analysis.xlsx",
        "sha256": "ad0908f52945e316dec05a4032cbcaa75958eab2534d2627b3a89f696fb30b84",
        "file": "sp800-171r2-to-r3-analysis.xlsx",
        "title": "Analysis of Changes Between NIST SP 800-171 Rev. 2 and Rev. 3 (xlsx supplement to SP 800-171 Rev 3, sheet 'Change Analysis 800-171 R2-R3')",
        "published": "2024-05",  # supplement to SP 800-171 Rev 3 (May 2024); the file's docProps modified date is 2024-05-14
        "verified": "2026-12-05",
        "catalog_page": "https://csrc.nist.gov/pubs/sp/800/171/r3/final",
    },
    "sp800_171_r2": {
        "title": "SP 800-171 Rev 2 (February 2020, updated 2021-01-28), Appendix D: Mapping Tables",
        "url": "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-171r2.pdf",
        "sha256": "298bdbfcf6a4890a564b225c893230a0b32b2e69e3b98dd898aaeb1d544c5e12",
        "file": "NIST.SP.800-171r2.pdf",
        "published": "2020-02",
        "verified": "2026-12-20",
        "catalog_page": "https://csrc.nist.gov/pubs/sp/800/171/r2/upd1/final",
    },
}
CIS_PAGE = "https://www.cisecurity.org/insights/white-papers/cis-controls-v8-1-mapping-to-nist-sp-800-53-rev-5"
CIS_LICENCE = ("Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0), as stated on "
               "the workbook's 'License for Use' sheet: redistribution for non-commercial purposes only, and modified "
               "material may not be distributed")
GENERATED_KEYS = ("nist_csf_2_0", "nist_800_171_r3", "iso_27001_2022", "cmmc_l2_via_800_171_r3")
# the pinned source each generated map cites in meta.source_url / source_sha256
SOURCE_OF = {"cmmc_l2_via_800_171_r3": "sp800_171_r2_to_r3"}
FAMILIES = "AC|AT|AU|CA|CM|CP|IA|IR|MA|MP|PE|PL|PM|PS|PT|RA|SA|SC|SI|SR"
ID_PADDED = re.compile(rf"^({FAMILIES})-(\d+)(?:\((\d+)\))?$")


class Stop(SystemExit):
    pass


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def fetch(key, cache, offline=False):
    """The verified bytes of a pinned source, from the cache or the network; None when offline and not cached."""
    src = SOURCES[key]
    p = pathlib.Path(cache) / src["file"]
    if p.exists() and sha256(p.read_bytes()) == src["sha256"]:
        return p.read_bytes()
    if offline:
        return None
    req = urllib.request.Request(src["url"], headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            b = r.read()
    except Exception as e:  # noqa: BLE001
        raise Stop(f"{key}: could not fetch {src['url']}: {e}")
    if sha256(b) != src["sha256"]:
        raise Stop(f"{key}: {src['url']} no longer matches the pinned sha256 (got {sha256(b)}, pinned {src['sha256']}). "
                   f"The source changed upstream: review it, then update the pin in {GENERATOR}.")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b)
    return b


# ---- xlsx without third-party packages: {sheet name: [ {column letter: text} per row ]}
def xlsx_sheets(path_or_bytes):
    import io
    z = zipfile.ZipFile(io.BytesIO(path_or_bytes) if isinstance(path_or_bytes, bytes) else path_or_bytes)
    shared = []
    if "xl/sharedStrings.xml" in z.namelist():
        for si in re.findall(r"<si>(.*?)</si>", z.read("xl/sharedStrings.xml").decode("utf-8"), re.S):
            shared.append(html.unescape("".join(re.findall(r"<t[^>]*>(.*?)</t>", si, re.S))))
    rels = {}
    for tag in re.findall(r"<Relationship [^>]*>", z.read("xl/_rels/workbook.xml.rels").decode("utf-8")):
        rels[re.search(r'Id="([^"]+)"', tag)[1]] = re.search(r'Target="([^"]+)"', tag)[1]
    out = {}
    for tag in re.findall(r"<sheet [^>]*>", z.read("xl/workbook.xml").decode("utf-8")):
        name = html.unescape(re.search(r'name="([^"]+)"', tag)[1])
        target = rels[re.search(r'r:id="([^"]+)"', tag)[1]].lstrip("/")
        xml = z.read(target if target.startswith("xl/") else "xl/" + target).decode("utf-8")
        rows = []
        for row in re.findall(r"<row[^>]*>(.*?)</row>", xml, re.S):
            cells = {}
            for col, attrs, body in re.findall(r'<c r="([A-Z]+)\d+"([^>]*?)(?:/>|>(.*?)</c>)', row, re.S):
                v = re.search(r"<v>(.*?)</v>", body or "", re.S)
                t = re.search(r"<t[^>]*>(.*?)</t>", body or "", re.S)
                if 't="s"' in attrs and v:
                    cells[col] = shared[int(v[1])]
                elif t:
                    cells[col] = html.unescape(t[1])
                elif v:
                    cells[col] = html.unescape(v[1])
            rows.append(cells)
        out[name] = rows
    return out


def unpad(i, where):
    """AC-02(03) -> AC-2(3)."""
    m = ID_PADDED.match(i.strip())
    if not m:
        raise Stop(f"{where}: {i!r} is not an SP 800-53 control id")
    return f"{m[1]}-{int(m[2])}" + (f"({int(m[3])})" if m[3] else "")


def ctl_key(i):
    m = ID_PADDED.match(i)
    return (m[1], int(m[2]), int(m[3] or 0))


def dotted_key(i):
    return [(0, int(p)) if p.isdigit() else (1, p) for p in re.split(r"[.\-]", i)]


# ---- the catalog
def parse_catalog(b):
    cat = json.loads(b)["catalog"]
    active, withdrawn = [], []

    def to_id(o):
        m = re.match(r"^([a-z]{2})-(\d+)(?:\.(\d+))?$", o)
        if not m:
            raise Stop(f"catalog: unexpected control id {o!r}")
        return f"{m[1].upper()}-{m[2]}" + (f"({m[3]})" if m[3] else "")

    def walk(node):
        for c in node.get("controls", []):
            gone = any(p["name"] == "status" and p["value"] == "withdrawn" for p in c.get("props", []))
            (withdrawn if gone else active).append(to_id(c["id"]))
            walk(c)

    for g in cat["groups"]:
        walk(g)
    src = SOURCES["catalog"]
    if cat["metadata"]["version"] != "5.2.0" or not cat["metadata"]["last-modified"].startswith(src["published"]):
        raise Stop("catalog: version or last-modified is not what the pin records")
    active.sort(key=ctl_key)
    withdrawn.sort(key=ctl_key)
    return {
        "name": f"NIST SP 800-53 Rev 5.2.0 control and enhancement ids ({len(active)} active, {len(withdrawn)} withdrawn)",
        "source": f"{src['title']}: {src['url']} (sha256 {src['sha256']})",
        "meta": meta_block("catalog", {"active": len(active), "withdrawn": len(withdrawn),
                                       "base_controls_active": sum(1 for i in active if "(" not in i)}),
        "generated_by": GENERATOR,
        "active": active,
        "withdrawn": withdrawn,
    }


def meta_block(key, counts, extra=None):
    src = SOURCES[SOURCE_OF.get(key, key)]
    m = {"publisher": "National Institute of Standards and Technology (NIST)", "source_title": src["title"],
         "source_url": src["url"], "source_sha256": src["sha256"], "publication_date": src["published"],
         "verified": src.get("verified", VERIFIED), "licence": NIST_LICENCE}
    if src.get("catalog_page"):
        m["catalog_page"] = src["catalog_page"]
    m.update(extra or {})
    m["counts"] = counts
    return m


def check_ids(key, fmap, catalog):
    """Every mapped id must be in the catalog. A reference to a control the catalog marks withdrawn is not carried
    (it can never be assessed) and is listed in meta; it is not redirected to the control that replaced it, because
    the source does not say that. An id the catalog does not know stops the build."""
    active, withdrawn = set(catalog["active"]), set(catalog["withdrawn"])
    unknown = sorted({c for v in fmap.values() for c in v if c not in active and c not in withdrawn})
    if unknown:
        raise Stop(f"{key}: mapped ids that are not in the 800-53 Rev 5.2.0 catalog: {', '.join(unknown)}")
    dropped = sorted(f"{k} -> {c}" for k, v in fmap.items() for c in v if c in withdrawn)
    kept = {k: [c for c in v if c in active] for k, v in fmap.items()}
    empty = sorted(k for k, v in kept.items() if not v)
    if empty:
        raise Stop(f"{key}: framework ids left with no active control: {empty}")
    return kept, dropped


def finish(key, name, source, granularity, fmap, counts, extra, catalog):
    fmap, dropped = check_ids(key, fmap, catalog)
    fmap = {k: sorted(set(v), key=ctl_key) for k, v in sorted(fmap.items(), key=lambda kv: dotted_key(kv[0]))}
    ids = {c for v in fmap.values() for c in v}
    counts = dict(counts, framework_ids=len(fmap), pairs=sum(len(v) for v in fmap.values()), distinct_800_53_ids=len(ids),
                  distinct_800_53_base_controls=len({c.split("(")[0] for c in ids}),
                  framework_ids_with_a_base_control=sum(1 for v in fmap.values() if any("(" not in c for c in v)),
                  references_to_withdrawn_controls_not_carried=len(dropped))
    meta = meta_block(key, counts, dict(extra or {}, withdrawn_references_not_carried=dropped))
    meta["map_sha256"] = map_sha(fmap)
    return {"name": name, "source": source, "status": "authoritative", "granularity": granularity,
            "generated_by": GENERATOR, "meta": meta, "map": fmap}


def map_sha(fmap):
    return sha256(json.dumps(fmap, sort_keys=True, separators=(",", ":")).encode())


SPINE_NOTE = ("The STIG -> 800-53 spine is at base-control granularity, so a mapped enhancement never gets a verdict "
              "through it and a framework id that maps to one is never 'satisfied' on benchmark results alone")


# ---- CSF 2.0
def build_csf(b, catalog):
    key = "nist_csf_2_0"
    rows = xlsx_sheets(b)["Relationships"]
    if [rows[0].get(c, "").split()[0] for c in "AC"] != ["Focal", "Reference"]:
        raise Stop(f"{key}: unexpected header row")
    fmap, subs, skipped = {}, set(), []
    for r in rows[1:]:
        a, c = r.get("A", "").strip(), r.get("C", "").strip()
        if re.fullmatch(r"(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d\d", a):
            subs.add(a)
            if re.fullmatch(FAMILIES, c):  # a reference to a whole 800-53 family; a family is not a control
                skipped.append(f"{a} -> {c} (family)")
            elif c:
                fmap.setdefault(a, []).append(unpad(c, f"{key} {a}"))
        elif re.fullmatch(r"(GV|ID|PR|DE|RS|RC)(\.[A-Z]{2})?", a):
            if c:  # Function and Category rows: not a Subcategory, and NIST maps them to whole families
                skipped.append(f"{a} -> {c} (Category row)")
        elif a:
            raise Stop(f"{key}: unexpected focal element {a!r}")
    if subs - set(fmap):
        raise Stop(f"{key}: Subcategories without a reference: {sorted(subs - set(fmap))}")
    src = SOURCES[key]
    return finish(
        key, f"NIST Cybersecurity Framework 2.0 Subcategory -> NIST SP 800-53 Rev 5.2.0 ({len(fmap)} Subcategories)",
        f"NIST OLIR informative reference 186, \"{src['title']}\": {src['url']} (sha256 {src['sha256']}, posted {src['published']})",
        "CSF Subcategory -> the 800-53 controls and enhancements NIST lists for it. " + SPINE_NOTE,
        fmap, {"subcategories_in_source": len(subs), "family_or_category_rows_not_carried": len(skipped)},
        {"relationship": ("NIST informative reference (concept crosswalk): the listed controls relate to the Subcategory's "
                          "outcome. NIST states no relationship type or strength in this file, and it is not a claim that "
                          "the controls together achieve the outcome"),
         "not_carried": skipped,
         "olir_hash_note": ("the OLIR catalog records sha256 fd71716b33adb4323e0e493e19501f6413489fb533f9b741e8a462145385fcf2 "
                            "for this reference; the file NIST serves at source_url has source_sha256. Its "
                            "Subcategory rows were checked equal to the 'SP 800-53 Rev 5.2.0' references in "
                            "NIST's CSF 2.0 Reference Tool export on the verified date")},
        catalog)


# ---- SP 800-171 Rev 3
def build_171(b, catalog):
    key = "nist_800_171_r3"
    el = json.loads(b)["response"]["elements"]
    doc = el["documents"][0]
    if doc["doc_identifier"] != "SP_800_171_3_0_0" or doc["version"] != "3.0.0":
        raise Stop(f"{key}: not the SP 800-171 Rev 3 (3.0.0) export")
    reqs = {e["element_identifier"] for e in el["elements"] if e["element_type"] == "requirement"}
    # a withdrawn requirement has a withdraw_reason element WR-<id> ("Incorporated into ..." / "Addressed by ...")
    withdrawn = {e["element_identifier"][3:] for e in el["elements"] if e["element_type"] == "withdraw_reason"}
    if not withdrawn <= reqs:
        raise Stop(f"{key}: a withdraw reason names something that is not a requirement")
    fmap = {}
    for r in el["relationships"]:
        if r["relationship_identifier"] != "external_reference":
            continue
        if r["dest_doc_identifier"] != "SP_800_53_5_1_1" or r["source_element_identifier"] not in reqs:
            raise Stop(f"{key}: unexpected external reference {r}")
        s = r["source_element_identifier"]
        fmap.setdefault(s, []).append(unpad(r["dest_element_identifier"], f"{key} {s}"))
    if not all(re.fullmatch(r"03\.\d\d\.\d\d", k) for k in reqs):
        raise Stop(f"{key}: unexpected requirement id")
    if set(fmap) & withdrawn or (reqs - withdrawn) != set(fmap):
        raise Stop(f"{key}: the requirements with source controls are not exactly the requirements that are not withdrawn")
    src = SOURCES[key]
    return finish(
        key, f"NIST SP 800-171 Rev 3 security requirement -> source NIST SP 800-53 Rev 5 controls ({len(fmap)} requirements)",
        f"NIST CPRT export of SP 800-171 Rev 3: {src['url']} (sha256 {src['sha256']}); the export's external_reference "
        f"relationships to SP 800-53 Rev 5.1.1 are the requirement's source controls",
        "171 requirement (03.FF.NN) -> the 800-53 controls and enhancements NIST gives as its source controls. " + SPINE_NOTE,
        fmap, {"requirements_in_source": len(reqs), "requirements_withdrawn_not_carried": len(withdrawn)},
        {"relationship": ("source controls: the SP 800-53 Rev 5 controls the requirement was derived from by tailoring the "
                          "Moderate baseline. A requirement is not the whole of its source control"),
         "reference_800_53_version": "5.1.1; every id is also an active id of the 5.2.0 catalog"},
        catalog)


# ---- ISO/IEC 27001:2022
def iso_id(raw, where):
    s = raw.strip()
    if re.fullmatch(r"A\.[5-8]\.\d{1,2}", s) or re.fullmatch(r"\d{1,2}\.\d\.\d", s):
        return s
    if re.fullmatch(r"\d{1,2}\.\d+", s):  # a two-part clause number stored as a spreadsheet number: 4.0999999999999996
        f = round(float(s), 1)
        if abs(f - float(s)) > 1e-9:
            raise Stop(f"{where}: clause number {raw!r} is not a one-decimal number")
        return repr(f)
    raise Stop(f"{where}: {raw!r} is not an ISO/IEC 27001 clause or Annex A id")


def build_iso(b, catalog):
    key = "iso_27001_2022"
    sheets = xlsx_sheets(b)
    fmap, rows_with_ref, source_controls = {}, 0, set()
    for name, rows in sheets.items():
        if name == "Definitions":
            continue
        if not rows[0].get("D", "").startswith("Reference Document Element"):
            raise Stop(f"{key}: unexpected header on sheet {name!r}")
        for r in rows[1:]:
            a, d = r.get("A", "").strip(), r.get("D", "").strip()
            if not a:
                continue
            c = unpad(a, f"{key} sheet {name}")
            source_controls.add(c)
            if d:
                rows_with_ref += 1
                fmap.setdefault(iso_id(d, f"{key} {a}"), []).append(c)
    src = SOURCES[key]
    annex = sum(1 for k in fmap if k.startswith("A."))
    return finish(
        key, f"ISO/IEC 27001:2022 clause or Annex A control -> NIST SP 800-53 Rev 5 ({annex} Annex A controls, {len(fmap) - annex} clauses), NIST's mapping inverted",
        f"NIST OLIR informative reference 155, \"{src['title']}\": {src['url']} (sha256 {src['sha256']}, equal to the hash "
        f"the OLIR catalog records; posted {src['published']})",
        "ISO clause (4.1 ... 10.2) or Annex A control (A.5.1 ... A.8.34) -> the 800-53 controls and enhancements NIST maps "
        "to it. " + SPINE_NOTE,
        fmap, {"rows_with_a_reference": rows_with_ref, "800_53_ids_in_source": len(source_controls),
               "annex_a_controls": annex, "clauses": len(fmap) - annex},
        {"relationship": ("NIST maps each 800-53 control to the ISO/IEC 27001:2022 requirements and controls that relate to "
                          "it; this map is that table inverted. NIST states no relationship type or strength, and warns "
                          "that the mappings are not always one-to-one and that control equivalency must not be assumed"),
         "direction_in_source": "SP 800-53 Rev 5.1.1 control -> ISO/IEC 27001:2022 element",
         "content": "ISO identifiers only; the source file carries no ISO text and none is reproduced here"},
        catalog)


# ---- CMMC Level 2 through SP 800-171 Rev 2 -> Rev 3 -> 800-53 (a composed map: two NIST statements, chained)
CMMC_KEY = "cmmc_l2_via_800_171_r3"
# CMMC domain abbreviation of each SP 800-171 Rev 2 family (32 CFR 170.14(b)) and the family's requirement count
R2_FAMILIES = {1: ("AC", 22), 2: ("AT", 3), 3: ("AU", 9), 4: ("CM", 9), 5: ("IA", 11), 6: ("IR", 3), 7: ("MA", 6),
               8: ("MP", 9), 9: ("PS", 2), 10: ("PE", 6), 11: ("RA", 3), 12: ("CA", 4), 13: ("SC", 16), 14: ("SI", 7)}
R2_IDS = [f"3.{f}.{n}" for f, (_, k) in R2_FAMILIES.items() for n in range(1, k + 1)]
CHANGE_COLS = {"J": "No Significant Change", "K": "Significant Change", "L": "Minor Change", "M": "New ODP",
               "N": "New Requirement", "O": "Withdrawn Requirement"}
NO_SUCCESSOR = {"Recategorized as NCO.", "Consistency with SP 800-53.", "Technology-specific."}
# Where the workbook's withdrawal text differs from the final Rev 3 CPRT export's withdraw_reason (both NIST, both
# pinned). The workbook is the hop this map takes; the CPRT statement is carried on the practice's chain. Any other
# difference stops the build.
R3_REASON_DIFFERS = {
    "03.01.13": ("Incorporated into 03.01.12.", "Addressed by 03.13.08."),
    "03.08.06": ("Addressed by 03.13.08.", "Incorporated into 03.13.08."),
}
# Defects in the workbook, checked and handled as stated; a row that does not match exactly stops the build.
CMMC_SOURCE_NOTES = [
    "The row for Rev 3 03.12.04 (withdrawn, 'Incorporated into 03.15.02.') is labelled Rev 2 '3.11.4' / R2-03-11-04. Rev 2 has "
    "no 3.11.4; the row's Rev 2 text is the text of 3.12.4 (system security plan), which has its own row carried to "
    "03.15.02. The row is not read as a Rev 2 requirement.",
    "Rev 2 3.13.2 is marked both 'Minor Change' and 'Withdrawn Requirement'; the Rev 3 text is 'Recategorized as NCO.' "
    "(as in the CPRT export), so it is read as withdrawn with no successor.",
    "The withdrawal text of 03.02.03 reads 'Incorporated into 03.02 01.'; it is read as 03.02.01, as the CPRT export has it.",
    "Column P ('Summary of Change(s)') is not read: it is free text and in places disagrees with the Rev 3 column (it "
    "lists 03.05.09 as incorporated into 03.05.07, where the Rev 3 column gives 'Consistency with SP 800-53.').",
]
# Eight practices are NOT read through Rev 3: the Rev 3 requirement in the same slot states a different duty (Rev 2
# 3.3.3 is "review and update logged events", Rev 3 03.03.03 is audit record generation), so its source controls would
# put a benchmark gap on the wrong practice. They take the controls NIST prints for the Rev 2 requirement itself, in
# SP 800-171 Rev 2 Appendix D. The tables were read by hand from the pinned PDF (2026-12-20). A basic-requirement pair
# (3.1.1 and 3.1.2, 3.3.1 and 3.3.2, 3.5.1 and 3.5.2) shares one cell of controls there: NIST does not divide them, so
# both members take the whole cell. Table ids are SP 800-53 Rev 4; R4_WITHDRAWN carries the two that Rev 5 withdrew.
# {Rev 2 id: (table, page, [Rev 4 ids as printed])}
R2_KIND = "Rev 2 Appendix D, not read through Rev 3"
_D3_PAIR = ["AU-2", "AU-3", "AU-3(1)", "AU-6", "AU-11", "AU-12"]
_D5_PAIR = ["IA-2", "IA-3", "IA-5"]
R2_DIRECT = {
    "3.1.1": ("D-1", 62, ["AC-2", "AC-3", "AC-17"]),
    "3.3.1": ("D-3", 66, _D3_PAIR),
    "3.3.2": ("D-3", 66, _D3_PAIR),
    "3.3.3": ("D-3", 66, ["AU-2(3)"]),
    "3.3.7": ("D-3", 66, ["AU-8", "AU-8(1)"]),
    "3.4.8": ("D-4", 69, ["CM-7(4)", "CM-7(5)"]),
    "3.5.1": ("D-5", 70, _D5_PAIR),
    "3.5.2": ("D-5", 70, _D5_PAIR),
}
# NIST's own Rev 4 -> Rev 5 statements (scripts/nist_800_53_r4_to_r5.json, withdrawn_in_rev5), checked at build time.
R4_WITHDRAWN = {"AU-2(3)": ("Incorporated into AU-2", "AU-2"), "AU-8(1)": ("Moved to SC-45(1)", "SC-45(1)")}
R4_TO_R5 = ROOT / "scripts" / "nist_800_53_r4_to_r5.json"
_R3_ID = re.compile(r"03\.\d\d[. ]\d\d")


def _r3_reason(raw, where):
    """(NIST's text, verb, successor ids) from a withdrawal text: 'Incorporated into X and Y.' / 'Addressed by ...'."""
    s = re.sub(r"^Withdrawn\s+", "", " ".join(raw.split()))
    if s in NO_SUCCESSOR:
        return s, None, []
    m = re.fullmatch(r"(Incorporated into|Addressed by) (.+)\.", s)
    if not m or re.sub(r"03\.\d\d[. ]\d\d|,|and|\s", "", m[2]):
        raise Stop(f"{CMMC_KEY} {where}: unexpected withdrawal text {raw!r}")
    return s, m[1].lower(), [i.replace(" ", ".") for i in _R3_ID.findall(m[2])]


def build_cmmc(b, cprt, r3_entry, catalog):
    key, src = CMMC_KEY, SOURCES["sp800_171_r2_to_r3"]
    rows = xlsx_sheets(b).get("Change Analysis 800-171 R2-R3")
    if not rows or rows[0].get("C") != "SP 800-171 R2 Identifier" or rows[0].get("G") != "SP 800-171 R3 Identifier" \
            or [rows[0].get(c, "").strip() for c in CHANGE_COLS] != list(CHANGE_COLS.values()):
        raise Stop(f"{key}: unexpected header on sheet 'Change Analysis 800-171 R2-R3'")
    el = json.loads(cprt)["response"]["elements"]
    cprt_reason = {e["element_identifier"][3:]: " ".join((e.get("text") or "").split())
                   for e in el["elements"] if e["element_type"] == "withdraw_reason"}
    r3map = r3_entry["map"]
    by_r2, notes_seen = {}, set()
    for i, r in enumerate(rows[1:], 2):
        r2, r3 = r.get("C", "").strip(), r.get("G", "").strip()
        flags = [c for c in CHANGE_COLS if r.get(c, "").strip()]
        if not r2:
            if "N" not in flags or "O" in flags:
                raise Stop(f"{key} row {i}: a row without a Rev 2 id must be a new Rev 3 requirement")
            continue
        if "N" in flags:
            raise Stop(f"{key} row {i}: Rev 2 {r2} marked as a new requirement")
        withdrawn = "O" in flags
        if withdrawn:
            label, verb, succ = _r3_reason(r.get("I", ""), f"row {i}")
            if label == "Incorporated into 03.02 01.":
                notes_seen.add(2)
            if r3 not in cprt_reason:
                raise Stop(f"{key} row {i}: {r3} is not withdrawn in the CPRT export")
            if r3 in R3_REASON_DIFFERS:
                if (label, cprt_reason[r3]) != R3_REASON_DIFFERS[r3]:
                    raise Stop(f"{key} row {i}: {r3} withdrawal texts are no longer the known difference")
            elif _r3_reason(cprt_reason[r3], f"CPRT {r3}")[1:] != (verb, succ):
                raise Stop(f"{key} row {i}: {r3} withdrawal {label!r} differs from the CPRT export ({cprt_reason[r3]!r})")
        if r2 == "3.11.4":  # the mislabelled 03.12.04 row (CMMC_SOURCE_NOTES[0])
            if r3 != "03.12.04" or not withdrawn or succ != ["03.15.02"]:
                raise Stop(f"{key} row {i}: the 3.11.4 row is not the one this generator knows")
            notes_seen.add(0)
            continue
        if r2 not in R2_IDS or r2 in by_r2:
            raise Stop(f"{key} row {i}: {r2!r} is not a Rev 2 requirement, or appears twice")
        changes = [c for c in flags if c in "JKL"]
        if withdrawn:
            if changes and (r2, changes) != ("3.13.2", ["L"]):
                raise Stop(f"{key} row {i}: Rev 2 {r2} marked both changed and withdrawn")
            if changes:
                notes_seen.add(1)
            if r3 != "03." + ".".join(f"{int(p):02d}" for p in r2.split(".")[1:]):
                raise Stop(f"{key} row {i}: withdrawn Rev 2 {r2} sits in the slot of {r3}")
            by_r2[r2] = {"withdrawn_as": r3, "label": label, "verb": verb, "succ": succ,
                         "cprt": cprt_reason[r3] if r3 in R3_REASON_DIFFERS else None}
        else:
            if len(changes) != 1 or r3 not in r3map:
                raise Stop(f"{key} row {i}: Rev 2 {r2} needs exactly one change type and a current Rev 3 requirement")
            by_r2[r2] = {"label": CHANGE_COLS[changes[0]], "succ": [r3], "odp": "M" in flags}
    if sorted(by_r2, key=dotted_key) != R2_IDS or notes_seen != {0, 1, 2}:
        raise Stop(f"{key}: the sheet does not give each of the 110 Rev 2 requirements exactly once, as expected")
    stated = json.loads(R4_TO_R5.read_text())["nist_800_53_r4_to_r5"]["withdrawn_in_rev5"]
    r4_used = {c for _, _, cs in R2_DIRECT.values() for c in cs}
    if {c: stated[c] for c in r4_used if c in stated} != {c: v[0] for c, v in R4_WITHDRAWN.items()}:
        raise Stop(f"{key}: the Rev 4 controls of R2_DIRECT that Rev 5 withdrew are not the ones R4_WITHDRAWN carries")
    fmap, chain, not_joined, kinds = {}, {}, {}, {}
    for r2 in R2_IDS:
        e = by_r2[r2]
        f = int(r2.split(".")[1])
        pid = f"{R2_FAMILIES[f][0]}.L2-{r2}"
        missing = [s for s in e["succ"] if s not in r3map]
        if missing:
            raise Stop(f"{key}: {r2} names Rev 3 {missing}, which is not a current requirement")
        if "withdrawn_as" in e:
            kind = e["verb"] or "withdrawn, no successor"
            rel = f"Withdrawn in Rev 3 ({e['withdrawn_as']}): {e['label']}"
        else:
            kind = "carried, renumbered" if e["succ"][0] != "03." + ".".join(f"{int(p):02d}" for p in r2.split(".")[1:]) \
                else "carried"
            rel = e["label"] + ("; new organization-defined parameter(s)" if e["odp"] else "")
        if r2 in R2_DIRECT:
            if kind != "carried":
                raise Stop(f"{key}: {r2} is read from Rev 2 Appendix D but NIST no longer carries it under the same number")
            table, page, r4 = R2_DIRECT[r2]
            kinds[R2_KIND] = kinds.get(R2_KIND, 0) + 1
            fmap[pid] = [R4_WITHDRAWN[c][1] if c in R4_WITHDRAWN else c for c in r4]
            chain[pid] = {"r2": r2, "r3": [], "relationship": rel, "r3_not_followed": e["succ"],
                          "r2_table": f"SP 800-171 Rev 2 Table {table}, page {page}", "r2_table_controls_rev4": r4}
            carried = {c: R4_WITHDRAWN[c][0] for c in r4 if c in R4_WITHDRAWN}
            if carried:
                chain[pid]["rev4_to_rev5"] = carried
            continue
        kinds[kind] = kinds.get(kind, 0) + 1
        link = {"r2": r2, "r3": e["succ"], "relationship": rel}
        if e.get("cprt"):
            link["final_rev3_cprt_withdraw_reason"] = e["cprt"]
        if not e["succ"]:
            not_joined[pid] = dict(link, reason=(f"NIST withdrew SP 800-171 Rev 2 {r2} in Rev 3 ({e['label']}) and names "
                                                 "no Rev 3 requirement that carries it, so there is no Rev 3 requirement "
                                                 "and no source control to join; benchmark results never reach this practice"))
            continue
        fmap[pid] = [c for s in e["succ"] for c in r3map[s]]
        chain[pid] = link
    expected = {"carried": 69, R2_KIND: 8, "carried, renumbered": 1, "incorporated into": 21, "addressed by": 5,
                "withdrawn, no successor": 6}
    if kinds != expected:
        raise Stop(f"{key}: relationship counts {kinds} are not {expected}; review the source before updating them")
    entry = finish(
        key, f"CMMC Level 2 practice -> NIST SP 800-53 Rev 5, composed through SP 800-171 Rev 2 -> Rev 3 -> source "
             f"controls, or Rev 2 Appendix D where the Rev 3 duty differs ({len(fmap)} of 110 practices joined)",
        f"Composed from two NIST statements: (1) {src['title']}: {src['url']} (sha256 {src['sha256']}); (2) the "
        f"nist_800_171_r3 map in this file (NIST's CPRT export of SP 800-171 Rev 3, source controls). "
        f"Eight practices instead: {SOURCES['sp800_171_r2']['title']}: {SOURCES['sp800_171_r2']['url']} "
        f"(sha256 {SOURCES['sp800_171_r2']['sha256']})",
        "CMMC Level 2 practice (DD.L2-3.F.N, the SP 800-171 Rev 2 requirement number) -> the source controls of the Rev 3 "
        "requirement(s) NIST's change analysis carries it into, or, for eight practices, the controls NIST prints for the "
        "Rev 2 requirement. Level 1 practices read it through their Rev 2 "
        "requirements; the 24 Level 3 (SP 800-172) practices are not covered. " + SPINE_NOTE,
        fmap, {"practices": 110, "practices_joined": len(fmap), "practices_not_joined": len(not_joined),
               "relationships": dict(sorted(kinds.items())),
               "rev3_requirements_used": len({s for c in chain.values() for s in c["r3"]})},
        {"composition": ("two hops, each a NIST statement: (1) NIST's Rev 2 -> Rev 3 change analysis gives the Rev 3 "
                         "requirement(s) each Rev 2 requirement is carried into (unchanged, changed, or withdrawn and "
                         "'incorporated into' / 'addressed by' named requirements); (2) the nist_800_171_r3 map gives "
                         "each Rev 3 requirement's source controls. A practice takes the union of the source controls "
                         "of every Rev 3 requirement NIST names for it. Neither NIST document states this composition. "
                         "Exception: for eight practices the Rev 3 requirement in the same slot states a different "
                         "duty, so they take the controls NIST prints for the Rev 2 requirement (SP 800-171 Rev 2, "
                         "Appendix D), with withdrawn Rev 4 ids carried as NIST's Rev 4 to Rev 5 comparison states"),
         "read_from_rev2": {"source_url": SOURCES["sp800_171_r2"]["url"],
                            "source_sha256": SOURCES["sp800_171_r2"]["sha256"],
                            "practices": [p for p, c in chain.items() if "r2_table" in c],
                            "shared_cells": ("Appendix D gives 3.1.1/3.1.2, 3.3.1/3.3.2 and 3.5.1/3.5.2 one cell of "
                                             "controls per pair and does not divide it; each practice takes the cell")},
         "relationship": ("NIST's change label per practice is on maps.cmmc_l2_via_800_171_r3.chain; a Rev 3 "
                          "requirement and its source controls are broader than the Rev 2 requirement (and an "
                          "'addressed by' set of several requirements is broader still), so the controls relate to "
                          "the practice; they are not its equivalent"),
         "second_hop": {"map": "nist_800_171_r3", "map_sha256": r3_entry["meta"]["map_sha256"],
                        "source_url": SOURCES["nist_800_171_r3"]["url"],
                        "source_sha256": SOURCES["nist_800_171_r3"]["sha256"]},
         "not_covered": "CMMC Level 3 (24 SP 800-172 requirements): no map; Level 1 reads the Level 2 entries",
         "source_notes": CMMC_SOURCE_NOTES,
         "rev3_reason_differs_from_cprt": {k: {"workbook": v[0], "cprt": v[1]} for k, v in R3_REASON_DIFFERS.items()}},
        catalog)
    entry["chain"] = chain
    entry["not_joined"] = not_joined
    entry["meta"]["chain_sha256"] = map_sha({"chain": chain, "not_joined": not_joined})
    return entry


# ---- CIS Controls v8.1 (user-supplied workbook; never written to the shipped file)
def build_cis(path, catalog):
    key = "cis_controls_v8"
    b = pathlib.Path(path).read_bytes()
    sheets = xlsx_sheets(b)
    lic = " ".join(v for r in sheets.get("License for Use", []) for v in r.values())
    rows = sheets.get("All CIS Controls & Safeguards")
    if rows is None or [rows[0].get(c) for c in "BCL"] != ["CIS Control", "CIS Safeguard", "Control Identifier"]:
        raise Stop(f"{key}: {path} is not the CIS Controls v8.1 to NIST SP 800-53 Rev 5 workbook")
    fmap, last, safeguards, rel = {}, {}, set(), {}
    for r in rows[1:]:
        ctl, sg = r.get("B", "").strip(), r.get("C", "").strip()
        if not sg:
            continue
        # safeguard numbers are spreadsheet numbers, so 4.10 is stored as 4.1: within a control they only ascend
        n = int(repr(round(float(sg), 2)).split(".")[1]) if "." in sg else None
        if n is None or repr(round(float(sg), 2)).split(".")[0] != ctl:
            raise Stop(f"{key}: unexpected safeguard number {sg!r} under control {ctl!r}")
        if n == 1 and last.get(ctl, 0) > 1:
            n = 10
        if n < last.get(ctl, 0):
            raise Stop(f"{key}: safeguard {ctl}.{n} is out of order")
        last[ctl] = n
        sid = f"{ctl}.{n}"
        safeguards.add(sid)
        c = r.get("L", "").strip()
        if c:
            fmap.setdefault(sid, []).append(unpad(c, f"{key} {sid}"))
            rel[r.get("K", "").strip() or "unstated"] = rel.get(r.get("K", "").strip() or "unstated", 0) + 1
    SOURCES[key] = {"title": "CIS Controls v8.1 Mapping to NIST SP 800-53 Rev 5", "url": CIS_PAGE, "sha256": sha256(b),
                    "published": "see the workbook's Introduction sheet"}
    e = finish(
        key, f"CIS Controls v8.1 Safeguard -> NIST SP 800-53 Rev 5 ({len(fmap)} of {len(safeguards)} Safeguards mapped), LOCAL BUILD",
        f"CIS Controls v8.1 Mapping to NIST SP 800-53 Rev 5 (Center for Internet Security), obtained by the user from "
        f"{CIS_PAGE}; workbook sha256 {sha256(b)}",
        "CIS Safeguard -> the 800-53 controls and enhancements CIS maps to it. " + SPINE_NOTE,
        fmap, {"safeguards_in_source": len(safeguards), "safeguards_unmapped": len(safeguards - set(fmap)),
               "relationships": dict(sorted(rel.items()))},
        {"relationship": "CIS states Subset, Superset or Equivalent per pair; the type is not carried into the map"},
        catalog)
    del SOURCES[key]
    e["meta"].update({"publisher": "Center for Internet Security (CIS)", "licence": CIS_LICENCE,
                      "licence_text_in_workbook": lic[:400],
                      "local_build": "built from a workbook the user downloaded; do not commit or redistribute this map"})
    e["meta"].pop("verified", None)
    return e


PENDING = {
    "pci_dss_v4": {
        "name": "pci_dss_v4",
        "source": ("NO source whose licence allows it. PCI SSC publishes no PCI DSS v4 -> SP 800-53 mapping and its "
                   "documents are not freely redistributable. NIST's OLIR catalog lists one PCI DSS 4.0.1 -> CSF 2.0 "
                   "reference (id 183, posted 2025-12-23), submitted by an independent third party, not by PCI SSC or "
                   "NIST; chaining it through CSF 2.0 to 800-53 would be a derived mapping from a non-authoritative "
                   "source. Checked 2026-11-24."),
        "status": "pending",
        "map": {},
    },
    "cis_controls_v8": {
        "name": "cis_controls_v8",
        "source": (f"CIS Controls v8.1 Mapping to NIST SP 800-53 Rev 5 (Center for Internet Security), {CIS_PAGE}. "
                   f"Licence: {CIS_LICENCE}. An id map extracted from it is a derivative and this repository is "
                   f"Apache-2.0, so the map is NOT shipped. Build it locally from a workbook you download: "
                   f"python3 {GENERATOR} --cis-file <workbook.xlsx> --out <dir outside the repository>/data.json. "
                   f"Checked 2026-11-24."),
        "status": "pending",
        "local_build": f"{GENERATOR} --cis-file",
        "map": {},
    },
}


def build_doc(doc, blobs, cis_file=None):
    catalog = parse_catalog(blobs["catalog"])
    new = {"nist_csf_2_0": build_csf(blobs["nist_csf_2_0"], catalog),
           "nist_800_171_r3": build_171(blobs["nist_800_171_r3"], catalog),
           "iso_27001_2022": build_iso(blobs["iso_27001_2022"], catalog)}
    new[CMMC_KEY] = build_cmmc(blobs["sp800_171_r2_to_r3"], blobs["nist_800_171_r3"], new["nist_800_171_r3"], catalog)
    new.update(PENDING)
    if cis_file:
        new["cis_controls_v8"] = build_cis(cis_file, catalog)
    maps = {k: new.get(k, v) for k, v in doc["maps"].items()}
    for k, v in new.items():
        maps.setdefault(k, v)
    out = {}
    for k, v in doc.items():
        if k != "catalog_800_53":
            out[k] = v
    out["maps"] = maps
    out["catalog_800_53"] = catalog
    return out


def dump(doc):
    return json.dumps(doc, indent=0)


def hand_edit_check(doc):
    """Offline: every generated map still hashes to the map_sha256 its meta records, and cites the pinned source."""
    problems = []
    for k in GENERATED_KEYS:
        e = doc["maps"].get(k, {})
        m = e.get("meta", {})
        if e.get("status") != "authoritative" or e.get("generated_by") != GENERATOR:
            problems.append(f"{k}: not the generated entry")
        elif m.get("map_sha256") != map_sha(e["map"]):
            problems.append(f"{k}: the map does not match its recorded map_sha256 (edited by hand?)")
        elif "chain" in e and m.get("chain_sha256") != map_sha({"chain": e["chain"], "not_joined": e.get("not_joined")}):
            problems.append(f"{k}: the chain does not match its recorded chain_sha256 (edited by hand?)")
        elif m.get("source_sha256") != SOURCES[SOURCE_OF.get(k, k)]["sha256"] \
                or m.get("source_url") != SOURCES[SOURCE_OF.get(k, k)]["url"]:
            problems.append(f"{k}: the recorded source is not the one pinned in {GENERATOR}")
    for k, e in PENDING.items():
        if doc["maps"].get(k) != e:
            problems.append(f"{k}: the shipped entry must stay pending and empty, as {GENERATOR} writes it")
    cat = doc.get("catalog_800_53", {})
    if cat.get("meta", {}).get("source_sha256") != SOURCES["catalog"]["sha256"]:
        problems.append("catalog_800_53: missing, or not from the pinned catalog")
    return problems


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--cache", default=str(DEFAULT_CACHE))
    ap.add_argument("--cis-file", help="the CIS Controls v8.1 -> SP 800-53 Rev 5 workbook you downloaded (local build only)")
    ap.add_argument("--out", help="where to write the local copy of data.json when --cis-file is given (outside the repository)")
    a = ap.parse_args()
    doc = json.loads(OUT.read_text())

    if a.cis_file:
        if not a.out:
            raise Stop("--cis-file needs --out: the CIS map is a local build and is never written to the shipped file")
        out = pathlib.Path(a.out).resolve()
        if out == ROOT or ROOT in out.parents:
            raise Stop("--out must be outside this repository: the CIS mapping is CC BY-NC-ND 4.0 and is not vendored here")
        blobs = {k: fetch(k, a.cache) for k in SOURCES}
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(dump(build_doc(doc, blobs, a.cis_file)))
        e = json.loads(out.read_text())["maps"]["cis_controls_v8"]
        print(f"wrote {out}: cis_controls_v8 {e['meta']['counts']['framework_ids']} Safeguards mapped "
              f"({e['meta']['counts']['pairs']} pairs). Local use only; do not commit or redistribute.")
        return

    if a.check:
        problems = hand_edit_check(doc)
        blobs = {k: fetch(k, a.cache, offline=True) for k in SOURCES}
        if all(v is not None for v in blobs.values()):
            if OUT.read_text() != dump(build_doc(doc, blobs)):
                problems.append(f"{OUT.relative_to(ROOT)} is not what the pinned sources build: run {GENERATOR}")
            mode = "rebuilt from the cached, sha256-verified sources"
        else:
            mode = "sources not in the cache: map_sha256 and pins checked only"
        if problems:
            sys.exit("\n".join(problems))
        print(f"NIST framework maps current ({mode})")
        return

    blobs = {k: fetch(k, a.cache) for k in SOURCES}
    OUT.write_text(dump(build_doc(doc, blobs)))
    d = json.loads(OUT.read_text())
    for k in GENERATED_KEYS:
        print(f"  {k}: {d['maps'][k]['meta']['counts']}")
    print(f"  catalog_800_53: {d['catalog_800_53']['meta']['counts']}")
    print(f"wrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
