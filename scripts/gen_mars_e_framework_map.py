#!/usr/bin/env python3
"""Generate the cms_mars_e_2_0_via_r4_r5 entry of crosswalk/framework_maps/data.json.

CMS MARS-E 2.0 (Volume III, 10 November 2015) is an overlay of NIST SP 800-53 **Rev 4**: each of its 352 rows is a
Rev 4 control or enhancement under the Rev 4 id, plus three CMS-defined rows. The spine is in Rev 5 ids. The step from
a Rev 4 id to Rev 5 is taken from two files NIST publishes with SP 800-53 Rev 5, and from nothing else:

  1. "Analysis of updates between 800-53 Rev. 5 and Rev. 4" (sp800-53r4-to-r5-comparison-workbook.xlsx, prepared by
     MITRE for ODNI, served by NIST), sheet "Rev4 Rev5 Compared": one row per Rev 5 id.
       - a row that is neither new in Rev 5 nor withdrawn: the Rev 4 control is carried under the same id;
       - a row marked "Withdrawn" whose Change Details name controls ("Incorporated into IA-2(1) and IA-2(2)",
         "Moved to SC-45(1)"): the MARS-E row maps to the controls named;
       - a row marked "Withdrawn" that names none (SC-19, "Technology-specific; ..."): not joined.
  2. "Mapping of Appendix J Privacy Controls (Rev. 4) to Rev. 5" (sp800-53r4-appj-to-r5-comparison.xlsx): one row per
     Appendix J base control with the Rev 5 controls NIST points to. AR-7 has none ("No specific control reflects
     AR-7 ...") and is not joined. The file has no row for an Appendix J enhancement (DI-1 (1), ...): not joined.

A MARS-E row with a CMS-defined id (MP-CMS-1, SC-ACA-1, SC-ACA-2) is in neither file: not joined. Nothing is assigned
by this library. Every row that is not joined is in `not_joined` with the reason, and never gets a verdict.

Source of the two tables: scripts/nist_800_53_r4_to_r5.json (committed; ids, NIST's change notations and Change
Details text only), produced from the two workbooks, which are not in this repository:
    python3 scripts/gen_mars_e_framework_map.py --from-xlsx <dir>   # refresh scripts/nist_800_53_r4_to_r5.json
        <dir> holds the two workbooks named in the "sources" block (sub-directories are searched); each is checked
        against the sha256 the file records unless --accept-new-hashes is given.
    python3 scripts/gen_mars_e_framework_map.py            # write the entry from the committed tables
    python3 scripts/gen_mars_e_framework_map.py --check    # exit 1 if data.json is stale
The MARS-E row ids are read from the module (frameworks/privacy/cms_mars_e/cms_mars_e_main.rego, control_rows), as it
writes them ("AC-2 (1)"). No network access in any mode; standard library only. Only the one entry of data.json is
written. Deterministic.
"""
import hashlib, json, pathlib, re, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from gen_txramp_framework_maps import find, read_xlsx  # noqa: E402  (the repository's dependency-free xlsx reader)

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "crosswalk/framework_maps/data.json"
TABLES = ROOT / "scripts/nist_800_53_r4_to_r5.json"
MODULE = ROOT / "frameworks/privacy/cms_mars_e/cms_mars_e_main.rego"
KEY = "cms_mars_e_2_0_via_r4_r5"
GENERATOR = "scripts/gen_mars_e_framework_map.py"
ID = re.compile(r"^[A-Z]{2}-\d+(?:\(\d+\))?$")
ID_IN_TEXT = re.compile(r"\b([A-Z]{2}-\d+(?:\(\d+\))?)")
APPJ_FAMILIES = ("AP", "AR", "DI", "DM", "IP", "SE", "TR", "UL")


def ctl_key(i):
    m = re.match(r"^([A-Z]{2})-(\d+)(?:\((\d+)\))?$", i)
    return (m[1], int(m[2]), int(m[3] or 0))


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def map_sha(obj):
    return sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())


def clean(s):
    return re.sub(r"\s+", " ", s.replace("\xa0", " ").replace("_x000D_", " ")).strip()


def refresh(directory, accept_new):
    doc = json.loads(TABLES.read_text())["nist_800_53_r4_to_r5"]
    root = pathlib.Path(directory)
    paths = {}
    for name in ("comparison", "appendix_j"):
        src = doc["sources"][name]
        paths[name] = find(root, src["file"])
        got = sha256(paths[name].read_bytes())
        if src["sha256"] and got != src["sha256"] and not accept_new:
            raise SystemExit(f"{src['file']}: sha256 {got} differs from the recorded {src['sha256']}; NIST changed the "
                             "file. Re-run with --accept-new-hashes, then review the diff")
        src["sha256"] = got

    rows = read_xlsx(paths["comparison"])["Rev4 Rev5 Compared"]
    if [clean(c) for c in rows[1][:2]] != ["ID", "TITLE"] or "Changed Elements" not in clean(rows[0][7]):
        raise SystemExit("the comparison sheet's columns changed")
    carried, significant, withdrawn, new, previously = [], [], {}, [], []
    for r in rows[2:]:
        r = r + [""] * (10 - len(r))
        cid = clean(r[0])
        if not ID.match(cid):
            raise SystemExit(f"not a control id in the comparison sheet: {r[0]!r}")
        notes = [clean(x) for x in r[7].split("\n") if clean(x)]
        details = clean(r[8])
        if any(n.startswith("New ") for n in notes):
            new.append(cid)
        elif "Withdrawn" in notes:
            withdrawn[cid] = details
        elif details.startswith("Previously withdrawn"):
            previously.append(cid)
        else:
            carried.append(cid)
            if clean(r[6]) == "Y":
                significant.append(cid)
    if len(carried) + len(withdrawn) + len(new) + len(previously) != len(rows) - 2:
        raise SystemExit("the comparison sheet repeats an id")

    sheet = read_xlsx(paths["appendix_j"])["SP 800-53 Rev 4 App J to Rev 5"]
    if [clean(c) for c in sheet[0][:2]] != ["800-53 Rev. 4 (Appendix J) Control", "800-53 Rev. 5 Controls"]:
        raise SystemExit("the Appendix J sheet's columns changed")
    appj = {}
    for r in sheet[1:]:
        m = re.match(r"^([A-Z]{2}-\d+):", clean(r[0]))
        if not m:
            raise SystemExit(f"not an Appendix J control: {r[0]!r}")
        targets = [clean(x) for x in r[1].split("\n") if clean(x)]
        ids = [t.split(":")[0].strip() for t in targets if ID.match(t.split(":")[0].strip())]
        appj[m[1]] = {"rev5": ids, "text": "" if len(ids) == len(targets) else clean(r[1])}
    notes = [clean(r[3]) for r in sheet if len(r) > 3 and clean(r[3])]
    doc.update(carried_under_the_same_id=carried, carried_with_more_than_editorial_change=significant,
               withdrawn_in_rev5=withdrawn, new_in_rev5=new, withdrawn_before_rev5=previously,
               appendix_j=appj, appendix_j_notes=notes)
    TABLES.write_text(json.dumps({"nist_800_53_r4_to_r5": doc}, indent=1) + "\n")
    print(f"wrote {TABLES.relative_to(ROOT)}: carried {len(carried)}, withdrawn in Rev 5 {len(withdrawn)}, "
          f"new {len(new)}, withdrawn earlier {len(previously)}, Appendix J rows {len(appj)}")


def module_ids():
    ids = re.findall(r'^\t\{"id": "([^"]+)"', MODULE.read_text(), re.M)
    if len(ids) != len(set(ids)) or not ids:
        raise SystemExit("could not read the control rows of the MARS-E module")
    return ids


def entry(doc, catalog):
    active = set(catalog["active"])
    carried, significant = set(doc["carried_under_the_same_id"]), set(doc["carried_with_more_than_editorial_change"])
    comp, appj = doc["sources"]["comparison"], doc["sources"]["appendix_j"]
    fmap, chain, not_joined, kinds = {}, {}, {}, {}

    def join(mid, r4, targets, relationship, kind):
        bad = [t for t in targets if t not in active]
        if bad:
            raise SystemExit(f"{mid}: NIST names {bad}, not active ids of the 800-53 Rev 5.2.0 catalog")
        fmap[mid] = sorted(set(targets), key=ctl_key)
        chain[mid] = {"r4": r4, "r5": fmap[mid], "relationship": relationship}
        kinds[kind] = kinds.get(kind, 0) + 1

    def leave(mid, r4, relationship, reason, kind):
        not_joined[mid] = {"r4": r4, "r5": [], "relationship": relationship, "reason": reason}
        kinds[kind] = kinds.get(kind, 0) + 1

    for mid in module_ids():
        r4 = mid.replace(" (", "(")
        if not ID.match(r4):
            leave(mid, r4, "CMS-defined control; not a NIST SP 800-53 control",
                  f"{mid} is defined by CMS, not by NIST SP 800-53; neither NIST file has a row for it, so no Rev 5 "
                  "control is stated and benchmark results never reach this row", "CMS-defined, not joined")
        elif r4[:2] in APPJ_FAMILIES:
            row = doc["appendix_j"].get(r4)
            if row is None:
                leave(mid, r4, "Rev 4 Appendix J control enhancement; NIST's Appendix J mapping has no row for it",
                      f"NIST's Appendix J to Rev 5 mapping lists base controls only and has no row for {r4}, so no "
                      "Rev 5 control is stated and benchmark results never reach this row",
                      "Appendix J enhancement, not joined")
            elif not row["rev5"]:
                leave(mid, r4, f"Rev 4 Appendix J control; NIST: {row['text']}",
                      f"NIST's Appendix J to Rev 5 mapping names no Rev 5 control for {r4} ({row['text']}), so "
                      "benchmark results never reach this row", "Appendix J, no Rev 5 control named")
            else:
                join(mid, r4, row["rev5"], "Rev 4 Appendix J privacy control; NIST's Appendix J to Rev 5 mapping "
                     "points to: " + ", ".join(row["rev5"]), "Appendix J, pointed to Rev 5 controls")
        elif r4 in carried:
            change = ("NIST marks more than an editorial or administrative change" if r4 in significant
                      else "NIST marks no more than an editorial or administrative change")
            join(mid, r4, [r4], f"carried into Rev 5 under the same id; {change}", "carried under the same id")
        elif r4 in doc["withdrawn_in_rev5"]:
            details = doc["withdrawn_in_rev5"][r4]
            targets = ID_IN_TEXT.findall(details)
            if targets:
                join(mid, r4, targets, f"Withdrawn in Rev 5: {details}", "withdrawn in Rev 5, successor named")
            else:
                leave(mid, r4, f"Withdrawn in Rev 5: {details}",
                      f"NIST withdrew {r4} in Rev 5 ({details}) and names no Rev 5 control that carries it, so "
                      "benchmark results never reach this row", "withdrawn in Rev 5, no successor")
        else:
            raise SystemExit(f"{mid}: a MARS-E row that NIST's comparison lists as new in Rev 5, as withdrawn before "
                             "Rev 5, or not at all; review it")
    ids = {c for v in fmap.values() for c in v}
    n = len(fmap) + len(not_joined)
    counts = {"rows": n, "rows_joined": len(fmap), "rows_not_joined": len(not_joined),
              "relationships": dict(sorted(kinds.items())), "framework_ids": len(fmap),
              "pairs": sum(len(v) for v in fmap.values()), "distinct_800_53_ids": len(ids),
              "distinct_800_53_base_controls": len({c.split("(")[0] for c in ids}),
              "framework_ids_with_a_base_control": sum(1 for v in fmap.values() if any("(" not in c for c in v))}
    e = {
        "name": (f"CMS MARS-E 2.0 control (NIST SP 800-53 Rev 4 id) -> NIST SP 800-53 Rev 5, through NIST's Rev 4 to "
                 f"Rev 5 comparison ({len(fmap)} of {n} rows joined)"),
        "source": (f"Two files NIST publishes with SP 800-53 Rev 5 ({doc['catalog_page']}), retrieved {doc['retrieved']}: "
                   f"(1) {comp['title']}: {comp['url']} (sha256 {comp['sha256']}); (2) {appj['title']}: {appj['url']} "
                   f"(sha256 {appj['sha256']}). The MARS-E row ids are those of CMS MARS-E 2.0 Volume III as the "
                   "cms_mars_e module carries them. Tables: scripts/nist_800_53_r4_to_r5.json"),
        "status": "authoritative",
        "granularity": ("MARS-E 2.0 row (a Rev 4 control or enhancement id, written 'AC-2 (1)') -> the Rev 5 controls and "
                        "enhancements NIST's comparison gives for it. The STIG -> 800-53 spine is at base-control "
                        "granularity, so a mapped enhancement never gets a verdict through it and a row that maps to "
                        "one is never 'satisfied' on benchmark results alone"),
        "generated_by": GENERATOR,
        "meta": {
            "publisher": "National Institute of Standards and Technology (NIST); the comparison workbook was prepared by MITRE Corp. for ODNI and is served by NIST",
            "source_title": comp["title"], "source_url": comp["url"], "source_sha256": comp["sha256"],
            "second_source": {"source_title": appj["title"], "source_url": appj["url"], "source_sha256": appj["sha256"]},
            "publication_date": doc["publication_date"], "retrieved": doc["retrieved"],
            "licence": doc["licence"], "catalog_page": doc["catalog_page"],
            "framework": doc["framework"],
            "composition": ("one hop per row, a NIST statement: the MARS-E 2.0 row is a Rev 4 control; NIST's comparison says "
                            "what became of that control in Rev 5 (carried under the same id, withdrawn and incorporated "
                            "into or moved to named controls, or, for Appendix J, the Rev 5 controls NIST points to). CMS "
                            "states the Rev 4 control (the row id); CMS does not state a Rev 5 control"),
            "relationship": ("NIST's statement per row is on maps." + KEY + ".chain. A Rev 5 control is not the Rev 4 control "
                             "MARS-E tailors: NIST marks most carried controls as changed, and a control a withdrawn one was "
                             "incorporated into is broader. The Rev 5 controls relate to the row; they are not its equivalent"),
            "appendix_j_caution": doc["appendix_j_notes"],
            "counts": counts,
            "map_sha256": map_sha(fmap),
            "chain_sha256": map_sha({"chain": chain, "not_joined": not_joined}),
        },
        "map": fmap, "chain": chain, "not_joined": not_joined,
    }
    return e


def build(doc):
    data = json.loads(OUT.read_text())
    maps = dict(data["maps"])
    maps[KEY] = entry(doc, data["catalog_800_53"])
    data["maps"] = maps
    return json.dumps(data, indent=0)


def main(argv):
    if "--from-xlsx" in argv:
        refresh(argv[argv.index("--from-xlsx") + 1], "--accept-new-hashes" in argv)
        return 0
    doc = json.loads(TABLES.read_text())["nist_800_53_r4_to_r5"]
    text = build(doc)
    if "--check" in argv:
        if text != OUT.read_text():
            print(f"crosswalk/framework_maps/data.json is stale: run {GENERATOR}", file=sys.stderr)
            return 1
        print("mars-e framework map current")
        return 0
    OUT.write_text(text)
    c = json.loads(text)["maps"][KEY]["meta"]["counts"]
    print(f"wrote the {KEY} map of crosswalk/framework_maps/data.json: {c}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
