#!/usr/bin/env python3
"""Generate the irs_1075_2021 entry of crosswalk/framework_maps/data.json.

IRS Publication 1075 (Rev. 11-2021), Section 4.0 "NIST 800-53 Security and Privacy Controls", states the NIST SP 800-53
Rev 5 controls an agency that holds federal tax information must implement: one heading per control ("AC-7:
Unsuccessful Logon Attempts"), and under it the NIST control enhancements the IRS selected, each with a "CE"
designation ("(CE-2)"). Each of them is a NIST SP 800-53 Rev 5 control or enhancement under the catalog's own id, so
the map is the identity: Pub 1075 control id -> [the same 800-53 id]. Nothing is assigned by this library: an id is
in the map only because Section 4.0 prints it. "IRS-Defined" requirements printed under a control carry no id of
their own and are part of that control's entry.

Source of the id list: scripts/irs_1075_controls.json (committed; ids and provenance only, no Pub 1075 text),
produced from the publication, which is not in this repository:
    python3 scripts/gen_irs_1075_framework_map.py --from-pdf <p1075.pdf>   # refresh scripts/irs_1075_controls.json
        needs `pdftotext` (poppler). The file is checked against the sha256 the list records unless
        --accept-new-hashes is given (use it when the IRS has issued a new revision, then update the version, url
        and date by hand and review the diff). The control headings of the body are cross-checked against the
        publication's own table of contents: the two must list the same controls in the same order.
    python3 scripts/gen_irs_1075_framework_map.py            # write the entry from the committed list
    python3 scripts/gen_irs_1075_framework_map.py --check    # exit 1 if data.json or the list is stale
No network access in any mode; standard library only (and pdftotext for --from-pdf). Only the irs_1075_2021 entry of
data.json is written; every other entry is left as it is. Deterministic.
"""
import hashlib, json, pathlib, re, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "crosswalk/framework_maps/data.json"
LIST = ROOT / "scripts/irs_1075_controls.json"
KEY = "irs_1075_2021"
GENERATOR = "scripts/gen_irs_1075_framework_map.py"
SECTION = "4.0 NIST 800-53 SECURITY AND PRIVACY CONTROLS"
HEAD = re.compile(r"^ {0,3}([A-Z]{2})-(\d+):?\s+\S")
CE = re.compile(r"^\s*\(CE-?\s*(\d+)\)")


def sort_key(i):
    m = re.match(r"^([A-Z]{2})-(\d+)(?:\((\d+)\))?$", i)
    return (m[1], int(m[2]), int(m[3] or 0))


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def map_sha(fmap):
    return sha256(json.dumps(fmap, sort_keys=True, separators=(",", ":")).encode())


def parse(text):
    """The controls and enhancements of Section 4.0, in the order printed, and the table of contents' own list."""
    lines = text.replace("\f", "\n").split("\n")
    marks = [i for i, l in enumerate(lines) if l.strip().startswith(SECTION)]
    if len(marks) != 2:
        raise SystemExit(f"expected the Section 4.0 title twice (contents and body), found {len(marks)}")
    toc_start, body_start = marks
    toc_end = next(i for i in range(toc_start, body_start) if re.match(r"^\s*Exhibit 1\b", lines[i]))
    body_end = next(i for i in range(body_start, len(lines)) if re.match(r"^\s*Exhibit 1\b", lines[i]))
    toc = []
    for l in lines[toc_start:toc_end]:
        m = HEAD.match(l)
        if m:
            toc.append(f"{m[1]}-{int(m[2])}")
    controls, current = [], None
    for l in lines[body_start:body_end]:
        m = HEAD.match(l)
        if m:
            current = f"{m[1]}-{int(m[2])}"
            controls.append(current)
            continue
        m = CE.match(l)
        if m:
            if current is None:
                raise SystemExit(f"an enhancement before any control heading: {l.strip()!r}")
            controls.append(f"{current}({int(m[1])})")
    base = [c for c in controls if "(" not in c]
    if base != toc:
        raise SystemExit("the control headings of Section 4.0 differ from the publication's table of contents: "
                         f"body only {sorted(set(base) - set(toc))}, contents only {sorted(set(toc) - set(base))}")
    if len(controls) != len(set(controls)):
        raise SystemExit(f"Section 4.0 repeats an id: {sorted({c for c in controls if controls.count(c) > 1})}")
    return controls


def refresh(pdf, accept_new):
    doc = json.loads(LIST.read_text())["irs_1075_controls"]
    src = doc["source"]
    got = sha256(pathlib.Path(pdf).read_bytes())
    if src["sha256"] and got != src["sha256"] and not accept_new:
        raise SystemExit(f"{pdf}: sha256 {got} differs from the recorded {src['sha256']}; the IRS changed the file. "
                         "Re-run with --accept-new-hashes, then update version/url/date and review the diff")
    src["sha256"] = got
    text = subprocess.run(["pdftotext", "-layout", str(pdf), "-"], capture_output=True, check=True).stdout.decode("utf-8", "replace")
    controls = parse(text)
    doc["controls"] = sorted(controls, key=sort_key)
    doc["counts"] = counts(doc["controls"])
    LIST.write_text(json.dumps({"irs_1075_controls": doc}, indent=1) + "\n")
    print(f"wrote {LIST.relative_to(ROOT)}: {doc['counts']}")


def counts(ids):
    base = [i for i in ids if "(" not in i]
    fams = {}
    for i in ids:
        fams[i[:2]] = fams.get(i[:2], 0) + 1
    return {"controls": len(ids), "base_controls": len(base), "enhancements": len(ids) - len(base),
            "families": len(fams), "per_family": dict(sorted(fams.items()))}


def entry(doc, catalog):
    src, ids = doc["source"], doc["controls"]
    active, withdrawn = set(catalog["active"]), set(catalog["withdrawn"])
    unknown = [i for i in ids if i not in active and i not in withdrawn]
    if unknown:
        raise SystemExit(f"ids of Section 4.0 that are not in the 800-53 Rev 5.2.0 catalog: {unknown}")
    dropped = [i for i in ids if i in withdrawn]
    kept = [i for i in ids if i in active]
    c = counts(kept)
    fmap = {i: [i] for i in kept}
    return {
        "name": (f"IRS Publication 1075 (Rev. 11-2021), Section 4.0 controls ({c['controls']} controls: "
                 f"{c['base_controls']} base controls, {c['enhancements']} enhancements)"),
        "source": (f"{src['title']}, {src['section']} ({src['url']}, sha256 {src['sha256']}, retrieved {src['retrieved']}). "
                   "Control ids only; the publication's control text and IRS-defined values are not reproduced. "
                   "Id list: scripts/irs_1075_controls.json"),
        "status": "authoritative",
        "granularity": ("identity: each control or enhancement Section 4.0 prints maps to the same NIST SP 800-53 Rev 5 "
                        "id. The STIG -> 800-53 spine is at base-control granularity, so an enhancement never gets a "
                        "verdict through it"),
        "generated_by": GENERATOR,
        "meta": {
            "publisher": src["publisher"],
            "source_title": src["title"],
            "source_section": src["section"],
            "source_url": src["url"],
            "source_sha256": src["sha256"],
            "publication_date": src["publication_date"],
            "retrieved": src["retrieved"],
            "licence": src["licence"],
            "relationship": src["relationship"],
            "publisher_statement": src["publisher_statement"],
            "reference_800_53_version": "Rev 5 (the publication's own words); every id carried is an active id of the 5.2.0 catalog",
            "not_in_the_map": doc["not_in_the_map"],
            "withdrawn_references_not_carried": dropped,
            "counts": dict(c, pairs=len(fmap), references_to_withdrawn_controls_not_carried=len(dropped)),
            "map_sha256": map_sha(fmap),
        },
        "map": fmap,
    }


def build(doc):
    data = json.loads(OUT.read_text())
    new = entry(doc, data["catalog_800_53"])
    maps = dict(data["maps"])
    maps[KEY] = new          # in place when present, at the end otherwise
    data["maps"] = maps
    return json.dumps(data, indent=0)


def main(argv):
    if "--from-pdf" in argv:
        refresh(argv[argv.index("--from-pdf") + 1], "--accept-new-hashes" in argv)
        return 0
    doc = json.loads(LIST.read_text())["irs_1075_controls"]
    if doc["counts"] != counts(doc["controls"]):
        print(f"{LIST.relative_to(ROOT)}: the recorded counts do not match the id list (edited by hand?)", file=sys.stderr)
        return 1
    text = build(doc)
    if "--check" in argv:
        if text != OUT.read_text():
            print(f"crosswalk/framework_maps/data.json is stale: run {GENERATOR}", file=sys.stderr)
            return 1
        print(f"irs 1075 framework map current: {len(doc['controls'])} controls")
        return 0
    OUT.write_text(text)
    print(f"wrote the {KEY} map of crosswalk/framework_maps/data.json: {doc['counts']['controls']} controls")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
