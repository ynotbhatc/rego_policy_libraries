#!/usr/bin/env python3
"""Generate the ENS (Real Decreto 311/2022) measure index of frameworks/regional/ens/.

The module (package ens.main) needs, for each of the 73 security measures of Anexo II, only its id, group, family,
the security dimensions it is selected by, and what applies to it at each system category (BASICA, MEDIA, ALTA):
not applicable, applicable, or applicable together with named reinforcements ("refuerzos", R1, R2, ...). Those come
from the table of Anexo II section 2.4 of the official text published in the Boletin Oficial del Estado; no
measure text is read into this repository. Reuse condition (BOE legal notice, condicion cuarta): "Basado en datos
de la Agencia Estatal Boletin Oficial del Estado", https://www.boe.es; the consolidated text is informative only.

    python3 scripts/gen_ens_index.py --from-xml <dir>   # refresh scripts/ens_measures.json from the BOE document
        <dir> holds BOE-A-2022-7191.xml (https://www.boe.es/diario_boe/xml.php?id=BOE-A-2022-7191); its sha256
        must equal the one recorded in the committed file unless --accept-new-hashes is given (use it for a new
        fetch, then update the date by hand and review the diff). The file is only read as data. Every measure
        row is cross-checked against the decree's own per-measure "Aplicacion de la medida" lines, every
        reinforcement the table names against the "[<id>.r<n>.<k>]" definitions in the measure's section, and the
        measure ids against the section headings; any mismatch stops the refresh.
    python3 scripts/gen_ens_index.py                    # write frameworks/regional/ens/ens_index.rego
    python3 scripts/gen_ens_index.py --check            # exit 1 if the index or the committed list is stale
No network access in any mode; standard library only. Formatting goes through `opa fmt` ($OPA, as the Makefile
sets it). Deterministic.

Committed list (scripts/ens_measures.json; everything sits under one top-level key, "ens", because `opa test .`
loads the JSON files of scripts/ as data.scripts.<top-level key> and two files may not share one): provenance
(document id, URL, date, sha256 of the fetched document, reuse notice), the expected counts, our own short English
labels (not the decree's wording), and one row per measure: [id, dimensions, basica, media, alta] where the last
three are the cell of the table as printed ("n.a.", "aplica", "+ R1 + R2", "+ [R1 o R2] + R5"). The generator parses
the cells; the table is the single source and is hand-verifiable against Anexo II 2.4.
"""
import hashlib, html, json, os, pathlib, re, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LIST = ROOT / "scripts/ens_measures.json"
INDEX = ROOT / "frameworks/regional/ens/ens_index.rego"
OPA = os.environ.get("OPA", "opa")
SOURCE_FILE = "BOE-A-2022-7191.xml"
CATS = ("basica", "media", "alta")
ID = re.compile(r"^(org\.\d+|(?:op|mp)\.[a-z]+\.\d+)$")
CELL = re.compile(r"^(n\.a\.|aplica|(\+ (R\d+|\[R\d+( o R\d+)+\]))( \+ (R\d+|\[R\d+( o R\d+)+\]))*)$")

GROUPS = {"org": "Organisational framework", "op": "Operational framework", "mp": "Protection measures"}
# Our own short labels; they paraphrase what the family or measure is about, they are not the decree's wording.
FAMILIES = {
    "org": "Organisational framework",
    "op.pl": "Planning", "op.acc": "Access control", "op.exp": "Operation", "op.ext": "External resources",
    "op.nub": "Cloud services", "op.cont": "Service continuity", "op.mon": "System monitoring",
    "mp.if": "Facilities and infrastructure", "mp.per": "Personnel", "mp.eq": "Equipment", "mp.com": "Communications",
    "mp.si": "Information media", "mp.sw": "Applications", "mp.info": "Information", "mp.s": "Services",
}
LABELS = {
    "org.1": "Security policy", "org.2": "Security rules", "org.3": "Security procedures", "org.4": "Authorisation process",
    "op.pl.1": "Risk analysis", "op.pl.2": "Security architecture", "op.pl.3": "Acquiring new components",
    "op.pl.4": "Capacity management", "op.pl.5": "Certified components",
    "op.acc.1": "Identification", "op.acc.2": "Access requirements", "op.acc.3": "Segregation of duties",
    "op.acc.4": "Access rights management", "op.acc.5": "Authentication of external users",
    "op.acc.6": "Authentication of the organisation's users",
    "op.exp.1": "Asset inventory", "op.exp.2": "Security configuration", "op.exp.3": "Configuration management",
    "op.exp.4": "Maintenance and security updates", "op.exp.5": "Change management", "op.exp.6": "Malicious code protection",
    "op.exp.7": "Incident management", "op.exp.8": "Activity logging", "op.exp.9": "Incident record keeping",
    "op.exp.10": "Cryptographic key protection",
    "op.ext.1": "Contracts and service levels", "op.ext.2": "Day-to-day management of providers",
    "op.ext.3": "Supply chain protection", "op.ext.4": "System interconnection",
    "op.nub.1": "Cloud service protection",
    "op.cont.1": "Impact analysis", "op.cont.2": "Continuity plan", "op.cont.3": "Periodic testing", "op.cont.4": "Alternative means",
    "op.mon.1": "Intrusion detection", "op.mon.2": "Metrics", "op.mon.3": "Security surveillance",
    "mp.if.1": "Separate, access-controlled areas", "mp.if.2": "Identifying people", "mp.if.3": "Premises conditioning",
    "mp.if.4": "Electrical power", "mp.if.5": "Fire protection", "mp.if.6": "Flood protection", "mp.if.7": "Equipment entry and exit register",
    "mp.per.1": "Job characterisation", "mp.per.2": "Duties and obligations", "mp.per.3": "Awareness", "mp.per.4": "Training",
    "mp.eq.1": "Clear workstation", "mp.eq.2": "Workstation locking", "mp.eq.3": "Portable device protection",
    "mp.eq.4": "Other network-attached devices",
    "mp.com.1": "Secure perimeter", "mp.com.2": "Confidentiality of communications", "mp.com.3": "Integrity and authenticity of communications",
    "mp.com.4": "Separation of network flows",
    "mp.si.1": "Media marking", "mp.si.2": "Media cryptography", "mp.si.3": "Media custody", "mp.si.4": "Media transport",
    "mp.si.5": "Erasure and destruction",
    "mp.sw.1": "Application development", "mp.sw.2": "Acceptance and release into service",
    "mp.info.1": "Personal data", "mp.info.2": "Information classification", "mp.info.3": "Electronic signature",
    "mp.info.4": "Time stamps", "mp.info.5": "Document sanitisation", "mp.info.6": "Backups",
    "mp.s.1": "Email protection", "mp.s.2": "Web services and applications", "mp.s.3": "Web browsing protection",
    "mp.s.4": "Denial-of-service protection",
}


def key(i):
    return tuple(int(p) if p.isdigit() else p for p in re.split(r"\.", i))


def family_of(i):
    return "org" if i.startswith("org.") else i.rsplit(".", 1)[0]


def parse_cell(cell):
    """'n.a.' -> None; 'aplica' -> ([], []); '+ R1 + [R2 o R3]' -> (['R1'], [['R2','R3']])."""
    if cell == "n.a.":
        return None
    if cell == "aplica":
        return ([], [])
    singles, groups = [], []
    for part in cell.split("+")[1:]:
        part = part.strip()
        if part.startswith("["):
            groups.append([x.strip() for x in part.strip("[]").split(" o ")])
        else:
            singles.append(part)
    return (singles, groups)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load():
    return json.loads(LIST.read_text())["ens"]


def text_of(fragment):
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", fragment))).strip()


def parse_table(xml):
    i = xml.find("ANEXO II")
    i = xml.find("<table", i)
    j = xml.find("</table>", i)
    rows = []
    for r in re.findall(r"<tr[^>]*>(.*?)</tr>", xml[i:j], re.S):
        rows.append([text_of(c) for c in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", r, re.S)])
    out = []
    for c in rows:
        if len(c) == 6 and ID.match(c[0]):
            out.append([c[0], c[2], c[3], c[4], c[5]])
    return out


def cross_check(xml, rows):
    """The decree's per-measure text must say what the table says (BAJO = BASICA, MEDIO = MEDIA, ALTO = ALTA)."""
    plain = "\n".join(text_of(p) for p in re.findall(r"<p[ >][^>]*>.*?</p>|<p>.*?</p>", xml, re.S))
    lines = [l for l in plain.split("\n")]
    problems = []
    heads = {}
    for n, l in enumerate(lines):
        m = re.match(r"^\d+(\.\d+)* .*\[((?:org|op|mp)\.[a-z0-9.]+)\]\.?$", l)
        if m and ID.match(m[2]):
            heads[m[2]] = n
    ordered = sorted(heads.items(), key=lambda kv: kv[1])
    ends = {k: (ordered[x + 1][1] if x + 1 < len(ordered) else len(lines)) for x, (k, _) in enumerate(ordered)}
    if set(heads) != {r[0] for r in rows}:
        problems.append(f"section headings and table rows differ: {sorted(set(heads) ^ {r[0] for r in rows})}")
    for i, dim, *cells in rows:
        if i not in heads:
            continue
        section = lines[heads[i]:ends[i]]
        found = {}
        for l in section:
            m = re.match(r"^(?:[–-] )?(?:Categor[ií]a (B[ÁA]SICA|MEDIA|ALTA)|Nivel (BAJO|MEDIO|ALTO)): (.*?)\.?$", l)
            if m:
                lvl = {"BÁSICA": 0, "BASICA": 0, "BAJO": 0, "MEDIA": 1, "MEDIO": 1, "ALTA": 2, "ALTO": 2}[m[1] or m[2]]
                found[lvl] = m[3].rstrip(".")
        for lvl, cell in enumerate(cells):
            say = found.get(lvl)
            if say is None:
                problems.append(f"{i}: no 'Aplicacion de la medida' line for column {CATS[lvl]}")
                continue
            flat = say.replace(" ", "")
            if flat in ("n.a.", "noaplica"):
                norm = "n.a."
            elif flat == i:
                norm = "aplica"
            elif flat.startswith(i + "+"):
                norm = "+" + flat[len(i) + 1:]
            else:
                norm = flat
            if norm != cell.replace(" ", ""):
                problems.append(f"{i} {CATS[lvl]}: table says {cell!r}, the measure's own text says {say!r}")
        need = set()
        for cell in cells:
            p = parse_cell(cell)
            if p:
                need |= set(p[0]) | {x for g in p[1] for x in g}
        defined = {m for l in section for m in re.findall(r"\[" + re.escape(i) + r"\.(r\d+)\.\d+\]", l)}
        missing = {r for r in need if r.lower() not in defined}
        if missing:
            problems.append(f"{i}: reinforcements {sorted(missing)} are named by the table but not defined in the measure's text")
    return problems


def counts(rows):
    out = {"measures": len(rows), "groups": len({r[0].split(".")[0] for r in rows}),
           "families": len({family_of(r[0]) for r in rows})}
    for n, c in enumerate(CATS):
        out["in_scope_" + c] = sum(1 for r in rows if r[2 + n] != "n.a.")
        out["with_reinforcements_" + c] = sum(1 for r in rows if r[2 + n].startswith("+"))
    return out


def refresh(directory, accept_new):
    doc = load()
    src = pathlib.Path(directory) / SOURCE_FILE
    if not src.is_file():
        raise SystemExit(f"{SOURCE_FILE} not found in {directory}")
    got = sha256(src)
    if doc["source"]["sha256"] and got != doc["source"]["sha256"] and not accept_new:
        raise SystemExit(f"sha256 {got} differs from the recorded {doc['source']['sha256']}; the document changed. "
                         f"Re-run with --accept-new-hashes, then update the date by hand and review the diff")
    xml = src.read_text(encoding="utf-8")
    if "<identificador>BOE-A-2022-7191</identificador>" not in xml or "<numero_oficial>311/2022</numero_oficial>" not in xml:
        raise SystemExit("the source is not Real Decreto 311/2022 (BOE-A-2022-7191)")
    rows = parse_table(xml)
    bad = cross_check(xml, rows)
    if bad:
        raise SystemExit("cross-check against the decree's own text failed:\n" + "\n".join(bad))
    rows.sort(key=lambda r: key(r[0]))
    doc["source"]["sha256"] = got
    doc["expected"] = counts(rows)
    doc["families"] = {f: FAMILIES[f] for f in sorted({family_of(r[0]) for r in rows}, key=lambda f: [r[0] for r in rows].index(next(r[0] for r in rows if family_of(r[0]) == f)))}
    doc["labels"] = {r[0]: LABELS[r[0]] for r in rows}
    doc["measures"] = rows
    LIST.write_text(dump(doc))
    print(f"wrote {LIST.relative_to(ROOT)}: {doc['expected']}")


def dump(doc):
    """One measure per line, everything else indented JSON, so the diff of a new fetch is readable."""
    head = {k: v for k, v in doc.items() if k != "measures"}
    text = json.dumps({"ens": head}, indent=1)
    rows = ",\n".join("   " + json.dumps(r, ensure_ascii=False) for r in doc["measures"])
    return text[:-len("\n }\n}")] + ',\n  "measures": [\n' + rows + "\n  ]\n }\n}\n"


def problems(doc):
    out = []
    rows = doc["measures"]
    ids = [r[0] for r in rows]
    if len(set(ids)) != len(ids):
        out.append("a measure id is repeated")
    for r in rows:
        if not ID.match(r[0]) or len(r) != 5:
            out.append(f"{r[0]}: malformed row")
            continue
        for c in r[2:]:
            if not CELL.match(c):
                out.append(f"{r[0]}: cell {c!r} is not 'n.a.', 'aplica' or reinforcements")
        if r[0] not in LABELS:
            out.append(f"{r[0]}: no label")
    if counts(rows) != doc["expected"]:
        out.append(f"counts {counts(rows)} differ from the recorded {doc['expected']}")
    if doc["labels"] != {r[0]: LABELS[r[0]] for r in rows if r[0] in LABELS}:
        out.append("labels differ from LABELS")
    if any(doc["families"].get(f) != FAMILIES.get(f) for f in {family_of(r[0]) for r in rows}):
        out.append("family labels differ from FAMILIES")
    return out


def js(s):
    return json.dumps(s, ensure_ascii=False)


def build_index(doc):
    rows = doc["measures"]
    ex = doc["expected"]
    src = doc["source"]
    o = ['# METADATA',
         '# title: "ENS (Real Decreto 311/2022) — static index of the 73 security measures of Anexo II (applicability per category, reinforcements); generated"',
         '# custom:', '#   class: compliance', '#   framework: ens', '#   source: boe', '#   domains: [spain, isms]',
         'package ens.index', '', 'import rego.v1', '',
         '# GENERATED by scripts/gen_ens_index.py from scripts/ens_measures.json: do not edit; re-run the script.',
         f'# Source: Real Decreto 311/2022, de 3 de mayo, {src["id"]}, {src["url"]}, sha256 {src["sha256"]}, fetched {src["fetched"]}.',
         '# Only ids, group and family codes, the table of Anexo II 2.4 (what applies at each category) and this library\'s own English',
         '# labels are taken; no measure text. Basado en datos de la Agencia Estatal Boletín Oficial del Estado (https://www.boe.es).', '',
         '# The measure ids in the decree\'s own order.', 'order := [']
    o += [f'\t{js(r[0])},' for r in rows]
    o += [']', '', '# The measures that apply at each system category (everything the table does not mark n.a.).', 'applies := {']
    for n, c in enumerate(CATS):
        ids = ", ".join(js(r[0]) for r in rows if r[2 + n] != "n.a.")
        o.append(f'\t"{c}": {{{ids}}},')
    o += ['}', '', '# Reinforcements required per category: id -> {"all": every one must be attested true, "any": groups of which at least',
          '# one must be attested true}. Read literally from each cell, never cumulative across categories. A measure that applies',
          '# with no reinforcement has no entry.', 'reinforcements := {']
    for n, c in enumerate(CATS):
        o.append(f'\t"{c}": {{')
        for r in rows:
            p = parse_cell(r[2 + n])
            if p and (p[0] or p[1]):
                o.append(f'\t\t{js(r[0])}: {{"all": {js(p[0])}, "any": {js(p[1])}}},')
        o.append('\t},')
    o += ['}', '', '# The security dimensions the table selects each measure by: "Categoría" (by system category) or the letters of the',
          '# dimensions (C confidentiality, I integrity, D availability, A authenticity, T traceability). Recorded, not evaluated.',
          'dimensions := {']
    o += [f'\t{js(r[0])}: {js(r[1])},' for r in rows]
    o += ['}', '', '# The measure ids of each family, in the decree\'s order.', 'by_family := {']
    for f in doc["families"]:
        o.append(f'\t{js(f)}: [{", ".join(js(r[0]) for r in rows if family_of(r[0]) == f)}],')
    o += ['}', '', '# This library\'s own short labels.', 'family_labels := {']
    o += [f'\t{js(f)}: {js(l)},' for f, l in doc["families"].items()]
    o += ['}', '', 'group_labels := {']
    o += [f'\t{js(g)}: {js(l)},' for g, l in GROUPS.items()]
    o += ['}', '', 'labels := {']
    o += [f'\t{js(i)}: {js(l)},' for i, l in doc["labels"].items()]
    o += ['}', '', '# Measures in scope at each category (a fixed property of the decree; the module and its tests read these).',
          'in_scope_totals := {']
    o += [f'\t"{c}": {ex["in_scope_" + c]},' for c in CATS]
    o += ['}', '', '# Every measure, as the findings write it. Read by scripts/inventory_controls.py so the OSCAL catalog and the',
          '# exports know the measures; no rule reads it.', 'CONTROL_INDEX := [']
    o += [f'\t{{"id": {js("ENS " + r[0])}, "first_category": {js(CATS[min(n for n in range(3) if r[2 + n] != "n.a.")])}}},' for r in rows]
    o += [']']
    r = subprocess.run([OPA, "fmt"], input="\n".join(o) + "\n", capture_output=True, text=True, check=True)
    return keep_stamp(r.stdout)


def keep_stamp(text):
    """Carry over the coverage block scripts/coverage_stamp.py writes into the METADATA: the stamp is the stamper's."""
    if not INDEX.exists():
        return text
    block, on = [], False
    for l in INDEX.read_text().splitlines():
        if l == "#   coverage:":
            on = True
        elif on and not l.startswith("#     "):
            break
        if on:
            block.append(l)
    if not block:
        return text
    t = text.splitlines()
    i = t.index("#   domains: [spain, isms]") + 1
    return "\n".join(t[:i] + block + t[i:]) + "\n"


def main(argv):
    if "--from-xml" in argv:
        refresh(argv[argv.index("--from-xml") + 1], "--accept-new-hashes" in argv)
    doc = load()
    bad = problems(doc)
    if "--check" in argv:
        if not bad and (LIST.read_text() != dump(doc)):
            bad.append("scripts/ens_measures.json is not in the generator's layout")
        index = build_index(doc) if not bad else ""
        if bad or not INDEX.exists() or index != INDEX.read_text():
            print("\n".join(bad) or "frameworks/regional/ens/ens_index.rego is stale: run scripts/gen_ens_index.py", file=sys.stderr)
            return 1
        e = doc["expected"]
        print(f"ens index current: {e['measures']} measures, in scope BASICA {e['in_scope_basica']} / MEDIA {e['in_scope_media']} / ALTA {e['in_scope_alta']}")
        return 0
    if bad:
        raise SystemExit("\n".join(bad))
    INDEX.write_text(build_index(doc))
    print("wrote frameworks/regional/ens/ens_index.rego")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
