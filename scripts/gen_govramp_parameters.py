#!/usr/bin/env python3
"""Write frameworks/federal/govramp/govramp_parameters.rego from the publisher's Controls Matrix workbooks.

    python3 scripts/gen_govramp_parameters.py --from-xlsx LOW.xlsx MODERATE.xlsx HIGH.xlsx
    python3 scripts/gen_govramp_parameters.py --check LOW.xlsx MODERATE.xlsx HIGH.xlsx     # fail when the file is stale

GovRAMP (formerly StateRAMP) sets its own values for some NIST SP 800-53 Rev 5 organization-defined parameters.
They are column "GovRAMP-Defined Assignment / Selection Parameters" of the "12_<level> Controls" sheet of each
Controls Matrix (https://govramp.org; URLs, versions and sha256 in scripts/govramp_baselines.json, `sources`).
The workbooks are not in this repository: download them, check the sha256, and pass the three paths.

What is taken: for each row of SPEC below, the one bracket of that column that sets the parameter, and the number
it states, in the unit of the fact the NIST SP 800-53 module reads (`input.<family>_controls...odp.<name>`).
Only a bracket that states exactly one period is taken (value() returns None otherwise and the script stops):
"at least annually" is 365 days, "at least every 3 years" 1095, "at least monthly" 31 (no month is longer),
"at least quarterly" 92 (no quarter is longer). A parameter that is not one number (AU-11 "a time period in
compliance with government requirements", CP-9 "daily incremental; weekly full", RA-5 per-asset frequencies) is
not in SPEC and stays with the organization-supplied value; the module's report lists which controls have a
GovRAMP parameter applied.

The xlsx is read with the standard library only (zipfile + ElementTree): no formula is evaluated, no macro run.
"""
import hashlib, json, pathlib, sys, zipfile, re
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "frameworks" / "federal" / "govramp" / "govramp_parameters.rego"
LEVELS = ("low", "moderate", "high")

NS={'m':'http://schemas.openxmlformats.org/spreadsheetml/2006/main','r':'http://schemas.openxmlformats.org/officeDocument/2006/relationships'}
def load(path):
    z=zipfile.ZipFile(path)
    ss=[]
    if 'xl/sharedStrings.xml' in z.namelist():
        for si in ET.fromstring(z.read('xl/sharedStrings.xml')).findall('m:si',NS):
            ss.append(''.join(t.text or '' for t in si.iter('{%s}t'%NS['m'])))
    wb=ET.fromstring(z.read('xl/workbook.xml'))
    rels={r.get('Id'):r.get('Target') for r in ET.fromstring(z.read('xl/_rels/workbook.xml.rels'))}
    out={}
    for s in wb.find('m:sheets',NS):
        t=rels[s.get('{%s}id'%NS['r'])]; t=t.lstrip('/'); t=t if t.startswith('xl/') else 'xl/'+t
        rows=[]
        for row in ET.fromstring(z.read(t)).iter('{%s}row'%NS['m']):
            d={}
            for c in row.findall('m:c',NS):
                col=re.match(r'[A-Z]+',c.get('r')).group(0)
                v=c.find('m:v',NS); is_=c.find('m:is',NS)
                if c.get('t')=='s' and v is not None: val=ss[int(v.text)]
                elif is_ is not None: val=''.join(t.text or '' for t in is_.iter('{%s}t'%NS['m']))
                else: val=v.text if v is not None else None
                if val not in (None,''): d[col]=val
            rows.append(d)
        out[s.get('name')]=rows
    return out


# (control, fact path under input, bound, the bracket of the parameter column that sets it)
SPEC = [
("AC-2(2)","ac_controls.account_management.temporary_accounts.odp.max_lifetime_hours","max",r"\[Assignment: (no more than [^\]]*hours[^\]]*)\]"),
("AC-2(3)","ac_controls.account_management.disable_accounts.odp.disable_within_days","max",r"AC-2 \(3\) \[([^\]]*)\]"),
("AC-2(3)","ac_controls.account_management.disable_accounts.odp.inactivity_days","max",r"AC-2 \(3\) \(d\) \[([^\]]*)\]"),
("AC-2(13)","ac_controls.account_management.high_risk_individuals.odp.disable_within_hours","max",r"AC-2 \(13\)-1 \[([^\]]*)\]"),
("AC-6(7)","ac_controls.least_privilege.privilege_review.odp.frequency_days","max",r"AC-6 \(7\) \(a\)-1\s+\[([^\]]*)\]"),
("AC-11","ac_controls.session_lock.odp.inactivity_timeout","max",r"AC-11 \(a\) \[([^\]]*)\]"),
("AT-2","at_controls.literacy_training.refresher.odp.frequency_days","max",r"AT-2 \(a\) \(1\) \[([^\]]*)\]"),
("AT-2","at_controls.literacy_training.content_update.odp.frequency_days","max",r"AT-2 \(c\) \[([^\]]*)\]"),
("AT-3","at_controls.role_based_training.refresher.odp.frequency_days","max",r"AT-3 \(a\) \(1\) \[([^\]]*)\]"),
("AT-3","at_controls.role_based_training.content_update.odp.frequency_days","max",r"AT-3 \(b\) \[([^\]]*)\]"),
("AT-4","at_controls.training_records.odp.retention_days","min",r"AT-4 \(b\) \[([^\]]*)\]"),
("CA-2","ca_controls.control_assessment.odp.frequency_days","max",r"CA-2 \(d\) \[([^\]]*)\]"),
("CA-3","ca_controls.information_exchange.agreement_review.odp.frequency_days","max",r"CA-3 \(c\) \[([^\]]*)\]"),
("CA-5","ca_controls.poam.odp.frequency_days","max",r"CA-5 \(b\) \[([^\]]*)\]"),
("CA-8","ca_controls.penetration_testing.odp.frequency_days","max",r"CA-8-1 \[([^\]]*)\]"),
("CA-9","ca_controls.internal_connections.review.odp.frequency_days","max",r"CA-9 \(d\) \[([^\]]*)\]"),
("CM-5(5)","cm_controls.access_restrictions_for_change.production_privileges.review.odp.frequency_days","max",r"CM-5 \(5\) \(b\) \[([^\]]*)\]"),
("CM-7(1)","cm_controls.least_functionality.periodic_review.odp.frequency_days","max",r"CM-7 \(1\) \(a\) \[([^\]]*)\]"),
("CM-7(5)","cm_controls.least_functionality.authorized_software.list_review.odp.frequency_days","max",r"CM-7 \(5\) \(c\) \[([^\]]*)\]"),
("CP-2","cp_controls.contingency_plan.review.odp.frequency_days","max",r"CP-2 \(d\) \[([^\]]*)\]"),
("CP-3","cp_controls.contingency_training.refresher.odp.frequency_days","max",r"CP-3 \(a\) \(3\) \[([^\]]*)\]"),
("CP-3","cp_controls.contingency_training.content_update.odp.frequency_days","max",r"CP-3 \(b\) \[([^\]]*)\]"),
("CP-4","cp_controls.plan_testing.odp.frequency_days","max",r"CP-4 \(a\)-1 \[([^\]]*)\]"),
("CP-9(1)","cp_controls.backup.testing.odp.frequency_days","max",r"CP-9 \(1\) \[([^\]]*)\]"),
("IR-2","ir_controls.training.odp.frequency_days","max",r"IR-2 \(a\) \(3\) \[([^\]]*)\]"),
("IR-3","ir_controls.testing.odp.frequency_days","max",r"IR-3-1 \[([^\]]*)\]"),
("IR-9(2)","ir_controls.information_spillage.training.odp.frequency_days","max",r"IR-9 \(2\) \[([^\]]*)\]"),
("MA-3","ma_controls.maintenance_tools.review.odp.frequency_days","max",r"MA-3 \(b\) \[([^\]]*)\]"),
("PE-2","pe_controls.physical_access_authorizations.access_list_review.odp.frequency_days","max",r"PE-2 \(c\) \[([^\]]*)\]"),
("PE-3","pe_controls.physical_access_control.device_inventory.odp.frequency_days","max",r"PE-3 \(f\)-2 \[([^\]]*)\]"),
("PE-3","pe_controls.physical_access_control.key_change.odp.frequency_days","max",r"PE-3 \(g\) \[([^\]]*)\]"),
("PE-6","pe_controls.monitoring_physical_access.log_review.odp.frequency_days","max",r"PE-6 \(b\)-1 \[([^\]]*)\]"),
("PE-8","pe_controls.visitor_access_records.odp.retention_days","min",r"PE-8 \(a\) \[([^\]]*)\]"),
("PE-8","pe_controls.visitor_access_records.review.odp.frequency_days","max",r"PE-8 \(b\) \[([^\]]*)\]"),
("PL-2","pl_controls.ssp.odp.frequency_days","max",r"PL-2 \(c\) \[([^\]]*)\]"),
("PL-8","pl_controls.architecture.odp.frequency_days","max",r"PL-8 \(b\) \[([^\]]*)\]"),
("PS-2","ps_controls.position_risk.odp.frequency_days","max",r"PS-2 \(c\) \[([^\]]*)\]"),
("PS-4","ps_controls.termination.odp.disable_within_hours","max",r"PS-4 \(a\) \[([^\]]*)\]"),
("PS-5","ps_controls.transfer.odp.initiate_within_days","max",r"PS-5 \(b\)-2 \[([^\]]*)\]"),
("PS-5","ps_controls.transfer.odp.notify_within_hours","max",r"PS-5 \(d\)-2 \[([^\]]*)\]"),
("PS-7","ps_controls.external_personnel.odp.notify_within_hours","max",r"PS-7 \(d\)-2 \[([^\]]*)\]"),
("PS-8","ps_controls.sanctions.odp.notify_within_hours","max",r"PS-8 \(b\)-2 \[([^\]]*)\]"),
("RA-3","ra_controls.risk_assessment.review.odp.frequency_days","max",r"RA-3 \(d\) \[([^\]]*)\]"),
("RA-3","ra_controls.risk_assessment.update.odp.frequency_days","max",r"RA-3 \(f\) \[([^\]]*)\]"),
("SA-15","sa_controls.development_process.review.odp.frequency_days","max",r"SA-15 \(b\)-1 \[([^\]]*)\]"),
("SC-7(4)","sc_controls.boundary_protection.external_telecom.exception_review.odp.frequency_days","max",r"SC-7 \(4\) \(e\) \[([^\]]*)\]"),
("SI-2(2)","si_controls.flaw_remediation.automated_status.odp.frequency_days","max",r"SI-2 \(2\)-2 \[([^\]]*)\]"),
("SI-7(1)","si_controls.software_firmware_integrity.integrity_checks.odp.frequency_days","max",r"SI-7 \(1\)-3 \[([^\]]*)\]"),
("SR-2","sr_controls.scrm_plan.odp.frequency_days","max",r"SR-2 \(b\) \[([^\]]*)\]"),
("SR-6","sr_controls.supplier_assessments.odp.frequency_days","max",r"SR-6 \[([^\]]*)\]"),
]
for fam,sec in [("AT","at_controls.policy_procedures"),("CA","ca_controls.policy_procedures"),("CP","cp_controls.policy_procedures")]:
    SPEC.append((f"{fam}-1",f"{sec}.policy_review.odp.frequency_days","max",rf"{fam}-1 \(c\) \(1\) \[([^\]]*)\]"))
    SPEC.append((f"{fam}-1",f"{sec}.procedures_review.odp.frequency_days","max",rf"{fam}-1 \(c\) \(2\) \[([^\]]*)\]"))
for fam,sec in [("PL","pl_controls"),("PS","ps_controls")]:
    SPEC.append((f"{fam}-1",f"{sec}.policy.odp.frequency_days","max",rf"{fam}-1 \(c\) \(1\) \[([^\]]*)\]"))
    SPEC.append((f"{fam}-1",f"{sec}.procedures.odp.frequency_days","max",rf"{fam}-1 \(c\) \(2\) \[([^\]]*)\]"))


WORD=r"(?:\w+(?:-\w+)? )?\((\d+)\) |(\d+) "
def value(text,u):
    """The number of `u` the bracket states, or None when it does not state exactly one such period."""
    t=text.lower().strip()
    def n(m): return int(m.group(1) or m.group(2))
    if u=='days':
        if re.search(r"annually",t) and not re.search(r"quarterly|monthly|years|days",t): return 365
        m=re.fullmatch(r"(?:at least )?every (?:three \(3\)|three|3) years(?: and when a significant change occurs)?",t)
        if m: return 1095
        if re.fullmatch(r"at least monthly",t): return 31
        if re.fullmatch(r"at least quarterly(?: or when there is a change)?",t): return 92
        m=re.fullmatch(r"(?:at least every )?("+WORD+r")days(?: or whenever.*)?",t)
        if m: return int(re.search(r"\d+",m.group(1)).group(0))
        m=re.fullmatch(r"(?:for a minimum of |at least )?(?:one )?\(1\) year(?: or .*)?",t)
        if m: return 365
        m=re.fullmatch(r"(?:within )?(?:twenty-four \(24\)|24) hours(?: for user accounts)?",t)
        if m: return 1
    if u=='hours':
        m=re.fullmatch(r"(?:within |no more than )?("+WORD+r")hours?(?: from last use)?",t)
        if m: return int(re.search(r"\d+",m.group(1)).group(0))
    if u=='minutes':
        m=re.fullmatch(r"("+WORD+r")minutes",t)
        if m: return int(re.search(r"\d+",m.group(1)).group(0))
    return None


def unit(path):
    leaf = path.rsplit(".", 1)[1]
    if leaf == "inactivity_timeout":
        return "seconds"  # ac_controls.rego: "(seconds, same unit as inactivity_timeout)"
    return "hours" if "hours" in leaf else "minutes" if "minutes" in leaf else "days"


def matrix(path):
    """(sheet name, column letter, {control id: (row number, parameter text)}) of one Controls Matrix."""
    wb = load(path)
    sheet = [k for k in wb if "Controls" in k and k[:2] == "12"][0]
    rows = wb[sheet]
    hdr = next(r for r in rows if any(v.strip() == "ID" for v in r.values()))
    idc = next(c for c, v in hdr.items() if v.strip() == "ID")
    pc = next(c for c, v in hdr.items() if v.startswith("GovRAMP-Defined Assignment"))
    out = {}
    for i, r in enumerate(rows):
        if idc in r and re.match(r"^[A-Z]{2}-\d+", r[idc].strip()):
            out[re.sub(r"\s+", "", r[idc])] = (i + 1, r.get(pc, "").strip())
    return sheet, pc, out


def build(paths):
    base = json.loads((ROOT / "scripts" / "govramp_baselines.json").read_text())["sources"]
    levels, sources = {}, {}
    for lv, p in zip(LEVELS, paths):
        digest = hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
        src = base[f"matrix_{lv}"]
        if digest != src["sha256"]:
            sys.exit(f"{p}: sha256 {digest} is not the {lv} matrix recorded in scripts/govramp_baselines.json ({src['sha256']})")
        sheet, col, rows = matrix(p)
        sources[lv] = {"file": src["file"], "version": src["version"], "url": src["url"], "sha256": digest, "sheet": sheet, "column": col}
        entries = []
        for cid, path, bound, rx in SPEC:
            if cid not in rows:
                continue  # the level does not select the control
            row, text = rows[cid]
            m = re.search(rx, text)
            if not m:
                sys.exit(f"{lv} {cid}: no bracket matches {rx!r} in {text!r}")
            quote = re.sub(r"\s+", " ", m.group(1)).strip()
            u = unit(path)
            v = value(quote, "minutes" if u == "seconds" else u)
            if v is None:
                sys.exit(f"{lv} {cid}: the bracket [{quote}] does not state one period in {u}")
            entries.append({"id": cid, "path": path.split("."), "bound": bound, "value": v * 60 if u == "seconds" else v, "unit": u, "text": quote, "cell": f"{col}{row}"})
        levels[lv] = entries
    return sources, levels


def render(sources, levels):
    L = ["# METADATA",
         '# title: "GovRAMP: the parameter values the publisher sets for NIST SP 800-53 organization-defined parameters; generated"',
         "# custom:", "#   class: compliance", "#   framework: govramp", "#   source: govramp", "#   domains: [us-state, cloud]",
         "#   coverage:", "#     checks: 0", "#     cited: 0", "#     density: section", "#     basis: role", "#     tested: true",
         "#     entrypoint: none", "#     guard: n/a", "#     as_of: v2.7.0",
         "package govramp.parameters", "", "import rego.v1", "",
         "# GENERATED by scripts/gen_govramp_parameters.py from the publisher's Controls Matrix workbooks: do not edit; re-run the",
         "# script. Each entry is one GovRAMP-defined parameter: the control, the organization-defined-parameter fact the NIST",
         "# SP 800-53 module reads for it (path under input), the bound GovRAMP sets (max: the organization's value may not be",
         "# larger; min: may not be smaller), the value in the fact's unit, the publisher's bracket (text) and its cell in the",
         '# "GovRAMP-Defined Assignment / Selection Parameters" column of the level\'s Controls sheet.',
         "# 365 days is \"at least annually\", 1095 \"at least every 3 years\", 31 \"at least monthly\", 92 \"at least quarterly\".", ""]
    L.append("sources := " + json.dumps(sources, indent="\t", ensure_ascii=False))
    L.append("")
    L.append("values := {")
    for lv in LEVELS:
        L.append(f'\t"{lv}": [')
        for e in levels[lv]:
            L.append("\t\t" + json.dumps(e, ensure_ascii=False) + ",")
        L.append("\t],")
    L.append("}")
    return "\n".join(L) + "\n"


def main(argv):
    if len(argv) != 4 or argv[0] not in ("--from-xlsx", "--check"):
        sys.exit(__doc__)
    text = render(*build(argv[1:]))
    if argv[0] == "--check":
        if not OUT.exists() or json_free(OUT.read_text()) != json_free(text):
            sys.exit(f"{OUT.relative_to(ROOT)} is stale: run scripts/gen_govramp_parameters.py --from-xlsx")
        print(f"{OUT.relative_to(ROOT)} matches the workbooks")
        return 0
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT)}: " + ", ".join(f"{lv} {len(build(argv[1:])[1][lv])}" for lv in LEVELS))
    return 0


def json_free(text):
    """The file without layout (opa fmt re-wraps it)."""
    return re.sub(r",(?=[}\]])", "", re.sub(r"\s+", "", text))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
