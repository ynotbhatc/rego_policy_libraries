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
"at least quarterly" 92 (no quarter is longer), "at least every six (6) months" 184 (no six months are longer).

A parameter that is not one number is represented in one of three ways, and its bracket text is pinned here word
for word, so a changed workbook stops the run instead of being misread:
  PINNED      the bracket states several values for one fact ("daily incremental; weekly full"): the bound that holds
              for every case goes on the fact the 800-53 module reads; the tighter part is a STATEMENT.
  LISTS       the bracket is a list, and the 800-53 module reads the organization's own list (or choice) for it: the
              organization's list must hold every item the publisher names.
  STATEMENTS  the 800-53 module reads no fact for it (AU-11, CA-6, CA-7, the RA-5 remediation times, the limits for
              privileged users): a fact of its own under input.govramp_parameters, a number with a bound or a yes/no
              attestation.
What none of the three covers is listed per level in `not_applied` (control ids), and the module's report shows it.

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
SPEC += [
("AU-2","au_controls.event_logging.review.odp.frequency_days","max",r"AU-2 \(e\) \[([^\]]*)\]"),
("AU-6","au_controls.review_and_analysis.odp.frequency_days","max",r"AU-6 \(a\)-1 \[([^\]]*)\]"),
("AU-8","au_controls.time_stamps.odp.granularity_ms","max",r"AU-8 \(b\) \[([^\]]*)\]"),
("AU-9(2)","au_controls.protection_of_records.separate_system.odp.frequency_hours","max",r"AU-9 \(2\) \[([^\]]*)\]"),
("CA-2(2)","ca_controls.control_assessment.specialized_assessments.odp.frequency_days","max",r"CA-2 \(2\) \[([^\]]*)\]"),
("CM-2","cm_controls.baseline_config.review.odp.frequency_days","max",r"CM-2 \(b\) \(1\) \[([^\]]*)\]"),
("CP-8(4)","cp_controls.telecommunications.provider_contingency_plans.testing_evidence.odp.frequency_days","max",r"CP-8 \(4\) \(c\) \[([^\]]*)\]"),
("CP-9","cp_controls.backup.user_level.odp.frequency_days","max",r"CP-9 \(a\)-2 \[([^\]]*)\]"),
("CP-9","cp_controls.backup.system_level.odp.frequency_days","max",r"CP-9 \(b\) \[([^\]]*)\]"),
("CP-9","cp_controls.backup.documentation.odp.frequency_days","max",r"CP-9 \(c\) \[([^\]]*)\]"),
("IR-2","ir_controls.training.odp.initial_training_days","max",r"IR-2 \(a\) \(1\) \[([^\]]*)\]"),
("IR-2","ir_controls.training.content_update.odp.frequency_days","max",r"IR-2 \(b\) \[([^\]]*)\]"),
("IR-8","ir_controls.plan.review.odp.frequency_days","max",r"IR-8 \(a\) \(9\)-2 \[([^\]]*)\]"),
("MP-6(2)","mp_controls.media_sanitization.equipment_testing.odp.frequency_days","max",r"MP-6 \(2\) \[([^\]]*)\]"),
("MP-6(2)","mp_controls.media_sanitization.procedure_testing.odp.frequency_days","max",r"MP-6 \(2\) \[([^\]]*)\]"),
("PL-4","pl_controls.rules_of_behavior.odp.frequency_days","max",r"PL-4 \(c\) \[([^\]]*)\]"),
("PS-6","ps_controls.access_agreements.odp.frequency_days","max",r"PS-6 \(b\) \[([^\]]*)\]"),
("RA-5","ra_controls.vulnerability_scanning.odp.frequency_days","max",r"RA-5 \(a\) \[([^\]]*)\]"),
("SC-10","sc_controls.network_disconnect.odp.max_inactivity_seconds","max",r"SC-10 \[([^\]]*)\]"),
]
for fam in ("AU","CM","IA","IR","MA","MP","PE"):
    sec = fam.lower() + "_controls"
    SPEC.append((f"{fam}-1",f"{sec}.policy.review.odp.frequency_days","max",rf"{fam}-1 \(c\) \(1\) \[([^\]]*)\]"))
    SPEC.append((f"{fam}-1",f"{sec}.procedures.review.odp.frequency_days","max",rf"{fam}-1 \(c\) \(2\) \[([^\]]*)\]"))
for fam,sec in [("AT","at_controls.policy_procedures"),("CA","ca_controls.policy_procedures"),("CP","cp_controls.policy_procedures")]:
    SPEC.append((f"{fam}-1",f"{sec}.policy_review.odp.frequency_days","max",rf"{fam}-1 \(c\) \(1\) \[([^\]]*)\]"))
    SPEC.append((f"{fam}-1",f"{sec}.procedures_review.odp.frequency_days","max",rf"{fam}-1 \(c\) \(2\) \[([^\]]*)\]"))
for fam,sec in [("PL","pl_controls"),("PS","ps_controls"),("RA","ra_controls"),("SA","sa_controls"),("SR","sr_controls")]:
    SPEC.append((f"{fam}-1",f"{sec}.policy.odp.frequency_days","max",rf"{fam}-1 \(c\) \(1\) \[([^\]]*)\]"))
    SPEC.append((f"{fam}-1",f"{sec}.procedures.odp.frequency_days","max",rf"{fam}-1 \(c\) \(2\) \[([^\]]*)\]"))


# Brackets that state more than one value for the one fact the 800-53 module reads: (unit, text) -> the bound that
# holds for every case the bracket names. The tighter value is a STATEMENT below.
PINNED = {
    ("days", "daily incremental; weekly full"): 1,  # a backup of some kind every day; the weekly full one is a statement
    ("days", "ten (10) days for privileged users, thirty (30) days for Incident Response roles"): 30,
    ("days", "monthly operating system/infrastructure; monthly web applications (including APIs) and databases"): 31,
    ("minutes", "no longer than ten (10) minutes for privileged sessions and no longer than fifteen (15) minutes for user sessions"): 15,
    ("ms", "one second granularity of time measurement"): 1000,
}

# (control, fact path under input, items the organization's list must hold, bracket, pinned text). A path whose fact is
# one word, not a list, must be that word. The items are the words the 800-53 module's fact uses.
LISTS = [
("AU-6(7)","au_controls.review_and_analysis.permitted_actions.odp.defined_for",["role","system process","user"],r"AU-6 \(7\) \[([^\]]*)\]","information system process; role; user"),
("CP-2(3)","cp_controls.contingency_plan.resumption.odp.function_scope",["all"],r"CP-2 \(3\)-1 \[([^\]]*)\]","all"),
("IA-2(6)","ia_controls.user_id_auth.separate_device.odp.access_types",["local","network","remote"],r"IA-2 \(6\)-1 \[([^\]]*)\]","local, network and remote"),
("IA-2(6)","ia_controls.user_id_auth.separate_device.odp.account_types",["non_privileged","privileged"],r"IA-2 \(6\)-2 \[([^\]]*)\]","privileged accounts; non-privileged accounts"),
("IA-2(8)","ia_controls.user_id_auth.replay_resistance.odp.account_types",["non_privileged","privileged"],r"IA-2 \(8\) \[([^\]]*)\]","privileged accounts; non-privileged accounts"),
]

_RA5D = "high-risk vulnerabilities mitigated within thirty (30) days from date of discovery; moderate-risk vulnerabilities mitigated within ninety (90) days from date of discovery; low risk vulnerabilities mitigated within one hundred and eighty (180) days from date of discovery"
# (control, fact under input.govramp_parameters, largest value or None for a yes/no attestation, unit, bracket, pinned text)
STATEMENTS = [
("AU-11","audit_record_retention_meets_government_requirements",None,"",r"AU-11 \[([^\]]*)\]","a time period in compliance with government requirements"),
("CA-6","authorization_updated_on_significant_change",None,"",r"CA-6 \(e\) \[([^\]]*)\]","when a significant change occurs"),
("CA-7","security_status_reported_to_sponsoring_body",None,"",r"CA-7 \(g\)-1 \[([^\]]*)\]","to include the sponsoring body"),
("CP-9","full_backup_frequency_days",7,"days",r"CP-9 \(a\)-2 \[([^\]]*)\]","daily incremental; weekly full"),
("IR-2","privileged_user_initial_training_days",10,"days",r"IR-2 \(a\) \(1\) \[([^\]]*)\]","ten (10) days for privileged users, thirty (30) days for Incident Response roles"),
("RA-5","high_risk_remediation_days",30,"days",r"RA-5 \(d\) \[([^\]]*)\]",_RA5D),
("RA-5","moderate_risk_remediation_days",90,"days",r"RA-5 \(d\) \[([^\]]*)\]",_RA5D),
("RA-5","low_risk_remediation_days",180,"days",r"RA-5 \(d\) \[([^\]]*)\]",_RA5D),
("SC-10","privileged_session_inactivity_seconds",600,"seconds",r"SC-10 \[([^\]]*)\]","no longer than ten (10) minutes for privileged sessions and no longer than fifteen (15) minutes for user sessions"),
]


WORD=r"(?:\w+(?:-\w+)? )?\((\d+)\) |(\d+) "
def value(text,u):
    """The number of `u` the bracket states, or None when it does not state exactly one such period."""
    if (u, text) in PINNED: return PINNED[(u, text)]
    t=text.lower().strip()
    def n(m): return int(m.group(1) or m.group(2))
    if u=='days':
        if re.search(r"annually",t) and not re.search(r"quarterly|monthly|years|days",t): return 365
        m=re.fullmatch(r"(?:at least )?every (?:three \(3\)|three|3) years(?: and when a significant change occurs)?",t)
        if m: return 1095
        if re.fullmatch(r"at least weekly",t): return 7
        if re.fullmatch(r"at least every six \(6\) months",t): return 184
        if re.fullmatch(r"at least monthly",t): return 31
        if re.fullmatch(r"at least quarterly(?: or when there is a change)?",t): return 92
        m=re.fullmatch(r"(?:at least every )?("+WORD+r")days(?: or whenever.*)?",t)
        if m: return int(re.search(r"\d+",m.group(1)).group(0))
        m=re.fullmatch(r"(?:for a minimum of |at least )?(?:one )?\(1\) year(?: or .*)?",t)
        if m: return 365
        m=re.fullmatch(r"(?:within )?(?:twenty-four \(24\)|24) hours(?: for user accounts)?",t)
        if m: return 1
    if u=='hours':
        if t=="at least weekly": return 168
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
    if leaf.endswith("_ms"):
        return "ms"
    if leaf.endswith("_seconds"):
        return "seconds"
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
    levels, sources, lists, statements, not_applied = {}, {}, {}, {}, {}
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

        def pinned(cid, rx, text):
            row, cell = rows[cid]
            m = re.search(rx, cell)
            got = re.sub(r"\s+", " ", m.group(1)).strip() if m else None
            if got != text:
                sys.exit(f"{lv} {cid}: the bracket reads {got!r}, this script pins {text!r}: read the workbook and update the entry")
            return f"{col}{row}"

        lists[lv] = [{"id": cid, "path": path.split("."), "items": items, "text": text, "cell": pinned(cid, rx, text)}
                     for cid, path, items, rx, text in LISTS if cid in rows]
        statements[lv] = [{"id": cid, "fact": fact, "kind": "attestation" if v is None else "max", **({} if v is None else {"value": v, "unit": u}),
                           "text": text, "cell": pinned(cid, rx, text)}
                          for cid, fact, v, u, rx, text in STATEMENTS if cid in rows]
        applied = {e["id"] for t in (entries, lists[lv], statements[lv]) for e in t}
        # the workbook writes AC-6(3) as "AC-6 (03)" once
        not_applied[lv] = sorted({re.sub(r"\(0+", "(", c) for c, (_, text) in rows.items() if text} - applied,
                                 key=lambda c: (c[:2], [int(n) for n in re.findall(r"\d+", c)]))
    return sources, levels, lists, statements, not_applied


def render(sources, levels, lists, statements, not_applied):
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
    for name, what, table in (
        ("lists", "Parameters that are a list: the organization's own list at `path` (or its one word) must hold every item.", lists),
        ("statements", "Parameters the 800-53 module reads no fact for: input.govramp_parameters.<fact>, a number no larger than value, or a yes/no attestation.", statements),
    ):
        L += ["", f"# {what}", name + " := {"]
        for lv in LEVELS:
            L.append(f'\t"{lv}": [')
            L += ["\t\t" + json.dumps(e, ensure_ascii=False) + "," for e in table[lv]]
            L.append("\t],")
        L.append("}")
    L += ["", "# Controls with text in the publisher's column that none of the tables above compares."]
    L.append("not_applied := " + json.dumps(not_applied, indent="\t"))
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
    stamp = r"(?m)^#   coverage:\n(?:#     .*\n)+"
    old = re.search(stamp, OUT.read_text()) if OUT.exists() else None
    if old:  # keep the committed coverage stamp; `make coverage` refreshes it
        text = re.sub(stamp, lambda _: old.group(0), text, count=1)
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT)}: " + ", ".join(f"{lv} {len(build(argv[1:])[1][lv])}" for lv in LEVELS))
    return 0


def json_free(text):
    """The file without layout (opa fmt re-wraps it) and without the coverage stamp (`make coverage` writes it)."""
    text = re.sub(r"(?m)^#   coverage:\n(?:#     .*\n)+", "", text)
    return re.sub(r",(?=[}\]])", "", re.sub(r"\s+", "", text))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
