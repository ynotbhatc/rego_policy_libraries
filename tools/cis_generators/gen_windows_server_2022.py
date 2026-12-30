#!/usr/bin/env python3
"""Generate the CIS Microsoft Windows Server 2022 Benchmark v5.1.0 module from the benchmark's own workbook.

    python3 tools/cis_generators/gen_windows_server_2022.py <CIS_Microsoft_Windows_Server_2022_Benchmark_v5.1.0.xlsx>

The workbook is CIS-licensed and is not committed. This script reads its "Combined Profiles" sheet with the
standard library (no openpyxl), derives one check per recommendation, and writes:

  benchmarks/cis/windows_server_2022_modular/
    <section>.rego                 one module per benchmark section; a `controls` table, one row per recommendation
    lib.rego                       the evaluator every section shares
    attestation_validation.rego    the two recommendations CIS marks Manual
    cis_windows_server_2022_complete.rego, cis_windows_2022_main.rego   aggregation and the report contract
    data/cis_windows_server_2022_v5_1_index.json    keyword-digest enumeration (no verbatim CIS prose)
    data/collector_manifest.json   every registry value, audit subcategory and secedit key the checks read
    tests/test_cis_windows_server_2022_generated.rego

Derivation. 283 recommendations state one registry value in their audit procedure; the comparison operator comes
from the title ("or more", "or fewer, but not 0", "between 5 and 14"), never from the literal alone, because the
audit text gives only the recommended value. Recommendations whose audit text names several values, a value that
must not exist, or a list, are derived from that text too. The rest have no registry location (account policy,
user rights, a few security options, audit subcategories) and take their logic from the hand-written tables
below. Every recommendation must end up with exactly one check: a recommendation with no logic, or logic for an
id the workbook does not contain, aborts the run.
"""
from __future__ import annotations

import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET
import zipfile

from neutralize import neutralize_title

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
OUT = ROOT / "benchmarks" / "cis" / "windows_server_2022_modular"
sys.path.insert(0, str(ROOT / "scripts"))
from check_cis_ids import keywords  # noqa: E402  the same tokeniser the guard uses

BENCHMARK = "CIS Microsoft Windows Server 2022 Benchmark"
VERSION = "5.1.0"
PKG = "cis_windows_server_2022"

SECTIONS = {  # section number -> (package, file stem)
    "1": "account_policies",
    "2": "local_policies",
    "5": "system_services",
    "9": "firewall",
    "17": "advanced_audit",
    "18": "admin_templates_computer",
    "19": "admin_templates_user",
}

PROFILE_CODES = {
    "Level 1 - Domain Controller": "L1_DC",
    "Level 1 - Member Server": "L1_MS",
    "Level 2 - Domain Controller": "L2_DC",
    "Level 2 - Member Server": "L2_MS",
    "Next Generation Windows Security - Domain Controller": "NG_DC",
    "Next Generation Windows Security - Member Server": "NG_MS",
}

# ---------------------------------------------------------------------------------------------------------------
# Hand-written logic: recommendations whose audit procedure names no registry value.
# ---------------------------------------------------------------------------------------------------------------

# Section 1 and the secedit-backed security options: `secedit /export /areas SECURITYPOLICY`, [System Access].
# Comparison names as constants: a setting name followed by a short quoted string reads to secret scanners as
# a hard-coded password (GitGuardian flagged "MinimumPasswordAge", "ge").
EQ, NE, GE, LE_NOT0, GE_OR_FOREVER = "eq", "ne", "ge", "le_not0", "ge_or_forever"

SECEDIT = {
    "1.1.1": ("PasswordHistorySize", GE, 24),
    "1.1.2": ("MaximumPasswordAge", LE_NOT0, 365),     # -1 (never expires) fails, as 0 does
    "1.1.3": ("MinimumPasswordAge", GE, 1),
    "1.1.4": ("MinimumPasswordLength", GE, 14),
    "1.1.5": ("PasswordComplexity", EQ, 1),
    "1.1.7": ("ClearTextPassword", EQ, 0),
    "1.2.1": ("LockoutDuration", GE_OR_FOREVER, 15),   # 0 or -1 = locked until an administrator unlocks: stricter
    "1.2.2": ("LockoutBadCount", LE_NOT0, 5),
    "1.2.4": ("ResetLockoutCount", GE, 15),
    "2.3.1.1": ("EnableGuestAccount", EQ, 0),
    "2.3.1.3": ("NewAdministratorName", NE, "Administrator"),
    "2.3.1.4": ("NewGuestName", NE, "Guest"),
    "2.3.10.1": ("LSAAnonymousNameLookup", EQ, 0),
}

# CIS marks these Manual. They are reported as requiring attestation, never evaluated.
MANUAL = {
    "1.2.3": "Administrator account lockout allowed",
    "2.3.11.6": "users forced off when logon hours expire",
}

# Section 2.2: user rights, `secedit /export /areas USER_RIGHTS`, [Privilege Rights]. Microsoft's constants.
PRIVILEGES = {
    "Access Credential Manager as a trusted caller": "SeTrustedCredManAccessPrivilege",
    "Access this computer from the network": "SeNetworkLogonRight",
    "Act as part of the operating system": "SeTcbPrivilege",
    "Add workstations to domain": "SeMachineAccountPrivilege",
    "Adjust memory quotas for a process": "SeIncreaseQuotaPrivilege",
    "Allow log on locally": "SeInteractiveLogonRight",
    "Allow log on through Remote Desktop Services": "SeRemoteInteractiveLogonRight",
    "Back up files and directories": "SeBackupPrivilege",
    "Change the system time": "SeSystemtimePrivilege",
    "Create a pagefile": "SeCreatePagefilePrivilege",
    "Create a token object": "SeCreateTokenPrivilege",
    "Create global objects": "SeCreateGlobalPrivilege",
    "Create permanent shared objects": "SeCreatePermanentPrivilege",
    "Create symbolic links": "SeCreateSymbolicLinkPrivilege",
    "Debug programs": "SeDebugPrivilege",
    "Deny access to this computer from the network": "SeDenyNetworkLogonRight",
    "Deny log on as a batch job": "SeDenyBatchLogonRight",
    "Deny log on as a service": "SeDenyServiceLogonRight",
    "Deny log on locally": "SeDenyInteractiveLogonRight",
    "Deny log on through Remote Desktop Services": "SeDenyRemoteInteractiveLogonRight",
    "Enable computer and user accounts to be trusted for delegation": "SeEnableDelegationPrivilege",
    "Force shutdown from a remote system": "SeRemoteShutdownPrivilege",
    "Generate security audits": "SeAuditPrivilege",
    "Impersonate a client after authentication": "SeImpersonatePrivilege",
    "Increase scheduling priority": "SeIncreaseBasePriorityPrivilege",
    "Load and unload device drivers": "SeLoadDriverPrivilege",
    "Lock pages in memory": "SeLockMemoryPrivilege",
    "Log on as a batch job": "SeBatchLogonRight",
    "Manage auditing and security log": "SeSecurityPrivilege",
    "Modify an object label": "SeRelabelPrivilege",
    "Modify firmware environment values": "SeSystemEnvironmentPrivilege",
    "Perform volume maintenance tasks": "SeManageVolumePrivilege",
    "Profile single process": "SeProfileSingleProcessPrivilege",
    "Profile system performance": "SeSystemProfilePrivilege",
    "Replace a process level token": "SeAssignPrimaryTokenPrivilege",
    "Restore files and directories": "SeRestorePrivilege",
    "Shut down the system": "SeShutdownPrivilege",
    "Synchronize directory service data": "SeSyncAgentPrivilege",
    "Take ownership of files or other objects": "SeTakeOwnershipPrivilege",
}

# Principals named in section 2.2 titles -> SIDs as secedit exports them (leading '*' stripped by the collector).
# NT SERVICE\WdiServiceHost is a service SID: S-1-5-80- followed by the SHA-1 of the upper-cased service name.
SIDS = {
    "Administrators": "S-1-5-32-544",
    "Authenticated Users": "S-1-5-11",
    "ENTERPRISE DOMAIN CONTROLLERS": "S-1-5-9",
    "Guests": "S-1-5-32-546",
    "LOCAL SERVICE": "S-1-5-19",
    "Local account": "S-1-5-113",
    "Local account and member of Administrators group": "S-1-5-114",
    "NETWORK SERVICE": "S-1-5-20",
    "NT SERVICE\\WdiServiceHost": "S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420",
    "NT VIRTUAL MACHINE\\Virtual Machines": "S-1-5-83-0",
    "Remote Desktop Users": "S-1-5-32-555",
    "SERVICE": "S-1-5-6",
    "Window Manager\\Window Manager Group": "S-1-5-90-0",
}

# Registry-backed recommendations the generic derivation cannot read unaided. Each names the value(s) it checks;
# the generator confirms every named value appears in that recommendation's audit text.
REGISTRY_OVERRIDES = {
    # "or less, but not 0" written without backticks around the type
    "2.3.6.5": ("reg", "le_not0", 30),
    "2.3.7.3": ("reg", "le_not0", 900),
    "2.3.7.6": ("reg", "le", 4),               # CachedLogonsCount is REG_SZ holding a number
    "2.3.7.7": ("reg", "range", [5, 14]),
    "18.10.57.3.10.1": ("reg", "le_not0", 900000),
    # "or fewer" bounds that 0 does not meet: 0 is the default for 18.5.11 and means no warning event is generated
    # (the workbook's default value says so); 18.9.26.6 accepts 1-365 days (the Microsoft LAPS policy reference
    # the workbook cites), so 0 is not a configured age
    "18.5.11": ("reg", "le_not0", 90),
    "18.9.26.6": ("reg", "le_not0", 30),
    # the value must not exist (or, for the MULTI_SZ, be empty)
    "2.3.5.2": ("reg_absent", None, None),
    "2.3.10.12": ("reg_absent", None, None),
    "18.9.19.5": ("reg_absent", None, None),
    # the audit procedure gives no value; the title says 'Enabled', which this policy writes as 1
    "19.7.8.5": ("ureg", "eq", 1),
}

TITLE_STATES = {"Enabled": 1, "Disabled": 0}

# Hand-written rows whose ids must still carry these title words, so the logic cannot attach to a renumbered
# recommendation (main() aborts otherwise).
TITLE_WORDS = {
    "18.5.11": "(WarningLevel)",
    "18.9.26.6": "Password Age (Days)",
}

# Deny rights the workbook states with "is set to" (an exact list) rather than "to include". Denying fewer
# principals is the weaker state, so derive_rights evaluates them as "to include": every named principal must be
# denied and denying more is allowed ("only" would pass a host that denies no one). Each generator sets the ids
# its workbook has; a run aborts if a deny right outside this set is stated that way, and the generator aborts
# afterwards (check_deny_rights) unless exactly these ids were affected.
DENY_IS_SET_TO: set = {"2.2.26"}
DENY_SEEN: set = set()

# Registry rows with an "or fewer, but not 0" bound that test_regressions.rego pins at 0, 1, the bound and above it.
ZERO_BOUND_IDS = {"18.5.11", "18.9.26.6"}


# ---------------------------------------------------------------------------------------------------------------
# Workbook
# ---------------------------------------------------------------------------------------------------------------

def read_sheet(path: pathlib.Path, wanted: str):
    ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
          "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships"}
    z = zipfile.ZipFile(path)
    strings = []
    if "xl/sharedStrings.xml" in z.namelist():
        for si in ET.fromstring(z.read("xl/sharedStrings.xml")).findall("m:si", ns):
            strings.append("".join(t.text or "" for t in si.iter("{%s}t" % ns["m"])))
    rels = {r.get("Id"): r.get("Target") for r in ET.fromstring(z.read("xl/_rels/workbook.xml.rels"))}
    for s in ET.fromstring(z.read("xl/workbook.xml")).find("m:sheets", ns):
        if s.get("name") != wanted:
            continue
        target = rels[s.get("{%s}id" % ns["r"])].lstrip("/")
        target = target if target.startswith("xl/") else "xl/" + target
        rows = []
        for row in ET.fromstring(z.read(target)).iter("{%s}row" % ns["m"]):
            cells = {}
            for c in row.findall("m:c", ns):
                col = 0
                for ch in re.match(r"[A-Z]+", c.get("r")).group():
                    col = col * 26 + ord(ch) - 64
                v, t = c.find("m:v", ns), c.get("t")
                if t == "inlineStr":
                    cells[col - 1] = "".join(x.text or "" for x in c.iter("{%s}t" % ns["m"]))
                elif v is not None:
                    cells[col - 1] = strings[int(v.text)] if t == "s" else v.text
            if cells:
                rows.append([cells.get(i) for i in range(max(cells) + 1)])
        return rows
    sys.exit(f"sheet {wanted!r} not found in {path}")


def load(path):
    rows = read_sheet(path, "Combined Profiles")
    ix = {h: i for i, h in enumerate(rows[0])}
    recs, section_names = {}, {}
    for r in rows[1:]:
        cell = lambda name: (r[ix[name]] if ix[name] < len(r) else None) or ""  # noqa: E731
        sec, rid = cell("Section #"), cell("Recommendation #")
        if sec and not rid and "." not in sec:
            section_names[sec] = cell("Title")
        if not rid:
            continue
        if rid in recs:
            sys.exit(f"{rid} appears twice in Combined Profiles")
        profiles = sorted(PROFILE_CODES[p.strip()] for p in cell("Profile").split(" + "))
        recs[rid] = {"id": rid, "title": " ".join(cell("Title").split()), "status": cell("Assessment Status"),
                     "profiles": profiles, "audit": cell("Audit Procedure"), "section": rid.split(".")[0]}
    return recs, section_names


# ---------------------------------------------------------------------------------------------------------------
# Derivation
# ---------------------------------------------------------------------------------------------------------------

HIVES = {"HKEY_LOCAL_MACHINE": "HKLM", "HKLM": "HKLM"}
USER_PREFIX = re.compile(r"^(HKU|HKEY_USERS)\\\[USER SID\]\\", re.I)


def registry_locations(audit):
    """Every hive\\path:value line inside the audit procedure's code fences, as (scope, path, name)."""
    out = []
    for block in re.findall(r"```(.*?)```", audit, re.S):
        for line in block.splitlines():
            line = line.strip()
            if not line.upper().startswith("HK"):
                continue
            path, _, name = line.rpartition(":")
            if not path or not name:
                continue
            if USER_PREFIX.match(path):
                out.append(("user", USER_PREFIX.sub("", path), name))
                continue
            hive, _, rest = path.partition("\\")
            if hive.upper() not in HIVES:
                sys.exit(f"unrecognised hive in {line!r}")
            out.append(("machine", HIVES[hive.upper()] + "\\" + rest, name))
    return out


def stated_values(audit):
    """The values the audit text states: [(type, value)] and per-name pairs {name: value}."""
    # "value of `1`", "value of `1` or `2`", "value of `1`, `2`, or `3`": every listed value is accepted
    single = []
    for rtype, listed in re.findall(
            r"`(REG_[A-Z_]+)`(?: or `REG_[A-Z_]+`)? value (?:of|that is) ((?:`[^`]*`(?:\s*,\s*or\s*|\s*,\s*|\s*or\s*)?)+)",
            audit):
        vals = re.findall(r"`([^`]*)`", listed)
        single.append((rtype, vals[0] if len(vals) == 1 else vals))
    named = dict((n, v) for v, n in re.findall(r"`([^`]+)` \((\w+)\)", audit))
    return single, named


def stated_types(audit):
    """Every registry type the audit text states for a value ("`REG_DWORD` value of", "`REG_SZ` or `REG_DWORD`
    value of", "`REG_DWORD` value between"; some rows write the type without backticks)."""
    out = set()
    for a, b in re.findall(r"`?(REG_[A-Z_]+)`?(?: or `?(REG_[A-Z_]+)`?)? value (?:of|that is|between) ", audit):
        out.update(t for t in (a, b) if t)
    return out


def named_types(audit):
    """{value name: stated types} for an audit text that states a value per name
    ("`REG_DWORD` value of `1` (EnableSmartScreen) and `REG_SZ` value of `Block` (ShellSmartScreenLevel)")."""
    out = {}
    for a, b, name in re.findall(r"`?(REG_[A-Z_]+)`?(?: or `?(REG_[A-Z_]+)`?)? value of `[^`]+` \((\w+)\)", audit):
        out.setdefault(name, set()).update(t for t in (a, b) if t)
    return out


NUMERIC_OPS = {"ge", "ge_or_forever", "le", "le_not0", "range", "in"}


def _numeric(op, value):
    return op in NUMERIC_OPS or (op in ("eq", "eq_or_absent") and isinstance(value, int) and not isinstance(value, bool))


def vtype(types):
    """How a number the row compares arrives from the collector, by the registry type the audit procedure states.
    None: REG_DWORD / REG_QWORD, a JSON number (the row carries no "vtype"; a string there is not evidence).
    "sz": REG_SZ / REG_EXPAND_SZ, a string holding the number (a JSON number there is not what the registry holds).
    "any": the audit states both kinds or none, so either representation is accepted."""
    types = set(types)
    if types and types <= {"REG_DWORD", "REG_QWORD"}:
        return None
    if types and types <= {"REG_SZ", "REG_EXPAND_SZ"}:
        return "sz"
    return "any"


# Registry types for values whose audit text in some workbooks states none. Without a type the row was "any"
# and read a number or its digits in a string alike. Sources (2026-11-24):
#   CachedLogonsCount: REG_SZ. Microsoft, "Cached domain logon information" (KB 172931: data type REG_SZ, values
#     0 - 50); the Windows 10 and 11 workbooks state REG_SZ for the same value.
#   DisableSpotlightCollectionOnDesktop: REG_DWORD. The Windows 10 and 11 workbooks state REG_DWORD for the same
#     value; Microsoft's Policy CSP (Experience/AllowSpotlightCollection) maps it as an integer ADMX policy.
#   AllowBuildPreview: REG_DWORD. Microsoft, "Manage connections from Windows operating system components to
#     Microsoft services" (create a REG_DWORD named AllowBuildPreview).
# A type the audit text does state always wins; this table only fills a gap.
DOCUMENTED_TYPES = {
    "CachedLogonsCount": {"REG_SZ"},
    "DisableSpotlightCollectionOnDesktop": {"REG_DWORD"},
    "AllowBuildPreview": {"REG_DWORD"},
}


def typed(check, types):
    """Stamp a reg / ureg row with its "vtype" when it compares a number that is not a REG_DWORD."""
    vt = vtype(types or DOCUMENTED_TYPES.get(check.get("name"), ()))
    if vt and _numeric(check["op"], check["value"]):
        check["vtype"] = vt
    return check


def literal(rtype, raw):
    if rtype == "REG_DWORD":
        return int(raw)
    if rtype == "REG_MULTI_SZ":
        return [p for p in raw.split(",") if p]
    return raw


def op_from_title(title, value):
    m = re.search(r"between (\d+) and (\d+)", title)
    if m:
        return "range", [int(m.group(1)), int(m.group(2))]
    t = title.lower()
    if re.search(r"or (more|greater)", t):
        return "ge", value
    if re.search(r"or (fewer|less)", t):
        return ("le_not0" if "but not" in t else "le"), value
    if re.search(r"or '?not installed'?\s*$", t):
        # a service row ("... 'Disabled' or 'Not Installed'"): an uninstalled service has no Start value to read
        return "eq_or_absent", value
    return "eq", value


def derive_registry(rec):
    locs = registry_locations(rec["audit"])
    if not locs:
        return None
    single, named = stated_values(rec["audit"])
    types = stated_types(rec["audit"])
    scope = {s for s, _, _ in locs}
    if len(scope) != 1:
        sys.exit(f"{rec['id']}: mixes machine and per-user locations")
    user = scope == {"user"}
    title = rec["title"]

    if rec["id"] in REGISTRY_OVERRIDES:
        kind, op, value = REGISTRY_OVERRIDES[rec["id"]]
        if len(locs) != 1:
            sys.exit(f"{rec['id']}: override expects one location, found {len(locs)}")
        _, path, name = locs[0]
        if kind == "reg_absent":
            return {"kind": "reg_absent", "path": path, "name": name}
        return typed({"kind": "ureg" if user else "reg", "path": path, "name": name, "op": op, "value": value},
                     types)

    # one location, one stated value
    if len(locs) == 1 and len(single) == 1 and isinstance(single[0][1], list):
        rtype, raws = single[0]
        _, path, name = locs[0]
        if not all(re.fullmatch(r"\d+", r) for r in raws):
            sys.exit(f"{rec['id']}: non-numeric alternatives {raws}")
        return typed({"kind": "ureg" if user else "reg", "path": path, "name": name, "op": "in",
                      "value": [int(r) for r in raws]}, types)

    if len(locs) == 1 and len(single) == 1:
        rtype, raw = single[0]
        _, path, name = locs[0]
        if rtype in ("REG_SZ", "REG_EXPAND_SZ") and (raw == "text" or "<" in raw):
            return {"kind": "reg", "path": path, "name": name, "op": "nonempty", "value": ""}
        if rtype == "REG_MULTI_SZ":
            if raw == "blank":
                return {"kind": "reg_absent", "path": path, "name": name}
            return {"kind": "reg", "path": path, "name": name, "op": "set", "value": literal(rtype, raw)}
        op, value = op_from_title(title, literal(rtype, raw))
        if rtype == "REG_SZ" and op == "eq" and re.fullmatch(r"\d+", raw):
            value = int(raw)  # "0"/"1" held as REG_SZ: compared numerically; the row's vtype says it arrives as a string
        return typed({"kind": "ureg" if user else "reg", "path": path, "name": name, "op": op, "value": value},
                     types)

    # several locations: one shared value, or a value per name
    if len(locs) > 1 and not user:
        items = []
        vt = vtype(types)  # a fifth element on an item whose number is not a REG_DWORD (see vtype)
        if named:
            per_name = named_types(rec["audit"])
            for _, path, name in locs:
                if name not in named:
                    sys.exit(f"{rec['id']}: no stated value for {name}")
                raw = named[name]
                value = int(raw) if re.fullmatch(r"\d+", raw) else raw
                vt = vtype(per_name.get(name) or types)
                items.append([path, name, "eq", value] + ([vt] if vt and isinstance(value, int) else []))
        elif len(single) >= 1 and all(isinstance(v, str) for _, v in single) and len({v for _, v in single}) == 1:
            rtype, raw = single[0]
            if rtype == "REG_SZ" and "=" in raw:  # hardened UNC paths: a flag list, compared flag by flag
                flags = [p.strip() for p in raw.split(",")]
                items = [[path, name, "has_all", flags] for _, path, name in locs]
            else:
                items = [[path, name, "eq", int(raw)] + ([vt] if vt else []) for _, path, name in locs]
        else:
            return None
        return {"kind": "reg_all", "items": items}
    return None


def derive_audit(rec):
    guids = re.findall(r"\{[0-9a-fA-F-]{36}\}", rec["audit"])
    m = re.search(r"(?:is set to|to include) '(Success and Failure|Success|Failure)'", rec["title"])
    if len(set(g.lower() for g in guids)) != 1 or not m:
        sys.exit(f"{rec['id']}: cannot derive the audit subcategory or setting")
    # auditpol /backup reports a bitmask: 1 success, 2 failure, 3 both. The benchmark's setting is a minimum:
    # auditing more than it asks is never weaker, so the required bits must all be set.
    bits = {"Success": 1, "Failure": 2, "Success and Failure": 3}[m.group(1)]
    return {"kind": "auditpol", "guid": guids[0].lower(), "bits": bits}


def derive_rights(rec):
    m = re.match(r"Ensure '([^']+)'\s+(is set to|to include) '([^']+)'", rec["title"])
    if not m:
        sys.exit(f"{rec['id']}: cannot parse the user-rights title {rec['title']!r}")
    right, verb, who = m.groups()
    if right not in PRIVILEGES:
        sys.exit(f"{rec['id']}: no privilege constant for {right!r}")
    if who == "No One":
        return {"kind": "rights", "privilege": PRIVILEGES[right], "mode": "none", "sids": []}
    names = [n.strip() for n in who.split(",")]
    missing = [n for n in names if n not in SIDS]
    if missing:
        sys.exit(f"{rec['id']}: no SID for {missing}")
    # "is set to" lists the only principals allowed to hold the right; "to include" lists principals that must.
    mode = "only" if verb == "is set to" else "include"
    if PRIVILEGES[right].startswith("SeDeny") and mode == "only":
        if rec["id"] not in DENY_IS_SET_TO:
            sys.exit(f"{rec['id']}: a deny right stated with 'is set to' that DENY_IS_SET_TO does not list")
        mode = "include"
        DENY_SEEN.add(rec["id"])
    return {"kind": "rights", "privilege": PRIVILEGES[right], "mode": mode, "sids": [SIDS[n] for n in names]}


def check_deny_rights():
    """After every row is derived: the deny rights stated with "is set to" are exactly the table's."""
    if DENY_SEEN != DENY_IS_SET_TO:
        sys.exit(f"deny rights stated with 'is set to': table {sorted(DENY_IS_SET_TO)}, workbook {sorted(DENY_SEEN)}")


def derive(rec):
    rid = rec["id"]
    if rid in MANUAL:
        return {"kind": "manual"}
    if rid in SECEDIT:
        key, op, value = SECEDIT[rid]
        return {"kind": "secedit", "key": key, "op": op, "value": value}
    if rec["section"] == "17":
        return derive_audit(rec)
    if rid.startswith("2.2."):
        return derive_rights(rec)
    check = derive_registry(rec)
    if check is None:
        sys.exit(f"{rid}: no logic derived and no hand-written rule ({rec['title']})")
    return check


# ---------------------------------------------------------------------------------------------------------------
# Rego emission
# ---------------------------------------------------------------------------------------------------------------

def rego(value):
    """JSON is valid Rego for every term this module emits."""
    return json.dumps(value)


def selector_block():
    """The mistyped-selector rules every Windows evaluator carries (windows_lib_selector.rego.tmpl, less its header)."""
    text = (pathlib.Path(__file__).parent / "windows_lib_selector.rego.tmpl").read_text()
    return text[text.index("# A selector"):]


HEADER = """# Generated by tools/cis_generators/gen_windows_server_2022.py from the CIS workbook -- do not edit.
# {benchmark} v{version}
"""

METADATA = """# METADATA
# title: "{title}"
# custom:
#   class: security
#   framework: cis_windows_server_2022_modular
#   source: cis
#   domains: [windows]
"""


def section_module(sec, name, recs, checks):
    rows = []
    for rid in sorted(recs, key=lambda i: [int(p) for p in i.split(".")]):
        rec, check = recs[rid], checks[rid]
        if check["kind"] == "manual":
            continue
        row = {"msg": f"CIS {rid}: {neutralize_title(rec['title'])}", "profiles": rec["profiles"], **check}
        body = ", ".join(f"{rego(k)}: {rego(v)}" for k, v in row.items())
        rows.append(f"\t{rego(rid)}: {{{body}}},")
    title = f"{BENCHMARK} v{VERSION} - Section {sec}: {name}"
    return (HEADER.format(benchmark=BENCHMARK, version=VERSION)
            + METADATA.format(title=title)
            + f"package {PKG}.{SECTIONS[sec]}\n\nimport data.{PKG}.lib\nimport rego.v1\n\n"
            + "SECTION := {\n"
            + f'\t"section": "{sec}",\n\t"name": {rego(name)},\n'
            + f'\t"section_total_controls": {len(recs)},\n'
            + "}\n\n"
            + "# One row per recommendation; lib.rego evaluates each row by its `kind`.\n"
            + "controls := {\n" + "\n".join(rows) + "\n}\n\n"
            + f"compliance_report := lib.section_reports.{SECTIONS[sec]}\n")


def attestation_module(recs):
    req = {rid: MANUAL[rid] for rid in sorted(MANUAL)}
    profiles = {rid: recs[rid]["profiles"] for rid in sorted(MANUAL)}
    return (HEADER.format(benchmark=BENCHMARK, version=VERSION)
            + METADATA.format(title=f"{BENCHMARK} v{VERSION} - recommendations CIS marks Manual")
            + f"package {PKG}.attestation\n\nimport data.{PKG}.lib\nimport rego.v1\n\n"
            + "# CIS marks these two recommendations Manual. They are never evaluated from facts: each needs an\n"
            + "# operator attestation (control_id, attested_by, attested_on, evidence_ref) in input.attestations,\n"
            + "# and without one it is reported as a violation, never as a pass.\n"
            + "REQUIRES_ATTESTATION := " + json.dumps(req, indent="\t").replace("\n}", ",\n}") + "\n\n"
            + "UNRESOLVED := {}\n\nNOT_IMPLEMENTED := {}\n\n"
            + "PROFILES := " + json.dumps(profiles, indent="\t").replace("\n}", ",\n}") + "\n\n"
            + ATTESTATION_BODY)


ATTESTATION_BODY = r"""default attestations := []

attestations := a if {
	a := input.attestations
	is_array(a)
}

# each field must be a non-empty string: a null or false field is present but is not evidence
_given(v) if {
	is_string(v)
	trim_space(v) != ""
}

attested_ids := {a.control_id |
	some a in attestations
	_given(a.attested_by)
	_given(a.attested_on)
	_given(a.evidence_ref)
}

incomplete_ids := {a.control_id |
	some a in attestations
	a.control_id in object.keys(REQUIRES_ATTESTATION)
	not a.control_id in attested_ids
}

# In the selected profile. With the server role unknown, a recommendation for either role is in scope.
in_scope_ids := lib.attestation_in_scope_ids

violation contains msg if {
	some cid in in_scope_ids
	not cid in attested_ids
	not cid in incomplete_ids
	msg := sprintf("CIS %s: %s -- CIS marks this recommendation Manual, so it requires operator attestation and none has been recorded (this is not a pass)", [cid, REQUIRES_ATTESTATION[cid]])
}

violation contains msg if {
	some cid in incomplete_ids
	cid in in_scope_ids
	msg := sprintf("CIS %s: %s -- an attestation was supplied but is missing attested_by, attested_on or evidence_ref, so it is not admissible evidence (this is not a pass)", [cid, REQUIRES_ATTESTATION[cid]])
}

passed_ids := {cid | some cid in in_scope_ids; cid in attested_ids}

default compliant := false

compliant if count(violation) == 0

compliance_report := {
	"benchmark": "CIS Microsoft Windows Server 2022 Benchmark",
	"benchmark_version": "5.1.0",
	"section": "attestation",
	"name": "Recommendations CIS marks Manual",
	"requires_attestation": REQUIRES_ATTESTATION,
	"requires_attestation_count": count(REQUIRES_ATTESTATION),
	"in_scope_control_ids": in_scope_ids,
	"attested_control_ids": attested_ids,
	"passed_control_ids": passed_ids,
	"evidence_source": "attested",
	"violations": violation,
	"violation_count": count(violation),
	"compliant": compliant,
}
"""


def complete_module(section_names):
    if len(TOTAL) != 408:
        sys.exit(f"the main report literal states standard_total 408; the workbook has {len(TOTAL)}")
    imports = "\n".join(f"import data.{PKG}.{SECTIONS[s]}" for s in SECTIONS)
    reports = "\n".join(f"\t{SECTIONS[s]}.compliance_report," for s in SECTIONS)
    tables = "\n".join(f"\t{SECTIONS[s]}.controls," for s in SECTIONS)
    return (HEADER.format(benchmark=BENCHMARK, version=VERSION)
            + METADATA.format(title=f"{BENCHMARK} v{VERSION} - every section, aggregated")
            + f"package {PKG}\n\nimport data.{PKG}.attestation\n{imports}\nimport rego.v1\n\n"
            + f"BENCHMARK_TOTAL_CONTROLS := {len(TOTAL)}\n\n"
            + f"section_reports := [\n{reports}\n]\n\n"
            + f"_tables := [\n{tables}\n]\n\n"
            + COMPLETE_BODY)


COMPLETE_BODY = r"""# Static: every recommendation with a check row, whatever the facts or profile. check_cis_coverage.py reads
# this (with empty input) to prove the rows and the attestation ledger partition the benchmark.
evaluated_control_ids := sort([cid | some t in _tables; some cid; _ = t[cid]])

results := object.union_n([r.results | some r in section_reports])

applicable_ids := {cid | some cid; s := results[cid]; s != "not_applicable"} | attestation.in_scope_ids

passed_ids := {cid | some cid; s := results[cid]; s == "pass"} | attestation.passed_ids

failed_ids := {cid | some cid; s := results[cid]; s == "fail"}

not_assessed_ids := {cid | some cid; s := results[cid]; s == "not_assessed"}

# Unattested Manual recommendations count against the host: unverified is not passed.
unattested_ids := attestation.in_scope_ids - attestation.passed_ids

all_violations := array.concat(
	[v | some r in section_reports; some v in r.violations],
	[v | some v in attestation.violation],
)

# Sections that could assess nothing in scope, and the inputs each one lacked.
not_assessed_sections := [r.name |
	some r in section_reports
	count(r.in_scope) > 0
	count(r.assessed) == 0
]

missing_inputs := {r.name: r.missing_inputs |
	some r in section_reports
	count(r.missing_inputs) > 0
}

section_compliance := {r.name: {
	"in_scope": count(r.in_scope),
	"passed": count(r.passed),
	"failed": count(r.failed),
	"not_assessed": count(r.not_assessed),
} | some r in section_reports}

# ---------------------------------------------------------------------------------------------------------------
# control_results: one object per recommendation of the benchmark (section rows and the Manual ledger) in natural
# id order, with its status, basis, scope, profile tags, the input paths its decision reads and the findings that
# cite it. CONTROL_INDEX (the
# static part: id, basis, profile, evidence) is written by the generator below this body; only the status is
# computed here, from the per-row statuses above (no row is evaluated twice) and the attestation ledger, so it
# cannot disagree with total_controls, failed_controls or the violations. Status mapping: pass -> pass,
# fail -> fail, not_assessed (its facts were not collected, or the profile cannot place a role-specific row)
# -> evidence_missing, not_applicable -> not_applicable. A Manual recommendation is pass when attested,
# not_attested when in scope and unattested (or its attestation is incomplete), not_applicable outside the
# profile. No benchmark text is carried.
# ---------------------------------------------------------------------------------------------------------------

CONTROL_STATUSES := ["pass", "fail", "evidence_missing", "not_attested", "not_applicable"]

_row_status := {"pass": "pass", "fail": "fail", "not_assessed": "evidence_missing", "not_applicable": "not_applicable"}

_attested_status(cid) := "pass" if cid in attestation.passed_ids

_attested_status(cid) := "not_attested" if {
	cid in attestation.in_scope_ids
	not cid in attestation.passed_ids
}

_attested_status(cid) := "not_applicable" if not cid in attestation.in_scope_ids

_status(e) := s if {
	e.basis == "evidence"
	row := results[e.id]
	s := _row_status[row]
}

_status(e) := s if {
	e.basis == "attestation"
	s := _attested_status(e.id)
}

# findings: the violation messages whose "CIS <id>: " prefix cites the recommendation (the observed value is in
# the "-- found:" part), grouped once per message; object.get reads the grouped rule whole (a keyed lookup would
# re-evaluate it per id). Empty for a pass and for a recommendation outside the profile.
_findings_by_id[cid] contains v if {
	some v in all_violations
	ms := regex.find_all_string_submatch_n(`^CIS ([0-9]+(?:\.[0-9]+)*): `, v, 1)
	count(ms) == 1
	cid := ms[0][1]
}

_row_findings(s, _) := [] if s == "not_applicable"

_row_findings(s, id) := sort(object.get(_findings_by_id, id, set())) if s != "not_applicable"

control_results := [r |
	some e in CONTROL_INDEX
	s := _status(e)
	r := object.union(e, {"status": s, "in_scope": s != "not_applicable", "findings": _row_findings(s, e.id)})
]

_statuses := [r.status | some r in control_results]

control_result_counts := {s: n |
	some s in CONTROL_STATUSES
	n := count([x | some x in _statuses; x == s])
}
"""


def evidence_paths(c):
    """The input paths a check row reads, in the module's dotted notation (a registry path is kept whole)."""
    k = c["kind"]
    if k in ("reg", "reg_absent"):
        return [f"registry.{c['path']}.{c['name']}"]
    if k == "reg_all":
        return sorted({f"registry.{i[0]}.{i[1]}" for i in c["items"]})
    if k == "reg_key_values":
        return [f"registry.{c['path']}"]
    if k == "ureg":
        return [f"registry_users.<user SID>.{c['path']}.{c['name']}"]
    if k == "secedit":
        return [f"secedit.system_access.{c['key']}"]
    if k == "rights":
        return [f"secedit.privilege_rights.{c['privilege']}"]
    if k == "auditpol":
        return [f"audit_policy.{c['guid']}"]
    if k == "manual":
        return ["attestations"]
    sys.exit(f"control_index: no evidence path known for check kind {k!r}")


def control_index(recs, checks):
    """CONTROL_INDEX, appended to the aggregation module: the static half of control_results (no benchmark text)."""
    rows = []
    for rid in sorted(recs, key=lambda i: [int(p) for p in i.split(".")]):
        c = checks[rid]
        rows.append({"id": rid, "basis": "attestation" if c["kind"] == "manual" else "evidence",
                     "profile": recs[rid]["profiles"], "evidence": evidence_paths(c)})
    body = ",\n".join("\t" + json.dumps(r, sort_keys=True) for r in rows)
    return ("\n# The static half of control_results, one entry per recommendation in natural id order (written by the\n"
            f"# generator from its recommendation table and check rows).\nCONTROL_INDEX := [\n{body},\n]\n")


def main_module():
    return (HEADER.format(benchmark=BENCHMARK, version=VERSION)
            + METADATA.format(title=f"{BENCHMARK} v{VERSION} - compliance_report entrypoint")
            + f"package {PKG}.main\n\nimport data.{PKG} as bench\nimport data.{PKG}.attestation\nimport data.{PKG}.lib\nimport rego.v1\n\n"
            + MAIN_BODY)


MAIN_BODY = r"""# OPA query path: /v1/data/cis_windows_server_2022/main/compliance_report
#
# total_controls is the number of recommendations in scope for the host's profile (input.cis_profile: role,
# level, next_generation), out of the benchmark's 408. Every one in scope is counted: a recommendation that
# could not be assessed (its facts were not collected, the role was not supplied, or a Manual one was not
# attested) is failed, never omitted -- an omitted control reads exactly like a passing one.

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_msg := "FAIL-CLOSED: no facts supplied for cis_windows_server_2022 — the assessment could not be evaluated. This is NOT a passing result; check that fact collection ran and produced input."

_not_assessed_msgs := [sprintf("NOT ASSESSED: %s — required input not collected: %s", [name, concat(", ", bench.missing_inputs[name])]) |
	some name in bench.not_assessed_sections
	bench.missing_inputs[name]
]

_violations := array.concat(bench.all_violations, [_no_facts_msg]) if not _facts_supplied

_violations := array.concat(bench.all_violations, _not_assessed_msgs) if _facts_supplied

_total := count(bench.applicable_ids)

_passed := count(bench.passed_ids) if _facts_supplied

default _passed := 0

_failed := _total - _passed

# attested Manual recommendations are in passed_ids; unattested ones were not assessed
_assessed := count(bench.passed_ids | bench.failed_ids)

default _percentage := 0

_percentage := round((_passed * 100000) / _total) / 1000 if _total > 0

default _coverage := 0

_coverage := round((_assessed * 100000) / _total) / 1000 if {
	_facts_supplied
	_total > 0
}

default _assessed_percentage := 0

_assessed_percentage := round((count(bench.passed_ids) * 100000) / count(bench.passed_ids | bench.failed_ids)) / 1000 if {
	count(bench.passed_ids | bench.failed_ids) > 0
}

default _compliant := false

_compliant if {
	_facts_supplied
	_total > 0
	_failed == 0
}

_accounted := (count(bench.evaluated_control_ids) + count(attestation.REQUIRES_ATTESTATION)) + (count(attestation.UNRESOLVED) + count(attestation.NOT_IMPLEMENTED))

compliance_report := {
	"framework": "cis_windows_server_2022",
	"benchmark": "CIS Microsoft Windows Server 2022 Benchmark v5.1.0",
	"version": "v5.1.0",
	"profile": lib.profile,
	"benchmark_total_controls": bench.BENCHMARK_TOTAL_CONTROLS,
	"standard_total": 408,
	"total_controls": _total,
	"controls_basis": "recommendations in scope for input.cis_profile (role, level, next_generation)",
	"passed_controls": _passed,
	"failed_controls": _failed,
	"not_assessed_controls": count(bench.not_assessed_ids),
	"unattested_controls": count(bench.unattested_ids),
	"compliance_percentage": _percentage,
	"section_compliance_percentage": _assessed_percentage,
	"compliant": _compliant,
	"violations": _violations,
	"section_results": bench.section_compliance,
	"sections_not_assessed": bench.not_assessed_sections,
	"missing_inputs": bench.missing_inputs,
	"assessment_coverage_percentage": _coverage,
	"evaluated_control_ids": bench.evaluated_control_ids,
	"coverage_accounting": {
		"benchmark_total": bench.BENCHMARK_TOTAL_CONTROLS,
		"evaluated": count(bench.evaluated_control_ids),
		"requires_attestation": count(attestation.REQUIRES_ATTESTATION),
		"unresolved": count(attestation.UNRESOLVED),
		"not_implemented": count(attestation.NOT_IMPLEMENTED),
		"accounted": _accounted,
		"balanced": _accounted == bench.BENCHMARK_TOTAL_CONTROLS,
	},
	"no_collector_path": attestation.compliance_report,
	"control_results": bench.control_results,
	"control_result_counts": bench.control_result_counts,
}
"""

TOTAL: dict = {}


# ---------------------------------------------------------------------------------------------------------------
# Output ownership. A module directory also holds files no generator wrote (the framework-key bridge
# cis_windows_<year>_key_main.rego, smoke tests kept from before a rebuild). A generator removes and overwrites
# only its own output, which it recognises by the first lines every file it writes carries: "Generated by
# tools/cis_generators/<script>" or, for the two templates, "Copied into <path> by tools/cis_generators/<script>"
# ("Written into" in the Windows 10 and 11 modules).
# ---------------------------------------------------------------------------------------------------------------

_OWNER = re.compile(r"(?:Generated by|(?:Copied|Written) into \S+ by)\s+(?:#\s*)?tools/cis_generators/(gen_\w+\.py)")


def owner(path: pathlib.Path):
    """The generator script named in the file's opening comment, or None for a file no generator wrote."""
    with path.open(encoding="utf-8") as fh:
        head = "".join(fh.readline() for _ in range(3))
    m = _OWNER.search(head)
    return m.group(1) if m else None


def remove_generated(out: pathlib.Path, generator: str):
    """Delete the .rego files under `out` and `out`/tests that `generator` (a script path or name) wrote earlier,
    so a recommendation or test file that no longer exists does not linger. Everything else is left alone."""
    name = pathlib.Path(generator).name
    for old in sorted(list(out.glob("*.rego")) + list((out / "tests").glob("*.rego"))):
        if owner(old) == name:
            old.unlink()


def write_generated(path: pathlib.Path, text: str, generator: str):
    """Write one generated .rego file; abort rather than overwrite a file this generator does not own."""
    name = pathlib.Path(generator).name
    if _OWNER.search("\n".join(text.splitlines()[:3])) is None:
        sys.exit(f"{path.name}: generated text carries no ownership header, so a later run could not remove it")
    if path.exists() and owner(path) != name:
        sys.exit(f"{path}: exists and was not written by {name}; refusing to overwrite it")
    path.write_text(text)


def index_doc(recs, section_names):
    out = []
    for rid in sorted(recs, key=lambda i: [int(p) for p in i.split(".")]):
        r = recs[rid]
        out.append({"control_id": rid, "section": int(r["section"]), "section_name": section_names[r["section"]],
                    "assessment": r["status"], "profiles": r["profiles"],
                    "title_keywords": sorted(keywords(r["title"]))})
    return {"benchmark": BENCHMARK, "version": VERSION,
            "source": "official CIS workbook (Combined Profiles sheet)",
            "sections": {s: section_names[s] for s in SECTIONS},
            "total_recommendations": len(out),
            "form": "keyword-digest (no verbatim CIS titles)",
            "recommendations": out}


STIG_READS = "stig_reads_windows_server_2022.json"


def manifest(checks, stig_reads=None):
    """What a collector sends for the module. `stig_reads` names the list of what only the STIG and golden modules of the
    same platform read (written by tools/stig_generators/gen_windows.py); a platform without one lists its own reads."""
    reg, ureg, guids, secedit, rights = set(), set(), set(), set(), set()
    for c in checks.values():
        k = c["kind"]
        if k in ("reg", "reg_absent"):
            reg.add((c["path"], c["name"]))
        elif k == "reg_all":
            reg.update((i[0], i[1]) for i in c["items"])
        elif k == "ureg":
            ureg.add((c["path"], c["name"]))
        elif k == "auditpol":
            guids.add(c["guid"])
        elif k == "secedit":
            secedit.add(c["key"])
        elif k == "rights":
            rights.add(c["privilege"])
    out = {
        "benchmark": f"{BENCHMARK} v{VERSION}",
        "contract": {
            "cis_profile": "{role: member_server|domain_controller, level: 1|2, next_generation: bool}",
            "registry": "{'<HKLM path as listed>': {'<value name>': <REG_DWORD / REG_QWORD: JSON number | REG_SZ / REG_EXPAND_SZ: string, also when it holds a number | REG_MULTI_SZ: list of strings>}}; omit a value that does not exist, and send {} for a key that was looked up and holds none of its listed values: a key that is not in the document was not read. The type is evidence: a number sent as a string (or a REG_SZ number sent as a number) fails the recommendation",
            "registry_users": "{'<user SID>': {'<path below HKU\\\\<SID>\\\\ as listed>': {'<value name>': <value>}}} for every loaded user profile hive, whatever the form of the SID (S-1-5-21-... local and domain accounts, S-1-12-1-... Microsoft Entra ID accounts), {} for a key that was looked up and holds none of its listed values. Every hive that is sent is judged as a user profile, except .DEFAULT, the service accounts S-1-5-18, S-1-5-19 and S-1-5-20, the virtual accounts S-1-5-80-... and S-1-5-82-..., and the *_Classes hives",
            "audit_policy": "{'<subcategory GUID, lower case, braces>': <auditpol /backup Setting Value as a JSON number: 0 none, 1 success, 2 failure, 3 both>}",
            "secedit": "{system_access: {<key>: <JSON number for a numeric key, string for NewAdministratorName / NewGuestName>}, privilege_rights: {<constant>: [<SID without '*'>]}} from secedit /export; omit a right nobody holds",
            "attestations": "[{control_id, attested_by, attested_on, evidence_ref}] for the Manual recommendations",
        },
        "registry": [list(x) for x in sorted(reg)],
        "registry_users": [list(x) for x in sorted(ureg)],
        "audit_policy_guids": sorted(guids),
        "secedit_system_access": sorted(secedit),
        "privilege_rights": sorted(rights),
    }
    if not stig_reads:
        return out
    # what only the STIG and golden modules of this platform read: one collector feeds all three
    stig = json.loads((pathlib.Path(__file__).parent / stig_reads).read_text())["stig_reads"]
    for name, found in (("registry", reg), ("audit_policy_guids", guids), ("secedit_system_access", secedit),
                        ("privilege_rights", rights)):
        found.update(tuple(x) if isinstance(x, list) else x for x in stig[name])
        out[name] = [list(x) if isinstance(x, tuple) else x for x in sorted(found)]
    out["secedit_kerberos_policy"] = stig["secedit_kerberos_policy"]
    out["windows_features"] = stig["windows_features"]
    contract = out["contract"]
    contract["registry"] = contract["registry"].replace(
        "was not read. The type", "was not read. A key or value listed in two spellings is sent under each. The type")
    contract["secedit"] = contract["secedit"].replace(
        "} from secedit", ", kerberos_policy: {<key>: <JSON number>} on a domain controller} from secedit")
    attestations = contract.pop("attestations")
    contract.update({
            "system_info": "{domain_role: domain_controller|member|standalone; windows_domain_member, exchange_server, sharepoint_server, smb1_feature_removed, events_written_to_audit_server: boolean; classification, installation_type: text}; read by the STIG and golden modules, no list below names it",
            "device_guard": "{RequiredSecurityProperties, SecurityServicesRunning: list of numbers; VirtualizationBasedSecurityStatus: number} from Win32_DeviceGuard; read by the STIG module, no list below names it",
            "tpm": "{present, ready: boolean; spec_version: text} from Win32_Tpm; read by the STIG module, no list below names it",
            "volumes": "[{name, file_system, system_partition: boolean}]; read by the STIG module, no list below names it",
            "firmware": "{mode: UEFI|BIOS, secure_boot: boolean}; read by the STIG module, no list below names it",
            "accounts": "[{name, enabled, password_required, smartcard_required: boolean}]: the local users, on a domain controller the domain users; read by the STIG module, no list below names it",
            "directory_service": "{max_conn_idle_time: seconds, or null when LDAPAdminLimits does not specify it} on a domain controller; read by the STIG and golden modules, no list below names it",
            "krbtgt": "{password_age_days: number} on a domain controller; read by the STIG module, no list below names it",
            "windows_features": "{<name>: Installed|Available|Removed, or Absent for a name Get-WindowsFeature does not know}, from ansible.windows.win_feature_info; read by the STIG and golden modules",
        "attestations": attestations,
    })
    return out


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    recs, section_names = load(pathlib.Path(sys.argv[1]))
    TOTAL.update(recs)
    for table, label in ((SECEDIT, "SECEDIT"), (MANUAL, "MANUAL"), (REGISTRY_OVERRIDES, "REGISTRY_OVERRIDES")):
        stray = sorted(set(table) - set(recs))
        if stray:
            sys.exit(f"{label} names ids the workbook does not contain: {stray}")
    manual = {rid for rid, r in recs.items() if r["status"] == "Manual"}
    if manual != set(MANUAL):
        sys.exit(f"Manual recommendations changed: workbook {sorted(manual)}, table {sorted(MANUAL)}")
    if set(SECTIONS) != {r["section"] for r in recs.values()}:
        sys.exit(f"sections changed: {sorted({r['section'] for r in recs.values()})}")
    for rid, words in TITLE_WORDS.items():
        if words not in recs[rid]["title"]:
            sys.exit(f"{rid}: title no longer matches the hand-written logic ({recs[rid]['title']!r})")

    DENY_SEEN.clear()
    checks = {rid: derive(rec) for rid, rec in recs.items()}
    check_deny_rights()

    # every value a registry check names must appear in that recommendation's audit text
    for rid, c in checks.items():
        names = ([c["name"]] if "name" in c else []) + [i[1] for i in c.get("items", [])]
        for n in names:
            if n not in recs[rid]["audit"]:
                sys.exit(f"{rid}: checks {n!r}, which its audit procedure does not name")

    me = pathlib.Path(__file__).name
    remove_generated(OUT, me)  # only this generator's files: the framework-key bridge is hand-written
    (OUT / "data").mkdir(parents=True, exist_ok=True)
    (OUT / "tests").mkdir(exist_ok=True)
    for sec in SECTIONS:
        in_sec = {rid: r for rid, r in recs.items() if r["section"] == sec}
        write_generated(OUT / f"{SECTIONS[sec]}_validation.rego",
                        section_module(sec, section_names[sec], in_sec, checks), me)
    write_generated(OUT / "attestation_validation.rego", attestation_module(recs), me)
    write_generated(OUT / "cis_windows_server_2022_complete.rego",
                    complete_module(section_names) + control_index(recs, checks), me)
    write_generated(OUT / "cis_windows_2022_main.rego", main_module(), me)
    lib = (pathlib.Path(__file__).parent / "windows_lib.rego.tmpl").read_text()
    lib = lib.replace("{{SELECTOR_BLOCK}}\n", selector_block())
    lib = lib.replace("{{SECTIONS}}", "\n".join(f'\t"{p}": data.{PKG}.{p}.SECTION,' for p in SECTIONS.values()))
    lib = lib.replace("{{TABLES}}", "\n".join(f'\t"{p}": data.{PKG}.{p}.controls,' for p in SECTIONS.values()))
    write_generated(OUT / "lib.rego", lib, me)
    (OUT / "data" / "cis_windows_server_2022_v5_1_index.json").write_text(
        json.dumps(index_doc(recs, section_names), indent=2) + "\n")
    # nested under its own key: OPA loads every JSON file in data/ at the same path, and a second top-level
    # "benchmark" key would collide with the index's
    (OUT / "data" / "collector_manifest.json").write_text(
        json.dumps({"collector_manifest": manifest(checks, STIG_READS)}, indent=2) + "\n")
    import gen_windows_server_2022_tests as t  # noqa: E402  kept separate: fixtures are their own logic
    for name, content in t.tests(PKG, SECTIONS, recs, checks, MANUAL).items():
        write_generated(OUT / "tests" / name, content, me)
    write_generated(OUT / "tests" / "test_regressions.rego",
                    t.regression_tests(PKG, f"data.{PKG}.fixtures_test", recs, checks, DENY_IS_SET_TO, ZERO_BOUND_IDS,
                                       f"# Generated by tools/cis_generators/{me} -- do not edit.\n"), me)
    write_generated(OUT / "tests" / "test_lib.rego",
                    (pathlib.Path(__file__).parent / "windows_lib_test.rego.tmpl").read_text(), me)

    kinds = {}
    for c in checks.values():
        kinds[c["kind"]] = kinds.get(c["kind"], 0) + 1
    print(f"{BENCHMARK} v{VERSION}: {len(recs)} recommendations -> {kinds}")


if __name__ == "__main__":
    main()
