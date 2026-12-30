#!/usr/bin/env python3
"""The Windows Server STIG rules that name no registry value: account policy, audit policy, user rights, features, system
state, and the rules a person decides. gen_windows.py calls emit() for the platforms in its POLICY_PLATFORMS.

Together with gen_windows.py's registry rules every rule of the catalog has a check; a catalog rule that neither reads
stops the build, and so does a check text with a wording the parsers below do not know.

Each module is one RULES table and a small evaluator, complete in itself (the product loads one file at a time):
  account_policy    secedit.system_access, secedit.kerberos_policy      values pinned to the check text (ACCOUNT)
  audit_policy      audit_policy[<GUID>]                                parsed from the check text
  user_rights       secedit.privilege_rights                            parsed from the check text
  windows_features  windows_features[<name>]                            parsed from the check text
  system_state      tpm, volumes, accounts, firmware, ...               STATE
  reviews           attest.<key>                                        REVIEW: why a person decides, and what reads evidence
"""
import json
import os
import re

from windows_policy_tables import ACCOUNT, AUDIT_GUID_TAIL, AUDIT_GUIDS, REVIEW, STATE

SEV = {"high": "CAT I", "medium": "CAT II", "low": "CAT III"}
ORDER = ["account_policy", "audit_policy", "user_rights", "windows_features", "system_state", "reviews"]

DC_ONLY = re.compile(r"applies to domain controllers[.,;]\s*(it is NA for other systems|a separate version applies to other systems"
                     r"|this is not applicable for member servers)|applicable to domain controllers;\s*it is NA for other systems", re.I)
SERVER_ONLY = re.compile(r"applies to member servers( and standalone or nondomain-joined systems)?\.\s*A separate version applies to domain controllers", re.I)
ROLE_WORDS = re.compile(r"(applies|applicable) to (domain controllers|member servers)", re.I)


def stop(sid, why):
    raise SystemExit(f"windows_policy_rules: {sid}: {why}; read the check text and update the generator")


def applies(sid, txt):
    """the one server role a rule is for, or None"""
    if DC_ONLY.search(txt):
        return "domain_controller"
    if SERVER_ONLY.search(txt):
        return "server"
    if ROLE_WORDS.search(txt):
        stop(sid, "a sentence about server roles is not read")
    return None


# ── parsers ───────────────────────────────────────────────────────────────────────────────────────
def audit(sid, txt):
    m = re.search(r">> (?:Audit )?([A-Z][^>\n]*?) - (Success|Failure)\s*(?:\n|$)", txt)
    m = m or re.search(r'If "Audit ([^"]+)" is not set to "(Success|Failure)", this is a finding', txt)
    if not m:
        return None
    if m[1] not in AUDIT_GUIDS:
        stop(sid, f"unknown audit subcategory {m[1]!r}")
    return {"guid": "{" + AUDIT_GUIDS[m[1]] + AUDIT_GUID_TAIL + "}", "event": m[2], "requires": f"{m[1]} audits {m[2]}"}


SID = re.compile(r"^S-1-5-[\d-]+(?= \()", re.M)
DOMAIN_SID = {"S-1-5-root domain-519": "519", "S-1-5-domain-512": "512"}      # Enterprise Admins, Domain Admins


def right(sid, txt):
    m = re.search(r'"(Se\w+)" user right', txt)
    if not m:
        return None
    name, tail = m[1], txt[txt.index("Review the text file."):]
    row = {"right": name}
    if "SIDs other than the following are granted" in tail:
        row["only"] = SID.findall(tail)
        if not row["only"]:
            stop(sid, "no SID read")
        if "S-1-5-83-0" in tail:
            row["only_with_hyper_v"] = ["S-1-5-83-0"]
        row["requires"] = f"{name} is held by no one but {', '.join(row['only'])}"
    elif re.search(r"If any SIDs are granted the", tail):
        row["only"] = []
        row["requires"] = f"{name} is held by no one"
    elif re.search(r"If the following SID(s|\(s\))? are not defined", tail):
        rids = [rid for text, rid in DOMAIN_SID.items() if text in tail]
        if rids:
            row["domain_groups"] = rids
        if "any SIDs are defined for the user right on nondomain-joined systems" in tail:
            row["empty_outside_a_domain"] = True
            row["requires"] = f"on a domain member {name} holds Enterprise Admins and Domain Admins; elsewhere no one"
            return row
        either = re.search(r'^(S-1-5-114) \("[^"]+"\) or (S-1-5-113) ', tail, re.M)
        domain, _, everywhere = tail.partition("All Systems:") if "All Systems:" in tail else ("", "", tail)
        row["holds"] = SID.findall(everywhere)
        if either:
            row["domain_one_of"] = list(either.groups())
        elif SID.findall(domain):
            row["domain_holds"] = SID.findall(domain)
        if not row["holds"]:
            stop(sid, "no SID read")
        row["requires"] = f"{name} holds {', '.join(row['holds'])}" + (
            "; on a domain member also Enterprise Admins, Domain Admins" + (" and one of " + ", ".join(either.groups()) if either else
            "".join(" and " + s for s in row.get("domain_holds", []))) if rids else "")
    else:
        stop(sid, "the user right check has a form that is not read")
    return row


def feature(sid, txt):
    m = re.search(r'Get-WindowsFeature (?:\| Where Name -eq|-Name) ([\w-]+)"', txt)
    if not m:
        return None
    if 'If "Installed State" is "Installed", this is a finding' not in txt:
        stop(sid, "the feature check has a form that is not read")
    row = {"feature": m[1], "requires": f"the feature {m[1]} is not installed"}
    if "has the role of an FTP server, this is NA" in txt:
        row["na_when_attested"] = sid.lower().replace("-", "_") + "_ftp_role_documented"
    if "are configured, this is NA" in txt:
        row["na_when_smb1_is_off"] = True
    return row


def account(sid, txt):
    e = ACCOUNT.get(sid.split("-", 1)[1])
    if not e:
        return None
    section, key, test, want, must = e
    if not re.search(must, txt):
        stop(sid, f"the check text no longer holds {must!r}")
    words = {"is": "{w}", "at_least": "at least {w}", "between": "from {w[0]} to {w[1]}" if test == "between" else "",
             "forever_or_at_least": "0 or -1 (until an administrator unlocks) or at least {w}", "renamed_from": "a name other than {w}"}
    return {"section": section, "key": key, "test": test, "wanted": want, "requires": f"{key} is {words[test].format(w=want)}"}


def state(sid, txt):
    e = STATE.get(sid.split("-", 1)[1])
    if not e:
        return None
    test, path, requires, must = e
    if not re.search(must, txt):
        stop(sid, f"the check text no longer holds {must!r}")
    return {"test": test, "path": path, "requires": requires}


def review(sid, txt):
    e = REVIEW.get(sid.split("-", 1)[1])
    if not e:
        return None
    row = {"attest": sid.lower().replace("-", "_") + "_met", "why": e[0], "evidence_from": e[1]}
    if re.search(r"applicable to unclassified systems\. It is not applicable for others", txt):
        row["na_on"] = "classified"
    if re.search(r"not applicable for Windows Core Edition", txt):
        row["na_on"] = "core"
    row["requires"] = f"input.attest.{row['attest']} is true: a person made DISA's check, because {e[0]}"
    return row


PARSERS = {"account_policy": account, "audit_policy": audit, "user_rights": right, "windows_features": feature,
           "system_state": state, "reviews": review}


def table(rules):
    """{module: {rule id: row}} for the catalog rules given"""
    out = {m: {} for m in ORDER}
    for r in rules:
        sid, txt = r["stig_id"], r["check"].replace("\r", "")
        got = [(m, row) for m, f in PARSERS.items() for row in [f(sid, txt)] if row]
        if len(got) != 1:
            stop(sid, f"read by {[m for m, _ in got] or 'no parser'}")
        m, row = got[0]
        head = {"vuln_id": r["vuln_id"], "severity": SEV[r["severity"]], "rule_title": " ".join(r["title"].split())[:220]}
        role = applies(sid, txt)
        out[m][sid] = {**head, **({"applies_to": role} if role else {}), **row}
    ids = {r["stig_id"].split("-", 1)[1] for r in rules}
    dead = sorted((set(ACCOUNT) | set(STATE) | set(REVIEW)) - ids)
    if dead:
        raise SystemExit(f"windows_policy_rules: table rows without a catalog rule: {dead}")
    return out


# ── Rego ──────────────────────────────────────────────────────────────────────────────────────────
TITLES = {"account_policy": "account and Kerberos policy", "audit_policy": "advanced audit policy", "user_rights": "user rights",
          "windows_features": "Windows features", "system_state": "system state", "reviews": "rules a person decides"}

CONTRACT = {
    "account_policy": ["input.secedit.system_access[<key>]    `secedit /export`: a JSON number; NewAdministratorName and NewGuestName text",
                       "input.secedit.kerberos_policy[<key>]  the [Kerberos Policy] section, on a domain controller: numbers"],
    "audit_policy": ["input.audit_policy[<GUID>]            `auditpol /backup` Setting Value: 0 none, 1 success, 2 failure, 3 both;",
                     "                                      the GUID in lower case with braces. A success rule accepts 1 and 3."],
    "user_rights": ["input.secedit.privilege_rights[<constant>]  `secedit /export`: list of SIDs. The export leaves out a right nobody",
                    "                                      holds, so an absent right is an empty list once the section was collected.",
                    "input.system_info.windows_domain_member  boolean, read when domain_role is not sent",
                    "input.windows_features[\"Hyper-V\"]     \"Installed\" lets Virtual Machines (S-1-5-83-0) create symbolic links",
                    "Enterprise Admins and Domain Admins are recognised as S-1-5-21-<domain>-519 and -512, in any domain.",
                    "The exceptions DISA allows for a documented application account are not read here: record one as an exception",
                    "(governance/exceptions)."],
    "windows_features": ["input.windows_features[<name>]         \"Installed\", \"Available\", \"Removed\", or \"Absent\" for a name",
                         "                                      Get-WindowsFeature does not know (ansible.windows.win_feature_info)"],
    "system_state": ["input.tpm                              {present, ready: boolean, spec_version: \"2.0...\"} (Win32_Tpm)",
                     "input.volumes                          [{name, file_system, system_partition: boolean}] (Get-Volume, Get-Partition);",
                     "                                      system_partition is true for a recovery or EFI system partition only",
                     "input.firmware                         {mode: \"UEFI\" or \"BIOS\", secure_boot: boolean}",
                     "input.accounts                         [{name, enabled, password_required, smartcard_required: boolean}]: the local",
                     "                                      users, on a domain controller the domain users without trusted domain objects",
                     "input.directory_service.max_conn_idle_time  seconds, from LDAPAdminLimits; null when it is not specified",
                     "input.krbtgt.password_age_days         days since the krbtgt password was set"],
    "reviews": ["input.attest.<key>                     true when a person made DISA's check of the rule and found it met"],
}

EVALUATOR = r'''
findings := [_finding(id, RULES[id]) | some id in sort(object.keys(RULES))]

_finding(id, r) := {
	"vuln_id": r.vuln_id,
	"stig_id": id,
	"severity": r.severity,
	"rule_title": r.rule_title,
	"check_type": CHECK_TYPE,
	"status": v[0],
	"detail": sprintf("%s: %s", [id, v[1]]),
} if {
	v := _verdict(id, r)
}

# evidence that was not collected, or cannot be read, never passes and never makes a rule Not_Applicable
_verdict(id, r) := ["Not_Applicable", _not_applicable[id]] if {
	_not_applicable[id]
} else := ["Open", sprintf("evidence missing — %s not collected", [concat(", ", sort(_missing(r)))])] if {
	count(_missing(r)) > 0
} else := ["Not_a_Finding", "Not_a_Finding"] if {
	_met(r)
} else := ["Open", sprintf("evidence invalid — %s cannot be read", [_place(r)])] if {
	not _readable(r)
} else := ["Open", sprintf("FAILWORD — %s", [r.requires])]

# the server role: domain_controller, member (joined to a domain) or standalone
_not_applicable[id] := "the rule is for domain controllers" if {
	some id, r in RULES
	object.get(r, "applies_to", "") == "domain_controller"
	input.system_info.domain_role in {"member", "standalone"}
}

_not_applicable[id] := "the rule is for member and standalone servers" if {
	some id, r in RULES
	object.get(r, "applies_to", "") == "server"
	input.system_info.domain_role == "domain_controller"
}

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
'''

LOGIC = {
    "account_policy": r'''
_place(r) := sprintf("secedit.%s.%s", [r.section, r.key])

_section(r) := s if {
	s := input.secedit[r.section]
	is_object(s)
} else := {}

_missing(r) := {_place(r) | object.get(_section(r), r.key, null) == null}

_readable(r) if {
	r.test == "renamed_from"
	is_string(_section(r)[r.key])
}

_readable(r) if {
	r.test != "renamed_from"
	is_number(_section(r)[r.key])
}

_met(r) if {
	_readable(r)
	_holds(r.test, _section(r)[r.key], r.wanted)
}

_holds("is", v, want) if v == want

_holds("at_least", v, want) if v >= want

_holds("between", v, want) if {
	v >= want[0]
	v <= want[1]
}

# 0 is "until an administrator unlocks", which DISA calls more restrictive; secedit writes it as -1
_holds("forever_or_at_least", v, want) if v >= want

_holds("forever_or_at_least", v, _) if v in {0, -1}

# secedit writes the name in double quotes
_holds("renamed_from", v, want) if {
	name := lower(trim_space(trim(trim_space(v), "\"")))
	name != ""
	name != lower(want)
}
''',
    "audit_policy": r'''
_place(r) := sprintf("audit_policy[%s]", [r.guid])

_setting(r) := v if {
	is_object(input.audit_policy)
	v := input.audit_policy[r.guid]
	v != null
}

_missing(r) := {_place(r) | not _sent(r)}

_sent(r) if not is_null(_setting(r))

_readable(r) if _setting(r) in {0, 1, 2, 3}

_accepted := {"Success": {1, 3}, "Failure": {2, 3}}

_met(r) if _setting(r) in _accepted[r.event]
''',
    "user_rights": r'''
_place(r) := sprintf("secedit.privilege_rights.%s", [r.right])

_rights := s if {
	s := input.secedit.privilege_rights
	is_object(s)
} else := {}

_missing(r) := {"secedit.privilege_rights" | count(_rights) == 0} | {"system_info.domain_role" |
	r.empty_outside_a_domain
	not _joined_to_a_domain
	not _outside_a_domain
}

# a right in other letter case is the same right: read as absent it would pass as "held by no one"
_sent(r) := v if {
	found := [x | some name, x in _rights; lower(name) == lower(r.right)]
	count(found) > 0
	v := _only(found)
} else := []

_only(found) := found[0] if {
	count(found) == 1
} else := "sent more than once"

_readable(r) if {
	is_array(_sent(r))
	every s in _sent(r) { is_string(s) }
	every s in _sent(r) { trim_space(s) != "" }
}

_holders(r) := {upper(trim_left(trim_space(s), "*")) | some s in _sent(r)}

_domain_role_sent if input.system_info.domain_role != null

_joined_to_a_domain if input.system_info.domain_role == "member"

_joined_to_a_domain if {
	not _domain_role_sent
	input.system_info.windows_domain_member == true
}

_outside_a_domain if input.system_info.domain_role == "standalone"

_outside_a_domain if {
	not _domain_role_sent
	input.system_info.windows_domain_member == false
}

_met(r) if {
	_readable(r)
	r.only
	count(_holders(r) - _allowed(r)) == 0
}

_met(r) if {
	_readable(r)
	r.holds
	count({s | some s in r.holds} - _holders(r)) == 0
	_domain_part(r)
}

_met(r) if {
	_readable(r)
	r.empty_outside_a_domain
	_joined_to_a_domain
	_domain_groups(r)
}

_met(r) if {
	_readable(r)
	r.empty_outside_a_domain
	_outside_a_domain
	count(_holders(r)) == 0
}

_allowed(r) := {s | some s in r.only} | {s |
	input.windows_features["Hyper-V"] == "Installed"
	some s in object.get(r, "only_with_hyper_v", [])
}

# what DISA asks of a domain member is asked unless the server is known to be outside a domain
_domain_part(_) if _outside_a_domain

_domain_part(r) if {
	_domain_groups(r)
	count({s | some s in object.get(r, "domain_holds", [])} - _holders(r)) == 0
	_one_of(object.get(r, "domain_one_of", []), _holders(r))
}

_domain_groups(r) if {
	every rid in object.get(r, "domain_groups", []) {
		some s in _holders(r)
		regex.match(sprintf(`^S-1-5-21(-[0-9]+){3}-%s$`, [rid]), s)
	}
}

_one_of(names, _) if count(names) == 0

_one_of(names, held) if {
	some n in names
	n in held
}
''',
    "windows_features": r'''
_place(r) := sprintf("windows_features.%s", [r.feature])

_state(r) := v if {
	is_object(input.windows_features)
	v := input.windows_features[r.feature]
	v != null
}

_missing(r) := {_place(r) | not _sent(r)}

_sent(r) if not is_null(_state(r))

_readable(r) if _state(r) in {"Installed", "Available", "Removed", "Absent"}

_met(r) if _state(r) in {"Available", "Removed", "Absent"}

_not_applicable[id] := "the FTP server role is documented" if {
	some id, r in RULES
	input.attest[object.get(r, "na_when_attested", "")] == true
	not _met(r)
}

# the check: "if WN22-00-000390 and WN22-00-000400 are configured, this is NA". The values are those rules' own.
_not_applicable[id] := "SMBv1 is turned off for the server and the client (WN22-00-000390, WN22-00-000400)" if {
	some id, r in RULES
	object.get(r, "na_when_smb1_is_off", false)
	_set_to("hklm\\system\\currentcontrolset\\services\\lanmanserver\\parameters", "smb1", 0)
	_set_to("hklm\\system\\currentcontrolset\\services\\mrxsmb10", "start", 4)
	not _met(r)
}

# Windows ignores letter case in key and value names: every spelling in the facts must hold the value
_set_to(key, name, want) if {
	values := [v | some path, k in input.registry; lower(path) == key; some n, v in k; lower(n) == name]
	count(values) > 0
	every v in values { v == want }
}
''',
    "system_state": r'''
_place(r) := concat(".", r.path)

_sent(r) := object.get(input, r.path, null)

# a limit the directory does not specify is a finding of the rule, not missing evidence
_missing(r) := {_place(r) |
	_sent(r) == null
	not _unspecified(r)
}

_unspecified(r) if {
	r.test == "ldap_idle"
	object.get(input, r.path, "not collected") == null
}

_met(r) if _holds(r.test, _sent(r))

_readable(r) if _unspecified(r)

_readable(r) if _reads(r.test, _sent(r))

_reads("tpm", v) if {
	is_boolean(v.present)
	is_boolean(v.ready)
	is_string(v.spec_version)
}

_reads("tpm", v) if v.present == false

_reads("volumes", v) if {
	_rows(v)
	every x in v {
		is_boolean(x.system_partition)
		is_string(x.file_system)
	}
}

_reads("password_required", v) if _flags(v, "password_required")

_reads("smartcard", v) if _flags(v, "smartcard_required")

_reads("uefi", v) if v in {"UEFI", "BIOS"}

_reads("secure_boot", v) if is_boolean(v)

_reads(test, v) if {
	test in {"ldap_idle", "krbtgt"}
	is_number(v)
	v >= 0
}

_rows(v) if {
	is_array(v)
	count(v) > 0
}

_flags(v, flag) if {
	_rows(v)
	every x in v {
		is_boolean(x.enabled)
		is_boolean(x[flag])
	}
}

_holds("tpm", v) if {
	v.present == true
	v.ready == true
	trim_space(split(v.spec_version, ",")[0]) == "2.0"
}

_holds("volumes", v) if {
	_reads("volumes", v)
	every x in v { _format_accepted(x) }
}

_holds("password_required", v) if {
	_flags(v, "password_required")
	count([x | some x in v; x.enabled; not x.password_required]) == 0
}

_holds("smartcard", v) if {
	_flags(v, "smartcard_required")
	count([x | some x in v; x.enabled; not x.smartcard_required]) == 0
}

_holds("uefi", v) if v == "UEFI"

_holds("secure_boot", v) if v == true

_holds("ldap_idle", v) if {
	is_number(v)
	v >= 0
	v <= 300
}

_holds("krbtgt", v) if {
	is_number(v)
	v >= 0
	v <= 180
}

_format_accepted(x) if x.system_partition

_format_accepted(x) if x.file_system in {"NTFS", "ReFS", "CSVFS"}
''',
    "reviews": r'''
_met(r) if input.attest[r.attest] == true

_not_applicable[id] := "the system is classified" if {
	some id, r in RULES
	object.get(r, "na_on", "") == "classified"
	is_string(input.system_info.classification)
	lower(trim_space(input.system_info.classification)) in {"confidential", "secret", "top secret"}
}

_not_applicable[id] := "Server Core has no Event Viewer" if {
	some id, r in RULES
	object.get(r, "na_on", "") == "core"
	input.system_info.installation_type in {"Server Core", "Nano Server"}
}
''',
}


def module(name, rows, pkg, cat, bench, release, metadata):
    lines = metadata(f"DISA STIG — {bench} — {TITLES[name]} ({name})") + [
        f"package stig.{pkg}.{name}", "", f"# DISA STIG — {bench}", f"# {cat['version']} | {release}",
        f"# {len(rows)} rules: {TITLES[name]}. Written against the XCCDF check text.",
        "# Generated by tools/stig_generators/gen_windows.py (windows_policy_rules.py) — regenerate, don't hand-edit.",
        "# Input:"] + [f"#   {x}" for x in CONTRACT[name]] + [
        "#   input.system_info.domain_role          \"domain_controller\", \"member\" or \"standalone\". A rule for the other role is",
        "#                                          Not_Applicable; without this fact every rule is judged.",
        "", "import rego.v1", "",
        f'CHECK_TYPE := "{"attestation" if name == "reviews" else "machine"}"', "",
        "RULES := {"] + [f"\t{json.dumps(s)}: {json.dumps(r, ensure_ascii=False)}," for s, r in sorted(rows.items())] + ["}"]
    word = "not attested" if name == "reviews" else "check failed"
    body = EVALUATOR.replace("FAILWORD", word)
    if name == "reviews":                    # an attestation is there or not: no evidence to be missing or unreadable
        cut = re.compile(r'\} else := \["Open", sprintf\("evidence (?:missing|invalid)[^\n]*\n[^\n]*\n')
        body, n = cut.subn("", body)
        if n != 2:
            raise SystemExit("windows_policy_rules: the evaluator changed; update the cut for reviews")
        body = body.replace("# evidence that was not collected, or cannot be read, never passes and never makes a rule Not_Applicable\n", "")
    return "\n".join(lines) + "\n" + LOGIC[name] + body


# ── facts for the tests ───────────────────────────────────────────────────────────────────────────
DOMAIN = "S-1-5-21-1000000001-1000000002-1000000003"


def hosts(t):
    """{role: facts that pass every rule of the role}, and the role-less facts that pass every rule of every role"""
    base = {"secedit": {"system_access": {}, "kerberos_policy": {}, "privilege_rights": {}}, "audit_policy": {}, "windows_features": {}}
    good = {"is": lambda w: w, "at_least": lambda w: w, "between": lambda w: w[1], "forever_or_at_least": lambda w: w,
            "renamed_from": lambda w: "Renamed" + w[:5]}
    for r in t["account_policy"].values():
        base["secedit"][r["section"]][r["key"]] = good[r["test"]](r["wanted"])
    for r in t["audit_policy"].values():
        base["audit_policy"][r["guid"]] = base["audit_policy"].get(r["guid"], 0) | {"Success": 1, "Failure": 2}[r["event"]]
    for n, r in enumerate(t["windows_features"].values()):
        base["windows_features"][r["feature"]] = ("Available", "Removed", "Absent")[n % 3]
    base |= {
        "tpm": {"present": True, "ready": True, "spec_version": "2.0, 0, 1.59"},
        "volumes": [{"name": "C:", "file_system": "NTFS", "system_partition": False}, {"name": "D:", "file_system": "ReFS", "system_partition": False},
                    {"name": "EFI", "file_system": "FAT32", "system_partition": True}],
        "firmware": {"mode": "UEFI", "secure_boot": True},
        "accounts": [{"name": "renamed-admin", "enabled": True, "password_required": True, "smartcard_required": True},
                     {"name": "renamed-guest", "enabled": False, "password_required": False, "smartcard_required": False}],
        "directory_service": {"max_conn_idle_time": 300}, "krbtgt": {"password_age_days": 180},
        "attest": {r["attest"]: True for r in t["reviews"].values()},
    }

    def rights(role):
        out = {}
        for r in t["user_rights"].values():
            if r.get("applies_to") not in (None, "domain_controller" if role == "domain_controller" else "server") and role != "any":
                continue
            held = out.setdefault(r["right"], None)
            if "only" in r:
                out[r["right"]] = r["only"] if held is None else [s for s in held if s in r["only"]]
                continue
            want = list(r.get("holds", []))
            if role in ("member", "any") and not (role == "any" and r.get("empty_outside_a_domain")):
                want += [f"{DOMAIN}-{x}" for x in r.get("domain_groups", [])] + r.get("domain_holds", []) + r.get("domain_one_of", [])[-1:]
            out[r["right"]] = sorted(set(held or []) | set(want))
        return {k: v for k, v in out.items() if v}               # the export leaves out a right nobody holds

    def host(role, info):
        d = json.loads(json.dumps(base))
        d["secedit"]["privilege_rights"] = rights(role)
        d["system_info"] = info
        return d
    return {role: host(role, {"domain_role": role}) for role in ("domain_controller", "member", "standalone")}, \
        host("any", {"windows_domain_member": False})


def cases(t):
    """{module: [[rule, role, why, JSON patch, status, text in the detail]]}: a failing value, missing evidence and evidence
    of the wrong kind for every rule, and both sides of every number"""
    out = {m: [] for m in ORDER}

    def put(path, v):
        return [{"op": "add", "path": path, "value": v}]

    def drop(path):
        return [{"op": "remove", "path": path}]

    def role(r):
        return "domain_controller" if r.get("applies_to") == "domain_controller" else "member"

    fail, miss, bad, ok = "check failed", "evidence missing", "evidence invalid", "Not_a_Finding"
    for sid, r in t["account_policy"].items():
        at, w = ["secedit", r["section"], r["key"]], r["wanted"]
        wrong = {"is": [1 - w if isinstance(w, int) else None], "at_least": [w - 1 if isinstance(w, int) else None],
                 "between": [w[0] - 1, w[1] + 1, -1] if r["test"] == "between" else [], "forever_or_at_least": [14, 1, -2],
                 "renamed_from": ["Administrator", '"Guest"', "", " "]}[r["test"]]
        if r["test"] == "renamed_from":
            wrong = [w, w.upper(), f'"{w}"', "", '""', " "]
        right = {"is": [], "at_least": [w + 1 if isinstance(w, int) else None], "between": w if r["test"] == "between" else [],
                 "forever_or_at_least": [0, -1, 16], "renamed_from": ['"Renamed"']}[r["test"]]
        add = out["account_policy"].append
        for v in wrong:
            add([sid, role(r), f"{r['key']} is {json.dumps(v)}", put(at, v), "Open", fail])
        for v in right:
            add([sid, role(r), f"{r['key']} is {json.dumps(v)}", put(at, v), ok, ok])
        add([sid, role(r), "the key was not exported", drop(at), "Open", miss])
        add([sid, role(r), "the export is not readable", put(at[:2], "[System Access]"), "Open", miss])
        for v in ([1, ["x"], True] if r["test"] == "renamed_from" else ["15", True, [15]]):
            add([sid, role(r), f"the wrong type: {json.dumps(v)}", put(at, v), "Open", bad])
    for sid, r in t["audit_policy"].items():
        at, add = ["audit_policy", r["guid"]], out["audit_policy"].append
        yes, no = (1, 2) if r["event"] == "Success" else (2, 1)
        for v, st, d in ((yes, ok, ok), (3, ok, ok), (no, "Open", fail), (0, "Open", fail), ("3", "Open", bad), (4, "Open", bad)):
            add([sid, role(r), f"the setting is {json.dumps(v)}", put(at, v), st, d])
        add([sid, role(r), "the subcategory was not collected", drop(at), "Open", miss])
        add([sid, role(r), "the setting is null", put(at, None), "Open", miss])
    for sid, r in t["user_rights"].items():
        at, add = ["secedit", "privilege_rights", r["right"]], out["user_rights"].append
        if "only" in r:
            add([sid, role(r), "an account outside the list holds it", put(at, r["only"] + [f"{DOMAIN}-1105"]), "Open", fail])
            add([sid, role(r), "Everyone holds it", put(at, ["*S-1-1-0"]), "Open", fail])
            add([sid, role(r), "nobody holds it", put(at, []), ok, ok])
            if r["only"]:
                add([sid, role(r), "written with the star of the export", put(at, ["*" + s for s in r["only"]]), ok, ok])
        if "only_with_hyper_v" in r:
            vm = put(at, r["only"] + r["only_with_hyper_v"])
            add([sid, "member", "Virtual Machines without the Hyper-V role", vm, "Open", fail])
            add([sid, "member", "Virtual Machines with the Hyper-V role", vm + put(["windows_features", "Hyper-V"], "Installed"), ok, ok])
        groups = [f"{DOMAIN}-{x}" for x in r.get("domain_groups", [])]
        needed = r.get("holds", []) + groups + r.get("domain_holds", [])
        one_of = r.get("domain_one_of", [])
        if r.get("applies_to") != "server":
            needed = r.get("holds", [])
        for s in needed:
            add([sid, role(r), f"{s} is not in it", put(at, [x for x in needed + one_of if x != s]), "Open", fail])
        for s in one_of:
            add([sid, "member", f"with {s} alone", put(at, needed + [s]), ok, ok])
        if one_of:
            add([sid, "member", "with neither local account group", put(at, needed), "Open", fail])
        if groups:
            add([sid, "member", "groups that only look like the domain groups", put(at, r.get("holds", []) + r.get("domain_holds", []) + one_of + ["S-1-5-32-519", "S-1-5-32-512"]), "Open", fail])
        if groups and "holds" in r:
            add([sid, "standalone", "the domain groups are not asked of a standalone server", put(at, r["holds"]), ok, ok])
            add([sid, "standalone", "Guests are", put(at, []), "Open", fail])
            no_role = drop(["system_info"])
            add([sid, "member", "no role sent: the domain groups are asked", no_role + put(at, r["holds"]), "Open", fail])
        if r.get("empty_outside_a_domain"):
            add([sid, "standalone", "an account is refused on a standalone server", put(at, groups), "Open", fail])
            add([sid, "member", "empty on a domain member", put(at, []), "Open", fail])
            add([sid, "member", "the role was not sent", drop(["system_info"]), "Open", miss])
            add([sid, "member", "a role that is not known", put(["system_info", "domain_role"], "server"), "Open", miss])
            add([sid, "member", "no role, joined to a domain", put(["system_info"], {"windows_domain_member": True}), ok, ok])
        for v in ("S-1-5-32-546", None, [1], [""], {"S-1-5-32-546": True}):
            add([sid, role(r), f"not a list of SIDs: {json.dumps(v)}", put(at, v), "Open", bad])
        lower = put(at, []) + drop(at) + put(at[:2] + [r["right"].lower()], ["S-1-1-0"])
        add([sid, role(r), "the right in other letter case holds Everyone", lower, "Open", fail])
        add([sid, role(r), "the right is sent twice", put(at, []) + put(at[:2] + [r["right"].lower()], []), "Open", bad])
        add([sid, role(r), "the rights were not exported", drop(at[:2]), "Open", miss])
        add([sid, role(r), "the export is empty", put(at[:2], {}), "Open", miss])
    for sid, r in t["windows_features"].items():
        at, add = ["windows_features", r["feature"]], out["windows_features"].append
        for v, st, d in (("Available", ok, ok), ("Removed", ok, ok), ("Absent", ok, ok), ("Installed", "Open", fail),
                         ("installed", "Open", bad), (False, "Open", bad), ("", "Open", bad), (None, "Open", miss)):
            add([sid, "member", f"the state is {json.dumps(v)}", put(at, v), st, d])
        add([sid, "member", "the feature was not asked for", drop(at), "Open", miss])
        on = put(at, "Installed")
        if "na_when_attested" in r:
            key = ["attest", r["na_when_attested"]]
            add([sid, "member", "an FTP server, documented", on + put(key, True), "Not_Applicable", "documented"])
            add([sid, "member", "documented as text", on + put(key, "true"), "Open", fail])
        if "na_when_smb1_is_off" in r:
            off = put(["registry"], {"HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters": {"SMB1": 0},
                                     "HKLM\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10": {"Start": 4}})
            add([sid, "member", "SMBv1 is turned off in the registry", on + off, "Not_Applicable", "turned off"])
            half = put(["registry"], {"HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters": {"SMB1": 0}})
            add([sid, "member", "another spelling holds another value", on + off + put(["registry", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters"], {"smb1": 1}), "Open", fail])
            add([sid, "member", "only the server is turned off", on + half, "Open", fail])
    good_account = {"name": "u", "enabled": True, "password_required": True, "smartcard_required": True}
    drive = {"name": "E:", "file_system": "FAT32", "system_partition": False}
    limit = [(301, "Open", fail), (0, ok, ok), (-1, "Open", bad), ("300", "Open", bad), (True, "Open", bad)]
    values = {
        "tpm": [({"present": False}, "Open", fail), ({"present": True, "ready": False, "spec_version": "2.0"}, "Open", fail),
                ({"present": True, "ready": True, "spec_version": "1.2, 2, 3"}, "Open", fail), ({"present": True}, "Open", bad), ("ready", "Open", bad)],
        "volumes": [([drive], "Open", fail), ([{**drive, "file_system": "CSVFS"}], ok, ok), ([], "Open", bad), ([{"name": "E:"}], "Open", bad), ("NTFS", "Open", bad)],
        "password_required": [([good_account, {**good_account, "password_required": False}], "Open", fail),
                              ([{**good_account, "password_required": "true"}], "Open", bad), ([], "Open", bad), ([{"name": "u"}], "Open", bad)],
        "smartcard": [([good_account, {**good_account, "smartcard_required": False}], "Open", fail),
                      ([{**good_account, "enabled": "false"}], "Open", bad), ([], "Open", bad)],
        "uefi": [("BIOS", "Open", fail), ("uefi", "Open", bad), (True, "Open", bad)],
        "secure_boot": [(False, "Open", fail), ("true", "Open", bad)],
        "ldap_idle": limit + [(None, "Open", fail)],
        "krbtgt": [(181, "Open", fail), (0, ok, ok), (-1, "Open", bad), ("90", "Open", bad)],
    }
    for sid, r in t["system_state"].items():
        for v, st, d in values[r["test"]]:
            out["system_state"].append([sid, role(r), f"{'.'.join(r['path'])} is {json.dumps(v)[:60]}", put(r["path"], v), st, d])
        out["system_state"].append([sid, role(r), "not collected", drop(r["path"]), "Open", miss])
    for sid, r in t["reviews"].items():
        at, add = ["attest", r["attest"]], out["reviews"].append
        add([sid, role(r), "nobody attested it", drop(at), "Open", "not attested"])
        for v in ("true", 1, False, None):
            add([sid, role(r), f"attested as {json.dumps(v)}", put(at, v), "Open", "not attested"])
        if r.get("na_on") == "classified":
            for v, st, d in (("secret", "Not_Applicable", "classified"), ("unclassified", "Open", "not attested"), ("", "Open", "not attested"), (True, "Open", "not attested")):
                add([sid, "member", f"classification {json.dumps(v)}", drop(at) + put(["system_info", "classification"], v), st, d])
        if r.get("na_on") == "core":
            for v, st, d in (("Server Core", "Not_Applicable", "Server Core"), ("Server", "Open", "not attested")):
                add([sid, "member", f"installation type {v}", drop(at) + put(["system_info", "installation_type"], v), st, d])
    return out


SLICE = 60


def test_module(name, rows, rule_cases, pkg):
    head = [f"package stig.{pkg}.{name}_test", "",
            "# Generated by tools/stig_generators/gen_windows.py (windows_policy_rules.py) — regenerate, don't hand-edit.",
            "# A case is [rule, host, what is damaged, JSON patch, the status the rule must have, text its detail must hold].", "",
            f"import data.stig.{pkg}.{name} as mod", f"import data.stig.{pkg}.policy_fixtures_test.hosts", "import rego.v1", "",
            "cases := ["] + [f"\t{json.dumps(c, ensure_ascii=False)}," for c in rule_cases] + ["]", "",
            "_wrong(from, to) := [[c[0], c[2], got] |", "\tsome i in numbers.range(from, to)", "\tc := cases[i]", "\tgot := _status(c)",
            "\tnot _as_expected(c, got)", "]", "",
            "_status(c) := [f.status, f.detail] if {", "\tfs := mod.findings with input as json.patch(hosts[c[1]], c[3])",
            "\tsome f in fs", "\tf.stig_id == c[0]", '} else := "no finding, or the damage cannot be applied"', "",
            "_as_expected(c, got) if {", "\tgot[0] == c[4]", "\tcontains(got[1], c[5])", "\tstartswith(got[1], c[0])", "}", ""]
    for lo in range(0, len(rule_cases), SLICE):
        hi = min(lo + SLICE, len(rule_cases)) - 1
        head += [f"test_{name}_cases_{lo:03d}_to_{hi:03d} if {{", f"\twrong := _wrong({lo}, {hi})", '\tprint("wrong:", wrong)',
                 "\tcount(wrong) == 0", "}", ""]
    open_word = "not attested" if name == "reviews" else "evidence missing"
    head += [f"test_{name}_no_case_is_left_out if count(cases) == {len(rule_cases)}", "",
             f"test_{name}_every_rule_has_an_open_case if {{", '\tobject.keys(mod.RULES) == {c[0] | some c in cases; c[4] == "Open"}', "}", "",
             "# every rule of the host's role passes, and exactly the rules of the other role are Not_Applicable",
             f"test_{name}_passes_on_every_role if {{", "\tevery role, facts in hosts {", "\t\tfs := mod.findings with input as facts",
             f"\t\tcount(fs) == {len(rows)}", '\t\tcount([f | some f in fs; f.status == "Open"]) == 0',
             '\t\t{f.stig_id | some f in fs; f.status == "Not_Applicable"} == {id | some id, r in mod.RULES; object.get(r, "applies_to", "") == _other[role]}',
             "\t}", "}", "", '_other := {"domain_controller": "server", "member": "domain_controller", "standalone": "domain_controller"}', "",
             f"test_{name}_without_evidence_every_rule_is_open if {{", '\tevery facts in [{}, {"hostname": "host.example.com"}] {',
             "\t\tfs := mod.findings with input as facts", f"\t\tcount(fs) == {len(rows)}",
             f'\t\tevery f in fs {{', '\t\t\tf.status == "Open"', f'\t\t\tcontains(f.detail, "{open_word}")', "\t\t}", "\t}", "}"]
    return "\n".join(head) + "\n"


def fixture_module(by_role, pkg):
    return "\n".join([
        f"package stig.{pkg}.policy_fixtures_test", "",
        "# Generated by tools/stig_generators/gen_windows.py (windows_policy_rules.py) — regenerate, don't hand-edit.",
        "# One made-up host per server role that passes every rule of its role outside the registry.", "",
        f"import data.stig.{pkg}", f"import data.stig.{pkg}_test.green_fixture", "import rego.v1", "",
        f"hosts := {json.dumps(by_role, indent=1)}", "",
        "# with the registry of the green fixture, each host passes the whole STIG",
        "test_a_host_of_each_role_is_compliant if {", "\tevery host in hosts {",
        '\t\tfacts := object.union(object.filter(green_fixture, {"registry", "device_guard", "attest"}), host)',
        f"\t\tr := {pkg}.compliance_report with input as facts", "\t\tr.compliant", "\t\tr.assessed_controls == r.standard_total",
        "\t\tr.not_applicable_controls > 0", "\t}", "}"]) + "\n"


def readme(t, cat, label, registry):
    """README.md of the module: what each file decides, and every rule a person decides"""
    n = {m: len(t[m]) for m in ORDER}
    facts = sum(n.values()) - n["reviews"]
    out = [f"# DISA STIG for {label}, {cat['version']}", "",
           "<!-- Generated by tools/stig_generators/gen_windows.py (windows_policy_rules.py); regenerate, don't hand-edit. -->", "",
           f"Every one of the {len(cat['rules'])} rules of the release has a check: {registry + facts} are decided from facts Ansible gathers and "
           f"{n['reviews']} by a review that a person attests. WN22-CC-000530 needs both: the registry value and the attested permissions of "
           "the transcript directory.", "",
           "| File | Rules | Reads |", "|---|---|---|", f"| `registry_*.rego` | {registry} | `registry`, `registry_users`, `device_guard` |"]
    reads = {"account_policy": "`secedit.system_access`, `secedit.kerberos_policy`", "audit_policy": "`audit_policy`",
             "user_rights": "`secedit.privilege_rights`", "windows_features": "`windows_features`",
             "system_state": "`tpm`, `volumes`, `firmware`, `accounts`, `directory_service`, `krbtgt`", "reviews": "`attest`"}
    out += [f"| `{m}.rego` | {n[m]} | {reads[m]} |" for m in ORDER]
    out += ["", "The header of each file gives the shape of what it reads. `system_info.domain_role` (`domain_controller`, `member` or",
            "`standalone`) decides which rules are Not Applicable; without it every rule is judged. Evidence that was not collected",
            "leaves a rule Open. A registry key that was looked up and holds none of the values is sent as `{}`: a key that is not in the",
            "facts was not read ([what the registry rules need](../README.md#windows-platforms-october-2026-library-verified-2026-11-10)).",
            "", "## Rules a person decides", "",
            "Each is Open until `input.attest.<rule>_met` is `true`, for example `wn22_00_000010_met`. The last column names the Ansible",
            "module that reads evidence for the reviewer.", "", "| Rule | Severity | Why a person decides | Evidence |", "|---|---|---|---|"]
    out += [f"| {sid} | {r['severity']} | {r['why'][0].upper() + r['why'][1:]} | {r['evidence_from']} |"
            for sid, r in sorted(t["reviews"].items())]
    return "\n".join(out) + "\n"


def emit(cat, rules, pkg, outdir, bench, release, metadata, write):
    """write the modules and their tests; returns (module names, rule count, the role-less facts for the green fixture)"""
    t = table(rules)
    by_role, green = hosts(t)
    tested, paths = cases(t), []
    for name in ORDER:
        paths.append(write(os.path.join(outdir, f"{name}.rego"), module(name, t[name], pkg, cat, bench, release, metadata).rstrip("\n").split("\n")))
        paths.append(write(os.path.join(outdir, "tests", f"test_{name}.rego"), test_module(name, t[name], tested[name], pkg).rstrip("\n").split("\n")))
    paths.append(write(os.path.join(outdir, "tests", "test_policy_fixtures.rego"), fixture_module(by_role, pkg).rstrip("\n").split("\n")))
    with open(os.path.join(outdir, "README.md"), "w") as f:
        f.write(readme(t, cat, bench.replace(" Security Technical Implementation Guide", ""), len(cat["rules"]) - len(rules)))
    return ORDER, t, green, paths
