# METADATA
# title: "DISA STIG — Microsoft Edge Security Technical Implementation Guide — rules"
# custom:
#   class: security
#   framework: stig_microsoft_edge
#   source: disa
#   domains: [windows, endpoint]
#   coverage:
#     checks: 61
#     cited: 61
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.microsoft_edge.rules

# DISA STIG — Microsoft Edge Security Technical Implementation Guide
# V2R5 | Release: 5 Benchmark Date: 01 Apr 2026
# 61 rules, each written against its own check text (tools/stig_generators/gen_browsers_office.py;
# regenerate, don't hand-edit). Input contract: the generator's docstring; the keys these rules read:
#   HKLM\software\policies\microsoft\edge
#   HKLM\software\policies\microsoft\edge\autoplayallowlist
#   HKLM\software\policies\microsoft\edge\extensioninstallallowlist
#   HKLM\software\policies\microsoft\edge\extensioninstallblocklist
#   HKLM\software\policies\microsoft\edge\popupsallowedforurls
#   HKLM\software\policies\microsoft\edge\smartscreenallowlistdomains
# FAIL-CLOSED: a rule whose evidence was not collected is Open with "evidence missing"; evidence of the
# wrong type or reported twice is Open with "evidence invalid"; an attestation is Not_Reviewed until
# input.attest.<key> is the boolean true.

import rego.v1

import data.stig.microsoft_edge.lib

# EDGE-00-000001 | V-235719 | CAT III | machine
# Check text: REG_SZ holding JSON: ProxyMode must be one of the five named modes.
_m_edge_00_000001(reg) if {
	s := lib.sz(reg, "HKLM\\software\\policies\\microsoft\\edge", "ProxySettings")
	json.is_valid(s)
	doc := json.unmarshal(s)
	is_object(doc)
	doc.ProxyMode in {"direct", "system", "auto_detect", "fixed_servers", "pac_script"}
}

missing_edge_00_000001 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000001 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "ProxySettings", "sz"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000001 := false

machine_edge_00_000001 if _m_edge_00_000001(input.registry)

default pass_edge_00_000001 := false

pass_edge_00_000001 if {
	count(missing_edge_00_000001) == 0
	count(invalid_edge_00_000001) == 0
	machine_edge_00_000001
}

status_edge_00_000001 := "Not_a_Finding" if pass_edge_00_000001

else := "Open" if count(missing_edge_00_000001) > 0

else := "Open" if count(invalid_edge_00_000001) > 0

else := "Open"

detail_edge_00_000001 := "EDGE-00-000001: Not_a_Finding" if pass_edge_00_000001

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000001", concat(", ", missing_edge_00_000001)]) if count(missing_edge_00_000001) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000001", concat("; ", invalid_edge_00_000001)]) if count(invalid_edge_00_000001) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000001", "HKLM\\software\\policies\\microsoft\\edge\\ProxySettings must be JSON whose ProxyMode is one of: direct, system, auto_detect, fixed_servers, pac_script"])

finding_edge_00_000001 := {
	"vuln_id": "V-235719",
	"stig_id": "EDGE-00-000001",
	"severity": "CAT III",
	"rule_title": "User control of proxy settings must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000001,
	"detail": detail_edge_00_000001,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Proxy server/Proxy Settings\" to \"Enabled\" and define a value for \"ProxyMode\". \"ProxyMode\" must be defined and set to one of the following: \"direct\", \"system\", \"auto_detect\", \"fixed_servers\", or \"pac_script\". Consult Microsoft documentation for proper configuration of the text string required to define the \"Proxy Settings\" value. Example: {\"ProxyMode\": \"fixed_servers\", \"ProxyServer\": \"127.0.0.1:8080\"} \"ProxyPacUrl\", \"ProxyServer\", or \"ProxyBypassList\" are optional.",
}

# EDGE-00-000002 | V-235720 | CAT II | machine
# Check text: SIPRNet NA.
_m_edge_00_000002(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "PreventSmartScreenPromptOverride") == 1
}

_x_missing_edge_00_000002 contains "attest.system_on_siprnet" if lib.absent_path(["attest", "system_on_siprnet"])

_x_invalid_edge_00_000002 contains "attest.system_on_siprnet is not a boolean" if {
	not lib.absent_path(["attest", "system_on_siprnet"])
	not is_boolean(input.attest.system_on_siprnet)
}

missing_edge_00_000002 := array.concat(lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"]), sort([p | some p in _x_missing_edge_00_000002]))

invalid_edge_00_000002 := array.concat([m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "PreventSmartScreenPromptOverride", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])], sort([p | some p in _x_invalid_edge_00_000002]))

default machine_edge_00_000002 := false

machine_edge_00_000002 if _m_edge_00_000002(input.registry)

default pass_edge_00_000002 := false

pass_edge_00_000002 if {
	count(missing_edge_00_000002) == 0
	count(invalid_edge_00_000002) == 0
	machine_edge_00_000002
}

default na_edge_00_000002 := false

na_edge_00_000002 if input.attest.system_on_siprnet == true

status_edge_00_000002 := "Not_a_Finding" if pass_edge_00_000002

else := "Not_Applicable" if na_edge_00_000002

else := "Open" if count(missing_edge_00_000002) > 0

else := "Open" if count(invalid_edge_00_000002) > 0

else := "Open"

detail_edge_00_000002 := "EDGE-00-000002: Not_a_Finding" if pass_edge_00_000002

else := "EDGE-00-000002: Not_Applicable \u2014 the system is on the SIPRNet: the check text makes this rule Not Applicable" if na_edge_00_000002

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000002", concat(", ", missing_edge_00_000002)]) if count(missing_edge_00_000002) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000002", concat("; ", invalid_edge_00_000002)]) if count(invalid_edge_00_000002) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000002", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\PreventSmartScreenPromptOverride must be REG_DWORD 1"])

finding_edge_00_000002 := {
	"vuln_id": "V-235720",
	"stig_id": "EDGE-00-000002",
	"severity": "CAT II",
	"rule_title": "Bypassing Microsoft Defender SmartScreen prompts for sites must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000002,
	"detail": detail_edge_00_000002,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/SmartScreen settings/Prevent bypassing Microsoft Defender SmartScreen prompts for sites\" to \"Enabled\".",
}

# EDGE-00-000003 | V-235721 | CAT II | machine
# Check text: SIPRNet NA.
_m_edge_00_000003(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "PreventSmartScreenPromptOverrideForFiles") == 1
}

_x_missing_edge_00_000003 contains "attest.system_on_siprnet" if lib.absent_path(["attest", "system_on_siprnet"])

_x_invalid_edge_00_000003 contains "attest.system_on_siprnet is not a boolean" if {
	not lib.absent_path(["attest", "system_on_siprnet"])
	not is_boolean(input.attest.system_on_siprnet)
}

missing_edge_00_000003 := array.concat(lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"]), sort([p | some p in _x_missing_edge_00_000003]))

invalid_edge_00_000003 := array.concat([m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "PreventSmartScreenPromptOverrideForFiles", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])], sort([p | some p in _x_invalid_edge_00_000003]))

default machine_edge_00_000003 := false

machine_edge_00_000003 if _m_edge_00_000003(input.registry)

default pass_edge_00_000003 := false

pass_edge_00_000003 if {
	count(missing_edge_00_000003) == 0
	count(invalid_edge_00_000003) == 0
	machine_edge_00_000003
}

default na_edge_00_000003 := false

na_edge_00_000003 if input.attest.system_on_siprnet == true

status_edge_00_000003 := "Not_a_Finding" if pass_edge_00_000003

else := "Not_Applicable" if na_edge_00_000003

else := "Open" if count(missing_edge_00_000003) > 0

else := "Open" if count(invalid_edge_00_000003) > 0

else := "Open"

detail_edge_00_000003 := "EDGE-00-000003: Not_a_Finding" if pass_edge_00_000003

else := "EDGE-00-000003: Not_Applicable \u2014 the system is on the SIPRNet: the check text makes this rule Not Applicable" if na_edge_00_000003

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000003", concat(", ", missing_edge_00_000003)]) if count(missing_edge_00_000003) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000003", concat("; ", invalid_edge_00_000003)]) if count(invalid_edge_00_000003) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000003", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\PreventSmartScreenPromptOverrideForFiles must be REG_DWORD 1"])

finding_edge_00_000003 := {
	"vuln_id": "V-235721",
	"stig_id": "EDGE-00-000003",
	"severity": "CAT II",
	"rule_title": "Bypassing of Microsoft Defender SmartScreen warnings about downloads must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000003,
	"detail": detail_edge_00_000003,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/SmartScreen settings/Prevent bypassing of Microsoft Defender SmartScreen warnings about downloads\" must to \"Enabled\".",
}

# EDGE-00-000004 | V-235722 | CAT III | machine+attestation
# Check text: optional allow list; SIPRNet NA.
_m_edge_00_000004(reg) if {
	_ := lib.entry(reg, "HKLM\\software\\policies\\microsoft\\edge\\smartscreenallowlistdomains")
}

_p_edge_00_000004(reg) if {
	lib.list_unconfigured(reg, "HKLM\\software\\policies\\microsoft\\edge\\smartscreenallowlistdomains")
}

_x_missing_edge_00_000004 contains "attest.system_on_siprnet" if lib.absent_path(["attest", "system_on_siprnet"])

_x_invalid_edge_00_000004 contains "attest.system_on_siprnet is not a boolean" if {
	not lib.absent_path(["attest", "system_on_siprnet"])
	not is_boolean(input.attest.system_on_siprnet)
}

missing_edge_00_000004 := array.concat(lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge\\smartscreenallowlistdomains"]), sort([p | some p in _x_missing_edge_00_000004]))

invalid_edge_00_000004 := array.concat([m | some p in ["HKLM\\software\\policies\\microsoft\\edge\\smartscreenallowlistdomains"]; some m in lib.key_problems(input.registry, p)], sort([p | some p in _x_invalid_edge_00_000004]))

default machine_edge_00_000004 := false

machine_edge_00_000004 if _m_edge_00_000004(input.registry)

default passalt_edge_00_000004 := false

passalt_edge_00_000004 if _p_edge_00_000004(input.registry)

default pass_edge_00_000004 := false

pass_edge_00_000004 if {
	count(missing_edge_00_000004) == 0
	count(invalid_edge_00_000004) == 0
	machine_edge_00_000004
	input.attest.edge_00_000004_allowlist_entries_approved == true
}

pass_edge_00_000004 if {
	count(missing_edge_00_000004) == 0
	count(invalid_edge_00_000004) == 0
	passalt_edge_00_000004
}

default na_edge_00_000004 := false

na_edge_00_000004 if input.attest.system_on_siprnet == true

status_edge_00_000004 := "Not_a_Finding" if pass_edge_00_000004

else := "Not_Applicable" if na_edge_00_000004

else := "Open" if count(missing_edge_00_000004) > 0

else := "Open" if count(invalid_edge_00_000004) > 0

else := "Open" if not machine_edge_00_000004

else := "Not_Reviewed"

detail_edge_00_000004 := "EDGE-00-000004: Not_a_Finding" if pass_edge_00_000004

else := "EDGE-00-000004: Not_Applicable \u2014 the system is on the SIPRNet: the check text makes this rule Not Applicable" if na_edge_00_000004

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000004", concat(", ", missing_edge_00_000004)]) if count(missing_edge_00_000004) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000004", concat("; ", invalid_edge_00_000004)]) if count(invalid_edge_00_000004) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000004", "HKLM\\software\\policies\\microsoft\\edge\\smartscreenallowlistdomains configured: its entries need the attested administrator approval"]) if not machine_edge_00_000004

else := "EDGE-00-000004: Not_Reviewed \u2014 input.attest.edge_00_000004_allowlist_entries_approved must be true: every domain in SmartScreenAllowListDomains is an allowlisted (approved) domain"

finding_edge_00_000004 := {
	"vuln_id": "V-235722",
	"stig_id": "EDGE-00-000004",
	"severity": "CAT III",
	"rule_title": "The list of domains for which Microsoft Defender SmartScreen will not trigger warnings must be allowlisted if used.",
	"check_type": "machine+attestation",
	"status": status_edge_00_000004,
	"detail": detail_edge_00_000004,
	"fix_text": "The policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/SmartScreen settings/Configure the list of domains for which Microsoft Defender SmartScreen will not trigger warnings\" may be set to \"allow\" for allowlisted domains.",
}

# EDGE-00-000005 | V-235723 | CAT II | machine
_m_edge_00_000005(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "InPrivateModeAvailability") == 1
}

missing_edge_00_000005 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000005 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "InPrivateModeAvailability", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000005 := false

machine_edge_00_000005 if _m_edge_00_000005(input.registry)

default pass_edge_00_000005 := false

pass_edge_00_000005 if {
	count(missing_edge_00_000005) == 0
	count(invalid_edge_00_000005) == 0
	machine_edge_00_000005
}

status_edge_00_000005 := "Not_a_Finding" if pass_edge_00_000005

else := "Open" if count(missing_edge_00_000005) > 0

else := "Open" if count(invalid_edge_00_000005) > 0

else := "Open"

detail_edge_00_000005 := "EDGE-00-000005: Not_a_Finding" if pass_edge_00_000005

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000005", concat(", ", missing_edge_00_000005)]) if count(missing_edge_00_000005) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000005", concat("; ", invalid_edge_00_000005)]) if count(invalid_edge_00_000005) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000005", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\InPrivateModeAvailability must be REG_DWORD 1"])

finding_edge_00_000005 := {
	"vuln_id": "V-235723",
	"stig_id": "EDGE-00-000005",
	"severity": "CAT II",
	"rule_title": "InPrivate mode must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000005,
	"detail": detail_edge_00_000005,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Configure InPrivate mode availability\" to \"enabled\" and select \"InPrivate mode disabled\".",
}

# EDGE-00-000006 | V-235724 | CAT II | machine
_m_edge_00_000006(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "BackgroundModeEnabled") == 0
}

missing_edge_00_000006 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000006 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "BackgroundModeEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000006 := false

machine_edge_00_000006 if _m_edge_00_000006(input.registry)

default pass_edge_00_000006 := false

pass_edge_00_000006 if {
	count(missing_edge_00_000006) == 0
	count(invalid_edge_00_000006) == 0
	machine_edge_00_000006
}

status_edge_00_000006 := "Not_a_Finding" if pass_edge_00_000006

else := "Open" if count(missing_edge_00_000006) > 0

else := "Open" if count(invalid_edge_00_000006) > 0

else := "Open"

detail_edge_00_000006 := "EDGE-00-000006: Not_a_Finding" if pass_edge_00_000006

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000006", concat(", ", missing_edge_00_000006)]) if count(missing_edge_00_000006) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000006", concat("; ", invalid_edge_00_000006)]) if count(invalid_edge_00_000006) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000006", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\BackgroundModeEnabled must be REG_DWORD 0"])

finding_edge_00_000006 := {
	"vuln_id": "V-235724",
	"stig_id": "EDGE-00-000006",
	"severity": "CAT II",
	"rule_title": "Background processing must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000006,
	"detail": detail_edge_00_000006,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Continue running background apps after Microsoft Edge closes\" to \"Disabled\".",
}

# EDGE-00-000008 | V-235725 | CAT II | machine
_m_edge_00_000008(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "DefaultPopupsSetting") == 2
}

missing_edge_00_000008 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000008 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "DefaultPopupsSetting", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000008 := false

machine_edge_00_000008 if _m_edge_00_000008(input.registry)

default pass_edge_00_000008 := false

pass_edge_00_000008 if {
	count(missing_edge_00_000008) == 0
	count(invalid_edge_00_000008) == 0
	machine_edge_00_000008
}

status_edge_00_000008 := "Not_a_Finding" if pass_edge_00_000008

else := "Open" if count(missing_edge_00_000008) > 0

else := "Open" if count(invalid_edge_00_000008) > 0

else := "Open"

detail_edge_00_000008 := "EDGE-00-000008: Not_a_Finding" if pass_edge_00_000008

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000008", concat(", ", missing_edge_00_000008)]) if count(missing_edge_00_000008) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000008", concat("; ", invalid_edge_00_000008)]) if count(invalid_edge_00_000008) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000008", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\DefaultPopupsSetting must be REG_DWORD 2"])

finding_edge_00_000008 := {
	"vuln_id": "V-235725",
	"stig_id": "EDGE-00-000008",
	"severity": "CAT II",
	"rule_title": "The ability of sites to show pop-ups must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000008,
	"detail": detail_edge_00_000008,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Content settings/Default pop-up window setting\" to \"Enabled\" with the option value set to \"Do not allow any site to show pop-ups\".",
}

# EDGE-00-000009 | V-235726 | CAT II | machine
# Check text: REG_SZ holding JSON: every search_url must begin with https.
_m_edge_00_000009(reg) if {
	s := lib.sz(reg, "HKLM\\software\\policies\\microsoft\\edge", "ManagedSearchEngines")
	json.is_valid(s)
	doc := json.unmarshal(s)
	is_array(doc)
	urls := [e.search_url | some e in doc; is_object(e); "search_url" in object.keys(e)]
	count(urls) > 0
	every u in urls {
		is_string(u)
		startswith(lower(u), "https://")
	}
}

missing_edge_00_000009 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000009 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "ManagedSearchEngines", "sz"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000009 := false

machine_edge_00_000009 if _m_edge_00_000009(input.registry)

default pass_edge_00_000009 := false

pass_edge_00_000009 if {
	count(missing_edge_00_000009) == 0
	count(invalid_edge_00_000009) == 0
	machine_edge_00_000009
}

status_edge_00_000009 := "Not_a_Finding" if pass_edge_00_000009

else := "Open" if count(missing_edge_00_000009) > 0

else := "Open" if count(invalid_edge_00_000009) > 0

else := "Open"

detail_edge_00_000009 := "EDGE-00-000009: Not_a_Finding" if pass_edge_00_000009

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000009", concat(", ", missing_edge_00_000009)]) if count(missing_edge_00_000009) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000009", concat("; ", invalid_edge_00_000009)]) if count(invalid_edge_00_000009) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000009", "HKLM\\software\\policies\\microsoft\\edge\\ManagedSearchEngines must be a JSON list with at least one search_url, every search_url beginning https://"])

finding_edge_00_000009 := {
	"vuln_id": "V-235726",
	"stig_id": "EDGE-00-000009",
	"severity": "CAT II",
	"rule_title": "The default search provider must be set to use an encrypted connection.",
	"check_type": "machine",
	"status": status_edge_00_000009,
	"detail": detail_edge_00_000009,
	"fix_text": "Configure the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Manage Search Engines\".",
}

# EDGE-00-000010 | V-235727 | CAT III | machine
_m_edge_00_000010(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "SyncDisabled") == 1
}

missing_edge_00_000010 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000010 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "SyncDisabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000010 := false

machine_edge_00_000010 if _m_edge_00_000010(input.registry)

default pass_edge_00_000010 := false

pass_edge_00_000010 if {
	count(missing_edge_00_000010) == 0
	count(invalid_edge_00_000010) == 0
	machine_edge_00_000010
}

status_edge_00_000010 := "Not_a_Finding" if pass_edge_00_000010

else := "Open" if count(missing_edge_00_000010) > 0

else := "Open" if count(invalid_edge_00_000010) > 0

else := "Open"

detail_edge_00_000010 := "EDGE-00-000010: Not_a_Finding" if pass_edge_00_000010

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000010", concat(", ", missing_edge_00_000010)]) if count(missing_edge_00_000010) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000010", concat("; ", invalid_edge_00_000010)]) if count(invalid_edge_00_000010) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000010", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\SyncDisabled must be REG_DWORD 1"])

finding_edge_00_000010 := {
	"vuln_id": "V-235727",
	"stig_id": "EDGE-00-000010",
	"severity": "CAT III",
	"rule_title": "Data Synchronization must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000010,
	"detail": detail_edge_00_000010,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Disable synchronization of data using Microsoft sync services\" to \"Enabled\".",
}

# EDGE-00-000011 | V-235728 | CAT II | machine
_m_edge_00_000011(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "NetworkPredictionOptions") == 2
}

missing_edge_00_000011 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000011 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "NetworkPredictionOptions", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000011 := false

machine_edge_00_000011 if _m_edge_00_000011(input.registry)

default pass_edge_00_000011 := false

pass_edge_00_000011 if {
	count(missing_edge_00_000011) == 0
	count(invalid_edge_00_000011) == 0
	machine_edge_00_000011
}

status_edge_00_000011 := "Not_a_Finding" if pass_edge_00_000011

else := "Open" if count(missing_edge_00_000011) > 0

else := "Open" if count(invalid_edge_00_000011) > 0

else := "Open"

detail_edge_00_000011 := "EDGE-00-000011: Not_a_Finding" if pass_edge_00_000011

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000011", concat(", ", missing_edge_00_000011)]) if count(missing_edge_00_000011) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000011", concat("; ", invalid_edge_00_000011)]) if count(invalid_edge_00_000011) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000011", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\NetworkPredictionOptions must be REG_DWORD 2"])

finding_edge_00_000011 := {
	"vuln_id": "V-235728",
	"stig_id": "EDGE-00-000011",
	"severity": "CAT II",
	"rule_title": "Network prediction must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000011,
	"detail": detail_edge_00_000011,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Enable network prediction\" to \"Enabled\" with the option value set to \"Don't predict network actions on any network connection\".",
}

# EDGE-00-000012 | V-235729 | CAT II | machine
_m_edge_00_000012(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "SearchSuggestEnabled") == 0
}

missing_edge_00_000012 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000012 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "SearchSuggestEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000012 := false

machine_edge_00_000012 if _m_edge_00_000012(input.registry)

default pass_edge_00_000012 := false

pass_edge_00_000012 if {
	count(missing_edge_00_000012) == 0
	count(invalid_edge_00_000012) == 0
	machine_edge_00_000012
}

status_edge_00_000012 := "Not_a_Finding" if pass_edge_00_000012

else := "Open" if count(missing_edge_00_000012) > 0

else := "Open" if count(invalid_edge_00_000012) > 0

else := "Open"

detail_edge_00_000012 := "EDGE-00-000012: Not_a_Finding" if pass_edge_00_000012

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000012", concat(", ", missing_edge_00_000012)]) if count(missing_edge_00_000012) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000012", concat("; ", invalid_edge_00_000012)]) if count(invalid_edge_00_000012) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000012", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\SearchSuggestEnabled must be REG_DWORD 0"])

finding_edge_00_000012 := {
	"vuln_id": "V-235729",
	"stig_id": "EDGE-00-000012",
	"severity": "CAT II",
	"rule_title": "Search suggestions must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000012,
	"detail": detail_edge_00_000012,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Enable search suggestions\" to \"Disabled\".",
}

# EDGE-00-000013 | V-235730 | CAT II | machine
_m_edge_00_000013(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "ImportAutofillFormData") == 0
}

missing_edge_00_000013 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000013 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "ImportAutofillFormData", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000013 := false

machine_edge_00_000013 if _m_edge_00_000013(input.registry)

default pass_edge_00_000013 := false

pass_edge_00_000013 if {
	count(missing_edge_00_000013) == 0
	count(invalid_edge_00_000013) == 0
	machine_edge_00_000013
}

status_edge_00_000013 := "Not_a_Finding" if pass_edge_00_000013

else := "Open" if count(missing_edge_00_000013) > 0

else := "Open" if count(invalid_edge_00_000013) > 0

else := "Open"

detail_edge_00_000013 := "EDGE-00-000013: Not_a_Finding" if pass_edge_00_000013

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000013", concat(", ", missing_edge_00_000013)]) if count(missing_edge_00_000013) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000013", concat("; ", invalid_edge_00_000013)]) if count(invalid_edge_00_000013) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000013", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ImportAutofillFormData must be REG_DWORD 0"])

finding_edge_00_000013 := {
	"vuln_id": "V-235730",
	"stig_id": "EDGE-00-000013",
	"severity": "CAT II",
	"rule_title": "Importing of autofill form data must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000013,
	"detail": detail_edge_00_000013,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow importing of autofill form data\" to \"disabled\".",
}

# EDGE-00-000014 | V-235731 | CAT III | machine
_m_edge_00_000014(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "ImportBrowserSettings") == 0
}

missing_edge_00_000014 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000014 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "ImportBrowserSettings", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000014 := false

machine_edge_00_000014 if _m_edge_00_000014(input.registry)

default pass_edge_00_000014 := false

pass_edge_00_000014 if {
	count(missing_edge_00_000014) == 0
	count(invalid_edge_00_000014) == 0
	machine_edge_00_000014
}

status_edge_00_000014 := "Not_a_Finding" if pass_edge_00_000014

else := "Open" if count(missing_edge_00_000014) > 0

else := "Open" if count(invalid_edge_00_000014) > 0

else := "Open"

detail_edge_00_000014 := "EDGE-00-000014: Not_a_Finding" if pass_edge_00_000014

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000014", concat(", ", missing_edge_00_000014)]) if count(missing_edge_00_000014) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000014", concat("; ", invalid_edge_00_000014)]) if count(invalid_edge_00_000014) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000014", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ImportBrowserSettings must be REG_DWORD 0"])

finding_edge_00_000014 := {
	"vuln_id": "V-235731",
	"stig_id": "EDGE-00-000014",
	"severity": "CAT III",
	"rule_title": "Importing of browser settings must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000014,
	"detail": detail_edge_00_000014,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow importing of browser settings\" to \"disabled\".",
}

# EDGE-00-000015 | V-235732 | CAT II | machine
_m_edge_00_000015(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "ImportCookies") == 0
}

missing_edge_00_000015 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000015 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "ImportCookies", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000015 := false

machine_edge_00_000015 if _m_edge_00_000015(input.registry)

default pass_edge_00_000015 := false

pass_edge_00_000015 if {
	count(missing_edge_00_000015) == 0
	count(invalid_edge_00_000015) == 0
	machine_edge_00_000015
}

status_edge_00_000015 := "Not_a_Finding" if pass_edge_00_000015

else := "Open" if count(missing_edge_00_000015) > 0

else := "Open" if count(invalid_edge_00_000015) > 0

else := "Open"

detail_edge_00_000015 := "EDGE-00-000015: Not_a_Finding" if pass_edge_00_000015

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000015", concat(", ", missing_edge_00_000015)]) if count(missing_edge_00_000015) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000015", concat("; ", invalid_edge_00_000015)]) if count(invalid_edge_00_000015) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000015", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ImportCookies must be REG_DWORD 0"])

finding_edge_00_000015 := {
	"vuln_id": "V-235732",
	"stig_id": "EDGE-00-000015",
	"severity": "CAT II",
	"rule_title": "Importing of cookies must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000015,
	"detail": detail_edge_00_000015,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow importing of cookies\" to \"disabled\".",
}

# EDGE-00-000016 | V-235733 | CAT II | machine
_m_edge_00_000016(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "ImportExtensions") == 0
}

missing_edge_00_000016 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000016 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "ImportExtensions", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000016 := false

machine_edge_00_000016 if _m_edge_00_000016(input.registry)

default pass_edge_00_000016 := false

pass_edge_00_000016 if {
	count(missing_edge_00_000016) == 0
	count(invalid_edge_00_000016) == 0
	machine_edge_00_000016
}

status_edge_00_000016 := "Not_a_Finding" if pass_edge_00_000016

else := "Open" if count(missing_edge_00_000016) > 0

else := "Open" if count(invalid_edge_00_000016) > 0

else := "Open"

detail_edge_00_000016 := "EDGE-00-000016: Not_a_Finding" if pass_edge_00_000016

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000016", concat(", ", missing_edge_00_000016)]) if count(missing_edge_00_000016) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000016", concat("; ", invalid_edge_00_000016)]) if count(invalid_edge_00_000016) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000016", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ImportExtensions must be REG_DWORD 0"])

finding_edge_00_000016 := {
	"vuln_id": "V-235733",
	"stig_id": "EDGE-00-000016",
	"severity": "CAT II",
	"rule_title": "Importing of extensions must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000016,
	"detail": detail_edge_00_000016,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow importing of extensions\" to \"disabled\".",
}

# EDGE-00-000017 | V-235734 | CAT II | machine
_m_edge_00_000017(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "ImportHistory") == 0
}

missing_edge_00_000017 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000017 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "ImportHistory", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000017 := false

machine_edge_00_000017 if _m_edge_00_000017(input.registry)

default pass_edge_00_000017 := false

pass_edge_00_000017 if {
	count(missing_edge_00_000017) == 0
	count(invalid_edge_00_000017) == 0
	machine_edge_00_000017
}

status_edge_00_000017 := "Not_a_Finding" if pass_edge_00_000017

else := "Open" if count(missing_edge_00_000017) > 0

else := "Open" if count(invalid_edge_00_000017) > 0

else := "Open"

detail_edge_00_000017 := "EDGE-00-000017: Not_a_Finding" if pass_edge_00_000017

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000017", concat(", ", missing_edge_00_000017)]) if count(missing_edge_00_000017) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000017", concat("; ", invalid_edge_00_000017)]) if count(invalid_edge_00_000017) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000017", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ImportHistory must be REG_DWORD 0"])

finding_edge_00_000017 := {
	"vuln_id": "V-235734",
	"stig_id": "EDGE-00-000017",
	"severity": "CAT II",
	"rule_title": "Importing of browsing history must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000017,
	"detail": detail_edge_00_000017,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow importing of browsing history\" to \"disabled\".",
}

# EDGE-00-000018 | V-235735 | CAT II | machine
_m_edge_00_000018(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "ImportHomepage") == 0
}

missing_edge_00_000018 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000018 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "ImportHomepage", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000018 := false

machine_edge_00_000018 if _m_edge_00_000018(input.registry)

default pass_edge_00_000018 := false

pass_edge_00_000018 if {
	count(missing_edge_00_000018) == 0
	count(invalid_edge_00_000018) == 0
	machine_edge_00_000018
}

status_edge_00_000018 := "Not_a_Finding" if pass_edge_00_000018

else := "Open" if count(missing_edge_00_000018) > 0

else := "Open" if count(invalid_edge_00_000018) > 0

else := "Open"

detail_edge_00_000018 := "EDGE-00-000018: Not_a_Finding" if pass_edge_00_000018

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000018", concat(", ", missing_edge_00_000018)]) if count(missing_edge_00_000018) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000018", concat("; ", invalid_edge_00_000018)]) if count(invalid_edge_00_000018) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000018", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ImportHomepage must be REG_DWORD 0"])

finding_edge_00_000018 := {
	"vuln_id": "V-235735",
	"stig_id": "EDGE-00-000018",
	"severity": "CAT II",
	"rule_title": "Importing of home page settings must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000018,
	"detail": detail_edge_00_000018,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow importing of home page settings\" to \"disabled\".",
}

# EDGE-00-000019 | V-235736 | CAT II | machine
_m_edge_00_000019(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "ImportOpenTabs") == 0
}

missing_edge_00_000019 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000019 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "ImportOpenTabs", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000019 := false

machine_edge_00_000019 if _m_edge_00_000019(input.registry)

default pass_edge_00_000019 := false

pass_edge_00_000019 if {
	count(missing_edge_00_000019) == 0
	count(invalid_edge_00_000019) == 0
	machine_edge_00_000019
}

status_edge_00_000019 := "Not_a_Finding" if pass_edge_00_000019

else := "Open" if count(missing_edge_00_000019) > 0

else := "Open" if count(invalid_edge_00_000019) > 0

else := "Open"

detail_edge_00_000019 := "EDGE-00-000019: Not_a_Finding" if pass_edge_00_000019

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000019", concat(", ", missing_edge_00_000019)]) if count(missing_edge_00_000019) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000019", concat("; ", invalid_edge_00_000019)]) if count(invalid_edge_00_000019) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000019", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ImportOpenTabs must be REG_DWORD 0"])

finding_edge_00_000019 := {
	"vuln_id": "V-235736",
	"stig_id": "EDGE-00-000019",
	"severity": "CAT II",
	"rule_title": "Importing of open tabs must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000019,
	"detail": detail_edge_00_000019,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow importing of open tabs\" to \"disabled\".",
}

# EDGE-00-000020 | V-235737 | CAT II | machine
_m_edge_00_000020(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "ImportPaymentInfo") == 0
}

missing_edge_00_000020 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000020 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "ImportPaymentInfo", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000020 := false

machine_edge_00_000020 if _m_edge_00_000020(input.registry)

default pass_edge_00_000020 := false

pass_edge_00_000020 if {
	count(missing_edge_00_000020) == 0
	count(invalid_edge_00_000020) == 0
	machine_edge_00_000020
}

status_edge_00_000020 := "Not_a_Finding" if pass_edge_00_000020

else := "Open" if count(missing_edge_00_000020) > 0

else := "Open" if count(invalid_edge_00_000020) > 0

else := "Open"

detail_edge_00_000020 := "EDGE-00-000020: Not_a_Finding" if pass_edge_00_000020

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000020", concat(", ", missing_edge_00_000020)]) if count(missing_edge_00_000020) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000020", concat("; ", invalid_edge_00_000020)]) if count(invalid_edge_00_000020) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000020", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ImportPaymentInfo must be REG_DWORD 0"])

finding_edge_00_000020 := {
	"vuln_id": "V-235737",
	"stig_id": "EDGE-00-000020",
	"severity": "CAT II",
	"rule_title": "Importing of payment info must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000020,
	"detail": detail_edge_00_000020,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow importing of payment info\" to \"disabled\".",
}

# EDGE-00-000021 | V-235738 | CAT II | machine
_m_edge_00_000021(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "ImportSavedPasswords") == 0
}

missing_edge_00_000021 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000021 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "ImportSavedPasswords", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000021 := false

machine_edge_00_000021 if _m_edge_00_000021(input.registry)

default pass_edge_00_000021 := false

pass_edge_00_000021 if {
	count(missing_edge_00_000021) == 0
	count(invalid_edge_00_000021) == 0
	machine_edge_00_000021
}

status_edge_00_000021 := "Not_a_Finding" if pass_edge_00_000021

else := "Open" if count(missing_edge_00_000021) > 0

else := "Open" if count(invalid_edge_00_000021) > 0

else := "Open"

detail_edge_00_000021 := "EDGE-00-000021: Not_a_Finding" if pass_edge_00_000021

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000021", concat(", ", missing_edge_00_000021)]) if count(missing_edge_00_000021) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000021", concat("; ", invalid_edge_00_000021)]) if count(invalid_edge_00_000021) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000021", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ImportSavedPasswords must be REG_DWORD 0"])

finding_edge_00_000021 := {
	"vuln_id": "V-235738",
	"stig_id": "EDGE-00-000021",
	"severity": "CAT II",
	"rule_title": "Importing of saved passwords must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000021,
	"detail": detail_edge_00_000021,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow importing of saved passwords\" to \"disabled\".",
}

# EDGE-00-000022 | V-235739 | CAT II | machine
_m_edge_00_000022(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "ImportSearchEngine") == 0
}

missing_edge_00_000022 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000022 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "ImportSearchEngine", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000022 := false

machine_edge_00_000022 if _m_edge_00_000022(input.registry)

default pass_edge_00_000022 := false

pass_edge_00_000022 if {
	count(missing_edge_00_000022) == 0
	count(invalid_edge_00_000022) == 0
	machine_edge_00_000022
}

status_edge_00_000022 := "Not_a_Finding" if pass_edge_00_000022

else := "Open" if count(missing_edge_00_000022) > 0

else := "Open" if count(invalid_edge_00_000022) > 0

else := "Open"

detail_edge_00_000022 := "EDGE-00-000022: Not_a_Finding" if pass_edge_00_000022

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000022", concat(", ", missing_edge_00_000022)]) if count(missing_edge_00_000022) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000022", concat("; ", invalid_edge_00_000022)]) if count(invalid_edge_00_000022) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000022", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ImportSearchEngine must be REG_DWORD 0"])

finding_edge_00_000022 := {
	"vuln_id": "V-235739",
	"stig_id": "EDGE-00-000022",
	"severity": "CAT II",
	"rule_title": "Importing of search engine settings must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000022,
	"detail": detail_edge_00_000022,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow importing of search engine settings\" to \"disabled\".",
}

# EDGE-00-000023 | V-235740 | CAT II | machine
_m_edge_00_000023(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "ImportShortcuts") == 0
}

missing_edge_00_000023 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000023 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "ImportShortcuts", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000023 := false

machine_edge_00_000023 if _m_edge_00_000023(input.registry)

default pass_edge_00_000023 := false

pass_edge_00_000023 if {
	count(missing_edge_00_000023) == 0
	count(invalid_edge_00_000023) == 0
	machine_edge_00_000023
}

status_edge_00_000023 := "Not_a_Finding" if pass_edge_00_000023

else := "Open" if count(missing_edge_00_000023) > 0

else := "Open" if count(invalid_edge_00_000023) > 0

else := "Open"

detail_edge_00_000023 := "EDGE-00-000023: Not_a_Finding" if pass_edge_00_000023

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000023", concat(", ", missing_edge_00_000023)]) if count(missing_edge_00_000023) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000023", concat("; ", invalid_edge_00_000023)]) if count(invalid_edge_00_000023) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000023", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ImportShortcuts must be REG_DWORD 0"])

finding_edge_00_000023 := {
	"vuln_id": "V-235740",
	"stig_id": "EDGE-00-000023",
	"severity": "CAT II",
	"rule_title": "Importing of shortcuts must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000023,
	"detail": detail_edge_00_000023,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow importing of shortcuts\" to \"disabled\".",
}

# EDGE-00-000024 | V-235741 | CAT II | machine
_m_edge_00_000024(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "AutoplayAllowed") == 0
}

missing_edge_00_000024 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000024 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "AutoplayAllowed", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000024 := false

machine_edge_00_000024 if _m_edge_00_000024(input.registry)

default pass_edge_00_000024 := false

pass_edge_00_000024 if {
	count(missing_edge_00_000024) == 0
	count(invalid_edge_00_000024) == 0
	machine_edge_00_000024
}

status_edge_00_000024 := "Not_a_Finding" if pass_edge_00_000024

else := "Open" if count(missing_edge_00_000024) > 0

else := "Open" if count(invalid_edge_00_000024) > 0

else := "Open"

detail_edge_00_000024 := "EDGE-00-000024: Not_a_Finding" if pass_edge_00_000024

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000024", concat(", ", missing_edge_00_000024)]) if count(missing_edge_00_000024) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000024", concat("; ", invalid_edge_00_000024)]) if count(invalid_edge_00_000024) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000024", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\AutoplayAllowed must be REG_DWORD 0"])

finding_edge_00_000024 := {
	"vuln_id": "V-235741",
	"stig_id": "EDGE-00-000024",
	"severity": "CAT II",
	"rule_title": "AutoplayAllowed must be set to disabled.",
	"check_type": "machine",
	"status": status_edge_00_000024,
	"detail": detail_edge_00_000024,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow media autoplay for websites\" to \"disabled\".",
}

# EDGE-00-000025 | V-235742 | CAT II | machine
_m_edge_00_000025(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "DefaultWebUsbGuardSetting") == 2
}

missing_edge_00_000025 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000025 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "DefaultWebUsbGuardSetting", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000025 := false

machine_edge_00_000025 if _m_edge_00_000025(input.registry)

default pass_edge_00_000025 := false

pass_edge_00_000025 if {
	count(missing_edge_00_000025) == 0
	count(invalid_edge_00_000025) == 0
	machine_edge_00_000025
}

status_edge_00_000025 := "Not_a_Finding" if pass_edge_00_000025

else := "Open" if count(missing_edge_00_000025) > 0

else := "Open" if count(invalid_edge_00_000025) > 0

else := "Open"

detail_edge_00_000025 := "EDGE-00-000025: Not_a_Finding" if pass_edge_00_000025

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000025", concat(", ", missing_edge_00_000025)]) if count(missing_edge_00_000025) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000025", concat("; ", invalid_edge_00_000025)]) if count(invalid_edge_00_000025) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000025", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\DefaultWebUsbGuardSetting must be REG_DWORD 2"])

finding_edge_00_000025 := {
	"vuln_id": "V-235742",
	"stig_id": "EDGE-00-000025",
	"severity": "CAT II",
	"rule_title": "WebUSB must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000025,
	"detail": detail_edge_00_000025,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Content settings/Control use of the WebUSB API\" to enabled\" and select \"Do not allow any site to request access to USB devices via the WebUSB API\".",
}

# EDGE-00-000026 | V-235743 | CAT II | machine
_m_edge_00_000026(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "EnableMediaRouter") == 0
}

missing_edge_00_000026 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000026 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "EnableMediaRouter", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000026 := false

machine_edge_00_000026 if _m_edge_00_000026(input.registry)

default pass_edge_00_000026 := false

pass_edge_00_000026 if {
	count(missing_edge_00_000026) == 0
	count(invalid_edge_00_000026) == 0
	machine_edge_00_000026
}

status_edge_00_000026 := "Not_a_Finding" if pass_edge_00_000026

else := "Open" if count(missing_edge_00_000026) > 0

else := "Open" if count(invalid_edge_00_000026) > 0

else := "Open"

detail_edge_00_000026 := "EDGE-00-000026: Not_a_Finding" if pass_edge_00_000026

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000026", concat(", ", missing_edge_00_000026)]) if count(missing_edge_00_000026) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000026", concat("; ", invalid_edge_00_000026)]) if count(invalid_edge_00_000026) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000026", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\EnableMediaRouter must be REG_DWORD 0"])

finding_edge_00_000026 := {
	"vuln_id": "V-235743",
	"stig_id": "EDGE-00-000026",
	"severity": "CAT II",
	"rule_title": "Google Cast must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000026,
	"detail": detail_edge_00_000026,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Cast/Enable Google Cast\" to \"disabled\".",
}

# EDGE-00-000027 | V-235744 | CAT II | machine
_m_edge_00_000027(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "DefaultWebBluetoothGuardSetting") == 2
}

missing_edge_00_000027 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000027 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "DefaultWebBluetoothGuardSetting", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000027 := false

machine_edge_00_000027 if _m_edge_00_000027(input.registry)

default pass_edge_00_000027 := false

pass_edge_00_000027 if {
	count(missing_edge_00_000027) == 0
	count(invalid_edge_00_000027) == 0
	machine_edge_00_000027
}

status_edge_00_000027 := "Not_a_Finding" if pass_edge_00_000027

else := "Open" if count(missing_edge_00_000027) > 0

else := "Open" if count(invalid_edge_00_000027) > 0

else := "Open"

detail_edge_00_000027 := "EDGE-00-000027: Not_a_Finding" if pass_edge_00_000027

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000027", concat(", ", missing_edge_00_000027)]) if count(missing_edge_00_000027) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000027", concat("; ", invalid_edge_00_000027)]) if count(invalid_edge_00_000027) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000027", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\DefaultWebBluetoothGuardSetting must be REG_DWORD 2"])

finding_edge_00_000027 := {
	"vuln_id": "V-235744",
	"stig_id": "EDGE-00-000027",
	"severity": "CAT II",
	"rule_title": "Web Bluetooth API must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000027,
	"detail": detail_edge_00_000027,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Content settings/Control use of the Web Bluetooth API\" to \"enabled\" with the option value set to \"Do not allow any site to request access to Bluetooth devices via the Web Bluetooth API.",
}

# EDGE-00-000028 | V-235745 | CAT II | machine
_m_edge_00_000028(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "AutofillCreditCardEnabled") == 0
}

missing_edge_00_000028 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000028 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "AutofillCreditCardEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000028 := false

machine_edge_00_000028 if _m_edge_00_000028(input.registry)

default pass_edge_00_000028 := false

pass_edge_00_000028 if {
	count(missing_edge_00_000028) == 0
	count(invalid_edge_00_000028) == 0
	machine_edge_00_000028
}

status_edge_00_000028 := "Not_a_Finding" if pass_edge_00_000028

else := "Open" if count(missing_edge_00_000028) > 0

else := "Open" if count(invalid_edge_00_000028) > 0

else := "Open"

detail_edge_00_000028 := "EDGE-00-000028: Not_a_Finding" if pass_edge_00_000028

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000028", concat(", ", missing_edge_00_000028)]) if count(missing_edge_00_000028) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000028", concat("; ", invalid_edge_00_000028)]) if count(invalid_edge_00_000028) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000028", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\AutofillCreditCardEnabled must be REG_DWORD 0"])

finding_edge_00_000028 := {
	"vuln_id": "V-235745",
	"stig_id": "EDGE-00-000028",
	"severity": "CAT II",
	"rule_title": "Autofill for Credit Cards must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000028,
	"detail": detail_edge_00_000028,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Enable AutoFill for credit cards\" to \"disabled\".",
}

# EDGE-00-000029 | V-235746 | CAT II | machine
_m_edge_00_000029(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "AutofillAddressEnabled") == 0
}

missing_edge_00_000029 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000029 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "AutofillAddressEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000029 := false

machine_edge_00_000029 if _m_edge_00_000029(input.registry)

default pass_edge_00_000029 := false

pass_edge_00_000029 if {
	count(missing_edge_00_000029) == 0
	count(invalid_edge_00_000029) == 0
	machine_edge_00_000029
}

status_edge_00_000029 := "Not_a_Finding" if pass_edge_00_000029

else := "Open" if count(missing_edge_00_000029) > 0

else := "Open" if count(invalid_edge_00_000029) > 0

else := "Open"

detail_edge_00_000029 := "EDGE-00-000029: Not_a_Finding" if pass_edge_00_000029

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000029", concat(", ", missing_edge_00_000029)]) if count(missing_edge_00_000029) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000029", concat("; ", invalid_edge_00_000029)]) if count(invalid_edge_00_000029) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000029", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\AutofillAddressEnabled must be REG_DWORD 0"])

finding_edge_00_000029 := {
	"vuln_id": "V-235746",
	"stig_id": "EDGE-00-000029",
	"severity": "CAT II",
	"rule_title": "Autofill for addresses must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000029,
	"detail": detail_edge_00_000029,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Enable AutoFill for addresses\" to \"disabled\".",
}

# EDGE-00-000030 | V-235747 | CAT II | machine
_m_edge_00_000030(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "EnableOnlineRevocationChecks") == 1
}

missing_edge_00_000030 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000030 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "EnableOnlineRevocationChecks", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000030 := false

machine_edge_00_000030 if _m_edge_00_000030(input.registry)

default pass_edge_00_000030 := false

pass_edge_00_000030 if {
	count(missing_edge_00_000030) == 0
	count(invalid_edge_00_000030) == 0
	machine_edge_00_000030
}

status_edge_00_000030 := "Not_a_Finding" if pass_edge_00_000030

else := "Open" if count(missing_edge_00_000030) > 0

else := "Open" if count(invalid_edge_00_000030) > 0

else := "Open"

detail_edge_00_000030 := "EDGE-00-000030: Not_a_Finding" if pass_edge_00_000030

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000030", concat(", ", missing_edge_00_000030)]) if count(missing_edge_00_000030) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000030", concat("; ", invalid_edge_00_000030)]) if count(invalid_edge_00_000030) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000030", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\EnableOnlineRevocationChecks must be REG_DWORD 1"])

finding_edge_00_000030 := {
	"vuln_id": "V-235747",
	"stig_id": "EDGE-00-000030",
	"severity": "CAT II",
	"rule_title": "Online revocation checks must be performed.",
	"check_type": "machine",
	"status": status_edge_00_000030,
	"detail": detail_edge_00_000030,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Enable online OCSP/CRL checks\" to \"Enabled\".",
}

# EDGE-00-000031 | V-235748 | CAT II | machine
_m_edge_00_000031(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "PersonalizationReportingEnabled") == 0
}

missing_edge_00_000031 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000031 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "PersonalizationReportingEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000031 := false

machine_edge_00_000031 if _m_edge_00_000031(input.registry)

default pass_edge_00_000031 := false

pass_edge_00_000031 if {
	count(missing_edge_00_000031) == 0
	count(invalid_edge_00_000031) == 0
	machine_edge_00_000031
}

status_edge_00_000031 := "Not_a_Finding" if pass_edge_00_000031

else := "Open" if count(missing_edge_00_000031) > 0

else := "Open" if count(invalid_edge_00_000031) > 0

else := "Open"

detail_edge_00_000031 := "EDGE-00-000031: Not_a_Finding" if pass_edge_00_000031

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000031", concat(", ", missing_edge_00_000031)]) if count(missing_edge_00_000031) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000031", concat("; ", invalid_edge_00_000031)]) if count(invalid_edge_00_000031) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000031", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\PersonalizationReportingEnabled must be REG_DWORD 0"])

finding_edge_00_000031 := {
	"vuln_id": "V-235748",
	"stig_id": "EDGE-00-000031",
	"severity": "CAT II",
	"rule_title": "Personalization of ads, search, and news by sending browsing history to Microsoft must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000031,
	"detail": detail_edge_00_000031,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow personalization of ads, search and news by sending browsing history to Microsoft\" to \"disabled\".",
}

# EDGE-00-000032 | V-235749 | CAT II | machine
_m_edge_00_000032(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "DefaultGeolocationSetting") == 2
}

missing_edge_00_000032 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000032 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "DefaultGeolocationSetting", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000032 := false

machine_edge_00_000032 if _m_edge_00_000032(input.registry)

default pass_edge_00_000032 := false

pass_edge_00_000032 if {
	count(missing_edge_00_000032) == 0
	count(invalid_edge_00_000032) == 0
	machine_edge_00_000032
}

status_edge_00_000032 := "Not_a_Finding" if pass_edge_00_000032

else := "Open" if count(missing_edge_00_000032) > 0

else := "Open" if count(invalid_edge_00_000032) > 0

else := "Open"

detail_edge_00_000032 := "EDGE-00-000032: Not_a_Finding" if pass_edge_00_000032

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000032", concat(", ", missing_edge_00_000032)]) if count(missing_edge_00_000032) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000032", concat("; ", invalid_edge_00_000032)]) if count(invalid_edge_00_000032) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000032", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\DefaultGeolocationSetting must be REG_DWORD 2"])

finding_edge_00_000032 := {
	"vuln_id": "V-235749",
	"stig_id": "EDGE-00-000032",
	"severity": "CAT II",
	"rule_title": "Site tracking of a user’s location must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000032,
	"detail": detail_edge_00_000032,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Content settings/Default geolocation setting\" to \"enabled\" and select \"Don't allow any site to track users' physical location\".",
}

# EDGE-00-000033 | V-235750 | CAT II | machine
_m_edge_00_000033(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "AllowDeletingBrowserHistory") == 0
}

missing_edge_00_000033 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000033 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "AllowDeletingBrowserHistory", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000033 := false

machine_edge_00_000033 if _m_edge_00_000033(input.registry)

default pass_edge_00_000033 := false

pass_edge_00_000033 if {
	count(missing_edge_00_000033) == 0
	count(invalid_edge_00_000033) == 0
	machine_edge_00_000033
}

status_edge_00_000033 := "Not_a_Finding" if pass_edge_00_000033

else := "Open" if count(missing_edge_00_000033) > 0

else := "Open" if count(invalid_edge_00_000033) > 0

else := "Open"

detail_edge_00_000033 := "EDGE-00-000033: Not_a_Finding" if pass_edge_00_000033

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000033", concat(", ", missing_edge_00_000033)]) if count(missing_edge_00_000033) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000033", concat("; ", invalid_edge_00_000033)]) if count(invalid_edge_00_000033) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000033", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\AllowDeletingBrowserHistory must be REG_DWORD 0"])

finding_edge_00_000033 := {
	"vuln_id": "V-235750",
	"stig_id": "EDGE-00-000033",
	"severity": "CAT II",
	"rule_title": "Browser history must be saved.",
	"check_type": "machine",
	"status": status_edge_00_000033,
	"detail": detail_edge_00_000033,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Enable deleting browser and download history\" to \"disabled\".",
}

# EDGE-00-000034 | V-235751 | CAT III | machine
_m_edge_00_000034(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "DeveloperToolsAvailability") == 2
}

missing_edge_00_000034 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000034 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "DeveloperToolsAvailability", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000034 := false

machine_edge_00_000034 if _m_edge_00_000034(input.registry)

default pass_edge_00_000034 := false

pass_edge_00_000034 if {
	count(missing_edge_00_000034) == 0
	count(invalid_edge_00_000034) == 0
	machine_edge_00_000034
}

status_edge_00_000034 := "Not_a_Finding" if pass_edge_00_000034

else := "Open" if count(missing_edge_00_000034) > 0

else := "Open" if count(invalid_edge_00_000034) > 0

else := "Open"

detail_edge_00_000034 := "EDGE-00-000034: Not_a_Finding" if pass_edge_00_000034

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000034", concat(", ", missing_edge_00_000034)]) if count(missing_edge_00_000034) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000034", concat("; ", invalid_edge_00_000034)]) if count(invalid_edge_00_000034) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000034", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\DeveloperToolsAvailability must be REG_DWORD 2"])

finding_edge_00_000034 := {
	"vuln_id": "V-235751",
	"stig_id": "EDGE-00-000034",
	"severity": "CAT III",
	"rule_title": "Edge development tools must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000034,
	"detail": detail_edge_00_000034,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Control where developer tools can be used\" to \"enabled\" and select \"Don't allow using the developer tools\".",
}

# EDGE-00-000036 | V-235752 | CAT III | machine
# Check text: policy must be Enabled (absent is a finding) and 0 is a finding; SIPRNet NA.
_m_edge_00_000036(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "DownloadRestrictions") != 0
}

_x_missing_edge_00_000036 contains "attest.system_on_siprnet" if lib.absent_path(["attest", "system_on_siprnet"])

_x_invalid_edge_00_000036 contains "attest.system_on_siprnet is not a boolean" if {
	not lib.absent_path(["attest", "system_on_siprnet"])
	not is_boolean(input.attest.system_on_siprnet)
}

missing_edge_00_000036 := array.concat(lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"]), sort([p | some p in _x_missing_edge_00_000036]))

invalid_edge_00_000036 := array.concat([m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "DownloadRestrictions", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])], sort([p | some p in _x_invalid_edge_00_000036]))

default machine_edge_00_000036 := false

machine_edge_00_000036 if _m_edge_00_000036(input.registry)

default pass_edge_00_000036 := false

pass_edge_00_000036 if {
	count(missing_edge_00_000036) == 0
	count(invalid_edge_00_000036) == 0
	machine_edge_00_000036
}

default na_edge_00_000036 := false

na_edge_00_000036 if input.attest.system_on_siprnet == true

status_edge_00_000036 := "Not_a_Finding" if pass_edge_00_000036

else := "Not_Applicable" if na_edge_00_000036

else := "Open" if count(missing_edge_00_000036) > 0

else := "Open" if count(invalid_edge_00_000036) > 0

else := "Open"

detail_edge_00_000036 := "EDGE-00-000036: Not_a_Finding" if pass_edge_00_000036

else := "EDGE-00-000036: Not_Applicable \u2014 the system is on the SIPRNet: the check text makes this rule Not Applicable" if na_edge_00_000036

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000036", concat(", ", missing_edge_00_000036)]) if count(missing_edge_00_000036) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000036", concat("; ", invalid_edge_00_000036)]) if count(invalid_edge_00_000036) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000036", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\DownloadRestrictions must exist and must not be REG_DWORD 0"])

finding_edge_00_000036 := {
	"vuln_id": "V-235752",
	"stig_id": "EDGE-00-000036",
	"severity": "CAT III",
	"rule_title": "Download restrictions must be configured.",
	"check_type": "machine",
	"status": status_edge_00_000036,
	"detail": detail_edge_00_000036,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow download restrictions\" to \"Enabled\" and select one of the following: \"BlockDangerousDownloads\", \"Block potentially dangerous or unwanted downloads\", \"BlockAllDownloads\", or \"BlockMaliciousDownloads\".",
}

# EDGE-00-000039 | V-235753 | CAT III | machine+attestation
# Check text: optional allow list.
_m_edge_00_000039(reg) if {
	_ := lib.entry(reg, "HKLM\\software\\policies\\microsoft\\edge\\popupsallowedforurls")
}

_p_edge_00_000039(reg) if {
	lib.list_unconfigured(reg, "HKLM\\software\\policies\\microsoft\\edge\\popupsallowedforurls")
}

missing_edge_00_000039 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge\\popupsallowedforurls"])

invalid_edge_00_000039 := [m | some p in ["HKLM\\software\\policies\\microsoft\\edge\\popupsallowedforurls"]; some m in lib.key_problems(input.registry, p)]

default machine_edge_00_000039 := false

machine_edge_00_000039 if _m_edge_00_000039(input.registry)

default passalt_edge_00_000039 := false

passalt_edge_00_000039 if _p_edge_00_000039(input.registry)

default pass_edge_00_000039 := false

pass_edge_00_000039 if {
	count(missing_edge_00_000039) == 0
	count(invalid_edge_00_000039) == 0
	machine_edge_00_000039
	input.attest.edge_00_000039_allowlist_entries_approved == true
}

pass_edge_00_000039 if {
	count(missing_edge_00_000039) == 0
	count(invalid_edge_00_000039) == 0
	passalt_edge_00_000039
}

status_edge_00_000039 := "Not_a_Finding" if pass_edge_00_000039

else := "Open" if count(missing_edge_00_000039) > 0

else := "Open" if count(invalid_edge_00_000039) > 0

else := "Open" if not machine_edge_00_000039

else := "Not_Reviewed"

detail_edge_00_000039 := "EDGE-00-000039: Not_a_Finding" if pass_edge_00_000039

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000039", concat(", ", missing_edge_00_000039)]) if count(missing_edge_00_000039) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000039", concat("; ", invalid_edge_00_000039)]) if count(invalid_edge_00_000039) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000039", "HKLM\\software\\policies\\microsoft\\edge\\popupsallowedforurls configured: its entries need the attested administrator approval"]) if not machine_edge_00_000039

else := "EDGE-00-000039: Not_Reviewed \u2014 input.attest.edge_00_000039_allowlist_entries_approved must be true: every site in PopupsAllowedForUrls is allowlisted (approved)"

finding_edge_00_000039 := {
	"vuln_id": "V-235753",
	"stig_id": "EDGE-00-000039",
	"severity": "CAT III",
	"rule_title": "URLs must be allowlisted for plugin use if used.",
	"check_type": "machine+attestation",
	"status": status_edge_00_000039,
	"detail": detail_edge_00_000039,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Content settings/Allow pop-up windows on specific sites\" to \"Enabled\". A list of allowlisted URLs may be specified here.",
}

# EDGE-00-000041 | V-235754 | CAT II | machine
# Check text: DISA's key path ends in \ExtensionInstallBlocklist\1: read as key ExtensionInstallBlocklist, value 1.
_m_edge_00_000041(reg) if {
	lib.sz(reg, "HKLM\\software\\policies\\microsoft\\edge\\extensioninstallblocklist", "1") == "*"
}

missing_edge_00_000041 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge\\extensioninstallblocklist"])

invalid_edge_00_000041 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge\\extensioninstallblocklist", "1", "sz"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000041 := false

machine_edge_00_000041 if _m_edge_00_000041(input.registry)

default pass_edge_00_000041 := false

pass_edge_00_000041 if {
	count(missing_edge_00_000041) == 0
	count(invalid_edge_00_000041) == 0
	machine_edge_00_000041
}

status_edge_00_000041 := "Not_a_Finding" if pass_edge_00_000041

else := "Open" if count(missing_edge_00_000041) > 0

else := "Open" if count(invalid_edge_00_000041) > 0

else := "Open"

detail_edge_00_000041 := "EDGE-00-000041: Not_a_Finding" if pass_edge_00_000041

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000041", concat(", ", missing_edge_00_000041)]) if count(missing_edge_00_000041) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000041", concat("; ", invalid_edge_00_000041)]) if count(invalid_edge_00_000041) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000041", "HKLM\\software\\policies\\microsoft\\edge\\extensioninstallblocklist\\1 must be REG_SZ \"*\""])

finding_edge_00_000041 := {
	"vuln_id": "V-235754",
	"stig_id": "EDGE-00-000041",
	"severity": "CAT II",
	"rule_title": "Extensions installation must be blocklisted by default.",
	"check_type": "machine",
	"status": status_edge_00_000041,
	"detail": detail_edge_00_000041,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Extensions/Control which extensions cannot be installed\" to \"Enabled\". A list of blocklisted extensions may then be specified.",
}

# EDGE-00-000042 | V-235755 | CAT III | machine+attestation
# Check text: optional allow list.
_m_edge_00_000042(reg) if {
	_ := lib.entry(reg, "HKLM\\software\\policies\\microsoft\\edge\\extensioninstallallowlist")
}

_p_edge_00_000042(reg) if {
	lib.list_unconfigured(reg, "HKLM\\software\\policies\\microsoft\\edge\\extensioninstallallowlist")
}

missing_edge_00_000042 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge\\extensioninstallallowlist"])

invalid_edge_00_000042 := [m | some p in ["HKLM\\software\\policies\\microsoft\\edge\\extensioninstallallowlist"]; some m in lib.key_problems(input.registry, p)]

default machine_edge_00_000042 := false

machine_edge_00_000042 if _m_edge_00_000042(input.registry)

default passalt_edge_00_000042 := false

passalt_edge_00_000042 if _p_edge_00_000042(input.registry)

default pass_edge_00_000042 := false

pass_edge_00_000042 if {
	count(missing_edge_00_000042) == 0
	count(invalid_edge_00_000042) == 0
	machine_edge_00_000042
	input.attest.edge_00_000042_allowlist_entries_approved == true
}

pass_edge_00_000042 if {
	count(missing_edge_00_000042) == 0
	count(invalid_edge_00_000042) == 0
	passalt_edge_00_000042
}

status_edge_00_000042 := "Not_a_Finding" if pass_edge_00_000042

else := "Open" if count(missing_edge_00_000042) > 0

else := "Open" if count(invalid_edge_00_000042) > 0

else := "Open" if not machine_edge_00_000042

else := "Not_Reviewed"

detail_edge_00_000042 := "EDGE-00-000042: Not_a_Finding" if pass_edge_00_000042

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000042", concat(", ", missing_edge_00_000042)]) if count(missing_edge_00_000042) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000042", concat("; ", invalid_edge_00_000042)]) if count(invalid_edge_00_000042) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000042", "HKLM\\software\\policies\\microsoft\\edge\\extensioninstallallowlist configured: its entries need the attested administrator approval"]) if not machine_edge_00_000042

else := "EDGE-00-000042: Not_Reviewed \u2014 input.attest.edge_00_000042_allowlist_entries_approved must be true: every extension ID in ExtensionInstallAllowlist is allowlisted (approved)"

finding_edge_00_000042 := {
	"vuln_id": "V-235755",
	"stig_id": "EDGE-00-000042",
	"severity": "CAT III",
	"rule_title": "Extensions that are approved for use must be allowlisted if used.",
	"check_type": "machine+attestation",
	"status": status_edge_00_000042,
	"detail": detail_edge_00_000042,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Extensions/Allow specific extensions to be installed\" to \"Enabled\". A list of allowlisted extensions may then be specified.",
}

# EDGE-00-000043 | V-235756 | CAT II | machine
_m_edge_00_000043(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "PasswordManagerEnabled") == 0
}

missing_edge_00_000043 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000043 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "PasswordManagerEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000043 := false

machine_edge_00_000043 if _m_edge_00_000043(input.registry)

default pass_edge_00_000043 := false

pass_edge_00_000043 if {
	count(missing_edge_00_000043) == 0
	count(invalid_edge_00_000043) == 0
	machine_edge_00_000043
}

status_edge_00_000043 := "Not_a_Finding" if pass_edge_00_000043

else := "Open" if count(missing_edge_00_000043) > 0

else := "Open" if count(invalid_edge_00_000043) > 0

else := "Open"

detail_edge_00_000043 := "EDGE-00-000043: Not_a_Finding" if pass_edge_00_000043

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000043", concat(", ", missing_edge_00_000043)]) if count(missing_edge_00_000043) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000043", concat("; ", invalid_edge_00_000043)]) if count(invalid_edge_00_000043) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000043", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\PasswordManagerEnabled must be REG_DWORD 0"])

finding_edge_00_000043 := {
	"vuln_id": "V-235756",
	"stig_id": "EDGE-00-000043",
	"severity": "CAT II",
	"rule_title": "The Password Manager must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000043,
	"detail": detail_edge_00_000043,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Password manager and protection/Enable saving passwords to the password manager\" to \"disabled\".",
}

# EDGE-00-000045 | V-235758 | CAT I | machine
# Check text: supported version: installed version against the vendor's oldest supported version.
_x_missing_edge_00_000045 contains "edge.version" if lib.absent_path(["edge", "version"])
_x_missing_edge_00_000045 contains "edge.oldest_supported_version" if lib.absent_path(["edge", "oldest_supported_version"])
_x_missing_edge_00_000045 contains "edge.oldest_supported_source" if lib.absent_path(["edge", "oldest_supported_source"])

_x_invalid_edge_00_000045 contains "edge.version is not a dotted version of 1 to 4 whole numbers" if {
	not lib.absent_path(["edge", "version"])
	not lib.version_parts(input.edge.version)
}

_x_invalid_edge_00_000045 contains "edge.oldest_supported_version is not a dotted version of 1 to 4 whole numbers" if {
	not lib.absent_path(["edge", "oldest_supported_version"])
	not lib.version_parts(input.edge.oldest_supported_version)
}

_x_invalid_edge_00_000045 contains "edge.oldest_supported_source is not a non-empty string naming the vendor data" if {
	not lib.absent_path(["edge", "oldest_supported_source"])
	not lib.nonempty_string(input.edge.oldest_supported_source)
}

missing_edge_00_000045 := array.concat([], sort([p | some p in _x_missing_edge_00_000045]))

invalid_edge_00_000045 := array.concat([], sort([p | some p in _x_invalid_edge_00_000045]))

default machine_edge_00_000045 := false

machine_edge_00_000045 if {
	lib.version_at_least(input.edge.version, input.edge.oldest_supported_version)
}

default pass_edge_00_000045 := false

pass_edge_00_000045 if {
	count(missing_edge_00_000045) == 0
	count(invalid_edge_00_000045) == 0
	machine_edge_00_000045
}

status_edge_00_000045 := "Not_a_Finding" if pass_edge_00_000045

else := "Open" if count(missing_edge_00_000045) > 0

else := "Open" if count(invalid_edge_00_000045) > 0

else := "Open"

detail_edge_00_000045 := "EDGE-00-000045: Not_a_Finding" if pass_edge_00_000045

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000045", concat(", ", missing_edge_00_000045)]) if count(missing_edge_00_000045) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000045", concat("; ", invalid_edge_00_000045)]) if count(invalid_edge_00_000045) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000045", "the installed Microsoft Edge version must be at or above the oldest version Microsoft supports"])

finding_edge_00_000045 := {
	"vuln_id": "V-235758",
	"stig_id": "EDGE-00-000045",
	"severity": "CAT I",
	"rule_title": "The version of Microsoft Edge running on the system must be a supported version.",
	"check_type": "machine",
	"status": status_edge_00_000045,
	"detail": detail_edge_00_000045,
	"fix_text": "Install a supported version of Edge.",
}

# EDGE-00-000047 | V-235760 | CAT II | machine
_m_edge_00_000047(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "SitePerProcess") == 1
}

missing_edge_00_000047 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000047 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "SitePerProcess", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000047 := false

machine_edge_00_000047 if _m_edge_00_000047(input.registry)

default pass_edge_00_000047 := false

pass_edge_00_000047 if {
	count(missing_edge_00_000047) == 0
	count(invalid_edge_00_000047) == 0
	machine_edge_00_000047
}

status_edge_00_000047 := "Not_a_Finding" if pass_edge_00_000047

else := "Open" if count(missing_edge_00_000047) > 0

else := "Open" if count(invalid_edge_00_000047) > 0

else := "Open"

detail_edge_00_000047 := "EDGE-00-000047: Not_a_Finding" if pass_edge_00_000047

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000047", concat(", ", missing_edge_00_000047)]) if count(missing_edge_00_000047) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000047", concat("; ", invalid_edge_00_000047)]) if count(invalid_edge_00_000047) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000047", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\SitePerProcess must be REG_DWORD 1"])

finding_edge_00_000047 := {
	"vuln_id": "V-235760",
	"stig_id": "EDGE-00-000047",
	"severity": "CAT II",
	"rule_title": "Site isolation for every site must be enabled.",
	"check_type": "machine",
	"status": status_edge_00_000047,
	"detail": detail_edge_00_000047,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Enable site isolation for every site\" to \"enabled\".",
}

# EDGE-00-000048 | V-235761 | CAT II | machine
# Check text: REG_SZ.
_m_edge_00_000048(reg) if {
	lib.sz(reg, "HKLM\\software\\policies\\microsoft\\edge", "AuthSchemes") == "ntlm,negotiate"
}

missing_edge_00_000048 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000048 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "AuthSchemes", "sz"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000048 := false

machine_edge_00_000048 if _m_edge_00_000048(input.registry)

default pass_edge_00_000048 := false

pass_edge_00_000048 if {
	count(missing_edge_00_000048) == 0
	count(invalid_edge_00_000048) == 0
	machine_edge_00_000048
}

status_edge_00_000048 := "Not_a_Finding" if pass_edge_00_000048

else := "Open" if count(missing_edge_00_000048) > 0

else := "Open" if count(invalid_edge_00_000048) > 0

else := "Open"

detail_edge_00_000048 := "EDGE-00-000048: Not_a_Finding" if pass_edge_00_000048

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000048", concat(", ", missing_edge_00_000048)]) if count(missing_edge_00_000048) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000048", concat("; ", invalid_edge_00_000048)]) if count(invalid_edge_00_000048) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000048", "HKLM\\software\\policies\\microsoft\\edge\\AuthSchemes must be REG_SZ \"ntlm,negotiate\""])

finding_edge_00_000048 := {
	"vuln_id": "V-235761",
	"stig_id": "EDGE-00-000048",
	"severity": "CAT II",
	"rule_title": "Supported authentication schemes must be configured.",
	"check_type": "machine",
	"status": status_edge_00_000048,
	"detail": detail_edge_00_000048,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/HTTP authentication/Supported authentication schemes\" to \"ntlm,negotiate\".",
}

# EDGE-00-000050 | V-235763 | CAT II | machine
# Check text: SIPRNet NA.
_m_edge_00_000050(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "SmartScreenEnabled") == 1
}

_x_missing_edge_00_000050 contains "attest.system_on_siprnet" if lib.absent_path(["attest", "system_on_siprnet"])

_x_invalid_edge_00_000050 contains "attest.system_on_siprnet is not a boolean" if {
	not lib.absent_path(["attest", "system_on_siprnet"])
	not is_boolean(input.attest.system_on_siprnet)
}

missing_edge_00_000050 := array.concat(lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"]), sort([p | some p in _x_missing_edge_00_000050]))

invalid_edge_00_000050 := array.concat([m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "SmartScreenEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])], sort([p | some p in _x_invalid_edge_00_000050]))

default machine_edge_00_000050 := false

machine_edge_00_000050 if _m_edge_00_000050(input.registry)

default pass_edge_00_000050 := false

pass_edge_00_000050 if {
	count(missing_edge_00_000050) == 0
	count(invalid_edge_00_000050) == 0
	machine_edge_00_000050
}

default na_edge_00_000050 := false

na_edge_00_000050 if input.attest.system_on_siprnet == true

status_edge_00_000050 := "Not_a_Finding" if pass_edge_00_000050

else := "Not_Applicable" if na_edge_00_000050

else := "Open" if count(missing_edge_00_000050) > 0

else := "Open" if count(invalid_edge_00_000050) > 0

else := "Open"

detail_edge_00_000050 := "EDGE-00-000050: Not_a_Finding" if pass_edge_00_000050

else := "EDGE-00-000050: Not_Applicable \u2014 the system is on the SIPRNet: the check text makes this rule Not Applicable" if na_edge_00_000050

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000050", concat(", ", missing_edge_00_000050)]) if count(missing_edge_00_000050) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000050", concat("; ", invalid_edge_00_000050)]) if count(invalid_edge_00_000050) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000050", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\SmartScreenEnabled must be REG_DWORD 1"])

finding_edge_00_000050 := {
	"vuln_id": "V-235763",
	"stig_id": "EDGE-00-000050",
	"severity": "CAT II",
	"rule_title": "Microsoft Defender SmartScreen must be enabled.",
	"check_type": "machine",
	"status": status_edge_00_000050,
	"detail": detail_edge_00_000050,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/SmartScreen settings/Configure Microsoft Defender SmartScreen\" to \"Enabled\".",
}

# EDGE-00-000051 | V-235764 | CAT II | machine
# Check text: SIPRNet NA.
_m_edge_00_000051(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "SmartScreenPuaEnabled") == 1
}

_x_missing_edge_00_000051 contains "attest.system_on_siprnet" if lib.absent_path(["attest", "system_on_siprnet"])

_x_invalid_edge_00_000051 contains "attest.system_on_siprnet is not a boolean" if {
	not lib.absent_path(["attest", "system_on_siprnet"])
	not is_boolean(input.attest.system_on_siprnet)
}

missing_edge_00_000051 := array.concat(lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"]), sort([p | some p in _x_missing_edge_00_000051]))

invalid_edge_00_000051 := array.concat([m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "SmartScreenPuaEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])], sort([p | some p in _x_invalid_edge_00_000051]))

default machine_edge_00_000051 := false

machine_edge_00_000051 if _m_edge_00_000051(input.registry)

default pass_edge_00_000051 := false

pass_edge_00_000051 if {
	count(missing_edge_00_000051) == 0
	count(invalid_edge_00_000051) == 0
	machine_edge_00_000051
}

default na_edge_00_000051 := false

na_edge_00_000051 if input.attest.system_on_siprnet == true

status_edge_00_000051 := "Not_a_Finding" if pass_edge_00_000051

else := "Not_Applicable" if na_edge_00_000051

else := "Open" if count(missing_edge_00_000051) > 0

else := "Open" if count(invalid_edge_00_000051) > 0

else := "Open"

detail_edge_00_000051 := "EDGE-00-000051: Not_a_Finding" if pass_edge_00_000051

else := "EDGE-00-000051: Not_Applicable \u2014 the system is on the SIPRNet: the check text makes this rule Not Applicable" if na_edge_00_000051

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000051", concat(", ", missing_edge_00_000051)]) if count(missing_edge_00_000051) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000051", concat("; ", invalid_edge_00_000051)]) if count(invalid_edge_00_000051) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000051", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\SmartScreenPuaEnabled must be REG_DWORD 1"])

finding_edge_00_000051 := {
	"vuln_id": "V-235764",
	"stig_id": "EDGE-00-000051",
	"severity": "CAT II",
	"rule_title": "Microsoft Defender SmartScreen must be configured to block potentially unwanted apps.",
	"check_type": "machine",
	"status": status_edge_00_000051,
	"detail": detail_edge_00_000051,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/SmartScreen settings/Configure Microsoft Defender SmartScreen to block potentially unwanted apps\" to \"Enabled\".",
}

# EDGE-00-000052 | V-235765 | CAT III | machine
_m_edge_00_000052(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "PromptForDownloadLocation") == 1
}

missing_edge_00_000052 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000052 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "PromptForDownloadLocation", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000052 := false

machine_edge_00_000052 if _m_edge_00_000052(input.registry)

default pass_edge_00_000052 := false

pass_edge_00_000052 if {
	count(missing_edge_00_000052) == 0
	count(invalid_edge_00_000052) == 0
	machine_edge_00_000052
}

status_edge_00_000052 := "Not_a_Finding" if pass_edge_00_000052

else := "Open" if count(missing_edge_00_000052) > 0

else := "Open" if count(invalid_edge_00_000052) > 0

else := "Open"

detail_edge_00_000052 := "EDGE-00-000052: Not_a_Finding" if pass_edge_00_000052

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000052", concat(", ", missing_edge_00_000052)]) if count(missing_edge_00_000052) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000052", concat("; ", invalid_edge_00_000052)]) if count(invalid_edge_00_000052) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000052", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\PromptForDownloadLocation must be REG_DWORD 1"])

finding_edge_00_000052 := {
	"vuln_id": "V-235765",
	"stig_id": "EDGE-00-000052",
	"severity": "CAT III",
	"rule_title": "The download location prompt must be configured.",
	"check_type": "machine",
	"status": status_edge_00_000052,
	"detail": detail_edge_00_000052,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Ask where to save downloaded files\" to \"enabled\".",
}

# EDGE-00-000054 | V-235766 | CAT II | machine
# Check text: alternatives: 2 or 3.
_m_edge_00_000054(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "TrackingPrevention") in {2, 3}
}

missing_edge_00_000054 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000054 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "TrackingPrevention", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000054 := false

machine_edge_00_000054 if _m_edge_00_000054(input.registry)

default pass_edge_00_000054 := false

pass_edge_00_000054 if {
	count(missing_edge_00_000054) == 0
	count(invalid_edge_00_000054) == 0
	machine_edge_00_000054
}

status_edge_00_000054 := "Not_a_Finding" if pass_edge_00_000054

else := "Open" if count(missing_edge_00_000054) > 0

else := "Open" if count(invalid_edge_00_000054) > 0

else := "Open"

detail_edge_00_000054 := "EDGE-00-000054: Not_a_Finding" if pass_edge_00_000054

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000054", concat(", ", missing_edge_00_000054)]) if count(missing_edge_00_000054) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000054", concat("; ", invalid_edge_00_000054)]) if count(invalid_edge_00_000054) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000054", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\TrackingPrevention must be REG_DWORD 2 or 3"])

finding_edge_00_000054 := {
	"vuln_id": "V-235766",
	"stig_id": "EDGE-00-000054",
	"severity": "CAT II",
	"rule_title": "Tracking of browsing activity must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000054,
	"detail": detail_edge_00_000054,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Block tracking of users' web-browsing activity\" to \"Balanced\" or \"Strict\".",
}

# EDGE-00-000055 | V-235767 | CAT II | machine
_m_edge_00_000055(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "PaymentMethodQueryEnabled") == 0
}

missing_edge_00_000055 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000055 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "PaymentMethodQueryEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000055 := false

machine_edge_00_000055 if _m_edge_00_000055(input.registry)

default pass_edge_00_000055 := false

pass_edge_00_000055 if {
	count(missing_edge_00_000055) == 0
	count(invalid_edge_00_000055) == 0
	machine_edge_00_000055
}

status_edge_00_000055 := "Not_a_Finding" if pass_edge_00_000055

else := "Open" if count(missing_edge_00_000055) > 0

else := "Open" if count(invalid_edge_00_000055) > 0

else := "Open"

detail_edge_00_000055 := "EDGE-00-000055: Not_a_Finding" if pass_edge_00_000055

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000055", concat(", ", missing_edge_00_000055)]) if count(missing_edge_00_000055) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000055", concat("; ", invalid_edge_00_000055)]) if count(invalid_edge_00_000055) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000055", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\PaymentMethodQueryEnabled must be REG_DWORD 0"])

finding_edge_00_000055 := {
	"vuln_id": "V-235767",
	"stig_id": "EDGE-00-000055",
	"severity": "CAT II",
	"rule_title": "A website's ability to query for payment methods must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000055,
	"detail": detail_edge_00_000055,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow websites to query for available payment methods\" to \"disabled\".",
}

# EDGE-00-000056 | V-235768 | CAT II | machine
_m_edge_00_000056(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "AlternateErrorPagesEnabled") == 0
}

missing_edge_00_000056 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000056 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "AlternateErrorPagesEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000056 := false

machine_edge_00_000056 if _m_edge_00_000056(input.registry)

default pass_edge_00_000056 := false

pass_edge_00_000056 if {
	count(missing_edge_00_000056) == 0
	count(invalid_edge_00_000056) == 0
	machine_edge_00_000056
}

status_edge_00_000056 := "Not_a_Finding" if pass_edge_00_000056

else := "Open" if count(missing_edge_00_000056) > 0

else := "Open" if count(invalid_edge_00_000056) > 0

else := "Open"

detail_edge_00_000056 := "EDGE-00-000056: Not_a_Finding" if pass_edge_00_000056

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000056", concat(", ", missing_edge_00_000056)]) if count(missing_edge_00_000056) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000056", concat("; ", invalid_edge_00_000056)]) if count(invalid_edge_00_000056) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000056", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\AlternateErrorPagesEnabled must be REG_DWORD 0"])

finding_edge_00_000056 := {
	"vuln_id": "V-235768",
	"stig_id": "EDGE-00-000056",
	"severity": "CAT II",
	"rule_title": "Suggestions of similar web pages in the event of a navigation error must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000056,
	"detail": detail_edge_00_000056,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Suggest similar pages when a webpage can't be found\" to \"Disabled\".",
}

# EDGE-00-000057 | V-235769 | CAT II | machine
_m_edge_00_000057(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "UserFeedbackAllowed") == 0
}

missing_edge_00_000057 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000057 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "UserFeedbackAllowed", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000057 := false

machine_edge_00_000057 if _m_edge_00_000057(input.registry)

default pass_edge_00_000057 := false

pass_edge_00_000057 if {
	count(missing_edge_00_000057) == 0
	count(invalid_edge_00_000057) == 0
	machine_edge_00_000057
}

status_edge_00_000057 := "Not_a_Finding" if pass_edge_00_000057

else := "Open" if count(missing_edge_00_000057) > 0

else := "Open" if count(invalid_edge_00_000057) > 0

else := "Open"

detail_edge_00_000057 := "EDGE-00-000057: Not_a_Finding" if pass_edge_00_000057

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000057", concat(", ", missing_edge_00_000057)]) if count(missing_edge_00_000057) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000057", concat("; ", invalid_edge_00_000057)]) if count(invalid_edge_00_000057) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000057", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\UserFeedbackAllowed must be REG_DWORD 0"])

finding_edge_00_000057 := {
	"vuln_id": "V-235769",
	"stig_id": "EDGE-00-000057",
	"severity": "CAT II",
	"rule_title": "User feedback must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000057,
	"detail": detail_edge_00_000057,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow user feedback\" to \"disabled\".",
}

# EDGE-00-000058 | V-235770 | CAT II | machine
_m_edge_00_000058(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "EdgeCollectionsEnabled") == 0
}

missing_edge_00_000058 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000058 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "EdgeCollectionsEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000058 := false

machine_edge_00_000058 if _m_edge_00_000058(input.registry)

default pass_edge_00_000058 := false

pass_edge_00_000058 if {
	count(missing_edge_00_000058) == 0
	count(invalid_edge_00_000058) == 0
	machine_edge_00_000058
}

status_edge_00_000058 := "Not_a_Finding" if pass_edge_00_000058

else := "Open" if count(missing_edge_00_000058) > 0

else := "Open" if count(invalid_edge_00_000058) > 0

else := "Open"

detail_edge_00_000058 := "EDGE-00-000058: Not_a_Finding" if pass_edge_00_000058

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000058", concat(", ", missing_edge_00_000058)]) if count(missing_edge_00_000058) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000058", concat("; ", invalid_edge_00_000058)]) if count(invalid_edge_00_000058) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000058", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\EdgeCollectionsEnabled must be REG_DWORD 0"])

finding_edge_00_000058 := {
	"vuln_id": "V-235770",
	"stig_id": "EDGE-00-000058",
	"severity": "CAT II",
	"rule_title": "The collections feature must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000058,
	"detail": detail_edge_00_000058,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Enable the Collections feature\" to \"Disabled\".",
}

# EDGE-00-000059 | V-235771 | CAT II | machine
_m_edge_00_000059(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "ConfigureShare") == 1
}

missing_edge_00_000059 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000059 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "ConfigureShare", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000059 := false

machine_edge_00_000059 if _m_edge_00_000059(input.registry)

default pass_edge_00_000059 := false

pass_edge_00_000059 if {
	count(missing_edge_00_000059) == 0
	count(invalid_edge_00_000059) == 0
	machine_edge_00_000059
}

status_edge_00_000059 := "Not_a_Finding" if pass_edge_00_000059

else := "Open" if count(missing_edge_00_000059) > 0

else := "Open" if count(invalid_edge_00_000059) > 0

else := "Open"

detail_edge_00_000059 := "EDGE-00-000059: Not_a_Finding" if pass_edge_00_000059

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000059", concat(", ", missing_edge_00_000059)]) if count(missing_edge_00_000059) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000059", concat("; ", invalid_edge_00_000059)]) if count(invalid_edge_00_000059) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000059", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ConfigureShare must be REG_DWORD 1"])

finding_edge_00_000059 := {
	"vuln_id": "V-235771",
	"stig_id": "EDGE-00-000059",
	"severity": "CAT II",
	"rule_title": "The Share Experience feature must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000059,
	"detail": detail_edge_00_000059,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Configure the Share experience\" to \"Don't allow using the Share experience\".",
}

# EDGE-00-000060 | V-235772 | CAT II | machine
_m_edge_00_000060(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "BrowserGuestModeEnabled") == 0
}

missing_edge_00_000060 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000060 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "BrowserGuestModeEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000060 := false

machine_edge_00_000060 if _m_edge_00_000060(input.registry)

default pass_edge_00_000060 := false

pass_edge_00_000060 if {
	count(missing_edge_00_000060) == 0
	count(invalid_edge_00_000060) == 0
	machine_edge_00_000060
}

status_edge_00_000060 := "Not_a_Finding" if pass_edge_00_000060

else := "Open" if count(missing_edge_00_000060) > 0

else := "Open" if count(invalid_edge_00_000060) > 0

else := "Open"

detail_edge_00_000060 := "EDGE-00-000060: Not_a_Finding" if pass_edge_00_000060

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000060", concat(", ", missing_edge_00_000060)]) if count(missing_edge_00_000060) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000060", concat("; ", invalid_edge_00_000060)]) if count(invalid_edge_00_000060) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000060", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\BrowserGuestModeEnabled must be REG_DWORD 0"])

finding_edge_00_000060 := {
	"vuln_id": "V-235772",
	"stig_id": "EDGE-00-000060",
	"severity": "CAT II",
	"rule_title": "Guest mode must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000060,
	"detail": detail_edge_00_000060,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Enable guest mode\" to \"disabled\".",
}

# EDGE-00-000061 | V-235773 | CAT II | machine
_m_edge_00_000061(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "RelaunchNotification") == 2
}

missing_edge_00_000061 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000061 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "RelaunchNotification", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000061 := false

machine_edge_00_000061 if _m_edge_00_000061(input.registry)

default pass_edge_00_000061 := false

pass_edge_00_000061 if {
	count(missing_edge_00_000061) == 0
	count(invalid_edge_00_000061) == 0
	machine_edge_00_000061
}

status_edge_00_000061 := "Not_a_Finding" if pass_edge_00_000061

else := "Open" if count(missing_edge_00_000061) > 0

else := "Open" if count(invalid_edge_00_000061) > 0

else := "Open"

detail_edge_00_000061 := "EDGE-00-000061: Not_a_Finding" if pass_edge_00_000061

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000061", concat(", ", missing_edge_00_000061)]) if count(missing_edge_00_000061) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000061", concat("; ", invalid_edge_00_000061)]) if count(invalid_edge_00_000061) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000061", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\RelaunchNotification must be REG_DWORD 2"])

finding_edge_00_000061 := {
	"vuln_id": "V-235773",
	"stig_id": "EDGE-00-000061",
	"severity": "CAT II",
	"rule_title": "Relaunch notification must be required.",
	"check_type": "machine",
	"status": status_edge_00_000061,
	"detail": detail_edge_00_000061,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Notify a user that a browser restart is recommended or required for pending updates\" web-browsing activity to \"Required\".",
}

# EDGE-00-000062 | V-235774 | CAT II | machine
_m_edge_00_000062(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "BuiltInDnsClientEnabled") == 0
}

missing_edge_00_000062 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000062 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "BuiltInDnsClientEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000062 := false

machine_edge_00_000062 if _m_edge_00_000062(input.registry)

default pass_edge_00_000062 := false

pass_edge_00_000062 if {
	count(missing_edge_00_000062) == 0
	count(invalid_edge_00_000062) == 0
	machine_edge_00_000062
}

status_edge_00_000062 := "Not_a_Finding" if pass_edge_00_000062

else := "Open" if count(missing_edge_00_000062) > 0

else := "Open" if count(invalid_edge_00_000062) > 0

else := "Open"

detail_edge_00_000062 := "EDGE-00-000062: Not_a_Finding" if pass_edge_00_000062

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000062", concat(", ", missing_edge_00_000062)]) if count(missing_edge_00_000062) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000062", concat("; ", invalid_edge_00_000062)]) if count(invalid_edge_00_000062) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000062", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\BuiltInDnsClientEnabled must be REG_DWORD 0"])

finding_edge_00_000062 := {
	"vuln_id": "V-235774",
	"stig_id": "EDGE-00-000062",
	"severity": "CAT II",
	"rule_title": "The built-in DNS client must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000062,
	"detail": detail_edge_00_000062,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Use built-in DNS client\" to \"disabled\".",
}

# EDGE-00-000063 | V-246736 | CAT II | machine
_m_edge_00_000063(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "QuicAllowed") == 0
}

missing_edge_00_000063 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000063 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "QuicAllowed", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000063 := false

machine_edge_00_000063 if _m_edge_00_000063(input.registry)

default pass_edge_00_000063 := false

pass_edge_00_000063 if {
	count(missing_edge_00_000063) == 0
	count(invalid_edge_00_000063) == 0
	machine_edge_00_000063
}

status_edge_00_000063 := "Not_a_Finding" if pass_edge_00_000063

else := "Open" if count(missing_edge_00_000063) > 0

else := "Open" if count(invalid_edge_00_000063) > 0

else := "Open"

detail_edge_00_000063 := "EDGE-00-000063: Not_a_Finding" if pass_edge_00_000063

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000063", concat(", ", missing_edge_00_000063)]) if count(missing_edge_00_000063) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000063", concat("; ", invalid_edge_00_000063)]) if count(invalid_edge_00_000063) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000063", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\QuicAllowed must be REG_DWORD 0"])

finding_edge_00_000063 := {
	"vuln_id": "V-246736",
	"stig_id": "EDGE-00-000063",
	"severity": "CAT II",
	"rule_title": "Use of the QUIC protocol must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000063,
	"detail": detail_edge_00_000063,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow QUIC protocol\" to \"Disabled\".",
}

# EDGE-00-000064 | V-251694 | CAT III | machine+attestation
# Check text: optional allow list; SIPRNet NA.
_m_edge_00_000064(reg) if {
	_ := lib.entry(reg, "HKLM\\software\\policies\\microsoft\\edge\\autoplayallowlist")
}

_p_edge_00_000064(reg) if {
	lib.list_unconfigured(reg, "HKLM\\software\\policies\\microsoft\\edge\\autoplayallowlist")
}

_x_missing_edge_00_000064 contains "attest.system_on_siprnet" if lib.absent_path(["attest", "system_on_siprnet"])

_x_invalid_edge_00_000064 contains "attest.system_on_siprnet is not a boolean" if {
	not lib.absent_path(["attest", "system_on_siprnet"])
	not is_boolean(input.attest.system_on_siprnet)
}

missing_edge_00_000064 := array.concat(lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge\\autoplayallowlist"]), sort([p | some p in _x_missing_edge_00_000064]))

invalid_edge_00_000064 := array.concat([m | some p in ["HKLM\\software\\policies\\microsoft\\edge\\autoplayallowlist"]; some m in lib.key_problems(input.registry, p)], sort([p | some p in _x_invalid_edge_00_000064]))

default machine_edge_00_000064 := false

machine_edge_00_000064 if _m_edge_00_000064(input.registry)

default passalt_edge_00_000064 := false

passalt_edge_00_000064 if _p_edge_00_000064(input.registry)

default pass_edge_00_000064 := false

pass_edge_00_000064 if {
	count(missing_edge_00_000064) == 0
	count(invalid_edge_00_000064) == 0
	machine_edge_00_000064
	input.attest.edge_00_000064_allowlist_entries_approved == true
}

pass_edge_00_000064 if {
	count(missing_edge_00_000064) == 0
	count(invalid_edge_00_000064) == 0
	passalt_edge_00_000064
}

default na_edge_00_000064 := false

na_edge_00_000064 if input.attest.system_on_siprnet == true

status_edge_00_000064 := "Not_a_Finding" if pass_edge_00_000064

else := "Not_Applicable" if na_edge_00_000064

else := "Open" if count(missing_edge_00_000064) > 0

else := "Open" if count(invalid_edge_00_000064) > 0

else := "Open" if not machine_edge_00_000064

else := "Not_Reviewed"

detail_edge_00_000064 := "EDGE-00-000064: Not_a_Finding" if pass_edge_00_000064

else := "EDGE-00-000064: Not_Applicable \u2014 the system is on the SIPRNet: the check text makes this rule Not Applicable" if na_edge_00_000064

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000064", concat(", ", missing_edge_00_000064)]) if count(missing_edge_00_000064) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000064", concat("; ", invalid_edge_00_000064)]) if count(invalid_edge_00_000064) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000064", "HKLM\\software\\policies\\microsoft\\edge\\autoplayallowlist configured: its entries need the attested administrator approval"]) if not machine_edge_00_000064

else := "EDGE-00-000064: Not_Reviewed \u2014 input.attest.edge_00_000064_allowlist_entries_approved must be true: every domain in AutoplayAllowlist is allowlisted (approved)"

finding_edge_00_000064 := {
	"vuln_id": "V-251694",
	"stig_id": "EDGE-00-000064",
	"severity": "CAT III",
	"rule_title": "The list of domains media autoplay allows must be allowlisted if used.",
	"check_type": "machine+attestation",
	"status": status_edge_00_000064,
	"detail": detail_edge_00_000064,
	"fix_text": "The policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Allow media autoplay on specific sites\" may be set to \"allow\" for allowlisted domains.",
}

# EDGE-00-000065 | V-260465 | CAT II | machine
_m_edge_00_000065(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "VisualSearchEnabled") == 0
}

missing_edge_00_000065 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000065 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "VisualSearchEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000065 := false

machine_edge_00_000065 if _m_edge_00_000065(input.registry)

default pass_edge_00_000065 := false

pass_edge_00_000065 if {
	count(missing_edge_00_000065) == 0
	count(invalid_edge_00_000065) == 0
	machine_edge_00_000065
}

status_edge_00_000065 := "Not_a_Finding" if pass_edge_00_000065

else := "Open" if count(missing_edge_00_000065) > 0

else := "Open" if count(invalid_edge_00_000065) > 0

else := "Open"

detail_edge_00_000065 := "EDGE-00-000065: Not_a_Finding" if pass_edge_00_000065

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000065", concat(", ", missing_edge_00_000065)]) if count(missing_edge_00_000065) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000065", concat("; ", invalid_edge_00_000065)]) if count(invalid_edge_00_000065) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000065", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\VisualSearchEnabled must be REG_DWORD 0"])

finding_edge_00_000065 := {
	"vuln_id": "V-260465",
	"stig_id": "EDGE-00-000065",
	"severity": "CAT II",
	"rule_title": "Visual Search must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000065,
	"detail": detail_edge_00_000065,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Visual search enabled\" to \"Disabled\".",
}

# EDGE-00-000066 | V-260466 | CAT II | machine
_m_edge_00_000066(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "HubsSidebarEnabled") == 0
}

missing_edge_00_000066 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000066 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "HubsSidebarEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000066 := false

machine_edge_00_000066 if _m_edge_00_000066(input.registry)

default pass_edge_00_000066 := false

pass_edge_00_000066 if {
	count(missing_edge_00_000066) == 0
	count(invalid_edge_00_000066) == 0
	machine_edge_00_000066
}

status_edge_00_000066 := "Not_a_Finding" if pass_edge_00_000066

else := "Open" if count(missing_edge_00_000066) > 0

else := "Open" if count(invalid_edge_00_000066) > 0

else := "Open"

detail_edge_00_000066 := "EDGE-00-000066: Not_a_Finding" if pass_edge_00_000066

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000066", concat(", ", missing_edge_00_000066)]) if count(missing_edge_00_000066) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000066", concat("; ", invalid_edge_00_000066)]) if count(invalid_edge_00_000066) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000066", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\HubsSidebarEnabled must be REG_DWORD 0"])

finding_edge_00_000066 := {
	"vuln_id": "V-260466",
	"stig_id": "EDGE-00-000066",
	"severity": "CAT II",
	"rule_title": "Copilot must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000066,
	"detail": detail_edge_00_000066,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Show Hubs Sidebar\" to \"Disabled\".",
}

# EDGE-00-000067 | V-260467 | CAT II | machine
_m_edge_00_000067(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "DefaultCookiesSetting") == 4
}

missing_edge_00_000067 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000067 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "DefaultCookiesSetting", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000067 := false

machine_edge_00_000067 if _m_edge_00_000067(input.registry)

default pass_edge_00_000067 := false

pass_edge_00_000067 if {
	count(missing_edge_00_000067) == 0
	count(invalid_edge_00_000067) == 0
	machine_edge_00_000067
}

status_edge_00_000067 := "Not_a_Finding" if pass_edge_00_000067

else := "Open" if count(missing_edge_00_000067) > 0

else := "Open" if count(invalid_edge_00_000067) > 0

else := "Open"

detail_edge_00_000067 := "EDGE-00-000067: Not_a_Finding" if pass_edge_00_000067

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000067", concat(", ", missing_edge_00_000067)]) if count(missing_edge_00_000067) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000067", concat("; ", invalid_edge_00_000067)]) if count(invalid_edge_00_000067) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000067", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\DefaultCookiesSetting must be REG_DWORD 4"])

finding_edge_00_000067 := {
	"vuln_id": "V-260467",
	"stig_id": "EDGE-00-000067",
	"severity": "CAT II",
	"rule_title": "Session only-based cookies must be enabled.",
	"check_type": "machine",
	"status": status_edge_00_000067,
	"detail": detail_edge_00_000067,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Content settings/Configure cookies\" to \"Enabled\" with the option value set to \"Keep cookies for the duration of the session, except ones listed in 'SaveCookiesOnExit'\".",
}

# EDGE-00-000068 | V-266981 | CAT II | machine
_m_edge_00_000068(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "ConfigureFriendlyURLFormat") == 1
}

missing_edge_00_000068 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000068 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "ConfigureFriendlyURLFormat", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000068 := false

machine_edge_00_000068 if _m_edge_00_000068(input.registry)

default pass_edge_00_000068 := false

pass_edge_00_000068 if {
	count(missing_edge_00_000068) == 0
	count(invalid_edge_00_000068) == 0
	machine_edge_00_000068
}

status_edge_00_000068 := "Not_a_Finding" if pass_edge_00_000068

else := "Open" if count(missing_edge_00_000068) > 0

else := "Open" if count(invalid_edge_00_000068) > 0

else := "Open"

detail_edge_00_000068 := "EDGE-00-000068: Not_a_Finding" if pass_edge_00_000068

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000068", concat(", ", missing_edge_00_000068)]) if count(missing_edge_00_000068) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000068", concat("; ", invalid_edge_00_000068)]) if count(invalid_edge_00_000068) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000068", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ConfigureFriendlyURLFormat must be REG_DWORD 1"])

finding_edge_00_000068 := {
	"vuln_id": "V-266981",
	"stig_id": "EDGE-00-000068",
	"severity": "CAT II",
	"rule_title": "FriendlyURLs must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000068,
	"detail": detail_edge_00_000068,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft EdgeConfigure the default paste format of URLs copied from Microsoft Edge, and determine if additional formats will be available to users\" to \"enabled\" and select \"The plain URL without any extra information, such as the page´s title. This is the recommended option when this policy is configured. For more information, see the description.\"",
}

# EDGE-00-000069 | V-279940 | CAT II | machine
_m_edge_00_000069(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "ComposeInlineEnabled") == 0
}

missing_edge_00_000069 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000069 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "ComposeInlineEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000069 := false

machine_edge_00_000069 if _m_edge_00_000069(input.registry)

default pass_edge_00_000069 := false

pass_edge_00_000069 if {
	count(missing_edge_00_000069) == 0
	count(invalid_edge_00_000069) == 0
	machine_edge_00_000069
}

status_edge_00_000069 := "Not_a_Finding" if pass_edge_00_000069

else := "Open" if count(missing_edge_00_000069) > 0

else := "Open" if count(invalid_edge_00_000069) > 0

else := "Open"

detail_edge_00_000069 := "EDGE-00-000069: Not_a_Finding" if pass_edge_00_000069

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000069", concat(", ", missing_edge_00_000069)]) if count(missing_edge_00_000069) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000069", concat("; ", invalid_edge_00_000069)]) if count(invalid_edge_00_000069) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000069", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ComposeInlineEnabled must be REG_DWORD 0"])

finding_edge_00_000069 := {
	"vuln_id": "V-279940",
	"stig_id": "EDGE-00-000069",
	"severity": "CAT II",
	"rule_title": "Access to Microsoft 365 Copilot writing assistance must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000069,
	"detail": detail_edge_00_000069,
	"fix_text": "Set the policy value for \"Control access to Microsoft 365 Copilot writing assistance in Microsoft Edge for Business\" to \"disabled\".",
}

# EDGE-00-000070 | V-283439 | CAT II | machine
_m_edge_00_000070(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\edge", "MicrosoftEditorProofingEnabled") == 0
}

missing_edge_00_000070 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\edge"])

invalid_edge_00_000070 := [m | some r in [["HKLM\\software\\policies\\microsoft\\edge", "MicrosoftEditorProofingEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_edge_00_000070 := false

machine_edge_00_000070 if _m_edge_00_000070(input.registry)

default pass_edge_00_000070 := false

pass_edge_00_000070 if {
	count(missing_edge_00_000070) == 0
	count(invalid_edge_00_000070) == 0
	machine_edge_00_000070
}

status_edge_00_000070 := "Not_a_Finding" if pass_edge_00_000070

else := "Open" if count(missing_edge_00_000070) > 0

else := "Open" if count(invalid_edge_00_000070) > 0

else := "Open"

detail_edge_00_000070 := "EDGE-00-000070: Not_a_Finding" if pass_edge_00_000070

else := sprintf("%s: evidence missing — %s not collected", ["EDGE-00-000070", concat(", ", missing_edge_00_000070)]) if count(missing_edge_00_000070) > 0

else := sprintf("%s: evidence invalid — %s", ["EDGE-00-000070", concat("; ", invalid_edge_00_000070)]) if count(invalid_edge_00_000070) > 0

else := sprintf("%s: check failed — %s", ["EDGE-00-000070", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\MicrosoftEditorProofingEnabled must be REG_DWORD 0"])

finding_edge_00_000070 := {
	"vuln_id": "V-283439",
	"stig_id": "EDGE-00-000070",
	"severity": "CAT II",
	"rule_title": "Spell checking provided by Microsoft Editor must be disabled.",
	"check_type": "machine",
	"status": status_edge_00_000070,
	"detail": detail_edge_00_000070,
	"fix_text": "Set the policy value for \"Computer Configuration/Administrative Templates/Microsoft Edge/Spell checking provided by Microsoft Editor\" to \"Disabled\".",
}

# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──
# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule
# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.

_unreadable contains "registry[]" if {
	some v1 in input.registry
	not type_name(v1) in {"object"}
}

_unreadable contains "registry[].exists" if {
	some v1 in input.registry
	v := v1.exists
	not type_name(v) in {"boolean"}
}

_unreadable contains "registry[].exists" if {
	some v1 in input.registry
	not "exists" in object.keys(v1)
}

_unreadable contains "registry[].values" if {
	some v1 in input.registry
	v := v1.values
	not type_name(v) in {"object"}
}

_unreadable contains "registry[].values[]" if {
	some v1 in input.registry
	some v2 in v1.values
	not type_name(v2) in {"number", "string"}
}

_unreadable contains "registry[].values[]" if {
	some v1 in input.registry
	some v2 in v1.values
	trim_space(v2) == ""
}

# the rules that read each of those places
_readers := {
	"registry[]": {"EDGE-00-000001", "EDGE-00-000002", "EDGE-00-000003", "EDGE-00-000004", "EDGE-00-000005", "EDGE-00-000006", "EDGE-00-000008", "EDGE-00-000009", "EDGE-00-000010", "EDGE-00-000011", "EDGE-00-000012", "EDGE-00-000013", "EDGE-00-000014", "EDGE-00-000015", "EDGE-00-000016", "EDGE-00-000017", "EDGE-00-000018", "EDGE-00-000019", "EDGE-00-000020", "EDGE-00-000021", "EDGE-00-000022", "EDGE-00-000023", "EDGE-00-000024", "EDGE-00-000025", "EDGE-00-000026", "EDGE-00-000027", "EDGE-00-000028", "EDGE-00-000029", "EDGE-00-000030", "EDGE-00-000031", "EDGE-00-000032", "EDGE-00-000033", "EDGE-00-000034", "EDGE-00-000036", "EDGE-00-000039", "EDGE-00-000041", "EDGE-00-000042", "EDGE-00-000043", "EDGE-00-000047", "EDGE-00-000048", "EDGE-00-000050", "EDGE-00-000051", "EDGE-00-000052", "EDGE-00-000054", "EDGE-00-000055", "EDGE-00-000056", "EDGE-00-000057", "EDGE-00-000058", "EDGE-00-000059", "EDGE-00-000060", "EDGE-00-000061", "EDGE-00-000062", "EDGE-00-000063", "EDGE-00-000064", "EDGE-00-000065", "EDGE-00-000066", "EDGE-00-000067", "EDGE-00-000068", "EDGE-00-000069", "EDGE-00-000070"},
	"registry[].exists": {"EDGE-00-000001", "EDGE-00-000002", "EDGE-00-000003", "EDGE-00-000004", "EDGE-00-000005", "EDGE-00-000006", "EDGE-00-000008", "EDGE-00-000009", "EDGE-00-000010", "EDGE-00-000011", "EDGE-00-000012", "EDGE-00-000013", "EDGE-00-000014", "EDGE-00-000015", "EDGE-00-000016", "EDGE-00-000017", "EDGE-00-000018", "EDGE-00-000019", "EDGE-00-000020", "EDGE-00-000021", "EDGE-00-000022", "EDGE-00-000023", "EDGE-00-000024", "EDGE-00-000025", "EDGE-00-000026", "EDGE-00-000027", "EDGE-00-000028", "EDGE-00-000029", "EDGE-00-000030", "EDGE-00-000031", "EDGE-00-000032", "EDGE-00-000033", "EDGE-00-000034", "EDGE-00-000036", "EDGE-00-000039", "EDGE-00-000041", "EDGE-00-000042", "EDGE-00-000043", "EDGE-00-000047", "EDGE-00-000048", "EDGE-00-000050", "EDGE-00-000051", "EDGE-00-000052", "EDGE-00-000054", "EDGE-00-000055", "EDGE-00-000056", "EDGE-00-000057", "EDGE-00-000058", "EDGE-00-000059", "EDGE-00-000060", "EDGE-00-000061", "EDGE-00-000062", "EDGE-00-000063", "EDGE-00-000064", "EDGE-00-000065", "EDGE-00-000066", "EDGE-00-000067", "EDGE-00-000068", "EDGE-00-000069", "EDGE-00-000070"},
	"registry[].values": {"EDGE-00-000001", "EDGE-00-000002", "EDGE-00-000003", "EDGE-00-000004", "EDGE-00-000005", "EDGE-00-000006", "EDGE-00-000008", "EDGE-00-000009", "EDGE-00-000010", "EDGE-00-000011", "EDGE-00-000012", "EDGE-00-000013", "EDGE-00-000014", "EDGE-00-000015", "EDGE-00-000016", "EDGE-00-000017", "EDGE-00-000018", "EDGE-00-000019", "EDGE-00-000020", "EDGE-00-000021", "EDGE-00-000022", "EDGE-00-000023", "EDGE-00-000024", "EDGE-00-000025", "EDGE-00-000026", "EDGE-00-000027", "EDGE-00-000028", "EDGE-00-000029", "EDGE-00-000030", "EDGE-00-000031", "EDGE-00-000032", "EDGE-00-000033", "EDGE-00-000034", "EDGE-00-000036", "EDGE-00-000039", "EDGE-00-000041", "EDGE-00-000042", "EDGE-00-000043", "EDGE-00-000047", "EDGE-00-000048", "EDGE-00-000050", "EDGE-00-000051", "EDGE-00-000052", "EDGE-00-000054", "EDGE-00-000055", "EDGE-00-000056", "EDGE-00-000057", "EDGE-00-000058", "EDGE-00-000059", "EDGE-00-000060", "EDGE-00-000061", "EDGE-00-000062", "EDGE-00-000063", "EDGE-00-000064", "EDGE-00-000065", "EDGE-00-000066", "EDGE-00-000067", "EDGE-00-000068", "EDGE-00-000069", "EDGE-00-000070"},
	"registry[].values[]": {"EDGE-00-000001", "EDGE-00-000002", "EDGE-00-000003", "EDGE-00-000004", "EDGE-00-000005", "EDGE-00-000006", "EDGE-00-000008", "EDGE-00-000009", "EDGE-00-000010", "EDGE-00-000011", "EDGE-00-000012", "EDGE-00-000013", "EDGE-00-000014", "EDGE-00-000015", "EDGE-00-000016", "EDGE-00-000017", "EDGE-00-000018", "EDGE-00-000019", "EDGE-00-000020", "EDGE-00-000021", "EDGE-00-000022", "EDGE-00-000023", "EDGE-00-000024", "EDGE-00-000025", "EDGE-00-000026", "EDGE-00-000027", "EDGE-00-000028", "EDGE-00-000029", "EDGE-00-000030", "EDGE-00-000031", "EDGE-00-000032", "EDGE-00-000033", "EDGE-00-000034", "EDGE-00-000036", "EDGE-00-000039", "EDGE-00-000041", "EDGE-00-000042", "EDGE-00-000043", "EDGE-00-000047", "EDGE-00-000048", "EDGE-00-000050", "EDGE-00-000051", "EDGE-00-000052", "EDGE-00-000054", "EDGE-00-000055", "EDGE-00-000056", "EDGE-00-000057", "EDGE-00-000058", "EDGE-00-000059", "EDGE-00-000060", "EDGE-00-000061", "EDGE-00-000062", "EDGE-00-000063", "EDGE-00-000064", "EDGE-00-000065", "EDGE-00-000066", "EDGE-00-000067", "EDGE-00-000068", "EDGE-00-000069", "EDGE-00-000070"},
}

_judged(f) := object.union(f, {
	"status": "Open",
	"detail": sprintf("%s: evidence invalid — %s cannot be read", [f.stig_id, concat(", ", facts)]),
}) if {
	f.status in {"Not_a_Finding", "Not_Applicable"}
	facts := [u | some u in _unreadable; f.stig_id in _readers[u]]
	count(facts) > 0
}

else := f

# ── end of the evidence guard ──

findings := [_judged(f) |
	some f in [
		finding_edge_00_000001,
		finding_edge_00_000002,
		finding_edge_00_000003,
		finding_edge_00_000004,
		finding_edge_00_000005,
		finding_edge_00_000006,
		finding_edge_00_000008,
		finding_edge_00_000009,
		finding_edge_00_000010,
		finding_edge_00_000011,
		finding_edge_00_000012,
		finding_edge_00_000013,
		finding_edge_00_000014,
		finding_edge_00_000015,
		finding_edge_00_000016,
		finding_edge_00_000017,
		finding_edge_00_000018,
		finding_edge_00_000019,
		finding_edge_00_000020,
		finding_edge_00_000021,
		finding_edge_00_000022,
		finding_edge_00_000023,
		finding_edge_00_000024,
		finding_edge_00_000025,
		finding_edge_00_000026,
		finding_edge_00_000027,
		finding_edge_00_000028,
		finding_edge_00_000029,
		finding_edge_00_000030,
		finding_edge_00_000031,
		finding_edge_00_000032,
		finding_edge_00_000033,
		finding_edge_00_000034,
		finding_edge_00_000036,
		finding_edge_00_000039,
		finding_edge_00_000041,
		finding_edge_00_000042,
		finding_edge_00_000043,
		finding_edge_00_000045,
		finding_edge_00_000047,
		finding_edge_00_000048,
		finding_edge_00_000050,
		finding_edge_00_000051,
		finding_edge_00_000052,
		finding_edge_00_000054,
		finding_edge_00_000055,
		finding_edge_00_000056,
		finding_edge_00_000057,
		finding_edge_00_000058,
		finding_edge_00_000059,
		finding_edge_00_000060,
		finding_edge_00_000061,
		finding_edge_00_000062,
		finding_edge_00_000063,
		finding_edge_00_000064,
		finding_edge_00_000065,
		finding_edge_00_000066,
		finding_edge_00_000067,
		finding_edge_00_000068,
		finding_edge_00_000069,
		finding_edge_00_000070,
	]
]
