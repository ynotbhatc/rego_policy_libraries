# METADATA
# title: "DISA STIG — Google Chrome Current Windows Security Technical Implementation Guide — rules"
# custom:
#   class: security
#   framework: stig_google_chrome
#   source: disa
#   domains: [windows, endpoint]
#   coverage:
#     checks: 46
#     cited: 46
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.google_chrome.rules

# DISA STIG — Google Chrome Current Windows Security Technical Implementation Guide
# V2R11 | Release: 11 Benchmark Date: 02 Jul 2025
# 46 rules, each written against its own check text (tools/stig_generators/gen_browsers_office.py;
# regenerate, don't hand-edit). Input contract: the generator's docstring; the keys these rules read:
#   HKLM\software\policies\google\chrome
#   HKLM\software\policies\google\chrome\autoplayallowlist
#   HKLM\software\policies\google\chrome\extensioninstallallowlist
#   HKLM\software\policies\google\chrome\extensioninstallblocklist
#   HKLM\software\policies\google\chrome\urlblocklist
# FAIL-CLOSED: a rule whose evidence was not collected is Open with "evidence missing"; evidence of the
# wrong type or reported twice is Open with "evidence invalid"; an attestation is Not_Reviewed until
# input.attest.<key> is the boolean true.

import rego.v1

import data.stig.google_chrome.lib

# DTBC-0001 | V-221558 | CAT II | machine
_m_dtbc_0001(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "RemoteAccessHostFirewallTraversal") == 0
}

missing_dtbc_0001 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0001 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "RemoteAccessHostFirewallTraversal", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0001 := false

machine_dtbc_0001 if _m_dtbc_0001(input.registry)

default pass_dtbc_0001 := false

pass_dtbc_0001 if {
	count(missing_dtbc_0001) == 0
	count(invalid_dtbc_0001) == 0
	machine_dtbc_0001
}

status_dtbc_0001 := "Not_a_Finding" if pass_dtbc_0001

else := "Open" if count(missing_dtbc_0001) > 0

else := "Open" if count(invalid_dtbc_0001) > 0

else := "Open"

detail_dtbc_0001 := "DTBC-0001: Not_a_Finding" if pass_dtbc_0001

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0001", concat(", ", missing_dtbc_0001)]) if count(missing_dtbc_0001) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0001", concat("; ", invalid_dtbc_0001)]) if count(invalid_dtbc_0001) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0001", "HKLM\\Software\\Policies\\Google\\Chrome\\RemoteAccessHostFirewallTraversal must be REG_DWORD 0"])

finding_dtbc_0001 := {
	"vuln_id": "V-221558",
	"stig_id": "DTBC-0001",
	"severity": "CAT II",
	"rule_title": "Firewall traversal from remote host must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0001,
	"detail": detail_dtbc_0001,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative\\Templates\\Google\\Google Chrome\\Remote Access Policy Name: Enable firewall traversal from remote access host Policy State: Disabled Policy Value: N/A",
}

# DTBC-0002 | V-221559 | CAT II | machine
_m_dtbc_0002(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "DefaultGeolocationSetting") == 2
}

missing_dtbc_0002 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0002 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "DefaultGeolocationSetting", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0002 := false

machine_dtbc_0002 if _m_dtbc_0002(input.registry)

default pass_dtbc_0002 := false

pass_dtbc_0002 if {
	count(missing_dtbc_0002) == 0
	count(invalid_dtbc_0002) == 0
	machine_dtbc_0002
}

status_dtbc_0002 := "Not_a_Finding" if pass_dtbc_0002

else := "Open" if count(missing_dtbc_0002) > 0

else := "Open" if count(invalid_dtbc_0002) > 0

else := "Open"

detail_dtbc_0002 := "DTBC-0002: Not_a_Finding" if pass_dtbc_0002

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0002", concat(", ", missing_dtbc_0002)]) if count(missing_dtbc_0002) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0002", concat("; ", invalid_dtbc_0002)]) if count(invalid_dtbc_0002) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0002", "HKLM\\Software\\Policies\\Google\\Chrome\\DefaultGeolocationSetting must be REG_DWORD 2"])

finding_dtbc_0002 := {
	"vuln_id": "V-221559",
	"stig_id": "DTBC-0002",
	"severity": "CAT II",
	"rule_title": "Site tracking users location must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0002,
	"detail": detail_dtbc_0002,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Content Settings\\ Policy Name: Default geolocation setting Policy State: Enabled Policy Value: Do not allow any site to track the users' physical location",
}

# DTBC-0004 | V-221561 | CAT II | machine
# Check text: Note: AO-approved exceptions make the rule not a finding.
_m_dtbc_0004(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "DefaultPopupsSetting") == 2
}

missing_dtbc_0004 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0004 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "DefaultPopupsSetting", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0004 := false

machine_dtbc_0004 if _m_dtbc_0004(input.registry)

default pass_dtbc_0004 := false

pass_dtbc_0004 if {
	count(missing_dtbc_0004) == 0
	count(invalid_dtbc_0004) == 0
	machine_dtbc_0004
}

pass_dtbc_0004 if {
	input.attest.dtbc_0004_ao_approved_popup_exceptions == true
}

status_dtbc_0004 := "Not_a_Finding" if pass_dtbc_0004

else := "Open" if count(missing_dtbc_0004) > 0

else := "Open" if count(invalid_dtbc_0004) > 0

else := "Open"

detail_dtbc_0004 := "DTBC-0004: Not_a_Finding" if pass_dtbc_0004

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0004", concat(", ", missing_dtbc_0004)]) if count(missing_dtbc_0004) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0004", concat("; ", invalid_dtbc_0004)]) if count(invalid_dtbc_0004) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0004", "HKLM\\Software\\Policies\\Google\\Chrome\\DefaultPopupsSetting must be REG_DWORD 2; or AO-approved exceptions attested (input.attest.dtbc_0004_ao_approved_popup_exceptions)"])

finding_dtbc_0004 := {
	"vuln_id": "V-221561",
	"stig_id": "DTBC-0004",
	"severity": "CAT II",
	"rule_title": "Sites ability to show pop-ups must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0004,
	"detail": detail_dtbc_0004,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Content Settings\\ Policy Name: Default popups setting Policy State: Enabled Policy Value: Do not allow any site to show popups",
}

# DTBC-0005 | V-221562 | CAT II | machine
# Check text: list policy: the value named 1 must be *.
_m_dtbc_0005(reg) if {
	lib.sz(reg, "HKLM\\software\\policies\\google\\chrome\\extensioninstallblocklist", "1") == "*"
}

missing_dtbc_0005 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome\\extensioninstallblocklist"])

invalid_dtbc_0005 := [m | some r in [["HKLM\\software\\policies\\google\\chrome\\extensioninstallblocklist", "1", "sz"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0005 := false

machine_dtbc_0005 if _m_dtbc_0005(input.registry)

default pass_dtbc_0005 := false

pass_dtbc_0005 if {
	count(missing_dtbc_0005) == 0
	count(invalid_dtbc_0005) == 0
	machine_dtbc_0005
}

status_dtbc_0005 := "Not_a_Finding" if pass_dtbc_0005

else := "Open" if count(missing_dtbc_0005) > 0

else := "Open" if count(invalid_dtbc_0005) > 0

else := "Open"

detail_dtbc_0005 := "DTBC-0005: Not_a_Finding" if pass_dtbc_0005

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0005", concat(", ", missing_dtbc_0005)]) if count(missing_dtbc_0005) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0005", concat("; ", invalid_dtbc_0005)]) if count(invalid_dtbc_0005) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0005", "HKLM\\software\\policies\\google\\chrome\\extensioninstallblocklist\\1 must be REG_SZ \"*\""])

finding_dtbc_0005 := {
	"vuln_id": "V-221562",
	"stig_id": "DTBC-0005",
	"severity": "CAT II",
	"rule_title": "Extensions installation must be blocklisted by default.",
	"check_type": "machine",
	"status": status_dtbc_0005,
	"detail": detail_dtbc_0005,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Extensions\\ Policy Name: Configure extension installation blocklist Policy State: Enabled Policy Value: *",
}

# DTBC-0006 | V-221563 | CAT III | machine+attestation
# Check text: allow list: exactly the named extension ID, or a list attested as administrator-approved.
_m_dtbc_0006(reg) if {
	entries := lib.list_entries(reg, "HKLM\\software\\policies\\google\\chrome\\extensioninstallallowlist")
	count(entries) > 0
	every e in entries {
		is_string(e)
		trim_space(e) != ""
	}
}

_p_dtbc_0006(reg) if {
	entries := lib.list_entries(reg, "HKLM\\software\\policies\\google\\chrome\\extensioninstallallowlist")
	count(entries) > 0
	every e in entries {
		is_string(e)
		trim_space(e) != ""
	}
	every e in entries {
		e == "oiigbmnaadbkfbmpbfijlflahbdbdgdf"
	}
}

missing_dtbc_0006 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome\\extensioninstallallowlist"])

invalid_dtbc_0006 := [m | some p in ["HKLM\\software\\policies\\google\\chrome\\extensioninstallallowlist"]; some m in lib.key_problems(input.registry, p)]

default machine_dtbc_0006 := false

machine_dtbc_0006 if _m_dtbc_0006(input.registry)

default passalt_dtbc_0006 := false

passalt_dtbc_0006 if _p_dtbc_0006(input.registry)

default pass_dtbc_0006 := false

pass_dtbc_0006 if {
	count(missing_dtbc_0006) == 0
	count(invalid_dtbc_0006) == 0
	machine_dtbc_0006
	input.attest.dtbc_0006_extension_allowlist_approved == true
}

pass_dtbc_0006 if {
	count(missing_dtbc_0006) == 0
	count(invalid_dtbc_0006) == 0
	passalt_dtbc_0006
}

status_dtbc_0006 := "Not_a_Finding" if pass_dtbc_0006

else := "Open" if count(missing_dtbc_0006) > 0

else := "Open" if count(invalid_dtbc_0006) > 0

else := "Open" if not machine_dtbc_0006

else := "Not_Reviewed"

detail_dtbc_0006 := "DTBC-0006: Not_a_Finding" if pass_dtbc_0006

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0006", concat(", ", missing_dtbc_0006)]) if count(missing_dtbc_0006) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0006", concat("; ", invalid_dtbc_0006)]) if count(invalid_dtbc_0006) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0006", "HKLM\\software\\policies\\google\\chrome\\extensioninstallallowlist must hold at least one extension ID (the named ID, or administrator-approved IDs)"]) if not machine_dtbc_0006

else := "DTBC-0006: Not_Reviewed \u2014 input.attest.dtbc_0006_extension_allowlist_approved must be true: every extension ID in ExtensionInstallAllowlist is administrator-approved"

finding_dtbc_0006 := {
	"vuln_id": "V-221563",
	"stig_id": "DTBC-0006",
	"severity": "CAT III",
	"rule_title": "Extensions that are approved for use must be allowlisted.",
	"check_type": "machine+attestation",
	"status": status_dtbc_0006,
	"detail": detail_dtbc_0006,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Extensions\\ Policy Name: Configure extension installation allowlist Policy State: Enabled Policy Value: oiigbmnaadbkfbmpbfijlflahbdbdgdf Note: oiigbmnaadbkfbmpbfijlflahbdbdgdfis the extension ID for scriptno (a commonly used Chrome extension), other extension IDs may vary.",
}

# DTBC-0007 | V-221564 | CAT II | machine+attestation
# Check text: organization-approved provider: a value must exist (machine) and its approval is attested.
_m_dtbc_0007(reg) if {
	v := lib.sz(reg, "HKLM\\software\\policies\\google\\chrome", "DefaultSearchProviderName")
	trim_space(v) != ""
}

missing_dtbc_0007 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0007 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "DefaultSearchProviderName", "sz"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0007 := false

machine_dtbc_0007 if _m_dtbc_0007(input.registry)

default pass_dtbc_0007 := false

pass_dtbc_0007 if {
	count(missing_dtbc_0007) == 0
	count(invalid_dtbc_0007) == 0
	machine_dtbc_0007
	input.attest.dtbc_0007_search_provider_name_approved == true
}

status_dtbc_0007 := "Not_a_Finding" if pass_dtbc_0007

else := "Open" if count(missing_dtbc_0007) > 0

else := "Open" if count(invalid_dtbc_0007) > 0

else := "Open" if not machine_dtbc_0007

else := "Not_Reviewed"

detail_dtbc_0007 := "DTBC-0007: Not_a_Finding" if pass_dtbc_0007

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0007", concat(", ", missing_dtbc_0007)]) if count(missing_dtbc_0007) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0007", concat("; ", invalid_dtbc_0007)]) if count(invalid_dtbc_0007) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0007", "HKLM\\software\\policies\\google\\chrome\\DefaultSearchProviderName must exist and name a search provider"]) if not machine_dtbc_0007

else := "DTBC-0007: Not_Reviewed \u2014 input.attest.dtbc_0007_search_provider_name_approved must be true: DefaultSearchProviderName names an organization-approved encrypted search provider corresponding to the one set in DTBC-0008"

finding_dtbc_0007 := {
	"vuln_id": "V-221564",
	"stig_id": "DTBC-0007",
	"severity": "CAT II",
	"rule_title": "The default search providers name must be set.",
	"check_type": "machine+attestation",
	"status": status_dtbc_0007,
	"detail": detail_dtbc_0007,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Default search provider\\ Policy Name: Default search provider name Policy State: Enabled Policy Value: set to an organization approved encrypted search provider that corresponds to the encrypted search provider set in DTBC-0008(ex. Google Encrypted, Bing Encrypted)",
}

# DTBC-0008 | V-221565 | CAT II | machine+attestation
# Check text: organization-approved encrypted search string (https, attested approval); SIPRNet NA.
_m_dtbc_0008(reg) if {
	v := lib.sz(reg, "HKLM\\software\\policies\\google\\chrome", "DefaultSearchProviderSearchURL")
	startswith(lower(v), "https://")
}

_x_missing_dtbc_0008 contains "attest.system_on_siprnet" if lib.absent_path(["attest", "system_on_siprnet"])

_x_invalid_dtbc_0008 contains "attest.system_on_siprnet is not a boolean" if {
	not lib.absent_path(["attest", "system_on_siprnet"])
	not is_boolean(input.attest.system_on_siprnet)
}

missing_dtbc_0008 := array.concat(lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"]), sort([p | some p in _x_missing_dtbc_0008]))

invalid_dtbc_0008 := array.concat([m | some r in [["HKLM\\software\\policies\\google\\chrome", "DefaultSearchProviderSearchURL", "sz"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])], sort([p | some p in _x_invalid_dtbc_0008]))

default machine_dtbc_0008 := false

machine_dtbc_0008 if _m_dtbc_0008(input.registry)

default pass_dtbc_0008 := false

pass_dtbc_0008 if {
	count(missing_dtbc_0008) == 0
	count(invalid_dtbc_0008) == 0
	machine_dtbc_0008
	input.attest.dtbc_0008_search_url_approved == true
}

default na_dtbc_0008 := false

na_dtbc_0008 if input.attest.system_on_siprnet == true

status_dtbc_0008 := "Not_a_Finding" if pass_dtbc_0008

else := "Not_Applicable" if na_dtbc_0008

else := "Open" if count(missing_dtbc_0008) > 0

else := "Open" if count(invalid_dtbc_0008) > 0

else := "Open" if not machine_dtbc_0008

else := "Not_Reviewed"

detail_dtbc_0008 := "DTBC-0008: Not_a_Finding" if pass_dtbc_0008

else := "DTBC-0008: Not_Applicable \u2014 the system is on the SIPRNet: the check text makes this rule Not Applicable" if na_dtbc_0008

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0008", concat(", ", missing_dtbc_0008)]) if count(missing_dtbc_0008) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0008", concat("; ", invalid_dtbc_0008)]) if count(invalid_dtbc_0008) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0008", "HKLM\\software\\policies\\google\\chrome\\DefaultSearchProviderSearchURL must be an encrypted (https://) search string"]) if not machine_dtbc_0008

else := "DTBC-0008: Not_Reviewed \u2014 input.attest.dtbc_0008_search_url_approved must be true: DefaultSearchProviderSearchURL is an organization-approved encrypted search string"

finding_dtbc_0008 := {
	"vuln_id": "V-221565",
	"stig_id": "DTBC-0008",
	"severity": "CAT II",
	"rule_title": "The default search provider URL must be set to perform encrypted searches.",
	"check_type": "machine+attestation",
	"status": status_dtbc_0008,
	"detail": detail_dtbc_0008,
	"fix_text": "If the system is on the SIPRNet, this requirement is NA. Windows group policy: 1. Open the group policy editor tool with gpedit.msc. 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Default search provider\\. - Policy Name: Default search provider search URL - Policy State: Enabled - Policy Value: Must be set to an organization-approved encrypted search string (ex. https://www.google.com/search?q={searchTerms} or https://www.bing.com/search?q={searchTerms} )",
}

# DTBC-0009 | V-221566 | CAT II | machine
# Check text: Note: the policy shows in chrome://policy only on domain-joined systems (registry read is unaffected).
_m_dtbc_0009(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "DefaultSearchProviderEnabled") == 1
}

missing_dtbc_0009 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0009 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "DefaultSearchProviderEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0009 := false

machine_dtbc_0009 if _m_dtbc_0009(input.registry)

default pass_dtbc_0009 := false

pass_dtbc_0009 if {
	count(missing_dtbc_0009) == 0
	count(invalid_dtbc_0009) == 0
	machine_dtbc_0009
}

status_dtbc_0009 := "Not_a_Finding" if pass_dtbc_0009

else := "Open" if count(missing_dtbc_0009) > 0

else := "Open" if count(invalid_dtbc_0009) > 0

else := "Open"

detail_dtbc_0009 := "DTBC-0009: Not_a_Finding" if pass_dtbc_0009

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0009", concat(", ", missing_dtbc_0009)]) if count(missing_dtbc_0009) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0009", concat("; ", invalid_dtbc_0009)]) if count(invalid_dtbc_0009) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0009", "HKLM\\Software\\Policies\\Google\\Chrome\\DefaultSearchProviderEnabled must be REG_DWORD 1"])

finding_dtbc_0009 := {
	"vuln_id": "V-221566",
	"stig_id": "DTBC-0009",
	"severity": "CAT II",
	"rule_title": "Default search provider must be enabled.",
	"check_type": "machine",
	"status": status_dtbc_0009,
	"detail": detail_dtbc_0009,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Default search provider\\ Policy Name: Enable the default search provider Policy State: Enabled Policy Value: N/A",
}

# DTBC-0011 | V-221567 | CAT II | machine
_m_dtbc_0011(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "PasswordManagerEnabled") == 0
}

missing_dtbc_0011 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0011 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "PasswordManagerEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0011 := false

machine_dtbc_0011 if _m_dtbc_0011(input.registry)

default pass_dtbc_0011 := false

pass_dtbc_0011 if {
	count(missing_dtbc_0011) == 0
	count(invalid_dtbc_0011) == 0
	machine_dtbc_0011
}

status_dtbc_0011 := "Not_a_Finding" if pass_dtbc_0011

else := "Open" if count(missing_dtbc_0011) > 0

else := "Open" if count(invalid_dtbc_0011) > 0

else := "Open"

detail_dtbc_0011 := "DTBC-0011: Not_a_Finding" if pass_dtbc_0011

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0011", concat(", ", missing_dtbc_0011)]) if count(missing_dtbc_0011) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0011", concat("; ", invalid_dtbc_0011)]) if count(invalid_dtbc_0011) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0011", "HKLM\\Software\\Policies\\Google\\Chrome\\PasswordManagerEnabled must be REG_DWORD 0"])

finding_dtbc_0011 := {
	"vuln_id": "V-221567",
	"stig_id": "DTBC-0011",
	"severity": "CAT II",
	"rule_title": "The Password Manager must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0011,
	"detail": detail_dtbc_0011,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Password Manager\\ Policy Name: Enable Saving Passwords to the Password Manager Policy State: Disabled Policy Value: N/A",
}

# DTBC-0017 | V-221570 | CAT II | machine
_m_dtbc_0017(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "BackgroundModeEnabled") == 0
}

missing_dtbc_0017 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0017 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "BackgroundModeEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0017 := false

machine_dtbc_0017 if _m_dtbc_0017(input.registry)

default pass_dtbc_0017 := false

pass_dtbc_0017 if {
	count(missing_dtbc_0017) == 0
	count(invalid_dtbc_0017) == 0
	machine_dtbc_0017
}

status_dtbc_0017 := "Not_a_Finding" if pass_dtbc_0017

else := "Open" if count(missing_dtbc_0017) > 0

else := "Open" if count(invalid_dtbc_0017) > 0

else := "Open"

detail_dtbc_0017 := "DTBC-0017: Not_a_Finding" if pass_dtbc_0017

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0017", concat(", ", missing_dtbc_0017)]) if count(missing_dtbc_0017) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0017", concat("; ", invalid_dtbc_0017)]) if count(invalid_dtbc_0017) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0017", "HKLM\\Software\\Policies\\Google\\Chrome\\BackgroundModeEnabled must be REG_DWORD 0"])

finding_dtbc_0017 := {
	"vuln_id": "V-221570",
	"stig_id": "DTBC-0017",
	"severity": "CAT II",
	"rule_title": "Background processing must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0017,
	"detail": detail_dtbc_0017,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Continue running background apps when Google Chrome is closed Policy State: Disabled Policy Value: N/A",
}

# DTBC-0020 | V-221571 | CAT II | machine
_m_dtbc_0020(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "SyncDisabled") == 1
}

missing_dtbc_0020 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0020 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "SyncDisabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0020 := false

machine_dtbc_0020 if _m_dtbc_0020(input.registry)

default pass_dtbc_0020 := false

pass_dtbc_0020 if {
	count(missing_dtbc_0020) == 0
	count(invalid_dtbc_0020) == 0
	machine_dtbc_0020
}

status_dtbc_0020 := "Not_a_Finding" if pass_dtbc_0020

else := "Open" if count(missing_dtbc_0020) > 0

else := "Open" if count(invalid_dtbc_0020) > 0

else := "Open"

detail_dtbc_0020 := "DTBC-0020: Not_a_Finding" if pass_dtbc_0020

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0020", concat(", ", missing_dtbc_0020)]) if count(missing_dtbc_0020) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0020", concat("; ", invalid_dtbc_0020)]) if count(invalid_dtbc_0020) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0020", "HKLM\\Software\\Policies\\Google\\Chrome\\SyncDisabled must be REG_DWORD 1"])

finding_dtbc_0020 := {
	"vuln_id": "V-221571",
	"stig_id": "DTBC-0020",
	"severity": "CAT II",
	"rule_title": "Google Data Synchronization must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0020,
	"detail": detail_dtbc_0020,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Disable synchronization of data with Google Policy State: Enabled Policy Value: N/A",
}

# DTBC-0021 | V-221572 | CAT II | machine
# Check text: list policy: URLBlocklist must contain an entry javascript://* (any numbered entry).
_m_dtbc_0021(reg) if {
	"javascript://*" in lib.list_entries(reg, "HKLM\\software\\policies\\google\\chrome\\urlblocklist")
}

missing_dtbc_0021 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome\\urlblocklist"])

invalid_dtbc_0021 := [m | some p in ["HKLM\\software\\policies\\google\\chrome\\urlblocklist"]; some m in lib.key_problems(input.registry, p)]

default machine_dtbc_0021 := false

machine_dtbc_0021 if _m_dtbc_0021(input.registry)

default pass_dtbc_0021 := false

pass_dtbc_0021 if {
	count(missing_dtbc_0021) == 0
	count(invalid_dtbc_0021) == 0
	machine_dtbc_0021
}

status_dtbc_0021 := "Not_a_Finding" if pass_dtbc_0021

else := "Open" if count(missing_dtbc_0021) > 0

else := "Open" if count(invalid_dtbc_0021) > 0

else := "Open"

detail_dtbc_0021 := "DTBC-0021: Not_a_Finding" if pass_dtbc_0021

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0021", concat(", ", missing_dtbc_0021)]) if count(missing_dtbc_0021) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0021", concat("; ", invalid_dtbc_0021)]) if count(invalid_dtbc_0021) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0021", "HKLM\\software\\policies\\google\\chrome\\urlblocklist must hold a numbered entry equal to \"javascript://*\""])

finding_dtbc_0021 := {
	"vuln_id": "V-221572",
	"stig_id": "DTBC-0021",
	"severity": "CAT II",
	"rule_title": "The URL protocol schema javascript must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0021,
	"detail": detail_dtbc_0021,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc. 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Block access to a list of URLs. - Policy State: Enabled - Policy Value 1: javascript://*",
}

# DTBC-0023 | V-221573 | CAT II | machine
_m_dtbc_0023(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "CloudPrintProxyEnabled") == 0
}

missing_dtbc_0023 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0023 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "CloudPrintProxyEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0023 := false

machine_dtbc_0023 if _m_dtbc_0023(input.registry)

default pass_dtbc_0023 := false

pass_dtbc_0023 if {
	count(missing_dtbc_0023) == 0
	count(invalid_dtbc_0023) == 0
	machine_dtbc_0023
}

status_dtbc_0023 := "Not_a_Finding" if pass_dtbc_0023

else := "Open" if count(missing_dtbc_0023) > 0

else := "Open" if count(invalid_dtbc_0023) > 0

else := "Open"

detail_dtbc_0023 := "DTBC-0023: Not_a_Finding" if pass_dtbc_0023

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0023", concat(", ", missing_dtbc_0023)]) if count(missing_dtbc_0023) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0023", concat("; ", invalid_dtbc_0023)]) if count(invalid_dtbc_0023) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0023", "HKLM\\Software\\Policies\\Google\\Chrome\\CloudPrintProxyEnabled must be REG_DWORD 0"])

finding_dtbc_0023 := {
	"vuln_id": "V-221573",
	"stig_id": "DTBC-0023",
	"severity": "CAT II",
	"rule_title": "Cloud print sharing must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0023,
	"detail": detail_dtbc_0023,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Printing Policy Name: Enable Google Cloud Print proxy Policy State: Disabled Policy Value: N/A",
}

# DTBC-0025 | V-221574 | CAT II | machine
_m_dtbc_0025(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "NetworkPredictionOptions") == 2
}

missing_dtbc_0025 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0025 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "NetworkPredictionOptions", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0025 := false

machine_dtbc_0025 if _m_dtbc_0025(input.registry)

default pass_dtbc_0025 := false

pass_dtbc_0025 if {
	count(missing_dtbc_0025) == 0
	count(invalid_dtbc_0025) == 0
	machine_dtbc_0025
}

status_dtbc_0025 := "Not_a_Finding" if pass_dtbc_0025

else := "Open" if count(missing_dtbc_0025) > 0

else := "Open" if count(invalid_dtbc_0025) > 0

else := "Open"

detail_dtbc_0025 := "DTBC-0025: Not_a_Finding" if pass_dtbc_0025

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0025", concat(", ", missing_dtbc_0025)]) if count(missing_dtbc_0025) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0025", concat("; ", invalid_dtbc_0025)]) if count(invalid_dtbc_0025) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0025", "HKLM\\Software\\Policies\\Google\\Chrome\\NetworkPredictionOptions must be REG_DWORD 2"])

finding_dtbc_0025 := {
	"vuln_id": "V-221574",
	"stig_id": "DTBC-0025",
	"severity": "CAT II",
	"rule_title": "Network prediction must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0025,
	"detail": detail_dtbc_0025,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Enable network prediction Policy State: Enabled Policy Value: Do not predict network actions on any network connection",
}

# DTBC-0026 | V-221575 | CAT II | machine
# Check text: Note: the policy shows in chrome://policy only on domain-joined systems (registry read is unaffected).
_m_dtbc_0026(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "MetricsReportingEnabled") == 0
}

missing_dtbc_0026 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0026 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "MetricsReportingEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0026 := false

machine_dtbc_0026 if _m_dtbc_0026(input.registry)

default pass_dtbc_0026 := false

pass_dtbc_0026 if {
	count(missing_dtbc_0026) == 0
	count(invalid_dtbc_0026) == 0
	machine_dtbc_0026
}

status_dtbc_0026 := "Not_a_Finding" if pass_dtbc_0026

else := "Open" if count(missing_dtbc_0026) > 0

else := "Open" if count(invalid_dtbc_0026) > 0

else := "Open"

detail_dtbc_0026 := "DTBC-0026: Not_a_Finding" if pass_dtbc_0026

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0026", concat(", ", missing_dtbc_0026)]) if count(missing_dtbc_0026) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0026", concat("; ", invalid_dtbc_0026)]) if count(invalid_dtbc_0026) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0026", "HKLM\\Software\\Policies\\Google\\Chrome\\MetricsReportingEnabled must be REG_DWORD 0"])

finding_dtbc_0026 := {
	"vuln_id": "V-221575",
	"stig_id": "DTBC-0026",
	"severity": "CAT II",
	"rule_title": "Metrics reporting to Google must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0026,
	"detail": detail_dtbc_0026,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Enable reporting of usage and crash-related data Policy State: Disabled Policy Value: N/A",
}

# DTBC-0027 | V-221576 | CAT II | machine
_m_dtbc_0027(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "SearchSuggestEnabled") == 0
}

missing_dtbc_0027 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0027 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "SearchSuggestEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0027 := false

machine_dtbc_0027 if _m_dtbc_0027(input.registry)

default pass_dtbc_0027 := false

pass_dtbc_0027 if {
	count(missing_dtbc_0027) == 0
	count(invalid_dtbc_0027) == 0
	machine_dtbc_0027
}

status_dtbc_0027 := "Not_a_Finding" if pass_dtbc_0027

else := "Open" if count(missing_dtbc_0027) > 0

else := "Open" if count(invalid_dtbc_0027) > 0

else := "Open"

detail_dtbc_0027 := "DTBC-0027: Not_a_Finding" if pass_dtbc_0027

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0027", concat(", ", missing_dtbc_0027)]) if count(missing_dtbc_0027) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0027", concat("; ", invalid_dtbc_0027)]) if count(invalid_dtbc_0027) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0027", "HKLM\\Software\\Policies\\Google\\Chrome\\SearchSuggestEnabled must be REG_DWORD 0"])

finding_dtbc_0027 := {
	"vuln_id": "V-221576",
	"stig_id": "DTBC-0027",
	"severity": "CAT II",
	"rule_title": "Search suggestions must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0027,
	"detail": detail_dtbc_0027,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Enable search suggestions Policy State: Disabled Policy Value: N/A",
}

# DTBC-0029 | V-221577 | CAT II | machine
_m_dtbc_0029(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "ImportSavedPasswords") == 0
}

missing_dtbc_0029 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0029 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "ImportSavedPasswords", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0029 := false

machine_dtbc_0029 if _m_dtbc_0029(input.registry)

default pass_dtbc_0029 := false

pass_dtbc_0029 if {
	count(missing_dtbc_0029) == 0
	count(invalid_dtbc_0029) == 0
	machine_dtbc_0029
}

status_dtbc_0029 := "Not_a_Finding" if pass_dtbc_0029

else := "Open" if count(missing_dtbc_0029) > 0

else := "Open" if count(invalid_dtbc_0029) > 0

else := "Open"

detail_dtbc_0029 := "DTBC-0029: Not_a_Finding" if pass_dtbc_0029

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0029", concat(", ", missing_dtbc_0029)]) if count(missing_dtbc_0029) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0029", concat("; ", invalid_dtbc_0029)]) if count(invalid_dtbc_0029) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0029", "HKLM\\Software\\Policies\\Google\\Chrome\\ImportSavedPasswords must be REG_DWORD 0"])

finding_dtbc_0029 := {
	"vuln_id": "V-221577",
	"stig_id": "DTBC-0029",
	"severity": "CAT II",
	"rule_title": "Importing of saved passwords must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0029,
	"detail": detail_dtbc_0029,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Import saved passwords from default browser on first run Policy State: Disabled Policy Value: N/A",
}

# DTBC-0030 | V-221578 | CAT II | machine
_m_dtbc_0030(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "IncognitoModeAvailability") == 1
}

missing_dtbc_0030 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0030 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "IncognitoModeAvailability", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0030 := false

machine_dtbc_0030 if _m_dtbc_0030(input.registry)

default pass_dtbc_0030 := false

pass_dtbc_0030 if {
	count(missing_dtbc_0030) == 0
	count(invalid_dtbc_0030) == 0
	machine_dtbc_0030
}

status_dtbc_0030 := "Not_a_Finding" if pass_dtbc_0030

else := "Open" if count(missing_dtbc_0030) > 0

else := "Open" if count(invalid_dtbc_0030) > 0

else := "Open"

detail_dtbc_0030 := "DTBC-0030: Not_a_Finding" if pass_dtbc_0030

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0030", concat(", ", missing_dtbc_0030)]) if count(missing_dtbc_0030) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0030", concat("; ", invalid_dtbc_0030)]) if count(invalid_dtbc_0030) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0030", "HKLM\\Software\\Policies\\Google\\Chrome\\IncognitoModeAvailability must be REG_DWORD 1"])

finding_dtbc_0030 := {
	"vuln_id": "V-221578",
	"stig_id": "DTBC-0030",
	"severity": "CAT II",
	"rule_title": "Incognito mode must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0030,
	"detail": detail_dtbc_0030,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Incognito mode availability Policy State: Enabled Policy Value: Incognito mode disabled",
}

# DTBC-0037 | V-221579 | CAT II | machine
_m_dtbc_0037(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "EnableOnlineRevocationChecks") == 1
}

missing_dtbc_0037 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0037 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "EnableOnlineRevocationChecks", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0037 := false

machine_dtbc_0037 if _m_dtbc_0037(input.registry)

default pass_dtbc_0037 := false

pass_dtbc_0037 if {
	count(missing_dtbc_0037) == 0
	count(invalid_dtbc_0037) == 0
	machine_dtbc_0037
}

status_dtbc_0037 := "Not_a_Finding" if pass_dtbc_0037

else := "Open" if count(missing_dtbc_0037) > 0

else := "Open" if count(invalid_dtbc_0037) > 0

else := "Open"

detail_dtbc_0037 := "DTBC-0037: Not_a_Finding" if pass_dtbc_0037

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0037", concat(", ", missing_dtbc_0037)]) if count(missing_dtbc_0037) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0037", concat("; ", invalid_dtbc_0037)]) if count(invalid_dtbc_0037) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0037", "HKLM\\Software\\Policies\\Google\\Chrome\\EnableOnlineRevocationChecks must be REG_DWORD 1"])

finding_dtbc_0037 := {
	"vuln_id": "V-221579",
	"stig_id": "DTBC-0037",
	"severity": "CAT II",
	"rule_title": "Online revocation checks must be performed.",
	"check_type": "machine",
	"status": status_dtbc_0037,
	"detail": detail_dtbc_0037,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Enable online OCSP/CRL checks Policy State: Enabled Policy Value: N/A",
}

# DTBC-0038 | V-221580 | CAT II | machine
# Check text: alternatives: 1 or 2.
_m_dtbc_0038(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "SafeBrowsingProtectionLevel") in {1, 2}
}

missing_dtbc_0038 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0038 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "SafeBrowsingProtectionLevel", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0038 := false

machine_dtbc_0038 if _m_dtbc_0038(input.registry)

default pass_dtbc_0038 := false

pass_dtbc_0038 if {
	count(missing_dtbc_0038) == 0
	count(invalid_dtbc_0038) == 0
	machine_dtbc_0038
}

status_dtbc_0038 := "Not_a_Finding" if pass_dtbc_0038

else := "Open" if count(missing_dtbc_0038) > 0

else := "Open" if count(invalid_dtbc_0038) > 0

else := "Open"

detail_dtbc_0038 := "DTBC-0038: Not_a_Finding" if pass_dtbc_0038

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0038", concat(", ", missing_dtbc_0038)]) if count(missing_dtbc_0038) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0038", concat("; ", invalid_dtbc_0038)]) if count(invalid_dtbc_0038) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0038", "HKLM\\Software\\Policies\\Google\\Chrome\\SafeBrowsingProtectionLevel must be REG_DWORD 1 or 2"])

finding_dtbc_0038 := {
	"vuln_id": "V-221580",
	"stig_id": "DTBC-0038",
	"severity": "CAT II",
	"rule_title": "Safe Browsing must be enabled.",
	"check_type": "machine",
	"status": status_dtbc_0038,
	"detail": detail_dtbc_0038,
	"fix_text": "Windows group policy: 1. Open the “group policy editor” tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Safe Browsing Settings Policy Name: Safe Browsing Protection Level Policy State: Enabled Policy Value: \"(1) Safe Browsing is active in the standard mode\", or \"(2) Safe Browsing is active in the enhanced mode. This mode provides better security, but requires sharing more browsing information with Google\".",
}

# DTBC-0039 | V-221581 | CAT II | machine
_m_dtbc_0039(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "SavingBrowserHistoryDisabled") == 0
}

missing_dtbc_0039 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0039 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "SavingBrowserHistoryDisabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0039 := false

machine_dtbc_0039 if _m_dtbc_0039(input.registry)

default pass_dtbc_0039 := false

pass_dtbc_0039 if {
	count(missing_dtbc_0039) == 0
	count(invalid_dtbc_0039) == 0
	machine_dtbc_0039
}

status_dtbc_0039 := "Not_a_Finding" if pass_dtbc_0039

else := "Open" if count(missing_dtbc_0039) > 0

else := "Open" if count(invalid_dtbc_0039) > 0

else := "Open"

detail_dtbc_0039 := "DTBC-0039: Not_a_Finding" if pass_dtbc_0039

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0039", concat(", ", missing_dtbc_0039)]) if count(missing_dtbc_0039) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0039", concat("; ", invalid_dtbc_0039)]) if count(invalid_dtbc_0039) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0039", "HKLM\\Software\\Policies\\Google\\Chrome\\SavingBrowserHistoryDisabled must be REG_DWORD 0"])

finding_dtbc_0039 := {
	"vuln_id": "V-221581",
	"stig_id": "DTBC-0039",
	"severity": "CAT II",
	"rule_title": "Browser history must be saved.",
	"check_type": "machine",
	"status": status_dtbc_0039,
	"detail": detail_dtbc_0039,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Disable saving browser history Policy State: Disabled Policy Value: N/A",
}

# DTBC-0045 | V-245539 | CAT II | machine
# Check text: DISA's path names DefaultCookiesSetting as a key; it is a value under the Chrome key.
_m_dtbc_0045(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "DefaultCookiesSetting") == 4
}

missing_dtbc_0045 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0045 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "DefaultCookiesSetting", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0045 := false

machine_dtbc_0045 if _m_dtbc_0045(input.registry)

default pass_dtbc_0045 := false

pass_dtbc_0045 if {
	count(missing_dtbc_0045) == 0
	count(invalid_dtbc_0045) == 0
	machine_dtbc_0045
}

status_dtbc_0045 := "Not_a_Finding" if pass_dtbc_0045

else := "Open" if count(missing_dtbc_0045) > 0

else := "Open" if count(invalid_dtbc_0045) > 0

else := "Open"

detail_dtbc_0045 := "DTBC-0045: Not_a_Finding" if pass_dtbc_0045

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0045", concat(", ", missing_dtbc_0045)]) if count(missing_dtbc_0045) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0045", concat("; ", invalid_dtbc_0045)]) if count(invalid_dtbc_0045) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0045", "HKLM\\Software\\Policies\\Google\\Chrome\\DefaultCookiesSetting must be REG_DWORD 4"])

finding_dtbc_0045 := {
	"vuln_id": "V-245539",
	"stig_id": "DTBC-0045",
	"severity": "CAT II",
	"rule_title": "Session only based cookies must be enabled.",
	"check_type": "machine",
	"status": status_dtbc_0045,
	"detail": detail_dtbc_0045,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Content Settings. - Policy Name: Default cookies setting - Policy State: Enabled - Policy Value: Keep cookies for the duration of the session",
}

# DTBC-0050 | V-221584 | CAT II | machine
# Check text: supported version: installed version against the vendor's oldest supported version.
_x_missing_dtbc_0050 contains "chrome.version" if lib.absent_path(["chrome", "version"])
_x_missing_dtbc_0050 contains "chrome.oldest_supported_version" if lib.absent_path(["chrome", "oldest_supported_version"])
_x_missing_dtbc_0050 contains "chrome.oldest_supported_source" if lib.absent_path(["chrome", "oldest_supported_source"])

_x_invalid_dtbc_0050 contains "chrome.version is not a dotted version of 1 to 4 whole numbers" if {
	not lib.absent_path(["chrome", "version"])
	not lib.version_parts(input.chrome.version)
}

_x_invalid_dtbc_0050 contains "chrome.oldest_supported_version is not a dotted version of 1 to 4 whole numbers" if {
	not lib.absent_path(["chrome", "oldest_supported_version"])
	not lib.version_parts(input.chrome.oldest_supported_version)
}

_x_invalid_dtbc_0050 contains "chrome.oldest_supported_source is not a non-empty string naming the vendor data" if {
	not lib.absent_path(["chrome", "oldest_supported_source"])
	not lib.nonempty_string(input.chrome.oldest_supported_source)
}

missing_dtbc_0050 := array.concat([], sort([p | some p in _x_missing_dtbc_0050]))

invalid_dtbc_0050 := array.concat([], sort([p | some p in _x_invalid_dtbc_0050]))

default machine_dtbc_0050 := false

machine_dtbc_0050 if {
	lib.version_at_least(input.chrome.version, input.chrome.oldest_supported_version)
}

default pass_dtbc_0050 := false

pass_dtbc_0050 if {
	count(missing_dtbc_0050) == 0
	count(invalid_dtbc_0050) == 0
	machine_dtbc_0050
}

status_dtbc_0050 := "Not_a_Finding" if pass_dtbc_0050

else := "Open" if count(missing_dtbc_0050) > 0

else := "Open" if count(invalid_dtbc_0050) > 0

else := "Open"

detail_dtbc_0050 := "DTBC-0050: Not_a_Finding" if pass_dtbc_0050

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0050", concat(", ", missing_dtbc_0050)]) if count(missing_dtbc_0050) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0050", concat("; ", invalid_dtbc_0050)]) if count(invalid_dtbc_0050) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0050", "the installed Google Chrome version must be at or above the oldest version Google supports"])

finding_dtbc_0050 := {
	"vuln_id": "V-221584",
	"stig_id": "DTBC-0050",
	"severity": "CAT II",
	"rule_title": "The version of Google Chrome running on the system must be a supported version.",
	"check_type": "machine",
	"status": status_dtbc_0050,
	"detail": detail_dtbc_0050,
	"fix_text": "Install a supported version of Google Chrome.",
}

# DTBC-0052 | V-221586 | CAT II | machine
_m_dtbc_0052(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "AllowDeletingBrowserHistory") == 0
}

missing_dtbc_0052 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0052 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "AllowDeletingBrowserHistory", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0052 := false

machine_dtbc_0052 if _m_dtbc_0052(input.registry)

default pass_dtbc_0052 := false

pass_dtbc_0052 if {
	count(missing_dtbc_0052) == 0
	count(invalid_dtbc_0052) == 0
	machine_dtbc_0052
}

status_dtbc_0052 := "Not_a_Finding" if pass_dtbc_0052

else := "Open" if count(missing_dtbc_0052) > 0

else := "Open" if count(invalid_dtbc_0052) > 0

else := "Open"

detail_dtbc_0052 := "DTBC-0052: Not_a_Finding" if pass_dtbc_0052

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0052", concat(", ", missing_dtbc_0052)]) if count(missing_dtbc_0052) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0052", concat("; ", invalid_dtbc_0052)]) if count(invalid_dtbc_0052) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0052", "HKLM\\Software\\Policies\\Google\\Chrome\\AllowDeletingBrowserHistory must be REG_DWORD 0"])

finding_dtbc_0052 := {
	"vuln_id": "V-221586",
	"stig_id": "DTBC-0052",
	"severity": "CAT II",
	"rule_title": "Deletion of browser history must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0052,
	"detail": detail_dtbc_0052,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Enable deleting browser and download history Policy State: Disabled Policy Value: N/A",
}

# DTBC-0053 | V-221587 | CAT II | machine
_m_dtbc_0053(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "PromptForDownloadLocation") == 1
}

missing_dtbc_0053 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0053 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "PromptForDownloadLocation", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0053 := false

machine_dtbc_0053 if _m_dtbc_0053(input.registry)

default pass_dtbc_0053 := false

pass_dtbc_0053 if {
	count(missing_dtbc_0053) == 0
	count(invalid_dtbc_0053) == 0
	machine_dtbc_0053
}

status_dtbc_0053 := "Not_a_Finding" if pass_dtbc_0053

else := "Open" if count(missing_dtbc_0053) > 0

else := "Open" if count(invalid_dtbc_0053) > 0

else := "Open"

detail_dtbc_0053 := "DTBC-0053: Not_a_Finding" if pass_dtbc_0053

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0053", concat(", ", missing_dtbc_0053)]) if count(missing_dtbc_0053) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0053", concat("; ", invalid_dtbc_0053)]) if count(invalid_dtbc_0053) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0053", "HKLM\\Software\\Policies\\Google\\Chrome\\PromptForDownloadLocation must be REG_DWORD 1"])

finding_dtbc_0053 := {
	"vuln_id": "V-221587",
	"stig_id": "DTBC-0053",
	"severity": "CAT II",
	"rule_title": "Prompt for download location must be enabled.",
	"check_type": "machine",
	"status": status_dtbc_0053,
	"detail": detail_dtbc_0053,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Ask where to save each file before downloading Policy State: Enabled Policy Value: N/A",
}

# DTBC-0055 | V-221588 | CAT II | machine
# Check text: finding when absent or 0 (no other value is named); SIPRNet NA.
_m_dtbc_0055(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "DownloadRestrictions") != 0
}

_x_missing_dtbc_0055 contains "attest.system_on_siprnet" if lib.absent_path(["attest", "system_on_siprnet"])

_x_invalid_dtbc_0055 contains "attest.system_on_siprnet is not a boolean" if {
	not lib.absent_path(["attest", "system_on_siprnet"])
	not is_boolean(input.attest.system_on_siprnet)
}

missing_dtbc_0055 := array.concat(lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"]), sort([p | some p in _x_missing_dtbc_0055]))

invalid_dtbc_0055 := array.concat([m | some r in [["HKLM\\software\\policies\\google\\chrome", "DownloadRestrictions", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])], sort([p | some p in _x_invalid_dtbc_0055]))

default machine_dtbc_0055 := false

machine_dtbc_0055 if _m_dtbc_0055(input.registry)

default pass_dtbc_0055 := false

pass_dtbc_0055 if {
	count(missing_dtbc_0055) == 0
	count(invalid_dtbc_0055) == 0
	machine_dtbc_0055
}

default na_dtbc_0055 := false

na_dtbc_0055 if input.attest.system_on_siprnet == true

status_dtbc_0055 := "Not_a_Finding" if pass_dtbc_0055

else := "Not_Applicable" if na_dtbc_0055

else := "Open" if count(missing_dtbc_0055) > 0

else := "Open" if count(invalid_dtbc_0055) > 0

else := "Open"

detail_dtbc_0055 := "DTBC-0055: Not_a_Finding" if pass_dtbc_0055

else := "DTBC-0055: Not_Applicable \u2014 the system is on the SIPRNet: the check text makes this rule Not Applicable" if na_dtbc_0055

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0055", concat(", ", missing_dtbc_0055)]) if count(missing_dtbc_0055) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0055", concat("; ", invalid_dtbc_0055)]) if count(invalid_dtbc_0055) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0055", "HKLM\\Software\\Policies\\Google\\Chrome\\DownloadRestrictions must exist and must not be REG_DWORD 0"])

finding_dtbc_0055 := {
	"vuln_id": "V-221588",
	"stig_id": "DTBC-0055",
	"severity": "CAT II",
	"rule_title": "Download restrictions must be configured.",
	"check_type": "machine",
	"status": status_dtbc_0055,
	"detail": detail_dtbc_0055,
	"fix_text": "If the system is on the SIPRNet, this requirement is Not Applicable. Windows group policy: 1. Open the group policy editor tool with gpedit.msc. 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Allow download restrictions Policy State: 1, 2, or 4 Policy Value: N/A",
}

# DTBC-0057 | V-221590 | CAT II | machine
_m_dtbc_0057(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "SafeBrowsingExtendedReportingEnabled") == 0
}

missing_dtbc_0057 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0057 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "SafeBrowsingExtendedReportingEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0057 := false

machine_dtbc_0057 if _m_dtbc_0057(input.registry)

default pass_dtbc_0057 := false

pass_dtbc_0057 if {
	count(missing_dtbc_0057) == 0
	count(invalid_dtbc_0057) == 0
	machine_dtbc_0057
}

status_dtbc_0057 := "Not_a_Finding" if pass_dtbc_0057

else := "Open" if count(missing_dtbc_0057) > 0

else := "Open" if count(invalid_dtbc_0057) > 0

else := "Open"

detail_dtbc_0057 := "DTBC-0057: Not_a_Finding" if pass_dtbc_0057

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0057", concat(", ", missing_dtbc_0057)]) if count(missing_dtbc_0057) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0057", concat("; ", invalid_dtbc_0057)]) if count(invalid_dtbc_0057) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0057", "HKLM\\Software\\Policies\\Google\\Chrome\\SafeBrowsingExtendedReportingEnabled must be REG_DWORD 0"])

finding_dtbc_0057 := {
	"vuln_id": "V-221590",
	"stig_id": "DTBC-0057",
	"severity": "CAT II",
	"rule_title": "Safe Browsing Extended Reporting must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0057,
	"detail": detail_dtbc_0057,
	"fix_text": "Windows group policy: 1. Open the “group policy editor” tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Safe Browsing settings\\ Policy Name: Enable Safe Browsing Extended Reporting Policy State: Disabled Policy Value: N/A",
}

# DTBC-0058 | V-221591 | CAT II | machine
_m_dtbc_0058(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "DefaultWebUsbGuardSetting") == 2
}

missing_dtbc_0058 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0058 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "DefaultWebUsbGuardSetting", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0058 := false

machine_dtbc_0058 if _m_dtbc_0058(input.registry)

default pass_dtbc_0058 := false

pass_dtbc_0058 if {
	count(missing_dtbc_0058) == 0
	count(invalid_dtbc_0058) == 0
	machine_dtbc_0058
}

status_dtbc_0058 := "Not_a_Finding" if pass_dtbc_0058

else := "Open" if count(missing_dtbc_0058) > 0

else := "Open" if count(invalid_dtbc_0058) > 0

else := "Open"

detail_dtbc_0058 := "DTBC-0058: Not_a_Finding" if pass_dtbc_0058

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0058", concat(", ", missing_dtbc_0058)]) if count(missing_dtbc_0058) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0058", concat("; ", invalid_dtbc_0058)]) if count(invalid_dtbc_0058) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0058", "HKLM\\Software\\Policies\\Google\\Chrome\\DefaultWebUsbGuardSetting must be REG_DWORD 2"])

finding_dtbc_0058 := {
	"vuln_id": "V-221591",
	"stig_id": "DTBC-0058",
	"severity": "CAT II",
	"rule_title": "WebUSB must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0058,
	"detail": detail_dtbc_0058,
	"fix_text": "Windows group policy: 1. Open the “group policy editor” tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Content Settings Policy Name: Control use of the WebUSB API Policy State: Enabled Policy Value: 2",
}

# DTBC-0063 | V-221594 | CAT II | machine
_m_dtbc_0063(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "EnableMediaRouter") == 0
}

missing_dtbc_0063 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0063 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "EnableMediaRouter", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0063 := false

machine_dtbc_0063 if _m_dtbc_0063(input.registry)

default pass_dtbc_0063 := false

pass_dtbc_0063 if {
	count(missing_dtbc_0063) == 0
	count(invalid_dtbc_0063) == 0
	machine_dtbc_0063
}

status_dtbc_0063 := "Not_a_Finding" if pass_dtbc_0063

else := "Open" if count(missing_dtbc_0063) > 0

else := "Open" if count(invalid_dtbc_0063) > 0

else := "Open"

detail_dtbc_0063 := "DTBC-0063: Not_a_Finding" if pass_dtbc_0063

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0063", concat(", ", missing_dtbc_0063)]) if count(missing_dtbc_0063) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0063", concat("; ", invalid_dtbc_0063)]) if count(invalid_dtbc_0063) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0063", "HKLM\\Software\\Policies\\Google\\Chrome\\EnableMediaRouter must be REG_DWORD 0"])

finding_dtbc_0063 := {
	"vuln_id": "V-221594",
	"stig_id": "DTBC-0063",
	"severity": "CAT II",
	"rule_title": "Google Cast must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0063,
	"detail": detail_dtbc_0063,
	"fix_text": "Windows group policy: 1. Open the “group policy editor” tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Google Cast Policy Name: Enable Google Cast Policy State: Disabled Policy Value: N/A",
}

# DTBC-0064 | V-221595 | CAT II | machine
_m_dtbc_0064(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "AutoplayAllowed") == 0
}

missing_dtbc_0064 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0064 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "AutoplayAllowed", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0064 := false

machine_dtbc_0064 if _m_dtbc_0064(input.registry)

default pass_dtbc_0064 := false

pass_dtbc_0064 if {
	count(missing_dtbc_0064) == 0
	count(invalid_dtbc_0064) == 0
	machine_dtbc_0064
}

status_dtbc_0064 := "Not_a_Finding" if pass_dtbc_0064

else := "Open" if count(missing_dtbc_0064) > 0

else := "Open" if count(invalid_dtbc_0064) > 0

else := "Open"

detail_dtbc_0064 := "DTBC-0064: Not_a_Finding" if pass_dtbc_0064

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0064", concat(", ", missing_dtbc_0064)]) if count(missing_dtbc_0064) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0064", concat("; ", invalid_dtbc_0064)]) if count(invalid_dtbc_0064) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0064", "HKLM\\Software\\Policies\\Google\\Chrome\\AutoplayAllowed must be REG_DWORD 0"])

finding_dtbc_0064 := {
	"vuln_id": "V-221595",
	"stig_id": "DTBC-0064",
	"severity": "CAT II",
	"rule_title": "Autoplay must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0064,
	"detail": detail_dtbc_0064,
	"fix_text": "Windows group policy: 1. Open the “group policy editor” tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Allow media autoplay Policy State: Disabled Policy Value: N/A",
}

# DTBC-0065 | V-221596 | CAT II | machine+attestation
# Check text: optional allow list.
_m_dtbc_0065(reg) if {
	_ := lib.entry(reg, "HKLM\\software\\policies\\google\\chrome\\autoplayallowlist")
}

_p_dtbc_0065(reg) if {
	lib.list_unconfigured(reg, "HKLM\\software\\policies\\google\\chrome\\autoplayallowlist")
}

missing_dtbc_0065 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome\\autoplayallowlist"])

invalid_dtbc_0065 := [m | some p in ["HKLM\\software\\policies\\google\\chrome\\autoplayallowlist"]; some m in lib.key_problems(input.registry, p)]

default machine_dtbc_0065 := false

machine_dtbc_0065 if _m_dtbc_0065(input.registry)

default passalt_dtbc_0065 := false

passalt_dtbc_0065 if _p_dtbc_0065(input.registry)

default pass_dtbc_0065 := false

pass_dtbc_0065 if {
	count(missing_dtbc_0065) == 0
	count(invalid_dtbc_0065) == 0
	machine_dtbc_0065
	input.attest.dtbc_0065_allowlist_entries_approved == true
}

pass_dtbc_0065 if {
	count(missing_dtbc_0065) == 0
	count(invalid_dtbc_0065) == 0
	passalt_dtbc_0065
}

status_dtbc_0065 := "Not_a_Finding" if pass_dtbc_0065

else := "Open" if count(missing_dtbc_0065) > 0

else := "Open" if count(invalid_dtbc_0065) > 0

else := "Open" if not machine_dtbc_0065

else := "Not_Reviewed"

detail_dtbc_0065 := "DTBC-0065: Not_a_Finding" if pass_dtbc_0065

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0065", concat(", ", missing_dtbc_0065)]) if count(missing_dtbc_0065) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0065", concat("; ", invalid_dtbc_0065)]) if count(invalid_dtbc_0065) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0065", "HKLM\\software\\policies\\google\\chrome\\autoplayallowlist configured: its entries need the attested administrator approval"]) if not machine_dtbc_0065

else := "DTBC-0065: Not_Reviewed \u2014 input.attest.dtbc_0065_allowlist_entries_approved must be true: every URL in AutoplayAllowlist is administrator-approved"

finding_dtbc_0065 := {
	"vuln_id": "V-221596",
	"stig_id": "DTBC-0065",
	"severity": "CAT II",
	"rule_title": "URLs must be allowlisted for Autoplay use.",
	"check_type": "machine+attestation",
	"status": status_dtbc_0065,
	"detail": detail_dtbc_0065,
	"fix_text": "Windows group policy: 1. Open the “group policy editor” tool with gpedit.msc. 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome - Policy Name: Allow media autoplay on a allowlist of URL patterns. - Policy State: Enabled - Policy Value 1: [*.]mil - Policy Value 2: [*.]gov Note: Policy values are examples.",
}

# DTBC-0066 | V-221597 | CAT II | machine
_m_dtbc_0066(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "UrlKeyedAnonymizedDataCollectionEnabled") == 0
}

missing_dtbc_0066 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0066 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "UrlKeyedAnonymizedDataCollectionEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0066 := false

machine_dtbc_0066 if _m_dtbc_0066(input.registry)

default pass_dtbc_0066 := false

pass_dtbc_0066 if {
	count(missing_dtbc_0066) == 0
	count(invalid_dtbc_0066) == 0
	machine_dtbc_0066
}

status_dtbc_0066 := "Not_a_Finding" if pass_dtbc_0066

else := "Open" if count(missing_dtbc_0066) > 0

else := "Open" if count(invalid_dtbc_0066) > 0

else := "Open"

detail_dtbc_0066 := "DTBC-0066: Not_a_Finding" if pass_dtbc_0066

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0066", concat(", ", missing_dtbc_0066)]) if count(missing_dtbc_0066) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0066", concat("; ", invalid_dtbc_0066)]) if count(invalid_dtbc_0066) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0066", "HKLM\\Software\\Policies\\Google\\Chrome\\UrlKeyedAnonymizedDataCollectionEnabled must be REG_DWORD 0"])

finding_dtbc_0066 := {
	"vuln_id": "V-221597",
	"stig_id": "DTBC-0066",
	"severity": "CAT II",
	"rule_title": "Anonymized data collection must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0066,
	"detail": detail_dtbc_0066,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Enable URL-keyed anonymized data collection Policy State: Disabled Policy Value: NA",
}

# DTBC-0067 | V-221598 | CAT II | machine
_m_dtbc_0067(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "WebRtcEventLogCollectionAllowed") == 0
}

missing_dtbc_0067 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0067 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "WebRtcEventLogCollectionAllowed", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0067 := false

machine_dtbc_0067 if _m_dtbc_0067(input.registry)

default pass_dtbc_0067 := false

pass_dtbc_0067 if {
	count(missing_dtbc_0067) == 0
	count(invalid_dtbc_0067) == 0
	machine_dtbc_0067
}

status_dtbc_0067 := "Not_a_Finding" if pass_dtbc_0067

else := "Open" if count(missing_dtbc_0067) > 0

else := "Open" if count(invalid_dtbc_0067) > 0

else := "Open"

detail_dtbc_0067 := "DTBC-0067: Not_a_Finding" if pass_dtbc_0067

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0067", concat(", ", missing_dtbc_0067)]) if count(missing_dtbc_0067) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0067", concat("; ", invalid_dtbc_0067)]) if count(invalid_dtbc_0067) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0067", "HKLM\\Software\\Policies\\Google\\Chrome\\WebRtcEventLogCollectionAllowed must be REG_DWORD 0"])

finding_dtbc_0067 := {
	"vuln_id": "V-221598",
	"stig_id": "DTBC-0067",
	"severity": "CAT II",
	"rule_title": "Collection of WebRTC event logs must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0067,
	"detail": detail_dtbc_0067,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Allow collection of WebRTC event logs from Google services Policy State: Disabled Policy Value: NA",
}

# DTBC-0068 | V-221599 | CAT III | machine
# Check text: phrased 'the key DeveloperToolsAvailability does not exist or is not set to 2'.
_m_dtbc_0068(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "DeveloperToolsAvailability") == 2
}

missing_dtbc_0068 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0068 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "DeveloperToolsAvailability", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0068 := false

machine_dtbc_0068 if _m_dtbc_0068(input.registry)

default pass_dtbc_0068 := false

pass_dtbc_0068 if {
	count(missing_dtbc_0068) == 0
	count(invalid_dtbc_0068) == 0
	machine_dtbc_0068
}

status_dtbc_0068 := "Not_a_Finding" if pass_dtbc_0068

else := "Open" if count(missing_dtbc_0068) > 0

else := "Open" if count(invalid_dtbc_0068) > 0

else := "Open"

detail_dtbc_0068 := "DTBC-0068: Not_a_Finding" if pass_dtbc_0068

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0068", concat(", ", missing_dtbc_0068)]) if count(missing_dtbc_0068) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0068", concat("; ", invalid_dtbc_0068)]) if count(invalid_dtbc_0068) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0068", "HKLM\\Software\\Policies\\Google\\Chrome\\DeveloperToolsAvailability must be REG_DWORD 2"])

finding_dtbc_0068 := {
	"vuln_id": "V-221599",
	"stig_id": "DTBC-0068",
	"severity": "CAT III",
	"rule_title": "Chrome development tools must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0068,
	"detail": detail_dtbc_0068,
	"fix_text": "Windows group policy: 1. Open the \"group policy editor\" tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome Policy Name: Control where Developer Tools can be used Policy State: Enabled Policy Value: Disallow usage of the Developer Tools",
}

# DTBC-0069 | V-226401 | CAT II | machine
_m_dtbc_0069(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "BrowserGuestModeEnabled") == 0
}

missing_dtbc_0069 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0069 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "BrowserGuestModeEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0069 := false

machine_dtbc_0069 if _m_dtbc_0069(input.registry)

default pass_dtbc_0069 := false

pass_dtbc_0069 if {
	count(missing_dtbc_0069) == 0
	count(invalid_dtbc_0069) == 0
	machine_dtbc_0069
}

status_dtbc_0069 := "Not_a_Finding" if pass_dtbc_0069

else := "Open" if count(missing_dtbc_0069) > 0

else := "Open" if count(invalid_dtbc_0069) > 0

else := "Open"

detail_dtbc_0069 := "DTBC-0069: Not_a_Finding" if pass_dtbc_0069

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0069", concat(", ", missing_dtbc_0069)]) if count(missing_dtbc_0069) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0069", concat("; ", invalid_dtbc_0069)]) if count(invalid_dtbc_0069) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0069", "HKLM\\Software\\Policies\\Google\\Chrome\\BrowserGuestModeEnabled must be REG_DWORD 0"])

finding_dtbc_0069 := {
	"vuln_id": "V-226401",
	"stig_id": "DTBC-0069",
	"severity": "CAT II",
	"rule_title": "Guest Mode must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0069,
	"detail": detail_dtbc_0069,
	"fix_text": "Windows group policy: 1. Open the \"group policy editor\" tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Enable guest mode in browser Policy State: Disabled",
}

# DTBC-0070 | V-226402 | CAT II | machine
_m_dtbc_0070(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "AutofillCreditCardEnabled") == 0
}

missing_dtbc_0070 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0070 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "AutofillCreditCardEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0070 := false

machine_dtbc_0070 if _m_dtbc_0070(input.registry)

default pass_dtbc_0070 := false

pass_dtbc_0070 if {
	count(missing_dtbc_0070) == 0
	count(invalid_dtbc_0070) == 0
	machine_dtbc_0070
}

status_dtbc_0070 := "Not_a_Finding" if pass_dtbc_0070

else := "Open" if count(missing_dtbc_0070) > 0

else := "Open" if count(invalid_dtbc_0070) > 0

else := "Open"

detail_dtbc_0070 := "DTBC-0070: Not_a_Finding" if pass_dtbc_0070

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0070", concat(", ", missing_dtbc_0070)]) if count(missing_dtbc_0070) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0070", concat("; ", invalid_dtbc_0070)]) if count(invalid_dtbc_0070) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0070", "HKLM\\Software\\Policies\\Google\\Chrome\\AutofillCreditCardEnabled must be REG_DWORD 0"])

finding_dtbc_0070 := {
	"vuln_id": "V-226402",
	"stig_id": "DTBC-0070",
	"severity": "CAT II",
	"rule_title": "AutoFill for credit cards must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0070,
	"detail": detail_dtbc_0070,
	"fix_text": "Windows group policy: 1. Open the \"group policy editor\" tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Enable AutoFill for credit cards Policy State: Disabled",
}

# DTBC-0071 | V-226403 | CAT II | machine
_m_dtbc_0071(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "AutofillAddressEnabled") == 0
}

missing_dtbc_0071 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0071 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "AutofillAddressEnabled", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0071 := false

machine_dtbc_0071 if _m_dtbc_0071(input.registry)

default pass_dtbc_0071 := false

pass_dtbc_0071 if {
	count(missing_dtbc_0071) == 0
	count(invalid_dtbc_0071) == 0
	machine_dtbc_0071
}

status_dtbc_0071 := "Not_a_Finding" if pass_dtbc_0071

else := "Open" if count(missing_dtbc_0071) > 0

else := "Open" if count(invalid_dtbc_0071) > 0

else := "Open"

detail_dtbc_0071 := "DTBC-0071: Not_a_Finding" if pass_dtbc_0071

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0071", concat(", ", missing_dtbc_0071)]) if count(missing_dtbc_0071) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0071", concat("; ", invalid_dtbc_0071)]) if count(invalid_dtbc_0071) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0071", "HKLM\\Software\\Policies\\Google\\Chrome\\AutofillAddressEnabled must be REG_DWORD 0"])

finding_dtbc_0071 := {
	"vuln_id": "V-226403",
	"stig_id": "DTBC-0071",
	"severity": "CAT II",
	"rule_title": "AutoFill for addresses must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0071,
	"detail": detail_dtbc_0071,
	"fix_text": "Windows group policy: 1. Open the \"group policy editor\" tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Enable AutoFill for addresses Policy State: Disabled",
}

# DTBC-0072 | V-226404 | CAT II | machine
_m_dtbc_0072(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "ImportAutofillFormData") == 0
}

missing_dtbc_0072 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0072 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "ImportAutofillFormData", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0072 := false

machine_dtbc_0072 if _m_dtbc_0072(input.registry)

default pass_dtbc_0072 := false

pass_dtbc_0072 if {
	count(missing_dtbc_0072) == 0
	count(invalid_dtbc_0072) == 0
	machine_dtbc_0072
}

status_dtbc_0072 := "Not_a_Finding" if pass_dtbc_0072

else := "Open" if count(missing_dtbc_0072) > 0

else := "Open" if count(invalid_dtbc_0072) > 0

else := "Open"

detail_dtbc_0072 := "DTBC-0072: Not_a_Finding" if pass_dtbc_0072

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0072", concat(", ", missing_dtbc_0072)]) if count(missing_dtbc_0072) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0072", concat("; ", invalid_dtbc_0072)]) if count(invalid_dtbc_0072) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0072", "HKLM\\Software\\Policies\\Google\\Chrome\\ImportAutofillFormData must be REG_DWORD 0"])

finding_dtbc_0072 := {
	"vuln_id": "V-226404",
	"stig_id": "DTBC-0072",
	"severity": "CAT II",
	"rule_title": "Import AutoFill form data must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0072,
	"detail": detail_dtbc_0072,
	"fix_text": "Windows group policy: 1. Open the \"group policy editor\" tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\ Policy Name: Import autofill form data from default browser on first run Policy State: Disabled",
}

# DTBC-0073 | V-241787 | CAT II | machine
_m_dtbc_0073(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "DefaultWebBluetoothGuardSetting") == 2
}

missing_dtbc_0073 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0073 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "DefaultWebBluetoothGuardSetting", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0073 := false

machine_dtbc_0073 if _m_dtbc_0073(input.registry)

default pass_dtbc_0073 := false

pass_dtbc_0073 if {
	count(missing_dtbc_0073) == 0
	count(invalid_dtbc_0073) == 0
	machine_dtbc_0073
}

status_dtbc_0073 := "Not_a_Finding" if pass_dtbc_0073

else := "Open" if count(missing_dtbc_0073) > 0

else := "Open" if count(invalid_dtbc_0073) > 0

else := "Open"

detail_dtbc_0073 := "DTBC-0073: Not_a_Finding" if pass_dtbc_0073

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0073", concat(", ", missing_dtbc_0073)]) if count(missing_dtbc_0073) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0073", concat("; ", invalid_dtbc_0073)]) if count(invalid_dtbc_0073) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0073", "HKLM\\Software\\Policies\\Google\\Chrome\\DefaultWebBluetoothGuardSetting must be REG_DWORD 2"])

finding_dtbc_0073 := {
	"vuln_id": "V-241787",
	"stig_id": "DTBC-0073",
	"severity": "CAT II",
	"rule_title": "Web Bluetooth API must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0073,
	"detail": detail_dtbc_0073,
	"fix_text": "Windows group policy: 1. Open the “group policy editor” tool with gpedit.msc 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Content Settings Policy Name: Control use of the Web Bluetooth API Policy State: Enabled Policy Value: Do not allow any site to request access to Bluetooth devices via the Web Bluetooth API",
}

# DTBC-0074 | V-245538 | CAT II | machine
_m_dtbc_0074(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "QuicAllowed") == 0
}

missing_dtbc_0074 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0074 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "QuicAllowed", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0074 := false

machine_dtbc_0074 if _m_dtbc_0074(input.registry)

default pass_dtbc_0074 := false

pass_dtbc_0074 if {
	count(missing_dtbc_0074) == 0
	count(invalid_dtbc_0074) == 0
	machine_dtbc_0074
}

status_dtbc_0074 := "Not_a_Finding" if pass_dtbc_0074

else := "Open" if count(missing_dtbc_0074) > 0

else := "Open" if count(invalid_dtbc_0074) > 0

else := "Open"

detail_dtbc_0074 := "DTBC-0074: Not_a_Finding" if pass_dtbc_0074

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0074", concat(", ", missing_dtbc_0074)]) if count(missing_dtbc_0074) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0074", concat("; ", invalid_dtbc_0074)]) if count(invalid_dtbc_0074) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0074", "HKLM\\Software\\Policies\\Google\\Chrome\\QuicAllowed must be REG_DWORD 0"])

finding_dtbc_0074 := {
	"vuln_id": "V-245538",
	"stig_id": "DTBC-0074",
	"severity": "CAT II",
	"rule_title": "Use of the QUIC protocol must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0074,
	"detail": detail_dtbc_0074,
	"fix_text": "Windows group policy: 1. Open the “group policy editor” tool with gpedit.msc. 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google Chrome. - Policy Name: Allow QUIC protocol - Policy State: Disabled - Policy Value: N/A",
}

# DTBC-0075 | V-275780 | CAT II | machine
_m_dtbc_0075(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "CreateThemesSettings") == 2
}

missing_dtbc_0075 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0075 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "CreateThemesSettings", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0075 := false

machine_dtbc_0075 if _m_dtbc_0075(input.registry)

default pass_dtbc_0075 := false

pass_dtbc_0075 if {
	count(missing_dtbc_0075) == 0
	count(invalid_dtbc_0075) == 0
	machine_dtbc_0075
}

status_dtbc_0075 := "Not_a_Finding" if pass_dtbc_0075

else := "Open" if count(missing_dtbc_0075) > 0

else := "Open" if count(invalid_dtbc_0075) > 0

else := "Open"

detail_dtbc_0075 := "DTBC-0075: Not_a_Finding" if pass_dtbc_0075

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0075", concat(", ", missing_dtbc_0075)]) if count(missing_dtbc_0075) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0075", concat("; ", invalid_dtbc_0075)]) if count(invalid_dtbc_0075) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0075", "HKLM\\Software\\Policies\\Google\\Chrome\\CreateThemesSettings must be REG_DWORD 2"])

finding_dtbc_0075 := {
	"vuln_id": "V-275780",
	"stig_id": "DTBC-0075",
	"severity": "CAT II",
	"rule_title": "Create Themes with AI must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0075,
	"detail": detail_dtbc_0075,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc. 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Generative AI Policy Name: Settings for Create Themes with AI Policy State: Enabled Policy Value: Do not allow Create Themes",
}

# DTBC-0076 | V-275781 | CAT II | machine
_m_dtbc_0076(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "DevToolsGenAiSettings") == 2
}

missing_dtbc_0076 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0076 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "DevToolsGenAiSettings", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0076 := false

machine_dtbc_0076 if _m_dtbc_0076(input.registry)

default pass_dtbc_0076 := false

pass_dtbc_0076 if {
	count(missing_dtbc_0076) == 0
	count(invalid_dtbc_0076) == 0
	machine_dtbc_0076
}

status_dtbc_0076 := "Not_a_Finding" if pass_dtbc_0076

else := "Open" if count(missing_dtbc_0076) > 0

else := "Open" if count(invalid_dtbc_0076) > 0

else := "Open"

detail_dtbc_0076 := "DTBC-0076: Not_a_Finding" if pass_dtbc_0076

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0076", concat(", ", missing_dtbc_0076)]) if count(missing_dtbc_0076) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0076", concat("; ", invalid_dtbc_0076)]) if count(invalid_dtbc_0076) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0076", "HKLM\\Software\\Policies\\Google\\Chrome\\DevToolsGenAiSettings must be REG_DWORD 2"])

finding_dtbc_0076 := {
	"vuln_id": "V-275781",
	"stig_id": "DTBC-0076",
	"severity": "CAT II",
	"rule_title": "DevTools Generative AI features must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0076,
	"detail": detail_dtbc_0076,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc. 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Generative AI Policy Name: Settings for DevTools Generative AI Features Policy State: Enabled Policy Value: Do not allow DevTools Generative AI Features",
}

# DTBC-0077 | V-275782 | CAT II | machine
_m_dtbc_0077(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "GenAILocalFoundationalModelSettings") == 1
}

missing_dtbc_0077 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0077 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "GenAILocalFoundationalModelSettings", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0077 := false

machine_dtbc_0077 if _m_dtbc_0077(input.registry)

default pass_dtbc_0077 := false

pass_dtbc_0077 if {
	count(missing_dtbc_0077) == 0
	count(invalid_dtbc_0077) == 0
	machine_dtbc_0077
}

status_dtbc_0077 := "Not_a_Finding" if pass_dtbc_0077

else := "Open" if count(missing_dtbc_0077) > 0

else := "Open" if count(invalid_dtbc_0077) > 0

else := "Open"

detail_dtbc_0077 := "DTBC-0077: Not_a_Finding" if pass_dtbc_0077

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0077", concat(", ", missing_dtbc_0077)]) if count(missing_dtbc_0077) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0077", concat("; ", invalid_dtbc_0077)]) if count(invalid_dtbc_0077) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0077", "HKLM\\Software\\Policies\\Google\\Chrome\\GenAILocalFoundationalModelSettings must be REG_DWORD 1"])

finding_dtbc_0077 := {
	"vuln_id": "V-275782",
	"stig_id": "DTBC-0077",
	"severity": "CAT II",
	"rule_title": "GenAI local foundational model must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0077,
	"detail": detail_dtbc_0077,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc. 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Generative AI Policy Name: Settings for GenAI local foundational model Policy State: Enabled Policy Value: Do not download model",
}

# DTBC-0078 | V-275783 | CAT II | machine
_m_dtbc_0078(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "HelpMeWriteSettings") == 2
}

missing_dtbc_0078 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0078 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "HelpMeWriteSettings", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0078 := false

machine_dtbc_0078 if _m_dtbc_0078(input.registry)

default pass_dtbc_0078 := false

pass_dtbc_0078 if {
	count(missing_dtbc_0078) == 0
	count(invalid_dtbc_0078) == 0
	machine_dtbc_0078
}

status_dtbc_0078 := "Not_a_Finding" if pass_dtbc_0078

else := "Open" if count(missing_dtbc_0078) > 0

else := "Open" if count(invalid_dtbc_0078) > 0

else := "Open"

detail_dtbc_0078 := "DTBC-0078: Not_a_Finding" if pass_dtbc_0078

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0078", concat(", ", missing_dtbc_0078)]) if count(missing_dtbc_0078) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0078", concat("; ", invalid_dtbc_0078)]) if count(invalid_dtbc_0078) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0078", "HKLM\\Software\\Policies\\Google\\Chrome\\HelpMeWriteSettings must be REG_DWORD 2"])

finding_dtbc_0078 := {
	"vuln_id": "V-275783",
	"stig_id": "DTBC-0078",
	"severity": "CAT II",
	"rule_title": "Help Me Write must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0078,
	"detail": detail_dtbc_0078,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc. 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Generative AI Policy Name: Settings forSettings for Help Me Write Policy State: Enabled Policy Value: Do not allow Help Me Write",
}

# DTBC-0079 | V-275784 | CAT II | machine
_m_dtbc_0079(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "HistorySearchSettings") == 2
}

missing_dtbc_0079 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0079 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "HistorySearchSettings", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0079 := false

machine_dtbc_0079 if _m_dtbc_0079(input.registry)

default pass_dtbc_0079 := false

pass_dtbc_0079 if {
	count(missing_dtbc_0079) == 0
	count(invalid_dtbc_0079) == 0
	machine_dtbc_0079
}

status_dtbc_0079 := "Not_a_Finding" if pass_dtbc_0079

else := "Open" if count(missing_dtbc_0079) > 0

else := "Open" if count(invalid_dtbc_0079) > 0

else := "Open"

detail_dtbc_0079 := "DTBC-0079: Not_a_Finding" if pass_dtbc_0079

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0079", concat(", ", missing_dtbc_0079)]) if count(missing_dtbc_0079) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0079", concat("; ", invalid_dtbc_0079)]) if count(invalid_dtbc_0079) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0079", "HKLM\\Software\\Policies\\Google\\Chrome\\HistorySearchSettings must be REG_DWORD 2"])

finding_dtbc_0079 := {
	"vuln_id": "V-275784",
	"stig_id": "DTBC-0079",
	"severity": "CAT II",
	"rule_title": "AI-powered History Search must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0079,
	"detail": detail_dtbc_0079,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc. 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Generative AI Policy Name: Settings for AI-powered History Search Policy State: Enabled Policy Value: Do not allow AI History Search",
}

# DTBC-0080 | V-275785 | CAT II | machine
_m_dtbc_0080(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\google\\chrome", "TabCompareSettings") == 2
}

missing_dtbc_0080 := lib.missing_hklm(["HKLM\\software\\policies\\google\\chrome"])

invalid_dtbc_0080 := [m | some r in [["HKLM\\software\\policies\\google\\chrome", "TabCompareSettings", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_dtbc_0080 := false

machine_dtbc_0080 if _m_dtbc_0080(input.registry)

default pass_dtbc_0080 := false

pass_dtbc_0080 if {
	count(missing_dtbc_0080) == 0
	count(invalid_dtbc_0080) == 0
	machine_dtbc_0080
}

status_dtbc_0080 := "Not_a_Finding" if pass_dtbc_0080

else := "Open" if count(missing_dtbc_0080) > 0

else := "Open" if count(invalid_dtbc_0080) > 0

else := "Open"

detail_dtbc_0080 := "DTBC-0080: Not_a_Finding" if pass_dtbc_0080

else := sprintf("%s: evidence missing — %s not collected", ["DTBC-0080", concat(", ", missing_dtbc_0080)]) if count(missing_dtbc_0080) > 0

else := sprintf("%s: evidence invalid — %s", ["DTBC-0080", concat("; ", invalid_dtbc_0080)]) if count(invalid_dtbc_0080) > 0

else := sprintf("%s: check failed — %s", ["DTBC-0080", "HKLM\\Software\\Policies\\Google\\Chrome\\TabCompareSettings must be REG_DWORD 2"])

finding_dtbc_0080 := {
	"vuln_id": "V-275785",
	"stig_id": "DTBC-0080",
	"severity": "CAT II",
	"rule_title": "Tab Compare Settings must be disabled.",
	"check_type": "machine",
	"status": status_dtbc_0080,
	"detail": detail_dtbc_0080,
	"fix_text": "Windows group policy: 1. Open the group policy editor tool with gpedit.msc. 2. Navigate to Policy Path: Computer Configuration\\Administrative Templates\\Google\\Google Chrome\\Generative AI Policy Name: Tab Compare settings Policy State: Enabled Policy Value: Do not allow Tab Compare",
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
	"registry[]": {"DTBC-0001", "DTBC-0002", "DTBC-0004", "DTBC-0005", "DTBC-0006", "DTBC-0007", "DTBC-0008", "DTBC-0009", "DTBC-0011", "DTBC-0017", "DTBC-0020", "DTBC-0021", "DTBC-0023", "DTBC-0025", "DTBC-0026", "DTBC-0027", "DTBC-0029", "DTBC-0030", "DTBC-0037", "DTBC-0038", "DTBC-0039", "DTBC-0045", "DTBC-0052", "DTBC-0053", "DTBC-0055", "DTBC-0057", "DTBC-0058", "DTBC-0063", "DTBC-0064", "DTBC-0065", "DTBC-0066", "DTBC-0067", "DTBC-0068", "DTBC-0069", "DTBC-0070", "DTBC-0071", "DTBC-0072", "DTBC-0073", "DTBC-0074", "DTBC-0075", "DTBC-0076", "DTBC-0077", "DTBC-0078", "DTBC-0079", "DTBC-0080"},
	"registry[].exists": {"DTBC-0001", "DTBC-0002", "DTBC-0004", "DTBC-0005", "DTBC-0006", "DTBC-0007", "DTBC-0008", "DTBC-0009", "DTBC-0011", "DTBC-0017", "DTBC-0020", "DTBC-0021", "DTBC-0023", "DTBC-0025", "DTBC-0026", "DTBC-0027", "DTBC-0029", "DTBC-0030", "DTBC-0037", "DTBC-0038", "DTBC-0039", "DTBC-0045", "DTBC-0052", "DTBC-0053", "DTBC-0055", "DTBC-0057", "DTBC-0058", "DTBC-0063", "DTBC-0064", "DTBC-0065", "DTBC-0066", "DTBC-0067", "DTBC-0068", "DTBC-0069", "DTBC-0070", "DTBC-0071", "DTBC-0072", "DTBC-0073", "DTBC-0074", "DTBC-0075", "DTBC-0076", "DTBC-0077", "DTBC-0078", "DTBC-0079", "DTBC-0080"},
	"registry[].values": {"DTBC-0001", "DTBC-0002", "DTBC-0004", "DTBC-0005", "DTBC-0006", "DTBC-0007", "DTBC-0008", "DTBC-0009", "DTBC-0011", "DTBC-0017", "DTBC-0020", "DTBC-0021", "DTBC-0023", "DTBC-0025", "DTBC-0026", "DTBC-0027", "DTBC-0029", "DTBC-0030", "DTBC-0037", "DTBC-0038", "DTBC-0039", "DTBC-0045", "DTBC-0052", "DTBC-0053", "DTBC-0055", "DTBC-0057", "DTBC-0058", "DTBC-0063", "DTBC-0064", "DTBC-0065", "DTBC-0066", "DTBC-0067", "DTBC-0068", "DTBC-0069", "DTBC-0070", "DTBC-0071", "DTBC-0072", "DTBC-0073", "DTBC-0074", "DTBC-0075", "DTBC-0076", "DTBC-0077", "DTBC-0078", "DTBC-0079", "DTBC-0080"},
	"registry[].values[]": {"DTBC-0001", "DTBC-0002", "DTBC-0004", "DTBC-0005", "DTBC-0006", "DTBC-0007", "DTBC-0008", "DTBC-0009", "DTBC-0011", "DTBC-0017", "DTBC-0020", "DTBC-0021", "DTBC-0023", "DTBC-0025", "DTBC-0026", "DTBC-0027", "DTBC-0029", "DTBC-0030", "DTBC-0037", "DTBC-0038", "DTBC-0039", "DTBC-0045", "DTBC-0052", "DTBC-0053", "DTBC-0055", "DTBC-0057", "DTBC-0058", "DTBC-0063", "DTBC-0064", "DTBC-0065", "DTBC-0066", "DTBC-0067", "DTBC-0068", "DTBC-0069", "DTBC-0070", "DTBC-0071", "DTBC-0072", "DTBC-0073", "DTBC-0074", "DTBC-0075", "DTBC-0076", "DTBC-0077", "DTBC-0078", "DTBC-0079", "DTBC-0080"},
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
		finding_dtbc_0001,
		finding_dtbc_0002,
		finding_dtbc_0004,
		finding_dtbc_0005,
		finding_dtbc_0006,
		finding_dtbc_0007,
		finding_dtbc_0008,
		finding_dtbc_0009,
		finding_dtbc_0011,
		finding_dtbc_0017,
		finding_dtbc_0020,
		finding_dtbc_0021,
		finding_dtbc_0023,
		finding_dtbc_0025,
		finding_dtbc_0026,
		finding_dtbc_0027,
		finding_dtbc_0029,
		finding_dtbc_0030,
		finding_dtbc_0037,
		finding_dtbc_0038,
		finding_dtbc_0039,
		finding_dtbc_0045,
		finding_dtbc_0050,
		finding_dtbc_0052,
		finding_dtbc_0053,
		finding_dtbc_0055,
		finding_dtbc_0057,
		finding_dtbc_0058,
		finding_dtbc_0063,
		finding_dtbc_0064,
		finding_dtbc_0065,
		finding_dtbc_0066,
		finding_dtbc_0067,
		finding_dtbc_0068,
		finding_dtbc_0069,
		finding_dtbc_0070,
		finding_dtbc_0071,
		finding_dtbc_0072,
		finding_dtbc_0073,
		finding_dtbc_0074,
		finding_dtbc_0075,
		finding_dtbc_0076,
		finding_dtbc_0077,
		finding_dtbc_0078,
		finding_dtbc_0079,
		finding_dtbc_0080,
	]
]
