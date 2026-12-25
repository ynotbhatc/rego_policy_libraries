# METADATA
# title: "DISA STIG — Microsoft Office 365 ProPlus Security Technical Implementation Guide — rules_wd"
# custom:
#   class: security
#   framework: stig_office_365_proplus
#   source: disa
#   domains: [windows, m365]
#   coverage:
#     checks: 19
#     cited: 19
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.office_365_proplus.rules_wd

# DISA STIG — Microsoft Office 365 ProPlus Security Technical Implementation Guide
# V3R5 | Release: 5 Benchmark Date: 01 Apr 2026
# 19 rules, each written against its own check text (tools/stig_generators/gen_browsers_office.py;
# regenerate, don't hand-edit). Input contract: the generator's docstring; the keys these rules read:
#   HKCU\software\policies\microsoft\office\16.0\word\security
#   HKCU\software\policies\microsoft\office\16.0\word\security\fileblock
#   HKCU\software\policies\microsoft\office\16.0\word\security\filevalidation
#   HKCU\software\policies\microsoft\office\16.0\word\security\protectedview
#   HKCU\software\policies\microsoft\office\16.0\word\security\trusted locations
# FAIL-CLOSED: a rule whose evidence was not collected is Open with "evidence missing"; evidence of the
# wrong type or reported twice is Open with "evidence invalid"; an attestation is Not_Reviewed until
# input.attest.<key> is the boolean true.

import rego.v1

import data.stig.office_365_proplus.lib

# O365-WD-000001 | V-223400 | CAT II | machine
_m_o365_wd_000001(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security", "notbpromptunsignedaddin") == 1
}

missing_o365_wd_000001 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security"])

invalid_o365_wd_000001 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security", "notbpromptunsignedaddin", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000001 := false

machine_o365_wd_000001 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000001(h.registry)
	}
}

default pass_o365_wd_000001 := false

pass_o365_wd_000001 if {
	count(missing_o365_wd_000001) == 0
	count(invalid_o365_wd_000001) == 0
	machine_o365_wd_000001
}

status_o365_wd_000001 := "Not_a_Finding" if pass_o365_wd_000001

else := "Open" if count(missing_o365_wd_000001) > 0

else := "Open" if count(invalid_o365_wd_000001) > 0

else := "Open"

detail_o365_wd_000001 := "O365-WD-000001: Not_a_Finding" if pass_o365_wd_000001

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000001", concat(", ", missing_o365_wd_000001)]) if count(missing_o365_wd_000001) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000001", concat("; ", invalid_o365_wd_000001)]) if count(invalid_o365_wd_000001) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000001", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\notbpromptunsignedaddin must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000001(h.registry)])])

finding_o365_wd_000001 := {
	"vuln_id": "V-223400",
	"stig_id": "O365-WD-000001",
	"severity": "CAT II",
	"rule_title": "Word must automatically disable unsigned add-ins without informing users.",
	"check_type": "machine",
	"status": status_o365_wd_000001,
	"detail": detail_o365_wd_000001,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Trust Center >> Disable Trust Bar Notification for unsigned application add-ins and block them to \"Enabled\".",
}

# O365-WD-000002 | V-223401 | CAT II | machine
# Check text: absent value is not a finding.
_m_o365_wd_000002(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security", "WordBypassEncryptedMacroScan") == 0
}

_m_o365_wd_000002(reg) if {
	lib.value_absent(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security", "WordBypassEncryptedMacroScan")
}

missing_o365_wd_000002 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security"])

invalid_o365_wd_000002 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security", "WordBypassEncryptedMacroScan", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000002 := false

machine_o365_wd_000002 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000002(h.registry)
	}
}

default pass_o365_wd_000002 := false

pass_o365_wd_000002 if {
	count(missing_o365_wd_000002) == 0
	count(invalid_o365_wd_000002) == 0
	machine_o365_wd_000002
}

status_o365_wd_000002 := "Not_a_Finding" if pass_o365_wd_000002

else := "Open" if count(missing_o365_wd_000002) > 0

else := "Open" if count(invalid_o365_wd_000002) > 0

else := "Open"

detail_o365_wd_000002 := "O365-WD-000002: Not_a_Finding" if pass_o365_wd_000002

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000002", concat(", ", missing_o365_wd_000002)]) if count(missing_o365_wd_000002) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000002", concat("; ", invalid_o365_wd_000002)]) if count(invalid_o365_wd_000002) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000002", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\WordBypassEncryptedMacroScan must be REG_DWORD 0 (an absent value, or the key not existing, is not a finding)", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000002(h.registry)])])

finding_o365_wd_000002 := {
	"vuln_id": "V-223401",
	"stig_id": "O365-WD-000002",
	"severity": "CAT II",
	"rule_title": "In Word, encrypted macros must be scanned.",
	"check_type": "machine",
	"status": status_o365_wd_000002,
	"detail": detail_o365_wd_000002,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Trust Center >> Scan encrypted macros in Word Open XML documents to \"Enabled\" \"Scan encrypted macros (default)\".",
}

# O365-WD-000003 | V-223402 | CAT II | machine
# Check text: absent value is not a finding.
_m_o365_wd_000003(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\protectedview", "disableinternetfilesinpv") == 0
}

_m_o365_wd_000003(reg) if {
	lib.value_absent(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\protectedview", "disableinternetfilesinpv")
}

missing_o365_wd_000003 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\protectedview"])

invalid_o365_wd_000003 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\protectedview", "disableinternetfilesinpv", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000003 := false

machine_o365_wd_000003 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000003(h.registry)
	}
}

default pass_o365_wd_000003 := false

pass_o365_wd_000003 if {
	count(missing_o365_wd_000003) == 0
	count(invalid_o365_wd_000003) == 0
	machine_o365_wd_000003
}

status_o365_wd_000003 := "Not_a_Finding" if pass_o365_wd_000003

else := "Open" if count(missing_o365_wd_000003) > 0

else := "Open" if count(invalid_o365_wd_000003) > 0

else := "Open"

detail_o365_wd_000003 := "O365-WD-000003: Not_a_Finding" if pass_o365_wd_000003

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000003", concat(", ", missing_o365_wd_000003)]) if count(missing_o365_wd_000003) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000003", concat("; ", invalid_o365_wd_000003)]) if count(invalid_o365_wd_000003) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000003", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\protectedview\\disableinternetfilesinpv must be REG_DWORD 0 (an absent value, or the key not existing, is not a finding)", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000003(h.registry)])])

finding_o365_wd_000003 := {
	"vuln_id": "V-223402",
	"stig_id": "O365-WD-000003",
	"severity": "CAT II",
	"rule_title": "Files downloaded from the Internet must be opened in Protected view in Word.",
	"check_type": "machine",
	"status": status_o365_wd_000003,
	"detail": detail_o365_wd_000003,
	"fix_text": "Set the policy setting, User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Trust Center >> Protected View >> Do not open files from the Internet zone in Protected View to \"Disabled\".",
}

# O365-WD-000004 | V-223403 | CAT II | machine
# Check text: absent value is not a finding.
_m_o365_wd_000004(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\protectedview", "disableunsafelocationsinpv") == 0
}

_m_o365_wd_000004(reg) if {
	lib.value_absent(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\protectedview", "disableunsafelocationsinpv")
}

missing_o365_wd_000004 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\protectedview"])

invalid_o365_wd_000004 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\protectedview", "disableunsafelocationsinpv", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000004 := false

machine_o365_wd_000004 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000004(h.registry)
	}
}

default pass_o365_wd_000004 := false

pass_o365_wd_000004 if {
	count(missing_o365_wd_000004) == 0
	count(invalid_o365_wd_000004) == 0
	machine_o365_wd_000004
}

status_o365_wd_000004 := "Not_a_Finding" if pass_o365_wd_000004

else := "Open" if count(missing_o365_wd_000004) > 0

else := "Open" if count(invalid_o365_wd_000004) > 0

else := "Open"

detail_o365_wd_000004 := "O365-WD-000004: Not_a_Finding" if pass_o365_wd_000004

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000004", concat(", ", missing_o365_wd_000004)]) if count(missing_o365_wd_000004) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000004", concat("; ", invalid_o365_wd_000004)]) if count(invalid_o365_wd_000004) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000004", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\protectedview\\disableunsafelocationsinpv must be REG_DWORD 0 (an absent value, or the key not existing, is not a finding)", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000004(h.registry)])])

finding_o365_wd_000004 := {
	"vuln_id": "V-223403",
	"stig_id": "O365-WD-000004",
	"severity": "CAT II",
	"rule_title": "Files located in unsafe locations must be opened in Protected view in Word.",
	"check_type": "machine",
	"status": status_o365_wd_000004,
	"detail": detail_o365_wd_000004,
	"fix_text": "Set the policy setting, User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Trust Center >> Protected View >> Do not open files in unsafe locations in Protected View to \"Disabled\".",
}

# O365-WD-000005 | V-223404 | CAT II | machine
# Check text: openinprotectedview absent, or both values 1.
_m_o365_wd_000005(reg) if {
	lib.value_absent(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\filevalidation", "openinprotectedview")
}

_m_o365_wd_000005(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\filevalidation", "openinprotectedview") == 1
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\filevalidation", "DisableEditFromPV") == 1
}

missing_o365_wd_000005 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\filevalidation"])

invalid_o365_wd_000005 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\filevalidation", "openinprotectedview", "dword"], ["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\filevalidation", "DisableEditFromPV", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000005 := false

machine_o365_wd_000005 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000005(h.registry)
	}
}

default pass_o365_wd_000005 := false

pass_o365_wd_000005 if {
	count(missing_o365_wd_000005) == 0
	count(invalid_o365_wd_000005) == 0
	machine_o365_wd_000005
}

status_o365_wd_000005 := "Not_a_Finding" if pass_o365_wd_000005

else := "Open" if count(missing_o365_wd_000005) > 0

else := "Open" if count(invalid_o365_wd_000005) > 0

else := "Open"

detail_o365_wd_000005 := "O365-WD-000005: Not_a_Finding" if pass_o365_wd_000005

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000005", concat(", ", missing_o365_wd_000005)]) if count(missing_o365_wd_000005) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000005", concat("; ", invalid_o365_wd_000005)]) if count(invalid_o365_wd_000005) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000005", "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\filevalidation: openinprotectedview absent, or both openinprotectedview and DisableEditFromPV REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000005(h.registry)])])

finding_o365_wd_000005 := {
	"vuln_id": "V-223404",
	"stig_id": "O365-WD-000005",
	"severity": "CAT II",
	"rule_title": "If file validation fails, files must be opened in Protected view in Word with ability to edit disabled.",
	"check_type": "machine",
	"status": status_o365_wd_000005,
	"detail": detail_o365_wd_000005,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Trust Center >> Protected View >> Set document behavior if file validation fails to \"Enabled: Open in Protected View\". Uncheck the \"Allow edit\" check box.",
}

# O365-WD-000006 | V-223405 | CAT II | machine
_m_o365_wd_000006(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\protectedview", "disableattachmentsinpv") == 0
}

missing_o365_wd_000006 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\protectedview"])

invalid_o365_wd_000006 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\protectedview", "disableattachmentsinpv", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000006 := false

machine_o365_wd_000006 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000006(h.registry)
	}
}

default pass_o365_wd_000006 := false

pass_o365_wd_000006 if {
	count(missing_o365_wd_000006) == 0
	count(invalid_o365_wd_000006) == 0
	machine_o365_wd_000006
}

status_o365_wd_000006 := "Not_a_Finding" if pass_o365_wd_000006

else := "Open" if count(missing_o365_wd_000006) > 0

else := "Open" if count(invalid_o365_wd_000006) > 0

else := "Open"

detail_o365_wd_000006 := "O365-WD-000006: Not_a_Finding" if pass_o365_wd_000006

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000006", concat(", ", missing_o365_wd_000006)]) if count(missing_o365_wd_000006) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000006", concat("; ", invalid_o365_wd_000006)]) if count(invalid_o365_wd_000006) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000006", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\protectedview\\disableattachmentsinpv must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000006(h.registry)])])

finding_o365_wd_000006 := {
	"vuln_id": "V-223405",
	"stig_id": "O365-WD-000006",
	"severity": "CAT II",
	"rule_title": "Word attachments opened from Outlook must be in Protected View.",
	"check_type": "machine",
	"status": status_o365_wd_000006,
	"detail": detail_o365_wd_000006,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security>> Trust Center>> Protected View >> Turn off Protected View for attachments opened from Outlook to \"Disabled\".",
}

# O365-WD-000007 | V-223406 | CAT II | machine
_m_o365_wd_000007(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "OpenInProtectedView") == 0
}

missing_o365_wd_000007 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock"])

invalid_o365_wd_000007 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "OpenInProtectedView", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000007 := false

machine_o365_wd_000007 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000007(h.registry)
	}
}

default pass_o365_wd_000007 := false

pass_o365_wd_000007 if {
	count(missing_o365_wd_000007) == 0
	count(invalid_o365_wd_000007) == 0
	machine_o365_wd_000007
}

status_o365_wd_000007 := "Not_a_Finding" if pass_o365_wd_000007

else := "Open" if count(missing_o365_wd_000007) > 0

else := "Open" if count(invalid_o365_wd_000007) > 0

else := "Open"

detail_o365_wd_000007 := "O365-WD-000007: Not_a_Finding" if pass_o365_wd_000007

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000007", concat(", ", missing_o365_wd_000007)]) if count(missing_o365_wd_000007) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000007", concat("; ", invalid_o365_wd_000007)]) if count(invalid_o365_wd_000007) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000007", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\fileblock\\OpenInProtectedView must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000007(h.registry)])])

finding_o365_wd_000007 := {
	"vuln_id": "V-223406",
	"stig_id": "O365-WD-000007",
	"severity": "CAT II",
	"rule_title": "The default file block behavior must be set to not open blocked files in Word.",
	"check_type": "machine",
	"status": status_o365_wd_000007,
	"detail": detail_o365_wd_000007,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Trust Center >> File Block Settings \"Set default file block behavior\" to \"Enabled: Blocked files are not opened\".",
}

# O365-WD-000008 | V-223407 | CAT II | machine
_m_o365_wd_000008(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "Word2Files") == 2
}

missing_o365_wd_000008 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock"])

invalid_o365_wd_000008 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "Word2Files", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000008 := false

machine_o365_wd_000008 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000008(h.registry)
	}
}

default pass_o365_wd_000008 := false

pass_o365_wd_000008 if {
	count(missing_o365_wd_000008) == 0
	count(invalid_o365_wd_000008) == 0
	machine_o365_wd_000008
}

status_o365_wd_000008 := "Not_a_Finding" if pass_o365_wd_000008

else := "Open" if count(missing_o365_wd_000008) > 0

else := "Open" if count(invalid_o365_wd_000008) > 0

else := "Open"

detail_o365_wd_000008 := "O365-WD-000008: Not_a_Finding" if pass_o365_wd_000008

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000008", concat(", ", missing_o365_wd_000008)]) if count(missing_o365_wd_000008) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000008", concat("; ", invalid_o365_wd_000008)]) if count(invalid_o365_wd_000008) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000008", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\fileblock\\Word2Files must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000008(h.registry)])])

finding_o365_wd_000008 := {
	"vuln_id": "V-223407",
	"stig_id": "O365-WD-000008",
	"severity": "CAT II",
	"rule_title": "Open/Save of Word 2 and earlier binary documents and templates must be blocked.",
	"check_type": "machine",
	"status": status_o365_wd_000008,
	"detail": detail_o365_wd_000008,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Trust Center >> File Block Settings \"Word 2 and earlier binary documents and templates\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-WD-000009 | V-223408 | CAT II | machine
_m_o365_wd_000009(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "Word2000Files") == 2
}

missing_o365_wd_000009 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock"])

invalid_o365_wd_000009 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "Word2000Files", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000009 := false

machine_o365_wd_000009 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000009(h.registry)
	}
}

default pass_o365_wd_000009 := false

pass_o365_wd_000009 if {
	count(missing_o365_wd_000009) == 0
	count(invalid_o365_wd_000009) == 0
	machine_o365_wd_000009
}

status_o365_wd_000009 := "Not_a_Finding" if pass_o365_wd_000009

else := "Open" if count(missing_o365_wd_000009) > 0

else := "Open" if count(invalid_o365_wd_000009) > 0

else := "Open"

detail_o365_wd_000009 := "O365-WD-000009: Not_a_Finding" if pass_o365_wd_000009

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000009", concat(", ", missing_o365_wd_000009)]) if count(missing_o365_wd_000009) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000009", concat("; ", invalid_o365_wd_000009)]) if count(invalid_o365_wd_000009) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000009", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\fileblock\\Word2000Files must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000009(h.registry)])])

finding_o365_wd_000009 := {
	"vuln_id": "V-223408",
	"stig_id": "O365-WD-000009",
	"severity": "CAT II",
	"rule_title": "Open/Save of Word 2000 binary documents and templates must be blocked.",
	"check_type": "machine",
	"status": status_o365_wd_000009,
	"detail": detail_o365_wd_000009,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Trust Center >> File Block Settings \"Word 2000 binary documents and templates\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-WD-000010 | V-223409 | CAT II | machine
_m_o365_wd_000010(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "word2003files") == 2
}

missing_o365_wd_000010 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock"])

invalid_o365_wd_000010 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "word2003files", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000010 := false

machine_o365_wd_000010 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000010(h.registry)
	}
}

default pass_o365_wd_000010 := false

pass_o365_wd_000010 if {
	count(missing_o365_wd_000010) == 0
	count(invalid_o365_wd_000010) == 0
	machine_o365_wd_000010
}

status_o365_wd_000010 := "Not_a_Finding" if pass_o365_wd_000010

else := "Open" if count(missing_o365_wd_000010) > 0

else := "Open" if count(invalid_o365_wd_000010) > 0

else := "Open"

detail_o365_wd_000010 := "O365-WD-000010: Not_a_Finding" if pass_o365_wd_000010

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000010", concat(", ", missing_o365_wd_000010)]) if count(missing_o365_wd_000010) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000010", concat("; ", invalid_o365_wd_000010)]) if count(invalid_o365_wd_000010) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000010", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\fileblock\\word2003files must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000010(h.registry)])])

finding_o365_wd_000010 := {
	"vuln_id": "V-223409",
	"stig_id": "O365-WD-000010",
	"severity": "CAT II",
	"rule_title": "Open/Save of Word 2003 binary documents and templates must be blocked.",
	"check_type": "machine",
	"status": status_o365_wd_000010,
	"detail": detail_o365_wd_000010,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Trust Center >> File Block Settings \"Word 2003 binary documents and templates\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-WD-000011 | V-223410 | CAT II | machine
_m_o365_wd_000011(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "word2007files") == 2
}

missing_o365_wd_000011 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock"])

invalid_o365_wd_000011 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "word2007files", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000011 := false

machine_o365_wd_000011 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000011(h.registry)
	}
}

default pass_o365_wd_000011 := false

pass_o365_wd_000011 if {
	count(missing_o365_wd_000011) == 0
	count(invalid_o365_wd_000011) == 0
	machine_o365_wd_000011
}

status_o365_wd_000011 := "Not_a_Finding" if pass_o365_wd_000011

else := "Open" if count(missing_o365_wd_000011) > 0

else := "Open" if count(invalid_o365_wd_000011) > 0

else := "Open"

detail_o365_wd_000011 := "O365-WD-000011: Not_a_Finding" if pass_o365_wd_000011

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000011", concat(", ", missing_o365_wd_000011)]) if count(missing_o365_wd_000011) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000011", concat("; ", invalid_o365_wd_000011)]) if count(invalid_o365_wd_000011) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000011", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\fileblock\\word2007files must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000011(h.registry)])])

finding_o365_wd_000011 := {
	"vuln_id": "V-223410",
	"stig_id": "O365-WD-000011",
	"severity": "CAT II",
	"rule_title": "Open/Save of Word 2007 and later binary documents and templates must be blocked.",
	"check_type": "machine",
	"status": status_o365_wd_000011,
	"detail": detail_o365_wd_000011,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Trust Center >> File Block Settings \"Word 2007 and later binary documents and templates\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-WD-000012 | V-223411 | CAT II | machine
_m_o365_wd_000012(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "word60files") == 2
}

missing_o365_wd_000012 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock"])

invalid_o365_wd_000012 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "word60files", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000012 := false

machine_o365_wd_000012 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000012(h.registry)
	}
}

default pass_o365_wd_000012 := false

pass_o365_wd_000012 if {
	count(missing_o365_wd_000012) == 0
	count(invalid_o365_wd_000012) == 0
	machine_o365_wd_000012
}

status_o365_wd_000012 := "Not_a_Finding" if pass_o365_wd_000012

else := "Open" if count(missing_o365_wd_000012) > 0

else := "Open" if count(invalid_o365_wd_000012) > 0

else := "Open"

detail_o365_wd_000012 := "O365-WD-000012: Not_a_Finding" if pass_o365_wd_000012

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000012", concat(", ", missing_o365_wd_000012)]) if count(missing_o365_wd_000012) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000012", concat("; ", invalid_o365_wd_000012)]) if count(invalid_o365_wd_000012) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000012", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\fileblock\\word60files must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000012(h.registry)])])

finding_o365_wd_000012 := {
	"vuln_id": "V-223411",
	"stig_id": "O365-WD-000012",
	"severity": "CAT II",
	"rule_title": "Open/Save of Word 6.0 binary documents and templates must be blocked.",
	"check_type": "machine",
	"status": status_o365_wd_000012,
	"detail": detail_o365_wd_000012,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Trust Center >> File Block Settings \"Word 6.0 binary documents and templates\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-WD-000013 | V-223412 | CAT II | machine
_m_o365_wd_000013(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "word95files") == 2
}

missing_o365_wd_000013 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock"])

invalid_o365_wd_000013 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "word95files", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000013 := false

machine_o365_wd_000013 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000013(h.registry)
	}
}

default pass_o365_wd_000013 := false

pass_o365_wd_000013 if {
	count(missing_o365_wd_000013) == 0
	count(invalid_o365_wd_000013) == 0
	machine_o365_wd_000013
}

status_o365_wd_000013 := "Not_a_Finding" if pass_o365_wd_000013

else := "Open" if count(missing_o365_wd_000013) > 0

else := "Open" if count(invalid_o365_wd_000013) > 0

else := "Open"

detail_o365_wd_000013 := "O365-WD-000013: Not_a_Finding" if pass_o365_wd_000013

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000013", concat(", ", missing_o365_wd_000013)]) if count(missing_o365_wd_000013) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000013", concat("; ", invalid_o365_wd_000013)]) if count(invalid_o365_wd_000013) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000013", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\fileblock\\word95files must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000013(h.registry)])])

finding_o365_wd_000013 := {
	"vuln_id": "V-223412",
	"stig_id": "O365-WD-000013",
	"severity": "CAT II",
	"rule_title": "Open/Save of Word 95 binary documents and templates must be blocked.",
	"check_type": "machine",
	"status": status_o365_wd_000013,
	"detail": detail_o365_wd_000013,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Trust Center >> File Block Settings \"Word 95 binary documents and templates\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-WD-000014 | V-223413 | CAT II | machine
_m_o365_wd_000014(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "word97files") == 2
}

missing_o365_wd_000014 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock"])

invalid_o365_wd_000014 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "word97files", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000014 := false

machine_o365_wd_000014 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000014(h.registry)
	}
}

default pass_o365_wd_000014 := false

pass_o365_wd_000014 if {
	count(missing_o365_wd_000014) == 0
	count(invalid_o365_wd_000014) == 0
	machine_o365_wd_000014
}

status_o365_wd_000014 := "Not_a_Finding" if pass_o365_wd_000014

else := "Open" if count(missing_o365_wd_000014) > 0

else := "Open" if count(invalid_o365_wd_000014) > 0

else := "Open"

detail_o365_wd_000014 := "O365-WD-000014: Not_a_Finding" if pass_o365_wd_000014

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000014", concat(", ", missing_o365_wd_000014)]) if count(missing_o365_wd_000014) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000014", concat("; ", invalid_o365_wd_000014)]) if count(invalid_o365_wd_000014) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000014", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\fileblock\\word97files must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000014(h.registry)])])

finding_o365_wd_000014 := {
	"vuln_id": "V-223413",
	"stig_id": "O365-WD-000014",
	"severity": "CAT II",
	"rule_title": "Open/Save of Word 97 binary documents and templates must be blocked.",
	"check_type": "machine",
	"status": status_o365_wd_000014,
	"detail": detail_o365_wd_000014,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Trust Center >> File Block Settings \"Word 97 binary documents and templates\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-WD-000015 | V-223414 | CAT II | machine
_m_o365_wd_000015(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "wordxpfiles") == 2
}

missing_o365_wd_000015 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock"])

invalid_o365_wd_000015 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\fileblock", "wordxpfiles", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000015 := false

machine_o365_wd_000015 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000015(h.registry)
	}
}

default pass_o365_wd_000015 := false

pass_o365_wd_000015 if {
	count(missing_o365_wd_000015) == 0
	count(invalid_o365_wd_000015) == 0
	machine_o365_wd_000015
}

status_o365_wd_000015 := "Not_a_Finding" if pass_o365_wd_000015

else := "Open" if count(missing_o365_wd_000015) > 0

else := "Open" if count(invalid_o365_wd_000015) > 0

else := "Open"

detail_o365_wd_000015 := "O365-WD-000015: Not_a_Finding" if pass_o365_wd_000015

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000015", concat(", ", missing_o365_wd_000015)]) if count(missing_o365_wd_000015) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000015", concat("; ", invalid_o365_wd_000015)]) if count(invalid_o365_wd_000015) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000015", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\fileblock\\wordxpfiles must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000015(h.registry)])])

finding_o365_wd_000015 := {
	"vuln_id": "V-223414",
	"stig_id": "O365-WD-000015",
	"severity": "CAT II",
	"rule_title": "Open/Save of Word XP binary documents and templates must be blocked.",
	"check_type": "machine",
	"status": status_o365_wd_000015,
	"detail": detail_o365_wd_000015,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Trust Center >> File Block Settings \"Word XP binary documents and templates\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-WD-000016 | V-223415 | CAT II | machine
_m_o365_wd_000016(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security", "blockcontentexecutionfrominternet") == 1
}

missing_o365_wd_000016 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security"])

invalid_o365_wd_000016 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security", "blockcontentexecutionfrominternet", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000016 := false

machine_o365_wd_000016 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000016(h.registry)
	}
}

default pass_o365_wd_000016 := false

pass_o365_wd_000016 if {
	count(missing_o365_wd_000016) == 0
	count(invalid_o365_wd_000016) == 0
	machine_o365_wd_000016
}

status_o365_wd_000016 := "Not_a_Finding" if pass_o365_wd_000016

else := "Open" if count(missing_o365_wd_000016) > 0

else := "Open" if count(invalid_o365_wd_000016) > 0

else := "Open"

detail_o365_wd_000016 := "O365-WD-000016: Not_a_Finding" if pass_o365_wd_000016

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000016", concat(", ", missing_o365_wd_000016)]) if count(missing_o365_wd_000016) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000016", concat("; ", invalid_o365_wd_000016)]) if count(invalid_o365_wd_000016) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000016", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\blockcontentexecutionfrominternet must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000016(h.registry)])])

finding_o365_wd_000016 := {
	"vuln_id": "V-223415",
	"stig_id": "O365-WD-000016",
	"severity": "CAT II",
	"rule_title": "In Word, macros must be blocked from running, even if Enable all macros is selected in the Macro Settings section of the Trust Center.",
	"check_type": "machine",
	"status": status_o365_wd_000016,
	"detail": detail_o365_wd_000016,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Trust Center \"Block macros from running in Office files from the Internet\" to \"Enabled\".",
}

# O365-WD-000017 | V-223416 | CAT II | machine
_m_o365_wd_000017(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\trusted locations", "allownetworklocations") == 0
}

missing_o365_wd_000017 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\trusted locations"])

invalid_o365_wd_000017 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\trusted locations", "allownetworklocations", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000017 := false

machine_o365_wd_000017 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000017(h.registry)
	}
}

default pass_o365_wd_000017 := false

pass_o365_wd_000017 if {
	count(missing_o365_wd_000017) == 0
	count(invalid_o365_wd_000017) == 0
	machine_o365_wd_000017
}

status_o365_wd_000017 := "Not_a_Finding" if pass_o365_wd_000017

else := "Open" if count(missing_o365_wd_000017) > 0

else := "Open" if count(invalid_o365_wd_000017) > 0

else := "Open"

detail_o365_wd_000017 := "O365-WD-000017: Not_a_Finding" if pass_o365_wd_000017

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000017", concat(", ", missing_o365_wd_000017)]) if count(missing_o365_wd_000017) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000017", concat("; ", invalid_o365_wd_000017)]) if count(invalid_o365_wd_000017) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000017", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\trusted locations\\allownetworklocations must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000017(h.registry)])])

finding_o365_wd_000017 := {
	"vuln_id": "V-223416",
	"stig_id": "O365-WD-000017",
	"severity": "CAT II",
	"rule_title": "Trusted Locations on the network must be disabled in Word.",
	"check_type": "machine",
	"status": status_o365_wd_000017,
	"detail": detail_o365_wd_000017,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Trust Center >> Trusted Locations >> Allow Trusted Locations on the network to \"Disabled\".",
}

# O365-WD-000018 | V-223417 | CAT II | machine
# Check text: alternatives: 3, or 4 'also acceptable'.
_m_o365_wd_000018(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security", "vbawarnings") in {3, 4}
}

missing_o365_wd_000018 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security"])

invalid_o365_wd_000018 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security", "vbawarnings", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000018 := false

machine_o365_wd_000018 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000018(h.registry)
	}
}

default pass_o365_wd_000018 := false

pass_o365_wd_000018 if {
	count(missing_o365_wd_000018) == 0
	count(invalid_o365_wd_000018) == 0
	machine_o365_wd_000018
}

status_o365_wd_000018 := "Not_a_Finding" if pass_o365_wd_000018

else := "Open" if count(missing_o365_wd_000018) > 0

else := "Open" if count(invalid_o365_wd_000018) > 0

else := "Open"

detail_o365_wd_000018 := "O365-WD-000018: Not_a_Finding" if pass_o365_wd_000018

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000018", concat(", ", missing_o365_wd_000018)]) if count(missing_o365_wd_000018) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000018", concat("; ", invalid_o365_wd_000018)]) if count(invalid_o365_wd_000018) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000018", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\vbawarnings must be REG_DWORD 3 or 4", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000018(h.registry)])])

finding_o365_wd_000018 := {
	"vuln_id": "V-223417",
	"stig_id": "O365-WD-000018",
	"severity": "CAT II",
	"rule_title": "VBA Macros not digitally signed must be blocked in Word.",
	"check_type": "machine",
	"status": status_o365_wd_000018,
	"detail": detail_o365_wd_000018,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Security >> Trust Center >> \"VBA macro Notification Settings\" to \"Enabled\" and \"Disable all except digitally signed macros\" from the Options.",
}

# O365-WD-000019 | V-223418 | CAT II | machine
_m_o365_wd_000019(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\filevalidation", "enableonload") == 1
}

missing_o365_wd_000019 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\filevalidation"])

invalid_o365_wd_000019 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\word\\security\\filevalidation", "enableonload", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_wd_000019 := false

machine_o365_wd_000019 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_wd_000019(h.registry)
	}
}

default pass_o365_wd_000019 := false

pass_o365_wd_000019 if {
	count(missing_o365_wd_000019) == 0
	count(invalid_o365_wd_000019) == 0
	machine_o365_wd_000019
}

status_o365_wd_000019 := "Not_a_Finding" if pass_o365_wd_000019

else := "Open" if count(missing_o365_wd_000019) > 0

else := "Open" if count(invalid_o365_wd_000019) > 0

else := "Open"

detail_o365_wd_000019 := "O365-WD-000019: Not_a_Finding" if pass_o365_wd_000019

else := sprintf("%s: evidence missing — %s not collected", ["O365-WD-000019", concat(", ", missing_o365_wd_000019)]) if count(missing_o365_wd_000019) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-WD-000019", concat("; ", invalid_o365_wd_000019)]) if count(invalid_o365_wd_000019) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-WD-000019", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\filevalidation\\enableonload must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_wd_000019(h.registry)])])

finding_o365_wd_000019 := {
	"vuln_id": "V-223418",
	"stig_id": "O365-WD-000019",
	"severity": "CAT II",
	"rule_title": "File validation in Word must be enabled.",
	"check_type": "machine",
	"status": status_o365_wd_000019,
	"detail": detail_o365_wd_000019,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Word 2016 >> Word Options >> Security >> Turn off file validation to \"Disabled\".",
}

# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──
# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule
# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.

_unreadable contains "user_hives[].registry[]" if {
	some v1 in input.user_hives
	some v2 in v1.registry
	not type_name(v2) in {"object"}
}

_unreadable contains "user_hives[].registry[].exists" if {
	some v1 in input.user_hives
	some v2 in v1.registry
	v := v2.exists
	not type_name(v) in {"boolean", "string"}
}

_unreadable contains "user_hives[].registry[].exists" if {
	some v1 in input.user_hives
	some v2 in v1.registry
	not "exists" in object.keys(v2)
}

_unreadable contains "user_hives[].registry[].values" if {
	some v1 in input.user_hives
	some v2 in v1.registry
	v := v2.values
	not type_name(v) in {"object"}
}

_unreadable contains "user_hives[].registry[].values[]" if {
	some v1 in input.user_hives
	some v2 in v1.registry
	some v3 in v2.values
	not type_name(v3) in {"boolean", "number", "string"}
}

# the rules that read each of those places
_readers := {
	"user_hives[].registry[]": {"O365-WD-000001", "O365-WD-000002", "O365-WD-000003", "O365-WD-000004", "O365-WD-000005", "O365-WD-000006", "O365-WD-000007", "O365-WD-000008", "O365-WD-000009", "O365-WD-000010", "O365-WD-000011", "O365-WD-000012", "O365-WD-000013", "O365-WD-000014", "O365-WD-000015", "O365-WD-000016", "O365-WD-000017", "O365-WD-000018", "O365-WD-000019"},
	"user_hives[].registry[].exists": {"O365-WD-000001", "O365-WD-000002", "O365-WD-000003", "O365-WD-000004", "O365-WD-000005", "O365-WD-000006", "O365-WD-000007", "O365-WD-000008", "O365-WD-000009", "O365-WD-000010", "O365-WD-000011", "O365-WD-000012", "O365-WD-000013", "O365-WD-000014", "O365-WD-000015", "O365-WD-000016", "O365-WD-000017", "O365-WD-000018", "O365-WD-000019"},
	"user_hives[].registry[].values": {"O365-WD-000001", "O365-WD-000002", "O365-WD-000003", "O365-WD-000004", "O365-WD-000005", "O365-WD-000006", "O365-WD-000007", "O365-WD-000008", "O365-WD-000009", "O365-WD-000010", "O365-WD-000011", "O365-WD-000012", "O365-WD-000013", "O365-WD-000014", "O365-WD-000015", "O365-WD-000016", "O365-WD-000017", "O365-WD-000018", "O365-WD-000019"},
	"user_hives[].registry[].values[]": {"O365-WD-000001", "O365-WD-000002", "O365-WD-000003", "O365-WD-000004", "O365-WD-000005", "O365-WD-000006", "O365-WD-000007", "O365-WD-000008", "O365-WD-000009", "O365-WD-000010", "O365-WD-000011", "O365-WD-000012", "O365-WD-000013", "O365-WD-000014", "O365-WD-000015", "O365-WD-000016", "O365-WD-000017", "O365-WD-000018", "O365-WD-000019"},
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
		finding_o365_wd_000001,
		finding_o365_wd_000002,
		finding_o365_wd_000003,
		finding_o365_wd_000004,
		finding_o365_wd_000005,
		finding_o365_wd_000006,
		finding_o365_wd_000007,
		finding_o365_wd_000008,
		finding_o365_wd_000009,
		finding_o365_wd_000010,
		finding_o365_wd_000011,
		finding_o365_wd_000012,
		finding_o365_wd_000013,
		finding_o365_wd_000014,
		finding_o365_wd_000015,
		finding_o365_wd_000016,
		finding_o365_wd_000017,
		finding_o365_wd_000018,
		finding_o365_wd_000019,
	]
]
