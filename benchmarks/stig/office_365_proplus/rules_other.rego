# METADATA
# title: "DISA STIG — Microsoft Office 365 ProPlus Security Technical Implementation Guide — rules_other"
# custom:
#   class: security
#   framework: stig_office_365_proplus
#   source: disa
#   domains: [windows, m365]
#   coverage:
#     checks: 18
#     cited: 18
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.office_365_proplus.rules_other

# DISA STIG — Microsoft Office 365 ProPlus Security Technical Implementation Guide
# V3R5 | Release: 5 Benchmark Date: 01 Apr 2026
# 18 rules, each written against its own check text (tools/stig_generators/gen_browsers_office.py;
# regenerate, don't hand-edit). Input contract: the generator's docstring; the keys these rules read:
#   HKCU\software\policies\microsoft\office\16.0\access\security
#   HKCU\software\policies\microsoft\office\16.0\ms project\security
#   HKCU\software\policies\microsoft\office\16.0\ms project\security\trusted locations
#   HKCU\software\policies\microsoft\office\16.0\publisher\security
#   HKCU\software\policies\microsoft\office\16.0\visio\security
#   HKCU\software\policies\microsoft\office\16.0\visio\security\fileblock
#   HKCU\software\policies\microsoft\office\16.0\visio\security\trusted locations
#   HKCU\software\policies\microsoft\office\common\security
#   HKLM\software\policies\microsoft\office\16.0\lync
# FAIL-CLOSED: a rule whose evidence was not collected is Open with "evidence missing"; evidence of the
# wrong type or reported twice is Open with "evidence invalid"; an attestation is Not_Reviewed until
# input.attest.<key> is the boolean true.

import rego.v1

import data.stig.office_365_proplus.lib

# O365-AC-000001 | V-223280 | CAT II | machine
_m_o365_ac_000001(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\access\\security", "blockcontentexecutionfrominternet") == 1
}

missing_o365_ac_000001 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\access\\security"])

invalid_o365_ac_000001 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\access\\security", "blockcontentexecutionfrominternet", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ac_000001 := false

machine_o365_ac_000001 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ac_000001(h.registry)
	}
}

default pass_o365_ac_000001 := false

pass_o365_ac_000001 if {
	count(missing_o365_ac_000001) == 0
	count(invalid_o365_ac_000001) == 0
	machine_o365_ac_000001
}

status_o365_ac_000001 := "Not_a_Finding" if pass_o365_ac_000001

else := "Open" if count(missing_o365_ac_000001) > 0

else := "Open" if count(invalid_o365_ac_000001) > 0

else := "Open"

detail_o365_ac_000001 := "O365-AC-000001: Not_a_Finding" if pass_o365_ac_000001

else := sprintf("%s: evidence missing — %s not collected", ["O365-AC-000001", concat(", ", missing_o365_ac_000001)]) if count(missing_o365_ac_000001) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-AC-000001", concat("; ", invalid_o365_ac_000001)]) if count(invalid_o365_ac_000001) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-AC-000001", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\access\\security\\blockcontentexecutionfrominternet must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ac_000001(h.registry)])])

finding_o365_ac_000001 := {
	"vuln_id": "V-223280",
	"stig_id": "O365-AC-000001",
	"severity": "CAT II",
	"rule_title": "Macros must be blocked from running in Access files from the Internet.",
	"check_type": "machine",
	"status": status_o365_ac_000001,
	"detail": detail_o365_ac_000001,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Access 2016 >> Application Settings >> Security >> Trust Center \"Block macros from running in Office files from the Internet\" to \"Enabled\".",
}

# O365-AC-000002 | V-223281 | CAT II | machine
_m_o365_ac_000002(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\access\\security", "NoTBPromptUnsignedAddin") == 1
}

missing_o365_ac_000002 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\access\\security"])

invalid_o365_ac_000002 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\access\\security", "NoTBPromptUnsignedAddin", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ac_000002 := false

machine_o365_ac_000002 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ac_000002(h.registry)
	}
}

default pass_o365_ac_000002 := false

pass_o365_ac_000002 if {
	count(missing_o365_ac_000002) == 0
	count(invalid_o365_ac_000002) == 0
	machine_o365_ac_000002
}

status_o365_ac_000002 := "Not_a_Finding" if pass_o365_ac_000002

else := "Open" if count(missing_o365_ac_000002) > 0

else := "Open" if count(invalid_o365_ac_000002) > 0

else := "Open"

detail_o365_ac_000002 := "O365-AC-000002: Not_a_Finding" if pass_o365_ac_000002

else := sprintf("%s: evidence missing — %s not collected", ["O365-AC-000002", concat(", ", missing_o365_ac_000002)]) if count(missing_o365_ac_000002) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-AC-000002", concat("; ", invalid_o365_ac_000002)]) if count(invalid_o365_ac_000002) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-AC-000002", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\access\\security\\NoTBPromptUnsignedAddin must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ac_000002(h.registry)])])

finding_o365_ac_000002 := {
	"vuln_id": "V-223281",
	"stig_id": "O365-AC-000002",
	"severity": "CAT II",
	"rule_title": "Trust Bar Notifications for unsigned application add-ins in Access must be disabled and blocked.",
	"check_type": "machine",
	"status": status_o365_ac_000002,
	"detail": detail_o365_ac_000002,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Access 2016 >> Application Settings >> Security >> Trust Center \"Disable Trust Bar Notification for unsigned application add-ins and block them\" to \"Enabled\".",
}

# O365-AC-000003 | V-223282 | CAT II | machine
# Check text: alternatives: 3, or 2 or 4 'also acceptable'.
_m_o365_ac_000003(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\access\\security", "vbawarnings") in {2, 3, 4}
}

missing_o365_ac_000003 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\access\\security"])

invalid_o365_ac_000003 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\access\\security", "vbawarnings", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ac_000003 := false

machine_o365_ac_000003 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ac_000003(h.registry)
	}
}

default pass_o365_ac_000003 := false

pass_o365_ac_000003 if {
	count(missing_o365_ac_000003) == 0
	count(invalid_o365_ac_000003) == 0
	machine_o365_ac_000003
}

status_o365_ac_000003 := "Not_a_Finding" if pass_o365_ac_000003

else := "Open" if count(missing_o365_ac_000003) > 0

else := "Open" if count(invalid_o365_ac_000003) > 0

else := "Open"

detail_o365_ac_000003 := "O365-AC-000003: Not_a_Finding" if pass_o365_ac_000003

else := sprintf("%s: evidence missing — %s not collected", ["O365-AC-000003", concat(", ", missing_o365_ac_000003)]) if count(missing_o365_ac_000003) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-AC-000003", concat("; ", invalid_o365_ac_000003)]) if count(invalid_o365_ac_000003) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-AC-000003", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\access\\security\\vbawarnings must be REG_DWORD 2 or 3 or 4", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ac_000003(h.registry)])])

finding_o365_ac_000003 := {
	"vuln_id": "V-223282",
	"stig_id": "O365-AC-000003",
	"severity": "CAT II",
	"rule_title": "VBA macros not digitally signed must be blocked in Access.",
	"check_type": "machine",
	"status": status_o365_ac_000003,
	"detail": detail_o365_ac_000003,
	"fix_text": "Set User Configuration >> Administrative Templates >> Microsoft Access 2016 >> Application Settings >> Security >> Trust Center >> VBA Macro Notification Settings to \"Disable all except digitally signed macros\".",
}

# O365-LY-000001 | V-223344 | CAT II | machine
_m_o365_ly_000001(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\office\\16.0\\lync", "enablesiphighsecuritymode") == 1
}

missing_o365_ly_000001 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\office\\16.0\\lync"])

invalid_o365_ly_000001 := [m | some r in [["HKLM\\software\\policies\\microsoft\\office\\16.0\\lync", "enablesiphighsecuritymode", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_o365_ly_000001 := false

machine_o365_ly_000001 if _m_o365_ly_000001(input.registry)

default pass_o365_ly_000001 := false

pass_o365_ly_000001 if {
	count(missing_o365_ly_000001) == 0
	count(invalid_o365_ly_000001) == 0
	machine_o365_ly_000001
}

status_o365_ly_000001 := "Not_a_Finding" if pass_o365_ly_000001

else := "Open" if count(missing_o365_ly_000001) > 0

else := "Open" if count(invalid_o365_ly_000001) > 0

else := "Open"

detail_o365_ly_000001 := "O365-LY-000001: Not_a_Finding" if pass_o365_ly_000001

else := sprintf("%s: evidence missing — %s not collected", ["O365-LY-000001", concat(", ", missing_o365_ly_000001)]) if count(missing_o365_ly_000001) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-LY-000001", concat("; ", invalid_o365_ly_000001)]) if count(invalid_o365_ly_000001) > 0

else := sprintf("%s: check failed — %s", ["O365-LY-000001", "HKLM\\Software\\Policies\\Microsoft\\office\\16.0\\lync\\enablesiphighsecuritymode must be REG_DWORD 1"])

finding_o365_ly_000001 := {
	"vuln_id": "V-223344",
	"stig_id": "O365-LY-000001",
	"severity": "CAT II",
	"rule_title": "The SIP security mode in Lync must be enabled.",
	"check_type": "machine",
	"status": status_o365_ly_000001,
	"detail": detail_o365_ly_000001,
	"fix_text": "Set the policy value for Computer Configuration >> Administrative Templates >> Skype for Business 2016 >> Microsoft Lync Feature Policies \"Configure SIP security mode\" to \"Enabled\".",
}

# O365-LY-000002 | V-223345 | CAT II | machine
_m_o365_ly_000002(reg) if {
	lib.dword(reg, "HKLM\\software\\policies\\microsoft\\office\\16.0\\lync", "disablehttpconnect") == 1
}

missing_o365_ly_000002 := lib.missing_hklm(["HKLM\\software\\policies\\microsoft\\office\\16.0\\lync"])

invalid_o365_ly_000002 := [m | some r in [["HKLM\\software\\policies\\microsoft\\office\\16.0\\lync", "disablehttpconnect", "dword"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_o365_ly_000002 := false

machine_o365_ly_000002 if _m_o365_ly_000002(input.registry)

default pass_o365_ly_000002 := false

pass_o365_ly_000002 if {
	count(missing_o365_ly_000002) == 0
	count(invalid_o365_ly_000002) == 0
	machine_o365_ly_000002
}

status_o365_ly_000002 := "Not_a_Finding" if pass_o365_ly_000002

else := "Open" if count(missing_o365_ly_000002) > 0

else := "Open" if count(invalid_o365_ly_000002) > 0

else := "Open"

detail_o365_ly_000002 := "O365-LY-000002: Not_a_Finding" if pass_o365_ly_000002

else := sprintf("%s: evidence missing — %s not collected", ["O365-LY-000002", concat(", ", missing_o365_ly_000002)]) if count(missing_o365_ly_000002) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-LY-000002", concat("; ", invalid_o365_ly_000002)]) if count(invalid_o365_ly_000002) > 0

else := sprintf("%s: check failed — %s", ["O365-LY-000002", "HKLM\\Software\\Policies\\Microsoft\\office\\16.0\\lync\\disablehttpconnect must be REG_DWORD 1"])

finding_o365_ly_000002 := {
	"vuln_id": "V-223345",
	"stig_id": "O365-LY-000002",
	"severity": "CAT II",
	"rule_title": "The HTTP fallback for SIP connection in Lync must be disabled.",
	"check_type": "machine",
	"status": status_o365_ly_000002,
	"detail": detail_o365_ly_000002,
	"fix_text": "Set the policy value for Computer Configuration >> Administrative Templates >> Skype for Business 2016 >> Microsoft Lync Feature Policies \"Disable HTTP fallback for SIP connection\" to \"Enabled\".",
}

# O365-PR-000001 | V-223374 | CAT II | machine
_m_o365_pr_000001(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\ms project\\security\\trusted locations", "allownetworklocations") == 0
}

missing_o365_pr_000001 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\ms project\\security\\trusted locations"])

invalid_o365_pr_000001 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\ms project\\security\\trusted locations", "allownetworklocations", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_pr_000001 := false

machine_o365_pr_000001 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_pr_000001(h.registry)
	}
}

default pass_o365_pr_000001 := false

pass_o365_pr_000001 if {
	count(missing_o365_pr_000001) == 0
	count(invalid_o365_pr_000001) == 0
	machine_o365_pr_000001
}

status_o365_pr_000001 := "Not_a_Finding" if pass_o365_pr_000001

else := "Open" if count(missing_o365_pr_000001) > 0

else := "Open" if count(invalid_o365_pr_000001) > 0

else := "Open"

detail_o365_pr_000001 := "O365-PR-000001: Not_a_Finding" if pass_o365_pr_000001

else := sprintf("%s: evidence missing — %s not collected", ["O365-PR-000001", concat(", ", missing_o365_pr_000001)]) if count(missing_o365_pr_000001) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-PR-000001", concat("; ", invalid_o365_pr_000001)]) if count(invalid_o365_pr_000001) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-PR-000001", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\ms project\\security\\trusted locations\\allownetworklocations must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_pr_000001(h.registry)])])

finding_o365_pr_000001 := {
	"vuln_id": "V-223374",
	"stig_id": "O365-PR-000001",
	"severity": "CAT II",
	"rule_title": "Trusted Locations on the network must be disabled in Project.",
	"check_type": "machine",
	"status": status_o365_pr_000001,
	"detail": detail_o365_pr_000001,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Project 2016 >> Project Options >> Security >> Trust Center >> Allow Trusted Locations on the network to \"Disabled\".",
}

# O365-PR-000002 | V-223375 | CAT II | machine
_m_o365_pr_000002(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\ms project\\security", "notbpromptunsignedaddin") == 1
}

missing_o365_pr_000002 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\ms project\\security"])

invalid_o365_pr_000002 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\ms project\\security", "notbpromptunsignedaddin", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_pr_000002 := false

machine_o365_pr_000002 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_pr_000002(h.registry)
	}
}

default pass_o365_pr_000002 := false

pass_o365_pr_000002 if {
	count(missing_o365_pr_000002) == 0
	count(invalid_o365_pr_000002) == 0
	machine_o365_pr_000002
}

status_o365_pr_000002 := "Not_a_Finding" if pass_o365_pr_000002

else := "Open" if count(missing_o365_pr_000002) > 0

else := "Open" if count(invalid_o365_pr_000002) > 0

else := "Open"

detail_o365_pr_000002 := "O365-PR-000002: Not_a_Finding" if pass_o365_pr_000002

else := sprintf("%s: evidence missing — %s not collected", ["O365-PR-000002", concat(", ", missing_o365_pr_000002)]) if count(missing_o365_pr_000002) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-PR-000002", concat("; ", invalid_o365_pr_000002)]) if count(invalid_o365_pr_000002) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-PR-000002", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\ms project\\security\\notbpromptunsignedaddin must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_pr_000002(h.registry)])])

finding_o365_pr_000002 := {
	"vuln_id": "V-223375",
	"stig_id": "O365-PR-000002",
	"severity": "CAT II",
	"rule_title": "Project must automatically disable unsigned add-ins without informing users.",
	"check_type": "machine",
	"status": status_o365_pr_000002,
	"detail": detail_o365_pr_000002,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Project 2016 >> Project Options >> Security >> Trust Center >> \"Disable Trust Bar Notification for unsigned application add-ins and block them\" to \"Enabled\".",
}

# O365-PR-000003 | V-223376 | CAT II | machine
# Check text: alternatives: 3, or 4 'also acceptable'.
_m_o365_pr_000003(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\ms project\\security", "vbawarnings") in {3, 4}
}

missing_o365_pr_000003 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\ms project\\security"])

invalid_o365_pr_000003 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\ms project\\security", "vbawarnings", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_pr_000003 := false

machine_o365_pr_000003 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_pr_000003(h.registry)
	}
}

default pass_o365_pr_000003 := false

pass_o365_pr_000003 if {
	count(missing_o365_pr_000003) == 0
	count(invalid_o365_pr_000003) == 0
	machine_o365_pr_000003
}

status_o365_pr_000003 := "Not_a_Finding" if pass_o365_pr_000003

else := "Open" if count(missing_o365_pr_000003) > 0

else := "Open" if count(invalid_o365_pr_000003) > 0

else := "Open"

detail_o365_pr_000003 := "O365-PR-000003: Not_a_Finding" if pass_o365_pr_000003

else := sprintf("%s: evidence missing — %s not collected", ["O365-PR-000003", concat(", ", missing_o365_pr_000003)]) if count(missing_o365_pr_000003) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-PR-000003", concat("; ", invalid_o365_pr_000003)]) if count(invalid_o365_pr_000003) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-PR-000003", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\ms project\\security\\vbawarnings must be REG_DWORD 3 or 4", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_pr_000003(h.registry)])])

finding_o365_pr_000003 := {
	"vuln_id": "V-223376",
	"stig_id": "O365-PR-000003",
	"severity": "CAT II",
	"rule_title": "VBA Macros not digitally signed must be blocked in Project.",
	"check_type": "machine",
	"status": status_o365_pr_000003,
	"detail": detail_o365_pr_000003,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Project 2016 >> Project Options >> Security >> Trust Center >> VBA Macro Notification Settings to \"Enabled\" \"Disable all except digitally signed macros\".",
}

# O365-PU-000001 | V-223390 | CAT II | machine
_m_o365_pu_000001(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\common\\security", "automationsecuritypublisher") == 2
}

missing_o365_pu_000001 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\common\\security"])

invalid_o365_pu_000001 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\common\\security", "automationsecuritypublisher", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_pu_000001 := false

machine_o365_pu_000001 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_pu_000001(h.registry)
	}
}

default pass_o365_pu_000001 := false

pass_o365_pu_000001 if {
	count(missing_o365_pu_000001) == 0
	count(invalid_o365_pu_000001) == 0
	machine_o365_pu_000001
}

status_o365_pu_000001 := "Not_a_Finding" if pass_o365_pu_000001

else := "Open" if count(missing_o365_pu_000001) > 0

else := "Open" if count(invalid_o365_pu_000001) > 0

else := "Open"

detail_o365_pu_000001 := "O365-PU-000001: Not_a_Finding" if pass_o365_pu_000001

else := sprintf("%s: evidence missing — %s not collected", ["O365-PU-000001", concat(", ", missing_o365_pu_000001)]) if count(missing_o365_pu_000001) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-PU-000001", concat("; ", invalid_o365_pu_000001)]) if count(invalid_o365_pu_000001) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-PU-000001", "HKCU\\Software\\Policies\\Microsoft\\Office\\Common\\security\\automationsecuritypublisher must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_pu_000001(h.registry)])])

finding_o365_pu_000001 := {
	"vuln_id": "V-223390",
	"stig_id": "O365-PU-000001",
	"severity": "CAT II",
	"rule_title": "Publisher must be configured to prompt the user when another application programmatically opens a macro.",
	"check_type": "machine",
	"status": status_o365_pu_000001,
	"detail": detail_o365_pu_000001,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Publisher 2016 >> Security >> Publisher Automation Security Level to \"Enabled\" \"By UI (prompted)\"",
}

# O365-PU-000002 | V-223391 | CAT II | machine
_m_o365_pu_000002(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\publisher\\security", "notbpromptunsignedaddin") == 1
}

missing_o365_pu_000002 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\publisher\\security"])

invalid_o365_pu_000002 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\publisher\\security", "notbpromptunsignedaddin", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_pu_000002 := false

machine_o365_pu_000002 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_pu_000002(h.registry)
	}
}

default pass_o365_pu_000002 := false

pass_o365_pu_000002 if {
	count(missing_o365_pu_000002) == 0
	count(invalid_o365_pu_000002) == 0
	machine_o365_pu_000002
}

status_o365_pu_000002 := "Not_a_Finding" if pass_o365_pu_000002

else := "Open" if count(missing_o365_pu_000002) > 0

else := "Open" if count(invalid_o365_pu_000002) > 0

else := "Open"

detail_o365_pu_000002 := "O365-PU-000002: Not_a_Finding" if pass_o365_pu_000002

else := sprintf("%s: evidence missing — %s not collected", ["O365-PU-000002", concat(", ", missing_o365_pu_000002)]) if count(missing_o365_pu_000002) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-PU-000002", concat("; ", invalid_o365_pu_000002)]) if count(invalid_o365_pu_000002) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-PU-000002", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\publisher\\security\\notbpromptunsignedaddin must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_pu_000002(h.registry)])])

finding_o365_pu_000002 := {
	"vuln_id": "V-223391",
	"stig_id": "O365-PU-000002",
	"severity": "CAT II",
	"rule_title": "Publisher must automatically disable unsigned add-ins without informing users.",
	"check_type": "machine",
	"status": status_o365_pu_000002,
	"detail": detail_o365_pu_000002,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Publisher 2016 >> Security >> Trust Center >> Disable Trust Bar Notification for unsigned application add-ins to \"Enabled\".",
}

# O365-PU-000003 | V-223392 | CAT II | machine
# Check text: alternatives: 3, or 4 'also acceptable'.
_m_o365_pu_000003(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\publisher\\security", "vbawarnings") in {3, 4}
}

missing_o365_pu_000003 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\publisher\\security"])

invalid_o365_pu_000003 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\publisher\\security", "vbawarnings", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_pu_000003 := false

machine_o365_pu_000003 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_pu_000003(h.registry)
	}
}

default pass_o365_pu_000003 := false

pass_o365_pu_000003 if {
	count(missing_o365_pu_000003) == 0
	count(invalid_o365_pu_000003) == 0
	machine_o365_pu_000003
}

status_o365_pu_000003 := "Not_a_Finding" if pass_o365_pu_000003

else := "Open" if count(missing_o365_pu_000003) > 0

else := "Open" if count(invalid_o365_pu_000003) > 0

else := "Open"

detail_o365_pu_000003 := "O365-PU-000003: Not_a_Finding" if pass_o365_pu_000003

else := sprintf("%s: evidence missing — %s not collected", ["O365-PU-000003", concat(", ", missing_o365_pu_000003)]) if count(missing_o365_pu_000003) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-PU-000003", concat("; ", invalid_o365_pu_000003)]) if count(invalid_o365_pu_000003) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-PU-000003", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\publisher\\security\\vbawarnings must be REG_DWORD 3 or 4", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_pu_000003(h.registry)])])

finding_o365_pu_000003 := {
	"vuln_id": "V-223392",
	"stig_id": "O365-PU-000003",
	"severity": "CAT II",
	"rule_title": "Publisher must disable all unsigned VBA macros.",
	"check_type": "machine",
	"status": status_o365_pu_000003,
	"detail": detail_o365_pu_000003,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Publisher 2016 >> Security >> Trust Center >> VBA Macro Notification Settings >> VBA Macro Notification Settings must be set to \"Enabled\" and \"Disable all except digitally signed macros\".",
}

# O365-VI-000001 | V-223393 | CAT II | machine
# Check text: alternatives: 3, or 4 'also acceptable'.
_m_o365_vi_000001(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security", "vbawarnings") in {3, 4}
}

missing_o365_vi_000001 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security"])

invalid_o365_vi_000001 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security", "vbawarnings", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_vi_000001 := false

machine_o365_vi_000001 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_vi_000001(h.registry)
	}
}

default pass_o365_vi_000001 := false

pass_o365_vi_000001 if {
	count(missing_o365_vi_000001) == 0
	count(invalid_o365_vi_000001) == 0
	machine_o365_vi_000001
}

status_o365_vi_000001 := "Not_a_Finding" if pass_o365_vi_000001

else := "Open" if count(missing_o365_vi_000001) > 0

else := "Open" if count(invalid_o365_vi_000001) > 0

else := "Open"

detail_o365_vi_000001 := "O365-VI-000001: Not_a_Finding" if pass_o365_vi_000001

else := sprintf("%s: evidence missing — %s not collected", ["O365-VI-000001", concat(", ", missing_o365_vi_000001)]) if count(missing_o365_vi_000001) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-VI-000001", concat("; ", invalid_o365_vi_000001)]) if count(invalid_o365_vi_000001) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-VI-000001", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\visio\\security\\vbawarnings must be REG_DWORD 3 or 4", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_vi_000001(h.registry)])])

finding_o365_vi_000001 := {
	"vuln_id": "V-223393",
	"stig_id": "O365-VI-000001",
	"severity": "CAT II",
	"rule_title": "VBA Macros not digitally signed must be blocked in Visio.",
	"check_type": "machine",
	"status": status_o365_vi_000001,
	"detail": detail_o365_vi_000001,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates/Microsoft Visio 2016 >> Visio Options >> Security >> Trust Center >> VBA Macro Notification Settings to \"Enabled\" and select \"Disable all except digitally signed macros\".",
}

# O365-VI-000002 | V-223394 | CAT II | machine
_m_o365_vi_000002(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security\\trusted locations", "allownetworklocations") == 0
}

missing_o365_vi_000002 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security\\trusted locations"])

invalid_o365_vi_000002 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security\\trusted locations", "allownetworklocations", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_vi_000002 := false

machine_o365_vi_000002 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_vi_000002(h.registry)
	}
}

default pass_o365_vi_000002 := false

pass_o365_vi_000002 if {
	count(missing_o365_vi_000002) == 0
	count(invalid_o365_vi_000002) == 0
	machine_o365_vi_000002
}

status_o365_vi_000002 := "Not_a_Finding" if pass_o365_vi_000002

else := "Open" if count(missing_o365_vi_000002) > 0

else := "Open" if count(invalid_o365_vi_000002) > 0

else := "Open"

detail_o365_vi_000002 := "O365-VI-000002: Not_a_Finding" if pass_o365_vi_000002

else := sprintf("%s: evidence missing — %s not collected", ["O365-VI-000002", concat(", ", missing_o365_vi_000002)]) if count(missing_o365_vi_000002) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-VI-000002", concat("; ", invalid_o365_vi_000002)]) if count(invalid_o365_vi_000002) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-VI-000002", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\visio\\security\\trusted locations\\allownetworklocations must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_vi_000002(h.registry)])])

finding_o365_vi_000002 := {
	"vuln_id": "V-223394",
	"stig_id": "O365-VI-000002",
	"severity": "CAT II",
	"rule_title": "Trusted Locations on the network must be disabled in Visio.",
	"check_type": "machine",
	"status": status_o365_vi_000002,
	"detail": detail_o365_vi_000002,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Visio 2016 >> Visio Options >> Security >> Trust Center >> Allow Trusted Locations on the network to \"Disabled\".",
}

# O365-VI-000003 | V-223395 | CAT II | machine
_m_o365_vi_000003(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security", "notbpromptunsignedaddin") == 1
}

missing_o365_vi_000003 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security"])

invalid_o365_vi_000003 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security", "notbpromptunsignedaddin", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_vi_000003 := false

machine_o365_vi_000003 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_vi_000003(h.registry)
	}
}

default pass_o365_vi_000003 := false

pass_o365_vi_000003 if {
	count(missing_o365_vi_000003) == 0
	count(invalid_o365_vi_000003) == 0
	machine_o365_vi_000003
}

status_o365_vi_000003 := "Not_a_Finding" if pass_o365_vi_000003

else := "Open" if count(missing_o365_vi_000003) > 0

else := "Open" if count(invalid_o365_vi_000003) > 0

else := "Open"

detail_o365_vi_000003 := "O365-VI-000003: Not_a_Finding" if pass_o365_vi_000003

else := sprintf("%s: evidence missing — %s not collected", ["O365-VI-000003", concat(", ", missing_o365_vi_000003)]) if count(missing_o365_vi_000003) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-VI-000003", concat("; ", invalid_o365_vi_000003)]) if count(invalid_o365_vi_000003) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-VI-000003", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\visio\\security\\notbpromptunsignedaddin must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_vi_000003(h.registry)])])

finding_o365_vi_000003 := {
	"vuln_id": "V-223395",
	"stig_id": "O365-VI-000003",
	"severity": "CAT II",
	"rule_title": "Visio must automatically disable unsigned add-ins without informing users.",
	"check_type": "machine",
	"status": status_o365_vi_000003,
	"detail": detail_o365_vi_000003,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Visio 2016 >> Visio Options >> Security >> Trust Center >> Disable Trust Bar Notification for unsigned application add-ins and block them to Enabled.",
}

# O365-VI-000004 | V-223396 | CAT II | machine
_m_o365_vi_000004(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security\\fileblock", "visio2000files") == 2
}

missing_o365_vi_000004 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security\\fileblock"])

invalid_o365_vi_000004 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security\\fileblock", "visio2000files", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_vi_000004 := false

machine_o365_vi_000004 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_vi_000004(h.registry)
	}
}

default pass_o365_vi_000004 := false

pass_o365_vi_000004 if {
	count(missing_o365_vi_000004) == 0
	count(invalid_o365_vi_000004) == 0
	machine_o365_vi_000004
}

status_o365_vi_000004 := "Not_a_Finding" if pass_o365_vi_000004

else := "Open" if count(missing_o365_vi_000004) > 0

else := "Open" if count(invalid_o365_vi_000004) > 0

else := "Open"

detail_o365_vi_000004 := "O365-VI-000004: Not_a_Finding" if pass_o365_vi_000004

else := sprintf("%s: evidence missing — %s not collected", ["O365-VI-000004", concat(", ", missing_o365_vi_000004)]) if count(missing_o365_vi_000004) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-VI-000004", concat("; ", invalid_o365_vi_000004)]) if count(invalid_o365_vi_000004) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-VI-000004", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\visio\\security\\fileblock\\visio2000files must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_vi_000004(h.registry)])])

finding_o365_vi_000004 := {
	"vuln_id": "V-223396",
	"stig_id": "O365-VI-000004",
	"severity": "CAT II",
	"rule_title": "Visio 2000-2002 Binary Drawings, Templates and Stencils must be blocked.",
	"check_type": "machine",
	"status": status_o365_vi_000004,
	"detail": detail_o365_vi_000004,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Visio 2016 >> Visio Options >> Security >> Trust Center >> File Block Settings \"Visio 2000-2002 Binary Drawings, Templates and Stencils\" to \"Enabled\" and \"Open/Save blocked\".",
}

# O365-VI-000005 | V-223397 | CAT II | machine
_m_o365_vi_000005(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security\\fileblock", "visio2003files") == 2
}

missing_o365_vi_000005 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security\\fileblock"])

invalid_o365_vi_000005 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security\\fileblock", "visio2003files", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_vi_000005 := false

machine_o365_vi_000005 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_vi_000005(h.registry)
	}
}

default pass_o365_vi_000005 := false

pass_o365_vi_000005 if {
	count(missing_o365_vi_000005) == 0
	count(invalid_o365_vi_000005) == 0
	machine_o365_vi_000005
}

status_o365_vi_000005 := "Not_a_Finding" if pass_o365_vi_000005

else := "Open" if count(missing_o365_vi_000005) > 0

else := "Open" if count(invalid_o365_vi_000005) > 0

else := "Open"

detail_o365_vi_000005 := "O365-VI-000005: Not_a_Finding" if pass_o365_vi_000005

else := sprintf("%s: evidence missing — %s not collected", ["O365-VI-000005", concat(", ", missing_o365_vi_000005)]) if count(missing_o365_vi_000005) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-VI-000005", concat("; ", invalid_o365_vi_000005)]) if count(invalid_o365_vi_000005) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-VI-000005", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\visio\\security\\fileblock\\visio2003files must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_vi_000005(h.registry)])])

finding_o365_vi_000005 := {
	"vuln_id": "V-223397",
	"stig_id": "O365-VI-000005",
	"severity": "CAT II",
	"rule_title": "Visio 2003-2010 Binary Drawings, Templates and Stencils must be blocked.",
	"check_type": "machine",
	"status": status_o365_vi_000005,
	"detail": detail_o365_vi_000005,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Visio 2016 >> Visio Options >> Security >> Trust Center >> File Block Settings \"Visio 2003-2010 Binary Drawings, Templates and Stencils\" to \"Enabled\" and \"Open/Save blocked\".",
}

# O365-VI-000006 | V-223398 | CAT II | machine
_m_o365_vi_000006(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security\\fileblock", "visio50andearlierfiles") == 2
}

missing_o365_vi_000006 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security\\fileblock"])

invalid_o365_vi_000006 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security\\fileblock", "visio50andearlierfiles", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_vi_000006 := false

machine_o365_vi_000006 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_vi_000006(h.registry)
	}
}

default pass_o365_vi_000006 := false

pass_o365_vi_000006 if {
	count(missing_o365_vi_000006) == 0
	count(invalid_o365_vi_000006) == 0
	machine_o365_vi_000006
}

status_o365_vi_000006 := "Not_a_Finding" if pass_o365_vi_000006

else := "Open" if count(missing_o365_vi_000006) > 0

else := "Open" if count(invalid_o365_vi_000006) > 0

else := "Open"

detail_o365_vi_000006 := "O365-VI-000006: Not_a_Finding" if pass_o365_vi_000006

else := sprintf("%s: evidence missing — %s not collected", ["O365-VI-000006", concat(", ", missing_o365_vi_000006)]) if count(missing_o365_vi_000006) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-VI-000006", concat("; ", invalid_o365_vi_000006)]) if count(invalid_o365_vi_000006) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-VI-000006", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\visio\\security\\fileblock\\visio50andearlierfiles must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_vi_000006(h.registry)])])

finding_o365_vi_000006 := {
	"vuln_id": "V-223398",
	"stig_id": "O365-VI-000006",
	"severity": "CAT II",
	"rule_title": "Visio 5.0 or earlier Binary Drawings, Templates and Stencils must be blocked.",
	"check_type": "machine",
	"status": status_o365_vi_000006,
	"detail": detail_o365_vi_000006,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Visio 2016 >> Visio Options >> Security >> Trust Center >> File Block Settings \"Visio 5.0 or earlier Binary Drawings, Templates and Stencils\" to \"Enabled\" and \"Open/Save blocked\".",
}

# O365-VI-000007 | V-223399 | CAT II | machine
_m_o365_vi_000007(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security", "blockcontentexecutionfrominternet") == 1
}

missing_o365_vi_000007 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security"])

invalid_o365_vi_000007 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\visio\\security", "blockcontentexecutionfrominternet", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_vi_000007 := false

machine_o365_vi_000007 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_vi_000007(h.registry)
	}
}

default pass_o365_vi_000007 := false

pass_o365_vi_000007 if {
	count(missing_o365_vi_000007) == 0
	count(invalid_o365_vi_000007) == 0
	machine_o365_vi_000007
}

status_o365_vi_000007 := "Not_a_Finding" if pass_o365_vi_000007

else := "Open" if count(missing_o365_vi_000007) > 0

else := "Open" if count(invalid_o365_vi_000007) > 0

else := "Open"

detail_o365_vi_000007 := "O365-VI-000007: Not_a_Finding" if pass_o365_vi_000007

else := sprintf("%s: evidence missing — %s not collected", ["O365-VI-000007", concat(", ", missing_o365_vi_000007)]) if count(missing_o365_vi_000007) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-VI-000007", concat("; ", invalid_o365_vi_000007)]) if count(invalid_o365_vi_000007) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-VI-000007", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\visio\\security\\blockcontentexecutionfrominternet must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_vi_000007(h.registry)])])

finding_o365_vi_000007 := {
	"vuln_id": "V-223399",
	"stig_id": "O365-VI-000007",
	"severity": "CAT II",
	"rule_title": "Macros must be blocked from running in Visio files from the Internet.",
	"check_type": "machine",
	"status": status_o365_vi_000007,
	"detail": detail_o365_vi_000007,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Visio 2016 >> Visio Options >> Security >> Trust Center >> Block macros from running in Office files from the Internet to \"Enabled\".",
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
	"registry[]": {"O365-LY-000001", "O365-LY-000002"},
	"registry[].exists": {"O365-LY-000001", "O365-LY-000002"},
	"registry[].values": {"O365-LY-000001", "O365-LY-000002"},
	"registry[].values[]": {"O365-LY-000001", "O365-LY-000002"},
	"user_hives[].registry[]": {"O365-AC-000001", "O365-AC-000002", "O365-AC-000003", "O365-PR-000001", "O365-PR-000002", "O365-PR-000003", "O365-PU-000001", "O365-PU-000002", "O365-PU-000003", "O365-VI-000001", "O365-VI-000002", "O365-VI-000003", "O365-VI-000004", "O365-VI-000005", "O365-VI-000006", "O365-VI-000007"},
	"user_hives[].registry[].exists": {"O365-AC-000001", "O365-AC-000002", "O365-AC-000003", "O365-PR-000001", "O365-PR-000002", "O365-PR-000003", "O365-PU-000001", "O365-PU-000002", "O365-PU-000003", "O365-VI-000001", "O365-VI-000002", "O365-VI-000003", "O365-VI-000004", "O365-VI-000005", "O365-VI-000006", "O365-VI-000007"},
	"user_hives[].registry[].values": {"O365-AC-000001", "O365-AC-000002", "O365-AC-000003", "O365-PR-000001", "O365-PR-000002", "O365-PR-000003", "O365-PU-000001", "O365-PU-000002", "O365-PU-000003", "O365-VI-000001", "O365-VI-000002", "O365-VI-000003", "O365-VI-000004", "O365-VI-000005", "O365-VI-000006", "O365-VI-000007"},
	"user_hives[].registry[].values[]": {"O365-AC-000001", "O365-AC-000002", "O365-AC-000003", "O365-PR-000001", "O365-PR-000002", "O365-PR-000003", "O365-PU-000001", "O365-PU-000002", "O365-PU-000003", "O365-VI-000001", "O365-VI-000002", "O365-VI-000003", "O365-VI-000004", "O365-VI-000005", "O365-VI-000006", "O365-VI-000007"},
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
		finding_o365_ac_000001,
		finding_o365_ac_000002,
		finding_o365_ac_000003,
		finding_o365_ly_000001,
		finding_o365_ly_000002,
		finding_o365_pr_000001,
		finding_o365_pr_000002,
		finding_o365_pr_000003,
		finding_o365_pu_000001,
		finding_o365_pu_000002,
		finding_o365_pu_000003,
		finding_o365_vi_000001,
		finding_o365_vi_000002,
		finding_o365_vi_000003,
		finding_o365_vi_000004,
		finding_o365_vi_000005,
		finding_o365_vi_000006,
		finding_o365_vi_000007,
	]
]
