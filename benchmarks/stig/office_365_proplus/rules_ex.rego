# METADATA
# title: "DISA STIG — Microsoft Office 365 ProPlus Security Technical Implementation Guide — rules_ex"
# custom:
#   class: security
#   framework: stig_office_365_proplus
#   source: disa
#   domains: [windows, m365]
#   coverage:
#     checks: 34
#     cited: 34
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.office_365_proplus.rules_ex

# DISA STIG — Microsoft Office 365 ProPlus Security Technical Implementation Guide
# V3R5 | Release: 5 Benchmark Date: 01 Apr 2026
# 34 rules, each written against its own check text (tools/stig_generators/gen_browsers_office.py;
# regenerate, don't hand-edit). Input contract: the generator's docstring; the keys these rules read:
#   HKCU\software\policies\microsoft\office\16.0\excel\internet
#   HKCU\software\policies\microsoft\office\16.0\excel\options
#   HKCU\software\policies\microsoft\office\16.0\excel\options\binaryoptions
#   HKCU\software\policies\microsoft\office\16.0\excel\security
#   HKCU\software\policies\microsoft\office\16.0\excel\security\external content
#   HKCU\software\policies\microsoft\office\16.0\excel\security\fileblock
#   HKCU\software\policies\microsoft\office\16.0\excel\security\filevalidation
#   HKCU\software\policies\microsoft\office\16.0\excel\security\protectedview
#   HKCU\software\policies\microsoft\office\16.0\excel\security\trusted locations
# FAIL-CLOSED: a rule whose evidence was not collected is Open with "evidence missing"; evidence of the
# wrong type or reported twice is Open with "evidence invalid"; an attestation is Not_Reviewed until
# input.attest.<key> is the boolean true.

import rego.v1

import data.stig.office_365_proplus.lib

# O365-EX-000001 | V-223310 | CAT II | machine
_m_o365_ex_000001(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\trusted locations", "AllowNetworkLocations") == 0
}

missing_o365_ex_000001 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\trusted locations"])

invalid_o365_ex_000001 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\trusted locations", "AllowNetworkLocations", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000001 := false

machine_o365_ex_000001 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000001(h.registry)
	}
}

default pass_o365_ex_000001 := false

pass_o365_ex_000001 if {
	count(missing_o365_ex_000001) == 0
	count(invalid_o365_ex_000001) == 0
	machine_o365_ex_000001
}

status_o365_ex_000001 := "Not_a_Finding" if pass_o365_ex_000001

else := "Open" if count(missing_o365_ex_000001) > 0

else := "Open" if count(invalid_o365_ex_000001) > 0

else := "Open"

detail_o365_ex_000001 := "O365-EX-000001: Not_a_Finding" if pass_o365_ex_000001

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000001", concat(", ", missing_o365_ex_000001)]) if count(missing_o365_ex_000001) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000001", concat("; ", invalid_o365_ex_000001)]) if count(invalid_o365_ex_000001) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000001", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\trusted locations\\AllowNetworkLocations must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000001(h.registry)])])

finding_o365_ex_000001 := {
	"vuln_id": "V-223310",
	"stig_id": "O365-EX-000001",
	"severity": "CAT II",
	"rule_title": "Trusted Locations on the network must be disabled in Excel.",
	"check_type": "machine",
	"status": status_o365_ex_000001,
	"detail": detail_o365_ex_000001,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> Trusted Locations \"Allow Trusted Locations on the network\" to \"Disabled\".",
}

# O365-EX-000002 | V-223311 | CAT II | machine
# Check text: alternatives: 3, or 4 'also acceptable'.
_m_o365_ex_000002(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security", "vbawarnings") in {3, 4}
}

missing_o365_ex_000002 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security"])

invalid_o365_ex_000002 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security", "vbawarnings", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000002 := false

machine_o365_ex_000002 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000002(h.registry)
	}
}

default pass_o365_ex_000002 := false

pass_o365_ex_000002 if {
	count(missing_o365_ex_000002) == 0
	count(invalid_o365_ex_000002) == 0
	machine_o365_ex_000002
}

status_o365_ex_000002 := "Not_a_Finding" if pass_o365_ex_000002

else := "Open" if count(missing_o365_ex_000002) > 0

else := "Open" if count(invalid_o365_ex_000002) > 0

else := "Open"

detail_o365_ex_000002 := "O365-EX-000002: Not_a_Finding" if pass_o365_ex_000002

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000002", concat(", ", missing_o365_ex_000002)]) if count(missing_o365_ex_000002) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000002", concat("; ", invalid_o365_ex_000002)]) if count(invalid_o365_ex_000002) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000002", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\vbawarnings must be REG_DWORD 3 or 4", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000002(h.registry)])])

finding_o365_ex_000002 := {
	"vuln_id": "V-223311",
	"stig_id": "O365-EX-000002",
	"severity": "CAT II",
	"rule_title": "VBA Macros not digitally signed must be blocked in Excel.",
	"check_type": "machine",
	"status": status_o365_ex_000002,
	"detail": detail_o365_ex_000002,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> \"Macro Notification Settings\" is set to \"Enabled\" and select \"Disable VBA macros except digitally signed macros\" from the Options.",
}

# O365-EX-000003 | V-223312 | CAT II | machine
_m_o365_ex_000003(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\external content", "disableddeserverlaunch") == 1
}

missing_o365_ex_000003 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\external content"])

invalid_o365_ex_000003 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\external content", "disableddeserverlaunch", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000003 := false

machine_o365_ex_000003 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000003(h.registry)
	}
}

default pass_o365_ex_000003 := false

pass_o365_ex_000003 if {
	count(missing_o365_ex_000003) == 0
	count(invalid_o365_ex_000003) == 0
	machine_o365_ex_000003
}

status_o365_ex_000003 := "Not_a_Finding" if pass_o365_ex_000003

else := "Open" if count(missing_o365_ex_000003) > 0

else := "Open" if count(invalid_o365_ex_000003) > 0

else := "Open"

detail_o365_ex_000003 := "O365-EX-000003: Not_a_Finding" if pass_o365_ex_000003

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000003", concat(", ", missing_o365_ex_000003)]) if count(missing_o365_ex_000003) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000003", concat("; ", invalid_o365_ex_000003)]) if count(invalid_o365_ex_000003) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000003", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\external content\\disableddeserverlaunch must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000003(h.registry)])])

finding_o365_ex_000003 := {
	"vuln_id": "V-223312",
	"stig_id": "O365-EX-000003",
	"severity": "CAT II",
	"rule_title": "Dynamic Data Exchange (DDE) server launch in Excel must be blocked.",
	"check_type": "machine",
	"status": status_o365_ex_000003,
	"detail": detail_o365_ex_000003,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> External Content >> Don't allow Dynamic Data Exchange (DDE) server launch in Excel to \"Enabled\".",
}

# O365-EX-000004 | V-223313 | CAT II | machine
_m_o365_ex_000004(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\external content", "disableddeserverlookup") == 1
}

missing_o365_ex_000004 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\external content"])

invalid_o365_ex_000004 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\external content", "disableddeserverlookup", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000004 := false

machine_o365_ex_000004 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000004(h.registry)
	}
}

default pass_o365_ex_000004 := false

pass_o365_ex_000004 if {
	count(missing_o365_ex_000004) == 0
	count(invalid_o365_ex_000004) == 0
	machine_o365_ex_000004
}

status_o365_ex_000004 := "Not_a_Finding" if pass_o365_ex_000004

else := "Open" if count(missing_o365_ex_000004) > 0

else := "Open" if count(invalid_o365_ex_000004) > 0

else := "Open"

detail_o365_ex_000004 := "O365-EX-000004: Not_a_Finding" if pass_o365_ex_000004

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000004", concat(", ", missing_o365_ex_000004)]) if count(missing_o365_ex_000004) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000004", concat("; ", invalid_o365_ex_000004)]) if count(invalid_o365_ex_000004) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000004", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\external content\\disableddeserverlookup must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000004(h.registry)])])

finding_o365_ex_000004 := {
	"vuln_id": "V-223313",
	"stig_id": "O365-EX-000004",
	"severity": "CAT II",
	"rule_title": "Dynamic Data Exchange (DDE) server lookup in Excel must be blocked.",
	"check_type": "machine",
	"status": status_o365_ex_000004,
	"detail": detail_o365_ex_000004,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> External Content >> Don't allow Dynamic Data Exchange (DDE) server lookup in Excel to \"Enabled\".",
}

# O365-EX-000005 | V-223314 | CAT II | machine
_m_o365_ex_000005(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "DBaseFiles") == 2
}

missing_o365_ex_000005 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock"])

invalid_o365_ex_000005 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "DBaseFiles", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000005 := false

machine_o365_ex_000005 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000005(h.registry)
	}
}

default pass_o365_ex_000005 := false

pass_o365_ex_000005 if {
	count(missing_o365_ex_000005) == 0
	count(invalid_o365_ex_000005) == 0
	machine_o365_ex_000005
}

status_o365_ex_000005 := "Not_a_Finding" if pass_o365_ex_000005

else := "Open" if count(missing_o365_ex_000005) > 0

else := "Open" if count(invalid_o365_ex_000005) > 0

else := "Open"

detail_o365_ex_000005 := "O365-EX-000005: Not_a_Finding" if pass_o365_ex_000005

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000005", concat(", ", missing_o365_ex_000005)]) if count(missing_o365_ex_000005) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000005", concat("; ", invalid_o365_ex_000005)]) if count(invalid_o365_ex_000005) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000005", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\fileblock\\DBaseFiles must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000005(h.registry)])])

finding_o365_ex_000005 := {
	"vuln_id": "V-223314",
	"stig_id": "O365-EX-000005",
	"severity": "CAT II",
	"rule_title": "Open/save of dBase III / IV format files must be blocked.",
	"check_type": "machine",
	"status": status_o365_ex_000005,
	"detail": detail_o365_ex_000005,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> File Block Settings \"dBase III / IV files\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-EX-000006 | V-223315 | CAT II | machine
_m_o365_ex_000006(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "DifandSylkFiles") == 2
}

missing_o365_ex_000006 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock"])

invalid_o365_ex_000006 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "DifandSylkFiles", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000006 := false

machine_o365_ex_000006 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000006(h.registry)
	}
}

default pass_o365_ex_000006 := false

pass_o365_ex_000006 if {
	count(missing_o365_ex_000006) == 0
	count(invalid_o365_ex_000006) == 0
	machine_o365_ex_000006
}

status_o365_ex_000006 := "Not_a_Finding" if pass_o365_ex_000006

else := "Open" if count(missing_o365_ex_000006) > 0

else := "Open" if count(invalid_o365_ex_000006) > 0

else := "Open"

detail_o365_ex_000006 := "O365-EX-000006: Not_a_Finding" if pass_o365_ex_000006

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000006", concat(", ", missing_o365_ex_000006)]) if count(missing_o365_ex_000006) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000006", concat("; ", invalid_o365_ex_000006)]) if count(invalid_o365_ex_000006) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000006", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\fileblock\\DifandSylkFiles must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000006(h.registry)])])

finding_o365_ex_000006 := {
	"vuln_id": "V-223315",
	"stig_id": "O365-EX-000006",
	"severity": "CAT II",
	"rule_title": "Open/save of Dif and Sylk format files must be blocked.",
	"check_type": "machine",
	"status": status_o365_ex_000006,
	"detail": detail_o365_ex_000006,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> File Block Settings \"Dif and Sylk files\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-EX-000007 | V-223316 | CAT II | machine
_m_o365_ex_000007(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "XL2Macros") == 2
}

missing_o365_ex_000007 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock"])

invalid_o365_ex_000007 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "XL2Macros", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000007 := false

machine_o365_ex_000007 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000007(h.registry)
	}
}

default pass_o365_ex_000007 := false

pass_o365_ex_000007 if {
	count(missing_o365_ex_000007) == 0
	count(invalid_o365_ex_000007) == 0
	machine_o365_ex_000007
}

status_o365_ex_000007 := "Not_a_Finding" if pass_o365_ex_000007

else := "Open" if count(missing_o365_ex_000007) > 0

else := "Open" if count(invalid_o365_ex_000007) > 0

else := "Open"

detail_o365_ex_000007 := "O365-EX-000007: Not_a_Finding" if pass_o365_ex_000007

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000007", concat(", ", missing_o365_ex_000007)]) if count(missing_o365_ex_000007) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000007", concat("; ", invalid_o365_ex_000007)]) if count(invalid_o365_ex_000007) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000007", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\fileblock\\XL2Macros must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000007(h.registry)])])

finding_o365_ex_000007 := {
	"vuln_id": "V-223316",
	"stig_id": "O365-EX-000007",
	"severity": "CAT II",
	"rule_title": "Open/save of Excel 2 macrosheets and add-in files must be blocked.",
	"check_type": "machine",
	"status": status_o365_ex_000007,
	"detail": detail_o365_ex_000007,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> File Block Settings \"Excel 2 macrosheets and add-in files\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-EX-000008 | V-223317 | CAT II | machine
_m_o365_ex_000008(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "XL2Worksheets") == 2
}

missing_o365_ex_000008 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock"])

invalid_o365_ex_000008 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "XL2Worksheets", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000008 := false

machine_o365_ex_000008 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000008(h.registry)
	}
}

default pass_o365_ex_000008 := false

pass_o365_ex_000008 if {
	count(missing_o365_ex_000008) == 0
	count(invalid_o365_ex_000008) == 0
	machine_o365_ex_000008
}

status_o365_ex_000008 := "Not_a_Finding" if pass_o365_ex_000008

else := "Open" if count(missing_o365_ex_000008) > 0

else := "Open" if count(invalid_o365_ex_000008) > 0

else := "Open"

detail_o365_ex_000008 := "O365-EX-000008: Not_a_Finding" if pass_o365_ex_000008

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000008", concat(", ", missing_o365_ex_000008)]) if count(missing_o365_ex_000008) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000008", concat("; ", invalid_o365_ex_000008)]) if count(invalid_o365_ex_000008) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000008", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\fileblock\\XL2Worksheets must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000008(h.registry)])])

finding_o365_ex_000008 := {
	"vuln_id": "V-223317",
	"stig_id": "O365-EX-000008",
	"severity": "CAT II",
	"rule_title": "Open/save of Excel 2 worksheets must be blocked.",
	"check_type": "machine",
	"status": status_o365_ex_000008,
	"detail": detail_o365_ex_000008,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> File Block Settings \"Excel 2 worksheets\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-EX-000009 | V-223318 | CAT II | machine
_m_o365_ex_000009(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "XL3Macros") == 2
}

missing_o365_ex_000009 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock"])

invalid_o365_ex_000009 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "XL3Macros", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000009 := false

machine_o365_ex_000009 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000009(h.registry)
	}
}

default pass_o365_ex_000009 := false

pass_o365_ex_000009 if {
	count(missing_o365_ex_000009) == 0
	count(invalid_o365_ex_000009) == 0
	machine_o365_ex_000009
}

status_o365_ex_000009 := "Not_a_Finding" if pass_o365_ex_000009

else := "Open" if count(missing_o365_ex_000009) > 0

else := "Open" if count(invalid_o365_ex_000009) > 0

else := "Open"

detail_o365_ex_000009 := "O365-EX-000009: Not_a_Finding" if pass_o365_ex_000009

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000009", concat(", ", missing_o365_ex_000009)]) if count(missing_o365_ex_000009) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000009", concat("; ", invalid_o365_ex_000009)]) if count(invalid_o365_ex_000009) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000009", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\fileblock\\XL3Macros must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000009(h.registry)])])

finding_o365_ex_000009 := {
	"vuln_id": "V-223318",
	"stig_id": "O365-EX-000009",
	"severity": "CAT II",
	"rule_title": "Open/save of Excel 3 macrosheets and add-in files must be blocked.",
	"check_type": "machine",
	"status": status_o365_ex_000009,
	"detail": detail_o365_ex_000009,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> File Block Settings \"Excel 3 macrosheets and add-in files\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-EX-000010 | V-223319 | CAT II | machine
_m_o365_ex_000010(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "XL3Worksheets") == 2
}

missing_o365_ex_000010 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock"])

invalid_o365_ex_000010 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "XL3Worksheets", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000010 := false

machine_o365_ex_000010 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000010(h.registry)
	}
}

default pass_o365_ex_000010 := false

pass_o365_ex_000010 if {
	count(missing_o365_ex_000010) == 0
	count(invalid_o365_ex_000010) == 0
	machine_o365_ex_000010
}

status_o365_ex_000010 := "Not_a_Finding" if pass_o365_ex_000010

else := "Open" if count(missing_o365_ex_000010) > 0

else := "Open" if count(invalid_o365_ex_000010) > 0

else := "Open"

detail_o365_ex_000010 := "O365-EX-000010: Not_a_Finding" if pass_o365_ex_000010

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000010", concat(", ", missing_o365_ex_000010)]) if count(missing_o365_ex_000010) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000010", concat("; ", invalid_o365_ex_000010)]) if count(invalid_o365_ex_000010) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000010", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\fileblock\\XL3Worksheets must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000010(h.registry)])])

finding_o365_ex_000010 := {
	"vuln_id": "V-223319",
	"stig_id": "O365-EX-000010",
	"severity": "CAT II",
	"rule_title": "Open/save of Excel 3 worksheets must be blocked.",
	"check_type": "machine",
	"status": status_o365_ex_000010,
	"detail": detail_o365_ex_000010,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> File Block Settings \"Excel 3 worksheets\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-EX-000011 | V-223320 | CAT II | machine
_m_o365_ex_000011(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "XL4Macros") == 2
}

missing_o365_ex_000011 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock"])

invalid_o365_ex_000011 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "XL4Macros", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000011 := false

machine_o365_ex_000011 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000011(h.registry)
	}
}

default pass_o365_ex_000011 := false

pass_o365_ex_000011 if {
	count(missing_o365_ex_000011) == 0
	count(invalid_o365_ex_000011) == 0
	machine_o365_ex_000011
}

status_o365_ex_000011 := "Not_a_Finding" if pass_o365_ex_000011

else := "Open" if count(missing_o365_ex_000011) > 0

else := "Open" if count(invalid_o365_ex_000011) > 0

else := "Open"

detail_o365_ex_000011 := "O365-EX-000011: Not_a_Finding" if pass_o365_ex_000011

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000011", concat(", ", missing_o365_ex_000011)]) if count(missing_o365_ex_000011) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000011", concat("; ", invalid_o365_ex_000011)]) if count(invalid_o365_ex_000011) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000011", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\fileblock\\XL4Macros must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000011(h.registry)])])

finding_o365_ex_000011 := {
	"vuln_id": "V-223320",
	"stig_id": "O365-EX-000011",
	"severity": "CAT II",
	"rule_title": "Open/save of Excel 4 macrosheets and add-in files must be blocked.",
	"check_type": "machine",
	"status": status_o365_ex_000011,
	"detail": detail_o365_ex_000011,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> File Block Settings \"Excel 4 macrosheets and add-in files\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-EX-000012 | V-223321 | CAT II | machine
_m_o365_ex_000012(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "XL4Workbooks") == 2
}

missing_o365_ex_000012 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock"])

invalid_o365_ex_000012 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "XL4Workbooks", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000012 := false

machine_o365_ex_000012 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000012(h.registry)
	}
}

default pass_o365_ex_000012 := false

pass_o365_ex_000012 if {
	count(missing_o365_ex_000012) == 0
	count(invalid_o365_ex_000012) == 0
	machine_o365_ex_000012
}

status_o365_ex_000012 := "Not_a_Finding" if pass_o365_ex_000012

else := "Open" if count(missing_o365_ex_000012) > 0

else := "Open" if count(invalid_o365_ex_000012) > 0

else := "Open"

detail_o365_ex_000012 := "O365-EX-000012: Not_a_Finding" if pass_o365_ex_000012

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000012", concat(", ", missing_o365_ex_000012)]) if count(missing_o365_ex_000012) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000012", concat("; ", invalid_o365_ex_000012)]) if count(invalid_o365_ex_000012) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000012", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\fileblock\\XL4Workbooks must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000012(h.registry)])])

finding_o365_ex_000012 := {
	"vuln_id": "V-223321",
	"stig_id": "O365-EX-000012",
	"severity": "CAT II",
	"rule_title": "Open/save of Excel 4 workbooks must be blocked.",
	"check_type": "machine",
	"status": status_o365_ex_000012,
	"detail": detail_o365_ex_000012,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> File Block Settings \"Excel 4 workbooks\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-EX-000013 | V-223322 | CAT II | machine
_m_o365_ex_000013(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "XL4Worksheets") == 2
}

missing_o365_ex_000013 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock"])

invalid_o365_ex_000013 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "XL4Worksheets", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000013 := false

machine_o365_ex_000013 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000013(h.registry)
	}
}

default pass_o365_ex_000013 := false

pass_o365_ex_000013 if {
	count(missing_o365_ex_000013) == 0
	count(invalid_o365_ex_000013) == 0
	machine_o365_ex_000013
}

status_o365_ex_000013 := "Not_a_Finding" if pass_o365_ex_000013

else := "Open" if count(missing_o365_ex_000013) > 0

else := "Open" if count(invalid_o365_ex_000013) > 0

else := "Open"

detail_o365_ex_000013 := "O365-EX-000013: Not_a_Finding" if pass_o365_ex_000013

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000013", concat(", ", missing_o365_ex_000013)]) if count(missing_o365_ex_000013) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000013", concat("; ", invalid_o365_ex_000013)]) if count(invalid_o365_ex_000013) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000013", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\fileblock\\XL4Worksheets must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000013(h.registry)])])

finding_o365_ex_000013 := {
	"vuln_id": "V-223322",
	"stig_id": "O365-EX-000013",
	"severity": "CAT II",
	"rule_title": "Open/save of Excel 4 worksheets must be blocked.",
	"check_type": "machine",
	"status": status_o365_ex_000013,
	"detail": detail_o365_ex_000013,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> File Block Settings \"Excel 4 worksheets\" to \"Enabled: Open/Save blocked, use open policy\".",
}

# O365-EX-000014 | V-223323 | CAT II | machine
_m_o365_ex_000014(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "xl95workbooks") == 2
}

missing_o365_ex_000014 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock"])

invalid_o365_ex_000014 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "xl95workbooks", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000014 := false

machine_o365_ex_000014 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000014(h.registry)
	}
}

default pass_o365_ex_000014 := false

pass_o365_ex_000014 if {
	count(missing_o365_ex_000014) == 0
	count(invalid_o365_ex_000014) == 0
	machine_o365_ex_000014
}

status_o365_ex_000014 := "Not_a_Finding" if pass_o365_ex_000014

else := "Open" if count(missing_o365_ex_000014) > 0

else := "Open" if count(invalid_o365_ex_000014) > 0

else := "Open"

detail_o365_ex_000014 := "O365-EX-000014: Not_a_Finding" if pass_o365_ex_000014

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000014", concat(", ", missing_o365_ex_000014)]) if count(missing_o365_ex_000014) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000014", concat("; ", invalid_o365_ex_000014)]) if count(invalid_o365_ex_000014) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000014", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\fileblock\\xl95workbooks must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000014(h.registry)])])

finding_o365_ex_000014 := {
	"vuln_id": "V-223323",
	"stig_id": "O365-EX-000014",
	"severity": "CAT II",
	"rule_title": "Open/save of Excel 95 workbooks must be blocked.",
	"check_type": "machine",
	"status": status_o365_ex_000014,
	"detail": detail_o365_ex_000014,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> File Block Settings >> Excel 95 workbooks to \"Open/Save blocked, use open policy\".",
}

# O365-EX-000015 | V-223324 | CAT II | machine
_m_o365_ex_000015(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "XL9597WorkbooksandTemplates") == 2
}

missing_o365_ex_000015 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock"])

invalid_o365_ex_000015 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "XL9597WorkbooksandTemplates", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000015 := false

machine_o365_ex_000015 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000015(h.registry)
	}
}

default pass_o365_ex_000015 := false

pass_o365_ex_000015 if {
	count(missing_o365_ex_000015) == 0
	count(invalid_o365_ex_000015) == 0
	machine_o365_ex_000015
}

status_o365_ex_000015 := "Not_a_Finding" if pass_o365_ex_000015

else := "Open" if count(missing_o365_ex_000015) > 0

else := "Open" if count(invalid_o365_ex_000015) > 0

else := "Open"

detail_o365_ex_000015 := "O365-EX-000015: Not_a_Finding" if pass_o365_ex_000015

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000015", concat(", ", missing_o365_ex_000015)]) if count(missing_o365_ex_000015) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000015", concat("; ", invalid_o365_ex_000015)]) if count(invalid_o365_ex_000015) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000015", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\fileblock\\XL9597WorkbooksandTemplates must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000015(h.registry)])])

finding_o365_ex_000015 := {
	"vuln_id": "V-223324",
	"stig_id": "O365-EX-000015",
	"severity": "CAT II",
	"rule_title": "Open/save of Excel 95-97 workbooks and templates must be blocked.",
	"check_type": "machine",
	"status": status_o365_ex_000015,
	"detail": detail_o365_ex_000015,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> File Block Settings \"Excel 95-97 workbooks and templates\" to \"Open/Save blocked, use open policy\".",
}

# O365-EX-000016 | V-223325 | CAT II | machine
_m_o365_ex_000016(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "OpenInProtectedView") == 0
}

missing_o365_ex_000016 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock"])

invalid_o365_ex_000016 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "OpenInProtectedView", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000016 := false

machine_o365_ex_000016 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000016(h.registry)
	}
}

default pass_o365_ex_000016 := false

pass_o365_ex_000016 if {
	count(missing_o365_ex_000016) == 0
	count(invalid_o365_ex_000016) == 0
	machine_o365_ex_000016
}

status_o365_ex_000016 := "Not_a_Finding" if pass_o365_ex_000016

else := "Open" if count(missing_o365_ex_000016) > 0

else := "Open" if count(invalid_o365_ex_000016) > 0

else := "Open"

detail_o365_ex_000016 := "O365-EX-000016: Not_a_Finding" if pass_o365_ex_000016

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000016", concat(", ", missing_o365_ex_000016)]) if count(missing_o365_ex_000016) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000016", concat("; ", invalid_o365_ex_000016)]) if count(invalid_o365_ex_000016) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000016", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\fileblock\\OpenInProtectedView must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000016(h.registry)])])

finding_o365_ex_000016 := {
	"vuln_id": "V-223325",
	"stig_id": "O365-EX-000016",
	"severity": "CAT II",
	"rule_title": "The default file block behavior must be set to not open blocked files in Excel.",
	"check_type": "machine",
	"status": status_o365_ex_000016,
	"detail": detail_o365_ex_000016,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> File Block Settings >> Set default file block behavior to \"Enabled:Blocked files are not opened\".",
}

# O365-EX-000017 | V-223326 | CAT II | machine
_m_o365_ex_000017(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "htmlandxmlssfiles") == 2
}

missing_o365_ex_000017 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock"])

invalid_o365_ex_000017 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\fileblock", "htmlandxmlssfiles", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000017 := false

machine_o365_ex_000017 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000017(h.registry)
	}
}

default pass_o365_ex_000017 := false

pass_o365_ex_000017 if {
	count(missing_o365_ex_000017) == 0
	count(invalid_o365_ex_000017) == 0
	machine_o365_ex_000017
}

status_o365_ex_000017 := "Not_a_Finding" if pass_o365_ex_000017

else := "Open" if count(missing_o365_ex_000017) > 0

else := "Open" if count(invalid_o365_ex_000017) > 0

else := "Open"

detail_o365_ex_000017 := "O365-EX-000017: Not_a_Finding" if pass_o365_ex_000017

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000017", concat(", ", missing_o365_ex_000017)]) if count(missing_o365_ex_000017) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000017", concat("; ", invalid_o365_ex_000017)]) if count(invalid_o365_ex_000017) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000017", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\fileblock\\htmlandxmlssfiles must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000017(h.registry)])])

finding_o365_ex_000017 := {
	"vuln_id": "V-223326",
	"stig_id": "O365-EX-000017",
	"severity": "CAT II",
	"rule_title": "Open/save of Web pages and Excel 2003 XML spreadsheets must be blocked.",
	"check_type": "machine",
	"status": status_o365_ex_000017,
	"detail": detail_o365_ex_000017,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> File Block Settings >> Web pages and Excel 2003 XML spreadsheets to \"Open/Save blocked, use open policy\".",
}

# O365-EX-000018 | V-223327 | CAT II | machine
_m_o365_ex_000018(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\options", "extractdatadisableui") == 1
}

missing_o365_ex_000018 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\options"])

invalid_o365_ex_000018 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\options", "extractdatadisableui", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000018 := false

machine_o365_ex_000018 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000018(h.registry)
	}
}

default pass_o365_ex_000018 := false

pass_o365_ex_000018 if {
	count(missing_o365_ex_000018) == 0
	count(invalid_o365_ex_000018) == 0
	machine_o365_ex_000018
}

status_o365_ex_000018 := "Not_a_Finding" if pass_o365_ex_000018

else := "Open" if count(missing_o365_ex_000018) > 0

else := "Open" if count(invalid_o365_ex_000018) > 0

else := "Open"

detail_o365_ex_000018 := "O365-EX-000018: Not_a_Finding" if pass_o365_ex_000018

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000018", concat(", ", missing_o365_ex_000018)]) if count(missing_o365_ex_000018) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000018", concat("; ", invalid_o365_ex_000018)]) if count(invalid_o365_ex_000018) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000018", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\options\\extractdatadisableui must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000018(h.registry)])])

finding_o365_ex_000018 := {
	"vuln_id": "V-223327",
	"stig_id": "O365-EX-000018",
	"severity": "CAT II",
	"rule_title": "Extraction options must be blocked when opening corrupt Excel workbooks.",
	"check_type": "machine",
	"status": status_o365_ex_000018,
	"detail": detail_o365_ex_000018,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Data Recovery >> Do not show data extraction options when opening corrupt workbooks to \"Enabled\".",
}

# O365-EX-000019 | V-223328 | CAT II | machine
_m_o365_ex_000019(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\options\\binaryoptions", "fupdateext_78_1") == 0
}

missing_o365_ex_000019 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\options\\binaryoptions"])

invalid_o365_ex_000019 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\options\\binaryoptions", "fupdateext_78_1", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000019 := false

machine_o365_ex_000019 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000019(h.registry)
	}
}

default pass_o365_ex_000019 := false

pass_o365_ex_000019 if {
	count(missing_o365_ex_000019) == 0
	count(invalid_o365_ex_000019) == 0
	machine_o365_ex_000019
}

status_o365_ex_000019 := "Not_a_Finding" if pass_o365_ex_000019

else := "Open" if count(missing_o365_ex_000019) > 0

else := "Open" if count(invalid_o365_ex_000019) > 0

else := "Open"

detail_o365_ex_000019 := "O365-EX-000019: Not_a_Finding" if pass_o365_ex_000019

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000019", concat(", ", missing_o365_ex_000019)]) if count(missing_o365_ex_000019) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000019", concat("; ", invalid_o365_ex_000019)]) if count(invalid_o365_ex_000019) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000019", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\options\\binaryoptions\\fupdateext_78_1 must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000019(h.registry)])])

finding_o365_ex_000019 := {
	"vuln_id": "V-223328",
	"stig_id": "O365-EX-000019",
	"severity": "CAT II",
	"rule_title": "Updating of links in Excel must be prompted and not automatic.",
	"check_type": "machine",
	"status": status_o365_ex_000019,
	"detail": detail_o365_ex_000019,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Advanced >> Ask to update automatic links to \"Enabled\".",
}

# O365-EX-000020 | V-223329 | CAT II | machine
# Check text: the policy path is split over two lines; one value, REG_DWORD 1.
_m_o365_ex_000020(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\internet", "donotloadpictures") == 1
}

missing_o365_ex_000020 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\internet"])

invalid_o365_ex_000020 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\internet", "donotloadpictures", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000020 := false

machine_o365_ex_000020 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000020(h.registry)
	}
}

default pass_o365_ex_000020 := false

pass_o365_ex_000020 if {
	count(missing_o365_ex_000020) == 0
	count(invalid_o365_ex_000020) == 0
	machine_o365_ex_000020
}

status_o365_ex_000020 := "Not_a_Finding" if pass_o365_ex_000020

else := "Open" if count(missing_o365_ex_000020) > 0

else := "Open" if count(invalid_o365_ex_000020) > 0

else := "Open"

detail_o365_ex_000020 := "O365-EX-000020: Not_a_Finding" if pass_o365_ex_000020

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000020", concat(", ", missing_o365_ex_000020)]) if count(missing_o365_ex_000020) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000020", concat("; ", invalid_o365_ex_000020)]) if count(invalid_o365_ex_000020) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000020", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\internet\\donotloadpictures must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000020(h.registry)])])

finding_o365_ex_000020 := {
	"vuln_id": "V-223329",
	"stig_id": "O365-EX-000020",
	"severity": "CAT II",
	"rule_title": "Loading of pictures from Web pages not created in Excel must be disabled.",
	"check_type": "machine",
	"status": status_o365_ex_000020,
	"detail": detail_o365_ex_000020,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Advanced >> Web Options... >> General >> Load pictures from Web pages not created in Excel to \"Disabled\".",
}

# O365-EX-000021 | V-223330 | CAT II | machine
_m_o365_ex_000021(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\options", "disableautorepublish") == 1
}

missing_o365_ex_000021 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\options"])

invalid_o365_ex_000021 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\options", "disableautorepublish", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000021 := false

machine_o365_ex_000021 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000021(h.registry)
	}
}

default pass_o365_ex_000021 := false

pass_o365_ex_000021 if {
	count(missing_o365_ex_000021) == 0
	count(invalid_o365_ex_000021) == 0
	machine_o365_ex_000021
}

status_o365_ex_000021 := "Not_a_Finding" if pass_o365_ex_000021

else := "Open" if count(missing_o365_ex_000021) > 0

else := "Open" if count(invalid_o365_ex_000021) > 0

else := "Open"

detail_o365_ex_000021 := "O365-EX-000021: Not_a_Finding" if pass_o365_ex_000021

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000021", concat(", ", missing_o365_ex_000021)]) if count(missing_o365_ex_000021) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000021", concat("; ", invalid_o365_ex_000021)]) if count(invalid_o365_ex_000021) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000021", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\options\\disableautorepublish must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000021(h.registry)])])

finding_o365_ex_000021 := {
	"vuln_id": "V-223330",
	"stig_id": "O365-EX-000021",
	"severity": "CAT II",
	"rule_title": "AutoRepublish in Excel must be disabled.",
	"check_type": "machine",
	"status": status_o365_ex_000021,
	"detail": detail_o365_ex_000021,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Save >> Disable AutoRepublish to \"Enabled\".",
}

# O365-EX-000022 | V-223331 | CAT II | machine
_m_o365_ex_000022(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\options", "disableautorepublishwarning") == 0
}

missing_o365_ex_000022 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\options"])

invalid_o365_ex_000022 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\options", "disableautorepublishwarning", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000022 := false

machine_o365_ex_000022 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000022(h.registry)
	}
}

default pass_o365_ex_000022 := false

pass_o365_ex_000022 if {
	count(missing_o365_ex_000022) == 0
	count(invalid_o365_ex_000022) == 0
	machine_o365_ex_000022
}

status_o365_ex_000022 := "Not_a_Finding" if pass_o365_ex_000022

else := "Open" if count(missing_o365_ex_000022) > 0

else := "Open" if count(invalid_o365_ex_000022) > 0

else := "Open"

detail_o365_ex_000022 := "O365-EX-000022: Not_a_Finding" if pass_o365_ex_000022

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000022", concat(", ", missing_o365_ex_000022)]) if count(missing_o365_ex_000022) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000022", concat("; ", invalid_o365_ex_000022)]) if count(invalid_o365_ex_000022) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000022", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\options\\disableautorepublishwarning must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000022(h.registry)])])

finding_o365_ex_000022 := {
	"vuln_id": "V-223331",
	"stig_id": "O365-EX-000022",
	"severity": "CAT II",
	"rule_title": "AutoRepublish warning alert in Excel must be enabled.",
	"check_type": "machine",
	"status": status_o365_ex_000022,
	"detail": detail_o365_ex_000022,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Save >> Do not show AutoRepublish warning alert to \"Disabled\".",
}

# O365-EX-000023 | V-223332 | CAT II | machine
_m_o365_ex_000023(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security", "extensionhardening") == 2
}

missing_o365_ex_000023 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security"])

invalid_o365_ex_000023 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security", "extensionhardening", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000023 := false

machine_o365_ex_000023 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000023(h.registry)
	}
}

default pass_o365_ex_000023 := false

pass_o365_ex_000023 if {
	count(missing_o365_ex_000023) == 0
	count(invalid_o365_ex_000023) == 0
	machine_o365_ex_000023
}

status_o365_ex_000023 := "Not_a_Finding" if pass_o365_ex_000023

else := "Open" if count(missing_o365_ex_000023) > 0

else := "Open" if count(invalid_o365_ex_000023) > 0

else := "Open"

detail_o365_ex_000023 := "O365-EX-000023: Not_a_Finding" if pass_o365_ex_000023

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000023", concat(", ", missing_o365_ex_000023)]) if count(missing_o365_ex_000023) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000023", concat("; ", invalid_o365_ex_000023)]) if count(invalid_o365_ex_000023) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000023", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\extensionhardening must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000023(h.registry)])])

finding_o365_ex_000023 := {
	"vuln_id": "V-223332",
	"stig_id": "O365-EX-000023",
	"severity": "CAT II",
	"rule_title": "File extensions must be enabled to match file types in Excel.",
	"check_type": "machine",
	"status": status_o365_ex_000023,
	"detail": detail_o365_ex_000023,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Force file extension to match file type to \"Enabled\" and select the option \"Always match file type\".",
}

# O365-EX-000024 | V-223333 | CAT II | machine
# Check text: absent value is not a finding.
_m_o365_ex_000024(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security", "excelbypassencryptedmacroscan") == 0
}

_m_o365_ex_000024(reg) if {
	lib.value_absent(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security", "excelbypassencryptedmacroscan")
}

missing_o365_ex_000024 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security"])

invalid_o365_ex_000024 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security", "excelbypassencryptedmacroscan", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000024 := false

machine_o365_ex_000024 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000024(h.registry)
	}
}

default pass_o365_ex_000024 := false

pass_o365_ex_000024 if {
	count(missing_o365_ex_000024) == 0
	count(invalid_o365_ex_000024) == 0
	machine_o365_ex_000024
}

status_o365_ex_000024 := "Not_a_Finding" if pass_o365_ex_000024

else := "Open" if count(missing_o365_ex_000024) > 0

else := "Open" if count(invalid_o365_ex_000024) > 0

else := "Open"

detail_o365_ex_000024 := "O365-EX-000024: Not_a_Finding" if pass_o365_ex_000024

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000024", concat(", ", missing_o365_ex_000024)]) if count(missing_o365_ex_000024) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000024", concat("; ", invalid_o365_ex_000024)]) if count(invalid_o365_ex_000024) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000024", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\excelbypassencryptedmacroscan must be REG_DWORD 0 (an absent value, or the key not existing, is not a finding)", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000024(h.registry)])])

finding_o365_ex_000024 := {
	"vuln_id": "V-223333",
	"stig_id": "O365-EX-000024",
	"severity": "CAT II",
	"rule_title": "Scan of encrypted macros in Excel Open XML workbooks must be enabled.",
	"check_type": "machine",
	"status": status_o365_ex_000024,
	"detail": detail_o365_ex_000024,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Scan encrypted macros in Excel Open XML workbooks to \"Scan encrypted macros (default)\".",
}

# O365-EX-000025 | V-223334 | CAT II | machine
_m_o365_ex_000025(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\filevalidation", "enableonload") == 1
}

missing_o365_ex_000025 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\filevalidation"])

invalid_o365_ex_000025 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\filevalidation", "enableonload", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000025 := false

machine_o365_ex_000025 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000025(h.registry)
	}
}

default pass_o365_ex_000025 := false

pass_o365_ex_000025 if {
	count(missing_o365_ex_000025) == 0
	count(invalid_o365_ex_000025) == 0
	machine_o365_ex_000025
}

status_o365_ex_000025 := "Not_a_Finding" if pass_o365_ex_000025

else := "Open" if count(missing_o365_ex_000025) > 0

else := "Open" if count(invalid_o365_ex_000025) > 0

else := "Open"

detail_o365_ex_000025 := "O365-EX-000025: Not_a_Finding" if pass_o365_ex_000025

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000025", concat(", ", missing_o365_ex_000025)]) if count(missing_o365_ex_000025) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000025", concat("; ", invalid_o365_ex_000025)]) if count(invalid_o365_ex_000025) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000025", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\filevalidation\\enableonload must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000025(h.registry)])])

finding_o365_ex_000025 := {
	"vuln_id": "V-223334",
	"stig_id": "O365-EX-000025",
	"severity": "CAT II",
	"rule_title": "File validation in Excel must be enabled.",
	"check_type": "machine",
	"status": status_o365_ex_000025,
	"detail": detail_o365_ex_000025,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Turn off file validation to \"Disabled\".",
}

# O365-EX-000026 | V-223335 | CAT II | machine
# Check text: absent or 1 is not a finding; 2 is a finding; any other value fails closed.
_m_o365_ex_000026(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security", "webservicefunctionwarnings") == 1
}

_m_o365_ex_000026(reg) if {
	lib.value_absent(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security", "webservicefunctionwarnings")
}

missing_o365_ex_000026 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security"])

invalid_o365_ex_000026 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security", "webservicefunctionwarnings", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000026 := false

machine_o365_ex_000026 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000026(h.registry)
	}
}

default pass_o365_ex_000026 := false

pass_o365_ex_000026 if {
	count(missing_o365_ex_000026) == 0
	count(invalid_o365_ex_000026) == 0
	machine_o365_ex_000026
}

status_o365_ex_000026 := "Not_a_Finding" if pass_o365_ex_000026

else := "Open" if count(missing_o365_ex_000026) > 0

else := "Open" if count(invalid_o365_ex_000026) > 0

else := "Open"

detail_o365_ex_000026 := "O365-EX-000026: Not_a_Finding" if pass_o365_ex_000026

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000026", concat(", ", missing_o365_ex_000026)]) if count(missing_o365_ex_000026) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000026", concat("; ", invalid_o365_ex_000026)]) if count(invalid_o365_ex_000026) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000026", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\webservicefunctionwarnings must be REG_DWORD 1 (an absent value, or the key not existing, is not a finding)", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000026(h.registry)])])

finding_o365_ex_000026 := {
	"vuln_id": "V-223335",
	"stig_id": "O365-EX-000026",
	"severity": "CAT II",
	"rule_title": "WEBSERVICE Function Notification in Excel must be configured to disable all, with notifications.",
	"check_type": "machine",
	"status": status_o365_ex_000026,
	"detail": detail_o365_ex_000026,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> WEBSERVICE Function Notification Settings to \"Enabled\" and \"Disable all with notification\".",
}

# O365-EX-000027 | V-223336 | CAT II | machine
_m_o365_ex_000027(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security", "blockcontentexecutionfrominternet") == 1
}

missing_o365_ex_000027 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security"])

invalid_o365_ex_000027 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security", "blockcontentexecutionfrominternet", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000027 := false

machine_o365_ex_000027 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000027(h.registry)
	}
}

default pass_o365_ex_000027 := false

pass_o365_ex_000027 if {
	count(missing_o365_ex_000027) == 0
	count(invalid_o365_ex_000027) == 0
	machine_o365_ex_000027
}

status_o365_ex_000027 := "Not_a_Finding" if pass_o365_ex_000027

else := "Open" if count(missing_o365_ex_000027) > 0

else := "Open" if count(invalid_o365_ex_000027) > 0

else := "Open"

detail_o365_ex_000027 := "O365-EX-000027: Not_a_Finding" if pass_o365_ex_000027

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000027", concat(", ", missing_o365_ex_000027)]) if count(missing_o365_ex_000027) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000027", concat("; ", invalid_o365_ex_000027)]) if count(invalid_o365_ex_000027) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000027", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\blockcontentexecutionfrominternet must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000027(h.registry)])])

finding_o365_ex_000027 := {
	"vuln_id": "V-223336",
	"stig_id": "O365-EX-000027",
	"severity": "CAT II",
	"rule_title": "Macros must be blocked from running in Excel files from the Internet.",
	"check_type": "machine",
	"status": status_o365_ex_000027,
	"detail": detail_o365_ex_000027,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> Block macros from running in Office files from the Internet to \"Enabled\".",
}

# O365-EX-000028 | V-223337 | CAT II | machine
_m_o365_ex_000028(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security", "notbpromptunsignedaddin") == 1
}

missing_o365_ex_000028 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security"])

invalid_o365_ex_000028 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security", "notbpromptunsignedaddin", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000028 := false

machine_o365_ex_000028 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000028(h.registry)
	}
}

default pass_o365_ex_000028 := false

pass_o365_ex_000028 if {
	count(missing_o365_ex_000028) == 0
	count(invalid_o365_ex_000028) == 0
	machine_o365_ex_000028
}

status_o365_ex_000028 := "Not_a_Finding" if pass_o365_ex_000028

else := "Open" if count(missing_o365_ex_000028) > 0

else := "Open" if count(invalid_o365_ex_000028) > 0

else := "Open"

detail_o365_ex_000028 := "O365-EX-000028: Not_a_Finding" if pass_o365_ex_000028

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000028", concat(", ", missing_o365_ex_000028)]) if count(missing_o365_ex_000028) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000028", concat("; ", invalid_o365_ex_000028)]) if count(invalid_o365_ex_000028) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000028", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\notbpromptunsignedaddin must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000028(h.registry)])])

finding_o365_ex_000028 := {
	"vuln_id": "V-223337",
	"stig_id": "O365-EX-000028",
	"severity": "CAT II",
	"rule_title": "Trust Bar notification must be enabled for unsigned application add-ins in Excel and blocked.",
	"check_type": "machine",
	"status": status_o365_ex_000028,
	"detail": detail_o365_ex_000028,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> Disable Trust Bar Notification for unsigned application add-ins and block them to \"Enabled\".",
}

# O365-EX-000029 | V-223338 | CAT II | machine
# Check text: the value is restated ('should be REG_DWORD = 1'); one value, REG_DWORD 1.
_m_o365_ex_000029(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\external content", "enableblockunsecurequeryfiles") == 1
}

missing_o365_ex_000029 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\external content"])

invalid_o365_ex_000029 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\external content", "enableblockunsecurequeryfiles", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000029 := false

machine_o365_ex_000029 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000029(h.registry)
	}
}

default pass_o365_ex_000029 := false

pass_o365_ex_000029 if {
	count(missing_o365_ex_000029) == 0
	count(invalid_o365_ex_000029) == 0
	machine_o365_ex_000029
}

status_o365_ex_000029 := "Not_a_Finding" if pass_o365_ex_000029

else := "Open" if count(missing_o365_ex_000029) > 0

else := "Open" if count(invalid_o365_ex_000029) > 0

else := "Open"

detail_o365_ex_000029 := "O365-EX-000029: Not_a_Finding" if pass_o365_ex_000029

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000029", concat(", ", missing_o365_ex_000029)]) if count(missing_o365_ex_000029) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000029", concat("; ", invalid_o365_ex_000029)]) if count(invalid_o365_ex_000029) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000029", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\external content\\enableblockunsecurequeryfiles must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000029(h.registry)])])

finding_o365_ex_000029 := {
	"vuln_id": "V-223338",
	"stig_id": "O365-EX-000029",
	"severity": "CAT II",
	"rule_title": "Untrusted Microsoft Query files must be blocked from opening in Excel.",
	"check_type": "machine",
	"status": status_o365_ex_000029,
	"detail": detail_o365_ex_000029,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> External Content >> Always prevent untrusted Microsoft Query files from opening to \"Enabled\".",
}

# O365-EX-000030 | V-223339 | CAT II | machine
_m_o365_ex_000030(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\protectedview", "enabledatabasefileprotectedview") == 1
}

missing_o365_ex_000030 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\protectedview"])

invalid_o365_ex_000030 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\protectedview", "enabledatabasefileprotectedview", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000030 := false

machine_o365_ex_000030 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000030(h.registry)
	}
}

default pass_o365_ex_000030 := false

pass_o365_ex_000030 if {
	count(missing_o365_ex_000030) == 0
	count(invalid_o365_ex_000030) == 0
	machine_o365_ex_000030
}

status_o365_ex_000030 := "Not_a_Finding" if pass_o365_ex_000030

else := "Open" if count(missing_o365_ex_000030) > 0

else := "Open" if count(invalid_o365_ex_000030) > 0

else := "Open"

detail_o365_ex_000030 := "O365-EX-000030: Not_a_Finding" if pass_o365_ex_000030

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000030", concat(", ", missing_o365_ex_000030)]) if count(missing_o365_ex_000030) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000030", concat("; ", invalid_o365_ex_000030)]) if count(invalid_o365_ex_000030) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000030", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\protectedview\\enabledatabasefileprotectedview must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000030(h.registry)])])

finding_o365_ex_000030 := {
	"vuln_id": "V-223339",
	"stig_id": "O365-EX-000030",
	"severity": "CAT II",
	"rule_title": "Untrusted database files must be opened in Excel in Protected View mode.",
	"check_type": "machine",
	"status": status_o365_ex_000030,
	"detail": detail_o365_ex_000030,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> Protected View >> Always open untrusted database files in Protected View to \"Enabled\".",
}

# O365-EX-000031 | V-223340 | CAT II | machine
# Check text: absent value is not a finding.
_m_o365_ex_000031(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\protectedview", "DisableInternetFilesInPV") == 0
}

_m_o365_ex_000031(reg) if {
	lib.value_absent(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\protectedview", "DisableInternetFilesInPV")
}

missing_o365_ex_000031 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\protectedview"])

invalid_o365_ex_000031 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\protectedview", "DisableInternetFilesInPV", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000031 := false

machine_o365_ex_000031 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000031(h.registry)
	}
}

default pass_o365_ex_000031 := false

pass_o365_ex_000031 if {
	count(missing_o365_ex_000031) == 0
	count(invalid_o365_ex_000031) == 0
	machine_o365_ex_000031
}

status_o365_ex_000031 := "Not_a_Finding" if pass_o365_ex_000031

else := "Open" if count(missing_o365_ex_000031) > 0

else := "Open" if count(invalid_o365_ex_000031) > 0

else := "Open"

detail_o365_ex_000031 := "O365-EX-000031: Not_a_Finding" if pass_o365_ex_000031

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000031", concat(", ", missing_o365_ex_000031)]) if count(missing_o365_ex_000031) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000031", concat("; ", invalid_o365_ex_000031)]) if count(invalid_o365_ex_000031) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000031", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\protectedview\\DisableInternetFilesInPV must be REG_DWORD 0 (an absent value, or the key not existing, is not a finding)", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000031(h.registry)])])

finding_o365_ex_000031 := {
	"vuln_id": "V-223340",
	"stig_id": "O365-EX-000031",
	"severity": "CAT II",
	"rule_title": "Files from Internet zone must be opened in Excel in Protected View mode.",
	"check_type": "machine",
	"status": status_o365_ex_000031,
	"detail": detail_o365_ex_000031,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> Protected View >> Do not open files from the Internet zone in Protected View to \"Disabled\".",
}

# O365-EX-000032 | V-223341 | CAT II | machine
# Check text: absent value is not a finding.
_m_o365_ex_000032(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\protectedview", "DisableUnsafeLocationsInPV") == 0
}

_m_o365_ex_000032(reg) if {
	lib.value_absent(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\protectedview", "DisableUnsafeLocationsInPV")
}

missing_o365_ex_000032 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\protectedview"])

invalid_o365_ex_000032 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\protectedview", "DisableUnsafeLocationsInPV", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000032 := false

machine_o365_ex_000032 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000032(h.registry)
	}
}

default pass_o365_ex_000032 := false

pass_o365_ex_000032 if {
	count(missing_o365_ex_000032) == 0
	count(invalid_o365_ex_000032) == 0
	machine_o365_ex_000032
}

status_o365_ex_000032 := "Not_a_Finding" if pass_o365_ex_000032

else := "Open" if count(missing_o365_ex_000032) > 0

else := "Open" if count(invalid_o365_ex_000032) > 0

else := "Open"

detail_o365_ex_000032 := "O365-EX-000032: Not_a_Finding" if pass_o365_ex_000032

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000032", concat(", ", missing_o365_ex_000032)]) if count(missing_o365_ex_000032) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000032", concat("; ", invalid_o365_ex_000032)]) if count(invalid_o365_ex_000032) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000032", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\protectedview\\DisableUnsafeLocationsInPV must be REG_DWORD 0 (an absent value, or the key not existing, is not a finding)", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000032(h.registry)])])

finding_o365_ex_000032 := {
	"vuln_id": "V-223341",
	"stig_id": "O365-EX-000032",
	"severity": "CAT II",
	"rule_title": "Files from unsafe locations must be opened in Excel in Protected View mode.",
	"check_type": "machine",
	"status": status_o365_ex_000032,
	"detail": detail_o365_ex_000032,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> Protected View >> Do not open files in unsafe locations in Protected View to \"Disabled\".",
}

# O365-EX-000033 | V-223342 | CAT II | machine
# Check text: openinprotectedview absent, or both values 1.
_m_o365_ex_000033(reg) if {
	lib.value_absent(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\filevalidation", "openinprotectedview")
}

_m_o365_ex_000033(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\filevalidation", "openinprotectedview") == 1
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\filevalidation", "DisableEditFromPV") == 1
}

missing_o365_ex_000033 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\filevalidation"])

invalid_o365_ex_000033 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\filevalidation", "openinprotectedview", "dword"], ["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\filevalidation", "DisableEditFromPV", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000033 := false

machine_o365_ex_000033 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000033(h.registry)
	}
}

default pass_o365_ex_000033 := false

pass_o365_ex_000033 if {
	count(missing_o365_ex_000033) == 0
	count(invalid_o365_ex_000033) == 0
	machine_o365_ex_000033
}

status_o365_ex_000033 := "Not_a_Finding" if pass_o365_ex_000033

else := "Open" if count(missing_o365_ex_000033) > 0

else := "Open" if count(invalid_o365_ex_000033) > 0

else := "Open"

detail_o365_ex_000033 := "O365-EX-000033: Not_a_Finding" if pass_o365_ex_000033

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000033", concat(", ", missing_o365_ex_000033)]) if count(missing_o365_ex_000033) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000033", concat("; ", invalid_o365_ex_000033)]) if count(invalid_o365_ex_000033) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000033", "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\filevalidation: openinprotectedview absent, or both openinprotectedview and DisableEditFromPV REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000033(h.registry)])])

finding_o365_ex_000033 := {
	"vuln_id": "V-223342",
	"stig_id": "O365-EX-000033",
	"severity": "CAT II",
	"rule_title": "Files failing file validation must be opened in Excel in Protected view mode and disallow edits.",
	"check_type": "machine",
	"status": status_o365_ex_000033,
	"detail": detail_o365_ex_000033,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> Protected View >> Set document behavior if file validation fails to \"Enabled: Open in Protected View\". Uncheck the \"Allow edit\" check box.",
}

# O365-EX-000034 | V-223343 | CAT II | machine
_m_o365_ex_000034(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\protectedview", "DisableAttachmentsInPV") == 0
}

missing_o365_ex_000034 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\protectedview"])

invalid_o365_ex_000034 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\excel\\security\\protectedview", "DisableAttachmentsInPV", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ex_000034 := false

machine_o365_ex_000034 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ex_000034(h.registry)
	}
}

default pass_o365_ex_000034 := false

pass_o365_ex_000034 if {
	count(missing_o365_ex_000034) == 0
	count(invalid_o365_ex_000034) == 0
	machine_o365_ex_000034
}

status_o365_ex_000034 := "Not_a_Finding" if pass_o365_ex_000034

else := "Open" if count(missing_o365_ex_000034) > 0

else := "Open" if count(invalid_o365_ex_000034) > 0

else := "Open"

detail_o365_ex_000034 := "O365-EX-000034: Not_a_Finding" if pass_o365_ex_000034

else := sprintf("%s: evidence missing — %s not collected", ["O365-EX-000034", concat(", ", missing_o365_ex_000034)]) if count(missing_o365_ex_000034) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-EX-000034", concat("; ", invalid_o365_ex_000034)]) if count(invalid_o365_ex_000034) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-EX-000034", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\protectedview\\DisableAttachmentsInPV must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ex_000034(h.registry)])])

finding_o365_ex_000034 := {
	"vuln_id": "V-223343",
	"stig_id": "O365-EX-000034",
	"severity": "CAT II",
	"rule_title": "File attachments from Outlook must be opened in Excel in Protected mode.",
	"check_type": "machine",
	"status": status_o365_ex_000034,
	"detail": detail_o365_ex_000034,
	"fix_text": "Set policy value for User Configuration >> Administrative Templates >> Microsoft Excel 2016 >> Excel Options >> Security >> Trust Center >> Protected View >> Turn off Protected View for attachments opened from Outlook to \"Disabled\".",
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
	"user_hives[].registry[]": {"O365-EX-000001", "O365-EX-000002", "O365-EX-000003", "O365-EX-000004", "O365-EX-000005", "O365-EX-000006", "O365-EX-000007", "O365-EX-000008", "O365-EX-000009", "O365-EX-000010", "O365-EX-000011", "O365-EX-000012", "O365-EX-000013", "O365-EX-000014", "O365-EX-000015", "O365-EX-000016", "O365-EX-000017", "O365-EX-000018", "O365-EX-000019", "O365-EX-000020", "O365-EX-000021", "O365-EX-000022", "O365-EX-000023", "O365-EX-000024", "O365-EX-000025", "O365-EX-000026", "O365-EX-000027", "O365-EX-000028", "O365-EX-000029", "O365-EX-000030", "O365-EX-000031", "O365-EX-000032", "O365-EX-000033", "O365-EX-000034"},
	"user_hives[].registry[].exists": {"O365-EX-000001", "O365-EX-000002", "O365-EX-000003", "O365-EX-000004", "O365-EX-000005", "O365-EX-000006", "O365-EX-000007", "O365-EX-000008", "O365-EX-000009", "O365-EX-000010", "O365-EX-000011", "O365-EX-000012", "O365-EX-000013", "O365-EX-000014", "O365-EX-000015", "O365-EX-000016", "O365-EX-000017", "O365-EX-000018", "O365-EX-000019", "O365-EX-000020", "O365-EX-000021", "O365-EX-000022", "O365-EX-000023", "O365-EX-000024", "O365-EX-000025", "O365-EX-000026", "O365-EX-000027", "O365-EX-000028", "O365-EX-000029", "O365-EX-000030", "O365-EX-000031", "O365-EX-000032", "O365-EX-000033", "O365-EX-000034"},
	"user_hives[].registry[].values": {"O365-EX-000001", "O365-EX-000002", "O365-EX-000003", "O365-EX-000004", "O365-EX-000005", "O365-EX-000006", "O365-EX-000007", "O365-EX-000008", "O365-EX-000009", "O365-EX-000010", "O365-EX-000011", "O365-EX-000012", "O365-EX-000013", "O365-EX-000014", "O365-EX-000015", "O365-EX-000016", "O365-EX-000017", "O365-EX-000018", "O365-EX-000019", "O365-EX-000020", "O365-EX-000021", "O365-EX-000022", "O365-EX-000023", "O365-EX-000024", "O365-EX-000025", "O365-EX-000026", "O365-EX-000027", "O365-EX-000028", "O365-EX-000029", "O365-EX-000030", "O365-EX-000031", "O365-EX-000032", "O365-EX-000033", "O365-EX-000034"},
	"user_hives[].registry[].values[]": {"O365-EX-000001", "O365-EX-000002", "O365-EX-000003", "O365-EX-000004", "O365-EX-000005", "O365-EX-000006", "O365-EX-000007", "O365-EX-000008", "O365-EX-000009", "O365-EX-000010", "O365-EX-000011", "O365-EX-000012", "O365-EX-000013", "O365-EX-000014", "O365-EX-000015", "O365-EX-000016", "O365-EX-000017", "O365-EX-000018", "O365-EX-000019", "O365-EX-000020", "O365-EX-000021", "O365-EX-000022", "O365-EX-000023", "O365-EX-000024", "O365-EX-000025", "O365-EX-000026", "O365-EX-000027", "O365-EX-000028", "O365-EX-000029", "O365-EX-000030", "O365-EX-000031", "O365-EX-000032", "O365-EX-000033", "O365-EX-000034"},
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
		finding_o365_ex_000001,
		finding_o365_ex_000002,
		finding_o365_ex_000003,
		finding_o365_ex_000004,
		finding_o365_ex_000005,
		finding_o365_ex_000006,
		finding_o365_ex_000007,
		finding_o365_ex_000008,
		finding_o365_ex_000009,
		finding_o365_ex_000010,
		finding_o365_ex_000011,
		finding_o365_ex_000012,
		finding_o365_ex_000013,
		finding_o365_ex_000014,
		finding_o365_ex_000015,
		finding_o365_ex_000016,
		finding_o365_ex_000017,
		finding_o365_ex_000018,
		finding_o365_ex_000019,
		finding_o365_ex_000020,
		finding_o365_ex_000021,
		finding_o365_ex_000022,
		finding_o365_ex_000023,
		finding_o365_ex_000024,
		finding_o365_ex_000025,
		finding_o365_ex_000026,
		finding_o365_ex_000027,
		finding_o365_ex_000028,
		finding_o365_ex_000029,
		finding_o365_ex_000030,
		finding_o365_ex_000031,
		finding_o365_ex_000032,
		finding_o365_ex_000033,
		finding_o365_ex_000034,
	]
]
