# METADATA
# title: "DISA STIG — Microsoft Office 365 ProPlus Security Technical Implementation Guide — rules_co"
# custom:
#   class: security
#   framework: stig_office_365_proplus
#   source: disa
#   domains: [windows, m365]
#   coverage:
#     checks: 27
#     cited: 27
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.office_365_proplus.rules_co

# DISA STIG — Microsoft Office 365 ProPlus Security Technical Implementation Guide
# V3R5 | Release: 5 Benchmark Date: 01 Apr 2026
# 27 rules, each written against its own check text (tools/stig_generators/gen_browsers_office.py;
# regenerate, don't hand-edit). Input contract: the generator's docstring; the keys these rules read:
#   HKCU\software\policies\microsoft\office\16.0\common\portal
#   HKCU\software\policies\microsoft\office\16.0\common\security
#   HKCU\software\policies\microsoft\office\16.0\common\security\trusted locations
#   HKCU\software\policies\microsoft\office\16.0\common\trustcenter
#   HKCU\software\policies\microsoft\office\common\clienttelemetry
#   HKCU\software\policies\microsoft\office\common\security
#   HKCU\software\policies\microsoft\office\common\smart tag
#   HKCU\software\policies\microsoft\vba\security
#   HKLM\software\microsoft\internet explorer\main\featurecontrol\feature_addon_management
#   HKLM\software\microsoft\internet explorer\main\featurecontrol\feature_http_username_password_disable
#   HKLM\software\microsoft\internet explorer\main\featurecontrol\feature_localmachine_lockdown
#   HKLM\software\microsoft\internet explorer\main\featurecontrol\feature_mime_handling
#   HKLM\software\microsoft\internet explorer\main\featurecontrol\feature_mime_sniffing
#   HKLM\software\microsoft\internet explorer\main\featurecontrol\feature_object_caching
#   HKLM\software\microsoft\internet explorer\main\featurecontrol\feature_restrict_activexinstall
#   HKLM\software\microsoft\internet explorer\main\featurecontrol\feature_restrict_filedownload
#   HKLM\software\microsoft\internet explorer\main\featurecontrol\feature_securityband
#   HKLM\software\microsoft\internet explorer\main\featurecontrol\feature_unc_savedfilecheck
#   HKLM\software\microsoft\internet explorer\main\featurecontrol\feature_validate_navigate_url
#   HKLM\software\microsoft\internet explorer\main\featurecontrol\feature_window_restrictions
#   HKLM\software\microsoft\internet explorer\main\featurecontrol\feature_zone_elevation
#   HKLM\software\microsoft\office\common\com compatibility
# FAIL-CLOSED: a rule whose evidence was not collected is Open with "evidence missing"; evidence of the
# wrong type or reported twice is Open with "evidence invalid"; an attestation is Not_Reviewed until
# input.attest.<key> is the boolean true.

import rego.v1

import data.stig.office_365_proplus.lib

# O365-CO-000001 | V-223284 | CAT II | machine
_m_o365_co_000001(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security", "macroruntimescanscope") == 2
}

missing_o365_co_000001 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security"])

invalid_o365_co_000001 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security", "macroruntimescanscope", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_co_000001 := false

machine_o365_co_000001 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_co_000001(h.registry)
	}
}

default pass_o365_co_000001 := false

pass_o365_co_000001 if {
	count(missing_o365_co_000001) == 0
	count(invalid_o365_co_000001) == 0
	machine_o365_co_000001
}

status_o365_co_000001 := "Not_a_Finding" if pass_o365_co_000001

else := "Open" if count(missing_o365_co_000001) > 0

else := "Open" if count(invalid_o365_co_000001) > 0

else := "Open"

detail_o365_co_000001 := "O365-CO-000001: Not_a_Finding" if pass_o365_co_000001

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000001", concat(", ", missing_o365_co_000001)]) if count(missing_o365_co_000001) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000001", concat("; ", invalid_o365_co_000001)]) if count(invalid_o365_co_000001) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-CO-000001", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\common\\security\\macroruntimescanscope must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_co_000001(h.registry)])])

finding_o365_co_000001 := {
	"vuln_id": "V-223284",
	"stig_id": "O365-CO-000001",
	"severity": "CAT II",
	"rule_title": "The Macro Runtime Scan Scope must be enabled for all documents.",
	"check_type": "machine",
	"status": status_o365_co_000001,
	"detail": detail_o365_co_000001,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Office 2016>> Security Settings \"Macro Runtime Scan Scope\" to \"Enable for all documents\".",
}

# O365-CO-000002 | V-223285 | CAT I | machine
_m_o365_co_000002(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security", "DRMEncryptProperty") == 1
}

missing_o365_co_000002 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security"])

invalid_o365_co_000002 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security", "DRMEncryptProperty", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_co_000002 := false

machine_o365_co_000002 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_co_000002(h.registry)
	}
}

default pass_o365_co_000002 := false

pass_o365_co_000002 if {
	count(missing_o365_co_000002) == 0
	count(invalid_o365_co_000002) == 0
	machine_o365_co_000002
}

status_o365_co_000002 := "Not_a_Finding" if pass_o365_co_000002

else := "Open" if count(missing_o365_co_000002) > 0

else := "Open" if count(invalid_o365_co_000002) > 0

else := "Open"

detail_o365_co_000002 := "O365-CO-000002: Not_a_Finding" if pass_o365_co_000002

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000002", concat(", ", missing_o365_co_000002)]) if count(missing_o365_co_000002) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000002", concat("; ", invalid_o365_co_000002)]) if count(invalid_o365_co_000002) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-CO-000002", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\common\\security\\DRMEncryptProperty must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_co_000002(h.registry)])])

finding_o365_co_000002 := {
	"vuln_id": "V-223285",
	"stig_id": "O365-CO-000002",
	"severity": "CAT I",
	"rule_title": "Document metadata for rights managed Office Open XML files must be protected.",
	"check_type": "machine",
	"status": status_o365_co_000002,
	"detail": detail_o365_co_000002,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Office 2016 >> Security Settings \"Protect document metadata for rights managed Office Open XML Files\" to \"Enabled\".",
}

# O365-CO-000003 | V-223286 | CAT II | machine
_m_o365_co_000003(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\portal", "linkpublishingdisabled") == 1
}

missing_o365_co_000003 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\portal"])

invalid_o365_co_000003 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\portal", "linkpublishingdisabled", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_co_000003 := false

machine_o365_co_000003 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_co_000003(h.registry)
	}
}

default pass_o365_co_000003 := false

pass_o365_co_000003 if {
	count(missing_o365_co_000003) == 0
	count(invalid_o365_co_000003) == 0
	machine_o365_co_000003
}

status_o365_co_000003 := "Not_a_Finding" if pass_o365_co_000003

else := "Open" if count(missing_o365_co_000003) > 0

else := "Open" if count(invalid_o365_co_000003) > 0

else := "Open"

detail_o365_co_000003 := "O365-CO-000003: Not_a_Finding" if pass_o365_co_000003

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000003", concat(", ", missing_o365_co_000003)]) if count(missing_o365_co_000003) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000003", concat("; ", invalid_o365_co_000003)]) if count(invalid_o365_co_000003) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-CO-000003", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\common\\portal\\linkpublishingdisabled must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_co_000003(h.registry)])])

finding_o365_co_000003 := {
	"vuln_id": "V-223286",
	"stig_id": "O365-CO-000003",
	"severity": "CAT II",
	"rule_title": "The Office client must be prevented from polling the SharePoint Server for published links.",
	"check_type": "machine",
	"status": status_o365_co_000003,
	"detail": detail_o365_co_000003,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Office 2016 >> Server Settings >> Disable the Office client from polling the SharePoint Server for published links to \"Enabled\".",
}

# O365-CO-000004 | V-223287 | CAT II | machine
# Check text: 'for all installed Office programs': per application subkey.
_m_o365_co_000004(reg) if {
	every k in lib.toolbar_keys {
		lib.dword(reg, k, "noextensibilitycustomizationfromdocument") == 1
	}
}

_x_missing_o365_co_000004 contains "office.installed_programs" if lib.absent_path(["office", "installed_programs"])

_x_invalid_o365_co_000004 contains "office.installed_programs is not a non-empty list of {application, executable} with non-empty strings and an .exe executable" if {
	not lib.absent_path(["office", "installed_programs"])
	not lib.programs_valid
}

missing_o365_co_000004 := array.concat(lib.missing_hkcu(lib.toolbar_keys), sort([p | some p in _x_missing_o365_co_000004]))

invalid_o365_co_000004 := array.concat([sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some k in lib.toolbar_keys; some m in lib.read_problems(h.registry, k, "noextensibilitycustomizationfromdocument", "dword")], sort([p | some p in _x_invalid_o365_co_000004]))

default machine_o365_co_000004 := false

machine_o365_co_000004 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_co_000004(h.registry)
	}
}

default pass_o365_co_000004 := false

pass_o365_co_000004 if {
	count(missing_o365_co_000004) == 0
	count(invalid_o365_co_000004) == 0
	machine_o365_co_000004
}

status_o365_co_000004 := "Not_a_Finding" if pass_o365_co_000004

else := "Open" if count(missing_o365_co_000004) > 0

else := "Open" if count(invalid_o365_co_000004) > 0

else := "Open"

detail_o365_co_000004 := "O365-CO-000004: Not_a_Finding" if pass_o365_co_000004

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000004", concat(", ", missing_o365_co_000004)]) if count(missing_o365_co_000004) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000004", concat("; ", invalid_o365_co_000004)]) if count(invalid_o365_co_000004) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-CO-000004", "noextensibilitycustomizationfromdocument must be REG_DWORD 1 under HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\toolbars\\<application> for every installed program of: access, excel, infopath, outlook, powerpoint, project, publisher, visio, word", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_co_000004(h.registry)])])

finding_o365_co_000004 := {
	"vuln_id": "V-223287",
	"stig_id": "O365-CO-000004",
	"severity": "CAT II",
	"rule_title": "Custom user interface (UI) code must be blocked from loading in all Office applications.",
	"check_type": "machine",
	"status": status_o365_co_000004,
	"detail": detail_o365_co_000004,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Office 2016 >> Global Options >> Customize >> Disable UI extending from documents and templates to Enabled: Disallow in Word; Excel; PowerPoint; Access; Outlook; Publisher; Project; Visio; InfoPath.",
}

# O365-CO-000005 | V-223288 | CAT II | machine
_m_o365_co_000005(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\common\\security", "UFIControls") == 6
}

missing_o365_co_000005 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\common\\security"])

invalid_o365_co_000005 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\common\\security", "UFIControls", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_co_000005 := false

machine_o365_co_000005 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_co_000005(h.registry)
	}
}

default pass_o365_co_000005 := false

pass_o365_co_000005 if {
	count(missing_o365_co_000005) == 0
	count(invalid_o365_co_000005) == 0
	machine_o365_co_000005
}

status_o365_co_000005 := "Not_a_Finding" if pass_o365_co_000005

else := "Open" if count(missing_o365_co_000005) > 0

else := "Open" if count(invalid_o365_co_000005) > 0

else := "Open"

detail_o365_co_000005 := "O365-CO-000005: Not_a_Finding" if pass_o365_co_000005

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000005", concat(", ", missing_o365_co_000005)]) if count(missing_o365_co_000005) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000005", concat("; ", invalid_o365_co_000005)]) if count(invalid_o365_co_000005) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-CO-000005", "HKCU\\Software\\Policies\\Microsoft\\Office\\Common\\Security\\UFIControls must be REG_DWORD 6", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_co_000005(h.registry)])])

finding_o365_co_000005 := {
	"vuln_id": "V-223288",
	"stig_id": "O365-CO-000005",
	"severity": "CAT II",
	"rule_title": "ActiveX Controls must be initialized in Safe Mode.",
	"check_type": "machine",
	"status": status_o365_co_000005,
	"detail": detail_o365_co_000005,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Office 2016 >> Security Settings \"ActiveX Control Initialization\" to \"Enabled + 6\".",
}

# O365-CO-000006 | V-223289 | CAT II | machine
_m_o365_co_000006(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\common\\security", "AutomationSecurity") == 2
}

missing_o365_co_000006 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\common\\security"])

invalid_o365_co_000006 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\common\\security", "AutomationSecurity", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_co_000006 := false

machine_o365_co_000006 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_co_000006(h.registry)
	}
}

default pass_o365_co_000006 := false

pass_o365_co_000006 if {
	count(missing_o365_co_000006) == 0
	count(invalid_o365_co_000006) == 0
	machine_o365_co_000006
}

status_o365_co_000006 := "Not_a_Finding" if pass_o365_co_000006

else := "Open" if count(missing_o365_co_000006) > 0

else := "Open" if count(invalid_o365_co_000006) > 0

else := "Open"

detail_o365_co_000006 := "O365-CO-000006: Not_a_Finding" if pass_o365_co_000006

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000006", concat(", ", missing_o365_co_000006)]) if count(missing_o365_co_000006) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000006", concat("; ", invalid_o365_co_000006)]) if count(invalid_o365_co_000006) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-CO-000006", "HKCU\\Software\\Policies\\Microsoft\\Office\\Common\\Security\\AutomationSecurity must be REG_DWORD 2", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_co_000006(h.registry)])])

finding_o365_co_000006 := {
	"vuln_id": "V-223289",
	"stig_id": "O365-CO-000006",
	"severity": "CAT II",
	"rule_title": "Macros in all Office applications that are opened programmatically by another application must be opened based upon macro security level.",
	"check_type": "machine",
	"status": status_o365_co_000006,
	"detail": detail_o365_co_000006,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Office 2016 >> Security Settings \"Automation Security\" to \"Enabled (Use application macro security level)\".",
}

# O365-CO-000007 | V-223290 | CAT II | machine
_m_o365_co_000007(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\trustcenter", "trustbar") == 0
}

missing_o365_co_000007 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\trustcenter"])

invalid_o365_co_000007 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\trustcenter", "trustbar", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_co_000007 := false

machine_o365_co_000007 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_co_000007(h.registry)
	}
}

default pass_o365_co_000007 := false

pass_o365_co_000007 if {
	count(missing_o365_co_000007) == 0
	count(invalid_o365_co_000007) == 0
	machine_o365_co_000007
}

status_o365_co_000007 := "Not_a_Finding" if pass_o365_co_000007

else := "Open" if count(missing_o365_co_000007) > 0

else := "Open" if count(invalid_o365_co_000007) > 0

else := "Open"

detail_o365_co_000007 := "O365-CO-000007: Not_a_Finding" if pass_o365_co_000007

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000007", concat(", ", missing_o365_co_000007)]) if count(missing_o365_co_000007) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000007", concat("; ", invalid_o365_co_000007)]) if count(invalid_o365_co_000007) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-CO-000007", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\common\\trustcenter\\trustbar must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_co_000007(h.registry)])])

finding_o365_co_000007 := {
	"vuln_id": "V-223290",
	"stig_id": "O365-CO-000007",
	"severity": "CAT II",
	"rule_title": "Trust Bar notifications must be configured to display information in the Message Bar about the content that has been automatically blocked.",
	"check_type": "machine",
	"status": status_o365_co_000007,
	"detail": detail_o365_co_000007,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Office 2016 >> Security Settings \"Disable all Trust Bar notifications for security issues\" to \"Disabled\".",
}

# O365-CO-000008 | V-223291 | CAT II | machine
# Check text: REG_SZ.
_m_o365_co_000008(reg) if {
	lib.sz(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security", "defaultencryption12") == "Microsoft Enhanced RSA and AES Cryptographic Provider,AES 256,256"
}

missing_o365_co_000008 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security"])

invalid_o365_co_000008 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security", "defaultencryption12", "sz"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_co_000008 := false

machine_o365_co_000008 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_co_000008(h.registry)
	}
}

default pass_o365_co_000008 := false

pass_o365_co_000008 if {
	count(missing_o365_co_000008) == 0
	count(invalid_o365_co_000008) == 0
	machine_o365_co_000008
}

status_o365_co_000008 := "Not_a_Finding" if pass_o365_co_000008

else := "Open" if count(missing_o365_co_000008) > 0

else := "Open" if count(invalid_o365_co_000008) > 0

else := "Open"

detail_o365_co_000008 := "O365-CO-000008: Not_a_Finding" if pass_o365_co_000008

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000008", concat(", ", missing_o365_co_000008)]) if count(missing_o365_co_000008) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000008", concat("; ", invalid_o365_co_000008)]) if count(invalid_o365_co_000008) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-CO-000008", "HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security\\defaultencryption12 must be REG_SZ \"Microsoft Enhanced RSA and AES Cryptographic Provider,AES 256,256\"", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_co_000008(h.registry)])])

finding_o365_co_000008 := {
	"vuln_id": "V-223291",
	"stig_id": "O365-CO-000008",
	"severity": "CAT II",
	"rule_title": "Office applications must be configured to specify encryption type in password-protected Office 97-2003 files.",
	"check_type": "machine",
	"status": status_o365_co_000008,
	"detail": detail_o365_co_000008,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Office 2016 >> Security Settings >> Encryption type for password protected Office 97-2003 files to Microsoft Enhanced RSA and AES Cryptographic Provider,AES 256,256.",
}

# O365-CO-000009 | V-223292 | CAT II | machine
# Check text: REG_SZ.
_m_o365_co_000009(reg) if {
	lib.sz(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security", "OpenXMLEncryption") == "Microsoft Enhanced RSA and AES Cryptographic Provider,AES 256,256"
}

missing_o365_co_000009 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security"])

invalid_o365_co_000009 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security", "OpenXMLEncryption", "sz"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_co_000009 := false

machine_o365_co_000009 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_co_000009(h.registry)
	}
}

default pass_o365_co_000009 := false

pass_o365_co_000009 if {
	count(missing_o365_co_000009) == 0
	count(invalid_o365_co_000009) == 0
	machine_o365_co_000009
}

status_o365_co_000009 := "Not_a_Finding" if pass_o365_co_000009

else := "Open" if count(missing_o365_co_000009) > 0

else := "Open" if count(invalid_o365_co_000009) > 0

else := "Open"

detail_o365_co_000009 := "O365-CO-000009: Not_a_Finding" if pass_o365_co_000009

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000009", concat(", ", missing_o365_co_000009)]) if count(missing_o365_co_000009) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000009", concat("; ", invalid_o365_co_000009)]) if count(invalid_o365_co_000009) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-CO-000009", "HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security\\OpenXMLEncryption must be REG_SZ \"Microsoft Enhanced RSA and AES Cryptographic Provider,AES 256,256\"", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_co_000009(h.registry)])])

finding_o365_co_000009 := {
	"vuln_id": "V-223292",
	"stig_id": "O365-CO-000009",
	"severity": "CAT II",
	"rule_title": "Office applications must be configured to specify encryption type in password-protected Office Open XML files.",
	"check_type": "machine",
	"status": status_o365_co_000009,
	"detail": detail_o365_co_000009,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Office 2016 >> Security Settings >> Encryption type for password protected Office Open XML files to Microsoft Enhanced RSA and AES Cryptographic Provider,AES 256,256.",
}

# O365-CO-000010 | V-223293 | CAT II | machine
_m_o365_co_000010(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security\\trusted locations", "allow user locations") == 0
}

missing_o365_co_000010 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security\\trusted locations"])

invalid_o365_co_000010 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\common\\security\\trusted locations", "allow user locations", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_co_000010 := false

machine_o365_co_000010 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_co_000010(h.registry)
	}
}

default pass_o365_co_000010 := false

pass_o365_co_000010 if {
	count(missing_o365_co_000010) == 0
	count(invalid_o365_co_000010) == 0
	machine_o365_co_000010
}

status_o365_co_000010 := "Not_a_Finding" if pass_o365_co_000010

else := "Open" if count(missing_o365_co_000010) > 0

else := "Open" if count(invalid_o365_co_000010) > 0

else := "Open"

detail_o365_co_000010 := "O365-CO-000010: Not_a_Finding" if pass_o365_co_000010

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000010", concat(", ", missing_o365_co_000010)]) if count(missing_o365_co_000010) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000010", concat("; ", invalid_o365_co_000010)]) if count(invalid_o365_co_000010) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-CO-000010", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\common\\security\\trusted locations\\allow user locations must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_co_000010(h.registry)])])

finding_o365_co_000010 := {
	"vuln_id": "V-223293",
	"stig_id": "O365-CO-000010",
	"severity": "CAT II",
	"rule_title": "Users must be prevented from creating new trusted locations in the Trust Center.",
	"check_type": "machine",
	"status": status_o365_co_000010,
	"detail": detail_o365_co_000010,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Office 2016 >> Security Settings >> Trust Center >> Allow mix of policy and user locations to \"Disabled\".",
}

# O365-CO-000012 | V-223294 | CAT II | machine
_m_o365_co_000012(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\common\\smart tag", "neverloadmanifests") == 1
}

missing_o365_co_000012 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\common\\smart tag"])

invalid_o365_co_000012 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\common\\smart tag", "neverloadmanifests", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_co_000012 := false

machine_o365_co_000012 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_co_000012(h.registry)
	}
}

default pass_o365_co_000012 := false

pass_o365_co_000012 if {
	count(missing_o365_co_000012) == 0
	count(invalid_o365_co_000012) == 0
	machine_o365_co_000012
}

status_o365_co_000012 := "Not_a_Finding" if pass_o365_co_000012

else := "Open" if count(missing_o365_co_000012) > 0

else := "Open" if count(invalid_o365_co_000012) > 0

else := "Open"

detail_o365_co_000012 := "O365-CO-000012: Not_a_Finding" if pass_o365_co_000012

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000012", concat(", ", missing_o365_co_000012)]) if count(missing_o365_co_000012) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000012", concat("; ", invalid_o365_co_000012)]) if count(invalid_o365_co_000012) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-CO-000012", "HKCU\\Software\\Policies\\Microsoft\\Office\\Common\\smart tag\\neverloadmanifests must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_co_000012(h.registry)])])

finding_o365_co_000012 := {
	"vuln_id": "V-223294",
	"stig_id": "O365-CO-000012",
	"severity": "CAT II",
	"rule_title": "Office applications must not load XML expansion packs with Smart Documents.",
	"check_type": "machine",
	"status": status_o365_co_000012,
	"detail": detail_o365_co_000012,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Office 2016 >> Smart Documents (Word, Excel) >> Disable Smart Document's use of manifests to \"Enabled\".",
}

# O365-CO-000013 | V-223295 | CAT II | machine
# Check text: absent value is not a finding.
_m_o365_co_000013(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\vba\\security", "LoadControlsInForms") == 1
}

_m_o365_co_000013(reg) if {
	lib.value_absent(reg, "HKCU\\software\\policies\\microsoft\\vba\\security", "LoadControlsInForms")
}

missing_o365_co_000013 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\vba\\security"])

invalid_o365_co_000013 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\vba\\security", "LoadControlsInForms", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_co_000013 := false

machine_o365_co_000013 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_co_000013(h.registry)
	}
}

default pass_o365_co_000013 := false

pass_o365_co_000013 if {
	count(missing_o365_co_000013) == 0
	count(invalid_o365_co_000013) == 0
	machine_o365_co_000013
}

status_o365_co_000013 := "Not_a_Finding" if pass_o365_co_000013

else := "Open" if count(missing_o365_co_000013) > 0

else := "Open" if count(invalid_o365_co_000013) > 0

else := "Open"

detail_o365_co_000013 := "O365-CO-000013: Not_a_Finding" if pass_o365_co_000013

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000013", concat(", ", missing_o365_co_000013)]) if count(missing_o365_co_000013) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000013", concat("; ", invalid_o365_co_000013)]) if count(invalid_o365_co_000013) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-CO-000013", "HKCU\\Software\\Policies\\Microsoft\\VBA\\Security\\LoadControlsInForms must be REG_DWORD 1 (an absent value, or the key not existing, is not a finding)", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_co_000013(h.registry)])])

finding_o365_co_000013 := {
	"vuln_id": "V-223295",
	"stig_id": "O365-CO-000013",
	"severity": "CAT II",
	"rule_title": "The load of controls in Forms3 must be blocked.",
	"check_type": "machine",
	"status": status_o365_co_000013,
	"detail": detail_o365_co_000013,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Office 2016 >> Security Settings \"Load Controls in Forms3\" to \"Enabled:1\" or set it to \"Disabled.\"",
}

# O365-CO-000014 | V-223296 | CAT II | machine
# Check text: each installed Office program.
_m_o365_co_000014(reg) if {
	every p in input.office.installed_programs {
		lib.dword(reg, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_addon_management", p.executable) == 1
	}
}

_x_missing_o365_co_000014 contains "office.installed_programs" if lib.absent_path(["office", "installed_programs"])

_x_invalid_o365_co_000014 contains "office.installed_programs is not a non-empty list of {application, executable} with non-empty strings and an .exe executable" if {
	not lib.absent_path(["office", "installed_programs"])
	not lib.programs_valid
}

missing_o365_co_000014 := array.concat(lib.missing_hklm(["HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_addon_management"]), sort([p | some p in _x_missing_o365_co_000014]))

invalid_o365_co_000014 := array.concat([m | some p in input.office.installed_programs; some m in lib.read_problems(input.registry, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_addon_management", p.executable, "dword")], sort([p | some p in _x_invalid_o365_co_000014]))

default machine_o365_co_000014 := false

machine_o365_co_000014 if _m_o365_co_000014(input.registry)

default pass_o365_co_000014 := false

pass_o365_co_000014 if {
	count(missing_o365_co_000014) == 0
	count(invalid_o365_co_000014) == 0
	machine_o365_co_000014
}

status_o365_co_000014 := "Not_a_Finding" if pass_o365_co_000014

else := "Open" if count(missing_o365_co_000014) > 0

else := "Open" if count(invalid_o365_co_000014) > 0

else := "Open"

detail_o365_co_000014 := "O365-CO-000014: Not_a_Finding" if pass_o365_co_000014

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000014", concat(", ", missing_o365_co_000014)]) if count(missing_o365_co_000014) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000014", concat("; ", invalid_o365_co_000014)]) if count(invalid_o365_co_000014) > 0

else := sprintf("%s: check failed — %s", ["O365-CO-000014", "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_addon_management: the value named for every installed Office program's executable must be REG_DWORD 1"])

finding_o365_co_000014 := {
	"vuln_id": "V-223296",
	"stig_id": "O365-CO-000014",
	"severity": "CAT II",
	"rule_title": "Add-on Management must be enabled for all Office 365 ProPlus programs.",
	"check_type": "machine",
	"status": status_o365_co_000014,
	"detail": detail_o365_co_000014,
	"fix_text": "Set the policy value for Computer Configuration >> Administrative Templates >> Microsoft Office 2016 (Machine) >> Security Settings >> IE Security \"Add-on Management\" to \"Enabled\" and select the check boxes for all installed Office programs.",
}

# O365-CO-000015 | V-223297 | CAT II | machine
# Check text: each installed Office program.
_m_o365_co_000015(reg) if {
	every p in input.office.installed_programs {
		lib.dword(reg, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_mime_handling", p.executable) == 1
	}
}

_x_missing_o365_co_000015 contains "office.installed_programs" if lib.absent_path(["office", "installed_programs"])

_x_invalid_o365_co_000015 contains "office.installed_programs is not a non-empty list of {application, executable} with non-empty strings and an .exe executable" if {
	not lib.absent_path(["office", "installed_programs"])
	not lib.programs_valid
}

missing_o365_co_000015 := array.concat(lib.missing_hklm(["HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_mime_handling"]), sort([p | some p in _x_missing_o365_co_000015]))

invalid_o365_co_000015 := array.concat([m | some p in input.office.installed_programs; some m in lib.read_problems(input.registry, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_mime_handling", p.executable, "dword")], sort([p | some p in _x_invalid_o365_co_000015]))

default machine_o365_co_000015 := false

machine_o365_co_000015 if _m_o365_co_000015(input.registry)

default pass_o365_co_000015 := false

pass_o365_co_000015 if {
	count(missing_o365_co_000015) == 0
	count(invalid_o365_co_000015) == 0
	machine_o365_co_000015
}

status_o365_co_000015 := "Not_a_Finding" if pass_o365_co_000015

else := "Open" if count(missing_o365_co_000015) > 0

else := "Open" if count(invalid_o365_co_000015) > 0

else := "Open"

detail_o365_co_000015 := "O365-CO-000015: Not_a_Finding" if pass_o365_co_000015

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000015", concat(", ", missing_o365_co_000015)]) if count(missing_o365_co_000015) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000015", concat("; ", invalid_o365_co_000015)]) if count(invalid_o365_co_000015) > 0

else := sprintf("%s: check failed — %s", ["O365-CO-000015", "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_mime_handling: the value named for every installed Office program's executable must be REG_DWORD 1"])

finding_o365_co_000015 := {
	"vuln_id": "V-223297",
	"stig_id": "O365-CO-000015",
	"severity": "CAT II",
	"rule_title": "Consistent MIME handling must be enabled for all Office 365 ProPlus programs.",
	"check_type": "machine",
	"status": status_o365_co_000015,
	"detail": detail_o365_co_000015,
	"fix_text": "Set the policy value for Computer Configuration >> Administrative Templates >> Microsoft Office 2016 (Machine) >> Security Settings >> IE Security \"Consistent Mime Handling\" to \"Enabled\" and select the check boxes for all installed Office programs.",
}

# O365-CO-000016 | V-223298 | CAT II | machine
# Check text: each installed Office program.
_m_o365_co_000016(reg) if {
	every p in input.office.installed_programs {
		lib.dword(reg, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_http_username_password_disable", p.executable) == 1
	}
}

_x_missing_o365_co_000016 contains "office.installed_programs" if lib.absent_path(["office", "installed_programs"])

_x_invalid_o365_co_000016 contains "office.installed_programs is not a non-empty list of {application, executable} with non-empty strings and an .exe executable" if {
	not lib.absent_path(["office", "installed_programs"])
	not lib.programs_valid
}

missing_o365_co_000016 := array.concat(lib.missing_hklm(["HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_http_username_password_disable"]), sort([p | some p in _x_missing_o365_co_000016]))

invalid_o365_co_000016 := array.concat([m | some p in input.office.installed_programs; some m in lib.read_problems(input.registry, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_http_username_password_disable", p.executable, "dword")], sort([p | some p in _x_invalid_o365_co_000016]))

default machine_o365_co_000016 := false

machine_o365_co_000016 if _m_o365_co_000016(input.registry)

default pass_o365_co_000016 := false

pass_o365_co_000016 if {
	count(missing_o365_co_000016) == 0
	count(invalid_o365_co_000016) == 0
	machine_o365_co_000016
}

status_o365_co_000016 := "Not_a_Finding" if pass_o365_co_000016

else := "Open" if count(missing_o365_co_000016) > 0

else := "Open" if count(invalid_o365_co_000016) > 0

else := "Open"

detail_o365_co_000016 := "O365-CO-000016: Not_a_Finding" if pass_o365_co_000016

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000016", concat(", ", missing_o365_co_000016)]) if count(missing_o365_co_000016) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000016", concat("; ", invalid_o365_co_000016)]) if count(invalid_o365_co_000016) > 0

else := sprintf("%s: check failed — %s", ["O365-CO-000016", "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_http_username_password_disable: the value named for every installed Office program's executable must be REG_DWORD 1"])

finding_o365_co_000016 := {
	"vuln_id": "V-223298",
	"stig_id": "O365-CO-000016",
	"severity": "CAT II",
	"rule_title": "User name and password must be disabled in all Office programs.",
	"check_type": "machine",
	"status": status_o365_co_000016,
	"detail": detail_o365_co_000016,
	"fix_text": "Set the policy value for Computer Configuration >> Administrative Templates >> Microsoft Office 2016 (Machine) >> Security Settings >> IE Security \"Disable user name and password\" to \"Enabled\" and select the check boxes for all installed Office programs.",
}

# O365-CO-000017 | V-223299 | CAT II | machine
# Check text: each installed Office program.
_m_o365_co_000017(reg) if {
	every p in input.office.installed_programs {
		lib.dword(reg, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_securityband", p.executable) == 1
	}
}

_x_missing_o365_co_000017 contains "office.installed_programs" if lib.absent_path(["office", "installed_programs"])

_x_invalid_o365_co_000017 contains "office.installed_programs is not a non-empty list of {application, executable} with non-empty strings and an .exe executable" if {
	not lib.absent_path(["office", "installed_programs"])
	not lib.programs_valid
}

missing_o365_co_000017 := array.concat(lib.missing_hklm(["HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_securityband"]), sort([p | some p in _x_missing_o365_co_000017]))

invalid_o365_co_000017 := array.concat([m | some p in input.office.installed_programs; some m in lib.read_problems(input.registry, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_securityband", p.executable, "dword")], sort([p | some p in _x_invalid_o365_co_000017]))

default machine_o365_co_000017 := false

machine_o365_co_000017 if _m_o365_co_000017(input.registry)

default pass_o365_co_000017 := false

pass_o365_co_000017 if {
	count(missing_o365_co_000017) == 0
	count(invalid_o365_co_000017) == 0
	machine_o365_co_000017
}

status_o365_co_000017 := "Not_a_Finding" if pass_o365_co_000017

else := "Open" if count(missing_o365_co_000017) > 0

else := "Open" if count(invalid_o365_co_000017) > 0

else := "Open"

detail_o365_co_000017 := "O365-CO-000017: Not_a_Finding" if pass_o365_co_000017

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000017", concat(", ", missing_o365_co_000017)]) if count(missing_o365_co_000017) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000017", concat("; ", invalid_o365_co_000017)]) if count(invalid_o365_co_000017) > 0

else := sprintf("%s: check failed — %s", ["O365-CO-000017", "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_securityband: the value named for every installed Office program's executable must be REG_DWORD 1"])

finding_o365_co_000017 := {
	"vuln_id": "V-223299",
	"stig_id": "O365-CO-000017",
	"severity": "CAT II",
	"rule_title": "The Information Bar must be enabled in all Office programs.",
	"check_type": "machine",
	"status": status_o365_co_000017,
	"detail": detail_o365_co_000017,
	"fix_text": "Set the policy value for Computer Configuration >> Administrative Templates >> Microsoft Office 2016 (Machine) >> Security Settings >> IE Security >> Information Bar to \"Enabled\" and select the check boxes for all installed Office programs.",
}

# O365-CO-000018 | V-223300 | CAT II | machine
# Check text: each installed Office program.
_m_o365_co_000018(reg) if {
	every p in input.office.installed_programs {
		lib.dword(reg, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_localmachine_lockdown", p.executable) == 1
	}
}

_x_missing_o365_co_000018 contains "office.installed_programs" if lib.absent_path(["office", "installed_programs"])

_x_invalid_o365_co_000018 contains "office.installed_programs is not a non-empty list of {application, executable} with non-empty strings and an .exe executable" if {
	not lib.absent_path(["office", "installed_programs"])
	not lib.programs_valid
}

missing_o365_co_000018 := array.concat(lib.missing_hklm(["HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_localmachine_lockdown"]), sort([p | some p in _x_missing_o365_co_000018]))

invalid_o365_co_000018 := array.concat([m | some p in input.office.installed_programs; some m in lib.read_problems(input.registry, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_localmachine_lockdown", p.executable, "dword")], sort([p | some p in _x_invalid_o365_co_000018]))

default machine_o365_co_000018 := false

machine_o365_co_000018 if _m_o365_co_000018(input.registry)

default pass_o365_co_000018 := false

pass_o365_co_000018 if {
	count(missing_o365_co_000018) == 0
	count(invalid_o365_co_000018) == 0
	machine_o365_co_000018
}

status_o365_co_000018 := "Not_a_Finding" if pass_o365_co_000018

else := "Open" if count(missing_o365_co_000018) > 0

else := "Open" if count(invalid_o365_co_000018) > 0

else := "Open"

detail_o365_co_000018 := "O365-CO-000018: Not_a_Finding" if pass_o365_co_000018

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000018", concat(", ", missing_o365_co_000018)]) if count(missing_o365_co_000018) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000018", concat("; ", invalid_o365_co_000018)]) if count(invalid_o365_co_000018) > 0

else := sprintf("%s: check failed — %s", ["O365-CO-000018", "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_localmachine_lockdown: the value named for every installed Office program's executable must be REG_DWORD 1"])

finding_o365_co_000018 := {
	"vuln_id": "V-223300",
	"stig_id": "O365-CO-000018",
	"severity": "CAT II",
	"rule_title": "The Local Machine Zone Lockdown Security must be enabled in all Office programs.",
	"check_type": "machine",
	"status": status_o365_co_000018,
	"detail": detail_o365_co_000018,
	"fix_text": "Set the policy value for Computer Configuration >> Administrative Templates >> Microsoft Office 2016 (Machine) >> Security Settings >> IE Security >> Local Machine Zone Lockdown to \"Enabled\" and select the check boxes for all installed Office programs.",
}

# O365-CO-000019 | V-223301 | CAT II | machine
# Check text: each installed Office program.
_m_o365_co_000019(reg) if {
	every p in input.office.installed_programs {
		lib.dword(reg, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_mime_sniffing", p.executable) == 1
	}
}

_x_missing_o365_co_000019 contains "office.installed_programs" if lib.absent_path(["office", "installed_programs"])

_x_invalid_o365_co_000019 contains "office.installed_programs is not a non-empty list of {application, executable} with non-empty strings and an .exe executable" if {
	not lib.absent_path(["office", "installed_programs"])
	not lib.programs_valid
}

missing_o365_co_000019 := array.concat(lib.missing_hklm(["HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_mime_sniffing"]), sort([p | some p in _x_missing_o365_co_000019]))

invalid_o365_co_000019 := array.concat([m | some p in input.office.installed_programs; some m in lib.read_problems(input.registry, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_mime_sniffing", p.executable, "dword")], sort([p | some p in _x_invalid_o365_co_000019]))

default machine_o365_co_000019 := false

machine_o365_co_000019 if _m_o365_co_000019(input.registry)

default pass_o365_co_000019 := false

pass_o365_co_000019 if {
	count(missing_o365_co_000019) == 0
	count(invalid_o365_co_000019) == 0
	machine_o365_co_000019
}

status_o365_co_000019 := "Not_a_Finding" if pass_o365_co_000019

else := "Open" if count(missing_o365_co_000019) > 0

else := "Open" if count(invalid_o365_co_000019) > 0

else := "Open"

detail_o365_co_000019 := "O365-CO-000019: Not_a_Finding" if pass_o365_co_000019

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000019", concat(", ", missing_o365_co_000019)]) if count(missing_o365_co_000019) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000019", concat("; ", invalid_o365_co_000019)]) if count(invalid_o365_co_000019) > 0

else := sprintf("%s: check failed — %s", ["O365-CO-000019", "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_mime_sniffing: the value named for every installed Office program's executable must be REG_DWORD 1"])

finding_o365_co_000019 := {
	"vuln_id": "V-223301",
	"stig_id": "O365-CO-000019",
	"severity": "CAT II",
	"rule_title": "The MIME Sniffing safety feature must be enabled in all Office programs.",
	"check_type": "machine",
	"status": status_o365_co_000019,
	"detail": detail_o365_co_000019,
	"fix_text": "Set the policy value for Computer Configuration >> Administrative Templates >> Microsoft Office 2016 (Machine) >> Security Settings >> IE Security >> Mime Sniffing Safety Feature to \"Enabled\" for all installed Office programs.",
}

# O365-CO-000020 | V-223302 | CAT II | machine
# Check text: each installed Office program.
_m_o365_co_000020(reg) if {
	every p in input.office.installed_programs {
		lib.dword(reg, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_validate_navigate_url", p.executable) == 1
	}
}

_x_missing_o365_co_000020 contains "office.installed_programs" if lib.absent_path(["office", "installed_programs"])

_x_invalid_o365_co_000020 contains "office.installed_programs is not a non-empty list of {application, executable} with non-empty strings and an .exe executable" if {
	not lib.absent_path(["office", "installed_programs"])
	not lib.programs_valid
}

missing_o365_co_000020 := array.concat(lib.missing_hklm(["HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_validate_navigate_url"]), sort([p | some p in _x_missing_o365_co_000020]))

invalid_o365_co_000020 := array.concat([m | some p in input.office.installed_programs; some m in lib.read_problems(input.registry, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_validate_navigate_url", p.executable, "dword")], sort([p | some p in _x_invalid_o365_co_000020]))

default machine_o365_co_000020 := false

machine_o365_co_000020 if _m_o365_co_000020(input.registry)

default pass_o365_co_000020 := false

pass_o365_co_000020 if {
	count(missing_o365_co_000020) == 0
	count(invalid_o365_co_000020) == 0
	machine_o365_co_000020
}

status_o365_co_000020 := "Not_a_Finding" if pass_o365_co_000020

else := "Open" if count(missing_o365_co_000020) > 0

else := "Open" if count(invalid_o365_co_000020) > 0

else := "Open"

detail_o365_co_000020 := "O365-CO-000020: Not_a_Finding" if pass_o365_co_000020

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000020", concat(", ", missing_o365_co_000020)]) if count(missing_o365_co_000020) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000020", concat("; ", invalid_o365_co_000020)]) if count(invalid_o365_co_000020) > 0

else := sprintf("%s: check failed — %s", ["O365-CO-000020", "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_validate_navigate_url: the value named for every installed Office program's executable must be REG_DWORD 1"])

finding_o365_co_000020 := {
	"vuln_id": "V-223302",
	"stig_id": "O365-CO-000020",
	"severity": "CAT II",
	"rule_title": "Navigate URL must be enabled in all Office programs.",
	"check_type": "machine",
	"status": status_o365_co_000020,
	"detail": detail_o365_co_000020,
	"fix_text": "Set the policy value for Computer Configuration >> Administrative Templates >> Microsoft Office 2016 (Machine) >> Security Settings >> IE Security >> Navigate URL to \"Enabled\" and select the check boxes for all installed Office programs.",
}

# O365-CO-000021 | V-223303 | CAT II | machine
# Check text: each installed Office program.
_m_o365_co_000021(reg) if {
	every p in input.office.installed_programs {
		lib.dword(reg, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_object_caching", p.executable) == 1
	}
}

_x_missing_o365_co_000021 contains "office.installed_programs" if lib.absent_path(["office", "installed_programs"])

_x_invalid_o365_co_000021 contains "office.installed_programs is not a non-empty list of {application, executable} with non-empty strings and an .exe executable" if {
	not lib.absent_path(["office", "installed_programs"])
	not lib.programs_valid
}

missing_o365_co_000021 := array.concat(lib.missing_hklm(["HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_object_caching"]), sort([p | some p in _x_missing_o365_co_000021]))

invalid_o365_co_000021 := array.concat([m | some p in input.office.installed_programs; some m in lib.read_problems(input.registry, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_object_caching", p.executable, "dword")], sort([p | some p in _x_invalid_o365_co_000021]))

default machine_o365_co_000021 := false

machine_o365_co_000021 if _m_o365_co_000021(input.registry)

default pass_o365_co_000021 := false

pass_o365_co_000021 if {
	count(missing_o365_co_000021) == 0
	count(invalid_o365_co_000021) == 0
	machine_o365_co_000021
}

status_o365_co_000021 := "Not_a_Finding" if pass_o365_co_000021

else := "Open" if count(missing_o365_co_000021) > 0

else := "Open" if count(invalid_o365_co_000021) > 0

else := "Open"

detail_o365_co_000021 := "O365-CO-000021: Not_a_Finding" if pass_o365_co_000021

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000021", concat(", ", missing_o365_co_000021)]) if count(missing_o365_co_000021) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000021", concat("; ", invalid_o365_co_000021)]) if count(invalid_o365_co_000021) > 0

else := sprintf("%s: check failed — %s", ["O365-CO-000021", "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_object_caching: the value named for every installed Office program's executable must be REG_DWORD 1"])

finding_o365_co_000021 := {
	"vuln_id": "V-223303",
	"stig_id": "O365-CO-000021",
	"severity": "CAT II",
	"rule_title": "Object Caching Protection must be enabled in all Office programs.",
	"check_type": "machine",
	"status": status_o365_co_000021,
	"detail": detail_o365_co_000021,
	"fix_text": "Set the policy value for Computer Configuration >> Administrative Templates >> Microsoft Office 2016 (Machine) >> Security Settings >> IE Security >> Object Caching Protection to \"Enabled\" and select the check boxes for all installed Office programs.",
}

# O365-CO-000022 | V-223304 | CAT II | machine
# Check text: each installed Office program.
_m_o365_co_000022(reg) if {
	every p in input.office.installed_programs {
		lib.dword(reg, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_zone_elevation", p.executable) == 1
	}
}

_x_missing_o365_co_000022 contains "office.installed_programs" if lib.absent_path(["office", "installed_programs"])

_x_invalid_o365_co_000022 contains "office.installed_programs is not a non-empty list of {application, executable} with non-empty strings and an .exe executable" if {
	not lib.absent_path(["office", "installed_programs"])
	not lib.programs_valid
}

missing_o365_co_000022 := array.concat(lib.missing_hklm(["HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_zone_elevation"]), sort([p | some p in _x_missing_o365_co_000022]))

invalid_o365_co_000022 := array.concat([m | some p in input.office.installed_programs; some m in lib.read_problems(input.registry, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_zone_elevation", p.executable, "dword")], sort([p | some p in _x_invalid_o365_co_000022]))

default machine_o365_co_000022 := false

machine_o365_co_000022 if _m_o365_co_000022(input.registry)

default pass_o365_co_000022 := false

pass_o365_co_000022 if {
	count(missing_o365_co_000022) == 0
	count(invalid_o365_co_000022) == 0
	machine_o365_co_000022
}

status_o365_co_000022 := "Not_a_Finding" if pass_o365_co_000022

else := "Open" if count(missing_o365_co_000022) > 0

else := "Open" if count(invalid_o365_co_000022) > 0

else := "Open"

detail_o365_co_000022 := "O365-CO-000022: Not_a_Finding" if pass_o365_co_000022

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000022", concat(", ", missing_o365_co_000022)]) if count(missing_o365_co_000022) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000022", concat("; ", invalid_o365_co_000022)]) if count(invalid_o365_co_000022) > 0

else := sprintf("%s: check failed — %s", ["O365-CO-000022", "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_zone_elevation: the value named for every installed Office program's executable must be REG_DWORD 1"])

finding_o365_co_000022 := {
	"vuln_id": "V-223304",
	"stig_id": "O365-CO-000022",
	"severity": "CAT II",
	"rule_title": "Protection from zone elevation must be enabled in all Office programs.",
	"check_type": "machine",
	"status": status_o365_co_000022,
	"detail": detail_o365_co_000022,
	"fix_text": "Set the policy value for Computer Configuration >> Administrative Templates >> Microsoft Office 2016 (Machine) >> Security Settings >> IE Security >> Protection from Zone Elevation to \"Enabled\" and select the check boxes for all installed Office programs.",
}

# O365-CO-000023 | V-223305 | CAT II | machine
# Check text: each installed Office program.
_m_o365_co_000023(reg) if {
	every p in input.office.installed_programs {
		lib.dword(reg, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_restrict_activexinstall", p.executable) == 1
	}
}

_x_missing_o365_co_000023 contains "office.installed_programs" if lib.absent_path(["office", "installed_programs"])

_x_invalid_o365_co_000023 contains "office.installed_programs is not a non-empty list of {application, executable} with non-empty strings and an .exe executable" if {
	not lib.absent_path(["office", "installed_programs"])
	not lib.programs_valid
}

missing_o365_co_000023 := array.concat(lib.missing_hklm(["HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_restrict_activexinstall"]), sort([p | some p in _x_missing_o365_co_000023]))

invalid_o365_co_000023 := array.concat([m | some p in input.office.installed_programs; some m in lib.read_problems(input.registry, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_restrict_activexinstall", p.executable, "dword")], sort([p | some p in _x_invalid_o365_co_000023]))

default machine_o365_co_000023 := false

machine_o365_co_000023 if _m_o365_co_000023(input.registry)

default pass_o365_co_000023 := false

pass_o365_co_000023 if {
	count(missing_o365_co_000023) == 0
	count(invalid_o365_co_000023) == 0
	machine_o365_co_000023
}

status_o365_co_000023 := "Not_a_Finding" if pass_o365_co_000023

else := "Open" if count(missing_o365_co_000023) > 0

else := "Open" if count(invalid_o365_co_000023) > 0

else := "Open"

detail_o365_co_000023 := "O365-CO-000023: Not_a_Finding" if pass_o365_co_000023

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000023", concat(", ", missing_o365_co_000023)]) if count(missing_o365_co_000023) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000023", concat("; ", invalid_o365_co_000023)]) if count(invalid_o365_co_000023) > 0

else := sprintf("%s: check failed — %s", ["O365-CO-000023", "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_restrict_activexinstall: the value named for every installed Office program's executable must be REG_DWORD 1"])

finding_o365_co_000023 := {
	"vuln_id": "V-223305",
	"stig_id": "O365-CO-000023",
	"severity": "CAT II",
	"rule_title": "ActiveX installation restriction must be enabled in all Office programs.",
	"check_type": "machine",
	"status": status_o365_co_000023,
	"detail": detail_o365_co_000023,
	"fix_text": "Set the policy value for Computer Configuration >> Administrative Templates >> Microsoft Office 2016 (Machine) >> Security Settings >> IE Security >> Restrict ActiveX Install to \"Enabled\" and select the check boxes for all installed Office programs.",
}

# O365-CO-000024 | V-223306 | CAT II | machine
# Check text: each installed Office program.
_m_o365_co_000024(reg) if {
	every p in input.office.installed_programs {
		lib.dword(reg, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_restrict_filedownload", p.executable) == 1
	}
}

_x_missing_o365_co_000024 contains "office.installed_programs" if lib.absent_path(["office", "installed_programs"])

_x_invalid_o365_co_000024 contains "office.installed_programs is not a non-empty list of {application, executable} with non-empty strings and an .exe executable" if {
	not lib.absent_path(["office", "installed_programs"])
	not lib.programs_valid
}

missing_o365_co_000024 := array.concat(lib.missing_hklm(["HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_restrict_filedownload"]), sort([p | some p in _x_missing_o365_co_000024]))

invalid_o365_co_000024 := array.concat([m | some p in input.office.installed_programs; some m in lib.read_problems(input.registry, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_restrict_filedownload", p.executable, "dword")], sort([p | some p in _x_invalid_o365_co_000024]))

default machine_o365_co_000024 := false

machine_o365_co_000024 if _m_o365_co_000024(input.registry)

default pass_o365_co_000024 := false

pass_o365_co_000024 if {
	count(missing_o365_co_000024) == 0
	count(invalid_o365_co_000024) == 0
	machine_o365_co_000024
}

status_o365_co_000024 := "Not_a_Finding" if pass_o365_co_000024

else := "Open" if count(missing_o365_co_000024) > 0

else := "Open" if count(invalid_o365_co_000024) > 0

else := "Open"

detail_o365_co_000024 := "O365-CO-000024: Not_a_Finding" if pass_o365_co_000024

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000024", concat(", ", missing_o365_co_000024)]) if count(missing_o365_co_000024) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000024", concat("; ", invalid_o365_co_000024)]) if count(invalid_o365_co_000024) > 0

else := sprintf("%s: check failed — %s", ["O365-CO-000024", "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_restrict_filedownload: the value named for every installed Office program's executable must be REG_DWORD 1"])

finding_o365_co_000024 := {
	"vuln_id": "V-223306",
	"stig_id": "O365-CO-000024",
	"severity": "CAT II",
	"rule_title": "File Download Restriction must be enabled in all Office programs.",
	"check_type": "machine",
	"status": status_o365_co_000024,
	"detail": detail_o365_co_000024,
	"fix_text": "Set the policy value for Computer Configuration >> Administrative Templates >> Microsoft Office 2016 (Machine) >> Security Settings >> IE Security >> Restrict File Download to \"Enabled\" and select the check boxes for all installed Office programs.",
}

# O365-CO-000025 | V-223307 | CAT II | machine
# Check text: each installed Office program.
_m_o365_co_000025(reg) if {
	every p in input.office.installed_programs {
		lib.dword(reg, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_unc_savedfilecheck", p.executable) == 1
	}
}

_x_missing_o365_co_000025 contains "office.installed_programs" if lib.absent_path(["office", "installed_programs"])

_x_invalid_o365_co_000025 contains "office.installed_programs is not a non-empty list of {application, executable} with non-empty strings and an .exe executable" if {
	not lib.absent_path(["office", "installed_programs"])
	not lib.programs_valid
}

missing_o365_co_000025 := array.concat(lib.missing_hklm(["HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_unc_savedfilecheck"]), sort([p | some p in _x_missing_o365_co_000025]))

invalid_o365_co_000025 := array.concat([m | some p in input.office.installed_programs; some m in lib.read_problems(input.registry, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_unc_savedfilecheck", p.executable, "dword")], sort([p | some p in _x_invalid_o365_co_000025]))

default machine_o365_co_000025 := false

machine_o365_co_000025 if _m_o365_co_000025(input.registry)

default pass_o365_co_000025 := false

pass_o365_co_000025 if {
	count(missing_o365_co_000025) == 0
	count(invalid_o365_co_000025) == 0
	machine_o365_co_000025
}

status_o365_co_000025 := "Not_a_Finding" if pass_o365_co_000025

else := "Open" if count(missing_o365_co_000025) > 0

else := "Open" if count(invalid_o365_co_000025) > 0

else := "Open"

detail_o365_co_000025 := "O365-CO-000025: Not_a_Finding" if pass_o365_co_000025

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000025", concat(", ", missing_o365_co_000025)]) if count(missing_o365_co_000025) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000025", concat("; ", invalid_o365_co_000025)]) if count(invalid_o365_co_000025) > 0

else := sprintf("%s: check failed — %s", ["O365-CO-000025", "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_unc_savedfilecheck: the value named for every installed Office program's executable must be REG_DWORD 1"])

finding_o365_co_000025 := {
	"vuln_id": "V-223307",
	"stig_id": "O365-CO-000025",
	"severity": "CAT II",
	"rule_title": "The Save from URL feature must be enabled in all Office programs.",
	"check_type": "machine",
	"status": status_o365_co_000025,
	"detail": detail_o365_co_000025,
	"fix_text": "Set the policy value for Computer Configuration >> Administrative Templates >> Microsoft Office 2016 (Machine) >> Security Settings >> IE Security >> Saved from URL to \"Enabled\" and select the check boxes for all installed Office programs.",
}

# O365-CO-000026 | V-223308 | CAT II | machine
# Check text: each installed Office program.
_m_o365_co_000026(reg) if {
	every p in input.office.installed_programs {
		lib.dword(reg, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_window_restrictions", p.executable) == 1
	}
}

_x_missing_o365_co_000026 contains "office.installed_programs" if lib.absent_path(["office", "installed_programs"])

_x_invalid_o365_co_000026 contains "office.installed_programs is not a non-empty list of {application, executable} with non-empty strings and an .exe executable" if {
	not lib.absent_path(["office", "installed_programs"])
	not lib.programs_valid
}

missing_o365_co_000026 := array.concat(lib.missing_hklm(["HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_window_restrictions"]), sort([p | some p in _x_missing_o365_co_000026]))

invalid_o365_co_000026 := array.concat([m | some p in input.office.installed_programs; some m in lib.read_problems(input.registry, "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_window_restrictions", p.executable, "dword")], sort([p | some p in _x_invalid_o365_co_000026]))

default machine_o365_co_000026 := false

machine_o365_co_000026 if _m_o365_co_000026(input.registry)

default pass_o365_co_000026 := false

pass_o365_co_000026 if {
	count(missing_o365_co_000026) == 0
	count(invalid_o365_co_000026) == 0
	machine_o365_co_000026
}

status_o365_co_000026 := "Not_a_Finding" if pass_o365_co_000026

else := "Open" if count(missing_o365_co_000026) > 0

else := "Open" if count(invalid_o365_co_000026) > 0

else := "Open"

detail_o365_co_000026 := "O365-CO-000026: Not_a_Finding" if pass_o365_co_000026

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000026", concat(", ", missing_o365_co_000026)]) if count(missing_o365_co_000026) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000026", concat("; ", invalid_o365_co_000026)]) if count(invalid_o365_co_000026) > 0

else := sprintf("%s: check failed — %s", ["O365-CO-000026", "HKLM\\software\\microsoft\\internet explorer\\main\\featurecontrol\\feature_window_restrictions: the value named for every installed Office program's executable must be REG_DWORD 1"])

finding_o365_co_000026 := {
	"vuln_id": "V-223308",
	"stig_id": "O365-CO-000026",
	"severity": "CAT II",
	"rule_title": "Scripted Windows Security restrictions must be enabled in all Office programs.",
	"check_type": "machine",
	"status": status_o365_co_000026,
	"detail": detail_o365_co_000026,
	"fix_text": "Set the policy value for Computer Configuration >> Administrative Templates >> Microsoft Office 2016 (Machine) >> Security Settings >> IE Security >>Scripted Window Security Restrictions to \"Enabled\" and select the check boxes for all installed Office programs.",
}

# O365-CO-000027 | V-223309 | CAT II | machine
# Check text: REG_SZ.
_m_o365_co_000027(reg) if {
	lib.sz(reg, "HKLM\\software\\microsoft\\office\\common\\com compatibility", "COMMENT") == "Block all Flash activation"
}

missing_o365_co_000027 := lib.missing_hklm(["HKLM\\software\\microsoft\\office\\common\\com compatibility"])

invalid_o365_co_000027 := [m | some r in [["HKLM\\software\\microsoft\\office\\common\\com compatibility", "COMMENT", "sz"]]; some m in lib.read_problems(input.registry, r[0], r[1], r[2])]

default machine_o365_co_000027 := false

machine_o365_co_000027 if _m_o365_co_000027(input.registry)

default pass_o365_co_000027 := false

pass_o365_co_000027 if {
	count(missing_o365_co_000027) == 0
	count(invalid_o365_co_000027) == 0
	machine_o365_co_000027
}

status_o365_co_000027 := "Not_a_Finding" if pass_o365_co_000027

else := "Open" if count(missing_o365_co_000027) > 0

else := "Open" if count(invalid_o365_co_000027) > 0

else := "Open"

detail_o365_co_000027 := "O365-CO-000027: Not_a_Finding" if pass_o365_co_000027

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000027", concat(", ", missing_o365_co_000027)]) if count(missing_o365_co_000027) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000027", concat("; ", invalid_o365_co_000027)]) if count(invalid_o365_co_000027) > 0

else := sprintf("%s: check failed — %s", ["O365-CO-000027", "HKLM\\software\\microsoft\\office\\common\\com compatibility\\COMMENT must be REG_SZ \"Block all Flash activation\""])

finding_o365_co_000027 := {
	"vuln_id": "V-223309",
	"stig_id": "O365-CO-000027",
	"severity": "CAT II",
	"rule_title": "Flash player activation must be disabled in all Office programs.",
	"check_type": "machine",
	"status": status_o365_co_000027,
	"detail": detail_o365_co_000027,
	"fix_text": "Set the policy value for Computer Configuration >> Administrative Templates >> MS Security Guide >> Block Flash activation in Office documents >> Enabled >> Block all activation to \"Enabled\" (Block all activation).",
}

# O365-CO-000028 | V-278355 | CAT II | machine
# Check text: quoted 'REG_DWORD = 3'; key absent or other value a finding.
_m_o365_co_000028(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\common\\clienttelemetry", "SendTelemetry") == 3
}

missing_o365_co_000028 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\common\\clienttelemetry"])

invalid_o365_co_000028 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\common\\clienttelemetry", "SendTelemetry", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_co_000028 := false

machine_o365_co_000028 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_co_000028(h.registry)
	}
}

default pass_o365_co_000028 := false

pass_o365_co_000028 if {
	count(missing_o365_co_000028) == 0
	count(invalid_o365_co_000028) == 0
	machine_o365_co_000028
}

status_o365_co_000028 := "Not_a_Finding" if pass_o365_co_000028

else := "Open" if count(missing_o365_co_000028) > 0

else := "Open" if count(invalid_o365_co_000028) > 0

else := "Open"

detail_o365_co_000028 := "O365-CO-000028: Not_a_Finding" if pass_o365_co_000028

else := sprintf("%s: evidence missing — %s not collected", ["O365-CO-000028", concat(", ", missing_o365_co_000028)]) if count(missing_o365_co_000028) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-CO-000028", concat("; ", invalid_o365_co_000028)]) if count(invalid_o365_co_000028) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-CO-000028", "HKCU\\Software\\Policies\\Microsoft\\Office\\Common\\clienttelemetry\\SendTelemetry must be REG_DWORD 3", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_co_000028(h.registry)])])

finding_o365_co_000028 := {
	"vuln_id": "V-278355",
	"stig_id": "O365-CO-000028",
	"severity": "CAT II",
	"rule_title": "Sending of diagnostic data to Microsoft must be disabled.",
	"check_type": "machine",
	"status": status_o365_co_000028,
	"detail": detail_o365_co_000028,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Office 2016 >> Privacy >> Trust Center >> \"Configure the level of client software diagnostic data sent by Office to Microsoft\" to \"Enabled\" and select \"Neither\" from the Options.",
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
	not type_name(v2) in {"boolean", "number", "string"}
}

_unreadable contains "registry[].values[]" if {
	some v1 in input.registry
	some v2 in v1.values
	trim_space(v2) == ""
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

_unreadable contains "user_hives[].registry[].values[]" if {
	some v1 in input.user_hives
	some v2 in v1.registry
	some v3 in v2.values
	trim_space(v3) == ""
}

# the rules that read each of those places
_readers := {
	"registry[]": {"O365-CO-000014", "O365-CO-000015", "O365-CO-000016", "O365-CO-000017", "O365-CO-000018", "O365-CO-000019", "O365-CO-000020", "O365-CO-000021", "O365-CO-000022", "O365-CO-000023", "O365-CO-000024", "O365-CO-000025", "O365-CO-000026", "O365-CO-000027"},
	"registry[].exists": {"O365-CO-000014", "O365-CO-000015", "O365-CO-000016", "O365-CO-000017", "O365-CO-000018", "O365-CO-000019", "O365-CO-000020", "O365-CO-000021", "O365-CO-000022", "O365-CO-000023", "O365-CO-000024", "O365-CO-000025", "O365-CO-000026", "O365-CO-000027"},
	"registry[].values": {"O365-CO-000014", "O365-CO-000015", "O365-CO-000016", "O365-CO-000017", "O365-CO-000018", "O365-CO-000019", "O365-CO-000020", "O365-CO-000021", "O365-CO-000022", "O365-CO-000023", "O365-CO-000024", "O365-CO-000025", "O365-CO-000026", "O365-CO-000027"},
	"registry[].values[]": {"O365-CO-000014", "O365-CO-000015", "O365-CO-000016", "O365-CO-000017", "O365-CO-000018", "O365-CO-000019", "O365-CO-000020", "O365-CO-000021", "O365-CO-000022", "O365-CO-000023", "O365-CO-000024", "O365-CO-000025", "O365-CO-000026", "O365-CO-000027"},
	"user_hives[].registry[]": {"O365-CO-000001", "O365-CO-000002", "O365-CO-000003", "O365-CO-000004", "O365-CO-000005", "O365-CO-000006", "O365-CO-000007", "O365-CO-000008", "O365-CO-000009", "O365-CO-000010", "O365-CO-000012", "O365-CO-000013", "O365-CO-000028"},
	"user_hives[].registry[].exists": {"O365-CO-000001", "O365-CO-000002", "O365-CO-000003", "O365-CO-000004", "O365-CO-000005", "O365-CO-000006", "O365-CO-000007", "O365-CO-000008", "O365-CO-000009", "O365-CO-000010", "O365-CO-000012", "O365-CO-000013", "O365-CO-000028"},
	"user_hives[].registry[].values": {"O365-CO-000001", "O365-CO-000002", "O365-CO-000003", "O365-CO-000004", "O365-CO-000005", "O365-CO-000006", "O365-CO-000007", "O365-CO-000008", "O365-CO-000009", "O365-CO-000010", "O365-CO-000012", "O365-CO-000013", "O365-CO-000028"},
	"user_hives[].registry[].values[]": {"O365-CO-000001", "O365-CO-000002", "O365-CO-000003", "O365-CO-000004", "O365-CO-000005", "O365-CO-000006", "O365-CO-000007", "O365-CO-000008", "O365-CO-000009", "O365-CO-000010", "O365-CO-000012", "O365-CO-000013", "O365-CO-000028"},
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
		finding_o365_co_000001,
		finding_o365_co_000002,
		finding_o365_co_000003,
		finding_o365_co_000004,
		finding_o365_co_000005,
		finding_o365_co_000006,
		finding_o365_co_000007,
		finding_o365_co_000008,
		finding_o365_co_000009,
		finding_o365_co_000010,
		finding_o365_co_000012,
		finding_o365_co_000013,
		finding_o365_co_000014,
		finding_o365_co_000015,
		finding_o365_co_000016,
		finding_o365_co_000017,
		finding_o365_co_000018,
		finding_o365_co_000019,
		finding_o365_co_000020,
		finding_o365_co_000021,
		finding_o365_co_000022,
		finding_o365_co_000023,
		finding_o365_co_000024,
		finding_o365_co_000025,
		finding_o365_co_000026,
		finding_o365_co_000027,
		finding_o365_co_000028,
	]
]
