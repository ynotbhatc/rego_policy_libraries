# METADATA
# title: "DISA STIG — Microsoft Office 365 ProPlus Security Technical Implementation Guide — rules_ou"
# custom:
#   class: security
#   framework: stig_office_365_proplus
#   source: disa
#   domains: [windows, m365]
#   coverage:
#     checks: 28
#     cited: 28
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.office_365_proplus.rules_ou

# DISA STIG — Microsoft Office 365 ProPlus Security Technical Implementation Guide
# V3R5 | Release: 5 Benchmark Date: 01 Apr 2026
# 28 rules, each written against its own check text (tools/stig_generators/gen_browsers_office.py;
# regenerate, don't hand-edit). Input contract: the generator's docstring; the keys these rules read:
#   HKCU\software\policies\microsoft\office\16.0\outlook
#   HKCU\software\policies\microsoft\office\16.0\outlook\options\general
#   HKCU\software\policies\microsoft\office\16.0\outlook\options\mail
#   HKCU\software\policies\microsoft\office\16.0\outlook\rpc
#   HKCU\software\policies\microsoft\office\16.0\outlook\security
#   HKCU\software\policies\microsoft\office\16.0\outlook\security\fileextensionsremovelevel1
#   HKCU\software\policies\microsoft\office\16.0\outlook\security\fileextensionsremovelevel2
# FAIL-CLOSED: a rule whose evidence was not collected is Open with "evidence missing"; evidence of the
# wrong type or reported twice is Open with "evidence invalid"; an attestation is Not_Reviewed until
# input.attest.<key> is the boolean true.

import rego.v1

import data.stig.office_365_proplus.lib

# O365-OU-000001 | V-223346 | CAT II | machine
# Check text: '16 (decimal) or 10 (hex)' is the one value 16.
_m_o365_ou_000001(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "authenticationservice") == 16
}

missing_o365_ou_000001 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000001 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "authenticationservice", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000001 := false

machine_o365_ou_000001 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000001(h.registry)
	}
}

default pass_o365_ou_000001 := false

pass_o365_ou_000001 if {
	count(missing_o365_ou_000001) == 0
	count(invalid_o365_ou_000001) == 0
	machine_o365_ou_000001
}

status_o365_ou_000001 := "Not_a_Finding" if pass_o365_ou_000001

else := "Open" if count(missing_o365_ou_000001) > 0

else := "Open" if count(invalid_o365_ou_000001) > 0

else := "Open"

detail_o365_ou_000001 := "O365-OU-000001: Not_a_Finding" if pass_o365_ou_000001

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000001", concat(", ", missing_o365_ou_000001)]) if count(missing_o365_ou_000001) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000001", concat("; ", invalid_o365_ou_000001)]) if count(invalid_o365_ou_000001) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000001", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\authenticationservice must be REG_DWORD 16", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000001(h.registry)])])

finding_o365_ou_000001 := {
	"vuln_id": "V-223346",
	"stig_id": "O365-OU-000001",
	"severity": "CAT II",
	"rule_title": "The Exchange client authentication with Exchange servers must be enabled to use Kerberos Password Authentication.",
	"check_type": "machine",
	"status": status_o365_ou_000001,
	"detail": detail_o365_ou_000001,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Account Settings >> Exchange >> Authentication with Exchange Server to Kerberos Password Authentication.",
}

# O365-OU-000002 | V-223347 | CAT II | machine
_m_o365_ou_000002(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\rpc", "enablerpcencryption") == 1
}

missing_o365_ou_000002 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\rpc"])

invalid_o365_ou_000002 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\rpc", "enablerpcencryption", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000002 := false

machine_o365_ou_000002 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000002(h.registry)
	}
}

default pass_o365_ou_000002 := false

pass_o365_ou_000002 if {
	count(missing_o365_ou_000002) == 0
	count(invalid_o365_ou_000002) == 0
	machine_o365_ou_000002
}

status_o365_ou_000002 := "Not_a_Finding" if pass_o365_ou_000002

else := "Open" if count(missing_o365_ou_000002) > 0

else := "Open" if count(invalid_o365_ou_000002) > 0

else := "Open"

detail_o365_ou_000002 := "O365-OU-000002: Not_a_Finding" if pass_o365_ou_000002

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000002", concat(", ", missing_o365_ou_000002)]) if count(missing_o365_ou_000002) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000002", concat("; ", invalid_o365_ou_000002)]) if count(invalid_o365_ou_000002) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000002", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\rpc\\enablerpcencryption must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000002(h.registry)])])

finding_o365_ou_000002 := {
	"vuln_id": "V-223347",
	"stig_id": "O365-OU-000002",
	"severity": "CAT II",
	"rule_title": "Outlook must use remote procedure call (RPC) encryption to communicate with Microsoft Exchange servers.",
	"check_type": "machine",
	"status": status_o365_ou_000002,
	"detail": detail_o365_ou_000002,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Account Settings >> Exchange >> Enable RPC encryption to \"Enabled\".",
}

# O365-OU-000003 | V-223348 | CAT II | machine
_m_o365_ou_000003(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "publicfolderscript") == 0
}

missing_o365_ou_000003 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000003 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "publicfolderscript", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000003 := false

machine_o365_ou_000003 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000003(h.registry)
	}
}

default pass_o365_ou_000003 := false

pass_o365_ou_000003 if {
	count(missing_o365_ou_000003) == 0
	count(invalid_o365_ou_000003) == 0
	machine_o365_ou_000003
}

status_o365_ou_000003 := "Not_a_Finding" if pass_o365_ou_000003

else := "Open" if count(missing_o365_ou_000003) > 0

else := "Open" if count(invalid_o365_ou_000003) > 0

else := "Open"

detail_o365_ou_000003 := "O365-OU-000003: Not_a_Finding" if pass_o365_ou_000003

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000003", concat(", ", missing_o365_ou_000003)]) if count(missing_o365_ou_000003) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000003", concat("; ", invalid_o365_ou_000003)]) if count(invalid_o365_ou_000003) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000003", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\publicfolderscript must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000003(h.registry)])])

finding_o365_ou_000003 := {
	"vuln_id": "V-223348",
	"stig_id": "O365-OU-000003",
	"severity": "CAT II",
	"rule_title": "Scripts associated with public folders must be prevented from execution in Outlook.",
	"check_type": "machine",
	"status": status_o365_ou_000003,
	"detail": detail_o365_ou_000003,
	"fix_text": "Set the policy for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Outlook Options >> Other >> Advanced >> Do not allow Outlook object model scripts to run for public folders to \"Enabled\".",
}

# O365-OU-000004 | V-223349 | CAT II | machine
_m_o365_ou_000004(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "sharedfolderscript") == 0
}

missing_o365_ou_000004 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000004 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "sharedfolderscript", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000004 := false

machine_o365_ou_000004 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000004(h.registry)
	}
}

default pass_o365_ou_000004 := false

pass_o365_ou_000004 if {
	count(missing_o365_ou_000004) == 0
	count(invalid_o365_ou_000004) == 0
	machine_o365_ou_000004
}

status_o365_ou_000004 := "Not_a_Finding" if pass_o365_ou_000004

else := "Open" if count(missing_o365_ou_000004) > 0

else := "Open" if count(invalid_o365_ou_000004) > 0

else := "Open"

detail_o365_ou_000004 := "O365-OU-000004: Not_a_Finding" if pass_o365_ou_000004

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000004", concat(", ", missing_o365_ou_000004)]) if count(missing_o365_ou_000004) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000004", concat("; ", invalid_o365_ou_000004)]) if count(invalid_o365_ou_000004) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000004", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\sharedfolderscript must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000004(h.registry)])])

finding_o365_ou_000004 := {
	"vuln_id": "V-223349",
	"stig_id": "O365-OU-000004",
	"severity": "CAT II",
	"rule_title": "Scripts associated with shared folders must be prevented from execution in Outlook.",
	"check_type": "machine",
	"status": status_o365_ou_000004,
	"detail": detail_o365_ou_000004,
	"fix_text": "Set the policy for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Outlook Options >> Other >> Advanced >> Do not allow Outlook object model scripts to run for shared folders to \"Enabled\".",
}

# O365-OU-000005 | V-223350 | CAT II | machine
_m_o365_ou_000005(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\options\\general", "msgformat") == 0
}

missing_o365_ou_000005 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\options\\general"])

invalid_o365_ou_000005 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\options\\general", "msgformat", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000005 := false

machine_o365_ou_000005 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000005(h.registry)
	}
}

default pass_o365_ou_000005 := false

pass_o365_ou_000005 if {
	count(missing_o365_ou_000005) == 0
	count(invalid_o365_ou_000005) == 0
	machine_o365_ou_000005
}

status_o365_ou_000005 := "Not_a_Finding" if pass_o365_ou_000005

else := "Open" if count(missing_o365_ou_000005) > 0

else := "Open" if count(invalid_o365_ou_000005) > 0

else := "Open"

detail_o365_ou_000005 := "O365-OU-000005: Not_a_Finding" if pass_o365_ou_000005

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000005", concat(", ", missing_o365_ou_000005)]) if count(missing_o365_ou_000005) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000005", concat("; ", invalid_o365_ou_000005)]) if count(invalid_o365_ou_000005) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000005", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\options\\general\\msgformat must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000005(h.registry)])])

finding_o365_ou_000005 := {
	"vuln_id": "V-223350",
	"stig_id": "O365-OU-000005",
	"severity": "CAT II",
	"rule_title": "Files dragged from an Outlook e-mail to the file system must be created in ANSI format.",
	"check_type": "machine",
	"status": status_o365_ou_000005,
	"detail": detail_o365_ou_000005,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Outlook Options >> Other >> Advanced >> Use Unicode format when dragging e-mail message to file system to \"Disabled\".",
}

# O365-OU-000006 | V-223351 | CAT II | attestation
# Check text: UI review with no registry value named; the text's levels conflict, so a person decides.
_x_missing_o365_ou_000006 contains "attest.outlook_client_not_used" if lib.absent_path(["attest", "outlook_client_not_used"])

_x_invalid_o365_ou_000006 contains "attest.outlook_client_not_used is not a boolean" if {
	not lib.absent_path(["attest", "outlook_client_not_used"])
	not is_boolean(input.attest.outlook_client_not_used)
}

missing_o365_ou_000006 := array.concat([], sort([p | some p in _x_missing_o365_ou_000006]))

invalid_o365_ou_000006 := array.concat([], sort([p | some p in _x_invalid_o365_ou_000006]))

default machine_o365_ou_000006 := false

machine_o365_ou_000006 := true

default pass_o365_ou_000006 := false

pass_o365_ou_000006 if {
	count(missing_o365_ou_000006) == 0
	count(invalid_o365_ou_000006) == 0
	machine_o365_ou_000006
	input.attest.o365_ou_000006_junk_email_protection_level == true
}

default na_o365_ou_000006 := false

na_o365_ou_000006 if input.attest.outlook_client_not_used == true

status_o365_ou_000006 := "Not_a_Finding" if pass_o365_ou_000006

else := "Not_Applicable" if na_o365_ou_000006

else := "Open" if count(missing_o365_ou_000006) > 0

else := "Open" if count(invalid_o365_ou_000006) > 0

else := "Open" if not machine_o365_ou_000006

else := "Not_Reviewed"

detail_o365_ou_000006 := "O365-OU-000006: Not_a_Finding" if pass_o365_ou_000006

else := "O365-OU-000006: Not_Applicable \u2014 the Outlook client is not used to access Office 365 email (OWA only): Not Applicable" if na_o365_ou_000006

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000006", concat(", ", missing_o365_ou_000006)]) if count(missing_o365_ou_000006) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000006", concat("; ", invalid_o365_ou_000006)]) if count(invalid_o365_ou_000006) > 0

else := sprintf("%s: check failed — %s", ["O365-OU-000006", "Outlook's Junk E-mail protection level was reviewed in the client and meets the check text for the system's mail filtering (No Automatic Filtering; High when not behind EEMSG, CBII or O365 EOP; at least Low when behind one)"]) if not machine_o365_ou_000006

else := "O365-OU-000006: Not_Reviewed \u2014 input.attest.o365_ou_000006_junk_email_protection_level must be true: Outlook's Junk E-mail protection level was reviewed in the client and meets the check text for the system's mail filtering (No Automatic Filtering; High when not behind EEMSG, CBII or O365 EOP; at least Low when behind one)"

finding_o365_ou_000006 := {
	"vuln_id": "V-223351",
	"stig_id": "O365-OU-000006",
	"severity": "CAT II",
	"rule_title": "The junk email protection level must be set to No Automatic Filtering.",
	"check_type": "attestation",
	"status": status_o365_ou_000006,
	"detail": detail_o365_ou_000006,
	"fix_text": "In Outlook, click Home tab >> Delete group >> Junk >> Junk E-mail Options. Set the Junk E-mail protection level to \"No Automatic Filtering\".",
}

# O365-OU-000007 | V-223352 | CAT II | machine
_m_o365_ou_000007(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "allowactivexoneoffforms") == 0
}

missing_o365_ou_000007 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000007 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "allowactivexoneoffforms", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000007 := false

machine_o365_ou_000007 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000007(h.registry)
	}
}

default pass_o365_ou_000007 := false

pass_o365_ou_000007 if {
	count(missing_o365_ou_000007) == 0
	count(invalid_o365_ou_000007) == 0
	machine_o365_ou_000007
}

status_o365_ou_000007 := "Not_a_Finding" if pass_o365_ou_000007

else := "Open" if count(missing_o365_ou_000007) > 0

else := "Open" if count(invalid_o365_ou_000007) > 0

else := "Open"

detail_o365_ou_000007 := "O365-OU-000007: Not_a_Finding" if pass_o365_ou_000007

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000007", concat(", ", missing_o365_ou_000007)]) if count(missing_o365_ou_000007) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000007", concat("; ", invalid_o365_ou_000007)]) if count(invalid_o365_ou_000007) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000007", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\allowactivexoneoffforms must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000007(h.registry)])])

finding_o365_ou_000007 := {
	"vuln_id": "V-223352",
	"stig_id": "O365-OU-000007",
	"severity": "CAT II",
	"rule_title": "Active X One-Off forms must only be enabled to load with Outlook Controls.",
	"check_type": "machine",
	"status": status_o365_ou_000007,
	"detail": detail_o365_ou_000007,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Allow Active X One Off Forms to \"Enabled\" \"Load only Outlook Controls\".",
}

# O365-OU-000008 | V-223353 | CAT II | machine
_m_o365_ou_000008(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook", "disallowattachmentcustomization") == 1
}

missing_o365_ou_000008 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook"])

invalid_o365_ou_000008 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook", "disallowattachmentcustomization", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000008 := false

machine_o365_ou_000008 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000008(h.registry)
	}
}

default pass_o365_ou_000008 := false

pass_o365_ou_000008 if {
	count(missing_o365_ou_000008) == 0
	count(invalid_o365_ou_000008) == 0
	machine_o365_ou_000008
}

status_o365_ou_000008 := "Not_a_Finding" if pass_o365_ou_000008

else := "Open" if count(missing_o365_ou_000008) > 0

else := "Open" if count(invalid_o365_ou_000008) > 0

else := "Open"

detail_o365_ou_000008 := "O365-OU-000008: Not_a_Finding" if pass_o365_ou_000008

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000008", concat(", ", missing_o365_ou_000008)]) if count(missing_o365_ou_000008) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000008", concat("; ", invalid_o365_ou_000008)]) if count(invalid_o365_ou_000008) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000008", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\disallowattachmentcustomization must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000008(h.registry)])])

finding_o365_ou_000008 := {
	"vuln_id": "V-223353",
	"stig_id": "O365-OU-000008",
	"severity": "CAT II",
	"rule_title": "Outlook must be configured to prevent users overriding attachment security settings.",
	"check_type": "machine",
	"status": status_o365_ou_000008,
	"detail": detail_o365_ou_000008,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Prevent users from customizing attachment security settings to \"Enabled\".",
}

# O365-OU-000009 | V-223354 | CAT II | machine
_m_o365_ou_000009(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\options\\mail", "Internet") == 0
}

missing_o365_ou_000009 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\options\\mail"])

invalid_o365_ou_000009 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\options\\mail", "Internet", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000009 := false

machine_o365_ou_000009 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000009(h.registry)
	}
}

default pass_o365_ou_000009 := false

pass_o365_ou_000009 if {
	count(missing_o365_ou_000009) == 0
	count(invalid_o365_ou_000009) == 0
	machine_o365_ou_000009
}

status_o365_ou_000009 := "Not_a_Finding" if pass_o365_ou_000009

else := "Open" if count(missing_o365_ou_000009) > 0

else := "Open" if count(invalid_o365_ou_000009) > 0

else := "Open"

detail_o365_ou_000009 := "O365-OU-000009: Not_a_Finding" if pass_o365_ou_000009

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000009", concat(", ", missing_o365_ou_000009)]) if count(missing_o365_ou_000009) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000009", concat("; ", invalid_o365_ou_000009)]) if count(invalid_o365_ou_000009) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000009", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\options\\mail\\Internet must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000009(h.registry)])])

finding_o365_ou_000009 := {
	"vuln_id": "V-223354",
	"stig_id": "O365-OU-000009",
	"severity": "CAT II",
	"rule_title": "Internet must not be included in Safe Zone for picture download in Outlook.",
	"check_type": "machine",
	"status": status_o365_ou_000009,
	"detail": detail_o365_ou_000009,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Automatic Picture Download Settings >> Include Internet in Safe Zones for Automatic Picture Download to \"Disabled\".",
}

# O365-OU-000010 | V-223355 | CAT II | machine
_m_o365_ou_000010(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "publishtogaldisabled") == 1
}

missing_o365_ou_000010 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000010 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "publishtogaldisabled", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000010 := false

machine_o365_ou_000010 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000010(h.registry)
	}
}

default pass_o365_ou_000010 := false

pass_o365_ou_000010 if {
	count(missing_o365_ou_000010) == 0
	count(invalid_o365_ou_000010) == 0
	machine_o365_ou_000010
}

status_o365_ou_000010 := "Not_a_Finding" if pass_o365_ou_000010

else := "Open" if count(missing_o365_ou_000010) > 0

else := "Open" if count(invalid_o365_ou_000010) > 0

else := "Open"

detail_o365_ou_000010 := "O365-OU-000010: Not_a_Finding" if pass_o365_ou_000010

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000010", concat(", ", missing_o365_ou_000010)]) if count(missing_o365_ou_000010) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000010", concat("; ", invalid_o365_ou_000010)]) if count(invalid_o365_ou_000010) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000010", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\publishtogaldisabled must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000010(h.registry)])])

finding_o365_ou_000010 := {
	"vuln_id": "V-223355",
	"stig_id": "O365-OU-000010",
	"severity": "CAT II",
	"rule_title": "The Publish to Global Address List (GAL) button must be disabled in Outlook.",
	"check_type": "machine",
	"status": status_o365_ou_000010,
	"detail": detail_o365_ou_000010,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Cryptography >> Do not display 'Publish to GAL' button to \"Enabled\".",
}

# O365-OU-000011 | V-223356 | CAT II | machine
# Check text: bound: 168 or above.
_m_o365_ou_000011(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "minenckey") >= 168
}

missing_o365_ou_000011 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000011 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "minenckey", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000011 := false

machine_o365_ou_000011 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000011(h.registry)
	}
}

default pass_o365_ou_000011 := false

pass_o365_ou_000011 if {
	count(missing_o365_ou_000011) == 0
	count(invalid_o365_ou_000011) == 0
	machine_o365_ou_000011
}

status_o365_ou_000011 := "Not_a_Finding" if pass_o365_ou_000011

else := "Open" if count(missing_o365_ou_000011) > 0

else := "Open" if count(invalid_o365_ou_000011) > 0

else := "Open"

detail_o365_ou_000011 := "O365-OU-000011: Not_a_Finding" if pass_o365_ou_000011

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000011", concat(", ", missing_o365_ou_000011)]) if count(missing_o365_ou_000011) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000011", concat("; ", invalid_o365_ou_000011)]) if count(invalid_o365_ou_000011) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000011", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\minenckey must be REG_DWORD 168 or above", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000011(h.registry)])])

finding_o365_ou_000011 := {
	"vuln_id": "V-223356",
	"stig_id": "O365-OU-000011",
	"severity": "CAT II",
	"rule_title": "The minimum encryption key length in Outlook must be at least 168.",
	"check_type": "machine",
	"status": status_o365_ou_000011,
	"detail": detail_o365_ou_000011,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Cryptography >> Minimum encryption settings to \"Enabled\"and a Minimum key size (in bits) of \"168\" or above.",
}

# O365-OU-000012 | V-223357 | CAT II | machine
_m_o365_ou_000012(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "warnaboutinvalid") == 1
}

missing_o365_ou_000012 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000012 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "warnaboutinvalid", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000012 := false

machine_o365_ou_000012 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000012(h.registry)
	}
}

default pass_o365_ou_000012 := false

pass_o365_ou_000012 if {
	count(missing_o365_ou_000012) == 0
	count(invalid_o365_ou_000012) == 0
	machine_o365_ou_000012
}

status_o365_ou_000012 := "Not_a_Finding" if pass_o365_ou_000012

else := "Open" if count(missing_o365_ou_000012) > 0

else := "Open" if count(invalid_o365_ou_000012) > 0

else := "Open"

detail_o365_ou_000012 := "O365-OU-000012: Not_a_Finding" if pass_o365_ou_000012

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000012", concat(", ", missing_o365_ou_000012)]) if count(missing_o365_ou_000012) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000012", concat("; ", invalid_o365_ou_000012)]) if count(invalid_o365_ou_000012) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000012", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\warnaboutinvalid must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000012(h.registry)])])

finding_o365_ou_000012 := {
	"vuln_id": "V-223357",
	"stig_id": "O365-OU-000012",
	"severity": "CAT II",
	"rule_title": "The warning about invalid digital signatures must be enabled to warn Outlook users.",
	"check_type": "machine",
	"status": status_o365_ou_000012,
	"detail": detail_o365_ou_000012,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Cryptography >> Signature Warning to \"Enabled\" \"Always warn about invalid signatures\".",
}

# O365-OU-000013 | V-223358 | CAT II | machine
_m_o365_ou_000013(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "usecrlchasing") == 1
}

missing_o365_ou_000013 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000013 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "usecrlchasing", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000013 := false

machine_o365_ou_000013 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000013(h.registry)
	}
}

default pass_o365_ou_000013 := false

pass_o365_ou_000013 if {
	count(missing_o365_ou_000013) == 0
	count(invalid_o365_ou_000013) == 0
	machine_o365_ou_000013
}

status_o365_ou_000013 := "Not_a_Finding" if pass_o365_ou_000013

else := "Open" if count(missing_o365_ou_000013) > 0

else := "Open" if count(invalid_o365_ou_000013) > 0

else := "Open"

detail_o365_ou_000013 := "O365-OU-000013: Not_a_Finding" if pass_o365_ou_000013

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000013", concat(", ", missing_o365_ou_000013)]) if count(missing_o365_ou_000013) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000013", concat("; ", invalid_o365_ou_000013)]) if count(invalid_o365_ou_000013) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000013", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\usecrlchasing must be REG_DWORD 1", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000013(h.registry)])])

finding_o365_ou_000013 := {
	"vuln_id": "V-223358",
	"stig_id": "O365-OU-000013",
	"severity": "CAT II",
	"rule_title": "Outlook must be configured to allow retrieving of Certificate Revocation Lists (CRLs) always when online.",
	"check_type": "machine",
	"status": status_o365_ou_000013,
	"detail": detail_o365_ou_000013,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Cryptography >> Signature Status dialog box >> Retrieving CRLs (Certificate Revocation Lists) to \"Enabled\" \"When online always retrieve the CRL\".",
}

# O365-OU-000014 | V-223359 | CAT II | machine
_m_o365_ou_000014(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "adminsecuritymode") == 3
}

missing_o365_ou_000014 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000014 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "adminsecuritymode", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000014 := false

machine_o365_ou_000014 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000014(h.registry)
	}
}

default pass_o365_ou_000014 := false

pass_o365_ou_000014 if {
	count(missing_o365_ou_000014) == 0
	count(invalid_o365_ou_000014) == 0
	machine_o365_ou_000014
}

status_o365_ou_000014 := "Not_a_Finding" if pass_o365_ou_000014

else := "Open" if count(missing_o365_ou_000014) > 0

else := "Open" if count(invalid_o365_ou_000014) > 0

else := "Open"

detail_o365_ou_000014 := "O365-OU-000014: Not_a_Finding" if pass_o365_ou_000014

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000014", concat(", ", missing_o365_ou_000014)]) if count(missing_o365_ou_000014) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000014", concat("; ", invalid_o365_ou_000014)]) if count(invalid_o365_ou_000014) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000014", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\adminsecuritymode must be REG_DWORD 3", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000014(h.registry)])])

finding_o365_ou_000014 := {
	"vuln_id": "V-223359",
	"stig_id": "O365-OU-000014",
	"severity": "CAT II",
	"rule_title": "The Outlook Security Mode must be enabled to always use the Outlook Security Group Policy.",
	"check_type": "machine",
	"status": status_o365_ou_000014,
	"detail": detail_o365_ou_000014,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Security Form Settings >> Outlook Security Mode to \"Enabled (Use Outlook Security Group Policy)\".",
}

# O365-OU-000015 | V-223360 | CAT II | machine
_m_o365_ou_000015(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "allowuserstolowerattachments") == 0
}

missing_o365_ou_000015 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000015 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "allowuserstolowerattachments", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000015 := false

machine_o365_ou_000015 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000015(h.registry)
	}
}

default pass_o365_ou_000015 := false

pass_o365_ou_000015 if {
	count(missing_o365_ou_000015) == 0
	count(invalid_o365_ou_000015) == 0
	machine_o365_ou_000015
}

status_o365_ou_000015 := "Not_a_Finding" if pass_o365_ou_000015

else := "Open" if count(missing_o365_ou_000015) > 0

else := "Open" if count(invalid_o365_ou_000015) > 0

else := "Open"

detail_o365_ou_000015 := "O365-OU-000015: Not_a_Finding" if pass_o365_ou_000015

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000015", concat(", ", missing_o365_ou_000015)]) if count(missing_o365_ou_000015) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000015", concat("; ", invalid_o365_ou_000015)]) if count(invalid_o365_ou_000015) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000015", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\allowuserstolowerattachments must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000015(h.registry)])])

finding_o365_ou_000015 := {
	"vuln_id": "V-223360",
	"stig_id": "O365-OU-000015",
	"severity": "CAT II",
	"rule_title": "The ability to demote attachments from Level 2 to Level 1 must be disabled.",
	"check_type": "machine",
	"status": status_o365_ou_000015,
	"detail": detail_o365_ou_000015,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Security Form Settings >> Attachment Security >> Allow users to demote attachments to Level 2 to \"Disabled\".",
}

# O365-OU-000016 | V-223361 | CAT II | machine
_m_o365_ou_000016(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "ShowLevel1Attach") == 0
}

missing_o365_ou_000016 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000016 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "ShowLevel1Attach", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000016 := false

machine_o365_ou_000016 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000016(h.registry)
	}
}

default pass_o365_ou_000016 := false

pass_o365_ou_000016 if {
	count(missing_o365_ou_000016) == 0
	count(invalid_o365_ou_000016) == 0
	machine_o365_ou_000016
}

status_o365_ou_000016 := "Not_a_Finding" if pass_o365_ou_000016

else := "Open" if count(missing_o365_ou_000016) > 0

else := "Open" if count(invalid_o365_ou_000016) > 0

else := "Open"

detail_o365_ou_000016 := "O365-OU-000016: Not_a_Finding" if pass_o365_ou_000016

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000016", concat(", ", missing_o365_ou_000016)]) if count(missing_o365_ou_000016) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000016", concat("; ", invalid_o365_ou_000016)]) if count(invalid_o365_ou_000016) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000016", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\ShowLevel1Attach must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000016(h.registry)])])

finding_o365_ou_000016 := {
	"vuln_id": "V-223361",
	"stig_id": "O365-OU-000016",
	"severity": "CAT II",
	"rule_title": "The display of Level 1 attachments must be disabled in Outlook.",
	"check_type": "machine",
	"status": status_o365_ou_000016,
	"detail": detail_o365_ou_000016,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Security Form Settings >> Attachment Security \"Display Level 1 attachments\" to \"Disabled\".",
}

# O365-OU-000017 | V-223362 | CAT II | machine
# Check text: the key existing is the finding.
_m_o365_ou_000017(reg) if {
	lib.key_absent(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security\\fileextensionsremovelevel1")
}

missing_o365_ou_000017 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security\\fileextensionsremovelevel1"])

invalid_o365_ou_000017 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some p in ["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security\\fileextensionsremovelevel1"]; some m in lib.key_problems(h.registry, p)]

default machine_o365_ou_000017 := false

machine_o365_ou_000017 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000017(h.registry)
	}
}

default pass_o365_ou_000017 := false

pass_o365_ou_000017 if {
	count(missing_o365_ou_000017) == 0
	count(invalid_o365_ou_000017) == 0
	machine_o365_ou_000017
}

status_o365_ou_000017 := "Not_a_Finding" if pass_o365_ou_000017

else := "Open" if count(missing_o365_ou_000017) > 0

else := "Open" if count(invalid_o365_ou_000017) > 0

else := "Open"

detail_o365_ou_000017 := "O365-OU-000017: Not_a_Finding" if pass_o365_ou_000017

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000017", concat(", ", missing_o365_ou_000017)]) if count(missing_o365_ou_000017) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000017", concat("; ", invalid_o365_ou_000017)]) if count(invalid_o365_ou_000017) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000017", "the key HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security\\fileextensionsremovelevel1 must not exist", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000017(h.registry)])])

finding_o365_ou_000017 := {
	"vuln_id": "V-223362",
	"stig_id": "O365-OU-000017",
	"severity": "CAT II",
	"rule_title": "Level 1 file attachments must be blocked from being delivered.",
	"check_type": "machine",
	"status": status_o365_ou_000017,
	"detail": detail_o365_ou_000017,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Security Form Settings >> Attachment Security >> Remove file extensions blocked as Level 1 to \"Disabled\".",
}

# O365-OU-000018 | V-223363 | CAT II | machine
# Check text: the key existing is the finding.
_m_o365_ou_000018(reg) if {
	lib.key_absent(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security\\fileextensionsremovelevel2")
}

missing_o365_ou_000018 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security\\fileextensionsremovelevel2"])

invalid_o365_ou_000018 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some p in ["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security\\fileextensionsremovelevel2"]; some m in lib.key_problems(h.registry, p)]

default machine_o365_ou_000018 := false

machine_o365_ou_000018 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000018(h.registry)
	}
}

default pass_o365_ou_000018 := false

pass_o365_ou_000018 if {
	count(missing_o365_ou_000018) == 0
	count(invalid_o365_ou_000018) == 0
	machine_o365_ou_000018
}

status_o365_ou_000018 := "Not_a_Finding" if pass_o365_ou_000018

else := "Open" if count(missing_o365_ou_000018) > 0

else := "Open" if count(invalid_o365_ou_000018) > 0

else := "Open"

detail_o365_ou_000018 := "O365-OU-000018: Not_a_Finding" if pass_o365_ou_000018

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000018", concat(", ", missing_o365_ou_000018)]) if count(missing_o365_ou_000018) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000018", concat("; ", invalid_o365_ou_000018)]) if count(invalid_o365_ou_000018) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000018", "the key HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security\\fileextensionsremovelevel2 must not exist", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000018(h.registry)])])

finding_o365_ou_000018 := {
	"vuln_id": "V-223363",
	"stig_id": "O365-OU-000018",
	"severity": "CAT II",
	"rule_title": "Level 2 file attachments must be blocked from being delivered.",
	"check_type": "machine",
	"status": status_o365_ou_000018,
	"detail": detail_o365_ou_000018,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Security Form Settings >> Attachment Security >> Remove file extensions blocked as Level 2 to \"Disabled\".",
}

# O365-OU-000019 | V-223364 | CAT II | machine
_m_o365_ou_000019(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "EnableOneOffFormScripts") == 0
}

missing_o365_ou_000019 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000019 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "EnableOneOffFormScripts", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000019 := false

machine_o365_ou_000019 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000019(h.registry)
	}
}

default pass_o365_ou_000019 := false

pass_o365_ou_000019 if {
	count(missing_o365_ou_000019) == 0
	count(invalid_o365_ou_000019) == 0
	machine_o365_ou_000019
}

status_o365_ou_000019 := "Not_a_Finding" if pass_o365_ou_000019

else := "Open" if count(missing_o365_ou_000019) > 0

else := "Open" if count(invalid_o365_ou_000019) > 0

else := "Open"

detail_o365_ou_000019 := "O365-OU-000019: Not_a_Finding" if pass_o365_ou_000019

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000019", concat(", ", missing_o365_ou_000019)]) if count(missing_o365_ou_000019) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000019", concat("; ", invalid_o365_ou_000019)]) if count(invalid_o365_ou_000019) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000019", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\EnableOneOffFormScripts must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000019(h.registry)])])

finding_o365_ou_000019 := {
	"vuln_id": "V-223364",
	"stig_id": "O365-OU-000019",
	"severity": "CAT II",
	"rule_title": "Outlook must be configured to not run scripts in forms in which the script and the layout are contained within the message.",
	"check_type": "machine",
	"status": status_o365_ou_000019,
	"detail": detail_o365_ou_000019,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Security Form Settings >> Custom Form Security \"Allow scripts in one-off Outlook forms\" to \"Disabled\".",
}

# O365-OU-000020 | V-223365 | CAT II | machine
_m_o365_ou_000020(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "promptoomcustomaction") == 0
}

missing_o365_ou_000020 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000020 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "promptoomcustomaction", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000020 := false

machine_o365_ou_000020 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000020(h.registry)
	}
}

default pass_o365_ou_000020 := false

pass_o365_ou_000020 if {
	count(missing_o365_ou_000020) == 0
	count(invalid_o365_ou_000020) == 0
	machine_o365_ou_000020
}

status_o365_ou_000020 := "Not_a_Finding" if pass_o365_ou_000020

else := "Open" if count(missing_o365_ou_000020) > 0

else := "Open" if count(invalid_o365_ou_000020) > 0

else := "Open"

detail_o365_ou_000020 := "O365-OU-000020: Not_a_Finding" if pass_o365_ou_000020

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000020", concat(", ", missing_o365_ou_000020)]) if count(missing_o365_ou_000020) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000020", concat("; ", invalid_o365_ou_000020)]) if count(invalid_o365_ou_000020) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000020", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\promptoomcustomaction must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000020(h.registry)])])

finding_o365_ou_000020 := {
	"vuln_id": "V-223365",
	"stig_id": "O365-OU-000020",
	"severity": "CAT II",
	"rule_title": "When a custom action is executed that uses the Outlook object model, Outlook must automatically deny it.",
	"check_type": "machine",
	"status": status_o365_ou_000020,
	"detail": detail_o365_ou_000020,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Security Form Settings >> Custom Form Setting >> Set Outlook object model custom actions execution prompt to \"Enabled\" and select \"Automatically Deny\".",
}

# O365-OU-000021 | V-223366 | CAT II | machine
_m_o365_ou_000021(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "promptoomaddressbookaccess") == 0
}

missing_o365_ou_000021 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000021 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "promptoomaddressbookaccess", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000021 := false

machine_o365_ou_000021 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000021(h.registry)
	}
}

default pass_o365_ou_000021 := false

pass_o365_ou_000021 if {
	count(missing_o365_ou_000021) == 0
	count(invalid_o365_ou_000021) == 0
	machine_o365_ou_000021
}

status_o365_ou_000021 := "Not_a_Finding" if pass_o365_ou_000021

else := "Open" if count(missing_o365_ou_000021) > 0

else := "Open" if count(invalid_o365_ou_000021) > 0

else := "Open"

detail_o365_ou_000021 := "O365-OU-000021: Not_a_Finding" if pass_o365_ou_000021

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000021", concat(", ", missing_o365_ou_000021)]) if count(missing_o365_ou_000021) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000021", concat("; ", invalid_o365_ou_000021)]) if count(invalid_o365_ou_000021) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000021", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\promptoomaddressbookaccess must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000021(h.registry)])])

finding_o365_ou_000021 := {
	"vuln_id": "V-223366",
	"stig_id": "O365-OU-000021",
	"severity": "CAT II",
	"rule_title": "When an untrusted program attempts to programmatically access an Address Book using the Outlook object model, Outlook must automatically deny it.",
	"check_type": "machine",
	"status": status_o365_ou_000021,
	"detail": detail_o365_ou_000021,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Security Form Settings >> Programmatic Security >> Configure Outlook object model prompt when accessing an address book to \"Enabled (Automatically Deny)\".",
}

# O365-OU-000022 | V-223367 | CAT II | machine
_m_o365_ou_000022(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "PromptOOMFormulaAccess") == 0
}

missing_o365_ou_000022 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000022 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "PromptOOMFormulaAccess", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000022 := false

machine_o365_ou_000022 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000022(h.registry)
	}
}

default pass_o365_ou_000022 := false

pass_o365_ou_000022 if {
	count(missing_o365_ou_000022) == 0
	count(invalid_o365_ou_000022) == 0
	machine_o365_ou_000022
}

status_o365_ou_000022 := "Not_a_Finding" if pass_o365_ou_000022

else := "Open" if count(missing_o365_ou_000022) > 0

else := "Open" if count(invalid_o365_ou_000022) > 0

else := "Open"

detail_o365_ou_000022 := "O365-OU-000022: Not_a_Finding" if pass_o365_ou_000022

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000022", concat(", ", missing_o365_ou_000022)]) if count(missing_o365_ou_000022) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000022", concat("; ", invalid_o365_ou_000022)]) if count(invalid_o365_ou_000022) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000022", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\PromptOOMFormulaAccess must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000022(h.registry)])])

finding_o365_ou_000022 := {
	"vuln_id": "V-223367",
	"stig_id": "O365-OU-000022",
	"severity": "CAT II",
	"rule_title": "When a user designs a custom form in Outlook and attempts to bind an Address Information field to a combination or formula custom field, Outlook must automatically deny it.",
	"check_type": "machine",
	"status": status_o365_ou_000022,
	"detail": detail_o365_ou_000022,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Security Form Settings >> Programmatic Security >> Configure Outlook object model prompt When accessing the Formula property of a UserProperty object to \"Enabled (Automatically Deny)\".",
}

# O365-OU-000023 | V-223368 | CAT II | machine
_m_o365_ou_000023(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "promptoomsaveas") == 0
}

missing_o365_ou_000023 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000023 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "promptoomsaveas", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000023 := false

machine_o365_ou_000023 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000023(h.registry)
	}
}

default pass_o365_ou_000023 := false

pass_o365_ou_000023 if {
	count(missing_o365_ou_000023) == 0
	count(invalid_o365_ou_000023) == 0
	machine_o365_ou_000023
}

status_o365_ou_000023 := "Not_a_Finding" if pass_o365_ou_000023

else := "Open" if count(missing_o365_ou_000023) > 0

else := "Open" if count(invalid_o365_ou_000023) > 0

else := "Open"

detail_o365_ou_000023 := "O365-OU-000023: Not_a_Finding" if pass_o365_ou_000023

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000023", concat(", ", missing_o365_ou_000023)]) if count(missing_o365_ou_000023) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000023", concat("; ", invalid_o365_ou_000023)]) if count(invalid_o365_ou_000023) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000023", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\promptoomsaveas must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000023(h.registry)])])

finding_o365_ou_000023 := {
	"vuln_id": "V-223368",
	"stig_id": "O365-OU-000023",
	"severity": "CAT II",
	"rule_title": "When an untrusted program attempts to use the Save As command to programmatically save an item, Outlook must automatically deny it.",
	"check_type": "machine",
	"status": status_o365_ou_000023,
	"detail": detail_o365_ou_000023,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Security Form Settings >> Programmatic Security >> Configure Outlook object model prompt when executing Save As to \"Enabled (Automatically Deny)\".",
}

# O365-OU-000024 | V-223369 | CAT II | machine
_m_o365_ou_000024(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "promptoomaddressinformationaccess") == 0
}

missing_o365_ou_000024 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000024 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "promptoomaddressinformationaccess", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000024 := false

machine_o365_ou_000024 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000024(h.registry)
	}
}

default pass_o365_ou_000024 := false

pass_o365_ou_000024 if {
	count(missing_o365_ou_000024) == 0
	count(invalid_o365_ou_000024) == 0
	machine_o365_ou_000024
}

status_o365_ou_000024 := "Not_a_Finding" if pass_o365_ou_000024

else := "Open" if count(missing_o365_ou_000024) > 0

else := "Open" if count(invalid_o365_ou_000024) > 0

else := "Open"

detail_o365_ou_000024 := "O365-OU-000024: Not_a_Finding" if pass_o365_ou_000024

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000024", concat(", ", missing_o365_ou_000024)]) if count(missing_o365_ou_000024) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000024", concat("; ", invalid_o365_ou_000024)]) if count(invalid_o365_ou_000024) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000024", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\promptoomaddressinformationaccess must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000024(h.registry)])])

finding_o365_ou_000024 := {
	"vuln_id": "V-223369",
	"stig_id": "O365-OU-000024",
	"severity": "CAT II",
	"rule_title": "When an untrusted program attempts to gain access to a recipient field, such as the, To: field, using the Outlook object model, Outlook must automatically deny it.",
	"check_type": "machine",
	"status": status_o365_ou_000024,
	"detail": detail_o365_ou_000024,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Security Form Settings >> Programmatic Security >> Configure Outlook object model prompt when reading address information to \"Enabled (Automatically Deny)\".",
}

# O365-OU-000025 | V-223370 | CAT II | machine
_m_o365_ou_000025(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "promptoommeetingtaskrequestresponse") == 0
}

missing_o365_ou_000025 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000025 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "promptoommeetingtaskrequestresponse", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000025 := false

machine_o365_ou_000025 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000025(h.registry)
	}
}

default pass_o365_ou_000025 := false

pass_o365_ou_000025 if {
	count(missing_o365_ou_000025) == 0
	count(invalid_o365_ou_000025) == 0
	machine_o365_ou_000025
}

status_o365_ou_000025 := "Not_a_Finding" if pass_o365_ou_000025

else := "Open" if count(missing_o365_ou_000025) > 0

else := "Open" if count(invalid_o365_ou_000025) > 0

else := "Open"

detail_o365_ou_000025 := "O365-OU-000025: Not_a_Finding" if pass_o365_ou_000025

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000025", concat(", ", missing_o365_ou_000025)]) if count(missing_o365_ou_000025) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000025", concat("; ", invalid_o365_ou_000025)]) if count(invalid_o365_ou_000025) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000025", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\promptoommeetingtaskrequestresponse must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000025(h.registry)])])

finding_o365_ou_000025 := {
	"vuln_id": "V-223370",
	"stig_id": "O365-OU-000025",
	"severity": "CAT II",
	"rule_title": "When an untrusted program attempts to programmatically send e-mail in Outlook using the Response method of a task or meeting request, Outlook must automatically deny it.",
	"check_type": "machine",
	"status": status_o365_ou_000025,
	"detail": detail_o365_ou_000025,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Security Form Settings >> Programmatic Security >> Configure Outlook object model prompt when responding to meeting and task requests to \"Enabled (Automatically Deny)\".",
}

# O365-OU-000026 | V-223371 | CAT II | machine
_m_o365_ou_000026(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "promptoomsend") == 0
}

missing_o365_ou_000026 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000026 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "promptoomsend", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000026 := false

machine_o365_ou_000026 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000026(h.registry)
	}
}

default pass_o365_ou_000026 := false

pass_o365_ou_000026 if {
	count(missing_o365_ou_000026) == 0
	count(invalid_o365_ou_000026) == 0
	machine_o365_ou_000026
}

status_o365_ou_000026 := "Not_a_Finding" if pass_o365_ou_000026

else := "Open" if count(missing_o365_ou_000026) > 0

else := "Open" if count(invalid_o365_ou_000026) > 0

else := "Open"

detail_o365_ou_000026 := "O365-OU-000026: Not_a_Finding" if pass_o365_ou_000026

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000026", concat(", ", missing_o365_ou_000026)]) if count(missing_o365_ou_000026) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000026", concat("; ", invalid_o365_ou_000026)]) if count(invalid_o365_ou_000026) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000026", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\promptoomsend must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000026(h.registry)])])

finding_o365_ou_000026 := {
	"vuln_id": "V-223371",
	"stig_id": "O365-OU-000026",
	"severity": "CAT II",
	"rule_title": "When an untrusted program attempts to send e-mail programmatically using the Outlook object model, Outlook must automatically deny it.",
	"check_type": "machine",
	"status": status_o365_ou_000026,
	"detail": detail_o365_ou_000026,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Security Form Settings >> Programmatic Security >> Configure Outlook object model prompt when sending mail to \"Enabled (Automatically Deny)\".",
}

# O365-OU-000027 | V-223372 | CAT II | machine
_m_o365_ou_000027(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\options\\mail", "JunkMailEnableLinks") == 0
}

missing_o365_ou_000027 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\options\\mail"])

invalid_o365_ou_000027 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\options\\mail", "JunkMailEnableLinks", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000027 := false

machine_o365_ou_000027 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000027(h.registry)
	}
}

default pass_o365_ou_000027 := false

pass_o365_ou_000027 if {
	count(missing_o365_ou_000027) == 0
	count(invalid_o365_ou_000027) == 0
	machine_o365_ou_000027
}

status_o365_ou_000027 := "Not_a_Finding" if pass_o365_ou_000027

else := "Open" if count(missing_o365_ou_000027) > 0

else := "Open" if count(invalid_o365_ou_000027) > 0

else := "Open"

detail_o365_ou_000027 := "O365-OU-000027: Not_a_Finding" if pass_o365_ou_000027

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000027", concat(", ", missing_o365_ou_000027)]) if count(missing_o365_ou_000027) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000027", concat("; ", invalid_o365_ou_000027)]) if count(invalid_o365_ou_000027) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000027", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\options\\mail\\JunkMailEnableLinks must be REG_DWORD 0", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000027(h.registry)])])

finding_o365_ou_000027 := {
	"vuln_id": "V-223372",
	"stig_id": "O365-OU-000027",
	"severity": "CAT II",
	"rule_title": "Outlook must be configured to not allow hyperlinks in suspected phishing messages.",
	"check_type": "machine",
	"status": status_o365_ou_000027,
	"detail": detail_o365_ou_000027,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Trust Center \"Allow hyperlinks in suspected phishing e-mail messages\" to \"Disabled\".",
}

# O365-OU-000028 | V-223373 | CAT II | machine
_m_o365_ou_000028(reg) if {
	lib.dword(reg, "HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "level") == 3
}

missing_o365_ou_000028 := lib.missing_hkcu(["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security"])

invalid_o365_ou_000028 := [sprintf("user hive %v: %s", [h.sid, m]) | some h in input.user_hives; some r in [["HKCU\\software\\policies\\microsoft\\office\\16.0\\outlook\\security", "level", "dword"]]; some m in lib.read_problems(h.registry, r[0], r[1], r[2])]

default machine_o365_ou_000028 := false

machine_o365_ou_000028 if {
	lib.hives_listed
	every h in input.user_hives {
		_m_o365_ou_000028(h.registry)
	}
}

default pass_o365_ou_000028 := false

pass_o365_ou_000028 if {
	count(missing_o365_ou_000028) == 0
	count(invalid_o365_ou_000028) == 0
	machine_o365_ou_000028
}

status_o365_ou_000028 := "Not_a_Finding" if pass_o365_ou_000028

else := "Open" if count(missing_o365_ou_000028) > 0

else := "Open" if count(invalid_o365_ou_000028) > 0

else := "Open"

detail_o365_ou_000028 := "O365-OU-000028: Not_a_Finding" if pass_o365_ou_000028

else := sprintf("%s: evidence missing — %s not collected", ["O365-OU-000028", concat(", ", missing_o365_ou_000028)]) if count(missing_o365_ou_000028) > 0

else := sprintf("%s: evidence invalid — %s", ["O365-OU-000028", concat("; ", invalid_o365_ou_000028)]) if count(invalid_o365_ou_000028) > 0

else := sprintf("%s: check failed — %s (failing user hives: %s)", ["O365-OU-000028", "HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\outlook\\security\\level must be REG_DWORD 3", concat(", ", [sprintf("%v", [h.sid]) | some h in input.user_hives; not _m_o365_ou_000028(h.registry)])])

finding_o365_ou_000028 := {
	"vuln_id": "V-223373",
	"stig_id": "O365-OU-000028",
	"severity": "CAT II",
	"rule_title": "The Security Level for macros in Outlook must be configured to Warn for signed and disable unsigned.",
	"check_type": "machine",
	"status": status_o365_ou_000028,
	"detail": detail_o365_ou_000028,
	"fix_text": "Set the policy value for User Configuration >> Administrative Templates >> Microsoft Outlook 2016 >> Security >> Trust Center >> Security setting for macros must to \"Enabled: Warn for signed, disable unsigned\".",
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
	not type_name(v) in {"boolean"}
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
	"user_hives[].registry[]": {"O365-OU-000001", "O365-OU-000002", "O365-OU-000003", "O365-OU-000004", "O365-OU-000005", "O365-OU-000007", "O365-OU-000008", "O365-OU-000009", "O365-OU-000010", "O365-OU-000011", "O365-OU-000012", "O365-OU-000013", "O365-OU-000014", "O365-OU-000015", "O365-OU-000016", "O365-OU-000017", "O365-OU-000018", "O365-OU-000019", "O365-OU-000020", "O365-OU-000021", "O365-OU-000022", "O365-OU-000023", "O365-OU-000024", "O365-OU-000025", "O365-OU-000026", "O365-OU-000027", "O365-OU-000028"},
	"user_hives[].registry[].exists": {"O365-OU-000001", "O365-OU-000002", "O365-OU-000003", "O365-OU-000004", "O365-OU-000005", "O365-OU-000007", "O365-OU-000008", "O365-OU-000009", "O365-OU-000010", "O365-OU-000011", "O365-OU-000012", "O365-OU-000013", "O365-OU-000014", "O365-OU-000015", "O365-OU-000016", "O365-OU-000017", "O365-OU-000018", "O365-OU-000019", "O365-OU-000020", "O365-OU-000021", "O365-OU-000022", "O365-OU-000023", "O365-OU-000024", "O365-OU-000025", "O365-OU-000026", "O365-OU-000027", "O365-OU-000028"},
	"user_hives[].registry[].values": {"O365-OU-000001", "O365-OU-000002", "O365-OU-000003", "O365-OU-000004", "O365-OU-000005", "O365-OU-000007", "O365-OU-000008", "O365-OU-000009", "O365-OU-000010", "O365-OU-000011", "O365-OU-000012", "O365-OU-000013", "O365-OU-000014", "O365-OU-000015", "O365-OU-000016", "O365-OU-000017", "O365-OU-000018", "O365-OU-000019", "O365-OU-000020", "O365-OU-000021", "O365-OU-000022", "O365-OU-000023", "O365-OU-000024", "O365-OU-000025", "O365-OU-000026", "O365-OU-000027", "O365-OU-000028"},
	"user_hives[].registry[].values[]": {"O365-OU-000001", "O365-OU-000002", "O365-OU-000003", "O365-OU-000004", "O365-OU-000005", "O365-OU-000007", "O365-OU-000008", "O365-OU-000009", "O365-OU-000010", "O365-OU-000011", "O365-OU-000012", "O365-OU-000013", "O365-OU-000014", "O365-OU-000015", "O365-OU-000016", "O365-OU-000017", "O365-OU-000018", "O365-OU-000019", "O365-OU-000020", "O365-OU-000021", "O365-OU-000022", "O365-OU-000023", "O365-OU-000024", "O365-OU-000025", "O365-OU-000026", "O365-OU-000027", "O365-OU-000028"},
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
		finding_o365_ou_000001,
		finding_o365_ou_000002,
		finding_o365_ou_000003,
		finding_o365_ou_000004,
		finding_o365_ou_000005,
		finding_o365_ou_000006,
		finding_o365_ou_000007,
		finding_o365_ou_000008,
		finding_o365_ou_000009,
		finding_o365_ou_000010,
		finding_o365_ou_000011,
		finding_o365_ou_000012,
		finding_o365_ou_000013,
		finding_o365_ou_000014,
		finding_o365_ou_000015,
		finding_o365_ou_000016,
		finding_o365_ou_000017,
		finding_o365_ou_000018,
		finding_o365_ou_000019,
		finding_o365_ou_000020,
		finding_o365_ou_000021,
		finding_o365_ou_000022,
		finding_o365_ou_000023,
		finding_o365_ou_000024,
		finding_o365_ou_000025,
		finding_o365_ou_000026,
		finding_o365_ou_000027,
		finding_o365_ou_000028,
	]
]
