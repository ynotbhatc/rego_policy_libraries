# METADATA
# title: "DISA STIG — MS SQL Server 2016 Instance Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_ms_sql_2016
#   source: disa
#   domains: [database, mssql]
#   coverage:
#     checks: 13
#     cited: 13
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.4.2
package stig.ms_sql_2016.core

# DISA STIG — MS SQL Server 2016 Instance Security Technical Implementation Guide
# V3R6 | Release: 6 Benchmark Date: 05 Jan 2026
# 13 rules (all CAT I + selected CAT II); IDs/severities/titles
# verified against the July 2026 SRG-STIG library XCCDF on 2026-09-03; re-stamped from the
# October 2026 SRG-STIG library XCCDF on 2026-12-25.
# Organizational rules are explicit attestation booleans — named for what
# a human verified, never silently passed. Input contract:
#   input.sql.*                        : instance facts + attestation booleans
# CALLER ATTESTATIONS (2026-12-25 validation, finding 46): the rules below read one boolean the caller
# sets after its own review; the module does not evaluate the check's query, registry value or setting
# for them, so a pass is the caller's judgment, not evidence. Rules that read the value the check
# queries: SQL6-D0-008300, SQL6-D0-016200.
#   SQL6-D0-003700, SQL6-D0-003900, SQL6-D0-006700, SQL6-D0-007900, SQL6-D0-008200, SQL6-D0-008400, SQL6-D0-008700, SQL6-D0-009500, SQL6-D0-018100, SQL6-D0-018200, SQL6-D0-018300

import rego.v1

# a SCHANNEL protocol key holds the check's DisabledByDefault and Enabled DWORDs under both its
# Client and Server subkeys (an absent key or value is a finding)
_schannel_ok(proto, disabled_by_default, enabled) if {
	every side in ["Client", "Server"] {
		k := input.registry[concat("\\", ["HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols", proto, side])]
		k.DisabledByDefault == disabled_by_default
		k.Enabled == enabled
	}
}

# SQL6-D0-003700 | V-213930 | CAT I
default r_sql6_d0_003700 := false

r_sql6_d0_003700 if {
	input.sql.org_level_auth_integrated == true
}

finding_r_sql6_d0_003700 := {
	"vuln_id": "V-213930",
	"stig_id": "SQL6-D0-003700",
	"severity": "CAT I",
	"rule_title": "SQL Server must integrate with an organization-level authentication/access mechanism providing account management and automation for all users, groups, roles, and any other principals.",
	"status": status_r_sql6_d0_003700,
}

status_r_sql6_d0_003700 := "Not_a_Finding" if r_sql6_d0_003700
status_r_sql6_d0_003700 := "Open" if not r_sql6_d0_003700

# SQL6-D0-003900 | V-213932 | CAT I
default r_sql6_d0_003900 := false

r_sql6_d0_003900 if {
	input.sql.authorizations_enforced == true
}

finding_r_sql6_d0_003900 := {
	"vuln_id": "V-213932",
	"stig_id": "SQL6-D0-003900",
	"severity": "CAT I",
	"rule_title": "SQL Server must enforce approved authorizations for logical access to information and system resources in accordance with applicable access control policies.",
	"status": status_r_sql6_d0_003900,
}

status_r_sql6_d0_003900 := "Not_a_Finding" if r_sql6_d0_003900
status_r_sql6_d0_003900 := "Open" if not r_sql6_d0_003900

# SQL6-D0-006700 | V-213952 | CAT I
default r_sql6_d0_006700 := false

r_sql6_d0_006700 if {
	input.sql.install_account_restricted == true
}

finding_r_sql6_d0_006700 := {
	"vuln_id": "V-213952",
	"stig_id": "SQL6-D0-006700",
	"severity": "CAT I",
	"rule_title": "SQL Server software installation account must be restricted to authorized users.",
	"status": status_r_sql6_d0_006700,
}

status_r_sql6_d0_006700 := "Not_a_Finding" if r_sql6_d0_006700
status_r_sql6_d0_006700 := "Open" if not r_sql6_d0_006700

# SQL6-D0-007900 | V-213964 | CAT I
default r_sql6_d0_007900 := false

r_sql6_d0_007900 if {
	input.sql.password_standards_enforced == true
}

finding_r_sql6_d0_007900 := {
	"vuln_id": "V-213964",
	"stig_id": "SQL6-D0-007900",
	"severity": "CAT I",
	"rule_title": "If DBMS authentication using passwords is employed, SQL Server must enforce the DOD standards for password complexity and lifetime.",
	"status": status_r_sql6_d0_007900,
}

status_r_sql6_d0_007900 := "Not_a_Finding" if r_sql6_d0_007900
status_r_sql6_d0_007900 := "Open" if not r_sql6_d0_007900

# SQL6-D0-008200 | V-213966 | CAT I
default r_sql6_d0_008200 := false

r_sql6_d0_008200 if {
	input.sql.encrypted_password_transmission == true
}

finding_r_sql6_d0_008200 := {
	"vuln_id": "V-213966",
	"stig_id": "SQL6-D0-008200",
	"severity": "CAT I",
	"rule_title": "If passwords are used for authentication, SQL Server must transmit only encrypted representations of passwords.",
	"status": status_r_sql6_d0_008200,
}

status_r_sql6_d0_008200 := "Not_a_Finding" if r_sql6_d0_008200
status_r_sql6_d0_008200 := "Open" if not r_sql6_d0_008200

# SQL6-D0-008300 | V-213967 | CAT I
default r_sql6_d0_008300 := false

r_sql6_d0_008300 if {
	_schannel_ok("TLS 1.2", 0, 1)
	_schannel_ok("TLS 1.0", 1, 0)
	_schannel_ok("TLS 1.1", 1, 0)
	_schannel_ok("SSL 2.0", 1, 0)
	_schannel_ok("SSL 3.0", 1, 0)
}

finding_r_sql6_d0_008300 := {
	"vuln_id": "V-213967",
	"stig_id": "SQL6-D0-008300",
	"severity": "CAT I",
	"rule_title": "Confidentiality of information during transmission is controlled through the use of an approved TLS version.",
	"status": status_r_sql6_d0_008300,
}

status_r_sql6_d0_008300 := "Not_a_Finding" if r_sql6_d0_008300
status_r_sql6_d0_008300 := "Open" if not r_sql6_d0_008300

# SQL6-D0-008400 | V-213968 | CAT I
default r_sql6_d0_008400 := false

r_sql6_d0_008400 if {
	input.sql.pki_keys_access_enforced == true
}

finding_r_sql6_d0_008400 := {
	"vuln_id": "V-213968",
	"stig_id": "SQL6-D0-008400",
	"severity": "CAT I",
	"rule_title": "SQL Server must enforce authorized access to all PKI private keys stored/utilized by SQL Server.",
	"status": status_r_sql6_d0_008400,
}

status_r_sql6_d0_008400 := "Not_a_Finding" if r_sql6_d0_008400
status_r_sql6_d0_008400 := "Open" if not r_sql6_d0_008400

# SQL6-D0-008700 | V-213969 | CAT I
default r_sql6_d0_008700 := false

r_sql6_d0_008700 if {
	input.sql.fips_modules_in_use == true
}

finding_r_sql6_d0_008700 := {
	"vuln_id": "V-213969",
	"stig_id": "SQL6-D0-008700",
	"severity": "CAT I",
	"rule_title": "SQL Server must use NIST FIPS 140-2/140-3-validated cryptographic operations for encryption, hashing, and signing.",
	"status": status_r_sql6_d0_008700,
}

status_r_sql6_d0_008700 := "Not_a_Finding" if r_sql6_d0_008700
status_r_sql6_d0_008700 := "Open" if not r_sql6_d0_008700

# SQL6-D0-009500 | V-213972 | CAT I
default r_sql6_d0_009500 := false

r_sql6_d0_009500 if {
	input.sql.data_at_rest_protected == true
}

finding_r_sql6_d0_009500 := {
	"vuln_id": "V-213972",
	"stig_id": "SQL6-D0-009500",
	"severity": "CAT I",
	"rule_title": "SQL Server must protect the confidentiality and integrity of all information at rest.",
	"status": status_r_sql6_d0_009500,
}

status_r_sql6_d0_009500 := "Not_a_Finding" if r_sql6_d0_009500
status_r_sql6_d0_009500 := "Open" if not r_sql6_d0_009500

# SQL6-D0-016200 | V-214028 | CAT I
default r_sql6_d0_016200 := false

r_sql6_d0_016200 if {
	input.sql.sa_login.is_disabled == 1
}

r_sql6_d0_016200 if {
	input.sql.sa_login.is_disabled == true
}

finding_r_sql6_d0_016200 := {
	"vuln_id": "V-214028",
	"stig_id": "SQL6-D0-016200",
	"severity": "CAT I",
	"rule_title": "The SQL Server default account [sa] must be disabled.",
	"status": status_r_sql6_d0_016200,
}

status_r_sql6_d0_016200 := "Not_a_Finding" if r_sql6_d0_016200
status_r_sql6_d0_016200 := "Open" if not r_sql6_d0_016200

# SQL6-D0-018100 | V-214045 | CAT I
default r_sql6_d0_018100 := false

r_sql6_d0_018100 if {
	input.sql.sqlcmd_no_cleartext_credentials == true
}

finding_r_sql6_d0_018100 := {
	"vuln_id": "V-214045",
	"stig_id": "SQL6-D0-018100",
	"severity": "CAT I",
	"rule_title": "When using command-line tools such as SQLCMD in a mixed-mode authentication environment, users must use a logon method that does not expose the password.",
	"status": status_r_sql6_d0_018100,
}

status_r_sql6_d0_018100 := "Not_a_Finding" if r_sql6_d0_018100
status_r_sql6_d0_018100 := "Open" if not r_sql6_d0_018100

# SQL6-D0-018200 | V-214046 | CAT I
default r_sql6_d0_018200 := false

r_sql6_d0_018200 if {
	input.sql.auth_feedback_obscured == true
}

finding_r_sql6_d0_018200 := {
	"vuln_id": "V-214046",
	"stig_id": "SQL6-D0-018200",
	"severity": "CAT I",
	"rule_title": "Applications must obscure feedback of authentication information during the authentication process to protect the information from possible exploitation/use by unauthorized individuals.",
	"status": status_r_sql6_d0_018200,
}

status_r_sql6_d0_018200 := "Not_a_Finding" if r_sql6_d0_018200
status_r_sql6_d0_018200 := "Open" if not r_sql6_d0_018200

# SQL6-D0-018300 | V-265870 | CAT I
default r_sql6_d0_018300 := false

r_sql6_d0_018300 if {
	input.sql.vendor_supported_version == true
}

finding_r_sql6_d0_018300 := {
	"vuln_id": "V-265870",
	"stig_id": "SQL6-D0-018300",
	"severity": "CAT I",
	"rule_title": "Microsoft SQL Server products must be a version supported by the vendor.",
	"status": status_r_sql6_d0_018300,
}

status_r_sql6_d0_018300 := "Not_a_Finding" if r_sql6_d0_018300
status_r_sql6_d0_018300 := "Open" if not r_sql6_d0_018300

# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──
# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule
# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.

_unreadable contains "registry[]" if {
	some v1 in input.registry
	not type_name(v1) in {"object"}
}

_unreadable contains "registry[].DisabledByDefault" if {
	some v1 in input.registry
	not "DisabledByDefault" in object.keys(v1)
}

_unreadable contains "registry[].Enabled" if {
	some v1 in input.registry
	not "Enabled" in object.keys(v1)
}

# the rules that read each of those places
_readers := {
	"registry[]": {"SQL6-D0-008300"},
	"registry[].DisabledByDefault": {"SQL6-D0-008300"},
	"registry[].Enabled": {"SQL6-D0-008300"},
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
		finding_r_sql6_d0_003700,
		finding_r_sql6_d0_003900,
		finding_r_sql6_d0_006700,
		finding_r_sql6_d0_007900,
		finding_r_sql6_d0_008200,
		finding_r_sql6_d0_008300,
		finding_r_sql6_d0_008400,
		finding_r_sql6_d0_008700,
		finding_r_sql6_d0_009500,
		finding_r_sql6_d0_016200,
		finding_r_sql6_d0_018100,
		finding_r_sql6_d0_018200,
		finding_r_sql6_d0_018300,
	]
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
