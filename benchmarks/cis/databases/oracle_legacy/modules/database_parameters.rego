# METADATA
# title: "CIS Oracle Database 19c Benchmark - Section 2.2 (deprecated: ids are not the benchmark's)"
# custom:
#   deprecated: true
#   superseded_by: cis.oracle_19c
#   class: security
#   framework: cis_databases
#   source: cis
#   domains: [database, oracle]
#   coverage:
#     checks: 42
#     cited: 29
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_oracle.database_parameters

# DEPRECATED (validation 2026-12-25, decision 3): the control ids and titles in this module are the module's own and
# do not follow the published benchmark, so they cannot be matched to it. Kept, unchanged in its ids, so that
# existing callers keep working. Replacement: benchmarks/cis/oracle/cis_oracle_19c.rego (CIS Oracle Database 19c Benchmark v2.0.0).
# Still called from the compliance repo (examples, docs or deployment), so it stays in the OSCAL export for now.

# CIS Oracle Database 19c Benchmark - Section 2.2
# Database Parameters
# Validates critical Oracle init parameters

import rego.v1

# =============================================================================
# MAIN COMPLIANCE RULES
# =============================================================================

default compliant := false

compliant if {
	count(violations) == 0
}

violations := [v | some v in parameter_violations]

# The whole input, or {} when there is none, so the report is defined on any input.
default _doc := {}

_doc := input if is_object(input)

default _unified := {}

_unified := input.unified_auditing if is_object(input.unified_auditing)

default _netenc := {}

_netenc := input.network_encryption if is_object(input.network_encryption)

# A yes/no fact passes only as the boolean true. "" for the boolean false (the plain finding), a note
# naming the evidence problem for a missing or badly typed value.
_bool_problem(obj, field) := "" if {
	object.get(obj, field, null) == false
} else := sprintf(" [evidence missing: %s not collected]", [field]) if {
	object.get(obj, field, null) == null
} else := sprintf(" [evidence invalid: %s is not a boolean (got %s)]", [field, type_name(obj[field])])

# =============================================================================
# EVIDENCE: fail closed when the parameter collection (or a required key) is absent
# =============================================================================

required_parameters := {
	"AUDIT_SYS_OPERATIONS",
	"AUDIT_TRAIL",
	"GLOBAL_NAMES",
	"OS_ROLES",
	"REMOTE_LOGIN_PASSWORDFILE",
	"REMOTE_OS_AUTHENT",
	"REMOTE_OS_ROLES",
	"SEC_CASE_SENSITIVE_LOGON",
	"SEC_RETURN_SERVER_RELEASE_BANNER",
	"SQL92_SECURITY",
	"O7_DICTIONARY_ACCESSIBILITY",
	"SEC_PROTOCOL_ERROR_FURTHER_ACTION",
}

parameters_present if {
	is_object(input.parameters)
	count(input.parameters) > 0
}

parameter_violations contains violation if {
	not parameters_present
	violation := "CIS 2.2: evidence missing — parameters not collected"
}

parameter_violations contains violation if {
	parameters_present
	some key in required_parameters
	not key in object.keys(_parameter_control)
	not key in object.keys(input.parameters)
	violation := sprintf("CIS 2.2: evidence missing — parameter %s not collected", [key])
}

# The parameter each recommendation reads. A recommendation whose parameter was not collected has an
# evidence-missing finding under its own id, so it is a failed control and never a passed one. Until 2026-12-16
# a missing parameter was filed under "CIS 2.2", REMOTE_LISTENER (2.2.5) and SEC_MAX_FAILED_LOGIN_ATTEMPTS
# (2.2.10) were not required at all, and with no parameters there was one finding for thirteen recommendations.
# A parameter that is collected and unset is sent with its value (REMOTE_LISTENER as "" or null).
_parameter_control := {
	"AUDIT_SYS_OPERATIONS": "2.2.1",
	"AUDIT_TRAIL": "2.2.2",
	"GLOBAL_NAMES": "2.2.3",
	"OS_ROLES": "2.2.4",
	"REMOTE_LISTENER": "2.2.5",
	"REMOTE_LOGIN_PASSWORDFILE": "2.2.6",
	"REMOTE_OS_AUTHENT": "2.2.7",
	"REMOTE_OS_ROLES": "2.2.8",
	"SEC_CASE_SENSITIVE_LOGON": "2.2.9",
	"SEC_MAX_FAILED_LOGIN_ATTEMPTS": "2.2.10",
	"SEC_RETURN_SERVER_RELEASE_BANNER": "2.2.11",
	"SQL92_SECURITY": "2.2.12",
	"O7_DICTIONARY_ACCESSIBILITY": "2.2.13",
}

default _parameters := {}

_parameters := input.parameters if is_object(input.parameters)

parameter_violations contains violation if {
	some key, id in _parameter_control
	not key in object.keys(_parameters)
	violation := sprintf("CIS %s: evidence missing — parameter %s not collected", [id, key])
}

version_present if is_number(input.oracle_version.major)

parameter_violations contains violation if {
	not version_present
	violation := "CIS 2.2: evidence missing — oracle_version.major not collected"
}

# =============================================================================
# CIS 2.2.1 - AUDIT_SYS_OPERATIONS
# =============================================================================

parameter_violations contains violation if {
	input.parameters.AUDIT_SYS_OPERATIONS != "TRUE"
	violation := sprintf("CIS 2.2.1: AUDIT_SYS_OPERATIONS is '%s' (should be 'TRUE' to audit SYS/SYSDBA operations)", [input.parameters.AUDIT_SYS_OPERATIONS])
}

# =============================================================================
# CIS 2.2.2 - AUDIT_TRAIL
# =============================================================================

parameter_violations contains violation if {
	input.parameters.AUDIT_TRAIL
	not input.parameters.AUDIT_TRAIL in ["DB", "XML", "OS", "DB,EXTENDED", "XML,EXTENDED", "DB, EXTENDED", "XML, EXTENDED"]
	violation := sprintf("CIS 2.2.2: AUDIT_TRAIL is '%s' (should be 'DB', 'XML', 'OS', 'DB,EXTENDED', or 'XML,EXTENDED')", [input.parameters.AUDIT_TRAIL])
}

parameter_violations contains violation if {
	input.parameters.AUDIT_TRAIL == "NONE"
	violation := "CIS 2.2.2: AUDIT_TRAIL is 'NONE' (auditing is disabled - CRITICAL security issue)"
}

# =============================================================================
# CIS 2.2.3 - GLOBAL_NAMES
# =============================================================================

parameter_violations contains violation if {
	input.parameters.GLOBAL_NAMES != "TRUE"
	violation := sprintf("CIS 2.2.3: GLOBAL_NAMES is '%s' (should be 'TRUE' to enforce global naming)", [input.parameters.GLOBAL_NAMES])
}

# =============================================================================
# CIS 2.2.4 - OS_ROLES
# =============================================================================

parameter_violations contains violation if {
	input.parameters.OS_ROLES != "FALSE"
	violation := sprintf("CIS 2.2.4: OS_ROLES is '%s' (should be 'FALSE' to prevent OS authentication)", [input.parameters.OS_ROLES])
}

# =============================================================================
# CIS 2.2.5 - REMOTE_LISTENER
# =============================================================================

# an empty REMOTE_LISTENER is the empty string: null is a value that was not read, not an empty parameter
parameter_violations contains violation if {
	"REMOTE_LISTENER" in object.keys(_parameters)
	not is_string(_parameters.REMOTE_LISTENER)
	violation := sprintf("CIS 2.2.5: evidence invalid — REMOTE_LISTENER is not a string (got %s)", [json.marshal(_parameters.REMOTE_LISTENER)])
}

parameter_violations contains violation if {
	input.parameters.REMOTE_LISTENER != ""
	input.parameters.REMOTE_LISTENER != null
	violation := sprintf("CIS 2.2.5: REMOTE_LISTENER is set to '%s' (should be empty for security)", [input.parameters.REMOTE_LISTENER])
}

# =============================================================================
# CIS 2.2.6 - REMOTE_LOGIN_PASSWORDFILE
# =============================================================================

parameter_violations contains violation if {
	input.parameters.REMOTE_LOGIN_PASSWORDFILE != "NONE"
	input.parameters.REMOTE_LOGIN_PASSWORDFILE != "EXCLUSIVE"
	violation := sprintf("CIS 2.2.6: REMOTE_LOGIN_PASSWORDFILE is '%s' (should be 'NONE' or 'EXCLUSIVE')", [input.parameters.REMOTE_LOGIN_PASSWORDFILE])
}

# =============================================================================
# CIS 2.2.7 - REMOTE_OS_AUTHENT
# =============================================================================

parameter_violations contains violation if {
	input.parameters.REMOTE_OS_AUTHENT != "FALSE"
	violation := sprintf("CIS 2.2.7: REMOTE_OS_AUTHENT is '%s' (should be 'FALSE' - CRITICAL: allows remote OS authentication)", [input.parameters.REMOTE_OS_AUTHENT])
}

# =============================================================================
# CIS 2.2.8 - REMOTE_OS_ROLES
# =============================================================================

parameter_violations contains violation if {
	input.parameters.REMOTE_OS_ROLES != "FALSE"
	violation := sprintf("CIS 2.2.8: REMOTE_OS_ROLES is '%s' (should be 'FALSE' to prevent remote OS role management)", [input.parameters.REMOTE_OS_ROLES])
}

# =============================================================================
# CIS 2.2.9 - SEC_CASE_SENSITIVE_LOGON
# =============================================================================

parameter_violations contains violation if {
	input.parameters.SEC_CASE_SENSITIVE_LOGON != "TRUE"
	violation := sprintf("CIS 2.2.9: SEC_CASE_SENSITIVE_LOGON is '%s' (should be 'TRUE' for case-sensitive passwords)", [input.parameters.SEC_CASE_SENSITIVE_LOGON])
}

# =============================================================================
# CIS 2.2.10 - SEC_MAX_FAILED_LOGIN_ATTEMPTS
# =============================================================================

# 3 or less. The limit here was 10, the value of an older Oracle edition's benchmark, so 4 to 10 passed. The
# current modules of this library hold 3: cis/oracle/cis_oracle_19c.rego (19c v2.0.1 2.3.7, corrected in
# #399) and cis_oracle_26ai.rego (CIS Oracle Database 26ai v1.0.0, recommendation 2.3.8: the workbook title
# gives the limit as 3 or less).
parameter_violations contains violation if {
	input.parameters.SEC_MAX_FAILED_LOGIN_ATTEMPTS
	to_number(input.parameters.SEC_MAX_FAILED_LOGIN_ATTEMPTS) > 3
	violation := sprintf("CIS 2.2.10: SEC_MAX_FAILED_LOGIN_ATTEMPTS is %v (should be 3 or less)", [input.parameters.SEC_MAX_FAILED_LOGIN_ATTEMPTS])
}

parameter_violations contains violation if {
	input.parameters.SEC_MAX_FAILED_LOGIN_ATTEMPTS
	to_number(input.parameters.SEC_MAX_FAILED_LOGIN_ATTEMPTS) <= 0
	violation := sprintf("CIS 2.2.10: SEC_MAX_FAILED_LOGIN_ATTEMPTS is %v (no limit on failed login attempts; should be 1 to 3)", [input.parameters.SEC_MAX_FAILED_LOGIN_ATTEMPTS])
}

# A value that is present and not a whole number cannot be compared: evidence invalid, not a pass.
_whole_number(v) if {
	is_number(v)
}

_whole_number(v) if {
	is_string(v)
	regex.match(`^[0-9]+$`, v)
}

parameter_violations contains violation if {
	v := object.get(_doc, ["parameters", "SEC_MAX_FAILED_LOGIN_ATTEMPTS"], null)
	v != null
	not _whole_number(v)
	violation := sprintf("CIS 2.2.10: evidence invalid — SEC_MAX_FAILED_LOGIN_ATTEMPTS is not a number (got %s)", [json.marshal(v)])
}

# =============================================================================
# CIS 2.2.11 - SEC_RETURN_SERVER_RELEASE_BANNER
# =============================================================================

parameter_violations contains violation if {
	input.parameters.SEC_RETURN_SERVER_RELEASE_BANNER != "FALSE"
	violation := sprintf("CIS 2.2.11: SEC_RETURN_SERVER_RELEASE_BANNER is '%s' (should be 'FALSE' to hide version info)", [input.parameters.SEC_RETURN_SERVER_RELEASE_BANNER])
}

# =============================================================================
# CIS 2.2.12 - SQL92_SECURITY
# =============================================================================

parameter_violations contains violation if {
	input.parameters.SQL92_SECURITY != "TRUE"
	violation := sprintf("CIS 2.2.12: SQL92_SECURITY is '%s' (should be 'TRUE' for SQL92 compliance)", [input.parameters.SQL92_SECURITY])
}

# =============================================================================
# CIS 2.2.13 - O7_DICTIONARY_ACCESSIBILITY
# =============================================================================

parameter_violations contains violation if {
	input.parameters.O7_DICTIONARY_ACCESSIBILITY != "FALSE"
	violation := sprintf("CIS 2.2.13: O7_DICTIONARY_ACCESSIBILITY is '%s' (should be 'FALSE' - CRITICAL: restricts SYS access)", [input.parameters.O7_DICTIONARY_ACCESSIBILITY])
}

# =============================================================================
# UNIFIED AUDITING (Oracle 12c+)
# =============================================================================

parameter_violations contains violation if {
	is_number(input.oracle_version.major)
	input.oracle_version.major >= 12
	object.get(_unified, "enabled", null) != true
	violation := sprintf("CIS 2.2: Unified Auditing is not enabled (recommended for Oracle 12c+)%s", [_bool_problem(_unified, "enabled")])
}

parameter_violations contains violation if {
	not is_number(object.get(_doc, ["oracle_version", "major"], 0))
	violation := "CIS 2.2: evidence missing — oracle_version.major is not a number"
}

# =============================================================================
# PASSWORD SECURITY PARAMETERS
# =============================================================================

parameter_violations contains violation if {
	input.parameters.SEC_PROTOCOL_ERROR_FURTHER_ACTION != "DROP,3"
	input.parameters.SEC_PROTOCOL_ERROR_FURTHER_ACTION != "DELAY,3"
	violation := sprintf("CIS 2.2: SEC_PROTOCOL_ERROR_FURTHER_ACTION is '%s' (should be 'DROP,3' or 'DELAY,3')", [input.parameters.SEC_PROTOCOL_ERROR_FURTHER_ACTION])
}

# =============================================================================
# NETWORK ENCRYPTION
# =============================================================================

parameter_violations contains violation if {
	object.get(_netenc, "enabled", null) != true
	violation := sprintf("CIS 2.2: Network encryption is not enabled (sqlnet.ora SQLNET.ENCRYPTION_SERVER)%s", [_bool_problem(_netenc, "enabled")])
}

parameter_violations contains violation if {
	input.network_encryption.enabled == true
	input.network_encryption.crypto_checksumming != "REQUIRED"
	input.network_encryption.crypto_checksumming != "REQUESTED"
	violation := sprintf("CIS 2.2: Network crypto checksumming is '%s' (should be 'REQUIRED' or 'REQUESTED')", [input.network_encryption.crypto_checksumming])
}

parameter_violations contains violation if {
	input.network_encryption.enabled == true
	not is_string(object.get(input.network_encryption, "crypto_checksumming", null))
	violation := "CIS 2.2: evidence missing — network_encryption.crypto_checksumming not collected"
}

# =============================================================================
# REPORTING
# =============================================================================

report := {
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"critical_parameters": critical_parameter_summary,
	"audit_configuration": {
		"audit_sys_operations": object.get(_doc, ["parameters", "AUDIT_SYS_OPERATIONS"], null),
		"audit_trail": object.get(_doc, ["parameters", "AUDIT_TRAIL"], null),
		"unified_auditing_enabled": object.get(_doc, ["unified_auditing", "enabled"], null),
	},
	"security_parameters": {
		"remote_os_authent": object.get(_doc, ["parameters", "REMOTE_OS_AUTHENT"], null),
		"remote_os_roles": object.get(_doc, ["parameters", "REMOTE_OS_ROLES"], null),
		"os_roles": object.get(_doc, ["parameters", "OS_ROLES"], null),
		"case_sensitive_logon": object.get(_doc, ["parameters", "SEC_CASE_SENSITIVE_LOGON"], null),
	},
	"risk_level": risk_level,
	"collection_timestamp": collection_timestamp,
}

# null when it was not sent, and when there is no input document at all: the report stays defined
default collection_timestamp := null

collection_timestamp := input.collection_timestamp

critical_parameter_summary := {
	"remote_os_authent_disabled": object.get(_doc, ["parameters", "REMOTE_OS_AUTHENT"], null) == "FALSE",
	"remote_os_roles_disabled": object.get(_doc, ["parameters", "REMOTE_OS_ROLES"], null) == "FALSE",
	"auditing_enabled": object.get(_doc, ["parameters", "AUDIT_TRAIL"], null) != "NONE",
	"o7_dictionary_protected": object.get(_doc, ["parameters", "O7_DICTIONARY_ACCESSIBILITY"], null) == "FALSE",
}

risk_level := "critical" if {
	input.parameters.REMOTE_OS_AUTHENT != "FALSE"
} else := "critical" if {
	input.parameters.AUDIT_TRAIL == "NONE"
} else := "critical" if {
	input.parameters.O7_DICTIONARY_ACCESSIBILITY != "FALSE"
} else := "high" if {
	input.parameters.REMOTE_OS_ROLES != "FALSE"
} else := "high" if {
	count(violations) > 5
} else := "medium" if {
	count(violations) > 0
} else := "low"

# The entrypoint every module exposes (CONTRIBUTING.md): `report` above, unchanged, plus the control counts the
# product reads. One control is one recommendation id this module files findings under (every finding starts
# "CIS <id>:"); a control fails when a finding carries its id. total_violations stays the finding count: one
# recommendation can yield several findings. With no facts supplied every control fails, and a report that is not
# compliant never states zero failed controls.
_control_ids := {"2.2", "2.2.1", "2.2.2", "2.2.3", "2.2.4", "2.2.5", "2.2.6", "2.2.7", "2.2.8", "2.2.9", "2.2.10", "2.2.11", "2.2.12", "2.2.13"}

total_controls := count(_control_ids)

_failed_ids contains id if {
	some v in violations
	m := regex.find_all_string_submatch_n(`^CIS ([0-9.]+):`, v, 1)
	count(m) == 1
	id := m[0][1]
}

# A control is passed only when its own facts were collected and none of its findings fired: every control whose
# fact is absent has an evidence-missing finding under its own id (above), so the failed controls are the ids the
# findings carry. Until 2026-12-16 any non-empty input counted every control without a finding as passed, so
# {"x": 1} reported controls passed that had never been looked at.
default failed_controls := 0

failed_controls := max([count(_failed_ids & _control_ids), 1]) if not compliant

compliance_report := object.union(report, {
	"total_controls": total_controls,
	"failed_controls": failed_controls,
	"passed_controls": total_controls - failed_controls,
})
