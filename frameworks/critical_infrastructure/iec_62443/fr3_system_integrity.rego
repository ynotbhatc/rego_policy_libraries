# METADATA
# title: "IEC 62443-3-3 FR 3 — System Integrity (SI)"
# custom:
#   class: ot
#   framework: iec_62443
#   source: iec
#   domains: [ot, industrial]
#   coverage:
#     checks: 33
#     cited: 12
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package iec_62443.fr3

import rego.v1

# The input document, or {} when there is none: with no input document at all `input` is undefined, and an
# object.get(input, ...) inside the report would leave the whole report undefined instead of not compliant.
default _input := {}

_input := input if is_object(input)

# =============================================================================
# IEC 62443-3-3:2013 FR 3 — System Integrity (SI)
#
# Edition: IEC 62443-3-3:2013 (edition 1.0, System security requirements and
# security levels). SR and RE numbers below are that edition's.
#
# Purpose: Ensure the integrity of the IACS by protecting against unauthorized
# modification of hardware, software, and data in transit and at rest.
#
# Security Requirements (SRs):
#   SR 3.1 — Communication integrity
#   SR 3.2 — Malicious code protection
#   SR 3.3 — Security functionality verification
#   SR 3.4 — Software and information integrity
#   SR 3.5 — Input validation
#   SR 3.6 — Deterministic output
#   SR 3.7 — Error handling
#   SR 3.8 — Session integrity
#   SR 3.9 — Protection of audit information
#
# Input shape:
#   input.target_sl                              - int (1–4)
#   input.ics_systems[]
#     .name                                      - string
#     .communication_integrity                   - bool
#     .malware_protection                        - bool
#     .application_whitelisting                  - bool
#     .firmware_integrity_checking               - bool
#     .software_integrity_verification           - bool
#     .input_validation                          - bool
#     .deterministic_output_verification         - bool
#     .error_handling_implemented                - bool
#     .session_integrity                         - bool
#     .audit_log_tamper_protection               - bool
#     .os_version_current                        - bool
#   input.patch_management
#     .process_documented                        - bool
#     .max_patch_delay_days                      - int
#     .tested_before_deployment                  - bool
#     .rollback_capability                       - bool
# =============================================================================

default compliant := false

# The Security Level target is 1, 2, 3 or 4. Any other number (0, -1, 1.5) switched the level dependent requirements
# off without a finding.
_target_sl_problem := "not provided" if {
	not is_number(object.get(_input, "target_sl", null))
} else := sprintf("is %v, not 1, 2, 3 or 4", [_input.target_sl]) if {
	not _input.target_sl in {1, 2, 3, 4}
}

# Every entry of an evidence list, as an object that holds the label the findings print. An entry that is not an
# object (null, text, a nested list) becomes an object without facts: each requirement that reads the list then finds
# its fact missing, and the finding names the entry, instead of the entry being skipped. The other entries and the
# requirements that do not read the list are judged as usual.
_rows(list, label) := [_row(i, r, label) | some i, r in list]

_row(i, r, label) := r if {
	is_object(r)
	object.get(r, label, null) != null
} else := object.union({label: "<unnamed>"}, r) if {
	is_object(r)
} else := {label: sprintf("<entry %v: not an object, got %s>", [i, type_name(r)])}

_ics_systems_rows := _rows(input.ics_systems, "name")

# ── Organization-defined limits ──────────────────────────────────────────────
# The numbers below are limits the organization sets. Until 2026-12-16 the findings stated them as requirements
# of IEC 62443 ("must be 30 minutes or less", "Minimum 90-day retention is required"); this library does not
# quote them from the standard. Each is read from input.iec_62443_parameters.<name> when that is a number above
# 0, and otherwise is the default written at the check, which is the number the check always used. A parameter
# that is present and is not a number above 0 is reported and the default applies.
_org_value_names := {"critical_patch_delay_days_max"}

_org_value(name, fallback) := v if {
	v := input.iec_62443_parameters[name]
	is_number(v)
	v > 0
} else := fallback

_org_note(name, fallback) := sprintf(" Limit: %v (iec_62443_parameters.%s, the organization's value; %v is this library's default and is not a number quoted from IEC 62443).", [_org_value(name, fallback), name, fallback])

_org_positive_number(v) if {
	is_number(v)
	v > 0
}

violations contains msg if {
	some name, v in input.iec_62443_parameters
	name in _org_value_names
	not _org_positive_number(v)
	msg := sprintf("IEC 62443 parameters: iec_62443_parameters.%s is %s, not a number above 0; this library's default applies", [name, json.marshal(v)])
}

# A missing patch delay fails closed: an undocumented delay is not within the limit.
# A value that is not a number does not meet the limit (null and strings do not compare as numbers).
patch_delay_within(n) if {
	is_number(input.patch_management.max_patch_delay_days)
	input.patch_management.max_patch_delay_days >= 0
	input.patch_management.max_patch_delay_days <= n
}

# ---------------------------------------------------------------------------
# SR 3.1 — Communication integrity
# Protect the integrity of transmitted information.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.communication_integrity == true
	finding := sprintf(
		"IEC 62443 SR 3.1 (SI): ICS system '%v' does not protect communication integrity. IACS communications must use mechanisms (checksums, MACs, digital signatures) to detect unauthorized modification.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "communication_integrity")])
}

# SR 3.1 RE 1 (SL 2+): Cryptographic integrity protection
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	some system in _ics_systems_rows
	not system.cryptographic_integrity_protection == true
	finding := sprintf(
		"IEC 62443 SR 3.1 RE 1 SL%v (SI): ICS system '%v' does not use cryptographic mechanisms for communication integrity. HMAC or digital signatures are required at Security Level 2+.",
		[input.target_sl, system.name],
	)
	msg := concat("", [finding, _ev_item(system, "cryptographic_integrity_protection")])
}

# ---------------------------------------------------------------------------
# SR 3.2 — Malicious code protection
# Protect against malware and unauthorized software.
# ---------------------------------------------------------------------------

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	some system in _ics_systems_rows
	not system.malware_protection == true
	not system.application_whitelisting == true
	finding := sprintf(
		"IEC 62443 SR 3.2 SL%v (SI): ICS system '%v' has neither malware protection nor application whitelisting. One of these controls is required at Security Level 2+.",
		[input.target_sl, system.name],
	)
	msg := concat("", [finding, _ev_item(system, "malware_protection"), _ev_item(system, "application_whitelisting")])
}

violations contains msg if {
	some system in _ics_systems_rows
	system.malware_protection == true
	not system.malware_definitions_current == true
	finding := sprintf(
		"IEC 62443 SR 3.2 (SI): ICS system '%v' malware definitions are not current. Malware signatures must be updated at least weekly, or more frequently if the system is Internet-connected.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "malware_definitions_current")])
}

# SR 3.2 RE 1 (SL 3+): Malware protection at all entry points
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 3
	not input.network.malware_protection_at_boundaries == true
	finding := sprintf(
		"IEC 62443 SR 3.2 RE 1 SL%v (SI): Malware protection is not deployed at all IACS network entry points. Boundary-level malware scanning is required at Security Level 3+.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("network.malware_protection_at_boundaries")])
}

# ---------------------------------------------------------------------------
# SR 3.3 — Security functionality verification
# Verify that security functions operate correctly.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.security_function_testing == true
	finding := sprintf(
		"IEC 62443 SR 3.3 (SI): ICS system '%v' has no security function verification process. Security controls must be periodically tested to confirm they operate as intended.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "security_function_testing")])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	not input.security_management.security_testing_schedule_documented == true
	finding := sprintf(
		"IEC 62443 SR 3.3 RE 1 SL%v (SI): No documented schedule for security function verification. A formal testing schedule is required at Security Level 2+.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("security_management.security_testing_schedule_documented")])
}

# ---------------------------------------------------------------------------
# SR 3.4 — Software and information integrity
# Detect unauthorized changes to software and data.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.software_integrity_verification == true
	finding := sprintf(
		"IEC 62443 SR 3.4 (SI): ICS system '%v' does not verify software integrity. File integrity monitoring or hash verification must be implemented to detect unauthorized changes.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "software_integrity_verification")])
}

violations contains msg if {
	some system in _ics_systems_rows
	not system.firmware_integrity_checking == true
	finding := sprintf(
		"IEC 62443 SR 3.4 (SI): ICS system '%v' does not verify firmware integrity. Firmware must be verified against known-good hashes before and after updates.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "firmware_integrity_checking")])
}

violations contains msg if {
	not input.patch_management.process_documented == true
	finding := "IEC 62443 SR 3.4 (SI): No patch management process documented. Security patches for IACS components must be evaluated and applied through a controlled process."
	msg := concat("", [finding, _ev_input("patch_management.process_documented")])
}

violations contains msg if {
	input.patch_management.process_documented == true
	not patch_delay_within(_org_value("critical_patch_delay_days_max", 90))
	finding := sprintf(
		"IEC 62443 SR 3.4 (SI): Critical IACS patches are delayed up to %v days. This is above the limit for applying critical security patches.",
		[object.get(input.patch_management, "max_patch_delay_days", "not set")],
	)
	msg := concat("", [finding, _org_note("critical_patch_delay_days_max", 90)])
}

# SR 3.4 RE 1 (SL 2+): Automated integrity checking
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	some system in _ics_systems_rows
	not system.automated_integrity_checking == true
	finding := sprintf(
		"IEC 62443 SR 3.4 RE 1 SL%v (SI): ICS system '%v' lacks automated integrity checking. Automated file integrity monitoring is required at Security Level 2+.",
		[input.target_sl, system.name],
	)
	msg := concat("", [finding, _ev_item(system, "automated_integrity_checking")])
}

# ---------------------------------------------------------------------------
# SR 3.5 — Input validation
# Validate input to protect against injection and malformed data attacks.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.input_validation == true
	finding := sprintf(
		"IEC 62443 SR 3.5 (SI): ICS system '%v' does not validate inputs. All external inputs (HMI, APIs, data feeds) must be validated to prevent injection attacks and unexpected behavior.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "input_validation")])
}

# ---------------------------------------------------------------------------
# SR 3.6 — Deterministic output
# Ensure outputs remain within expected ranges under all conditions.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.deterministic_output_verification == true
	finding := sprintf(
		"IEC 62443 SR 3.6 (SI): ICS system '%v' does not enforce output range checking. Control outputs must remain within safe operational bounds even under error or attack conditions.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "deterministic_output_verification")])
}

# ---------------------------------------------------------------------------
# SR 3.7 — Error handling
# Handle errors without exposing sensitive information or failing unsafely.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.error_handling_implemented == true
	finding := sprintf(
		"IEC 62443 SR 3.7 (SI): ICS system '%v' does not implement secure error handling. Errors must not expose sensitive information and must fail to a known safe state.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "error_handling_implemented")])
}

violations contains msg if {
	some system in _ics_systems_rows
	system.error_messages_expose_sensitive_data == true
	msg := sprintf(
		"IEC 62443 SR 3.7 (SI): ICS system '%v' error messages expose sensitive system information. Error messages must be sanitized before display to operators.",
		[system.name],
	)
}

# ---------------------------------------------------------------------------
# SR 3.8 — Session integrity
# Protect the integrity of active sessions against hijacking and replay.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.session_integrity == true
	finding := sprintf(
		"IEC 62443 SR 3.8 (SI): ICS system '%v' does not protect session integrity. Session tokens must be cryptographically protected against hijacking and replay attacks.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "session_integrity")])
}

# SR 3.8 RE 1 (SL 2+): Invalidate sessions on privilege change
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	some system in _ics_systems_rows
	not system.session_invalidated_on_privilege_change == true
	finding := sprintf(
		"IEC 62443 SR 3.8 RE 1 SL%v (SI): ICS system '%v' does not invalidate sessions when privileges change. Sessions must be re-established after any privilege modification.",
		[input.target_sl, system.name],
	)
	msg := concat("", [finding, _ev_item(system, "session_invalidated_on_privilege_change")])
}

# ---------------------------------------------------------------------------
# SR 3.9 — Protection of audit information
# Protect audit records from unauthorized access, modification, and deletion.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.audit_log_tamper_protection == true
	finding := sprintf(
		"IEC 62443 SR 3.9 (SI): ICS system '%v' audit logs are not tamper-protected. Audit records must be write-protected and access-controlled to preserve their evidential value.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "audit_log_tamper_protection")])
}

violations contains msg if {
	not input.monitoring.log_access_controlled == true
	finding := "IEC 62443 SR 3.9 (SI): IACS audit log access is not controlled. Only authorized personnel should be able to read audit logs; no one should be able to modify or delete them."
	msg := concat("", [finding, _ev_input("monitoring.log_access_controlled")])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	not input.monitoring.logs_sent_to_immutable_store == true
	finding := sprintf(
		"IEC 62443 SR 3.9 RE 1 SL%v (SI): Audit logs are not forwarded to an immutable store. Write-once log forwarding (SIEM, syslog-ng with WORM storage) is required at Security Level 2+.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("monitoring.logs_sent_to_immutable_store")])
}

# ---------------------------------------------------------------------------
# Compliance Aggregation
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Evidence missing: a requirement with no evidence cannot be reported as passing
# (semantic review 2026-11-13)
# ---------------------------------------------------------------------------

violations contains "IEC 62443 SR 3.1 (SI): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 3.2 (SI): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 3.3 (SI): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 3.5 (SI): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 3.6 (SI): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 3.7 (SI): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 3.8 (SI): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

# SL-dependent requirements are gated on target_sl. Without a number they
# silently never run, so its absence is itself a violation.
violations contains sprintf("IEC 62443 FR 3 (SI): evidence missing - input.target_sl %s; Security Level dependent requirements cannot be evaluated", [_target_sl_problem])

compliant if count(violations) == 0

# Findings per system security requirement: the messages that carry the requirement's id (an enhancement such as
# "SR x.y RE 1" is a finding of its SR). A requirement passes when it has none. passing_srs and the per-requirement
# results of iec_62443_main (control_results) both read this one map, so they cannot disagree.
_sr_text := {
	"SR 3.1": "SR 3.1",
	"SR 3.2": "SR 3.2",
	"SR 3.3": "SR 3.3",
	"SR 3.4": "SR 3.4",
	"SR 3.5": "SR 3.5",
	"SR 3.6": "SR 3.6",
	"SR 3.7": "SR 3.7",
	"SR 3.8": "SR 3.8",
	"SR 3.9": "SR 3.9",
}

sr_findings := {sr: {v | some v in violations; contains(v, text)} | some sr, text in _sr_text}

fr3_passing_srs := count([sr | some sr, f in sr_findings; count(f) == 0])

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# A parameter block that is present must be an object: a string or an array used to be ignored without a word.
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "iec_62443_parameters"

_op_spec := {"critical_patch_delay_days_max": {"default": 90, "limit": "max"}}

_op_block_not_object := type_name(block) if {
	block := object.get(input, ["iec_62443_parameters"], {})
	not is_object(block)
}

_op_raw(name) := object.get(input, ["iec_62443_parameters", name], null)

default _op_applied(_) := null

_op_applied(name) := _org_value(name, _op_spec[name].default)

_op_source(name) := "organization" if {
	_op_raw(name) != null
	_op_applied(name) == _op_raw(name)
} else := "not usable" if {
	_op_raw(name) != null
	_op_applied(name) == null
} else := "library default" if {
	_op_applied(name) != null
} else := "not supplied"

_op_looser(name) if {
	_op_source(name) == "organization"
	is_number(_op_spec[name].default)
	_op_spec[name].limit == "max"
	_op_applied(name) > _op_spec[name].default
}

_op_looser(name) if {
	_op_source(name) == "organization"
	is_number(_op_spec[name].default)
	_op_spec[name].limit == "min"
	_op_applied(name) < _op_spec[name].default
}

_op_notice(name) := sprintf("%s.%s is %v, looser than this library's default of %v; the organization set it", [_op_path, name, _op_applied(name), _op_spec[name].default])

_op_notice_part(name) := {"looser_than_default": true, "notice": _op_notice(name)} if {
	_op_looser(name)
} else := {"looser_than_default": false}

organization_parameters := [object.union(
	{
		"name": name,
		"path": sprintf("%s.%s", [_op_path, name]),
		"value": _op_applied(name),
		"library_default": _op_spec[name].default,
		"source": _op_source(name),
		"limit": _op_spec[name].limit,
	},
	_op_notice_part(name),
) |
	some name in sort(object.keys(_op_spec))
]

parameter_notices := [_op_notice(name) |
	some name in sort(object.keys(_op_spec))
	_op_looser(name)
]

violations contains msg if {
	t := _op_block_not_object
	msg := sprintf("IEC 62443 parameters: iec_62443_parameters is not an object (got %s); this library's defaults apply", [t])
}

compliance_report := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"foundational_requirement": "FR 3",
	"title": "System Integrity (SI)",
	"standard": "IEC 62443-3-3",
	"target_sl": object.get(_input, ["target_sl"], 0),
	"total_srs": 9,
	"passing_srs": fr3_passing_srs,
	"compliant": compliant,
	"violations": violations,
}

# ---------------------------------------------------------------------------
# Facts that decide whether a requirement applies, or that fail it when true,
# must be stated as booleans. "Does not apply" is the boolean false; an absent
# fact, null or a string such as "false" is an evidence problem and a finding.
# Rows: [fact, requirement, lowest target SL at which the fact is read].
# ---------------------------------------------------------------------------

_stated_system_facts := [
	["malware_protection", "SR 3.2", 1],
	["application_whitelisting", "SR 3.2", 2],
	["error_messages_expose_sensitive_data", "SR 3.7", 1],
]

_sl_at_least(n) if n <= 1

_sl_at_least(n) if {
	is_number(input.target_sl)
	input.target_sl >= n
}

violations contains msg if {
	some [fact, requirement, min_sl] in _stated_system_facts
	_sl_at_least(min_sl)
	some system in _ics_systems_rows
	not is_boolean(object.get(system, fact, null))
	msg := sprintf(
		"IEC 62443 %s (SI): ICS system '%v' does not state %s as true or false, so the requirement cannot be decided.%s",
		[requirement, object.get(system, "name", "<unnamed>"), fact, _ev_item(system, fact)],
	)
}

# An inventory is evidence only as a non-empty array: null, a string or an empty list is "not collected".
_ics_systems_collected if {
	is_array(input.ics_systems)
	count(input.ics_systems) > 0
}

# ---------------------------------------------------------------------------
# Evidence rule: only the boolean true passes a yes/no fact. A fact that is
# absent, null or not a boolean fails its check, and the finding names the
# evidence problem.
# ---------------------------------------------------------------------------

default _facts := {}

_facts := _input

_evidence_note(value, name) := "" if {
	is_boolean(value)
} else := sprintf(" (evidence missing: %s not collected)", [name]) if {
	value == null
} else := sprintf(" (evidence invalid: %s is not a boolean, got %s)", [name, type_name(value)])

_ev_input(path) := _evidence_note(object.get(_facts, split(path, "."), null), concat(".", ["input", path]))

_ev_item(item, path) := _evidence_note(object.get(item, split(path, "."), null), path) if {
	is_object(item)
} else := sprintf(" (evidence invalid: item is not an object, got %s; %s not collected)", [type_name(item), path])
