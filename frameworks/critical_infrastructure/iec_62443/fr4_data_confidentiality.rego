# METADATA
# title: "IEC 62443-3-3 FR 4 — Data Confidentiality (DC)"
# custom:
#   class: ot
#   framework: iec_62443
#   source: iec
#   domains: [ot, industrial]
#   coverage:
#     checks: 17
#     cited: 3
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package iec_62443.fr4

import rego.v1

# The input document, or {} when there is none: with no input document at all `input` is undefined, and an
# object.get(input, ...) inside the report would leave the whole report undefined instead of not compliant.
default _input := {}

_input := input if is_object(input)

# =============================================================================
# IEC 62443-3-3:2013 FR 4 — Data Confidentiality (DC)
#
# Edition: IEC 62443-3-3:2013 (edition 1.0, System security requirements and
# security levels). SR and RE numbers below are that edition's.
#
# Purpose: Ensure confidentiality of information on communication channels
# and in data repositories used by or within the IACS.
#
# Security Requirements (SRs):
#   SR 4.1 — Information confidentiality
#   SR 4.2 — Information persistence
#   SR 4.3 — Use of cryptography
#
# Input shape:
#   input.target_sl                              - int (1–4)
#   input.ics_systems[]
#     .name                                      - string
#     .sensitive_data_transmitted                - bool
#     .data_encrypted_in_transit                 - bool
#     .data_at_rest_protected                    - bool
#     .media_sanitization_procedure              - bool
#     .approved_cryptographic_algorithms         - bool
#     .cryptographic_key_management              - bool
#     .fips_140_2_compliant                      - bool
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

# ---------------------------------------------------------------------------
# SR 4.1 — Information confidentiality
# Protect the confidentiality of information at rest and in transit.
# ---------------------------------------------------------------------------

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	some system in _ics_systems_rows

	# unknown (absent) counts as sensitive: only an explicit false exempts the system
	object.get(system, "sensitive_data_transmitted", true) != false
	not system.data_encrypted_in_transit == true
	finding := sprintf(
		"IEC 62443 SR 4.1 SL%v (DC): ICS system '%v' transmits sensitive data without encryption. All sensitive IACS communications must be encrypted in transit at Security Level 2+.",
		[input.target_sl, system.name],
	)
	msg := concat("", [finding, _ev_item(system, "data_encrypted_in_transit")])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	some system in _ics_systems_rows
	not system.data_at_rest_protected == true
	finding := sprintf(
		"IEC 62443 SR 4.1 SL%v (DC): ICS system '%v' does not protect data at rest. Configuration databases, historian data, and operational data must be encrypted or access-controlled at Security Level 2+.",
		[input.target_sl, system.name],
	)
	msg := concat("", [finding, _ev_item(system, "data_at_rest_protected")])
}

# SR 4.1 RE 1 (SL 3+): Encryption of all IACS data in transit
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 3
	some system in _ics_systems_rows
	not system.data_encrypted_in_transit == true
	finding := sprintf(
		"IEC 62443 SR 4.1 RE 1 SL%v (DC): ICS system '%v' does not encrypt all communications in transit. At Security Level 3+, all IACS data in transit must be encrypted regardless of sensitivity classification.",
		[input.target_sl, system.name],
	)
	msg := concat("", [finding, _ev_item(system, "data_encrypted_in_transit")])
}

violations contains msg if {
	some system in _ics_systems_rows
	system.data_encrypted_in_transit == true
	not system.tls_version_current == true
	finding := sprintf(
		"IEC 62443 SR 4.1 (DC): ICS system '%v' uses outdated TLS version. TLS 1.2 minimum is required; TLS 1.3 is recommended for IACS communications.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "tls_version_current")])
}

# ---------------------------------------------------------------------------
# SR 4.2 — Information persistence
# Protect residual information from leaking through reuse of resources.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.media_sanitization_procedure == true
	finding := sprintf(
		"IEC 62443 SR 4.2 (DC): ICS system '%v' has no media sanitization procedure. Storage media must be securely sanitized before reuse or disposal to prevent residual data leakage.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "media_sanitization_procedure")])
}

violations contains msg if {
	some system in _ics_systems_rows
	not system.memory_scrubbing_on_deallocation == true
	finding := sprintf(
		"IEC 62443 SR 4.2 (DC): ICS system '%v' does not clear sensitive data from memory on deallocation. Cryptographic keys, passwords, and process data must be zeroed before memory is released.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "memory_scrubbing_on_deallocation")])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	some system in _ics_systems_rows
	not system.secure_deletion_capability == true
	finding := sprintf(
		"IEC 62443 SR 4.2 RE 1 SL%v (DC): ICS system '%v' has no secure deletion capability. Overwrite or cryptographic erasure of sensitive data must be available at Security Level 2+.",
		[input.target_sl, system.name],
	)
	msg := concat("", [finding, _ev_item(system, "secure_deletion_capability")])
}

# ---------------------------------------------------------------------------
# SR 4.3 — Use of cryptography
# Use approved cryptographic algorithms and manage cryptographic keys.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.approved_cryptographic_algorithms == true
	finding := sprintf(
		"IEC 62443 SR 4.3 (DC): ICS system '%v' does not use approved cryptographic algorithms. Cryptography must be based on vetted algorithms (AES-128+, SHA-256+, RSA-2048+, or NIST-approved equivalents).",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "approved_cryptographic_algorithms")])
}

violations contains msg if {
	some system in _ics_systems_rows
	not system.cryptographic_key_management == true
	finding := sprintf(
		"IEC 62443 SR 4.3 (DC): ICS system '%v' has no cryptographic key management. Keys must have defined generation, distribution, storage, rotation, and revocation procedures.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "cryptographic_key_management")])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 3
	some system in _ics_systems_rows
	not system.fips_140_2_compliant == true
	finding := sprintf(
		"IEC 62443 SR 4.3 RE 1 SL%v (DC): ICS system '%v' cryptographic modules are not FIPS 140-2 validated. FIPS 140-2 Level 2+ is required for cryptographic implementations at Security Level 3+.",
		[input.target_sl, system.name],
	)
	msg := concat("", [finding, _ev_item(system, "fips_140_2_compliant")])
}

violations contains msg if {
	some system in _ics_systems_rows
	system.cryptographic_key_management == true
	not system.key_rotation_policy == true
	finding := sprintf(
		"IEC 62443 SR 4.3 (DC): ICS system '%v' has no key rotation policy. Cryptographic keys must be rotated on a defined schedule and immediately upon suspected compromise.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "key_rotation_policy")])
}

violations contains msg if {
	some system in _ics_systems_rows
	system.uses_deprecated_ciphers == true
	msg := sprintf(
		"IEC 62443 SR 4.3 (DC): ICS system '%v' uses deprecated cryptographic ciphers (DES, 3DES, RC4, MD5). These must be replaced with currently approved algorithms.",
		[system.name],
	)
}

# ---------------------------------------------------------------------------
# Compliance Aggregation
# ---------------------------------------------------------------------------

# Fail-closed: without the facts this module keys on, it reports a violation rather than silence.
violations contains "IEC 62443 SR 4.1 (DC): FAIL-CLOSED - facts 'input.ics_systems' were not supplied or are empty; this module cannot be evaluated and is reported non-compliant" if {
	not _ics_systems_collected
}

# SL-dependent requirements are gated on target_sl; without it they never run.
violations contains sprintf("IEC 62443 SR 4.1 (DC): evidence missing - input.target_sl %s; Security Level dependent requirements cannot be evaluated", [_target_sl_problem])

# ---------------------------------------------------------------------------
# Evidence missing: a requirement with no evidence cannot be reported as passing
# (semantic review 2026-11-13)
# ---------------------------------------------------------------------------

violations contains "IEC 62443 SR 4.2 (DC): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 4.3 (DC): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

compliant if count(violations) == 0

# Findings per system security requirement: the messages that carry the requirement's id (an enhancement such as
# "SR x.y RE 1" is a finding of its SR). A requirement passes when it has none. passing_srs and the per-requirement
# results of iec_62443_main (control_results) both read this one map, so they cannot disagree.
_sr_text := {
	"SR 4.1": "SR 4.1",
	"SR 4.2": "SR 4.2",
	"SR 4.3": "SR 4.3",
}

sr_findings := {sr: {v | some v in violations; contains(v, text)} | some sr, text in _sr_text}

fr4_passing_srs := count([sr | some sr, f in sr_findings; count(f) == 0])

compliance_report := {
	"foundational_requirement": "FR 4",
	"title": "Data Confidentiality (DC)",
	"standard": "IEC 62443-3-3",
	"target_sl": object.get(_input, ["target_sl"], 0),
	"total_srs": 3,
	"passing_srs": fr4_passing_srs,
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
	["sensitive_data_transmitted", "SR 4.1", 2],
	["uses_deprecated_ciphers", "SR 4.3", 1],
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
		"IEC 62443 %s (DC): ICS system '%v' does not state %s as true or false, so the requirement cannot be decided.%s",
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
