# METADATA
# title: "IEC 62443-3-3 FR 1 — Identification and Authentication Control (IAC)"
# custom:
#   class: ot
#   framework: iec_62443
#   source: iec
#   domains: [ot, industrial]
#   coverage:
#     checks: 45
#     cited: 19
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package iec_62443.fr1

import rego.v1

# The input document, or {} when there is none: with no input document at all `input` is undefined, and an
# object.get(input, ...) inside the report would leave the whole report undefined instead of not compliant.
default _input := {}

_input := input if is_object(input)

# =============================================================================
# IEC 62443-3-3:2013 FR 1 — Identification and Authentication Control (IAC)
#
# Edition: IEC 62443-3-3:2013 (edition 1.0, System security requirements and
# security levels). SR and RE numbers below are that edition's.
#
# Purpose: Identify and authenticate all users (humans, software processes,
# and devices) before allowing them to access the IACS.
#
# Security Requirements (SRs):
#   SR 1.1  — Human user identification and authentication
#   SR 1.2  — Software process and device identification and authentication
#   SR 1.3  — Account management
#   SR 1.4  — Identifier management
#   SR 1.5  — Authenticator management
#   SR 1.6  — Wireless access management
#   SR 1.7  — Strength of password-based authentication
#   SR 1.8  — Public key infrastructure (PKI) certificates
#   SR 1.9  — Strength of public key authentication
#   SR 1.10 — Authenticator feedback
#   SR 1.11 — Unsuccessful login attempts
#   SR 1.12 — System use notification
#   SR 1.13 — Access via untrusted networks
#
# Input shape:
#   input.target_sl                            - int (1–4)
#   input.ics_systems[]
#     .name                                    - string
#     .unique_identification                   - bool
#     .mfa_enabled                             - bool
#     .default_credentials_unchanged           - bool
#     .password_min_length                     - int
#     .password_complexity                     - bool
#     .account_lockout_threshold               - int
#     .wireless_access                         - bool
#     .wireless_encrypted                      - bool
#     .system_use_notification                 - bool
#     .audit_logging_enabled                   - bool
#   input.authentication
#     .pki_or_certificate_based                - bool
#     .centralized_identity_management         - bool
#     .session_timeout_minutes                 - int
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
_org_value_names := {"lockout_threshold_max", "lockout_threshold_sl2_max", "password_min_length_min", "password_min_length_sl2_min"}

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

# A missing value fails closed: absent password length/lockout/feedback is a violation.
min_value_at_least(system, key, n) if {
	is_number(system[key])
	system[key] >= n
}

# Lockout must be enabled (> 0) and no more than n failed attempts.
lockout_within(system, n) if {
	is_number(system.account_lockout_threshold)
	system.account_lockout_threshold > 0
	system.account_lockout_threshold <= n
}

# SL-dependent requirements (SR x RE y) are gated on target_sl. Without it they
# silently never run, so its absence is itself a violation.
violations contains sprintf("IEC 62443 FR 1 (IAC): evidence missing - input.target_sl %s; Security Level dependent requirements cannot be evaluated", [_target_sl_problem])

# ---------------------------------------------------------------------------
# SR 1.1 — Human user identification and authentication
# All human users must be uniquely identified and authenticated before access.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.unique_identification == true
	finding := sprintf(
		"IEC 62443 SR 1.1 (IAC): ICS system '%v' does not enforce unique user identification. Every human user must have a unique identifier.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "unique_identification")])
}

# SR 1.1 RE 1 (SL 2+): Multi-factor authentication for all interfaces
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	some system in _ics_systems_rows
	not system.mfa_enabled == true
	finding := sprintf(
		"IEC 62443 SR 1.1 RE 1 SL%v (IAC): ICS system '%v' does not enforce multi-factor authentication. MFA is required at Security Level 2+.",
		[input.target_sl, system.name],
	)
	msg := concat("", [finding, _ev_item(system, "mfa_enabled")])
}

# SR 1.1 RE 2 (SL 3+): Hardware token-based authentication
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 3
	not input.authentication.hardware_token_authentication == true
	finding := sprintf(
		"IEC 62443 SR 1.1 RE 2 SL%v (IAC): Hardware token-based authentication is not implemented. Required at Security Level 3+.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("authentication.hardware_token_authentication")])
}

# ---------------------------------------------------------------------------
# SR 1.2 — Software process and device identification and authentication
# Software processes and devices must be identified and authenticated.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.device_authentication == true
	finding := sprintf(
		"IEC 62443 SR 1.2 (IAC): ICS system '%v' does not authenticate software processes or devices. Device-to-device authentication is required.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "device_authentication")])
}

# SR 1.2 RE 1 (SL 2+): Unique identification for all devices
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	some system in _ics_systems_rows
	not system.device_unique_id == true
	finding := sprintf(
		"IEC 62443 SR 1.2 RE 1 SL%v (IAC): ICS system '%v' devices do not have unique identifiers. All IACS devices must have unique IDs at SL 2+.",
		[input.target_sl, system.name],
	)
	msg := concat("", [finding, _ev_item(system, "device_unique_id")])
}

# ---------------------------------------------------------------------------
# SR 1.3 — Account management
# Manage accounts for human users, software processes, and devices.
# ---------------------------------------------------------------------------

violations contains msg if {
	not input.authentication.centralized_identity_management == true
	finding := "IEC 62443 SR 1.3 (IAC): No centralized account management. IACS accounts must be centrally managed, reviewed, and deprovisioned promptly."
	msg := concat("", [finding, _ev_input("authentication.centralized_identity_management")])
}

violations contains msg if {
	some system in _ics_systems_rows
	not system.account_review_process == true
	finding := sprintf(
		"IEC 62443 SR 1.3 (IAC): ICS system '%v' has no periodic account review process. Accounts must be reviewed regularly for continued business need.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "account_review_process")])
}

# SR 1.3 RE 1 (SL 2+): Unified account management policy
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	not input.authentication.unified_account_policy == true
	finding := sprintf(
		"IEC 62443 SR 1.3 RE 1 SL%v (IAC): No unified account management policy across all IACS components. Required at Security Level 2+.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("authentication.unified_account_policy")])
}

# ---------------------------------------------------------------------------
# SR 1.4 — Identifier management
# Manage identifiers by uniqueness, re-use prevention, and revocation.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	system.default_credentials_unchanged == true
	msg := sprintf(
		"IEC 62443 SR 1.4 (IAC): ICS system '%v' uses unchanged default credentials. Default identifiers are a critical vulnerability — change all defaults before deployment.",
		[system.name],
	)
}

violations contains msg if {
	not input.authentication.identifier_reuse_prevented == true
	finding := "IEC 62443 SR 1.4 (IAC): IACS does not prevent identifier reuse for a defined period. Deactivated identifiers must not be reassigned for a period the organization defines."
	msg := concat("", [finding, _ev_input("authentication.identifier_reuse_prevented")])
}

# ---------------------------------------------------------------------------
# SR 1.5 — Authenticator management
# Manage authenticators (passwords, tokens, keys) through their lifecycle.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.authenticator_lifecycle_managed == true
	finding := sprintf(
		"IEC 62443 SR 1.5 (IAC): ICS system '%v' has no authenticator lifecycle management. Passwords, keys, and tokens must have defined issuance, rotation, and revocation policies.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "authenticator_lifecycle_managed")])
}

violations contains msg if {
	not input.authentication.initial_authenticator_secure_distribution == true
	finding := "IEC 62443 SR 1.5 (IAC): Authenticators are not distributed via secure channels. Initial credentials must be delivered through a secure out-of-band mechanism."
	msg := concat("", [finding, _ev_input("authentication.initial_authenticator_secure_distribution")])
}

# ---------------------------------------------------------------------------
# SR 1.6 — Wireless access management
# Authenticate wireless connections to the IACS.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	system.wireless_access == true
	not system.wireless_encrypted == true
	finding := sprintf(
		"IEC 62443 SR 1.6 (IAC): ICS system '%v' has unencrypted wireless access. All wireless connections to IACS must use strong authentication and encryption.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "wireless_encrypted")])
}

violations contains msg if {
	some system in _ics_systems_rows
	system.wireless_access == true
	not system.wireless_authentication == true
	finding := sprintf(
		"IEC 62443 SR 1.6 (IAC): ICS system '%v' wireless access lacks authentication. Mutual authentication is required for all IACS wireless connections.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "wireless_authentication")])
}

violations contains msg if {
	not input.network.wireless_policy_documented == true
	finding := "IEC 62443 SR 1.6 (IAC): No wireless access policy for IACS. A documented policy defining allowed wireless use is required."
	msg := concat("", [finding, _ev_input("network.wireless_policy_documented")])
}

# ---------------------------------------------------------------------------
# SR 1.7 — Strength of password-based authentication
# Enforce minimum password strength requirements.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not min_value_at_least(system, "password_min_length", _org_value("password_min_length_min", 8))
	finding := sprintf(
		"IEC 62443 SR 1.7 (IAC): ICS system '%v' has minimum password length of %v characters. This is below the minimum length.",
		[system.name, object.get(system, "password_min_length", "not set")],
	)
	msg := concat("", [finding, _org_note("password_min_length_min", 8)])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	some system in _ics_systems_rows
	not min_value_at_least(system, "password_min_length", _org_value("password_min_length_sl2_min", 12))
	finding := sprintf(
		"IEC 62443 SR 1.7 RE 1 SL%v (IAC): ICS system '%v' has minimum password length of %v. This is below the minimum length at Security Level 2+.",
		[input.target_sl, system.name, object.get(system, "password_min_length", "not set")],
	)
	msg := concat("", [finding, _org_note("password_min_length_sl2_min", 12)])
}

violations contains msg if {
	some system in _ics_systems_rows
	not system.password_complexity == true
	finding := sprintf(
		"IEC 62443 SR 1.7 (IAC): ICS system '%v' does not enforce password complexity. Passwords must include uppercase, lowercase, digits, and special characters.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "password_complexity")])
}

# ---------------------------------------------------------------------------
# SR 1.8 — Public key infrastructure (PKI) certificates
# Validate PKI certificates used for authentication.
# ---------------------------------------------------------------------------

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 3
	not input.authentication.pki_or_certificate_based == true
	finding := sprintf(
		"IEC 62443 SR 1.8 SL%v (IAC): PKI/certificate-based authentication is not implemented. Required at Security Level 3+ for strong identity assurance.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("authentication.pki_or_certificate_based")])
}

violations contains msg if {
	input.authentication.pki_or_certificate_based == true
	not input.authentication.certificate_revocation_checking == true
	finding := "IEC 62443 SR 1.8 (IAC): Certificate revocation checking (CRL/OCSP) is not implemented. Revoked certificates must be detected and rejected."
	msg := concat("", [finding, _ev_input("authentication.certificate_revocation_checking")])
}

# ---------------------------------------------------------------------------
# SR 1.9 — Strength of public key authentication
# Enforce cryptographic algorithm and key length requirements.
# ---------------------------------------------------------------------------

violations contains msg if {
	input.authentication.pki_or_certificate_based == true
	not input.authentication.strong_cryptography == true
	finding := "IEC 62443 SR 1.9 (IAC): Public key authentication uses weak cryptographic algorithms. Use RSA 2048+, ECDSA 256+, or equivalent strength algorithms."
	msg := concat("", [finding, _ev_input("authentication.strong_cryptography")])
}

# ---------------------------------------------------------------------------
# SR 1.10 — Authenticator feedback
# Obscure authentication feedback (e.g., mask passwords during entry).
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.authenticator_feedback_obscured == true
	msg := sprintf(
		"IEC 62443 SR 1.10 (IAC): ICS system '%v' displays authenticator feedback in plaintext. Authentication information (passwords, tokens) must be obscured during entry.",
		[system.name],
	)
}

# ---------------------------------------------------------------------------
# SR 1.11 — Unsuccessful login attempts
# Enforce lockout after a defined number of failed authentication attempts.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not lockout_within(system, _org_value("lockout_threshold_max", 10))
	finding := sprintf(
		"IEC 62443 SR 1.11 (IAC): ICS system '%v' allows %v failed login attempts before lockout. This is above the lockout threshold limit, or lockout is off.",
		[system.name, object.get(system, "account_lockout_threshold", "not set")],
	)
	msg := concat("", [finding, _org_note("lockout_threshold_max", 10)])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	some system in _ics_systems_rows
	not lockout_within(system, _org_value("lockout_threshold_sl2_max", 5))
	finding := sprintf(
		"IEC 62443 SR 1.11 RE 1 SL%v (IAC): ICS system '%v' allows %v failed login attempts. This is above the lockout threshold limit at Security Level 2+, or lockout is off.",
		[input.target_sl, system.name, object.get(system, "account_lockout_threshold", "not set")],
	)
	msg := concat("", [finding, _org_note("lockout_threshold_sl2_max", 5)])
}

violations contains msg if {
	some system in _ics_systems_rows
	not system.account_lockout_enabled == true
	finding := sprintf(
		"IEC 62443 SR 1.11 (IAC): ICS system '%v' has no account lockout policy. Account lockout after failed attempts is required.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "account_lockout_enabled")])
}

# ---------------------------------------------------------------------------
# SR 1.12 — System use notification
# Display a warning banner before authentication.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.system_use_notification == true
	finding := sprintf(
		"IEC 62443 SR 1.12 (IAC): ICS system '%v' does not display a system use notification. A warning banner indicating authorized use only must be displayed before login.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "system_use_notification")])
}

# ---------------------------------------------------------------------------
# SR 1.13 — Access via untrusted networks
# Authenticate and monitor access via untrusted networks (e.g., Internet, WiFi).
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	system.remote_access_enabled == true
	not system.remote_access_controlled == true
	finding := sprintf(
		"IEC 62443 SR 1.13 (IAC): ICS system '%v' has uncontrolled remote access. Remote access via untrusted networks must use VPN, jump host, or equivalent controls.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "remote_access_controlled")])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	some system in _ics_systems_rows
	system.remote_access_enabled == true
	not system.remote_access_mfa == true
	finding := sprintf(
		"IEC 62443 SR 1.13 RE 1 SL%v (IAC): ICS system '%v' remote access does not enforce MFA. Multi-factor authentication is required for all remote IACS access at SL 2+.",
		[input.target_sl, system.name],
	)
	msg := concat("", [finding, _ev_item(system, "remote_access_mfa")])
}

# ---------------------------------------------------------------------------
# Compliance Aggregation
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Evidence missing: a requirement with no evidence cannot be reported as passing
# (semantic review 2026-11-13)
# ---------------------------------------------------------------------------

violations contains "IEC 62443 SR 1.1 (IAC): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 1.2 (IAC): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 1.7 (IAC): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 1.10 (IAC): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 1.11 (IAC): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 1.12 (IAC): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 1.13 (IAC): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 1.8 (IAC): evidence missing — input.authentication not collected, so this requirement cannot be verified" if {
	not _authentication_collected
}

violations contains "IEC 62443 SR 1.9 (IAC): evidence missing — input.authentication not collected, so this requirement cannot be verified" if {
	not _authentication_collected
}

# input.authentication is evidence when it is an object that holds at least one value: null, or an object whose every
# field is null, is not collected.
default _authentication_collected := false

_authentication_collected if {
	is_object(object.get(_input, "authentication", null))
	some leaf in [x |
		[_, x] := walk(_input.authentication)
		not is_object(x)
		not is_array(x)
		x != null
	]
	leaf != null
}

compliant if count(violations) == 0

fr1_passing_srs := count([sr |
	sr := [
		count([v | some v in violations; contains(v, "SR 1.1 ")]) == 0,
		count([v | some v in violations; contains(v, "SR 1.2 ")]) == 0,
		count([v | some v in violations; contains(v, "SR 1.3 ")]) == 0,
		count([v | some v in violations; contains(v, "SR 1.4 ")]) == 0,
		count([v | some v in violations; contains(v, "SR 1.5 ")]) == 0,
		count([v | some v in violations; contains(v, "SR 1.6 ")]) == 0,
		count([v | some v in violations; contains(v, "SR 1.7 ")]) == 0,
		count([v | some v in violations; contains(v, "SR 1.8 ")]) == 0,
		count([v | some v in violations; contains(v, "SR 1.9 ")]) == 0,
		count([v | some v in violations; contains(v, "SR 1.10 ")]) == 0,
		count([v | some v in violations; contains(v, "SR 1.11 ")]) == 0,
		count([v | some v in violations; contains(v, "SR 1.12 ")]) == 0,
		count([v | some v in violations; contains(v, "SR 1.13 ")]) == 0,
	][_]
	sr == true
])

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# A parameter block that is present must be an object: a string or an array used to be ignored without a word.
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "iec_62443_parameters"

_op_spec := {
	"lockout_threshold_max": {"default": 10, "limit": "max"},
	"lockout_threshold_sl2_max": {"default": 5, "limit": "max"},
	"password_min_length_min": {"default": 8, "limit": "min"},
	"password_min_length_sl2_min": {"default": 12, "limit": "min"},
}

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
	"foundational_requirement": "FR 1",
	"title": "Identification and Authentication Control (IAC)",
	"standard": "IEC 62443-3-3",
	"target_sl": object.get(_input, ["target_sl"], 0),
	"total_srs": 13,
	"passing_srs": fr1_passing_srs,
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
	["default_credentials_unchanged", "SR 1.4", 1],
	["wireless_access", "SR 1.6", 1],
	["remote_access_enabled", "SR 1.13", 1],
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
		"IEC 62443 %s (IAC): ICS system '%v' does not state %s as true or false, so the requirement cannot be decided.%s",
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
