# METADATA
# title: "IEC 62443-2-4 — Security Program Requirements for IACS Service Providers"
# custom:
#   class: ot
#   framework: iec_62443
#   source: iec
#   domains: [ot, industrial]
#   coverage:
#     checks: 23
#     cited: 11
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package iec_62443.part2_4

import rego.v1

# The input document, or {} when there is none: with no input document at all `input` is undefined, and an
# object.get(input, ...) inside the report would leave the whole report undefined instead of not compliant.
default _input := {}

_input := input if is_object(input)

# =============================================================================
# IEC 62443-2-4 — Security Program Requirements for IACS Service Providers
#
# Purpose: Define security requirements for IACS service providers (integrators,
# maintenance contractors, OEMs, managed service providers) who design, install,
# commission, maintain, or operate IACS on behalf of asset owners.
#
# Key Requirement Areas (SP requirements):
#   SP.01 — Security management
#   SP.02 — Physical security
#   SP.03 — Personnel security
#   SP.04 — Customer security requirements
#   SP.05 — Remote access
#   SP.06 — Temporary connections
#   SP.07 — Security patching
#   SP.08 — Malicious code protection
#   SP.09 — Security event notification
#   SP.10 — Security documentation
#
# Input shape:
#   input.is_iacs_service_provider               - bool
#   input.service_provider
#     .security_program_documented               - bool
#     .customer_security_requirements_reviewed   - bool
#     .installation_protection_measures          - bool
#     .remote_access_security_controlled         - bool
#     .security_event_notification               - bool
#     .personnel_background_checks               - bool
#     .security_training_for_field_staff         - bool
#     .portable_tool_security_policy             - bool
#     .temporary_connection_policy               - bool
#     .security_documentation_provided           - bool
#     .vulnerability_disclosure_process          - bool
#     .incident_notification_sla_hours           - int
#     .remote_access_mfa_enforced                - bool
#     .remote_session_audit_logged               - bool
#     .malware_protection_on_tools               - bool
#     .patch_qualification_for_supplied_systems  - bool
# =============================================================================

default compliant := false

# ── Organization-defined limits ──────────────────────────────────────────────
# The numbers below are limits the organization sets. Until 2026-12-16 the findings stated them as requirements
# of IEC 62443 ("must be 30 minutes or less", "Minimum 90-day retention is required"); this library does not
# quote them from the standard. Each is read from input.iec_62443_parameters.<name> when that is a number above
# 0, and otherwise is the default written at the check, which is the number the check always used. A parameter
# that is present and is not a number above 0 is reported and the default applies.
_org_value_names := {"incident_notification_sla_hours_max"}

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

# Only evaluate if this is an IACS service provider context
# (Asset owners may include this as a vendor assessment checklist)

# ---------------------------------------------------------------------------
# SP.01 — Security Management
# ---------------------------------------------------------------------------

violations contains msg if {
	input.is_iacs_service_provider == true
	not input.service_provider.security_program_documented == true
	finding := "IEC 62443-2-4 SP.01: IACS service provider has no documented security program. A formal security management program addressing all IEC 62443-2-4 requirements is required."
	msg := concat("", [finding, _ev_input("service_provider.security_program_documented")])
}

violations contains msg if {
	input.is_iacs_service_provider == true
	not input.service_provider.vulnerability_disclosure_process == true
	finding := "IEC 62443-2-4 SP.01: No vulnerability disclosure process. The service provider must have a defined process for disclosing and responding to vulnerabilities in supplied IACS products or services."
	msg := concat("", [finding, _ev_input("service_provider.vulnerability_disclosure_process")])
}

# ---------------------------------------------------------------------------
# SP.03 — Personnel Security
# ---------------------------------------------------------------------------

violations contains msg if {
	input.is_iacs_service_provider == true
	not input.service_provider.personnel_background_checks == true
	finding := "IEC 62443-2-4 SP.03: No background checks for IACS field personnel. Personnel with physical or logical access to customer IACS must undergo appropriate background screening."
	msg := concat("", [finding, _ev_input("service_provider.personnel_background_checks")])
}

violations contains msg if {
	input.is_iacs_service_provider == true
	not input.service_provider.security_training_for_field_staff == true
	finding := "IEC 62443-2-4 SP.03: No security training for IACS field staff. Personnel performing IACS integration, installation, or maintenance must be trained on relevant cybersecurity practices."
	msg := concat("", [finding, _ev_input("service_provider.security_training_for_field_staff")])
}

# ---------------------------------------------------------------------------
# SP.04 — Customer Security Requirements
# ---------------------------------------------------------------------------

violations contains msg if {
	input.is_iacs_service_provider == true
	not input.service_provider.customer_security_requirements_reviewed == true
	finding := "IEC 62443-2-4 SP.04: Customer IACS security requirements have not been reviewed. The service provider must formally review and acknowledge customer security requirements before commencing work."
	msg := concat("", [finding, _ev_input("service_provider.customer_security_requirements_reviewed")])
}

violations contains msg if {
	input.is_iacs_service_provider == true
	not input.service_provider.security_documentation_provided == true
	finding := "IEC 62443-2-4 SP.10: Security documentation has not been provided to the customer. Service providers must deliver security documentation (hardening guides, default credentials list, known vulnerabilities) for all supplied IACS components."
	msg := concat("", [finding, _ev_input("service_provider.security_documentation_provided")])
}

violations contains msg if {
	input.is_iacs_service_provider == true
	not input.service_provider.installation_protection_measures == true
	finding := "IEC 62443-2-4 SP.04: No security measures during installation/commissioning. The service provider must implement appropriate security controls during IACS installation to prevent introduction of vulnerabilities."
	msg := concat("", [finding, _ev_input("service_provider.installation_protection_measures")])
}

# ---------------------------------------------------------------------------
# SP.05 — Remote Access
# ---------------------------------------------------------------------------

violations contains msg if {
	input.is_iacs_service_provider == true
	not input.service_provider.remote_access_security_controlled == true
	finding := "IEC 62443-2-4 SP.05: Remote access to customer IACS is not security-controlled. All service provider remote access must go through customer-approved, auditable channels (VPN/jump host) with explicit session authorization."
	msg := concat("", [finding, _ev_input("service_provider.remote_access_security_controlled")])
}

violations contains msg if {
	input.is_iacs_service_provider == true
	not input.service_provider.remote_access_mfa_enforced == true
	finding := "IEC 62443-2-4 SP.05: MFA is not enforced for service provider remote access. Multi-factor authentication is required for all remote IACS access by service providers."
	msg := concat("", [finding, _ev_input("service_provider.remote_access_mfa_enforced")])
}

violations contains msg if {
	input.is_iacs_service_provider == true
	not input.service_provider.remote_session_audit_logged == true
	finding := "IEC 62443-2-4 SP.05: Remote service provider sessions are not audit logged. All remote access sessions must be logged and the logs made available to the asset owner."
	msg := concat("", [finding, _ev_input("service_provider.remote_session_audit_logged")])
}

# ---------------------------------------------------------------------------
# SP.06 — Temporary Connections
# ---------------------------------------------------------------------------

violations contains msg if {
	input.is_iacs_service_provider == true
	not input.service_provider.temporary_connection_policy == true
	finding := "IEC 62443-2-4 SP.06: No policy for temporary connections to IACS. Laptops, diagnostic tools, and temporary devices connected to IACS must be controlled by a formal policy requiring malware scanning, configuration hardening, and session logging."
	msg := concat("", [finding, _ev_input("service_provider.temporary_connection_policy")])
}

violations contains msg if {
	input.is_iacs_service_provider == true
	not input.service_provider.portable_tool_security_policy == true
	finding := "IEC 62443-2-4 SP.06: No portable tool security policy. Service provider laptops and diagnostic tools used on IACS must be hardened, maintained, and free of unauthorized software."
	msg := concat("", [finding, _ev_input("service_provider.portable_tool_security_policy")])
}

violations contains msg if {
	input.is_iacs_service_provider == true
	not input.service_provider.malware_protection_on_tools == true
	finding := "IEC 62443-2-4 SP.06/SP.08: Service provider portable tools lack malware protection. All tools connected to customer IACS must have current malware protection to prevent introduction of malicious code."
	msg := concat("", [finding, _ev_input("service_provider.malware_protection_on_tools")])
}

# ---------------------------------------------------------------------------
# SP.07 — Security Patching for Supplied Systems
# ---------------------------------------------------------------------------

violations contains msg if {
	input.is_iacs_service_provider == true
	not input.service_provider.patch_qualification_for_supplied_systems == true
	finding := "IEC 62443-2-4 SP.07: No patch qualification process for supplied IACS systems. Service providers must qualify and communicate security patches for all IACS products they supply or maintain."
	msg := concat("", [finding, _ev_input("service_provider.patch_qualification_for_supplied_systems")])
}

# ---------------------------------------------------------------------------
# SP.09 — Security Event Notification
# ---------------------------------------------------------------------------

violations contains msg if {
	input.is_iacs_service_provider == true
	not input.service_provider.security_event_notification == true
	finding := "IEC 62443-2-4 SP.09: No security event notification capability. Service providers must notify asset owners of security events that may affect their IACS within defined timeframes."
	msg := concat("", [finding, _ev_input("service_provider.security_event_notification")])
}

violations contains msg if {
	input.is_iacs_service_provider == true
	input.service_provider.security_event_notification == true
	is_number(input.service_provider.incident_notification_sla_hours)
	input.service_provider.incident_notification_sla_hours > _org_value("incident_notification_sla_hours_max", 24)
	finding := sprintf(
		"IEC 62443-2-4 SP.09: Security event notification SLA is %v hours. This is above the notification limit for critical security events; active incidents are notified immediately.",
		[input.service_provider.incident_notification_sla_hours],
	)
	msg := concat("", [finding, _org_note("incident_notification_sla_hours_max", 24)])
}

# A negative value is not a measurement, and it passed the limit until 2026-12-16.
violations contains msg if {
	input.is_iacs_service_provider == true
	input.service_provider.security_event_notification == true
	is_number(input.service_provider.incident_notification_sla_hours)
	input.service_provider.incident_notification_sla_hours < 0
	msg := sprintf("IEC 62443-2-4 SP.09: evidence invalid - input.service_provider.incident_notification_sla_hours is %v; it must not be negative", [input.service_provider.incident_notification_sla_hours])
}

violations contains "IEC 62443-2-4 SP.09: evidence missing - input.service_provider.incident_notification_sla_hours is not a number" if {
	input.is_iacs_service_provider == true
	input.service_provider.security_event_notification == true
	not is_number(object.get(_input, ["service_provider", "incident_notification_sla_hours"], null))
}

# ---------------------------------------------------------------------------
# Compliance Aggregation
# ---------------------------------------------------------------------------

# Fail-closed: without the facts this module keys on, it reports a violation rather than silence.
violations contains "IEC 62443-2-4 SP.01: FAIL-CLOSED - facts 'input.service_provider' were not supplied; this module cannot be evaluated and is reported non-compliant" if {
	not input.service_provider
}

# Applicability gate: every SP check runs only when is_iacs_service_provider == true.
# An explicit false means the module does not apply to this subject (conditional
# applicability, nothing to judge). An ABSENT flag is unknown applicability and
# must not read as "not a service provider": fail closed.
violations contains "IEC 62443-2-4 SP.01: evidence missing - input.is_iacs_service_provider not provided; applicability of the service provider requirements cannot be determined" if {
	not is_boolean(object.get(_input, "is_iacs_service_provider", null))
}

compliant if count(violations) == 0

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# A parameter block that is present must be an object: a string or an array used to be ignored without a word.
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "iec_62443_parameters"

_op_spec := {
	"incident_notification_sla_hours_max": {"default": 24, "limit": "max"},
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
	"part": "IEC 62443-2-4",
	"title": "Security Program Requirements for IACS Service Providers",
	"standard": "IEC 62443-2-4",
	"is_iacs_service_provider": object.get(_input, "is_iacs_service_provider", false),
	"compliant": compliant,
	"violations": violations,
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
