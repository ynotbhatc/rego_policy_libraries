# METADATA
# title: "FBI CJIS Security Policy v6.1 — Identification and Authentication (IA)"
# custom:
#   class: compliance
#   framework: cjis
#   source: fbi
#   domains: [us-federal, justice]
#   coverage:
#     checks: 9
#     cited: 8
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cjis.identification_authentication

import rego.v1

# FBI CJIS Security Policy (CJISSECPOL) v6.1, 2026-06-25 — Identification and Authentication (IA).
# Ids and names are the policy's own; each title is this library's short statement of the whole duty.
# Input: input.cjis.identification_authentication.controls["<id>"] == true, attested by the assessor for the whole control.
# Attest true only when every part is met, or when the condition the control names does not arise at the agency.
# The v5.9.x leaf, `requirements`, is not read: its ids (such as "AC-3") meant something else.
control_rows := [
	{"id": "IA-2", "name": "Identification and Authentication (Organizational Users)", "title": "Each organizational user is uniquely identified and authenticated, and processes acting for a user are tied to that identity"},
	{"id": "IA-2(1)", "name": "Identification and Authentication (Organizational Users) | Multi-Factor Authentication to Privileged Accounts", "title": "Multi-factor authentication is enforced for privileged accounts"},
	{"id": "IA-2(2)", "name": "Identification and Authentication (Organizational Users) | Multi-Factor Authentication to Non-Privileged Accounts", "title": "Multi-factor authentication is enforced for non-privileged accounts"},
	{"id": "IA-3", "name": "Device Identification and Authentication", "title": "Agency-managed devices are uniquely identified and authenticated before they connect"},
	{"id": "IA-4", "name": "Identifier Management", "title": "Identifiers are assigned with authorization to the intended user, role, service or device, and are not reused for one year"},
	{"id": "IA-5(1)", "name": "Authenticator Management | Authenticator Types", "title": "Each authenticator type in use meets its IA-5(1) requirements; user-chosen passwords have at least 8 characters and are compared with a list of common and compromised passwords that is updated quarterly"},
	{"id": "IA-5(6)", "name": "Authenticator Management | Protection of Authenticators", "title": "Authenticators are protected to the level of the information they give access to"},
	{"id": "IA-6", "name": "Authentication Feedback", "title": "Authentication feedback, such as a typed password, is obscured"},
]

requirements := {r.id: r | some r in control_rows}

# Every control, enhancement or numbered section of this policy area that carries a requirement in v6.1.
standard_controls := {
	"IA-0", "IA-1", "IA-2", "IA-2(1)", "IA-2(2)", "IA-2(8)", "IA-2(12)", "IA-3", "IA-4", "IA-4(4)", "IA-5",
	"IA-5(1)", "IA-5(2)", "IA-5(6)", "IA-6", "IA-7", "IA-8", "IA-8(1)", "IA-8(2)", "IA-8(4)", "IA-11", "IA-12",
	"IA-12(2)", "IA-12(3)", "IA-12(5)",
}

attested(id) if input.cjis.identification_authentication.controls[id] == true

# Fail closed: an unattested control is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("CJIS [Identification and Authentication] %s: %s — not met", [id, m.title])
}

not_assessed := standard_controls - object.keys(requirements)

# The result for the controls that have a check.
default assessed_checks_compliant := false

assessed_checks_compliant if count(violation) == 0

# The result for the policy area: false while a control of the area has no check.
default area_compliant := false

area_compliant if {
	assessed_checks_compliant
	count(not_assessed) == 0
}

compliance_report := {
	"policy_area": "IA",
	"area_name": "Identification and Authentication",
	"requirements_evaluated": count(requirements),
	"assessed_controls": count(requirements),
	"failed_controls": count(violation),
	"standard_total": count(standard_controls),
	"not_assessed": not_assessed,
	"violations": violation,
	"violation_count": count(violation),
	"assessed_checks_compliant": assessed_checks_compliant,
	"compliant": area_compliant,
}
