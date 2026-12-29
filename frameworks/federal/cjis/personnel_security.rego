# METADATA
# title: "FBI CJIS Security Policy v6.1 — Personnel Security (PS)"
# custom:
#   class: compliance
#   framework: cjis
#   source: fbi
#   domains: [us-federal, justice]
#   coverage:
#     checks: 6
#     cited: 5
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cjis.personnel_security

import rego.v1

# FBI CJIS Security Policy (CJISSECPOL) v6.1, 2026-06-25 — Personnel Security (PS).
# Ids and names are the policy's own; each title is this library's short statement of the whole duty.
# Input: input.cjis.personnel_security.controls["<id>"] == true, attested by the assessor for the whole control.
# Attest true only when every part is met, or when the condition the control names does not arise at the agency.
# The v5.9.x leaf, `requirements`, is not read: its ids (such as "AC-3") meant something else.
# PS-3(b) recommends rescreening; it is not a requirement, so no check fails for its absence.
control_rows := [
	{"id": "PS-3", "name": "Personnel Screening", "title": "State of residency and national fingerprint-based record checks are completed before access is authorized, and access waits for the designated official to review any criminal history record"},
	{"id": "PS-4", "name": "Personnel Termination", "title": "On termination, system access is disabled within 24 hours, authenticators and credentials are revoked, an exit interview is held and agency property is retrieved"},
	{"id": "PS-5", "name": "Personnel Transfer", "title": "On transfer or reassignment, the need for access is reviewed and access is changed within 24 hours"},
	{"id": "PS-7", "name": "External Personnel Security", "title": "External providers must comply with the agency's personnel security requirements and give notice of transfers and terminations within 24 hours, and their compliance is monitored"},
	{"id": "PS-8", "name": "Personnel Sanctions", "title": "A formal sanctions process applies to individuals who break security and privacy policy, and the responsible personnel are notified within 24 hours when it starts"},
]

requirements := {r.id: r | some r in control_rows}

# Every control, enhancement or numbered section of this policy area that carries a requirement in v6.1.
standard_controls := {
	"PS-1", "PS-2", "PS-3", "PS-4", "PS-5", "PS-6", "PS-7", "PS-8", "PS-9",
}

attested(id) if input.cjis.personnel_security.controls[id] == true

# Fail closed: an unattested control is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("CJIS [Personnel Security] %s: %s — not met", [id, m.title])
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
	"policy_area": "PS",
	"area_name": "Personnel Security",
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
