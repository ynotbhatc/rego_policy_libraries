# METADATA
# title: "FBI CJIS Security Policy v6.1 — Media Protection (MP)"
# custom:
#   class: compliance
#   framework: cjis
#   source: fbi
#   domains: [us-federal, justice]
#   coverage:
#     checks: 5
#     cited: 4
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cjis.media_protection

import rego.v1

# FBI CJIS Security Policy (CJISSECPOL) v6.1, 2026-06-25 — Media Protection (MP).
# Ids and names are the policy's own; each title is this library's short statement of the whole duty.
# Input: input.cjis.media_protection.controls["<id>"] == true, attested by the assessor for the whole control.
# Attest true only when every part is met, or when the condition the control names does not arise at the agency.
# The v5.9.x leaf, `requirements`, is not read: its ids (such as "AC-3") meant something else.
control_rows := [
	{"id": "MP-2", "name": "Media Access", "title": "Access to digital and non-digital media is restricted to authorized individuals"},
	{"id": "MP-4", "name": "Media Storage", "title": "Media is stored securely in physically secure locations or controlled areas until it is sanitized or destroyed, and CJI on digital media is encrypted where physical and personnel restrictions are not feasible"},
	{"id": "MP-5", "name": "Media Transport", "title": "Media in transport outside secure areas is encrypted or equally protected, accounted for, documented and handled only by authorized personnel"},
	{"id": "MP-6", "name": "Media Sanitization", "title": "Digital media is overwritten at least three times, degaussed or destroyed before disposal, release or reuse, and non-digital media is destroyed by crosscut shredding or incineration"},
]

requirements := {r.id: r | some r in control_rows}

# Every control, enhancement or numbered section of this policy area that carries a requirement in v6.1.
standard_controls := {
	"MP-1", "MP-2", "MP-3", "MP-4", "MP-5", "MP-6", "MP-7",
}

attested(id) if input.cjis.media_protection.controls[id] == true

# Fail closed: an unattested control is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("CJIS [Media Protection] %s: %s — not met", [id, m.title])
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
	"policy_area": "MP",
	"area_name": "Media Protection",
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
