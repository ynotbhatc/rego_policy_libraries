# METADATA
# title: "FBI CJIS Security Policy v6.1 — Assessment, Authorization, and Monitoring (CA)"
# custom:
#   class: compliance
#   framework: cjis
#   source: fbi
#   domains: [us-federal, justice]
#   coverage:
#     checks: 3
#     cited: 2
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cjis.assessment_authorization_monitoring

import rego.v1

# FBI CJIS Security Policy (CJISSECPOL) v6.1, 2026-06-25 — Assessment, Authorization, and Monitoring (CA).
# Ids and names are the policy's own; each title is this library's short statement of the whole duty.
# Input: input.cjis.assessment_authorization_monitoring.controls["<id>"] == true, attested by the assessor for the whole control.
# Attest true only when every part is met, or when the condition the control names does not arise at the agency.
# The v5.9.x leaf, `requirements`, is not read: its ids (such as "AC-3") meant something else.
control_rows := [
	{"id": "CA-3", "name": "Information Exchange", "title": "The applicable signed CJIS user agreements are in place, each documents interfaces, controls and responsibilities, they are reviewed at least triennially or on a change of signatory, and secondary dissemination of CHRI is logged and the requestor validated"},
	{"id": "CA-5", "name": "Plan of Action and Milestones", "title": "Weaknesses found in assessments and audits are tracked to correction in a plan of action and milestones that is updated at least every six months"},
]

requirements := {r.id: r | some r in control_rows}

# Every control, enhancement or numbered section of this policy area that carries a requirement in v6.1.
standard_controls := {
	"CA-1", "CA-2", "CA-2(1)", "CA-3", "CA-5", "CA-6", "CA-7", "CA-7(1)", "CA-7(4)", "CA-9",
}

attested(id) if input.cjis.assessment_authorization_monitoring.controls[id] == true

# Fail closed: an unattested control is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("CJIS [Assessment, Authorization, and Monitoring] %s: %s — not met", [id, m.title])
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
	"policy_area": "CA",
	"area_name": "Assessment, Authorization, and Monitoring",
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
