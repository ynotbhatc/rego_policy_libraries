# METADATA
# title: "FBI CJIS Security Policy v6.1 — Incident Response (IR)"
# custom:
#   class: compliance
#   framework: cjis
#   source: fbi
#   domains: [us-federal, justice]
#   coverage:
#     checks: 7
#     cited: 6
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cjis.incident_response

import rego.v1

# FBI CJIS Security Policy (CJISSECPOL) v6.1, 2026-06-25 — Incident Response (IR).
# Ids and names are the policy's own; each title is this library's short statement of the whole duty.
# Input: input.cjis.incident_response.controls["<id>"] == true, attested by the assessor for the whole control.
# Attest true only when every part is met, or when the condition the control names does not arise at the agency.
# The v5.9.x leaf, `requirements`, is not read: its ids (such as "AC-3") meant something else.
control_rows := [
	{"id": "IR-2", "name": "Incident Response Training", "title": "Users receive incident response training for their role before they take the role or gain access, and annually after that"},
	{"id": "IR-3", "name": "Incident Response Testing", "title": "The incident response capability is tested annually"},
	{"id": "IR-4", "name": "Incident Handling", "title": "Incident handling covers preparation, detection and analysis, containment, eradication and recovery, and lessons learned change the procedures, training and testing"},
	{"id": "IR-5", "name": "Incident Monitoring", "title": "Incidents are tracked and documented"},
	{"id": "IR-6", "name": "Incident Reporting", "title": "Suspected incidents are reported internally within one hour of discovery, and incident information goes to the CSO, SIB Chief or Interface Agency Official and to the FBI CJIS ISO"},
	{"id": "IR-8", "name": "Incident Response Plan", "title": "An incident response plan with the content the policy lists is maintained, distributed, updated and protected"},
]

requirements := {r.id: r | some r in control_rows}

# Every control, enhancement or numbered section of this policy area that carries a requirement in v6.1.
standard_controls := {
	"IR-1", "IR-2", "IR-2(3)", "IR-3", "IR-3(2)", "IR-4", "IR-4(1)", "IR-5", "IR-6", "IR-6(1)", "IR-6(3)", "IR-7",
	"IR-7(1)", "IR-8", "IR-8(1)",
}

attested(id) if input.cjis.incident_response.controls[id] == true

# Fail closed: an unattested control is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("CJIS [Incident Response] %s: %s — not met", [id, m.title])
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
	"policy_area": "IR",
	"area_name": "Incident Response",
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
