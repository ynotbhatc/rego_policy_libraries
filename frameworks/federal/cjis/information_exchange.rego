# METADATA
# title: "FBI CJIS Security Policy v6.1 — Information Exchange Agreements"
# custom:
#   class: compliance
#   framework: cjis
#   source: fbi
#   domains: [us-federal, justice]
#   coverage:
#     checks: 2
#     cited: 1
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cjis.information_exchange

import rego.v1

# FBI CJIS Security Policy (CJISSECPOL) v6.1, 2026-06-25 — Information Exchange Agreements.
# Ids and names are the policy's own; each title is this library's short statement of the whole duty.
# Input: input.cjis.information_exchange.controls["<id>"] == true, attested by the assessor for the whole control.
# Attest true only when every part is met, or when the condition the control names does not arise at the agency.
# The v5.9.x leaf, `requirements`, is not read: its ids (such as "AC-3") meant something else.
# The agreements themselves (user agreements, triennial review, secondary dissemination) are CA-3; management control
# agreements and the Security Addendum are SA-9.
control_rows := [
	{"id": "5.1.1", "name": "Information Exchange", "title": "Before CJI is exchanged, a formal agreement is in place that sets out roles, responsibilities, data ownership and the security controls and conditions of the CJIS Security Policy"},
]

requirements := {r.id: r | some r in control_rows}

# Every control, enhancement or numbered section of this policy area that carries a requirement in v6.1.
standard_controls := {
	"5.1", "5.1.1", "5.1.2", "5.1.2.1",
}

attested(id) if input.cjis.information_exchange.controls[id] == true

# Fail closed: an unattested control is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("CJIS [Information Exchange Agreements] %s: %s — not met", [id, m.title])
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
	"policy_area": "5.1",
	"area_name": "Information Exchange Agreements",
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
