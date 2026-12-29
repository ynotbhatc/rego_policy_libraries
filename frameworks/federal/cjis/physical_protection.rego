# METADATA
# title: "FBI CJIS Security Policy v6.1 — Physical and Environmental Protection (PE)"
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
package cjis.physical_protection

import rego.v1

# FBI CJIS Security Policy (CJISSECPOL) v6.1, 2026-06-25 — Physical and Environmental Protection (PE).
# Ids and names are the policy's own; each title is this library's short statement of the whole duty.
# Input: input.cjis.physical_protection.controls["<id>"] == true, attested by the assessor for the whole control.
# Attest true only when every part is met, or when the condition the control names does not arise at the agency.
# The v5.9.x leaf, `requirements`, is not read: its ids (such as "AC-3") meant something else.
control_rows := [
	{"id": "PE-2", "name": "Physical Access Authorizations", "title": "A list of individuals with authorized facility access is approved, backed by issued credentials, reviewed annually and on personnel changes, and cleared of those who no longer need access"},
	{"id": "PE-3", "name": "Physical Access Control", "title": "Entry is granted only after authorization is verified, access logs are kept, visitors are escorted, access devices are secured and inventoried annually, and keys and combinations are changed after a loss, compromise or departure"},
	{"id": "PE-4", "name": "Access Control for Transmission", "title": "Physical access to distribution and transmission lines and devices in the facility is controlled"},
	{"id": "PE-8", "name": "Visitor Access Records", "title": "Visitor access records are kept for one year and reviewed quarterly, and anomalies are reported"},
]

requirements := {r.id: r | some r in control_rows}

# Every control, enhancement or numbered section of this policy area that carries a requirement in v6.1.
standard_controls := {
	"PE-1", "PE-2", "PE-3", "PE-4", "PE-5", "PE-6", "PE-6(1)", "PE-8", "PE-8(3)", "PE-9", "PE-10", "PE-11",
	"PE-12", "PE-13", "PE-13(1)", "PE-14", "PE-15", "PE-16", "PE-17",
}

attested(id) if input.cjis.physical_protection.controls[id] == true

# Fail closed: an unattested control is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("CJIS [Physical and Environmental Protection] %s: %s — not met", [id, m.title])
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
	"policy_area": "PE",
	"area_name": "Physical and Environmental Protection",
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
