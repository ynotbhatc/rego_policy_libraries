# METADATA
# title: "FBI CJIS Security Policy v6.1 — Audit and Accountability (AU)"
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
package cjis.auditing_accountability

import rego.v1

# FBI CJIS Security Policy (CJISSECPOL) v6.1, 2026-06-25 — Audit and Accountability (AU).
# Ids and names are the policy's own; each title is this library's short statement of the whole duty.
# Input: input.cjis.auditing_accountability.controls["<id>"] == true, attested by the assessor for the whole control.
# Attest true only when every part is met, or when the condition the control names does not arise at the agency.
# The v5.9.x leaf, `requirements`, is not read: its ids (such as "AC-3") meant something else.
control_rows := [
	{"id": "AU-2", "name": "Event Logging", "title": "The event types the policy lists (logon, permission use, password change, privileged action, audit log access) are selected for logging, with a rationale, and the selection is reviewed annually"},
	{"id": "AU-3", "name": "Content of Audit Records", "title": "Audit records show what happened, when, where, the source, the outcome and the identity involved"},
	{"id": "AU-5", "name": "Response to Audit Logging Process Failures", "title": "The responsible personnel are alerted within one hour of an audit logging failure, and logging is restarted and verified"},
	{"id": "AU-6", "name": "Audit Record Review, Analysis, and Reporting", "title": "Audit records are reviewed and analyzed weekly for inappropriate or unusual activity and the findings are reported"},
	{"id": "AU-8", "name": "Time Stamps", "title": "Audit time stamps come from system clocks, are recorded to hundredths of a second, and use UTC or carry the offset from UTC"},
	{"id": "AU-9", "name": "Protection of Audit Information", "title": "Audit information and logging tools are protected from unauthorized access, modification and deletion, and such an event raises an alert"},
	{"id": "AU-11", "name": "Audit Record Retention", "title": "Audit records are kept for at least one year, or longer while they are needed"},
	{"id": "AU-12", "name": "Audit Record Generation", "title": "Systems generate audit records for the selected event types with the content AU-3 requires"},
]

requirements := {r.id: r | some r in control_rows}

# Every control, enhancement or numbered section of this policy area that carries a requirement in v6.1.
standard_controls := {
	"AU-1", "AU-2", "AU-3", "AU-3(1)", "AU-3(3)", "AU-4", "AU-5", "AU-6", "AU-6(1)", "AU-6(3)", "AU-7", "AU-7(1)",
	"AU-8", "AU-9", "AU-9(4)", "AU-11", "AU-12",
}

attested(id) if input.cjis.auditing_accountability.controls[id] == true

# Fail closed: an unattested control is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("CJIS [Audit and Accountability] %s: %s — not met", [id, m.title])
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
	"policy_area": "AU",
	"area_name": "Audit and Accountability",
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
