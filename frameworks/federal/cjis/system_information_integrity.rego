# METADATA
# title: "FBI CJIS Security Policy v6.1 — System and Information Integrity (SI)"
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
package cjis.system_information_integrity

import rego.v1

# FBI CJIS Security Policy (CJISSECPOL) v6.1, 2026-06-25 — System and Information Integrity (SI).
# Ids and names are the policy's own; each title is this library's short statement of the whole duty.
# Input: input.cjis.system_information_integrity.controls["<id>"] == true, attested by the assessor for the whole control.
# Attest true only when every part is met, or when the condition the control names does not arise at the agency.
# The v5.9.x leaf, `requirements`, is not read: its ids (such as "AC-3") meant something else.
control_rows := [
	{"id": "SI-2", "name": "Flaw Remediation", "title": "Flaws are identified, reported and corrected, updates are tested, and security updates are installed after release within 15 days (critical), 30 (high), 60 (medium) or 90 (low)"},
	{"id": "SI-3", "name": "Malicious Code Protection", "title": "Malicious code protection runs at entry and exit points, updates automatically, scans at least daily and in real time, blocks or quarantines what it finds and raises an alert"},
	{"id": "SI-4", "name": "System Monitoring", "title": "The system is monitored for attacks and unauthorized connections, with intrusion detection and prevention, and the monitoring logs go to information security personnel weekly"},
	{"id": "SI-8", "name": "Spam Protection", "title": "Spam protection runs at system entry and exit points and is kept up to date"},
]

requirements := {r.id: r | some r in control_rows}

# Every control, enhancement or numbered section of this policy area that carries a requirement in v6.1.
standard_controls := {
	"SI-1", "SI-2", "SI-2(2)", "SI-3", "SI-4", "SI-4(2)", "SI-4(4)", "SI-4(5)", "SI-5", "SI-7", "SI-7(1)",
	"SI-7(7)", "SI-8", "SI-8(2)", "SI-10", "SI-11", "SI-12", "SI-12(1)", "SI-12(2)", "SI-12(3)", "SI-16",
}

attested(id) if input.cjis.system_information_integrity.controls[id] == true

# Fail closed: an unattested control is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("CJIS [System and Information Integrity] %s: %s — not met", [id, m.title])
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
	"policy_area": "SI",
	"area_name": "System and Information Integrity",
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
