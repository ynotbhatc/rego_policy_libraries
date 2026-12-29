# METADATA
# title: "FBI CJIS Security Policy v6.1 — System and Communications Protection (SC)"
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
package cjis.systems_communications_protection

import rego.v1

# FBI CJIS Security Policy (CJISSECPOL) v6.1, 2026-06-25 — System and Communications Protection (SC).
# Ids and names are the policy's own; each title is this library's short statement of the whole duty.
# Input: input.cjis.systems_communications_protection.controls["<id>"] == true, attested by the assessor for the whole control.
# Attest true only when every part is met, or when the condition the control names does not arise at the agency.
# The v5.9.x leaf, `requirements`, is not read: its ids (such as "AC-3") meant something else.
# v6.1 raised the SC-13 and SC-28 key strength from 128 to 256 bits, and does not accept FIPS 140-2 certificates after
# 2026-09-21 (SC-13, NOTE).
control_rows := [
	{"id": "SC-7", "name": "Boundary Protection", "title": "Traffic is monitored and controlled at external and key internal interfaces, publicly accessible components sit in separated subnetworks, and external connections pass only through managed boundary devices"},
	{"id": "SC-8(1)", "name": "Transmission Confidentiality and Integrity | Cryptographic Protection", "title": "Cryptography prevents disclosure and detects change of CJI during transmission"},
	{"id": "SC-13", "name": "Cryptographic Protection", "title": "CJI in transit outside a physically secure location is encrypted with a FIPS 140-3 certified module or a FIPS 197 (AES) validated algorithm and a symmetric key of at least 256 bits"},
	{"id": "SC-28", "name": "Protection of Information at Rest", "title": "CJI at rest outside physically secure locations is encrypted with a FIPS 140-3 certified module or FIPS 197 (AES) and a key of at least 256 bits, and CJI in a cloud stays inside, and under the legal authority of, an APB-member country"},
]

requirements := {r.id: r | some r in control_rows}

# Every control, enhancement or numbered section of this policy area that carries a requirement in v6.1.
standard_controls := {
	"SC-1", "SC-2", "SC-4", "SC-5", "SC-7", "SC-7(3)", "SC-7(4)", "SC-7(5)", "SC-7(7)", "SC-7(8)", "SC-7(24)",
	"SC-8", "SC-8(1)", "SC-10", "SC-12", "SC-13", "SC-15", "SC-17", "SC-18", "SC-20", "SC-21", "SC-22", "SC-23",
	"SC-28", "SC-28(1)", "SC-39",
}

attested(id) if input.cjis.systems_communications_protection.controls[id] == true

# Fail closed: an unattested control is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("CJIS [System and Communications Protection] %s: %s — not met", [id, m.title])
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
	"policy_area": "SC",
	"area_name": "System and Communications Protection",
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
