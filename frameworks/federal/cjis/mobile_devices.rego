# METADATA
# title: "FBI CJIS Security Policy v6.1 — Mobile Devices"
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
package cjis.mobile_devices

import rego.v1

# FBI CJIS Security Policy (CJISSECPOL) v6.1, 2026-06-25 — Mobile Devices.
# Ids and names are the policy's own; each title is this library's short statement of the whole duty.
# Input: input.cjis.mobile_devices.controls["<id>"] == true, attested by the assessor for the whole control.
# Attest true only when every part is met, or when the condition the control names does not arise at the agency.
# The v5.9.x leaf, `requirements`, is not read: its ids (such as "AC-3") meant something else.
# Full-device encryption is AC-19(5), unused wireless interfaces AC-18(3), personally owned devices AC-20.
control_rows := [
	{"id": "5.20.1.1", "name": "802.11 Wireless Protocols", "title": "Agency-managed wireless access points meet the 16 controls of the section, and WEP and WPA are not used"},
	{"id": "5.20.2", "name": "Mobile Device Management (MDM)", "title": "Limited-feature devices that access CJI directly are under centrally administered MDM with the listed functions, remote lock and remote wipe included, and rooted or jailbroken devices are never used for CJI"},
	{"id": "5.20.4.1", "name": "Patching/Updates", "title": "Mobile devices are monitored to ensure their patch and update state is current"},
	{"id": "5.20.4.2", "name": "Malicious Code Protection", "title": "A process approves the software and applications used on smartphones and tablets that access CJI"},
	{"id": "5.20.4.3", "name": "Personal Firewall", "title": "A personal firewall with the five listed functions runs on every mobile device with a full-feature operating system"},
	{"id": "5.20.7.1", "name": "Local Device Authentication", "title": "Mobile devices authorized for CJI require local device authentication that meets the IA requirements to unlock"},
	{"id": "5.20.7.2", "name": "Advanced Authentication", "title": "Advanced authentication, or a CSO-approved compensating control, is used when CJI is accessed directly from a mobile device"},
	{"id": "5.20.7.2.1", "name": "Compensating Controls", "title": "Every compensating control used instead of advanced authentication is approved by the CSO, limited in time, preceded by MDM and includes the minimum controls of the section"},
]

requirements := {r.id: r | some r in control_rows}

# Every control, enhancement or numbered section of this policy area that carries a requirement in v6.1.
standard_controls := {
	"5.20", "5.20.1.1", "5.20.1.2.1", "5.20.1.3", "5.20.1.4", "5.20.2", "5.20.3", "5.20.4.1", "5.20.4.2",
	"5.20.4.3", "5.20.5", "5.20.6", "5.20.7.1", "5.20.7.2", "5.20.7.2.1", "5.20.7.3",
}

attested(id) if input.cjis.mobile_devices.controls[id] == true

# Fail closed: an unattested control is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("CJIS [Mobile Devices] %s: %s — not met", [id, m.title])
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
	"policy_area": "5.20",
	"area_name": "Mobile Devices",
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
