# METADATA
# title: "FBI CJIS Security Policy v6.1 — Access Control (AC)"
# custom:
#   class: compliance
#   framework: cjis
#   source: fbi
#   domains: [us-federal, justice]
#   coverage:
#     checks: 13
#     cited: 12
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cjis.access_control

import rego.v1

# FBI CJIS Security Policy (CJISSECPOL) v6.1, 2026-06-25 — Access Control (AC).
# Ids and names are the policy's own; each title is this library's short statement of the whole duty.
# Input: input.cjis.access_control.controls["<id>"] == true, attested by the assessor for the whole control.
# Attest true only when every part is met, or when the condition the control names does not arise at the agency.
# The v5.9.x leaf, `requirements`, is not read: its ids (such as "AC-3") meant something else.
control_rows := [
	{"id": "AC-2", "name": "Account Management", "title": "Accounts are approved, created, modified, disabled and removed under agency policy, account managers are told within one day of a termination, transfer or change of need, and all accounts are reviewed at least annually"},
	{"id": "AC-3", "name": "Access Enforcement", "title": "Approved authorizations for logical access to CJI and system resources are enforced"},
	{"id": "AC-6", "name": "Least Privilege", "title": "Users and processes hold only the access their assigned tasks need"},
	{"id": "AC-7", "name": "Unsuccessful Logon Attempts", "title": "No more than five consecutive invalid logon attempts are allowed in 15 minutes, and the account or node then stays locked until an administrator releases it"},
	{"id": "AC-8", "name": "System Use Notification", "title": "A system use notification with the four required statements is shown before access and stays on screen until the user acknowledges it"},
	{"id": "AC-11", "name": "Device Lock", "title": "A device lock starts after at most 30 minutes of inactivity, users lock devices they leave unattended, and the lock holds until the user authenticates again (exempt: conveyance, dispatch and receive-only devices as the policy defines them)"},
	{"id": "AC-17", "name": "Remote Access", "title": "Each type of remote access has documented restrictions and connection requirements and is authorized before it is allowed"},
	{"id": "AC-17(1)", "name": "Remote Access | Monitoring and Control", "title": "Automated mechanisms monitor and control remote access"},
	{"id": "AC-17(2)", "name": "Remote Access | Protection of Confidentiality and Integrity Using Encryption", "title": "Remote access sessions are encrypted"},
	{"id": "AC-18(3)", "name": "Wireless Access | Disable Wireless Networking", "title": "Embedded wireless networking that is not intended for use is disabled before a component is issued"},
	{"id": "AC-19(5)", "name": "Access Control for Mobile Devices | Full Device or Container-Based Encryption", "title": "Mobile devices authorized to process, store or transmit CJI use full-device encryption"},
	{"id": "AC-20", "name": "Use of External Systems", "title": "Agency policy governs access and CJI handling from external systems, or personally owned (BYOD) and publicly accessible systems are prohibited for CJI"},
]

requirements := {r.id: r | some r in control_rows}

# Every control, enhancement or numbered section of this policy area that carries a requirement in v6.1.
standard_controls := {
	"AC-1", "AC-2", "AC-2(1)", "AC-2(2)", "AC-2(3)", "AC-2(4)", "AC-2(5)", "AC-2(13)", "AC-3", "AC-3(14)", "AC-4",
	"AC-5", "AC-6", "AC-6(1)", "AC-6(2)", "AC-6(5)", "AC-6(7)", "AC-6(9)", "AC-6(10)", "AC-7", "AC-8", "AC-11",
	"AC-11(1)", "AC-12", "AC-14", "AC-17", "AC-17(1)", "AC-17(2)", "AC-17(3)", "AC-17(4)", "AC-18", "AC-18(1)",
	"AC-18(3)", "AC-19", "AC-19(5)", "AC-20", "AC-20(1)", "AC-20(2)", "AC-21", "AC-22",
}

attested(id) if input.cjis.access_control.controls[id] == true

# Fail closed: an unattested control is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("CJIS [Access Control] %s: %s — not met", [id, m.title])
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
	"policy_area": "AC",
	"area_name": "Access Control",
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
