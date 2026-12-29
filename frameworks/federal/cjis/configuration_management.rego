# METADATA
# title: "FBI CJIS Security Policy v6.1 — Configuration Management (CM)"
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
package cjis.configuration_management

import rego.v1

# FBI CJIS Security Policy (CJISSECPOL) v6.1, 2026-06-25 — Configuration Management (CM).
# Ids and names are the policy's own; each title is this library's short statement of the whole duty.
# Input: input.cjis.configuration_management.controls["<id>"] == true, attested by the assessor for the whole control.
# Attest true only when every part is met, or when the condition the control names does not arise at the agency.
# The v5.9.x leaf, `requirements`, is not read: its ids (such as "AC-3") meant something else.
control_rows := [
	{"id": "CM-2", "name": "Baseline Configuration", "title": "A current baseline configuration and a complete topological drawing of the connections to CJI systems are maintained and are reviewed at least annually and after relevant changes"},
	{"id": "CM-3", "name": "Configuration Change Control", "title": "Changes are reviewed for security and privacy impact, approved or disapproved, documented, overseen by a change control function, and their records kept for two years"},
	{"id": "CM-4", "name": "Impact Analyses", "title": "Changes are analyzed for security and privacy impact before they are implemented"},
	{"id": "CM-5", "name": "Access Restrictions for Change", "title": "Physical and logical access restrictions for making changes are defined, documented, approved and enforced"},
	{"id": "CM-6", "name": "Configuration Settings", "title": "Components are set to a documented hardening standard in the most restrictive mode operations allow, deviations are approved, and changes to settings are monitored"},
	{"id": "CM-7", "name": "Least Functionality", "title": "Systems provide only essential capabilities; functions, ports, protocols, software and services that are not required are prohibited or restricted"},
]

requirements := {r.id: r | some r in control_rows}

# Every control, enhancement or numbered section of this policy area that carries a requirement in v6.1.
standard_controls := {
	"CM-1", "CM-2", "CM-2(2)", "CM-2(3)", "CM-2(7)", "CM-3", "CM-3(2)", "CM-3(4)", "CM-4", "CM-4(2)", "CM-5",
	"CM-6", "CM-7", "CM-7(1)", "CM-7(2)", "CM-7(5)", "CM-8", "CM-8(1)", "CM-8(3)", "CM-9", "CM-10", "CM-11",
	"CM-12", "CM-12(1)",
}

attested(id) if input.cjis.configuration_management.controls[id] == true

# Fail closed: an unattested control is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("CJIS [Configuration Management] %s: %s — not met", [id, m.title])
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
	"policy_area": "CM",
	"area_name": "Configuration Management",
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
