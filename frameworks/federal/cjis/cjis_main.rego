# FBI CJIS Security Policy (CJISSECPOL) v6.1 — master orchestrator
#
# Version: v6.1, 2026-06-25. The policy has twenty policy areas: Information Exchange Agreements (5.1), eighteen
# control families numbered as in NIST SP 800-53 Rev 5 (AC to SR), and Mobile Devices (5.20). Control ids and names
# are the policy's own, so "IA-2" is Identification and Authentication (Organizational Users) and multi-factor
# authentication is IA-2(1) and IA-2(2). CJIS sets its own values in many controls (one-year identifier reuse, weekly
# audit review, 256-bit keys): meeting the NIST control with other values does not meet the CJIS one.
#
# Input: input.cjis.<area>.controls["<id>"] == true, one attestation for the whole control. <area> is the package name
# below. Up to library v2.8.0 the module modelled the v5.9.x areas and read input.cjis.<area>.requirements with ids
# of its own ("AC-3" was session lock). That leaf is no longer read, so an old attestation cannot pass a v6.1
# control that happens to have the same id; the areas that still send it are listed in `legacy_input_areas`.
#
# Partial coverage: 77 of the 314 units of section 5 that carry a requirement have a check. `compliant` is therefore
# false; `assessed_checks_compliant` is the result for the 77, and `not_assessed` lists the others.
# The 314 units are 294 controls and enhancements plus the 20 numbered sections of 5.1 and 5.20 that contain
# a "shall". IA-0 is counted: its text is binding, although the policy's List of Priorities omits it. RA-3(1), SR-3, SR-6,
# SR-11, SR-11(1) and SR-11(2) are in that list but have no text in the policy, so they are not counted. Sections 3
# (roles) and 4 (CJI, CHRI and PII handling) also state duties; they have no control ids and are not assessed.
#
# Sanctions (policy section 1.4): requirements marked [Existing] or [Priority 1] are sanctionable now; the other
# modernized requirements are in a zero-cycle that ends 2027-09-30. This module does not weigh findings by priority.
#
# Entry point: data.cjis.main.compliance_report

# METADATA
# title: "FBI CJIS Security Policy v6.1 — master orchestrator"
# custom:
#   class: compliance
#   framework: cjis
#   source: fbi
#   domains: [us-federal, justice]
#   coverage:
#     checks: 0
#     cited: 0
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cjis.main

import rego.v1

import data.cjis.access_control
import data.cjis.assessment_authorization_monitoring
import data.cjis.auditing_accountability
import data.cjis.configuration_management
import data.cjis.identification_authentication
import data.cjis.incident_response
import data.cjis.information_exchange
import data.cjis.media_protection
import data.cjis.mobile_devices
import data.cjis.personnel_security
import data.cjis.physical_protection
import data.cjis.security_awareness_training
import data.cjis.system_information_integrity
import data.cjis.system_services_acquisition
import data.cjis.systems_communications_protection

# The policy areas with checks, in the order of the policy.
_specs := [
	{"key": "information_exchange", "req": information_exchange.requirements, "std": information_exchange.standard_controls, "report": information_exchange.compliance_report},
	{"key": "access_control", "req": access_control.requirements, "std": access_control.standard_controls, "report": access_control.compliance_report},
	{"key": "security_awareness_training", "req": security_awareness_training.requirements, "std": security_awareness_training.standard_controls, "report": security_awareness_training.compliance_report},
	{"key": "auditing_accountability", "req": auditing_accountability.requirements, "std": auditing_accountability.standard_controls, "report": auditing_accountability.compliance_report},
	{"key": "assessment_authorization_monitoring", "req": assessment_authorization_monitoring.requirements, "std": assessment_authorization_monitoring.standard_controls, "report": assessment_authorization_monitoring.compliance_report},
	{"key": "configuration_management", "req": configuration_management.requirements, "std": configuration_management.standard_controls, "report": configuration_management.compliance_report},
	{"key": "identification_authentication", "req": identification_authentication.requirements, "std": identification_authentication.standard_controls, "report": identification_authentication.compliance_report},
	{"key": "incident_response", "req": incident_response.requirements, "std": incident_response.standard_controls, "report": incident_response.compliance_report},
	{"key": "media_protection", "req": media_protection.requirements, "std": media_protection.standard_controls, "report": media_protection.compliance_report},
	{"key": "physical_protection", "req": physical_protection.requirements, "std": physical_protection.standard_controls, "report": physical_protection.compliance_report},
	{"key": "personnel_security", "req": personnel_security.requirements, "std": personnel_security.standard_controls, "report": personnel_security.compliance_report},
	{"key": "system_services_acquisition", "req": system_services_acquisition.requirements, "std": system_services_acquisition.standard_controls, "report": system_services_acquisition.compliance_report},
	{"key": "systems_communications_protection", "req": systems_communications_protection.requirements, "std": systems_communications_protection.standard_controls, "report": systems_communications_protection.compliance_report},
	{"key": "system_information_integrity", "req": system_information_integrity.requirements, "std": system_information_integrity.standard_controls, "report": system_information_integrity.compliance_report},
	{"key": "mobile_devices", "req": mobile_devices.requirements, "std": mobile_devices.standard_controls, "report": mobile_devices.compliance_report},
]

# The policy areas with no check at all, and every control and enhancement in them.
_unassessed_areas := {
	"Contingency Planning",
	"Maintenance",
	"Planning",
	"Risk Assessment",
	"Supply Chain Risk Management",
}

_unassessed_controls := {
	"CP-1", "CP-2", "CP-2(1)", "CP-2(3)", "CP-2(8)", "CP-3", "CP-4", "CP-4(1)", "CP-6", "CP-6(1)", "CP-6(3)",
	"CP-7", "CP-7(1)", "CP-7(2)", "CP-7(3)", "CP-8", "CP-8(1)", "CP-8(2)", "CP-9", "CP-9(1)", "CP-9(8)",
	"CP-10", "CP-10(2)",
	"MA-1", "MA-2", "MA-3", "MA-3(1)", "MA-3(2)", "MA-3(3)", "MA-4", "MA-5", "MA-6",
	"PL-1", "PL-2", "PL-4", "PL-4(1)", "PL-8", "PL-9", "PL-10", "PL-11",
	"RA-1", "RA-2", "RA-3", "RA-5", "RA-5(2)", "RA-5(5)", "RA-5(11)", "RA-7", "RA-9",
	"SR-1", "SR-2", "SR-2(1)", "SR-5", "SR-8", "SR-10", "SR-12",
}

area_reports := [s.report | some s in _specs]

all_violations := [v | some r in area_reports; some v in r.violations]

# Attestation object for a policy area, defaulted to {} so the report is robust
# to entirely-absent input (the standard bare `opa eval` verify command).
default _attest(_) := {}

_attest(area) := ctl if {
	ctl := input.cjis[area].controls
	is_object(ctl)
}

# id -> {met}. A control id belongs to exactly one policy area.
_all[id] := {"met": object.get(_attest(spec.key), id, false) == true} if {
	some spec in _specs
	some id, _ in spec.req
}

total_requirements := count(_all)

requirements_met := count([id | some id; c := _all[id]; c.met])

# Every unit of the policy that carries a requirement, and those without a check.
standard_controls := {id | some spec in _specs; some id in spec.std} | _unassessed_controls

not_assessed := standard_controls - object.keys(_all)

# Areas that still send the v5.9.x input leaf, which is not read.
legacy_input_areas := {area | some area, v in input.cjis; is_object(v); "requirements" in object.keys(v)}

# Per-policy-area rollup, keyed by area name.
policy_areas[r.area_name] := {
	"policy_area": r.policy_area,
	"requirements": r.requirements_evaluated,
	"standard_total": r.standard_total,
	"gaps": r.violation_count,
	"assessed_checks_compliant": r.assessed_checks_compliant,
	"compliant": r.compliant,
} if {
	some r in area_reports
}

default assessed_checks_compliant := false

assessed_checks_compliant if count(all_violations) == 0

# False while a control of the policy has no check.
default compliant := false

compliant if {
	assessed_checks_compliant
	count(not_assessed) == 0
}

compliance_report := {
	"framework": "FBI CJIS Security Policy",
	"standard": "CJIS Security Policy v6.1",
	"edition": "v6.1 (2026-06-25)",
	"reference": "CJISSECPOL v6.1; control ids follow NIST SP 800-53 Rev 5 with CJIS-specific values",
	"scope": "partial",
	"scope_note": sprintf("%d of %d controls, enhancements and numbered sections of section 5 have a check; not_assessed lists the rest. Sections 3 and 4 are not assessed.", [total_requirements, count(standard_controls)]),
	"policy_areas_evaluated": count(area_reports),
	"policy_areas_total": count(area_reports) + count(_unassessed_areas),
	"policy_areas_not_assessed": _unassessed_areas,
	"assessed_controls": total_requirements,
	"standard_total": count(standard_controls),
	"standard_total_source": "counted from the text of CJISSECPOL v6.1: 294 controls and enhancements with text, and the 20 numbered sections of 5.1 and 5.20 that contain a \"shall\"",
	"not_assessed": not_assessed,
	"legacy_input_areas": legacy_input_areas,
	"total_requirements": total_requirements,
	"total_controls": total_requirements, # same number under the name every consumer reads (#324)
	"requirements_met": requirements_met,
	"failed_controls": total_requirements - requirements_met,
	"passed_controls": requirements_met,
	"policy_areas": policy_areas,
	"violations": all_violations,
	"violation_count": count(all_violations),
	"assessed_checks_compliant": assessed_checks_compliant,
	"compliant": compliant,
}
