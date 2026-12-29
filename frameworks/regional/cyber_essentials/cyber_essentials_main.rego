# UK Cyber Essentials — master orchestrator
#
# Source: NCSC "Cyber Essentials: Requirements for IT Infrastructure v3.3 (April 2026)",
#   https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf
#   sha256 e5a857de99cba9e1c0e3d2c9ac5d626edf7215e1c5b906fc18b4ef1a34684923, retrieved 2026-12-29.
# 35 requirements: 31 in the five technical control themes (section E) and 4 on scope (section D). v3.3 changed no
# technical control from v3.2; it tightened scope (cloud services cannot be excluded) and the definitions.
# Backing up data (section C) is a recommendation in the document, "not a technical requirement", and is not checked.
# IASME's question set for this version (Danzell, which follows Willow) is not modelled: neither its question
# numbers nor its automatic-fail marking are reported here.
#
# Aggregates the five technical control themes and the scope requirements
# into one compliance report with a per-theme rollup. Cyber Essentials has no maturity tiers — straight
# fail-closed requirement pass/fail. Cyber Essentials Plus verifies the same
# controls by independent technical audit; this module models the control
# requirements, not the certification route. Fail-closed: an unattested
# requirement is a gap.
#
# Entry point: data.cyber_essentials.main.compliance_report

# METADATA
# title: "UK Cyber Essentials — master orchestrator"
# custom:
#   class: compliance
#   framework: cyber_essentials
#   source: uk-ncsc
#   domains: [uk]
#   coverage:
#     checks: 0
#     cited: 0
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package cyber_essentials.main

import rego.v1

import data.cyber_essentials.firewalls
import data.cyber_essentials.malware_protection
import data.cyber_essentials.scope
import data.cyber_essentials.secure_configuration
import data.cyber_essentials.security_update_management
import data.cyber_essentials.user_access_control

# Per-theme reports, in Cyber Essentials control-theme order.
theme_reports := [
	firewalls.compliance_report,
	secure_configuration.compliance_report,
	security_update_management.compliance_report,
	user_access_control.compliance_report,
	malware_protection.compliance_report,
]

# Scope is a precondition of the assessment, not a sixth theme: it is counted and reported beside the themes.
all_violations := [v | some r in array.concat([scope.compliance_report], theme_reports); some v in r.violations]

# Attestation object for a theme, defaulted to {} so the report is robust to
# entirely-absent input (the standard bare `opa eval` verify command) and to
# a malformed non-object `requirements` value, which would otherwise make
# object.get undefined and silently drop the theme's ids from _all.
default _attest(_) := {}

_attest(theme) := req if {
	req := input.cyber_essentials[theme].requirements
	is_object(req)
}

_specs := [
	{"key": "scope", "req": scope.requirements},
	{"key": "firewalls", "req": firewalls.requirements},
	{"key": "secure_configuration", "req": secure_configuration.requirements},
	{"key": "security_update_management", "req": security_update_management.requirements},
	{"key": "user_access_control", "req": user_access_control.requirements},
	{"key": "malware_protection", "req": malware_protection.requirements},
]

# id -> {area, met}. Requirement ids are unique across areas (distinct prefixes).
_all[id] := {"area": spec.key, "met": object.get(_attest(spec.key), id, false) == true} if {
	some spec in _specs
	some id, _ in spec.req
}

total_requirements := count(_all)

requirements_met := count([id | some id; c := _all[id]; c.met])

# Per-theme rollup, keyed by theme name.
control_themes[name] := {
	"theme": r.theme,
	"requirements": r.requirements_evaluated,
	"gaps": r.violation_count,
	"compliant": r.compliant,
} if {
	some r in theme_reports
	name := r.area_name
}

default compliant := false

compliant if count(all_violations) == 0

compliance_report := {
	"framework": "UK Cyber Essentials (Requirements for IT Infrastructure v3.3, April 2026)",
	"reference": "NCSC Cyber Essentials: Requirements for IT Infrastructure v3.3 (April 2026)",
	"requirements_version": "3.3",
	"themes_evaluated": count(theme_reports),
	"total_requirements": total_requirements,
	"total_controls": total_requirements, # same number under the name every consumer reads (#324)
	"requirements_met": requirements_met,
	"failed_controls": total_requirements - requirements_met,
	"passed_controls": requirements_met,
	"control_themes": control_themes,
	"scope": {
		"requirements": scope.compliance_report.requirements_evaluated,
		"gaps": scope.compliance_report.violation_count,
		"compliant": scope.compliance_report.compliant,
	},
	"violations": all_violations,
	"violation_count": count(all_violations),
	"compliant": compliant,
}
