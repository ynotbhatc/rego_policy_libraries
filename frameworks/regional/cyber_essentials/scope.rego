# METADATA
# title: "UK Cyber Essentials Requirements for IT Infrastructure v3.3 (April 2026) — Scope"
# custom:
#   class: compliance
#   framework: cyber_essentials
#   source: uk-ncsc
#   domains: [uk]
#   coverage:
#     checks: 5
#     cited: 4
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cyber_essentials.scope

import rego.v1

# UK Cyber Essentials, scope of the assessment. Scope is not one of the five technical control themes.
# Source: NCSC "Cyber Essentials: Requirements for IT Infrastructure v3.3 (April 2026)",
# section D. The ids are this library's own (the document numbers no requirement) and the titles are paraphrased.
# v3.3 states outright that cloud services cannot be excluded from scope (SCP-3) and that a partial scope is
# justified to the assessor (SCP-4). SCP-4 applies only to a partial scope: an organisation whose whole IT
# infrastructure is in scope attests it as met (the condition does not apply).
# Input: input.cyber_essentials.scope.requirements["<id>"] == true.
requirements := {
	"SCP-1": {"title": "The scope boundary is defined by business unit, network boundary and physical location, and agreed with the Certification Body before the assessment"},
	"SCP-2": {"title": "End-user devices are in scope, including home and remote working devices and user-owned devices that access organisational data or services"},
	"SCP-3": {"title": "Every cloud service that hosts the organisation's data or services is in scope; none is excluded"},
	"SCP-4": {"title": "Where part of the IT infrastructure is excluded, the scope is a well-defined, separately managed sub-set and the reason for the partial scope is justified to the assessor"},
}

attested(id) if input.cyber_essentials.scope.requirements[id] == true

# Fail closed: an unattested requirement is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("Cyber Essentials [Scope] %s: %s — not met", [id, m.title])
}

default scope_compliant := false

scope_compliant if count(violation) == 0

compliance_report := {
	"area_name": "Scope",
	"requirements_evaluated": count(requirements),
	"violations": violation,
	"violation_count": count(violation),
	"compliant": scope_compliant,
}
