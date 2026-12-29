# METADATA
# title: "UK Cyber Essentials Requirements for IT Infrastructure v3.3 (April 2026) — Security Update Management"
# custom:
#   class: compliance
#   framework: cyber_essentials
#   source: uk-ncsc
#   domains: [uk]
#   coverage:
#     checks: 6
#     cited: 5
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package cyber_essentials.security_update_management

import rego.v1

# UK Cyber Essentials, control theme 3: Security Update Management.
# Source: NCSC "Cyber Essentials: Requirements for IT Infrastructure v3.3 (April 2026)",
# section E.3. The ids are this library's own (the document numbers no requirement) and the titles are paraphrased.
requirements := {
	"SU-1": {"theme": 3, "title": "All in-scope software is licensed and vendor-supported"},
	"SU-2": {"theme": 3, "title": "Unsupported software is removed from devices, or moved out of scope into a defined sub-set that prevents all traffic to and from the internet"},
	"SU-3": {"theme": 3, "title": "Automatic updates are enabled wherever the software supports them"},
	"SU-4": {"theme": 3, "title": "Updates and other vulnerability fixes (configuration changes and scripts included) are applied within 14 days of release where the vendor rates the vulnerability critical or high risk, or its CVSS v3 base score is 7 or above"},
	"SU-5": {"theme": 3, "title": "Where the vendor publishes no severity detail, all updates are applied within 14 days of release"},
}

attested(id) if input.cyber_essentials.security_update_management.requirements[id] == true

# Fail closed: an unattested requirement is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("Cyber Essentials [Security Update Management] %s: %s — not met", [id, m.title])
}

default theme_compliant := false

theme_compliant if count(violation) == 0

compliance_report := {
	"theme": 3,
	"area_name": "Security Update Management",
	"requirements_evaluated": count(requirements),
	"violations": violation,
	"violation_count": count(violation),
	"compliant": theme_compliant,
}
