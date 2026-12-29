# METADATA
# title: "UK Cyber Essentials Requirements for IT Infrastructure v3.3 (April 2026) — Firewalls"
# custom:
#   class: compliance
#   framework: cyber_essentials
#   source: uk-ncsc
#   domains: [uk]
#   coverage:
#     checks: 7
#     cited: 6
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package cyber_essentials.firewalls

import rego.v1

# UK Cyber Essentials, control theme 1: Firewalls.
# Source: NCSC "Cyber Essentials: Requirements for IT Infrastructure v3.3 (April 2026)",
# section E.1. The ids are this library's own (the document numbers no requirement) and the titles are paraphrased.
requirements := {
	"FW-1": {"theme": 1, "title": "Every in-scope device is protected by a correctly configured boundary or software firewall"},
	"FW-2": {"theme": 1, "title": "Default administrative passwords on firewalls are changed to strong, unique passwords, or remote administrative access is disabled entirely"},
	"FW-3": {"theme": 1, "title": "Unauthenticated inbound connections are blocked by default; each inbound rule is approved and documented by an authorised person, with its business need"},
	"FW-4": {"theme": 1, "title": "Firewall administrative interfaces are not reachable from the internet unless there is a documented business need and the interface is protected by MFA, or by an IP allow list of trusted addresses combined with managed password authentication"},
	"FW-5": {"theme": 1, "title": "Firewall rules no longer required are removed or disabled promptly"},
	"FW-6": {"theme": 1, "title": "Software firewalls are enabled on devices used on untrusted networks, including remote working"},
}

attested(id) if input.cyber_essentials.firewalls.requirements[id] == true

# Fail closed: an unattested requirement is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("Cyber Essentials [Firewalls] %s: %s — not met", [id, m.title])
}

default theme_compliant := false

theme_compliant if count(violation) == 0

compliance_report := {
	"theme": 1,
	"area_name": "Firewalls",
	"requirements_evaluated": count(requirements),
	"violations": violation,
	"violation_count": count(violation),
	"compliant": theme_compliant,
}
