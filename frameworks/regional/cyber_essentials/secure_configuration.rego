# METADATA
# title: "UK Cyber Essentials Requirements for IT Infrastructure v3.3 (April 2026) — Secure Configuration"
# custom:
#   class: compliance
#   framework: cyber_essentials
#   source: uk-ncsc
#   domains: [uk]
#   coverage:
#     checks: 8
#     cited: 7
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cyber_essentials.secure_configuration

import rego.v1

# UK Cyber Essentials, control theme 2: Secure Configuration.
# Source: NCSC "Cyber Essentials: Requirements for IT Infrastructure v3.3 (April 2026)",
# section E.2. The ids are this library's own (the document numbers no requirement) and the titles are paraphrased.
requirements := {
	"SC-1": {"theme": 2, "title": "Unnecessary user accounts are removed or disabled"},
	"SC-2": {"theme": 2, "title": "Default or easily guessable account passwords are changed"},
	"SC-3": {"theme": 2, "title": "Unnecessary software, services, and applications are removed or disabled"},
	"SC-4": {"theme": 2, "title": "Auto-run features that execute files without user authorisation are disabled"},
	"SC-5": {"theme": 2, "title": "Device unlocking requires a credential (biometric, password or PIN); a password or PIN used only to unlock the device has at least 6 characters, and one also used for authentication meets the full password requirements of User Access Control"},
	"SC-6": {"theme": 2, "title": "Brute-force unlock protection: throttling to no more than 10 guesses in 5 minutes, or lockout after no more than 10 unsuccessful attempts; the vendor default applies only where neither can be configured"},
	"SC-7": {"theme": 2, "title": "Users are authenticated before they can access organisational data or services"},
}

attested(id) if input.cyber_essentials.secure_configuration.requirements[id] == true

# Fail closed: an unattested requirement is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("Cyber Essentials [Secure Configuration] %s: %s — not met", [id, m.title])
}

default theme_compliant := false

theme_compliant if count(violation) == 0

compliance_report := {
	"theme": 2,
	"area_name": "Secure Configuration",
	"requirements_evaluated": count(requirements),
	"violations": violation,
	"violation_count": count(violation),
	"compliant": theme_compliant,
}
