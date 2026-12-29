# METADATA
# title: "UK Cyber Essentials Requirements for IT Infrastructure v3.3 (April 2026) — User Access Control"
# custom:
#   class: compliance
#   framework: cyber_essentials
#   source: uk-ncsc
#   domains: [uk]
#   coverage:
#     checks: 9
#     cited: 8
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cyber_essentials.user_access_control

import rego.v1

# UK Cyber Essentials, control theme 4: User Access Control.
# Source: NCSC "Cyber Essentials: Requirements for IT Infrastructure v3.3 (April 2026)",
# section E.4. The ids are this library's own (the document numbers no requirement) and the titles are paraphrased.
requirements := {
	"UA-1": {"theme": 4, "title": "User accounts are created only through an approval process, and each user authenticates with unique credentials before access to applications or devices"},
	"UA-2": {"theme": 4, "title": "Accounts are disabled or removed promptly when no longer required"},
	"UA-3": {"theme": 4, "title": "Multi-factor authentication is used wherever it is available, and always for authentication to cloud services (FIDO2 authenticators count as multi-factor authentication)"},
	"UA-4": {"theme": 4, "title": "Administrative privileges are granted only where needed, via separate administrative accounts"},
	"UA-5": {"theme": 4, "title": "Administrative accounts are not used for routine activities such as email and web browsing"},
	"UA-6": {"theme": 4, "title": "Password quality is managed technically by one of: multi-factor authentication, whose password element has at least 8 characters and no maximum length; a minimum length of at least 12 characters with no maximum length; or a minimum length of at least 8 characters with no maximum length and automatic blocking of common passwords by a deny list"},
	"UA-7": {"theme": 4, "title": "An established process changes passwords promptly on known or suspected compromise, and users are supported in choosing unique passwords, with no enforced periodic expiry or complexity rules"},
	"UA-8": {"theme": 4, "title": "Password-based authentication is protected against brute-force guessing by at least one of: multi-factor authentication; throttling the rate of attempts to no more than 10 guesses in 5 minutes; or locking after no more than 10 unsuccessful attempts"},
	"UA-9": {"theme": 4, "title": "Special access privileges are removed or disabled when no longer required, for example when a member of staff changes role"},
}

attested(id) if input.cyber_essentials.user_access_control.requirements[id] == true

# Fail closed: an unattested requirement is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("Cyber Essentials [User Access Control] %s: %s — not met", [id, m.title])
}

default theme_compliant := false

theme_compliant if count(violation) == 0

compliance_report := {
	"theme": 4,
	"area_name": "User Access Control",
	"requirements_evaluated": count(requirements),
	"violations": violation,
	"violation_count": count(violation),
	"compliant": theme_compliant,
}
