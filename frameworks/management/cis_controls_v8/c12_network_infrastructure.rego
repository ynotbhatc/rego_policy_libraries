# METADATA
# title: "Official CIS Controls v8.1 safeguards for Control 12: Network Infrastructure Management"
# custom:
#   class: compliance
#   framework: cis_controls_v8
#   source: cis
#   domains: [security-controls]
#   coverage:
#     checks: 9
#     cited: 8
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package cis_controls_v8.c12

import rego.v1

# Official CIS Controls v8.1 safeguards for Control 12:
# Network Infrastructure Management.
# IDs and IG levels are those of CIS Controls v8.1. The title of 12.1 and 12.7 is a paraphrase, not the official
# safeguard title: verbatim CIS text was replaced in #269, and the paraphrase says what the check tests (validation 2026-12-25).
safeguards := {
	"12.1": {"ig": 1, "title": "Network infrastructure must be kept current"},
	"12.2": {"ig": 2, "title": "Establish and Maintain a Secure Network Architecture"},
	"12.3": {"ig": 2, "title": "Securely Manage Network Infrastructure"},
	"12.4": {"ig": 2, "title": "Establish and Maintain Architecture Diagram(s)"},
	"12.5": {"ig": 2, "title": "Centralize Network Authentication, Authorization, and Auditing (AAA)"},
	"12.6": {"ig": 2, "title": "Use of Secure Network Management and Communication Protocols"},
	"12.7": {"ig": 2, "title": "Remote devices must use a VPN into enterprise authentication"},
	"12.8": {"ig": 3, "title": "Establish and Maintain Dedicated Computing Resources for All Administrative Work"},
}

attested(id) if input.cis_controls.safeguards[id] == true

# Fail closed: an unattested (absent or non-true) safeguard is a violation.
violation contains msg if {
	some id, m in safeguards
	not attested(id)
	msg := sprintf("CIS Controls v8.1 %s (IG%d): %s — not implemented", [id, m.ig, m.title])
}

default control_compliant := false

control_compliant if count(violation) == 0

compliance_report := {
	"control": 12,
	"name": "Network Infrastructure Management",
	"safeguards_evaluated": count(safeguards),
	"violations": violation,
	"violation_count": count(violation),
	"compliant": control_compliant,
}
