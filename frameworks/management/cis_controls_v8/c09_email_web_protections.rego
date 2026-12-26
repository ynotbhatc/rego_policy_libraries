# METADATA
# title: "Official CIS Controls v8.1 safeguards for Control 9: Email and Web Browser Protections. Official IDs and IG levels"
# custom:
#   class: compliance
#   framework: cis_controls_v8
#   source: cis
#   domains: [security-controls]
#   coverage:
#     checks: 8
#     cited: 7
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package cis_controls_v8.c09

import rego.v1

# Official CIS Controls v8.1 safeguards for Control 9:
# Email and Web Browser Protections.
# IDs and IG levels are those of CIS Controls v8.1. The title of 9.1 is a paraphrase, not the official
# safeguard title: verbatim CIS text was replaced in #269, and the paraphrase says what the check tests (validation 2026-12-25).
safeguards := {
	"9.1": {"ig": 1, "title": "Browsers and email clients must be fully supported products"},
	"9.2": {"ig": 1, "title": "Use DNS Filtering Services"},
	"9.3": {"ig": 2, "title": "Maintain and Enforce Network-Based URL Filters"},
	"9.4": {"ig": 2, "title": "Restrict Unnecessary or Unauthorized Browser and Email Client Extensions"},
	"9.5": {"ig": 2, "title": "Implement DMARC"},
	"9.6": {"ig": 2, "title": "Block Unnecessary File Types"},
	"9.7": {"ig": 3, "title": "Deploy and Maintain Email Server Anti-Malware Protections"},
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
	"control": 9,
	"name": "Email and Web Browser Protections",
	"safeguards_evaluated": count(safeguards),
	"violations": violation,
	"violation_count": count(violation),
	"compliant": control_compliant,
}
