# METADATA
# title: "Official CIS Controls v8.1 safeguards for Control 2: Inventory and Control of Software Assets"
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
package cis_controls_v8.c02

import rego.v1

# Official CIS Controls v8.1 safeguards for Control 2:
# Inventory and Control of Software Assets.
# IDs and IG levels are those of CIS Controls v8.1. The title of 2.2 is a paraphrase, not the official
# safeguard title: verbatim CIS text was replaced in #269, and the paraphrase says what the check tests (validation 2026-12-25).
safeguards := {
	"2.1": {"ig": 1, "title": "Establish and Maintain a Software Inventory"},
	"2.2": {"ig": 1, "title": "Authorized software must be a supported release"},
	"2.3": {"ig": 1, "title": "Address Unauthorized Software"},
	"2.4": {"ig": 2, "title": "Utilize Automated Software Inventory Tools"},
	"2.5": {"ig": 2, "title": "Allowlist Authorized Software"},
	"2.6": {"ig": 2, "title": "Allowlist Authorized Libraries"},
	"2.7": {"ig": 3, "title": "Allowlist Authorized Scripts"},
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
	"control": 2,
	"name": "Inventory and Control of Software Assets",
	"safeguards_evaluated": count(safeguards),
	"violations": violation,
	"violation_count": count(violation),
	"compliant": control_compliant,
}
