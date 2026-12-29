# METADATA
# title: "IRS Publication 1075 (Rev. 11-2021) — Recordkeeping Requirement (section 2.A of the publication)"
# custom:
#   class: compliance
#   framework: irs_1075
#   source: irs
#   domains: [us-federal, tax]
#   coverage:
#     checks: 7
#     cited: 6
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package irs_1075.recordkeeping

import rego.v1

# IRS Publication 1075 (Rev. 11-2021) — Recordkeeping Requirement.
# Area: section 2.A of the publication. Each requirement names the section it is taken from, which can be
# in another area. Source: https://www.irs.gov/pub/irs-pdf/p1075.pdf, read 2026-12-29.
# Authority: IRC 6103(p)(4)(A).
# Requirements are AAC's operationalization of the section (Pub 1075 maps to NIST SP 800-53 Rev 5).
requirements := {
	"RK-1": {"section": "2.A.1", "title": "A permanent system of standardized records of requests for and receipts of FTI is maintained"},
	"RK-2": {"section": "2.A.2", "title": "FTI is tracked from receipt through processing, storage, and disposal, for both electronic and physical media"},
	"RK-3": {"section": "2.A.2", "title": "Disclosures of FTI outside the agency are logged with the recipient, what was disclosed, why, and when"},
	"RK-4": {"section": "2.A.2", "title": "Electronic transmissions of FTI are logged"},
	"RK-5": {"section": "2.C.5", "title": "FTI is labeled and kept identifiable — never commingled with other agency data without remaining distinguishable"},
	"RK-6": {"section": "2.A.1", "title": "Recordkeeping logs are kept for at least five (5) years and are available for IRS Office of Safeguards review"},
}

attested(id) if input.irs_1075.recordkeeping.requirements[id] == true

# Fail closed: an unattested requirement is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("IRS 1075 [Recordkeeping] %s: %s — not met", [id, m.title])
}

default area_compliant := false

area_compliant if count(violation) == 0

compliance_report := {
	"section": "2.A",
	"area_name": "Recordkeeping",
	"authority": "IRC 6103(p)(4)(A)",
	"requirements_evaluated": count(requirements),
	"violations": violation,
	"violation_count": count(violation),
	"compliant": area_compliant,
}
