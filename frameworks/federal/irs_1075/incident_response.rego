# METADATA
# title: "IRS Publication 1075 (Rev. 11-2021) — Data Incident Response (sections 1.8 and 4.8 of the publication)"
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
package irs_1075.incident_response

import rego.v1

# IRS Publication 1075 (Rev. 11-2021) — Data Incident Response.
# Area: sections 1.8 and 4.8 of the publication. Each requirement names the section it is taken from, which can be
# in another area. Source: https://www.irs.gov/pub/irs-pdf/p1075.pdf, read 2026-12-29.
# Covers unauthorized access, inspection, or disclosure of FTI (UNAX).
# Requirements are AAC's operationalization of the section.
requirements := {
	"IR-1": {"section": "1.8.4", "title": "Incident response procedures specifically cover FTI incidents, including unauthorized inspection or disclosure"},
	"IR-2": {"section": "1.8.2", "title": "Suspected or confirmed FTI incidents are reported to TIGTA and the IRS Office of Safeguards within 24 hours of identification"},
	"IR-3": {"section": "1.8.3", "title": "Incident details — systems, FTI records, and individuals affected — are documented, preserved, and provided to investigators"},
	"IR-4": {"section": "1.8.2", "title": "Willful unauthorized access or inspection (UNAX) is addressed under IRC 7213A and reported"},
	"IR-5": {"section": "1.8.4", "title": "Post-incident corrective actions are tracked to closure and safeguards updated"},
	"IR-6": {"section": "1.8.5", "title": "Taxpayers whose FTI was subject to unauthorized access or disclosure are notified in writing when disciplinary or adverse action is proposed, and the Office of Safeguards is told when the notice is made"},
}

attested(id) if input.irs_1075.incident_response.requirements[id] == true

# Fail closed: an unattested requirement is a gap.
violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("IRS 1075 [Incident Response] %s: %s — not met", [id, m.title])
}

default area_compliant := false

area_compliant if count(violation) == 0

compliance_report := {
	"section": "1.8 and 4.8",
	"area_name": "Incident Response",
	"authority": "IRS Pub 1075 sections 1.8 and 4.8",
	"requirements_evaluated": count(requirements),
	"violations": violation,
	"violation_count": count(violation),
	"compliant": area_compliant,
}
