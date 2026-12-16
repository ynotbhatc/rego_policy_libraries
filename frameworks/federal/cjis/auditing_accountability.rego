# METADATA
# title: "FBI CJIS Security Policy — Policy Area 4: Auditing and Accountability. AAC operationalization (CJIS maps to NIST 800-53 AU family)"
# custom:
#   class: compliance
#   framework: cjis
#   source: fbi
#   domains: [us-federal, justice]
#   coverage:
#     checks: 8
#     cited: 7
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package cjis.auditing_accountability

import rego.v1

# FBI CJIS Security Policy — Policy Area 4: Auditing and Accountability. AAC operationalization (CJIS maps to NIST 800-53 AU family).
# Requirement ids in this file are the library's own, numbered within the policy area. They are not NIST SP
# 800-53 control ids and not FBI CJIS control ids. The module names no edition of the CJIS Security Policy
# and was not verified against one (see cjis_main.rego).

requirements := {
	"AA-1": {"area": 4, "title": "Auditable events are defined and logged (successful/failed logons, access to CJI)"},
	"AA-2": {"area": 4, "title": "Audit records capture required content (event type, timestamp, source, outcome, user identity)"},
	"AA-3": {"area": 4, "title": "Audit logs are retained for a minimum of one year"},
	"AA-4": {"area": 4, "title": "Audit records are reviewed and analyzed for indications of inappropriate activity"},
	"AA-5": {"area": 4, "title": "Audit logs are protected from unauthorized access, modification, and deletion"},
	"AA-6": {"area": 4, "title": "Time is synchronized to an authoritative source for accurate audit timestamps"},
	"AA-7": {"area": 4, "title": "Personnel are alerted upon audit processing or storage failure"},
}

attested(id) if input.cjis.auditing_accountability.requirements[id] == true

violation contains msg if {
	some id, m in requirements
	not attested(id)
	msg := sprintf("CJIS [Auditing and Accountability] %s: %s — not met", [id, m.title])
}

default area_compliant := false

area_compliant if count(violation) == 0

compliance_report := {
	"policy_area": 4,
	"area_name": "Auditing and Accountability",
	"requirements_evaluated": count(requirements),
	"violations": violation,
	"violation_count": count(violation),
	"compliant": area_compliant,
}
