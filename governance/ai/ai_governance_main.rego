# METADATA
# title: "Bridge: expose ai_governance under the /v1/data/<framework>/main/compliance_report entrypoint"
# custom:
#   class: governance
#   framework: ai
#   source: aac
#   domains: [ai]
#   coverage:
#     checks: 0
#     cited: 0
#     density: orchestrator
#     basis: role
#     tested: false
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package ai_governance.main

# Framework-key entrypoint bridge. The product addresses every framework by key at
# /v1/data/<key>/main/compliance_report; this package maps the key ai_governance onto
# ai_governance. Fail-closed: with no facts the report is non-compliant with an
# explicit finding, and the report object is always defined (never {}).

import data.ai_governance as _t
import rego.v1

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_finding := {
	"control": "FAIL-CLOSED",
	"title": "no facts supplied for ai_governance — the assessment could not be evaluated; this is not a passing result",
	"severity": "high",
	"status": "open",
}

default _target_compliant := false

# Only an allow is a pass. `pending_approval` (a medium/high/critical action with no approval yet) is not
# approved: it used to count as compliant, so an unapproved remediation reported a pass.
_allowed_decisions := {"allow", "allow_with_logging"}

_target_compliant if _t.decision in _allowed_decisions

default _target_violations := []

_target_violations := [v |
	not _t.decision in _allowed_decisions
	v := {"control": "ai_governance.decision", "title": sprintf("decision was %s, not an allow", [_t.decision]), "decision": _t.decision}
]

_violations := array.concat(_target_violations, [_no_facts_finding]) if not _facts_supplied

_violations := _target_violations if _facts_supplied

default _compliant := false

_compliant if {
	_facts_supplied
	_target_compliant
	count(_violations) == 0
}

default _upstream := {}

_upstream := {"framework_key": "ai_governance"}

# The bridge reports the upstream allow/deny decision as one control, so the totals are per control, not per finding:
# the control is met only when the decision is an allow on supplied facts, and a fail-closed run (several findings)
# is still one failed control. passed_controls is 0 unless the decision was an allow.
_declared_controls := 1

total_controls := _declared_controls

default _failed_controls := 1

_failed_controls := 0 if _compliant

passed_controls := _declared_controls - _failed_controls

compliance_report := object.union(_upstream, {
	"framework_key": "ai_governance",
	"compliant": _compliant,
	"violations": _violations,
	"violation_count": count(_violations),
	"failed_controls": _failed_controls,
	"passed_controls": passed_controls,
	"total_controls": total_controls,
	"facts_supplied": _facts_supplied,
})

compliant := _compliant

violations := _violations
