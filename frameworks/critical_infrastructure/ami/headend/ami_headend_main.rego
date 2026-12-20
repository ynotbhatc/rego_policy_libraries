# METADATA
# title: "Bridge: expose ami_headend under the /v1/data/<framework>/main/compliance_report entrypoint"
# custom:
#   class: ot
#   framework: ami
#   source: nist
#   domains: [ot, energy, smart-grid]
#   coverage:
#     checks: 0
#     cited: 0
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package ami_headend.main

# Framework-key entrypoint bridge. The product addresses every framework by key at
# /v1/data/<key>/main/compliance_report; this package maps the key ami_headend onto
# ami.headend.security. Fail-closed: with no facts the report is non-compliant with an
# explicit finding, and the report object is always defined (never {}).

import data.ami.headend.security as _t
import rego.v1

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_finding := {
	"control": "FAIL-CLOSED",
	"title": "no facts supplied for ami_headend — the assessment could not be evaluated; this is not a passing result",
	"severity": "high",
	"status": "open",
}

default _target_compliant := false

_target_compliant if _t.compliant == true

default _target_violations := []

_target_violations := [v | some v in _t.violations]

_violations := array.concat(_target_violations, [_no_facts_finding]) if not _facts_supplied

_violations := _target_violations if _facts_supplied

default _compliant := false

_compliant if {
	_facts_supplied
	_target_compliant
	count(_violations) == 0
}

default _upstream := {}

_upstream := _t.compliance_report

# HEADEND-API-1..5, HEADEND-DB-1..6, HEADEND-AUD-1..4, HEADEND-NET-1..3, HEADEND-PATCH-1: keep in step with the module.
# Controls are counted per control id, not per finding: one control can carry several findings (the id is the
# text before the first colon), and the no-facts finding stands for none of them. With no facts supplied nothing
# was assessed, so every control is failed and none passed.
_control_ids := {
	"HEADEND-API-1",
	"HEADEND-API-2",
	"HEADEND-API-3",
	"HEADEND-API-4",
	"HEADEND-API-5",
	"HEADEND-DB-1",
	"HEADEND-DB-2",
	"HEADEND-DB-3",
	"HEADEND-DB-4",
	"HEADEND-DB-5",
	"HEADEND-DB-6",
	"HEADEND-AUD-1",
	"HEADEND-AUD-2",
	"HEADEND-AUD-3",
	"HEADEND-AUD-4",
	"HEADEND-NET-1",
	"HEADEND-NET-2",
	"HEADEND-NET-3",
	"HEADEND-PATCH-1",
}

_finding_ids contains id if {
	some v in _target_violations
	is_string(v)
	id := split(v, ":")[0]
	id in _control_ids
}

_failed_ids := _control_ids if not _facts_supplied

_failed_ids := _finding_ids if _facts_supplied

total_controls := count(_control_ids)

failed_controls := count(_failed_ids)

passed_controls := total_controls - failed_controls

compliance_report := object.union(_upstream, {
	"framework_key": "ami_headend",
	"compliant": _compliant,
	"violations": _violations,
	"violation_count": count(_violations),
	"failed_controls": failed_controls,
	"passed_controls": passed_controls,
	"total_controls": total_controls,
	"facts_supplied": _facts_supplied,
})

compliant := _compliant

violations := _violations
