# METADATA
# title: "Bridge: expose nist_csf under the /v1/data/<framework>/main/compliance_report entrypoint"
# custom:
#   class: compliance
#   framework: nist_cybersecurity_framework_2_0
#   source: nist
#   domains: [us-federal, security-controls]
#   coverage:
#     checks: 0
#     cited: 0
#     density: orchestrator
#     basis: role
#     tested: false
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package nist_csf.main

# Framework-key entrypoint bridge. The product addresses every framework by key at
# /v1/data/<key>/main/compliance_report; this package maps the key nist_csf onto
# nist.csf.main. Fail-closed: with no facts the report is non-compliant with an
# explicit finding, and the report object is always defined (never {}).

import data.nist.csf.main as _t
import rego.v1

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_finding := {
	"control": "FAIL-CLOSED",
	"title": "no facts supplied for nist_csf — the assessment could not be evaluated; this is not a passing result",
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

# Control counts come from the upstream report (per control, never from the finding count). Without facts nothing was
# assessed: every control is failed and none passed. A non-compliant report counts at least one failed control.
_total := object.get(_upstream, "total_controls", 0)

_failed := _total if not _facts_supplied

_failed := max([object.get(_upstream, "failed_controls", 0), min([1, count(_violations)])]) if _facts_supplied

_passed := (_total - _failed) - object.get(_upstream, "not_applicable_controls", 0)

compliance_report := object.union(_upstream, {
	"framework_key": "nist_csf",
	"compliant": _compliant,
	"violations": _violations,
	"violation_count": count(_violations),
	"failed_controls": _failed,
	"passed_controls": _passed,
	"facts_supplied": _facts_supplied,
})

compliant := _compliant

violations := _violations
