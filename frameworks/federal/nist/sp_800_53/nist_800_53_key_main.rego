# METADATA
# title: "Bridge: expose nist_800_53 under the /v1/data/<framework>/main/compliance_report entrypoint"
# custom:
#   class: compliance
#   framework: nist_sp_800_53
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
package nist_800_53.main

# Framework-key entrypoint bridge. The product addresses every framework by key at
# /v1/data/<key>/main/compliance_report; this package maps the key nist_800_53 onto
# nist.sp800_53.main. Fail-closed: with no facts the report is non-compliant with an
# explicit finding, and the report object is always defined (never {}).

import data.nist.sp800_53.main as _t
import rego.v1

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_finding := {
	"control": "FAIL-CLOSED",
	"title": "no facts supplied for nist_800_53 — the assessment could not be evaluated; this is not a passing result",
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

_total_controls := object.get(_upstream, "total_controls", 0)

# A finding that names no control (the FAIL-CLOSED line, a gap outside the evaluated set) still makes the report
# non-compliant, so at least one control is then failed (when there is one to fail).
default _failed_floor := 0

_failed_floor := min([1, _total_controls]) if not _compliant

_failed_controls := max([min([_total_controls, object.get(_upstream, "failed_controls", _total_controls)]), _failed_floor])

_upstream := _t.compliance_report

compliance_report := object.union(_upstream, {
	"framework_key": "nist_800_53",
	"compliant": _compliant,
	"violations": _violations,
	"violation_count": count(_violations),
	# distinct failed control ids from the orchestrator (one finding per id), never the raw finding count
	"failed_controls": _failed_controls,
	"passed_controls": _total_controls - _failed_controls,
	"facts_supplied": _facts_supplied,
})

compliant := _compliant

violations := _violations
