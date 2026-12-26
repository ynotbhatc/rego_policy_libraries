# METADATA
# title: "Bridge: expose iso27001 under the /v1/data/<framework>/main/compliance_report entrypoint"
# custom:
#   class: compliance
#   framework: iso27001
#   source: iso
#   domains: [isms]
#   coverage:
#     checks: 0
#     cited: 0
#     density: orchestrator
#     basis: role
#     tested: false
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package iso27001.main

# Framework-key entrypoint bridge. The product addresses every framework by key at
# /v1/data/<key>/main/compliance_report; this package maps the key iso27001 onto
# iso27001. Fail-closed: with no facts the report is non-compliant with an
# explicit finding, and the report object is always defined (never {}).

import data.iso27001 as _t
import rego.v1

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_finding := {
	"control": "FAIL-CLOSED",
	"title": "no facts supplied for iso27001 — the assessment could not be evaluated; this is not a passing result",
	"severity": "high",
	"status": "open",
}

# Annex A verdict (data.iso27001.compliant) and the report verdict: since decision 1 (validation 2026-12-25)
# the upstream report is compliant only when the whole standard is assessed, and clauses 4-10 are not.
default _annex_a_ok := false

_annex_a_ok if _t.compliant == true

default _target_compliant := false

_target_compliant if {
	_annex_a_ok
	_upstream.compliant == true
}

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

compliance_report := object.union(_upstream, {
	"framework_key": "iso27001",
	"compliant": _compliant,
	"violations": _violations,
	"violation_count": count(_violations),
	"total_controls": _total_controls,
	"failed_controls": _failed_controls,
	"passed_controls": max([0, (_total_controls - _na_controls) - _failed_controls]),
	"not_applicable_controls": _na_controls,
	"facts_supplied": _facts_supplied,
})

# Control counts of the report contract: the controls are the Annex A rows the upstream module decides on
# (controls_satisfied: fact checks all pass or attested, no benchmark gap); a failed control is one not satisfied,
# missing evidence included. failed_controls used min(total, count(findings)), which counted findings, not controls.
# A report that is not compliant has at least one failed control.
_total_controls := object.get(_upstream, "total_controls", 0)

_na_controls := object.get(_upstream, "not_applicable_controls", 0)

_open_controls := _total_controls - min([_total_controls, object.get(_upstream, "controls_satisfied", 0) + _na_controls])

# A finding that names no control still fails at least one control; a report that is not compliant only because
# clauses 4-10 are not assessed has no failed Annex A control.
_failed_at_least := 0 if {
	_facts_supplied
	_annex_a_ok
	count(_violations) == 0
} else := 1

_failed_controls := min([max([_total_controls, 1]), max([_open_controls, _failed_at_least])])

compliant := _compliant

violations := _violations
