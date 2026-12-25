# Framework-key entrypoint alias with the fail-closed gate (pattern from
# stig_kubernetes_main.rego / rego PR #52 lineage): an empty input must
# report fully non-compliant with an explicit finding, never a pass.
#
#   POST /v1/data/stig/oracle_linux_8/main/compliance_report
#
# All policy logic lives in the per-domain modules and the master aggregator
# (package stig.oracle_linux_8); this file is a thin alias so framework-key routing
# resolves to the uniform compliance_report contract.

# METADATA
# title: "Framework-key entrypoint alias with the fail-closed gate (pattern from"
# custom:
#   class: security
#   framework: stig_oracle_linux_8
#   source: disa
#   domains: [linux, oracle]
#   coverage:
#     checks: 0
#     cited: 0
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package stig.oracle_linux_8.main

import data.stig.oracle_linux_8
import rego.v1

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_finding := {
	"rule_title": "FAIL-CLOSED: no facts supplied for stig.oracle_linux_8 — the assessment could not be evaluated. This is NOT a passing result; check that fact collection ran and produced input.",
	"severity": "CAT I",
	"status": "Open",
}

default _upstream := {}

_upstream := oracle_linux_8.compliance_report

default _total_controls := 0

_total_controls := _upstream.total_controls

default _upstream_open := []

_upstream_open := [f | some f in _upstream.open_findings]

_open_findings := array.concat(_upstream_open, [_no_facts_finding]) if not _facts_supplied

_open_findings := _upstream_open if _facts_supplied

# No facts => every control is unverified, which counts as failed, not passed.
_failed := _total_controls if not _facts_supplied

_failed := count(_upstream_open) if _facts_supplied

_passed := 0 if not _facts_supplied

_passed := max([0, _total_controls - _failed]) if _facts_supplied

default _percentage := 0

# 100 only when every control passed: round() would report e.g. 392 of 393 controls (99.75 %) as 100
# next to compliant == false, so a partial pass is at most 99.
_percentage := 100 if {
	is_number(_total_controls)
	_total_controls > 0
	_passed == _total_controls
}

_percentage := min([round((_passed * 100) / _total_controls), 99]) if {
	is_number(_total_controls)
	_total_controls > 0
	_passed < _total_controls
}

default _compliant := false

_compliant if {
	_facts_supplied
	count(_open_findings) == 0
	_upstream.compliant == true
}

compliance_report := object.union(_upstream, {
	"compliant": _compliant,
	"passed_controls": _passed,
	"failed_controls": _failed,
	"compliance_percentage": _percentage,
	"open_findings": _open_findings,
	"violations": _open_findings,
	"violation_count": count(_open_findings),
	"facts_supplied": _facts_supplied,
})

compliant := _compliant

violations := _open_findings
