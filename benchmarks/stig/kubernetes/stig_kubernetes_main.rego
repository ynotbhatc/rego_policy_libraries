# Wrapper exposing the Kubernetes STIG compliance report at the package path stig.kubernetes.main:
#
#   /v1/data/stig/kubernetes/main/compliance_report
#
# The framework-key path /v1/data/stig_kubernetes/main/compliance_report is a different package
# (stig_kubernetes.main). This file does not define it; it is served only where this directory also holds a
# *_key_main.rego bridge.
#
# All policy logic lives in stig_kubernetes_complete.rego under `package stig.kubernetes`. Framework-key routing
# (`framework: stig_kubernetes` to URL `/v1/data/stig_kubernetes/main`) is answered by stig_kubernetes_key_main.rego.

# METADATA
# title: "Wrapper exposing the Kubernetes STIG compliance report at the package path"
# custom:
#   class: security
#   framework: stig_kubernetes
#   source: disa
#   domains: [kubernetes, container]
#   coverage:
#     checks: 0
#     cited: 0
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package stig.kubernetes.main

import data.stig.kubernetes
import rego.v1

# ---------------------------------------------------------------------------
# FAIL-CLOSED GATE
#
# The STIG rules are written as "finding is open if the fact says X". With NO
# facts, nothing iterates, no finding opens, and the benchmark reports a near
# pass for an assessment that evaluated nothing. Measured on empty input before
# this gate: stig_kubernetes reported 86% with 25 of 29 controls "passed" — the
# 4 open findings come from rules that fire on absent keys, so the boolean
# `compliant` was false while the score was still meaningless.
#
# A false 86% is written to a downstream results store as a real row and reads as a
# nearly-clean cluster. See the companion gate in stig_openshift_4_main.rego,
# which reported a full 100% pass on the same empty input.
#
# A missing-facts assessment is now reported as fully non-compliant with an
# explicit finding, never as a partial pass.
#
# LIMITATION: this gate detects a completely EMPTY input, not a partial one.
# An input carrying one irrelevant key still evaluates normally, so sparse or
# wrong-shaped facts can still under-report findings.
# ---------------------------------------------------------------------------

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_finding := {
	"rule_title": "FAIL-CLOSED: no facts supplied for stig.kubernetes — the assessment could not be evaluated. This is NOT a passing result; check that fact collection ran and produced input.",
	"severity": "CAT I",
	"status": "open",
}

default _upstream := {}

_upstream := kubernetes.compliance_report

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
}

# Upstream report uses "open_findings"; the generic playbook contract expects
# "violations". Merge a violations alias into the report so callers can use
# either name. Use object.union so existing keys (all_findings, category
# breakdown, version) survive; the gated values override the upstream ones.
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
