# METADATA
# title: "Bridge: expose cis.rhel_10 under the /v1/data/<framework>/main/compliance_report"
# custom:
#   class: security
#   framework: cis_rhel_10
#   source: cis
#   domains: [linux, rhel]
#   coverage:
#     checks: 0
#     cited: 0
#     expected: 312
#     found: 25
#     scope: directory
#     density: sparse
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package cis.rhel_10.main

# Bridge: expose cis.rhel_10 under the /v1/data/<framework>/main/compliance_report
# convention consumed by the Generic Framework Assessment playbook.
#
# Every field is sourced through a DEFAULTED local helper. An undefined field
# inside an object literal makes the whole object undefined, which OPA returns
# as {} — a silently empty compliance result rather than an error.
# See library rule #5 in CLAUDE.md.
#
# This benchmark previously shared a bare `package cis` namespace with 13
# unrelated benchmarks, where partial rules such as `violations` silently
# merged across all of them. It now owns `cis.rhel_10`.

import data.cis.rhel_10 as bench
import rego.v1

default _compliant := false

_compliant := bench.compliant

# ---------------------------------------------------------------------------
# FAIL-CLOSED GATE
#
# Most of these benchmarks express controls as "violate if the fact says X".
# With NO facts, nothing iterates, no violation fires, and the benchmark
# reports near-total compliance for an assessment that evaluated nothing.
# Measured on empty input before this gate: cis_rhel10 99.0%, cis_azure 99.2%,
# cis_docker 99.1%, cis_kubernetes 99.2%, cis_aws 97.1%, cis_rhel9 71.9%.
#
# Two historical rows in a downstream results store for cis_rhel10 carry exactly the
# empty-input signature (312/309/3 @ 99.04%) — this already reached the
# database.
#
# A missing-facts assessment is now reported as fully non-compliant with an
# explicit violation, never as a pass.
#
# LIMITATION: this gate detects a completely EMPTY input, not a partial one.
# An input carrying one irrelevant key still evaluates normally, so sparse or
# wrong-shaped facts can still under-report violations. Per-benchmark required-
# key assertions would be the stronger guarantee; that is a larger design change
# and is not attempted here.
# ---------------------------------------------------------------------------

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_msg := sprintf(
	"FAIL-CLOSED: no facts supplied for %s — the assessment could not be evaluated. This is NOT a passing result; check that fact collection ran and produced input.",
	["cis.rhel_10"],
)

default _bench_violations := []

_bench_violations := [v | some v in bench.violations]

default _summary := {}

_summary := bench.compliance_summary

# What this module evaluates, not the size of the benchmark: the report said 312 until 2026-12, so about 290
# recommendations nothing had looked at were counted as passed.
_benchmark_recommendations := 312

default _total_controls := 1

_total_controls := bench.total_controls

_violations := array.concat(_bench_violations, [_no_facts_msg]) if not _facts_supplied

_violations := _bench_violations if _facts_supplied

# One control can raise many findings: count distinct control ids, not messages.
# Messages start "CIS 5.3.2: ..." or "5.3.2: ..."; a message without an id counts as its own control.
_violation_control_id(v) := m[0][1] if {
	m := regex.find_all_string_submatch_n(`^(?:CIS\s+)?(?:L[12]\s+)?([0-9]+(?:\.[0-9]+)*)`, v, 1)
	count(m) > 0
}

_violation_control_id(v) := v if not regex.match(`^(?:CIS\s+)?(?:L[12]\s+)?[0-9]+`, v)

_failing_control_ids := {_violation_control_id(v) | some v in _bench_violations}

# No facts => every control is unverified, which counts as failed, not passed.
_failed := _total_controls if not _facts_supplied

_failed := min([_total_controls, count(_failing_control_ids)]) if _facts_supplied

# Clamp: more violations than known controls must not yield a negative count.
_passed := max([0, _total_controls - _failed])

default _percentage := 0

_percentage := round((_passed * 100000) / _total_controls) / 1000 if _total_controls > 0

compliance_report := {
	"framework": "cis.rhel_10",
	"benchmark": "CIS Red Hat Enterprise Linux 10 Benchmark v1.0.1",
	"version": "v1.0.1",
	"total_controls": _total_controls,
	"controls_basis": "checks this policy set evaluates; the benchmark has more recommendations (benchmark_recommendations), which are not assessed",
	"benchmark_recommendations": _benchmark_recommendations,
	"passed_controls": _passed,
	"failed_controls": _failed,
	"compliance_percentage": _percentage,
	"compliant": _compliant,
	"violations": _violations,
	"section_results": _summary,
}
