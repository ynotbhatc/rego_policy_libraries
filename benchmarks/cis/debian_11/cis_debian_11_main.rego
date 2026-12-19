# METADATA
# title: "Bridge: expose cis_debian_11 under the /v1/data/<framework>/main/compliance_report"
# custom:
#   class: security
#   framework: cis_debian_11
#   source: cis
#   domains: [linux, debian]
#   coverage:
#     checks: 0
#     cited: 0
#     expected: 163
#     found: 442
#     scope: directory
#     density: over
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_debian_11.main

# Bridge: expose cis_debian_11 under the /v1/data/<framework>/main/compliance_report
# entrypoint convention, so a caller can evaluate this framework by key
# without knowing its internal package layout.
#
# Two deliberate choices here:
#
# 1. Every field is sourced through a DEFAULTED local helper. An undefined
#    field inside an object literal makes the whole object undefined, which
#    OPA returns as {} — a silently empty compliance result rather than an
#    error. See library rule #5 in CLAUDE.md.
#
# 2. total_controls is the number of DISTINCT CIS control IDs this policy set
#    actually evaluates (counted from the violation messages), NOT the size of
#    the published CIS benchmark. Reporting the benchmark's headline number
#    would overstate coverage. See "controls_basis" in the report.

# PROVENANCE: this policy set is DERIVED — its controls are a copy of
# CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0, relabelled for Debian 11. There is no
# Debian 11-specific CIS benchmark implemented here. The report therefore
# publishes the version of the benchmark it ACTUALLY implements, plus
# derived/derived_from/applied_to so consumers can detect this.
# See README.md in this directory.

import data.cis_debian_11 as bench
import rego.v1

default _compliant := false

_compliant := bench.compliant

default _section_percentage := 0

_section_percentage := bench.compliance_percentage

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
	["cis_debian_11"],
)

default _bench_violations := []

_bench_violations := [v | some v in bench.violations]

default _sections := {}

_sections := bench.module_status

# The control ids this policy set evaluates (every id a finding of the modules can carry; a section line such as
# "CIS 3.x" is not one). The total is this set, so a control that no finding can fail is not counted as passed.
_control_ids := {
	"1.1.1", "1.1.2", "1.1.22", "1.1.24", "1.2.1", "1.2.2", "1.3.1", "1.3.2",
	"1.4.1", "1.4.2", "1.4.3", "1.5.1", "1.5.2", "1.5.3", "1.5.4", "1.6.1.1",
	"1.6.1.2", "1.6.1.3", "1.6.1.4", "1.7.1", "1.7.2", "1.7.3", "1.7.4", "1.7.5",
	"1.7.6", "1.8.1", "1.8.2", "1.8.3", "1.8.4", "2.1.1", "2.2.1", "2.2.2",
	"2.2.4", "2.2.12", "2.3.1", "2.3.2", "2.3.4", "3.1.1", "3.1.2", "3.2.1",
	"3.2.2", "3.2.3", "3.2.4", "3.2.5", "3.2.7", "3.2.8", "3.2.9", "3.3.1",
	"3.3.2", "3.5.1.1", "4.1.1.1", "4.1.1.2", "4.1.1.3", "4.1.1.4", "4.1.2.1", "4.1.2.2",
	"4.1.2.3", "4.1.3.21", "4.1.4.1", "4.1.4.2", "4.2.1.1", "4.2.1.2", "4.2.1.3", "4.2.1.4",
	"4.2.1.5", "4.2.1.6", "4.2.2.1", "4.2.2.2", "4.2.2.3", "4.2.3", "5.1.1", "5.1.2",
	"5.1.3", "5.1.4", "5.1.5", "5.1.6", "5.1.7", "5.1.8", "5.1.9", "5.2.1",
	"5.2.2", "5.2.3", "5.2.4", "5.2.5", "5.2.6", "5.2.7", "5.2.8", "5.2.9",
	"5.2.10", "5.2.11", "5.2.12", "5.2.13", "5.2.14", "5.2.15", "5.2.16", "5.2.17",
	"5.2.18", "5.2.19", "5.2.20", "5.2.21", "5.2.22", "5.3.1", "5.3.2", "5.3.3",
	"5.3.4", "5.3.5", "5.3.6", "5.3.7", "5.3.8", "5.4.1.1", "5.4.1.2", "5.4.2",
	"5.4.3", "5.4.4", "5.5.1", "5.5.2", "5.5.3", "5.5.4", "5.5.5", "5.6",
	"6.1.2", "6.1.4", "6.1.6", "6.1.8", "6.1.10", "6.1.11", "6.1.12", "6.1.13",
	"6.1.14", "6.2.1", "6.2.2", "6.2.3", "6.2.4", "6.2.5", "6.2.6", "6.2.7",
	"6.2.8", "6.2.9", "6.2.10", "6.2.11", "6.2.12", "6.2.13", "6.2.14", "6.2.15",
	"6.2.16",
}

_total_controls := count(_control_ids)

_violations := array.concat(_bench_violations, [_no_facts_msg]) if not _facts_supplied

_violations := _bench_violations if _facts_supplied

# One control can raise many findings: count distinct control ids, not messages.
# Messages start "CIS 5.3.2: ..." or "5.3.2: ..."; a message without an id counts as its own control.
_violation_control_id(v) := m[0][1] if {
	m := regex.find_all_string_submatch_n(`^(?:CIS\s+)?(?:L[12]\s+)?([0-9]+(?:\.[0-9]+)*)`, v, 1)
	count(m) > 0
}

_violation_control_id(v) := v if not regex.match(`^(?:CIS\s+)?(?:L[12]\s+)?[0-9]+`, v)

_failing_control_ids := {id |
	some v in _bench_violations
	id := _violation_control_id(v)
	id in _control_ids
}

# No facts => every control is unverified, which counts as failed, not passed.
default _failed := 0

_failed := _total_controls if not _facts_supplied

_failed := count(_failing_control_ids) if {
	_facts_supplied
	count(_failing_control_ids) > 0
}

# Findings that name no control of the set (a section line such as "CIS 3.x") still fail the report.
_failed := 1 if {
	_facts_supplied
	count(_failing_control_ids) == 0
	count(_bench_violations) > 0
}

# Clamp: more violations than known controls must not yield a negative count.
_passed := max([0, _total_controls - _failed])

default _percentage := 0

_percentage := round((_passed * 100000) / _total_controls) / 1000 if _total_controls > 0

compliance_report := {
	"framework": "cis_debian_11",
	"benchmark": "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README)",
	"version": "v3.0.0",
	"derived": true,
	"derived_from": "CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0",
	"applied_to": "Debian 11",
	"total_controls": _total_controls,
	"controls_basis": "distinct CIS control IDs evaluated by this policy set",
	"passed_controls": _passed,
	"failed_controls": _failed,
	"compliance_percentage": _percentage,
	"section_compliance_percentage": _section_percentage,
	"compliant": _compliant,
	"violations": _violations,
	"section_results": _sections,
}
