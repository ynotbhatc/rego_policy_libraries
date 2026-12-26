# METADATA
# title: "Bridge: expose cis_ubuntu_22_04 under the /v1/data/<framework>/main/compliance_report"
# custom:
#   class: security
#   framework: cis_ubuntu_22_04
#   source: cis
#   domains: [linux, ubuntu]
#   coverage:
#     checks: 2
#     cited: 1
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package cis_ubuntu_22_04.main

# Bridge: expose cis_ubuntu_22_04 under the /v1/data/<framework>/main/compliance_report convention, with the
# same keys as cis_rhel9.main (plus profile and standard_total). Every field is sourced through a DEFAULTED
# helper: an undefined field inside an object literal would collapse the whole report to {}.
#
# total_controls is the number of recommendations applicable to the selected profile; standard_total is
# the benchmark's 306. A control passes only when real facts (or an attestation) satisfy it, so
# failed_controls counts distinct failing recommendation ids, including those whose evidence is missing.
# When the profile is not recognised and no recommendation failed, that finding counts as one failed control beside the
# recommendations: total_controls is then standard_total + 1.

import data.cis_ubuntu_22_04 as bench
import rego.v1

default _compliant := false

_compliant := bench.compliant

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_msg := "FAIL-CLOSED: no facts supplied for cis_ubuntu_22_04 — the assessment could not be evaluated. This is NOT a passing result; check that fact collection ran and produced input."

default _bench_violations := []

_bench_violations := bench.all_violations

default _not_assessed := []

_not_assessed := bench.not_assessed_sections

default _missing_inputs := {}

_missing_inputs := bench.missing_inputs

default _not_assessed_applicable := []

_not_assessed_applicable := bench.not_assessed_applicable_sections

_not_assessed_msgs := [sprintf("NOT ASSESSED: %s — required input not collected: %s", [name, concat(", ", _missing_inputs[name])]) | some name in _not_assessed_applicable]

default _sections := {}

_sections := bench.section_compliance

default _section_percentage := 0

_section_percentage := bench.compliance_percentage

default _coverage := 0

_coverage := bench.assessment_coverage_percentage

default _profile := "unrecognised"

_profile := bench.profile

default _profile_msgs := []

_profile_msgs := bench.profile_violations

default _applicable := 0

_applicable := count(bench.applicable_ids)

default _failing := 0

_failing := count(bench.failing_ids)

# A finding that cites no recommendation (PROFILE NOT SELECTED) can stand when no recommendation failed. It then
# counts as one failed control beside the recommendations, so a report that is not compliant never says 0 failed.
default _standing := 0

_standing := 1 if {
	_facts_supplied
	is_number(_applicable)
	_applicable > 0
	_failing == 0
	not _compliant
}

default _total_controls := 0

_total_controls := _applicable + _standing

_violations := array.concat(_bench_violations, array.concat([_no_facts_msg], _profile_msgs)) if not _facts_supplied

_violations := array.concat(_bench_violations, array.concat(_not_assessed_msgs, _profile_msgs)) if _facts_supplied

# No facts => every control is unverified, which counts as failed, not passed.
_failed := _total_controls if not _facts_supplied

_failed := min([_total_controls, _failing + _standing]) if _facts_supplied

_passed := max([0, _total_controls - _failed])

default _percentage := 0

_percentage := round((_passed * 100000) / _total_controls) / 1000 if {
	is_number(_total_controls)
	_total_controls > 0
	not _percentage_withheld
}

# Every recommendation in scope passed but the report is not compliant (a finding that cites no recommendation
# stands: PROFILE NOT SELECTED): the percentage is null with a stated reason, since no profile was assessed.
_percentage := null if {
	is_number(_total_controls)
	_total_controls > 0
	_percentage_withheld
}

_percentage_withheld if _standing == 1

# The reasons are fields of the report only when a percentage is withheld, so a normal report keeps its shape.
default _reason_fields := {}

_reason_fields := {"compliance_percentage_reason": "no profile selected: input.profile is absent or not a recognised name, so every recommendation was evaluated and none failed, but the report is not compliant until a profile is selected"} if {
	_percentage_withheld
	_profile == "unrecognised"
}

_reason_fields := {"compliance_percentage_reason": "a finding that cites no recommendation stands although no recommendation failed (see violations)"} if {
	_percentage_withheld
	_profile != "unrecognised"
}

default _section_reason_fields := {}

_section_reason_fields := {"section_compliance_percentage_reason": bench.compliance_percentage_reason} if {
	_section_percentage == null
	bench.compliance_percentage_reason != null
}

default _control_results := []

_control_results := bench.control_results

default _control_result_counts := {}

_control_result_counts := bench.control_result_counts

_report := {
	"framework": "cis_ubuntu_22_04",
	"benchmark": "CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0",
	"version": "v3.0.0",
	"profile": _profile,
	"total_controls": _total_controls,
	"standard_total": 306,
	"controls_basis": "CIS recommendations applicable to the selected profile (every one evaluated)",
	"passed_controls": _passed,
	"failed_controls": _failed,
	"compliance_percentage": _percentage,
	"section_compliance_percentage": _section_percentage,
	"compliant": _compliant,
	"violations": _violations,
	"violation_count": count(_violations),
	"section_results": _sections,
	"sections_not_assessed": _not_assessed,
	"missing_inputs": _missing_inputs,
	"assessment_coverage_percentage": _coverage,
	"control_results": _control_results,
	"control_result_counts": _control_result_counts,
}

compliance_report := object.union(_report, object.union(_reason_fields, _section_reason_fields))
