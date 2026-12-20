# METADATA
# title: "FedRAMP main adapter — exposes the standard contract"
# custom:
#   class: compliance
#   framework: fedramp
#   source: fedramp
#   domains: [us-federal, cloud]
#   coverage:
#     checks: 0
#     cited: 0
#     density: unrecognised
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package fedramp.main

import data.fedramp as f
import rego.v1

# FedRAMP main adapter — exposes the standard contract
# (compliance_report, violations, compliant) at /v1/data/fedramp/main/...
# on top of the existing `package fedramp` policy module, which uses
# its own names (fedramp_compliant, all_violations, fedramp_compliance_report).
#
# Generic playbook contract:
#   /v1/data/fedramp/main/compliance_report
#
# The upstream module's fedramp_compliance_report references input fields
# (impact_level, etc.) directly.
# We compute the area summary here from the upstream violation_* sets so
# the adapter's compliance_report is always defined.

default compliant := false

default impact_level := "unknown"

default assessed_at := "unknown"

compliant := f.fedramp_compliant

impact_level := input.impact_level
assessed_at := input.assessment_date

# With no input document at all every rule that reads `input` is undefined and raises nothing, so the
# framework reports no finding for most areas. No document is no evidence: every control is failed.
default _document_supplied := false

_document_supplied if is_object(input)

violations := f.all_violations if _document_supplied

violations := array.concat(f.all_violations, ["FAIL-CLOSED: no input document was supplied; nothing was assessed and this is not a passing result"]) if not _document_supplied

# Per-area summaries — recomputed locally instead of pulling from the
# upstream report (which is input-dependent).
area_summary := {name: {"violations": count(area), "compliant": count(area) == 0} | some name, area in f.assessment_areas}

# total_controls is the number of checks this module evaluates at the declared impact level (10 at Low,
# 11 at Moderate, 12 at High or when the level is not declared, plus PS-3(3) when the agency sets a
# US-person criterion). It is NOT the FedRAMP baseline size: that is baseline_size, reported beside it
# (Rev 5: Low 156, Moderate 323, High 410, LI-SaaS 156), so the evaluated count is never read as coverage.
total_controls := count(f.applicable_checks)

default kev_note := "KEV due dates were not assessed: no continuous_monitoring.kev_findings supplied (not a pass, not a violation)"

kev_note := "KEV due dates assessed from continuous_monitoring.kev_findings" if f.kev_assessed

default _own_failed := 0

_own_failed := count(f.failed_checks) if _document_supplied

_own_failed := total_controls if not _document_supplied

# A finding that names none of this module's checks (a benchmark gap, a fail-closed line) still makes the report
# non-compliant, so at least one control is then failed and passed is what remains.
default _failed_floor := 0

_failed_floor := 1 if not compliant

failed_controls := max([_own_failed, _failed_floor])

# Checks of this module met: total minus failed, so 0 when no document was supplied.
passed_controls := total_controls - failed_controls

# With benchmark results in the input (input.reports / input.findings, see package fedramp) the report gains
# control_results, control_result_counts and benchmark_evidence, violations carries the benchmark gaps and
# FAIL-CLOSED findings, and failed_control_ids also lists the baseline controls a benchmark gap fails.
# failed_controls is the number of this module's own checks with a finding (at least 1 when the report is not
# compliant), so it never exceeds total_controls. Without benchmark results every field is what it was.
compliance_report := object.union(_report, f.benchmark_addition)

_report := {
	"framework": "FedRAMP",
	"regulation": "Federal Risk and Authorization Management Program",
	"baseline": "NIST SP 800-53 Rev 5 + FedRAMP Rev 5 baselines (selected checks only, not a full baseline assessment)",
	"impact_level": impact_level,
	"impact_level_normalized": f.impact_level_norm,
	"assessed_at": assessed_at,
	"compliant": compliant,
	"violations": violations,
	"violation_count": count(violations),
	"failed_controls": failed_controls,
	"passed_controls": passed_controls,
	"failed_control_ids": sort(f.failed_checks | {id | some id in f.benchmark_gap_ids}),
	"total_controls": total_controls,
	"controls_evaluated": sort(f.applicable_checks),
	"baseline_size": f.baseline_size,
	"kev_assessed": f.kev_assessed,
	"kev_note": kev_note,
	"baseline_sizes": f.baseline_sizes,
	"coverage_note": "total_controls counts the checks this module evaluates; baseline_size is the number of controls the FedRAMP Rev 5 baseline selects at this impact level (null when the level is not declared). The module does not evaluate the baseline.",
	"area_summary": area_summary,
}
