# IRS Publication 1075 (Rev. 11-2021) — master orchestrator
#
# Aggregates eight safeguard areas — the six IRC 6103(p)(4)
# safeguard requirements (A) Recordkeeping through (F) Disposal, plus
# Computer System Security (NIST SP 800-53 Rev 5 tailoring) and Data
# Incident Response — into one compliance report with a per-area
# rollup. Pub 1075 has no maturity tiers — straight fail-closed requirement
# pass/fail. Fail-closed: an unattested requirement is a gap.
#
# Section numbers: `section` on each area and on each requirement is the section of Rev. 11-2021 (contents of
# https://www.irs.gov/pub/irs-pdf/p1075.pdf, read 2026-12-29): the six safeguard requirements are 2.A to 2.F, the
# cybersecurity requirements 3.0, the NIST SP 800-53 controls 4.0, incident reporting 1.8 and 4.8. Until 2026-12-29 the
# areas carried the library's own labels 3 to 10. A requirement can come from a section outside its area (RK-5
# commingling is 2.C.5; RA-2 and RA-5 training are 2.D.2.1).
# The requirement ids (RK-1, CS-1, ...) are the library's own and are not Pub 1075 or NIST control ids; they are the
# input keys and did not change.
# Rev. 11-2021 is the final publication. A draft Rev. 12-2026 is posted ("DRAFT - NOT FOR FILING",
# https://www.irs.gov/pub/irs-dft/p1075--dft.pdf, read 2026-12-29); nothing here follows it.
#
# Entry point: data.irs_1075.main.compliance_report
#
# Benchmark results (optional): input.reports / input.findings in the shapes data.crosswalk.correlation reads
# (whole STIG compliance_report objects, or a list of {stig_id, status}). They are carried through the STIG ->
# CCI -> 800-53 spine to the controls Section 4.0 of the publication prints (map irs_1075_2021, the identity:
# Section 4.0 selects NIST SP 800-53 Rev 5 controls under the catalog's own ids). A gap fails the Section 4.0
# control whatever is attested; a satisfied verdict is recorded on the control's row and never makes anything
# pass. The report then gains `benchmark_evidence`, `control_results` and `control_result_counts`. Without
# benchmark results the report is unchanged. The requirement ids of this module (RK-1, CS-1, IR-1, RA-1, ...) are
# its own and are not 800-53 ids: IR-1 here is a data-incident requirement, not NIST IR-1. The publication states
# no control for them, so no benchmark result is joined to them; Section 4.0 controls are always written
# "Section 4.0 <id>". See docs/SPINE.md and crosswalk/README.md.

# METADATA
# title: "IRS Publication 1075 (Rev. 11-2021) — master orchestrator"
# custom:
#   class: compliance
#   framework: irs_1075
#   source: irs
#   domains: [us-federal, tax]
#   coverage:
#     checks: 1
#     cited: 1
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package irs_1075.main

import rego.v1

import data.crosswalk.correlation as spine
import data.crosswalk.framework_overlay as overlay
import data.irs_1075.computer_security
import data.irs_1075.disposal
import data.irs_1075.incident_response
import data.irs_1075.other_safeguards
import data.irs_1075.recordkeeping
import data.irs_1075.reporting
import data.irs_1075.restricting_access
import data.irs_1075.secure_storage

# Per-area reports, in Pub 1075 section order.
area_reports := [
	recordkeeping.compliance_report,
	secure_storage.compliance_report,
	restricting_access.compliance_report,
	other_safeguards.compliance_report,
	reporting.compliance_report,
	disposal.compliance_report,
	computer_security.compliance_report,
	incident_response.compliance_report,
]

_area_violations := [v | some r in area_reports; some v in r.violations]

all_violations := array.concat(_area_violations, _bench_violations)

# Attestation object for an area, defaulted to {} so the report is robust
# to entirely-absent input (the standard bare `opa eval` verify command) and
# to a malformed non-object `requirements` value, which would otherwise make
# object.get undefined and silently drop the area's ids from _all.
default _attest(_) := {}

_attest(area) := req if {
	req := input.irs_1075[area].requirements
	is_object(req)
}

_specs := [
	{"key": "recordkeeping", "req": recordkeeping.requirements},
	{"key": "secure_storage", "req": secure_storage.requirements},
	{"key": "restricting_access", "req": restricting_access.requirements},
	{"key": "other_safeguards", "req": other_safeguards.requirements},
	{"key": "reporting", "req": reporting.requirements},
	{"key": "disposal", "req": disposal.requirements},
	{"key": "computer_security", "req": computer_security.requirements},
	{"key": "incident_response", "req": incident_response.requirements},
]

# id -> {section, met}. Requirement ids are unique across areas (distinct prefixes).
_all[id] := {"section": m.section, "met": object.get(_attest(spec.key), id, false) == true} if {
	some spec in _specs
	some id, m in spec.req
}

total_requirements := count(_all)

requirements_met := count([id | some id; c := _all[id]; c.met])

# Counts of controls: a requirement is passed only when attested true, otherwise failed (a missing attestation is a
# gap), so passed + failed = total_controls = total_requirements. Section 4.0 controls with a benchmark gap are not
# requirements of this module (they are counted in control_result_counts and benchmark_evidence, and make the
# report non-compliant), so they are not in these three numbers. A finding that names no requirement of this module (a benchmark
# gap) still makes the report non-compliant, so at least one control is then failed and passed is what remains.
_failed_floor := min([1, count(all_violations)])

failed_controls := max([total_requirements - requirements_met, _failed_floor])

passed_controls := total_requirements - failed_controls

# Per-area rollup, keyed by area name.
safeguard_areas[name] := {
	"section": r.section,
	"authority": r.authority,
	"requirements": r.requirements_evaluated,
	"gaps": r.violation_count,
	"compliant": r.compliant,
} if {
	some r in area_reports
	name := r.area_name
}

default compliant := false

compliant if count(all_violations) == 0

# ---------------------------------------------------------------------------
# Benchmark results through the 800-53 spine (see the header, docs/SPINE.md, crosswalk/README.md)
# ---------------------------------------------------------------------------
# The rule is the one NIST SP 800-53, FedRAMP, GovRAMP, TX-RAMP, SP 800-171, CSF 2.0, ISO/IEC 27001 and CMMC apply:
#   1. a gap on a Section 4.0 control fails that control, whatever is attested;
#   2. a satisfied verdict is recorded on the control's row and changes nothing else;
#   3. a control no supplied rule reaches is not evaluated and is shown as such;
#   4. with no benchmark results in the input, the report is what it was.
# The crosswalk packages are referred to by reference only: this module loads and evaluates without them, and
# benchmark results supplied when they are absent are a FAIL-CLOSED violation.

default benchmark_supplied := false

benchmark_supplied if _ = input.reports

benchmark_supplied if _ = input.findings

_bench_map_key := "irs_1075_2021"

# {<Section 4.0 control id>: {status, spine, not_evaluated}}. Undefined when the crosswalk or its data is absent,
# which must read as "could not be evaluated", never as "no gap".
_bench_map := overlay.control_evidence[_bench_map_key]

default _spine_loaded := false

_spine_loaded if {
	spine.spine_loaded == true
	is_number(spine.summary.rules_supplied)
	count(_bench_map) > 0
}

_bench[id] := b if {
	benchmark_supplied
	_spine_loaded
	some id, ev in _bench_map
	count(ev.spine) > 0
	b := {
		"status": _bench_status(ev),
		"rules": sort({r | some e in ev.spine; some r in e.rules}),
		"open_rules": sort({r | some e in ev.spine; some r in e.open_rules}),
		"not_reviewed_rules": sort({r | some e in ev.spine; some r in e.not_reviewed_rules}),
	}
}

# gap and satisfied are the overlay's; not_reviewed and not_applicable are the spine's own verdicts, kept apart
# from "no rule supplied". None of them is a pass.
_bench_status(ev) := "gap" if {
	ev.status == "gap"
} else := "satisfied" if {
	ev.status == "satisfied"
} else := "not_reviewed" if {
	some e in ev.spine
	e.status == "not_reviewed"
} else := "not_applicable" if {
	count(ev.not_evaluated) == 0
	every e in ev.spine {
		e.status == "not_applicable"
	}
} else := "not_evaluated"

# Natural id order (AC-2 before AC-10, AC-2 before AC-2(1)).
_id_num(s) := 0 if {
	s == ""
} else := to_number(s)

_id_key(id) := [m[1], _id_num(m[2]), _id_num(m[3]), id] if {
	some m in regex.find_all_string_submatch_n(`^([A-Z]{2})-([0-9]+)(?:\(([0-9]+)\))?$`, id, 1)
} else := [id, 0, 0, id]

_natural(ids) := [k[3] | some k in sort([_id_key(id) | some id in ids])]

_section_4_ids := {id | _spine_loaded; some id, _ in _bench_map}

_bench_ids_with(st) := _natural({id | some id, b in _bench; b.status == st})

benchmark_gap_ids := _bench_ids_with("gap")

# Kept in this module, not in crosswalk/: a call to a function of a package that is not loaded does not compile,
# and this module must still evaluate (and report FAIL-CLOSED) when the crosswalk is absent.
_bench_rule_list(rules) := concat(", ", rules) if {
	count(rules) <= 5
} else := sprintf("%s and %d more, listed on the control's row", [concat(", ", array.slice(rules, 0, 5)), count(rules) - 5])

_bench_gap_message(id) := sprintf("IRS 1075 Section 4.0 %s: benchmark results show a gap: %d mapped STIG rule(s) Open (%s); the control fails regardless of what is attested", [id, count(rules), _bench_rule_list(rules)]) if {
	rules := _bench[id].open_rules
}

_bench_gap_violations := [_bench_gap_message(id) | some id in benchmark_gap_ids]

_bench_fail_closed contains "IRS 1075: FAIL-CLOSED - benchmark results were supplied (input.reports / input.findings) but the crosswalk (crosswalk/correlation.rego, crosswalk/framework_overlay.rego, crosswalk/stig_800_53/data.json and the irs_1075_2021 map in crosswalk/framework_maps/data.json) is not loaded, so no technical verdict could be taken; this is not a passing result" if {
	benchmark_supplied
	not _spine_loaded
}

# The reasons the supplied results cannot be read as a clean result are worked out once, in
# crosswalk/correlation.rego (fail_closed): no readable row, no mapped rule, reports without facts,
# unreadable reports, rows without a rule id.
_bench_fail_closed contains msg if {
	benchmark_supplied
	_spine_loaded
	some reason in spine.fail_closed
	msg := concat("", ["IRS 1075: FAIL-CLOSED - ", reason])
}

_bench_violations := array.concat(_bench_gap_violations, sort(_bench_fail_closed))

_bench_not_evaluated := {"status": "not_evaluated", "rules": [], "open_rules": [], "not_reviewed_rules": []}

_bench_row(id) := _bench[id] if {
	_bench[id]
} else := _bench_not_evaluated

# Spine verdicts on 800-53 controls Section 4.0 does not print: shown, never an IRS 1075 finding.
_bench_outside := sort({id | some id, _ in spine.control_evidence; not id in _section_4_ids})

_bench_rule := "A benchmark gap fails the Section 4.0 control regardless of what is attested. A satisfied benchmark verdict is recorded on the row and changes nothing else. Benchmark results never turn a control or a requirement into a pass."

# The benchmark_evidence block; undefined when no benchmark results were supplied. The crosswalk's values are
# bound in the body, so anything it cannot give falls through to the short block and the report stays defined.
_bench_block := {
	"supplied": true,
	"spine_loaded": true,
	"source": "crosswalk.framework_overlay: STIG rule id -> CCI -> NIST SP 800-53 (DISA) -> the control of the same id in Section 4.0 of IRS Publication 1075 (Rev. 11-2021), base-control granularity",
	"map": _bench_map_key,
	"combination_rule": _bench_rule,
	"scope": "Section 4.0 controls only. The publication states no 800-53 control for the requirements of its Sections 1.0 to 3.0 or for this module's own requirement ids, so no benchmark result is joined to them.",
	"rules_supplied": summary.rules_supplied,
	"rules_unmapped": summary.rules_unmapped,
	"unmapped_rules": unmapped,
	"reports_without_facts": without_facts,
	"section_4_controls": count(_section_4_ids),
	"section_4_controls_reached": count(_bench),
	"satisfied": _bench_ids_with("satisfied"),
	"gap": _bench_ids_with("gap"),
	"not_reviewed": _bench_ids_with("not_reviewed"),
	"not_applicable": _bench_ids_with("not_applicable"),
	"controls_not_in_section_4": _bench_outside,
	"gap_not_in_section_4": [id | some id in _bench_outside; spine.control_evidence[id].status == "gap"],
} if {
	benchmark_supplied
	_spine_loaded
	summary := spine.summary
	is_number(summary.rules_supplied)
	is_number(summary.rules_unmapped)
	unmapped := sort(spine.unmapped_rules)
	without_facts := spine.reports_without_facts
} else := {
	"supplied": true,
	"spine_loaded": false,
	"map": _bench_map_key,
	"combination_rule": _bench_rule,
} if {
	benchmark_supplied
}

# Per-control rows, only with benchmark results: one per Section 4.0 control, in natural id order.
#   fail           the benchmark found a gap on the control
#   not_evaluated  no gap; this module has no check keyed to a Section 4.0 control, so the row is never a pass
_row_findings(id) := [_bench_gap_message(id)] if {
	id in benchmark_gap_ids
} else := []

_row_status(id) := "fail" if {
	id in benchmark_gap_ids
} else := "not_evaluated"

_control_rows := [{
	"id": id,
	"status": _row_status(id),
	"findings": _row_findings(id),
	"benchmark": _bench_row(id),
} |
	some id in _natural(_section_4_ids)
]

# What the report gains: nothing without benchmark results, so it is then what it has always been.
benchmark_addition := object.union({}, {}) if not benchmark_supplied

benchmark_addition := object.union({}, {
	"control_results": _control_rows,
	"control_result_counts": {s: count([r | some r in _control_rows; r.status == s]) | some s in ["fail", "not_evaluated"]},
	"benchmark_evidence": _bench_block,
}) if benchmark_supplied

compliance_report := object.union(_report, benchmark_addition)

_report := {
	"framework": "IRS Publication 1075 (Rev. 11-2021)",
	"reference": "IRC 6103(p)(4); NIST SP 800-53 Rev 5",
	"areas_evaluated": count(area_reports),
	"total_requirements": total_requirements,
	"total_controls": total_requirements, # same number under the name every consumer reads (#324)
	"failed_controls": failed_controls,
	"passed_controls": passed_controls,
	"requirements_met": requirements_met,
	"safeguard_areas": safeguard_areas,
	"violations": all_violations,
	"violation_count": count(all_violations),
	"compliant": compliant,
}
