# METADATA
# title: "Bridge: expose iec_62443 under the /v1/data/<framework>/main/compliance_report entrypoint"
# custom:
#   class: ot
#   framework: iec_62443
#   source: iec
#   domains: [ot, industrial]
#   coverage:
#     checks: 0
#     cited: 0
#     density: orchestrator
#     basis: role
#     tested: false
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package iec_62443.main

# Framework-key entrypoint bridge. The product addresses every framework by key at
# /v1/data/<key>/main/compliance_report; this package maps the key iec_62443 onto
# iec_62443_main. Fail-closed: with no facts the report is non-compliant with an
# explicit finding, and the report object is always defined (never {}).

import data.iec_62443_main as _t
import rego.v1

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_finding := {
	"control": "FAIL-CLOSED",
	"title": "no facts supplied for iec_62443 — the assessment could not be evaluated; this is not a passing result",
	"severity": "high",
	"status": "open",
}

default _target_compliant := false

_target_compliant if _t.iec_62443_compliant == true

default _target_violations := []

_target_violations := [v | some v in _t.all_violations]

_violations := array.concat(_target_violations, [_no_facts_finding]) if not _facts_supplied

_violations := _target_violations if _facts_supplied

default _compliant := false

_compliant if {
	_facts_supplied
	_target_compliant
	count(_violations) == 0
}

default _upstream := {}

_upstream := _t.iec_62443_compliance_report

# Control universe for the product's passed = total - failed arithmetic (round 3): the 51 system security
# requirements of IEC 62443-3-3 (SR 1.1 to SR 7.8, counted by the orchestrator as total_srs / passing_srs) plus one
# control for each of the four process modules that carry no per-requirement count (Part 2-1, 2-3, 2-4 and 3-2),
# 55 in all. A control fails when it has a finding. violation_count stays the finding count: one requirement can
# carry several findings (per system, per zone, per security level), so findings are not controls and are never
# used as the failed count. The "no facts supplied" finding is not a control; with no facts every control fails
# on its own evidence-missing findings. (Until round 3 the total was 58, a figure from before findings per
# system existed, raised to the finding count, which was 108 on empty input.)
_part_flags := [_t.part2_1_compliant, _t.part2_3_compliant, _t.part2_4_compliant, _t.part3_2_compliant]

total_controls := _t.total_srs + count(_part_flags)

_failed_parts := count([f | some f in _part_flags; f != true])

# with no input document at all the per-FR reports are undefined, so no requirement is counted as passing
default _passing_srs := 0

_passing_srs := _t.passing_srs

_failed_srs := _t.total_srs - _passing_srs

_failed_controls := _failed_srs + _failed_parts

compliance_report := object.union(_upstream, {
	"control_results": control_results,
	"control_result_counts": control_result_counts,
	"framework_key": "iec_62443",
	"compliant": _compliant,
	"violations": _violations,
	"violation_count": count(_violations),
	"failed_controls": _failed_controls,
	"passed_controls": total_controls - _failed_controls,
	"not_applicable_controls": 0,
	"total_controls": total_controls,
	"facts_supplied": _facts_supplied,
})

compliant := _compliant

violations := _violations

# ---------------------------------------------------------------------------
# Per-control results: one row per control, passes included
# ---------------------------------------------------------------------------
#
# The 55 controls of total_controls: the 51 system security requirements of IEC 62443-3-3
# (SR 1.1 to SR 7.8) and one control for each process module (Part 2-1, 2-3, 2-4, 3-2). A row is
# {id, group, status, basis, in_scope, profile, findings}; ids and statuses only, no standard text.
#
# The status is read from the predicates the report already counts:
#   an SR passes when its FR's sr_findings entry is empty (the map passing_srs counts);
#   a process module passes when its partN_compliant flag is true (the flag _failed_parts counts).
# A control that does not pass is evidence_missing when every one of its findings is an evidence gap (evidence
# missing or invalid, a fact not stated, a requirement that cannot be verified, decided, evaluated or
# determined), and fail when at least one finding is a finding about the system itself.
#
# The list lives here, in package iec_62443.main, and not in the orchestrator iec_62443_main: the export inventory
# (scripts/inventory_controls.py) groups a CONTROL_INDEX with the packages that share its first segment, and in
# iec_62443_main the part ids re-registered the Part 2-3 and 3-2 catalog controls under the orchestrator.
#
# Security levels: every row applies at every target SL (profile lists SL 1 to SL 4); the target SL chooses
# which requirement enhancements the SR's checks evaluate, as a baseline chooses controls, and the SL-gated
# enhancements report under their SR. The module counts all 55 at every SL, so nothing is not_applicable, and
# no control rests on an attestation, so nothing is not_attested.

CONTROL_STATUSES := ["pass", "fail", "evidence_missing", "not_attested", "not_applicable"]

_sl_profile := ["SL 1", "SL 2", "SL 3", "SL 4"]

_sr_findings := object.union_n([
	data.iec_62443.fr1.sr_findings,
	data.iec_62443.fr2.sr_findings,
	data.iec_62443.fr3.sr_findings,
	data.iec_62443.fr4.sr_findings,
	data.iec_62443.fr5.sr_findings,
	data.iec_62443.fr6.sr_findings,
	data.iec_62443.fr7.sr_findings,
])

CONTROL_INDEX := [
	{"id": "SR 1.1", "group": "FR 1"}, {"id": "SR 1.2", "group": "FR 1"}, {"id": "SR 1.3", "group": "FR 1"},
	{"id": "SR 1.4", "group": "FR 1"}, {"id": "SR 1.5", "group": "FR 1"}, {"id": "SR 1.6", "group": "FR 1"},
	{"id": "SR 1.7", "group": "FR 1"}, {"id": "SR 1.8", "group": "FR 1"}, {"id": "SR 1.9", "group": "FR 1"},
	{"id": "SR 1.10", "group": "FR 1"}, {"id": "SR 1.11", "group": "FR 1"}, {"id": "SR 1.12", "group": "FR 1"},
	{"id": "SR 1.13", "group": "FR 1"},
	{"id": "SR 2.1", "group": "FR 2"}, {"id": "SR 2.2", "group": "FR 2"}, {"id": "SR 2.3", "group": "FR 2"},
	{"id": "SR 2.4", "group": "FR 2"}, {"id": "SR 2.5", "group": "FR 2"}, {"id": "SR 2.6", "group": "FR 2"},
	{"id": "SR 2.7", "group": "FR 2"}, {"id": "SR 2.8", "group": "FR 2"}, {"id": "SR 2.9", "group": "FR 2"},
	{"id": "SR 2.10", "group": "FR 2"}, {"id": "SR 2.11", "group": "FR 2"}, {"id": "SR 2.12", "group": "FR 2"},
	{"id": "SR 3.1", "group": "FR 3"}, {"id": "SR 3.2", "group": "FR 3"}, {"id": "SR 3.3", "group": "FR 3"},
	{"id": "SR 3.4", "group": "FR 3"}, {"id": "SR 3.5", "group": "FR 3"}, {"id": "SR 3.6", "group": "FR 3"},
	{"id": "SR 3.7", "group": "FR 3"}, {"id": "SR 3.8", "group": "FR 3"}, {"id": "SR 3.9", "group": "FR 3"},
	{"id": "SR 4.1", "group": "FR 4"}, {"id": "SR 4.2", "group": "FR 4"}, {"id": "SR 4.3", "group": "FR 4"},
	{"id": "SR 5.1", "group": "FR 5"}, {"id": "SR 5.2", "group": "FR 5"}, {"id": "SR 5.3", "group": "FR 5"},
	{"id": "SR 5.4", "group": "FR 5"},
	{"id": "SR 6.1", "group": "FR 6"}, {"id": "SR 6.2", "group": "FR 6"},
	{"id": "SR 7.1", "group": "FR 7"}, {"id": "SR 7.2", "group": "FR 7"}, {"id": "SR 7.3", "group": "FR 7"},
	{"id": "SR 7.4", "group": "FR 7"}, {"id": "SR 7.5", "group": "FR 7"}, {"id": "SR 7.6", "group": "FR 7"},
	{"id": "SR 7.7", "group": "FR 7"}, {"id": "SR 7.8", "group": "FR 7"},
	{"id": "IEC 62443-2-1", "group": "Part 2-1"},
	{"id": "IEC 62443-2-3", "group": "Part 2-3"},
	{"id": "IEC 62443-2-4", "group": "Part 2-4"},
	{"id": "IEC 62443-3-2", "group": "Part 3-2"},
]

# A finding that says the evidence was missing or unreadable, not that the system falls short: the evidence notes
# the modules append ("evidence missing", "evidence invalid"), a fact not stated as true or false, a requirement
# that "cannot be verified / decided / evaluated / determined", a number printed as "not set" (object.get's
# fallback when the fact is absent), and the two zone messages, which fire exactly when input.zones is not a
# non-empty list, the modules' own definition of "not collected" (fr5 and part3 _zones_collected).
_evidence_gap(v) if regex.match(`(?i)evidence (missing|invalid)|cannot be (verified|decided|evaluated|determined)|does not state .+ as true or false|is not stated as true or false|\bnot set\b|No (network|security) zones defined\.`, v)

_status_of(ok, findings) := "pass" if {
	ok == true
} else := "fail" if {
	some v in findings
	not _evidence_gap(v)
} else := "evidence_missing"

# SR rows read the FR's sr_findings entry (empty = pass); process-module rows read the module's compliant flag
# and its findings.
_row(e) := {"ok": count(f) == 0, "findings": sort(f)} if {
	startswith(e.id, "SR ")
	f := _sr_findings[e.id]
}

_row(e) := {"ok": _t.part2_1_compliant, "findings": sort(data.iec_62443.part2_1.violations)} if e.id == "IEC 62443-2-1"

_row(e) := {"ok": _t.part2_3_compliant, "findings": sort(data.iec_62443.part2_3.violations)} if e.id == "IEC 62443-2-3"

_row(e) := {"ok": _t.part2_4_compliant, "findings": sort(data.iec_62443.part2_4.violations)} if e.id == "IEC 62443-2-4"

_row(e) := {"ok": _t.part3_2_compliant, "findings": sort(data.iec_62443.part3_2.violations)} if e.id == "IEC 62443-3-2"

control_results := [r |
	some e in CONTROL_INDEX
	row := _row(e)
	s := _status_of(row.ok, row.findings)
	r := {
		"id": e.id,
		"group": e.group,
		"status": s,
		"basis": "evidence",
		"in_scope": true,
		"profile": _sl_profile,
		"findings": row.findings,
	}
]

_control_result_statuses := [r.status | some r in control_results]

control_result_counts := {s: n |
	some s in CONTROL_STATUSES
	n := count([x | some x in _control_result_statuses; x == s])
}
