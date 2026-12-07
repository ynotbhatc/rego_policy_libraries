# METADATA
# title: "Control-correlation engine — \"assess once, report against many.\""
# custom:
#   class: compliance
#   framework: crosswalk
#   source: nist
#   domains: [crosswalk, security-controls]
#   coverage:
#     checks: 0
#     cited: 0
#     density: overlay
#     basis: role
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.4.2
package crosswalk.correlation

import rego.v1

# Control-correlation engine — "assess once, report against many."
#
# THE PATTERN (measured, documented in docs/CONTROL_CORRELATION_PATTERN.md):
# the same underlying control is written many times across standards under
# incompatible IDs (STIG AZLX-23-000050, CIS 4.1.1.1, NIST AC-17). DISA
# already carries the join key — every STIG rule maps to one or more CCIs,
# and each CCI maps to a NIST SP 800-53 control. This module uses the
# shipped stig_id → 800-53 crosswalk (data.crosswalk.stig_800_53.map) to
# roll a platform's findings up onto the 800-53 spine, so one assessment
# discharges every framework that inherits from those controls.
#
# Input contract (either or both):
#   input.reports  : [ <STIG compliance_report>, ... ]   every stig/<platform> report carries
#                    rule_results: [ {"rule": "RHEL-09-255010", "status": "Not_a_Finding" | "Open" |
#                    "Not_Applicable" | "Not_Reviewed"}, ... ] — one row per rule, passes included
#   input.findings : [ { "stig_id": "RHEL-09-255010", "status": ... }, ... ]   (the older shape)
#
# Rule ids are not unique across STIGs: DISA reuses them within a product family (CISC-ND-000210 is a rule of
# both the IOS XE Router NDM and the NX-OS Switch NDM STIG, with different CCIs). The map is keyed by rule id, so
# where two STIGs give one id different controls, the second STIG's controls are held in
# data.crosswalk.stig_800_53.overrides[<benchmark>][<rule id>]. A report (or a finding) that names its benchmark
# in a string field `benchmark` (the STIG's framework key, e.g. "stig_cisco_nx_os_switch_ndm") is read through
# that table first. Without the field the map's entry is used, as before.
#
# Output:
#   control_status[<800-53 control>] =
#     gap            — at least one mapped rule is Open
#     not_reviewed   — no mapped rule is Open, at least one is Not_Reviewed (an unresolved manual review)
#     satisfied      — every mapped rule is Not_a_Finding or Not_Applicable, and at least one is Not_a_Finding
#     not_applicable — every mapped rule is Not_Applicable
#   A rule with any other status, or with no status at all, counts as Open. A control no supplied rule maps to
#   is absent: not assessed, never a pass. A report whose facts_supplied is false contributes its rules as Open (the STIG mains already
#   report every rule Open then).
#   summary        — counts + the satisfied / gap control lists for downstream framework rollups
#   control_evidence[<800-53 control>] = {status, rules, open_rules, not_reviewed_rules}: the same verdict as
#     control_status with the contributing rule ids, so a framework module that takes its technical verdict
#     from the spine can show which rules decided it. rules lists every supplied rule the crosswalk maps to
#     the control; open_rules are the ones that make it a gap; not_reviewed_rules the unresolved manual reviews.
#   evidence_supplied     — true when the input carries input.reports or input.findings at all
#   spine_loaded          — true when the stig_id -> 800-53 map is present in data (a consumer that cannot see
#                           the map must not read "no verdict" as "no gap")
#   reports_without_facts — how many supplied reports had facts_supplied == false
#   unreadable_reports    — how many entries of input.reports gave no readable rule row (no rule_results array,
#                           or no row in it with a string `rule`): a wrapped report, an empty one, another shape.
#                           A report whose `benchmark` an editorial map names is read by crosswalk/editorial.rego
#                           and is not counted here.
#   unreadable_rows       — how many rule_results rows / findings carried no string rule id
#   fail_closed           — the reasons, as text, why the supplied results cannot be read as a clean result:
#                           no readable row, no mapped rule, reports without facts, unreadable reports or rows.
#                           Every framework module that reads the spine reports each of them as a FAIL-CLOSED
#                           finding, so the condition is written once, here.
#
# This package only carries verdicts through the DISA map. It does not score, weight or rank anything.

crosswalk := data.crosswalk.stig_800_53.map

_overrides := object.get(data.crosswalk.stig_800_53, "overrides", {})

# The controls of one supplied rule: the benchmark's own entry where the benchmark is named and has one,
# otherwise the map's.
_controls(rule, bench) := ctls if {
	ctls := _overrides[bench][rule]
} else := ctls if {
	ctls := crosswalk[rule]
}

_bench(x) := x.benchmark if {
	is_string(x.benchmark)
} else := ""

_known := {"Not_a_Finding", "Open", "Not_Applicable", "Not_Reviewed"}

_norm(s) := s if s in _known

else := "Open"

# [rule, status, benchmark] rows from both input shapes; benchmark is "" when the report does not name one.
# A row with no `status` key is read as null and so counts as Open: _norm(f.status) on a missing key would be
# undefined and the row, with its rule, would vanish.
_rows contains [f.stig_id, _norm(object.get(f, "status", null)), _bench(f)] if {
	some f in input.findings
	is_string(f.stig_id)
}

_rows contains [r.rule, _status_in(rep, r), _bench(rep)] if {
	some rep in input.reports
	some r in rep.rule_results
	is_string(r.rule)
}

_status_in(rep, r) := "Open" if {
	rep.facts_supplied == false
} else := _norm(object.get(r, "status", null))

_statuses[ctrl] contains st if {
	some row in _rows
	some ctrl in _controls(row[0], row[2])
	st := row[1]
}

# Controls referenced by the rules actually supplied.
evaluated_controls := {ctrl | some ctrl, _ in _statuses}

control_status[ctrl] := st if {
	some ctrl, sts in _statuses
	st := _rollup(sts)
}

_rollup(sts) := "gap" if {
	"Open" in sts
} else := "not_reviewed" if {
	"Not_Reviewed" in sts
} else := "satisfied" if {
	"Not_a_Finding" in sts
} else := "not_applicable"

satisfied_controls := {c | some c, s in control_status; s == "satisfied"}

gap_controls := {c | some c, s in control_status; s == "gap"}

not_reviewed_controls := {c | some c, s in control_status; s == "not_reviewed"}

not_applicable_controls := {c | some c, s in control_status; s == "not_applicable"}

# Rule ids behind each control's verdict, grouped by the status they were supplied with.
_rules_by[ctrl][st] contains rule if {
	some row in _rows
	some ctrl in _controls(row[0], row[2])
	rule := row[0]
	st := row[1]
}

_rules_with(ctrl, st) := sort(object.get(object.get(_rules_by, ctrl, {}), st, set()))

control_evidence[ctrl] := {
	"status": st,
	"rules": sort({rule | some rules in _rules_by[ctrl]; some rule in rules}),
	"open_rules": _rules_with(ctrl, "Open"),
	"not_reviewed_rules": _rules_with(ctrl, "Not_Reviewed"),
} if {
	some ctrl, st in control_status
}

default evidence_supplied := false

evidence_supplied if _ = input.reports

evidence_supplied if _ = input.findings

default spine_loaded := false

spine_loaded if count(crosswalk) > 0

reports_without_facts := count([rep | some rep in input.reports; rep.facts_supplied == false])

# Reports and rows that gave nothing to read. A report that is another lane's (its `benchmark` is one an editorial
# map names) is read by crosswalk/editorial.rego and is not this reader's to judge.
_editorial_benchmarks := {b | some m in data.crosswalk.editorial_800_53.maps; b := m.benchmark}

_other_lane(rep) if {
	rep.benchmark in _editorial_benchmarks
} else := false

_readable_rows(rep) := [r | some r in rep.rule_results; is_string(r.rule)]

unreadable_reports := count([1 |
	some rep in input.reports
	count(_readable_rows(rep)) == 0
	_other_lane(rep) == false
])

_has_string(x, key) if {
	is_string(x[key])
} else := false

_rows_without_id := [1 | some rep in input.reports; some r in rep.rule_results; _has_string(r, "rule") == false]

_findings_without_id := [1 | some f in input.findings; _has_string(f, "stig_id") == false]

unreadable_rows := count(_rows_without_id) + count(_findings_without_id)

# Family rollup — 800-53 controls grouped by their two-letter family.
_family(ctrl) := split(ctrl, "-")[0]

families_touched := {_family(c) | some c in evaluated_controls}

# Supplied rules the crosswalk has no entry for: they cannot speak to any 800-53 control.
# _controls is undefined for a rule in neither table; this total form gives the empty list instead, so the test below
# is a comparison of a defined value and not a negated call.
_controls_or_none(rule, bench) := ctls if {
	ctls := _controls(rule, bench)
} else := []

unmapped_rules := {row[0] | some row in _rows; count(_controls_or_none(row[0], row[2])) == 0}

summary := {
	"controls_evaluated": count(evaluated_controls),
	"controls_satisfied": count(satisfied_controls),
	"controls_with_gaps": count(gap_controls),
	"controls_not_reviewed": count(not_reviewed_controls),
	"controls_not_applicable": count(not_applicable_controls),
	"families_touched": count(families_touched),
	"rules_supplied": count({row[0] | some row in _rows}),
	"rules_unmapped": count(unmapped_rules),
	"satisfied": sort([c | some c in satisfied_controls]),
	"gaps": sort([c | some c in gap_controls]),
}

# Why supplied results cannot be taken as a clean result. Text without a framework prefix: each framework module
# adds its own and reports every entry as a FAIL-CLOSED finding. (A module still has to say for itself that this
# package or its data is not loaded: nothing here can be evaluated then.)
fail_closed contains "benchmark results were supplied (input.reports / input.findings) but no rule row could be read from them; this is not a passing result" if {
	evidence_supplied
	spine_loaded
	summary.rules_supplied == 0
}

fail_closed contains msg if {
	evidence_supplied
	spine_loaded
	n := summary.rules_supplied
	is_number(n)
	n > 0
	count(control_evidence) == 0
	msg := sprintf("none of the %d benchmark rule id(s) supplied is in the crosswalk, so no technical verdict could be taken; this is not a passing result", [n])
}

fail_closed contains msg if {
	evidence_supplied
	spine_loaded
	n := reports_without_facts
	is_number(n)
	n > 0
	msg := sprintf("%d benchmark report(s) had no facts supplied (facts_supplied is false); every rule in them counts as Open", [n])
}

fail_closed contains msg if {
	evidence_supplied
	spine_loaded
	supplied := summary.rules_supplied
	is_number(supplied)
	supplied > 0
	n := unreadable_reports
	is_number(n)
	n > 0
	msg := sprintf("%d of the %d benchmark report(s) supplied gave no readable rule row (a report needs rule_results: [{\"rule\": <id>, \"status\": <status>}, ...]); whatever they hold was not counted, so this is not a passing result", [n, count(input.reports)])
}

fail_closed contains msg if {
	evidence_supplied
	spine_loaded
	n := unreadable_rows
	is_number(n)
	n > 0
	msg := sprintf("%d benchmark result row(s) carried no rule id and were not counted; this is not a passing result", [n])
}
