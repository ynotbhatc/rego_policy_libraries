# METADATA
# title: "NCSC Cyber Assessment Framework 4.0"
# custom:
#   class: compliance
#   framework: ncsc_caf
#   source: uk-ncsc
#   domains: [uk, critical-infrastructure]
#   coverage:
#     checks: 0
#     cited: 0
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package ncsc_caf.main

import rego.v1

import data.ncsc_caf.a3_asset_management
import data.ncsc_caf.b2_identity_access
import data.ncsc_caf.b3_data_security
import data.ncsc_caf.b4_system_security
import data.ncsc_caf.b5_resilience
import data.ncsc_caf.c1_security_monitoring
import data.ncsc_caf.d1_response_recovery

# NCSC Cyber Assessment Framework 4.0
# Master Orchestrator — Phase 1 + Phase 2
#
# Phase 1 (Technical Controls — 16 COs):
#   B2 (Identity & Access): B2.a, B2.b, B2.c, B2.d
#   B3 (Data Security):     B3.b, B3.c, B3.d
#   B4 (System Security):   B4.a, B4.b, B4.c, B4.d
#   B5 (Resilience):        B5.b, B5.c
#   C1 (Monitoring):        C1.a, C1.b, C1.c
#
# Phase 2 (Partially Automatable — 7 COs):
#   A3 (Asset Mgmt):        A3.a
#   B5 (Resilience):        B5.a
#   C1 (Monitoring):        C1.d, C1.f
#   D1 (Response):          D1.a, D1.b, D1.c
#
# OPA endpoint: POST http://localhost:8181/v1/data/ncsc_caf/main/compliance_report
#
# Three-tier scoring per CO: "achieved" | "partially_achieved" | "not_achieved"
# Assessed result: all assessed COs must be "achieved" (assessed_outcomes_compliant); compliant needs the whole CAF

# ---------------------------------------------------------------------------
# Overall compliance — all assessed principles must be achieved
# ---------------------------------------------------------------------------

# Partial coverage (decision 1, validation 2026-12-25): the 23 contributing outcomes below are a part of CAF 4.0.
# Not assessed by any module: principles A1, A2, A4, B1, B6, C2 and D2 in full, and the outcomes B3.a, B3.e and
# C1.e. `compliant` is therefore false; `assessed_outcomes_compliant` is the result for the 23 outcomes assessed.
# "Achieved" is judged against this library's criteria (several of them numeric, see each module), not against a
# CAF profile such as the NCSC baseline or enhanced profile. The number of contributing outcomes in CAF 4.0 was not
# counted from the NCSC text, so standard_total is null.
contributing_outcomes_not_assessed := ["A1", "A2", "A4", "B1", "B3.a", "B3.e", "B6", "C1.e", "C2", "D2"]

default compliant := false

default assessed_outcomes_compliant := false

assessed_outcomes_compliant if {
	a3_asset_management.a3_compliant
	b2_identity_access.b2_compliant
	b3_data_security.b3_compliant
	b4_system_security.b4_compliant
	b5_resilience.b5_compliant
	c1_security_monitoring.c1_compliant
	d1_response_recovery.d1_compliant
}

# ---------------------------------------------------------------------------
# Never true while contributing_outcomes_not_assessed is not empty (see above).
compliant if {
	assessed_outcomes_compliant
	count(contributing_outcomes_not_assessed) == 0
}

# ---------------------------------------------------------------------------
# CO inventory — all 23 COs with their achievement levels
# ---------------------------------------------------------------------------

all_co_achievements := {
	"A3.a": a3_asset_management.co_a3a_achievement,
	"B2.a": b2_identity_access.co_b2a_achievement,
	"B2.b": b2_identity_access.co_b2b_achievement,
	"B2.c": b2_identity_access.co_b2c_achievement,
	"B2.d": b2_identity_access.co_b2d_achievement,
	"B3.b": b3_data_security.co_b3b_achievement,
	"B3.c": b3_data_security.co_b3c_achievement,
	"B3.d": b3_data_security.co_b3d_achievement,
	"B4.a": b4_system_security.co_b4a_achievement,
	"B4.b": b4_system_security.co_b4b_achievement,
	"B4.c": b4_system_security.co_b4c_achievement,
	"B4.d": b4_system_security.co_b4d_achievement,
	"B5.a": b5_resilience.co_b5a_achievement,
	"B5.b": b5_resilience.co_b5b_achievement,
	"B5.c": b5_resilience.co_b5c_achievement,
	"C1.a": c1_security_monitoring.co_c1a_achievement,
	"C1.b": c1_security_monitoring.co_c1b_achievement,
	"C1.c": c1_security_monitoring.co_c1c_achievement,
	"C1.d": c1_security_monitoring.co_c1d_achievement,
	"C1.f": c1_security_monitoring.co_c1f_achievement,
	"D1.a": d1_response_recovery.co_d1a_achievement,
	"D1.b": d1_response_recovery.co_d1b_achievement,
	"D1.c": d1_response_recovery.co_d1c_achievement,
}

# The control universe is the contributing-outcome table above (23). _violations has one finding per CO that is
# not achieved, so failed_controls is counted and cannot exceed it; no CO is ever out of scope.
total_controls := count(all_co_achievements)

# ---------------------------------------------------------------------------
# Aggregate counts across all 23 COs
# ---------------------------------------------------------------------------

achieved_cos := [co | some co; status := all_co_achievements[co]; status == "achieved"]
partially_achieved_cos := [co | some co; status := all_co_achievements[co]; status == "partially_achieved"]
not_achieved_cos := [co | some co; status := all_co_achievements[co]; status == "not_achieved"]

achievement_summary := {
	"total_cos_assessed": count(all_co_achievements),
	"achieved": count(achieved_cos),
	"partially_achieved": count(partially_achieved_cos),
	"not_achieved": count(not_achieved_cos),
	"achieved_list": achieved_cos,
	"partially_achieved_list": partially_achieved_cos,
	"not_achieved_list": not_achieved_cos,
}

# Percentage of COs at "achieved" level — guarded so empty / partial input
# doesn't collapse the whole compliance_report to undefined.
default achievement_pct := 0

achievement_pct := round((count(achieved_cos) / count(all_co_achievements)) * 100) if {
	count(all_co_achievements) > 0
}

# ---------------------------------------------------------------------------
# Full compliance report
# ---------------------------------------------------------------------------
#
# Defaults so this rule always produces SOMETHING — the Generic Framework
# Assessment playbook (and Daily CAF Demo Assessment) blow up if the
# endpoint returns `{}`. Each sub-rule that could be undefined gets a
# safe fallback below.

# Field names match what the caf_demo_assessment playbook reads:
# - total_cos_assessed (NOT total_cos)
# - each principle dict has a `compliant` key
default _achievement_summary := {
	"total_cos_assessed": 0,
	"achieved": 0,
	"partially_achieved": 0,
	"not_achieved": 0,
	"achievement_pct": 0,
	"partially_achieved_list": [],
	"not_achieved_list": [],
}

_achievement_summary := achievement_summary

default _not_achieved := []

_not_achieved := not_achieved_cos

default _partially_achieved := []

_partially_achieved := partially_achieved_cos

# Principle defaults include `compliant: false` so the display task
# doesn't blow up on undefined access.
default _principle_a3 := {"compliant": false}

_principle_a3 := a3_asset_management.compliance_report

default _principle_b2 := {"compliant": false}

_principle_b2 := b2_identity_access.compliance_report

default _principle_b3 := {"compliant": false}

_principle_b3 := b3_data_security.compliance_report

default _principle_b4 := {"compliant": false}

_principle_b4 := b4_system_security.compliance_report

default _principle_b5 := {"compliant": false}

_principle_b5 := b5_resilience.compliance_report

default _principle_c1 := {"compliant": false}

_principle_c1 := c1_security_monitoring.compliance_report

default _principle_d1 := {"compliant": false}

_principle_d1 := d1_response_recovery.compliance_report

# One finding per contributing outcome that is not fully achieved. The report used to carry a hardcoded
# empty list, so a failing run stored no findings.
_violations := sort([msg |
	some co, status in all_co_achievements
	status != "achieved"
	msg := sprintf("NCSC CAF %s: contributing outcome is %s", [co, replace(status, "_", " ")])
])

compliance_report := {
	"total_controls": total_controls,
	"violations": _violations,
	"violation_count": count(_violations),
	"failed_controls": count(_violations),
	"passed_controls": total_controls - count(_violations),
	"not_applicable_controls": 0,
	"framework": "NCSC Cyber Assessment Framework 4.0",
	"version": "4.0",
	"phase": "Phase 1 + Phase 2",
	"scope": "23 Contributing Outcomes (16 technical + 7 organisational)",
	"compliant": compliant,
	"assessed_outcomes_compliant": assessed_outcomes_compliant,
	"assessed_controls": total_controls,
	"standard_total": null,
	"standard_total_source": "not known: the number of CAF 4.0 contributing outcomes was not counted from the NCSC text",
	"contributing_outcomes_not_assessed": contributing_outcomes_not_assessed,
	"profile": "none: achievement is judged against this library's criteria, not against an NCSC CAF profile",
	"achievement_pct": achievement_pct,
	"achievement_summary": _achievement_summary,
	"principles": {
		"A3_asset_management": _principle_a3,
		"B2_identity_access": _principle_b2,
		"B3_data_security": _principle_b3,
		"B4_system_security": _principle_b4,
		"B5_resilience": _principle_b5,
		"C1_security_monitoring": _principle_c1,
		"D1_response_recovery": _principle_d1,
	},
	"not_achieved_cos": _not_achieved,
	"partially_achieved_cos": _partially_achieved,
}
