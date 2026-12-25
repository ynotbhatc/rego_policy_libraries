package technical_debt.scoring_fixes_test

import rego.v1

ds := data.technical_debt.scoring

mk(fw, vs) := {"hostname": "h1", "framework": fw, "violations": vs}

test_nerc_versioned_standard_id_matches_catalog if {
	items := ds.debt_items with input as mk("nerc_cip", ["CIP-007-6 R2: patching"])
	some item in items
	item.effort_hours == 16
	item.debt_category == "critical_infrastructure"
}

test_nerc_plain_id_matches_catalog if {
	items := ds.debt_items with input as mk("nerc_cip", ["CIP-003: policy"])
	some item in items
	item.effort_hours == 24
}

test_sec_key_both_markers_no_conflict if {
	items := ds.debt_items with input as mk("sec_cyber", ["SEC Cyber Rule Item 1.05 and §229.106(c)(1): x"])
	count(items) == 1
}

test_object_violation_without_control_is_kept if {
	items := ds.debt_items with input as mk("digital_sovereignty", [{"description": "orphan finding", "severity": "high"}])
	count(items) == 1
	some item in items
	item.violation == "orphan finding"
	item.severity == "HIGH"
}

test_object_violation_without_any_id_or_description_is_kept if {
	items := ds.debt_items with input as mk("digital_sovereignty", [{"severity": "high"}])
	count(items) == 1
}

test_object_violation_dropped_not_counted_in_score if {
	r := ds.debt_report with input as mk("digital_sovereignty", [{"description": "orphan finding"}])
	r.total_violations == 1
	r.debt_score > 0
}

test_string_age_uses_30_89_tier if {
	numeric := ds.debt_score with input as object.union(mk("nerc_cip", ["CIP-007: x"]), {"debt_age_days": 45})
	as_string := ds.debt_score with input as object.union(mk("nerc_cip", ["CIP-007: x"]), {"debt_age_days": "45"})
	numeric == as_string
}

# Functions in other modules cannot be referenced by the standalone pre-commit
# `opa check`, so the age tiers are pinned through the scored output instead.
score_at(age) := s if {
	s := ds.debt_score with input as object.union(mk("nerc_cip", ["CIP-007: x"]), {"debt_age_days": age})
}

test_age_tiers if {
	base := score_at(10)
	score_at(45) == base * 1.25
	score_at(120) == base * 1.5
}

test_age_junk_string_counts_as_zero if score_at("soon") == score_at(0)

test_debt_report_empty_when_no_violations if ds.debt_report == {} with input as mk("nerc_cip", [])

# HITRUST findings carry the module's own ids ("HITRUST-HC-<group>.<letter>"); the group keys the effort catalog
# (group 00 is 16 hours, the catalog default is 8).
test_hitrust_hc_id_keys_effort_catalog if {
	items := ds.debt_items with input as mk("hitrust", ["HITRUST-HC-00.a: ISMS not established"])
	some item in items
	item.effort_hours == 16
}

test_hitrust_old_csf_form_falls_to_default if {
	items := ds.debt_items with input as mk("hitrust", ["HITRUST CSF 00.a: old form"])
	some item in items
	item.effort_hours == 8
}

# Validation 2026-12-25: ISO findings as the iso27001 module writes them are keyed to their 2022 theme.
test_val_iso_2022_finding_keyed_to_theme if {
	e := data.technical_debt.scoring.get_estimate("iso27001", "ISO/IEC 27001:2022 A.8.24 Use of cryptography: fact check failed")
	e == data.technical_debt.scoring.effort_catalog.iso27001["A.8"]
	p := data.technical_debt.scoring.get_estimate("iso27001", "ISO/IEC 27001:2022 A.7.4 Physical security monitoring (physical): not attested")
	p.hours == 12.0
}

test_val_iso_unparsed_finding_falls_to_default if {
	e := data.technical_debt.scoring.get_estimate("iso27001", "ISO 27001: FAIL-CLOSED - facts not supplied")
	e == data.technical_debt.scoring.effort_catalog.iso27001._default
}

test_val_iso_2013_groups_are_not_keys if {
	keys := object.keys(data.technical_debt.scoring.effort_catalog.iso27001)
	keys == {"A.5", "A.6", "A.7", "A.8", "_default"}
}
