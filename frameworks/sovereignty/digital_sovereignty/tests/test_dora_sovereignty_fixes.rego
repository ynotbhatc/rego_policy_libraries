package digital_sovereignty.dora_sovereignty_fixes_test

import rego.v1

d := data.digital_sovereignty.dora_sovereignty

has_control(vs, c) if {
	some v in vs
	v.control == c
}

dora(x) := {"dora": x}

provs(list) := dora({"critical_ict_providers": list, "concentration_risk_threshold_pct": 60})

ok_provider := {"provider_name": "P", "exit_strategy_documented": true, "contractual_requirements_met": true, "pct_critical_functions": 30}

test_null_initial_notification_fails if not d.initial_notification_compliant with input as dora({"initial_notification_timeline_hours": null})

test_null_intermediate_fails if not d.intermediate_report_compliant with input as dora({"intermediate_report_timeline_hours": null})

test_initial_4h_ok if d.initial_notification_compliant with input as dora({"initial_notification_timeline_hours": 4, "initial_notification_hours_from_awareness": 24})

test_intermediate_72h_ok if d.intermediate_report_compliant with input as dora({"intermediate_report_timeline_hours": 72})

test_null_initial_reports_dora006 if has_control(d.violations, "DORA-006") with input as dora({"initial_notification_timeline_hours": null})

test_missing_initial_reports_dora006 if has_control(d.violations, "DORA-006") with input as dora({})

test_missing_intermediate_reports_dora007 if has_control(d.violations, "DORA-007") with input as dora({})

test_fractional_hours_not_truncated_in_description if {
	some v in d.violations with input as dora({"initial_notification_timeline_hours": 4.5})
	v.control == "DORA-006"
	contains(v.description, "4.5")
}

test_null_pct_fails_concentration_and_reports if {
	inp := provs([object.union(ok_provider, {"pct_critical_functions": null})])
	not d.concentration_risk_acceptable with input as inp
	has_control(d.violations, "DORA-013") with input as inp
}

test_pct_over_threshold_reports if {
	inp := provs([object.union(ok_provider, {"pct_critical_functions": 75.5})])
	not d.concentration_risk_acceptable with input as inp
	some v in d.violations with input as inp
	v.control == "DORA-013"
	contains(v.description, "75.5")
}

test_pct_within_threshold_ok if d.concentration_risk_acceptable with input as provs([ok_provider])

test_absent_provider_list_fails_all_three if {
	not d.all_providers_have_exit_strategy with input as dora({})
	not d.all_providers_meet_contractual_requirements with input as dora({})
	not d.concentration_risk_acceptable with input as dora({})
	has_control(d.violations, "DORA-011") with input as dora({})
	has_control(d.violations, "DORA-012") with input as dora({})
	has_control(d.violations, "DORA-013") with input as dora({})
}

test_empty_provider_list_ok if {
	inp := provs([])
	d.all_providers_have_exit_strategy with input as inp
	d.all_providers_meet_contractual_requirements with input as inp
	d.concentration_risk_acceptable with input as inp
}

test_provider_missing_exit_field_fails if {
	inp := provs([json.remove(ok_provider, ["/exit_strategy_documented"])])
	not d.all_providers_have_exit_strategy with input as inp
	has_control(d.violations, "DORA-011") with input as inp
}

test_provider_missing_contract_field_fails if {
	inp := provs([json.remove(ok_provider, ["/contractual_requirements_met"])])
	not d.all_providers_meet_contractual_requirements with input as inp
	has_control(d.violations, "DORA-012") with input as inp
}

test_provider_without_name_still_reported if {
	inp := provs([{"exit_strategy_documented": false, "contractual_requirements_met": true, "pct_critical_functions": 10}])
	has_control(d.violations, "DORA-011") with input as inp
}

# Undefined-in-literal trap: the report must exist while provider controls fail.
test_report_defined_when_provider_controls_fail if {
	r := d.report with input as provs([json.remove(ok_provider, ["/exit_strategy_documented"])])
	r.compliant == false
	r.controls["DORA-011_exit_strategies"] == false
	r.violation_count > 0
}

# ── Threshold review 2026-12-04, G6 and G8 ───────────────────────────────────────────────────────────────
# G6: the review and test frequencies come from the entity's own input and had no ceiling: a declared 3650 days
# passed with a review several years old. DORA Art. 6(5), 8(1), 11(6)(a) and 24(6) say at least yearly.
_days_ago(n) := time.format([time.now_ns() - (n * 86400000000000), "UTC", "2006-01-02T15:04:05Z07:00"])

_framework(date, freq, extra) := dora(object.union({"ict_risk_management_framework_documented": true, "ict_risk_framework_reviewed_date": date, "ict_risk_framework_review_frequency_days": freq}, extra))

test_g6_declared_ten_year_frequency_does_not_pass_a_two_year_old_review if {
	not d.ict_risk_framework_documented with input as _framework(_days_ago(730), 3650, {})
	not d.ict_asset_register_current with input as dora({"ict_asset_register_maintained": true, "ict_asset_register_reviewed_date": _days_ago(730), "ict_asset_register_review_frequency_days": 3650})
	not d.business_continuity_current with input as dora({"business_continuity_plan_documented": true, "business_continuity_tested_date": _days_ago(730), "business_continuity_test_frequency_days": 3650})
	not d.digital_resilience_testing_current with input as dora({"digital_resilience_testing_conducted": true, "digital_resilience_test_date": _days_ago(730), "digital_resilience_test_frequency_days": 3650})
}

test_g6_review_within_the_year_passes if {
	d.ict_risk_framework_documented with input as _framework(_days_ago(300), 3650, {})
	d.ict_risk_framework_documented with input as _framework(_days_ago(300), 365, {})
	d.ict_asset_register_current with input as dora({"ict_asset_register_maintained": true, "ict_asset_register_reviewed_date": _days_ago(100), "ict_asset_register_review_frequency_days": 180})
}

test_g6_a_stricter_own_frequency_still_applies if {
	not d.ict_risk_framework_documented with input as _framework(_days_ago(120), 90, {})
}

# Art. 6(5): "or periodically in the case of microenterprises"; Art. 24(6): "other than microenterprises".
test_g6_microenterprise_keeps_its_own_frequency_for_art_6_5 if {
	d.ict_risk_framework_documented with input as _framework(_days_ago(500), 730, {"is_microenterprise": true})
	not d.ict_risk_framework_documented with input as _framework(_days_ago(500), 730, {"is_microenterprise": "true"})
}

test_g6_frequency_missing_zero_negative_or_mistyped_fails if {
	every bad in [0, -365, "365", null, true] {
		not d.ict_risk_framework_documented with input as _framework(_days_ago(10), bad, {})
	}
	not d.ict_risk_framework_documented with input as dora({"ict_risk_management_framework_documented": true, "ict_risk_framework_reviewed_date": _days_ago(10)})
}

# G8: a review dated in the future gave a negative age and passed.
test_g8_future_dated_review_fails if {
	not d.ict_risk_framework_documented with input as _framework(_days_ago(-30), 365, {})
	not d.digital_resilience_testing_current with input as dora({"digital_resilience_testing_conducted": true, "digital_resilience_test_date": _days_ago(-30), "digital_resilience_test_frequency_days": 365})
}

# G7: the initial notification is due within 4 hours of classification AND no later than 24 hours from awareness
# (Delegated Regulation (EU) 2025/301 Art. 5(1)(a)). Only the 4 hours were read.
test_g7_four_hours_from_classification_but_three_days_from_awareness_fails if {
	i := dora({"initial_notification_timeline_hours": 4, "initial_notification_hours_from_awareness": 72})
	not d.initial_notification_compliant with input as i
	some v in d.violations with input as i
	contains(v.description, "later than 24 hours from awareness")
}

test_g7_time_from_awareness_missing_or_mistyped_fails if {
	not d.initial_notification_compliant with input as dora({"initial_notification_timeline_hours": 4})
	every bad in [null, "12", -1, true] {
		not d.initial_notification_compliant with input as dora({"initial_notification_timeline_hours": 4, "initial_notification_hours_from_awareness": bad})
	}
}

# Art. 5(2): classified as major more than 24 hours after awareness; the 4 hours from classification apply alone.
test_g7_late_classification_is_stated_not_inferred if {
	d.initial_notification_compliant with input as dora({"initial_notification_timeline_hours": 3, "initial_notification_hours_from_awareness": 60, "major_classification_later_than_24h_after_awareness": true})
	not d.initial_notification_compliant with input as dora({"initial_notification_timeline_hours": 3, "initial_notification_hours_from_awareness": 60, "major_classification_later_than_24h_after_awareness": "true"})
}

test_g7_findings_cite_the_delegated_regulation if {
	vs := d.violations with input as dora({"initial_notification_timeline_hours": 9, "initial_notification_hours_from_awareness": 9, "intermediate_report_timeline_hours": 100})
	every v in vs {
		not contains(v.description, "Art. 19.3")
	}
	some a in vs
	contains(a.description, "Delegated Regulation (EU) 2025/301 Art. 5(1)(a)")
	some b in vs
	contains(b.description, "Delegated Regulation (EU) 2025/301 Art. 5(1)(b)")
}

# Validation 2026-12-25: Art. 26(1) TLPT at least every three years; a longer declared cycle is read as three years.
_tlpt(years, date) := {"dora": {"tlpt_required": true, "tlpt_conducted": true, "tlpt_date": date, "tlpt_frequency_years": years}}

test_tlpt_frequency_is_capped_at_three_years if {
	not d.tlpt_compliant with input as _tlpt(10, "2020-01-01T00:00:00Z")
		with time.now_ns as time.parse_rfc3339_ns("2026-12-25T00:00:00Z")
	d.tlpt_compliant with input as _tlpt(10, "2024-06-01T00:00:00Z")
		with time.now_ns as time.parse_rfc3339_ns("2026-12-25T00:00:00Z")
}

test_tlpt_shorter_declared_cycle_is_honoured_and_bad_values_read_as_three if {
	not d.tlpt_compliant with input as _tlpt(1, "2024-06-01T00:00:00Z")
		with time.now_ns as time.parse_rfc3339_ns("2026-12-25T00:00:00Z")
	every bad in [0, -1, "10", null] {
		not d.tlpt_compliant with input as _tlpt(bad, "2020-01-01T00:00:00Z")
			with time.now_ns as time.parse_rfc3339_ns("2026-12-25T00:00:00Z")
	}
}
