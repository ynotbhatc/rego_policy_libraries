package corporate.backup_test

import rego.v1

import data.corporate.backup as b

# Validation 2026-10-17.

now_rfc := time.format([time.now_ns(), "UTC", "2006-01-02T15:04:05Z07:00"])

sys(extra) := object.union({"id": "s1", "name": "Sys", "criticality_level": "standard", "data_types": ["operational"], "backup_config": {"frequency": "daily", "retention_policy": {"years": 3}, "last_restore_test": now_rfc}, "recovery_config": {"last_dr_test": now_rfc}}, extra)

test_personal_data_with_regulation_has_no_eval_conflict if {
	s := sys({"data_types": ["personal"], "regulatory_requirements": ["GDPR"], "backup_config": {"retention_policy": {"years": 3}}})
	v := b.retention_violations with input as {"systems": [s]}
	count(v) == 0
}

test_strictest_regulation_wins if {
	s := sys({"data_types": ["personal"], "regulatory_requirements": ["GDPR", "SOX"], "backup_config": {"retention_policy": {"years": 3}}})
	v1 := b.retention_violations with input as {"systems": [s]}
	count(v1) == 1
	s7 := sys({"data_types": ["personal"], "regulatory_requirements": ["GDPR", "SOX"], "backup_config": {"retention_policy": {"years": 7}}})
	v2 := b.retention_violations with input as {"systems": [s7]}
	count(v2) == 0
}

test_sox_personal_data_not_adequate_on_operational_minimum if {
	s := sys({"data_types": ["operational", "personal"], "regulatory_requirements": ["SOX"], "backup_config": {"retention_policy": {"years": 3}}})
	v3 := b.retention_violations with input as {"systems": [s]}
	count(v3) == 1
}

test_financial_system_violation_message_builds if {
	s := sys({"data_types": ["financial"], "backup_config": {"retention_policy": {"years": 2}}})
	v := b.retention_violations with input as {"systems": [s]}
	count(v) == 1
	v[0].required_retention == "7 years minimum"
}

test_missing_data_types_not_adequate if {
	s := json.remove(sys({}), ["data_types"])
	not b.retention_periods_meet_requirements with input as {"systems": [s]}
}

test_missing_test_success_rate_fails if {
	s := sys({})
	not b.restore_test_success_rates_adequate with input as {"systems": [s]}
	ok := sys({"backup_config": {"test_success_rate": 99}})
	b.restore_test_success_rates_adequate with input as {"systems": [ok]}
}

test_iso_dr_test_date_current_and_violation_listed_when_old if {
	s := sys({"recovery_config": {"last_dr_test": now_rfc}})
	b.recovery_procedures_tested with input as {"systems": [s]}
	old := sys({"recovery_config": {"last_dr_test": "2019-01-01T00:00:00Z"}})
	not b.recovery_procedures_tested with input as {"systems": [old]}
	v := b.recovery_violations with input as {"systems": [old]}
	count(v) == 1
	v[0].days_overdue > 365
}

test_missing_dr_date_still_listed if {
	s := json.remove(sys({}), ["recovery_config/last_dr_test"])
	v := b.recovery_violations with input as {"systems": [s]}
	count(v) == 1
	v[0].days_overdue == "unknown"
}

test_pci_only_cardholder_systems_in_scope if {
	systems := [
		{"id": "c", "data_types": ["cardholder_data"], "backup_config": {"encryption": {"enabled": true}, "access_controls": {"mfa_required": true}}},
		{"id": "n", "data_types": ["operational"]},
	]
	b.pci_dss_backup_compliant with input as {"systems": systems} with b.backup_compliant as true
}

test_sox_only_financial_systems_in_scope if {
	systems := [
		{"id": "f", "data_types": ["financial"], "backup_config": {"retention_policy": {"years": 7}}, "recovery_config": {"last_dr_test": now_rfc}, "criticality_level": "standard"},
		{"id": "n", "data_types": ["operational"]},
	]
	b.sox_backup_compliant with input as {"systems": systems} with b.backup_compliant as true
}

test_performance_score_defined_for_empty_systems if {
	b.backup_performance_score == 0 with input as {"systems": []}
	b.backup_performance_score == 0 with input as {}
}

# Decisions 2026-10-19: policy rules must not be named test_* (opa test would run them as tests).
test_policy_rules_not_discovered_as_tests if {
	rules := {r | some r, _ in data.corporate.backup; startswith(r, "test_")}
	count(rules) == 0
}

test_renamed_restore_test_rules_gate_backup_testing if {
	s := sys({})
	not b.restore_test_documentation_complete with input as {"systems": [s]}
	b.restore_test_documentation_complete with input as {"systems": [object.union(s, {"backup_config": {"test_documentation": {"complete": true}}})]}
}

# Threshold review 2026-12-04, G11: retention years as a string ("1", "n/a") sorts above every number in OPA and
# passed the 7-year and 3-year minimums. Only a number is compared.
test_g11_retention_years_as_text_fails if {
	every bad in ["1", "7", "n/a", null, true, [7]] {
		s := sys({"data_types": ["financial"], "backup_config": {"retention_policy": {"years": bad}}})
		not b.retention_period_adequate(s)
	}
}

test_g11_retention_years_as_number_at_the_minimum_passes if {
	b.retention_period_adequate(sys({"data_types": ["financial"], "backup_config": {"retention_policy": {"years": 7}}}))
	not b.retention_period_adequate(sys({"data_types": ["financial"], "backup_config": {"retention_policy": {"years": 6}}}))
}

# Validation 2026-12-25: GDPR sets no minimum retention, so personal data under GDPR alone needs only the 2-year
# corporate default; before, a 2-year backup of GDPR personal data was failed for want of 3 years.
test_gdpr_alone_sets_no_minimum if {
	s := sys({"data_types": ["personal"], "regulatory_requirements": ["GDPR"], "backup_config": {"retention_policy": {"years": 2}}})
	count(b.retention_violations) == 0 with input as {"systems": [s]}
	s1 := sys({"data_types": ["personal"], "regulatory_requirements": ["GDPR"], "backup_config": {"retention_policy": {"years": 1}}})
	count(b.retention_violations) == 1 with input as {"systems": [s1]}
}
