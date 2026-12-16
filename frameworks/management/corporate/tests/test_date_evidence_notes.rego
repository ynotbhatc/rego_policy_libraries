package corporate.date_evidence_notes_test

import rego.v1

# 2026-12-16: the age comparisons of the restore test and of the last password change are guarded with is_number
# (scripts/check_numeric_guards.py), and a date that is missing, not a date or later than the evaluation time is
# named in the finding as missing evidence. Before, the finding read as a plain "overdue" / "must change".
_at(days_from_now) := time.format([time.now_ns() + (days_from_now * 86400000000000), "UTC", "2006-01-02T15:04:05Z07:00"])

_system(cfg) := {"id": "s1", "name": "Sys", "criticality_level": "critical", "backup_config": cfg}

_testing(cfg) := [v | some v in data.corporate.backup.testing_violations with input as {"systems": [_system(cfg)]}]

test_restore_test_bad_date_is_not_a_pass_and_is_named_as_evidence if {
	every cfg in [{}, {"last_restore_test": null}, {"last_restore_test": "last week"}, {"last_restore_test": true}, {"last_restore_test": _at(1)}] {
		not data.corporate.backup.restore_testing_frequent_enough(_system(cfg))
		found := _testing(cfg)
		count(found) == 1
		contains(found[0].description, "evidence missing: backup_config.last_restore_test")
	}
}

test_restore_test_overdue_with_a_real_date_carries_no_evidence_note if {
	found := _testing({"last_restore_test": _at(-45)})
	count(found) == 1
	found[0].description == "Restore testing for Sys is overdue"
}

test_restore_test_in_time_has_no_finding if {
	count(_testing({"last_restore_test": _at(-5)})) == 0
}

_age_findings(user) := [v | some v in data.corporate.password.password_violations with input as {"user": user}; v.type == "age"]

test_password_change_bad_date_is_not_a_pass_and_is_named_as_evidence if {
	every user in [{"role": "user"}, {"role": "user", "last_password_change": null}, {"role": "user", "last_password_change": "recently"}, {"role": "user", "last_password_change": _at(1)}] {
		not data.corporate.password.age_requirements_met with input as {"user": user}
		found := _age_findings(user)
		count(found) == 1
		contains(found[0].requirement, "evidence missing: input.user.last_password_change")
	}
}

test_password_expired_with_a_real_date_carries_no_evidence_note if {
	found := _age_findings({"role": "user", "last_password_change": _at(-400)})
	count(found) == 1
	found[0].requirement == "Must change every 90 days"
}

test_password_age_in_range_has_no_age_finding if {
	data.corporate.password.age_requirements_met with input as {"user": {"role": "user", "last_password_change": _at(-10)}}
	count(_age_findings({"role": "user", "last_password_change": _at(-10)})) == 0
}
