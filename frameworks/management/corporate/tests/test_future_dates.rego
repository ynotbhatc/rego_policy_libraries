package corporate.future_dates_test

import rego.v1

# Threshold review 2026-12-04, G8: a date later than the evaluation time gave a negative age, and a negative age
# is below every "within N days" limit, so future-dated evidence passed. A future date is not evidence that the
# activity was done. No limit is changed by these tests: each rule passes with a date of yesterday and fails with
# a date of tomorrow.
_at(days_from_now) := time.format([time.now_ns() + (days_from_now * 86400000000000), "UTC", "2006-01-02T15:04:05Z07:00"])

_yesterday := _at(-1)

_tomorrow := _at(1)

# backup_policy.rego: restore test (three criticality tiers), disaster recovery test
test_restore_test_dated_tomorrow_fails_at_every_tier if {
	every tier in ["critical", "important", "standard", "low"] {
		not data.corporate.backup.restore_testing_frequent_enough({"criticality_level": tier, "backup_config": {"last_restore_test": _tomorrow}})
		not data.corporate.backup.restore_testing_frequent_enough({"criticality_level": tier, "backup_config": {"last_restore_test": time.now_ns() + 86400000000000}})
	}
}

test_restore_test_dated_yesterday_passes_at_every_tier if {
	every tier in ["critical", "important", "standard", "low"] {
		data.corporate.backup.restore_testing_frequent_enough({"criticality_level": tier, "backup_config": {"last_restore_test": _yesterday}})
	}
}

test_dr_test_dated_tomorrow_fails if {
	not data.corporate.backup.disaster_recovery_testing_current({"criticality_level": "critical", "recovery_config": {"last_dr_test": _tomorrow}})
}

test_dr_test_dated_yesterday_passes if {
	data.corporate.backup.disaster_recovery_testing_current({"criticality_level": "critical", "recovery_config": {"last_dr_test": _yesterday}})
}

# password_policy.rego: temporary password age, last password change
test_temporary_password_created_tomorrow_fails if {
	not data.corporate.password.temporary_password_not_expired with input as {"password": {"created_date": _tomorrow}}
}

test_temporary_password_created_yesterday_passes if {
	data.corporate.password.temporary_password_not_expired with input as {"password": {"created_date": _yesterday}}
}

test_password_change_dated_tomorrow_does_not_meet_the_age_rule if {
	not data.corporate.password.age_requirements_met with input as {"user": {"role": "user", "last_password_change": _tomorrow}}
}

test_password_change_ten_days_ago_meets_the_age_rule if {
	data.corporate.password.age_requirements_met with input as {"user": {"role": "user", "last_password_change": _at(-10)}}
}
