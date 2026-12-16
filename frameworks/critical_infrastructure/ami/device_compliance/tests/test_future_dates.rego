package ami.device.future_dates_test

import rego.v1

# Threshold review 2026-12-04, G8: a date later than the evaluation time gave a negative age, and a negative age
# is below every "within N days" limit, so future-dated evidence passed. A future date is not evidence that the
# activity was done. No limit is changed by these tests: each rule passes with a date of yesterday and fails with
# a date of tomorrow.
_at(days_from_now) := time.format([time.now_ns() + (days_from_now * 86400000000000), "UTC", "2006-01-02T15:04:05Z07:00"])

_yesterday := _at(-1)

_tomorrow := _at(1)

# ami_device_compliance.rego: key rotation
test_device_key_rotation_dated_tomorrow_fails if {
	not data.ami.device.compliance.key_rotation_current({"key_management": {"last_rotation_date": _tomorrow}})
	not data.ami.device.compliance.key_rotation_current({"key_management": {"last_rotation_date": "2200-01-01T00:00:00Z"}})
}

test_device_key_rotation_dated_yesterday_passes if {
	data.ami.device.compliance.key_rotation_current({"key_management": {"last_rotation_date": _yesterday}})
}
