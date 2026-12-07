package cis.oracle_26ai_thresholds_test

import rego.v1

import data.cis.oracle_26ai as b
import data.cis.oracle_26ai_test.green

# Threshold review 2026-12-07: two defects shared with the 19c module.

_param(v) := json.patch(green, [{"op": "replace", "path": "/oracle/parameters/sec_max_failed_login_attempts", "value": v}])

_lock(v) := object.union(green, {"oracle": {"profiles": {name: object.union(p, {"PASSWORD_LOCK_TIME": v}) |
	some name, p in green.oracle.profiles
}}})

test_failed_login_parameter_one_to_three_passes if {
	every v in ["1", "2", "3"] {
		b.r_2_3_8 with input as _param(v)
	}
}

# 0 and a negative number do not limit attempts; both passed the "at most 3" comparison before
test_failed_login_parameter_zero_and_negative_fail if {
	every v in ["0", "-1", "4"] {
		not b.r_2_3_8 with input as _param(v)
	}
}

test_lock_time_of_one_day_or_more_passes if {
	every v in ["1", "30"] {
		b.r_3_2 with input as _lock(v)
	}
}

# UNLIMITED failed before, because it is not a number
test_lock_time_unlimited_passes if {
	b.r_3_2 with input as _lock("UNLIMITED")
}

test_lock_time_zero_text_and_missing_fail if {
	every v in ["0", "DEFAULT", ""] {
		not b.r_3_2 with input as _lock(v)
	}
}
