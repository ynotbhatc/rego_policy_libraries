package cis_windows_11.zero_bounds_test

import rego.v1

# Hand-written (not generated): threshold review of 2026-12-04. "90% or less" and "30 or fewer" are not met
# by 0: a WarningLevel of 0 is the default and generates no warning event, and 0 is not a LAPS password age.
# Both rows were plain "le" here while the Server benchmarks held them as "le_not0".

warning_level(v) := object.union(data.cis_windows_11.fixtures_test.fixture_all, {"registry": {"HKLM\\SYSTEM\\CurrentControlSet\\Services\\Eventlog\\Security": {"WarningLevel": v}}})

laps_age(v) := object.union(data.cis_windows_11.fixtures_test.fixture_all, {"registry": {"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS": {"PasswordAgeDays": v}}})

test_18_5_12_zero_is_no_warning_and_fails if {
	data.cis_windows_11.lib.results["18.5.12"] == "fail" with input as warning_level(0)
	data.cis_windows_11.lib.results["18.5.12"] == "fail" with input as warning_level(-1)
}

test_18_5_12_one_to_ninety_passes if {
	data.cis_windows_11.lib.results["18.5.12"] == "pass" with input as warning_level(1)
	data.cis_windows_11.lib.results["18.5.12"] == "pass" with input as warning_level(90)
	data.cis_windows_11.lib.results["18.5.12"] == "fail" with input as warning_level(91)
}

test_18_5_12_mistyped_value_does_not_pass if {
	every v in ["90", null, true, "0"] {
		data.cis_windows_11.lib.results["18.5.12"] != "pass" with input as warning_level(v)
	}
}

test_18_9_26_6_zero_fails if {
	data.cis_windows_11.lib.results["18.9.26.6"] == "fail" with input as laps_age(0)
	data.cis_windows_11.lib.results["18.9.26.6"] == "fail" with input as laps_age(-1)
}

test_18_9_26_6_one_to_thirty_passes if {
	data.cis_windows_11.lib.results["18.9.26.6"] == "pass" with input as laps_age(1)
	data.cis_windows_11.lib.results["18.9.26.6"] == "pass" with input as laps_age(30)
	data.cis_windows_11.lib.results["18.9.26.6"] == "fail" with input as laps_age(31)
}

test_18_9_26_6_mistyped_value_does_not_pass if {
	every v in ["30", null, true, "0"] {
		data.cis_windows_11.lib.results["18.9.26.6"] != "pass" with input as laps_age(v)
	}
}
