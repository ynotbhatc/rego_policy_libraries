package stig.rhel_8.fail_interval_test

import rego.v1

# RHEL-08-020012 / RHEL-08-020013 (threshold review of 2026-12-04): fail_interval, split by minor release as
# the DISA check texts split it. Before the fix RHEL-08-020012 read unlock_time and passed at 900 or more.

s12(i) := s if {
	s := data.stig.rhel_8.account_auth.status_rhel_08_020012 with input as i
}

s13(i) := s if {
	s := data.stig.rhel_8.account_auth.status_rhel_08_020013 with input as i
}

host(version, interval) := {"os_release": {"version_id": version}, "pam_config": {"fail_interval": interval}}

test_8_1_window_of_900_or_less_passes if {
	s12(host("8.1", 900)) == "Not_a_Finding"
	s12(host("8.0", 300)) == "Not_a_Finding"
	s13(host("8.1", 900)) == "Not_Applicable"
}

# the defect: a longer window passed, and the old fact (unlock_time as lockout_time) decided the rule
test_8_1_window_over_900_is_open if {
	s12(host("8.1", 901)) == "Open"
	s12(host("8.1", 86400)) == "Open"
	s12({"os_release": {"version_id": "8.1"}, "pam_config": {"lockout_time": 900}}) == "Open"
}

test_8_1_window_of_zero_is_open if {
	s12(host("8.1", 0)) == "Open"
	s12(host("8.1", -1)) == "Open"
}

test_8_2_and_newer_use_rhel_08_020013 if {
	s12(host("8.2", 300)) == "Not_Applicable"
	s12(host("8.10", 300)) == "Not_Applicable"
	s13(host("8.10", 900)) == "Not_a_Finding"
	s13(host("8.10", 1800)) == "Not_a_Finding"
	s13(host("8.10", 899)) == "Open"
	s13(host("8.10", 0)) == "Open"
}

# release not collected or not readable: neither rule is set aside, and only 900 satisfies both
test_unknown_release_evaluates_both_rules if {
	every v in [null, 8, "9.4", "8", "8.x", ""] {
		s12(host(v, 900)) == "Not_a_Finding"
		s13(host(v, 900)) == "Not_a_Finding"
		s12(host(v, 1800)) == "Open"
		s13(host(v, 300)) == "Open"
	}
	s12({"pam_config": {"fail_interval": 900}}) == "Not_a_Finding"
	s13({"pam_config": {"fail_interval": 300}}) == "Open"
}

test_missing_or_mistyped_interval_is_open if {
	every v in [null, "900", "x", true, [900]] {
		s12(host("8.1", v)) == "Open"
		s13(host("8.10", v)) == "Open"
	}
	s12({"os_release": {"version_id": "8.1"}}) == "Open"
	s13({"os_release": {"version_id": "8.10"}}) == "Open"
	s12({}) == "Open"
	s13({}) == "Open"
}

test_both_rules_are_reported if {
	ids := {f.stig_id | some f in data.stig.rhel_8.account_auth.findings}
	{"RHEL-08-020012", "RHEL-08-020013"} & ids == {"RHEL-08-020012", "RHEL-08-020013"}
}
