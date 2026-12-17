package cis_rhel9.pam_validation_evidence_test

import rego.v1

# Every control of the legacy PAM module fails closed. Before this change 5.2.1, 5.2.4 to 5.2.8 and 5.2.10 to
# 5.2.13 built the finding text from the raw fact, so a missing fact left the finding undefined and the control
# passed; to_number read null as 0 (root GID null passed) and true as 1 (PASS_MIN_DAYS, PASS_MAX_DAYS and TMOUT
# true passed); count("") is 0, so an empty string passed as an empty list. Each control is tested with the
# fact missing, null, of the wrong type and good.

ids(inp) := {x.control_id |
	some x in data.cis_rhel9.pam_validation.violations with input as inp
	x.control_id
}

findings(inp, id) := {x.finding |
	some x in data.cis_rhel9.pam_validation.violations with input as inp
	x.control_id == id
}

set(path, value) := json.patch(good, [{"op": "add", "path": path, "value": value}])

drop(path) := json.remove(good, [path])

good := {"pam": {
	"pwquality": {"minlen": 14, "minclass": 4, "dcredit": 0, "ucredit": 0, "lcredit": 0, "ocredit": 0},
	"faillock": {"deny": 5, "unlock_time": 900},
	"pwhistory": {"remember": 24},
	"password_hash_algorithm": "yescrypt",
	"users_with_weak_hashes": [],
	"login_defs": {"PASS_MIN_DAYS": 1, "PASS_MAX_DAYS": 365, "PASS_WARN_AGE": 7},
	"useradd_defaults": {"INACTIVE": 45},
	"users_with_future_password_change": [],
	"system_accounts_with_login_shell": [],
	"shell_timeout": {"TMOUT": 900},
	"root_user": {"gid": 0},
	"default_umask": "027",
	"users_without_inactivity_lock": [],
}}

pam := data.cis_rhel9.pam_validation

test_good_facts_have_no_finding if {
	count(pam.violations) == 0 with input as good
	pam.passed_pam_controls == 15 with input as good
	pam.pam_compliance_percentage == 100 with input as good
}

# ── the module as a whole ──

test_empty_input_fails_every_control if {
	ids({}) == pam.pam_control_ids
	pam.failed_pam_controls == pam.pam_control_ids with input as {}
	pam.passed_pam_controls == 0 with input as {}
	pam.pam_compliance_percentage == 0 with input as {}
}

test_empty_input_keeps_the_fail_closed_notice if {
	some x in pam.violations with input as {}
	x.control == "5.2"
	startswith(x.message, "FAIL-CLOSED")
}

test_empty_pam_object_fails_every_control if {
	ids({"pam": {}}) == pam.pam_control_ids
	pam.passed_pam_controls == 0 with input as {"pam": {}}
	pam.pam_compliance_percentage == 0 with input as {"pam": {}}
}

test_pam_of_the_wrong_type_fails_every_control if {
	every bad in [true, false, null, "", "pam", 0, []] {
		ids({"pam": bad}) == pam.pam_control_ids
		pam.passed_pam_controls == 0 with input as {"pam": bad}
	}
}

test_total_is_the_number_of_controls if pam.total_pam_controls == 15

# two findings of one control count as one failed control
test_one_failed_control_is_counted_once if {
	pam.passed_pam_controls == 14 with input as drop("/pam/pwquality")
}

# ── 5.2.1 minlen ──

test_5_2_1_minlen_missing_is_a_finding if "5.2.1" in ids(drop("/pam/pwquality/minlen"))

test_5_2_1_minlen_parent_missing_is_a_finding if "5.2.1" in ids(drop("/pam/pwquality"))

test_5_2_1_minlen_null_is_a_finding if "5.2.1" in ids(set("/pam/pwquality/minlen", null))

test_5_2_1_minlen_wrong_type_is_a_finding if {
	every bad in [true, false, "", "abc", "7x", 14.5, [], {}, [1], {"value": 1}] {
		"5.2.1" in ids(set("/pam/pwquality/minlen", bad))
	}
}

test_5_2_1_minlen_good_value_passes if {
	every ok in [14, 20, "14", " 14 "] {
		not "5.2.1" in ids(set("/pam/pwquality/minlen", ok))
	}
}

test_5_2_1_minlen_13_is_a_finding if "5.2.1" in ids(set("/pam/pwquality/minlen", 13))

test_5_2_1_minlen_missing_finding_names_the_gap if {
	findings(drop("/pam/pwquality/minlen"), "5.2.1") == {"pwquality settings: minlen=<not supplied> minclass=4 dcredit=0 ucredit=0 lcredit=0 ocredit=0 (minlen should be a whole number >= 14)"}
}

# ── 5.2.1 minclass ──

test_5_2_1_minclass_missing_is_a_finding if "5.2.1" in ids(drop("/pam/pwquality/minclass"))

test_5_2_1_minclass_null_is_a_finding if "5.2.1" in ids(set("/pam/pwquality/minclass", null))

test_5_2_1_minclass_wrong_type_is_a_finding if {
	every bad in [true, false, "", "abc", "7x", 4.5, [], {}, [1], {"value": 1}] {
		"5.2.1" in ids(set("/pam/pwquality/minclass", bad))
	}
}

test_5_2_1_minclass_good_value_passes if {
	every ok in [4, "4"] {
		not "5.2.1" in ids(set("/pam/pwquality/minclass", ok))
	}
}

# a credit that was not collected does not drop the finding of a module whose minclass is too low
test_5_2_1_complexity_finding_survives_missing_credits if {
	inp := {"pam": {"pwquality": {"minlen": 14, "minclass": 3}}}
	findings(inp, "5.2.1") == {"pwquality complexity settings insufficient: minclass=3 dcredit=<not supplied> ucredit=<not supplied> lcredit=<not supplied> ocredit=<not supplied> (minclass should be a whole number >= 4, or each of dcredit, ucredit, lcredit and ocredit should be a negative whole number)"}
}

test_5_2_1_credits_of_the_wrong_type_are_not_complexity if {
	every bad in [true, null, "-x", [], {}] {
		inp := {"pam": {"pwquality": {"minlen": 14, "minclass": 0, "dcredit": bad, "ucredit": -1, "lcredit": -1, "ocredit": -1}}}
		"5.2.1" in ids(inp)
	}
}

test_5_2_1_negative_credits_as_digit_strings_pass if {
	inp := {"pam": {"pwquality": {"minlen": "14", "minclass": "0", "dcredit": "-1", "ucredit": "-1", "lcredit": "-1", "ocredit": "-1"}}}
	not "5.2.1" in ids(inp)
}

# ── 5.2.4 hash algorithm ──

test_5_2_4_hash_algorithm_missing_is_a_finding if "5.2.4" in ids(drop("/pam/password_hash_algorithm"))

test_5_2_4_hash_algorithm_null_is_a_finding if "5.2.4" in ids(set("/pam/password_hash_algorithm", null))

test_5_2_4_hash_algorithm_wrong_type_is_a_finding if {
	every bad in [true, false, 1, "", "md5", "sha256", ["sha512"], {"algorithm": "sha512"}] {
		"5.2.4" in ids(set("/pam/password_hash_algorithm", bad))
	}
}

test_5_2_4_hash_algorithm_good_value_passes if {
	every ok in ["sha512", "yescrypt"] {
		not "5.2.4" in ids(set("/pam/password_hash_algorithm", ok))
	}
}

test_5_2_4_missing_finding_names_the_gap if {
	findings(drop("/pam/password_hash_algorithm"), "5.2.4") == {"Password hashing algorithm: <not supplied> (should be sha512 or yescrypt)"}
}

# ── 5.2.5 users with weak hashes ──

test_5_2_5_users_with_weak_hashes_missing_is_a_finding if "5.2.5" in ids(drop("/pam/users_with_weak_hashes"))

test_5_2_5_users_with_weak_hashes_null_is_a_finding if "5.2.5" in ids(set("/pam/users_with_weak_hashes", null))

test_5_2_5_users_with_weak_hashes_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"5.2.5" in ids(set("/pam/users_with_weak_hashes", bad))
	}
}

test_5_2_5_users_with_weak_hashes_good_value_passes if {
	every ok in [[]] {
		not "5.2.5" in ids(set("/pam/users_with_weak_hashes", ok))
	}
}

test_5_2_5_listed_account_is_a_finding if {
	findings(set("/pam/users_with_weak_hashes", ["svc_backup"]), "5.2.5") == {`Users with weak password hashes: ["svc_backup"]`}
}

test_5_2_5_missing_and_unreadable_evidence_is_named if {
	findings(drop("/pam/users_with_weak_hashes"), "5.2.5") == {"evidence missing — pam.users_with_weak_hashes not collected (a list is required, empty when there are none)"}
	findings(set("/pam/users_with_weak_hashes", null), "5.2.5") == {"evidence missing — pam.users_with_weak_hashes not collected (a list is required, empty when there are none)"}
	findings(set("/pam/users_with_weak_hashes", ""), "5.2.5") == {`evidence invalid — pam.users_with_weak_hashes is not a list (got string ""): send a list, empty when there are none`}
}

# ── 5.2.10 users with future password change ──

test_5_2_10_users_with_future_password_change_missing_is_a_finding if "5.2.10" in ids(drop("/pam/users_with_future_password_change"))

test_5_2_10_users_with_future_password_change_null_is_a_finding if "5.2.10" in ids(set("/pam/users_with_future_password_change", null))

test_5_2_10_users_with_future_password_change_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"5.2.10" in ids(set("/pam/users_with_future_password_change", bad))
	}
}

test_5_2_10_users_with_future_password_change_good_value_passes if {
	every ok in [[]] {
		not "5.2.10" in ids(set("/pam/users_with_future_password_change", ok))
	}
}

test_5_2_10_listed_account_is_a_finding if {
	findings(set("/pam/users_with_future_password_change", ["svc_backup"]), "5.2.10") == {`Users with future password change dates: ["svc_backup"]`}
}

test_5_2_10_missing_and_unreadable_evidence_is_named if {
	findings(drop("/pam/users_with_future_password_change"), "5.2.10") == {"evidence missing — pam.users_with_future_password_change not collected (a list is required, empty when there are none)"}
	findings(set("/pam/users_with_future_password_change", null), "5.2.10") == {"evidence missing — pam.users_with_future_password_change not collected (a list is required, empty when there are none)"}
	findings(set("/pam/users_with_future_password_change", ""), "5.2.10") == {`evidence invalid — pam.users_with_future_password_change is not a list (got string ""): send a list, empty when there are none`}
}

# ── 5.2.11 system accounts with login shell ──

test_5_2_11_system_accounts_with_login_shell_missing_is_a_finding if "5.2.11" in ids(drop("/pam/system_accounts_with_login_shell"))

test_5_2_11_system_accounts_with_login_shell_null_is_a_finding if "5.2.11" in ids(set("/pam/system_accounts_with_login_shell", null))

test_5_2_11_system_accounts_with_login_shell_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"5.2.11" in ids(set("/pam/system_accounts_with_login_shell", bad))
	}
}

test_5_2_11_system_accounts_with_login_shell_good_value_passes if {
	every ok in [[]] {
		not "5.2.11" in ids(set("/pam/system_accounts_with_login_shell", ok))
	}
}

test_5_2_11_listed_account_is_a_finding if {
	findings(set("/pam/system_accounts_with_login_shell", ["svc_backup"]), "5.2.11") == {`System accounts with valid login shells: ["svc_backup"]`}
}

test_5_2_11_missing_and_unreadable_evidence_is_named if {
	findings(drop("/pam/system_accounts_with_login_shell"), "5.2.11") == {"evidence missing — pam.system_accounts_with_login_shell not collected (a list is required, empty when there are none)"}
	findings(set("/pam/system_accounts_with_login_shell", null), "5.2.11") == {"evidence missing — pam.system_accounts_with_login_shell not collected (a list is required, empty when there are none)"}
	findings(set("/pam/system_accounts_with_login_shell", ""), "5.2.11") == {`evidence invalid — pam.system_accounts_with_login_shell is not a list (got string ""): send a list, empty when there are none`}
}

# ── 5.2.6 pass min days ──

test_5_2_6_pass_min_days_missing_is_a_finding if "5.2.6" in ids(drop("/pam/login_defs/PASS_MIN_DAYS"))

test_5_2_6_pass_min_days_parent_missing_is_a_finding if "5.2.6" in ids(drop("/pam/login_defs"))

test_5_2_6_pass_min_days_null_is_a_finding if "5.2.6" in ids(set("/pam/login_defs/PASS_MIN_DAYS", null))

test_5_2_6_pass_min_days_wrong_type_is_a_finding if {
	every bad in [true, false, "", "abc", "7x", 1.5, [], {}, [1], {"value": 1}] {
		"5.2.6" in ids(set("/pam/login_defs/PASS_MIN_DAYS", bad))
	}
}

test_5_2_6_pass_min_days_good_value_passes if {
	every ok in [1, 7, "1"] {
		not "5.2.6" in ids(set("/pam/login_defs/PASS_MIN_DAYS", ok))
	}
}

test_5_2_6_pass_min_days_outside_the_limit_is_a_finding if {
	every bad in [0, -1, "0"] {
		"5.2.6" in ids(set("/pam/login_defs/PASS_MIN_DAYS", bad))
	}
}

test_5_2_6_pass_min_days_missing_finding_names_the_gap if {
	findings(drop("/pam/login_defs/PASS_MIN_DAYS"), "5.2.6") == {"PASS_MIN_DAYS=<not supplied> in /etc/login.defs (should be a whole number >= 1)"}
}

# ── 5.2.7 pass max days ──

test_5_2_7_pass_max_days_missing_is_a_finding if "5.2.7" in ids(drop("/pam/login_defs/PASS_MAX_DAYS"))

test_5_2_7_pass_max_days_parent_missing_is_a_finding if "5.2.7" in ids(drop("/pam/login_defs"))

test_5_2_7_pass_max_days_null_is_a_finding if "5.2.7" in ids(set("/pam/login_defs/PASS_MAX_DAYS", null))

test_5_2_7_pass_max_days_wrong_type_is_a_finding if {
	every bad in [true, false, "", "abc", "7x", 1.5, [], {}, [1], {"value": 1}] {
		"5.2.7" in ids(set("/pam/login_defs/PASS_MAX_DAYS", bad))
	}
}

test_5_2_7_pass_max_days_good_value_passes if {
	every ok in [1, 90, 365, "365"] {
		not "5.2.7" in ids(set("/pam/login_defs/PASS_MAX_DAYS", ok))
	}
}

test_5_2_7_pass_max_days_outside_the_limit_is_a_finding if {
	every bad in [0, -1, 366, 99999, "366"] {
		"5.2.7" in ids(set("/pam/login_defs/PASS_MAX_DAYS", bad))
	}
}

test_5_2_7_pass_max_days_missing_finding_names_the_gap if {
	findings(drop("/pam/login_defs/PASS_MAX_DAYS"), "5.2.7") == {"PASS_MAX_DAYS=<not supplied> in /etc/login.defs (should be a whole number from 1 to 365)"}
}

# ── 5.2.8 pass warn age ──

test_5_2_8_pass_warn_age_missing_is_a_finding if "5.2.8" in ids(drop("/pam/login_defs/PASS_WARN_AGE"))

test_5_2_8_pass_warn_age_parent_missing_is_a_finding if "5.2.8" in ids(drop("/pam/login_defs"))

test_5_2_8_pass_warn_age_null_is_a_finding if "5.2.8" in ids(set("/pam/login_defs/PASS_WARN_AGE", null))

test_5_2_8_pass_warn_age_wrong_type_is_a_finding if {
	every bad in [true, false, "", "abc", "7x", 1.5, [], {}, [1], {"value": 1}] {
		"5.2.8" in ids(set("/pam/login_defs/PASS_WARN_AGE", bad))
	}
}

test_5_2_8_pass_warn_age_good_value_passes if {
	every ok in [7, 14, "7"] {
		not "5.2.8" in ids(set("/pam/login_defs/PASS_WARN_AGE", ok))
	}
}

test_5_2_8_pass_warn_age_outside_the_limit_is_a_finding if {
	every bad in [6, 0, -1, "6"] {
		"5.2.8" in ids(set("/pam/login_defs/PASS_WARN_AGE", bad))
	}
}

test_5_2_8_pass_warn_age_missing_finding_names_the_gap if {
	findings(drop("/pam/login_defs/PASS_WARN_AGE"), "5.2.8") == {"PASS_WARN_AGE=<not supplied> in /etc/login.defs (should be a whole number >= 7)"}
}

# ── 5.2.12 tmout ──

test_5_2_12_tmout_missing_is_a_finding if "5.2.12" in ids(drop("/pam/shell_timeout/TMOUT"))

test_5_2_12_tmout_parent_missing_is_a_finding if "5.2.12" in ids(drop("/pam/shell_timeout"))

test_5_2_12_tmout_null_is_a_finding if "5.2.12" in ids(set("/pam/shell_timeout/TMOUT", null))

test_5_2_12_tmout_wrong_type_is_a_finding if {
	every bad in [true, false, "", "abc", "7x", 1.5, [], {}, [1], {"value": 1}] {
		"5.2.12" in ids(set("/pam/shell_timeout/TMOUT", bad))
	}
}

test_5_2_12_tmout_good_value_passes if {
	every ok in [1, 600, 900, "900"] {
		not "5.2.12" in ids(set("/pam/shell_timeout/TMOUT", ok))
	}
}

test_5_2_12_tmout_outside_the_limit_is_a_finding if {
	every bad in [0, -1, 901, "901"] {
		"5.2.12" in ids(set("/pam/shell_timeout/TMOUT", bad))
	}
}

test_5_2_12_tmout_missing_finding_names_the_gap if {
	findings(drop("/pam/shell_timeout/TMOUT"), "5.2.12") == {"TMOUT=<not supplied> (should be a whole number from 1 to 900)"}
}

# ── 5.2.13 root gid ──

test_5_2_13_root_gid_missing_is_a_finding if "5.2.13" in ids(drop("/pam/root_user/gid"))

test_5_2_13_root_gid_parent_missing_is_a_finding if "5.2.13" in ids(drop("/pam/root_user"))

test_5_2_13_root_gid_null_is_a_finding if "5.2.13" in ids(set("/pam/root_user/gid", null))

test_5_2_13_root_gid_wrong_type_is_a_finding if {
	every bad in [true, false, "", "abc", "7x", 0.5, [], {}, [0], {"value": 0}] {
		"5.2.13" in ids(set("/pam/root_user/gid", bad))
	}
}

test_5_2_13_root_gid_good_value_passes if {
	every ok in [0, "0"] {
		not "5.2.13" in ids(set("/pam/root_user/gid", ok))
	}
}

test_5_2_13_root_gid_outside_the_limit_is_a_finding if {
	every bad in [1, 10, -1, "1"] {
		"5.2.13" in ids(set("/pam/root_user/gid", bad))
	}
}

test_5_2_13_root_gid_missing_finding_names_the_gap if {
	findings(drop("/pam/root_user/gid"), "5.2.13") == {"root account GID: <not supplied> (should be 0)"}
}

# ── controls fixed earlier (#429, #430) keep their finding when input.pam itself is absent ──

test_earlier_controls_report_on_empty_input if {
	every id in ["5.2.2", "5.2.3", "5.2.9", "5.2.14", "5.2.16"] {
		id in ids({})
	}
}
