package cis_rhel9.pam_validation_test

import rego.v1

# Boundary tests for the values taken from CIS RHEL 9 v3.0.0 (issue #429): password history, the inactivity
# limit and the faillock settings. Each value is tested at the limit, one step weaker, missing and of the
# wrong type. A missing or unreadable fact is a finding.

thr_base := {"pam": {
	"faillock": {"deny": 5, "unlock_time": 900},
	"pwhistory": {"remember": 24},
	"useradd_defaults": {"INACTIVE": 45},
	"users_without_inactivity_lock": [],
}}

thr_ids(inp) := {x.control_id |
	some x in data.cis_rhel9.pam_validation.violations with input as inp
	x.control_id
}

thr_set(path, value) := json.patch(thr_base, [{"op": "add", "path": path, "value": value}])

thr_drop(path) := json.remove(thr_base, [path])

thr_scoped := {"5.2.2", "5.2.3", "5.2.9", "5.2.16"}

# values that are not a whole number
thr_wrong_types := [true, false, null, "", "abc", "24x", 24.5, [], {}, [24], {"value": 24}]

test_thr_all_at_the_limit_pass if {
	count(thr_ids(thr_base) & thr_scoped) == 0
}

test_thr_digit_strings_pass if {
	inp := {"pam": {
		"faillock": {"deny": "5", "unlock_time": " 900 "},
		"pwhistory": {"remember": "24"},
		"useradd_defaults": {"INACTIVE": "45"},
		"users_without_inactivity_lock": [],
	}}
	count(thr_ids(inp) & thr_scoped) == 0
}

# ── 5.2.3 password history (v3.0.0 5.3.3.3.1): 24 or more ──

test_remember_24_passes if not "5.2.3" in thr_ids(thr_set("/pam/pwhistory/remember", 24))

test_remember_above_passes if not "5.2.3" in thr_ids(thr_set("/pam/pwhistory/remember", 400))

test_remember_23_fails if "5.2.3" in thr_ids(thr_set("/pam/pwhistory/remember", 23))

test_remember_old_limit_5_fails if "5.2.3" in thr_ids(thr_set("/pam/pwhistory/remember", 5))

test_remember_string_23_fails if "5.2.3" in thr_ids(thr_set("/pam/pwhistory/remember", "23"))

test_remember_missing_fails if {
	"5.2.3" in thr_ids(thr_drop("/pam/pwhistory/remember"))
	"5.2.3" in thr_ids(thr_drop("/pam/pwhistory"))
	"5.2.3" in thr_ids(thr_set("/pam/pwhistory", "remember=24"))
}

test_remember_wrong_type_fails if {
	every bad in thr_wrong_types {
		"5.2.3" in thr_ids(thr_set("/pam/pwhistory/remember", bad))
	}
}

test_remember_finding_states_the_limit if {
	some x in data.cis_rhel9.pam_validation.violations with input as thr_set("/pam/pwhistory/remember", 23)
	x.control_id == "5.2.3"
	contains(x.finding, "remember=23")
	contains(x.finding, ">= 24")
	contains(x.remediation, "remember=24")
}

# ── 5.2.9 default inactivity lock (v3.0.0 5.4.1.5): 0 to 45 days ──

test_inactive_45_passes if not "5.2.9" in thr_ids(thr_set("/pam/useradd_defaults/INACTIVE", 45))

test_inactive_30_passes if not "5.2.9" in thr_ids(thr_set("/pam/useradd_defaults/INACTIVE", 30))

test_inactive_0_passes if not "5.2.9" in thr_ids(thr_set("/pam/useradd_defaults/INACTIVE", 0))

test_inactive_46_fails if "5.2.9" in thr_ids(thr_set("/pam/useradd_defaults/INACTIVE", 46))

test_inactive_minus_1_fails if {
	"5.2.9" in thr_ids(thr_set("/pam/useradd_defaults/INACTIVE", -1))
	"5.2.9" in thr_ids(thr_set("/pam/useradd_defaults/INACTIVE", "-1"))
}

test_inactive_missing_fails if {
	"5.2.9" in thr_ids(thr_drop("/pam/useradd_defaults/INACTIVE"))
	"5.2.9" in thr_ids(thr_drop("/pam/useradd_defaults"))
}

test_inactive_wrong_type_fails if {
	every bad in thr_wrong_types {
		"5.2.9" in thr_ids(thr_set("/pam/useradd_defaults/INACTIVE", bad))
	}
}

test_inactive_finding_states_the_limit if {
	some x in data.cis_rhel9.pam_validation.violations with input as thr_set("/pam/useradd_defaults/INACTIVE", 46)
	x.control_id == "5.2.9"
	contains(x.finding, "INACTIVE=46")
	contains(x.finding, "0 to 45")
	contains(x.remediation, "45")
}

# ── 5.2.16 per-account inactivity lock (v3.0.0 5.4.1.5) ──

test_users_inactivity_empty_list_passes if not "5.2.16" in thr_ids(thr_base)

test_users_inactivity_listed_account_fails if {
	"5.2.16" in thr_ids(thr_set("/pam/users_without_inactivity_lock", ["svc_backup"]))
}

test_users_inactivity_missing_fails if "5.2.16" in thr_ids(thr_drop("/pam/users_without_inactivity_lock"))

test_users_inactivity_wrong_type_fails if {
	every bad in [true, false, null, "", "none", 0, {}] {
		"5.2.16" in thr_ids(thr_set("/pam/users_without_inactivity_lock", bad))
	}
}

test_users_inactivity_text_agrees_with_the_default_limit if {
	some x in data.cis_rhel9.pam_validation.violations with input as thr_set("/pam/users_without_inactivity_lock", ["svc_backup"])
	x.control_id == "5.2.16"
	contains(x.title, "45 days")
	contains(x.finding, "45 days")
	contains(x.remediation, "--inactive 45")
	not contains(sprintf("%v", [x]), "35")
	not contains(sprintf("%v", [x]), "30")
}

# ── 5.2.2 faillock (v3.0.0 5.3.3.1.1 and 5.3.3.1.2) ──

test_unlock_time_900_passes if not "5.2.2" in thr_ids(thr_set("/pam/faillock/unlock_time", 900))

test_unlock_time_above_passes if not "5.2.2" in thr_ids(thr_set("/pam/faillock/unlock_time", 1800))

test_unlock_time_0_never_unlock_passes if {
	not "5.2.2" in thr_ids(thr_set("/pam/faillock/unlock_time", 0))
	not "5.2.2" in thr_ids(thr_set("/pam/faillock/unlock_time", "0"))
}

test_unlock_time_899_fails if "5.2.2" in thr_ids(thr_set("/pam/faillock/unlock_time", 899))

test_unlock_time_1_fails if "5.2.2" in thr_ids(thr_set("/pam/faillock/unlock_time", 1))

test_unlock_time_missing_fails if "5.2.2" in thr_ids(thr_drop("/pam/faillock/unlock_time"))

test_unlock_time_wrong_type_fails if {
	every bad in thr_wrong_types {
		"5.2.2" in thr_ids(thr_set("/pam/faillock/unlock_time", bad))
	}
}

test_deny_5_and_1_pass if {
	not "5.2.2" in thr_ids(thr_set("/pam/faillock/deny", 5))
	not "5.2.2" in thr_ids(thr_set("/pam/faillock/deny", 1))
}

test_deny_6_fails if "5.2.2" in thr_ids(thr_set("/pam/faillock/deny", 6))

test_deny_0_no_lockout_fails if "5.2.2" in thr_ids(thr_set("/pam/faillock/deny", 0))

test_deny_missing_fails if {
	"5.2.2" in thr_ids(thr_drop("/pam/faillock/deny"))
	"5.2.2" in thr_ids(thr_drop("/pam/faillock"))
}

test_deny_wrong_type_fails if {
	every bad in thr_wrong_types {
		"5.2.2" in thr_ids(thr_set("/pam/faillock/deny", bad))
	}
}

# ── the facts object itself ──

test_pam_of_the_wrong_type_is_not_evaluated_as_a_pass if {
	every bad in [true, false, null, "", "pam", 0, []] {
		count(data.cis_rhel9.pam_validation.violations) > 0 with input as {"pam": bad}
	}
}

# Third review of #454: one class required four times is not four classes.
test_complexity_needs_minclass_4_or_every_credit_negative if {
	data.cis_rhel9.pam_validation.validate_pwquality_complexity with input as {"pam": {"pwquality": {"minclass": 4}}}
	data.cis_rhel9.pam_validation.validate_pwquality_complexity with input as {"pam": {"pwquality": {"dcredit": -1, "ucredit": -1, "lcredit": -1, "ocredit": -1}}}
	not data.cis_rhel9.pam_validation.validate_pwquality_complexity with input as {"pam": {"pwquality": {"minclass": 0, "dcredit": -4}}}
	not data.cis_rhel9.pam_validation.validate_pwquality_complexity with input as {"pam": {"pwquality": {"dcredit": -2, "ucredit": -2}}}
	not data.cis_rhel9.pam_validation.validate_pwquality_complexity with input as {"pam": {"pwquality": {"dcredit": -1, "ucredit": -1, "lcredit": -1, "ocredit": 0}}}
	not data.cis_rhel9.pam_validation.validate_pwquality_complexity with input as {"pam": {"pwquality": {"dcredit": -1, "ucredit": -1, "lcredit": -1, "ocredit": "-1x"}}}
	not data.cis_rhel9.pam_validation.validate_pwquality_complexity with input as {"pam": {"pwquality": {"minclass": 3}}}
}
