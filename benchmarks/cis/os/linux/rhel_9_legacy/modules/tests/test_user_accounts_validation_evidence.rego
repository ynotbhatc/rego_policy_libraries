package cis_rhel9.user_accounts_validation_evidence_test

import rego.v1

# Every control of the legacy user accounts module fails closed. Before this change twenty controls passed
# without evidence: the list controls and 6.2.9, 6.2.10 built the finding text from the raw fact, so a missing
# fact left the finding undefined; count("") is 0, so an empty string passed as an empty list; to_number read a
# null sudo timestamp_timeout as 0 and true as 1; a sudo logfile of true or null passed as "not blank"; and
# 6.2.12 and 6.2.13 looked at no account when interactive_users was missing.

ids(inp) := {x.control_id |
	some x in data.cis_rhel9.user_accounts_validation.violations with input as inp
	x.control_id
}

findings(inp, id) := {x.finding |
	some x in data.cis_rhel9.user_accounts_validation.violations with input as inp
	x.control_id == id
}

set(path, value) := json.patch(good, [{"op": "add", "path": path, "value": value}])

drop(path) := json.remove(good, [path])

alice := {
	"username": "alice", "home": "/home/alice", "home_mode": "0750", "home_mode_octal": "0750",
	"home_owner": "alice", "primary_group": "alice",
	"group_writable_dot_files": [], "world_writable_dot_files": [],
}

good := {"user_accounts": {
	"packages": {"sudo": {"installed": true}},
	"sudo_config": {
		"use_pty": true, "logfile": "/var/log/sudo.log", "nopasswd_entries": [],
		"authenticate_disabled": [], "timestamp_timeout": 15,
	},
	"su_restricted": true,
	"users_without_shadowed_passwords": [],
	"users_with_empty_passwords": [],
	"passwd_groups_not_in_group_file": [],
	"shadow_group_members": [],
	"duplicate_uids": [],
	"duplicate_gids": [],
	"duplicate_usernames": [],
	"duplicate_groupnames": [],
	"root_path_issues": {
		"contains_empty": false, "contains_dot": false,
		"contains_group_writable": false, "contains_world_writable": false,
	},
	"uid_0_accounts": ["root"],
	"users_without_home_directory": [],
	"interactive_users": [alice],
	"users_with_netrc": [],
	"users_with_forward": [],
	"users_with_rhosts": [],
}}

ua := data.cis_rhel9.user_accounts_validation

with_user(u) := set("/user_accounts/interactive_users", [u])

test_good_facts_have_no_finding if {
	count(ua.violations) == 0 with input as good
	ua.passed_user_accounts_controls == 23 with input as good
	ua.user_accounts_compliance_percentage == 100 with input as good
}

# ── the module as a whole ──

test_empty_input_fails_every_control if {
	every inp in [{}, {"user_accounts": {}}, {"user_accounts": null}, {"user_accounts": "users"}, {"user_accounts": []}] {
		ids(inp) == ua.user_accounts_control_ids
		ua.passed_user_accounts_controls == 0 with input as inp
		ua.user_accounts_compliance_percentage == 0 with input as inp
	}
}

test_total_is_the_number_of_controls if ua.total_user_accounts_controls == 23

# 6.2.12 reports one finding per account; the control is counted once and the count cannot go below zero
test_one_failed_control_is_counted_once if {
	users := [object.union(alice, {"username": sprintf("u%d", [n]), "home_owner": "root"}) | some n in numbers.range(1, 30)]
	inp := set("/user_accounts/interactive_users", users)
	count(findings(inp, "6.2.12")) == 30
	ua.passed_user_accounts_controls == 22 with input as inp
}

# ── 5.3.3 sudo logfile ──

test_5_3_3_sudo_logfile_missing_is_a_finding if "5.3.3" in ids(drop("/user_accounts/sudo_config/logfile"))

test_5_3_3_sudo_logfile_parent_missing_is_a_finding if "5.3.3" in ids(drop("/user_accounts/sudo_config"))

test_5_3_3_sudo_logfile_null_is_a_finding if "5.3.3" in ids(set("/user_accounts/sudo_config/logfile", null))

test_5_3_3_sudo_logfile_wrong_type_is_a_finding if {
	every bad in [true, false, 0, 1, "", " ", [], {}, ["/var/log/sudo.log"]] {
		"5.3.3" in ids(set("/user_accounts/sudo_config/logfile", bad))
	}
}

test_5_3_3_sudo_logfile_good_value_passes if {
	every ok in ["/var/log/sudo.log"] {
		not "5.3.3" in ids(set("/user_accounts/sudo_config/logfile", ok))
	}
}

# ── 5.3.6 sudo timeout ──

test_5_3_6_sudo_timeout_missing_is_a_finding if "5.3.6" in ids(drop("/user_accounts/sudo_config/timestamp_timeout"))

test_5_3_6_sudo_timeout_parent_missing_is_a_finding if "5.3.6" in ids(drop("/user_accounts/sudo_config"))

test_5_3_6_sudo_timeout_null_is_a_finding if "5.3.6" in ids(set("/user_accounts/sudo_config/timestamp_timeout", null))

test_5_3_6_sudo_timeout_wrong_type_is_a_finding if {
	every bad in [true, false, "", "abc", "15m", [], {}, [15], {"value": 15}] {
		"5.3.6" in ids(set("/user_accounts/sudo_config/timestamp_timeout", bad))
	}
}

test_5_3_6_sudo_timeout_good_value_passes if {
	every ok in [0, 5, 15, 2.5, "15", "0", " 5 ", "2.5"] {
		not "5.3.6" in ids(set("/user_accounts/sudo_config/timestamp_timeout", ok))
	}
}

test_5_3_6_sudo_timeout_outside_the_limit_is_a_finding if {
	every bad in [-1, 16, 15.5, "-1", "16"] {
		"5.3.6" in ids(set("/user_accounts/sudo_config/timestamp_timeout", bad))
	}
}

test_5_3_6_sudo_timeout_missing_finding_names_the_gap if {
	findings(drop("/user_accounts/sudo_config/timestamp_timeout"), "5.3.6") == {"sudo timestamp_timeout=<not supplied> (should be a number between 0 and 15)"}
}

# ── 5.3.4 nopasswd entries ──

test_5_3_4_nopasswd_entries_missing_is_a_finding if "5.3.4" in ids(drop("/user_accounts/sudo_config/nopasswd_entries"))

test_5_3_4_nopasswd_entries_parent_missing_is_a_finding if "5.3.4" in ids(drop("/user_accounts/sudo_config"))

test_5_3_4_nopasswd_entries_null_is_a_finding if "5.3.4" in ids(set("/user_accounts/sudo_config/nopasswd_entries", null))

test_5_3_4_nopasswd_entries_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"5.3.4" in ids(set("/user_accounts/sudo_config/nopasswd_entries", bad))
	}
}

test_5_3_4_nopasswd_entries_good_value_passes if {
	every ok in [[]] {
		not "5.3.4" in ids(set("/user_accounts/sudo_config/nopasswd_entries", ok))
	}
}

test_5_3_4_listed_entry_is_a_finding if {
	findings(set("/user_accounts/sudo_config/nopasswd_entries", ["entry"]), "5.3.4") == {`NOPASSWD entries found in sudoers: ["entry"]`}
}

test_5_3_4_missing_and_unreadable_evidence_is_named if {
	findings(drop("/user_accounts/sudo_config/nopasswd_entries"), "5.3.4") == {"evidence missing — user_accounts.sudo_config.nopasswd_entries not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/sudo_config/nopasswd_entries", null), "5.3.4") == {"evidence missing — user_accounts.sudo_config.nopasswd_entries not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/sudo_config/nopasswd_entries", ""), "5.3.4") == {`evidence invalid — user_accounts.sudo_config.nopasswd_entries is not a list (got string ""): send a list, empty when there are none`}
}

# ── 5.3.5 authenticate disabled ──

test_5_3_5_authenticate_disabled_missing_is_a_finding if "5.3.5" in ids(drop("/user_accounts/sudo_config/authenticate_disabled"))

test_5_3_5_authenticate_disabled_parent_missing_is_a_finding if "5.3.5" in ids(drop("/user_accounts/sudo_config"))

test_5_3_5_authenticate_disabled_null_is_a_finding if "5.3.5" in ids(set("/user_accounts/sudo_config/authenticate_disabled", null))

test_5_3_5_authenticate_disabled_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"5.3.5" in ids(set("/user_accounts/sudo_config/authenticate_disabled", bad))
	}
}

test_5_3_5_authenticate_disabled_good_value_passes if {
	every ok in [[]] {
		not "5.3.5" in ids(set("/user_accounts/sudo_config/authenticate_disabled", ok))
	}
}

test_5_3_5_listed_entry_is_a_finding if {
	findings(set("/user_accounts/sudo_config/authenticate_disabled", ["entry"]), "5.3.5") == {`!authenticate entries found in sudoers: ["entry"]`}
}

test_5_3_5_missing_and_unreadable_evidence_is_named if {
	findings(drop("/user_accounts/sudo_config/authenticate_disabled"), "5.3.5") == {"evidence missing — user_accounts.sudo_config.authenticate_disabled not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/sudo_config/authenticate_disabled", null), "5.3.5") == {"evidence missing — user_accounts.sudo_config.authenticate_disabled not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/sudo_config/authenticate_disabled", ""), "5.3.5") == {`evidence invalid — user_accounts.sudo_config.authenticate_disabled is not a list (got string ""): send a list, empty when there are none`}
}

# ── 6.2.1 users without shadowed passwords ──

test_6_2_1_users_without_shadowed_passwords_missing_is_a_finding if "6.2.1" in ids(drop("/user_accounts/users_without_shadowed_passwords"))

test_6_2_1_users_without_shadowed_passwords_null_is_a_finding if "6.2.1" in ids(set("/user_accounts/users_without_shadowed_passwords", null))

test_6_2_1_users_without_shadowed_passwords_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"6.2.1" in ids(set("/user_accounts/users_without_shadowed_passwords", bad))
	}
}

test_6_2_1_users_without_shadowed_passwords_good_value_passes if {
	every ok in [[]] {
		not "6.2.1" in ids(set("/user_accounts/users_without_shadowed_passwords", ok))
	}
}

test_6_2_1_listed_entry_is_a_finding if {
	findings(set("/user_accounts/users_without_shadowed_passwords", ["entry"]), "6.2.1") == {`Users without shadowed passwords: ["entry"]`}
}

test_6_2_1_missing_and_unreadable_evidence_is_named if {
	findings(drop("/user_accounts/users_without_shadowed_passwords"), "6.2.1") == {"evidence missing — user_accounts.users_without_shadowed_passwords not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/users_without_shadowed_passwords", null), "6.2.1") == {"evidence missing — user_accounts.users_without_shadowed_passwords not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/users_without_shadowed_passwords", ""), "6.2.1") == {`evidence invalid — user_accounts.users_without_shadowed_passwords is not a list (got string ""): send a list, empty when there are none`}
}

# ── 6.2.2 users with empty passwords ──

test_6_2_2_users_with_empty_passwords_missing_is_a_finding if "6.2.2" in ids(drop("/user_accounts/users_with_empty_passwords"))

test_6_2_2_users_with_empty_passwords_null_is_a_finding if "6.2.2" in ids(set("/user_accounts/users_with_empty_passwords", null))

test_6_2_2_users_with_empty_passwords_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"6.2.2" in ids(set("/user_accounts/users_with_empty_passwords", bad))
	}
}

test_6_2_2_users_with_empty_passwords_good_value_passes if {
	every ok in [[]] {
		not "6.2.2" in ids(set("/user_accounts/users_with_empty_passwords", ok))
	}
}

test_6_2_2_listed_entry_is_a_finding if {
	findings(set("/user_accounts/users_with_empty_passwords", ["entry"]), "6.2.2") == {`Users with empty passwords: ["entry"]`}
}

test_6_2_2_missing_and_unreadable_evidence_is_named if {
	findings(drop("/user_accounts/users_with_empty_passwords"), "6.2.2") == {"evidence missing — user_accounts.users_with_empty_passwords not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/users_with_empty_passwords", null), "6.2.2") == {"evidence missing — user_accounts.users_with_empty_passwords not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/users_with_empty_passwords", ""), "6.2.2") == {`evidence invalid — user_accounts.users_with_empty_passwords is not a list (got string ""): send a list, empty when there are none`}
}

# ── 6.2.3 passwd groups not in group file ──

test_6_2_3_passwd_groups_not_in_group_file_missing_is_a_finding if "6.2.3" in ids(drop("/user_accounts/passwd_groups_not_in_group_file"))

test_6_2_3_passwd_groups_not_in_group_file_null_is_a_finding if "6.2.3" in ids(set("/user_accounts/passwd_groups_not_in_group_file", null))

test_6_2_3_passwd_groups_not_in_group_file_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"6.2.3" in ids(set("/user_accounts/passwd_groups_not_in_group_file", bad))
	}
}

test_6_2_3_passwd_groups_not_in_group_file_good_value_passes if {
	every ok in [[]] {
		not "6.2.3" in ids(set("/user_accounts/passwd_groups_not_in_group_file", ok))
	}
}

test_6_2_3_listed_entry_is_a_finding if {
	findings(set("/user_accounts/passwd_groups_not_in_group_file", ["entry"]), "6.2.3") == {`GIDs in /etc/passwd without /etc/group entry: ["entry"]`}
}

test_6_2_3_missing_and_unreadable_evidence_is_named if {
	findings(drop("/user_accounts/passwd_groups_not_in_group_file"), "6.2.3") == {"evidence missing — user_accounts.passwd_groups_not_in_group_file not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/passwd_groups_not_in_group_file", null), "6.2.3") == {"evidence missing — user_accounts.passwd_groups_not_in_group_file not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/passwd_groups_not_in_group_file", ""), "6.2.3") == {`evidence invalid — user_accounts.passwd_groups_not_in_group_file is not a list (got string ""): send a list, empty when there are none`}
}

# ── 6.2.4 shadow group members ──

test_6_2_4_shadow_group_members_missing_is_a_finding if "6.2.4" in ids(drop("/user_accounts/shadow_group_members"))

test_6_2_4_shadow_group_members_null_is_a_finding if "6.2.4" in ids(set("/user_accounts/shadow_group_members", null))

test_6_2_4_shadow_group_members_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"6.2.4" in ids(set("/user_accounts/shadow_group_members", bad))
	}
}

test_6_2_4_shadow_group_members_good_value_passes if {
	every ok in [[]] {
		not "6.2.4" in ids(set("/user_accounts/shadow_group_members", ok))
	}
}

test_6_2_4_listed_entry_is_a_finding if {
	findings(set("/user_accounts/shadow_group_members", ["entry"]), "6.2.4") == {`Users in shadow group: ["entry"]`}
}

test_6_2_4_missing_and_unreadable_evidence_is_named if {
	findings(drop("/user_accounts/shadow_group_members"), "6.2.4") == {"evidence missing — user_accounts.shadow_group_members not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/shadow_group_members", null), "6.2.4") == {"evidence missing — user_accounts.shadow_group_members not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/shadow_group_members", ""), "6.2.4") == {`evidence invalid — user_accounts.shadow_group_members is not a list (got string ""): send a list, empty when there are none`}
}

# ── 6.2.5 duplicate uids ──

test_6_2_5_duplicate_uids_missing_is_a_finding if "6.2.5" in ids(drop("/user_accounts/duplicate_uids"))

test_6_2_5_duplicate_uids_null_is_a_finding if "6.2.5" in ids(set("/user_accounts/duplicate_uids", null))

test_6_2_5_duplicate_uids_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"6.2.5" in ids(set("/user_accounts/duplicate_uids", bad))
	}
}

test_6_2_5_duplicate_uids_good_value_passes if {
	every ok in [[]] {
		not "6.2.5" in ids(set("/user_accounts/duplicate_uids", ok))
	}
}

test_6_2_5_listed_entry_is_a_finding if {
	findings(set("/user_accounts/duplicate_uids", ["entry"]), "6.2.5") == {`Duplicate UIDs found: ["entry"]`}
}

test_6_2_5_missing_and_unreadable_evidence_is_named if {
	findings(drop("/user_accounts/duplicate_uids"), "6.2.5") == {"evidence missing — user_accounts.duplicate_uids not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/duplicate_uids", null), "6.2.5") == {"evidence missing — user_accounts.duplicate_uids not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/duplicate_uids", ""), "6.2.5") == {`evidence invalid — user_accounts.duplicate_uids is not a list (got string ""): send a list, empty when there are none`}
}

# ── 6.2.6 duplicate gids ──

test_6_2_6_duplicate_gids_missing_is_a_finding if "6.2.6" in ids(drop("/user_accounts/duplicate_gids"))

test_6_2_6_duplicate_gids_null_is_a_finding if "6.2.6" in ids(set("/user_accounts/duplicate_gids", null))

test_6_2_6_duplicate_gids_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"6.2.6" in ids(set("/user_accounts/duplicate_gids", bad))
	}
}

test_6_2_6_duplicate_gids_good_value_passes if {
	every ok in [[]] {
		not "6.2.6" in ids(set("/user_accounts/duplicate_gids", ok))
	}
}

test_6_2_6_listed_entry_is_a_finding if {
	findings(set("/user_accounts/duplicate_gids", ["entry"]), "6.2.6") == {`Duplicate GIDs found: ["entry"]`}
}

test_6_2_6_missing_and_unreadable_evidence_is_named if {
	findings(drop("/user_accounts/duplicate_gids"), "6.2.6") == {"evidence missing — user_accounts.duplicate_gids not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/duplicate_gids", null), "6.2.6") == {"evidence missing — user_accounts.duplicate_gids not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/duplicate_gids", ""), "6.2.6") == {`evidence invalid — user_accounts.duplicate_gids is not a list (got string ""): send a list, empty when there are none`}
}

# ── 6.2.7 duplicate usernames ──

test_6_2_7_duplicate_usernames_missing_is_a_finding if "6.2.7" in ids(drop("/user_accounts/duplicate_usernames"))

test_6_2_7_duplicate_usernames_null_is_a_finding if "6.2.7" in ids(set("/user_accounts/duplicate_usernames", null))

test_6_2_7_duplicate_usernames_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"6.2.7" in ids(set("/user_accounts/duplicate_usernames", bad))
	}
}

test_6_2_7_duplicate_usernames_good_value_passes if {
	every ok in [[]] {
		not "6.2.7" in ids(set("/user_accounts/duplicate_usernames", ok))
	}
}

test_6_2_7_listed_entry_is_a_finding if {
	findings(set("/user_accounts/duplicate_usernames", ["entry"]), "6.2.7") == {`Duplicate usernames found: ["entry"]`}
}

test_6_2_7_missing_and_unreadable_evidence_is_named if {
	findings(drop("/user_accounts/duplicate_usernames"), "6.2.7") == {"evidence missing — user_accounts.duplicate_usernames not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/duplicate_usernames", null), "6.2.7") == {"evidence missing — user_accounts.duplicate_usernames not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/duplicate_usernames", ""), "6.2.7") == {`evidence invalid — user_accounts.duplicate_usernames is not a list (got string ""): send a list, empty when there are none`}
}

# ── 6.2.8 duplicate groupnames ──

test_6_2_8_duplicate_groupnames_missing_is_a_finding if "6.2.8" in ids(drop("/user_accounts/duplicate_groupnames"))

test_6_2_8_duplicate_groupnames_null_is_a_finding if "6.2.8" in ids(set("/user_accounts/duplicate_groupnames", null))

test_6_2_8_duplicate_groupnames_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"6.2.8" in ids(set("/user_accounts/duplicate_groupnames", bad))
	}
}

test_6_2_8_duplicate_groupnames_good_value_passes if {
	every ok in [[]] {
		not "6.2.8" in ids(set("/user_accounts/duplicate_groupnames", ok))
	}
}

test_6_2_8_listed_entry_is_a_finding if {
	findings(set("/user_accounts/duplicate_groupnames", ["entry"]), "6.2.8") == {`Duplicate group names found: ["entry"]`}
}

test_6_2_8_missing_and_unreadable_evidence_is_named if {
	findings(drop("/user_accounts/duplicate_groupnames"), "6.2.8") == {"evidence missing — user_accounts.duplicate_groupnames not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/duplicate_groupnames", null), "6.2.8") == {"evidence missing — user_accounts.duplicate_groupnames not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/duplicate_groupnames", ""), "6.2.8") == {`evidence invalid — user_accounts.duplicate_groupnames is not a list (got string ""): send a list, empty when there are none`}
}

# ── 6.2.11 users without home directory ──

test_6_2_11_users_without_home_directory_missing_is_a_finding if "6.2.11" in ids(drop("/user_accounts/users_without_home_directory"))

test_6_2_11_users_without_home_directory_null_is_a_finding if "6.2.11" in ids(set("/user_accounts/users_without_home_directory", null))

test_6_2_11_users_without_home_directory_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"6.2.11" in ids(set("/user_accounts/users_without_home_directory", bad))
	}
}

test_6_2_11_users_without_home_directory_good_value_passes if {
	every ok in [[]] {
		not "6.2.11" in ids(set("/user_accounts/users_without_home_directory", ok))
	}
}

test_6_2_11_listed_entry_is_a_finding if {
	findings(set("/user_accounts/users_without_home_directory", ["entry"]), "6.2.11") == {`Users with missing home directories: ["entry"]`}
}

test_6_2_11_missing_and_unreadable_evidence_is_named if {
	findings(drop("/user_accounts/users_without_home_directory"), "6.2.11") == {"evidence missing — user_accounts.users_without_home_directory not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/users_without_home_directory", null), "6.2.11") == {"evidence missing — user_accounts.users_without_home_directory not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/users_without_home_directory", ""), "6.2.11") == {`evidence invalid — user_accounts.users_without_home_directory is not a list (got string ""): send a list, empty when there are none`}
}

# ── 6.2.14 users with netrc ──

test_6_2_14_users_with_netrc_missing_is_a_finding if "6.2.14" in ids(drop("/user_accounts/users_with_netrc"))

test_6_2_14_users_with_netrc_null_is_a_finding if "6.2.14" in ids(set("/user_accounts/users_with_netrc", null))

test_6_2_14_users_with_netrc_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"6.2.14" in ids(set("/user_accounts/users_with_netrc", bad))
	}
}

test_6_2_14_users_with_netrc_good_value_passes if {
	every ok in [[]] {
		not "6.2.14" in ids(set("/user_accounts/users_with_netrc", ok))
	}
}

test_6_2_14_listed_entry_is_a_finding if {
	findings(set("/user_accounts/users_with_netrc", ["entry"]), "6.2.14") == {`Users with .netrc files: ["entry"]`}
}

test_6_2_14_missing_and_unreadable_evidence_is_named if {
	findings(drop("/user_accounts/users_with_netrc"), "6.2.14") == {"evidence missing — user_accounts.users_with_netrc not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/users_with_netrc", null), "6.2.14") == {"evidence missing — user_accounts.users_with_netrc not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/users_with_netrc", ""), "6.2.14") == {`evidence invalid — user_accounts.users_with_netrc is not a list (got string ""): send a list, empty when there are none`}
}

# ── 6.2.15 users with forward ──

test_6_2_15_users_with_forward_missing_is_a_finding if "6.2.15" in ids(drop("/user_accounts/users_with_forward"))

test_6_2_15_users_with_forward_null_is_a_finding if "6.2.15" in ids(set("/user_accounts/users_with_forward", null))

test_6_2_15_users_with_forward_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"6.2.15" in ids(set("/user_accounts/users_with_forward", bad))
	}
}

test_6_2_15_users_with_forward_good_value_passes if {
	every ok in [[]] {
		not "6.2.15" in ids(set("/user_accounts/users_with_forward", ok))
	}
}

test_6_2_15_listed_entry_is_a_finding if {
	findings(set("/user_accounts/users_with_forward", ["entry"]), "6.2.15") == {`Users with .forward files: ["entry"]`}
}

test_6_2_15_missing_and_unreadable_evidence_is_named if {
	findings(drop("/user_accounts/users_with_forward"), "6.2.15") == {"evidence missing — user_accounts.users_with_forward not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/users_with_forward", null), "6.2.15") == {"evidence missing — user_accounts.users_with_forward not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/users_with_forward", ""), "6.2.15") == {`evidence invalid — user_accounts.users_with_forward is not a list (got string ""): send a list, empty when there are none`}
}

# ── 6.2.16 users with rhosts ──

test_6_2_16_users_with_rhosts_missing_is_a_finding if "6.2.16" in ids(drop("/user_accounts/users_with_rhosts"))

test_6_2_16_users_with_rhosts_null_is_a_finding if "6.2.16" in ids(set("/user_accounts/users_with_rhosts", null))

test_6_2_16_users_with_rhosts_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}] {
		"6.2.16" in ids(set("/user_accounts/users_with_rhosts", bad))
	}
}

test_6_2_16_users_with_rhosts_good_value_passes if {
	every ok in [[]] {
		not "6.2.16" in ids(set("/user_accounts/users_with_rhosts", ok))
	}
}

test_6_2_16_listed_entry_is_a_finding if {
	findings(set("/user_accounts/users_with_rhosts", ["entry"]), "6.2.16") == {`Users with .rhosts files: ["entry"]`}
}

test_6_2_16_missing_and_unreadable_evidence_is_named if {
	findings(drop("/user_accounts/users_with_rhosts"), "6.2.16") == {"evidence missing — user_accounts.users_with_rhosts not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/users_with_rhosts", null), "6.2.16") == {"evidence missing — user_accounts.users_with_rhosts not collected (a list is required, empty when there are none)"}
	findings(set("/user_accounts/users_with_rhosts", ""), "6.2.16") == {`evidence invalid — user_accounts.users_with_rhosts is not a list (got string ""): send a list, empty when there are none`}
}

# ── 6.2.9 root PATH ──

root_path_keys := ["contains_empty", "contains_dot", "contains_group_writable", "contains_world_writable"]

test_6_2_9_root_path_missing_is_a_finding if {
	"6.2.9" in ids(drop("/user_accounts/root_path_issues"))
	every key in root_path_keys {
		"6.2.9" in ids(drop(sprintf("/user_accounts/root_path_issues/%s", [key])))
	}
}

test_6_2_9_root_path_null_is_a_finding if {
	"6.2.9" in ids(set("/user_accounts/root_path_issues", null))
	every key in root_path_keys {
		"6.2.9" in ids(set(sprintf("/user_accounts/root_path_issues/%s", [key]), null))
	}
}

test_6_2_9_root_path_wrong_type_is_a_finding if {
	every key in root_path_keys {
		every bad in [true, "false", "no", 0, "", [], {}] {
			"6.2.9" in ids(set(sprintf("/user_accounts/root_path_issues/%s", [key]), bad))
		}
	}
}

test_6_2_9_root_path_good_value_passes if not "6.2.9" in ids(good)

test_6_2_9_root_path_missing_finding_names_the_gap if {
	findings(drop("/user_accounts/root_path_issues/contains_dot"), "6.2.9") == {"root PATH issues: empty=false dot=<not supplied> group_writable=false world_writable=false (each should be the boolean false)"}
}

# ── 6.2.10 uid 0 accounts ──

test_6_2_10_uid_0_accounts_missing_is_a_finding if "6.2.10" in ids(drop("/user_accounts/uid_0_accounts"))

test_6_2_10_uid_0_accounts_null_is_a_finding if "6.2.10" in ids(set("/user_accounts/uid_0_accounts", null))

test_6_2_10_uid_0_accounts_wrong_type_is_a_finding if {
	every bad in [true, false, "root", "", 0, {}, {"root": 0}, [], ["toor"], ["root", "toor"], [0], [null]] {
		"6.2.10" in ids(set("/user_accounts/uid_0_accounts", bad))
	}
}

test_6_2_10_uid_0_accounts_good_value_passes if {
	every ok in [["root"]] {
		not "6.2.10" in ids(set("/user_accounts/uid_0_accounts", ok))
	}
}

test_6_2_10_uid_0_accounts_missing_finding_names_the_gap if {
	findings(drop("/user_accounts/uid_0_accounts"), "6.2.10") == {`Accounts with UID 0: <not supplied> (should be the list ["root"])`}
}

# ── 6.2.12 interactive users ──

test_6_2_12_interactive_users_missing_is_a_finding if "6.2.12" in ids(drop("/user_accounts/interactive_users"))

test_6_2_12_interactive_users_null_is_a_finding if "6.2.12" in ids(set("/user_accounts/interactive_users", null))

test_6_2_12_interactive_users_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}, {"alice": {}}] {
		"6.2.12" in ids(set("/user_accounts/interactive_users", bad))
	}
}

test_6_2_12_interactive_users_good_value_passes if {
	every ok in [[], [alice]] {
		not "6.2.12" in ids(set("/user_accounts/interactive_users", ok))
	}
}

test_6_2_12_interactive_users_missing_evidence_is_named if {
	findings(drop("/user_accounts/interactive_users"), "6.2.12") == {"evidence missing — user_accounts.interactive_users not collected (a list is required, empty when the host has none)"}
}

test_6_2_12_entry_that_is_not_an_object_is_a_finding if {
	every bad in ["alice", true, null, 1, [], ["alice"]] {
		"6.2.12" in ids(with_user(bad))
	}
}

# ── 6.2.13 interactive users ──

test_6_2_13_interactive_users_missing_is_a_finding if "6.2.13" in ids(drop("/user_accounts/interactive_users"))

test_6_2_13_interactive_users_null_is_a_finding if "6.2.13" in ids(set("/user_accounts/interactive_users", null))

test_6_2_13_interactive_users_wrong_type_is_a_finding if {
	every bad in [true, false, "", "none", 0, {}, {"alice": {}}] {
		"6.2.13" in ids(set("/user_accounts/interactive_users", bad))
	}
}

test_6_2_13_interactive_users_good_value_passes if {
	every ok in [[], [alice]] {
		not "6.2.13" in ids(set("/user_accounts/interactive_users", ok))
	}
}

test_6_2_13_interactive_users_missing_evidence_is_named if {
	findings(drop("/user_accounts/interactive_users"), "6.2.13") == {"evidence missing — user_accounts.interactive_users not collected (a list is required, empty when the host has none)"}
}

test_6_2_13_entry_that_is_not_an_object_is_a_finding if {
	every bad in ["alice", true, null, 1, [], ["alice"]] {
		"6.2.13" in ids(with_user(bad))
	}
}

# ── 6.2.12 one account ──

test_6_2_12_entry_field_missing_is_a_finding if {
	every field in ["username", "home_owner", "home_mode_octal"] {
		"6.2.12" in ids(with_user(object.remove(alice, [field])))
	}
	"6.2.12" in ids(with_user(object.remove(alice, ["username", "home_owner"])))
}

test_6_2_12_entry_field_null_is_a_finding if {
	every field in ["username", "home_owner", "home_mode_octal"] {
		"6.2.12" in ids(with_user(object.union(alice, {field: null})))
	}

	# null == null is true: an account with no name and no owner is not "owned by the user"
	"6.2.12" in ids(with_user(object.union(alice, {"username": null, "home_owner": null})))
}

test_6_2_12_entry_field_wrong_type_is_a_finding if {
	every bad in [true, 0, "", [], {}] {
		"6.2.12" in ids(with_user(object.union(alice, {"username": bad, "home_owner": bad})))
	}
	every bad in [true, null, "", "rwxr-x---", [], {}] {
		"6.2.12" in ids(with_user(object.union(alice, {"home_mode_octal": bad})))
	}
}

# the finding text used fields the check does not read; without them the finding was dropped
test_6_2_12_finding_survives_missing_text_fields if {
	u := {"username": "alice", "home_owner": "alice", "home_mode_octal": "0777"}
	findings(with_user(u), "6.2.12") == {"User alice home directory not collected: mode=0777 owner=alice"}
}

test_6_2_12_good_entry_passes if {
	not "6.2.12" in ids(with_user(alice))
	not "6.2.12" in ids(with_user(object.union(alice, {"home_mode_octal": "0700"})))
}

# ── 6.2.13 one account ──

dot_file_keys := ["group_writable_dot_files", "world_writable_dot_files"]

test_6_2_13_entry_field_missing_is_a_finding if {
	every key in dot_file_keys {
		"6.2.13" in ids(with_user(object.remove(alice, [key])))
	}
}

test_6_2_13_entry_field_null_is_a_finding if {
	every key in dot_file_keys {
		"6.2.13" in ids(with_user(object.union(alice, {key: null})))
	}
}

test_6_2_13_entry_field_wrong_type_is_a_finding if {
	every key in dot_file_keys {
		every bad in [true, false, "", "none", 0, {}] {
			"6.2.13" in ids(with_user(object.union(alice, {key: bad})))
		}
	}
}

test_6_2_13_listed_dot_file_is_a_finding if {
	every key in dot_file_keys {
		"6.2.13" in ids(with_user(object.union(alice, {key: [".bashrc"]})))
	}
}

test_6_2_13_good_entry_passes if not "6.2.13" in ids(with_user(alice))

test_6_2_13_missing_finding_names_the_gap if {
	u := object.remove(alice, ["username", "world_writable_dot_files"])
	findings(with_user(u), "6.2.13") == {"User not collected has writable dot files: group_writable=[] world_writable=not collected (each should be a list, empty when there are none)"}
}
