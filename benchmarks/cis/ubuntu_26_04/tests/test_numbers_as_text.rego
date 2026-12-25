package cis_ubuntu_26_04.numbers_as_text_test

import rego.v1

import data.cis_ubuntu_26_04.all_pass_fixture_test.fixture_compliant as good

# A numeric fact may be sent as a JSON number or as the plain decimal text of it (an Ansible template sends "365" for
# 365): the shared rule fnum() / number_of(). Every whole number a section reads is tried at -1, 0, 1, and at its
# value in the all-pass host (most sit at the limit) and the values beside it, one test per fact, as a number and as text; the findings must be the same.
# The facts of a section (for auditd, whose rule lists are long, the number alone) are the top-level keys its recommendations read (the generator's list of input paths per
# recommendation); a new numeric fact below them is covered by the walk.

pointer(p) := concat("", [concat("", ["/", replace(replace(sprintf("%v", [k]), "~", "~0"), "/", "~1")]) | some k in p])

thresholds(v) := {-1, 0, 1, v - 1, v, v + 1}

replaced_at(facts, p, x) := json.patch(facts, [{"op": "replace", "path": pointer(p), "value": x}])

test_numbers_as_text_accounts_0 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 45
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["pam", "inactive_days"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["pam", "inactive_days"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_accounts_1 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 365
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["pam", "pass_max_days"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["pam", "pass_max_days"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_accounts_2 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 7
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["pam", "pass_warn_age"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["pam", "pass_warn_age"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_accounts_3 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 900
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["pam", "tmout"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["pam", "tmout"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_accounts_4 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 30
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "inactive"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "inactive"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_accounts_5 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 19000
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "last_change"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "last_change"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_accounts_6 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 365
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "max_days"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "max_days"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_accounts_7 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 7
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "warn_days"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "warn_days"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_accounts_8 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 19000
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 1, "last_change"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 1, "last_change"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_accounts_9 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 19000
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 2, "last_change"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 2, "last_change"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_accounts_10 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 1000
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["user_group", "uid_min"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.accounts.violations with input as replaced_at(facts, ["user_group", "uid_min"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_apparmor_0 if {
	facts := json.filter(good, ["apparmor", "boot_security", "packages", "services", "sysctl", "sysctl_persisted"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "processes", "unconfined"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "processes", "unconfined"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_apparmor_1 if {
	facts := json.filter(good, ["apparmor", "boot_security", "packages", "services", "sysctl", "sysctl_persisted"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "profiles", "complain"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "profiles", "complain"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_apparmor_2 if {
	facts := json.filter(good, ["apparmor", "boot_security", "packages", "services", "sysctl", "sysctl_persisted"])
	v := 34
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "profiles", "enforce"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "profiles", "enforce"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_apparmor_3 if {
	facts := json.filter(good, ["apparmor", "boot_security", "packages", "services", "sysctl", "sysctl_persisted"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "profiles", "kill"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "profiles", "kill"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_apparmor_4 if {
	facts := json.filter(good, ["apparmor", "boot_security", "packages", "services", "sysctl", "sysctl_persisted"])
	v := 34
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "profiles", "loaded"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "profiles", "loaded"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_apparmor_5 if {
	facts := json.filter(good, ["apparmor", "boot_security", "packages", "services", "sysctl", "sysctl_persisted"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "profiles", "prompt"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "profiles", "prompt"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_apparmor_6 if {
	facts := json.filter(good, ["apparmor", "boot_security", "packages", "services", "sysctl", "sysctl_persisted"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "profiles", "unconfined"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "profiles", "unconfined"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_gdm_0 if {
	facts := json.filter(good, ["initial_setup"])
	v := 900
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.gdm.violations with input as replaced_at(facts, ["initial_setup", "gdm_idle_delay"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.gdm.violations with input as replaced_at(facts, ["initial_setup", "gdm_idle_delay"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_gdm_1 if {
	facts := json.filter(good, ["initial_setup"])
	v := 5
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.gdm.violations with input as replaced_at(facts, ["initial_setup", "gdm_lock_delay"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.gdm.violations with input as replaced_at(facts, ["initial_setup", "gdm_lock_delay"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_time_sync_0 if {
	facts := json.filter(good, ["chronyd", "services", "timesyncd"])
	v := 2
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.time_sync.violations with input as replaced_at(facts, ["chronyd", "pools_configured"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.time_sync.violations with input as replaced_at(facts, ["chronyd", "pools_configured"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_time_sync_1 if {
	facts := json.filter(good, ["chronyd", "services", "timesyncd"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.time_sync.violations with input as replaced_at(facts, ["chronyd", "servers_configured"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.time_sync.violations with input as replaced_at(facts, ["chronyd", "servers_configured"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_user_group_0 if {
	facts := json.filter(good, ["user_group"])
	v := 30
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.user_group.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "inactive"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.user_group.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "inactive"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_user_group_1 if {
	facts := json.filter(good, ["user_group"])
	v := 19000
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.user_group.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "last_change"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.user_group.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "last_change"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_user_group_2 if {
	facts := json.filter(good, ["user_group"])
	v := 365
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.user_group.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "max_days"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.user_group.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "max_days"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_user_group_3 if {
	facts := json.filter(good, ["user_group"])
	v := 7
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.user_group.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "warn_days"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.user_group.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "warn_days"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_user_group_4 if {
	facts := json.filter(good, ["user_group"])
	v := 19000
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.user_group.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 1, "last_change"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.user_group.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 1, "last_change"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_user_group_5 if {
	facts := json.filter(good, ["user_group"])
	v := 19000
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_26_04.user_group.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 2, "last_change"], x)}
		s := {m | some m in data.cis_ubuntu_26_04.user_group.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 2, "last_change"], format_int(x, 10))}
		n == s
	}
}
