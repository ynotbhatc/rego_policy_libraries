package cis_ubuntu_20_04.numbers_as_text_test

import rego.v1

import data.cis_ubuntu_20_04.all_pass_fixture_test.fixture_compliant as good

# A numeric fact may be sent as a JSON number or as the plain decimal text of it (an Ansible template sends "365" for
# 365): the shared rule fnum() / number_of(). Every whole number a section reads is tried at -1, 0, 1, and at its
# value in the all-pass host (most sit at the limit) and the values beside it, one test per fact, as a number and as text; the findings must be the same.
# The facts of a section (for auditd, whose rule lists are long, the number alone) are the top-level keys its recommendations read (the generator's list of input paths per
# recommendation); a new numeric fact below them is covered by the walk.

pointer(p) := concat("", [concat("", ["/", replace(replace(sprintf("%v", [k]), "~", "~0"), "/", "~1")]) | some k in p])

thresholds(v) := {-1, 0, 1, v - 1, v, v + 1}

replaced_at(facts, p, x) := json.patch(facts, [{"op": "replace", "path": pointer(p), "value": x}])

test_numbers_as_text_apparmor_0 if {
	facts := json.filter(good, ["apparmor"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "complain_profiles"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "complain_profiles"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_apparmor_1 if {
	facts := json.filter(good, ["apparmor"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "unloaded_profiles"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.apparmor.violations with input as replaced_at(facts, ["apparmor", "unloaded_profiles"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_boot_security_0 if {
	facts := json.filter(good, ["aide", "apparmor", "grub", "process_hardening"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.boot_security.violations with input as replaced_at(facts, ["apparmor", "complain_profiles"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.boot_security.violations with input as replaced_at(facts, ["apparmor", "complain_profiles"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_boot_security_1 if {
	facts := json.filter(good, ["aide", "apparmor", "grub", "process_hardening"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.boot_security.violations with input as replaced_at(facts, ["apparmor", "unloaded_profiles"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.boot_security.violations with input as replaced_at(facts, ["apparmor", "unloaded_profiles"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_file_permissions_0 if {
	facts := json.filter(good, ["critical_files", "sgid_files", "ssh_private_keys", "suid_files", "ungrouped_files", "unowned_files", "world_writable"])
	v := 8
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.file_permissions.violations with input as replaced_at(facts, ["sgid_files", "count"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.file_permissions.violations with input as replaced_at(facts, ["sgid_files", "count"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_file_permissions_1 if {
	facts := json.filter(good, ["critical_files", "sgid_files", "ssh_private_keys", "suid_files", "ungrouped_files", "unowned_files", "world_writable"])
	v := 12
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.file_permissions.violations with input as replaced_at(facts, ["suid_files", "total_count"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.file_permissions.violations with input as replaced_at(facts, ["suid_files", "total_count"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_file_permissions_2 if {
	facts := json.filter(good, ["critical_files", "sgid_files", "ssh_private_keys", "suid_files", "ungrouped_files", "unowned_files", "world_writable"])
	v := 1
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.file_permissions.violations with input as replaced_at(facts, ["suid_files", "unknown_count"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.file_permissions.violations with input as replaced_at(facts, ["suid_files", "unknown_count"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_file_permissions_3 if {
	facts := json.filter(good, ["critical_files", "sgid_files", "ssh_private_keys", "suid_files", "ungrouped_files", "unowned_files", "world_writable"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.file_permissions.violations with input as replaced_at(facts, ["ungrouped_files", "count"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.file_permissions.violations with input as replaced_at(facts, ["ungrouped_files", "count"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_file_permissions_4 if {
	facts := json.filter(good, ["critical_files", "sgid_files", "ssh_private_keys", "suid_files", "ungrouped_files", "unowned_files", "world_writable"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.file_permissions.violations with input as replaced_at(facts, ["unowned_files", "count"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.file_permissions.violations with input as replaced_at(facts, ["unowned_files", "count"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_file_permissions_5 if {
	facts := json.filter(good, ["critical_files", "sgid_files", "ssh_private_keys", "suid_files", "ungrouped_files", "unowned_files", "world_writable"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.file_permissions.violations with input as replaced_at(facts, ["world_writable", "count"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.file_permissions.violations with input as replaced_at(facts, ["world_writable", "count"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_initial_setup_0 if {
	facts := json.filter(good, ["initial_setup"])
	v := 600
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.initial_setup.violations with input as replaced_at(facts, ["initial_setup", "gdm_idle_delay"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.initial_setup.violations with input as replaced_at(facts, ["initial_setup", "gdm_idle_delay"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_initial_setup_1 if {
	facts := json.filter(good, ["initial_setup"])
	v := 5
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.initial_setup.violations with input as replaced_at(facts, ["initial_setup", "gdm_lock_delay"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.initial_setup.violations with input as replaced_at(facts, ["initial_setup", "gdm_lock_delay"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_logging_0 if {
	facts := json.filter(good, ["excessive_permissions", "journald", "log_file_permissions", "logrotate", "require_remote_logging", "rsyslog"])
	v := 6
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.logging.violations with input as replaced_at(facts, ["rsyslog", "logging_rules_count"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.logging.violations with input as replaced_at(facts, ["rsyslog", "logging_rules_count"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_network_0 if {
	facts := json.filter(good, ["firewall", "ip_forwarding", "ipv6", "require_ipv6_disabled", "sysctl_parameters", "wireless_interfaces"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.network.violations with input as replaced_at(facts, ["ip_forwarding", "ipv4_forwarding"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.network.violations with input as replaced_at(facts, ["ip_forwarding", "ipv4_forwarding"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_network_1 if {
	facts := json.filter(good, ["firewall", "ip_forwarding", "ipv6", "require_ipv6_disabled", "sysctl_parameters", "wireless_interfaces"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.network.violations with input as replaced_at(facts, ["ip_forwarding", "ipv6_forwarding"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.network.violations with input as replaced_at(facts, ["ip_forwarding", "ipv6_forwarding"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_0 if {
	facts := json.filter(good, ["pam"])
	v := 5
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.pam.violations with input as replaced_at(facts, ["pam", "faillock_deny"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.pam.violations with input as replaced_at(facts, ["pam", "faillock_deny"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_1 if {
	facts := json.filter(good, ["pam"])
	v := 900
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.pam.violations with input as replaced_at(facts, ["pam", "faillock_unlock_time"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.pam.violations with input as replaced_at(facts, ["pam", "faillock_unlock_time"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_2 if {
	facts := json.filter(good, ["pam"])
	v := 30
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.pam.violations with input as replaced_at(facts, ["pam", "inactive_days"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.pam.violations with input as replaced_at(facts, ["pam", "inactive_days"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_3 if {
	facts := json.filter(good, ["pam"])
	v := 365
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.pam.violations with input as replaced_at(facts, ["pam", "pass_max_days"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.pam.violations with input as replaced_at(facts, ["pam", "pass_max_days"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_4 if {
	facts := json.filter(good, ["pam"])
	v := 1
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.pam.violations with input as replaced_at(facts, ["pam", "pass_min_days"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.pam.violations with input as replaced_at(facts, ["pam", "pass_min_days"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_5 if {
	facts := json.filter(good, ["pam"])
	v := 7
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.pam.violations with input as replaced_at(facts, ["pam", "pass_warn_age"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.pam.violations with input as replaced_at(facts, ["pam", "pass_warn_age"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_6 if {
	facts := json.filter(good, ["pam"])
	v := 24
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.pam.violations with input as replaced_at(facts, ["pam", "remember_count"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.pam.violations with input as replaced_at(facts, ["pam", "remember_count"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_7 if {
	facts := json.filter(good, ["pam"])
	v := 900
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.pam.violations with input as replaced_at(facts, ["pam", "tmout_value"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.pam.violations with input as replaced_at(facts, ["pam", "tmout_value"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_sudo_0 if {
	facts := json.filter(good, ["sudo"])
	v := 15
	every x in thresholds(v) {
		n := {m | some m in data.cis_ubuntu_20_04.sudo.violations with input as replaced_at(facts, ["sudo", "timestamp_timeout"], x)}
		s := {m | some m in data.cis_ubuntu_20_04.sudo.violations with input as replaced_at(facts, ["sudo", "timestamp_timeout"], format_int(x, 10))}
		n == s
	}
}
