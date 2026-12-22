package cis_amazon_linux_2023.numbers_as_text_test

import rego.v1

import data.cis_amazon_linux_2023.all_pass_fixture_test.fixture_compliant as good

# A numeric fact may be sent as a JSON number or as the plain decimal text of it (an Ansible template sends "365" for
# 365): the shared rule fnum() / number_of(). Every whole number a section reads is tried at -1, 0, 1, and at its
# value in the all-pass host (most sit at the limit) and the values beside it, one test per fact, as a number and as text; the findings must be the same.
# The facts of a section (for auditd, whose rule lists are long, the number alone) are the top-level keys its recommendations read (the generator's list of input paths per
# recommendation); a new numeric fact below them is covered by the walk.

pointer(p) := concat("", [concat("", ["/", replace(replace(sprintf("%v", [k]), "~", "~0"), "/", "~1")]) | some k in p])

thresholds(v) := {-1, 0, 1, v - 1, v, v + 1}

replaced_at(facts, p, x) := json.patch(facts, [{"op": "replace", "path": pointer(p), "value": x}])

test_numbers_as_text_pam_0 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 30
	every x in thresholds(v) {
		n := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["pam", "inactive_days"], x)}
		s := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["pam", "inactive_days"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_1 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 365
	every x in thresholds(v) {
		n := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["pam", "pass_max_days"], x)}
		s := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["pam", "pass_max_days"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_2 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 1
	every x in thresholds(v) {
		n := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["pam", "pass_min_days"], x)}
		s := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["pam", "pass_min_days"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_3 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 7
	every x in thresholds(v) {
		n := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["pam", "pass_warn_age"], x)}
		s := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["pam", "pass_warn_age"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_4 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["pam", "root_gid"], x)}
		s := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["pam", "root_gid"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_5 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 900
	every x in thresholds(v) {
		n := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["pam", "tmout"], x)}
		s := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["pam", "tmout"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_6 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 30
	every x in thresholds(v) {
		n := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "inactive"], x)}
		s := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "inactive"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_7 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 19000
	every x in thresholds(v) {
		n := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "last_change"], x)}
		s := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "last_change"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_8 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 365
	every x in thresholds(v) {
		n := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "max_days"], x)}
		s := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "max_days"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_9 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 1
	every x in thresholds(v) {
		n := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "min_days"], x)}
		s := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "min_days"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_pam_10 if {
	facts := json.filter(good, ["pam", "user_group"])
	v := 7
	every x in thresholds(v) {
		n := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "warn_days"], x)}
		s := {m | some m in data.cis_amazon_linux_2023.pam.violations with input as replaced_at(facts, ["user_group", "shadow_entries", 0, "warn_days"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_services_0 if {
	facts := json.filter(good, ["chronyd", "client_packages", "mta", "packages", "services", "x11"])
	v := 1
	every x in thresholds(v) {
		n := {m | some m in data.cis_amazon_linux_2023.services.violations with input as replaced_at(facts, ["chronyd", "pools_configured"], x)}
		s := {m | some m in data.cis_amazon_linux_2023.services.violations with input as replaced_at(facts, ["chronyd", "pools_configured"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_services_1 if {
	facts := json.filter(good, ["chronyd", "client_packages", "mta", "packages", "services", "x11"])
	v := 0
	every x in thresholds(v) {
		n := {m | some m in data.cis_amazon_linux_2023.services.violations with input as replaced_at(facts, ["chronyd", "servers_configured"], x)}
		s := {m | some m in data.cis_amazon_linux_2023.services.violations with input as replaced_at(facts, ["chronyd", "servers_configured"], format_int(x, 10))}
		n == s
	}
}
