package cis.rhel_10.numbers_as_text_test

import rego.v1

import data.cis.rhel_10.all_pass_fixture_test.fixture_compliant as good

# A numeric fact may be sent as a JSON number or as the plain decimal text of it (an Ansible template sends "365" for
# 365): the shared rule fnum() / number_of(). Every whole number a section reads is tried at -1, 0, 1, and at its
# value in the all-pass host (most sit at the limit) and the values beside it, one test per fact, as a number and as text; the findings must be the same.
# The facts of a section (for auditd, whose rule lists are long, the number alone) are the top-level keys its recommendations read (the generator's list of input paths per
# recommendation); a new numeric fact below them is covered by the walk.

pointer(p) := concat("", [concat("", ["/", replace(replace(sprintf("%v", [k]), "~", "~0"), "/", "~1")]) | some k in p])

thresholds(v) := {-1, 0, 1, v - 1, v, v + 1}

replaced_at(facts, p, x) := json.patch(facts, [{"op": "replace", "path": pointer(p), "value": x}])

test_numbers_as_text_module_0 if {
	facts := json.filter(good, ["ansible_facts", "ipv6"])
	v := 5
	every x in thresholds(v) {
		n := {m | some m in data.cis.rhel_10.violations with input as replaced_at(facts, ["ansible_facts", "pam_config", "faillock", "deny"], x)}
		s := {m | some m in data.cis.rhel_10.violations with input as replaced_at(facts, ["ansible_facts", "pam_config", "faillock", "deny"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_module_1 if {
	facts := json.filter(good, ["ansible_facts", "ipv6"])
	v := 900
	every x in thresholds(v) {
		n := {m | some m in data.cis.rhel_10.violations with input as replaced_at(facts, ["ansible_facts", "pam_config", "faillock", "unlock_time"], x)}
		s := {m | some m in data.cis.rhel_10.violations with input as replaced_at(facts, ["ansible_facts", "pam_config", "faillock", "unlock_time"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_module_2 if {
	facts := json.filter(good, ["ansible_facts", "ipv6"])
	v := 4
	every x in thresholds(v) {
		n := {m | some m in data.cis.rhel_10.violations with input as replaced_at(facts, ["ansible_facts", "pam_config", "pwquality", "minclass"], x)}
		s := {m | some m in data.cis.rhel_10.violations with input as replaced_at(facts, ["ansible_facts", "pam_config", "pwquality", "minclass"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_module_3 if {
	facts := json.filter(good, ["ansible_facts", "ipv6"])
	v := 14
	every x in thresholds(v) {
		n := {m | some m in data.cis.rhel_10.violations with input as replaced_at(facts, ["ansible_facts", "pam_config", "pwquality", "minlen"], x)}
		s := {m | some m in data.cis.rhel_10.violations with input as replaced_at(facts, ["ansible_facts", "pam_config", "pwquality", "minlen"], format_int(x, 10))}
		n == s
	}
}

test_numbers_as_text_module_4 if {
	facts := json.filter(good, ["ansible_facts", "ipv6"])
	v := 900
	every x in thresholds(v) {
		n := {m | some m in data.cis.rhel_10.violations with input as replaced_at(facts, ["ansible_facts", "shell_timeout"], x)}
		s := {m | some m in data.cis.rhel_10.violations with input as replaced_at(facts, ["ansible_facts", "shell_timeout"], format_int(x, 10))}
		n == s
	}
}
