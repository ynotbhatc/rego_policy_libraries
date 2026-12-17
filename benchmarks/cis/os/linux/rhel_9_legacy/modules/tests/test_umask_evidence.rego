package cis_rhel9.pam_validation_umask_evidence_test

import rego.v1

# Issue #430. A umask is read from a string of octal digits only. The JSON number 27 used to be printed as "27"
# and read as octal 027, although decimal 27 is octal 033. A number, any other non-string, text that is no umask
# and a missing value all leave 5.2.14 failed, and the finding says which.

finding(i) := {v.finding |
	some v in data.cis_rhel9.pam_validation.violations with input as i
	v.control_id == "5.2.14"
}

umask(v) := {"pam": {"default_umask": v}}

unreadable(got) := sprintf(
	"evidence invalid — pam.default_umask cannot be read as a umask (got %s): send a string of octal digits such as \"027\"; a JSON number is not read as octal",
	[got],
)

test_5_2_14_number_27_is_unreadable_not_a_pass if {
	not data.cis_rhel9.pam_validation.validate_umask with input as umask(27)
	finding(umask(27)) == {unreadable("number 27")}
}

test_5_2_14_other_unreadable_values_are_not_a_pass if {
	every bad in [23, 77, 0, true, false, ["027"], "abc", "028"] {
		finding(umask(bad)) == {unreadable(sprintf("%s %s", [type_name(bad), json.marshal(bad)]))}
	}
}

test_5_2_14_string_027_or_stricter_passes if {
	every good in ["027", "0027", "077", "0077"] {
		count(finding(umask(good))) == 0
	}
}

test_5_2_14_string_022_is_flagged if {
	finding(umask("022")) == {"Default umask: 022 (should be 027 or more restrictive)"}
}

# before the fix a missing or null value produced no 5.2.14 finding at all
test_5_2_14_missing_or_null_is_evidence_missing if {
	every i in [{}, {"pam": {}}, umask(null)] {
		finding(i) == {"evidence missing — pam.default_umask not collected"}
	}
}
