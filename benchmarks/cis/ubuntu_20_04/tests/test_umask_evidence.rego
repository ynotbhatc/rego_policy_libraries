package cis_ubuntu_20_04.umask_evidence_test

import rego.v1

# Issue #430. A umask is read from a string of octal digits only. The JSON number 27 used to be printed as "27"
# and read as octal 027, although decimal 27 is octal 033. A number, any other non-string and text that is no
# umask are evidence the check cannot read: an "evidence invalid" finding, never a pass.

findings(v) := {m |
	some m in data.cis_ubuntu_20_04.pam.account_violations with input as {"pam": {"default_umask": v}}
	contains(m, "umask")
}

unreadable(got) := sprintf(
	"CIS 5.5.x: evidence invalid — pam.default_umask cannot be read as a umask (got %s): send a string of octal digits such as \"027\"; a JSON number is not read as octal",
	[got],
)

test_umask_helper_reads_strings_only if {
	data.cis_ubuntu_20_04.pam.umask_ok("027")
	data.cis_ubuntu_20_04.pam.umask_ok("0077")
	not data.cis_ubuntu_20_04.pam.umask_ok("022")
	not data.cis_ubuntu_20_04.pam.umask_ok(27)
	not data.cis_ubuntu_20_04.pam.umask_ok(23)
	not data.cis_ubuntu_20_04.pam.umask_readable(27)
	not data.cis_ubuntu_20_04.pam.umask_readable("abc")
	data.cis_ubuntu_20_04.pam.umask_readable("022")
}

test_default_umask_number_27_is_unreadable_not_a_pass if {
	findings(27) == {unreadable("number 27")}
}

test_default_umask_other_unreadable_values_are_not_a_pass if {
	every bad in [23, 77, 0, true, false, ["027"], "abc", "false", "028", "u=rwx,g=rx,o="] {
		findings(bad) == {unreadable(sprintf("%s %s", [type_name(bad), json.marshal(bad)]))}
	}
}

test_default_umask_string_027_or_stricter_passes if {
	every good in ["027", "0027", "077", "0077"] {
		count(findings(good)) == 0
	}
}

test_default_umask_string_022_is_flagged if {
	findings("022") == {"CIS 5.5.x: Default umask is 022, should be 027 or more restrictive"}
	findings("0022") == {"CIS 5.5.x: Default umask is 0022, should be 027 or more restrictive"}
}

test_default_umask_missing_is_evidence_missing if {
	vs := data.cis_ubuntu_20_04.pam.account_violations with input as {"pam": {}}
	"CIS 5.5.x: evidence missing — pam.default_umask not collected" in vs
	count({m | some m in vs; contains(m, "Default umask")}) == 0
}
