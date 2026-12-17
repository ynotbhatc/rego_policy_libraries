package cis_rhel9.user_accounts_validation_file_mode_evidence_test

import rego.v1

# A file mode is read from a string of octal digits only ("0750", "750"). The JSON number 750 used to be printed
# as "750" and read as octal 750, while a collector that sends the stat mode as a number sends 488 for the same
# directory. A number, any other non-string and text that is not octal digits leave 6.2.12 failed, and the
# finding says the mode cannot be read.

user(mode) := {"user_accounts": {"interactive_users": [{
	"username": "alice", "home": "/home/alice", "home_mode": mode, "home_mode_octal": mode,
	"home_owner": "alice", "primary_group": "alice",
}]}}

findings(i) := {v.finding |
	some v in data.cis_rhel9.user_accounts_validation.violations with input as i
	v.control_id == "6.2.12"
}

unreadable(got) := sprintf(
	"User alice home directory /home/alice: evidence invalid — user_accounts.interactive_users[].home_mode_octal cannot be read as a file mode (got %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal",
	[got],
)

test_6_2_12_number_750_is_unreadable_not_a_pass if {
	findings(user(750)) == {unreadable("number 750")}
}

test_6_2_12_number_488_is_unreadable_not_a_pass if {
	findings(user(488)) == {unreadable("number 488")}
}

test_6_2_12_other_unreadable_values_are_not_a_pass if {
	every bad in [0, true, ["0750"], "rwxr-x---", "9", ""] {
		findings(user(bad)) == {unreadable(sprintf("%s %s", [type_name(bad), json.marshal(bad)]))}
	}
}

test_6_2_12_string_0750_or_stricter_passes if {
	every good in ["0750", "750", "0700", "700"] {
		count(findings(user(good))) == 0
	}
}

test_6_2_12_string_beyond_0750_is_reported_with_its_mode if {
	every weak in ["0755", "0770", "0751"] {
		findings(user(weak)) == {sprintf("User alice home directory /home/alice: mode=%s owner=alice", [weak])}
	}
}

# a missing or null mode fails as before, with the plain finding
test_6_2_12_missing_mode_is_not_a_pass if {
	every i in [user(null), json.remove(user("0750"), ["/user_accounts/interactive_users/0/home_mode_octal"])] {
		fs := findings(i)
		count(fs) == 1
		some f in fs
		not contains(f, "evidence invalid")
	}
}
