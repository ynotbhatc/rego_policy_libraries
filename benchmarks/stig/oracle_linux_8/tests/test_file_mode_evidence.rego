package stig.oracle_linux_8.file_mode_evidence_test

import rego.v1

# Hand-written (not generated). A file mode is read from a string of octal digits only ("0644", "644", "600").
# The JSON number 644 used to be printed as "644" and read as octal 644 (Not_a_Finding), while a collector that
# sends the stat mode as a number sends 420 for the same file. A number, any other non-string and text that is
# not octal digits leave the rule Open.

test_mode_helpers_read_strings_only if {
	data.stig.oracle_linux_8.file_permissions.mode_within("0644", "0644")
	data.stig.oracle_linux_8.file_permissions.mode_within("644", "0644")
	data.stig.oracle_linux_8.file_permissions.mode_within("600", "0644")
	not data.stig.oracle_linux_8.file_permissions.mode_within("0664", "0644")
	not data.stig.oracle_linux_8.file_permissions.mode_within(644, "0644")
	not data.stig.oracle_linux_8.file_permissions.mode_within(420, "0644")
	not data.stig.oracle_linux_8.file_permissions.mode_within(0, "0644")
	not data.stig.oracle_linux_8.file_permissions.mode_within(true, "0644")
	not data.stig.oracle_linux_8.file_permissions.mode_within(["0644"], "0644")
	not data.stig.oracle_linux_8.file_permissions.mode_within("rw-r--r--", "0644")
	not data.stig.oracle_linux_8.file_permissions.mode_within("9", "0644")
	not data.stig.oracle_linux_8.file_permissions.mode_within("", "0644")
}

# OL08-00-010730: local interactive user home directories, 0750 or stricter (a list)
homes(v) := {"file_permissions": {"home_dirs_uid_1000": [{"path": "/home/a", "mode": "0700"}, {"path": "/home/b", "mode": v}]}}

status(i) := v if {
	v := data.stig.oracle_linux_8.file_permissions.status_ol08_00_010730 with input as i
}

test_ol08_00_010730_numbers_are_open if {
	every bad in [750, 488, 0, true, ["0750"], "rwxr-x---", "9", ""] {
		status(homes(bad)) == "Open"
	}
}

test_ol08_00_010730_string_0750_or_stricter_is_not_a_finding if {
	every good in ["0750", "750", "0700", "700"] {
		status(homes(good)) == "Not_a_Finding"
	}
}

test_ol08_00_010730_string_beyond_0750_is_open if {
	every weak in ["0755", "0770", "0751"] {
		status(homes(weak)) == "Open"
	}
}

test_ol08_00_010730_missing_list_or_row_without_a_mode_is_open if {
	status({}) == "Open"
	status({"file_permissions": {"home_dirs_uid_1000": [{"path": "/home/a"}]}}) == "Open"
	status(homes(null)) == "Open"
}
