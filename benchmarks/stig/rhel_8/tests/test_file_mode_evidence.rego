package stig.rhel_8.file_mode_evidence_test

import rego.v1

# Hand-written (not generated). A file mode is read from a string of octal digits only ("0644", "644", "600").
# The JSON number 644 used to be printed as "644" and read as octal 644 (Not_a_Finding), while a collector that
# sends the stat mode as a number sends 420 for the same file. A number, any other non-string and text that is
# not octal digits leave the rule Open.

test_mode_helpers_read_strings_only if {
	data.stig.rhel_8.file_permissions.mode_within("0644", "0644")
	data.stig.rhel_8.file_permissions.mode_within("644", "0644")
	data.stig.rhel_8.file_permissions.mode_within("600", "0644")
	not data.stig.rhel_8.file_permissions.mode_within("0664", "0644")
	not data.stig.rhel_8.file_permissions.mode_within(644, "0644")
	not data.stig.rhel_8.file_permissions.mode_within(420, "0644")
	not data.stig.rhel_8.file_permissions.mode_within(0, "0644")
	not data.stig.rhel_8.file_permissions.mode_within(true, "0644")
	not data.stig.rhel_8.file_permissions.mode_within(["0644"], "0644")
	not data.stig.rhel_8.file_permissions.mode_within("rw-r--r--", "0644")
	not data.stig.rhel_8.file_permissions.mode_within("9", "0644")
	not data.stig.rhel_8.file_permissions.mode_within("", "0644")
}
