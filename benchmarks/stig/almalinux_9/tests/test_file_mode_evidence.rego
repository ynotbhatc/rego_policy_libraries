package stig.almalinux_9.file_mode_evidence_test

import rego.v1

# Hand-written (not generated). A file mode is read from a string of octal digits only ("0644", "644", "600").
# The JSON number 644 used to be printed as "644" and read as octal 644 (Not_a_Finding), while a collector that
# sends the stat mode as a number sends 420 for the same file. A number, any other non-string and text that is
# not octal digits leave the rule Open.

test_mode_helpers_read_strings_only if {
	data.stig.almalinux_9.file_permissions.mode_within("0644", "0644")
	data.stig.almalinux_9.file_permissions.mode_within("644", "0644")
	data.stig.almalinux_9.file_permissions.mode_within("600", "0644")
	not data.stig.almalinux_9.file_permissions.mode_within("0664", "0644")
	not data.stig.almalinux_9.file_permissions.mode_within(644, "0644")
	not data.stig.almalinux_9.file_permissions.mode_within(420, "0644")
	not data.stig.almalinux_9.file_permissions.mode_within(0, "0644")
	not data.stig.almalinux_9.file_permissions.mode_within(true, "0644")
	not data.stig.almalinux_9.file_permissions.mode_within(["0644"], "0644")
	not data.stig.almalinux_9.file_permissions.mode_within("rw-r--r--", "0644")
	not data.stig.almalinux_9.file_permissions.mode_within("9", "0644")
	not data.stig.almalinux_9.file_permissions.mode_within("", "0644")
}

# ALMA-09-013220: file_permissions.etc_group.mode, 0644 or stricter
fact(v) := {"file_permissions": {"etc_group": {"mode": v}}}

status(i) := v if {
	v := data.stig.almalinux_9.file_permissions.status_alma_09_013220 with input as i
}

detail(i) := v if {
	v := data.stig.almalinux_9.file_permissions.detail_alma_09_013220 with input as i
}

test_alma_09_013220_number_644_is_open if {
	status(fact(644)) == "Open"
	startswith(detail(fact(644)), "ALMA-09-013220: check failed — ")
}

test_alma_09_013220_number_420_is_open if {
	status(fact(420)) == "Open"
	startswith(detail(fact(420)), "ALMA-09-013220: check failed — ")
}

test_alma_09_013220_other_unreadable_values_are_open if {
	every bad in [0, 600, true, ["0644"], {"mode": "0644"}, "rw-r--r--", "9", "", "06440"] {
		status(fact(bad)) == "Open"
	}
}

test_alma_09_013220_string_0644_or_stricter_is_not_a_finding if {
	every good in ["0644", "644", "0600", "600"] {
		status(fact(good)) == "Not_a_Finding"
	}
}

test_alma_09_013220_string_beyond_0644_is_open if {
	every weak in ["0664", "0646", "0645", "0777"] {
		status(fact(weak)) == "Open"
		startswith(detail(fact(weak)), "ALMA-09-013220: check failed — ")
	}
}

test_alma_09_013220_missing_or_null_is_open_with_evidence_missing if {
	every i in [{}, fact(null), {"file_permissions": {"etc_group": {}}}] {
		status(i) == "Open"
		startswith(detail(i), "ALMA-09-013220: evidence missing — ")
	}
}
