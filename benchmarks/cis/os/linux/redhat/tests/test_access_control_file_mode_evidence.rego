package cis.access_control_file_mode_evidence_test

import rego.v1

# A file mode is read from a string of octal digits only ("0600", "600"). The JSON number 600 used to be printed
# as "600" and read as octal 600, while a collector that sends the stat mode as a number sends 384 for the same
# file. This module reports booleans, not findings: a mode that is a number, any other non-string or text that is
# not octal digits leaves the check false.

crontab(mode) := {"file_permissions": {"/etc/crontab": {"mode": mode, "owner": "root", "group": "root"}}}

test_mode_helpers_read_strings_only if {
	data.cis.access_control.mode_within("0600", "0600")
	data.cis.access_control.mode_within("400", "0600")
	not data.cis.access_control.mode_within("0640", "0600")
	not data.cis.access_control.mode_within(600, "0600")
	not data.cis.access_control.mode_within(384, "0600")
	not data.cis.access_control.mode_readable(600)
	not data.cis.access_control.mode_readable("rw-------")
	not data.cis.access_control.mode_readable("")
}

test_crontab_string_0600_or_stricter_passes if {
	every good in ["0600", "600", "0400"] {
		data.cis.access_control.crontab_permissions with input as crontab(good)
	}
}

test_crontab_number_or_unreadable_mode_is_not_a_pass if {
	every bad in [600, 384, 0, true, ["0600"], "rw-------", "9", "", null] {
		not data.cis.access_control.crontab_permissions with input as crontab(bad)
	}
}

test_crontab_string_beyond_0600_is_not_a_pass if {
	every weak in ["0640", "0604", "0700"] {
		not data.cis.access_control.crontab_permissions with input as crontab(weak)
	}
}

test_crontab_missing_mode_is_not_a_pass if {
	not data.cis.access_control.crontab_permissions with input as {}
	not data.cis.access_control.crontab_permissions with input as json.remove(crontab("0600"), ["/file_permissions/~1etc~1crontab/mode"])
}

key(mode) := {"ssh_private_keys": ["/etc/ssh/k"], "file_permissions": {"/etc/ssh/k": {"mode": mode, "owner": "root", "group": "root"}}}

test_ssh_private_key_number_mode_is_not_a_pass if {
	data.cis.access_control.ssh_private_key_permissions with input as key("0600")
	not data.cis.access_control.ssh_private_key_permissions with input as key(600)
	not data.cis.access_control.ssh_private_key_permissions with input as key(384)
}
