package cis_ubuntu_20_04.file_mode_evidence_test

import rego.v1

# Hand-written. A file mode is read from a string of octal digits only ("0644", "644", "600"). The JSON number 644
# used to be printed as "644" and read as octal 644, while a collector that sends the stat mode as a number sends
# 420 for the same file. A number, any other non-string and text that is not octal digits are evidence the check
# cannot read: an "evidence invalid" finding, never a pass.

unreadable(id, field, got) := sprintf(
	"%s: evidence invalid — %s cannot be read as a file mode (got %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal",
	[id, field, got],
)

got(v) := sprintf("%s %s", [type_name(v), json.marshal(v)])

test_mode_helpers_read_strings_only if {
	data.cis_ubuntu_20_04.initial_setup.mode_within("0644", "0644")
	data.cis_ubuntu_20_04.initial_setup.mode_within("600", "0644")
	not data.cis_ubuntu_20_04.initial_setup.mode_within("0664", "0644")
	not data.cis_ubuntu_20_04.initial_setup.mode_within(644, "0644")
	not data.cis_ubuntu_20_04.initial_setup.mode_within(420, "0644")
	data.cis_ubuntu_20_04.initial_setup.mode_unreadable(644)
	data.cis_ubuntu_20_04.initial_setup.mode_unreadable("rw-r--r--")
	data.cis_ubuntu_20_04.initial_setup.mode_unreadable("")
	not data.cis_ubuntu_20_04.initial_setup.mode_unreadable("0777")
	not data.cis_ubuntu_20_04.initial_setup.mode_unreadable(null)
}

# CIS 1.7.1: /etc/motd, 0644 or stricter (initial_setup.motd_mode: one fact)
motd(v) := {"initial_setup": {"motd_exists": true, "motd_mode": v, "motd_owner": "root", "motd_contains_sensitive_info": false}}

motd_findings(i) := {m |
	some m in data.cis_ubuntu_20_04.initial_setup.violations with input as i
	contains(m, "motd")
	not contains(m, "motd_owner")
}

test_motd_number_644_is_unreadable_not_a_pass if {
	motd_findings(motd(644)) == {unreadable("CIS 1.7.1", "initial_setup.motd_mode", "number 644")}
}

test_motd_number_420_is_unreadable_not_a_pass if {
	motd_findings(motd(420)) == {unreadable("CIS 1.7.1", "initial_setup.motd_mode", "number 420")}
}

test_motd_other_unreadable_values_are_not_a_pass if {
	every bad in [0, true, ["0644"], "rw-r--r--", "9", "", "06440"] {
		motd_findings(motd(bad)) == {unreadable("CIS 1.7.1", "initial_setup.motd_mode", got(bad))}
	}
}

test_motd_string_0644_or_stricter_passes if {
	every good in ["0644", "644", "0600", "600"] {
		count(motd_findings(motd(good))) == 0
	}
}

test_motd_string_beyond_0644_is_reported_with_its_mode if {
	every weak in ["0664", "0646", "0777"] {
		motd_findings(motd(weak)) == {sprintf("CIS 1.7.1: /etc/motd has mode %s, should be 0644", [weak])}
	}
}

test_motd_missing_mode_is_evidence_missing if {
	i := json.remove(motd("0644"), ["/initial_setup/motd_mode"])
	fs := motd_findings(i)
	count(fs) == 1
	some f in fs
	endswith(f, ": evidence missing — initial_setup.motd_mode not collected")
}

# as before this change: a null mode is reported by the control's own finding, not as a mode that was sent
test_motd_null_mode_is_not_a_pass if {
	fs := motd_findings(motd(null))
	count(fs) > 0
	every f in fs {
		not contains(f, "evidence invalid")
	}
}

# CIS 5.2.3: SSH public host keys, 0644 or stricter (ssh.public_key_files: a list)
keys(v) := {"ssh": {"public_key_files": [
	{"path": "/etc/ssh/ssh_host_rsa_key.pub", "mode": "0644"},
	{"path": "/etc/ssh/ssh_host_ed25519_key.pub", "mode": v},
]}}

key_findings(i) := {m |
	some m in data.cis_ubuntu_20_04.ssh.permission_violations with input as i
	startswith(m, "CIS 5.2.3: ")
}

test_public_key_numbers_are_unreadable_not_a_pass if {
	every bad in [644, 420, true, "rw-r--r--", "9", ""] {
		key_findings(keys(bad)) == {unreadable("CIS 5.2.3", "ssh.public_key_files[].mode", got(bad))}
	}
}

test_public_key_string_0644_or_stricter_passes if {
	every good in ["0644", "644", "0600"] {
		count(key_findings(keys(good))) == 0
	}
}

test_public_key_string_beyond_0644_is_reported_with_its_mode if {
	fs := key_findings(keys("0664"))
	count(fs) == 1
	some f in fs
	startswith(f, "CIS 5.2.3: SSH public host key /etc/ssh/ssh_host_ed25519_key.pub has mode 0664, should be 0644")
}

test_public_key_list_missing_is_evidence_missing if {
	key_findings({"ssh": {}}) == {"CIS 5.2.3: evidence missing — ssh.public_key_files not collected"}
}

# a row without a mode is still reported, as before
test_public_key_row_without_a_mode_is_not_a_pass if {
	count(key_findings(json.remove(keys("0644"), ["/ssh/public_key_files/1/mode"]))) > 0
}
