package cis_amazon_linux_2023.file_mode_evidence_test

import rego.v1

# Hand-written (not generated). A file mode is read from a string of octal digits only ("0644", "644", "600").
# The JSON number 644 used to be printed as "644" and read as octal 644, while a collector that sends the stat mode
# as a number sends 420 for the same file. A number, any other non-string and text that is not octal digits are
# evidence the check cannot read: an "evidence invalid" finding, never a pass.

unreadable(id, field, got) := sprintf(
	"%s: evidence invalid — %s cannot be read as a file mode (got %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal",
	[id, field, got],
)

got(v) := sprintf("%s %s", [type_name(v), json.marshal(v)])

test_mode_helpers_read_strings_only if {
	data.cis_amazon_linux_2023.initial_setup.mode_within("0644", "0644")
	data.cis_amazon_linux_2023.initial_setup.mode_within("644", "0644")
	data.cis_amazon_linux_2023.initial_setup.mode_within("600", "0644")
	not data.cis_amazon_linux_2023.initial_setup.mode_within("0664", "0644")
	not data.cis_amazon_linux_2023.initial_setup.mode_within(644, "0644")
	not data.cis_amazon_linux_2023.initial_setup.mode_within(420, "0644")
	not data.cis_amazon_linux_2023.initial_setup.mode_within(0, "0644")
	not data.cis_amazon_linux_2023.initial_setup.mode_within(true, "0644")
	not data.cis_amazon_linux_2023.initial_setup.mode_within(["0644"], "0644")
	data.cis_amazon_linux_2023.initial_setup.mode_readable("0777")
	data.cis_amazon_linux_2023.initial_setup.mode_readable("7")
	not data.cis_amazon_linux_2023.initial_setup.mode_readable(644)
	not data.cis_amazon_linux_2023.initial_setup.mode_readable("rw-r--r--")
	not data.cis_amazon_linux_2023.initial_setup.mode_readable("9")
	not data.cis_amazon_linux_2023.initial_setup.mode_readable("")
	not data.cis_amazon_linux_2023.initial_setup.mode_readable("06440")
}

# 1.7.4: /etc/motd, 0644 or stricter (initial_setup.motd_mode: one fact)
motd(v) := {"initial_setup": {"motd_exists": true, "motd_mode": v, "motd_owner": "root", "motd_group": "root"}}

motd_findings(i) := {v |
	some v in data.cis_amazon_linux_2023.initial_setup.violations with input as i
	startswith(v, "1.7.4: ")
}

test_1_7_4_number_644_is_unreadable_not_a_pass if {
	i := motd(644)
	not data.cis_amazon_linux_2023.initial_setup.p_1_7_4 with input as i
	motd_findings(i) == {unreadable("1.7.4", "initial_setup.motd_mode", "number 644")}
}

test_1_7_4_number_420_is_unreadable_not_a_pass if {
	i := motd(420)
	not data.cis_amazon_linux_2023.initial_setup.p_1_7_4 with input as i
	motd_findings(i) == {unreadable("1.7.4", "initial_setup.motd_mode", "number 420")}
}

test_1_7_4_other_unreadable_values_are_not_a_pass if {
	every bad in [0, 600, 0.5, true, ["0644"], {"mode": "0644"}, "rw-r--r--", "9", "", "0o", "06440", "-rw-r--r--"] {
		i := motd(bad)
		not data.cis_amazon_linux_2023.initial_setup.p_1_7_4 with input as i
		motd_findings(i) == {unreadable("1.7.4", "initial_setup.motd_mode", got(bad))}
	}
}

test_1_7_4_string_0644_or_stricter_passes if {
	every good in ["0644", "644", "0600", "600", "0444", "0o644", "0"] {
		i := motd(good)
		data.cis_amazon_linux_2023.initial_setup.p_1_7_4 with input as i
		count(motd_findings(i)) == 0
	}
}

test_1_7_4_string_beyond_0644_is_not_met if {
	every weak in ["0664", "664", "0646", "0645", "0744", "0777", "1644"] {
		i := motd(weak)
		not data.cis_amazon_linux_2023.initial_setup.p_1_7_4 with input as i
		fs := motd_findings(i)
		count(fs) == 1
		some f in fs
		startswith(f, "1.7.4: not met — ")
	}
}

test_1_7_4_missing_or_null_is_evidence_missing if {
	every i in [{}, motd(null), json.remove(motd("0644"), ["/initial_setup/motd_mode"])] {
		not data.cis_amazon_linux_2023.initial_setup.p_1_7_4 with input as i
		fs := motd_findings(i)
		count(fs) == 1
		some f in fs
		startswith(f, "1.7.4: evidence missing — ")
	}
}

# a mode the decision did not need never turns a pass into a finding: the file does not exist
test_1_7_4_unreadable_mode_of_an_absent_file_is_not_a_finding if {
	i := {"initial_setup": {"motd_exists": false, "motd_mode": 644}}
	data.cis_amazon_linux_2023.initial_setup.p_1_7_4 with input as i
	count(motd_findings(i)) == 0
}

# 6.1.1: /etc/passwd, 0644 or stricter (critical_files.analysis: one entry of a list)
passwd(v) := {"critical_files": {"analysis": [
	{"file": "/etc/other", "exists": true, "actual_mode": "0644", "actual_owner": "root", "actual_group": "root"},
	{"file": "/etc/passwd", "exists": true, "actual_mode": v, "actual_owner": "root", "actual_group": "root"},
]}}

passwd_findings(i) := {v |
	some v in data.cis_amazon_linux_2023.file_permissions.violations with input as i
	startswith(v, "6.1.1: ")
}

test_6_1_1_numbers_are_unreadable_not_a_pass if {
	every bad in [644, 420, 0, true, ["0644"], "rw-r--r--", "9", ""] {
		i := passwd(bad)
		not data.cis_amazon_linux_2023.file_permissions.p_6_1_1 with input as i
		passwd_findings(i) == {unreadable("6.1.1", "critical_files.analysis[/etc/passwd].actual_mode", got(bad))}
	}
}

test_6_1_1_string_0644_or_stricter_passes if {
	every good in ["0644", "644", "0600"] {
		i := passwd(good)
		data.cis_amazon_linux_2023.file_permissions.p_6_1_1 with input as i
		count(passwd_findings(i)) == 0
	}
}

test_6_1_1_string_beyond_0644_is_not_met if {
	every weak in ["0664", "0646", "0777"] {
		i := passwd(weak)
		not data.cis_amazon_linux_2023.file_permissions.p_6_1_1 with input as i
		fs := passwd_findings(i)
		count(fs) == 1
		some f in fs
		startswith(f, "6.1.1: not met — ")
	}
}

# another entry's mode is not this control's evidence
test_6_1_1_unreadable_mode_of_another_file_is_not_a_finding if {
	i := json.patch(passwd("0644"), [{"op": "replace", "path": "/critical_files/analysis/0/actual_mode", "value": 644}])
	data.cis_amazon_linux_2023.file_permissions.p_6_1_1 with input as i
	count(passwd_findings(i)) == 0
}

test_6_1_1_missing_entry_is_evidence_missing if {
	every i in [{}, {"critical_files": {"analysis": [{"file": "/etc/other", "exists": true, "actual_mode": "0644", "actual_owner": "root", "actual_group": "root"}]}}] {
		not data.cis_amazon_linux_2023.file_permissions.p_6_1_1 with input as i
		fs := passwd_findings(i)
		count(fs) == 1
		some f in fs
		startswith(f, "6.1.1: evidence missing — ")
	}
}

# an entry without a mode, or with a null one, is still not a pass
test_6_1_1_entry_without_a_mode_is_not_a_pass if {
	every i in [passwd(null), json.remove(passwd("0644"), ["/critical_files/analysis/1/actual_mode"])] {
		not data.cis_amazon_linux_2023.file_permissions.p_6_1_1 with input as i
		count(passwd_findings(i)) == 1
	}
}
