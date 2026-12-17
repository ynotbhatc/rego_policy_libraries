package cis.rhel_10_file_mode_evidence_test

import rego.v1

# A file mode is read from a string of octal digits only ("0600", "600"). The JSON number 600 used to be printed
# as "600" and read as octal 600, while a collector that sends the stat mode as a number sends 384 for the same
# file. A number, any other non-string and text that is not octal digits are evidence the check cannot read: the
# control fails and an "evidence invalid" finding says why.

grub(mode) := {"ansible_facts": {"grub_config": {"owner": "root", "group": "root", "mode": mode}}}

plain := "UNMAPPED-RHEL10-1.2: grub config must be secure (root:root, mode 0600 or stricter)"

unreadable(id, fact, got) := sprintf(
	"%s: evidence invalid — %s cannot be read as a file mode (got %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal",
	[id, fact, got],
)

grub_findings(i) := {v |
	some v in data.cis.rhel_10.violations with input as i
	startswith(v, "UNMAPPED-RHEL10-1.2: ")
}

test_grub_number_600_is_unreadable_not_a_pass if {
	not data.cis.rhel_10.grub_config_secure with input as grub(600)
	grub_findings(grub(600)) == {plain, unreadable("UNMAPPED-RHEL10-1.2", "ansible_facts.grub_config.mode", "number 600")}
}

test_grub_number_384_is_unreadable_not_a_pass if {
	not data.cis.rhel_10.grub_config_secure with input as grub(384)
	grub_findings(grub(384)) == {plain, unreadable("UNMAPPED-RHEL10-1.2", "ansible_facts.grub_config.mode", "number 384")}
}

test_grub_other_unreadable_values_are_not_a_pass if {
	every bad in [0, true, ["0600"], "rw-------", "9", ""] {
		got := sprintf("%s %s", [type_name(bad), json.marshal(bad)])
		grub_findings(grub(bad)) == {plain, unreadable("UNMAPPED-RHEL10-1.2", "ansible_facts.grub_config.mode", got)}
	}
}

test_grub_string_0600_or_stricter_passes if {
	every good in ["0600", "600", "0400"] {
		data.cis.rhel_10.grub_config_secure with input as grub(good)
		count(grub_findings(grub(good))) == 0
	}
}

test_grub_string_beyond_0600_fails_with_the_plain_finding if {
	every weak in ["0640", "0604", "0700"] {
		grub_findings(grub(weak)) == {plain}
	}
}

test_grub_missing_or_null_mode_fails_with_the_plain_finding if {
	every i in [{}, grub(null), json.remove(grub("0600"), ["/ansible_facts/grub_config/mode"])] {
		grub_findings(i) == {plain}
	}
}

cron_allow(mode) := {"ansible_facts": {"file_permissions": {"/etc/cron.allow": {"owner": "root", "group": "root", "mode": mode}}}}

test_cron_allow_number_mode_is_unreadable_not_a_pass if {
	data.cis.rhel_10.cron_access_restricted with input as cron_allow("600")
	not data.cis.rhel_10.cron_access_restricted with input as cron_allow(600)
	v := data.cis.rhel_10.violations with input as cron_allow(600)
	unreadable("UNMAPPED-RHEL10-5.2", "ansible_facts.file_permissions[/etc/cron.allow].mode", "number 600") in v
	"UNMAPPED-RHEL10-5.2: cron access must be restricted" in v
}
