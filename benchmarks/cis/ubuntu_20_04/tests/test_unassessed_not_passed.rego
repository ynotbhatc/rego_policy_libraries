package cis_ubuntu_20_04.unassessed_test

import rego.v1

# A control nobody could assess is not a passed control: the report counts passed only where the facts a control
# reads were collected (scripts/check_bad_input_fails.py, kind unassessed-pass).

fx := data.cis_ubuntu_20_04.all_pass_fixture_test.fixture_compliant

test_passing_fixture_counts_every_control_passed if {
	r := data.cis_ubuntu_20_04.main.compliance_report with input as fx
	r.passed_controls == r.total_controls
	r.failed_controls == 0
}

test_all_null_counts_nothing_passed if {
	r := data.cis_ubuntu_20_04.main.compliance_report with input as {k: null | some k, _ in fx}
	r.passed_controls == 0
	r.failed_controls == r.total_controls
	r.compliant == false
}

test_empty_counts_nothing_passed if {
	r := data.cis_ubuntu_20_04.main.compliance_report with input as {}
	r.passed_controls == 0
	r.compliant == false
}

# one section left out: every control that reads it fails, not one line for the section
test_missing_sysctl_section_fails_each_control_that_reads_it if {
	r := data.cis_ubuntu_20_04.main.compliance_report with input as object.remove(fx, ["sysctl_parameters"])
	r.failed_controls == 10 # the nine controls that read it and the section line "CIS 3.x"
	r.passed_controls == r.total_controls - 10
	r.compliant == false
}

test_missing_ssh_section_fails_each_control_that_reads_it if {
	r := data.cis_ubuntu_20_04.main.compliance_report with input as object.remove(fx, ["ssh"])
	r.failed_controls == 23 # 22 controls and the section line "CIS 5.2.x"
}

test_no_section_can_be_left_out_and_still_pass_every_control if {
	every k, _ in fx {
		r := data.cis_ubuntu_20_04.main.compliance_report with input as object.remove(fx, [k])
		r.failed_controls >= 1
		r.compliant == false
	}
}

test_failed_report_names_a_failed_control if {
	r := data.cis_ubuntu_20_04.main.compliance_report with input as object.remove(fx, ["sysctl_parameters"])
	r.failed_controls >= 1
	count(r.violations) >= 1
}

# No finding is missing from the failed count: a finding that stands for a section (CIS 3.x, 5.2.x, 6.1.x) counts as
# its own control in the total and in the failed set, so the report does not read as nearly passed.
_ids(r) := {id |
	some v in r.violations
	m := regex.find_all_string_submatch_n(`^(?:CIS\s+)?(?:L[12]\s+)?([0-9]+(?:\.[0-9]+)*)`, v, 1)
	id := m[0][1]
}

test_failed_count_covers_every_finding_id if {
	every k in ["auditd", "firewall", "autofs", "pam", "ssh", "sysctl_parameters", "critical_files"] {
		r := data.cis_ubuntu_20_04.main.compliance_report with input as object.remove(fx, [k])
		r.failed_controls >= count(_ids(r))
		r.total_controls >= r.failed_controls
	}
}

test_no_audit_rules_no_firewall_autofs_active_is_not_nearly_passed if {
	inp := json.patch(object.remove(fx, ["firewall"]), [
		{"op": "replace", "path": "/auditd/active_rules", "value": []},
		{"op": "replace", "path": "/autofs/active", "value": true},
	])
	r := data.cis_ubuntu_20_04.main.compliance_report with input as inp
	r.failed_controls >= count(_ids(r))
	r.failed_controls == count(_ids(r))
	r.compliance_percentage < 98
}
