package cis.rhel_10_test

import rego.v1

has(msg, inp) if {
	v := data.cis.rhel_10.violations with input as inp
	msg in v
}

test_compliant_false_not_undefined if data.cis.rhel_10.compliant == false with input as {}

test_empty_input_does_not_score_high if {
	s := data.cis.rhel_10.compliance_summary with input as {}
	s.compliance_percentage < 50
}

test_summary_totals_reconcile if {
	s := data.cis.rhel_10.compliance_summary with input as {}
	s.total_controls == sum([x.total | some x in s.sections])
}

test_missing_crond_flagged if has("5.1.1: cron daemon must be turned on and running", {"ansible_facts": {"ansible_services": {}}})

test_stopped_crond_flagged if has("5.1.1: cron daemon must be turned on and running", {"ansible_facts": {"ansible_services": {"crond": {"state": "stopped", "enabled": true}}}})

test_running_enabled_crond_ok if not has("5.1.1: cron daemon must be turned on and running", {"ansible_facts": {"ansible_services": {"crond": {"state": "running", "enabled": true}}}})

test_missing_system_files_flagged if has("6.1.0: evidence missing — ansible_facts.system_files not collected", {"ansible_facts": {}})

test_system_files_present_clears_evidence_violation if not has("6.1.0: evidence missing — ansible_facts.system_files not collected", {"ansible_facts": {"system_files": [{"path": "/etc/passwd", "permissions_correct": true}]}})

test_unwired_grub_check_evaluated if has("UNMAPPED-RHEL10-1.2: grub config must be secure (root:root, mode 0600 or stricter)", {"ansible_facts": {}})

test_grub_mode_stricter_than_600_ok if not has("UNMAPPED-RHEL10-1.2: grub config must be secure (root:root, mode 0600 or stricter)", {"ansible_facts": {"grub_config": {"owner": "root", "group": "root", "mode": "0400"}}})

test_grub_mode_644_flagged if has("UNMAPPED-RHEL10-1.2: grub config must be secure (root:root, mode 0600 or stricter)", {"ansible_facts": {"grub_config": {"owner": "root", "group": "root", "mode": "0644"}}})

test_cron_allow_mode_600_ok if not has("UNMAPPED-RHEL10-5.2: cron access must be restricted", {"ansible_facts": {"file_permissions": {"/etc/cron.allow": {"owner": "root", "group": "root", "mode": "0600"}}}})

# #300 type traps: a non-number must not pass shell_timeout_configured.
test_shell_timeout_configured_number_type_traps if {
	data.cis.rhel_10.shell_timeout_configured with input as {"ansible_facts": {"shell_timeout": 600}}
	not data.cis.rhel_10.shell_timeout_configured with input as {"ansible_facts": {"shell_timeout": "01"}}
	not data.cis.rhel_10.shell_timeout_configured with input as {"ansible_facts": {"shell_timeout": null}}
	not data.cis.rhel_10.shell_timeout_configured with input as {"ansible_facts": {"shell_timeout": "not-a-number"}}
}

# Threshold review of 2026-12-04: faillock deny and the shell timeout had a ceiling and no floor, so the value
# that turns each off (0, or a negative number) passed.
faillock_input(deny) := {"ansible_facts": {"pam_config": {"faillock": {"deny": deny, "unlock_time": 900}}}}

test_faillock_deny_inside_the_range_passes if {
	data.cis.rhel_10.pam_faillock_configured with input as faillock_input(5)
	data.cis.rhel_10.pam_faillock_configured with input as faillock_input(1)
}

test_faillock_deny_zero_or_negative_fails if {
	not data.cis.rhel_10.pam_faillock_configured with input as faillock_input(0)
	not data.cis.rhel_10.pam_faillock_configured with input as faillock_input(-1)
}

test_faillock_deny_over_the_ceiling_missing_or_mistyped_fails if {
	not data.cis.rhel_10.pam_faillock_configured with input as faillock_input(6)
	not data.cis.rhel_10.pam_faillock_configured with input as faillock_input("three")
	not data.cis.rhel_10.pam_faillock_configured with input as faillock_input(null)
	not data.cis.rhel_10.pam_faillock_configured with input as {"ansible_facts": {"pam_config": {"faillock": {"unlock_time": 900}}}}
}

test_shell_timeout_inside_the_range_passes if {
	data.cis.rhel_10.shell_timeout_configured with input as {"ansible_facts": {"shell_timeout": 900}}
	data.cis.rhel_10.shell_timeout_configured with input as {"ansible_facts": {"shell_timeout": 1}}
}

test_shell_timeout_zero_or_negative_fails if {
	not data.cis.rhel_10.shell_timeout_configured with input as {"ansible_facts": {"shell_timeout": 0}}
	not data.cis.rhel_10.shell_timeout_configured with input as {"ansible_facts": {"shell_timeout": -1}}
	not data.cis.rhel_10.shell_timeout_configured with input as {"ansible_facts": {"shell_timeout": 901}}
	not data.cis.rhel_10.shell_timeout_configured with input as {"ansible_facts": {}}
}

# faillock and the shell timeout take whole numbers: a fraction is no setting, as a number or as text
test_fractions_are_not_settings if {
	not data.cis.rhel_10.pam_faillock_configured with input as faillock_input(0.5)
	not data.cis.rhel_10.pam_faillock_configured with input as faillock_input(4.5)
	not data.cis.rhel_10.pam_faillock_configured with input as faillock_input("4.5")
	not data.cis.rhel_10.shell_timeout_configured with input as {"ansible_facts": {"shell_timeout": 899.5}}
}

# unlock_time = 0 keeps the account locked until an administrator unlocks it, which the benchmark accepts
test_unlock_time_zero_passes if {
	i := {"ansible_facts": {"pam_config": {"faillock": {"deny": 5, "unlock_time": 0}}}}
	data.cis.rhel_10.pam_faillock_configured with input as i
	not data.cis.rhel_10.pam_faillock_configured with input as json.patch(i, [{"op": "replace", "path": "/ansible_facts/pam_config/faillock/unlock_time", "value": 899}])
	not data.cis.rhel_10.pam_faillock_configured with input as json.patch(i, [{"op": "replace", "path": "/ansible_facts/pam_config/faillock/unlock_time", "value": -1}])
}

# Validation 2026-12-25: one control that raises a finding per file counts once, so the summary cannot go negative.
_thirty_bad_files := {"ansible_facts": {"system_files": [{"path": sprintf("/etc/f%d", [i])} | some i in numbers.range(1, 30)]}}

test_summary_counts_failing_controls_not_messages if {
	s := data.cis.rhel_10.compliance_summary with input as _thirty_bad_files
	s.findings > s.total_controls
	s.failing_controls <= s.total_controls
	s.passing_controls >= 0
	s.passing_controls + s.failing_controls == s.total_controls
	s.compliance_percentage >= 0
	s.sections.system_maintenance.violations > s.sections.system_maintenance.total
	s.sections.system_maintenance.failing_controls <= s.sections.system_maintenance.total
}

test_summary_counts_each_failing_control_id_once if {
	ids := data.cis.rhel_10.failing_control_ids with input as _thirty_bad_files
	"6.1.1" in ids
	count([i | some i in ids; i == "6.1.1"]) == 1
}

test_summary_without_findings_has_no_failing_control if {
	s := data.cis.rhel_10.compliance_summary with input as {"x": 1}
		with data.cis.rhel_10.violations as []
	s.failing_controls == 0
	s.passing_controls == s.total_controls
}

test_bridge_counts_unmapped_ids_once if {
	r := data.cis.rhel_10.main.compliance_report with input as {"x": 1}
		with data.cis.rhel_10.violations as ["UNMAPPED-RHEL10-5.2: first", "UNMAPPED-RHEL10-5.2: second", "6.1.1: a", "6.1.1: b"]
	r.failed_controls == 2
}
