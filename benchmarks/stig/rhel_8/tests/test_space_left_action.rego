package stig.rhel_8.space_left_action_test

import rego.v1

# RHEL-08-030731 (threshold review of 2026-12-04): only "email" meets the check text; "syslog" passed before.

status(i) := s if {
	s := data.stig.rhel_8.audit_logging.status_rhel_08_030731 with input as i
}

test_email_passes if {
	status({"auditd_config": {"space_left_action": "email"}}) == "Not_a_Finding"
	status({"auditd_config": {"space_left_action": "EMAIL"}}) == "Not_a_Finding"
}

test_syslog_alone_is_open if {
	status({"auditd_config": {"space_left_action": "syslog"}}) == "Open"
}

test_other_action_with_evidence_of_real_time_alerts_passes if {
	status({"auditd_config": {"space_left_action": "syslog"}, "attest": {"rhel_08_030731_realtime_alerts": true}}) == "Not_a_Finding"
}

test_missing_or_mistyped_is_open if {
	every v in [null, true, 1, "", "ignore", ["email"]] {
		status({"auditd_config": {"space_left_action": v}}) == "Open"
	}
	status({}) == "Open"
	every a in ["true", 1, null, false] {
		status({"auditd_config": {"space_left_action": "syslog"}, "attest": {"rhel_08_030731_realtime_alerts": a}}) == "Open"
	}
}
