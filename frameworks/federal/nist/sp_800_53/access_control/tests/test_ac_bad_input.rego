package nist.sp800_53.access_control_logic_test

# A fact group that is null, a string or a list where an object belongs (issue #301, section scan of 2026-11-28).
# AC-7, AC-11 and AC-14 read their group with object.get; on a non-object that is an error, the finding was not
# written and the all-pass input stayed compliant. The group now reads as empty: every fact in it is evidence
# missing. Each case replaces one group of the all-pass fixture (_pass, test_ac_controls.rego).

import rego.v1

_ac_set(path, value) := json.patch(_pass, [{"op": "add", "path": path, "value": value}])

test_ac7_group_null_is_evidence_missing if {
	r := data.nist.sp800_53.access_control.compliance_report with input as _ac_set("/ac_controls/logon_attempts", null)
	r.compliant == false
	r.violations == {"NIST AC-7: evidence missing — input.ac_controls.logon_attempts.lockout_configured, input.ac_controls.logon_attempts.maximum_attempts, input.ac_controls.logon_attempts.odp.max_attempts (organization-defined limit) not collected"}
}

test_ac7_group_string_is_evidence_missing if {
	r := data.nist.sp800_53.access_control.compliance_report with input as _ac_set("/ac_controls/logon_attempts", "configured")
	r.compliant == false
	count(_finding(r, "AC-7")) == 1
	r.violation_count == 1
}

test_ac11_group_null_is_evidence_missing if {
	r := data.nist.sp800_53.access_control.compliance_report with input as _ac_set("/ac_controls/session_lock", null)
	r.compliant == false
	some v in r.violations
	v == "NIST AC-11: evidence missing — input.ac_controls.session_lock.authentication_required, input.ac_controls.session_lock.inactivity_timeout, input.ac_controls.session_lock.odp.inactivity_timeout (organization-defined period) not collected"
}

test_ac14_group_null_is_evidence_missing if {
	r := data.nist.sp800_53.access_control.compliance_report with input as _ac_set("/ac_controls/permitted_actions", null)
	r.compliant == false
	r.violations == {"NIST AC-14: evidence missing — input.ac_controls.permitted_actions.organization_approved_functions (organization-defined), input.ac_controls.permitted_actions.rationale_documented, input.ac_controls.permitted_actions.unauthenticated_functions not collected"}
}

test_ac14_group_list_is_evidence_missing if {
	r := data.nist.sp800_53.access_control.compliance_report with input as _ac_set("/ac_controls/permitted_actions", ["login"])
	r.compliant == false
	count(_finding(r, "AC-14")) == 1
}

# An organization lockout period sent as text was ignored, so any lockout passed.
test_ac7_an_unreadable_organization_lockout_period_is_evidence_missing if {
	every bad in ["30", true, [], {}] {
		doc := {"ac_controls": {"logon_attempts": {"lockout_configured": true, "maximum_attempts": 3, "lockout_duration": 1, "odp": {"max_attempts": 5, "lockout_duration": bad}}}}
		not data.nist.sp800_53.access_control.unsuccessful_logon_attempts with input as doc
		missing := data.nist.sp800_53.access_control.ac7_evidence_missing with input as doc
		some m in missing
		contains(m, "odp.lockout_duration")
	}
	ok := {"ac_controls": {"logon_attempts": {"lockout_configured": true, "maximum_attempts": 3, "lockout_duration": 30, "odp": {"max_attempts": 5}}}}
	data.nist.sp800_53.access_control.unsuccessful_logon_attempts with input as ok
}

test_ac7_an_organization_lockout_period_of_zero_or_less_does_not_pass if {
	every bad in [0, -5] {
		doc := {"ac_controls": {"logon_attempts": {"lockout_configured": true, "maximum_attempts": 3, "lockout_duration": 30, "odp": {"max_attempts": 5, "lockout_duration": bad}}}}
		not data.nist.sp800_53.access_control.unsuccessful_logon_attempts with input as doc
	}
}
