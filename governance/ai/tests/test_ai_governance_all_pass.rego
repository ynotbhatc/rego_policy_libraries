# All-pass fixture for ai_governance.main: one AI action the governance plane lets through.
#
# `allowed_action` is a high-risk action (modify_job_template) by an ai_admin in production, with a valid
# dual approval, a justification, an open maintenance window, a scope inside its limit and a rate inside its
# limit. It holds every field the governance modules read for a non-emergency role (emergency_granted_at is
# read only for the ai_emergency role and is left out). Timestamps are nanoseconds computed from the evaluation
# time (approval one hour old against its 4 hour timeout), so the fixture never expires.
package ai_governance.all_pass_test

import data.ai_governance.main
import rego.v1

_hour_ns := 3600000000000

allowed_action := {
	"trace_id": "trace-0001",
	"action": "modify_job_template",
	"ai_system": {
		"id": "ai-agent-0001",
		"role": "ai_admin",
		"enabled": true,
		"production_access": true,
	},
	"context": {
		"environment": "production",
		"require_maintenance_window": true,
		"maintenance_window_active": true,
		"scope_limit": 10,
		"target_hosts": ["host-a.example.com", "host-b.example.com"],
		"rate_limit": 20,
		"actions_in_window": 3,
		"blocked_operations": ["delete_project"],
	},
	"approval": {"obtained": true, "approvers_count": 2, "approver_roles": ["security_admin", "security_admin", "ciso", "ciso", "ciso"], "approved_at": time.now_ns() - _hour_ns},
	"justification": "Update the reviewed job template on two hosts during the maintenance window",
}

_changed(overrides) := object.union(object.remove(allowed_action, object.keys(overrides)), overrides)

_decision_deny(doc) if {
	data.ai_governance.decision == "deny" with input as doc
}

test_allowed_action_is_compliant if {
	r := main.compliance_report with input as allowed_action
	r.compliant == true
	r.violations == []
	r.violation_count == 0
	r.total_controls > 0
	data.ai_governance.decision == "allow_with_logging" with input as allowed_action
}

test_allowed_action_blocked_operation_is_denied if {
	doc := _changed({"action": "delete_project"})
	r := main.compliance_report with input as doc
	r.compliant == false
	some v in r.violations
	v.control == "ai_governance.decision"
}

test_allowed_action_disabled_system_is_denied if {
	doc := _changed({"ai_system": object.union(allowed_action.ai_system, {"enabled": false})})
	r := main.compliance_report with input as doc
	r.compliant == false
	_decision_deny(doc)
	"AI system is disabled" in data.ai_governance.deny_reasons with input as doc
}

test_allowed_action_scope_over_limit_is_denied if {
	doc := _changed({"context": object.union(allowed_action.context, {"scope_limit": 1})})
	r := main.compliance_report with input as doc
	r.compliant == false
	"Context validation failed" in data.ai_governance.deny_reasons with input as doc
}

test_allowed_action_approval_count_as_string_is_not_compliant if {
	doc := _changed({"approval": object.union(allowed_action.approval, {"approvers_count": "1"})})
	r := main.compliance_report with input as doc
	r.compliant == false
}

test_allowed_action_string_scope_limit_is_not_compliant if {
	doc := _changed({"context": object.union(allowed_action.context, {"scope_limit": "10"})})
	r := main.compliance_report with input as doc
	r.compliant == false
}

test_allowed_action_string_rate_limit_is_not_compliant if {
	doc := _changed({"context": object.union(allowed_action.context, {"rate_limit": "20"})})
	r := main.compliance_report with input as doc
	r.compliant == false
}

test_allowed_action_without_justification_is_not_compliant if {
	r := main.compliance_report with input as object.remove(allowed_action, ["justification"])
	r.compliant == false
}

test_allowed_action_without_approval_is_not_compliant if {
	r := main.compliance_report with input as object.remove(allowed_action, ["approval"])
	r.compliant == false
	data.ai_governance.decision == "pending_approval" with input as object.remove(allowed_action, ["approval"])
}
