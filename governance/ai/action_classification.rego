# AI Governance - Action Classification Policy
# Classifies AI actions by risk level for governance decisions
#
# Risk Levels:
#   - read_only: No approval needed, always allowed
#   - low: Allowed with logging
#   - medium: Requires single approval
#   - high: Requires approval + justification
#   - critical: Requires multi-level approval

# METADATA
# title: "AI Governance - Action Classification Policy"
# custom:
#   class: governance
#   framework: ai
#   source: aac
#   domains: [ai]
#   coverage:
#     checks: 0
#     cited: 0
#     density: gate
#     basis: role
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.4.2
package ai_governance.classification

import rego.v1

# The input document, or {} when there is none: object.get(input, ...) left the whole report undefined without one.
default _input := {}

_input := input if is_object(input)

# Risk levels for AI actions
risk_levels := ["read_only", "low", "medium", "high", "critical"]

# The action, compared without letter case, blanks and hyphens: "Disable_Control" is disable_control. An action that is
# absent, null or not a text has no name, and authorization denies it.
_action := replace(replace(lower(trim_space(input.action)), " ", "_"), "-", "_") if {
	is_string(input.action)
	trim_space(input.action) != ""
}

default action_stated := false

action_stated if _action

# An action nobody classified is judged as critical, the strictest level. Until 2026-12-20 it was "high", so a name this
# policy does not know (or no name at all) was allowed where the critical action it stood for was denied.
default action_risk_level := "critical"

# Action classification rules
action_risk_level := "read_only" if {
	_action in read_only_actions
}

action_risk_level := "low" if {
	_action in low_risk_actions
}

action_risk_level := "medium" if {
	_action in medium_risk_actions
}

action_risk_level := "high" if {
	_action in high_risk_actions
}

# No explicit "critical" rule: critical_actions, the jewel actions below and any unclassified action resolve through
# `default action_risk_level := "critical"`. The sets remain the documented catalog of known critical actions.

# Read-only actions (always allowed, no approval needed)
read_only_actions := {
	"view_compliance_report",
	"query_system_facts",
	"list_violations",
	"generate_report",
	"analyze_trends",
	"view_inventory",
	"list_hosts",
	"get_job_status",
	"view_dashboard",
	"export_report_readonly",
}

# Low risk actions (allowed with logging)
low_risk_actions := {
	"create_assessment_job",
	"schedule_compliance_scan",
	"export_evidence",
	"run_readonly_playbook",
	"trigger_fact_collection",
	"generate_audit_report",
}

# Medium risk actions (requires single approval)
medium_risk_actions := {
	"remediate_low_severity",
	"update_inventory",
	"modify_job_schedule",
	"add_host_to_inventory",
	"run_remediation_playbook",
	"update_host_variables",
}

# High risk actions (requires approval + justification)
high_risk_actions := {
	"remediate_medium_severity",
	"modify_policy",
	"change_credentials",
	"update_production_inventory",
	"delete_host",
	"modify_job_template",
	"update_project_credentials",
}

# Critical actions (requires multi-level approval)
critical_actions := {
	"remediate_critical_severity",
	"modify_security_policy",
	"disable_control",
	"emergency_change",
	"delete_audit_data",
	"delete_inventory",
	"delete_project",
	"modify_authentication",
	"bulk_remediation",
	"production_emergency_access",
}

# ---------------------------------------------------------------------------
# Crown jewels — the two artifact classes the governance plane exists to
# protect: the BUSINESS RULES (the logic that runs the business, including the
# governance plane's own policies) and the DATA. Jewel actions are critical by
# classification and additionally tagged with jewel_class so downstream
# authorization (dual control, no lone-emergency bypass) and the decision-log
# analytics (jewel-touching activity ranks first) can key on them.
# ---------------------------------------------------------------------------

# New jewel action names (disjoint from the legacy sets above)
business_rules_jewel_actions := {
	"modify_business_rules",
	"modify_governance_policy",
	"reload_governance_policy",
	"modify_policy_data",
	"register_governed_automation",
	"modify_decision_logic",
}

data_jewel_actions := {
	"delete_dataset",
	"bulk_export_data",
	"modify_data_pipeline",
	"grant_data_access",
	"modify_data_classification",
	"restore_data_from_backup",
}

# jewel_class also covers the legacy critical actions that are jewels by nature
default jewel_class := "none"

jewel_class := "business_rules" if {
	_action in business_rules_jewel_actions
}

jewel_class := "business_rules" if {
	_action in {"modify_security_policy", "disable_control", "modify_authentication"}
}

jewel_class := "data" if {
	_action in data_jewel_actions
}

jewel_class := "data" if {
	_action == "delete_audit_data"
}

default is_jewel_action := false

is_jewel_action if jewel_class != "none"

# Helper to check if action requires approval
# `default` is required: this rule only fires for medium/high/critical, so for a
# read_only or low action it would otherwise be undefined — and one undefined
# field collapses the whole classification_report object to {}.
default requires_approval := false

requires_approval if {
	action_risk_level in ["medium", "high", "critical"]
}

# Helper to check if action requires justification
# Same reason as above: undefined for anything below high risk without this.
default requires_justification := false

requires_justification if {
	action_risk_level in ["high", "critical"]
}

# Helper to check if action requires multi-level approval
default requires_multi_approval := false

requires_multi_approval if {
	action_risk_level == "critical"
}

# Classification report
classification_report := {
	"action": object.get(_input, ["action"], ""),
	"action_stated": action_stated,
	"risk_level": action_risk_level,
	"jewel_class": jewel_class,
	"is_jewel_action": is_jewel_action,
	"requires_approval": requires_approval,
	"requires_justification": requires_justification,
	"requires_multi_approval": requires_multi_approval,
}
