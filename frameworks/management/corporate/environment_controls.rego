# METADATA
# title: "Environment Control Policies for Development, QA, and Production"
# custom:
#   class: compliance
#   framework: corporate
#   source: aac
#   domains: [corporate]
#   coverage:
#     checks: 25
#     cited: 7
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.7.0
package corporate.environment.controls

import rego.v1

# Environment Control Policies for Development, QA, and Production
# Enforces separation of duties, data protection, and access controls across environments

# Not compliant until every part below holds: without the default the verdict was undefined on empty input, and
# an undefined verdict is not a failed one to a consumer that reads it (audit 2026-12-14 carry-over, smoke tests).
default environment_controls_compliant := false

# False, not undefined, until it holds: an undefined verdict is not a failed one to a consumer that reads it, and it
# left a score or report that embeds it undefined (audit 2026-12-14 follow-up).
default environment_separation_enforced := false

default data_flow_controls_compliant := false

default access_segregation_compliant := false

default deployment_controls_compliant := false

default monitoring_controls_compliant := false

default sox_environment_controls_compliant := false

default pci_dss_environment_controls_compliant := false

# A per-item check over a list that is absent, not a list or empty judges nothing: it used to read as met and to
# leave every violation list empty (audit 2026-12-14 follow-up). The list is evidence, and its absence is a finding.
# The rows may be a list or an object keyed by id (both are iterated with [_]); a string, number, boolean or null is
# neither.
_rows(v) if is_array(v)

_rows(v) if is_object(v)

_users_collected if {
	_rows(input.users)
	count(input.users) > 0
}

# Per-row evidence (review of 2026-12-16, defect 14). The access checks read each user's `environment_access`; a
# user row without it was not judged by any of them, so an empty row left access_segregation_compliant true. And a
# row without `id` produced no finding: the finding object was undefined and dropped, which also made
# role_based_access_enforced and privileged_access_controlled hold for a user they had found at fault. A user row
# needs `id` (unless input.users is an object keyed by id) and `environment_access` (an object, empty for a user
# with no environment access); a row without one of them is a finding that names the row and the field.
_text(v) if {
	is_string(v)
	trim_space(v) != ""
}

# Whether a collection is an object keyed by id (the key is then the row's id). A rule with a default, so the
# negated field checks below never read a reference that can be undefined.
default _users_keyed := false

_users_keyed if is_object(input.users)

_user_field_ok(keyed, _, "id") if keyed == true

_user_field_ok(_, row, "id") if _text(row.id)

_user_field_ok(_, row, "id") if is_number(row.id)

# The access checks look the environments up by these names: access under another key ("Production", "prod") would be
# judged by none of them.
_user_field_ok(_, row, "environment_access") if {
	is_object(row.environment_access)
	object.keys(row.environment_access) - {"development", "qa", "production"} == set()
}

_user_field_note := {
	"id": "findings about this user cannot name the account",
	"environment_access": "the environment roles, segregation of duties, privileged access and temporary access of this user could not be judged (the keys are development, qa and production; send an empty object for a user with no environment access)",
}

_user_row_gaps contains {"row": k, "field": f, "reads": f, "note": _user_field_note[f]} if {
	_users_collected
	some k, row in input.users
	some f, _ in _user_field_note
	not _user_field_ok(_users_keyed, row, f)
}

# every user row carries the fields a check reads (true when there are no rows: _users_collected is its own check)
_users_have(fields) if count([g | some g in _user_row_gaps; g.reads in fields]) == 0

row_evidence_violations := [violation |
	some gap in _user_row_gaps
	violation := {
		"type": "evidence_missing",
		"severity": "high",
		"row": sprintf("input.users[%v]", [gap.row]),
		"field": gap.field,
		"description": sprintf("evidence missing: input.users[%v] has no usable %s; %s", [gap.row, gap.field, gap.note]),
		"remediation": sprintf("Collect %s for every row of input.users", [gap.field]),
	}
]

# The name of a row in a finding: its id, else its key when the rows are keyed by id, else its position.
_row_name(_, _, row) := row.id if _text(row.id)

_row_name(_, _, row) := row.id if is_number(row.id)

_row_name(rows, k, row) := k if {
	not _text(object.get(row, "id", null))
	not is_number(object.get(row, "id", null))
	is_object(rows)
}

_row_name(rows, k, row) := sprintf("<row %v, id not collected>", [k]) if {
	not _text(object.get(row, "id", null))
	not is_number(object.get(row, "id", null))
	not is_object(rows)
}

# False, not undefined, until it holds: each named check is listed by name in a "control_not_met" finding when it
# does not hold (see unmet_control_violations).
default _users_collected := false

default network_separation_adequate := false

default infrastructure_separation_adequate := false

default data_separation_adequate := false

default allowed_data_flows_only := false

default data_flow_monitoring_enabled := false

default data_flow_approval_required := false

default role_based_access_enforced := false

default segregation_of_duties_maintained := false

default privileged_access_controlled := false

default temporary_access_managed := false

default change_control_enforced := false

default automated_deployment_pipelines := false

default rollback_procedures_available := false

default deployment_authorization_required := false

default environment_monitoring_configured := false

default security_monitoring_enabled := false

default compliance_monitoring_active := false

default incident_response_procedures := false

# Main environment controls compliance
environment_controls_compliant if {
	environment_separation_enforced
	data_flow_controls_compliant
	access_segregation_compliant
	deployment_controls_compliant
	monitoring_controls_compliant

	# every user row carries the fields the checks read
	count(row_evidence_violations) == 0
}

# Environment Separation Enforcement
# Corporate Policy: "Development, QA, and Production must be logically and physically separated"
environment_separation_enforced if {
	network_separation_adequate
	infrastructure_separation_adequate
	data_separation_adequate
}

network_separation_adequate if {
	# Every environment must report a VLAN, and no two DIFFERENT environments may
	# share one. (The old `other_env := environments[_]` inside `every` was
	# existential: one differing VLAN per environment was enough.)
	environments := ["development", "qa", "production"]
	every env in environments {
		_vlan(input.environments[env].network.vlan_id)
	}
	shared := [[env, other_env] |
		some env in environments
		some other_env in environments
		env != other_env
		_vlan(input.environments[env].network.vlan_id) == _vlan(input.environments[other_env].network.vlan_id)
	]
	count(shared) == 0
}

# A VLAN as it is compared: the 802.1Q id as a number ("10", "VLAN10" and 10 are one VLAN), or the name of the segment
# without letter case.
_vlan(v) := v if {
	is_number(v)
	v >= 1
	v <= 4094
	floor(v) == v
}

_vlan(v) := id if {
	is_string(v)
	digits := regex.find_all_string_submatch_n(`^(?:vlan[ _-]?)?0*([0-9]+)$`, lower(trim_space(v)), 1)[0][1]
	id := to_number(digits)
	id >= 1
	id <= 4094
}

_vlan(v) := lower(trim_space(v)) if {
	_text(v)
	not regex.match(`^\s*(?i:vlan[ _-]?)?[0-9.+-]+\s*$`, v)
}

infrastructure_separation_adequate if {
	# Verify production uses dedicated infrastructure
	input.environments.production.infrastructure.shared == false
	input.environments.production.infrastructure.dedicated_hosts == true

	# Development and QA may share infrastructure but not with production
	not infrastructure_overlap_with_production
}

infrastructure_overlap_with_production if {
	prod_hosts := {host | host := input.environments.production.infrastructure.hosts[_]}
	non_prod_hosts := {host |
		env := ["development", "qa"][_]
		host := input.environments[env].infrastructure.hosts[_]
	}
	count(prod_hosts & non_prod_hosts) > 0
}

data_separation_adequate if {
	# Production data never in non-production environments (unless masked/anonymized)
	production_data_isolated
	non_production_data_properly_handled
}

production_data_isolated if {
	# No production data in development or QA without proper controls
	violations := [violation |
		env := ["development", "qa"][_]
		env_config := input.environments[env]
		datasource := env_config.data_sources[_]
		datasource.contains_production_data == true
		not datasource.data_masked == true
		not datasource.data_anonymized == true
		violation := {
			"environment": env,
			"datasource": datasource.name,
			"issue": "production_data_without_masking",
		}
	]
	count(violations) == 0
}

non_production_data_properly_handled if {
	# All non-production data sources have appropriate controls
	every env in ["development", "qa"] {
		env_config := input.environments[env]
		every datasource in env_config.data_sources {
			datasource_controls_adequate(datasource)
		}
	}
}

datasource_controls_adequate(datasource) if {
	datasource.contains_production_data == false
}

datasource_controls_adequate(datasource) if {
	datasource.contains_production_data == true
	datasource.data_masked == true
	_word(datasource.masking_method) in ["tokenization", "anonymization", "synthetic"]
}

# Data Flow Controls
# Corporate Policy: "Data flows between environments must be controlled and audited"
data_flow_controls_compliant if {
	allowed_data_flows_only
	data_flow_monitoring_enabled
	data_flow_approval_required
}

allowed_data_flows_only if {
	# Only specific data flows are permitted
	violations := [flow |
		flow := input.data_flows[_]
		not data_flow_permitted(flow)
	]
	count(violations) == 0
}

data_flow_permitted(flow) if {
	# Development to QA: Allowed with approval
	_word(flow.source_environment) == "development"
	_word(flow.destination_environment) == "qa"
	_word(flow.approval_status) == "approved"
}

data_flow_permitted(flow) if {
	# QA to Production: Only for approved releases
	_word(flow.source_environment) == "qa"
	_word(flow.destination_environment) == "production"
	_word(flow.flow_type) == "application_deployment"
	_word(flow.approval_status) == "approved"
	_stated(flow.change_control_number)
}

data_flow_permitted(flow) if {
	# Production to QA: Only for debugging (with data masking)
	_word(flow.source_environment) == "production"
	_word(flow.destination_environment) == "qa"
	flow.data_masked == true
	_word(flow.approval_status) == "approved"
	_word(flow.purpose) == "debugging"
}

# Never allow: Production to Development, or any reverse data flows
data_flow_permitted(flow) if {
	_word(flow.source_environment) == "production"
	_word(flow.destination_environment) == "development"

	# regal ignore:constant-condition
	false # Never permitted
}

data_flow_monitoring_enabled if {
	every flow in input.data_flows {
		flow.monitoring.enabled == true
		flow.monitoring.audit_logging == true
	}
}

data_flow_approval_required if {
	violations := [flow |
		flow := input.data_flows[_]
		not flow_approval_adequate(flow)
	]
	count(violations) == 0
}

flow_approval_adequate(flow) if {
	_word(flow.approval_status) == "approved"
	_stated(flow.approved_by)
	is_number(flow.approval_date)
	approval_age_days := (time.now_ns() - flow.approval_date) / (((24 * 60) * 60) * 1000000000)
	approval_age_days >= 0 # an approval dated in the future has not been given
	approval_age_days <= max_approval_age_days(flow)
}

max_approval_age_days(flow) := 30 if {
	_word(flow.destination_environment) == "production"
}

max_approval_age_days(flow) := 90 if {
	_word(flow.destination_environment) in ["development", "qa"]
}

# Access Segregation
# Corporate Policy: "Personnel access must be segregated by environment and role"
access_segregation_compliant if {
	_users_collected
	role_based_access_enforced
	segregation_of_duties_maintained
	privileged_access_controlled
	temporary_access_managed
}

role_based_access_enforced if {
	_users_have({"environment_access"})

	# Each user has appropriate roles for each environment
	violations := [violation |
		some k, user in input.users
		env := ["development", "qa", "production"][_]
		user_env_access := user.environment_access[env] # the user has access to this environment
		not role_appropriate_for_environment(user, env)
		violation := {
			"user_id": _row_name(input.users, k, user),
			"environment": env,
			"current_roles": _get(user_env_access, "roles", "not collected"),
			"issue": "inappropriate_role_for_environment",
		}
	]
	count(violations) == 0
}

role_appropriate_for_environment(user, "production") if {
	# Production access requires specific authorization
	user.environment_access.production.authorized == true
	_stated(user.environment_access.production.business_justification)
	every role in user.environment_access.production.roles {
		_word(role) in allowed_production_roles
	}
}

role_appropriate_for_environment(user, env) if {
	env in ["development", "qa"]

	# Development and QA have more flexible access but still controlled
	user.environment_access[env].authorized == true
	_roles_readable(user.environment_access[env])
}

# The roles are a list of names: the privileged and segregation checks select by name, so access without roles, or with
# an unreadable one, would not be judged.
_roles_readable(access) if {
	is_array(access.roles)
	every role in access.roles {
		_text(role)
	}
}

allowed_production_roles := {
	"production_deployer", "production_monitor", "production_support",
	"database_admin", "security_admin", "compliance_auditor",
}

segregation_of_duties_maintained if {
	_users_have({"environment_access"})

	# No single user can both develop and deploy to production
	violations := [user |
		user := input.users[_]
		_word(user.environment_access.development.roles[_]) in {"developer", "dev_admin"}
		_word(user.environment_access.production.roles[_]) in {"production_deployer", "production_admin"}
	]
	count(violations) == 0
}

privileged_access_controlled if {
	_users_have({"environment_access"})

	# Privileged access requires additional controls
	violations := [violation |
		some k, user in input.users
		env := ["development", "qa", "production"][_]
		user_env_access := user.environment_access[env]
		privileged_role := [role |
			role := user_env_access.roles[_]
			_word(role) in privileged_roles
		][_]
		not privileged_access_controls_adequate(user, env, privileged_role)
		violation := {
			"user_id": _row_name(input.users, k, user),
			"environment": env,
			"privileged_role": privileged_role,
			"issue": "inadequate_privileged_access_controls",
		}
	]
	count(violations) == 0
}

privileged_roles := {
	"admin", "root", "database_admin", "security_admin",
	"production_admin", "system_admin", "network_admin",
}

# regal ignore:argument-always-wildcard
privileged_access_controls_adequate(user, env, _) if {
	user_access := user.environment_access[env]
	user_access.mfa_enabled == true
	user_access.session_recording == true
	user_access.approval_workflow == true
	is_number(user_access.access_review_frequency)
	user_access.access_review_frequency > 0
	user_access.access_review_frequency <= privileged_review_frequency(env)
}

privileged_review_frequency("production") := 30 # 30 days
privileged_review_frequency("qa") := 60 # 60 days
privileged_review_frequency("development") := 90 # 90 days

temporary_access_managed if {
	_users_have({"environment_access"})

	# All temporary access has expiration and justification
	violations := [access |
		user := input.users[_]
		some env, access in user.environment_access
		env in ["development", "qa", "production"]
		"access_type" in object.keys(access) # left out: a standing access
		_maybe_temporary(_word(access.access_type)) == "temporary"
		not temporary_access_valid(access)
	]
	count(violations) == 0
}

# "temporary", or a word that is not known to mean a standing access
_maybe_temporary(kind) := "standing" if {
	kind in {"permanent", "standing", "regular"}
} else := "temporary"

temporary_access_valid(access) if {
	expiration_ns := time.parse_rfc3339_ns(access.expiration_date)
	expiration_ns > time.now_ns()
	_stated(access.business_justification)
	_stated(access.approver)
}

# Deployment Controls
# Corporate Policy: "Code deployment must follow change control procedures"
deployment_controls_compliant if {
	change_control_enforced
	automated_deployment_pipelines
	rollback_procedures_available
	deployment_authorization_required
}

# The deployments: a list (or an object keyed by id), [] when there were none. Absent or null is not "none".
_deployments_collected if _rows(input.deployments)

change_control_enforced if {
	_deployments_collected

	# All production deployments have change control tickets
	violations := [deployment |
		deployment := input.deployments[_]
		_word(deployment.target_environment) == "production"
		not change_control_adequate(deployment)
	]
	count(violations) == 0
}

change_control_adequate(deployment) if {
	_stated(deployment.change_control.ticket_number)
	_stated(deployment.change_control.approver)
	_word(deployment.change_control.risk_assessment) == "completed"
	_word(deployment.change_control.rollback_plan) == "approved"
}

automated_deployment_pipelines if {
	# All environments use automated deployment pipelines
	every env in ["development", "qa", "production"] {
		env_config := input.environments[env]
		env_config.deployment.automated == true
		env_config.deployment.pipeline.source_control_integration == true
		env_config.deployment.pipeline.automated_testing == true
	}
}

rollback_procedures_available if {
	_deployments_collected

	# All deployments have tested rollback procedures
	violations := [deployment |
		deployment := input.deployments[_]
		not rollback_procedure_adequate(deployment)
	]
	count(violations) == 0
}

rollback_procedure_adequate(deployment) if {
	deployment.rollback.procedure_documented == true
	deployment.rollback.tested == true
	deployment.rollback.automated == true
	is_number(deployment.rollback.rto_minutes)
	deployment.rollback.rto_minutes >= 0
	deployment.rollback.rto_minutes <= max_rollback_time(_word(deployment.target_environment))
}

max_rollback_time("production") := 30 # 30 minutes
max_rollback_time("qa") := 60 # 60 minutes
max_rollback_time("development") := 120 # 120 minutes

deployment_authorization_required if {
	_deployments_collected

	# Deployment authorization based on environment
	violations := [deployment |
		deployment := input.deployments[_]
		not deployment_authorization_adequate(deployment)
	]
	count(violations) == 0
}

deployment_authorization_adequate(deployment) if {
	_word(deployment.target_environment) == "development"
	deployment.authorization.developer_approval == true
}

deployment_authorization_adequate(deployment) if {
	_word(deployment.target_environment) == "qa"
	deployment.authorization.qa_lead_approval == true
	_word(deployment.authorization.security_review) == "completed"
}

deployment_authorization_adequate(deployment) if {
	_word(deployment.target_environment) == "production"
	deployment.authorization.change_board_approval == true
	_word(deployment.authorization.security_review) == "completed"
	deployment.authorization.business_approval == true
	deployment.authorization.technical_approval == true
}

# Monitoring Controls
# Corporate Policy: "All environments must have appropriate monitoring and alerting"
monitoring_controls_compliant if {
	environment_monitoring_configured
	security_monitoring_enabled
	compliance_monitoring_active
	incident_response_procedures
}

environment_monitoring_configured if {
	# Each environment has monitoring appropriate to its criticality
	every env in ["development", "qa", "production"] {
		env_config := input.environments[env]
		monitoring_adequate_for_environment(env_config, env)
	}
}

monitoring_adequate_for_environment(env_config, "production") if {
	env_config.monitoring.availability_monitoring == true
	env_config.monitoring.performance_monitoring == true
	env_config.monitoring.security_monitoring == true
	env_config.monitoring.compliance_monitoring == true
	env_config.monitoring.alert_escalation == true
	env_config.monitoring.sla_monitoring == true
}

monitoring_adequate_for_environment(env_config, env) if {
	env in ["development", "qa"]
	env_config.monitoring.availability_monitoring == true
	env_config.monitoring.performance_monitoring == true
	env_config.monitoring.security_monitoring == true
}

security_monitoring_enabled if {
	# Security monitoring for access, changes, and anomalies
	every env in ["development", "qa", "production"] {
		env_config := input.environments[env]
		env_config.security_monitoring.access_logging == true
		env_config.security_monitoring.change_detection == true
		env_config.security_monitoring.anomaly_detection == true
	}
}

compliance_monitoring_active if {
	# Compliance monitoring tracks policy violations
	every env in ["development", "qa", "production"] {
		env_config := input.environments[env]
		env_config.compliance_monitoring.policy_violations == true
		env_config.compliance_monitoring.access_reviews == true
		env_config.compliance_monitoring.audit_logging == true
	}
}

incident_response_procedures if {
	# Incident response procedures exist and are tested
	every env in ["development", "qa", "production"] {
		env_config := input.environments[env]
		env_config.incident_response.procedures_documented == true
		env_config.incident_response.contact_list_current == true
		env_config.incident_response.escalation_matrix == true
		incident_response_tested(env_config, env)
	}
}

incident_response_tested(env_config, env) if {
	test_age_days := (time.now_ns() - env_config.incident_response.last_test_date) / (((24 * 60) * 60) * 1000000000)
	test_age_days <= incident_response_test_frequency(env)
}

incident_response_test_frequency("production") := 90 # Quarterly
incident_response_test_frequency("qa") := 180 # Semi-annually
incident_response_test_frequency("development") := 365 # Annually

# Environment Control Violations
environment_violations := violations if {
	violations := array.concat(
		separation_violations,
		array.concat(
			access_violations,
			array.concat(
				deployment_violations,
				array.concat(monitoring_violations, array.concat(row_evidence_violations, unmet_control_violations)),
			),
		),
	)
}

separation_violations := [violation |
	not network_separation_adequate
	violation := {
		"type": "network_separation",
		"severity": "critical",
		"description": "Network separation between environments is inadequate",
		"remediation": "Implement separate VLANs/subnets for each environment",
	}
]

access_violations := array.concat(_users_evidence_violations, _access_violations_per_item)

_users_evidence_violations := [violation |
	not _users_collected
	violation := {
		"type": "evidence_missing",
		"severity": "high",
		"description": "evidence missing: input.users not collected, not a list (or an object keyed by id) or empty; no user's environment access, duties or privileged access could be judged",
		"remediation": "Collect input.users as a non-empty list of users with their environment access",
	}
]

_access_violations_per_item := [violation |
	some k, user in input.users
	uid := _row_name(input.users, k, user)
	env := ["development", "qa", "production"][_]
	user.environment_access[env]
	not role_appropriate_for_environment(user, env)
	violation := {
		"type": "inappropriate_access",
		"severity": "high",
		"user_id": uid,
		"environment": env,
		"description": sprintf("User %v has inappropriate access to %s environment", [uid, env]),
		"remediation": "Review and adjust user access permissions",
	}
]

deployment_violations := [violation |
	deployment := input.deployments[_]
	_word(deployment.target_environment) == "production"
	not change_control_adequate(deployment)
	violation := {
		"type": "deployment_control",
		"severity": "critical",
		"deployment_id": object.get(deployment, "id", "<id not collected>"),
		"description": "Production deployment lacks proper change control",
		"remediation": "Implement change control procedures for all production deployments",
	}
]

monitoring_violations := [violation |
	env := ["development", "qa", "production"][_]
	env_config := object.get(object.get(input, "environments", {}), env, {})
	not monitoring_adequate_for_environment(env_config, env)
	violation := {
		"type": "monitoring_inadequate",
		"severity": "medium",
		"environment": env,
		"description": sprintf("Monitoring for %s environment is inadequate", [env]),
		"remediation": "Implement comprehensive monitoring for all required areas",
	}
]

# A verdict that is false always comes with a finding (review of 2026-12-16, defect 14): each of the five controls
# that does not hold is reported with the names of its checks that did not hold. Before, a control could fail on a
# check that has no finding of its own (infrastructure and data separation, data flows, segregation of duties,
# privileged and temporary access, rollback, authorization, pipelines, security and compliance monitoring, incident
# response) and leave environment_violations without a word about it.
_control_parts := {
	"environment_separation_enforced": {
		"network_separation_adequate": network_separation_adequate,
		"infrastructure_separation_adequate": infrastructure_separation_adequate,
		"data_separation_adequate": data_separation_adequate,
	},
	"data_flow_controls_compliant": {
		"allowed_data_flows_only": allowed_data_flows_only,
		"data_flow_monitoring_enabled": data_flow_monitoring_enabled,
		"data_flow_approval_required": data_flow_approval_required,
	},
	"access_segregation_compliant": {
		"users_collected": _users_collected,
		"role_based_access_enforced": role_based_access_enforced,
		"segregation_of_duties_maintained": segregation_of_duties_maintained,
		"privileged_access_controlled": privileged_access_controlled,
		"temporary_access_managed": temporary_access_managed,
	},
	"deployment_controls_compliant": {
		"change_control_enforced": change_control_enforced,
		"automated_deployment_pipelines": automated_deployment_pipelines,
		"rollback_procedures_available": rollback_procedures_available,
		"deployment_authorization_required": deployment_authorization_required,
	},
	"monitoring_controls_compliant": {
		"environment_monitoring_configured": environment_monitoring_configured,
		"security_monitoring_enabled": security_monitoring_enabled,
		"compliance_monitoring_active": compliance_monitoring_active,
		"incident_response_procedures": incident_response_procedures,
	},
}

unmet_control_violations := [violation |
	some control, parts in _control_parts
	failed := sort([name | some name, held in parts; held != true])
	count(failed) > 0
	violation := {
		"type": "control_not_met",
		"severity": "high",
		"control": control,
		"failed_checks": failed,
		"description": sprintf("%s does not hold: %s not met", [control, concat(", ", failed)]),
		"remediation": "See the per-item and evidence findings for the rows concerned; where there is none, collect the facts the named checks read and correct what they report",
	}
]

# Environment Control Score
environment_control_score := score if {
	total_checks := 5
	passed_checks := count([check |
		checks := [
			environment_separation_enforced,
			data_flow_controls_compliant,
			access_segregation_compliant,
			deployment_controls_compliant,
			monitoring_controls_compliant,
		]
		check := checks[_]
		check == true
	])
	score := (passed_checks * 100) / total_checks
}

# Compliance Framework Mapping
sox_scoped_deployment(deployment) if _word(deployment.target_environment) == "production"

sox_scoped_deployment(deployment) if "financial_reporting" in deployment.impact_areas

sox_environment_controls_compliant if {
	environment_controls_compliant

	# Additional SOX-specific requirements
	segregation_of_duties_maintained

	# Judge the deployments in SOX scope (production, or touching financial
	# reporting); a non-production, non-financial deployment must not make the
	# overlay false.
	every deployment in [d | some d in input.deployments; sox_scoped_deployment(d)] {
		deployment.authorization.change_board_approval == true
	}
}

pci_dss_environment_controls_compliant if {
	environment_controls_compliant

	# Additional PCI DSS requirements for cardholder data environment
	every env in ["development", "qa", "production"] {
		env_config := input.environments[env]
		"cardholder_data" in env_config.data_types
		env_config.network.cardholder_data_environment == true
		env_config.security_monitoring.data_access_logging == true
	}
}

# Policy Metadata
environment_control_metadata := {
	"policy_name": "Environment Control Policy",
	"version": "1.4",
	"effective_date": "2025-01-01",
	"last_updated": "2025-10-05",
	"policy_owner": "Chief Technology Officer",
	"compliance_frameworks": ["SOX", "PCI DSS", "ISO 27001", "COBIT"],
	"enforcement_level": "mandatory",
	"review_frequency": "semi_annual",
	"exception_approval_required": true,
}

# A fact that states something: a text that is not blank, or a number. A bare reference (`role.approved_by`) is true for
# null, 0 and "", so it is no test for a value.
_stated(v) if _text(v)

_stated(v) if is_number(v)

# The value of a key, or the fallback when the row is not an object: object.get(null, ...) is an error, which dropped
# the finding about the row.
_get(row, key, fallback) := object.get(row, key, fallback) if {
	is_object(row)
} else := fallback

# A word as it is compared: without letter case, blanks and hyphens. "Production" is production, "Terminated" terminated.
_word(v) := replace(replace(lower(trim_space(v)), " ", "_"), "-", "_") if {
	is_string(v)
} else := null
