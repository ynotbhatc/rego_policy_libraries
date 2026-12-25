# METADATA
# title: "Corporate Access Control and Identity Management Policy"
# custom:
#   class: compliance
#   framework: corporate
#   source: aac
#   domains: [corporate]
#   coverage:
#     checks: 42
#     cited: 14
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.7.0
package corporate.access.control

import rego.v1

# Corporate Access Control and Identity Management Policy
# Implements Role-Based Access Control (RBAC), Privileged Access Management (PAM),
# and Segregation of Duties (SoD) controls

# Date normaliser: RFC3339 string or epoch nanoseconds; anything else is
# undefined, so callers fail closed (a missing or unparseable date is never a pass).
date_ns(v) := n if {
	is_string(v)
	n := time.parse_rfc3339_ns(v)
}

date_ns(v) := v if is_number(v)

# The six roll-up inputs must be false, not undefined: they are used as values
# in access_control_score, where one undefined check zeroed the whole score.
default rbac_implemented := false

default privileged_access_managed := false

default segregation_of_duties_enforced := false

default account_lifecycle_managed := false

default access_monitoring_enabled := false

default mfa_requirements_met := false

# A per-item check over a list that is absent, not a list or empty judges nothing: it used to read as met and to
# leave every violation list empty (audit 2026-12-14 follow-up). The list is evidence, and its absence is a finding.
# The rows may be a list or an object keyed by id (both are iterated with [_]); a string, number, boolean or null is
# neither.
_rows(v) if is_array(v)

_rows(v) if is_object(v)

users_present if {
	_rows(input.users)
	count(input.users) > 0
}

_systems_collected if {
	_rows(input.systems)
	count(input.systems) > 0
}

_evidence_violation(path, what) := {
	"type": "evidence_missing",
	"severity": "high",
	"description": sprintf("evidence missing: input.%s not collected, not a list (or an object keyed by id) or empty; %s", [path, what]),
	"remediation": sprintf("Collect input.%s as a non-empty list", [path]),
}

_users_evidence(what) := [_evidence_violation("users", what)] if {
	not users_present
} else := []

_systems_evidence(what) := [_evidence_violation("systems", what)] if {
	not _systems_collected
} else := []

# Per-row evidence (review of 2026-12-16, defect 14). A check that selects rows by a field (`status == "active"`,
# a role name, `employment_status == "terminated"`, a sensitivity level) does not judge a row that lacks the field,
# so an empty user or system row used to pass every such check with no finding. A row without a field the checks
# read is now a finding that names the row and the field, and the checks that read the field do not hold until
# every row carries it. A user row needs `id` (unless input.users is an object keyed by id), `status`,
# `employment_status`, `mfa_enabled` (a boolean) and `roles` (each role with a `name`); a system row needs `id` (same exception),
# `login_monitoring`, `privilege_monitoring` and `sensitivity_level`.
_text(v) if {
	is_string(v)
	trim_space(v) != ""
}

# Whether a collection is an object keyed by id (the key is then the row's id). A rule with a default, so the
# negated field checks below never read a reference that can be undefined.
default _users_keyed := false

_users_keyed if is_object(input.users)

# Whether a collection is an object keyed by id (the key is then the row's id). A rule with a default, so the
# negated field checks below never read a reference that can be undefined.
default _systems_keyed := false

_systems_keyed if is_object(input.systems)

_row_id_ok(keyed, _) if keyed == true

_row_id_ok(_, row) if _text(row.id)

_row_id_ok(_, row) if is_number(row.id)

_user_field_ok(keyed, row, "id") if _row_id_ok(keyed, row)

# a status nobody knows selects the user for no check, so it is not usable evidence
_statuses := {"active", "enabled", "disabled", "inactive", "suspended", "locked", "deleted"}

_employed := {"employed", "active", "on_leave", "leave", "contractor", "transferred", "reassigned", "probation"}

_departed := {"terminated", "resigned", "retired", "separated", "departed"}

_sensitivity_levels := {"public", "internal", "confidential", "restricted"}

_user_field_ok(_, row, "status") if _word(row.status) in _statuses

_user_field_ok(_, row, "employment_status") if _word(row.employment_status) in (_employed | _departed)

_user_field_ok(_, row, "roles") if _rows(row.roles)

_user_field_ok(_, row, "mfa_enabled") if is_boolean(row.mfa_enabled)

_user_field_note := {
	"id": "findings about this user cannot name the account",
	"status": "the checks on active accounts (roles, least privilege, provisioning, access review, ownership) did not judge this user",
	"employment_status": "deprovisioning after termination could not be judged for this user",
	"roles": "the role, privileged access, MFA and segregation of duties checks did not judge this user",
	"mfa_enabled": "whether this user needs a backup MFA method could not be judged (a boolean is required)",
}

_user_row_gaps contains {"row": k, "field": f, "reads": f, "note": _user_field_note[f]} if {
	users_present
	some k, row in input.users
	some f, _ in _user_field_note
	not _user_field_ok(_users_keyed, row, f)
}

_user_row_gaps contains {"row": k, "field": sprintf("roles[%v].name", [i]), "reads": "roles", "note": _user_field_note.roles} if {
	users_present
	some k, row in input.users
	_rows(row.roles)
	some i, role in row.roles
	not _text(_get(role, "name", null))
}

_system_field_ok(keyed, row, "id") if _row_id_ok(keyed, row)

_system_field_ok(_, row, "login_monitoring") if is_object(row.login_monitoring)

_system_field_ok(_, row, "privilege_monitoring") if is_object(row.privilege_monitoring)

_system_field_ok(_, row, "sensitivity_level") if _word(row.sensitivity_level) in _sensitivity_levels

_system_field_note := {
	"id": "findings about this system cannot name it",
	"login_monitoring": "login monitoring could not be judged for this system",
	"privilege_monitoring": "privilege escalation monitoring could not be judged for this system",
	"sensitivity_level": "whether this system must require MFA could not be judged",
}

_system_row_gaps contains {"row": k, "field": f, "reads": f, "note": _system_field_note[f]} if {
	_systems_collected
	some k, row in input.systems
	some f, _ in _system_field_note
	not _system_field_ok(_systems_keyed, row, f)
}

# every user row carries the fields a check reads (true when there are no rows: users_present is its own check)
_users_have(fields) if count([g | some g in _user_row_gaps; g.reads in fields]) == 0

_systems_have(fields) if count([g | some g in _system_row_gaps; g.reads in fields]) == 0

_row_gap_violation(path, gap) := {
	"type": "evidence_missing",
	"severity": "high",
	"row": sprintf("input.%s[%v]", [path, gap.row]),
	"field": gap.field,
	"description": sprintf("evidence missing: input.%s[%v] has no usable %s; %s", [path, gap.row, gap.field, gap.note]),
	"remediation": sprintf("Collect %s for every row of input.%s", [gap.field, path]),
}

row_evidence_violations := array.concat(
	[_row_gap_violation("users", gap) | some gap in _user_row_gaps],
	[_row_gap_violation("systems", gap) | some gap in _system_row_gaps],
)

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
default users_present := false

default _systems_collected := false

default all_users_have_roles := false

default roles_follow_least_privilege := false

default role_definitions_documented := false

default role_assignments_justified := false

default privileged_accounts_identified := false

default privileged_access_controls_enforced := false

default privileged_sessions_monitored := false

default emergency_access_controlled := false

default conflicting_roles_prevented := false

default financial_process_separation := false

default it_process_separation := false

default approval_workflow_separation := false

default account_provisioning_controlled := false

default account_maintenance_performed := false

default account_deprovisioning_timely := false

default orphaned_accounts_managed := false

default login_monitoring_configured := false

default privilege_escalation_detected := false

default suspicious_activity_alerting := false

default access_pattern_analysis := false

default privileged_users_have_mfa := false

default sensitive_systems_require_mfa := false

default mfa_backup_methods_configured := false

default mfa_policy_enforced := false

# Not compliant until every part below holds: without the default the verdict was undefined on empty input, and
# an undefined verdict is not a failed one to a consumer that reads it (audit 2026-12-14 carry-over, smoke tests).
default access_control_compliant := false

# False, not undefined, until it holds: an undefined verdict is not a failed one to a consumer that reads it, and it
# left a score or report that embeds it undefined (audit 2026-12-14 follow-up).
default sox_access_control_compliant := false

default pci_dss_access_control_compliant := false

# Main access control compliance evaluation
access_control_compliant if {
	# No user data is no evidence: vacuously-true per-user checks must not pass.
	users_present
	rbac_implemented
	privileged_access_managed
	segregation_of_duties_enforced
	account_lifecycle_managed
	access_monitoring_enabled
	mfa_requirements_met

	# every user and system row carries the fields the checks read
	count(row_evidence_violations) == 0
}

# Role-Based Access Control (RBAC) Implementation
# Corporate Policy: "All access must be based on business need and least privilege"
rbac_implemented if {
	users_present
	all_users_have_roles
	roles_follow_least_privilege
	role_definitions_documented
	role_assignments_justified
}

all_users_have_roles if {
	_users_have({"status", "roles"})
	users_without_roles := [user |
		user = input.users[_]
		_word(user.status) in {"active", "enabled"}
		count(object.get(user, "roles", [])) == 0
	]
	count(users_without_roles) == 0
}

roles_follow_least_privilege if {
	_users_have({"status", "roles"})

	# No user should have more permissions than necessary for their job function
	violations := [user |
		user = input.users[_]
		_word(user.status) in {"active", "enabled"}
		excessive_permissions(user)
	]
	count(violations) == 0
}

excessive_permissions(user) if {
	# User has roles that conflict with their job function
	# A missing job_function is not a pass: with no function to compare against,
	# every role is inappropriate.
	user_job_function := object.get(user, "job_function", "")
	inappropriate_roles := [role |
		role = user.roles[_]
		not role_appropriate_for_job_function(_word(_get(role, "name", null)), _word(user_job_function))
	]
	count(inappropriate_roles) > 0
}

role_appropriate_for_job_function(role, "developer") if {
	role in allowed_developer_roles
}

role_appropriate_for_job_function(role, "qa_analyst") if {
	role in allowed_qa_roles
}

role_appropriate_for_job_function(role, "business_analyst") if {
	role in allowed_business_roles
}

role_appropriate_for_job_function(role, "manager") if {
	role in allowed_manager_roles
}

role_appropriate_for_job_function(role, "admin") if {
	role in allowed_admin_roles
}

role_appropriate_for_job_function(role, "auditor") if {
	role in allowed_auditor_roles
}

allowed_developer_roles := {
	"developer", "dev_read", "dev_write", "code_reviewer",
	"development_environment_access", "version_control_user",
}

allowed_qa_roles := {
	"qa_analyst", "test_environment_access", "qa_read", "qa_write",
	"test_execution", "defect_management",
}

allowed_business_roles := {
	"business_user", "report_viewer", "application_user",
	"read_only_access", "business_application_access",
}

allowed_manager_roles := {
	"manager", "approver", "report_viewer", "business_user",
	"team_lead", "project_manager", "budget_approver",
}

allowed_admin_roles := {
	"system_admin", "database_admin", "network_admin", "security_admin",
	"application_admin", "infrastructure_admin", "backup_admin",
}

allowed_auditor_roles := {
	"auditor", "compliance_reviewer", "read_only_admin", "audit_log_viewer",
	"compliance_reporter", "risk_assessor",
}

role_definitions_documented if {
	_users_have({"roles"})
	undefined_roles := [role |
		user = input.users[_]
		role = user.roles[_]
		not role_definition_exists(role.name)
	]
	count(undefined_roles) == 0
}

# A definition is an object that describes the role, its description as a text, or true. A boolean written as text, a
# list or an empty object defines nothing.
_role_definition(v) if v == true

_role_definition(v) if {
	_text(v)
	not _word(v) in {"true", "false", "yes", "no", "null", "none"}
}

_role_definition(v) if {
	is_object(v)
	_defined(v)
}

role_definition_exists(role_name) if {
	some name, definition in input.role_definitions
	_word(name) == _word(role_name)
	_role_definition(definition)
	_get(definition, "documented", true) == true
}

# a stated value: a text, a number, true, or an object that holds one; null, "" and {} state nothing
_defined(v) if _stated(v)

_defined(v) if v == true

_defined(v) if {
	is_object(v)
	some _, entry in v
	entry != null
}

# who approved: an id, an object that names the person, or a list of either
_person_stated(v) if _stated(v)

_person_stated(v) if {
	is_object(v)
	some key in ["id", "user_id", "name", "email"]
	_stated(v[key])
}

_person_stated(v) if {
	is_array(v)
	count(v) > 0
	every person in v {
		_stated(_person_id(person))
	}
}

_person_id(person) := person if {
	not is_object(person)
} else := id if {
	ids := [person[key] | some key in ["id", "user_id", "name", "email"]]
	id := ids[0]
}

role_assignments_justified if {
	_users_have({"roles"})

	# All role assignments must have business justification
	unjustified_assignments := [assignment |
		user = input.users[_]
		role = user.roles[_]
		not role_assignment_justified(user, role)
		assignment := {"user": user.id, "role": role.name}
	]
	count(unjustified_assignments) == 0
}

# regal ignore:argument-always-wildcard
role_assignment_justified(_, role) if {
	_stated(role.business_justification)
	_person_stated(role.approved_by)

	# Calculate days since approval using nanosecond timestamps
	approval_age_days := (time.now_ns() - date_ns(role.approval_date)) / (((24 * 60) * 60) * 1000000000)
	approval_age_days >= 0 # an approval dated in the future has not been given
	approval_age_days <= max_approval_age_days(_word(role.risk_level))
}

max_approval_age_days("high") := 90 # High-risk roles need recent approval
max_approval_age_days("medium") := 180 # Medium-risk roles
max_approval_age_days("low") := 365 # Low-risk roles

# Privileged Access Management (PAM)
# Corporate Policy: "Privileged access requires enhanced controls and monitoring"
privileged_access_managed if {
	privileged_accounts_identified
	privileged_access_controls_enforced
	privileged_sessions_monitored
	emergency_access_controlled
}

privileged_accounts_identified if {
	_users_have({"roles"})

	# All privileged accounts must be properly classified
	unclassified_privileged := [user |
		user = input.users[_]
		user_has_privileged_access(user)
		not _stated(_get(user, "privileged_account_classification", null))
	]
	count(unclassified_privileged) == 0
}

user_has_privileged_access(user) if {
	some role in user.roles
	_word(role.name) in privileged_roles
}

privileged_roles := {
	"system_admin", "database_admin", "security_admin", "network_admin",
	"application_admin", "root", "administrator", "domain_admin",
	"service_account_admin", "backup_admin", "audit_admin",
}

privileged_access_controls_enforced if {
	_users_have({"roles"})

	# Privileged accounts must have enhanced controls
	violations := [user |
		user = input.users[_]
		user_has_privileged_access(user)
		not privileged_controls_adequate(user)
	]
	count(violations) == 0
}

privileged_controls_adequate(user) if {
	user.mfa_enabled == true
	user.session_recording == true
	user.access_approval_workflow == true
	is_number(user.privileged_access_review_frequency)
	user.privileged_access_review_frequency > 0 # 0 or less: no review
	user.privileged_access_review_frequency <= 30 # 30 days
	user.just_in_time_access == true
}

privileged_sessions_monitored if {
	# All privileged sessions must be monitored and recorded
	# a session that names no user could be a privileged one, so it is judged too
	violations := [session |
		session = input.active_sessions[_]
		not session_is_unprivileged(session)
		not session_monitoring_adequate(session)
	]
	count(violations) == 0
}

# Unprivileged only when the session names a known user who holds no privileged access: a session whose user
# cannot be found is judged like a privileged one.
session_is_unprivileged(session) if {
	_stated(session.user_id)
	count(_users_with_id(session.user_id)) > 0
	not session_is_privileged(session)
}

session_is_privileged(session) if {
	some user in _users_with_id(session.user_id)
	user_has_privileged_access(user)
}

# The user records an id names. input.users may be an object keyed by id or a list of rows that carry their own
# id: indexing a list with a string id is undefined, so a session or a manager was never found and the checks that
# look a user up silently never judged (validation 2026-12-25). A row matches on its id field (string or number).
_users_with_id(id) := [u] if {
	is_object(input.users)
	u := input.users[id]
} else := [u |
	is_array(input.users)
	some u in input.users
	is_object(u)
	_id_matches(object.get(u, "id", null), id)
]

_id_matches(a, b) if {
	a != null
	a == b
}

_id_matches(a, b) if {
	is_number(a)
	is_string(b)
	format_int(a, 10) == b
}

_id_matches(a, b) if {
	is_string(a)
	is_number(b)
	a == format_int(b, 10)
}

session_monitoring_adequate(session) if {
	session.monitoring.enabled == true
	session.monitoring.recording == true
	session.monitoring.real_time_alerts == true
	session.monitoring.activity_logging == true
}

emergency_access_controlled if {
	# Emergency access procedures must be documented and controlled
	every access in input.emergency_access {
		emergency_access_valid(access)
	}
}

emergency_access_valid(access) if {
	_stated(access.incident_number)
	_stated(access.business_justification)
	_person_stated(access.approver)
	access.time_limited == true
	access.monitoring_enabled == true
	emergency_access_not_expired(access)
}

emergency_access_not_expired(access) if {
	expiration_ns := time.parse_rfc3339_ns(access.expiration_time)
	expiration_ns > time.now_ns()
}

# Segregation of Duties (SoD)
# Corporate Policy: "Critical business processes must have segregation of duties"
segregation_of_duties_enforced if {
	users_present
	conflicting_roles_prevented
	financial_process_separation
	it_process_separation
	approval_workflow_separation
}

conflicting_roles_prevented if {
	_users_have({"roles"})

	# Users cannot have conflicting roles
	violations := [user |
		user = input.users[_]
		has_conflicting_roles(user)
	]
	count(violations) == 0
}

has_conflicting_roles(user) if {
	# Check for known conflicting role combinations
	user_roles := {_word(role.name) | role := user.roles[_]}
	some conflict in conflicting_role_combinations
	count(user_roles & conflict.roles) >= 2
}

conflicting_role_combinations := [
	{"roles": {"developer", "production_deployer"}, "reason": "Development and production deployment separation"},
	{"roles": {"financial_preparer", "financial_approver"}, "reason": "Financial preparation and approval separation"},
	{"roles": {"user_provisioner", "user_approver"}, "reason": "User provisioning and approval separation"},
	{"roles": {"security_admin", "auditor"}, "reason": "Security administration and audit separation"},
	{"roles": {"database_admin", "application_developer"}, "reason": "Database administration and development separation"},
	{"roles": {"backup_admin", "restore_approver"}, "reason": "Backup administration and restore approval separation"},
]

financial_process_separation if {
	# Financial processes must have proper separation
	financial_sod_violations := [violation |
		process = input.financial_processes[_]
		not financial_process_properly_separated(process)

		# a row without a name or participants is still counted (the object was undefined and dropped before)
		violation = {
			"process": _get(process, "name", "<name not collected>"),
			"issue": "inadequate_separation",
			"participants": _get(process, "participants", "not collected"),
		}
	]
	count(financial_sod_violations) == 0
}

financial_process_properly_separated(process) if {
	# a process row without its participants names nobody to separate: it is not "properly separated"
	_participants_readable(process)

	# Financial processes need separate people for different roles
	# Pair user_id with the SAME participant's role (independent wildcards put every
	# participant's id into every role set as soon as anyone held that role).
	preparers := {p.user_id | some p in process.participants; _word(p.role) == "preparer"}
	approvers := {p.user_id | some p in process.participants; _word(p.role) == "approver"}
	reviewers := {p.user_id | some p in process.participants; _word(p.role) == "reviewer"}

	# No overlap between preparers and approvers
	count(preparers & approvers) == 0

	# No overlap between preparers and reviewers (for critical processes)
	financial_reviewer_separation_ok(process, preparers, reviewers)
}

# Who holds which role must be known for every participant: one without a role or an id could be the overlap.
_participants_readable(process) if {
	_rows(process.participants)
	every p in process.participants {
		_stated(p.user_id)
		_text(p.role)
	}
}

financial_reviewer_separation_ok(process, _, _) if {
	_word(process.criticality_level) in {"high", "important", "medium", "moderate", "standard", "normal", "low", "non_critical"}
}

financial_reviewer_separation_ok(_, preparers, reviewers) if {
	count(preparers & reviewers) == 0
}

it_process_separation if {
	# IT processes must have proper separation
	it_sod_violations := [violation |
		process = input.it_processes[_]
		not it_process_properly_separated(process)
		violation = {
			"process": _get(process, "name", "<name not collected>"),
			"issue": "inadequate_separation",
		}
	]
	count(it_sod_violations) == 0
}

it_process_properly_separated(process) if {
	_participants_readable(process)
	developers := {p.user_id | some p in process.participants; _word(p.role) == "developer"}
	deployers := {p.user_id | some p in process.participants; _word(p.role) == "deployer"}
	approvers := {p.user_id | some p in process.participants; _word(p.role) == "approver"}

	# Developers cannot deploy to production
	it_deployment_separation_ok(process, developers, deployers)

	# Developers cannot approve their own deployments
	count(developers & approvers) == 0
}

it_deployment_separation_ok(process, _, _) if {
	_word(process.environment) in {"development", "dev", "qa", "test", "testing", "uat", "staging", "integration", "sandbox"}
}

it_deployment_separation_ok(_, developers, deployers) if {
	count(developers & deployers) == 0
}

approval_workflow_separation if {
	# Approval workflows must enforce separation
	workflow_violations := [workflow |
		workflow = input.approval_workflows[_]
		not approval_workflow_properly_configured(workflow)
	]
	count(workflow_violations) == 0
}

approval_workflow_properly_configured(workflow) if {
	# Requesters cannot approve their own requests
	workflow.self_approval_prohibited == true

	# Multiple approvers required for high-risk requests
	workflow_approval_count_valid(workflow)

	# Escalation procedures in place
	workflow.escalation_procedures_defined == true
}

workflow_approval_count_valid(workflow) if {
	_word(workflow.risk_level) in {"medium", "moderate", "low"}
}

workflow_approval_count_valid(workflow) if {
	is_array(workflow.required_approvers)
	count([a | some a in workflow.required_approvers; _defined(a)]) >= 2
}

# Account Lifecycle Management
# Corporate Policy: "User accounts must be properly provisioned, maintained, and deprovisioned"
account_lifecycle_managed if {
	users_present
	account_provisioning_controlled
	account_maintenance_performed
	account_deprovisioning_timely
	orphaned_accounts_managed
}

account_provisioning_controlled if {
	_users_have({"status"})

	# New accounts must follow proper procedures
	violations := [user |
		user = input.users[_]
		_word(user.status) in {"active", "enabled"}
		not account_provisioning_adequate(user)
	]
	count(violations) == 0
}

account_provisioning_adequate(user) if {
	user.provisioning.manager_approval == true
	user.provisioning.hr_verification == true
	user.provisioning.security_clearance_verified == true
	user.provisioning.access_request_documented == true
}

account_maintenance_performed if {
	_users_have({"status", "roles"})

	# Accounts must be regularly reviewed and updated
	overdue_reviews := [user |
		user = input.users[_]
		_word(user.status) in {"active", "enabled"}
		account_review_overdue(user)
	]
	count(overdue_reviews) == 0
}

# A review is overdue unless a parseable last_access_review is within the allowed
# window: a missing or ISO-8601/unparseable date used to make the user "not overdue".
account_review_overdue(user) if {
	not account_review_current(user)
}

account_review_current(user) if {
	days_since_review := (time.now_ns() - date_ns(user.last_access_review)) / (((24 * 60) * 60) * 1000000000)
	days_since_review >= 0
	days_since_review <= review_frequency_days(user)
}

review_frequency_days(user) := 30 if {
	user_has_privileged_access(user)
}

review_frequency_days(user) := 90 if {
	not user_has_privileged_access(user)
}

account_deprovisioning_timely if {
	_users_have({"employment_status", "roles"})

	# Terminated users must be deprovisioned promptly
	violations := [user |
		user = input.users[_]
		_word(user.employment_status) in _departed
		not account_deprovisioning_adequate(user)
	]
	count(violations) == 0
}

account_deprovisioning_adequate(user) if {
	_word(user.status) == "disabled"
	termination_hours := (time.now_ns() - date_ns(user.termination_date)) / ((60 * 60) * 1000000000)
	termination_hours <= max_deprovisioning_hours(user)
}

max_deprovisioning_hours(user) := 2 if {
	user_has_privileged_access(user)
}

max_deprovisioning_hours(user) := 4 if {
	not user_has_privileged_access(user)
}

orphaned_accounts_managed if {
	_users_have({"status"})

	# Accounts without active owners must be identified and managed
	orphaned := [user |
		user = input.users[_]
		_word(user.status) in {"active", "enabled"}
		account_is_orphaned(user)
	]
	count(orphaned) == 0
}

account_is_orphaned(user) if {
	not _stated(_get(user, "manager_id", null))
}

account_is_orphaned(user) if {
	some manager in _users_with_id(user.manager_id)
	_word(_get(manager, "status", null)) != "active"
}

# A manager_id that names no known user is an orphan too.
account_is_orphaned(user) if {
	_stated(_get(user, "manager_id", null))
	count(_users_with_id(user.manager_id)) == 0
}

# Access Monitoring and Alerting
# Corporate Policy: "All access must be monitored and suspicious activity detected"
access_monitoring_enabled if {
	# no system is no evidence: `every system` over an empty list holds for nothing
	_systems_collected
	login_monitoring_configured
	privilege_escalation_detected
	suspicious_activity_alerting
	access_pattern_analysis
}

login_monitoring_configured if {
	# All login attempts must be logged and monitored
	every system in input.systems {
		system.login_monitoring.enabled == true
		is_number(system.login_monitoring.failed_attempts_threshold)

		# 0 or less is "never lock out", not a limit of at most 5 (it passed until 2026-12-16)
		system.login_monitoring.failed_attempts_threshold >= 1
		system.login_monitoring.failed_attempts_threshold <= 5
		is_number(system.login_monitoring.lockout_duration)
		system.login_monitoring.lockout_duration >= 30 # minutes
	}
}

privilege_escalation_detected if {
	# Privilege escalation attempts must be detected
	every system in input.systems {
		system.privilege_monitoring.enabled == true
		system.privilege_monitoring.sudo_logging == true
		system.privilege_monitoring.admin_activity_monitoring == true
	}
}

suspicious_activity_alerting if {
	# Suspicious access patterns must trigger alerts
	every alert_rule in input.access_monitoring.alert_rules {
		alert_rule.enabled == true
		is_number(alert_rule.response_time_minutes)
		alert_rule.response_time_minutes >= 0
		alert_rule.response_time_minutes <= alert_response_time(_word(alert_rule.severity))
	}
}

alert_response_time("critical") := 5 # 5 minutes
alert_response_time("high") := 15 # 15 minutes
alert_response_time("medium") := 60 # 1 hour
alert_response_time("low") := 240 # 4 hours

access_pattern_analysis if {
	# Access patterns must be analyzed for anomalies
	input.access_monitoring.behavioral_analysis.enabled == true
	input.access_monitoring.geolocation_monitoring.enabled == true
	input.access_monitoring.time_based_analysis.enabled == true
}

# Multi-Factor Authentication (MFA) Requirements
# Corporate Policy: "MFA required for all privileged access and sensitive systems"
mfa_requirements_met if {
	privileged_users_have_mfa
	sensitive_systems_require_mfa
	mfa_backup_methods_configured
	mfa_policy_enforced
}

privileged_users_have_mfa if {
	_users_have({"roles"})

	# All privileged users must have MFA enabled
	violations := [user |
		user = input.users[_]
		user_has_privileged_access(user)
		not user.mfa_enabled == true
	]
	count(violations) == 0
}

sensitive_systems_require_mfa if {
	_systems_have({"sensitivity_level"})

	# Sensitive systems must enforce MFA
	violations := [system |
		system = input.systems[_]
		_word(system.sensitivity_level) in {"confidential", "restricted"}
		not system.mfa_required == true
	]
	count(violations) == 0
}

mfa_backup_methods_configured if {
	_users_have({"mfa_enabled"})

	# Users must have backup MFA methods
	# A user whose mfa_methods is absent, null or not a list has no backup method on record: until 2026-12-16
	# `count` was undefined there, the user was not counted, and the check passed.
	violations := [user |
		user = input.users[_]
		user.mfa_enabled == true
		not _has_backup_mfa_method(user)
	]
	count(violations) == 0
}

_has_backup_mfa_method(user) if {
	is_array(user.mfa_methods)
	count([m | some m in user.mfa_methods; _defined(m)]) >= 2
}

mfa_policy_enforced if {
	# MFA policy must be technically enforced
	input.mfa_policy.enforcement_mode == "enforced"
	input.mfa_policy.bypass_allowed == false
	is_number(input.mfa_policy.session_timeout_minutes)

	# 0 or less is "no timeout", not a timeout of at most 8 hours (it passed until 2026-12-16)
	input.mfa_policy.session_timeout_minutes > 0
	input.mfa_policy.session_timeout_minutes <= 480 # 8 hours max
}

# Access Control Violations and Remediation
access_control_violations := violations if {
	violations := array.concat(
		rbac_violations,
		array.concat(
			privileged_access_violations,
			array.concat(
				sod_violations,
				array.concat(
					lifecycle_violations,
					array.concat(monitoring_violations, array.concat(row_evidence_violations, unmet_control_violations)),
				),
			),
		),
	)
}

rbac_violations := array.concat(_users_evidence("no user's role assignments could be judged"), _rbac_violations_per_item)

_rbac_violations_per_item := [violation |
	some k, user in input.users
	uid := _row_name(input.users, k, user)
	excessive_permissions(user)
	violation = {
		"type": "excessive_permissions",
		"severity": "high",
		"user_id": uid,
		"description": sprintf("User %s has excessive permissions for job function %s", [uid, object.get(user, "job_function", "<not set>")]),
		"remediation": "Review and remove unnecessary role assignments",
	}
]

privileged_access_violations := array.concat(_users_evidence("no privileged user could be judged"), _privileged_access_violations_per_item)

_privileged_access_violations_per_item := [violation |
	some k, user in input.users
	uid := _row_name(input.users, k, user)
	user_has_privileged_access(user)
	not privileged_controls_adequate(user)
	violation = {
		"type": "inadequate_privileged_controls",
		"severity": "critical",
		"user_id": uid,
		"description": sprintf("Privileged user %s lacks adequate security controls", [uid]),
		"remediation": "Implement MFA, session recording, and approval workflows",
	}
]

sod_violations := array.concat(_users_evidence("no user's roles could be checked for conflicts"), _sod_violations_per_item)

_sod_violations_per_item := [violation |
	some k, user in input.users
	uid := _row_name(input.users, k, user)
	has_conflicting_roles(user)
	violation = {
		"type": "segregation_of_duties",
		"severity": "high",
		"user_id": uid,
		"description": sprintf("User %s has conflicting roles that violate segregation of duties", [uid]),
		"remediation": "Remove conflicting role assignments and redistribute duties",
	}
]

lifecycle_violations := array.concat(_users_evidence("no account could be checked against employment status"), _lifecycle_violations_per_item)

_lifecycle_violations_per_item := [violation |
	some k, user in input.users
	uid := _row_name(input.users, k, user)
	_word(user.employment_status) in _departed
	_word(user.status) in {"active", "enabled"}
	violation = {
		"type": "account_deprovisioning",
		"severity": "critical",
		"user_id": uid,
		"description": sprintf("Terminated user %s still has active account", [uid]),
		"remediation": "Immediately disable account and revoke all access",
	}
]

monitoring_violations := array.concat(_systems_evidence("no system's access monitoring could be judged"), _monitoring_violations_per_item)

_monitoring_violations_per_item := [violation |
	some k, system in input.systems
	sid := _row_name(input.systems, k, system)

	# only the boolean true is "enabled"; a row without login_monitoring lacks it too
	not object.get(system, ["login_monitoring", "enabled"], null) == true
	violation = {
		"type": "access_monitoring",
		"severity": "medium",
		"system_id": sid,
		"description": sprintf("System %s lacks proper access monitoring", [sid]),
		"remediation": "Enable comprehensive access logging and monitoring",
	}
]

# A verdict that is false always comes with a finding (review of 2026-12-16, defect 14): each of the six controls
# that does not hold is reported with the names of its checks that did not hold. Before, a control could fail on a
# check that has no per-item finding (MFA policy, emergency access, alert rules, an empty row) and leave
# access_control_violations empty.
_control_parts := {
	"rbac_implemented": {
		"users_present": users_present,
		"all_users_have_roles": all_users_have_roles,
		"roles_follow_least_privilege": roles_follow_least_privilege,
		"role_definitions_documented": role_definitions_documented,
		"role_assignments_justified": role_assignments_justified,
	},
	"privileged_access_managed": {
		"privileged_accounts_identified": privileged_accounts_identified,
		"privileged_access_controls_enforced": privileged_access_controls_enforced,
		"privileged_sessions_monitored": privileged_sessions_monitored,
		"emergency_access_controlled": emergency_access_controlled,
	},
	"segregation_of_duties_enforced": {
		"users_present": users_present,
		"conflicting_roles_prevented": conflicting_roles_prevented,
		"financial_process_separation": financial_process_separation,
		"it_process_separation": it_process_separation,
		"approval_workflow_separation": approval_workflow_separation,
	},
	"account_lifecycle_managed": {
		"users_present": users_present,
		"account_provisioning_controlled": account_provisioning_controlled,
		"account_maintenance_performed": account_maintenance_performed,
		"account_deprovisioning_timely": account_deprovisioning_timely,
		"orphaned_accounts_managed": orphaned_accounts_managed,
	},
	"access_monitoring_enabled": {
		"systems_collected": _systems_collected,
		"login_monitoring_configured": login_monitoring_configured,
		"privilege_escalation_detected": privilege_escalation_detected,
		"suspicious_activity_alerting": suspicious_activity_alerting,
		"access_pattern_analysis": access_pattern_analysis,
	},
	"mfa_requirements_met": {
		"privileged_users_have_mfa": privileged_users_have_mfa,
		"sensitive_systems_require_mfa": sensitive_systems_require_mfa,
		"mfa_backup_methods_configured": mfa_backup_methods_configured,
		"mfa_policy_enforced": mfa_policy_enforced,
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

# Access Control Score
access_control_score := score if {
	total_checks := 6
	passed_checks := count([check |
		checks = [
			rbac_implemented,
			privileged_access_managed,
			segregation_of_duties_enforced,
			account_lifecycle_managed,
			access_monitoring_enabled,
			mfa_requirements_met,
		]
		check = checks[_]
		check == true
	])
	score := (passed_checks * 100) / total_checks
}

# Compliance Framework Mapping
sox_access_control_compliant if {
	access_control_compliant
	segregation_of_duties_enforced

	# Additional SOX-specific controls
	# Only users with financial reporting access are in SOX scope.
	every user in [u | some u in input.users; "financial_reporting" in u.system_access] {
		user.quarterly_access_review == true
	}
}

pci_dss_access_control_compliant if {
	access_control_compliant

	# Additional PCI DSS requirements
	# Only users with cardholder data access are in PCI DSS scope.
	every user in [u | some u in input.users; "cardholder_data" in u.data_access] {
		user.mfa_enabled == true
		user.unique_user_id == true
	}
}

# Policy Metadata
access_control_metadata := {
	"policy_name": "Access Control and Identity Management Policy",
	"version": "2.3",
	"effective_date": "2025-01-01",
	"last_updated": "2025-10-05",
	"policy_owner": "Chief Information Security Officer",
	"compliance_frameworks": ["SOX", "PCI DSS", "ISO 27001", "NIST CSF"],
	"enforcement_level": "mandatory",
	"review_frequency": "quarterly",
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
