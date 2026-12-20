# METADATA
# title: "ISO/IEC 27001 technical fact checks — 2013 group A.9 Access control, re-keyed to 2022 Annex A A.5.15-A.5.18, A.8.2-A.8.5, A.8.18"
# custom:
#   class: compliance
#   framework: iso27001
#   source: iso
#   domains: [isms]
#   coverage:
#     checks: 13
#     cited: 2
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.4.2
package iso27001.access_control

import rego.v1

# Organisation-defined values (2026-11-17). ISO/IEC 27002:2022 controls are not publicly described
# as fixing periods, counts or percentages, and the licensed text was not read; the limits this module
# used to hard-code are now the organisation's own stated values, read from
# input.iso27001.org_defined.<name>. The observed value is compared with it; either one missing or not
# a number fails the check (is_number guards: OPA orders null below numbers, strings above).
_odp(name) := v if {
	v := input.iso27001.org_defined[name]
	is_number(v)
	v > 0 # 0 is no limit, period or minimum anybody set
}

_actual(path) := v if {
	v := object.get(input, path, null)
	is_number(v)
}

# An interval, a timeout or an attempt limit: zero or less means "never" or "disabled" and does not pass.
_at_most(path, name) if {
	_actual(path) > 0
	_actual(path) <= _odp(name)
}

_at_least(path, name) if _actual(path) >= _odp(name)

# Defaults so report/details never collapse to {} on empty input
default business_requirements_met := false

default user_access_management := false

default user_registration_process := false

default user_access_provisioning := false

default privileged_access_management := false

default secret_authentication_management := false

default password_policy_compliant := false

default mfa_implemented := false

default secret_handling_secure := false

default access_rights_review := false

default access_rights_removal := false

default user_responsibilities := false

default system_application_access_control := false

default information_access_restriction := false

default secure_logon_procedures := false

default password_management_system := false

default privileged_utility_control := false

default source_code_access_control := false

default compliant := false

# ISO/IEC 27001 fact checks, written against the ISO/IEC 27001:2013 Annex A group A.9 Access control.
# The 2013 ids in the comments below are kept for traceability; the 2022 Annex A control each check
# decides is noted as (2022: A.x.y) and is wired in data.iso27001.fact_checks (../iso27001_policy.rego).
# Technical controls for managing access to information and information processing facilities

# A.9.1 - Business requirements for access control (2022: A.5.15)
business_requirements_met if {
	input.access_control.policy.documented == true
	input.access_control.policy.approved == true
	input.access_control.policy.communicated == true
	input.access_control.access_rules.defined == true
	input.access_control.access_rules.enforced == true
}

# A.9.2 - User access management
user_access_management if {
	# A.9.2.1 - User registration and de-registration
	user_registration_process

	# A.9.2.2 - User access provisioning
	user_access_provisioning

	# A.9.2.3 - Management of privileged access rights
	privileged_access_management

	# A.9.2.4 - Management of secret authentication information
	secret_authentication_management

	# A.9.2.5 - Review of user access rights
	access_rights_review

	# A.9.2.6 - Removal or adjustment of access rights
	access_rights_removal
}

# A.9.2.1 - User registration and de-registration process (2022: A.5.16)
user_registration_process if {
	input.user_management.registration.formal_process == true
	input.user_management.registration.authorization_required == true
	input.user_management.registration.documented == true
	is_array(input.user_management.unauthorized_users) # a string or other type is not an empty list
	count(input.user_management.unauthorized_users) == 0
}

# A.9.2.2 - User access provisioning (2022: A.5.18)
user_access_provisioning if {
	input.user_management.provisioning.least_privilege == true
	input.user_management.provisioning.role_based == true
	input.user_management.provisioning.approval_required == true
	input.user_management.provisioning.automated_tools == true
}

# A.9.2.3 - Management of privileged access rights (2022: A.8.2)
privileged_access_management if {
	input.privileged_access.allocation_restricted == true
	input.privileged_access.regular_review == true
	input.privileged_access.monitoring_enabled == true
	input.privileged_access.multi_factor_auth == true
	is_array(input.privileged_access.shared_accounts) # a string or other type is not an empty list
	count(input.privileged_access.shared_accounts) == 0
}

# A.9.2.4 - Management of secret authentication information (2022: A.5.17)
secret_authentication_management if {
	# Password policy enforcement
	password_policy_compliant

	# Multi-factor authentication
	mfa_implemented

	# Secret storage and handling
	secret_handling_secure
}

password_policy_compliant if {
	_at_least(["authentication", "password_policy", "min_length"], "password_min_length")
	input.authentication.password_policy.complexity_required == true
	input.authentication.password_policy.expiry_enabled == true
	_at_least(["authentication", "password_policy", "history_count"], "password_history_count")
	input.authentication.password_policy.lockout_enabled == true
}

mfa_implemented if {
	input.authentication.mfa.enabled == true
	input.authentication.mfa.required_for_admin == true
	input.authentication.mfa.required_for_remote == true
}

secret_handling_secure if {
	input.authentication.secrets.encrypted_storage == true
	input.authentication.secrets.access_controlled == true
	input.authentication.secrets.regular_rotation == true
	input.authentication.secrets.secure_transmission == true
}

# A.9.2.5 - Review of user access rights (2022: A.5.18)
access_rights_review if {
	input.access_review.regular_schedule == true
	input.access_review.management_approval == true
	input.access_review.documented_results == true
	input.access_review.remediation_tracked == true

	# Reviews should be at least quarterly
	_at_most(["access_review", "frequency_days"], "access_review_interval_days")
}

# A.9.2.6 - Removal or adjustment of access rights (2022: A.5.18)
access_rights_removal if {
	input.access_removal.immediate_termination == true
	input.access_removal.role_change_adjustment == true
	input.access_removal.automated_process == true
	input.access_removal.verification_required == true
}

# A.9.3 - User responsibilities (2022: A.5.17)
user_responsibilities if {
	input.user_responsibilities.password_protection == true
	input.user_responsibilities.unattended_sessions == true
	input.user_responsibilities.clear_desk_policy == true
	input.user_responsibilities.training_completed == true
}

# A.9.4 - System and application access control
system_application_access_control if {
	# A.9.4.1 - Information access restriction
	information_access_restriction

	# A.9.4.2 - Secure log-on procedures
	secure_logon_procedures

	# A.9.4.3 - Password management system
	password_management_system

	# A.9.4.4 - Use of privileged utility programs
	privileged_utility_control

	# A.9.4.5 - Access control to program source code
	source_code_access_control
}

# A.9.4.1 - Information access restriction (2022: A.8.3)
information_access_restriction if {
	input.system_access.need_to_know == true
	input.system_access.role_based_control == true
	input.system_access.data_classification_enforced == true
	input.system_access.segregation_of_duties == true
}

# A.9.4.2 - Secure log-on procedures (2022: A.8.5)
secure_logon_procedures if {
	input.logon.user_identification_required == true
	input.logon.authentication_required == true
	input.logon.session_timeout_configured == true
	input.logon.failed_attempt_lockout == true
	input.logon.warning_message_displayed == true

	# Session timeout should be reasonable (max 30 minutes)
	_at_most(["logon", "session_timeout_minutes"], "session_timeout_minutes")

	# Failed attempt lockout should be strict
	_at_most(["logon", "max_failed_attempts"], "max_failed_logon_attempts")
}

# A.9.4.3 - Password management system (2022: A.5.17)
password_management_system if {
	input.password_system.centralized_management == true
	input.password_system.policy_enforcement == true
	input.password_system.secure_storage == true
	input.password_system.change_notification == true
	input.password_system.temporary_passwords_controlled == true
}

# A.9.4.4 - Use of privileged utility programs (2022: A.8.18)
privileged_utility_control if {
	input.privileged_utilities.restricted_access == true
	input.privileged_utilities.logging_enabled == true
	input.privileged_utilities.approval_required == true
	input.privileged_utilities.monitoring_active == true
}

# A.9.4.5 - Access control to program source code (2022: A.8.4)
source_code_access_control if {
	input.source_code.version_control == true
	input.source_code.access_restricted == true
	input.source_code.change_approval == true
	input.source_code.backup_protected == true
	input.source_code.audit_trail == true
}

# Overall access control compliance
compliant if {
	business_requirements_met
	user_access_management
	user_responsibilities
	system_application_access_control
}

# Detailed compliance reporting
compliance_details := {
	"business_requirements": business_requirements_met,
	"user_access_management": {
		"user_registration": user_registration_process,
		"access_provisioning": user_access_provisioning,
		"privileged_access": privileged_access_management,
		"secret_management": secret_authentication_management,
		"access_review": access_rights_review,
		"access_removal": access_rights_removal,
	},
	"user_responsibilities": user_responsibilities,
	"system_application_access": {
		"information_restriction": information_access_restriction,
		"secure_logon": secure_logon_procedures,
		"password_management": password_management_system,
		"privileged_utilities": privileged_utility_control,
		"source_code_access": source_code_access_control,
	},
	"overall_compliant": compliant,
}
