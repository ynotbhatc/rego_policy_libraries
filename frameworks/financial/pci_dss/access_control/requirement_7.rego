# PCI DSS v4.0.1 Requirement 7 - Restrict Access to System Components and Cardholder Data
# by Business Need to Know

# METADATA
# title: "PCI DSS v4.0.1 Requirement 7 - Restrict Access to System Components and Cardholder Data"
# custom:
#   class: compliance
#   framework: pci_dss
#   source: pci-ssc
#   domains: [financial, payment-cards]
#   coverage:
#     checks: 10
#     cited: 3
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.4.2
package pci_dss.access_control.requirement_7

import rego.v1

# Numbers are compared only when they are numbers: OPA orders every string above every number, so a string
# such as "5" would otherwise satisfy `>= 12` (audit 2026-11-17 follow-up).
# Every use below is a recurring interval (days or months between runs). An interval of zero or less is not
# a schedule ("not scheduled", "disabled"), so it does not pass (threshold review 2026-12-04; Requirement 8
# guards the same case with _num_ge(x, 1)).
_num_le(x, n) if {
	is_number(x)
	x > 0
	x <= n
}

# =================================================================
# 7.1 - Processes and mechanisms for restricting access
# =================================================================

# x.1.1: documented, kept up to date (current), in use (approved). No annual review is part of x.1.1; the
# annual review is 12.1.2 for the information security policy (audit 2026-11-17 follow-up).
access_control_policies_established if {
	input.pci.access_control.policies.documented == true
	input.pci.access_control.policies.approved == true
	input.pci.access_control.policies.current == true
}

access_control_roles_defined if {
	input.pci.access_control.roles.defined == true
	input.pci.access_control.responsibilities.assigned == true
	input.pci.access_control.accountability.established == true
}

# =================================================================
# 7.2 - Access to system components and data is appropriately defined and assigned
# =================================================================

# Access model based on least privilege and need to know
least_privilege_access_model if {
	input.pci.access_model.least_privilege.implemented == true
	input.pci.access_model.need_to_know.enforced == true
	input.pci.access_model.default_deny.configured == true
	input.pci.access_model.access_rules.documented == true
}

# Role-based access control implemented
rbac_implemented if {
	input.pci.rbac.enabled == true
	input.pci.rbac.roles.defined == true
	input.pci.rbac.roles.cde_access.restricted == true
	input.pci.rbac.privilege_assignment.approved == true
	input.pci.rbac.conflicting_duties.prevented == true
}

# Access to all system components based on individual job function
job_function_based_access if {
	input.pci.access_assignment.job_functions.documented == true
	input.pci.access_assignment.access_required.justified == true
	input.pci.access_assignment.approval_required == true
	input.pci.access_assignment.manager_approval == true
}

# Privileged user access managed
privileged_access_managed if {
	input.pci.privileged_access.inventory.maintained == true
	input.pci.privileged_access.assignment.approved == true
	input.pci.privileged_access.separation_from_normal.enforced == true
	input.pci.privileged_access.just_in_time.available == true
	input.pci.privileged_access.monitoring.enabled == true
}

# Third-party access managed
third_party_access_managed if {
	input.pci.third_party_access.inventory.maintained == true
	input.pci.third_party_access.need_to_know.enforced == true
	input.pci.third_party_access.time_limited == true
	input.pci.third_party_access.mfa.required == true
	input.pci.third_party_access.monitoring.enabled == true
}

# =================================================================
# 7.2.4 - All user accounts reviewed at least every 6 months
# =================================================================

user_access_reviews if {
	input.pci.access_review.performed == true
	_num_le(input.pci.access_review.frequency_months, 6)
	input.pci.access_review.all_accounts.included == true
	input.pci.access_review.results.documented == true
	input.pci.access_review.inappropriate_access.removed == true
}

# =================================================================
# 7.2.5 - Application and system accounts managed
# =================================================================

application_system_accounts_managed if {
	input.pci.system_accounts.inventory.maintained == true
	input.pci.system_accounts.access.limited_to_functions_needed == true
	input.pci.system_accounts.interactive_login.disabled_unless_needed == true
	input.pci.system_accounts.review.annually == true
}

# =================================================================
# 7.3 - Access to system components and data managed via an access control system
# =================================================================

access_control_system if {
	input.pci.acs.implemented == true
	input.pci.acs.all_cde_system_components.covered == true
	input.pci.acs.default_deny.configured == true
	input.pci.acs.settings.restriction_unless_specifically_allowed == true
}

# Every control referenced by the score, findings and roll-up has a default so a failing
# control reports false instead of making the whole score/findings undefined.
default access_control_policies_established := false

default access_control_roles_defined := false

default least_privilege_access_model := false

default rbac_implemented := false

default job_function_based_access := false

default privileged_access_managed := false

default third_party_access_managed := false

default user_access_reviews := false

default application_system_accounts_managed := false

default access_control_system := false

default pci_requirement_7_compliant := false

# =================================================================
# Scoring
# =================================================================

pci_requirement_7_compliant if {
	access_control_policies_established
	access_control_roles_defined
	least_privilege_access_model
	rbac_implemented
	job_function_based_access
	privileged_access_managed
	third_party_access_managed
	user_access_reviews
	application_system_accounts_managed
	access_control_system
}

default pci_requirement_7_score := 0

default pci_requirement_7_findings := {}

pci_requirement_7_score := score if {
	controls := [
		access_control_policies_established,
		access_control_roles_defined,
		least_privilege_access_model,
		rbac_implemented,
		job_function_based_access,
		privileged_access_managed,
		third_party_access_managed,
		user_access_reviews,
		application_system_accounts_managed,
		access_control_system,
	]
	passed := count([c | some c in controls; c == true])
	total := count(controls)
	score := (passed / total) * 100
}

pci_requirement_7_findings := {
	"requirement_7_1": {
		"policies_established": access_control_policies_established,
		"roles_defined": access_control_roles_defined,
	},
	"requirement_7_2": {
		"least_privilege": least_privilege_access_model,
		"rbac": rbac_implemented,
		"job_function_access": job_function_based_access,
		"privileged_access": privileged_access_managed,
		"third_party_access": third_party_access_managed,
		"user_access_reviews": user_access_reviews,
		"system_accounts": application_system_accounts_managed,
	},
	"requirement_7_3": {"access_control_system": access_control_system},
	"overall_score": pci_requirement_7_score,
	"overall_compliant": pci_requirement_7_compliant,
}

# BEGIN evidence_spec (generated by scripts/gen_pci_dss_evidence_spec.py; do not edit by hand)
# The facts each check that gates pci_requirement_7_compliant reads, for pci_dss.main: a failing check is
# "evidence missing" when no alternative holds a present, non-compliant fact and some fact is absent or of
# the wrong type. Term tests are described in the generator's docstring.
evidence_spec := {
	"access_control_policies_established": {
		"passed": access_control_policies_established,
		"alternatives": [
			[["pci.access_control.policies.documented", "true"], ["pci.access_control.policies.approved", "true"], ["pci.access_control.policies.current", "true"]],
		],
	},
	"access_control_roles_defined": {
		"passed": access_control_roles_defined,
		"alternatives": [
			[["pci.access_control.roles.defined", "true"], ["pci.access_control.responsibilities.assigned", "true"], ["pci.access_control.accountability.established", "true"]],
		],
	},
	"least_privilege_access_model": {
		"passed": least_privilege_access_model,
		"alternatives": [
			[["pci.access_model.least_privilege.implemented", "true"], ["pci.access_model.need_to_know.enforced", "true"], ["pci.access_model.default_deny.configured", "true"], ["pci.access_model.access_rules.documented", "true"]],
		],
	},
	"rbac_implemented": {
		"passed": rbac_implemented,
		"alternatives": [
			[["pci.rbac.enabled", "true"], ["pci.rbac.roles.defined", "true"], ["pci.rbac.roles.cde_access.restricted", "true"], ["pci.rbac.privilege_assignment.approved", "true"], ["pci.rbac.conflicting_duties.prevented", "true"]],
		],
	},
	"job_function_based_access": {
		"passed": job_function_based_access,
		"alternatives": [
			[["pci.access_assignment.job_functions.documented", "true"], ["pci.access_assignment.access_required.justified", "true"], ["pci.access_assignment.approval_required", "true"], ["pci.access_assignment.manager_approval", "true"]],
		],
	},
	"privileged_access_managed": {
		"passed": privileged_access_managed,
		"alternatives": [
			[["pci.privileged_access.inventory.maintained", "true"], ["pci.privileged_access.assignment.approved", "true"], ["pci.privileged_access.separation_from_normal.enforced", "true"], ["pci.privileged_access.just_in_time.available", "true"], ["pci.privileged_access.monitoring.enabled", "true"]],
		],
	},
	"third_party_access_managed": {
		"passed": third_party_access_managed,
		"alternatives": [
			[["pci.third_party_access.inventory.maintained", "true"], ["pci.third_party_access.need_to_know.enforced", "true"], ["pci.third_party_access.time_limited", "true"], ["pci.third_party_access.mfa.required", "true"], ["pci.third_party_access.monitoring.enabled", "true"]],
		],
	},
	"user_access_reviews": {
		"passed": user_access_reviews,
		"alternatives": [
			[["pci.access_review.performed", "true"], ["pci.access_review.frequency_months", "le", 6], ["pci.access_review.all_accounts.included", "true"], ["pci.access_review.results.documented", "true"], ["pci.access_review.inappropriate_access.removed", "true"]],
		],
	},
	"application_system_accounts_managed": {
		"passed": application_system_accounts_managed,
		"alternatives": [
			[["pci.system_accounts.inventory.maintained", "true"], ["pci.system_accounts.access.limited_to_functions_needed", "true"], ["pci.system_accounts.interactive_login.disabled_unless_needed", "true"], ["pci.system_accounts.review.annually", "true"]],
		],
	},
	"access_control_system": {
		"passed": access_control_system,
		"alternatives": [
			[["pci.acs.implemented", "true"], ["pci.acs.all_cde_system_components.covered", "true"], ["pci.acs.default_deny.configured", "true"], ["pci.acs.settings.restriction_unless_specifically_allowed", "true"]],
		],
	},
}

# END evidence_spec
