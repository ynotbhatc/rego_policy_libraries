# CIS Microsoft 365 Foundations Benchmark v7.0.0
# Section 5 -- Microsoft Entra admin center
#
# Section 5 is the largest in the benchmark: 63 of its 160
# recommendations, 39% of the whole. 53 are evaluated here.
#
# DROPPED FROM THE PRE-v7 LIBRARY: the "Security Defaults" check. v7.0.0
# has no Security Defaults recommendation. The check was removed rather
# than renumbered -- inventing an id is the defect this rewrite exists to
# fix.
#
# NOT EVALUATED HERE. The other 10 of section 5 are carried by the ledger
# in attestation_validation.rego:
#
#   5.1.2.4, 5.2.4.1-5   requires_attestation  no app-only read path
#   5.1.2.5, 5.1.2.6,
#   5.1.3.2, 5.1.3.3     unresolved            collectability unestablished
#
# 5.1.6.1, 5.3.4 and 5.3.5 were the third category -- known automatable,
# never built. All three are evaluated here as of 2026-08-25.
#
# This comment previously asserted that 5.1.6.1 and 5.3.4 "are reported by
# the attestation module as unresolved". They were not in any of its maps,
# and 5.3.5 was named nowhere at all -- so all three were silently absent
# from the assessment. A comment is not a mechanism: the report says what
# it emits, not what a source file claims it emits. That gap is now
# enforced by scripts/check_cis_coverage.py rather than described here.
#
# Input contract (aac.m365.m365_entra_facts) -- see the module for the
# control-to-endpoint mapping. /policies/authorizationPolicy alone carries
# seven of these controls.
#
# Fields added 2026-12-07, when every value was checked against the benchmark
# text. Each is read fail closed: absent, null or of the wrong type leaves its
# control a failure or evidence missing, never a pass.
#   input.entra.conditional_access_policies[] (Graph conditionalAccessPolicy;
#     conditions as Graph returns them, grantControls as grant_controls,
#     sessionControls as session_controls). Now also read:
#       conditions.applications.{includeApplications, excludeApplications, includeUserActions}
#       conditions.{locations.includeLocations, locations.excludeLocations, platforms.includePlatforms}
#       grant_controls.{operator, authenticationStrength.id, authenticationStrength.allowedCombinations}
#       session_controls.signInFrequency.{type, value, frequencyInterval}
#       session_controls.persistentBrowser.isEnabled
#   input.entra.named_locations[].id, .ip_ranges[]      namedLocation id; ipNamedLocation ipRanges
#   input.entra.app_management.is_enabled               defaultAppManagementPolicy isEnabled
#   input.entra.app_management.{password_credentials, key_credentials}[]
#       .maxLifetime, .restrictForAppsCreatedAfterDateTime   applicationRestrictions
#   input.entra.app_management.service_principal_restrictions.{password_credentials, key_credentials}[]
#       servicePrincipalRestrictions, same fields
#   input.entra.authenticator.include_target_ids[]      microsoftAuthenticator includeTargets[].id
#   input.entra.authenticator.show_app_information_include_target_id
#       featureSettings.displayAppInformationRequiredState.includeTarget.id
#   input.entra.authenticator.show_geographic_location_include_target_id
#       featureSettings.displayLocationInformationRequiredState.includeTarget.id
#   input.entra.system_preferred_mfa_include_target_ids[]
#       authenticationMethodsPolicy systemCredentialPreferences.includeTargets[].id
#   input.entra.password_protection.custom_banned_check_enabled   EnableBannedPasswordCheck
#   input.entra.password_protection.on_premises_mode    BannedPasswordCheckOnPremisesMode
#   input.entra.privileged_role_assignments[]           roleAssignmentScheduleInstances of the
#       privileged roles: {principal_type, principal_id, role_definition_id, assignment_type, end_date_time}
#   input.entra.access_reviews[]                        accessReviewScheduleDefinition:
#       {scope_query, resource_scope_queries[], principal_scope_queries[], reviewers_count,
#        recurrence_pattern_type, recurrence_range_type, recurrence_range_start_date,
#        mail_notifications_enabled, reminder_notifications_enabled,
#        justification_required_on_approval, instance_duration_in_days,
#        auto_apply_decisions_enabled, default_decision}

# METADATA
# title: "CIS Microsoft 365 Foundations Benchmark v7.0.0"
# custom:
#   class: security
#   framework: cis_saas
#   source: cis
#   domains: [saas, m365]
#   coverage:
#     checks: 70
#     cited: 53
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.6.0
package cis_m365_v7.entra

import rego.v1

default compliant := false

# The two guest roles the benchmark accepts for 5.1.6.2: limited access (the
# service default) and the most restrictive role. The third built-in role
# gives guests the same access as members.
GUEST_ROLE_LIMITED := "10dae51f-b6af-4016-8d66-8c2a99b929b3"

GUEST_ROLE_RESTRICTED := "2af84b1e-32c8-42b7-82bc-daa82404023b"

GUEST_ROLES_ACCEPTED := {GUEST_ROLE_LIMITED, GUEST_ROLE_RESTRICTED}

default unavailable := {}

unavailable := input.entra.unavailable if is_object(input.entra.unavailable)

# The collector always sends this map ({} when everything was read). Sent as anything else, it may have named any fact, so
# every fact it can name is taken as not collected.
unavailable := {key: sprintf("the list of facts that could not be collected is not an object (got %s)", [type_name(input.entra.unavailable)]) | some key in object.keys(FACT_CONTROLS)} if {
	not is_object(input.entra.unavailable)
}

default collected := false

collected if {
	input.entra.collected == true
}

available(key) if {
	collected
	not unavailable[key]
}

# Every rule below compares a field only when it has the type the rule expects
# and iterates a list only when it is a list; a missing field or a wrong shape
# leaves the control out of `decidable`, and the evidence rules at the end of
# the file report it by id. It is never read as a pass or as a failure.

# a number, or a string holding an integer (directory settings are strings)
_number(v) := v if is_number(v)

_number(v) := to_number(v) if {
	is_string(v)
	regex.match(`^-?[0-9]+$`, v)
}

# a directory-setting boolean: true/false, or the strings "True"/"False"
_flag(v) := v if is_boolean(v)

_flag(v) := lower(v) == "true" if {
	is_string(v)
	lower(v) in {"true", "false"}
}

_ap := input.entra.authorization_policy if {
	available("authorization_policy")
	is_object(input.entra.authorization_policy)
}

# ── /policies/authorizationPolicy -- seven controls ───────────────────

# CIS 5.1.2.2 -- users must not be able to register applications.
violation contains msg if {
	_ap.allowed_to_create_apps == true
	msg := "CIS 5.1.2.2: users can register applications; any user can create an app registration and consent-phish other users"
}

# CIS 5.1.2.3 -- restrict non-admin users from creating tenants.
violation contains msg if {
	_ap.allowed_to_create_tenants == true
	msg := "CIS 5.1.2.3: non-admin users are not restricted from creating tenants; a user can stand up an unmanaged tenant outside governance"
}

# CIS 5.1.3.1 -- users must not be able to create security groups.
violation contains msg if {
	_ap.allowed_to_create_security_groups == true
	msg := "CIS 5.1.3.1: users can create security groups; group membership drives access, so unmanaged group creation undermines authorization"
}

# CIS 5.1.4.6 -- users restricted from recovering BitLocker keys.
violation contains msg if {
	_ap.allowed_to_read_bitlocker_keys_for_owned_device == true
	msg := "CIS 5.1.4.6: users are not restricted from recovering BitLocker keys for their own device, which defeats disk encryption against a device thief who has the account"
}

# CIS 5.1.5.1 -- user consent to apps must not be allowed.
# permissionGrantPoliciesAssigned holds "managePermissionGrantsForSelf.{id}" for
# each app consent policy that lets users consent for themselves; an empty set
# of those means user consent is disabled. Other entries -- the
# managePermissionGrantsForOwnedResource.* policies for group and team owners --
# are not user consent and do not fail this control.
# https://learn.microsoft.com/en-us/graph/api/resources/defaultuserrolepermissions?view=graph-rest-1.0
USER_CONSENT_PREFIX := "managepermissiongrantsforself."

_grant_ids := _ap.permission_grant_policy_ids_assigned if is_array(_ap.permission_grant_policy_ids_assigned)

violation contains msg if {
	some id in _grant_ids
	is_string(id)
	startswith(lower(id), USER_CONSENT_PREFIX)
	msg := sprintf("CIS 5.1.5.1: user consent to apps accessing company data on their behalf is still permitted (permission grant policy '%s'); consent should be routed to an administrator", [id])
}

# CIS 5.1.6.2 -- guest user access restricted.
violation contains msg if {
	is_string(_ap.guest_user_role_id)
	not lower(_ap.guest_user_role_id) in GUEST_ROLES_ACCEPTED
	msg := sprintf("CIS 5.1.6.2: guest user access is not restricted -- guest role is '%s' rather than the limited or the most restrictive role, so guests can enumerate directory objects", [_ap.guest_user_role_id])
}

# CIS 5.1.6.3 -- guest invitations limited to admins and inviters.
violation contains msg if {
	is_string(_ap.allow_invites_from)
	not _ap.allow_invites_from in {"adminsAndGuestInviters", "none"}
	msg := sprintf("CIS 5.1.6.3: guest user invitations are not limited -- allowInvitesFrom is '%s', so ordinary members can invite external guests", [_ap.allow_invites_from])
}

# ── Authentication methods policy ─────────────────────────────────────

# CIS 5.2.3.5 -- weak authentication methods disabled.
violation contains msg if {
	available("authentication_methods_policy")
	is_array(input.entra.weak_methods_enabled)
	some m in input.entra.weak_methods_enabled
	msg := sprintf("CIS 5.2.3.5: weak authentication method '%s' is enabled; SMS and voice are phishable and interceptable", [m])
}

# CIS 5.2.3.6 -- system-preferred MFA enabled.
violation contains msg if {
	available("authentication_methods_policy")
	is_string(input.entra.system_preferred_mfa_state)
	input.entra.system_preferred_mfa_state != "enabled"
	msg := "CIS 5.2.3.6: system-preferred multifactor authentication is not enabled, so users are not steered to their strongest registered method"
}

# enabled for all users, not for a group
violation contains msg if {
	available("authentication_methods_policy")
	input.entra.system_preferred_mfa_state == "enabled"
	_target_ids_readable(input.entra.system_preferred_mfa_include_target_ids)
	not ALL_USERS in input.entra.system_preferred_mfa_include_target_ids
	msg := "CIS 5.2.3.6: system-preferred multifactor authentication is enabled but does not include all users"
}

ALL_USERS := "all_users"

_target_ids_readable(v) if {
	is_array(v)
	every id in v {
		is_string(id)
	}
}

# CIS 5.2.3.7 -- email OTP disabled.
violation contains msg if {
	available("authentication_methods_policy")
	is_string(input.entra.email_otp_state)
	input.entra.email_otp_state != "disabled"
	msg := sprintf("CIS 5.2.3.7: the email OTP authentication method is '%s', not disabled; a mailbox compromise then satisfies the second factor", [input.entra.email_otp_state])
}

# ── Other single-endpoint controls ────────────────────────────────────

# CIS 5.1.5.2 -- admin consent workflow enabled.
violation contains msg if {
	available("admin_consent_request_policy")
	input.entra.admin_consent_workflow_enabled == false
	msg := "CIS 5.1.5.2: the admin consent workflow is not enabled, so users blocked from consenting have no governed request path and will route around it"
}

# CIS 5.1.8.1 -- password hash sync for hybrid deployments.
violation contains msg if {
	available("on_premises_synchronization")
	input.entra.on_premises_sync.configured == true
	input.entra.on_premises_sync.password_sync_enabled == false
	msg := "CIS 5.1.8.1: this is a hybrid deployment but password hash sync is not enabled, so leaked-credential detection cannot evaluate on-premises passwords"
}

# CIS 5.2.3.2 -- custom banned password list in use.
violation contains msg if {
	available("group_settings")
	is_string(input.entra.password_protection.custom_banned_list)
	trim_space(input.entra.password_protection.custom_banned_list) == ""
	msg := "CIS 5.2.3.2: no custom banned passwords list is configured; the global list does not cover organization-specific terms"
}

# a populated list that is not enforced bans nothing
violation contains msg if {
	available("group_settings")
	_flag(input.entra.password_protection.custom_banned_check_enabled) == false
	msg := "CIS 5.2.3.2: the custom banned passwords list is not enforced (EnableBannedPasswordCheck is False)"
}

# CIS 5.2.3.3 -- password protection for on-prem Active Directory.
violation contains msg if {
	available("group_settings")
	_flag(input.entra.password_protection.on_premises_check_enabled) == false
	msg := "CIS 5.2.3.3: password protection is not enabled for on-prem Active Directory, so weak passwords set on-premises are never evaluated"
}

# Audit mode logs a banned password and accepts it; only Enforce rejects it
violation contains msg if {
	available("group_settings")
	_flag(input.entra.password_protection.on_premises_check_enabled) == true
	is_string(input.entra.password_protection.on_premises_mode)
	lower(input.entra.password_protection.on_premises_mode) != "enforce"
	msg := sprintf("CIS 5.2.3.3: password protection for on-prem Active Directory is in mode '%s', not Enforce, so a banned password is logged and accepted", [input.entra.password_protection.on_premises_mode])
}

# CIS 5.2.3.4 -- all member users MFA capable.
violation contains msg if {
	available("mfa_registration_report")
	is_array(input.entra.mfa_registration.members_not_mfa_capable)
	some u in input.entra.mfa_registration.members_not_mfa_capable
	msg := sprintf("CIS 5.2.3.4: member user '%s' is not MFA capable -- no strong method is registered, so a Conditional Access grant requiring MFA cannot be satisfied", [object.get(u, "user_principal_name", "(unnamed)")])
}

# CIS 5.1.2.1 -- legacy per-user MFA must be disabled.
violation contains msg if {
	available("per_user_mfa")
	is_array(input.entra.per_user_mfa.legacy_per_user_mfa)
	some u in input.entra.per_user_mfa.legacy_per_user_mfa
	msg := sprintf("CIS 5.1.2.1: per-user MFA is '%s' for '%s'; legacy per-user MFA should be disabled in favour of Conditional Access", [object.get(u, "state", "(unnamed)"), object.get(u, "user_principal_name", "(unnamed)")])
}

# ── 5.2.2.x -- the Conditional Access cluster ────────────────────────
# Conditional Access policies come from Graph, which returns null for a
# condition or control a policy does not set; absent or null reads as not set.
# Each control asks whether SOME enabled policy meets every criterion the
# benchmark's Graph audit lists for it, so a field that is missing or of the
# wrong type can only leave the requirement unmet (a failure), never satisfy
# it. A disabled or report-only policy enforces nothing. The list itself must
# be a list. Exclusions (break-glass accounts, documented exceptions) are a
# review item the benchmark leaves to the auditor and are not read, except
# where the Graph audit names them (5.2.2.8).
_ca_listed if {
	available("conditional_access_policies")
	is_array(input.entra.conditional_access_policies)
}

enabled_policies contains p if {
	_ca_listed
	some p in input.entra.conditional_access_policies
	p.state == "enabled"
}

session(p) := s if {
	s := object.get(p, "session_controls", null)
	is_object(s)
} else := {}

# a list at `path`, or [] when it is absent, null or not a list
_arr(obj, path) := v if {
	v := object.get(obj, path, null)
	is_array(v)
} else := []

_strings(obj, path) := {lower(s) | some s in _arr(obj, path); is_string(s)}

_users_all(p) if "all" in _strings(p, ["conditions", "users", "includeUsers"])

_apps_all(p) if "all" in _strings(p, ["conditions", "applications", "includeApplications"])

_controls(p) := {c | some c in _arr(p, ["grant_controls", "builtInControls"]); is_string(c)}

# the only grant control is block
_blocks(p) if _controls(p) == {"block"}

# Role template ids of the fifteen administrator roles the benchmark lists for
# 5.2.2.1, 5.2.2.4 and 5.2.2.5 (Application, Authentication, Billing, Cloud
# Application, Conditional Access, Exchange, Global, Global Reader, Helpdesk,
# Password, Privileged Authentication, Privileged Role, Security, SharePoint
# and User Administrator). The ids are Microsoft's:
# https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference
ADMIN_ROLE_TEMPLATE_IDS := {
	"9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3",
	"c4e39bd9-1100-46d3-8c65-fb160da0071f",
	"b0f54661-2d74-4c50-afa3-1ec803f12efe",
	"158c047a-c907-4556-b7ef-446551a6b5f7",
	"b1be1c3e-b65d-4f19-8427-f6fa0d97feb9",
	"29232cdf-9323-42fd-ade2-1d097af3e4de",
	"62e90394-69f5-4237-9190-012177145e10",
	"f2ef992c-3afb-46b9-b7cf-a126ee74c451",
	"729827e3-9c14-49f7-bb1b-9608f156bbb8",
	"966707d0-3269-4727-9be2-8c3a10f19b9d",
	"7be44c8a-adaf-4e2a-84d6-ab2649e08a13",
	"e8611ab8-c189-46e8-94e1-60213ab1f814",
	"194ae4cb-b126-40b2-bd5b-6091b380977d",
	"f28a1f50-f6e7-4571-818b-6a12f2af6b6c",
	"fe930be7-5e62-47db-91af-98c3a49a38b1",
}

# every listed administrator role is included. A policy for all users covers
# every role holder, so it is read as including them.
targets_admin_roles(p) if {
	included := _strings(p, ["conditions", "users", "includeRoles"])
	count(ADMIN_ROLE_TEMPLATE_IDS - included) == 0
}

targets_admin_roles(p) if _users_all(p)

# multifactor authentication, or an authentication strength (any strength is at
# least multifactor)
_strength_defined(p) if {
	id := object.get(p, ["grant_controls", "authenticationStrength", "id"], null)
	is_string(id)
	trim_space(id) != ""
}

# MFA is required only when the user cannot satisfy the policy without it: the grant names mfa or an
# authentication strength, and either every grant control is required (operator AND) or that is the only grant
# control. With operator OR and another control (a compliant device, a password change, ...) the other control
# alone satisfies the policy (validation 2026-12-25). An operator that is missing or unknown is not AND.
requires_mfa(p) if {
	_mfa_grant(p)
	_all_grants_required(p)
}

_mfa_grant(p) if "mfa" in _controls(p)

_mfa_grant(p) if _strength_defined(p)

_all_grants_required(p) if upper(object.get(p, ["grant_controls", "operator"], "")) == "AND"

_all_grants_required(p) if _grant_count(p) == 1

_grant_count(p) := count(_controls(p)) + count({1 | _strength_defined(p)})

_sif(p) := f if {
	f := object.get(session(p), "signInFrequency", null)
	is_object(f)
	f.isEnabled == true
}

_sif_every_time(p) if _sif(p).frequencyInterval == "everyTime"

HOURS_PER_UNIT := {"hours": 1, "days": 24}

# the periodic sign-in frequency in hours; undefined unless the control is on,
# time based, in a known unit and a number above zero
_sif_hours(p) := hours if {
	f := _sif(p)
	f.frequencyInterval == "timeBased"
	is_string(f.type)
	per_unit := HOURS_PER_UNIT[lower(f.type)]
	is_number(f.value)
	f.value > 0
	hours := f.value * per_unit
}

_sif_within_hours(p, _) if _sif_every_time(p)

_sif_within_hours(p, limit) if {
	hours := _sif_hours(p)
	is_number(hours)
	hours <= limit
}

# CIS 5.2.2.1 -- MFA for administrative roles.
default admin_mfa_enforced := false

admin_mfa_enforced if {
	some p in enabled_policies
	not _risk_policy(p)
	targets_admin_roles(p)
	_apps_all(p)
	requires_mfa(p)
}

violation contains msg if {
	_ca_listed
	not admin_mfa_enforced
	msg := "CIS 5.2.2.1: no enabled Conditional Access policy requires multifactor authentication (or an authentication strength) for the administrator roles on all resources"
}

# CIS 5.2.2.2 -- MFA for all users.
default all_user_mfa_enforced := false

all_user_mfa_enforced if {
	some p in enabled_policies
	not _risk_policy(p)
	_users_all(p)
	_apps_all(p)
	requires_mfa(p)
}

violation contains msg if {
	_ca_listed
	not all_user_mfa_enforced
	msg := "CIS 5.2.2.2: no enabled Conditional Access policy requires multifactor authentication (or an authentication strength) for all users on all resources"
}

# CIS 5.2.2.3 -- legacy authentication blocked: one policy for all users and all
# resources that names BOTH legacy client types (Exchange ActiveSync and other
# clients) and whose only grant control is block.
default legacy_auth_blocked := false

legacy_auth_blocked if {
	some p in enabled_policies
	_users_all(p)
	_apps_all(p)
	clients := _strings(p, ["conditions", "clientAppTypes"])
	"exchangeactivesync" in clients
	"other" in clients
	_blocks(p)
}

violation contains msg if {
	_ca_listed
	not legacy_auth_blocked
	msg := "CIS 5.2.2.3: no enabled Conditional Access policy blocks legacy authentication (Exchange ActiveSync and other clients) for all users on all resources; legacy protocols bypass multifactor authentication"
}

# CIS 5.2.2.4 -- administrators: sign-in frequency of 4 hours or less (or every
# time) and a browser session that is never persistent.
MAX_ADMIN_SIGN_IN_FREQUENCY_HOURS := 4

default signin_frequency_enforced := false

signin_frequency_enforced if {
	some p in enabled_policies
	not _risk_policy(p)
	targets_admin_roles(p)
	_apps_all(p)
	_sif_within_hours(p, MAX_ADMIN_SIGN_IN_FREQUENCY_HOURS)
	object.get(session(p), ["persistentBrowser", "isEnabled"], false) == true
	object.get(session(p), ["persistentBrowser", "mode"], "") == "never"
}

violation contains msg if {
	_ca_listed
	not signin_frequency_enforced
	msg := sprintf("CIS 5.2.2.4: no enabled Conditional Access policy gives the administrator roles a sign-in frequency of %d hours or less on all resources with browser sessions never persistent, so a stolen administrator session stays valid", [MAX_ADMIN_SIGN_IN_FREQUENCY_HOURS])
}

# CIS 5.2.2.5 -- phishing-resistant MFA strength for administrators: the
# strength allows nothing but Windows Hello for Business, FIDO2 and multifactor
# certificate authentication. The strength's name is not evidence.
PHISHING_RESISTANT_METHODS := {"windowsHelloForBusiness", "fido2", "x509CertificateMultiFactor"}

_phishing_resistant_strength(p) if {
	_strength_defined(p)
	combos := _arr(p, ["grant_controls", "authenticationStrength", "allowedCombinations"])
	count(combos) > 0
	every c in combos {
		c in PHISHING_RESISTANT_METHODS
	}
}

default phishing_resistant_admin_mfa := false

phishing_resistant_admin_mfa if {
	some p in enabled_policies
	not _risk_policy(p)
	targets_admin_roles(p)
	_apps_all(p)
	_phishing_resistant_strength(p)
}

violation contains msg if {
	_ca_listed
	not phishing_resistant_admin_mfa
	msg := "CIS 5.2.2.5: no enabled Conditional Access policy requires, for the administrator roles on all resources, an authentication strength limited to phishing-resistant methods (Windows Hello for Business, FIDO2, multifactor certificate)"
}

# CIS 5.2.2.6 -- user risk policy: high user risk, password change plus MFA,
# sign-in frequency every time.
default user_risk_policy_enforced := false

user_risk_policy_enforced if {
	some p in enabled_policies
	_users_all(p)
	_apps_all(p)
	"high" in _strings(p, ["conditions", "userRiskLevels"])
	"passwordChange" in _controls(p)
	requires_mfa(p)
	_sif_every_time(p)
}

violation contains msg if {
	_ca_listed
	not user_risk_policy_enforced
	msg := "CIS 5.2.2.6: no enabled Conditional Access policy answers high user risk for all users on all resources with a password change, multifactor authentication and a sign-in frequency of every time"
}

# CIS 5.2.2.7 -- sign-in risk policy: high and medium sign-in risk, MFA with a
# sign-in frequency of every time; blocking outright is stricter and satisfies it.
_sign_in_risk_high_medium(p) if {
	levels := _strings(p, ["conditions", "signInRiskLevels"])
	"high" in levels
	"medium" in levels
}

_sign_in_risk_answered(p) if _blocks(p)

_sign_in_risk_answered(p) if {
	requires_mfa(p)
	_sif_every_time(p)
}

default signin_risk_policy_enforced := false

signin_risk_policy_enforced if {
	some p in enabled_policies
	_users_all(p)
	_apps_all(p)
	_sign_in_risk_high_medium(p)
	_sign_in_risk_answered(p)
}

violation contains msg if {
	_ca_listed
	not signin_risk_policy_enforced
	msg := "CIS 5.2.2.7: no enabled Conditional Access policy answers medium and high sign-in risk for all users on all resources with multifactor authentication at every sign-in (or a block)"
}

# CIS 5.2.2.8 -- medium and high sign-in risk blocked, with no resource excluded.
default signin_risk_blocked := false

signin_risk_blocked if {
	some p in enabled_policies
	_users_all(p)
	_apps_all(p)
	count(_arr(p, ["conditions", "applications", "excludeApplications"])) == 0
	_sign_in_risk_high_medium(p)
	_blocks(p)
}

violation contains msg if {
	_ca_listed
	not signin_risk_blocked
	msg := "CIS 5.2.2.8: no enabled Conditional Access policy blocks both medium and high sign-in risk for all users on all resources without resource exclusions"
}

# CIS 5.2.2.9 / 5.2.2.10 -- managed device required: a compliant device, with a
# hybrid joined device as the only permitted alternative (operator OR).
MANAGED_DEVICE_CONTROLS := {"compliantDevice", "domainJoinedDevice"}

requires_managed_device(p) if {
	controls := _controls(p)
	"compliantDevice" in controls
	count(controls - MANAGED_DEVICE_CONTROLS) == 0
	object.get(p, ["grant_controls", "operator"], "") == "OR"
}

default managed_device_required := false

managed_device_required if {
	some p in enabled_policies
	not _risk_policy(p)
	_users_all(p)
	_apps_all(p)
	requires_managed_device(p)
}

violation contains msg if {
	_ca_listed
	not managed_device_required
	msg := "CIS 5.2.2.9: no enabled Conditional Access policy requires a managed device (compliant, or hybrid joined as the only alternative) for all users on all resources"
}

REGISTER_SECURITY_INFO := "urn:user:registersecurityinfo"

default managed_device_for_registration := false

managed_device_for_registration if {
	some p in enabled_policies
	_users_all(p)
	_strings(p, ["conditions", "applications", "includeUserActions"]) == {REGISTER_SECURITY_INFO}
	requires_managed_device(p)
}

violation contains msg if {
	_ca_listed
	not managed_device_for_registration
	msg := "CIS 5.2.2.10: no enabled Conditional Access policy requires a managed device for all users to register security information, so an attacker can enrol their own MFA method"
}

# CIS 5.2.2.11 -- Microsoft Intune Enrollment: MFA with a sign-in frequency of
# every time. The session control must be switched on: an interval of everyTime
# on a signInFrequency whose isEnabled is false enforces nothing.
INTUNE_ENROLLMENT_APP_ID := "d4ebce55-015a-49b5-a083-c84d1797ae8c"

default intune_enrolment_frequency := false

intune_enrolment_frequency if {
	some p in enabled_policies
	_users_all(p)
	INTUNE_ENROLLMENT_APP_ID in _strings(p, ["conditions", "applications", "includeApplications"])
	requires_mfa(p)
	_sif_every_time(p)
}

violation contains msg if {
	_ca_listed
	not intune_enrolment_frequency
	msg := "CIS 5.2.2.11: no enabled Conditional Access policy for all users on Microsoft Intune Enrollment requires multifactor authentication with a sign-in frequency of every time"
}

# transferMethods is a flags enum Graph serialises as one comma-separated string
# ("deviceCodeFlow,authenticationTransfer"); a list of strings is read too.
_transfer_methods(p) := {trim_space(m) | some m in parts} if {
	v := object.get(p, ["conditions", "authenticationFlows", "transferMethods"], "")
	is_string(v)
	parts := split(v, ",")
}

_transfer_methods(p) := {m | some m in v; is_string(m)} if {
	v := object.get(p, ["conditions", "authenticationFlows", "transferMethods"], "")
	is_array(v)
}

_flow_blocked(flow) if {
	some p in enabled_policies
	_users_all(p)
	_apps_all(p)
	flow in _transfer_methods(p)
	_blocks(p)
}

# CIS 5.2.2.12 -- device code flow blocked.
default device_code_blocked := false

device_code_blocked if _flow_blocked("deviceCodeFlow")

violation contains msg if {
	_ca_listed
	not device_code_blocked
	msg := "CIS 5.2.2.12: the device code sign-in flow is not blocked for all users on all resources; it is a common phishing vector because the victim authenticates on their own device"
}

# CIS 5.2.2.13 -- periodic reauthentication for all users: 7 days or less, in
# whatever unit the policy states it. Risk policies are left out, as the
# benchmark's audit leaves them out.
MAX_USER_SIGN_IN_FREQUENCY_HOURS := 7 * 24

# a policy conditioned on user or sign-in risk applies only to risky sign-ins.
# It cannot stand for a requirement on every sign-in, so it is left out of
# 5.2.2.1, 5.2.2.2, 5.2.2.4, 5.2.2.5 and 5.2.2.9 as well as 5.2.2.13.
_risk_policy(p) if count(_arr(p, ["conditions", "signInRiskLevels"])) > 0

_risk_policy(p) if count(_arr(p, ["conditions", "userRiskLevels"])) > 0

default periodic_reauthentication_enforced := false

periodic_reauthentication_enforced if {
	some p in enabled_policies
	not _risk_policy(p)
	_users_all(p)
	_apps_all(p)
	_sif_within_hours(p, MAX_USER_SIGN_IN_FREQUENCY_HOURS)
}

violation contains msg if {
	_ca_listed
	not periodic_reauthentication_enforced
	msg := "CIS 5.2.2.13: no enabled Conditional Access policy requires periodic reauthentication of all users on all resources within 7 days"
}

# CIS 5.2.2.14 -- a trusted named location with at least one IP range.
_named_locations_listed if {
	available("named_locations")
	is_array(input.entra.named_locations)
}

_trusted_ip_location(l) if {
	l.is_trusted == true
	count([r | some r in _arr(l, ["ip_ranges"]); is_string(r); trim_space(r) != ""]) > 0
}

violation contains msg if {
	_named_locations_listed
	count([l | some l in input.entra.named_locations; _trusted_ip_location(l)]) == 0
	msg := "CIS 5.2.2.14: no trusted named location with an IP range is defined, so location cannot be used as a signal in Conditional Access"
}

# CIS 5.2.2.15 -- geographic access controls: a policy that blocks all users on all resources from at least
# one named location that is not trusted, leaving the trusted locations out
# (AllTrusted, or a trusted location by id). A country named location that no
# policy blocks controls nothing.
# a country named location carries no trust flag in Graph: only is_trusted true is trusted
_trusted_location_ids := {lower(l.id) |
	some l in input.entra.named_locations
	is_string(l.id)
	l.is_trusted == true
}

_untrusted_location_ids := {lower(l.id) |
	some l in input.entra.named_locations
	is_string(l.id)
	not l.is_trusted == true
}

_excludes_trusted(p) if "alltrusted" in _strings(p, ["conditions", "locations", "excludeLocations"])

_excludes_trusted(p) if count(_strings(p, ["conditions", "locations", "excludeLocations"]) & _trusted_location_ids) > 0

default untrusted_locations_blocked := false

untrusted_locations_blocked if {
	_named_locations_listed
	some p in enabled_policies
	_users_all(p)
	_apps_all(p)
	count(_strings(p, ["conditions", "locations", "includeLocations"]) & _untrusted_location_ids) > 0
	_excludes_trusted(p)
	_blocks(p)
}

violation contains msg if {
	_ca_listed
	_named_locations_listed
	not untrusted_locations_blocked
	msg := "CIS 5.2.2.15: no enabled Conditional Access policy blocks all users on all resources from a named location that is not trusted while leaving the trusted locations out"
}

# CIS 5.2.2.16 -- token protection for Exchange Online, SharePoint Online and
# Teams, on Windows, for mobile apps and desktop clients only.
TOKEN_PROTECTION_APP_IDS := {
	"00000002-0000-0ff1-ce00-000000000000",
	"00000003-0000-0ff1-ce00-000000000000",
	"cc15fd57-2c6c-4117-a88c-83b1d56b4bbe",
}

_some_users(p) if {
	users := _strings(p, ["conditions", "users", "includeUsers"])
	count(users) > 0
	not "none" in users
}

default token_protection_enforced := false

token_protection_enforced if {
	some p in enabled_policies
	object.get(session(p), ["secureSignInSession", "isEnabled"], false) == true
	_some_users(p)
	count(TOKEN_PROTECTION_APP_IDS - _strings(p, ["conditions", "applications", "includeApplications"])) == 0
	"windows" in _strings(p, ["conditions", "platforms", "includePlatforms"])
	_strings(p, ["conditions", "clientAppTypes"]) == {"mobileappsanddesktopclients"}
}

violation contains msg if {
	_ca_listed
	not token_protection_enforced
	msg := "CIS 5.2.2.16: no enabled Conditional Access policy enforces token protection for Exchange Online, SharePoint Online and Teams on Windows mobile and desktop clients, so a stolen refresh token can be replayed from another device"
}

# CIS 5.2.2.17 -- authentication transfer blocked.
default auth_transfer_blocked := false

auth_transfer_blocked if _flow_blocked("authenticationTransfer")

violation contains msg if {
	_ca_listed
	not auth_transfer_blocked
	msg := "CIS 5.2.2.17: authentication transfer is not blocked for all users on all resources, so a session can be handed from a desktop to an attacker-controlled device"
}

# ── 5.1.4.x -- device registration ───────────────────────────────────
# Five controls from one beta policy object. CIS documents these as
# portal steps; recorded in evidence_strength for the subsection.

MAX_DEVICES_PER_USER := 10

# who may join a device / become local administrator: selected users and groups,
# or nobody. The collector's own words and the Graph @odata.type are both read;
# anything else (all users, or a value this module does not know) fails.
RESTRICTED_MEMBERSHIP := {
	"selected", "none", "enumerated",
	"#microsoft.graph.enumerateddeviceregistrationmembership",
	"#microsoft.graph.nodeviceregistrationmembership",
}

violation contains msg if {
	available("device_registration_policy")
	v := input.entra.device_registration.azure_ad_join_allowed_to_join
	is_string(v)
	not lower(v) in RESTRICTED_MEMBERSHIP
	msg := sprintf("CIS 5.1.4.1: the ability to join devices to Entra is not restricted -- it is '%s' rather than selected users or none, so an attacker with credentials can register a device", [v])
}

# 10 or fewer. A negative quota is not a value the service stores.
violation contains msg if {
	available("device_registration_policy")
	is_number(input.entra.device_registration.user_device_quota)
	_quota_out_of_range(input.entra.device_registration.user_device_quota)
	msg := sprintf("CIS 5.1.4.2: the maximum number of devices per user is %v; the benchmark expects a limit of %d or fewer", [input.entra.device_registration.user_device_quota, MAX_DEVICES_PER_USER])
}

_quota_out_of_range(n) if {
	is_number(n)
	n > MAX_DEVICES_PER_USER
}

_quota_out_of_range(n) if {
	is_number(n)
	n < 0
}

violation contains msg if {
	available("device_registration_policy")
	input.entra.device_registration.local_admin_global_admins_enabled == true
	msg := "CIS 5.1.4.3: the Global Administrator role is added as a local administrator during Entra join, which extends tenant-wide privilege onto every joined device"
}

violation contains msg if {
	available("device_registration_policy")
	v := input.entra.device_registration.local_admin_registering_user_enabled
	is_string(v)
	not lower(v) in RESTRICTED_MEMBERSHIP
	msg := sprintf("CIS 5.1.4.4: local administrator assignment is not limited during Entra join -- the registering user setting is '%s' rather than selected users or none", [v])
}

violation contains msg if {
	available("laps_policy")
	input.entra.laps_enabled == false
	msg := "CIS 5.1.4.5: Local Administrator Password Solution is not enabled, so local administrator passwords are neither randomised nor rotated"
}

# ── 5.1.5.x -- application credential management ─────────────────────
# The default app management policy expresses each restriction as a rule in a
# list, once for applications and once for service principals; the two are
# configured independently and the benchmark audits both. A control is met when
# the policy itself is enabled and, in BOTH lists, a rule of its type is
# enabled, already applies (its start date is not in the future) and, for the
# two lifetime rules, limits the lifetime to 180 days or less.
MAX_CREDENTIAL_LIFETIME_DAYS := 180

_app_management_read if {
	available("app_management_policy")
	is_object(input.entra.app_management)
}

APP_RESTRICTION_SCOPES := {
	"applications": [],
	"service principals": ["service_principal_restrictions"],
}

_scope_list(scope, collection) := _arr(input.entra.app_management, array.concat(APP_RESTRICTION_SCOPES[scope], [collection]))

# restrictForAppsCreatedAfterDateTime: null or the year-1 date means every
# application; otherwise the date must not be after the assessment. Microsoft's example "Enable a restriction for all
# applications" sets the restriction without the property
# (https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-app-management-policies).
_applies_now(r) if object.get(r, "restrictForAppsCreatedAfterDateTime", null) == null

_applies_now(r) if {
	is_string(r.restrictForAppsCreatedAfterDateTime)
	startswith(r.restrictForAppsCreatedAfterDateTime, "0001-01-01")
}

_applies_now(r) if {
	is_string(r.restrictForAppsCreatedAfterDateTime)
	not startswith(r.restrictForAppsCreatedAfterDateTime, "0001-01-01")
	time.parse_rfc3339_ns(r.restrictForAppsCreatedAfterDateTime) <= time.now_ns()
}

_part(s) := 0 if s == ""

_part(s) := to_number(s) if s != ""

# an ISO 8601 duration (P180D, P6M, PT4320H) in days. A month is counted as 31
# days and a year as 366, the longest each can be, so a duration is never read
# as shorter than it is.
_lifetime_days(s) := days if {
	is_string(s)
	ms := regex.find_all_string_submatch_n(`^P(?:([0-9]+)Y)?(?:([0-9]+)M)?(?:([0-9]+)W)?(?:([0-9]+)D)?(?:T(?:([0-9]+)H)?(?:([0-9]+)M)?(?:([0-9]+)S)?)?$`, s, 1)
	count(ms) == 1
	m := ms[0]
	whole := (((_part(m[1]) * 366) + (_part(m[2]) * 31)) + (_part(m[3]) * 7)) + _part(m[4])
	seconds := (((_part(m[5]) * 60) + _part(m[6])) * 60) + _part(m[7])
	days := whole + (seconds / 86400)
}

_lifetime_within_limit(r) if {
	days := _lifetime_days(r.maxLifetime)
	is_number(days)
	days > 0
	days <= MAX_CREDENTIAL_LIFETIME_DAYS
}

app_restriction_present(scope, collection, rule_type) if {
	some r in _scope_list(scope, collection)
	r.restrictionType == rule_type
	r.state == "enabled"
	_applies_now(r)
}

app_lifetime_restricted(scope, collection, rule_type) if {
	some r in _scope_list(scope, collection)
	r.restrictionType == rule_type
	r.state == "enabled"
	_applies_now(r)
	_lifetime_within_limit(r)
}

APP_POLICY_CONTROLS := ["5.1.5.3", "5.1.5.4", "5.1.5.5", "5.1.5.6"]

violation contains msg if {
	_app_management_read
	input.entra.app_management.is_enabled == false
	some id in APP_POLICY_CONTROLS
	msg := sprintf("CIS %s: the default app management policy is not enabled, so none of its application credential restrictions is applied", [id])
}

violation contains msg if {
	_app_management_read
	some scope, _ in APP_RESTRICTION_SCOPES
	not app_restriction_present(scope, "password_credentials", "passwordAddition")
	msg := sprintf("CIS 5.1.5.3: password addition is not blocked for %s -- no enabled passwordAddition restriction applies, so a secret can be added", [scope])
}

violation contains msg if {
	_app_management_read
	some scope, _ in APP_RESTRICTION_SCOPES
	not app_lifetime_restricted(scope, "password_credentials", "passwordLifetime")
	msg := sprintf("CIS 5.1.5.4: no enabled passwordLifetime restriction limits password lifetime for %s to %d days or less", [scope, MAX_CREDENTIAL_LIFETIME_DAYS])
}

violation contains msg if {
	_app_management_read
	some scope, _ in APP_RESTRICTION_SCOPES
	not app_restriction_present(scope, "password_credentials", "customPasswordAddition")
	msg := sprintf("CIS 5.1.5.5: new passwords for %s are not required to be system-generated -- no enabled customPasswordAddition restriction applies, so a weak secret can be supplied by hand", [scope])
}

violation contains msg if {
	_app_management_read
	some scope, _ in APP_RESTRICTION_SCOPES
	not app_lifetime_restricted(scope, "key_credentials", "asymmetricKeyLifetime")
	msg := sprintf("CIS 5.1.5.6: no enabled asymmetricKeyLifetime restriction limits certificate lifetime for %s to %d days or less", [scope, MAX_CREDENTIAL_LIFETIME_DAYS])
}

# ── 5.3.1 -- privileged roles activated, not assigned ────────────────
# Every active assignment of a privileged role held by a user or a group must
# be an activation (assignmentType Activated). A standing assignment is
# tolerated only on the Global Administrator role, for at most two user
# accounts (the break-glass accounts; whether the two ARE the approved
# break-glass accounts is not something a collector can establish). A service
# principal cannot activate: its assignment must carry an end date.
GLOBAL_ADMINISTRATOR_ROLE := "62e90394-69f5-4237-9190-012177145e10"

MAX_STANDING_GLOBAL_ADMINS := 2

violation contains msg if {
	available("pim_role_assignments")
	input.entra.pim_available == false
	msg := "CIS 5.3.1: Privileged Identity Management is not in use; privileged role assignments are standing rather than activated on demand"
}

_role_assignments := input.entra.privileged_role_assignments if {
	available("pim_role_assignments")
	is_array(input.entra.privileged_role_assignments)
}

_principal_kind(a) := kind if {
	is_string(a.principal_type)
	kind := trim_prefix(lower(a.principal_type), "#microsoft.graph.")
	kind in {"user", "group", "serviceprincipal"}
}

_assignment_readable(a) if {
	is_string(_principal_kind(a))
	is_string(a.assignment_type)
	is_string(a.role_definition_id)
	_end_readable(object.get(a, "end_date_time", null))
}

_end_readable(v) if v == null

_end_readable(v) if is_string(v)

_standing(a) if a.assignment_type != "Activated"

_break_glass_slot(a) if {
	_principal_kind(a) == "user"
	lower(a.role_definition_id) == GLOBAL_ADMINISTRATOR_ROLE
}

violation contains msg if {
	some a in _role_assignments
	_assignment_readable(a)
	_principal_kind(a) in {"user", "group"}
	_standing(a)
	not _break_glass_slot(a)
	msg := sprintf("CIS 5.3.1: %s '%v' holds privileged role '%s' as a standing assignment (%s) rather than an activation", [_principal_kind(a), object.get(a, "principal_id", "(unnamed)"), a.role_definition_id, a.assignment_type])
}

_standing_global_admins := {object.get(a, "principal_id", i) |
	some i, a in _role_assignments
	_assignment_readable(a)
	_standing(a)
	_break_glass_slot(a)
}

violation contains msg if {
	count(_standing_global_admins) > MAX_STANDING_GLOBAL_ADMINS
	msg := sprintf("CIS 5.3.1: %d user accounts hold the Global Administrator role as a standing assignment; at most %d (the break-glass accounts) may", [count(_standing_global_admins), MAX_STANDING_GLOBAL_ADMINS])
}

violation contains msg if {
	some a in _role_assignments
	_assignment_readable(a)
	_principal_kind(a) == "serviceprincipal"
	not _time_bound(a)
	msg := sprintf("CIS 5.3.1: service principal '%v' holds privileged role '%s' without an end date", [object.get(a, "principal_id", "(unnamed)"), a.role_definition_id])
}

_time_bound(a) if {
	is_string(a.end_date_time)
	trim_space(a.end_date_time) != ""
}

# ── 5.3.2 / 5.3.3 -- access reviews ──────────────────────────────────
# A review counts only when it is configured the way the benchmark lists:
# monthly or weekly, never ending, at least one reviewer, mail and reminder
# notifications, a reason required on approval, instances of 14 days or less,
# results applied automatically, and the stated decision when reviewers do not
# respond (guests: Deny; privileged roles: None). A review that merely exists,
# or whose settings were not collected, does not count.
MAX_REVIEW_DURATION_DAYS := 14

REVIEW_RECURRENCE_TYPES := {"absoluteMonthly", "weekly"}

_review_queries(r) := array.concat(
	[q | q := r.scope_query; is_string(q)],
	[q | some q in _arr(r, ["resource_scope_queries"]); is_string(q)],
)

_review_configured(r, default_decision) if {
	r.recurrence_pattern_type in REVIEW_RECURRENCE_TYPES
	r.recurrence_range_type == "noEnd"
	is_number(r.reviewers_count)
	r.reviewers_count >= 1
	r.mail_notifications_enabled == true
	r.reminder_notifications_enabled == true
	r.justification_required_on_approval == true
	is_number(r.instance_duration_in_days)
	r.instance_duration_in_days >= 1
	r.instance_duration_in_days <= MAX_REVIEW_DURATION_DAYS
	r.auto_apply_decisions_enabled == true
	r.default_decision == default_decision
}

_access_reviews := input.entra.access_reviews if {
	available("access_reviews")
	is_array(input.entra.access_reviews)
}

default guest_access_reviewed := false

guest_access_reviewed if {
	some r in _access_reviews
	some q in _review_queries(r)
	regex.match(`(?i)usertype\s+eq\s+'guest'`, q)
	_review_configured(r, "Deny")
}

violation contains msg if {
	is_array(_access_reviews)
	not guest_access_reviewed
	msg := sprintf("CIS 5.3.2: no access review of guest users is configured as required (monthly or weekly, never ending, reviewers assigned, notifications and reminders on, reason required, %d days or less, results applied automatically, access removed when reviewers do not respond)", [MAX_REVIEW_DURATION_DAYS])
}

# the six privileged roles the benchmark names for 5.3.3
REVIEWED_PRIVILEGED_ROLES := {
	"62e90394-69f5-4237-9190-012177145e10": "Global Administrator",
	"e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
	"29232cdf-9323-42fd-ade2-1d097af3e4de": "Exchange Administrator",
	"f28a1f50-f6e7-4571-818b-6a12f2af6b6c": "SharePoint Administrator",
	"69091246-20e8-4a56-aa4d-066075b2a7a8": "Teams Administrator",
	"194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator",
}

_reviews_role(r, role_id) if {
	some q in _review_queries(r)
	contains(lower(q), "/directory/roledefinitions/")
	contains(lower(q), role_id)
}

# eligible and active assignments: the principal scopes name users and groups
_reviews_users_and_groups(r) if {
	principals := [lower(q) | some q in _arr(r, ["principal_scope_queries"]); is_string(q)]
	some u in principals
	contains(u, "/v1.0/users")
	some g in principals
	contains(g, "/v1.0/groups")
}

_review_started(r) if {
	is_string(r.recurrence_range_start_date)
	time.parse_ns("2006-01-02", substring(r.recurrence_range_start_date, 0, 10)) <= time.now_ns()
}

privileged_role_reviewed(role_id) if {
	some r in _access_reviews
	_reviews_role(r, role_id)
	_reviews_users_and_groups(r)
	_review_started(r)
	_review_configured(r, "None")
}

violation contains msg if {
	is_array(_access_reviews)
	some role_id, role in REVIEWED_PRIVILEGED_ROLES
	not privileged_role_reviewed(role_id)
	msg := sprintf("CIS 5.3.3: no access review of the %s role is configured as required (eligible and active assignments, started, monthly or weekly, never ending, reviewers assigned, notifications and reminders on, reason required, %d days or less, results applied automatically, no change when reviewers do not respond)", [role, MAX_REVIEW_DURATION_DAYS])
}

# ── Authenticator hardening and smart lockout ────────────────────────
# Five more controls, all riding on policy objects already fetched --
# they were simply not projected into the facts. CIS documents these as
# portal steps.

MAX_LOCKOUT_THRESHOLD := 10
MIN_LOCKOUT_DURATION_SECONDS := 60

# CIS 5.2.3.1 -- Microsoft Authenticator enabled for all users, showing the
# application name and the geographic location to all users, so a push cannot be
# approved blind. Number matching is enforced by the service for every tenant
# and is not part of the benchmark's audit; it is not read. A feature left on
# "default" (Microsoft managed) is not "enabled".
AUTHENTICATOR_FEATURES := {
	"show_app_information_state": "show_app_information_include_target_id",
	"show_geographic_location_state": "show_geographic_location_include_target_id",
}

_authenticator := input.entra.authenticator if {
	available("authentication_methods_policy")
	is_object(input.entra.authenticator)
}

violation contains msg if {
	is_string(_authenticator.state)
	_authenticator.state != "enabled"
	msg := sprintf("CIS 5.2.3.1: Microsoft Authenticator is '%s', not enabled, so its protections against MFA fatigue apply to nobody", [_authenticator.state])
}

violation contains msg if {
	_authenticator.state == "enabled"
	_target_ids_readable(_authenticator.include_target_ids)
	not ALL_USERS in _authenticator.include_target_ids
	msg := "CIS 5.2.3.1: Microsoft Authenticator is enabled but not for all users"
}

violation contains msg if {
	_authenticator.state == "enabled"
	some feature, _ in AUTHENTICATOR_FEATURES
	is_string(_authenticator[feature])
	_authenticator[feature] != "enabled"
	msg := sprintf("CIS 5.2.3.1: Microsoft Authenticator is not configured to protect against MFA fatigue -- '%s' is '%s', not enabled, so a push can be approved without seeing what is being approved", [feature, _authenticator[feature]])
}

violation contains msg if {
	_authenticator.state == "enabled"
	some feature, target in AUTHENTICATOR_FEATURES
	_authenticator[feature] == "enabled"
	is_string(_authenticator[target])
	_authenticator[target] != ALL_USERS
	msg := sprintf("CIS 5.2.3.1: Microsoft Authenticator '%s' is enabled for '%s', not for all users", [feature, _authenticator[target]])
}

# CIS 5.2.3.10 -- companion applications. "default" is Microsoft managed, which
# is on; only "disabled" meets the control.
violation contains msg if {
	is_string(_authenticator.companion_app_allowed_state)
	_authenticator.companion_app_allowed_state != "disabled"
	msg := sprintf("CIS 5.2.3.10: Microsoft Authenticator on companion applications is '%s', not disabled, which widens the surface on which an approval can be granted", [_authenticator.companion_app_allowed_state])
}

# CIS 5.2.3.8 / 5.2.3.9 -- smart lockout.
violation contains msg if {
	available("group_settings")
	input.entra.lockout.settings_present == true
	_number(input.entra.lockout.threshold) > MAX_LOCKOUT_THRESHOLD
	msg := sprintf("CIS 5.2.3.8: the account lockout threshold is %v; the benchmark expects '10' or less", [input.entra.lockout.threshold])
}

# a threshold below 1 never locks an account
violation contains msg if {
	available("group_settings")
	input.entra.lockout.settings_present == true
	_number(input.entra.lockout.threshold) < 1
	msg := sprintf("CIS 5.2.3.8: the account lockout threshold is %v, which never locks an account; the benchmark expects a value from 1 to 10", [input.entra.lockout.threshold])
}

violation contains msg if {
	available("group_settings")
	input.entra.lockout.settings_present == true
	_number(input.entra.lockout.duration_seconds) < MIN_LOCKOUT_DURATION_SECONDS
	msg := sprintf("CIS 5.2.3.9: the account lockout duration in seconds is %v; the benchmark expects at least %d", [input.entra.lockout.duration_seconds, MIN_LOCKOUT_DURATION_SECONDS])
}

# CIS 5.1.3.4 -- Microsoft 365 group creation restricted.
# Only EnableGroupCreation false restricts creation: GroupCreationAllowedGroupId
# names who may still create groups WHEN creation is off, it does not restrict
# anyone while it is on. With no Group.Unified setting object the directory runs
# on the template defaults, and EnableGroupCreation defaults to True, so every
# user can create groups: that is a failure, not a pass.
# https://learn.microsoft.com/en-us/entra/identity/users/groups-settings-cmdlets
violation contains msg if {
	available("group_settings")
	input.entra.group_creation.settings_present == true
	_flag(input.entra.group_creation.enabled) == true
	msg := "CIS 5.1.3.4: users can create Microsoft 365 groups in Azure portals, APIs or PowerShell -- EnableGroupCreation is True; group membership drives access, so unmanaged creation undermines authorization"
}

violation contains msg if {
	available("group_settings")
	input.entra.group_creation.settings_present == false
	msg := "CIS 5.1.3.4: users can create Microsoft 365 groups in Azure portals, APIs or PowerShell -- no Group.Unified directory setting exists, so the default (EnableGroupCreation True) applies to every user"
}

# ── CIS 5.1.6.1 -- invitations only to allowed domains ────────────────
# CIS reads the B2BManagementPolicy invitation domain policy. Compliant
# means an AllowedDomains list is PRESENT and no BlockedDomains property.
#
# The empty case is the subtle one and CIS is explicit about it: an
# AllowedDomains list with no entries is compliant, because it permits
# nothing. Absent is not the same as empty, which is why the collector
# reports presence separately from contents -- treating a missing list as
# an empty one would turn "unrestricted" into "maximally restricted".

b2b := object.get(input, ["entra", "b2b_management_policy"], {})

violation contains msg if {
	available("b2b_management_policy")
	b2b.policy_present == false
	msg := "CIS 5.1.6.1: no B2B collaboration domain policy exists, so invitations can be sent to any domain"
}

violation contains msg if {
	available("b2b_management_policy")
	b2b.policy_present == true
	b2b.allowed_domains_present == false
	msg := "CIS 5.1.6.1: collaboration invitations are not restricted to allowed domains -- the B2B policy specifies no AllowedDomains list, so any domain may be invited"
}

# A block list is an allow-everything-else posture, which CIS treats as
# non-compliant even when an allow list is also present.
violation contains msg if {
	available("b2b_management_policy")
	b2b.policy_present == true
	b2b.blocked_domains_present == true
	msg := "CIS 5.1.6.1: the B2B collaboration policy specifies BlockedDomains -- blocking named domains permits every other domain, where the benchmark requires an explicit allow list"
}

# ── CIS 5.3.4 / 5.3.5 -- approval to activate a privileged role ───────
# Both controls have the same shape against different roles, so the map
# drives the rules. CIS requires BOTH isApprovalRequired and at least one
# primary approver: a policy that requires approval from nobody cannot
# gate anything.

PIM_APPROVAL_CONTROLS := {
	"pim_approval_62e90394-69f5-4237-9190-012177145e10": {
		"control": "5.3.4",
		"role": "Global Administrator",
	},
	"pim_approval_e8611ab8-c189-46e8-94e1-60213ab1f814": {
		"control": "5.3.5",
		"role": "Privileged Role Administrator",
	},
}

violation contains msg if {
	some key, meta in PIM_APPROVAL_CONTROLS
	available(key)
	input.entra[key].is_approval_required == false
	msg := sprintf("CIS %s: activating the %s role does not require approval, so an eligible principal can elevate unilaterally", [meta.control, meta.role])
}

violation contains msg if {
	some key, meta in PIM_APPROVAL_CONTROLS
	available(key)
	input.entra[key].is_approval_required == true
	is_number(input.entra[key].primary_approver_count)
	input.entra[key].primary_approver_count < 1
	msg := sprintf("CIS %s: activating the %s role requires approval but no approvers are assigned, so the requirement gates nothing", [meta.control, meta.role])
}

compliant if {
	collected
	count(violation) == 0
}

compliance_report := {
	"benchmark": "CIS Microsoft 365 Foundations Benchmark",
	"benchmark_version": "7.0.0",
	"section": "5",
	"name": "Microsoft Entra admin center",
	"section_total_controls": 63,
	"controls_evaluated": 53,
	"controls": [
		"5.1.2.1", "5.1.2.2", "5.1.2.3", "5.1.3.1", "5.1.3.4", "5.1.4.6",
		"5.1.4.1", "5.1.4.2", "5.1.4.3", "5.1.4.4", "5.1.4.5",
		"5.1.5.1", "5.1.5.2", "5.1.5.3", "5.1.5.4", "5.1.5.5", "5.1.5.6",
		"5.1.6.1", "5.1.6.2", "5.1.6.3", "5.1.8.1",
		"5.2.2.1", "5.2.2.2", "5.2.2.3", "5.2.2.4", "5.2.2.5",
		"5.2.2.6", "5.2.2.7", "5.2.2.8", "5.2.2.9", "5.2.2.10",
		"5.2.2.11", "5.2.2.12", "5.2.2.13", "5.2.2.14", "5.2.2.15",
		"5.2.2.16", "5.2.2.17",
		"5.2.3.1", "5.2.3.2", "5.2.3.3", "5.2.3.4", "5.2.3.5", "5.2.3.6",
		"5.2.3.7", "5.2.3.8", "5.2.3.9", "5.2.3.10",
		"5.3.1", "5.3.2", "5.3.3", "5.3.4", "5.3.5",
	],
	"facts_present": collected,
	"unavailable_facts": unavailable,
	# 5.1.2.1 is read from a /beta endpoint, which Microsoft documents as
	# subject to change and unsupported for production.
	"evidence_strength": {
		"5.2.2.x": "the 5.2.2 Conditional Access controls are evaluated from the policies Graph returns. CIS documents them as Entra portal steps and names no cmdlet, so these reach the benchmark's answer by a path it does not describe.",
		"5.1.2.1": "collected from Microsoft Graph /beta (users/{id}/authentication/requirements); CIS marks this control Manual and documents no automated procedure",
	},
	"violations": violation,
	"violation_count": count(violation),
	"compliant": compliant,
}

# ── Per-control results ──────────────────────────────────────────────
# `decidable` holds the controls of this section whose facts were all
# collected; CONTROL_EVIDENCE names the input paths each one reads ("[]"
# = every element of a list). The main report marks a control that is not
# decidable "evidence_missing" even where no violation above names it: an
# absent fact must never read as a pass. Each gate restates the condition
# of its rule above; change them together.
_AP := "entra.authorization_policy."

_CA := ["entra.conditional_access_policies"]

CONTROL_EVIDENCE := {
	"5.1.2.1": ["entra.per_user_mfa.legacy_per_user_mfa"],
	"5.1.2.2": [concat("", [_AP, "allowed_to_create_apps"])],
	"5.1.2.3": [concat("", [_AP, "allowed_to_create_tenants"])],
	"5.1.3.1": [concat("", [_AP, "allowed_to_create_security_groups"])],
	"5.1.3.4": ["entra.group_creation.enabled", "entra.group_creation.settings_present"],
	"5.1.4.1": ["entra.device_registration.azure_ad_join_allowed_to_join"],
	"5.1.4.2": ["entra.device_registration.user_device_quota"],
	"5.1.4.3": ["entra.device_registration.local_admin_global_admins_enabled"],
	"5.1.4.4": ["entra.device_registration.local_admin_registering_user_enabled"],
	"5.1.4.5": ["entra.laps_enabled"],
	"5.1.4.6": [concat("", [_AP, "allowed_to_read_bitlocker_keys_for_owned_device"])],
	"5.1.5.1": [concat("", [_AP, "permission_grant_policy_ids_assigned"])],
	"5.1.5.2": ["entra.admin_consent_workflow_enabled"],
	"5.1.5.3": _app_evidence("password_credentials", []),
	"5.1.5.4": _app_evidence("password_credentials", ["maxLifetime"]),
	"5.1.5.5": _app_evidence("password_credentials", []),
	"5.1.5.6": _app_evidence("key_credentials", ["maxLifetime"]),
	"5.1.6.1": ["entra.b2b_management_policy.allowed_domains_present", "entra.b2b_management_policy.blocked_domains_present", "entra.b2b_management_policy.policy_present"],
	"5.1.6.2": [concat("", [_AP, "guest_user_role_id"])],
	"5.1.6.3": [concat("", [_AP, "allow_invites_from"])],
	"5.1.8.1": ["entra.on_premises_sync.configured", "entra.on_premises_sync.password_sync_enabled"],
	"5.2.2.1": _CA, "5.2.2.2": _CA, "5.2.2.3": _CA, "5.2.2.4": _CA, "5.2.2.5": _CA, "5.2.2.6": _CA,
	"5.2.2.7": _CA, "5.2.2.8": _CA, "5.2.2.9": _CA, "5.2.2.10": _CA, "5.2.2.11": _CA, "5.2.2.12": _CA,
	"5.2.2.13": _CA, "5.2.2.16": _CA, "5.2.2.17": _CA,
	"5.2.2.14": ["entra.named_locations[].ip_ranges", "entra.named_locations[].is_trusted"],
	"5.2.2.15": ["entra.conditional_access_policies", "entra.named_locations[].id", "entra.named_locations[].is_trusted"],
	"5.2.3.1": ["entra.authenticator.include_target_ids", "entra.authenticator.show_app_information_include_target_id", "entra.authenticator.show_app_information_state", "entra.authenticator.show_geographic_location_include_target_id", "entra.authenticator.show_geographic_location_state", "entra.authenticator.state"],
	"5.2.3.2": ["entra.password_protection.custom_banned_check_enabled", "entra.password_protection.custom_banned_list"],
	"5.2.3.3": ["entra.password_protection.on_premises_check_enabled", "entra.password_protection.on_premises_mode"],
	"5.2.3.4": ["entra.mfa_registration.members_not_mfa_capable"],
	"5.2.3.5": ["entra.weak_methods_enabled"],
	"5.2.3.6": ["entra.system_preferred_mfa_include_target_ids", "entra.system_preferred_mfa_state"],
	"5.2.3.7": ["entra.email_otp_state"],
	"5.2.3.8": ["entra.lockout.settings_present", "entra.lockout.threshold"],
	"5.2.3.9": ["entra.lockout.duration_seconds", "entra.lockout.settings_present"],
	"5.2.3.10": ["entra.authenticator.companion_app_allowed_state"],
	"5.3.1": ["entra.pim_available", "entra.privileged_role_assignments[].assignment_type", "entra.privileged_role_assignments[].end_date_time", "entra.privileged_role_assignments[].principal_type", "entra.privileged_role_assignments[].role_definition_id"],
	"5.3.2": ["entra.access_reviews"],
	"5.3.3": ["entra.access_reviews"],
	"5.3.4": ["entra.pim_approval_62e90394-69f5-4237-9190-012177145e10.is_approval_required", "entra.pim_approval_62e90394-69f5-4237-9190-012177145e10.primary_approver_count"],
	"5.3.5": ["entra.pim_approval_e8611ab8-c189-46e8-94e1-60213ab1f814.is_approval_required", "entra.pim_approval_e8611ab8-c189-46e8-94e1-60213ab1f814.primary_approver_count"],
}

_app_evidence(collection, fields) := sort(array.concat(
	["entra.app_management.is_enabled"],
	[path |
		some prefix in ["entra.app_management.", "entra.app_management.service_principal_restrictions."]
		some field in array.concat(["restrictForAppsCreatedAfterDateTime", "restrictionType", "state"], fields)
		path := sprintf("%s%s[].%s", [prefix, collection, field])
	],
))

_AP_BOOLEANS := {
	"5.1.2.2": "allowed_to_create_apps",
	"5.1.2.3": "allowed_to_create_tenants",
	"5.1.3.1": "allowed_to_create_security_groups",
	"5.1.4.6": "allowed_to_read_bitlocker_keys_for_owned_device",
}

decidable contains id if {
	some id, field in _AP_BOOLEANS
	is_boolean(_ap[field])
}

decidable contains "5.1.5.1" if {
	every id in _grant_ids {
		is_string(id)
		trim_space(id) != ""
	}
}

decidable contains "5.1.6.2" if is_string(_ap.guest_user_role_id)

decidable contains "5.1.6.3" if is_string(_ap.allow_invites_from)

decidable contains "5.2.3.5" if {
	available("authentication_methods_policy")
	is_array(input.entra.weak_methods_enabled)
}

decidable contains "5.2.3.6" if {
	available("authentication_methods_policy")
	is_string(input.entra.system_preferred_mfa_state)
	input.entra.system_preferred_mfa_state != "enabled"
}

decidable contains "5.2.3.6" if {
	available("authentication_methods_policy")
	input.entra.system_preferred_mfa_state == "enabled"
	_target_ids_readable(input.entra.system_preferred_mfa_include_target_ids)
}

decidable contains "5.2.3.7" if {
	available("authentication_methods_policy")
	is_string(input.entra.email_otp_state)
}

# not enabled is a decided failure; enabled needs its targets and both features
decidable contains "5.2.3.1" if {
	is_string(_authenticator.state)
	_authenticator.state != "enabled"
}

decidable contains "5.2.3.1" if {
	_authenticator.state == "enabled"
	_target_ids_readable(_authenticator.include_target_ids)
	every feature, target in AUTHENTICATOR_FEATURES {
		_feature_readable(feature, target)
	}
}

_feature_readable(feature, _) if {
	is_string(_authenticator[feature])
	_authenticator[feature] != "enabled"
}

_feature_readable(feature, target) if {
	_authenticator[feature] == "enabled"
	is_string(_authenticator[target])
}

decidable contains "5.2.3.10" if is_string(_authenticator.companion_app_allowed_state)

decidable contains "5.1.5.2" if {
	available("admin_consent_request_policy")
	is_boolean(input.entra.admin_consent_workflow_enabled)
}

decidable contains "5.1.8.1" if {
	available("on_premises_synchronization")
	input.entra.on_premises_sync.configured == false
}

decidable contains "5.1.8.1" if {
	available("on_premises_synchronization")
	input.entra.on_premises_sync.configured == true
	is_boolean(input.entra.on_premises_sync.password_sync_enabled)
}

decidable contains "5.2.3.2" if {
	available("group_settings")
	is_string(input.entra.password_protection.custom_banned_list)
	is_boolean(_flag(input.entra.password_protection.custom_banned_check_enabled))
}

decidable contains "5.2.3.3" if {
	available("group_settings")
	_flag(input.entra.password_protection.on_premises_check_enabled) == false
}

decidable contains "5.2.3.3" if {
	available("group_settings")
	_flag(input.entra.password_protection.on_premises_check_enabled) == true
	is_string(input.entra.password_protection.on_premises_mode)
}

# no directory setting object: the tenant runs on the service defaults, so only
# the settings_present flag itself has to have been collected. For lockout the
# defaults (10 attempts, 60 seconds; the benchmark states both as the default
# values) meet 5.2.3.8 / 5.2.3.9, so the rules apply no check; for group creation the default lets every user create groups and
# 5.1.3.4 fails (see its rule).
# https://learn.microsoft.com/en-us/entra/identity/authentication/howto-password-smart-lockout
_setting_decidable(obj, _) if {
	available("group_settings")
	input.entra[obj].settings_present == false
}

_setting_decidable(obj, field) if {
	available("group_settings")
	input.entra[obj].settings_present == true
	_setting_readable(obj, field)
}

_setting_readable("lockout", field) if is_number(_number(input.entra.lockout[field]))

_setting_readable("group_creation", field) if is_boolean(_flag(input.entra.group_creation[field]))

decidable contains "5.2.3.8" if _setting_decidable("lockout", "threshold")

decidable contains "5.2.3.9" if _setting_decidable("lockout", "duration_seconds")

decidable contains "5.1.3.4" if _setting_decidable("group_creation", "enabled")

decidable contains "5.2.3.4" if {
	available("mfa_registration_report")
	_rows(input.entra.mfa_registration.members_not_mfa_capable)
}

# a row of a list of offenders must be an object: one that says nothing leaves the control undecided
_rows(list) if {
	is_array(list)
	every row in list {
		is_object(row)
		count(row) > 0
	}
}

decidable contains "5.1.2.1" if {
	available("per_user_mfa")
	_rows(input.entra.per_user_mfa.legacy_per_user_mfa)
}

# a policy list the rules cannot read leaves every requirement unmet, which the rules report as failures
decidable contains id if {
	some id in [
		"5.2.2.1", "5.2.2.2", "5.2.2.3", "5.2.2.4", "5.2.2.5", "5.2.2.6", "5.2.2.7", "5.2.2.8",
		"5.2.2.9", "5.2.2.10", "5.2.2.11", "5.2.2.12", "5.2.2.13", "5.2.2.16", "5.2.2.17",
	]
	_ca_listed
	is_array(input.entra.conditional_access_policies)
}

decidable contains "5.2.2.14" if _named_locations_listed

# reads the policies and the named locations their conditions refer to
decidable contains "5.2.2.15" if {
	_ca_listed
	_named_locations_listed
}

# without Privileged Identity Management every assignment is standing: a decided
# failure. With it, every assignment instance must be readable.
decidable contains "5.3.1" if {
	available("pim_role_assignments")
	input.entra.pim_available == false
}

decidable contains "5.3.1" if {
	available("pim_role_assignments")
	input.entra.pim_available == true
	every a in _role_assignments {
		_assignment_readable(a)
	}
}

decidable contains "5.1.4.1" if {
	available("device_registration_policy")
	is_string(input.entra.device_registration.azure_ad_join_allowed_to_join)
}

# the quota itself must have been collected. Graph returns
# userDeviceQuota as an Int32, so only a JSON number is evidence here: "10" is a collection defect (unlike the
# directory settings read through _number, which Graph returns as strings)
decidable contains "5.1.4.2" if {
	available("device_registration_policy")
	is_number(input.entra.device_registration.user_device_quota)
}

decidable contains "5.1.4.3" if {
	available("device_registration_policy")
	is_boolean(input.entra.device_registration.local_admin_global_admins_enabled)
}

decidable contains "5.1.4.4" if {
	available("device_registration_policy")
	is_string(input.entra.device_registration.local_admin_registering_user_enabled)
}

decidable contains "5.1.4.5" if {
	available("laps_policy")
	is_boolean(input.entra.laps_enabled)
}

# a policy that is switched off decides all four; switched on, both restriction
# lists must have been collected (a restriction missing from a list that was
# collected is a decided failure)
decidable contains id if {
	some id in APP_POLICY_CONTROLS
	_app_management_read
	input.entra.app_management.is_enabled == false
}

decidable contains id if {
	some id in APP_POLICY_CONTROLS
	_app_management_read
	input.entra.app_management.is_enabled == true
	is_object(input.entra.app_management.service_principal_restrictions)
}

decidable contains id if {
	some id in ["5.3.2", "5.3.3"]
	available("access_reviews")
	is_array(input.entra.access_reviews)
}

decidable contains "5.1.6.1" if {
	available("b2b_management_policy")
	b2b.policy_present == false
}

decidable contains "5.1.6.1" if {
	available("b2b_management_policy")
	b2b.policy_present == true
	is_boolean(b2b.allowed_domains_present)
	is_boolean(b2b.blocked_domains_present)
}

decidable contains meta.control if {
	some key, meta in PIM_APPROVAL_CONTROLS
	available(key)
	input.entra[key].is_approval_required == false
}

decidable contains meta.control if {
	some key, meta in PIM_APPROVAL_CONTROLS
	available(key)
	input.entra[key].is_approval_required == true
	is_number(input.entra[key].primary_approver_count)
}

# ── Evidence gaps, reported by control id ─────────────────────────────
# A gap names every control it blocks (authorization_policy alone blocks
# seven), so the per-control results and an exporter reading the ids agree on
# what was not evaluated. A key this module does not know is reported on its
# own, attributed to no control.
FACT_CONTROLS := {
	"authorization_policy": ["5.1.2.2", "5.1.2.3", "5.1.3.1", "5.1.4.6", "5.1.5.1", "5.1.6.2", "5.1.6.3"],
	"authentication_methods_policy": ["5.2.3.1", "5.2.3.5", "5.2.3.6", "5.2.3.7", "5.2.3.10"],
	"admin_consent_request_policy": ["5.1.5.2"],
	"on_premises_synchronization": ["5.1.8.1"],
	"conditional_access_policies": [
		"5.2.2.1", "5.2.2.2", "5.2.2.3", "5.2.2.4", "5.2.2.5", "5.2.2.6", "5.2.2.7", "5.2.2.8",
		"5.2.2.9", "5.2.2.10", "5.2.2.11", "5.2.2.12", "5.2.2.13", "5.2.2.15", "5.2.2.16", "5.2.2.17",
	],
	"named_locations": ["5.2.2.14", "5.2.2.15"],
	"device_registration_policy": ["5.1.4.1", "5.1.4.2", "5.1.4.3", "5.1.4.4"],
	"laps_policy": ["5.1.4.5"],
	"app_management_policy": ["5.1.5.3", "5.1.5.4", "5.1.5.5", "5.1.5.6"],
	"access_reviews": ["5.3.2", "5.3.3"],
	"pim_role_assignments": ["5.3.1"],
	"group_settings": ["5.1.3.4", "5.2.3.2", "5.2.3.3", "5.2.3.8", "5.2.3.9"],
	"mfa_registration_report": ["5.2.3.4"],
	"per_user_mfa": ["5.1.2.1"],
	"b2b_management_policy": ["5.1.6.1"],
	"pim_approval_62e90394-69f5-4237-9190-012177145e10": ["5.3.4"],
	"pim_approval_e8611ab8-c189-46e8-94e1-60213ab1f814": ["5.3.5"],
}

_section_controls := _natural_sort(object.keys(CONTROL_EVIDENCE))

# ids in benchmark order
_natural_sort(ids) := [pair[1] | some pair in sort([[key, id] |
	some id in ids
	parts := split(id, ".")
	key := concat(".", [sprintf("%03d", [to_number(x)]) | some x in parts])
])]

_gap(ids, why) := sprintf("CIS %s: evidence missing -- %s (this is not a pass)", [concat("/", ids), why])

_source_gaps contains [_section_controls, "Entra facts were not collected (entra.collected is not true)"] if not collected

_source_gaps contains [FACT_CONTROLS[key], sprintf("entra.unavailable.%s: %v", [key, reason])] if {
	collected
	some key, reason in unavailable
}

_gap_ids contains id if {
	some g in _source_gaps
	some id in g[0]
}

# a source gap names each control it leaves undecided in a message of its own, so the
# violation count is never smaller than the number of controls that are not a pass
_evidence_gaps contains _gap([id], concat("; ", sort(whys))) if {
	some id in _gap_ids
	not id in decidable
	whys := {g[1] | some g in _source_gaps; id in g[0]}
}

_evidence_gaps contains msg if {
	some key, reason in unavailable
	not FACT_CONTROLS[key]
	msg := sprintf("M365 section 5 (Entra): unrecognised unavailable key '%s' (%v) -- this module reads no fact of that name, so it is attributed to no control (this is not a pass)", [key, reason])
}

_evidence_gaps contains _gap([id], why) if {
	some id, paths in CONTROL_EVIDENCE
	not id in decidable
	not id in _gap_ids
	why := sprintf("%s not collected or not of the expected type", [concat(", ", paths)])
}

violation contains msg if some msg in _evidence_gaps
