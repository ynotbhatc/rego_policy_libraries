# Hand-written 2026-12-07 with the value corrections made against the CIS Microsoft 365 Foundations v7.0.0
# text. One table per section; each case patches the compliant fixture of test_control_results.rego and
# states the status its recommendation must then have. For every corrected rule: the compliant value
# passes (the fixture, and the boundary cases below), a value just past the bound fails, the value that
# disables the control fails, a string where a number is expected is not a pass, and a missing value is
# not a pass. The checker (_check, _input, _status) is the one in test_field_evidence.rego.
package cis_m365_v7.field_evidence_test

import data.cis_m365_v7.control_results_test.fixture_compliant as F
import rego.v1

# every case of slice k (case index modulo n) has its expected status; the slices are exactly the cases
_all_pass(cases, k, n) if {
	mine := [c | some i, c in cases; i % n == k]
	count(mine) > 0
	every c in mine {
		_check(c)
	}
}

# element i of the list at F[section][key], merged with `change`; the other elements unchanged
_el(section, key, i, change) := {section: {key: [e |
	some j, x in F[section][key]
	e := _merged(x, i, j, change)
]}}

_merged(x, i, j, change) := object.union(x, change) if i == j

_merged(x, i, j, _) := x if i != j

_sp(props) := {"sharepoint": {"tenant": props}}

_ca(i, change) := _el("entra", "conditional_access_policies", i, change)

# policy indices in the fixture
P_ADMINS := 0

P_ALL_MFA := 1

P_DEVICE := 2

P_LEGACY := 3

P_USER_RISK := 4

P_SIGNIN_RISK := 5

P_SECURITY_INFO := 6

P_INTUNE := 7

P_FLOWS := 8

P_LOCATIONS := 9

P_TOKEN := 10

_sif(interval, type, value) := {"session_controls": {"signInFrequency": {"isEnabled": true, "frequencyInterval": interval, "type": type, "value": value}}}

SHAREPOINT_VALUE_CASES := [
	# 7.2.3: new and existing guests or stricter
	{"pkg": "sharepoint", "id": "7.2.3", "expect": "pass", "patch": _sp({"SharingCapability": "ExternalUserSharingOnly"})},
	{"pkg": "sharepoint", "id": "7.2.3", "expect": "pass", "patch": _sp({"SharingCapability": "Disabled"})},
	{"pkg": "sharepoint", "id": "7.2.3", "expect": "fail", "patch": _sp({"SharingCapability": "ExternalUserAndGuestSharing"})},
	{"pkg": "sharepoint", "id": "7.2.3", "expect": "fail", "patch": _sp({"SharingCapability": "SomethingNew"})},
	{"pkg": "sharepoint", "id": "7.2.3", "expect": "evidence_missing", "patch": _sp({"SharingCapability": 1})},
	{"pkg": "sharepoint", "id": "7.2.3", "expect": "evidence_missing", "remove": ["sharepoint/tenant/SharingCapability"]},
	# 7.2.4: OneDrive sharing must be Disabled; a guest level that passes 7.2.3 does not pass here
	{"pkg": "sharepoint", "id": "7.2.4", "expect": "fail", "patch": _sp({"OneDriveSharingCapability": "ExistingExternalUserSharingOnly"})},
	{"pkg": "sharepoint", "id": "7.2.4", "expect": "fail", "patch": _sp({"OneDriveSharingCapability": "ExternalUserAndGuestSharing"})},
	{"pkg": "sharepoint", "id": "7.2.4", "expect": "evidence_missing", "patch": _sp({"OneDriveSharingCapability": null})},
	{"pkg": "sharepoint", "id": "7.2.4", "expect": "evidence_missing", "remove": ["sharepoint/tenant/OneDriveSharingCapability"]},
	# 7.2.6: sharing off, or an allow list with at least one domain
	{"pkg": "sharepoint", "id": "7.2.6", "expect": "pass", "patch": _sp({"SharingCapability": "Disabled", "SharingDomainRestrictionMode": "None"})},
	{"pkg": "sharepoint", "id": "7.2.6", "expect": "pass", "patch": _sp({"SharingAllowedDomainList": ["partner.example"]})},
	{"pkg": "sharepoint", "id": "7.2.6", "expect": "fail", "patch": _sp({"SharingDomainRestrictionMode": "BlockList"})},
	{"pkg": "sharepoint", "id": "7.2.6", "expect": "fail", "patch": _sp({"SharingAllowedDomainList": ""})},
	{"pkg": "sharepoint", "id": "7.2.6", "expect": "fail", "patch": _sp({"SharingAllowedDomainList": null})},
	{"pkg": "sharepoint", "id": "7.2.6", "expect": "evidence_missing", "patch": _sp({"SharingAllowedDomainList": 3})},
	{"pkg": "sharepoint", "id": "7.2.6", "expect": "evidence_missing", "remove": ["sharepoint/tenant/SharingAllowedDomainList"]},
	{"pkg": "sharepoint", "id": "7.2.6", "expect": "evidence_missing", "remove": ["sharepoint/tenant/SharingDomainRestrictionMode"]},
	# 7.2.7: Direct or Internal only
	{"pkg": "sharepoint", "id": "7.2.7", "expect": "pass", "patch": _sp({"DefaultSharingLinkType": "Internal"})},
	{"pkg": "sharepoint", "id": "7.2.7", "expect": "fail", "patch": _sp({"DefaultSharingLinkType": "AnonymousAccess"})},
	{"pkg": "sharepoint", "id": "7.2.7", "expect": "fail", "patch": _sp({"DefaultSharingLinkType": "None"})},
	{"pkg": "sharepoint", "id": "7.2.7", "expect": "evidence_missing", "remove": ["sharepoint/tenant/DefaultSharingLinkType"]},
	# 7.2.8: sharing off, or a security group named
	{"pkg": "sharepoint", "id": "7.2.8", "expect": "pass", "patch": _sp({"SharingCapability": "Disabled", "WhoCanShareAuthenticatedGuestAllowList": null})},
	{"pkg": "sharepoint", "id": "7.2.8", "expect": "fail", "patch": _sp({"WhoCanShareAuthenticatedGuestAllowList": []})},
	{"pkg": "sharepoint", "id": "7.2.8", "expect": "fail", "patch": _sp({"WhoCanShareAuthenticatedGuestAllowList": null})},
	{"pkg": "sharepoint", "id": "7.2.8", "expect": "evidence_missing", "patch": _sp({"WhoCanShareAuthenticatedGuestAllowList": true})},
	{"pkg": "sharepoint", "id": "7.2.8", "expect": "evidence_missing", "remove": ["sharepoint/tenant/WhoCanShareAuthenticatedGuestAllowList"]},
	# 7.2.8 no longer reads the domain restriction mode
	{"pkg": "sharepoint", "id": "7.2.8", "expect": "pass", "patch": _sp({"SharingDomainRestrictionMode": "None"})},
	# 7.2.9: guest access expires, at 30 days
	{"pkg": "sharepoint", "id": "7.2.9", "expect": "pass", "patch": _sp({"ExternalUserExpireInDays": 30})},
	{"pkg": "sharepoint", "id": "7.2.9", "expect": "fail", "patch": _sp({"ExternalUserExpireInDays": 31})},
	{"pkg": "sharepoint", "id": "7.2.9", "expect": "fail", "patch": _sp({"ExternalUserExpireInDays": 365})},
	{"pkg": "sharepoint", "id": "7.2.9", "expect": "fail", "patch": _sp({"ExternalUserExpireInDays": 0})},
	{"pkg": "sharepoint", "id": "7.2.9", "expect": "fail", "patch": _sp({"ExternalUserExpirationRequired": false})},
	{"pkg": "sharepoint", "id": "7.2.9", "expect": "evidence_missing", "patch": _sp({"ExternalUserExpireInDays": "30"})},
	{"pkg": "sharepoint", "id": "7.2.9", "expect": "evidence_missing", "patch": _sp({"ExternalUserExpireInDays": null})},
	{"pkg": "sharepoint", "id": "7.2.9", "expect": "evidence_missing", "remove": ["sharepoint/tenant/ExternalUserExpireInDays"]},
	# 7.2.10: verification-code reauthentication, 15 days or less
	{"pkg": "sharepoint", "id": "7.2.10", "expect": "pass", "patch": _sp({"EmailAttestationReAuthDays": 15})},
	{"pkg": "sharepoint", "id": "7.2.10", "expect": "pass", "patch": _sp({"EmailAttestationReAuthDays": 1})},
	{"pkg": "sharepoint", "id": "7.2.10", "expect": "fail", "patch": _sp({"EmailAttestationReAuthDays": 16})},
	{"pkg": "sharepoint", "id": "7.2.10", "expect": "fail", "patch": _sp({"EmailAttestationReAuthDays": 30})},
	{"pkg": "sharepoint", "id": "7.2.10", "expect": "fail", "patch": _sp({"EmailAttestationReAuthDays": 0})},
	{"pkg": "sharepoint", "id": "7.2.10", "expect": "fail", "patch": _sp({"EmailAttestationRequired": false})},
	{"pkg": "sharepoint", "id": "7.2.10", "expect": "evidence_missing", "patch": _sp({"EmailAttestationReAuthDays": "15"})},
	{"pkg": "sharepoint", "id": "7.2.10", "expect": "evidence_missing", "remove": ["sharepoint/tenant/EmailAttestationReAuthDays"]},
	# 7.2.11: View only
	{"pkg": "sharepoint", "id": "7.2.11", "expect": "fail", "patch": _sp({"DefaultLinkPermission": "Edit"})},
	{"pkg": "sharepoint", "id": "7.2.11", "expect": "fail", "patch": _sp({"DefaultLinkPermission": "None"})},
	{"pkg": "sharepoint", "id": "7.2.11", "expect": "evidence_missing", "remove": ["sharepoint/tenant/DefaultLinkPermission"]},
]

# 47 cases in 8 slices (case index modulo 8), so that no test runs long on the oldest supported OPA
test_sharepoint_value_cases_slice_0 if _all_pass(SHAREPOINT_VALUE_CASES, 0, 8)

test_sharepoint_value_cases_slice_1 if _all_pass(SHAREPOINT_VALUE_CASES, 1, 8)

test_sharepoint_value_cases_slice_2 if _all_pass(SHAREPOINT_VALUE_CASES, 2, 8)

test_sharepoint_value_cases_slice_3 if _all_pass(SHAREPOINT_VALUE_CASES, 3, 8)

test_sharepoint_value_cases_slice_4 if _all_pass(SHAREPOINT_VALUE_CASES, 4, 8)

test_sharepoint_value_cases_slice_5 if _all_pass(SHAREPOINT_VALUE_CASES, 5, 8)

test_sharepoint_value_cases_slice_6 if _all_pass(SHAREPOINT_VALUE_CASES, 6, 8)

test_sharepoint_value_cases_slice_7 if _all_pass(SHAREPOINT_VALUE_CASES, 7, 8)

_dev(change) := {"entra": {"device_registration": change}}

ENTRA_SETTING_CASES := [
	# 5.1.4.2: 10 devices or fewer (was 20)
	{"pkg": "entra", "id": "5.1.4.2", "expect": "pass", "patch": _dev({"user_device_quota": 10})},
	{"pkg": "entra", "id": "5.1.4.2", "expect": "pass", "patch": _dev({"user_device_quota": 0})},
	{"pkg": "entra", "id": "5.1.4.2", "expect": "fail", "patch": _dev({"user_device_quota": 11})},
	{"pkg": "entra", "id": "5.1.4.2", "expect": "fail", "patch": _dev({"user_device_quota": 20})},
	{"pkg": "entra", "id": "5.1.4.2", "expect": "fail", "patch": _dev({"user_device_quota": 2147483647})},
	{"pkg": "entra", "id": "5.1.4.2", "expect": "fail", "patch": _dev({"user_device_quota": -1})},
	{"pkg": "entra", "id": "5.1.4.2", "expect": "evidence_missing", "patch": _dev({"user_device_quota": "10"})},
	{"pkg": "entra", "id": "5.1.4.2", "expect": "evidence_missing", "remove": ["entra/device_registration/user_device_quota"]},
	# 5.1.4.1 / 5.1.4.4: selected or none; anything else fails
	{"pkg": "entra", "id": "5.1.4.1", "expect": "pass", "patch": _dev({"azure_ad_join_allowed_to_join": "none"})},
	{"pkg": "entra", "id": "5.1.4.1", "expect": "pass", "patch": _dev({"azure_ad_join_allowed_to_join": "#microsoft.graph.enumeratedDeviceRegistrationMembership"})},
	{"pkg": "entra", "id": "5.1.4.1", "expect": "fail", "patch": _dev({"azure_ad_join_allowed_to_join": "all"})},
	{"pkg": "entra", "id": "5.1.4.1", "expect": "fail", "patch": _dev({"azure_ad_join_allowed_to_join": "#microsoft.graph.allDeviceRegistrationMembership"})},
	{"pkg": "entra", "id": "5.1.4.1", "expect": "fail", "patch": _dev({"azure_ad_join_allowed_to_join": "everyone"})},
	{"pkg": "entra", "id": "5.1.4.1", "expect": "evidence_missing", "remove": ["entra/device_registration/azure_ad_join_allowed_to_join"]},
	{"pkg": "entra", "id": "5.1.4.4", "expect": "pass", "patch": _dev({"local_admin_registering_user_enabled": "selected"})},
	{"pkg": "entra", "id": "5.1.4.4", "expect": "fail", "patch": _dev({"local_admin_registering_user_enabled": "all"})},
	{"pkg": "entra", "id": "5.1.4.4", "expect": "fail", "patch": _dev({"local_admin_registering_user_enabled": "unknown"})},
	{"pkg": "entra", "id": "5.1.4.4", "expect": "evidence_missing", "patch": _dev({"local_admin_registering_user_enabled": true})},
	# 5.1.6.2: the limited guest role (the service default) is accepted as well as the most restrictive
	{"pkg": "entra", "id": "5.1.6.2", "expect": "pass", "patch": {"entra": {"authorization_policy": {"guest_user_role_id": "10dae51f-b6af-4016-8d66-8c2a99b929b3"}}}},
	{"pkg": "entra", "id": "5.1.6.2", "expect": "fail", "patch": {"entra": {"authorization_policy": {"guest_user_role_id": "a0b1b346-4d3e-4e8b-98f8-753987be4970"}}}},
	{"pkg": "entra", "id": "5.1.6.2", "expect": "evidence_missing", "remove": ["entra/authorization_policy/guest_user_role_id"]},
	# 5.2.3.1: Authenticator enabled for all users, both features enabled for all users; number matching not read
	{"pkg": "entra", "id": "5.2.3.1", "expect": "pass", "patch": {"entra": {"authenticator": {"number_matching_state": "disabled"}}}},
	{"pkg": "entra", "id": "5.2.3.1", "expect": "fail", "patch": {"entra": {"authenticator": {"state": "disabled"}}}},
	{"pkg": "entra", "id": "5.2.3.1", "expect": "fail", "patch": {"entra": {"authenticator": {"include_target_ids": ["11111111-1111-1111-1111-111111111111"]}}}},
	{"pkg": "entra", "id": "5.2.3.1", "expect": "fail", "patch": {"entra": {"authenticator": {"show_app_information_state": "default"}}}},
	{"pkg": "entra", "id": "5.2.3.1", "expect": "fail", "patch": {"entra": {"authenticator": {"show_geographic_location_state": "disabled"}}}},
	{"pkg": "entra", "id": "5.2.3.1", "expect": "fail", "patch": {"entra": {"authenticator": {"show_geographic_location_include_target_id": "11111111-1111-1111-1111-111111111111"}}}},
	{"pkg": "entra", "id": "5.2.3.1", "expect": "evidence_missing", "remove": ["entra/authenticator/include_target_ids"]},
	{"pkg": "entra", "id": "5.2.3.1", "expect": "evidence_missing", "remove": ["entra/authenticator/show_app_information_include_target_id"]},
	{"pkg": "entra", "id": "5.2.3.1", "expect": "evidence_missing", "patch": {"entra": {"authenticator": {"state": true}}}},
	# 5.2.3.10 / 5.2.3.7: only "disabled" meets them; "default" is Microsoft managed
	{"pkg": "entra", "id": "5.2.3.10", "expect": "fail", "patch": {"entra": {"authenticator": {"companion_app_allowed_state": "enabled"}}}},
	{"pkg": "entra", "id": "5.2.3.10", "expect": "fail", "patch": {"entra": {"authenticator": {"companion_app_allowed_state": "default"}}}},
	{"pkg": "entra", "id": "5.2.3.10", "expect": "evidence_missing", "remove": ["entra/authenticator/companion_app_allowed_state"]},
	{"pkg": "entra", "id": "5.2.3.7", "expect": "fail", "patch": {"entra": {"email_otp_state": "enabled"}}},
	{"pkg": "entra", "id": "5.2.3.7", "expect": "fail", "patch": {"entra": {"email_otp_state": "default"}}},
	{"pkg": "entra", "id": "5.2.3.7", "expect": "evidence_missing", "patch": {"entra": {"email_otp_state": false}}},
	# 5.2.3.6: enabled, for all users
	{"pkg": "entra", "id": "5.2.3.6", "expect": "fail", "patch": {"entra": {"system_preferred_mfa_state": "default"}}},
	{"pkg": "entra", "id": "5.2.3.6", "expect": "fail", "patch": {"entra": {"system_preferred_mfa_include_target_ids": ["11111111-1111-1111-1111-111111111111"]}}},
	{"pkg": "entra", "id": "5.2.3.6", "expect": "evidence_missing", "remove": ["entra/system_preferred_mfa_include_target_ids"]},
	{"pkg": "entra", "id": "5.2.3.6", "expect": "evidence_missing", "patch": {"entra": {"system_preferred_mfa_include_target_ids": "all_users"}}},
	# 5.2.3.2: the list populated AND enforced
	{"pkg": "entra", "id": "5.2.3.2", "expect": "fail", "patch": {"entra": {"password_protection": {"custom_banned_check_enabled": "False"}}}},
	{"pkg": "entra", "id": "5.2.3.2", "expect": "fail", "patch": {"entra": {"password_protection": {"custom_banned_list": "  "}}}},
	{"pkg": "entra", "id": "5.2.3.2", "expect": "evidence_missing", "remove": ["entra/password_protection/custom_banned_check_enabled"]},
	{"pkg": "entra", "id": "5.2.3.2", "expect": "evidence_missing", "patch": {"entra": {"password_protection": {"custom_banned_check_enabled": "on"}}}},
	# 5.2.3.3: enabled AND in Enforce mode
	{"pkg": "entra", "id": "5.2.3.3", "expect": "pass", "patch": {"entra": {"password_protection": {"on_premises_mode": "enforce"}}}},
	{"pkg": "entra", "id": "5.2.3.3", "expect": "fail", "patch": {"entra": {"password_protection": {"on_premises_mode": "Audit"}}}},
	{"pkg": "entra", "id": "5.2.3.3", "expect": "fail", "patch": {"entra": {"password_protection": {"on_premises_check_enabled": "False"}}}},
	{"pkg": "entra", "id": "5.2.3.3", "expect": "evidence_missing", "remove": ["entra/password_protection/on_premises_mode"]},
	# 5.2.3.8: 1 to 10
	{"pkg": "entra", "id": "5.2.3.8", "expect": "pass", "patch": {"entra": {"lockout": {"threshold": "1"}}}},
	{"pkg": "entra", "id": "5.2.3.8", "expect": "fail", "patch": {"entra": {"lockout": {"threshold": "11"}}}},
	{"pkg": "entra", "id": "5.2.3.8", "expect": "fail", "patch": {"entra": {"lockout": {"threshold": "0"}}}},
	{"pkg": "entra", "id": "5.2.3.8", "expect": "evidence_missing", "patch": {"entra": {"lockout": {"threshold": "ten"}}}},
	{"pkg": "entra", "id": "5.2.3.8", "expect": "evidence_missing", "remove": ["entra/lockout/threshold"]},
	# 5.2.3.9: 60 seconds or more
	{"pkg": "entra", "id": "5.2.3.9", "expect": "pass", "patch": {"entra": {"lockout": {"duration_seconds": "61"}}}},
	{"pkg": "entra", "id": "5.2.3.9", "expect": "fail", "patch": {"entra": {"lockout": {"duration_seconds": "59"}}}},
	{"pkg": "entra", "id": "5.2.3.9", "expect": "fail", "patch": {"entra": {"lockout": {"duration_seconds": "0"}}}},
	{"pkg": "entra", "id": "5.2.3.9", "expect": "evidence_missing", "remove": ["entra/lockout/duration_seconds"]},
	# 5.3.4: at least one approver
	{"pkg": "entra", "id": "5.3.4", "expect": "fail", "patch": {"entra": {"pim_approval_62e90394-69f5-4237-9190-012177145e10": {"primary_approver_count": 0}}}},
	{"pkg": "entra", "id": "5.3.4", "expect": "fail", "patch": {"entra": {"pim_approval_62e90394-69f5-4237-9190-012177145e10": {"primary_approver_count": -1}}}},
	{"pkg": "entra", "id": "5.3.4", "expect": "evidence_missing", "patch": {"entra": {"pim_approval_62e90394-69f5-4237-9190-012177145e10": {"primary_approver_count": "1"}}}},
]

# 60 cases in 10 slices (case index modulo 10), so that no test runs long on the oldest supported OPA
test_entra_setting_value_cases_slice_0 if _all_pass(ENTRA_SETTING_CASES, 0, 10)

test_entra_setting_value_cases_slice_1 if _all_pass(ENTRA_SETTING_CASES, 1, 10)

test_entra_setting_value_cases_slice_2 if _all_pass(ENTRA_SETTING_CASES, 2, 10)

test_entra_setting_value_cases_slice_3 if _all_pass(ENTRA_SETTING_CASES, 3, 10)

test_entra_setting_value_cases_slice_4 if _all_pass(ENTRA_SETTING_CASES, 4, 10)

test_entra_setting_value_cases_slice_5 if _all_pass(ENTRA_SETTING_CASES, 5, 10)

test_entra_setting_value_cases_slice_6 if _all_pass(ENTRA_SETTING_CASES, 6, 10)

test_entra_setting_value_cases_slice_7 if _all_pass(ENTRA_SETTING_CASES, 7, 10)

test_entra_setting_value_cases_slice_8 if _all_pass(ENTRA_SETTING_CASES, 8, 10)

test_entra_setting_value_cases_slice_9 if _all_pass(ENTRA_SETTING_CASES, 9, 10)

_grant(controls) := {"grant_controls": {"operator": "OR", "builtInControls": controls}}

_cond(change) := {"conditions": change}

# two policies changed at once (5.2.2.1 is met by the administrators policy and by the all-users policy)
_ca2(i, a, j, b) := {"entra": {"conditional_access_policies": [e |
	some k, x in F.entra.conditional_access_policies
	e := _merged(_merged(x, i, k, a), j, k, b)
]}}

_no_mfa := {"grant_controls": {"operator": "OR", "builtInControls": [], "authenticationStrength": null}}

ENTRA_CA_CASES := [
	# 5.2.2.1: administrator roles (or all users), all resources, MFA or a strength
	{"pkg": "entra", "id": "5.2.2.1", "expect": "pass", "patch": _ca(P_ALL_MFA, _no_mfa)},
	{"pkg": "entra", "id": "5.2.2.1", "expect": "fail", "patch": _ca2(P_ADMINS, _no_mfa, P_ALL_MFA, _no_mfa)},
	{"pkg": "entra", "id": "5.2.2.1", "expect": "fail", "patch": _ca2(P_ADMINS, _cond({"users": {"includeRoles": ["62e90394-69f5-4237-9190-012177145e10"]}}), P_ALL_MFA, _no_mfa)},
	{"pkg": "entra", "id": "5.2.2.1", "expect": "fail", "patch": _ca2(P_ADMINS, _cond({"applications": {"includeApplications": ["Office365"]}}), P_ALL_MFA, _no_mfa)},
	# 5.2.2.2: all users, all resources
	{"pkg": "entra", "id": "5.2.2.2", "expect": "fail", "patch": _ca(P_ALL_MFA, _no_mfa)},
	{"pkg": "entra", "id": "5.2.2.2", "expect": "fail", "patch": _ca(P_ALL_MFA, _cond({"applications": {"includeApplications": ["Office365"]}}))},
	{"pkg": "entra", "id": "5.2.2.2", "expect": "fail", "patch": _ca(P_ALL_MFA, {"state": "enabledForReportingButNotEnforced"})},
	{"pkg": "entra", "id": "5.2.2.2", "expect": "pass", "patch": _ca(P_ALL_MFA, {"grant_controls": {"operator": "OR", "builtInControls": [], "authenticationStrength": {"id": "00000000-0000-0000-0000-000000000002"}}})},
	# 5.2.2.3: one policy naming both legacy client types, all users, all resources, block only
	{"pkg": "entra", "id": "5.2.2.3", "expect": "fail", "patch": _ca(P_LEGACY, _cond({"clientAppTypes": ["exchangeActiveSync"]}))},
	{"pkg": "entra", "id": "5.2.2.3", "expect": "fail", "patch": _ca(P_LEGACY, _cond({"users": {"includeUsers": ["11111111-1111-1111-1111-111111111111"]}}))},
	{"pkg": "entra", "id": "5.2.2.3", "expect": "fail", "patch": _ca(P_LEGACY, _grant(["mfa"]))},
	# 5.2.2.4: administrators, 4 hours or less (or every time), browser never persistent
	{"pkg": "entra", "id": "5.2.2.4", "expect": "pass", "patch": _ca(P_ADMINS, _sif("timeBased", "hours", 4))},
	{"pkg": "entra", "id": "5.2.2.4", "expect": "pass", "patch": _ca(P_ADMINS, _sif("timeBased", "hours", 1))},
	{"pkg": "entra", "id": "5.2.2.4", "expect": "pass", "patch": _ca(P_ADMINS, _sif("everyTime", null, null))},
	{"pkg": "entra", "id": "5.2.2.4", "expect": "fail", "patch": _ca(P_ADMINS, _sif("timeBased", "hours", 5))},
	{"pkg": "entra", "id": "5.2.2.4", "expect": "fail", "patch": _ca(P_ADMINS, _sif("timeBased", "days", 1))},
	{"pkg": "entra", "id": "5.2.2.4", "expect": "fail", "patch": _ca(P_ADMINS, _sif("timeBased", "hours", 0))},
	{"pkg": "entra", "id": "5.2.2.4", "expect": "fail", "patch": _ca(P_ADMINS, _sif("timeBased", "hours", "4"))},
	{"pkg": "entra", "id": "5.2.2.4", "expect": "fail", "patch": _ca(P_ADMINS, _sif("timeBased", "minutes", 30))},
	{"pkg": "entra", "id": "5.2.2.4", "expect": "fail", "remove": ["entra/conditional_access_policies/0/session_controls/signInFrequency/value"]},
	{"pkg": "entra", "id": "5.2.2.4", "expect": "fail", "patch": _ca(P_ADMINS, {"session_controls": {"signInFrequency": {"isEnabled": false}}})},
	{"pkg": "entra", "id": "5.2.2.4", "expect": "fail", "patch": _ca(P_ADMINS, {"session_controls": {"persistentBrowser": {"mode": "always"}}})},
	{"pkg": "entra", "id": "5.2.2.4", "expect": "fail", "patch": _ca(P_ADMINS, {"session_controls": {"persistentBrowser": {"isEnabled": false}}})},
	# 5.2.2.5: a strength limited to phishing-resistant methods; the strength's name is not evidence
	{"pkg": "entra", "id": "5.2.2.5", "expect": "pass", "patch": _ca(P_ADMINS, {"grant_controls": {"authenticationStrength": {"allowedCombinations": ["fido2"]}}})},
	{"pkg": "entra", "id": "5.2.2.5", "expect": "fail", "patch": _ca(P_ADMINS, {"grant_controls": {"authenticationStrength": {"allowedCombinations": ["fido2", "password,sms"]}}})},
	{"pkg": "entra", "id": "5.2.2.5", "expect": "fail", "patch": _ca(P_ADMINS, {"grant_controls": {"authenticationStrength": {"allowedCombinations": []}}})},
	{"pkg": "entra", "id": "5.2.2.5", "expect": "fail", "remove": ["entra/conditional_access_policies/0/grant_controls/authenticationStrength/allowedCombinations"]},
	# 5.2.2.2 / 5.2.2.6 / 5.2.2.7 (validation 2026-12-25): MFA OR another control is not MFA; AND is
	{"pkg": "entra", "id": "5.2.2.2", "expect": "fail", "patch": _ca(P_ALL_MFA, _grant(["mfa", "compliantDevice"]))},
	{"pkg": "entra", "id": "5.2.2.2", "expect": "pass", "patch": _ca(P_ALL_MFA, {"grant_controls": {"operator": "AND", "builtInControls": ["mfa", "compliantDevice"]}})},
	{"pkg": "entra", "id": "5.2.2.2", "expect": "fail", "patch": _ca(P_ALL_MFA, {"grant_controls": {"operator": null, "builtInControls": ["mfa", "compliantDevice"]}})},
	{"pkg": "entra", "id": "5.2.2.6", "expect": "fail", "patch": _ca(P_USER_RISK, {"grant_controls": {"operator": "OR"}})},
	{"pkg": "entra", "id": "5.2.2.7", "expect": "fail", "patch": _ca(P_SIGNIN_RISK, object.union(_grant(["mfa", "compliantDevice"]), _sif("everyTime", null, null)))},
	# 5.2.2.6: high user risk, password change and MFA, every time
	{"pkg": "entra", "id": "5.2.2.6", "expect": "pass", "patch": _ca(P_USER_RISK, _cond({"userRiskLevels": ["high", "medium"]}))},
	{"pkg": "entra", "id": "5.2.2.6", "expect": "fail", "patch": _ca(P_USER_RISK, _cond({"userRiskLevels": ["medium"]}))},
	{"pkg": "entra", "id": "5.2.2.6", "expect": "fail", "patch": _ca(P_USER_RISK, _grant(["mfa"]))},
	{"pkg": "entra", "id": "5.2.2.6", "expect": "fail", "patch": _ca(P_USER_RISK, _grant(["passwordChange"]))},
	{"pkg": "entra", "id": "5.2.2.6", "expect": "fail", "patch": _ca(P_USER_RISK, _sif("timeBased", "hours", 1))},
	# 5.2.2.7: high and medium sign-in risk; MFA every time, or a block
	{"pkg": "entra", "id": "5.2.2.7", "expect": "pass", "patch": _ca(P_SIGNIN_RISK, object.union(_grant(["mfa"]), _sif("everyTime", null, null)))},
	{"pkg": "entra", "id": "5.2.2.7", "expect": "fail", "patch": _ca(P_SIGNIN_RISK, _grant(["mfa"]))},
	{"pkg": "entra", "id": "5.2.2.7", "expect": "fail", "patch": _ca(P_SIGNIN_RISK, _cond({"signInRiskLevels": ["high"]}))},
	# 5.2.2.8: blocked, no resource excluded
	{"pkg": "entra", "id": "5.2.2.8", "expect": "pass", "patch": _ca(P_SIGNIN_RISK, _cond({"signInRiskLevels": ["high", "medium", "low"]}))},
	{"pkg": "entra", "id": "5.2.2.8", "expect": "fail", "patch": _ca(P_SIGNIN_RISK, _cond({"signInRiskLevels": ["high"]}))},
	{"pkg": "entra", "id": "5.2.2.8", "expect": "fail", "patch": _ca(P_SIGNIN_RISK, _cond({"applications": {"excludeApplications": ["00000002-0000-0ff1-ce00-000000000000"]}}))},
	{"pkg": "entra", "id": "5.2.2.8", "expect": "fail", "patch": _ca(P_SIGNIN_RISK, object.union(_grant(["mfa"]), _sif("everyTime", null, null)))},
	# 5.2.2.9: a compliant device, hybrid join the only alternative, operator OR
	{"pkg": "entra", "id": "5.2.2.9", "expect": "pass", "patch": _ca(P_DEVICE, _grant(["compliantDevice"]))},
	{"pkg": "entra", "id": "5.2.2.9", "expect": "fail", "patch": _ca(P_DEVICE, _grant(["domainJoinedDevice"]))},
	{"pkg": "entra", "id": "5.2.2.9", "expect": "fail", "patch": _ca(P_DEVICE, _grant(["compliantDevice", "mfa"]))},
	{"pkg": "entra", "id": "5.2.2.9", "expect": "fail", "patch": _ca(P_DEVICE, {"grant_controls": {"operator": "AND"}})},
	{"pkg": "entra", "id": "5.2.2.9", "expect": "fail", "remove": ["entra/conditional_access_policies/2/grant_controls/operator"]},
	# 5.2.2.10: the register-security-information user action, and nothing else
	{"pkg": "entra", "id": "5.2.2.10", "expect": "fail", "patch": _ca(P_SECURITY_INFO, _cond({"applications": {"includeUserActions": ["urn:user:registerdevice"]}}))},
	{"pkg": "entra", "id": "5.2.2.10", "expect": "fail", "patch": _ca(P_SECURITY_INFO, _grant(["mfa"]))},
	{"pkg": "entra", "id": "5.2.2.10", "expect": "fail", "patch": _ca(P_SECURITY_INFO, _cond({"users": {"includeUsers": []}}))},
	# 5.2.2.11: Microsoft Intune Enrollment, MFA, every time
	{"pkg": "entra", "id": "5.2.2.11", "expect": "fail", "patch": _ca(P_INTUNE, _cond({"applications": {"includeApplications": ["Office365"]}}))},
	{"pkg": "entra", "id": "5.2.2.11", "expect": "fail", "patch": _ca(P_INTUNE, _sif("timeBased", "hours", 1))},
	{"pkg": "entra", "id": "5.2.2.11", "expect": "fail", "patch": _ca(P_INTUNE, _grant([]))},
	# 5.2.2.13: all users, 7 days or less in any unit; risk policies do not count
	{"pkg": "entra", "id": "5.2.2.13", "expect": "pass", "patch": _ca(P_ALL_MFA, _sif("timeBased", "days", 7))},
	{"pkg": "entra", "id": "5.2.2.13", "expect": "pass", "patch": _ca(P_ALL_MFA, _sif("timeBased", "hours", 168))},
	{"pkg": "entra", "id": "5.2.2.13", "expect": "pass", "patch": _ca(P_ALL_MFA, _sif("timeBased", "hours", 20))},
	{"pkg": "entra", "id": "5.2.2.13", "expect": "fail", "patch": _ca(P_ALL_MFA, _sif("timeBased", "days", 8))},
	{"pkg": "entra", "id": "5.2.2.13", "expect": "fail", "patch": _ca(P_ALL_MFA, _sif("timeBased", "hours", 169))},
	{"pkg": "entra", "id": "5.2.2.13", "expect": "fail", "patch": _ca(P_ALL_MFA, _sif("timeBased", "days", 90))},
	{"pkg": "entra", "id": "5.2.2.13", "expect": "fail", "patch": _ca(P_ALL_MFA, _sif("timeBased", "days", 0))},
	{"pkg": "entra", "id": "5.2.2.13", "expect": "fail", "patch": _ca(P_ALL_MFA, _sif("timeBased", "days", "7"))},
	{"pkg": "entra", "id": "5.2.2.13", "expect": "fail", "remove": ["entra/conditional_access_policies/1/session_controls/signInFrequency"]},
	{"pkg": "entra", "id": "5.2.2.13", "expect": "fail", "patch": _ca(P_ALL_MFA, {"session_controls": {"signInFrequency": {"isEnabled": false}}})},
	{"pkg": "entra", "id": "5.2.2.13", "expect": "fail", "patch": _ca(P_ALL_MFA, _cond({"userRiskLevels": ["high"]}))},
	# 5.2.2.12 / 5.2.2.17: the flow, all users, all resources, block only
	{"pkg": "entra", "id": "5.2.2.12", "expect": "fail", "patch": _ca(P_FLOWS, _cond({"authenticationFlows": {"transferMethods": "authenticationTransfer"}}))},
	{"pkg": "entra", "id": "5.2.2.17", "expect": "fail", "patch": _ca(P_FLOWS, _cond({"authenticationFlows": {"transferMethods": "deviceCodeFlow"}}))},
	{"pkg": "entra", "id": "5.2.2.17", "expect": "fail", "patch": _ca(P_FLOWS, _cond({"applications": {"includeApplications": ["Office365"]}}))},
	# 5.2.2.16: the three services, Windows, mobile and desktop clients only
	{"pkg": "entra", "id": "5.2.2.16", "expect": "fail", "patch": _ca(P_TOKEN, _cond({"applications": {"includeApplications": ["00000002-0000-0ff1-ce00-000000000000"]}}))},
	{"pkg": "entra", "id": "5.2.2.16", "expect": "fail", "patch": _ca(P_TOKEN, _cond({"clientAppTypes": ["all"]}))},
	{"pkg": "entra", "id": "5.2.2.16", "expect": "fail", "patch": _ca(P_TOKEN, _cond({"platforms": {"includePlatforms": ["macOS"]}}))},
	{"pkg": "entra", "id": "5.2.2.16", "expect": "fail", "patch": _ca(P_TOKEN, _cond({"users": {"includeUsers": ["None"]}}))},
	{"pkg": "entra", "id": "5.2.2.16", "expect": "fail", "patch": _ca(P_TOKEN, {"session_controls": {"secureSignInSession": {"isEnabled": false}}})},
	# 5.2.2.14: trusted AND with an IP range
	{"pkg": "entra", "id": "5.2.2.14", "expect": "fail", "patch": _el("entra", "named_locations", 0, {"ip_ranges": []})},
	{"pkg": "entra", "id": "5.2.2.14", "expect": "fail", "patch": _el("entra", "named_locations", 0, {"is_trusted": false})},
	{"pkg": "entra", "id": "5.2.2.14", "expect": "fail", "remove": ["entra/named_locations/0/ip_ranges"]},
	{"pkg": "entra", "id": "5.2.2.14", "expect": "evidence_missing", "patch": {"entra": {"named_locations": {"id": "x"}}}},
	# 5.2.2.15: a policy that blocks a location that is not trusted, trusted locations left out
	{"pkg": "entra", "id": "5.2.2.15", "expect": "pass", "patch": _ca(P_LOCATIONS, _cond({"locations": {"excludeLocations": ["33333333-3333-3333-3333-333333333333"]}}))},
	{"pkg": "entra", "id": "5.2.2.15", "expect": "fail", "patch": _ca(P_LOCATIONS, _cond({"locations": {"excludeLocations": []}}))},
	{"pkg": "entra", "id": "5.2.2.15", "expect": "fail", "patch": _ca(P_LOCATIONS, _cond({"locations": {"includeLocations": ["33333333-3333-3333-3333-333333333333"]}}))},
	{"pkg": "entra", "id": "5.2.2.15", "expect": "fail", "patch": _ca(P_LOCATIONS, _grant(["mfa"]))},
	{"pkg": "entra", "id": "5.2.2.15", "expect": "fail", "patch": _ca(P_LOCATIONS, {"state": "disabled"})},
	{"pkg": "entra", "id": "5.2.2.15", "expect": "evidence_missing", "remove": ["entra/named_locations"]},
]

# 84 cases in 14 slices (case index modulo 14), so that no test runs long on the oldest supported OPA
test_entra_conditional_access_value_cases_slice_0 if _all_pass(ENTRA_CA_CASES, 0, 14)

test_entra_conditional_access_value_cases_slice_1 if _all_pass(ENTRA_CA_CASES, 1, 14)

test_entra_conditional_access_value_cases_slice_2 if _all_pass(ENTRA_CA_CASES, 2, 14)

test_entra_conditional_access_value_cases_slice_3 if _all_pass(ENTRA_CA_CASES, 3, 14)

test_entra_conditional_access_value_cases_slice_4 if _all_pass(ENTRA_CA_CASES, 4, 14)

test_entra_conditional_access_value_cases_slice_5 if _all_pass(ENTRA_CA_CASES, 5, 14)

test_entra_conditional_access_value_cases_slice_6 if _all_pass(ENTRA_CA_CASES, 6, 14)

test_entra_conditional_access_value_cases_slice_7 if _all_pass(ENTRA_CA_CASES, 7, 14)

test_entra_conditional_access_value_cases_slice_8 if _all_pass(ENTRA_CA_CASES, 8, 14)

test_entra_conditional_access_value_cases_slice_9 if _all_pass(ENTRA_CA_CASES, 9, 14)

test_entra_conditional_access_value_cases_slice_10 if _all_pass(ENTRA_CA_CASES, 10, 14)

test_entra_conditional_access_value_cases_slice_11 if _all_pass(ENTRA_CA_CASES, 11, 14)

test_entra_conditional_access_value_cases_slice_12 if _all_pass(ENTRA_CA_CASES, 12, 14)

test_entra_conditional_access_value_cases_slice_13 if _all_pass(ENTRA_CA_CASES, 13, 14)

# restriction i of an application-restriction list, merged with `change`
_app_rule(collection, i, change) := {"entra": {"app_management": {collection: [e |
	some j, x in F.entra.app_management[collection]
	e := _merged(x, i, j, change)
]}}}

# the same for the service principal restrictions
_sp_rule(collection, i, change) := {"entra": {"app_management": {"service_principal_restrictions": {collection: [e |
	some j, x in F.entra.app_management.service_principal_restrictions[collection]
	e := _merged(x, i, j, change)
]}}}}

_assignment(change) := {"entra": {"privileged_role_assignments": array.concat(F.entra.privileged_role_assignments, [object.union(
	{"principal_type": "user", "principal_id": "u9", "role_definition_id": "29232cdf-9323-42fd-ade2-1d097af3e4de", "assignment_type": "Activated", "end_date_time": null},
	change,
)])}}

_review(i, change) := _el("entra", "access_reviews", i, change)

ENTRA_GOVERNANCE_CASES := [
	# 5.1.5.4 / 5.1.5.6: 180 days or less, for applications AND service principals
	{"pkg": "entra", "id": "5.1.5.4", "expect": "pass", "patch": _app_rule("password_credentials", 1, {"maxLifetime": "P90D"})},
	{"pkg": "entra", "id": "5.1.5.4", "expect": "pass", "patch": _app_rule("password_credentials", 1, {"maxLifetime": "PT4320H"})},
	{"pkg": "entra", "id": "5.1.5.4", "expect": "fail", "patch": _app_rule("password_credentials", 1, {"maxLifetime": "P181D"})},
	{"pkg": "entra", "id": "5.1.5.4", "expect": "fail", "patch": _app_rule("password_credentials", 1, {"maxLifetime": "P1Y"})},
	{"pkg": "entra", "id": "5.1.5.4", "expect": "fail", "patch": _app_rule("password_credentials", 1, {"maxLifetime": "P6M"})},
	{"pkg": "entra", "id": "5.1.5.4", "expect": "fail", "patch": _app_rule("password_credentials", 1, {"maxLifetime": "P0D"})},
	{"pkg": "entra", "id": "5.1.5.4", "expect": "fail", "patch": _app_rule("password_credentials", 1, {"maxLifetime": 180})},
	{"pkg": "entra", "id": "5.1.5.4", "expect": "fail", "patch": _app_rule("password_credentials", 1, {"maxLifetime": "180 days"})},
	{"pkg": "entra", "id": "5.1.5.4", "expect": "fail", "patch": _app_rule("password_credentials", 1, {"maxLifetime": null})},
	{"pkg": "entra", "id": "5.1.5.4", "expect": "fail", "patch": _app_rule("password_credentials", 1, {"state": "disabled"})},
	{"pkg": "entra", "id": "5.1.5.4", "expect": "fail", "patch": _sp_rule("password_credentials", 1, {"maxLifetime": "P365D"})},
	{"pkg": "entra", "id": "5.1.5.4", "expect": "fail", "patch": _app_rule("password_credentials", 1, {"restrictForAppsCreatedAfterDateTime": "2999-01-01T00:00:00Z"})},
	{"pkg": "entra", "id": "5.1.5.4", "expect": "pass", "patch": _app_rule("password_credentials", 1, {"restrictForAppsCreatedAfterDateTime": "2026-01-01T00:00:00Z"})},
	{"pkg": "entra", "id": "5.1.5.6", "expect": "pass", "patch": _app_rule("key_credentials", 0, {"maxLifetime": "P180D"})},
	{"pkg": "entra", "id": "5.1.5.6", "expect": "fail", "patch": _app_rule("key_credentials", 0, {"maxLifetime": "P181D"})},
	{"pkg": "entra", "id": "5.1.5.6", "expect": "fail", "patch": _sp_rule("key_credentials", 0, {"maxLifetime": "P2Y"})},
	{"pkg": "entra", "id": "5.1.5.6", "expect": "fail", "patch": _sp_rule("key_credentials", 0, {"state": "disabled"})},
	# 5.1.5.3 / 5.1.5.5: both lists; 5.1.5.5 is the customPasswordAddition rule
	{"pkg": "entra", "id": "5.1.5.3", "expect": "fail", "patch": _sp_rule("password_credentials", 0, {"state": "disabled"})},
	{"pkg": "entra", "id": "5.1.5.5", "expect": "fail", "patch": _app_rule("password_credentials", 2, {"restrictionType": "symmetricKeyAddition"})},
	{"pkg": "entra", "id": "5.1.5.5", "expect": "fail", "patch": _sp_rule("password_credentials", 2, {"state": "disabled"})},
	# the policy itself switched off, or not collected
	{"pkg": "entra", "id": "5.1.5.3", "expect": "fail", "patch": {"entra": {"app_management": {"is_enabled": false}}}},
	{"pkg": "entra", "id": "5.1.5.6", "expect": "fail", "patch": {"entra": {"app_management": {"is_enabled": false}}}},
	{"pkg": "entra", "id": "5.1.5.4", "expect": "evidence_missing", "remove": ["entra/app_management/is_enabled"]},
	{"pkg": "entra", "id": "5.1.5.4", "expect": "evidence_missing", "patch": {"entra": {"app_management": {"is_enabled": "true"}}}},
	# 5.3.1: privileged roles are activated, not assigned
	{"pkg": "entra", "id": "5.3.1", "expect": "pass", "patch": _assignment({})},
	{"pkg": "entra", "id": "5.3.1", "expect": "fail", "patch": _assignment({"assignment_type": "Assigned"})},
	{"pkg": "entra", "id": "5.3.1", "expect": "fail", "patch": _assignment({"principal_type": "group", "role_definition_id": "62e90394-69f5-4237-9190-012177145e10", "assignment_type": "Assigned"})},
	{"pkg": "entra", "id": "5.3.1", "expect": "pass", "patch": _assignment({"role_definition_id": "62e90394-69f5-4237-9190-012177145e10", "assignment_type": "Assigned"})},
	{"pkg": "entra", "id": "5.3.1", "expect": "fail", "patch": {"entra": {"privileged_role_assignments": [{"principal_type": "user", "principal_id": p, "role_definition_id": "62e90394-69f5-4237-9190-012177145e10", "assignment_type": "Assigned"} | some p in ["a", "b", "c"]]}}},
	{"pkg": "entra", "id": "5.3.1", "expect": "fail", "patch": _assignment({"principal_type": "servicePrincipal", "assignment_type": "Assigned", "end_date_time": null})},
	{"pkg": "entra", "id": "5.3.1", "expect": "fail", "patch": {"entra": {"pim_available": false}}},
	{"pkg": "entra", "id": "5.3.1", "expect": "evidence_missing", "remove": ["entra/privileged_role_assignments"]},
	{"pkg": "entra", "id": "5.3.1", "expect": "evidence_missing", "patch": _assignment({"assignment_type": true})},
	{"pkg": "entra", "id": "5.3.1", "expect": "evidence_missing", "patch": _assignment({"principal_type": "device"})},
	# 5.3.2: a guest review configured as required; one that merely exists does not count
	{"pkg": "entra", "id": "5.3.2", "expect": "pass", "patch": _review(0, {"recurrence_pattern_type": "weekly", "instance_duration_in_days": 1})},
	{"pkg": "entra", "id": "5.3.2", "expect": "fail", "patch": _review(0, {"instance_duration_in_days": 15})},
	{"pkg": "entra", "id": "5.3.2", "expect": "fail", "patch": _review(0, {"instance_duration_in_days": 0})},
	{"pkg": "entra", "id": "5.3.2", "expect": "fail", "patch": _review(0, {"instance_duration_in_days": "14"})},
	{"pkg": "entra", "id": "5.3.2", "expect": "fail", "patch": _review(0, {"recurrence_pattern_type": "absoluteYearly"})},
	{"pkg": "entra", "id": "5.3.2", "expect": "fail", "patch": _review(0, {"recurrence_range_type": "endDate"})},
	{"pkg": "entra", "id": "5.3.2", "expect": "fail", "patch": _review(0, {"default_decision": "None"})},
	{"pkg": "entra", "id": "5.3.2", "expect": "fail", "patch": _review(0, {"reviewers_count": 0})},
	{"pkg": "entra", "id": "5.3.2", "expect": "fail", "patch": _review(0, {"auto_apply_decisions_enabled": false})},
	{"pkg": "entra", "id": "5.3.2", "expect": "fail", "patch": {"entra": {"access_reviews": [{"scope_query": "/users?$filter=(userType eq 'Guest')"}]}}},
	{"pkg": "entra", "id": "5.3.2", "expect": "evidence_missing", "remove": ["entra/access_reviews"]},
	# 5.3.3: each of the six privileged roles has a review configured as required
	{"pkg": "entra", "id": "5.3.3", "expect": "fail", "remove": ["entra/access_reviews/5"]},
	{"pkg": "entra", "id": "5.3.3", "expect": "fail", "patch": _review(1, {"default_decision": "Deny"})},
	{"pkg": "entra", "id": "5.3.3", "expect": "fail", "patch": _review(1, {"instance_duration_in_days": 30})},
	{"pkg": "entra", "id": "5.3.3", "expect": "fail", "patch": _review(1, {"principal_scope_queries": ["/v1.0/users"]})},
	{"pkg": "entra", "id": "5.3.3", "expect": "fail", "patch": _review(1, {"recurrence_range_start_date": "2999-01-01"})},
	{"pkg": "entra", "id": "5.3.3", "expect": "fail", "patch": _review(1, {"mail_notifications_enabled": false})},
	{"pkg": "entra", "id": "5.3.3", "expect": "fail", "patch": {"entra": {"access_reviews": [{"scope_query": "/roleManagement/directory/roleAssignmentScheduleInstances"}]}}},
]

# 52 cases in 9 slices (case index modulo 9), so that no test runs long on the oldest supported OPA
test_entra_governance_value_cases_slice_0 if _all_pass(ENTRA_GOVERNANCE_CASES, 0, 9)

test_entra_governance_value_cases_slice_1 if _all_pass(ENTRA_GOVERNANCE_CASES, 1, 9)

test_entra_governance_value_cases_slice_2 if _all_pass(ENTRA_GOVERNANCE_CASES, 2, 9)

test_entra_governance_value_cases_slice_3 if _all_pass(ENTRA_GOVERNANCE_CASES, 3, 9)

test_entra_governance_value_cases_slice_4 if _all_pass(ENTRA_GOVERNANCE_CASES, 4, 9)

test_entra_governance_value_cases_slice_5 if _all_pass(ENTRA_GOVERNANCE_CASES, 5, 9)

test_entra_governance_value_cases_slice_6 if _all_pass(ENTRA_GOVERNANCE_CASES, 6, 9)

test_entra_governance_value_cases_slice_7 if _all_pass(ENTRA_GOVERNANCE_CASES, 7, 9)

test_entra_governance_value_cases_slice_8 if _all_pass(ENTRA_GOVERNANCE_CASES, 8, 9)

_def(key, change) := _el("defender", key, 0, change)

_dom(i, change) := _el("exchange", "verified_domains", i, change)

DEFENDER_VALUE_CASES := [
	# 2.1.1: one policy with every setting
	{"pkg": "defender", "id": "2.1.1", "expect": "fail", "patch": _def("safe_links_policies", {"AllowClickThrough": true})},
	{"pkg": "defender", "id": "2.1.1", "expect": "fail", "patch": _def("safe_links_policies", {"DisableUrlRewrite": true})},
	{"pkg": "defender", "id": "2.1.1", "expect": "fail", "patch": _def("safe_links_policies", {"EnableSafeLinksForTeams": false})},
	{"pkg": "defender", "id": "2.1.1", "expect": "fail", "patch": {"defender": {"safe_links_policies": []}}},
	{"pkg": "defender", "id": "2.1.1", "expect": "evidence_missing", "patch": _def("safe_links_policies", {"ScanUrls": "true"})},
	{"pkg": "defender", "id": "2.1.1", "expect": "evidence_missing", "remove": ["defender/safe_links_policies/0/TrackClicks"]},
	# 2.1.2: the default policy still blocks Microsoft's default file types
	{"pkg": "defender", "id": "2.1.2", "expect": "fail", "patch": _def("malware_filter_policies", {"FileTypes": ["exe", "bat"]})},
	{"pkg": "defender", "id": "2.1.2", "expect": "fail", "patch": _def("malware_filter_policies", {"FileTypes": [t | some t in F.defender.malware_filter_policies[0].FileTypes; t != "iso"]})},
	{"pkg": "defender", "id": "2.1.2", "expect": "fail", "patch": _def("malware_filter_policies", {"EnableFileFilter": false})},
	{"pkg": "defender", "id": "2.1.2", "expect": "evidence_missing", "remove": ["defender/malware_filter_policies/0/FileTypes"]},
	{"pkg": "defender", "id": "2.1.2", "expect": "evidence_missing", "patch": _def("malware_filter_policies", {"Identity": "Custom", "Name": "Custom"})},
	# 2.1.3: the notification on AND an address to notify
	{"pkg": "defender", "id": "2.1.3", "expect": "pass", "patch": _def("malware_filter_policies", {"InternalSenderAdminAddress": ["secops@example.com"]})},
	{"pkg": "defender", "id": "2.1.3", "expect": "fail", "patch": _def("malware_filter_policies", {"InternalSenderAdminAddress": null})},
	{"pkg": "defender", "id": "2.1.3", "expect": "fail", "patch": _def("malware_filter_policies", {"InternalSenderAdminAddress": ""})},
	{"pkg": "defender", "id": "2.1.3", "expect": "evidence_missing", "remove": ["defender/malware_filter_policies/0/InternalSenderAdminAddress"]},
	# 2.1.4: enabled, Block, quarantined for administrators only
	{"pkg": "defender", "id": "2.1.4", "expect": "fail", "patch": _def("safe_attachment_policies", {"Action": "Allow"})},
	{"pkg": "defender", "id": "2.1.4", "expect": "fail", "patch": _def("safe_attachment_policies", {"Action": "DynamicDelivery"})},
	{"pkg": "defender", "id": "2.1.4", "expect": "fail", "patch": _def("safe_attachment_policies", {"QuarantineTag": "DefaultFullAccessPolicy"})},
	{"pkg": "defender", "id": "2.1.4", "expect": "evidence_missing", "remove": ["defender/safe_attachment_policies/0/Action"]},
	# 2.1.5: Safe Documents on, no click-through
	{"pkg": "defender", "id": "2.1.5", "expect": "fail", "patch": {"defender": {"atp_policy_for_o365": {"EnableSafeDocs": false}}}},
	{"pkg": "defender", "id": "2.1.5", "expect": "fail", "patch": {"defender": {"atp_policy_for_o365": {"AllowSafeDocsOpen": true}}}},
	{"pkg": "defender", "id": "2.1.5", "expect": "evidence_missing", "remove": ["defender/atp_policy_for_o365/EnableSafeDocs"]},
	# 2.1.6: both notifications, each with a recipient
	{"pkg": "defender", "id": "2.1.6", "expect": "fail", "patch": _def("outbound_spam_policies", {"BccSuspiciousOutboundMail": false})},
	{"pkg": "defender", "id": "2.1.6", "expect": "fail", "patch": _def("outbound_spam_policies", {"BccSuspiciousOutboundAdditionalRecipients": []})},
	{"pkg": "defender", "id": "2.1.6", "expect": "fail", "patch": _def("outbound_spam_policies", {"NotifyOutboundSpamRecipients": null})},
	{"pkg": "defender", "id": "2.1.6", "expect": "evidence_missing", "remove": ["defender/outbound_spam_policies/0/BccSuspiciousOutboundMail"]},
	# 2.1.7: configured as listed (threshold 3 or higher), and in force
	{"pkg": "defender", "id": "2.1.7", "expect": "pass", "patch": _def("anti_phish_policies", {"PhishThresholdLevel": 4})},
	{"pkg": "defender", "id": "2.1.7", "expect": "fail", "patch": _def("anti_phish_policies", {"PhishThresholdLevel": 2})},
	{"pkg": "defender", "id": "2.1.7", "expect": "fail", "patch": _def("anti_phish_policies", {"PhishThresholdLevel": 1})},
	{"pkg": "defender", "id": "2.1.7", "expect": "evidence_missing", "patch": _def("anti_phish_policies", {"PhishThresholdLevel": "3"})},
	{"pkg": "defender", "id": "2.1.7", "expect": "evidence_missing", "remove": ["defender/anti_phish_policies/0/PhishThresholdLevel"]},
	{"pkg": "defender", "id": "2.1.7", "expect": "fail", "patch": _def("anti_phish_policies", {"Enabled": false})},
	{"pkg": "defender", "id": "2.1.7", "expect": "fail", "patch": _def("anti_phish_policies", {"TargetedUserProtectionAction": "MoveToJmf"})},
	{"pkg": "defender", "id": "2.1.7", "expect": "fail", "patch": _def("anti_phish_policies", {"TargetedUsersToProtect": []})},
	{"pkg": "defender", "id": "2.1.7", "expect": "fail", "patch": _def("anti_phish_policies", {"HonorDmarcPolicy": false})},
	{"pkg": "defender", "id": "2.1.7", "expect": "fail", "patch": {"defender": {"anti_phish_policies": []}}},
	# a custom policy counts only when an enabled rule applies it to groups or domains
	{"pkg": "defender", "id": "2.1.7", "expect": "fail", "patch": _def("anti_phish_policies", {"IsDefault": false})},
	{"pkg": "defender", "id": "2.1.7", "expect": "pass", "patch": object.union(_def("anti_phish_policies", {"IsDefault": false}), {"defender": {"anti_phish_rules": [{"AntiPhishPolicy": "anti-phish", "State": "Enabled", "RecipientDomainIs": ["example.com"]}]}})},
	{"pkg": "defender", "id": "2.1.7", "expect": "fail", "patch": object.union(_def("anti_phish_policies", {"IsDefault": false}), {"defender": {"anti_phish_rules": [{"AntiPhishPolicy": "anti-phish", "State": "Disabled", "RecipientDomainIs": ["example.com"]}]}})},
	{"pkg": "defender", "id": "2.1.7", "expect": "evidence_missing", "patch": _def("anti_phish_policies", {"IsDefault": false}), "remove": ["defender/anti_phish_rules"]},
	# 2.1.11: more than 120 file types, on a policy that is in force
	{"pkg": "defender", "id": "2.1.11", "expect": "fail", "patch": _def("malware_filter_policies", {"Identity": "Custom", "Name": "Custom"})},
	{"pkg": "defender", "id": "2.1.11", "expect": "pass", "patch": object.union(_def("malware_filter_policies", {"Identity": "Custom", "Name": "Custom"}), {"defender": {"malware_filter_rules": [{"MalwareFilterPolicy": "Custom", "State": "Enabled"}]}})},
	{"pkg": "defender", "id": "2.1.11", "expect": "fail", "patch": object.union(_def("malware_filter_policies", {"Identity": "Custom", "Name": "Custom"}), {"defender": {"malware_filter_rules": [{"MalwareFilterPolicy": "Custom", "State": "Disabled"}]}})},
	{"pkg": "defender", "id": "2.1.11", "expect": "evidence_missing", "patch": _def("malware_filter_policies", {"Identity": "Custom", "Name": "Custom"}), "remove": ["defender/malware_filter_rules"]},
	# 2.1.15: a limit below zero is not a limit
	{"pkg": "defender", "id": "2.1.15", "expect": "pass", "patch": _def("outbound_spam_policies", {"RecipientLimitExternalPerHour": 400, "RecipientLimitInternalPerHour": 800, "RecipientLimitPerDay": 800})},
	{"pkg": "defender", "id": "2.1.15", "expect": "fail", "patch": _def("outbound_spam_policies", {"RecipientLimitExternalPerHour": 501})},
	{"pkg": "defender", "id": "2.1.15", "expect": "fail", "patch": _def("outbound_spam_policies", {"RecipientLimitInternalPerHour": 1001})},
	{"pkg": "defender", "id": "2.1.15", "expect": "fail", "patch": _def("outbound_spam_policies", {"RecipientLimitPerDay": -1})},
	{"pkg": "defender", "id": "2.1.15", "expect": "fail", "patch": _def("outbound_spam_policies", {"ActionWhenThresholdReached": "BlockUserForToday"})},
	{"pkg": "defender", "id": "2.1.15", "expect": "evidence_missing", "remove": ["defender/outbound_spam_policies/0/RecipientLimitPerDay"]},
]

# 50 cases in 9 slices (case index modulo 9), so that no test runs long on the oldest supported OPA
test_defender_value_cases_slice_0 if _all_pass(DEFENDER_VALUE_CASES, 0, 9)

test_defender_value_cases_slice_1 if _all_pass(DEFENDER_VALUE_CASES, 1, 9)

test_defender_value_cases_slice_2 if _all_pass(DEFENDER_VALUE_CASES, 2, 9)

test_defender_value_cases_slice_3 if _all_pass(DEFENDER_VALUE_CASES, 3, 9)

test_defender_value_cases_slice_4 if _all_pass(DEFENDER_VALUE_CASES, 4, 9)

test_defender_value_cases_slice_5 if _all_pass(DEFENDER_VALUE_CASES, 5, 9)

test_defender_value_cases_slice_6 if _all_pass(DEFENDER_VALUE_CASES, 6, 9)

test_defender_value_cases_slice_7 if _all_pass(DEFENDER_VALUE_CASES, 7, 9)

test_defender_value_cases_slice_8 if _all_pass(DEFENDER_VALUE_CASES, 8, 9)

MAIL_AUTH_CASES := [
	# 2.1.8: the record must fail unauthorised senders
	{"pkg": "defender", "id": "2.1.8", "expect": "pass", "patch": _dom(0, {"spf_record": "v=spf1 include:spf.protection.outlook.com ~all"})},
	{"pkg": "defender", "id": "2.1.8", "expect": "fail", "patch": _dom(0, {"spf_record": "v=spf1 include:spf.protection.outlook.com ?all"})},
	{"pkg": "defender", "id": "2.1.8", "expect": "fail", "patch": _dom(0, {"spf_record": "v=spf1 include:spf.protection.outlook.com +all"})},
	{"pkg": "defender", "id": "2.1.8", "expect": "fail", "patch": _dom(0, {"spf_record": "v=spf1 include:spf.protection.outlook.com"})},
	{"pkg": "defender", "id": "2.1.8", "expect": "fail", "patch": _dom(0, {"spf_record": ""})},
	{"pkg": "defender", "id": "2.1.8", "expect": "fail", "patch": _dom(0, {"spf_present": false})},
	{"pkg": "defender", "id": "2.1.8", "expect": "evidence_missing", "patch": _dom(0, {"spf_record": true})},
	{"pkg": "defender", "id": "2.1.8", "expect": "evidence_missing", "remove": ["exchange/verified_domains/0/spf_record"]},
	# a record that hands off with redirect= is judged on the target's record
	{"pkg": "defender", "id": "2.1.8", "expect": "pass", "patch": _dom(0, {"spf_record": "v=spf1 redirect=_spf.example.com", "spf_redirect_record": "v=spf1 ip4:192.0.2.0/24 -all"})},
	{"pkg": "defender", "id": "2.1.8", "expect": "fail", "patch": _dom(0, {"spf_record": "v=spf1 redirect=_spf.example.com", "spf_redirect_record": "v=spf1 ip4:192.0.2.0/24 ?all"})},
	{"pkg": "defender", "id": "2.1.8", "expect": "evidence_missing", "patch": _dom(0, {"spf_record": "v=spf1 redirect=_spf.example.com"})},
	# a parked domain must end -all
	{"pkg": "defender", "id": "2.1.8", "expect": "pass", "patch": _dom(0, {"is_parked": true, "spf_record": "v=spf1 -all"})},
	{"pkg": "defender", "id": "2.1.8", "expect": "fail", "patch": _dom(0, {"is_parked": true, "spf_record": "v=spf1 ~all"})},
	# 2.1.10: quarantine or reject, all mail, both reporting addresses
	{"pkg": "defender", "id": "2.1.10", "expect": "pass", "patch": _dom(0, {"dmarc_record": "v=DMARC1; p=quarantine; rua=mailto:rua@example.com; ruf=mailto:ruf@example.com"})},
	{"pkg": "defender", "id": "2.1.10", "expect": "fail", "patch": _dom(0, {"dmarc_record": "v=DMARC1; p=none; rua=mailto:rua@example.com; ruf=mailto:ruf@example.com"})},
	{"pkg": "defender", "id": "2.1.10", "expect": "fail", "patch": _dom(0, {"dmarc_record": "v=DMARC1; p=reject; pct=50; rua=mailto:rua@example.com; ruf=mailto:ruf@example.com"})},
	{"pkg": "defender", "id": "2.1.10", "expect": "fail", "patch": _dom(0, {"dmarc_record": "v=DMARC1; p=reject; pct=100; ruf=mailto:ruf@example.com"})},
	{"pkg": "defender", "id": "2.1.10", "expect": "fail", "patch": _dom(0, {"dmarc_record": "v=DMARC1; p=reject; pct=100; rua=mailto:rua@example.com"})},
	{"pkg": "defender", "id": "2.1.10", "expect": "fail", "patch": _dom(0, {"dmarc_record": "p=reject; rua=mailto:rua@example.com; ruf=mailto:ruf@example.com"})},
	{"pkg": "defender", "id": "2.1.10", "expect": "fail", "patch": _dom(0, {"dmarc_record": ""})},
	{"pkg": "defender", "id": "2.1.10", "expect": "fail", "patch": _dom(0, {"dmarc_present": false})},
	{"pkg": "defender", "id": "2.1.10", "expect": "evidence_missing", "patch": _dom(0, {"dmarc_record": 1})},
	{"pkg": "defender", "id": "2.1.10", "expect": "evidence_missing", "remove": ["exchange/verified_domains/0/dmarc_record"]},
	# the initial domain is audited for DMARC (not for SPF or DKIM)
	{"pkg": "defender", "id": "2.1.10", "expect": "fail", "patch": _dom(1, {"dmarc_record": ""})},
	{"pkg": "defender", "id": "2.1.10", "expect": "evidence_missing", "remove": ["exchange/verified_domains/1/dmarc_record"]},
	{"pkg": "defender", "id": "2.1.8", "expect": "pass", "patch": _dom(1, {"spf_record": ""})},
	# a subdomain without a record of its own takes the organizational domain's sp= (or p=)
	{"pkg": "defender", "id": "2.1.10", "expect": "pass", "patch": _dom(0, {"dmarc_record": "", "dmarc_org_record": "v=DMARC1; p=reject; rua=mailto:rua@example.com; ruf=mailto:ruf@example.com"})},
	{"pkg": "defender", "id": "2.1.10", "expect": "fail", "patch": _dom(0, {"dmarc_record": "", "dmarc_org_record": "v=DMARC1; p=reject; sp=none; rua=mailto:rua@example.com; ruf=mailto:ruf@example.com"})},
	# a parked domain needs p=reject, and no reporting addresses
	{"pkg": "defender", "id": "2.1.10", "expect": "pass", "patch": _dom(0, {"is_parked": true, "dmarc_record": "v=DMARC1; p=reject;"})},
	{"pkg": "defender", "id": "2.1.10", "expect": "fail", "patch": _dom(0, {"is_parked": true, "dmarc_record": "v=DMARC1; p=quarantine;"})},
	# the coexistence domain is audited for none of the three
	{"pkg": "defender", "id": "2.1.10", "expect": "pass", "patch": {"exchange": {"verified_domains": array.concat(F.exchange.verified_domains, [{"id": "contoso.mail.onmicrosoft.com", "is_initial": false}])}}},
	{"pkg": "defender", "id": "2.1.8", "expect": "pass", "patch": {"exchange": {"verified_domains": array.concat(F.exchange.verified_domains, [{"id": "contoso.mail.onmicrosoft.com", "is_initial": false}])}}},
]

# 32 cases in 6 slices (case index modulo 6), so that no test runs long on the oldest supported OPA
test_mail_authentication_value_cases_slice_0 if _all_pass(MAIL_AUTH_CASES, 0, 6)

test_mail_authentication_value_cases_slice_1 if _all_pass(MAIL_AUTH_CASES, 1, 6)

test_mail_authentication_value_cases_slice_2 if _all_pass(MAIL_AUTH_CASES, 2, 6)

test_mail_authentication_value_cases_slice_3 if _all_pass(MAIL_AUTH_CASES, 3, 6)

test_mail_authentication_value_cases_slice_4 if _all_pass(MAIL_AUTH_CASES, 4, 6)

test_mail_authentication_value_cases_slice_5 if _all_pass(MAIL_AUTH_CASES, 5, 6)

_org(change) := {"exchange": {"organization_config": change}}

_default_owa(change) := _el("exchange", "owa_mailbox_policies", 0, change)

_mailbox(change) := {"exchange": {"mailbox_audit": {"mailboxes": [object.union(F.exchange.mailbox_audit.mailboxes[0], change)]}}}

_dlp(i, change) := _el("purview_ps", "dlp_policies", i, change)

_meeting(change) := _el("teams", "meeting_policies", 0, change)

_report(change) := {"defender": {"report_submission_policy": change}}

_platform(name, change) := {"intune": {"enrollment_platform_restrictions": [object.union(F.intune.enrollment_platform_restrictions[0], {"platforms": {name: change}})]}}

_fabric(name, setting) := {"fabric": {"settings": {name: setting}}}

GROUPS := [{"name": "BI-Publishers"}]

OTHER_VALUE_CASES := [
	# 1.3.2: 3 hours or less, and above zero
	{"pkg": "admin_center", "id": "1.3.2", "expect": "pass", "patch": _timeout("03:00:00", true)},
	{"pkg": "admin_center", "id": "1.3.2", "expect": "pass", "patch": _timeout("00:15:00", true)},
	{"pkg": "admin_center", "id": "1.3.2", "expect": "fail", "patch": _timeout("03:00:01", true)},
	{"pkg": "admin_center", "id": "1.3.2", "expect": "fail", "patch": _timeout("1.00:00:00", true)},
	{"pkg": "admin_center", "id": "1.3.2", "expect": "fail", "patch": _timeout("00:00:00", true)},
	{"pkg": "admin_center", "id": "1.3.2", "expect": "evidence_missing", "patch": _timeout("three hours", true)},
	# 1.3.4: the Office Store AND trials
	{"pkg": "admin_center", "id": "1.3.4", "expect": "fail", "patch": {"admin_center": {"user_owned_apps_and_services": {"is_app_and_services_trial_enabled": true}}}},
	{"pkg": "admin_center", "id": "1.3.4", "expect": "evidence_missing", "remove": ["admin_center/user_owned_apps_and_services/is_app_and_services_trial_enabled"]},
	{"pkg": "admin_center", "id": "1.3.4", "expect": "evidence_missing", "patch": {"admin_center": {"user_owned_apps_and_services": {"is_app_and_services_trial_enabled": "false"}}}},
	# 1.3.7: no service principal means the default (allowed) applies
	{"pkg": "admin_center", "id": "1.3.7", "expect": "fail", "patch": {"admin_center": {"third_party_storage_service_principals": []}}},
	{"pkg": "admin_center", "id": "1.3.7", "expect": "fail", "patch": {"admin_center": {"third_party_storage_service_principals": [{"display_name": "storage", "account_enabled": true}]}}},
	{"pkg": "admin_center", "id": "1.3.7", "expect": "evidence_missing", "patch": {"admin_center": {"third_party_storage_service_principals": [{"display_name": "storage"}]}}},
	{"pkg": "admin_center", "id": "1.3.7", "expect": "evidence_missing", "remove": ["admin_center/third_party_storage_service_principals"]},
	# 1.3.9: Bookings off, or the default OWA policy does not let users create Bookings mailboxes
	{"pkg": "admin_center", "id": "1.3.9", "expect": "pass", "patch": object.union(_org({"BookingsEnabled": false}), _default_owa({"BookingsMailboxCreationEnabled": true}))},
	{"pkg": "admin_center", "id": "1.3.9", "expect": "fail", "patch": _default_owa({"BookingsMailboxCreationEnabled": true})},
	{"pkg": "admin_center", "id": "1.3.9", "expect": "evidence_missing", "remove": ["exchange/owa_mailbox_policies/0/BookingsMailboxCreationEnabled"]},
	{"pkg": "admin_center", "id": "1.3.9", "expect": "evidence_missing", "patch": _default_owa({"BookingsMailboxCreationEnabled": "False"})},
	{"pkg": "admin_center", "id": "1.3.9", "expect": "evidence_missing", "patch": _default_owa({"IsDefault": false, "Name": "Custom"})},
	{"pkg": "admin_center", "id": "1.3.9", "expect": "evidence_missing", "remove": ["exchange/organization_config/BookingsEnabled"]},
	# 3.1.1: the ingestion flag decides
	{"pkg": "purview", "id": "3.1.1", "expect": "fail", "patch": {"purview": {"unified_audit_log_ingestion_enabled": false}}},
	{"pkg": "purview", "id": "3.1.1", "expect": "evidence_missing", "remove": ["purview/unified_audit_log_ingestion_enabled"]},
	{"pkg": "purview", "id": "3.1.1", "expect": "evidence_missing", "patch": {"purview": {"unified_audit_log_ingestion_enabled": "True"}}},
	# 3.2.1: Mode Enable with a location
	{"pkg": "purview", "id": "3.2.1", "expect": "pass", "patch": {"purview_ps": {"dlp_policies": [object.union(F.purview_ps.dlp_policies[0], {"ExchangeLocation": null, "TeamsLocation": null, "OneDriveLocation": [{"Name": "All"}]})]}}},
	{"pkg": "purview", "id": "3.2.1", "expect": "fail", "patch": {"purview_ps": {"dlp_policies": [object.union(F.purview_ps.dlp_policies[0], {"ExchangeLocation": null, "TeamsLocation": null})]}}},
	{"pkg": "purview", "id": "3.2.1", "expect": "fail", "patch": {"purview_ps": {"dlp_policies": [object.union(F.purview_ps.dlp_policies[0], {"Mode": "Disable"})]}}},
	{"pkg": "purview", "id": "3.2.1", "expect": "fail", "patch": {"purview_ps": {"dlp_policies": [object.union(F.purview_ps.dlp_policies[0], {"Mode": "TestWithoutNotifications"})]}}},
	{"pkg": "purview", "id": "3.2.1", "expect": "evidence_missing", "patch": {"purview_ps": {"dlp_policies": [{"Name": "dlp", "Enabled": true, "Mode": "Enable"}]}}},
	# 3.2.2: all Teams accounts
	{"pkg": "purview", "id": "3.2.2", "expect": "fail", "patch": _dlp(0, {"TeamsLocation": ["group@example.com"]})},
	{"pkg": "purview", "id": "3.2.2", "expect": "fail", "patch": _dlp(0, {"Mode": "TestWithNotifications"})},
	{"pkg": "purview", "id": "3.2.2", "expect": "evidence_missing", "patch": _dlp(0, {"TeamsLocation": "All"})},
	# 3.2.3: the Copilot enforcement plane, all accounts
	{"pkg": "purview", "id": "3.2.3", "expect": "fail", "patch": _dlp(1, {"LocationInclusions": ["group@example.com"]})},
	{"pkg": "purview", "id": "3.2.3", "expect": "fail", "patch": _dlp(1, {"EnforcementPlanes": ["Entra"]})},
	{"pkg": "purview", "id": "3.2.3", "expect": "fail", "patch": _dlp(1, {"Mode": "TestWithNotifications"})},
	{"pkg": "purview", "id": "3.2.3", "expect": "evidence_missing", "remove": ["purview_ps/dlp_policies/1/LocationInclusions"]},
	# 3.3.1: a published sensitivity label policy
	{"pkg": "purview", "id": "3.3.1", "expect": "fail", "patch": {"purview_ps": {"label_policies": [{"Name": "labels", "Enabled": true, "Type": "Other"}]}}},
	{"pkg": "purview", "id": "3.3.1", "expect": "evidence_missing", "patch": {"purview_ps": {"label_policies": [{"Name": "labels", "Enabled": true}]}}},
	# 4.2: the default restriction, all five platforms
	{"pkg": "intune", "id": "4.2", "expect": "fail", "patch": _platform("ios", {"personal_device_enrollment_blocked": false})},
	{"pkg": "intune", "id": "4.2", "expect": "pass", "patch": _platform("ios", {"personal_device_enrollment_blocked": false, "platform_blocked": true})},
	{"pkg": "intune", "id": "4.2", "expect": "evidence_missing", "patch": _platform("ios", {"personal_device_enrollment_blocked": "true"})},
	{"pkg": "intune", "id": "4.2", "expect": "evidence_missing", "remove": ["intune/enrollment_platform_restrictions/0/platforms/macOS"]},
	{"pkg": "intune", "id": "4.2", "expect": "evidence_missing", "remove": ["intune/enrollment_platform_restrictions/0/id"]},
	{"pkg": "intune", "id": "4.2", "expect": "evidence_missing", "patch": _el("intune", "enrollment_platform_restrictions", 0, {"priority": 1})},
	# 6.1.2: auditing on AND every required action recorded
	{"pkg": "exchange", "id": "6.1.2", "expect": "fail", "patch": _mailbox({"AuditEnabled": false})},
	{"pkg": "exchange", "id": "6.1.2", "expect": "fail", "patch": _mailbox({"AuditOwner": ["Update", "Create"]})},
	{"pkg": "exchange", "id": "6.1.2", "expect": "fail", "patch": _mailbox({"AuditDelegate": [a | some a in F.exchange.mailbox_audit.mailboxes[0].AuditDelegate; a != "FolderBind"]})},
	{"pkg": "exchange", "id": "6.1.2", "expect": "fail", "patch": _mailbox({"AuditAdmin": []})},
	{"pkg": "exchange", "id": "6.1.2", "expect": "evidence_missing", "patch": _mailbox({"AuditAdmin": "Copy, Move"})},
	{"pkg": "exchange", "id": "6.1.2", "expect": "evidence_missing", "remove": ["exchange/mailbox_audit/mailboxes"]},
	{"pkg": "exchange", "id": "6.1.2", "expect": "evidence_missing", "remove": ["exchange/mailbox_audit/mailboxes/0/AuditEnabled"]},
	# 6.3.1: the third add-in role, spelled as Exchange spells it
	{"pkg": "exchange", "id": "6.3.1", "expect": "fail", "patch": _el("exchange", "role_assignment_policies", 0, {"AssignedRoles": ["MyBaseOptions", "My ReadWriteMailbox Apps"]})},
	{"pkg": "exchange", "id": "6.3.1", "expect": "fail", "patch": _el("exchange", "role_assignment_policies", 0, {"AssignedRoles": ["My Custom Apps"]})},
	# 6.5.2: all three MailTips switches
	{"pkg": "exchange", "id": "6.5.2", "expect": "fail", "patch": _org({"MailTipsExternalRecipientsTipsEnabled": false})},
	{"pkg": "exchange", "id": "6.5.2", "expect": "fail", "patch": _org({"MailTipsGroupMetricsEnabled": false})},
	{"pkg": "exchange", "id": "6.5.2", "expect": "evidence_missing", "remove": ["exchange/organization_config/MailTipsExternalRecipientsTipsEnabled"]},
	# 8.2.4: Blocked, nothing else
	{"pkg": "teams", "id": "8.2.4", "expect": "fail", "patch": {"teams": {"federation_configuration": {"ExternalAccessWithTrialTenants": "Allowed"}}}},
	{"pkg": "teams", "id": "8.2.4", "expect": "fail", "patch": {"teams": {"federation_configuration": {"ExternalAccessWithTrialTenants": "Unknown"}}}},
	{"pkg": "teams", "id": "8.2.4", "expect": "evidence_missing", "remove": ["teams/federation_configuration/ExternalAccessWithTrialTenants"]},
	# 8.5.3: the service default (people in the org AND guests) is not accepted
	{"pkg": "teams", "id": "8.5.3", "expect": "pass", "patch": _meeting({"AutoAdmittedUsers": "InvitedUsers"})},
	{"pkg": "teams", "id": "8.5.3", "expect": "pass", "patch": _meeting({"AutoAdmittedUsers": "OrganizerOnly"})},
	{"pkg": "teams", "id": "8.5.3", "expect": "fail", "patch": _meeting({"AutoAdmittedUsers": "EveryoneInCompany"})},
	{"pkg": "teams", "id": "8.5.3", "expect": "fail", "patch": _meeting({"AutoAdmittedUsers": "Everyone"})},
	{"pkg": "teams", "id": "8.5.3", "expect": "evidence_missing", "remove": ["teams/meeting_policies/0/AutoAdmittedUsers"]},
	# 8.5.5: chat without anonymous users, or off
	{"pkg": "teams", "id": "8.5.5", "expect": "pass", "patch": _meeting({"MeetingChatEnabledType": "Disabled"})},
	{"pkg": "teams", "id": "8.5.5", "expect": "pass", "patch": _meeting({"MeetingChatEnabledType": "EnabledInMeetingOnlyForAllExceptAnonymous"})},
	{"pkg": "teams", "id": "8.5.5", "expect": "fail", "patch": _meeting({"MeetingChatEnabledType": "Enabled"})},
	{"pkg": "teams", "id": "8.5.5", "expect": "fail", "patch": _meeting({"MeetingChatEnabledType": "EnabledInMeetingOnlyForAll"})},
	# 8.6.1: the report submission policy sends reports to the organisation's mailbox
	{"pkg": "teams", "id": "8.6.1", "expect": "fail", "patch": _report({"ReportPhishToCustomizedAddress": false})},
	{"pkg": "teams", "id": "8.6.1", "expect": "fail", "patch": _report({"ReportChatMessageEnabled": true})},
	{"pkg": "teams", "id": "8.6.1", "expect": "fail", "patch": _report({"ReportChatMessageToCustomizedAddressEnabled": false})},
	{"pkg": "teams", "id": "8.6.1", "expect": "fail", "patch": _report({"ReportPhishAddresses": []})},
	{"pkg": "teams", "id": "8.6.1", "expect": "evidence_missing", "remove": ["defender/report_submission_policy"]},
	{"pkg": "teams", "id": "8.6.1", "expect": "evidence_missing", "patch": _report({"ReportJunkAddresses": "soc@example.com"})},
	{"pkg": "teams", "id": "8.6.1", "expect": "evidence_missing", "patch": {"defender": {"unavailable": {"report_submission_policy": "Get-ReportSubmissionPolicy denied"}}}},
	# 9.1.4: on for a group only with new embed codes off
	{"pkg": "fabric", "id": "9.1.4", "expect": "pass", "patch": _fabric("PublishToWeb", {"enabled": true, "enabled_security_groups": GROUPS, "create_p2w": false})},
	{"pkg": "fabric", "id": "9.1.4", "expect": "pass", "patch": _fabric("PublishToWeb", {"enabled": true, "enabled_security_groups": GROUPS, "create_p2w": "false"})},
	{"pkg": "fabric", "id": "9.1.4", "expect": "fail", "patch": _fabric("PublishToWeb", {"enabled": true, "enabled_security_groups": GROUPS, "create_p2w": true})},
	{"pkg": "fabric", "id": "9.1.4", "expect": "evidence_missing", "patch": _fabric("PublishToWeb", {"enabled": true, "enabled_security_groups": GROUPS})},
	{"pkg": "fabric", "id": "9.1.4", "expect": "evidence_missing", "patch": _fabric("PublishToWeb", {"enabled": true, "enabled_security_groups": GROUPS, "create_p2w": 0})},
	# 9.1.5: off outright; a security group does not meet it
	{"pkg": "fabric", "id": "9.1.5", "expect": "fail", "patch": _fabric("RScriptVisual", {"enabled": true, "enabled_security_groups": GROUPS})},
	{"pkg": "fabric", "id": "9.1.5", "expect": "fail", "patch": _fabric("RScriptVisual", {"enabled": true})},
	{"pkg": "fabric", "id": "9.1.5", "expect": "evidence_missing", "patch": _fabric("RScriptVisual", {"enabled": "false"})},
]

# 81 cases in 14 slices (case index modulo 14), so that no test runs long on the oldest supported OPA
test_other_section_value_cases_slice_0 if _all_pass(OTHER_VALUE_CASES, 0, 14)

test_other_section_value_cases_slice_1 if _all_pass(OTHER_VALUE_CASES, 1, 14)

test_other_section_value_cases_slice_2 if _all_pass(OTHER_VALUE_CASES, 2, 14)

test_other_section_value_cases_slice_3 if _all_pass(OTHER_VALUE_CASES, 3, 14)

test_other_section_value_cases_slice_4 if _all_pass(OTHER_VALUE_CASES, 4, 14)

test_other_section_value_cases_slice_5 if _all_pass(OTHER_VALUE_CASES, 5, 14)

test_other_section_value_cases_slice_6 if _all_pass(OTHER_VALUE_CASES, 6, 14)

test_other_section_value_cases_slice_7 if _all_pass(OTHER_VALUE_CASES, 7, 14)

test_other_section_value_cases_slice_8 if _all_pass(OTHER_VALUE_CASES, 8, 14)

test_other_section_value_cases_slice_9 if _all_pass(OTHER_VALUE_CASES, 9, 14)

test_other_section_value_cases_slice_10 if _all_pass(OTHER_VALUE_CASES, 10, 14)

test_other_section_value_cases_slice_11 if _all_pass(OTHER_VALUE_CASES, 11, 14)

test_other_section_value_cases_slice_12 if _all_pass(OTHER_VALUE_CASES, 12, 14)

test_other_section_value_cases_slice_13 if _all_pass(OTHER_VALUE_CASES, 13, 14)
