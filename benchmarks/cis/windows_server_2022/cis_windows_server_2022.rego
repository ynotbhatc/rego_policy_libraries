# METADATA
# title: "CIS Microsoft Windows Server 2022 Benchmark v5.0.0 (deprecated: ids are not the benchmark's)"
# custom:
#   deprecated: true
#   superseded_by: cis_windows_server_2022.main
#   class: security
#   framework: cis_windows_server_2022
#   source: cis
#   domains: [windows]
#   coverage:
#     checks: 10
#     cited: 10
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: self
#     as_of: v2.4.2
package cis_windows_server_2022_legacy

# DEPRECATED (validation 2026-12-25, decision 3): the control ids and titles in this module are the module's own and
# do not follow the published benchmark, so they cannot be matched to it. Kept, unchanged in its ids, so that
# existing callers keep working. Replacement: benchmarks/cis/windows_server_2022_modular/ (CIS Windows Server 2022 Benchmark v5.1.0, generated from the workbook).
# Still called from the compliance repo (examples, docs or deployment), so it stays in the OSCAL export for now.

# CIS Microsoft Windows Server 2022 Benchmark v5.0.0
# Center for Internet Security (CIS) Benchmark for Windows Server 2022
# This legacy policy implements a small subset of the benchmark's recommendations
# (the custom.coverage block above holds the measured count).

import rego.v1

# A numeric fact counts only when it is present and a JSON number; anything else fails the control
# (to_number read "24" as 24 and true as 1).
number_at_least(v, n) if {
	is_number(v)
	v >= n
}

# "No One": the right was collected as a list and the list is empty. count() of null or a number is undefined,
# which used to drop the finding.
_nobody_holds(v) if {
	is_array(v)
	count(v) == 0
}

# Main compliance rule - all controls must pass. Defined on every input: without the default a host with
# findings (and no input document at all) had no verdict, and the product drops a row without one.
default compliant := false

compliant if {
	count(violations) == 0
}

# Aggregate all violations across sections
violations := [v |
	arrays := [
		account_policy_violations,
		local_policy_violations,
		event_log_violations,
		restricted_groups_violations,
		system_services_violations,
		registry_violations,
		security_options_violations,
		advanced_audit_violations,
		windows_defender_violations,
		bitlocker_violations,
	]
	v := arrays[_][_]
]

# Section 1: Account Policies
account_policy_violations := [v |
	arrays := [
		password_policy_violations,
		account_lockout_violations,
		kerberos_policy_violations,
	]
	v := arrays[_][_]
]

# 1.1 Password Policy Violations
password_policy_violations := [
"1.1.1: required value of 'Enforce password history' is '24 or more password(s)'" |
	not number_at_least(object.get(input, ["password_policy", "enforce_password_history"], null), 24)
]

# 1.2 Account Lockout Policy Violations
account_lockout_violations := [
"1.2.1: required value of 'Account lockout duration' is '15 or more minute(s)'" |
	not number_at_least(object.get(input, ["account_lockout_policy", "account_lockout_duration"], null), 15)
]

# 1.3 Kerberos Policy Violations
kerberos_policy_violations := [
"1.3.1: required value of 'Enforce user logon restrictions' is 'Enabled'" |
	object.get(input, ["kerberos_policy", "enforce_user_logon_restrictions"], null) != "Enabled"
]

# Section 2: Local Policies
local_policy_violations := [v |
	arrays := [
		audit_policy_violations,
		user_rights_violations,
		security_options_violations_local,
	]
	v := arrays[_][_]
]

# 2.1 Audit Policy Violations
audit_policy_violations := [
"2.2.1: required value of 'Audit: Force audit policy subcategory settings' is 'Enabled'" |
	object.get(input, ["security_options", "audit_force_audit_policy_subcategory_settings"], null) != "Enabled"
]

# 2.2 User Rights Assignment Violations
user_rights_violations := [
"2.2.3: required value of 'Access Credential Manager as a trusted caller' is 'No One'" |
	not _nobody_holds(object.get(input, ["user_rights", "access_credential_manager_as_trusted_caller"], null))
]

authenticated_users_network_access if {
	"Authenticated Users" in input.user_rights.access_this_computer_from_network
	"ENTERPRISE DOMAIN CONTROLLERS" in input.user_rights.access_this_computer_from_network
}

memory_quotas_properly_configured if {
	"Administrators" in input.user_rights.adjust_memory_quotas_for_process
	"LOCAL SERVICE" in input.user_rights.adjust_memory_quotas_for_process
	"NETWORK SERVICE" in input.user_rights.adjust_memory_quotas_for_process
}

remote_desktop_properly_configured if {
	"Administrators" in input.user_rights.allow_log_on_through_remote_desktop_services
	"Remote Desktop Users" in input.user_rights.allow_log_on_through_remote_desktop_services
}

system_time_change_properly_configured if {
	"Administrators" in input.user_rights.change_the_system_time
	"LOCAL SERVICE" in input.user_rights.change_the_system_time
}

create_global_objects_properly_configured if {
	"Administrators" in input.user_rights.create_global_objects
	"LOCAL SERVICE" in input.user_rights.create_global_objects
	"NETWORK SERVICE" in input.user_rights.create_global_objects
	"SERVICE" in input.user_rights.create_global_objects
}

deny_network_access_properly_configured if {
	"Guests" in input.user_rights.deny_access_to_this_computer_from_network
	"Local account and member of Administrators group" in input.user_rights.deny_access_to_this_computer_from_network
	"Local account" in input.user_rights.deny_access_to_this_computer_from_network
}

deny_rdp_properly_configured if {
	"Guests" in input.user_rights.deny_log_on_through_remote_desktop_services
	"Local account" in input.user_rights.deny_log_on_through_remote_desktop_services
}

# 2.3 Security Options Local Violations
security_options_violations_local := [
"2.3.1: required value of 'Accounts: Administrator account status' is 'Disabled'" |
	object.get(input, ["security_options", "accounts_administrator_account_status"], null) != "Disabled"
]

# Section 3: Event Log
event_log_violations := [v |
	arrays := [
		application_log_violations,
		security_log_violations,
		setup_log_violations,
		system_log_violations,
	]
	v := arrays[_][_]
]

# 3.1 Application Log Violations
application_log_violations := [
"3.1.1: required value of 'Application: Control Event Log behavior when the log file reaches its maximum size' is 'Disabled'" |
	object.get(input, ["event_log", "application", "control_event_log_behavior"], null) != "Disabled"
]

# 3.2 Security Log Violations
security_log_violations := [
"3.2.1: required value of 'Security: Control Event Log behavior when the log file reaches its maximum size' is 'Disabled'" |
	object.get(input, ["event_log", "security", "control_event_log_behavior"], null) != "Disabled"
]

# 3.3 Setup Log Violations
setup_log_violations := [
"3.3.1: required value of 'Setup: Control Event Log behavior when the log file reaches its maximum size' is 'Disabled'" |
	object.get(input, ["event_log", "setup", "control_event_log_behavior"], null) != "Disabled"
]

# 3.4 System Log Violations
system_log_violations := [
"3.4.1: required value of 'System: Control Event Log behavior when the log file reaches its maximum size' is 'Disabled'" |
	object.get(input, ["event_log", "system", "control_event_log_behavior"], null) != "Disabled"
]

# Section 4: Restricted Groups
restricted_groups_violations := [
"4.1: 'Administrators' group membership must match the approved configuration" |
	not administrators_group_properly_configured
]

administrators_group_properly_configured if {
	count(input.restricted_groups.administrators) <= 5
	"Administrator" in input.restricted_groups.administrators
}

# Section 5: System Services
system_services_violations := [
"5.1: required value of 'Computer Browser (Browser)' is 'Disabled'" |
	object.get(input, ["system_services", "computer_browser"], null) != "Disabled"
]

# Section 6: Registry
registry_violations := [
"6.1: required value of 'Apply UAC restrictions to local accounts on network logons' is 'Enabled'" |
	object.get(input, ["registry", "apply_uac_restrictions_to_local_accounts"], null) != "Enabled"
]

# Section 7: Security Options
security_options_violations := [
"7.1: required value of 'Interactive logon: Do not display last user name' is 'Enabled'" |
	object.get(input, ["security_options", "interactive_logon_do_not_display_last_user_name"], null) != "Enabled"
]

# Section 8: Advanced Audit Policy Configuration
advanced_audit_violations := [v |
	arrays := [
		account_logon_audit_violations,
		account_management_audit_violations,
		detailed_tracking_audit_violations,
		ds_access_audit_violations,
		logon_logoff_audit_violations,
		object_access_audit_violations,
		policy_change_audit_violations,
		privilege_use_audit_violations,
		system_audit_violations,
	]
	v := arrays[_][_]
]

# 8.1 Account Logon Audit Violations
account_logon_audit_violations := [
"8.1.1: required value of 'Audit Credential Validation' is 'Success and Failure'" |
	object.get(input, ["advanced_audit_policy", "account_logon", "audit_credential_validation"], null) != "Success and Failure"
]

# 8.2 Account Management Audit Violations
account_management_audit_violations := [
"8.2.1: required value of 'Audit Application Group Management' is 'Success and Failure'" |
	object.get(input, ["advanced_audit_policy", "account_management", "audit_application_group_management"], null) != "Success and Failure"
]

# 8.3 Detailed Tracking Audit Violations
detailed_tracking_audit_violations := [
"8.3.1: required value of 'Audit DPAPI Activity' is 'Success and Failure'" |
	object.get(input, ["advanced_audit_policy", "detailed_tracking", "audit_dpapi_activity"], null) != "Success and Failure"
]

# 8.4 DS Access Audit Violations
ds_access_audit_violations := [
"8.4.1: required value of 'Audit Directory Service Access' is 'Success and Failure'" |
	object.get(input, ["advanced_audit_policy", "ds_access", "audit_directory_service_access"], null) != "Success and Failure"
]

# 8.5 Logon/Logoff Audit Violations
logon_logoff_audit_violations := [
"8.5.1: required value of 'Audit Account Lockout' is 'Success and Failure'" |
	object.get(input, ["advanced_audit_policy", "logon_logoff", "audit_account_lockout"], null) != "Success and Failure"
]

# 8.6 Object Access Audit Violations
object_access_audit_violations := [
"8.6.1: required value of 'Audit Application Generated' is 'Success and Failure'" |
	object.get(input, ["advanced_audit_policy", "object_access", "audit_application_generated"], null) != "Success and Failure"
]

# 8.7 Policy Change Audit Violations
policy_change_audit_violations := [
"8.7.1: required value of 'Audit Audit Policy Change' is 'Success and Failure'" |
	object.get(input, ["advanced_audit_policy", "policy_change", "audit_audit_policy_change"], null) != "Success and Failure"
]

# 8.8 Privilege Use Audit Violations
privilege_use_audit_violations := [
"8.8.1: required value of 'Audit Non Sensitive Privilege Use' is 'Success and Failure'" |
	object.get(input, ["advanced_audit_policy", "privilege_use", "audit_non_sensitive_privilege_use"], null) != "Success and Failure"
]

# 8.9 System Audit Violations
system_audit_violations := [
"8.9.1: required value of 'Audit IPSec Driver' is 'Success and Failure'" |
	object.get(input, ["advanced_audit_policy", "system", "audit_ipsec_driver"], null) != "Success and Failure"
]

# Section 9: Windows Defender Antivirus (New for Server 2022)
windows_defender_violations := [
"9.1.1: required value of 'Configure Attack Surface Reduction rules' is 'Enabled'" |
	object.get(input, ["windows_defender", "configure_attack_surface_reduction_rules"], null) != "Enabled"
]

asr_rules_properly_configured if {
	count(input.windows_defender.asr_rules) >= 10
	"Block executable content from email client and webmail" in input.windows_defender.asr_rules
	"Block all Office applications from creating child processes" in input.windows_defender.asr_rules
}

# Section 10: BitLocker Drive Encryption (New for Server 2022)
bitlocker_violations := [
"10.1.1: 'Choose how BitLocker-protected operating system drives can be recovered' must be explicitly configured" |
	not bitlocker_os_recovery_configured
]

bitlocker_os_recovery_configured if {
	input.bitlocker.choose_how_bitlocker_protected_operating_system_drives_can_be_recovered == "Enabled"
	input.bitlocker.allow_data_recovery_agent == true
	input.bitlocker.configure_storage_of_bitlocker_recovery_information_to_ad_ds == "Enabled"
}

bitlocker_fixed_recovery_configured if {
	input.bitlocker.choose_how_bitlocker_protected_fixed_data_drives_can_be_recovered == "Enabled"
	input.bitlocker.allow_data_recovery_agent_fixed == true
}

bitlocker_removable_recovery_configured if {
	input.bitlocker.choose_how_bitlocker_protected_removable_data_drives_can_be_recovered == "Enabled"
	input.bitlocker.allow_data_recovery_agent_removable == true
}

# Compliance summary for reporting
# Totals count the checks this module evaluates (one finding per check, 25 in all), not the benchmark's
# recommendations: the summary said 264 and reported about 90 % for a host failing every check (validation
# 2026-12-25). An empty input fails every check, which the tests pin.
_checks_evaluated := 25

compliance_summary := {
	"total_controls": _checks_evaluated,
	"passing_controls": max([0, _checks_evaluated - count(violations)]),
	"failing_controls": count(violations),
	"compliance_percentage": (max([0, _checks_evaluated - count(violations)]) * 100) / _checks_evaluated,
	"sections": {
		"account_policies": {
			"total": 3,
			"violations": count(account_policy_violations),
		},
		"local_policies": {
			"total": 3,
			"violations": count(local_policy_violations),
		},
		"event_log": {
			"total": 4,
			"violations": count(event_log_violations),
		},
		"restricted_groups": {
			"total": 1,
			"violations": count(restricted_groups_violations),
		},
		"system_services": {
			"total": 1,
			"violations": count(system_services_violations),
		},
		"registry": {
			"total": 1,
			"violations": count(registry_violations),
		},
		"security_options": {
			"total": 1,
			"violations": count(security_options_violations),
		},
		"advanced_audit": {
			"total": 9,
			"violations": count(advanced_audit_violations),
		},
		"windows_defender": {
			"total": 1,
			"violations": count(windows_defender_violations),
		},
		"bitlocker": {
			"total": 1,
			"violations": count(bitlocker_violations),
		},
	},
}

# Detailed findings for remediation
detailed_findings := {
	"account_policy_violations": account_policy_violations,
	"local_policy_violations": local_policy_violations,
	"event_log_violations": event_log_violations,
	"restricted_groups_violations": restricted_groups_violations,
	"system_services_violations": system_services_violations,
	"registry_violations": registry_violations,
	"security_options_violations": security_options_violations,
	"advanced_audit_violations": advanced_audit_violations,
	"windows_defender_violations": windows_defender_violations,
	"bitlocker_violations": bitlocker_violations,
}
