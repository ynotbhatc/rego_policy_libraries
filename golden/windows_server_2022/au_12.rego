# METADATA
# title: "AAC Golden Benchmark, Windows Server 2022 - AU-12: audit record generation"
# custom:
#   class: security
#   framework: golden_windows_server_2022
#   source: aac
#   domains: [windows]
#   coverage:
#     checks: 47
#     cited: 47
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package golden.windows_server_2022.au_12

# Windows records the events an investigation needs.
# This is the library's own benchmark: a pass here is not a STIG or a CIS result (docs/GOLDEN_BENCHMARK.md).
# Compared: DISA STIG for Windows Server 2022 V2R11 and CIS Windows Server 2022 Benchmark v5.1.0; golden defaults in
# golden/parameters/windows_server_2022/data.json. Settings of both CIS levels are checked.
#
# Input (the facts the library's STIG and CIS Windows Server 2022 modules read):
#   registry["<HKLM key>"]["<value name>"]             REG_DWORD: number; REG_SZ: text. Keys and names: `registry` in CHECKS
#   audit_policy["<subcategory GUID>"]                 number from `auditpol /backup`: 0 none, 1 success, 2 failure, 3 both
#   cis_profile.role or system_info.domain_role        member_server or domain_controller; member, standalone or domain_controller
#   secedit.privilege_rights.<constant>                list of SIDs; a right nobody holds is left out
#   parameters.<name>                                  optional overrides of the golden defaults

import rego.v1

CONTROL := "AU-12"

CHECKS := {
	"AU-12.01": {
		"title": "the audit subcategories are in force",
		"requirement": "SCENoApplyLegacyAuditPolicy is 1",
		"stig": ["WN22-SO-000050"],
		"cis": ["2.3.2.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa].SCENoApplyLegacyAuditPolicy"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "SCENoApplyLegacyAuditPolicy", "number", 1]],
	},
	"AU-12.02": {
		"title": "Windows audits credential validation",
		"requirement": "the subcategory audits at least {audit_credential_validation}",
		"stig": ["WN22-AU-000070", "WN22-AU-000080"],
		"cis": ["17.1.1"],
		"origin": "benchmark",
		"parameters": ["audit_credential_validation"],
		"facts": ["audit_policy[{0cce923f-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce923f-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.03": {
		"title": "Windows audits Kerberos ticket requests",
		"requirement": "the subcategory audits at least {audit_kerberos_authentication}",
		"stig": [],
		"cis": ["17.1.2"],
		"origin": "benchmark",
		"parameters": ["audit_kerberos_authentication"],
		"facts": ["audit_policy[{0cce9242-69ae-11d9-bed3-505054503030}]", "cis_profile.role or system_info.domain_role"],
		"audit": "{0cce9242-69ae-11d9-bed3-505054503030}",
		"role": "domain_controller",
	},
	"AU-12.04": {
		"title": "Windows audits Kerberos service ticket requests",
		"requirement": "the subcategory audits at least {audit_kerberos_service_tickets}",
		"stig": [],
		"cis": ["17.1.3"],
		"origin": "benchmark",
		"parameters": ["audit_kerberos_service_tickets"],
		"facts": ["audit_policy[{0cce9240-69ae-11d9-bed3-505054503030}]", "cis_profile.role or system_info.domain_role"],
		"audit": "{0cce9240-69ae-11d9-bed3-505054503030}",
		"role": "domain_controller",
	},
	"AU-12.05": {
		"title": "Windows audits changes to application groups",
		"requirement": "the subcategory audits at least {audit_application_groups}",
		"stig": [],
		"cis": ["17.2.1"],
		"origin": "benchmark",
		"parameters": ["audit_application_groups"],
		"facts": ["audit_policy[{0cce9239-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9239-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.06": {
		"title": "Windows audits changes to computer accounts",
		"requirement": "the subcategory audits at least {audit_computer_accounts}",
		"stig": ["WN22-DC-000230"],
		"cis": ["17.2.2"],
		"origin": "benchmark",
		"parameters": ["audit_computer_accounts"],
		"facts": ["audit_policy[{0cce9236-69ae-11d9-bed3-505054503030}]", "cis_profile.role or system_info.domain_role"],
		"audit": "{0cce9236-69ae-11d9-bed3-505054503030}",
		"role": "domain_controller",
	},
	"AU-12.07": {
		"title": "Windows audits changes to distribution groups",
		"requirement": "the subcategory audits at least {audit_distribution_groups}",
		"stig": [],
		"cis": ["17.2.3"],
		"origin": "benchmark",
		"parameters": ["audit_distribution_groups"],
		"facts": ["audit_policy[{0cce9238-69ae-11d9-bed3-505054503030}]", "cis_profile.role or system_info.domain_role"],
		"audit": "{0cce9238-69ae-11d9-bed3-505054503030}",
		"role": "domain_controller",
	},
	"AU-12.08": {
		"title": "Windows audits other account management",
		"requirement": "the subcategory audits at least {audit_other_account_management}",
		"stig": ["WN22-AU-000090"],
		"cis": ["17.2.4"],
		"origin": "benchmark",
		"parameters": ["audit_other_account_management"],
		"facts": ["audit_policy[{0cce923a-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce923a-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.09": {
		"title": "Windows audits changes to security groups",
		"requirement": "the subcategory audits at least {audit_security_groups}",
		"stig": ["WN22-AU-000100"],
		"cis": ["17.2.5"],
		"origin": "benchmark",
		"parameters": ["audit_security_groups"],
		"facts": ["audit_policy[{0cce9237-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9237-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.10": {
		"title": "Windows audits changes to user accounts",
		"requirement": "the subcategory audits at least {audit_user_accounts}",
		"stig": ["WN22-AU-000110", "WN22-AU-000120"],
		"cis": ["17.2.6"],
		"origin": "benchmark",
		"parameters": ["audit_user_accounts"],
		"facts": ["audit_policy[{0cce9235-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9235-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.11": {
		"title": "Windows audits connected devices",
		"requirement": "the subcategory audits at least {audit_plug_and_play}",
		"stig": ["WN22-AU-000130"],
		"cis": ["17.3.1"],
		"origin": "benchmark",
		"parameters": ["audit_plug_and_play"],
		"facts": ["audit_policy[{0cce9248-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9248-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.12": {
		"title": "Windows audits started processes",
		"requirement": "the subcategory audits at least {audit_process_creation}",
		"stig": ["WN22-AU-000140"],
		"cis": ["17.3.2"],
		"origin": "benchmark",
		"parameters": ["audit_process_creation"],
		"facts": ["audit_policy[{0cce922b-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce922b-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.13": {
		"title": "Windows audits access to directory objects",
		"requirement": "the subcategory audits at least {audit_directory_access}",
		"stig": ["WN22-DC-000240", "WN22-DC-000250"],
		"cis": ["17.4.1"],
		"origin": "benchmark",
		"parameters": ["audit_directory_access"],
		"facts": ["audit_policy[{0cce923b-69ae-11d9-bed3-505054503030}]", "cis_profile.role or system_info.domain_role"],
		"audit": "{0cce923b-69ae-11d9-bed3-505054503030}",
		"role": "domain_controller",
	},
	"AU-12.14": {
		"title": "Windows audits changes to directory objects",
		"requirement": "the subcategory audits at least {audit_directory_changes}",
		"stig": ["WN22-DC-000260"],
		"cis": ["17.4.2"],
		"origin": "benchmark",
		"parameters": ["audit_directory_changes"],
		"facts": ["audit_policy[{0cce923c-69ae-11d9-bed3-505054503030}]", "cis_profile.role or system_info.domain_role"],
		"audit": "{0cce923c-69ae-11d9-bed3-505054503030}",
		"role": "domain_controller",
	},
	"AU-12.15": {
		"title": "Windows audits locked accounts",
		"requirement": "the subcategory audits at least {audit_account_lockout}",
		"stig": ["WN22-AU-000160"],
		"cis": ["17.5.1"],
		"origin": "benchmark",
		"parameters": ["audit_account_lockout"],
		"facts": ["audit_policy[{0cce9217-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9217-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.16": {
		"title": "Windows audits the groups of a new logon",
		"requirement": "the subcategory audits at least {audit_group_membership}",
		"stig": ["WN22-AU-000170"],
		"cis": ["17.5.2"],
		"origin": "benchmark",
		"parameters": ["audit_group_membership"],
		"facts": ["audit_policy[{0cce9249-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9249-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.17": {
		"title": "Windows audits logoffs",
		"requirement": "the subcategory audits at least {audit_logoff}",
		"stig": ["WN22-AU-000180"],
		"cis": ["17.5.3"],
		"origin": "benchmark",
		"parameters": ["audit_logoff"],
		"facts": ["audit_policy[{0cce9216-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9216-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.18": {
		"title": "Windows audits logons",
		"requirement": "the subcategory audits at least {audit_logon}",
		"stig": ["WN22-AU-000190", "WN22-AU-000200"],
		"cis": ["17.5.4"],
		"origin": "benchmark",
		"parameters": ["audit_logon"],
		"facts": ["audit_policy[{0cce9215-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9215-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.19": {
		"title": "Windows audits other logon and logoff events",
		"requirement": "the subcategory audits at least {audit_other_logon_events}",
		"stig": [],
		"cis": ["17.5.5"],
		"origin": "benchmark",
		"parameters": ["audit_other_logon_events"],
		"facts": ["audit_policy[{0cce921c-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce921c-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.20": {
		"title": "Windows audits logons with special privileges",
		"requirement": "the subcategory audits at least {audit_special_logon}",
		"stig": ["WN22-AU-000210"],
		"cis": ["17.5.6"],
		"origin": "benchmark",
		"parameters": ["audit_special_logon"],
		"facts": ["audit_policy[{0cce921b-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce921b-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.21": {
		"title": "Windows audits access to single files on shares",
		"requirement": "the subcategory audits at least {audit_detailed_file_share}",
		"stig": [],
		"cis": ["17.6.1"],
		"origin": "benchmark",
		"parameters": ["audit_detailed_file_share"],
		"facts": ["audit_policy[{0cce9244-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9244-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.22": {
		"title": "Windows audits access to file shares",
		"requirement": "the subcategory audits at least {audit_file_share}",
		"stig": [],
		"cis": ["17.6.2"],
		"origin": "benchmark",
		"parameters": ["audit_file_share"],
		"facts": ["audit_policy[{0cce9224-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9224-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.23": {
		"title": "Windows audits other object access",
		"requirement": "the subcategory audits at least {audit_other_object_access}",
		"stig": ["WN22-AU-000220", "WN22-AU-000230"],
		"cis": ["17.6.3"],
		"origin": "benchmark",
		"parameters": ["audit_other_object_access"],
		"facts": ["audit_policy[{0cce9227-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9227-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.24": {
		"title": "Windows audits access to removable storage",
		"requirement": "the subcategory audits at least {audit_removable_storage}",
		"stig": ["WN22-AU-000240", "WN22-AU-000250"],
		"cis": ["17.6.4"],
		"origin": "benchmark",
		"parameters": ["audit_removable_storage"],
		"facts": ["audit_policy[{0cce9245-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9245-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.25": {
		"title": "Windows audits changes to the audit policy",
		"requirement": "the subcategory audits at least {audit_audit_policy_change}",
		"stig": ["WN22-AU-000260", "WN22-AU-000270"],
		"cis": ["17.7.1"],
		"origin": "benchmark",
		"parameters": ["audit_audit_policy_change"],
		"facts": ["audit_policy[{0cce922f-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce922f-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.26": {
		"title": "Windows audits changes to the authentication policy",
		"requirement": "the subcategory audits at least {audit_authentication_policy_change}",
		"stig": ["WN22-AU-000280"],
		"cis": ["17.7.2"],
		"origin": "benchmark",
		"parameters": ["audit_authentication_policy_change"],
		"facts": ["audit_policy[{0cce9230-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9230-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.27": {
		"title": "Windows audits changes to the authorization policy",
		"requirement": "the subcategory audits at least {audit_authorization_policy_change}",
		"stig": ["WN22-AU-000290"],
		"cis": ["17.7.3"],
		"origin": "benchmark",
		"parameters": ["audit_authorization_policy_change"],
		"facts": ["audit_policy[{0cce9231-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9231-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.28": {
		"title": "Windows audits changes to firewall rules",
		"requirement": "the subcategory audits at least {audit_firewall_rule_change}",
		"stig": [],
		"cis": ["17.7.4"],
		"origin": "benchmark",
		"parameters": ["audit_firewall_rule_change"],
		"facts": ["audit_policy[{0cce9232-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9232-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.29": {
		"title": "Windows audits other policy changes",
		"requirement": "the subcategory audits at least {audit_other_policy_change}",
		"stig": [],
		"cis": ["17.7.5"],
		"origin": "benchmark",
		"parameters": ["audit_other_policy_change"],
		"facts": ["audit_policy[{0cce9234-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9234-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.30": {
		"title": "Windows audits the use of sensitive privileges",
		"requirement": "the subcategory audits at least {audit_sensitive_privilege_use}",
		"stig": ["WN22-AU-000300", "WN22-AU-000310", "WN22-AU-000587", "WN22-AU-000588"],
		"cis": ["17.8.1"],
		"origin": "benchmark",
		"parameters": ["audit_sensitive_privilege_use"],
		"facts": ["audit_policy[{0cce9228-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9228-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.31": {
		"title": "Windows audits the IPsec driver",
		"requirement": "the subcategory audits at least {audit_ipsec_driver}",
		"stig": ["WN22-AU-000320", "WN22-AU-000330"],
		"cis": ["17.9.1"],
		"origin": "benchmark",
		"parameters": ["audit_ipsec_driver"],
		"facts": ["audit_policy[{0cce9213-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9213-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.32": {
		"title": "Windows audits other system events",
		"requirement": "the subcategory audits at least {audit_other_system_events}",
		"stig": ["WN22-AU-000340", "WN22-AU-000350"],
		"cis": ["17.9.2"],
		"origin": "benchmark",
		"parameters": ["audit_other_system_events"],
		"facts": ["audit_policy[{0cce9214-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9214-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.33": {
		"title": "Windows audits changes of the security state",
		"requirement": "the subcategory audits at least {audit_security_state_change}",
		"stig": ["WN22-AU-000360"],
		"cis": ["17.9.3"],
		"origin": "benchmark",
		"parameters": ["audit_security_state_change"],
		"facts": ["audit_policy[{0cce9210-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9210-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.34": {
		"title": "Windows audits extensions of the security system",
		"requirement": "the subcategory audits at least {audit_security_system_extension}",
		"stig": ["WN22-AU-000370"],
		"cis": ["17.9.4"],
		"origin": "benchmark",
		"parameters": ["audit_security_system_extension"],
		"facts": ["audit_policy[{0cce9211-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9211-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.35": {
		"title": "Windows audits integrity violations",
		"requirement": "the subcategory audits at least {audit_system_integrity}",
		"stig": ["WN22-AU-000380", "WN22-AU-000390"],
		"cis": ["17.9.5"],
		"origin": "benchmark",
		"parameters": ["audit_system_integrity"],
		"facts": ["audit_policy[{0cce9212-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9212-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.36": {
		"title": "incoming NTLM traffic is audited",
		"requirement": "AuditReceivingNTLMTraffic is 2",
		"stig": [],
		"cis": ["2.3.11.11"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0].AuditReceivingNTLMTraffic"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0", "AuditReceivingNTLMTraffic", "number", 2]],
	},
	"AU-12.37": {
		"title": "NTLM authentication in the domain is audited",
		"requirement": "AuditNTLMInDomain is 7",
		"stig": [],
		"cis": ["2.3.11.12"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters].AuditNTLMInDomain", "cis_profile.role or system_info.domain_role"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters", "AuditNTLMInDomain", "number", 7]],
		"role": "domain_controller",
	},
	"AU-12.38": {
		"title": "connections to the OneSettings service are recorded",
		"requirement": "EnableOneSettingsAuditing is 1",
		"stig": [],
		"cis": ["18.10.16.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection].EnableOneSettingsAuditing"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection", "EnableOneSettingsAuditing", "number", 1]],
	},
	"AU-12.39": {
		"title": "the firewall logs dropped packets (domain profile)",
		"requirement": "LogDroppedPackets is 1",
		"stig": [],
		"cis": ["9.1.6"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile\\Logging].LogDroppedPackets"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile\\Logging", "LogDroppedPackets", "number", 1]],
	},
	"AU-12.40": {
		"title": "the firewall logs accepted connections (domain profile)",
		"requirement": "LogSuccessfulConnections is 1",
		"stig": [],
		"cis": ["9.1.7"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile\\Logging].LogSuccessfulConnections"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile\\Logging", "LogSuccessfulConnections", "number", 1]],
	},
	"AU-12.41": {
		"title": "the firewall logs dropped packets (private profile)",
		"requirement": "LogDroppedPackets is 1",
		"stig": [],
		"cis": ["9.2.6"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile\\Logging].LogDroppedPackets"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile\\Logging", "LogDroppedPackets", "number", 1]],
	},
	"AU-12.42": {
		"title": "the firewall logs accepted connections (private profile)",
		"requirement": "LogSuccessfulConnections is 1",
		"stig": [],
		"cis": ["9.2.7"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile\\Logging].LogSuccessfulConnections"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile\\Logging", "LogSuccessfulConnections", "number", 1]],
	},
	"AU-12.43": {
		"title": "the firewall logs dropped packets (public profile)",
		"requirement": "LogDroppedPackets is 1",
		"stig": [],
		"cis": ["9.3.8"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile\\Logging].LogDroppedPackets"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile\\Logging", "LogDroppedPackets", "number", 1]],
	},
	"AU-12.44": {
		"title": "the firewall logs accepted connections (public profile)",
		"requirement": "LogSuccessfulConnections is 1",
		"stig": [],
		"cis": ["9.3.9"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile\\Logging].LogSuccessfulConnections"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile\\Logging", "LogSuccessfulConnections", "number", 1]],
	},
	"AU-12.45": {
		"title": "Windows audits refused handles to audited objects",
		"requirement": "the subcategory audits at least {audit_handle_manipulation}",
		"stig": ["WN22-AU-000583"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["audit_handle_manipulation"],
		"facts": ["audit_policy[{0cce9223-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce9223-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.46": {
		"title": "Windows audits access to audited registry keys",
		"requirement": "the subcategory audits at least {audit_registry}",
		"stig": ["WN22-AU-000585", "WN22-AU-000586"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["audit_registry"],
		"facts": ["audit_policy[{0cce921e-69ae-11d9-bed3-505054503030}]"],
		"audit": "{0cce921e-69ae-11d9-bed3-505054503030}",
	},
	"AU-12.47": {
		"title": "only the named groups manage the audit settings and the security log",
		"requirement": "SeSecurityPrivilege is held by no one but {audit_log_managers}",
		"stig": ["WN22-UR-000170"],
		"cis": ["2.2.37", "2.2.38"],
		"origin": "benchmark",
		"parameters": ["audit_log_managers"],
		"facts": ["secedit.privilege_rights.SeSecurityPrivilege"],
		"right": "SeSecurityPrivilege",
	},
}

# STIG rules the spine puts on this control that no check covers, each with its reason
NOT_COVERED := {
	"WN22-DC-000170": "Decided by a person, not from facts: the audit entries of the Group Policy objects are compared with a default. The STIG module reads the result as input.attest.wn22_dc_000170_met.",
	"WN22-DC-000180": "Decided by a person, not from facts: the audit entries of the object are compared with a default. The STIG module reads the result as input.attest.wn22_dc_000180_met.",
	"WN22-DC-000190": "Decided by a person, not from facts: the audit entries of the object are compared with a default. The STIG module reads the result as input.attest.wn22_dc_000190_met.",
	"WN22-DC-000200": "Decided by a person, not from facts: the audit entries of the object are compared with a default. The STIG module reads the result as input.attest.wn22_dc_000200_met.",
	"WN22-DC-000210": "Decided by a person, not from facts: the audit entries of the object are compared with a default. The STIG module reads the result as input.attest.wn22_dc_000210_met.",
	"WN22-DC-000220": "Decided by a person, not from facts: the audit entries of the object are compared with a default. The STIG module reads the result as input.attest.wn22_dc_000220_met.",
}

not_applicable := _windows_not_applicable

# BEGIN golden block: windows (stamped by scripts/gen_golden_index.py; edit golden/blocks/windows.rego.tmpl)

# Windows facts, in the shape the library's STIG and CIS Windows modules read. A check names what it reads in its row:
#   registry        list of [key, value name, comparison, wanted]     input.registry
#   user_registry   the same, required in every loaded user profile   input.registry_users.<SID>
#   policy          [key, comparison, wanted]                         input.secedit.system_access
#   right           a privilege constant, held by SIDs; the row's first parameter lists them, and its kind says whether
#                   they are the only ones allowed or the ones required            input.secedit.privilege_rights
#   audit           a subcategory GUID; the row's first parameter lists the events required    input.audit_policy
#   role            domain_controller or member_server, when the check is for one role only
#   function        a name the row's first parameter lists; the check applies while the list holds it
#   feature         a Windows feature that must not be installed               input.windows_features
#   fact            [path in the input, comparison, wanted]; null is read as "not set"
#
# A key or a value name is matched without regard to case, as Windows does: the two modules spell some differently.
# A key that is not in the facts was not read, and the check has no answer. The collector sends {} for a key it looked up
# that holds none of the values: then a required value is not set and the check fails.
# Role: input.system_info.domain_role (STIG shape) or input.cis_profile.role (CIS shape). A check for one role has no
# answer until one of them is sent, and none when they disagree.

_registry_values[[lower(path), lower(name)]] contains {"source": sprintf("registry[%s].%s", [path, name]), "value": v} if {
	some path, values in input.registry
	some name, v in values
}

_registry_unreadable[lower(path)] contains {"source": sprintf("registry[%s]", [path]), "value": values} if {
	some path, values in input.registry
	not is_object(values)
}

# {check id: what the row's field names}, for the rows that have the field
_rows(field) := {id: v |
	some id, c in CHECKS
	v := object.get(c, field, null)
	v != null
}

_first_parameter(id) := object.get(CHECKS, [id, "parameters", 0], null)

_keys_read contains lower(path) if {
	some path, values in input.registry
	is_object(values)
}

_section_state(v) := "sent" if {
	is_object(v)
	count(v) > 0
} else := "not collected" if {
	v in {null, {}}
} else := "invalid"

_section(path) := object.get(input, path, null)

# ---- role

_role_facts["system_info.domain_role"] := v if {
	v := _section(["system_info", "domain_role"])
	v != null
}

_role_facts["cis_profile.role"] := v if {
	v := _section(["cis_profile", "role"])
	v != null
}

_role_named := {"domain_controller": "domain_controller", "member": "member_server", "standalone": "member_server", "member_server": "member_server"}

_role_of(v) := _role_named[v] if {
	is_string(v)
} else := "not readable"

_role := r if {
	roles := {_role_of(v) | some v in _role_facts}
	count(roles) == 1
	some r in roles
	r in {"domain_controller", "member_server"}
}

# the checks that apply whatever the role is, and those of the role the host has
_judged := (object.keys(CHECKS) - object.keys(_rows("role"))) | {id | some id, role in _rows("role"); role == _role}

readings contains _reading(id, "system_info.domain_role, cis_profile.role", "invalid", _role_facts) if {
	some id, _ in _rows("role")
	not _role
	_facts_supplied
}

# the host has the other role, or the adopting organisation took the function out of the list
_windows_not_applicable contains id if {
	some id, role in _rows("role")
	role != _role
}

_windows_not_applicable contains id if {
	some id, name in _rows("function")
	count({name} - {f | some f in _p(_first_parameter(id))}) == 1
}

# ---- registry

readings contains _reading(id, "registry", "invalid", type_name(input.registry)) if {
	some id, _ in _rows("registry")
	_section_state(_section(["registry"])) == "invalid"
}

readings contains r if {
	_section_state(_section(["registry"])) == "sent"
	some id, settings in _rows("registry")
	id in _judged
	some s in settings
	some r in _registry_readings(id, CHECKS[id], s)
}

_registry_readings(id, c, s) := (_present | _unreadable) | {_missing_reading(id, c, s) | count(_present | _unreadable) == 0} if {
	key := lower(s[0])
	_present := {_reading(id, row.source, _setting_state(s[2], s[3], row.value), row.value) | some row in _registry_values[[key, lower(s[1])]]}
	_unreadable := {_reading(id, row.source, "invalid", row.value) | some row in _registry_unreadable[key]}
}

# the registry was read and the value is not in it. The collector leaves out a value that does not exist, and a key it could
# not open: without the key nothing shows that it was read, whatever the check asks of the value. When the key is there, a
# value that must be absent is met, and a check of several values fails at once: `unset` would give way to another value
# that is met.
_missing_reading(id, c, s) := _reading(id, sprintf("registry[%s].%s", [s[0], s[1]]), _missing_state(c, s), _missing_seen(s))

_missing_seen(s) := "the value is not in the key" if {
	lower(s[0]) in _keys_read
} else := "the key is not in the facts"

_missing_state(c, s) := "met" if {
	lower(s[0]) in _keys_read
	s[2] == "absent"
} else := "unmet" if {
	lower(s[0]) in _keys_read
	count(c.registry) > 1
} else := "unset" if {
	lower(s[0]) in _keys_read
} else := "invalid"

# comparisons. A REG_DWORD arrives as a JSON number and a REG_SZ as text, also when it holds a number; the wrong type
# is a fault of the collection and leaves the check without an answer.
_setting_state("number", want, v) := "invalid" if {
	not is_number(v)
} else := _state(v == want)

_setting_state("one_of", want, v) := "invalid" if {
	not is_number(v)
} else := _state(v in {x | some x in want})

_setting_state("parameter", name, v) := _num_state(name, v)

_setting_state("digits", want, v) := "invalid" if {
	not _digits(v)
} else := _state(to_number(trim_space(v)) == want)

_setting_state("text", want, v) := "invalid" if {
	not is_string(v)
} else := _state(lower(trim_space(v)) == lower(want))

_setting_state("any text", _, v) := "invalid" if {
	not is_string(v)
} else := _state(trim_space(v) != "")

_setting_state("absent", _, v) := "invalid" if {
	v == null
} else := _state(v in {"", []})

_digits(v) if {
	is_string(v)
	regex.match(`^\s*[0-9]+\s*$`, v)
}

# ---- user profiles: each loaded one must comply. Every hive is a user's, whatever the form of its SID (a Microsoft Entra ID
# account is S-1-12-1-...), except the default one, the service accounts (S-1-5-18, -19, -20), the virtual accounts of
# services (S-1-5-80-...) and IIS application pools (S-1-5-82-...), and the _Classes hives.

_user_hives := {sid: hive |
	some sid, hive in input.registry_users
	regex.match(`^(\.default|s-1-5-(18|19|20)|s-1-5-(80|82)-.*|.*_classes)$`, lower(sid)) == false
}

readings contains _reading(id, "registry_users", "invalid", type_name(input.registry_users)) if {
	some id, _ in _rows("user_registry")
	_section_state(_section(["registry_users"])) == "invalid"
}

readings contains _reading(id, sprintf("registry_users[%s][%s].%s", [sid, s[0], s[1]]), _user_state(hive, s), _user_value(hive, s)) if {
	some id, settings in _rows("user_registry")
	some s in settings
	some sid, hive in _user_hives
}

_user_values(hive, s) := [v |
	some path, values in hive
	lower(path) == lower(s[0])
	some name, v in values
	lower(name) == lower(s[1])
]

_user_unreadable(hive, _) if not is_object(hive)

_user_unreadable(hive, s) if {
	some path, values in hive
	lower(path) == lower(s[0])
	not is_object(values)
}

# the profile holds the key, with or without the value
_user_key_read(hive, s) if {
	some path, _ in hive
	lower(path) == lower(s[0])
}

_user_state(hive, s) := "invalid" if {
	_user_unreadable(hive, s)
} else := "invalid" if {
	not _user_key_read(hive, s)
} else := "unmet" if {
	count(_user_values(hive, s)) == 0
} else := "unmet" if {
	some v in _user_values(hive, s)
	_setting_state(s[2], s[3], v) == "unmet"
} else := "invalid" if {
	some v in _user_values(hive, s)
	_setting_state(s[2], s[3], v) == "invalid"
} else := "met"

_user_value(hive, s) := "not readable" if {
	_user_unreadable(hive, s)
} else := "the key is not in the facts" if {
	not _user_key_read(hive, s)
} else := "not set" if {
	count(_user_values(hive, s)) == 0
} else := _user_values(hive, s)

# ---- account policy (secedit)

readings contains _reading(id, "secedit.system_access", "invalid", "not an object") if {
	some id, _ in _rows("policy")
	_section_state(_section(["secedit", "system_access"])) == "invalid"
}

readings contains _reading(id, sprintf("secedit.system_access.%s", [policy[0]]), state, v) if {
	_section_state(_section(["secedit", "system_access"])) == "sent"
	some id, policy in _rows("policy")
	some k, v in input.secedit.system_access
	k == policy[0]
	state := _setting_state(policy[1], policy[2], v)
}

readings contains _reading(id, sprintf("secedit.system_access.%s", [policy[0]]), "unset", null) if {
	_section_state(_section(["secedit", "system_access"])) == "sent"
	some id, policy in _rows("policy")
	count({policy[0]} - object.keys(input.secedit.system_access)) == 1
}

# ---- user rights (secedit): a right nobody holds is left out of the export, so an absent one is an empty list

readings contains _reading(id, "secedit.privilege_rights", "invalid", "not an object") if {
	some id, _ in _rows("right")
	_section_state(_section(["secedit", "privilege_rights"])) == "invalid"
}

readings contains _reading(id, sprintf("secedit.privilege_rights.%s", [right]), _right_state(parameters[_first_parameter(id)], v), v) if {
	_section_state(_section(["secedit", "privilege_rights"])) == "sent"
	some id, right in _rows("right")
	id in _judged
	some v in _holders_sent(right)
}

# what the facts say of a right, under any spelling of its name; an empty list when it is not there
_holders_sent(right) := found if {
	found := [v | some name, v in input.secedit.privilege_rights; lower(name) == lower(right)]
	count(found) > 0
} else := [[]]

_right_state(p, v) := "invalid" if {
	not _sid_list(v)
} else := _state(count(_sids(v) - _sids(p.value)) == 0) if {
	p.kind == "allowed"
} else := _state(count(_sids(p.value) - _sids(v)) == 0)

_sid_list(v) if {
	is_array(v)
	every s in v { is_string(s) }
}

_sids(v) := {upper(trim_left(trim_space(s), "*")) | some s in v}

# ---- advanced audit policy: 0 none, 1 success, 2 failure, 3 both

readings contains _reading(id, "audit_policy", "invalid", type_name(input.audit_policy)) if {
	some id, _ in _rows("audit")
	_section_state(_section(["audit_policy"])) == "invalid"
}

# a subcategory that is not in the facts gives no reading: the collector leaves out one it could not tell apart
readings contains _reading(id, sprintf("audit_policy[%s]", [guid]), _audit_state(_p(_first_parameter(id)), v), v) if {
	_section_state(_section(["audit_policy"])) == "sent"
	some id, audit in _rows("audit")
	id in _judged
	some guid, v in input.audit_policy
	lower(guid) == audit
}

_audit_events := {0: set(), 1: {"success"}, 2: {"failure"}, 3: {"success", "failure"}}

_audit_state(want, v) := "invalid" if {
	not v in object.keys(_audit_events)
} else := _state(count({lower(trim_space(e)) | some e in want} - _audit_events[v]) == 0)

# ---- Windows features: "Absent" is a name the host's Windows does not know

readings contains _reading(id, "windows_features", "invalid", type_name(input.windows_features)) if {
	some id, _ in _rows("feature")
	_section_state(_section(["windows_features"])) == "invalid"
}

readings contains _reading(id, sprintf("windows_features.%s", [name]), _feature_state(v), v) if {
	_section_state(_section(["windows_features"])) == "sent"
	some id, name in _rows("feature")
	v := input.windows_features[name]
}

_feature_state(v) := "unmet" if {
	v == "Installed"
} else := "met" if {
	v in {"Available", "Removed", "Absent"}
} else := "invalid"

# ---- one value at a path of its own

readings contains _reading(id, concat(".", fact[0]), _fact_state(fact, v), v) if {
	some id, fact in _rows("fact")
	id in _judged
	v := object.get(input, fact[0], _not_sent)
	v != _not_sent
}

_not_sent := {"golden": "not sent"}

_fact_state(_, v) := "unset" if v == null

_fact_state(fact, v) := _setting_state(fact[1], fact[2], v) if v != null

# END golden block: windows
# BEGIN golden block: core (stamped by scripts/gen_golden_index.py; edit golden/blocks/core.rego.tmpl)

# How a verdict is reached. The module above states CHECKS (what is checked) and `readings` (what the facts say).
# A reading is {check, source, state, observed}; `source` is the input path it came from, and `state` is
#   met      the fact was read and satisfies the check
#   unmet    the fact was read and does not
#   unset    the file was read and does not set the option
#   invalid  the fact was sent and cannot be read (wrong type, unreadable text, or unable to decide)
# When one setting is collected in two shapes, each gives a reading. Any unmet reading fails the check, then any
# invalid one leaves it without evidence, then one met reading passes it; unset counts when nothing else was read,
# because another source may see a drop-in file the first does not. No reading at all is evidence_missing.

CONTROL_STATUSES := ["pass", "fail", "evidence_missing", "not_attested", "not_applicable"]

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

# (the underscores keep the library's check counter from reading this object as a table of checks)
_reading(_id, _path, _verdict, _seen) := {"check": _id, "source": _path, "state": _verdict, "observed": _seen}

# the state of a yes/no comparison made on a readable fact
_state(true) := "met"

_state(false) := "unmet"

# a boolean fact that must hold the wanted value; anything that is not a boolean is not read
_bool_state(v, want) := _state(v == want) if is_boolean(v)

_bool_state(v, _) := "invalid" if not is_boolean(v)

# a field of a row, null when the row lacks it. `not is_string(row.x)` is undefined, not true, when x is missing, and a
# row would drop out of the check without a word: test a field through _get before negating a test on it.
_get(row, key) := object.get(row, key, null) if {
	is_object(row)
} else := null

_whole(v) if {
	is_number(v)
	v == floor(v)
}

# ---- parameters: data.golden.parameters.windows_server_2022 holds the golden defaults, input.parameters.<name> replaces one

default _specs := {}

_specs := data.golden.parameters.windows_server_2022

_parameter_names := {p | some _, c in CHECKS; some p in c.parameters}

# {kind, golden, given, value, relation}: `value` is what the checks use. An override that is not a usable value is
# not applied: the golden default stays in force and the override is reported.
parameters[name] := row if {
	some name in _parameter_names
	spec := _specs[name]
	given := object.get(input, ["parameters", name], null)
	relation := _relation(spec, given)
	row := {
		"kind": spec.kind,
		"floor": object.get(spec, "floor", null),
		"golden": spec.default,
		"given": given,
		"value": _effective(spec, given, relation),
		"relation": relation,
	}
}

_effective(spec, _, relation) := spec.default if relation in {"default", "invalid"}

_effective(_, given, relation) := given if not relation in {"default", "invalid"}

_relation(spec, given) := "default" if {
	given == null
} else := _number_relation(spec, given) if {
	spec.kind in {"at_most", "at_least", "zero_or_at_least"}
} else := _list_relation(spec, given) if {
	spec.kind in {"allowed", "required"}
} else := _text_relation(spec, given)

_number_relation(spec, given) := "invalid" if {
	not _usable_number(spec, given)
} else := "equal" if {
	given == spec.default
} else := "stricter" if {
	_stricter_number(spec, given)
} else := "looser"

_usable_number(spec, n) if {
	_whole(n)
	is_number(spec.floor)
	n >= spec.floor
}

_stricter_number(spec, n) if {
	spec.kind == "at_most"
	n < spec.default
}

_stricter_number(spec, n) if {
	spec.kind == "at_least"
	n > spec.default
}

_stricter_number(spec, n) if {
	spec.kind == "zero_or_at_least"
	n == 0
}

_stricter_number(spec, n) if {
	spec.kind == "zero_or_at_least"
	spec.default != 0
	n > spec.default
}

_list_relation(spec, given) := "invalid" if {
	not _usable_list(spec, given)
} else := "equal" if {
	{x | some x in given} == {x | some x in spec.default}
} else := "stricter" if {
	_stricter_list(spec, {x | some x in given}, {x | some x in spec.default})
} else := "looser"

# `closed`: each entry has a check of its own, so a name no check covers cannot be enforced and is refused
_usable_list(spec, given) if {
	is_array(given)
	count(given) > 0
	every x in given {
		is_string(x)
		trim_space(x) != ""
	}
	every x in given { _enforceable(spec, x) }
}

_enforceable(spec, _) if object.get(spec, "closed", false) == false

_enforceable(spec, x) if x in spec.default

# allowed: fewer permitted values is stricter; required: more required values is stricter. A list that neither
# contains nor is contained in the golden one is not shown to be as strict, and reads as looser.
_stricter_list(spec, given, golden) if {
	spec.kind == "allowed"
	count(given - golden) == 0
}

_stricter_list(spec, given, golden) if {
	spec.kind == "required"
	count(golden - given) == 0
}

# a text has no order: any other text replaces the golden one and is reported as replaced
_text_relation(spec, given) := "invalid" if {
	not _usable_text(given)
} else := "equal" if {
	given == spec.default
} else := "replaced"

_usable_text(v) if {
	is_string(v)
	trim_space(v) != ""
}

_p(name) := parameters[name].value

# a number against the parameter `name`; undefined when the parameters are not loaded
_num_state(name, v) := "invalid" if {
	not _whole(v)
} else := "met" if {
	_num_ok(parameters[name], v)
} else := "unmet" if {
	is_number(_p(name))
}

_num_ok(p, n) if {
	p.kind == "at_most"
	n >= p.floor
	n <= p.value
}

_num_ok(p, n) if {
	p.kind == "at_least"
	n >= p.value
}

_num_ok(p, n) if {
	p.kind == "zero_or_at_least"
	n == 0
}

_num_ok(p, n) if {
	p.kind == "zero_or_at_least"
	p.value != 0
	n >= p.value
}

# one value against an `allowed` list, letters case-insensitive; undefined when the parameters are not loaded
_allowed_state(name, v) := "invalid" if {
	not is_string(v)
} else := _state(lower(trim_space(v)) in {lower(x) | some x in _p(name)})

# every entry of a comma-separated value is in an `allowed` list, and there is at least one entry
_csv_state(name, v) := "invalid" if {
	not is_string(v)
} else := _state(count({x | some x in _csv(v)} - {lower(x) | some x in _p(name)}) == 0) if {
	count(_csv(v)) > 0
} else := "unmet"

_csv(v) := [x | some part in split(lower(v), ","); x := trim_space(part); x != ""]

# overrides that are not at least as strict as the golden default, or that could not be used
parameter_exceptions := [row |
	some name in sort(object.keys(parameters))
	p := parameters[name]
	p.relation in {"looser", "replaced", "invalid"}
	row := {
		"parameter": name,
		"control": CONTROL,
		"relation": p.relation,
		"golden": p.golden,
		"given": p.given,
		"in_force": p.value,
		"message": sprintf("%s parameter %s: %s", [CONTROL, name, _exception_text(p)]),
	}
]

_exception_text(p) := sprintf("override %s is looser than the golden default %s", [_show(p.given), _show(p.golden)]) if p.relation == "looser"

_exception_text(p) := "override replaces the golden text; it has no order to compare" if p.relation == "replaced"

_exception_text(p) := sprintf("override %s is not a usable value and was not applied; the golden default %s is in force", [_show(p.given), _show(p.golden)]) if p.relation == "invalid"

# ---- status, one row per check

_states[r.check] contains r.state if some r in readings

_parameters_missing(id) if {
	some p in CHECKS[id].parameters
	not p in object.keys(parameters)
}

_status(id) := "evidence_missing" if {
	not _facts_supplied
} else := "evidence_missing" if {
	_parameters_missing(id)
} else := "not_applicable" if {
	id in not_applicable
} else := "fail" if {
	"unmet" in _states[id]
} else := "evidence_missing" if {
	"invalid" in _states[id]
} else := "pass" if {
	"met" in _states[id]
} else := "fail" if {
	"unset" in _states[id]
} else := "evidence_missing"

_show(v) := s if {
	s := json.marshal(v)
	count(s) <= 200
} else := concat("", [substring(json.marshal(v), 0, 200), "..."])

_observed(id, state) := concat("; ", sort([concat(" = ", [r.source, _show(r.observed)]) | some r in readings; r.check == id; r.state == state]))

_sources(id, state) := concat(", ", sort([r.source | some r in readings; r.check == id; r.state == state]))

_plain(v) := concat(", ", v) if is_array(v)

_plain(v) := v if is_string(v)

_plain(v) := format_int(v, 10) if is_number(v)

_required(id) := strings.replace_n({sprintf("{%s}", [n]): _plain(p.value) | some n, p in parameters}, CHECKS[id].requirement)

_cites(c) := concat(", ", array.concat(
	array.concat([concat(" ", ["STIG", s]) | some s in c.stig], [concat(" ", ["CIS", s]) | some s in c.cis]),
	[concat(" ", ["AAC, ATT&CK", s]) | some s in object.get(c, "attack", [])],
))

_detail(id, "evidence_missing") := "evidence missing — no facts supplied" if {
	not _facts_supplied
} else := "evidence missing — golden parameters not loaded (data.golden.parameters.windows_server_2022)" if {
	_parameters_missing(id)
} else := sprintf("evidence invalid — %s cannot be read; required: %s", [_observed(id, "invalid"), _required(id)]) if {
	"invalid" in _states[id]
} else := sprintf("evidence missing — none of %s collected; required: %s", [concat(", ", CHECKS[id].facts), _required(id)])

_detail(id, "fail") := sprintf("observed %s; required: %s", [_observed(id, "unmet"), _required(id)]) if {
	"unmet" in _states[id]
} else := sprintf("not set in %s; required: %s", [_sources(id, "unset"), _required(id)])

_message(id, status) := sprintf("%s (golden %s; %s): %s — %s", [CONTROL, id, _cites(CHECKS[id]), CHECKS[id].title, _detail(id, status)])

_row_findings(id, status) := [_message(id, status)] if status in {"fail", "evidence_missing"}

_row_findings(_, status) := [] if not status in {"fail", "evidence_missing"}

control_results := [row |
	some id in sort(object.keys(CHECKS))
	c := CHECKS[id]
	status := _status(id)
	row := {
		"id": id,
		"control": CONTROL,
		"title": c.title,
		"status": status,
		"basis": "evidence",
		"in_scope": status != "not_applicable",
		"profile": [],
		"origin": c.origin,
		"stig": c.stig,
		"cis": c.cis,
		"parameters": c.parameters,
		"findings": _row_findings(id, status),
	}
]

control_result_counts := {s: n |
	some s in CONTROL_STATUSES
	n := count([r | some r in control_results; r.status == s])
}

violations := [f | some r in control_results; some f in r.findings]

default compliant := false

compliant if {
	_facts_supplied
	count(control_results) > 0
	every r in control_results { r.status in {"pass", "not_applicable"} }
}

compliance_report := {
	"control": CONTROL,
	"platform": "windows_server_2022",
	"compliant": compliant,
	"facts_supplied": _facts_supplied,
	"total_controls": count(control_results),
	"passed_controls": control_result_counts.pass,
	"failed_controls": count(violations),
	"not_applicable_controls": control_result_counts.not_applicable,
	"violations": violations,
	"violation_count": count(violations),
	"control_results": control_results,
	"control_result_counts": control_result_counts,
	"parameters": parameters,
	"parameter_exceptions": parameter_exceptions,
}

# END golden block: core
