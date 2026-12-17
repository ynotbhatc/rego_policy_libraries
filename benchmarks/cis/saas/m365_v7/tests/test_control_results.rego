# Hand-written with the per-control results in cis_m365_v7_complete.rego (CIS Microsoft 365 Foundations v7.0.0).
#
# control_results: every one of the 160 recommendations in natural order; statuses agree with the violations
# wherever a violation names the control, and every control that is not a pass is named by one (a gap message
# names every control it blocks, one message per control). total_controls and
# failed_controls follow the library contract: total = in-scope controls, failed = fail + evidence_missing +
# not_attested.
package cis_m365_v7.control_results_test

import rego.v1

# a tenant that meets every evaluated recommendation, with all 16 ledger recommendations attested
fixture_compliant := {"admin_center": {"activity_based_timeout_policies": [{"definition": ["{\"ActivityBasedTimeoutPolicy\":{\"Version\":1,\"ApplicationPolicies\":[{\"ApplicationId\":\"default\",\"WebSessionIdleTimeout\":\"03:00:00\"}]}}"], "display_name": "idle session timeout", "id": "idle", "is_organization_default": true}], "collected": true, "domains": [{"id": "contoso.example", "is_verified": true, "password_validity_period_in_days": 2147483647}], "forms": {"is_internal_phishing_protection_enabled": true}, "global_admin_count": 2, "global_admins": [{"licenses": [], "on_premises_sync_enabled": false, "user_principal_name": "ga1@contoso.example"}, {"licenses": [], "on_premises_sync_enabled": false, "user_principal_name": "ga2@contoso.example"}], "public_groups": [], "third_party_storage_service_principals": [{"account_enabled": false, "display_name": "Third-party storage"}], "unavailable": {}, "user_owned_apps_and_services": {"is_app_and_services_trial_enabled": false, "is_office_store_enabled": false}, "user_sign_in_state": {"00000000-0000-0000-0000-000000000001": {"account_enabled": false}}}, "attestations": [{"attested_by": "auditor", "attested_on": "2026-11-18", "control_id": "1.1.2", "evidence_ref": "ticket-1", "observed": true}, {"attested_by": "auditor", "attested_on": "2026-11-18", "control_id": "1.3.8", "evidence_ref": "ticket-1", "observed": true}, {"attested_by": "auditor", "attested_on": "2026-11-18", "control_id": "2.2.1", "evidence_ref": "ticket-1", "observed": true}, {"attested_by": "auditor", "attested_on": "2026-11-18", "control_id": "2.4.3", "evidence_ref": "ticket-1", "observed": true}, {"attested_by": "auditor", "attested_on": "2026-11-18", "control_id": "2.4.5", "evidence_ref": "ticket-1", "observed": true}, {"attested_by": "auditor", "attested_on": "2026-11-18", "control_id": "5.1.2.4", "evidence_ref": "ticket-1", "observed": true}, {"attested_by": "auditor", "attested_on": "2026-11-18", "control_id": "5.1.2.5", "evidence_ref": "ticket-1", "observed": true}, {"attested_by": "auditor", "attested_on": "2026-11-18", "control_id": "5.1.2.6", "evidence_ref": "ticket-1", "observed": true}, {"attested_by": "auditor", "attested_on": "2026-11-18", "control_id": "5.1.3.2", "evidence_ref": "ticket-1", "observed": true}, {"attested_by": "auditor", "attested_on": "2026-11-18", "control_id": "5.1.3.3", "evidence_ref": "ticket-1", "observed": true}, {"attested_by": "auditor", "attested_on": "2026-11-18", "control_id": "5.2.4.1", "evidence_ref": "ticket-1", "observed": true}, {"attested_by": "auditor", "attested_on": "2026-11-18", "control_id": "5.2.4.2", "evidence_ref": "ticket-1", "observed": true}, {"attested_by": "auditor", "attested_on": "2026-11-18", "control_id": "5.2.4.3", "evidence_ref": "ticket-1", "observed": true}, {"attested_by": "auditor", "attested_on": "2026-11-18", "control_id": "5.2.4.4", "evidence_ref": "ticket-1", "observed": true}, {"attested_by": "auditor", "attested_on": "2026-11-18", "control_id": "5.2.4.5", "evidence_ref": "ticket-1", "observed": true}, {"attested_by": "auditor", "attested_on": "2026-11-18", "control_id": "8.4.1", "evidence_ref": "ticket-1", "observed": true}], "defender": {"anti_phish_policies": [{"EnableFirstContactSafetyTips": true, "EnableMailboxIntelligence": true, "EnableMailboxIntelligenceProtection": true, "EnableOrganizationDomainsProtection": true, "EnableSimilarDomainsSafetyTips": true, "EnableSimilarUsersSafetyTips": true, "EnableSpoofIntelligence": true, "EnableTargetedUserProtection": true, "EnableUnusualCharactersSafetyTips": true, "Enabled": true, "HonorDmarcPolicy": true, "IsDefault": true, "MailboxIntelligenceProtectionAction": "Quarantine", "Name": "anti-phish", "PhishThresholdLevel": 3, "TargetedDomainProtectionAction": "Quarantine", "TargetedUserProtectionAction": "Quarantine", "TargetedUsersToProtect": ["Chief Executive;ceo@example.com"]}], "anti_phish_rules": [], "atp_policy_for_o365": {"AllowSafeDocsOpen": false, "EnableATPForSPOTeamsODB": true, "EnableSafeDocs": true}, "atp_protection_rules": [{"Name": "Strict Preset Security Policy", "RecipientDomainIs": null, "SentTo": ["ceo@contoso.example"], "SentToMemberOf": null, "State": "Enabled"}], "collected": true, "connection_filter_policies": [{"EnableSafeList": false, "IPAllowList": [], "Name": "Default"}], "content_filter_policies": [{"AllowedSenderDomains": [], "Name": "Default"}], "dkim_signing_configs": [{"Domain": "contoso.example", "Enabled": true, "Status": "Valid"}], "email_tenant_settings": {"EnablePriorityAccountProtection": true}, "eop_protection_rules": [{"Name": "Strict Preset Security Policy", "RecipientDomainIs": null, "SentTo": ["ceo@contoso.example"], "SentToMemberOf": null, "State": "Enabled"}], "malware_filter_policies": [{"EnableFileFilter": true, "EnableInternalSenderAdminNotifications": true, "FileTypes": ["ace", "ani", "apk", "app", "appx", "arj", "bat", "cab", "cmd", "com", "deb", "dex", "dll", "docm", "elf", "exe", "hta", "img", "iso", "jar", "jnlp", "kext", "lha", "lib", "library", "lnk", "lzh", "macho", "msc", "msi", "msix", "msp", "mst", "pif", "ppa", "ppam", "reg", "rev", "scf", "scr", "sct", "sys", "uif", "vb", "vbe", "vbs", "vxd", "wsc", "wsf", "wsh", "xll", "xz", "z", "ext0", "ext1", "ext2", "ext3", "ext4", "ext5", "ext6", "ext7", "ext8", "ext9", "ext10", "ext11", "ext12", "ext13", "ext14", "ext15", "ext16", "ext17", "ext18", "ext19", "ext20", "ext21", "ext22", "ext23", "ext24", "ext25", "ext26", "ext27", "ext28", "ext29", "ext30", "ext31", "ext32", "ext33", "ext34", "ext35", "ext36", "ext37", "ext38", "ext39", "ext40", "ext41", "ext42", "ext43", "ext44", "ext45", "ext46", "ext47", "ext48", "ext49", "ext50", "ext51", "ext52", "ext53", "ext54", "ext55", "ext56", "ext57", "ext58", "ext59", "ext60", "ext61", "ext62", "ext63", "ext64", "ext65", "ext66", "ext67"], "Identity": "Default", "InternalSenderAdminAddress": "secops@example.com", "Name": "Default"}], "malware_filter_rules": [], "outbound_spam_policies": [{"ActionWhenThresholdReached": "BlockUser", "BccSuspiciousOutboundAdditionalRecipients": ["secops@example.com"], "BccSuspiciousOutboundMail": true, "Name": "Default", "NotifyOutboundSpam": true, "NotifyOutboundSpamRecipients": ["secops@contoso.example"], "RecipientLimitExternalPerHour": 500, "RecipientLimitInternalPerHour": 1000, "RecipientLimitPerDay": 1000}], "priority_account_alerts": [{"Disabled": false, "Filter": "Mail.Direction -eq 'Inbound'", "Name": "priority Phish", "NotificationEnabled": true, "NotifyUser": ["secops@contoso.example"], "RecipientTags": "Priority account", "Severity": "High", "ThreatType": "Phish"}, {"Disabled": false, "Filter": "Mail.Direction -eq 'Inbound'", "Name": "priority Malware", "NotificationEnabled": true, "NotifyUser": ["secops@contoso.example"], "RecipientTags": "Priority account", "Severity": "High", "ThreatType": "Malware"}], "report_submission_policy": {"ReportChatMessageEnabled": false, "ReportChatMessageToCustomizedAddressEnabled": true, "ReportJunkAddresses": ["soc@example.com"], "ReportJunkToCustomizedAddress": true, "ReportNotJunkAddresses": ["soc@example.com"], "ReportNotJunkToCustomizedAddress": true, "ReportPhishAddresses": ["soc@example.com"], "ReportPhishToCustomizedAddress": true}, "safe_attachment_policies": [{"Action": "Block", "Enable": true, "Name": "safe attachments", "QuarantineTag": "AdminOnlyAccessPolicy"}], "safe_links_policies": [{"AllowClickThrough": false, "DeliverMessageAfterScan": true, "DisableUrlRewrite": false, "EnableForInternalSenders": true, "EnableSafeLinksForEmail": true, "EnableSafeLinksForOffice": true, "EnableSafeLinksForTeams": true, "Name": "safe links", "ScanUrls": true, "TrackClicks": true}], "teams_protection_policy": {"ZapEnabled": true}, "unavailable": {}}, "entra": {"access_reviews": [{"auto_apply_decisions_enabled": true, "default_decision": "Deny", "instance_duration_in_days": 14, "justification_required_on_approval": true, "mail_notifications_enabled": true, "principal_scope_queries": [], "recurrence_pattern_type": "absoluteMonthly", "recurrence_range_start_date": "2026-01-01", "recurrence_range_type": "noEnd", "reminder_notifications_enabled": true, "resource_scope_queries": [], "reviewers_count": 1, "scope_query": "/users?$filter=(userType eq 'Guest')"}, {"auto_apply_decisions_enabled": true, "default_decision": "None", "instance_duration_in_days": 14, "justification_required_on_approval": true, "mail_notifications_enabled": true, "principal_scope_queries": ["/v1.0/users", "/v1.0/groups"], "recurrence_pattern_type": "absoluteMonthly", "recurrence_range_start_date": "2026-01-01", "recurrence_range_type": "noEnd", "reminder_notifications_enabled": true, "resource_scope_queries": ["/beta/roleManagement/directory/roleDefinitions/62e90394-69f5-4237-9190-012177145e10"], "reviewers_count": 1, "scope_query": null}, {"auto_apply_decisions_enabled": true, "default_decision": "None", "instance_duration_in_days": 14, "justification_required_on_approval": true, "mail_notifications_enabled": true, "principal_scope_queries": ["/v1.0/users", "/v1.0/groups"], "recurrence_pattern_type": "absoluteMonthly", "recurrence_range_start_date": "2026-01-01", "recurrence_range_type": "noEnd", "reminder_notifications_enabled": true, "resource_scope_queries": ["/beta/roleManagement/directory/roleDefinitions/e8611ab8-c189-46e8-94e1-60213ab1f814"], "reviewers_count": 1, "scope_query": null}, {"auto_apply_decisions_enabled": true, "default_decision": "None", "instance_duration_in_days": 14, "justification_required_on_approval": true, "mail_notifications_enabled": true, "principal_scope_queries": ["/v1.0/users", "/v1.0/groups"], "recurrence_pattern_type": "absoluteMonthly", "recurrence_range_start_date": "2026-01-01", "recurrence_range_type": "noEnd", "reminder_notifications_enabled": true, "resource_scope_queries": ["/beta/roleManagement/directory/roleDefinitions/29232cdf-9323-42fd-ade2-1d097af3e4de"], "reviewers_count": 1, "scope_query": null}, {"auto_apply_decisions_enabled": true, "default_decision": "None", "instance_duration_in_days": 14, "justification_required_on_approval": true, "mail_notifications_enabled": true, "principal_scope_queries": ["/v1.0/users", "/v1.0/groups"], "recurrence_pattern_type": "absoluteMonthly", "recurrence_range_start_date": "2026-01-01", "recurrence_range_type": "noEnd", "reminder_notifications_enabled": true, "resource_scope_queries": ["/beta/roleManagement/directory/roleDefinitions/f28a1f50-f6e7-4571-818b-6a12f2af6b6c"], "reviewers_count": 1, "scope_query": null}, {"auto_apply_decisions_enabled": true, "default_decision": "None", "instance_duration_in_days": 14, "justification_required_on_approval": true, "mail_notifications_enabled": true, "principal_scope_queries": ["/v1.0/users", "/v1.0/groups"], "recurrence_pattern_type": "absoluteMonthly", "recurrence_range_start_date": "2026-01-01", "recurrence_range_type": "noEnd", "reminder_notifications_enabled": true, "resource_scope_queries": ["/beta/roleManagement/directory/roleDefinitions/69091246-20e8-4a56-aa4d-066075b2a7a8"], "reviewers_count": 1, "scope_query": null}, {"auto_apply_decisions_enabled": true, "default_decision": "None", "instance_duration_in_days": 14, "justification_required_on_approval": true, "mail_notifications_enabled": true, "principal_scope_queries": ["/v1.0/users", "/v1.0/groups"], "recurrence_pattern_type": "absoluteMonthly", "recurrence_range_start_date": "2026-01-01", "recurrence_range_type": "noEnd", "reminder_notifications_enabled": true, "resource_scope_queries": ["/beta/roleManagement/directory/roleDefinitions/194ae4cb-b126-40b2-bd5b-6091b380977d"], "reviewers_count": 1, "scope_query": null}], "admin_consent_workflow_enabled": true, "app_management": {"is_enabled": true, "key_credentials": [{"maxLifetime": "P180D", "restrictForAppsCreatedAfterDateTime": "0001-01-01T00:00:00Z", "restrictionType": "asymmetricKeyLifetime", "state": "enabled"}], "password_credentials": [{"maxLifetime": null, "restrictForAppsCreatedAfterDateTime": "0001-01-01T00:00:00Z", "restrictionType": "passwordAddition", "state": "enabled"}, {"maxLifetime": "P180D", "restrictForAppsCreatedAfterDateTime": "0001-01-01T00:00:00Z", "restrictionType": "passwordLifetime", "state": "enabled"}, {"maxLifetime": null, "restrictForAppsCreatedAfterDateTime": "0001-01-01T00:00:00Z", "restrictionType": "customPasswordAddition", "state": "enabled"}], "service_principal_restrictions": {"key_credentials": [{"maxLifetime": "P180D", "restrictForAppsCreatedAfterDateTime": "0001-01-01T00:00:00Z", "restrictionType": "asymmetricKeyLifetime", "state": "enabled"}], "password_credentials": [{"maxLifetime": null, "restrictForAppsCreatedAfterDateTime": "0001-01-01T00:00:00Z", "restrictionType": "passwordAddition", "state": "enabled"}, {"maxLifetime": "P180D", "restrictForAppsCreatedAfterDateTime": "0001-01-01T00:00:00Z", "restrictionType": "passwordLifetime", "state": "enabled"}, {"maxLifetime": null, "restrictForAppsCreatedAfterDateTime": "0001-01-01T00:00:00Z", "restrictionType": "customPasswordAddition", "state": "enabled"}]}}, "authenticator": {"companion_app_allowed_state": "disabled", "include_target_ids": ["all_users"], "number_matching_state": "default", "show_app_information_include_target_id": "all_users", "show_app_information_state": "enabled", "show_geographic_location_include_target_id": "all_users", "show_geographic_location_state": "enabled", "state": "enabled"}, "authorization_policy": {"allow_invites_from": "adminsAndGuestInviters", "allowed_to_create_apps": false, "allowed_to_create_security_groups": false, "allowed_to_create_tenants": false, "allowed_to_read_bitlocker_keys_for_owned_device": false, "guest_user_role_id": "2af84b1e-32c8-42b7-82bc-daa82404023b", "permission_grant_policy_ids_assigned": []}, "b2b_management_policy": {"allowed_domains_present": true, "blocked_domains_present": false, "policy_present": true}, "collected": true, "conditional_access_policies": [{"conditions": {"applications": {"includeApplications": ["All"]}, "clientAppTypes": ["all"], "users": {"includeRoles": ["9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3", "c4e39bd9-1100-46d3-8c65-fb160da0071f", "b0f54661-2d74-4c50-afa3-1ec803f12efe", "158c047a-c907-4556-b7ef-446551a6b5f7", "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9", "29232cdf-9323-42fd-ade2-1d097af3e4de", "62e90394-69f5-4237-9190-012177145e10", "f2ef992c-3afb-46b9-b7cf-a126ee74c451", "729827e3-9c14-49f7-bb1b-9608f156bbb8", "966707d0-3269-4727-9be2-8c3a10f19b9d", "7be44c8a-adaf-4e2a-84d6-ab2649e08a13", "e8611ab8-c189-46e8-94e1-60213ab1f814", "194ae4cb-b126-40b2-bd5b-6091b380977d", "f28a1f50-f6e7-4571-818b-6a12f2af6b6c", "fe930be7-5e62-47db-91af-98c3a49a38b1"], "includeUsers": []}}, "displayName": "admins", "grant_controls": {"authenticationStrength": {"allowedCombinations": ["windowsHelloForBusiness", "fido2", "x509CertificateMultiFactor"], "displayName": "Phishing-resistant MFA", "id": "00000000-0000-0000-0000-000000000004"}, "builtInControls": [], "operator": "OR"}, "session_controls": {"persistentBrowser": {"isEnabled": true, "mode": "never"}, "signInFrequency": {"frequencyInterval": "timeBased", "isEnabled": true, "type": "hours", "value": 4}}, "state": "enabled"}, {"conditions": {"applications": {"includeApplications": ["All"]}, "clientAppTypes": ["all"], "users": {"includeRoles": [], "includeUsers": ["All"]}}, "displayName": "all users mfa", "grant_controls": {"builtInControls": ["mfa"], "operator": "OR"}, "session_controls": {"signInFrequency": {"frequencyInterval": "timeBased", "isEnabled": true, "type": "days", "value": 7}}, "state": "enabled"}, {"conditions": {"applications": {"includeApplications": ["All"]}, "clientAppTypes": ["all"], "users": {"includeRoles": [], "includeUsers": ["All"]}}, "displayName": "managed device", "grant_controls": {"builtInControls": ["compliantDevice", "domainJoinedDevice"], "operator": "OR"}, "session_controls": {}, "state": "enabled"}, {"conditions": {"applications": {"includeApplications": ["All"]}, "clientAppTypes": ["exchangeActiveSync", "other"], "users": {"includeRoles": [], "includeUsers": ["All"]}}, "displayName": "legacy", "grant_controls": {"builtInControls": ["block"], "operator": "OR"}, "session_controls": {}, "state": "enabled"}, {"conditions": {"applications": {"includeApplications": ["All"]}, "clientAppTypes": ["all"], "userRiskLevels": ["high"], "users": {"includeRoles": [], "includeUsers": ["All"]}}, "displayName": "user risk", "grant_controls": {"builtInControls": ["mfa", "passwordChange"], "operator": "AND"}, "session_controls": {"signInFrequency": {"frequencyInterval": "everyTime", "isEnabled": true}}, "state": "enabled"}, {"conditions": {"applications": {"includeApplications": ["All"]}, "clientAppTypes": ["all"], "signInRiskLevels": ["high", "medium"], "users": {"includeRoles": [], "includeUsers": ["All"]}}, "displayName": "sign-in risk", "grant_controls": {"builtInControls": ["block"], "operator": "OR"}, "session_controls": {}, "state": "enabled"}, {"conditions": {"applications": {"includeApplications": [], "includeUserActions": ["urn:user:registersecurityinfo"]}, "clientAppTypes": ["all"], "users": {"includeRoles": [], "includeUsers": ["All"]}}, "displayName": "security info", "grant_controls": {"builtInControls": ["compliantDevice"], "operator": "OR"}, "session_controls": {}, "state": "enabled"}, {"conditions": {"applications": {"includeApplications": ["d4ebce55-015a-49b5-a083-c84d1797ae8c"]}, "clientAppTypes": ["all"], "users": {"includeRoles": [], "includeUsers": ["All"]}}, "displayName": "intune enrolment", "grant_controls": {"builtInControls": ["mfa"], "operator": "OR"}, "session_controls": {"signInFrequency": {"frequencyInterval": "everyTime", "isEnabled": true}}, "state": "enabled"}, {"conditions": {"applications": {"includeApplications": ["All"]}, "authenticationFlows": {"transferMethods": "deviceCodeFlow,authenticationTransfer"}, "clientAppTypes": ["all"], "users": {"includeRoles": [], "includeUsers": ["All"]}}, "displayName": "flows", "grant_controls": {"builtInControls": ["block"], "operator": "OR"}, "session_controls": {}, "state": "enabled"}, {"conditions": {"applications": {"includeApplications": ["All"]}, "clientAppTypes": ["all"], "locations": {"excludeLocations": ["AllTrusted"], "includeLocations": ["22222222-2222-2222-2222-222222222222"]}, "users": {"includeRoles": [], "includeUsers": ["All"]}}, "displayName": "locations", "grant_controls": {"builtInControls": ["block"], "operator": "OR"}, "session_controls": {}, "state": "enabled"}, {"conditions": {"applications": {"includeApplications": ["00000002-0000-0ff1-ce00-000000000000", "00000003-0000-0ff1-ce00-000000000000", "cc15fd57-2c6c-4117-a88c-83b1d56b4bbe"]}, "clientAppTypes": ["mobileAppsAndDesktopClients"], "platforms": {"includePlatforms": ["windows"]}, "users": {"includeRoles": [], "includeUsers": ["All"]}}, "displayName": "token protection", "grant_controls": {}, "session_controls": {"secureSignInSession": {"isEnabled": true}}, "state": "enabled"}, {"conditions": {"applications": {"includeApplications": ["Office365"]}, "clientAppTypes": ["browser"], "users": {"includeRoles": [], "includeUsers": ["All"]}}, "displayName": "idle session browser", "grant_controls": {}, "session_controls": {"applicationEnforcedRestrictions": {"isEnabled": true}}, "state": "enabled"}], "device_registration": {"azure_ad_join_allowed_to_join": "selected", "local_admin_global_admins_enabled": false, "local_admin_registering_user_enabled": "none", "user_device_quota": 10}, "email_otp_state": "disabled", "group_creation": {"allowed_group_id": "", "enabled": "false", "settings_present": true}, "laps_enabled": true, "lockout": {"duration_seconds": "60", "settings_present": true, "threshold": "10"}, "mfa_registration": {"members_not_mfa_capable": []}, "named_locations": [{"display_name": "offices", "id": "33333333-3333-3333-3333-333333333333", "ip_ranges": ["192.0.2.0/24"], "is_trusted": true}, {"countries_and_regions": ["KP"], "display_name": "blocked countries", "id": "22222222-2222-2222-2222-222222222222"}], "on_premises_sync": {"configured": false}, "password_protection": {"custom_banned_check_enabled": "True", "custom_banned_list": "contoso", "on_premises_check_enabled": "True", "on_premises_mode": "Enforce"}, "per_user_mfa": {"legacy_per_user_mfa": []}, "pim_approval_62e90394-69f5-4237-9190-012177145e10": {"is_approval_required": true, "primary_approver_count": 1}, "pim_approval_e8611ab8-c189-46e8-94e1-60213ab1f814": {"is_approval_required": true, "primary_approver_count": 1}, "pim_available": true, "privileged_role_assignments": [{"assignment_type": "Assigned", "end_date_time": null, "principal_id": "bg1", "principal_type": "user", "role_definition_id": "62e90394-69f5-4237-9190-012177145e10"}, {"assignment_type": "Activated", "end_date_time": "2026-12-07T18:00:00Z", "principal_id": "u1", "principal_type": "user", "role_definition_id": "62e90394-69f5-4237-9190-012177145e10"}, {"assignment_type": "Assigned", "end_date_time": "2027-01-31T00:00:00Z", "principal_id": "sp1", "principal_type": "servicePrincipal", "role_definition_id": "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3"}], "system_preferred_mfa_include_target_ids": ["all_users"], "system_preferred_mfa_state": "enabled", "unavailable": {}, "weak_methods_enabled": []}, "exchange": {"audit_bypass_associations": [], "collected": true, "external_in_outlook": [{"Enabled": true, "Identity": "default"}], "mailbox_audit": {"audit_disabled": [], "mailboxes": [{"AuditAdmin": ["ApplyRecord", "Copy", "Create", "FolderBind", "HardDelete", "MailItemsAccessed", "Move", "MoveToDeletedItems", "SendAs", "SendOnBehalf", "Send", "SoftDelete", "Update", "UpdateCalendarDelegation", "UpdateFolderPermissions", "UpdateInboxRules"], "AuditDelegate": ["ApplyRecord", "Create", "FolderBind", "HardDelete", "Move", "MailItemsAccessed", "MoveToDeletedItems", "SendAs", "SendOnBehalf", "SoftDelete", "Update", "UpdateFolderPermissions", "UpdateInboxRules"], "AuditEnabled": true, "AuditOwner": ["ApplyRecord", "Create", "HardDelete", "MailboxLogin", "Move", "MailItemsAccessed", "MoveToDeletedItems", "Send", "SoftDelete", "Update", "UpdateCalendarDelegation", "UpdateFolderPermissions", "UpdateInboxRules"], "user_principal_name": "user1@example.com"}], "sample_limit": 100, "sampled": 1}, "organization_config": {"AuditDisabled": false, "BookingsEnabled": true, "CustomerLockBoxEnabled": true, "MailTipsAllTipsEnabled": true, "MailTipsExternalRecipientsTipsEnabled": true, "MailTipsGroupMetricsEnabled": true, "OAuth2ClientProfileEnabled": true, "RejectDirectSend": true}, "outbound_spam_policies": [{"AutoForwardingMode": "Off", "Name": "Default"}], "owa_mailbox_policies": [{"AdditionalStorageProvidersAvailable": false, "BookingsMailboxCreationEnabled": false, "IsDefault": true, "Name": "OwaMailboxPolicy-Default", "PersonalAccountCalendarsEnabled": false, "PersonalAccountsEnabled": false}], "role_assignment_policies": [{"AssignedRoles": ["MyBaseOptions"], "Name": "Default Role Assignment Policy"}], "shared_mailboxes": [{"ExternalDirectoryObjectId": "00000000-0000-0000-0000-000000000001", "Identity": "shared"}], "sharing_policies": [{"Enabled": false, "Name": "Default Sharing Policy"}], "transport_config": {"SmtpClientAuthenticationDisabled": true}, "transport_rules": [], "unavailable": {}, "verified_domains": [{"dkim_present": true, "dmarc_record": "v=DMARC1; p=reject; pct=100; rua=mailto:rua@example.com; ruf=mailto:ruf@example.com; fo=1", "id": "contoso.example", "is_initial": false, "spf_record": "v=spf1 include:spf.protection.outlook.com -all"}, {"dmarc_record": "v=DMARC1; p=reject; pct=100; rua=mailto:rua@example.com; ruf=mailto:ruf@example.com; fo=1", "id": "contoso.onmicrosoft.com", "is_initial": true}]}, "fabric": {"collected": true, "settings": {"AllowGuestUserToAccessSharedContent": {"enabled": false}, "AllowServicePrincipalsCreateAndUseProfiles": {"enabled": false}, "BlockResourceKeyAuthentication": {"enabled": true}, "EimInformationProtectionEdit": {"enabled": true}, "ElevatedGuestsTenant": {"enabled": false}, "EnableDatasetInPlaceSharing": {"enabled": false}, "ExternalSharingV2": {"enabled": false}, "PublishToWeb": {"enabled": false}, "RScriptVisual": {"enabled": false}, "ServicePrincipalAccessGlobalAPIs": {"enabled": false}, "ServicePrincipalAccessPermissionAPIs": {"enabled": false}, "ShareLinkToEntireOrg": {"enabled": false}}, "unavailable": {}}, "intune": {"collected": true, "enrollment_platform_restrictions": [{"display_name": "default", "id": "00000000-0000-0000-0000-000000000000_DefaultPlatformRestrictions", "platforms": {"android": {"personal_device_enrollment_blocked": true}, "androidForWork": {"personal_device_enrollment_blocked": true}, "ios": {"personal_device_enrollment_blocked": true}, "macOS": {"personal_device_enrollment_blocked": true}, "windows": {"personal_device_enrollment_blocked": true}}, "priority": 0}], "secure_by_default": true, "unavailable": {}}, "purview": {"audit_log_accessible": true, "unified_audit_log_ingestion_enabled": true}, "purview_ps": {"collected": true, "dlp_policies": [{"Enabled": true, "EnforcementPlanes": null, "ExchangeLocation": ["All"], "LocationInclusions": null, "Mode": "Enable", "Name": "dlp", "OneDriveLocation": null, "SharePointLocation": null, "TeamsLocation": ["All"], "Workload": "Exchange, Teams"}, {"Enabled": true, "EnforcementPlanes": ["CopilotExperiences"], "ExchangeLocation": null, "LocationInclusions": ["All"], "Mode": "Enable", "Name": "copilot dlp", "OneDriveLocation": null, "SharePointLocation": null, "TeamsLocation": null, "Workload": "Applications"}], "label_policies": [{"Enabled": true, "Name": "labels", "Type": "PublishedSensitivityLabel"}], "unavailable": {}}, "sharepoint": {"collected": true, "missing_properties": [], "tenant": {"DefaultLinkPermission": "View", "DefaultSharingLinkType": "Direct", "DisallowInfectedFileDownload": true, "EmailAttestationReAuthDays": 15, "EmailAttestationRequired": true, "EnableAzureADB2BIntegration": true, "ExternalUserExpirationRequired": true, "ExternalUserExpireInDays": 30, "LegacyAuthProtocolsEnabled": false, "OneDriveSharingCapability": "Disabled", "PreventExternalUsersFromResharing": true, "SharingAllowedDomainList": "partner.example", "SharingCapability": "ExistingExternalUserSharingOnly", "SharingDomainRestrictionMode": "AllowList", "WhoCanShareAuthenticatedGuestAllowList": ["11111111-1111-1111-1111-111111111111"]}, "unavailable": {}}, "teams": {"client_configuration": {"AllowBox": false, "AllowDropBox": false, "AllowEgnyte": false, "AllowEmailIntoChannel": false, "AllowGoogleDrive": false, "AllowShareFile": false}, "collected": true, "federation_configuration": {"AllowFederatedUsers": true, "AllowTeamsConsumer": false, "AllowTeamsConsumerInbound": false, "AllowedDomains": ["partner.example"], "ExternalAccessWithTrialTenants": "Blocked"}, "meeting_policies": [{"AllowAnonymousUsersToJoinMeeting": false, "AllowAnonymousUsersToStartMeeting": false, "AllowCloudRecording": false, "AllowExternalNonTrustedMeetingChat": false, "AllowExternalParticipantGiveRequestControl": false, "AllowPSTNUsersToBypassLobby": false, "AutoAdmittedUsers": "EveryoneInCompanyExcludingGuests", "DesignatedPresenterRoleMode": "OrganizerOnlyUserOverride", "Identity": "Global", "MeetingChatEnabledType": "EnabledExceptAnonymous"}], "messaging_policies": [{"AllowSecurityEndUserReporting": true, "Identity": "Global"}], "unavailable": {}}}

LEDGER_UNRESOLVED := ["1.1.2", "1.3.8", "2.2.1", "2.4.3", "2.4.5", "5.1.2.5", "5.1.2.6", "5.1.3.2", "5.1.3.3", "8.4.1"]

FAILING := {"fail", "evidence_missing", "not_attested"}

_kind(v) := "evidence" if contains(v, "(this is not a pass)")

_kind(v) := "fail" if not contains(v, "(this is not a pass)")

# [id, kind] for every violation that cites recommendation ids ("CIS 2.1.8/2.1.9/2.1.10: " cites three)
cited(vs) := {[id, k] |
	some v in vs
	is_string(v)
	ms := regex.find_all_string_submatch_n(`^CIS ([0-9]+(?:\.[0-9]+)+(?:/[0-9]+(?:\.[0-9]+)+)*): `, v, 1)
	count(ms) == 1
	cited_ids := split(ms[0][1], "/")
	some id in cited_ids
	k := _kind(v)
}

cited_ids(vs) := {p[0] | some p in cited(vs)}

test_control_results_are_exactly_the_benchmark_ids_in_order if {
	r := data.cis_m365_v7.main.compliance_report with input as {}
	[c.id | some c in r.control_results] == ["1.1.1", "1.1.2", "1.1.3", "1.1.4", "1.2.1", "1.2.2", "1.3.1", "1.3.2", "1.3.3", "1.3.4", "1.3.5", "1.3.6", "1.3.7", "1.3.8", "1.3.9", "2.1.1", "2.1.2", "2.1.3", "2.1.4", "2.1.5", "2.1.6", "2.1.7", "2.1.8", "2.1.9", "2.1.10", "2.1.11", "2.1.12", "2.1.13", "2.1.14", "2.1.15", "2.2.1", "2.4.1", "2.4.2", "2.4.3", "2.4.4", "2.4.5", "3.1.1", "3.2.1", "3.2.2", "3.2.3", "3.3.1", "4.1", "4.2", "5.1.2.1", "5.1.2.2", "5.1.2.3", "5.1.2.4", "5.1.2.5", "5.1.2.6", "5.1.3.1", "5.1.3.2", "5.1.3.3", "5.1.3.4", "5.1.4.1", "5.1.4.2", "5.1.4.3", "5.1.4.4", "5.1.4.5", "5.1.4.6", "5.1.5.1", "5.1.5.2", "5.1.5.3", "5.1.5.4", "5.1.5.5", "5.1.5.6", "5.1.6.1", "5.1.6.2", "5.1.6.3", "5.1.8.1", "5.2.2.1", "5.2.2.2", "5.2.2.3", "5.2.2.4", "5.2.2.5", "5.2.2.6", "5.2.2.7", "5.2.2.8", "5.2.2.9", "5.2.2.10", "5.2.2.11", "5.2.2.12", "5.2.2.13", "5.2.2.14", "5.2.2.15", "5.2.2.16", "5.2.2.17", "5.2.3.1", "5.2.3.2", "5.2.3.3", "5.2.3.4", "5.2.3.5", "5.2.3.6", "5.2.3.7", "5.2.3.8", "5.2.3.9", "5.2.3.10", "5.2.4.1", "5.2.4.2", "5.2.4.3", "5.2.4.4", "5.2.4.5", "5.3.1", "5.3.2", "5.3.3", "5.3.4", "5.3.5", "6.1.1", "6.1.2", "6.1.3", "6.2.1", "6.2.2", "6.2.3", "6.3.1", "6.3.2", "6.5.1", "6.5.2", "6.5.3", "6.5.4", "6.5.5", "7.2.1", "7.2.2", "7.2.3", "7.2.4", "7.2.5", "7.2.6", "7.2.7", "7.2.8", "7.2.9", "7.2.10", "7.2.11", "7.3.1", "8.1.1", "8.1.2", "8.2.1", "8.2.2", "8.2.3", "8.2.4", "8.4.1", "8.5.1", "8.5.2", "8.5.3", "8.5.4", "8.5.5", "8.5.6", "8.5.7", "8.5.8", "8.5.9", "8.6.1", "9.1.1", "9.1.2", "9.1.3", "9.1.4", "9.1.5", "9.1.6", "9.1.7", "9.1.8", "9.1.9", "9.1.10", "9.1.11", "9.1.12"]
}

test_control_results_fields if {
	r := data.cis_m365_v7.main.compliance_report with input as {}
	every c in r.control_results {
		c.status in {"pass", "fail", "evidence_missing", "not_attested", "not_applicable"}
		c.basis in {"evidence", "attestation"}

		# in_scope is true exactly when the status is not "not_applicable"; a set, so no formatter can regroup it (#451)
		{c.in_scope, c.status == "not_applicable"} == {true, false}
		count(c.profile) > 0
		every k in object.keys(c) { k in {"id", "status", "basis", "in_scope", "profile", "evidence", "findings"} }
	}
	sum([n | some n in r.control_result_counts]) == r.benchmark_total_controls
	count([c | some c in r.control_results; c.in_scope]) == r.benchmark_total_controls
}

# every control names the paths its decision reads (the attestation list for the sixteen ledger controls)
test_control_results_evidence_paths_known if {
	r := data.cis_m365_v7.main.compliance_report with input as {}
	every c in r.control_results {
		_evidence_known(c)
	}
}

_evidence_known(c) if count(object.get(c, "evidence", [])) > 0

test_control_results_empty_input_nothing_passes if {
	r := data.cis_m365_v7.main.compliance_report with input as {}
	r.control_result_counts == {"pass": 0, "fail": 0, "evidence_missing": 144, "not_attested": 16, "not_applicable": 0}
	every c in r.control_results {
		_ledger_unattested(c)
	}
}

# a cited control is failing with the message's kind; an evidence message never yields fail or pass
test_control_results_cited_controls_match_their_messages_empty_input if {
	r := data.cis_m365_v7.main.compliance_report with input as {}
	_cited_agree(r)
}

test_control_results_cited_controls_match_their_messages_mixed_input if {
	r := data.cis_m365_v7.main.compliance_report with input as object.union(json.remove(fixture_compliant, ["sharepoint/tenant/SharingCapability", "intune/secure_by_default", "attestations"]), {"teams": {"client_configuration": {"AllowEmailIntoChannel": true}}, "attestations": [a | some a in fixture_compliant.attestations; not a.control_id in {"5.2.4.1", "1.1.2"}]})
	_cited_agree(r)
}

_cited_agree(r) if {
	st := {c.id: c.status | some c in r.control_results}
	every p in cited(r.violations) {
		_agrees(p[1], st[p[0]])
	}
	failed := {c.id | some c in r.control_results; c.status == "fail"}
	failed == {p[0] | some p in cited(r.violations); p[1] == "fail"}
}

_agrees("fail", "fail")

_agrees("evidence", s) if s in {"evidence_missing", "not_attested", "fail"}

# every failing control is named by a violation: an evidence gap cites the ids it blocks
test_control_results_uncited_gaps_empty_input if {
	r := data.cis_m365_v7.main.compliance_report with input as {}
	gaps := {c.id | some c in r.control_results; c.status in FAILING; not c.id in cited_ids(r.violations)}
	every id in gaps { id in {c.id | some c in r.control_results; c.status == "evidence_missing"} }
	gaps == set()
}

test_control_results_mixed_input if {
	r := data.cis_m365_v7.main.compliance_report with input as object.union(json.remove(fixture_compliant, ["sharepoint/tenant/SharingCapability", "intune/secure_by_default", "attestations"]), {"teams": {"client_configuration": {"AllowEmailIntoChannel": true}}, "attestations": [a | some a in fixture_compliant.attestations; not a.control_id in {"5.2.4.1", "1.1.2"}]})

	# SharingCapability is read by 7.2.3, 7.2.6 and 7.2.8 since 2026-12-07 (it was 7.2.3 and 7.2.6, which
	# with 4.1 made 3 evidence_missing): without it all three are evidence missing, 4 with 4.1
	r.control_result_counts == {"pass": 153, "fail": 1, "evidence_missing": 4, "not_attested": 2, "not_applicable": 0}
	gaps := {c.id | some c in r.control_results; c.status in FAILING; not c.id in cited_ids(r.violations)}
	gaps == set()
	st := {c.id: c.status | some c in r.control_results}
	st["7.2.6"] == "evidence_missing"
	st["7.2.8"] == "evidence_missing"
	st["8.1.2"] == "fail"
	st["7.2.3"] == "evidence_missing"
	st["5.2.4.1"] == "not_attested"
	st["1.1.2"] == "not_attested"
}

test_control_results_compliant_fixture_every_recommendation_passes if {
	r := data.cis_m365_v7.main.compliance_report with input as fixture_compliant
	count(r.violations) == 0
	r.control_result_counts.pass == 160
	every c in r.control_results { c.status == "pass" }
	every id in LEDGER_UNRESOLVED {
		some c in r.control_results
		c.id == id
		c.basis == "attestation"
	}
}

test_control_results_licence_tiers_scope if {
	e3l1 := data.cis_m365_v7.main.compliance_report with input as {"cis_profile": {"licence": "E3", "level": 1}}
	e3l2 := data.cis_m365_v7.main.compliance_report with input as {"cis_profile": {"licence": "E3", "level": 2}}
	e5l1 := data.cis_m365_v7.main.compliance_report with input as {"cis_profile": {"licence": "E5", "level": 1}}
	e5l2 := data.cis_m365_v7.main.compliance_report with input as {"cis_profile": {"licence": "E5", "level": 2}}
	count([c | some c in e3l1.control_results; c.in_scope]) == 100
	count([c | some c in e3l2.control_results; c.in_scope]) == 137
	count([c | some c in e5l1.control_results; c.in_scope]) == 114
	count([c | some c in e5l2.control_results; c.in_scope]) == 160
	e3l1.control_results_profile.defaulted == false
	every c in e3l1.control_results {
		_scope_follows_tag(c, "E3 Level 1")
	}
}

test_control_results_compliant_fixture_under_e3_level_1 if {
	r := data.cis_m365_v7.main.compliance_report with input as object.union(fixture_compliant, {"cis_profile": {"licence": "E3", "level": 1}})
	r.control_result_counts == {"pass": 100, "fail": 0, "evidence_missing": 0, "not_attested": 0, "not_applicable": 60}
}

test_control_results_profile_defaults_to_every_recommendation if {
	r := data.cis_m365_v7.main.compliance_report with input as {"cis_profile": {"licence": "E7"}}
	r.control_results_profile == {"licence": "E5", "level": 2, "defaulted": true, "input": r.control_results_profile.input}
	count([c | some c in r.control_results; c.in_scope]) == 160
}

_scope_follows_tag(c, tag) if {
	c.in_scope
	tag in c.profile
}

_scope_follows_tag(c, tag) if {
	not c.in_scope
	not tag in c.profile
}

# on empty input the sixteen ledger controls, and only they, are not_attested, by attestation
_ledger_unattested(c) if {
	c.status == "not_attested"
	c.basis == "attestation"
	c.evidence == ["attestations"]
}

_ledger_unattested(c) if {
	c.status != "not_attested"
	c.basis == "evidence"
}

test_control_results_total_and_failed_controls if {
	empty := data.cis_m365_v7.main.compliance_report with input as {}
	empty.total_controls == 160
	empty.failed_controls == 160
	good := data.cis_m365_v7.main.compliance_report with input as fixture_compliant
	good.total_controls == 160
	good.failed_controls == 0
	good.controls_evaluated == 144
	count(good.evaluated_control_ids) == 144
	e3 := data.cis_m365_v7.main.compliance_report with input as {"cis_profile": {"licence": "E3", "level": 1}}
	e3.total_controls == 100
	e3.failed_controls == 100
	mixed := data.cis_m365_v7.main.compliance_report with input as json.remove(fixture_compliant, ["defender"])
	mixed.failed_controls == count([c | some c in mixed.control_results; c.in_scope; c.status in FAILING])
	mixed.failed_controls > 0
	mixed.failed_controls <= mixed.total_controls
}

# evaluated means decided from evidence for this input, not implemented
test_control_results_controls_evaluated_follows_the_input if {
	r := data.cis_m365_v7.main.compliance_report with input as json.remove(fixture_compliant, ["teams"])
	r.controls_evaluated == 128
	r.controls_not_evaluated == 32
	not "8.1.1" in r.evaluated_control_ids
	"7.2.1" in r.evaluated_control_ids
	r.implemented_controls == 144
	r.coverage_accounting.balanced
}

# a list sent as an object is not iterated and not read as a pass or a failure: evidence missing
test_control_results_wrong_shape_is_evidence_missing if {
	inp := object.union(fixture_compliant, {"defender": {"safe_links_policies": {"Name": "Default", "EnableSafeLinksForOffice": false}}})
	r := data.cis_m365_v7.main.compliance_report with input as inp
	st := {c.id: c.status | some c in r.control_results}
	st["2.1.1"] == "evidence_missing"
	"2.1.1" in cited_ids(r.violations)
	_cited_agree(r)
}

# a field the rule compares that is absent: evidence missing, named by id
test_control_results_missing_field_is_evidence_missing if {
	inp := object.union(fixture_compliant, {"teams": {"meeting_policies": [{"Identity": "Global"}]}})
	r := data.cis_m365_v7.main.compliance_report with input as inp
	st := {c.id: c.status | some c in r.control_results}
	every id in ["8.5.1", "8.5.2", "8.5.3", "8.5.4", "8.5.5", "8.5.6", "8.5.7", "8.5.8", "8.5.9"] {
		st[id] == "evidence_missing"
		id in cited_ids(r.violations)
	}
	_cited_agree(r)
}

# an attestation that observed the requirement NOT met is a failure, and an
# attestation for an evidence-evaluated control changes nothing
test_control_results_attestation_observed_false_fails if {
	inp := object.union(fixture_compliant, {"attestations": array.concat(
		[a | some a in fixture_compliant.attestations; a.control_id != "1.1.2"],
		[
			{"control_id": "1.1.2", "observed": false, "attested_by": "auditor", "attested_on": "2026-11-18", "evidence_ref": "ticket-2"},
			{"control_id": "6.1.1", "observed": false, "attested_by": "auditor", "attested_on": "2026-11-18", "evidence_ref": "ticket-3"},
		],
	)})
	r := data.cis_m365_v7.main.compliance_report with input as inp
	st := {c.id: c.status | some c in r.control_results}
	st["1.1.2"] == "fail"
	st["6.1.1"] == "pass"
	r.failed_controls == 1
	some v in r.violations
	startswith(v, "ignored attestation:")
	contains(v, "'6.1.1'")
	_cited_agree(r)
}
