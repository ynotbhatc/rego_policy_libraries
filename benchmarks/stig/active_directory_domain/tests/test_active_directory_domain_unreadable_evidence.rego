package stig.active_directory_domain_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"ad": {"computers_without_laps": [], "designations": {"availability_categorization": "moderate", "availability_exclusion": ["breakglass"], "dcs_span_enclaves": true, "documented_members": {"Group Policy Creator Owners": ["da-admin"], "Incoming Forest Trust Builders": []}, "member_server_admin_groups": ["Member Server Admins"], "public_facing_servers_present": true, "same_org_forest_domains": [], "service_accounts": [], "vpn_used_between_enclaves": true, "workstation_admin_groups": ["Workstation Admins"]}, "domain": {"dns_root": "example.com", "domain_mode": "Windows2016Domain", "expire_ntlm_secrets_on_smart_card": true}, "domain_controllers": [{"is_read_only": false, "name": "dc01"}, {"is_read_only": true, "name": "dc02"}], "forest_domains": ["example.com"], "groups": {"Account Operators": [], "Administrators": [{"account_not_delegated": true, "domain": "example.com", "name": "ea-admin", "object_class": "user", "sam_account_name": "ea-admin", "sid": "S-1-5-21-1-2-3-1101"}, {"account_not_delegated": true, "domain": "example.com", "name": "da-admin", "object_class": "user", "sam_account_name": "da-admin", "sid": "S-1-5-21-1-2-3-1102"}, {"account_not_delegated": true, "domain": "example.com", "name": "breakglass", "object_class": "user", "sam_account_name": "breakglass", "sid": "S-1-5-21-1-2-3-1199"}], "Backup Operators": [], "Domain Admins": [{"account_not_delegated": true, "domain": "example.com", "name": "da-admin", "object_class": "user", "sam_account_name": "da-admin", "sid": "S-1-5-21-1-2-3-1102"}], "Enterprise Admins": [{"account_not_delegated": true, "domain": "example.com", "name": "ea-admin", "object_class": "user", "sam_account_name": "ea-admin", "sid": "S-1-5-21-1-2-3-1101"}], "Group Policy Creator Owners": [{"account_not_delegated": true, "domain": "example.com", "name": "da-admin", "object_class": "user", "sam_account_name": "da-admin", "sid": "S-1-5-21-1-2-3-1102"}], "Incoming Forest Trust Builders": [], "Member Server Admins": [{"account_not_delegated": true, "domain": "example.com", "name": "srv-admin", "object_class": "user", "sam_account_name": "srv-admin", "sid": "S-1-5-21-1-2-3-1103"}], "Pre-Windows 2000 Compatible Access": [{"domain": "example.com", "name": "Authenticated Users", "object_class": "foreignSecurityPrincipal", "sam_account_name": "Authenticated Users", "sid": "S-1-5-11"}], "Print Operators": [], "Protected Users": [{"account_not_delegated": true, "domain": "example.com", "name": "ea-admin", "object_class": "user", "sam_account_name": "ea-admin", "sid": "S-1-5-21-1-2-3-1101"}, {"account_not_delegated": true, "domain": "example.com", "name": "da-admin", "object_class": "user", "sam_account_name": "da-admin", "sid": "S-1-5-21-1-2-3-1102"}], "Schema Admins": [], "Server Operators": [], "Workstation Admins": [{"account_not_delegated": true, "domain": "example.com", "name": "wks-admin", "object_class": "user", "sam_account_name": "wks-admin", "sid": "S-1-5-21-1-2-3-1104"}]}, "host_is_domain_controller": true, "site_links": [{"name": "A-B", "replication_available_daily": true, "replication_frequency_minutes": 180}], "sites": [{"name": "Site-A"}, {"name": "Site-B"}], "trusts": [{"direction": "BiDirectional", "name": "partner.example.net", "selective_authentication": true, "sid_filtering_enabled": true, "sid_history_disabled": true, "trust_type": "Forest"}], "unconstrained_delegation_computers": []}, "attest": {"ad_backed_up_per_availability": true, "admin_account_usage_monitored": true, "contingency_plan_includes_ad_hierarchy": true, "cpcon_trust_procedures_evaluated": true, "cross_enclave_directory_traffic_vpn": true, "cross_enclave_vpn_traffic_ids_visible": true, "dc_internet_access_blocked": true, "delegated_authority_accounts_listed": true, "dsrm_passwords_changed_annually": true, "ea_da_separate_smart_cards": true, "local_account_remote_logon_monitored": true, "non_dow_trusts_daa_approved": true, "public_facing_servers_separate_admin_accounts": true, "remote_desktop_logon_monitored": true, "rodc_complies_with_directory_requirements": true, "trusts_documented": true, "trusts_need_to_know_documented": true, "trusts_same_classification_or_cds": true}, "audit_policy": {"Kerberos Authentication Service": "Success and Failure", "Kerberos Service Ticket Operations": "Success and Failure"}, "collection_status": {"computers_without_laps": "ok", "domain_controllers": "ok", "sites": "ok", "trusts": "ok", "unconstrained_delegation": "ok"}}

_core_cases := [
	{"at": "ad", "damage": "in a list", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/ad", "value": [{"computers_without_laps": [], "designations": {"availability_categorization": "moderate", "availability_exclusion": ["breakglass"], "dcs_span_enclaves": true, "documented_members": {"Group Policy Creator Owners": ["da-admin"], "Incoming Forest Trust Builders": []}, "member_server_admin_groups": ["Member Server Admins"], "public_facing_servers_present": true, "same_org_forest_domains": [], "service_accounts": [], "vpn_used_between_enclaves": true, "workstation_admin_groups": ["Workstation Admins"]}, "domain": {"dns_root": "example.com", "domain_mode": "Windows2016Domain", "expire_ntlm_secrets_on_smart_card": true}, "domain_controllers": [{"is_read_only": false, "name": "dc01"}, {"is_read_only": true, "name": "dc02"}], "forest_domains": ["example.com"], "groups": {"Account Operators": [], "Administrators": [{"account_not_delegated": true, "domain": "example.com", "name": "ea-admin", "object_class": "user", "sam_account_name": "ea-admin", "sid": "S-1-5-21-1-2-3-1101"}, {"account_not_delegated": true, "domain": "example.com", "name": "da-admin", "object_class": "user", "sam_account_name": "da-admin", "sid": "S-1-5-21-1-2-3-1102"}, {"account_not_delegated": true, "domain": "example.com", "name": "breakglass", "object_class": "user", "sam_account_name": "breakglass", "sid": "S-1-5-21-1-2-3-1199"}], "Backup Operators": [], "Domain Admins": [{"account_not_delegated": true, "domain": "example.com", "name": "da-admin", "object_class": "user", "sam_account_name": "da-admin", "sid": "S-1-5-21-1-2-3-1102"}], "Enterprise Admins": [{"account_not_delegated": true, "domain": "example.com", "name": "ea-admin", "object_class": "user", "sam_account_name": "ea-admin", "sid": "S-1-5-21-1-2-3-1101"}], "Group Policy Creator Owners": [{"account_not_delegated": true, "domain": "example.com", "name": "da-admin", "object_class": "user", "sam_account_name": "da-admin", "sid": "S-1-5-21-1-2-3-1102"}], "Incoming Forest Trust Builders": [], "Member Server Admins": [{"account_not_delegated": true, "domain": "example.com", "name": "srv-admin", "object_class": "user", "sam_account_name": "srv-admin", "sid": "S-1-5-21-1-2-3-1103"}], "Pre-Windows 2000 Compatible Access": [{"domain": "example.com", "name": "Authenticated Users", "object_class": "foreignSecurityPrincipal", "sam_account_name": "Authenticated Users", "sid": "S-1-5-11"}], "Print Operators": [], "Protected Users": [{"account_not_delegated": true, "domain": "example.com", "name": "ea-admin", "object_class": "user", "sam_account_name": "ea-admin", "sid": "S-1-5-21-1-2-3-1101"}, {"account_not_delegated": true, "domain": "example.com", "name": "da-admin", "object_class": "user", "sam_account_name": "da-admin", "sid": "S-1-5-21-1-2-3-1102"}], "Schema Admins": [], "Server Operators": [], "Workstation Admins": [{"account_not_delegated": true, "domain": "example.com", "name": "wks-admin", "object_class": "user", "sam_account_name": "wks-admin", "sid": "S-1-5-21-1-2-3-1104"}]}, "host_is_domain_controller": true, "site_links": [{"name": "A-B", "replication_available_daily": true, "replication_frequency_minutes": 180}], "sites": [{"name": "Site-A"}, {"name": "Site-B"}], "trusts": [{"direction": "BiDirectional", "name": "partner.example.net", "selective_authentication": true, "sid_filtering_enabled": true, "sid_history_disabled": true, "trust_type": "Forest"}], "unconstrained_delegation_computers": []}]}]},
	{"at": "ad", "damage": "null", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/ad", "value": null}]},
	{"at": "ad", "damage": "number", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/ad", "value": 7}]},
	{"at": "ad", "damage": "text", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/ad", "value": "unreadable"}]},
	{"at": "ad.designations", "damage": "in a list", "rule": "DS00.6120_AD", "finding": "finding_r_ds00_6120_ad", "patch": [{"op": "replace", "path": "/ad/designations", "value": [{"availability_categorization": "moderate", "availability_exclusion": ["breakglass"], "dcs_span_enclaves": true, "documented_members": {"Group Policy Creator Owners": ["da-admin"], "Incoming Forest Trust Builders": []}, "member_server_admin_groups": ["Member Server Admins"], "public_facing_servers_present": true, "same_org_forest_domains": [], "service_accounts": [], "vpn_used_between_enclaves": true, "workstation_admin_groups": ["Workstation Admins"]}]}]},
	{"at": "ad.designations", "damage": "null", "rule": "DS00.6120_AD", "finding": "finding_r_ds00_6120_ad", "patch": [{"op": "replace", "path": "/ad/designations", "value": null}]},
	{"at": "ad.designations", "damage": "number", "rule": "DS00.6120_AD", "finding": "finding_r_ds00_6120_ad", "patch": [{"op": "replace", "path": "/ad/designations", "value": 7}]},
	{"at": "ad.designations", "damage": "text", "rule": "DS00.6120_AD", "finding": "finding_r_ds00_6120_ad", "patch": [{"op": "replace", "path": "/ad/designations", "value": "unreadable"}]},
	{"at": "ad.designations.availability_categorization", "damage": "in a list", "rule": "DS00.6120_AD", "finding": "finding_r_ds00_6120_ad", "patch": [{"op": "replace", "path": "/ad/designations/availability_categorization", "value": ["moderate"]}]},
	{"at": "ad.designations.availability_categorization", "damage": "in an object", "rule": "DS00.6120_AD", "finding": "finding_r_ds00_6120_ad", "patch": [{"op": "replace", "path": "/ad/designations/availability_categorization", "value": {"name": "moderate"}}]},
	{"at": "ad.designations.availability_categorization", "damage": "null", "rule": "DS00.6120_AD", "finding": "finding_r_ds00_6120_ad", "patch": [{"op": "replace", "path": "/ad/designations/availability_categorization", "value": null}]},
	{"at": "ad.designations.availability_categorization", "damage": "number", "rule": "DS00.6120_AD", "finding": "finding_r_ds00_6120_ad", "patch": [{"op": "replace", "path": "/ad/designations/availability_categorization", "value": 7}]},
	{"at": "ad.designations.availability_exclusion", "damage": "as an object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/designations/availability_exclusion", "value": {"0": "breakglass"}}]},
	{"at": "ad.designations.documented_members[\"Group Policy Creator Owners\"]", "damage": "as an object", "rule": "AD.0240", "finding": "finding_r_ad_0240", "patch": [{"op": "replace", "path": "/ad/designations/documented_members/Group Policy Creator Owners", "value": {"0": "da-admin"}}]},
	{"at": "ad.designations.documented_members[\"Group Policy Creator Owners\"][]", "damage": "blank", "rule": "AD.0240", "finding": "finding_r_ad_0240", "patch": [{"op": "add", "path": "/ad/designations/documented_members/Group Policy Creator Owners/-", "value": ""}]},
	{"at": "ad.designations.documented_members[\"Group Policy Creator Owners\"][]", "damage": "number", "rule": "AD.0240", "finding": "finding_r_ad_0240", "patch": [{"op": "add", "path": "/ad/designations/documented_members/Group Policy Creator Owners/-", "value": 7}]},
	{"at": "ad.designations.documented_members[\"Group Policy Creator Owners\"][]", "damage": "object", "rule": "AD.0240", "finding": "finding_r_ad_0240", "patch": [{"op": "add", "path": "/ad/designations/documented_members/Group Policy Creator Owners/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "ad.designations.documented_members[\"Incoming Forest Trust Builders\"]", "damage": "null", "rule": "AD.0240", "finding": "finding_r_ad_0240", "patch": [{"op": "replace", "path": "/ad/designations/documented_members/Incoming Forest Trust Builders", "value": null}]},
	{"at": "ad.designations.documented_members[\"Incoming Forest Trust Builders\"]", "damage": "number", "rule": "AD.0240", "finding": "finding_r_ad_0240", "patch": [{"op": "replace", "path": "/ad/designations/documented_members/Incoming Forest Trust Builders", "value": 7}]},
	{"at": "ad.designations.documented_members[\"Incoming Forest Trust Builders\"]", "damage": "text", "rule": "AD.0240", "finding": "finding_r_ad_0240", "patch": [{"op": "replace", "path": "/ad/designations/documented_members/Incoming Forest Trust Builders", "value": "unreadable"}]},
	{"at": "ad.designations.documented_members[\"Incoming Forest Trust Builders\"][]", "damage": "blank", "rule": "AD.0240", "finding": "finding_r_ad_0240", "patch": [{"op": "add", "path": "/ad/designations/documented_members/Incoming Forest Trust Builders/-", "value": ""}]},
	{"at": "ad.designations.documented_members[\"Incoming Forest Trust Builders\"][]", "damage": "number", "rule": "AD.0240", "finding": "finding_r_ad_0240", "patch": [{"op": "add", "path": "/ad/designations/documented_members/Incoming Forest Trust Builders/-", "value": 7}]},
	{"at": "ad.designations.documented_members[\"Incoming Forest Trust Builders\"][]", "damage": "object", "rule": "AD.0240", "finding": "finding_r_ad_0240", "patch": [{"op": "add", "path": "/ad/designations/documented_members/Incoming Forest Trust Builders/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "ad.designations.same_org_forest_domains", "damage": "number", "rule": "DS00.3200_AD", "finding": "finding_r_ds00_3200_ad", "patch": [{"op": "replace", "path": "/ad/designations/same_org_forest_domains", "value": 7}]},
	{"at": "ad.designations.same_org_forest_domains", "damage": "text", "rule": "DS00.3200_AD", "finding": "finding_r_ds00_3200_ad", "patch": [{"op": "replace", "path": "/ad/designations/same_org_forest_domains", "value": "unreadable"}]},
	{"at": "ad.designations.same_org_forest_domains[]", "damage": "blank", "rule": "DS00.3200_AD", "finding": "finding_r_ds00_3200_ad", "patch": [{"op": "add", "path": "/ad/designations/same_org_forest_domains/-", "value": ""}]},
	{"at": "ad.designations.same_org_forest_domains[]", "damage": "number", "rule": "DS00.3200_AD", "finding": "finding_r_ds00_3200_ad", "patch": [{"op": "add", "path": "/ad/designations/same_org_forest_domains/-", "value": 7}]},
	{"at": "ad.designations.same_org_forest_domains[]", "damage": "object", "rule": "DS00.3200_AD", "finding": "finding_r_ds00_3200_ad", "patch": [{"op": "add", "path": "/ad/designations/same_org_forest_domains/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "ad.designations.service_accounts", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/designations/service_accounts", "value": 7}]},
	{"at": "ad.designations.service_accounts", "damage": "text", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/designations/service_accounts", "value": "unreadable"}]},
	{"at": "ad.designations.service_accounts[]", "damage": "blank", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/designations/service_accounts/-", "value": ""}]},
	{"at": "ad.designations.service_accounts[]", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/designations/service_accounts/-", "value": 7}]},
	{"at": "ad.designations.service_accounts[]", "damage": "object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/designations/service_accounts/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "ad.domain.dns_root", "damage": "in a list", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/domain/dns_root", "value": ["example.com"]}]},
	{"at": "ad.domain.dns_root", "damage": "in an object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/domain/dns_root", "value": {"name": "example.com"}}]},
	{"at": "ad.domain.dns_root", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/domain/dns_root", "value": 7}]},
	{"at": "ad.domain.domain_mode", "damage": "in a list", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/domain/domain_mode", "value": ["Windows2016Domain"]}]},
	{"at": "ad.domain.domain_mode", "damage": "in an object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/domain/domain_mode", "value": {"name": "Windows2016Domain"}}]},
	{"at": "ad.domain.domain_mode", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/domain/domain_mode", "value": 7}]},
	{"at": "ad.domain_controllers", "damage": "as an object", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/ad/domain_controllers", "value": {"0": {"is_read_only": false, "name": "dc01"}}}]},
	{"at": "ad.domain_controllers", "damage": "null", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/ad/domain_controllers", "value": null}]},
	{"at": "ad.domain_controllers", "damage": "number", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/ad/domain_controllers", "value": 7}]},
	{"at": "ad.domain_controllers", "damage": "removed", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "remove", "path": "/ad/domain_controllers"}]},
	{"at": "ad.domain_controllers", "damage": "text", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/ad/domain_controllers", "value": "unreadable"}]},
	{"at": "ad.domain_controllers[]", "damage": "blank", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "add", "path": "/ad/domain_controllers/-", "value": ""}]},
	{"at": "ad.domain_controllers[]", "damage": "in a list", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/ad/domain_controllers", "value": [[{"is_read_only": false, "name": "dc01"}, {"is_read_only": true, "name": "dc02"}]]}]},
	{"at": "ad.domain_controllers[]", "damage": "null", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "add", "path": "/ad/domain_controllers/-", "value": null}]},
	{"at": "ad.domain_controllers[]", "damage": "number", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "add", "path": "/ad/domain_controllers/-", "value": 7}]},
	{"at": "ad.domain_controllers[]", "damage": "text", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "add", "path": "/ad/domain_controllers/-", "value": "unreadable"}]},
	{"at": "ad.forest_domains", "damage": "as an object", "rule": "DS00.3200_AD", "finding": "finding_r_ds00_3200_ad", "patch": [{"op": "replace", "path": "/ad/forest_domains", "value": {"0": "example.com"}}]},
	{"at": "ad.forest_domains[]", "damage": "blank", "rule": "DS00.3200_AD", "finding": "finding_r_ds00_3200_ad", "patch": [{"op": "add", "path": "/ad/forest_domains/-", "value": ""}]},
	{"at": "ad.forest_domains[]", "damage": "number", "rule": "DS00.3200_AD", "finding": "finding_r_ds00_3200_ad", "patch": [{"op": "add", "path": "/ad/forest_domains/-", "value": 7}]},
	{"at": "ad.forest_domains[]", "damage": "object", "rule": "DS00.3200_AD", "finding": "finding_r_ds00_3200_ad", "patch": [{"op": "add", "path": "/ad/forest_domains/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "ad.groups.Administrators[]", "damage": "blank", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Administrators/-", "value": ""}]},
	{"at": "ad.groups.Administrators[]", "damage": "in a list", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Administrators", "value": [[{"account_not_delegated": true, "domain": "example.com", "name": "ea-admin", "object_class": "user", "sam_account_name": "ea-admin", "sid": "S-1-5-21-1-2-3-1101"}, {"account_not_delegated": true, "domain": "example.com", "name": "da-admin", "object_class": "user", "sam_account_name": "da-admin", "sid": "S-1-5-21-1-2-3-1102"}, {"account_not_delegated": true, "domain": "example.com", "name": "breakglass", "object_class": "user", "sam_account_name": "breakglass", "sid": "S-1-5-21-1-2-3-1199"}]]}]},
	{"at": "ad.groups.Administrators[]", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Administrators/-", "value": 7}]},
	{"at": "ad.groups.Administrators[]", "damage": "text", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Administrators/-", "value": "unreadable"}]},
	{"at": "ad.groups.Administrators[].domain", "damage": "in a list", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/domain", "value": ["example.com"]}]},
	{"at": "ad.groups.Administrators[].domain", "damage": "in an object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/domain", "value": {"name": "example.com"}}]},
	{"at": "ad.groups.Administrators[].domain", "damage": "null", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/domain", "value": null}]},
	{"at": "ad.groups.Administrators[].domain", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/domain", "value": 7}]},
	{"at": "ad.groups.Administrators[].domain", "damage": "removed", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "remove", "path": "/ad/groups/Administrators/0/domain"}]},
	{"at": "ad.groups.Administrators[].object_class", "damage": "in a list", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/object_class", "value": ["user"]}]},
	{"at": "ad.groups.Administrators[].object_class", "damage": "in an object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/object_class", "value": {"name": "user"}}]},
	{"at": "ad.groups.Administrators[].object_class", "damage": "null", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/object_class", "value": null}]},
	{"at": "ad.groups.Administrators[].object_class", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/object_class", "value": 7}]},
	{"at": "ad.groups.Administrators[].object_class", "damage": "removed", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "remove", "path": "/ad/groups/Administrators/0/object_class"}]},
	{"at": "ad.groups.Administrators[].sam_account_name", "damage": "in a list", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/sam_account_name", "value": ["ea-admin"]}]},
	{"at": "ad.groups.Administrators[].sam_account_name", "damage": "in an object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/sam_account_name", "value": {"name": "ea-admin"}}]},
	{"at": "ad.groups.Administrators[].sam_account_name", "damage": "null", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/sam_account_name", "value": null}]},
	{"at": "ad.groups.Administrators[].sam_account_name", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/sam_account_name", "value": 7}]},
	{"at": "ad.groups.Administrators[].sam_account_name", "damage": "removed", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "remove", "path": "/ad/groups/Administrators/0/sam_account_name"}]},
	{"at": "ad.groups.Administrators[].sid", "damage": "removed", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "remove", "path": "/ad/groups/Administrators/0/sid"}]},
	{"at": "ad.groups[\"Account Operators\"][]", "damage": "blank", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Account Operators/-", "value": ""}]},
	{"at": "ad.groups[\"Account Operators\"][]", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Account Operators/-", "value": 7}]},
	{"at": "ad.groups[\"Account Operators\"][]", "damage": "object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Account Operators/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "ad.groups[\"Backup Operators\"][]", "damage": "blank", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": ""}]},
	{"at": "ad.groups[\"Backup Operators\"][]", "damage": "in a list", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": [{"account_not_delegated": false, "domain": "example.com", "name": "bk-op", "object_class": "user", "sam_account_name": "bk-op", "sid": "S-1-5-21-1-2-3-1110"}]}]},
	{"at": "ad.groups[\"Backup Operators\"][]", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": 7}]},
	{"at": "ad.groups[\"Backup Operators\"][]", "damage": "object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "ad.groups[\"Backup Operators\"][]", "damage": "text", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": "unreadable"}]},
	{"at": "ad.groups[\"Backup Operators\"][].domain", "damage": "blank", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": {"account_not_delegated": false, "domain": "", "name": "bk-op", "object_class": "user", "sam_account_name": "bk-op", "sid": "S-1-5-21-1-2-3-1110"}}]},
	{"at": "ad.groups[\"Backup Operators\"][].domain", "damage": "in a list", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": {"account_not_delegated": false, "domain": ["example.com"], "name": "bk-op", "object_class": "user", "sam_account_name": "bk-op", "sid": "S-1-5-21-1-2-3-1110"}}]},
	{"at": "ad.groups[\"Backup Operators\"][].domain", "damage": "in an object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": {"account_not_delegated": false, "domain": {"name": "example.com"}, "name": "bk-op", "object_class": "user", "sam_account_name": "bk-op", "sid": "S-1-5-21-1-2-3-1110"}}]},
	{"at": "ad.groups[\"Backup Operators\"][].domain", "damage": "null", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": {"account_not_delegated": false, "domain": null, "name": "bk-op", "object_class": "user", "sam_account_name": "bk-op", "sid": "S-1-5-21-1-2-3-1110"}}]},
	{"at": "ad.groups[\"Backup Operators\"][].domain", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": {"account_not_delegated": false, "domain": 7, "name": "bk-op", "object_class": "user", "sam_account_name": "bk-op", "sid": "S-1-5-21-1-2-3-1110"}}]},
	{"at": "ad.groups[\"Backup Operators\"][].object_class", "damage": "blank", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": {"account_not_delegated": false, "domain": "example.com", "name": "bk-op", "object_class": "", "sam_account_name": "bk-op", "sid": "S-1-5-21-1-2-3-1110"}}]},
	{"at": "ad.groups[\"Backup Operators\"][].object_class", "damage": "in a list", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": {"account_not_delegated": false, "domain": "example.com", "name": "bk-op", "object_class": ["user"], "sam_account_name": "bk-op", "sid": "S-1-5-21-1-2-3-1110"}}]},
	{"at": "ad.groups[\"Backup Operators\"][].object_class", "damage": "in an object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": {"account_not_delegated": false, "domain": "example.com", "name": "bk-op", "object_class": {"name": "user"}, "sam_account_name": "bk-op", "sid": "S-1-5-21-1-2-3-1110"}}]},
	{"at": "ad.groups[\"Backup Operators\"][].object_class", "damage": "null", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": {"account_not_delegated": false, "domain": "example.com", "name": "bk-op", "object_class": null, "sam_account_name": "bk-op", "sid": "S-1-5-21-1-2-3-1110"}}]},
	{"at": "ad.groups[\"Backup Operators\"][].object_class", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": {"account_not_delegated": false, "domain": "example.com", "name": "bk-op", "object_class": 7, "sam_account_name": "bk-op", "sid": "S-1-5-21-1-2-3-1110"}}]},
	{"at": "ad.groups[\"Backup Operators\"][].sam_account_name", "damage": "in a list", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": {"account_not_delegated": false, "domain": "example.com", "name": "bk-op", "object_class": "user", "sam_account_name": ["bk-op"], "sid": "S-1-5-21-1-2-3-1110"}}]},
	{"at": "ad.groups[\"Backup Operators\"][].sam_account_name", "damage": "in an object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": {"account_not_delegated": false, "domain": "example.com", "name": "bk-op", "object_class": "user", "sam_account_name": {"name": "bk-op"}, "sid": "S-1-5-21-1-2-3-1110"}}]},
	{"at": "ad.groups[\"Backup Operators\"][].sam_account_name", "damage": "null", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": {"account_not_delegated": false, "domain": "example.com", "name": "bk-op", "object_class": "user", "sam_account_name": null, "sid": "S-1-5-21-1-2-3-1110"}}]},
	{"at": "ad.groups[\"Backup Operators\"][].sam_account_name", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Backup Operators/-", "value": {"account_not_delegated": false, "domain": "example.com", "name": "bk-op", "object_class": "user", "sam_account_name": 7, "sid": "S-1-5-21-1-2-3-1110"}}]},
	{"at": "ad.groups[\"Domain Admins\"][]", "damage": "blank", "rule": "AD.0002", "finding": "finding_r_ad_0002", "patch": [{"op": "add", "path": "/ad/groups/Domain Admins/-", "value": ""}]},
	{"at": "ad.groups[\"Domain Admins\"][]", "damage": "in a list", "rule": "AD.0002", "finding": "finding_r_ad_0002", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0", "value": [{"account_not_delegated": true, "domain": "example.com", "name": "da-admin", "object_class": "user", "sam_account_name": "da-admin", "sid": "S-1-5-21-1-2-3-1102"}]}]},
	{"at": "ad.groups[\"Domain Admins\"][]", "damage": "number", "rule": "AD.0002", "finding": "finding_r_ad_0002", "patch": [{"op": "add", "path": "/ad/groups/Domain Admins/-", "value": 7}]},
	{"at": "ad.groups[\"Domain Admins\"][]", "damage": "text", "rule": "AD.0002", "finding": "finding_r_ad_0002", "patch": [{"op": "add", "path": "/ad/groups/Domain Admins/-", "value": "unreadable"}]},
	{"at": "ad.groups[\"Domain Admins\"][].domain", "damage": "in a list", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0/domain", "value": ["example.com"]}]},
	{"at": "ad.groups[\"Domain Admins\"][].domain", "damage": "in an object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0/domain", "value": {"name": "example.com"}}]},
	{"at": "ad.groups[\"Domain Admins\"][].domain", "damage": "null", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0/domain", "value": null}]},
	{"at": "ad.groups[\"Domain Admins\"][].domain", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0/domain", "value": 7}]},
	{"at": "ad.groups[\"Domain Admins\"][].domain", "damage": "removed", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "remove", "path": "/ad/groups/Domain Admins/0/domain"}]},
	{"at": "ad.groups[\"Domain Admins\"][].object_class", "damage": "in a list", "rule": "AD.0002", "finding": "finding_r_ad_0002", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0/object_class", "value": ["user"]}]},
	{"at": "ad.groups[\"Domain Admins\"][].object_class", "damage": "in an object", "rule": "AD.0002", "finding": "finding_r_ad_0002", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0/object_class", "value": {"name": "user"}}]},
	{"at": "ad.groups[\"Domain Admins\"][].object_class", "damage": "null", "rule": "AD.0002", "finding": "finding_r_ad_0002", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0/object_class", "value": null}]},
	{"at": "ad.groups[\"Domain Admins\"][].object_class", "damage": "number", "rule": "AD.0002", "finding": "finding_r_ad_0002", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0/object_class", "value": 7}]},
	{"at": "ad.groups[\"Domain Admins\"][].object_class", "damage": "removed", "rule": "AD.0002", "finding": "finding_r_ad_0002", "patch": [{"op": "remove", "path": "/ad/groups/Domain Admins/0/object_class"}]},
	{"at": "ad.groups[\"Domain Admins\"][].sam_account_name", "damage": "in a list", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0/sam_account_name", "value": ["da-admin"]}]},
	{"at": "ad.groups[\"Domain Admins\"][].sam_account_name", "damage": "in an object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0/sam_account_name", "value": {"name": "da-admin"}}]},
	{"at": "ad.groups[\"Domain Admins\"][].sam_account_name", "damage": "null", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0/sam_account_name", "value": null}]},
	{"at": "ad.groups[\"Domain Admins\"][].sam_account_name", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0/sam_account_name", "value": 7}]},
	{"at": "ad.groups[\"Domain Admins\"][].sam_account_name", "damage": "removed", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "remove", "path": "/ad/groups/Domain Admins/0/sam_account_name"}]},
	{"at": "ad.groups[\"Domain Admins\"][].sid", "damage": "blank", "rule": "AD.0002", "finding": "finding_r_ad_0002", "patch": [{"op": "add", "path": "/ad/groups/Domain Admins/-", "value": {"account_not_delegated": true, "domain": "example.com", "name": "ea-admin", "object_class": "user", "sam_account_name": "ea-admin", "sid": ""}}]},
	{"at": "ad.groups[\"Domain Admins\"][].sid", "damage": "in a list", "rule": "AD.0002", "finding": "finding_r_ad_0002", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0/sid", "value": ["S-1-5-21-1-2-3-1102"]}]},
	{"at": "ad.groups[\"Domain Admins\"][].sid", "damage": "in an object", "rule": "AD.0002", "finding": "finding_r_ad_0002", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0/sid", "value": {"name": "S-1-5-21-1-2-3-1102"}}]},
	{"at": "ad.groups[\"Domain Admins\"][].sid", "damage": "null", "rule": "AD.0002", "finding": "finding_r_ad_0002", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0/sid", "value": null}]},
	{"at": "ad.groups[\"Domain Admins\"][].sid", "damage": "number", "rule": "AD.0002", "finding": "finding_r_ad_0002", "patch": [{"op": "replace", "path": "/ad/groups/Domain Admins/0/sid", "value": 7}]},
	{"at": "ad.groups[\"Domain Admins\"][].sid", "damage": "removed", "rule": "AD.0002", "finding": "finding_r_ad_0002", "patch": [{"op": "remove", "path": "/ad/groups/Domain Admins/0/sid"}]},
	{"at": "ad.groups[\"Enterprise Admins\"][]", "damage": "blank", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "add", "path": "/ad/groups/Enterprise Admins/-", "value": ""}]},
	{"at": "ad.groups[\"Enterprise Admins\"][]", "damage": "in a list", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0", "value": [{"account_not_delegated": true, "domain": "example.com", "name": "ea-admin", "object_class": "user", "sam_account_name": "ea-admin", "sid": "S-1-5-21-1-2-3-1101"}]}]},
	{"at": "ad.groups[\"Enterprise Admins\"][]", "damage": "number", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "add", "path": "/ad/groups/Enterprise Admins/-", "value": 7}]},
	{"at": "ad.groups[\"Enterprise Admins\"][]", "damage": "text", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "add", "path": "/ad/groups/Enterprise Admins/-", "value": "unreadable"}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].domain", "damage": "in a list", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0/domain", "value": ["example.com"]}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].domain", "damage": "in an object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0/domain", "value": {"name": "example.com"}}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].domain", "damage": "null", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0/domain", "value": null}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].domain", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0/domain", "value": 7}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].domain", "damage": "removed", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "remove", "path": "/ad/groups/Enterprise Admins/0/domain"}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].object_class", "damage": "blank", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "add", "path": "/ad/groups/Domain Admins/-", "value": {"account_not_delegated": true, "domain": "example.com", "name": "ea-admin", "object_class": "user", "sam_account_name": "ea-admin", "sid": "S-1-5-21-1-2-3-1101"}}, {"op": "replace", "path": "/ad/groups/Enterprise Admins/0/object_class", "value": ""}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].object_class", "damage": "in a list", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0/object_class", "value": ["user"]}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].object_class", "damage": "in an object", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0/object_class", "value": {"name": "user"}}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].object_class", "damage": "null", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0/object_class", "value": null}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].object_class", "damage": "number", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0/object_class", "value": 7}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].object_class", "damage": "removed", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "remove", "path": "/ad/groups/Enterprise Admins/0/object_class"}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].sam_account_name", "damage": "in a list", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0/sam_account_name", "value": ["ea-admin"]}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].sam_account_name", "damage": "in an object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0/sam_account_name", "value": {"name": "ea-admin"}}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].sam_account_name", "damage": "null", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0/sam_account_name", "value": null}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].sam_account_name", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0/sam_account_name", "value": 7}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].sam_account_name", "damage": "removed", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "remove", "path": "/ad/groups/Enterprise Admins/0/sam_account_name"}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].sid", "damage": "blank", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "add", "path": "/ad/groups/Domain Admins/-", "value": {"account_not_delegated": true, "domain": "example.com", "name": "ea-admin", "object_class": "user", "sam_account_name": "ea-admin", "sid": "S-1-5-21-1-2-3-1101"}}, {"op": "replace", "path": "/ad/groups/Enterprise Admins/0/sid", "value": ""}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].sid", "damage": "in a list", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0/sid", "value": ["S-1-5-21-1-2-3-1101"]}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].sid", "damage": "in an object", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0/sid", "value": {"name": "S-1-5-21-1-2-3-1101"}}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].sid", "damage": "null", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0/sid", "value": null}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].sid", "damage": "number", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Enterprise Admins/0/sid", "value": 7}]},
	{"at": "ad.groups[\"Enterprise Admins\"][].sid", "damage": "removed", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "remove", "path": "/ad/groups/Enterprise Admins/0/sid"}]},
	{"at": "ad.groups[\"Pre-Windows 2000 Compatible Access\"][]", "damage": "blank", "rule": "AD.0220", "finding": "finding_r_ad_0220", "patch": [{"op": "add", "path": "/ad/groups/Pre-Windows 2000 Compatible Access/-", "value": ""}]},
	{"at": "ad.groups[\"Pre-Windows 2000 Compatible Access\"][]", "damage": "in a list", "rule": "AD.0220", "finding": "finding_r_ad_0220", "patch": [{"op": "replace", "path": "/ad/groups/Pre-Windows 2000 Compatible Access/0", "value": [{"domain": "example.com", "name": "Authenticated Users", "object_class": "foreignSecurityPrincipal", "sam_account_name": "Authenticated Users", "sid": "S-1-5-11"}]}]},
	{"at": "ad.groups[\"Pre-Windows 2000 Compatible Access\"][]", "damage": "number", "rule": "AD.0220", "finding": "finding_r_ad_0220", "patch": [{"op": "add", "path": "/ad/groups/Pre-Windows 2000 Compatible Access/-", "value": 7}]},
	{"at": "ad.groups[\"Pre-Windows 2000 Compatible Access\"][]", "damage": "text", "rule": "AD.0220", "finding": "finding_r_ad_0220", "patch": [{"op": "add", "path": "/ad/groups/Pre-Windows 2000 Compatible Access/-", "value": "unreadable"}]},
	{"at": "ad.groups[\"Pre-Windows 2000 Compatible Access\"][].sid", "damage": "blank", "rule": "AD.0220", "finding": "finding_r_ad_0220", "patch": [{"op": "add", "path": "/ad/groups/Pre-Windows 2000 Compatible Access/-", "value": {"domain": "example.com", "name": "Everyone", "object_class": "foreignSecurityPrincipal", "sam_account_name": "Everyone", "sid": ""}}]},
	{"at": "ad.groups[\"Pre-Windows 2000 Compatible Access\"][].sid", "damage": "in a list", "rule": "AD.0220", "finding": "finding_r_ad_0220", "patch": [{"op": "replace", "path": "/ad/groups/Pre-Windows 2000 Compatible Access/0/sid", "value": ["S-1-5-11"]}]},
	{"at": "ad.groups[\"Pre-Windows 2000 Compatible Access\"][].sid", "damage": "in an object", "rule": "AD.0220", "finding": "finding_r_ad_0220", "patch": [{"op": "replace", "path": "/ad/groups/Pre-Windows 2000 Compatible Access/0/sid", "value": {"name": "S-1-5-11"}}]},
	{"at": "ad.groups[\"Pre-Windows 2000 Compatible Access\"][].sid", "damage": "null", "rule": "AD.0220", "finding": "finding_r_ad_0220", "patch": [{"op": "replace", "path": "/ad/groups/Pre-Windows 2000 Compatible Access/0/sid", "value": null}]},
	{"at": "ad.groups[\"Pre-Windows 2000 Compatible Access\"][].sid", "damage": "number", "rule": "AD.0220", "finding": "finding_r_ad_0220", "patch": [{"op": "replace", "path": "/ad/groups/Pre-Windows 2000 Compatible Access/0/sid", "value": 7}]},
	{"at": "ad.groups[\"Pre-Windows 2000 Compatible Access\"][].sid", "damage": "removed", "rule": "AD.0220", "finding": "finding_r_ad_0220", "patch": [{"op": "remove", "path": "/ad/groups/Pre-Windows 2000 Compatible Access/0/sid"}]},
	{"at": "ad.groups[\"Protected Users\"][]", "damage": "blank", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Protected Users/-", "value": ""}]},
	{"at": "ad.groups[\"Protected Users\"][]", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Protected Users/-", "value": 7}]},
	{"at": "ad.groups[\"Protected Users\"][]", "damage": "text", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Protected Users/-", "value": "unreadable"}]},
	{"at": "ad.groups[\"Schema Admins\"][]", "damage": "blank", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Schema Admins/-", "value": ""}]},
	{"at": "ad.groups[\"Schema Admins\"][]", "damage": "number", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Schema Admins/-", "value": 7}]},
	{"at": "ad.groups[\"Schema Admins\"][]", "damage": "object", "rule": "AD.0017", "finding": "finding_r_ad_0017", "patch": [{"op": "add", "path": "/ad/groups/Schema Admins/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "ad.groups[]", "damage": "as an object", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Administrators", "value": {"0": {"account_not_delegated": true, "domain": "example.com", "name": "ea-admin", "object_class": "user", "sam_account_name": "ea-admin", "sid": "S-1-5-21-1-2-3-1101"}}}]},
	{"at": "ad.groups[]", "damage": "blank", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "add", "path": "/ad/groups/zz_unreadable", "value": ""}]},
	{"at": "ad.groups[]", "damage": "empty object", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "add", "path": "/ad/groups/zz_unreadable", "value": {}}]},
	{"at": "ad.groups[]", "damage": "null", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "add", "path": "/ad/groups/zz_unreadable", "value": null}]},
	{"at": "ad.groups[]", "damage": "number", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "add", "path": "/ad/groups/zz_unreadable", "value": 7}]},
	{"at": "ad.groups[]", "damage": "object", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "add", "path": "/ad/groups/zz_unreadable", "value": {"name": "zz_unreadable"}}]},
	{"at": "ad.groups[]", "damage": "text", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "add", "path": "/ad/groups/zz_unreadable", "value": "unreadable"}]},
	{"at": "ad.groups[][]", "damage": "blank", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "add", "path": "/ad/groups/Account Operators/-", "value": ""}]},
	{"at": "ad.groups[][]", "damage": "in a list", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0", "value": [{"account_not_delegated": true, "domain": "example.com", "name": "ea-admin", "object_class": "user", "sam_account_name": "ea-admin", "sid": "S-1-5-21-1-2-3-1101"}]}]},
	{"at": "ad.groups[][]", "damage": "number", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "add", "path": "/ad/groups/Account Operators/-", "value": 7}]},
	{"at": "ad.groups[][]", "damage": "object", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "add", "path": "/ad/groups/Account Operators/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "ad.groups[][]", "damage": "text", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "add", "path": "/ad/groups/Administrators/-", "value": "unreadable"}]},
	{"at": "ad.groups[][].object_class", "damage": "in a list", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/object_class", "value": ["user"]}]},
	{"at": "ad.groups[][].object_class", "damage": "in an object", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/object_class", "value": {"name": "user"}}]},
	{"at": "ad.groups[][].object_class", "damage": "null", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/object_class", "value": null}]},
	{"at": "ad.groups[][].object_class", "damage": "number", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/object_class", "value": 7}]},
	{"at": "ad.groups[][].object_class", "damage": "removed", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "remove", "path": "/ad/groups/Administrators/0/object_class"}]},
	{"at": "ad.groups[][].sid", "damage": "blank", "rule": "AD.0004", "finding": "finding_r_ad_0004", "patch": [{"op": "replace", "path": "/ad/groups/Member Server Admins/0/sid", "value": ""}, {"op": "add", "path": "/ad/groups/Workstation Admins/-", "value": {"account_not_delegated": true, "domain": "example.com", "name": "srv-admin", "object_class": "user", "sam_account_name": "srv-admin", "sid": "S-1-5-21-1-2-3-1103"}}]},
	{"at": "ad.groups[][].sid", "damage": "in a list", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/sid", "value": ["S-1-5-21-1-2-3-1101"]}]},
	{"at": "ad.groups[][].sid", "damage": "in an object", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/sid", "value": {"name": "S-1-5-21-1-2-3-1101"}}]},
	{"at": "ad.groups[][].sid", "damage": "null", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/sid", "value": null}]},
	{"at": "ad.groups[][].sid", "damage": "number", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "replace", "path": "/ad/groups/Administrators/0/sid", "value": 7}]},
	{"at": "ad.groups[][].sid", "damage": "removed", "rule": "AD.0001", "finding": "finding_r_ad_0001", "patch": [{"op": "remove", "path": "/ad/groups/Administrators/0/sid"}]},
	{"at": "ad.sites", "damage": "text", "rule": "DS00.3230_AD", "finding": "finding_r_ds00_3230_ad", "patch": [{"op": "replace", "path": "/ad/sites", "value": "unreadable"}]},
	{"at": "ad.sites[]", "damage": "blank", "rule": "DS00.3230_AD", "finding": "finding_r_ds00_3230_ad", "patch": [{"op": "add", "path": "/ad/sites/-", "value": ""}]},
	{"at": "ad.sites[]", "damage": "in a list", "rule": "DS00.3230_AD", "finding": "finding_r_ds00_3230_ad", "patch": [{"op": "replace", "path": "/ad/sites", "value": [[{"name": "Site-A"}, {"name": "Site-B"}]]}]},
	{"at": "ad.sites[]", "damage": "number", "rule": "DS00.3230_AD", "finding": "finding_r_ds00_3230_ad", "patch": [{"op": "add", "path": "/ad/sites/-", "value": 7}]},
	{"at": "ad.sites[]", "damage": "text", "rule": "DS00.3230_AD", "finding": "finding_r_ds00_3230_ad", "patch": [{"op": "add", "path": "/ad/sites/-", "value": "unreadable"}]},
	{"at": "ad.trusts", "damage": "as an object", "rule": "DS00.7100_AD", "finding": "finding_r_ds00_7100_ad", "patch": [{"op": "replace", "path": "/ad/trusts", "value": {"0": {"direction": "BiDirectional", "name": "partner.example.net", "selective_authentication": true, "sid_filtering_enabled": true, "sid_history_disabled": true, "trust_type": "Forest"}}}]},
	{"at": "ad.trusts", "damage": "null", "rule": "DS00.7100_AD", "finding": "finding_r_ds00_7100_ad", "patch": [{"op": "replace", "path": "/ad/trusts", "value": null}]},
	{"at": "ad.trusts", "damage": "number", "rule": "DS00.7100_AD", "finding": "finding_r_ds00_7100_ad", "patch": [{"op": "replace", "path": "/ad/trusts", "value": 7}]},
	{"at": "ad.trusts", "damage": "text", "rule": "DS00.7100_AD", "finding": "finding_r_ds00_7100_ad", "patch": [{"op": "replace", "path": "/ad/trusts", "value": "unreadable"}]},
	{"at": "ad.trusts[]", "damage": "blank", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "add", "path": "/ad/trusts/-", "value": ""}]},
	{"at": "ad.trusts[]", "damage": "empty object", "rule": "DS00.7100_AD", "finding": "finding_r_ds00_7100_ad", "patch": [{"op": "add", "path": "/ad/trusts/-", "value": {}}]},
	{"at": "ad.trusts[]", "damage": "in a list", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "replace", "path": "/ad/trusts/0", "value": [{"direction": "BiDirectional", "name": "partner.example.net", "selective_authentication": true, "sid_filtering_enabled": true, "sid_history_disabled": true, "trust_type": "Forest"}]}]},
	{"at": "ad.trusts[]", "damage": "null", "rule": "DS00.7100_AD", "finding": "finding_r_ds00_7100_ad", "patch": [{"op": "add", "path": "/ad/trusts/-", "value": null}]},
	{"at": "ad.trusts[]", "damage": "number", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "add", "path": "/ad/trusts/-", "value": 7}]},
	{"at": "ad.trusts[]", "damage": "object", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "remove", "path": "/ad/trusts/0/direction"}, {"op": "replace", "path": "/ad/trusts/0/name", "value": "zz_unreadable"}, {"op": "remove", "path": "/ad/trusts/0/selective_authentication"}, {"op": "remove", "path": "/ad/trusts/0/sid_filtering_enabled"}, {"op": "remove", "path": "/ad/trusts/0/sid_history_disabled"}, {"op": "remove", "path": "/ad/trusts/0/trust_type"}]},
	{"at": "ad.trusts[]", "damage": "text", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "add", "path": "/ad/trusts/-", "value": "unreadable"}]},
	{"at": "ad.trusts[].direction", "damage": "blank", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "replace", "path": "/ad/trusts/0/direction", "value": ""}, {"op": "replace", "path": "/ad/trusts/0/sid_history_disabled", "value": false}]},
	{"at": "ad.trusts[].direction", "damage": "in a list", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "replace", "path": "/ad/trusts/0/direction", "value": ["BiDirectional"]}]},
	{"at": "ad.trusts[].direction", "damage": "in an object", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "replace", "path": "/ad/trusts/0/direction", "value": {"name": "BiDirectional"}}]},
	{"at": "ad.trusts[].direction", "damage": "null", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "replace", "path": "/ad/trusts/0/direction", "value": null}]},
	{"at": "ad.trusts[].direction", "damage": "number", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "replace", "path": "/ad/trusts/0/direction", "value": 7}]},
	{"at": "ad.trusts[].direction", "damage": "removed", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "remove", "path": "/ad/trusts/0/direction"}]},
	{"at": "ad.trusts[].name", "damage": "in a list", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "replace", "path": "/ad/trusts/0/name", "value": ["partner.example.net"]}]},
	{"at": "ad.trusts[].name", "damage": "in an object", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "replace", "path": "/ad/trusts/0/name", "value": {"name": "partner.example.net"}}]},
	{"at": "ad.trusts[].name", "damage": "null", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "replace", "path": "/ad/trusts/0/name", "value": null}]},
	{"at": "ad.trusts[].name", "damage": "number", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "replace", "path": "/ad/trusts/0/name", "value": 7}]},
	{"at": "ad.trusts[].name", "damage": "removed", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "remove", "path": "/ad/trusts/0/name"}]},
	{"at": "ad.trusts[].trust_type", "damage": "blank", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "replace", "path": "/ad/trusts/0/sid_history_disabled", "value": false}, {"op": "replace", "path": "/ad/trusts/0/trust_type", "value": ""}]},
	{"at": "ad.trusts[].trust_type", "damage": "in a list", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "replace", "path": "/ad/trusts/0/trust_type", "value": ["Forest"]}]},
	{"at": "ad.trusts[].trust_type", "damage": "in an object", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "replace", "path": "/ad/trusts/0/trust_type", "value": {"name": "Forest"}}]},
	{"at": "ad.trusts[].trust_type", "damage": "null", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "replace", "path": "/ad/trusts/0/trust_type", "value": null}]},
	{"at": "ad.trusts[].trust_type", "damage": "number", "rule": "AD.0190", "finding": "finding_r_ad_0190", "patch": [{"op": "replace", "path": "/ad/trusts/0/trust_type", "value": 7}]},
	{"at": "collection_status", "damage": "in a list", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/collection_status", "value": [{"computers_without_laps": "ok", "domain_controllers": "ok", "sites": "ok", "trusts": "ok", "unconstrained_delegation": "ok"}]}]},
	{"at": "collection_status", "damage": "null", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/collection_status", "value": null}]},
	{"at": "collection_status", "damage": "number", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/collection_status", "value": 7}]},
	{"at": "collection_status", "damage": "text", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/collection_status", "value": "unreadable"}]},
	{"at": "collection_status.domain_controllers", "damage": "in a list", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/collection_status/domain_controllers", "value": ["ok"]}]},
	{"at": "collection_status.domain_controllers", "damage": "in an object", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/collection_status/domain_controllers", "value": {"name": "ok"}}]},
	{"at": "collection_status.domain_controllers", "damage": "null", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/collection_status/domain_controllers", "value": null}]},
	{"at": "collection_status.domain_controllers", "damage": "number", "rule": "AD.0270", "finding": "finding_r_ad_0270", "patch": [{"op": "replace", "path": "/collection_status/domain_controllers", "value": 7}]},
	{"at": "collection_status.sites", "damage": "in a list", "rule": "DS00.3230_AD", "finding": "finding_r_ds00_3230_ad", "patch": [{"op": "replace", "path": "/collection_status/sites", "value": ["ok"]}]},
	{"at": "collection_status.sites", "damage": "in an object", "rule": "DS00.3230_AD", "finding": "finding_r_ds00_3230_ad", "patch": [{"op": "replace", "path": "/collection_status/sites", "value": {"name": "ok"}}]},
	{"at": "collection_status.sites", "damage": "number", "rule": "DS00.3230_AD", "finding": "finding_r_ds00_3230_ad", "patch": [{"op": "replace", "path": "/collection_status/sites", "value": 7}]},
	{"at": "collection_status.trusts", "damage": "in a list", "rule": "DS00.7100_AD", "finding": "finding_r_ds00_7100_ad", "patch": [{"op": "replace", "path": "/collection_status/trusts", "value": ["ok"]}]},
	{"at": "collection_status.trusts", "damage": "in an object", "rule": "DS00.7100_AD", "finding": "finding_r_ds00_7100_ad", "patch": [{"op": "replace", "path": "/collection_status/trusts", "value": {"name": "ok"}}]},
	{"at": "collection_status.trusts", "damage": "null", "rule": "DS00.7100_AD", "finding": "finding_r_ds00_7100_ad", "patch": [{"op": "replace", "path": "/collection_status/trusts", "value": null}]},
	{"at": "collection_status.trusts", "damage": "number", "rule": "DS00.7100_AD", "finding": "finding_r_ds00_7100_ad", "patch": [{"op": "replace", "path": "/collection_status/trusts", "value": 7}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		f := data.stig.active_directory_domain.core._judged(data.stig.active_directory_domain.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_2 if {
	every c in array.slice(_core_cases, 15, 30) {
		f := data.stig.active_directory_domain.core._judged(data.stig.active_directory_domain.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_3 if {
	every c in array.slice(_core_cases, 30, 45) {
		f := data.stig.active_directory_domain.core._judged(data.stig.active_directory_domain.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_4 if {
	every c in array.slice(_core_cases, 45, 60) {
		f := data.stig.active_directory_domain.core._judged(data.stig.active_directory_domain.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_5 if {
	every c in array.slice(_core_cases, 60, 75) {
		f := data.stig.active_directory_domain.core._judged(data.stig.active_directory_domain.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_6 if {
	every c in array.slice(_core_cases, 75, 90) {
		f := data.stig.active_directory_domain.core._judged(data.stig.active_directory_domain.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_7 if {
	every c in array.slice(_core_cases, 90, 105) {
		f := data.stig.active_directory_domain.core._judged(data.stig.active_directory_domain.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_8 if {
	every c in array.slice(_core_cases, 105, 120) {
		f := data.stig.active_directory_domain.core._judged(data.stig.active_directory_domain.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_9 if {
	every c in array.slice(_core_cases, 120, 135) {
		f := data.stig.active_directory_domain.core._judged(data.stig.active_directory_domain.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_10 if {
	every c in array.slice(_core_cases, 135, 150) {
		f := data.stig.active_directory_domain.core._judged(data.stig.active_directory_domain.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_11 if {
	every c in array.slice(_core_cases, 150, 165) {
		f := data.stig.active_directory_domain.core._judged(data.stig.active_directory_domain.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_12 if {
	every c in array.slice(_core_cases, 165, 180) {
		f := data.stig.active_directory_domain.core._judged(data.stig.active_directory_domain.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_13 if {
	every c in array.slice(_core_cases, 180, 195) {
		f := data.stig.active_directory_domain.core._judged(data.stig.active_directory_domain.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_14 if {
	every c in array.slice(_core_cases, 195, 210) {
		f := data.stig.active_directory_domain.core._judged(data.stig.active_directory_domain.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_15 if {
	every c in array.slice(_core_cases, 210, 225) {
		f := data.stig.active_directory_domain.core._judged(data.stig.active_directory_domain.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_16 if {
	every c in array.slice(_core_cases, 225, 240) {
		f := data.stig.active_directory_domain.core._judged(data.stig.active_directory_domain.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}
