package stig.f5_big_ip_tmos_fw_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"attest": {"afm_inbound_rules_match_ppsm_cal": true, "afm_rules_block_outbound_management_traffic": true, "afm_rules_filter_inbound_on_all_external_interfaces": true, "afm_rules_filter_on_packet_headers_and_attributes": true, "afm_rules_filter_outbound_on_all_internal_interfaces": true, "afm_rules_inspect_application_layer": true}, "bigip": {"afm": {"firewall_options": {"global_context": "reject", "virtual_server_self_ip_context": "drop"}, "policies": {"/Common/afm_enforced": {"rules": [{"classification_policy": "/Common/cp_unapproved", "name": "allow_https"}]}}}, "apm": {"access_profiles": {"/Common/ap_remote_access": {"agents": [{"message": "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only. By using this IS (which includes any device attached to this IS), you consent to the following conditions: -The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations. -At any time, the USG may inspect and seize data stored on this IS. -Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose. -This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy. -Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details.", "type": "message-box"}, {"server_type": "radius", "type": "aaa"}, {"cert_type": "user", "fallback": "deny", "type": "ocsp-auth"}, {"cert_type": "machine", "fallback": "deny", "type": "ocsp-auth"}, {"expressions": [{"acls": ["/Common/acl_vpn_users"]}], "type": "resource-assign"}], "httponly_cookie": "true", "inactivity_timeout": 900, "log_settings": ["/Common/default-log-setting"], "max_in_progress_sessions_per_ip": 10, "max_sessions_per_user": 1, "persistent_cookie": "false", "restrict_to_single_client_ip": "true", "secure_cookie": "true", "type": "all", "uses_connectivity_resources": true}}}, "dos": {"device_protection": {"network": {"dynamic_signatures": "enabled", "vectors": {"tcp-syn-flood": {"state": "mitigate"}, "udp-flood": {"state": "mitigate"}}}}}, "ltm": {"pools": {"/Common/pool_syslog": {"queue_on_connection_limit": "enabled"}}}, "net": {"vlans": {"/Common/internal": {"auto_lasthop": "disabled", "source_checking": "enabled"}}}, "security_log": {"global_network": {"dos_publishers": {"dns": "/Common/pub_remote_hsl", "network": "/Common/pub_remote_hsl"}, "log_acl_match_accept": "enabled", "log_acl_match_drop": "enabled", "log_acl_match_reject": "enabled"}}, "sys": {"log_config": {"hsl_destinations": {"/Common/hsl_remote": {"pool_name": "/Common/pool_syslog", "protocol": "tcp"}}}, "log_destinations": {"/Common/hsl_remote": {"type": "remote-high-speed-log"}}, "log_publishers": {"/Common/pub_remote_hsl": {"destinations": ["/Common/hsl_remote"]}}}}, "site": {"dos_families": ["network"], "internal_vlans": ["/Common/internal"], "vpn_access_profiles": ["/Common/ap_remote_access"], "vpn_terminated_on_bigip": true}}

_core_cases := [
	{"at": "bigip.afm", "damage": "in a list", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/afm", "value": [{"firewall_options": {"global_context": "reject", "virtual_server_self_ip_context": "drop"}, "policies": {"/Common/afm_enforced": {"rules": [{"classification_policy": "/Common/cp_unapproved", "name": "allow_https"}]}}}]}]},
	{"at": "bigip.afm", "damage": "null", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/afm", "value": null}]},
	{"at": "bigip.afm", "damage": "number", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/afm", "value": 7}]},
	{"at": "bigip.afm", "damage": "text", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/afm", "value": "unreadable"}]},
	{"at": "bigip.afm.policies", "damage": "in a list", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/afm/policies", "value": [{"/Common/afm_enforced": {"rules": [{"classification_policy": "/Common/cp_unapproved", "name": "allow_https"}]}}]}]},
	{"at": "bigip.afm.policies", "damage": "null", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/afm/policies", "value": null}]},
	{"at": "bigip.afm.policies", "damage": "number", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/afm/policies", "value": 7}]},
	{"at": "bigip.afm.policies", "damage": "text", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/afm/policies", "value": "unreadable"}]},
	{"at": "bigip.afm.policies[]", "damage": "blank", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/afm/policies/zz_unreadable", "value": ""}]},
	{"at": "bigip.afm.policies[]", "damage": "empty object", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/afm/policies/zz_unreadable", "value": {}}]},
	{"at": "bigip.afm.policies[]", "damage": "in a list", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/afm/policies/~1Common~1afm_enforced", "value": [{"rules": [{"classification_policy": "/Common/cp_unapproved", "name": "allow_https"}]}]}]},
	{"at": "bigip.afm.policies[]", "damage": "null", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/afm/policies/zz_unreadable", "value": null}]},
	{"at": "bigip.afm.policies[]", "damage": "number", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/afm/policies/zz_unreadable", "value": 7}]},
	{"at": "bigip.afm.policies[]", "damage": "text", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/afm/policies/zz_unreadable", "value": "unreadable"}]},
	{"at": "bigip.afm.policies[].rules", "damage": "as an object", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/afm/policies/~1Common~1afm_enforced/rules", "value": {"0": {"classification_policy": "/Common/cp_unapproved", "name": "allow_https"}}}]},
	{"at": "bigip.afm.policies[].rules", "damage": "null", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/afm/policies/~1Common~1afm_enforced/rules", "value": null}]},
	{"at": "bigip.afm.policies[].rules", "damage": "number", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/afm/policies/~1Common~1afm_enforced/rules", "value": 7}]},
	{"at": "bigip.afm.policies[].rules", "damage": "text", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/afm/policies/~1Common~1afm_enforced/rules", "value": "unreadable"}]},
	{"at": "bigip.afm.policies[].rules[]", "damage": "blank", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/afm/policies/~1Common~1afm_enforced/rules/-", "value": ""}]},
	{"at": "bigip.afm.policies[].rules[]", "damage": "empty object", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/afm/policies/~1Common~1afm_enforced/rules/-", "value": {}}]},
	{"at": "bigip.afm.policies[].rules[]", "damage": "in a list", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/afm/policies/~1Common~1afm_enforced/rules/0", "value": [{"classification_policy": "/Common/cp_unapproved", "name": "allow_https"}]}]},
	{"at": "bigip.afm.policies[].rules[]", "damage": "null", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/afm/policies/~1Common~1afm_enforced/rules/-", "value": null}]},
	{"at": "bigip.afm.policies[].rules[]", "damage": "number", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/afm/policies/~1Common~1afm_enforced/rules/-", "value": 7}]},
	{"at": "bigip.afm.policies[].rules[]", "damage": "text", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/afm/policies/~1Common~1afm_enforced/rules/-", "value": "unreadable"}]},
	{"at": "bigip.apm.access_profiles[]", "damage": "blank", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/zz_unreadable", "value": ""}]},
	{"at": "bigip.apm.access_profiles[]", "damage": "empty object", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/zz_unreadable", "value": {}}]},
	{"at": "bigip.apm.access_profiles[]", "damage": "null", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/zz_unreadable", "value": null}]},
	{"at": "bigip.apm.access_profiles[]", "damage": "number", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/zz_unreadable", "value": 7}]},
	{"at": "bigip.apm.access_profiles[]", "damage": "text", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/zz_unreadable", "value": "unreadable"}]},
	{"at": "bigip.apm.access_profiles[].agents[]", "damage": "blank", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/-", "value": ""}]},
	{"at": "bigip.apm.access_profiles[].agents[]", "damage": "empty object", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/-", "value": {}}]},
	{"at": "bigip.apm.access_profiles[].agents[]", "damage": "in a list", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/0", "value": [{"message": "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only. By using this IS (which includes any device attached to this IS), you consent to the following conditions: -The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations. -At any time, the USG may inspect and seize data stored on this IS. -Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose. -This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy. -Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details.", "type": "message-box"}]}]},
	{"at": "bigip.apm.access_profiles[].agents[]", "damage": "null", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/-", "value": null}]},
	{"at": "bigip.apm.access_profiles[].agents[]", "damage": "number", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/-", "value": 7}]},
	{"at": "bigip.apm.access_profiles[].agents[]", "damage": "text", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/-", "value": "unreadable"}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions", "damage": "as an object", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions", "value": {"0": {"acls": ["/Common/acl_vpn_users"]}}}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[]", "damage": "blank", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/-", "value": ""}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[]", "damage": "empty object", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/-", "value": {}}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[]", "damage": "null", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/-", "value": null}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[]", "damage": "number", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/-", "value": 7}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[]", "damage": "text", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/-", "value": "unreadable"}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls", "damage": "as an object", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls", "value": {"0": "/Common/acl_vpn_users"}}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls", "damage": "text", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls", "value": "unreadable"}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls[]", "damage": "blank", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls/-", "value": ""}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls[]", "damage": "blank rows", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls/0", "value": ""}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls[]", "damage": "empty object", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls/-", "value": {}}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls[]", "damage": "in a list", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls/0", "value": ["/Common/acl_vpn_users"]}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls[]", "damage": "null", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls/-", "value": null}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls[]", "damage": "number", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls/-", "value": 7}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls[]", "damage": "object", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "bigip.apm.access_profiles[].agents[].type", "damage": "in a list", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/0/type", "value": ["message-box"]}]},
	{"at": "bigip.apm.access_profiles[].agents[].type", "damage": "in an object", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/0/type", "value": {"name": "message-box"}}]},
	{"at": "bigip.apm.access_profiles[].agents[].type", "damage": "null", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/0/type", "value": null}]},
	{"at": "bigip.apm.access_profiles[].agents[].type", "damage": "number", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/0/type", "value": 7}]},
	{"at": "bigip.apm.access_profiles[].agents[].type", "damage": "removed", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "remove", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/0/type"}]},
	{"at": "bigip.dos.device_protection[]", "damage": "blank", "rule": "F5BI-FW-300017", "finding": "finding_r_f5bi_fw_300017", "patch": [{"op": "add", "path": "/bigip/dos/device_protection/zz_unreadable", "value": ""}]},
	{"at": "bigip.dos.device_protection[]", "damage": "empty object", "rule": "F5BI-FW-300017", "finding": "finding_r_f5bi_fw_300017", "patch": [{"op": "add", "path": "/bigip/dos/device_protection/zz_unreadable", "value": {}}]},
	{"at": "bigip.dos.device_protection[]", "damage": "null", "rule": "F5BI-FW-300017", "finding": "finding_r_f5bi_fw_300017", "patch": [{"op": "add", "path": "/bigip/dos/device_protection/zz_unreadable", "value": null}]},
	{"at": "bigip.dos.device_protection[]", "damage": "number", "rule": "F5BI-FW-300017", "finding": "finding_r_f5bi_fw_300017", "patch": [{"op": "add", "path": "/bigip/dos/device_protection/zz_unreadable", "value": 7}]},
	{"at": "bigip.dos.device_protection[]", "damage": "text", "rule": "F5BI-FW-300017", "finding": "finding_r_f5bi_fw_300017", "patch": [{"op": "add", "path": "/bigip/dos/device_protection/zz_unreadable", "value": "unreadable"}]},
	{"at": "bigip.ltm.pools[]", "damage": "blank", "rule": "F5BI-FW-300012", "finding": "finding_r_f5bi_fw_300012", "patch": [{"op": "add", "path": "/bigip/ltm/pools/zz_unreadable", "value": ""}]},
	{"at": "bigip.ltm.pools[]", "damage": "empty object", "rule": "F5BI-FW-300012", "finding": "finding_r_f5bi_fw_300012", "patch": [{"op": "add", "path": "/bigip/ltm/pools/zz_unreadable", "value": {}}]},
	{"at": "bigip.ltm.pools[]", "damage": "null", "rule": "F5BI-FW-300012", "finding": "finding_r_f5bi_fw_300012", "patch": [{"op": "add", "path": "/bigip/ltm/pools/zz_unreadable", "value": null}]},
	{"at": "bigip.ltm.pools[]", "damage": "number", "rule": "F5BI-FW-300012", "finding": "finding_r_f5bi_fw_300012", "patch": [{"op": "add", "path": "/bigip/ltm/pools/zz_unreadable", "value": 7}]},
	{"at": "bigip.ltm.pools[]", "damage": "text", "rule": "F5BI-FW-300012", "finding": "finding_r_f5bi_fw_300012", "patch": [{"op": "add", "path": "/bigip/ltm/pools/zz_unreadable", "value": "unreadable"}]},
	{"at": "bigip.net.vlans[]", "damage": "blank", "rule": "F5BI-FW-300015", "finding": "finding_r_f5bi_fw_300015", "patch": [{"op": "add", "path": "/bigip/net/vlans/zz_unreadable", "value": ""}]},
	{"at": "bigip.net.vlans[]", "damage": "empty object", "rule": "F5BI-FW-300015", "finding": "finding_r_f5bi_fw_300015", "patch": [{"op": "add", "path": "/bigip/net/vlans/zz_unreadable", "value": {}}]},
	{"at": "bigip.net.vlans[]", "damage": "null", "rule": "F5BI-FW-300015", "finding": "finding_r_f5bi_fw_300015", "patch": [{"op": "add", "path": "/bigip/net/vlans/zz_unreadable", "value": null}]},
	{"at": "bigip.net.vlans[]", "damage": "number", "rule": "F5BI-FW-300015", "finding": "finding_r_f5bi_fw_300015", "patch": [{"op": "add", "path": "/bigip/net/vlans/zz_unreadable", "value": 7}]},
	{"at": "bigip.net.vlans[]", "damage": "text", "rule": "F5BI-FW-300015", "finding": "finding_r_f5bi_fw_300015", "patch": [{"op": "add", "path": "/bigip/net/vlans/zz_unreadable", "value": "unreadable"}]},
	{"at": "bigip.sys.log_config.hsl_destinations[].pool_name", "damage": "in a list", "rule": "F5BI-FW-300012", "finding": "finding_r_f5bi_fw_300012", "patch": [{"op": "replace", "path": "/bigip/sys/log_config/hsl_destinations/~1Common~1hsl_remote/pool_name", "value": ["/Common/pool_syslog"]}]},
	{"at": "bigip.sys.log_destinations[]", "damage": "blank", "rule": "F5BI-FW-300021", "finding": "finding_r_f5bi_fw_300021", "patch": [{"op": "add", "path": "/bigip/sys/log_destinations/zz_unreadable", "value": ""}]},
	{"at": "bigip.sys.log_destinations[]", "damage": "empty object", "rule": "F5BI-FW-300021", "finding": "finding_r_f5bi_fw_300021", "patch": [{"op": "add", "path": "/bigip/sys/log_destinations/zz_unreadable", "value": {}}]},
	{"at": "bigip.sys.log_destinations[]", "damage": "null", "rule": "F5BI-FW-300021", "finding": "finding_r_f5bi_fw_300021", "patch": [{"op": "add", "path": "/bigip/sys/log_destinations/zz_unreadable", "value": null}]},
	{"at": "bigip.sys.log_destinations[]", "damage": "number", "rule": "F5BI-FW-300021", "finding": "finding_r_f5bi_fw_300021", "patch": [{"op": "add", "path": "/bigip/sys/log_destinations/zz_unreadable", "value": 7}]},
	{"at": "bigip.sys.log_destinations[]", "damage": "text", "rule": "F5BI-FW-300021", "finding": "finding_r_f5bi_fw_300021", "patch": [{"op": "add", "path": "/bigip/sys/log_destinations/zz_unreadable", "value": "unreadable"}]},
	{"at": "bigip.sys.log_publishers[]", "damage": "blank", "rule": "F5BI-FW-300021", "finding": "finding_r_f5bi_fw_300021", "patch": [{"op": "add", "path": "/bigip/sys/log_publishers/zz_unreadable", "value": ""}]},
	{"at": "bigip.sys.log_publishers[]", "damage": "empty object", "rule": "F5BI-FW-300021", "finding": "finding_r_f5bi_fw_300021", "patch": [{"op": "add", "path": "/bigip/sys/log_publishers/zz_unreadable", "value": {}}]},
	{"at": "bigip.sys.log_publishers[]", "damage": "null", "rule": "F5BI-FW-300021", "finding": "finding_r_f5bi_fw_300021", "patch": [{"op": "add", "path": "/bigip/sys/log_publishers/zz_unreadable", "value": null}]},
	{"at": "bigip.sys.log_publishers[]", "damage": "number", "rule": "F5BI-FW-300021", "finding": "finding_r_f5bi_fw_300021", "patch": [{"op": "add", "path": "/bigip/sys/log_publishers/zz_unreadable", "value": 7}]},
	{"at": "bigip.sys.log_publishers[]", "damage": "text", "rule": "F5BI-FW-300021", "finding": "finding_r_f5bi_fw_300021", "patch": [{"op": "add", "path": "/bigip/sys/log_publishers/zz_unreadable", "value": "unreadable"}]},
	{"at": "bigip.sys.log_publishers[].destinations", "damage": "as an object", "rule": "F5BI-FW-300021", "finding": "finding_r_f5bi_fw_300021", "patch": [{"op": "replace", "path": "/bigip/sys/log_publishers/~1Common~1pub_remote_hsl/destinations", "value": {"0": "/Common/hsl_remote"}}]},
	{"at": "bigip.sys.log_publishers[].destinations[]", "damage": "blank", "rule": "F5BI-FW-300021", "finding": "finding_r_f5bi_fw_300021", "patch": [{"op": "add", "path": "/bigip/sys/log_publishers/~1Common~1pub_remote_hsl/destinations/-", "value": ""}]},
	{"at": "bigip.sys.log_publishers[].destinations[]", "damage": "empty object", "rule": "F5BI-FW-300021", "finding": "finding_r_f5bi_fw_300021", "patch": [{"op": "add", "path": "/bigip/sys/log_publishers/~1Common~1pub_remote_hsl/destinations/-", "value": {}}]},
	{"at": "bigip.sys.log_publishers[].destinations[]", "damage": "null", "rule": "F5BI-FW-300021", "finding": "finding_r_f5bi_fw_300021", "patch": [{"op": "add", "path": "/bigip/sys/log_publishers/~1Common~1pub_remote_hsl/destinations/-", "value": null}]},
	{"at": "bigip.sys.log_publishers[].destinations[]", "damage": "number", "rule": "F5BI-FW-300021", "finding": "finding_r_f5bi_fw_300021", "patch": [{"op": "add", "path": "/bigip/sys/log_publishers/~1Common~1pub_remote_hsl/destinations/-", "value": 7}]},
	{"at": "bigip.sys.log_publishers[].destinations[]", "damage": "object", "rule": "F5BI-FW-300021", "finding": "finding_r_f5bi_fw_300021", "patch": [{"op": "add", "path": "/bigip/sys/log_publishers/~1Common~1pub_remote_hsl/destinations/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "site.dos_families[]", "damage": "in a list", "rule": "F5BI-FW-300017", "finding": "finding_r_f5bi_fw_300017", "patch": [{"op": "replace", "path": "/site/dos_families/0", "value": ["network"]}]},
	{"at": "site.internal_vlans[]", "damage": "in a list", "rule": "F5BI-FW-300015", "finding": "finding_r_f5bi_fw_300015", "patch": [{"op": "replace", "path": "/site/internal_vlans/0", "value": ["/Common/internal"]}]},
	{"at": "site.vpn_access_profiles[]", "damage": "in a list", "rule": "F5BI-FW-300001", "finding": "finding_r_f5bi_fw_300001", "patch": [{"op": "replace", "path": "/site/vpn_access_profiles/0", "value": ["/Common/ap_remote_access"]}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		f := data.stig.f5_big_ip_tmos_fw.core._judged(data.stig.f5_big_ip_tmos_fw.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_2 if {
	every c in array.slice(_core_cases, 15, 30) {
		f := data.stig.f5_big_ip_tmos_fw.core._judged(data.stig.f5_big_ip_tmos_fw.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_3 if {
	every c in array.slice(_core_cases, 30, 45) {
		f := data.stig.f5_big_ip_tmos_fw.core._judged(data.stig.f5_big_ip_tmos_fw.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_4 if {
	every c in array.slice(_core_cases, 45, 60) {
		f := data.stig.f5_big_ip_tmos_fw.core._judged(data.stig.f5_big_ip_tmos_fw.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_5 if {
	every c in array.slice(_core_cases, 60, 75) {
		f := data.stig.f5_big_ip_tmos_fw.core._judged(data.stig.f5_big_ip_tmos_fw.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_6 if {
	every c in array.slice(_core_cases, 75, 90) {
		f := data.stig.f5_big_ip_tmos_fw.core._judged(data.stig.f5_big_ip_tmos_fw.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}
