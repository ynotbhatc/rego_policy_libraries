package stig.f5_big_ip_tmos_alg_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"attest": {"access_profiles_identify_endpoint_devices": true, "afm_rules_detect_unapproved_network_services": true, "afm_rules_enforce_approved_authorizations": true, "asm_http_compliance_criteria_appropriate": true, "asm_parameters_validate_all_inputs": true, "client_ssl_ciphers_nsa_approved_for_nss": true, "client_ssl_profiles_use_fips_validated_ciphers": true}, "bigip": {"afm": {"active_policies": {"global": {"policy_type": "enforced"}}, "policies": {"/Common/afm_enforced": {"rules": [{"classification_policy": "/Common/cp_unapproved", "name": "classify"}]}}}, "apm": {"access_profiles": {"/Common/ap_remote_access": {"agents": [{"message": "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only. By using this IS (which includes any device attached to this IS), you consent to the following conditions: -The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations. -At any time, the USG may inspect and seize data stored on this IS. -Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose. -This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy. -Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details.", "type": "message-box"}, {"server_type": "radius", "type": "aaa"}, {"cert_type": "user", "fallback": "deny", "type": "ocsp-auth"}, {"cert_type": "machine", "fallback": "deny", "type": "ocsp-auth"}, {"expressions": [{"acls": ["/Common/acl_vpn_users"]}], "type": "resource-assign"}], "httponly_cookie": "true", "inactivity_timeout": 900, "log_settings": ["/Common/default-log-setting"], "max_in_progress_sessions_per_ip": 10, "max_sessions_per_user": 1, "persistent_cookie": "false", "restrict_to_single_client_ip": "true", "secure_cookie": "true", "type": "all", "uses_connectivity_resources": true}}, "connectivity_profiles": {"/Common/cp_vpn": {"windows_always_connected_mode": "true", "windows_machine_tunnel_service": "true"}}, "log_settings": {"/Common/default-log-setting": {"access_system_logs": "enabled", "levels": {"access_control": "notice", "access_per_request": "notice", "secure_web_gateway": "notice", "sso": "notice"}}}, "network_access": {"/Common/na_vpn": {"split_tunneling": "false"}}}, "asm": {"policies": {"/Common/asm_app": {"attack_types": {"Buffer Overflow": {"blocking_enforced": 40, "signatures": 40}, "LDAP Injection": {"blocking_enforced": 40, "signatures": 40}, "SQL-Injection": {"blocking_enforced": 40, "signatures": 40}, "Server Side Code Injection": {"blocking_enforced": 40, "signatures": 40}, "XPath Injection": {"blocking_enforced": 40, "signatures": 40}}, "enforcement_mode": "blocking", "http_protocol_compliance": "enabled"}}}, "dos": {"device_protection": {"network": {"dynamic_signatures": "enabled", "vectors": {"tcp-syn-flood": {"state": "mitigate"}, "udp-flood": {"state": "mitigate"}}}}}, "ltm": {"client_ssl_profiles": {"/Common/clientssl_dod": {"ciphers": "ECDHE+AES-GCM", "options": ["no-sslv3", "no-tlsv1", "no-tlsv1.1", "no-dtls"]}}, "ftp_profiles": {"/Common/ftp_sec": {"protocol_security": "enabled"}}, "smtp_profiles": {"/Common/smtp_sec": {"protocol_security": "enabled"}}, "virtual_servers": {"/Common/vs_ftp": {"asm_policy": "/Common/asm_app", "client_ssl_profiles": ["/Common/clientssl_dod"], "ftp_profile": "/Common/ftp_sec", "ip_protocol": "tcp", "port": 443, "protocol_inspection_profile": "/Common/pi_default", "smtp_profile": "/Common/smtp_sec"}, "/Common/vs_https": {"asm_policy": "/Common/asm_app", "client_ssl_profiles": ["/Common/clientssl_dod"], "ftp_profile": "/Common/ftp_sec", "ip_protocol": "tcp", "port": 443, "protocol_inspection_profile": "/Common/pi_default", "smtp_profile": "/Common/smtp_sec"}, "/Common/vs_smtp": {"asm_policy": "/Common/asm_app", "client_ssl_profiles": ["/Common/clientssl_dod"], "ftp_profile": "/Common/ftp_sec", "ip_protocol": "tcp", "port": 443, "protocol_inspection_profile": "/Common/pi_default", "smtp_profile": "/Common/smtp_sec"}}}, "security_log": {"global_network": {"classification_publisher": "/Common/pub_remote_hsl"}}, "sys": {"httpd": {"auth_pam_validate_ip": "on"}, "live_update": {"/Common/asm-sigs": {"installation": "realtime"}}, "software_update": {"auto_check": "enabled"}}}, "collection_status": {"apm_access_profiles": "ok", "virtual_servers": "ok"}, "site": {"dos_families": ["network"], "ftp_virtual_servers": ["/Common/vs_ftp"], "http_virtual_servers": ["/Common/vs_https"], "ppsm_approved_ports": [443], "remote_access_virtual_servers": ["/Common/vs_https"], "roles": {"content_filtering": true, "ftp_proxy": true, "http_proxy": true, "pki_user_auth": true, "remote_access": true, "smtp_proxy": true, "tls_intermediary": true, "user_access_control": true}, "smtp_virtual_servers": ["/Common/vs_smtp"]}}

_core_cases := [
	{"at": "bigip.afm.policies[]", "damage": "blank", "rule": "F5BI-AP-300068", "patch": [{"op": "add", "path": "/bigip/afm/policies/zz_unreadable", "value": ""}]},
	{"at": "bigip.afm.policies[]", "damage": "empty object", "rule": "F5BI-AP-300068", "patch": [{"op": "add", "path": "/bigip/afm/policies/zz_unreadable", "value": {}}]},
	{"at": "bigip.afm.policies[]", "damage": "null", "rule": "F5BI-AP-300068", "patch": [{"op": "add", "path": "/bigip/afm/policies/zz_unreadable", "value": null}]},
	{"at": "bigip.afm.policies[]", "damage": "number", "rule": "F5BI-AP-300068", "patch": [{"op": "add", "path": "/bigip/afm/policies/zz_unreadable", "value": 7}]},
	{"at": "bigip.afm.policies[]", "damage": "text", "rule": "F5BI-AP-300068", "patch": [{"op": "add", "path": "/bigip/afm/policies/zz_unreadable", "value": "unreadable"}]},
	{"at": "bigip.afm.policies[].rules", "damage": "as an object", "rule": "F5BI-AP-300068", "patch": [{"op": "replace", "path": "/bigip/afm/policies/~1Common~1afm_enforced/rules", "value": {"0": {"classification_policy": "/Common/cp_unapproved", "name": "classify"}}}]},
	{"at": "bigip.afm.policies[].rules[]", "damage": "blank", "rule": "F5BI-AP-300068", "patch": [{"op": "add", "path": "/bigip/afm/policies/~1Common~1afm_enforced/rules/-", "value": ""}]},
	{"at": "bigip.afm.policies[].rules[]", "damage": "empty object", "rule": "F5BI-AP-300068", "patch": [{"op": "add", "path": "/bigip/afm/policies/~1Common~1afm_enforced/rules/-", "value": {}}]},
	{"at": "bigip.afm.policies[].rules[]", "damage": "null", "rule": "F5BI-AP-300068", "patch": [{"op": "add", "path": "/bigip/afm/policies/~1Common~1afm_enforced/rules/-", "value": null}]},
	{"at": "bigip.afm.policies[].rules[]", "damage": "number", "rule": "F5BI-AP-300068", "patch": [{"op": "add", "path": "/bigip/afm/policies/~1Common~1afm_enforced/rules/-", "value": 7}]},
	{"at": "bigip.afm.policies[].rules[]", "damage": "text", "rule": "F5BI-AP-300068", "patch": [{"op": "add", "path": "/bigip/afm/policies/~1Common~1afm_enforced/rules/-", "value": "unreadable"}]},
	{"at": "bigip.apm.access_profiles[].agents", "damage": "as an object", "rule": "F5BI-AP-300015", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents", "value": {"0": {"message": "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only. By using this IS (which includes any device attached to this IS), you consent to the following conditions: -The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations. -At any time, the USG may inspect and seize data stored on this IS. -Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose. -This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy. -Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details.", "type": "message-box"}}}]},
	{"at": "bigip.apm.access_profiles[].agents[]", "damage": "blank", "rule": "F5BI-AP-300015", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/-", "value": ""}]},
	{"at": "bigip.apm.access_profiles[].agents[]", "damage": "empty object", "rule": "F5BI-AP-300015", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/-", "value": {}}]},
	{"at": "bigip.apm.access_profiles[].agents[]", "damage": "in a list", "rule": "F5BI-AP-300047", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/0", "value": [{"message": "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only. By using this IS (which includes any device attached to this IS), you consent to the following conditions: -The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations. -At any time, the USG may inspect and seize data stored on this IS. -Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose. -This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy. -Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details.", "type": "message-box"}]}]},
	{"at": "bigip.apm.access_profiles[].agents[]", "damage": "null", "rule": "F5BI-AP-300015", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/-", "value": null}]},
	{"at": "bigip.apm.access_profiles[].agents[]", "damage": "number", "rule": "F5BI-AP-300015", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/-", "value": 7}]},
	{"at": "bigip.apm.access_profiles[].agents[]", "damage": "text", "rule": "F5BI-AP-300015", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/-", "value": "unreadable"}]},
	{"at": "bigip.apm.access_profiles[].agents[].cert_type", "damage": "in a list", "rule": "F5BI-AP-300052", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/2/cert_type", "value": ["user"]}]},
	{"at": "bigip.apm.access_profiles[].agents[].cert_type", "damage": "in an object", "rule": "F5BI-AP-300052", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/2/cert_type", "value": {"name": "user"}}]},
	{"at": "bigip.apm.access_profiles[].agents[].cert_type", "damage": "null", "rule": "F5BI-AP-300052", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/2/cert_type", "value": null}]},
	{"at": "bigip.apm.access_profiles[].agents[].cert_type", "damage": "number", "rule": "F5BI-AP-300052", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/2/cert_type", "value": 7}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions", "damage": "as an object", "rule": "F5BI-AP-300012", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions", "value": {"0": {"acls": ["/Common/acl_vpn_users"]}}}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls", "damage": "as an object", "rule": "F5BI-AP-300012", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls", "value": {"0": "/Common/acl_vpn_users"}}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls", "damage": "text", "rule": "F5BI-AP-300012", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls", "value": "unreadable"}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls[]", "damage": "blank", "rule": "F5BI-AP-300012", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls/-", "value": ""}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls[]", "damage": "empty object", "rule": "F5BI-AP-300012", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls/-", "value": {}}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls[]", "damage": "in a list", "rule": "F5BI-AP-300012", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls/0", "value": ["/Common/acl_vpn_users"]}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls[]", "damage": "null", "rule": "F5BI-AP-300012", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls/-", "value": null}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls[]", "damage": "number", "rule": "F5BI-AP-300012", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls/-", "value": 7}]},
	{"at": "bigip.apm.access_profiles[].agents[].expressions[].acls[]", "damage": "object", "rule": "F5BI-AP-300012", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/4/expressions/0/acls/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "bigip.apm.access_profiles[].agents[].type", "damage": "blank", "rule": "F5BI-AP-300155", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents", "value": [{"type": ""}]}]},
	{"at": "bigip.apm.access_profiles[].agents[].type", "damage": "in a list", "rule": "F5BI-AP-300012", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/0/type", "value": ["message-box"]}]},
	{"at": "bigip.apm.access_profiles[].agents[].type", "damage": "in an object", "rule": "F5BI-AP-300012", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/0/type", "value": {"name": "message-box"}}]},
	{"at": "bigip.apm.access_profiles[].agents[].type", "damage": "null", "rule": "F5BI-AP-300012", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/0/type", "value": null}]},
	{"at": "bigip.apm.access_profiles[].agents[].type", "damage": "number", "rule": "F5BI-AP-300012", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/0/type", "value": 7}]},
	{"at": "bigip.apm.access_profiles[].agents[].type", "damage": "removed", "rule": "F5BI-AP-300047", "patch": [{"op": "remove", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/agents/0/type"}]},
	{"at": "bigip.apm.access_profiles[].httponly_cookie", "damage": "in a list", "rule": "F5BI-AP-300151", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/httponly_cookie", "value": ["true"]}]},
	{"at": "bigip.apm.access_profiles[].httponly_cookie", "damage": "in an object", "rule": "F5BI-AP-300151", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/httponly_cookie", "value": {"name": "true"}}]},
	{"at": "bigip.apm.access_profiles[].httponly_cookie", "damage": "null", "rule": "F5BI-AP-300151", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/httponly_cookie", "value": null}]},
	{"at": "bigip.apm.access_profiles[].httponly_cookie", "damage": "number", "rule": "F5BI-AP-300151", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/httponly_cookie", "value": 7}]},
	{"at": "bigip.apm.access_profiles[].httponly_cookie", "damage": "removed", "rule": "F5BI-AP-300151", "patch": [{"op": "remove", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/httponly_cookie"}]},
	{"at": "bigip.apm.access_profiles[].log_settings", "damage": "as an object", "rule": "F5BI-AP-300018", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/log_settings", "value": {"0": "/Common/default-log-setting"}}]},
	{"at": "bigip.apm.access_profiles[].log_settings[]", "damage": "blank", "rule": "F5BI-AP-300018", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/log_settings/-", "value": ""}]},
	{"at": "bigip.apm.access_profiles[].log_settings[]", "damage": "empty object", "rule": "F5BI-AP-300018", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/log_settings/-", "value": {}}]},
	{"at": "bigip.apm.access_profiles[].log_settings[]", "damage": "null", "rule": "F5BI-AP-300018", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/log_settings/-", "value": null}]},
	{"at": "bigip.apm.access_profiles[].log_settings[]", "damage": "number", "rule": "F5BI-AP-300018", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/log_settings/-", "value": 7}]},
	{"at": "bigip.apm.access_profiles[].log_settings[]", "damage": "object", "rule": "F5BI-AP-300018", "patch": [{"op": "add", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/log_settings/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "bigip.apm.access_profiles[].type", "damage": "in a list", "rule": "F5BI-AP-300151", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/type", "value": ["all"]}]},
	{"at": "bigip.apm.access_profiles[].type", "damage": "in an object", "rule": "F5BI-AP-300151", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/type", "value": {"name": "all"}}]},
	{"at": "bigip.apm.access_profiles[].type", "damage": "null", "rule": "F5BI-AP-300151", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/type", "value": null}]},
	{"at": "bigip.apm.access_profiles[].type", "damage": "number", "rule": "F5BI-AP-300151", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/type", "value": 7}]},
	{"at": "bigip.apm.access_profiles[].type", "damage": "removed", "rule": "F5BI-AP-300151", "patch": [{"op": "remove", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/type"}]},
	{"at": "bigip.apm.access_profiles[].uses_connectivity_resources", "damage": "in a list", "rule": "F5BI-AP-300151", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/uses_connectivity_resources", "value": [true]}]},
	{"at": "bigip.apm.access_profiles[].uses_connectivity_resources", "damage": "null", "rule": "F5BI-AP-300151", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/uses_connectivity_resources", "value": null}]},
	{"at": "bigip.apm.access_profiles[].uses_connectivity_resources", "damage": "removed", "rule": "F5BI-AP-300151", "patch": [{"op": "remove", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/uses_connectivity_resources"}]},
	{"at": "bigip.apm.access_profiles[].uses_connectivity_resources", "damage": "text", "rule": "F5BI-AP-300151", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/uses_connectivity_resources", "value": "unreadable"}]},
	{"at": "bigip.apm.connectivity_profiles[].windows_always_connected_mode", "damage": "in a list", "rule": "F5BI-AP-300163", "patch": [{"op": "replace", "path": "/bigip/apm/connectivity_profiles/~1Common~1cp_vpn/windows_always_connected_mode", "value": ["true"]}]},
	{"at": "bigip.apm.connectivity_profiles[].windows_always_connected_mode", "damage": "in an object", "rule": "F5BI-AP-300163", "patch": [{"op": "replace", "path": "/bigip/apm/connectivity_profiles/~1Common~1cp_vpn/windows_always_connected_mode", "value": {"name": "true"}}]},
	{"at": "bigip.apm.connectivity_profiles[].windows_always_connected_mode", "damage": "null", "rule": "F5BI-AP-300163", "patch": [{"op": "replace", "path": "/bigip/apm/connectivity_profiles/~1Common~1cp_vpn/windows_always_connected_mode", "value": null}]},
	{"at": "bigip.apm.connectivity_profiles[].windows_always_connected_mode", "damage": "number", "rule": "F5BI-AP-300163", "patch": [{"op": "replace", "path": "/bigip/apm/connectivity_profiles/~1Common~1cp_vpn/windows_always_connected_mode", "value": 7}]},
	{"at": "bigip.apm.connectivity_profiles[].windows_always_connected_mode", "damage": "removed", "rule": "F5BI-AP-300163", "patch": [{"op": "remove", "path": "/bigip/apm/connectivity_profiles/~1Common~1cp_vpn/windows_always_connected_mode"}]},
	{"at": "bigip.apm.connectivity_profiles[].windows_machine_tunnel_service", "damage": "in a list", "rule": "F5BI-AP-300163", "patch": [{"op": "replace", "path": "/bigip/apm/connectivity_profiles/~1Common~1cp_vpn/windows_machine_tunnel_service", "value": ["true"]}]},
	{"at": "bigip.apm.connectivity_profiles[].windows_machine_tunnel_service", "damage": "in an object", "rule": "F5BI-AP-300163", "patch": [{"op": "replace", "path": "/bigip/apm/connectivity_profiles/~1Common~1cp_vpn/windows_machine_tunnel_service", "value": {"name": "true"}}]},
	{"at": "bigip.apm.connectivity_profiles[].windows_machine_tunnel_service", "damage": "null", "rule": "F5BI-AP-300163", "patch": [{"op": "replace", "path": "/bigip/apm/connectivity_profiles/~1Common~1cp_vpn/windows_machine_tunnel_service", "value": null}]},
	{"at": "bigip.apm.connectivity_profiles[].windows_machine_tunnel_service", "damage": "number", "rule": "F5BI-AP-300163", "patch": [{"op": "replace", "path": "/bigip/apm/connectivity_profiles/~1Common~1cp_vpn/windows_machine_tunnel_service", "value": 7}]},
	{"at": "bigip.apm.connectivity_profiles[].windows_machine_tunnel_service", "damage": "removed", "rule": "F5BI-AP-300163", "patch": [{"op": "remove", "path": "/bigip/apm/connectivity_profiles/~1Common~1cp_vpn/windows_machine_tunnel_service"}]},
	{"at": "bigip.asm.policies[]", "damage": "blank", "rule": "F5BI-AP-300043", "patch": [{"op": "add", "path": "/bigip/asm/policies/zz_unreadable", "value": ""}]},
	{"at": "bigip.asm.policies[]", "damage": "empty object", "rule": "F5BI-AP-300043", "patch": [{"op": "add", "path": "/bigip/asm/policies/zz_unreadable", "value": {}}]},
	{"at": "bigip.asm.policies[]", "damage": "null", "rule": "F5BI-AP-300043", "patch": [{"op": "add", "path": "/bigip/asm/policies/zz_unreadable", "value": null}]},
	{"at": "bigip.asm.policies[]", "damage": "number", "rule": "F5BI-AP-300043", "patch": [{"op": "add", "path": "/bigip/asm/policies/zz_unreadable", "value": 7}]},
	{"at": "bigip.asm.policies[]", "damage": "text", "rule": "F5BI-AP-300043", "patch": [{"op": "add", "path": "/bigip/asm/policies/zz_unreadable", "value": "unreadable"}]},
	{"at": "bigip.dos.device_protection[]", "damage": "blank", "rule": "F5BI-AP-300059", "patch": [{"op": "add", "path": "/bigip/dos/device_protection/zz_unreadable", "value": ""}]},
	{"at": "bigip.dos.device_protection[]", "damage": "empty object", "rule": "F5BI-AP-300059", "patch": [{"op": "add", "path": "/bigip/dos/device_protection/zz_unreadable", "value": {}}]},
	{"at": "bigip.dos.device_protection[]", "damage": "null", "rule": "F5BI-AP-300059", "patch": [{"op": "add", "path": "/bigip/dos/device_protection/zz_unreadable", "value": null}]},
	{"at": "bigip.dos.device_protection[]", "damage": "number", "rule": "F5BI-AP-300059", "patch": [{"op": "add", "path": "/bigip/dos/device_protection/zz_unreadable", "value": 7}]},
	{"at": "bigip.dos.device_protection[]", "damage": "text", "rule": "F5BI-AP-300059", "patch": [{"op": "add", "path": "/bigip/dos/device_protection/zz_unreadable", "value": "unreadable"}]},
	{"at": "bigip.ltm.client_ssl_profiles[]", "damage": "blank", "rule": "F5BI-AP-300003", "patch": [{"op": "add", "path": "/bigip/ltm/client_ssl_profiles/zz_unreadable", "value": ""}]},
	{"at": "bigip.ltm.client_ssl_profiles[]", "damage": "empty object", "rule": "F5BI-AP-300003", "patch": [{"op": "add", "path": "/bigip/ltm/client_ssl_profiles/zz_unreadable", "value": {}}]},
	{"at": "bigip.ltm.client_ssl_profiles[]", "damage": "null", "rule": "F5BI-AP-300003", "patch": [{"op": "add", "path": "/bigip/ltm/client_ssl_profiles/zz_unreadable", "value": null}]},
	{"at": "bigip.ltm.client_ssl_profiles[]", "damage": "number", "rule": "F5BI-AP-300003", "patch": [{"op": "add", "path": "/bigip/ltm/client_ssl_profiles/zz_unreadable", "value": 7}]},
	{"at": "bigip.ltm.client_ssl_profiles[]", "damage": "text", "rule": "F5BI-AP-300003", "patch": [{"op": "add", "path": "/bigip/ltm/client_ssl_profiles/zz_unreadable", "value": "unreadable"}]},
	{"at": "bigip.ltm.client_ssl_profiles[].options[]", "damage": "blank", "rule": "F5BI-AP-300003", "patch": [{"op": "add", "path": "/bigip/ltm/client_ssl_profiles/~1Common~1clientssl_dod/options/-", "value": ""}]},
	{"at": "bigip.ltm.client_ssl_profiles[].options[]", "damage": "empty object", "rule": "F5BI-AP-300003", "patch": [{"op": "add", "path": "/bigip/ltm/client_ssl_profiles/~1Common~1clientssl_dod/options/-", "value": {}}]},
	{"at": "bigip.ltm.client_ssl_profiles[].options[]", "damage": "null", "rule": "F5BI-AP-300003", "patch": [{"op": "add", "path": "/bigip/ltm/client_ssl_profiles/~1Common~1clientssl_dod/options/-", "value": null}]},
	{"at": "bigip.ltm.client_ssl_profiles[].options[]", "damage": "number", "rule": "F5BI-AP-300003", "patch": [{"op": "add", "path": "/bigip/ltm/client_ssl_profiles/~1Common~1clientssl_dod/options/-", "value": 7}]},
	{"at": "bigip.ltm.client_ssl_profiles[].options[]", "damage": "object", "rule": "F5BI-AP-300003", "patch": [{"op": "add", "path": "/bigip/ltm/client_ssl_profiles/~1Common~1clientssl_dod/options/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "bigip.ltm.ftp_profiles[]", "damage": "blank", "rule": "F5BI-AP-300042", "patch": [{"op": "add", "path": "/bigip/ltm/ftp_profiles/zz_unreadable", "value": ""}]},
	{"at": "bigip.ltm.ftp_profiles[]", "damage": "empty object", "rule": "F5BI-AP-300042", "patch": [{"op": "add", "path": "/bigip/ltm/ftp_profiles/zz_unreadable", "value": {}}]},
	{"at": "bigip.ltm.ftp_profiles[]", "damage": "null", "rule": "F5BI-AP-300042", "patch": [{"op": "add", "path": "/bigip/ltm/ftp_profiles/zz_unreadable", "value": null}]},
	{"at": "bigip.ltm.ftp_profiles[]", "damage": "number", "rule": "F5BI-AP-300042", "patch": [{"op": "add", "path": "/bigip/ltm/ftp_profiles/zz_unreadable", "value": 7}]},
	{"at": "bigip.ltm.ftp_profiles[]", "damage": "text", "rule": "F5BI-AP-300042", "patch": [{"op": "add", "path": "/bigip/ltm/ftp_profiles/zz_unreadable", "value": "unreadable"}]},
	{"at": "bigip.ltm.smtp_profiles[]", "damage": "blank", "rule": "F5BI-AP-300041", "patch": [{"op": "add", "path": "/bigip/ltm/smtp_profiles/zz_unreadable", "value": ""}]},
	{"at": "bigip.ltm.smtp_profiles[]", "damage": "empty object", "rule": "F5BI-AP-300041", "patch": [{"op": "add", "path": "/bigip/ltm/smtp_profiles/zz_unreadable", "value": {}}]},
	{"at": "bigip.ltm.smtp_profiles[]", "damage": "null", "rule": "F5BI-AP-300041", "patch": [{"op": "add", "path": "/bigip/ltm/smtp_profiles/zz_unreadable", "value": null}]},
	{"at": "bigip.ltm.smtp_profiles[]", "damage": "number", "rule": "F5BI-AP-300041", "patch": [{"op": "add", "path": "/bigip/ltm/smtp_profiles/zz_unreadable", "value": 7}]},
	{"at": "bigip.ltm.smtp_profiles[]", "damage": "text", "rule": "F5BI-AP-300041", "patch": [{"op": "add", "path": "/bigip/ltm/smtp_profiles/zz_unreadable", "value": "unreadable"}]},
	{"at": "bigip.ltm.virtual_servers[]", "damage": "blank", "rule": "F5BI-AP-300002", "patch": [{"op": "add", "path": "/bigip/ltm/virtual_servers/zz_unreadable", "value": ""}]},
	{"at": "bigip.ltm.virtual_servers[]", "damage": "empty object", "rule": "F5BI-AP-300002", "patch": [{"op": "add", "path": "/bigip/ltm/virtual_servers/zz_unreadable", "value": {}}]},
	{"at": "bigip.ltm.virtual_servers[]", "damage": "in a list", "rule": "F5BI-AP-300002", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp", "value": [{"asm_policy": "/Common/asm_app", "client_ssl_profiles": ["/Common/clientssl_dod"], "ftp_profile": "/Common/ftp_sec", "ip_protocol": "tcp", "port": 443, "protocol_inspection_profile": "/Common/pi_default", "smtp_profile": "/Common/smtp_sec"}]}]},
	{"at": "bigip.ltm.virtual_servers[]", "damage": "null", "rule": "F5BI-AP-300002", "patch": [{"op": "add", "path": "/bigip/ltm/virtual_servers/zz_unreadable", "value": null}]},
	{"at": "bigip.ltm.virtual_servers[]", "damage": "number", "rule": "F5BI-AP-300002", "patch": [{"op": "add", "path": "/bigip/ltm/virtual_servers/zz_unreadable", "value": 7}]},
	{"at": "bigip.ltm.virtual_servers[]", "damage": "text", "rule": "F5BI-AP-300002", "patch": [{"op": "add", "path": "/bigip/ltm/virtual_servers/zz_unreadable", "value": "unreadable"}]},
	{"at": "bigip.ltm.virtual_servers[].asm_policy", "damage": "in a list", "rule": "F5BI-AP-300002", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/asm_policy", "value": ["/Common/asm_app"]}]},
	{"at": "bigip.ltm.virtual_servers[].asm_policy", "damage": "in an object", "rule": "F5BI-AP-300002", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/asm_policy", "value": {"name": "/Common/asm_app"}}]},
	{"at": "bigip.ltm.virtual_servers[].asm_policy", "damage": "null", "rule": "F5BI-AP-300002", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/asm_policy", "value": null}]},
	{"at": "bigip.ltm.virtual_servers[].asm_policy", "damage": "number", "rule": "F5BI-AP-300002", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/asm_policy", "value": 7}]},
	{"at": "bigip.ltm.virtual_servers[].asm_policy", "damage": "removed", "rule": "F5BI-AP-300002", "patch": [{"op": "remove", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/asm_policy"}]},
	{"at": "bigip.ltm.virtual_servers[].client_ssl_profiles", "damage": "as an object", "rule": "F5BI-AP-300003", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/client_ssl_profiles", "value": {"0": "/Common/clientssl_dod"}}]},
	{"at": "bigip.ltm.virtual_servers[].client_ssl_profiles", "damage": "null", "rule": "F5BI-AP-300003", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/client_ssl_profiles", "value": null}]},
	{"at": "bigip.ltm.virtual_servers[].client_ssl_profiles", "damage": "number", "rule": "F5BI-AP-300003", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/client_ssl_profiles", "value": 7}]},
	{"at": "bigip.ltm.virtual_servers[].client_ssl_profiles", "damage": "text", "rule": "F5BI-AP-300003", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/client_ssl_profiles", "value": "unreadable"}]},
	{"at": "bigip.ltm.virtual_servers[].client_ssl_profiles[]", "damage": "in a list", "rule": "F5BI-AP-300003", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/client_ssl_profiles/0", "value": ["/Common/clientssl_dod"]}]},
	{"at": "bigip.ltm.virtual_servers[].protocol_inspection_profile", "damage": "in a list", "rule": "F5BI-AP-300162", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/protocol_inspection_profile", "value": ["/Common/pi_default"]}]},
	{"at": "bigip.ltm.virtual_servers[].protocol_inspection_profile", "damage": "in an object", "rule": "F5BI-AP-300162", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/protocol_inspection_profile", "value": {"name": "/Common/pi_default"}}]},
	{"at": "bigip.ltm.virtual_servers[].protocol_inspection_profile", "damage": "null", "rule": "F5BI-AP-300162", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/protocol_inspection_profile", "value": null}]},
	{"at": "bigip.ltm.virtual_servers[].protocol_inspection_profile", "damage": "number", "rule": "F5BI-AP-300162", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/protocol_inspection_profile", "value": 7}]},
	{"at": "bigip.ltm.virtual_servers[].protocol_inspection_profile", "damage": "removed", "rule": "F5BI-AP-300162", "patch": [{"op": "remove", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/protocol_inspection_profile"}]},
	{"at": "bigip.ltm.virtual_servers[].smtp_profile", "damage": "in a list", "rule": "F5BI-AP-300041", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/smtp_profile", "value": ["/Common/smtp_sec"]}]},
	{"at": "bigip.ltm.virtual_servers[].smtp_profile", "damage": "in an object", "rule": "F5BI-AP-300041", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/smtp_profile", "value": {"name": "/Common/smtp_sec"}}]},
	{"at": "bigip.ltm.virtual_servers[].smtp_profile", "damage": "null", "rule": "F5BI-AP-300041", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/smtp_profile", "value": null}]},
	{"at": "bigip.ltm.virtual_servers[].smtp_profile", "damage": "number", "rule": "F5BI-AP-300041", "patch": [{"op": "replace", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/smtp_profile", "value": 7}]},
	{"at": "bigip.ltm.virtual_servers[].smtp_profile", "damage": "removed", "rule": "F5BI-AP-300041", "patch": [{"op": "remove", "path": "/bigip/ltm/virtual_servers/~1Common~1vs_ftp/smtp_profile"}]},
	{"at": "site", "damage": "in a list", "rule": "F5BI-AP-300153", "patch": [{"op": "replace", "path": "/site", "value": [{"dos_families": ["network"], "ftp_virtual_servers": ["/Common/vs_ftp"], "http_virtual_servers": ["/Common/vs_https"], "ppsm_approved_ports": [443], "remote_access_virtual_servers": ["/Common/vs_https"], "roles": {"content_filtering": true, "ftp_proxy": true, "http_proxy": true, "pki_user_auth": true, "remote_access": true, "smtp_proxy": true, "tls_intermediary": true, "user_access_control": true}, "smtp_virtual_servers": ["/Common/vs_smtp"]}]}]},
	{"at": "site", "damage": "null", "rule": "F5BI-AP-300153", "patch": [{"op": "replace", "path": "/site", "value": null}]},
	{"at": "site", "damage": "number", "rule": "F5BI-AP-300153", "patch": [{"op": "replace", "path": "/site", "value": 7}]},
	{"at": "site", "damage": "text", "rule": "F5BI-AP-300153", "patch": [{"op": "replace", "path": "/site", "value": "unreadable"}]},
	{"at": "site.dos_families[]", "damage": "blank", "rule": "F5BI-AP-300061", "patch": [{"op": "add", "path": "/site/dos_families/-", "value": ""}]},
	{"at": "site.dos_families[]", "damage": "empty object", "rule": "F5BI-AP-300061", "patch": [{"op": "add", "path": "/site/dos_families/-", "value": {}}]},
	{"at": "site.dos_families[]", "damage": "in a list", "rule": "F5BI-AP-300059", "patch": [{"op": "replace", "path": "/site/dos_families/0", "value": ["network"]}]},
	{"at": "site.dos_families[]", "damage": "null", "rule": "F5BI-AP-300061", "patch": [{"op": "add", "path": "/site/dos_families/-", "value": null}]},
	{"at": "site.dos_families[]", "damage": "number", "rule": "F5BI-AP-300061", "patch": [{"op": "add", "path": "/site/dos_families/-", "value": 7}]},
	{"at": "site.dos_families[]", "damage": "object", "rule": "F5BI-AP-300061", "patch": [{"op": "add", "path": "/site/dos_families/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "site.ftp_virtual_servers[]", "damage": "in a list", "rule": "F5BI-AP-300042", "patch": [{"op": "replace", "path": "/site/ftp_virtual_servers/0", "value": ["/Common/vs_ftp"]}]},
	{"at": "site.http_virtual_servers[]", "damage": "in a list", "rule": "F5BI-AP-300043", "patch": [{"op": "replace", "path": "/site/http_virtual_servers/0", "value": ["/Common/vs_https"]}]},
	{"at": "site.persistent_cookie_required_profiles", "damage": "as an object", "rule": "F5BI-AP-300153", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/persistent_cookie", "value": "true"}, {"op": "add", "path": "/site/persistent_cookie_required_profiles", "value": {"0": "/Common/ap_remote_access"}}]},
	{"at": "site.persistent_cookie_required_profiles[]", "damage": "blank", "rule": "F5BI-AP-300153", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/persistent_cookie", "value": "true"}, {"op": "add", "path": "/site/persistent_cookie_required_profiles", "value": ["/Common/ap_remote_access", ""]}]},
	{"at": "site.persistent_cookie_required_profiles[]", "damage": "empty object", "rule": "F5BI-AP-300153", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/persistent_cookie", "value": "true"}, {"op": "add", "path": "/site/persistent_cookie_required_profiles", "value": ["/Common/ap_remote_access", {}]}]},
	{"at": "site.persistent_cookie_required_profiles[]", "damage": "null", "rule": "F5BI-AP-300153", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/persistent_cookie", "value": "true"}, {"op": "add", "path": "/site/persistent_cookie_required_profiles", "value": ["/Common/ap_remote_access", null]}]},
	{"at": "site.persistent_cookie_required_profiles[]", "damage": "number", "rule": "F5BI-AP-300153", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/persistent_cookie", "value": "true"}, {"op": "add", "path": "/site/persistent_cookie_required_profiles", "value": ["/Common/ap_remote_access", 7]}]},
	{"at": "site.persistent_cookie_required_profiles[]", "damage": "object", "rule": "F5BI-AP-300153", "patch": [{"op": "replace", "path": "/bigip/apm/access_profiles/~1Common~1ap_remote_access/persistent_cookie", "value": "true"}, {"op": "add", "path": "/site/persistent_cookie_required_profiles", "value": ["/Common/ap_remote_access", {"name": "zz_unreadable"}]}]},
	{"at": "site.ppsm_approved_ports", "damage": "as an object", "rule": "F5BI-AP-300045", "patch": [{"op": "replace", "path": "/site/ppsm_approved_ports", "value": {"0": 443}}]},
	{"at": "site.ppsm_approved_ports[]", "damage": "blank", "rule": "F5BI-AP-300045", "patch": [{"op": "add", "path": "/site/ppsm_approved_ports/-", "value": ""}]},
	{"at": "site.ppsm_approved_ports[]", "damage": "empty object", "rule": "F5BI-AP-300045", "patch": [{"op": "add", "path": "/site/ppsm_approved_ports/-", "value": {}}]},
	{"at": "site.ppsm_approved_ports[]", "damage": "null", "rule": "F5BI-AP-300045", "patch": [{"op": "add", "path": "/site/ppsm_approved_ports/-", "value": null}]},
	{"at": "site.ppsm_approved_ports[]", "damage": "object", "rule": "F5BI-AP-300045", "patch": [{"op": "add", "path": "/site/ppsm_approved_ports/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "site.ppsm_approved_ports[]", "damage": "text", "rule": "F5BI-AP-300045", "patch": [{"op": "add", "path": "/site/ppsm_approved_ports/-", "value": "unreadable"}]},
	{"at": "site.remote_access_virtual_servers[]", "damage": "in a list", "rule": "F5BI-AP-300002", "patch": [{"op": "replace", "path": "/site/remote_access_virtual_servers/0", "value": ["/Common/vs_https"]}]},
	{"at": "site.smtp_virtual_servers[]", "damage": "in a list", "rule": "F5BI-AP-300041", "patch": [{"op": "replace", "path": "/site/smtp_virtual_servers/0", "value": ["/Common/vs_smtp"]}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		fs := data.stig.f5_big_ip_tmos_alg.core.findings with input as json.patch(_core_base, c.patch)
		{x.status | some x in fs; x.stig_id == c.rule} == {"Open"}
	}
}

test_core_unreadable_evidence_is_open_2 if {
	every c in array.slice(_core_cases, 15, 30) {
		fs := data.stig.f5_big_ip_tmos_alg.core.findings with input as json.patch(_core_base, c.patch)
		{x.status | some x in fs; x.stig_id == c.rule} == {"Open"}
	}
}

test_core_unreadable_evidence_is_open_3 if {
	every c in array.slice(_core_cases, 30, 45) {
		fs := data.stig.f5_big_ip_tmos_alg.core.findings with input as json.patch(_core_base, c.patch)
		{x.status | some x in fs; x.stig_id == c.rule} == {"Open"}
	}
}

test_core_unreadable_evidence_is_open_4 if {
	every c in array.slice(_core_cases, 45, 60) {
		fs := data.stig.f5_big_ip_tmos_alg.core.findings with input as json.patch(_core_base, c.patch)
		{x.status | some x in fs; x.stig_id == c.rule} == {"Open"}
	}
}

test_core_unreadable_evidence_is_open_5 if {
	every c in array.slice(_core_cases, 60, 75) {
		fs := data.stig.f5_big_ip_tmos_alg.core.findings with input as json.patch(_core_base, c.patch)
		{x.status | some x in fs; x.stig_id == c.rule} == {"Open"}
	}
}

test_core_unreadable_evidence_is_open_6 if {
	every c in array.slice(_core_cases, 75, 90) {
		fs := data.stig.f5_big_ip_tmos_alg.core.findings with input as json.patch(_core_base, c.patch)
		{x.status | some x in fs; x.stig_id == c.rule} == {"Open"}
	}
}

test_core_unreadable_evidence_is_open_7 if {
	every c in array.slice(_core_cases, 90, 105) {
		fs := data.stig.f5_big_ip_tmos_alg.core.findings with input as json.patch(_core_base, c.patch)
		{x.status | some x in fs; x.stig_id == c.rule} == {"Open"}
	}
}

test_core_unreadable_evidence_is_open_8 if {
	every c in array.slice(_core_cases, 105, 120) {
		fs := data.stig.f5_big_ip_tmos_alg.core.findings with input as json.patch(_core_base, c.patch)
		{x.status | some x in fs; x.stig_id == c.rule} == {"Open"}
	}
}

test_core_unreadable_evidence_is_open_9 if {
	every c in array.slice(_core_cases, 120, 135) {
		fs := data.stig.f5_big_ip_tmos_alg.core.findings with input as json.patch(_core_base, c.patch)
		{x.status | some x in fs; x.stig_id == c.rule} == {"Open"}
	}
}

test_core_unreadable_evidence_is_open_10 if {
	every c in array.slice(_core_cases, 135, 150) {
		fs := data.stig.f5_big_ip_tmos_alg.core.findings with input as json.patch(_core_base, c.patch)
		{x.status | some x in fs; x.stig_id == c.rule} == {"Open"}
	}
}
