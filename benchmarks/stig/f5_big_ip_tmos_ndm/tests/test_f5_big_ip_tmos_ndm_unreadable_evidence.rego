package stig.f5_big_ip_tmos_ndm_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"attest": {"audit_storage_capacity_managed_per_ssp": true, "config_backups_stored_on_separate_device": true, "no_inactive_shared_accounts_active": true, "ntp_keys_installed_on_all_ntp_peers": true, "remote_role_groups_assigned_appropriate_roles": true}, "bigip": {"auth": {"password_policy": {"lockout_duration": 900, "max_login_failures": 3, "minimum_length": 15, "policy_enforcement": "enabled", "required_lowercase": 1, "required_numeric": 1, "required_special": 1, "required_uppercase": 1}, "radius": {"servers": {"/Common/system_auth_name1": {"host": "192.0.2.31"}, "/Common/system_auth_name2": {"host": "192.0.2.32"}}}, "source": {"type": "radius"}, "users": {"admin": {"role": "admin"}}}, "cli": {"global_settings": {"idle_timeout": 5}}, "device_certificate": {"issuer": "CN=Example Issuing CA 1,O=Example,C=US"}, "ltm": {"virtual_servers": {"/Common/vs_https": {"ip_protocol": "tcp", "port": 443}}}, "sys": {"daemon_log_settings": {"mcpd": {"audit": "enabled", "log_level": "notice"}, "tmm": {"os_log_level": "informational", "ssl_log_level": "informational"}}, "db": {"liveinstall_checksig": "enable", "log_ssl_level": "informational", "password_difok": 8}, "global_settings": {"console_inactivity_timeout": 300, "gui_security_banner": "enabled", "gui_security_banner_text": "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only. By using this IS (which includes any device attached to this IS), you consent to the following conditions: -The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations. -At any time, the USG may inspect and seize data stored on this IS. -Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose. -This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy. -Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details."}, "httpd": {"auth_pam_dashboard_timeout": "on", "auth_pam_idle_timeout": 300, "auth_pam_validate_ip": "on", "max_clients": 10}, "ntp": {"include_servers": {"192.0.2.41": {"key": 1, "trustedkey": 1}}, "keys_file_ids": [1], "timezone": "UTC"}, "sshd": {"banner": "enabled", "banner_text": "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only. By using this IS (which includes any device attached to this IS), you consent to the following conditions: -The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations. -At any time, the USG may inspect and seize data stored on this IS. -Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose. -This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy. -Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details.", "inactivity_timeout": 300}, "syslog": {"remote_servers": {"/Common/syslog1": {"host": "192.0.2.21", "remote_port": 514}, "/Common/syslog2": {"host": "192.0.2.22", "remote_port": 514}}}, "ucs_archives": {"weekly.ucs": {"created_epoch": 1796256000}}, "version": "17.1.1.3"}}, "collected_at_epoch": 1796428800, "collection_status": {"virtual_servers": "ok"}, "site": {"approved_ca_issuers": ["CN=Example Issuing CA 1,O=Example,C=US"], "ppsm_approved_ports": [443], "supported_tmos_versions": ["17.1", "17.5"]}}

_core_cases := [
	{"at": "bigip.auth.cert_ldap", "damage": "in a list", "rule": "F5BI-DM-300056", "patch": [{"op": "add", "path": "/bigip/auth/cert_ldap", "value": [{"ocsp_response_max_age": 86400}]}]},
	{"at": "bigip.auth.cert_ldap", "damage": "null", "rule": "F5BI-DM-300056", "patch": [{"op": "add", "path": "/bigip/auth/cert_ldap", "value": null}]},
	{"at": "bigip.auth.cert_ldap", "damage": "number", "rule": "F5BI-DM-300056", "patch": [{"op": "add", "path": "/bigip/auth/cert_ldap", "value": 7}]},
	{"at": "bigip.auth.cert_ldap", "damage": "text", "rule": "F5BI-DM-300056", "patch": [{"op": "add", "path": "/bigip/auth/cert_ldap", "value": "unreadable"}]},
	{"at": "bigip.sys.ntp.keys_file_ids", "damage": "as an object", "rule": "F5BI-DM-300048", "patch": [{"op": "replace", "path": "/bigip/sys/ntp/keys_file_ids", "value": {"0": 1}}]},
	{"at": "bigip.sys.ntp.keys_file_ids[]", "damage": "blank", "rule": "F5BI-DM-300048", "patch": [{"op": "add", "path": "/bigip/sys/ntp/keys_file_ids/-", "value": ""}]},
	{"at": "bigip.sys.ntp.keys_file_ids[]", "damage": "empty object", "rule": "F5BI-DM-300048", "patch": [{"op": "add", "path": "/bigip/sys/ntp/keys_file_ids/-", "value": {}}]},
	{"at": "bigip.sys.ntp.keys_file_ids[]", "damage": "null", "rule": "F5BI-DM-300048", "patch": [{"op": "add", "path": "/bigip/sys/ntp/keys_file_ids/-", "value": null}]},
	{"at": "bigip.sys.ntp.keys_file_ids[]", "damage": "object", "rule": "F5BI-DM-300048", "patch": [{"op": "add", "path": "/bigip/sys/ntp/keys_file_ids/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "bigip.sys.ntp.keys_file_ids[]", "damage": "text", "rule": "F5BI-DM-300048", "patch": [{"op": "add", "path": "/bigip/sys/ntp/keys_file_ids/-", "value": "unreadable"}]},
	{"at": "site", "damage": "empty object", "rule": "F5BI-DM-300060", "patch": [{"op": "remove", "path": "/site/approved_ca_issuers"}, {"op": "remove", "path": "/site/ppsm_approved_ports"}, {"op": "remove", "path": "/site/supported_tmos_versions"}]},
	{"at": "site", "damage": "in a list", "rule": "F5BI-DM-300001", "patch": [{"op": "replace", "path": "/site", "value": [{"approved_ca_issuers": ["CN=Example Issuing CA 1,O=Example,C=US"], "ppsm_approved_ports": [443], "supported_tmos_versions": ["17.1", "17.5"]}]}]},
	{"at": "site", "damage": "null", "rule": "F5BI-DM-300001", "patch": [{"op": "replace", "path": "/site", "value": null}]},
	{"at": "site", "damage": "number", "rule": "F5BI-DM-300001", "patch": [{"op": "replace", "path": "/site", "value": 7}]},
	{"at": "site", "damage": "text", "rule": "F5BI-DM-300001", "patch": [{"op": "replace", "path": "/site", "value": "unreadable"}]},
	{"at": "site.approved_ca_issuers", "damage": "as an object", "rule": "F5BI-DM-300044", "patch": [{"op": "replace", "path": "/site/approved_ca_issuers", "value": {"0": "CN=Example Issuing CA 1,O=Example,C=US"}}]},
	{"at": "site.approved_ca_issuers[]", "damage": "blank", "rule": "F5BI-DM-300044", "patch": [{"op": "add", "path": "/site/approved_ca_issuers/-", "value": ""}]},
	{"at": "site.approved_ca_issuers[]", "damage": "empty object", "rule": "F5BI-DM-300044", "patch": [{"op": "add", "path": "/site/approved_ca_issuers/-", "value": {}}]},
	{"at": "site.approved_ca_issuers[]", "damage": "null", "rule": "F5BI-DM-300044", "patch": [{"op": "add", "path": "/site/approved_ca_issuers/-", "value": null}]},
	{"at": "site.approved_ca_issuers[]", "damage": "number", "rule": "F5BI-DM-300044", "patch": [{"op": "add", "path": "/site/approved_ca_issuers/-", "value": 7}]},
	{"at": "site.approved_ca_issuers[]", "damage": "object", "rule": "F5BI-DM-300044", "patch": [{"op": "add", "path": "/site/approved_ca_issuers/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "site.approved_ocsp_responders", "damage": "as an object", "rule": "F5BI-DM-300056", "patch": [{"op": "add", "path": "/bigip/auth/cert_ldap", "value": {"ocsp_responder": "http://ocsp.example.mil"}}, {"op": "replace", "path": "/bigip/auth/source/type", "value": "cert-ldap"}, {"op": "add", "path": "/site/approved_ocsp_responders", "value": {"0": "http://ocsp.example.mil"}}]},
	{"at": "site.approved_ocsp_responders[]", "damage": "blank", "rule": "F5BI-DM-300056", "patch": [{"op": "add", "path": "/bigip/auth/cert_ldap", "value": {"ocsp_responder": "http://ocsp.example.mil"}}, {"op": "replace", "path": "/bigip/auth/source/type", "value": "cert-ldap"}, {"op": "add", "path": "/site/approved_ocsp_responders", "value": ["http://ocsp.example.mil", ""]}]},
	{"at": "site.approved_ocsp_responders[]", "damage": "empty object", "rule": "F5BI-DM-300056", "patch": [{"op": "add", "path": "/bigip/auth/cert_ldap", "value": {"ocsp_responder": "http://ocsp.example.mil"}}, {"op": "replace", "path": "/bigip/auth/source/type", "value": "cert-ldap"}, {"op": "add", "path": "/site/approved_ocsp_responders", "value": ["http://ocsp.example.mil", {}]}]},
	{"at": "site.approved_ocsp_responders[]", "damage": "null", "rule": "F5BI-DM-300056", "patch": [{"op": "add", "path": "/bigip/auth/cert_ldap", "value": {"ocsp_responder": "http://ocsp.example.mil"}}, {"op": "replace", "path": "/bigip/auth/source/type", "value": "cert-ldap"}, {"op": "add", "path": "/site/approved_ocsp_responders", "value": ["http://ocsp.example.mil", null]}]},
	{"at": "site.approved_ocsp_responders[]", "damage": "number", "rule": "F5BI-DM-300056", "patch": [{"op": "add", "path": "/bigip/auth/cert_ldap", "value": {"ocsp_responder": "http://ocsp.example.mil"}}, {"op": "replace", "path": "/bigip/auth/source/type", "value": "cert-ldap"}, {"op": "add", "path": "/site/approved_ocsp_responders", "value": ["http://ocsp.example.mil", 7]}]},
	{"at": "site.approved_ocsp_responders[]", "damage": "object", "rule": "F5BI-DM-300056", "patch": [{"op": "add", "path": "/bigip/auth/cert_ldap", "value": {"ocsp_responder": "http://ocsp.example.mil"}}, {"op": "replace", "path": "/bigip/auth/source/type", "value": "cert-ldap"}, {"op": "add", "path": "/site/approved_ocsp_responders", "value": ["http://ocsp.example.mil", {"name": "zz_unreadable"}]}]},
	{"at": "site.backup_interval_days", "damage": "null", "rule": "F5BI-DM-300060", "patch": [{"op": "add", "path": "/site/backup_interval_days", "value": null}]},
	{"at": "site.backup_interval_days", "damage": "number", "rule": "F5BI-DM-300060", "patch": [{"op": "add", "path": "/site/backup_interval_days", "value": 7}]},
	{"at": "site.ppsm_approved_ports", "damage": "as an object", "rule": "F5BI-DM-300045", "patch": [{"op": "replace", "path": "/site/ppsm_approved_ports", "value": {"0": 443}}]},
	{"at": "site.ppsm_approved_ports[]", "damage": "blank", "rule": "F5BI-DM-300045", "patch": [{"op": "add", "path": "/site/ppsm_approved_ports/-", "value": ""}]},
	{"at": "site.ppsm_approved_ports[]", "damage": "empty object", "rule": "F5BI-DM-300045", "patch": [{"op": "add", "path": "/site/ppsm_approved_ports/-", "value": {}}]},
	{"at": "site.ppsm_approved_ports[]", "damage": "null", "rule": "F5BI-DM-300045", "patch": [{"op": "add", "path": "/site/ppsm_approved_ports/-", "value": null}]},
	{"at": "site.ppsm_approved_ports[]", "damage": "object", "rule": "F5BI-DM-300045", "patch": [{"op": "add", "path": "/site/ppsm_approved_ports/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "site.ppsm_approved_ports[]", "damage": "text", "rule": "F5BI-DM-300045", "patch": [{"op": "add", "path": "/site/ppsm_approved_ports/-", "value": "unreadable"}]},
	{"at": "site.supported_tmos_versions", "damage": "as an object", "rule": "F5BI-DM-300041", "patch": [{"op": "replace", "path": "/site/supported_tmos_versions", "value": {"0": "17.1"}}]},
	{"at": "site.supported_tmos_versions[]", "damage": "blank", "rule": "F5BI-DM-300041", "patch": [{"op": "add", "path": "/site/supported_tmos_versions/-", "value": ""}]},
	{"at": "site.supported_tmos_versions[]", "damage": "empty object", "rule": "F5BI-DM-300041", "patch": [{"op": "add", "path": "/site/supported_tmos_versions/-", "value": {}}]},
	{"at": "site.supported_tmos_versions[]", "damage": "null", "rule": "F5BI-DM-300041", "patch": [{"op": "add", "path": "/site/supported_tmos_versions/-", "value": null}]},
	{"at": "site.supported_tmos_versions[]", "damage": "number", "rule": "F5BI-DM-300041", "patch": [{"op": "add", "path": "/site/supported_tmos_versions/-", "value": 7}]},
	{"at": "site.supported_tmos_versions[]", "damage": "object", "rule": "F5BI-DM-300041", "patch": [{"op": "add", "path": "/site/supported_tmos_versions/-", "value": {"name": "zz_unreadable"}}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		fs := data.stig.f5_big_ip_tmos_ndm.core.findings with input as json.patch(_core_base, c.patch)
		{x.status | some x in fs; x.stig_id == c.rule} == {"Open"}
	}
}

test_core_unreadable_evidence_is_open_2 if {
	every c in array.slice(_core_cases, 15, 30) {
		fs := data.stig.f5_big_ip_tmos_ndm.core.findings with input as json.patch(_core_base, c.patch)
		{x.status | some x in fs; x.stig_id == c.rule} == {"Open"}
	}
}

test_core_unreadable_evidence_is_open_3 if {
	every c in array.slice(_core_cases, 30, 45) {
		fs := data.stig.f5_big_ip_tmos_ndm.core.findings with input as json.patch(_core_base, c.patch)
		{x.status | some x in fs; x.stig_id == c.rule} == {"Open"}
	}
}
