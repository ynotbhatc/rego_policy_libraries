package stig.ansible_automation_controller_as_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"attest": {"controller_last_known_good_backup_stored": true, "controller_org_identity_provider_complete": true, "redhat_rpm_signing_keys_verified": true}, "collection_status": {"controller_users": "ok", "ldap_server_uris": "ok"}, "controller": {"authenticators": [{"enabled": true, "name": "Enterprise LDAP", "type": "ansible_base.authentication.authenticator_plugins.ldap"}], "http_redirect": {"location": "https://controller.example.com/", "status": 301}, "ldap_server_uris": ["ldaps://ldap.example.com:636"], "ping": {"ha": true}, "settings": {"authentication": {"SESSIONS_PER_USER": 5}, "logging": {"LOG_AGGREGATOR_ENABLED": true, "LOG_AGGREGATOR_HOST": "logs.example.com", "LOG_AGGREGATOR_LEVEL": "DEBUG", "LOG_AGGREGATOR_PORT": 514, "LOG_AGGREGATOR_TCP_TIMEOUT": 5, "LOG_AGGREGATOR_TYPE": "other", "LOG_AGGREGATOR_VERIFY_CERT": true}, "ui": {"CUSTOM_LOGIN_INFO": "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only. By using this IS (which includes any device attached to this IS), you consent to the following conditions: -The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations. -At any time, the USG may inspect and seize data stored on this IS. -Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose. -This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy. -Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details."}}, "users": [{"auth_source": "local", "username": "admin"}, {"auth_source": "ldap", "username": "jdoe"}]}, "host": {"chrony": {"activity_ok": true, "sources": ["192.0.2.123"]}, "dnf_automatic": {"apply_updates": "yes"}, "files": {"/var/log/nginx": {"group": "root", "mode": "0770", "owner": "nginx"}, "/var/log/supervisor": {"group": "root", "mode": "0770", "owner": "root"}, "/var/log/tower": {"group": "awx", "mode": "0750", "owner": "awx"}}, "luks": {"awx_volume": {"cipher": "aes-xts-plain64", "keysize": 512, "type": "LUKS2"}}, "pki": {"org_intermediate_in_ca_trust": true, "org_intermediate_present": true, "tower_cert_chain_verified_dow": true}, "rpm_verify_nofiles": [], "services": {"chronyd.service": {"state": "running", "status": "enabled"}}, "sysctl": {"crypto.fips_enabled": 1}, "systemd_units": {"dnf-automatic.timer": {"ActiveState": "active"}}, "var_log": {"available_bytes": 10737418240}}, "org_policy": {"log_buffer_min_bytes": 5368709120, "max_sessions_per_user": 5, "ntp_servers": ["192.0.2.123"]}}

_core_cases := [
	{"at": "controller.authenticators", "damage": "as an object", "rule": "APAS-AT-000047", "finding": "finding_r_apas_at_000047", "patch": [{"op": "replace", "path": "/controller/authenticators", "value": {"0": {"enabled": true, "name": "Enterprise LDAP", "type": "ansible_base.authentication.authenticator_plugins.ldap"}}}]},
	{"at": "controller.authenticators[]", "damage": "blank", "rule": "APAS-AT-000047", "finding": "finding_r_apas_at_000047", "patch": [{"op": "add", "path": "/controller/authenticators/-", "value": ""}]},
	{"at": "controller.authenticators[]", "damage": "number", "rule": "APAS-AT-000047", "finding": "finding_r_apas_at_000047", "patch": [{"op": "add", "path": "/controller/authenticators/-", "value": 7}]},
	{"at": "controller.authenticators[]", "damage": "text", "rule": "APAS-AT-000047", "finding": "finding_r_apas_at_000047", "patch": [{"op": "add", "path": "/controller/authenticators/-", "value": "unreadable"}]},
	{"at": "controller.authenticators[].type", "damage": "blank", "rule": "APAS-AT-000047", "finding": "finding_r_apas_at_000047", "patch": [{"op": "replace", "path": "/controller/authenticators/0/name", "value": "Local"}, {"op": "replace", "path": "/controller/authenticators/0/type", "value": ""}]},
	{"at": "host.chrony.sources", "damage": "as an object", "rule": "APAS-AT-000093", "finding": "finding_r_apas_at_000093", "patch": [{"op": "replace", "path": "/host/chrony/sources", "value": {"0": "192.0.2.123"}}]},
	{"at": "host.chrony.sources[]", "damage": "blank", "rule": "APAS-AT-000093", "finding": "finding_r_apas_at_000093", "patch": [{"op": "add", "path": "/host/chrony/sources/-", "value": ""}]},
	{"at": "host.chrony.sources[]", "damage": "number", "rule": "APAS-AT-000093", "finding": "finding_r_apas_at_000093", "patch": [{"op": "add", "path": "/host/chrony/sources/-", "value": 7}]},
	{"at": "host.chrony.sources[]", "damage": "object", "rule": "APAS-AT-000093", "finding": "finding_r_apas_at_000093", "patch": [{"op": "add", "path": "/host/chrony/sources/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "org_policy", "damage": "in a list", "rule": "APAS-AT-000017", "finding": "finding_r_apas_at_000017", "patch": [{"op": "replace", "path": "/org_policy", "value": [{"log_buffer_min_bytes": 5368709120, "max_sessions_per_user": 5, "ntp_servers": ["192.0.2.123"]}]}]},
	{"at": "org_policy", "damage": "null", "rule": "APAS-AT-000017", "finding": "finding_r_apas_at_000017", "patch": [{"op": "replace", "path": "/org_policy", "value": null}]},
	{"at": "org_policy", "damage": "number", "rule": "APAS-AT-000017", "finding": "finding_r_apas_at_000017", "patch": [{"op": "replace", "path": "/org_policy", "value": 7}]},
	{"at": "org_policy", "damage": "text", "rule": "APAS-AT-000017", "finding": "finding_r_apas_at_000017", "patch": [{"op": "replace", "path": "/org_policy", "value": "unreadable"}]},
	{"at": "org_policy.ntp_servers", "damage": "as an object", "rule": "APAS-AT-000093", "finding": "finding_r_apas_at_000093", "patch": [{"op": "replace", "path": "/org_policy/ntp_servers", "value": {"0": "192.0.2.123"}}]},
	{"at": "org_policy.ntp_servers[]", "damage": "blank", "rule": "APAS-AT-000093", "finding": "finding_r_apas_at_000093", "patch": [{"op": "add", "path": "/org_policy/ntp_servers/-", "value": ""}]},
	{"at": "org_policy.ntp_servers[]", "damage": "number", "rule": "APAS-AT-000093", "finding": "finding_r_apas_at_000093", "patch": [{"op": "add", "path": "/org_policy/ntp_servers/-", "value": 7}]},
	{"at": "org_policy.ntp_servers[]", "damage": "object", "rule": "APAS-AT-000093", "finding": "finding_r_apas_at_000093", "patch": [{"op": "add", "path": "/org_policy/ntp_servers/-", "value": {"name": "zz_unreadable"}}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		f := data.stig.ansible_automation_controller_as.core._judged(data.stig.ansible_automation_controller_as.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_2 if {
	every c in array.slice(_core_cases, 15, 30) {
		f := data.stig.ansible_automation_controller_as.core._judged(data.stig.ansible_automation_controller_as.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}
