package stig.cisco_asa_ips_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"attest": {"vdb_updates_installed_regularly": true}, "config": {"lines": ["hostname example", "logging host inside 192.0.2.50 6/1514", "access-list FIREPOWER_REDIRECT extended permit ip any any", "service-policy global_policy global", "class-map FIREPOWER_SFR", " match access-list FIREPOWER_REDIRECT", "policy-map global_policy", " class inspection_default", "  inspect dns", " class FIREPOWER_SFR", "  sfr fail-open"], "sections": {"class-map FIREPOWER_SFR": ["match access-list FIREPOWER_REDIRECT"], "policy-map global_policy": ["class inspection_default", "class FIREPOWER_SFR"], "policy-map global_policy > class FIREPOWER_SFR": ["sfr fail-open"], "policy-map global_policy > class inspection_default": ["inspect dns"]}}, "declared": {"alert_recipients": ["soc@example.com"]}, "firepower": {"access_policy": {"name": "ASA_ACP", "network_analysis_policy": "Balanced Security and Connectivity", "rules": [{"action": "BLOCK_RESET_INTERACTIVE", "enableSyslog": true, "enabled": true, "filePolicy": "BLOCK_MALWARE", "ipsPolicy": "DOD_IPS", "logBegin": false, "logEnd": true, "name": "INSPECT_ALL"}]}, "amp_alert_responses": ["SOC_MAIL"], "email_alerts": [{"name": "SOC_MAIL", "relay_host": "192.0.2.25", "to": ["soc@example.com"]}], "file_policies": [{"name": "BLOCK_MALWARE", "rules": [{"action": "BLOCK_MALWARE", "protocols": ["ANY"]}]}], "intrusion_policies": [{"name": "DOD_IPS", "syslog_alerting": true}], "rule_updates": {"frequency": "DAILY", "reapply_access_policies": true, "reapply_intrusion_policies": true, "recurring": true}, "security_intelligence_feed": {"frequency": "2 hours"}, "syslog_alerts": [{"facility": "LOCAL4", "host": "192.0.2.50", "name": "SIEM", "port": 1514, "severity": "ALERT"}]}}

_core_cases := [
	{"at": "declared.alert_recipients[]", "damage": "blank", "rule": "CASA-IP-000280", "finding": "finding_r_casa_ip_000280", "patch": [{"op": "add", "path": "/declared/alert_recipients/-", "value": ""}]},
	{"at": "firepower.access_policy.rules[]", "damage": "empty object", "rule": "CASA-IP-000040", "finding": "finding_r_casa_ip_000040", "patch": [{"op": "add", "path": "/firepower/access_policy/rules/-", "value": {}}]},
	{"at": "firepower.amp_alert_responses[]", "damage": "blank", "rule": "CASA-IP-000280", "finding": "finding_r_casa_ip_000280", "patch": [{"op": "add", "path": "/firepower/amp_alert_responses/-", "value": ""}]},
	{"at": "firepower.amp_alert_responses[]", "damage": "empty object", "rule": "CASA-IP-000280", "finding": "finding_r_casa_ip_000280", "patch": [{"op": "add", "path": "/firepower/amp_alert_responses/-", "value": {}}]},
	{"at": "firepower.amp_alert_responses[]", "damage": "null", "rule": "CASA-IP-000280", "finding": "finding_r_casa_ip_000280", "patch": [{"op": "add", "path": "/firepower/amp_alert_responses/-", "value": null}]},
	{"at": "firepower.amp_alert_responses[]", "damage": "number", "rule": "CASA-IP-000280", "finding": "finding_r_casa_ip_000280", "patch": [{"op": "add", "path": "/firepower/amp_alert_responses/-", "value": 7}]},
	{"at": "firepower.amp_alert_responses[]", "damage": "object", "rule": "CASA-IP-000280", "finding": "finding_r_casa_ip_000280", "patch": [{"op": "add", "path": "/firepower/amp_alert_responses/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "firepower.email_alerts[]", "damage": "blank", "rule": "CASA-IP-000280", "finding": "finding_r_casa_ip_000280", "patch": [{"op": "add", "path": "/firepower/email_alerts/-", "value": ""}]},
	{"at": "firepower.email_alerts[]", "damage": "empty object", "rule": "CASA-IP-000280", "finding": "finding_r_casa_ip_000280", "patch": [{"op": "add", "path": "/firepower/email_alerts/-", "value": {}}]},
	{"at": "firepower.email_alerts[]", "damage": "null", "rule": "CASA-IP-000280", "finding": "finding_r_casa_ip_000280", "patch": [{"op": "add", "path": "/firepower/email_alerts/-", "value": null}]},
	{"at": "firepower.email_alerts[]", "damage": "number", "rule": "CASA-IP-000280", "finding": "finding_r_casa_ip_000280", "patch": [{"op": "add", "path": "/firepower/email_alerts/-", "value": 7}]},
	{"at": "firepower.email_alerts[]", "damage": "text", "rule": "CASA-IP-000280", "finding": "finding_r_casa_ip_000280", "patch": [{"op": "add", "path": "/firepower/email_alerts/-", "value": "unreadable"}]},
	{"at": "firepower.email_alerts[].name", "damage": "in a list", "rule": "CASA-IP-000520", "finding": "finding_r_casa_ip_000520", "patch": [{"op": "replace", "path": "/firepower/email_alerts/0/name", "value": ["SOC_MAIL"]}]},
	{"at": "firepower.email_alerts[].name", "damage": "in an object", "rule": "CASA-IP-000520", "finding": "finding_r_casa_ip_000520", "patch": [{"op": "replace", "path": "/firepower/email_alerts/0/name", "value": {"name": "SOC_MAIL"}}]},
	{"at": "firepower.email_alerts[].name", "damage": "null", "rule": "CASA-IP-000520", "finding": "finding_r_casa_ip_000520", "patch": [{"op": "replace", "path": "/firepower/email_alerts/0/name", "value": null}]},
	{"at": "firepower.email_alerts[].name", "damage": "number", "rule": "CASA-IP-000520", "finding": "finding_r_casa_ip_000520", "patch": [{"op": "replace", "path": "/firepower/email_alerts/0/name", "value": 7}]},
	{"at": "firepower.file_policies[]", "damage": "blank", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "add", "path": "/firepower/file_policies/-", "value": ""}]},
	{"at": "firepower.file_policies[]", "damage": "empty object", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "add", "path": "/firepower/file_policies/-", "value": {}}]},
	{"at": "firepower.file_policies[]", "damage": "null", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "add", "path": "/firepower/file_policies/-", "value": null}]},
	{"at": "firepower.file_policies[]", "damage": "number", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "add", "path": "/firepower/file_policies/-", "value": 7}]},
	{"at": "firepower.file_policies[]", "damage": "text", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "add", "path": "/firepower/file_policies/-", "value": "unreadable"}]},
	{"at": "firepower.file_policies[].rules", "damage": "as an object", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "replace", "path": "/firepower/file_policies/0/rules", "value": {"0": {"action": "BLOCK_MALWARE", "protocols": ["ANY"]}}}]},
	{"at": "firepower.file_policies[].rules[]", "damage": "blank", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "add", "path": "/firepower/file_policies/0/rules/-", "value": ""}]},
	{"at": "firepower.file_policies[].rules[]", "damage": "empty object", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "add", "path": "/firepower/file_policies/0/rules/-", "value": {}}]},
	{"at": "firepower.file_policies[].rules[]", "damage": "null", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "add", "path": "/firepower/file_policies/0/rules/-", "value": null}]},
	{"at": "firepower.file_policies[].rules[]", "damage": "number", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "add", "path": "/firepower/file_policies/0/rules/-", "value": 7}]},
	{"at": "firepower.file_policies[].rules[]", "damage": "text", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "add", "path": "/firepower/file_policies/0/rules/-", "value": "unreadable"}]},
	{"at": "firepower.file_policies[].rules[].protocols[]", "damage": "blank", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "add", "path": "/firepower/file_policies/0/rules/0/protocols/-", "value": ""}]},
	{"at": "firepower.file_policies[].rules[].protocols[]", "damage": "blank rows", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "replace", "path": "/firepower/file_policies/0/rules/0/protocols/0", "value": ""}]},
	{"at": "firepower.file_policies[].rules[].protocols[]", "damage": "empty object", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "add", "path": "/firepower/file_policies/0/rules/0/protocols/-", "value": {}}]},
	{"at": "firepower.file_policies[].rules[].protocols[]", "damage": "in a list", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "replace", "path": "/firepower/file_policies/0/rules/0/protocols/0", "value": ["ANY"]}]},
	{"at": "firepower.file_policies[].rules[].protocols[]", "damage": "null", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "add", "path": "/firepower/file_policies/0/rules/0/protocols/-", "value": null}]},
	{"at": "firepower.file_policies[].rules[].protocols[]", "damage": "number", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "add", "path": "/firepower/file_policies/0/rules/0/protocols/-", "value": 7}]},
	{"at": "firepower.file_policies[].rules[].protocols[]", "damage": "object", "rule": "CASA-IP-000190", "finding": "finding_r_casa_ip_000190", "patch": [{"op": "add", "path": "/firepower/file_policies/0/rules/0/protocols/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "firepower.intrusion_policies[]", "damage": "blank", "rule": "CASA-IP-000040", "finding": "finding_r_casa_ip_000040", "patch": [{"op": "add", "path": "/firepower/intrusion_policies/-", "value": ""}]},
	{"at": "firepower.intrusion_policies[]", "damage": "empty object", "rule": "CASA-IP-000040", "finding": "finding_r_casa_ip_000040", "patch": [{"op": "add", "path": "/firepower/intrusion_policies/-", "value": {}}]},
	{"at": "firepower.intrusion_policies[]", "damage": "null", "rule": "CASA-IP-000040", "finding": "finding_r_casa_ip_000040", "patch": [{"op": "add", "path": "/firepower/intrusion_policies/-", "value": null}]},
	{"at": "firepower.intrusion_policies[]", "damage": "number", "rule": "CASA-IP-000040", "finding": "finding_r_casa_ip_000040", "patch": [{"op": "add", "path": "/firepower/intrusion_policies/-", "value": 7}]},
	{"at": "firepower.intrusion_policies[]", "damage": "text", "rule": "CASA-IP-000040", "finding": "finding_r_casa_ip_000040", "patch": [{"op": "add", "path": "/firepower/intrusion_policies/-", "value": "unreadable"}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		f := data.stig.cisco_asa_ips.core._judged(data.stig.cisco_asa_ips.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_2 if {
	every c in array.slice(_core_cases, 15, 30) {
		f := data.stig.cisco_asa_ips.core._judged(data.stig.cisco_asa_ips.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_3 if {
	every c in array.slice(_core_cases, 30, 45) {
		f := data.stig.cisco_asa_ips.core._judged(data.stig.cisco_asa_ips.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}
