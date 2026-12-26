# All-pass fixture for ami_headend.main: an MDMS head-end on which every check of
# ami.headend.security (API gateway, database, audit logging, network, patching) passes.
# It holds every field the policy reads, at the policy's own limits where it has one
# (JWT expiry 60 minutes, retention 365 days, patch SLAs 30 and 60 days).
package ami_headend.all_pass_test

import data.ami_headend.main
import rego.v1

all_pass_headend := {"mdms": {
	"api_gateway": {
		"authentication": {
			"mfa_enabled": true,
			"mfa_required_for_admin": true,
			"mfa_method": "hardware_token",
			"oauth2_enabled": true,
			"jwt_expiry_minutes": 60,
			"refresh_token_rotation": true,
		},
		"authorization": {"rbac_enabled": true, "default_deny": true, "roles": ["operator", "auditor"]},
		"transport": {
			"tls_minimum_version": "TLS_1.2",
			"ssl_disabled": true,
			"tls_1_0_disabled": true,
			"tls_1_1_disabled": true,
		},
		"protection": {"input_validation": true, "rate_limiting_enabled": true, "request_size_limit_enforced": true},
	},
	"database": {
		"encryption": {"at_rest": true, "algorithm": "AES-256", "tde_enabled": true, "key_management": "HSM"},
		"network": {
			"public_access_disabled": true,
			"isolated_to_private_subnet": true,
			"default_port_changed": true,
			"ssl_required_for_connections": true,
			"connection_tls_version": "TLS_1.3",
		},
		"access": {
			"per_application_accounts": true,
			"shared_admin_account_disabled": true,
			"least_privilege_per_account": true,
		},
	},
	"audit_logging": {
		"events_logged": [
			"user_login", "user_logout", "failed_authentication",
			"data_access", "data_modification", "configuration_change",
			"privilege_escalation", "api_call", "meter_command_issued",
			"firmware_update_triggered",
		],
		"retention_days": 365,
		"encrypted": true,
		"integrity_protection": "HMAC_SHA256",
		"write_once_storage": true,
		"siem_integrated": true,
		"real_time_alerting": true,
		"alert_on_critical_events": true,
	},
	"network": {
		"ot_it_separation": true,
		"firewall_between_zones": true,
		"internet_facing": false,
		"dmz_used": true,
		"bastion_host_required": true,
		"direct_ssh_blocked": true,
	},
	"patching": {"critical_patch_max_days": 30, "high_patch_max_days": 60, "vulnerability_scanning_enabled": true},
}}

_patched(path, value) := json.patch(all_pass_headend, [{"op": "replace", "path": path, "value": value}])

test_all_pass_headend_is_compliant if {
	r := main.compliance_report with input as all_pass_headend
	r.compliant == true
	r.violations == []
	r.violation_count == 0
	r.total_controls > 0
}

test_all_pass_headend_long_jwt_names_the_control if {
	r := main.compliance_report with input as _patched("/mdms/api_gateway/authentication/jwt_expiry_minutes", 61)
	r.compliant == false
	some v in r.violations
	startswith(v, "HEADEND-API-2")
}

test_all_pass_headend_retention_as_string_names_the_control if {
	r := main.compliance_report with input as _patched("/mdms/audit_logging/retention_days", "365")
	r.compliant == false
	some v in r.violations
	startswith(v, "HEADEND-AUD-2")
}

test_all_pass_headend_missing_audit_event_names_the_control if {
	r := main.compliance_report with input as json.patch(all_pass_headend, [{"op": "remove", "path": "/mdms/audit_logging/events_logged/0"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "HEADEND-AUD-1")
}

test_all_pass_headend_internet_facing_names_the_control if {
	r := main.compliance_report with input as json.patch(_patched("/mdms/network/internet_facing", true), [{"op": "replace", "path": "/mdms/network/dmz_used", "value": false}])
	r.compliant == false
	some v in r.violations
	startswith(v, "HEADEND-NET-2")
}

# Validation 2026-12-25: internet-facing behind a DMZ meets HEADEND-NET-2.
test_all_pass_headend_internet_facing_behind_dmz_has_no_net_2 if {
	r := main.compliance_report with input as _patched("/mdms/network/internet_facing", true)
	every v in r.violations {
		not startswith(v, "HEADEND-NET-2")
	}
}
