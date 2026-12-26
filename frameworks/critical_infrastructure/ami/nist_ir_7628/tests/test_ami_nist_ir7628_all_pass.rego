# All-pass fixture for ami_nist_ir7628.main: one document holding the facts of all six control families
# (SG.AC, SG.AU, SG.IA, SG.SC, SG.CM, SG.IR) on which every control passes. It holds every field the family
# modules read, at the modules' own limits (timeout 30 minutes, alert threshold 80 percent, retention 365 days).
# Dates are computed from the evaluation time, so the fixture never expires.
package ami_nist_ir7628.all_pass_test

import data.ami_nist_ir7628.main
import rego.v1

_day_ns := 86400000000000

_at(days_from_now) := time.format([time.now_ns() + (days_from_now * _day_ns), "UTC", "2006-01-02T15:04:05Z07:00"])

all_pass_ami := {
	"access_control": {
		"policy": {"documented": true, "approved": true, "last_review_date": _at(-30)},
		"accounts": {"formal_provisioning": true, "formal_deprovisioning": true, "periodic_review": true},
		"enforcement": {"default_deny": true, "least_privilege": true, "privilege_separation": true},
		"sessions": {"secure_tokens": true, "timeout_minutes": 30, "concurrent_sessions_limited": true},
		"remote_access": {"mfa_required": true, "encrypted_channel": true, "vpn_required": true},
	},
	"audit": {
		"events_logged": [
			"user_login", "user_logout", "failed_authentication",
			"data_access", "data_modification", "configuration_change",
			"privilege_escalation", "meter_tamper_alert", "firmware_update",
		],
		"storage": {
			"capacity_monitoring_enabled": true,
			"alert_threshold_percent": 80,
			"auto_archive_enabled": true,
			"failure_alerting_enabled": true,
			"failure_response_documented": true,
			"retention_days": 365,
		},
		"protection": {"encrypted": true, "integrity_mechanism": "HMAC_SHA256", "write_protected": true},
		"siem": {"centralized_logging": true, "real_time_alerting": true, "correlation_enabled": true},
	},
	"identification_auth": {
		"devices": {
			"unique_identity_per_device": true,
			"authentication_required": true,
			"unauthenticated_devices_blocked": true,
			"credential_inventory": [{"device_id": "meter-0001", "last_key_rotation_date": _at(-1)}],
		},
		"pki": {
			"certificate_authority_trusted": true,
			"certificate_algorithm": "ECDSA-P256",
			"certificate_revocation_checking": true,
			"device_certificates": [{"device_id": "meter-0001", "expiry_date": _at(365)}],
		},
		"cryptography": {"fips_validated": true, "validation_level": 2},
		"mfa": {"enabled": true, "required_for_privileged": true, "second_factor": "hardware_token"},
	},
	"system_comms": {
		"policy": {"documented": true, "approved": true},
		"network": {"ot_it_segmented": true, "ami_isolated_from_internet": true, "firewall_between_zones": true},
		"encryption": {"tls_version": "TLS_1.3", "enabled_ciphers": ["AES-256-GCM", "CHACHA20-POLY1305"]},
		"rf_mesh": {"encrypted": true, "encryption_algorithm": "AES-256-CCM"},
		"key_management": {"hsm_used": true, "key_escrow_policy_defined": true, "master_key_rotation_days": 365},
		"pki": {"root_ca_offline": true, "intermediate_ca_online": true, "crl_or_ocsp_enabled": true},
		"storage": {"mdms_encrypted": true, "encryption_algorithm": "AES-256", "key_management_integrated": true},
	},
	"config_management": {
		"baseline": {
			"documented": true,
			"version_controlled": true,
			"components_covered": ["meter", "head-end", "network"],
			"last_review_date": _at(-30),
		},
		"change_control": {
			"formal_process": true,
			"approval_required": true,
			"testing_required": true,
			"rollback_capability": true,
		},
		"hardening": {
			"unnecessary_services_disabled": true,
			"default_passwords_changed": true,
			"unnecessary_ports_closed": true,
			"secure_protocols_only": true,
		},
		"least_functionality": {
			"application_whitelisting": true,
			"unnecessary_software_removed": true,
			"firmware_locked": true,
		},
		"inventory": {"components": ["meter-0001"], "last_updated": _at(-1)},
	},
	"incident_response": {
		"policy": {"documented": true, "approved": true, "ami_specific_procedures": true, "last_review_date": _at(-30)},
		"training": {"last_date": _at(-30), "ami_scenarios_covered": true},
		"testing": {"last_test_date": _at(-30), "type": "tabletop"},
		"detection": {"automated_alerting": true, "tamper_detection_integrated": true, "anomaly_detection_enabled": true},
		"reporting": {
			"internal_escalation_path_defined": true,
			"external_reporting_contacts_current": true,
			"reporting_timeframe_hours": 24,
		},
		"plan": {"scenarios_covered": [
			"mass_meter_compromise", "head_end_breach", "rf_network_jamming",
			"firmware_tampering", "data_exfiltration",
		]},
	},
}

_patched(path, value) := json.patch(all_pass_ami, [{"op": "replace", "path": path, "value": value}])

test_all_pass_ami_is_compliant if {
	r := main.compliance_report with input as all_pass_ami
	r.assessed_controls_compliant == true

	# 2026-12-25 decision 1: six of the 19 Rev 1 families are assessed, so Rev 1 is not shown compliant
	r.compliant == false
	r.compliance_level == "compliant_for_assessed_families"
	count(r.families_not_assessed) == 13
	r.assessed_controls == 32
	r.violations == []
	r.violation_count == 0
	r.total_controls > 0
}

test_all_pass_ami_stale_policy_review_names_the_control if {
	r := main.compliance_report with input as _patched("/access_control/policy/last_review_date", _at(-400))
	r.assessed_controls_compliant == false
	some v in r.violations
	startswith(v, "SG.AC-1")
}

test_all_pass_ami_session_timeout_as_string_names_the_control if {
	r := main.compliance_report with input as _patched("/access_control/sessions/timeout_minutes", "30")
	r.assessed_controls_compliant == false
	some v in r.violations
	startswith(v, "SG.AC-12")
}

test_all_pass_ami_prohibited_cipher_names_the_control if {
	r := main.compliance_report with input as _patched("/system_comms/encryption/enabled_ciphers", ["AES-256-GCM", "RC4"])
	r.assessed_controls_compliant == false
	some v in r.violations
	startswith(v, "SG.SC-9")
}

test_all_pass_ami_missing_certificate_inventory_names_the_control if {
	r := main.compliance_report with input as json.patch(all_pass_ami, [{"op": "remove", "path": "/identification_auth/pki/device_certificates"}])
	r.assessed_controls_compliant == false
	some v in r.violations
	startswith(v, "SG.IA-3")
}

test_all_pass_ami_uncovered_ir_scenario_names_the_control if {
	r := main.compliance_report with input as _patched("/incident_response/plan/scenarios_covered", ["head_end_breach"])
	r.assessed_controls_compliant == false
	some v in r.violations
	startswith(v, "SG.IR-1")
}
