# All-pass fixture for the NCSC CAF entrypoint (ncsc_caf.main.compliance_report): every fact the seven principle
# modules read (A3, B2, B3, B4, B5, C1, D1), set so that all 23 contributing outcomes are "achieved". Thresholds
# are the strong (fully achieved) ones from the modules themselves. Values are ages in days or hours, so nothing
# expires.

package ncsc_caf.all_pass_test

import rego.v1

import data.ncsc_caf.main

caf_all_pass := {
	"asset_management": {
		"cmdb_exists": true,
		"coverage_pct": 98,
		"last_audit_days": 14,
		"automated_discovery": true,
		"critical_assets_classified": true,
	},
	"identity_access": {
		"mfa_enforcement": {"enabled": true, "coverage": "all_users", "privileged_mfa": true},
		"account_review": {"last_review_days": 90},
		"auth_protocols": {"ntlm_disabled": true},
		"min_access_enforced": true,
		"privileged_accounts": {
			"dedicated_accounts": true,
			"time_bound_access": true,
			"activity_logged": true,
			"leavers_automated": true,
		},
		"access_logs": {"collected": true, "monitored": true, "unauth_access_alerts": true},
		"access_revocation": {"automated": true},
	},
	"device_management": {
		"mdm_deployed": true,
		"mdm_enrollment_coverage_pct": 98,
		"certificate_auth": true,
		"paw_enforced": true,
		"unknown_device_scanning": true,
	},
	"data_in_transit": {
		"all_links_encrypted": true,
		"tls_min_version": "1.2",
		"unencrypted_protocols_in_use": [],
		"cert_validity_days_remaining": 120,
	},
	"stored_data": {
		"encryption_at_rest": true,
		"backup_exists": true,
		"backup_segregated": true,
		"backup_age_days": 1,
		"restore_test_days": 14,
	},
	"mobile_data": {
		"device_encryption": true,
		"mdm_enrolled": true,
		"remote_wipe_configured": true,
		"data_minimised": true,
	},
	"system_security": {
		"network_segmentation": {
			"dmz_configured": true,
			"input_validation_enforced": true,
			"internet_routing_blocked_from_critical": true,
			"ot_it_separated": true,
		},
		"secure_configuration": {
			"baseline_compliance_pct": 95,
			"config_drift_monitoring": true,
			"default_accounts_disabled": true,
			"software_allowlisting": true,
		},
		"secure_management": {
			"admin_from_paw_only": true,
			"malware_protection": true,
			"malware_signatures_days": 1,
			"unauthorised_software_count": 0,
		},
		"vulnerability_management": {
			"critical_patch_age_days": 7,
			"eol_software_count": 0,
			"pentest_age_days": 180,
			"vuln_scan_age_days": 3,
		},
	},
	"resilience": {
		"bc_dr_plan": {
			"exists": true,
			"covers_essential_functions": true,
			"rto_rpo_defined": true,
			"last_review_days": 180,
			"tested_days": 180,
		},
		"backups": {
			"automated": true,
			"backup_age_hours": 12,
			"comprehensive_coverage": true,
			"offline_backup_exists": true,
			"ransomware_resilient": true,
			"restore_test_age_days": 14,
		},
		"network_segregation": {
			"business_system_separated": true,
			"essential_function_isolated": true,
			"geographic_redundancy": true,
			"no_internet_from_critical": true,
			"redundant_paths": true,
		},
	},
	"security_monitoring": {
		"log_sources": {
			"all_assets_covered": true,
			"coverage_pct": 98,
			"host_based_monitoring": true,
			"network_monitoring": true,
		},
		"log_integrity": {
			"access_restricted": true,
			"audit_trail_enabled": true,
			"retention_days": 400,
			"worm_or_append_only": true,
		},
		"ntp": {"sources_consistent": true, "synchronized": true},
		"alerting": {
			"continuous_monitoring": true,
			"ids_deployed": true,
			"ioc_feed_age_hours": 6,
			"ioc_feeds_integrated": true,
			"signature_age_hours": 6,
		},
		"alert_triage": {
			"mean_triage_hours": 2,
			"process_documented": true,
			"ticketing_integrated": true,
			"triage_sla_defined": true,
		},
		"threat_intel": {
			"analyst_reviewed": true,
			"feed_count": 3,
			"feeds_configured": true,
			"integrated_with_siem": true,
			"last_update_hours": 6,
		},
	},
	"incident_response": {
		"plan": {
			"exists": true,
			"communications_documented": true,
			"covers_nis_incidents": true,
			"last_review_days": 180,
			"roles_defined": true,
		},
		"capability": {
			"escalation_paths_defined": true,
			"ir_retainer_exists": true,
			"response_time_sla_hours": 2,
			"soc_available": true,
			"soc_hours": "24x7",
		},
		"exercises": {
			"functional_exercise_days": 180,
			"last_exercise_days": 180,
			"post_exercise_actions_tracked": true,
			"tabletop_conducted": true,
		},
	},
}

test_caf_all_pass_is_compliant if {
	r := main.compliance_report with input as caf_all_pass
	r.assessed_outcomes_compliant == true

	# 2026-12-25 decision 1: the 23 assessed outcomes are not the whole CAF 4.0, so the standard is not shown compliant
	r.compliant == false
	r.assessed_controls == 23
	r.standard_total == null
	"A1" in r.contributing_outcomes_not_assessed
	r.violation_count == 0
	count(r.violations) == 0
	r.total_controls == 23
	r.failed_controls == 0
	r.passed_controls == 23
	r.achievement_pct == 100
}

test_caf_all_pass_weak_mfa_coverage_is_named if {
	inp := object.union(caf_all_pass, {"identity_access": {"mfa_enforcement": {"coverage": "admins_only"}}})
	r := main.compliance_report with input as inp
	r.compliant == false
	"NCSC CAF B2.a: contributing outcome is partially achieved" in r.violations
}

test_caf_all_pass_stale_backup_is_named if {
	inp := object.union(caf_all_pass, {"stored_data": {"backup_age_days": "1"}})
	r := main.compliance_report with input as inp
	r.compliant == false
	count([m | some m in r.violations; startswith(m, "NCSC CAF B3.")]) > 0
}

test_caf_all_pass_missing_fact_is_named if {
	inp := json.remove(caf_all_pass, ["incident_response/capability/ir_retainer_exists"])
	r := main.compliance_report with input as inp
	r.compliant == false
	count([m | some m in r.violations; startswith(m, "NCSC CAF D1.")]) > 0
}

test_caf_all_pass_unencrypted_protocol_in_use_is_named if {
	inp := object.union(caf_all_pass, {"data_in_transit": {"unencrypted_protocols_in_use": ["telnet"]}})
	r := main.compliance_report with input as inp
	r.compliant == false
	count([m | some m in r.violations; startswith(m, "NCSC CAF B3.")]) > 0
}

# count("") and count({}) are 0: only an empty list says no unencrypted protocol is in use.
test_caf_all_pass_unencrypted_protocols_must_be_a_list if {
	every bad in ["", {}, "none", null, 0] {
		inp := object.union(caf_all_pass, {"data_in_transit": {"unencrypted_protocols_in_use": bad}})
		r := main.compliance_report with input as inp
		r.compliant == false
		"NCSC CAF B3.b: contributing outcome is partially achieved" in r.violations
	}
}
