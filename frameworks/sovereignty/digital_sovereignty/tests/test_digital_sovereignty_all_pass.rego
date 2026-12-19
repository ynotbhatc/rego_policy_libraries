# All-pass fixture for the digital sovereignty entrypoint (digital_sovereignty.main.compliance_report): every fact
# the eleven domain modules read. Data residency, cryptographic and AI sovereignty reuse the passing inputs of their
# own tests (data_residency_fixes_test.good and the two others); the other eight domains are written out below.
# Home jurisdiction is DE. Every date is computed from the evaluation time (_at), so nothing expires.

package digital_sovereignty.all_pass_test

import rego.v1

import data.digital_sovereignty.ai_sovereignty_fixes_test
import data.digital_sovereignty.cryptographic_sovereignty_fixes_test
import data.digital_sovereignty.data_residency_fixes_test
import data.digital_sovereignty.main

_at(days_from_now) := time.format([time.now_ns() + (days_from_now * 86400000000000), "UTC", "2006-01-02T15:04:05Z07:00"])

_recent := _at(-30)

_breach_notification := {"breach_notification": {
	"notification_timeline_hours": 48,
	"early_warning_timeline_hours": 12,
	"policy_documented": true,
	"procedure_tested_date": _recent,
	"procedure_test_frequency_days": 365,
	"supervisory_authority_contact_in_jurisdiction": true,
	"notification_channel_in_jurisdiction": true,
	"data_processor_notification_procedure": true,
	"breach_register_maintained": true,
	"forensic_evidence_jurisdiction": "DE",
	"breach_comms_encrypted": true,
	"law_enforcement_disclosure_controlled": true,
}}

_cyber_resilience := {"cyber_resilience": {
	"redundancy": {
		"critical_systems_have_active_redundancy": true,
		"failover_tested_date": _recent,
		"failover_test_frequency_days": 365,
	},
	"backup_and_recovery": {
		"recovery_test_met_rto": true,
		"recovery_test_met_rpo": true,
		"recovery_tested_date": _recent,
		"recovery_test_frequency_days": 365,
		"backup_immutability_enforced": true,
		"backup_location_sovereign": true,
	},
	"adversarial_testing": {"red_team_conducted": true, "red_team_date": _recent, "red_team_frequency_days": 365},
	"incident_response": {
		"ir_plan_documented": true,
		"roles_formally_assigned": true,
		"ir_plan_tested_date": _recent,
		"ir_plan_test_frequency_days": 365,
		"nation_state_scenario_included": true,
	},
	"threat_intelligence": {"feeds_active": true, "feeds_integrated_into_soc": true},
	"supply_chain_resilience": {
		"assessment_conducted": true,
		"critical_suppliers_have_alternatives": true,
		"assessment_date": _recent,
		"assessment_frequency_days": 365,
	},
	"metrics": {"mttr_tracked": true, "mttr_hours": 4, "mttr_threshold_hours": 24},
	"governance": {
		"board_review_date": _recent,
		"board_cyber_resilience_review_frequency_days": 90,
		"cyber_resilience_training_date": _recent,
		"cyber_resilience_training_frequency_days": 365,
	},
}}

_dora := {"dora": {
	"is_microenterprise": false,
	"ict_risk_management_framework_documented": true,
	"ict_risk_framework_reviewed_date": _recent,
	"ict_risk_framework_review_frequency_days": 365,
	"ict_asset_register_maintained": true,
	"ict_asset_register_reviewed_date": _recent,
	"ict_asset_register_review_frequency_days": 365,
	"rto_defined": true,
	"rpo_defined": true,
	"business_continuity_plan_documented": true,
	"business_continuity_tested_date": _recent,
	"business_continuity_test_frequency_days": 365,
	"major_incident_classification_defined": true,
	"initial_notification_timeline_hours": 4,
	"initial_notification_hours_from_awareness": 12,
	"intermediate_report_timeline_hours": 72,
	"digital_resilience_testing_conducted": true,
	"digital_resilience_test_date": _recent,
	"digital_resilience_test_frequency_days": 365,
	"tlpt_required": true,
	"tlpt_conducted": true,
	"tlpt_date": _at(-100),
	"tlpt_frequency_years": 3,
	"critical_ict_providers_register_maintained": true,
	"critical_ict_providers": [{"provider_name": "Provider A", "exit_strategy_documented": true, "contractual_requirements_met": true, "pct_critical_functions": 30}],
	"concentration_risk_threshold_pct": 50,
}}

_geopolitical := {"geopolitical_risk": {
	"risk_register_maintained": true,
	"designated_sovereign_risk_owner": true,
	"review_frequency_days": 180,
	"last_risk_review_date": _recent,
	"geopolitical_event_triggers": [{"response_procedure_documented": true, "activation_criteria_defined": true}],
	"country_exit_procedures": [{"data_egress_procedure_documented": true, "infrastructure_withdrawal_plan": true}],
	"supply_chain_geopolitical_assessment": {
		"conducted": true,
		"critical_suppliers_mapped": true,
		"alternative_suppliers_identified": true,
	},
	"regulatory_change_monitoring": {
		"process_documented": true,
		"notification_mechanism": true,
		"jurisdictions_monitored": ["DE", "FR"],
	},
}}

_infrastructure := {
	"concentration_limits": {"max_single_provider_pct": 70, "max_foreign_provider_pct": 50},
	"cloud_providers": [
		{"provider_name": "Provider A", "hq_country": "DE"},
		{"provider_name": "Provider B", "hq_country": "US", "data_processed_pct": 20, "subject_to_cloud_act": true},
	],
	"infrastructure_components": [
		{
			"component_id": "app-cluster-1",
			"data_classification": "sovereign",
			"deployment_type": "sovereign_cloud",
			"subject_to_foreign_surveillance_law": true,
			"mitigation": {"sovereign_cloud_used": true},
			"foreign_government_access_risk": "low",
		},
		{
			"component_id": "app-cluster-2",
			"data_classification": "sensitive",
			"deployment_type": "private_cloud",
			"mitigation": {"encryption_before_upload": true},
			"foreign_government_access_risk": "none",
		},
		{
			"component_id": "app-cluster-3",
			"data_classification": "restricted",
			"deployment_type": "on_prem",
			"subject_to_foreign_surveillance_law": false,
			"foreign_government_access_risk": "none",
		},
	],
	"hardware_components": [{
		"component_id": "srv-1",
		"component_type": "server",
		"manufacturer_country": "DE",
		"supply_chain_audited": true,
		"firmware_origin_country": "DE",
		"known_vulnerabilities": {"hardware_backdoor": false},
	}],
	"network_infrastructure": {
		"dns_provider": {"under_foreign_jurisdiction": false, "location_country": "DE"},
		"cdn": {"content_cached_in_approved_regions": true},
	},
	"exit_strategy": {
		"documented": true,
		"portability_tested": true,
		"data_portability_format_open": true,
		"estimated_migration_days": 60,
	},
	"surveillance_law_response": {
		"procedure_documented": true,
		"legal_counsel_on_retainer": true,
		"cloud_act_specific_procedure": true,
		"fisa_702_specific_procedure": true,
		"challenge_mechanism_available": true,
		"notification_to_data_owner_required": true,
	},
	"vendor_lock_in_assessment": {
		"conducted": true,
		"exit_cost_acceptable": true,
		"proprietary_api_dependencies": [{"name": "Proprietary storage API", "mitigation_documented": true}],
	},
}

_network := {
	"dns_configuration": {
		"resolver_under_org_control": true,
		"resolver_location_country": "DE",
		"dnssec_enabled": true,
		"dns_logs_retained_days": 365,
		"public_dns_providers_blocked": true,
		"zone_transfers_controlled": true,
	},
	"bgp_configuration": {
		"rpki_deployed": true,
		"route_origin_validation": true,
		"route_filtering_enabled": true,
		"routes_documented": true,
		"peer_list_reviewed_date": _recent,
	},
	"traffic_routing": {
		"sensitive_traffic_transits_foreign_country": true,
		"encrypted_if_transits_foreign": true,
		"traffic_routed_over_approved_paths": true,
	},
	"internet_egress": {
		"single_controlled_egress_point": true,
		"traffic_inspected_at_egress": true,
		"egress_country": "DE",
		"allowed_destinations_documented": true,
		"blocked_destinations_documented": true,
	},
	"network_monitoring": {
		"netflow_collection_enabled": true,
		"retention_days": 180,
		"anomaly_detection_enabled": true,
		"foreign_destination_alerting": true,
	},
	"private_connectivity": {"dedicated_links_for_sensitive": {"used": true}},
	"network_segments": [{
		"segment_id": "seg-core",
		"routing_policy_documented": true,
		"handles_regulated_data": true,
		"encrypted_in_transit": true,
		"location_country": "DE",
	}],
}

_operational := {
	"personnel": [{
		"person_id": "u1",
		"access_level": "admin",
		"vetting_current": true,
		"location_country": "DE",
		"foreign_government_connection": false,
	}],
	"vendor_access": [{
		"vendor_id": "v1",
		"vendor_hq_country": "US",
		"data_classification_accessed": "sovereign",
		"sessions_monitored": true,
		"sessions_logged": true,
		"access_requires_approval": true,
		"just_in_time_access": true,
	}],
	"support_contracts": [{
		"contract_id": "sc1",
		"support_personnel_location": "US",
		"data_handling_agreement": true,
		"right_to_refuse_foreign_access": true,
		"foreign_government_disclosure_clause": true,
	}],
	"privileged_access_management": {
		"pam_solution_deployed": true,
		"credential_vaulting_enabled": true,
		"session_recording_enabled": true,
		"just_in_time_provisioning": true,
		"privileged_access_review_current": true,
		"review_frequency_days": 90,
	},
	"foreign_access_requests": {
		"policy_documented": true,
		"legal_review_required": true,
		"notification_to_data_owner": true,
		"right_to_challenge": true,
	},
	"remote_operations": {
		"vpn_in_jurisdiction": true,
		"jump_host_in_jurisdiction": true,
		"remote_from_approved_countries_only": true,
	},
}

_software := {
	"sbom": {
		"maintained": true,
		"format": "spdx",
		"last_updated": _at(-5),
		"coverage_pct": 98,
		"includes_transitive_dependencies": true,
	},
	"software_components": [
		{
			"component_id": "os-1",
			"name": "Operating system",
			"component_type": "os",
			"vendor_country": "US",
			"source_available": true,
			"audited": true,
			"forced_update_mechanism": true,
			"forced_update_mitigation_documented": true,
			"telemetry_to_vendor": true,
			"telemetry_can_be_disabled": true,
			"license_type": "open_source",
			"license_reviewed": true,
		},
		{
			"component_id": "mw-1",
			"name": "Message broker",
			"component_type": "middleware",
			"vendor_country": "US",
			"source_available": true,
			"telemetry_to_vendor": true,
			"telemetry_scoped_to_non_regulated": true,
			"license_type": "proprietary",
			"forced_update_mechanism": false,
		},
	],
	"update_mechanisms": [{
		"software_id": "os-1",
		"update_type": "vendor_pushed",
		"requires_approval_before_update": true,
		"update_source_in_jurisdiction": true,
	}],
	"software_provenance": {
		"signing": {"all_artifacts_signed": true, "key_in_approved_jurisdiction": true},
		"verification": {"integrity_checked_on_deploy": true, "hash_validation": true},
	},
	"dependency_management": {
		"private_registry_used": true,
		"registry_in_approved_jurisdiction": true,
		"dependency_pinning_enforced": true,
		"vulnerability_scanning": {"enabled": true, "last_scan_date": _at(-2)},
	},
	"code_repositories": [{
		"repo_id": "repo-1",
		"location_country": "DE",
		"hosting_provider_jurisdiction": "DE",
		"access_controls_adequate": true,
	}],
}

# Rows for the lists the three reused inputs leave empty or bare, so the row-level facts of data residency,
# cryptographic and AI sovereignty are read, and a computed audit date in place of the far-future frequency the
# AI input uses to avoid dating.
_enrich := {
	"approved_jurisdictions": ["DE", "FR"],
	"cloud_resources": [{
		"resource_id": "r1",
		"region": "eu-central-1",
		"country": "DE",
		"stores_regulated_data": true,
		"data_classification": "sovereign",
		"infrastructure_type": "private_cloud",
	}],
	"backup_configurations": [{"resource_id": "r1", "backup_country": "DE", "offsite_country": "DE"}],
	"data_flows": [{
		"flow_id": "flow-1",
		"source_country": "DE",
		"destination_country": "FR",
		"data_classification": "sensitive",
		"transfer_mechanism_documented": true,
	}],
	"encrypted_resources": [{
		"resource_id": "vol-1",
		"data_classification": "sovereign",
		"key_management": "customer_managed",
		"hyok_enabled": true,
		"key_location_country": "DE",
		"algorithm": "AES-256",
	}],
	"encrypted_resources_in_transit": [{
		"connection_id": "conn-1",
		"involves_regulated_data": true,
		"tls_version": "1.3",
		"cipher_suite": "TLS_AES_256_GCM_SHA384",
	}],
	"key_management_policies": {"escrow": {"exists": true, "foreign_entity_holds_keys": false}},
	"ai_services": [{
		"service_id": "svc-1",
		"service_name": "Example inference service",
		"deployment_type": "saas",
		"provider_hq_country": "US",
		"data_classification_processed": "sensitive",
		"data_sent_for_inference": false,
		"data_used_for_training": true,
		"opt_out_of_training": {"enabled": true},
		"data_retention_by_provider_days": 0,
		"inference_location_country": "DE",
	}],
	"ml_models": [{
		"model_id": "model-1",
		"model_name": "Example classifier",
		"origin": "commercial",
		"origin_country": "US",
		"audited_for_backdoors": true,
		"model_weights_location_country": "DE",
	}],
	"ai_bias_fairness": {"last_audit_date": _recent, "audit_frequency_days": 365},
}

digital_sovereignty_all_pass := object.union_n([
	data_residency_fixes_test.good,
	cryptographic_sovereignty_fixes_test.good,
	ai_sovereignty_fixes_test.good,
	_breach_notification,
	_cyber_resilience,
	_dora,
	_geopolitical,
	_infrastructure,
	_network,
	_operational,
	_software,
	_enrich,
])

test_digital_sovereignty_all_pass_is_compliant if {
	r := main.compliance_report with input as digital_sovereignty_all_pass
	r.compliant == true
	r.violation_count == 0
	count(r.violations) == 0
	r.failed_controls == 0
	r.total_controls > 0
	r.domains_passing == 11
}

test_digital_sovereignty_all_pass_stale_sbom_names_software_domain if {
	inp := object.union(digital_sovereignty_all_pass, {"sbom": {"last_updated": _at(-90)}})
	r := main.compliance_report with input as inp
	r.compliant == false
	count([v | some v in r.violations; v.control == "SS-002"]) == 1
}

test_digital_sovereignty_all_pass_missing_hsm_fact_names_cryptographic_domain if {
	inp := json.remove(digital_sovereignty_all_pass, ["hsm_configuration/deployed"])
	r := main.compliance_report with input as inp
	r.compliant == false
	count([v | some v in r.violations; v.domain == "cryptographic_sovereignty"]) > 0
}

test_digital_sovereignty_all_pass_string_true_is_not_evidence if {
	inp := object.union(digital_sovereignty_all_pass, {"dns_configuration": {"dnssec_enabled": "true"}})
	r := main.compliance_report with input as inp
	r.compliant == false
	count([v | some v in r.violations; v.domain == "network_sovereignty"]) > 0
}

test_digital_sovereignty_all_pass_foreign_hosted_repository_names_software_domain if {
	inp := object.union(digital_sovereignty_all_pass, {"code_repositories": [{
		"repo_id": "repo-1",
		"location_country": "US",
		"hosting_provider_jurisdiction": "US",
		"access_controls_adequate": true,
	}]})
	r := main.compliance_report with input as inp
	r.compliant == false
	count([v | some v in r.violations; v.control == "SS-010"]) == 1
}

# A list section the domain iterates is evidence missing when it is absent, null or not a list; an empty list says
# "none" and passes. Each missing section names the controls that read it.
_sections := {
	"software_components": "SS-004",
	"update_mechanisms": "SS-005",
	"code_repositories": "SS-010",
	"cloud_providers": "IS-003",
	"hardware_components": "IS-005",
	"infrastructure_components": "IS-007",
	"personnel": "OS-001",
	"vendor_access": "OS-004",
	"support_contracts": "OS-006",
	"network_segments": "NS-011",
}

test_digital_sovereignty_all_pass_missing_section_is_evidence_missing if {
	every section, control in _sections {
		inp := json.remove(digital_sovereignty_all_pass, [section])
		r := main.compliance_report with input as inp
		r.compliant == false
		some v in r.violations
		v.control == control
		contains(v.description, "evidence missing")
		contains(v.description, section)
	}
}

test_digital_sovereignty_all_pass_null_or_non_list_section_is_not_a_pass if {
	every section, _ in _sections {
		every bad in [null, "", {}, "none"] {
			inp := object.union(digital_sovereignty_all_pass, {section: bad})
			r := main.compliance_report with input as inp
			r.compliant == false
		}
	}
}

test_digital_sovereignty_all_pass_empty_sections_say_none if {
	inp := object.union(digital_sovereignty_all_pass, {"hardware_components": [], "support_contracts": [], "code_repositories": []})
	r := main.compliance_report with input as inp
	r.compliant == true
}

test_digital_sovereignty_all_pass_unrecorded_hardware_backdoor_status_names_is006 if {
	inp := object.union(digital_sovereignty_all_pass, {"hardware_components": [{
		"component_id": "srv-1",
		"component_type": "server",
		"manufacturer_country": "DE",
		"supply_chain_audited": true,
		"firmware_origin_country": "DE",
	}]})
	r := main.compliance_report with input as inp
	r.compliant == false
	count([v | some v in r.violations; v.control == "IS-006"]) == 1
}

test_digital_sovereignty_all_pass_unrecorded_data_sent_to_foreign_ai_names_ai001 if {
	row := {
		"service_id": "svc-1",
		"service_name": "Example inference service",
		"deployment_type": "saas",
		"provider_hq_country": "US",
		"data_classification_processed": "sensitive",
		"data_used_for_training": false,
		"data_retention_by_provider_days": 0,
		"inference_location_country": "DE",
	}
	r := main.compliance_report with input as object.union(digital_sovereignty_all_pass, {"ai_services": [row]})
	r.compliant == false

	# the offender finding and the evidence-missing finding, both on the control
	count([v | some v in r.violations; v.control == "AI-001"]) == 2
	count([v | some v in r.violations; v.control == "AI-001"; contains(v.description, "evidence missing — data_sent_for_inference not recorded in ai_services[0]")]) == 1
}

test_digital_sovereignty_all_pass_unrecorded_training_use_names_ai002 if {
	row := {
		"service_id": "svc-1",
		"service_name": "Example inference service",
		"deployment_type": "saas",
		"provider_hq_country": "DE",
		"data_classification_processed": "sensitive",
		"data_sent_for_inference": false,
		"data_retention_by_provider_days": 0,
		"inference_location_country": "DE",
	}
	r := main.compliance_report with input as object.union(digital_sovereignty_all_pass, {"ai_services": [row]})
	r.compliant == false

	# the offender finding and the evidence-missing finding, both on the control
	count([v | some v in r.violations; v.control == "AI-002"]) == 2
	count([v | some v in r.violations; v.control == "AI-002"; contains(v.description, "evidence missing — data_used_for_training not recorded in ai_services[0]")]) == 1
}

# A date later than the evaluation time is not evidence that the activity was done (threshold review 2026-12-04, G8,
# for the domains that had no such test): each of these passed with a date a month ahead.
test_digital_sovereignty_all_pass_future_dated_evidence_is_not_a_pass if {
	every path in [
		["ai_bias_fairness", "last_audit_date"],
		["dora", "tlpt_date"],
		["geopolitical_risk", "last_risk_review_date"],
		["cyber_resilience", "adversarial_testing", "red_team_date"],
		["cyber_resilience", "backup_and_recovery", "recovery_tested_date"],
		["cyber_resilience", "governance", "board_review_date"],
		["cyber_resilience", "governance", "cyber_resilience_training_date"],
		["cyber_resilience", "incident_response", "ir_plan_tested_date"],
		["cyber_resilience", "redundancy", "failover_tested_date"],
		["cyber_resilience", "supply_chain_resilience", "assessment_date"],
	] {
		inp := json.patch(digital_sovereignty_all_pass, [{"op": "replace", "path": concat("/", array.concat([""], path)), "value": _at(30)}])
		r := main.compliance_report with input as inp
		r.compliant == false
	}
}

# A row whose selector (classification, flag, type, access level ...) is missing, null or of the wrong type stays in
# scope: the report is not compliant and carries an evidence finding that names the control and the row. An
# offender flag tested for true needs an explicit false to clear it.
_selector_cases := [
	["ai_services", 0, "data_classification_processed", "AI-001"],
	["ai_services", 0, "deployment_type", "AI-001"],
	["ai_services", 0, "data_sent_for_inference", "AI-001"],
	["ai_services", 0, "data_used_for_training", "AI-002"],
	["ml_models", 0, "origin", "AI-005"],
	["encrypted_resources", 0, "data_classification", "CS-001"],
	["encrypted_resources_in_transit", 0, "involves_regulated_data", "CS-010"],
	["cloud_resources", 0, "data_classification", "DR-002"],
	["cloud_resources", 0, "infrastructure_type", "DR-002"],
	["data_flows", 0, "data_classification", "DR-008"],
	["infrastructure_components", 0, "data_classification", "IS-001"],
	["hardware_components", 0, "component_type", "IS-005"],
	["network_segments", 0, "handles_regulated_data", "NS-011"],
	["personnel", 0, "access_level", "OS-001"],
	["personnel", 0, "foreign_government_connection", "OS-003"],
	["vendor_access", 0, "data_classification_accessed", "OS-004"],
	["software_components", 0, "component_type", "SS-004"],
	["software_components", 0, "forced_update_mechanism", "SS-013"],
	["software_components", 0, "telemetry_to_vendor", "SS-006"],
	["software_components", 0, "license_type", "SS-018"],
	["update_mechanisms", 0, "update_type", "SS-005"],
]

test_digital_sovereignty_all_pass_selector_missing_null_or_wrong_type_is_evidence_finding if {
	every c in _selector_cases {
		every bad in [null, 7, "bogus", [], {}] {
			inp := json.patch(digital_sovereignty_all_pass, [{"op": "replace", "path": sprintf("/%s/%d/%s", [c[0], c[1], c[2]]), "value": bad}])
			r := main.compliance_report with input as inp
			r.compliant == false
			some v in r.violations
			v.control == c[3]
			contains(v.description, sprintf("%s[%d]", [c[0], c[1]]))
			contains(v.description, c[2])
			contains(v.description, "evidence")
		}
		inp := json.remove(digital_sovereignty_all_pass, [sprintf("/%s/%d/%s", [c[0], c[1], c[2]])])
		r := main.compliance_report with input as inp
		r.compliant == false
		some v in r.violations
		v.control == c[3]
		contains(v.description, "evidence missing")
	}
}

test_digital_sovereignty_all_pass_unrecognised_classification_is_the_strictest_class if {
	row := {"resource_id": "r1", "region": "eu-central-1", "country": "DE", "stores_regulated_data": true, "data_classification": "top-secret", "infrastructure_type": "public_cloud"}
	r := main.compliance_report with input as object.union(digital_sovereignty_all_pass, {"cloud_resources": [row]})
	r.compliant == false
	count([v | some v in r.violations; v.control == "DR-002"; not contains(v.description, "evidence")]) == 1
}

test_digital_sovereignty_all_pass_geopolitical_jurisdictions_must_be_a_list if {
	inp := json.patch(digital_sovereignty_all_pass, [{"op": "replace", "path": "/geopolitical_risk/regulatory_change_monitoring/jurisdictions_monitored", "value": "DE"}])
	r := main.compliance_report with input as inp
	r.compliant == false
}

test_digital_sovereignty_all_pass_row_that_is_not_an_object_is_evidence_invalid if {
	every section, control in {"backup_configurations": "DR-003", "dr_configurations": "DR-004", "cloud_providers": "IS-003", "update_mechanisms": "SS-005"} {
		every bad in [null, "r1", 7] {
			inp := object.union(digital_sovereignty_all_pass, {section: [bad]})
			r := main.compliance_report with input as inp
			r.compliant == false
			some v in r.violations
			v.control == control
			contains(v.description, sprintf("evidence invalid — %s[0] is not an object", [section]))
		}
	}
}

test_digital_sovereignty_all_pass_connection_without_a_cipher_suite_is_not_a_pass if {
	every bad in [null, 7, ""] {
		inp := json.patch(digital_sovereignty_all_pass, [{"op": "replace", "path": "/encrypted_resources_in_transit/0/cipher_suite", "value": bad}])
		r := main.compliance_report with input as inp
		r.compliant == false
	}
	r := main.compliance_report with input as json.remove(digital_sovereignty_all_pass, ["/encrypted_resources_in_transit/0/cipher_suite"])
	r.compliant == false
	some v in r.violations
	v.control == "CS-010"
	contains(v.description, "cipher_suite not recorded")
}

# The controls map and the findings agree: a control named by an evidence finding is not reported as met.
test_a_control_with_missing_evidence_is_not_reported_met if {
	doc := json.patch(digital_sovereignty_all_pass, [{"op": "remove", "path": "/encrypted_resources/0/data_classification"}])
	r := data.digital_sovereignty.cryptographic_sovereignty.report with input as doc
	not r.compliant
	r.controls["CS-001_customer_managed_keys"] == false
	r.controls["CS-005_hsm_deployed"] == true
	full := data.digital_sovereignty.cryptographic_sovereignty.report with input as digital_sovereignty_all_pass
	full.compliant
	every _, ok in full.controls { ok == true }
}
