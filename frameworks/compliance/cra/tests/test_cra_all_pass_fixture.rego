package cra_all_pass_fixture_test

import rego.v1

# An all-pass input for cra.main: every control the module evaluates is met. It carries the facts of every
# sub-module, the supply_chain.slsa_governance input the CRA bridge re-frames, and the ISO 27001 cryptography facts the
# crypto bridge reads. The bad-input harness and `make check-boolean-rule` find it by evaluation and mutate it
# (a boolean as "true", "false", "no", null or removed). Facts that count against the manufacturer (delegation, a pending takedown order) are false here; the authorised-representative, open-source-exclusion and steward
# modules are declared not applicable; counts and clocks are numbers.

fx := {
	"_any": true,
	"api": {
		"certificate_pinning": true,
		"payload_encryption": true,
		"tls_required": true,
		"token_encryption": true,
	},
	"artifact": {
		"is_release": true,
	},
	"assessment_date": "2026-11-27",
	"authorised_representative": {
		"manufacturer_outside_eu": false,
	},
	"backup": {
		"encryption": {
			"enabled": true,
			"integrity_verification": true,
			"key_escrow": true,
			"separate_keys": true,
		},
	},
	"build": {
		"hardened": true,
		"hosted": true,
		"isolated": true,
		"scripted": true,
		"service_generated_provenance": true,
	},
	"certificates": {
		"lifecycle": {
			"automated_renewal": true,
			"expiry_monitoring": true,
			"secure_generation": true,
		},
		"regular_renewal": true,
		"revocation_checking": true,
		"secure_storage": true,
		"trusted_ca_only": true,
	},
	"conformity_assessment": {
		"ce_marking": {
			"affixed": true,
			"notified_body_number_included": true,
			"visible_legible_indelible": true,
		},
		"declaration_of_conformity": {
			"includes_required_elements": true,
			"prepared": true,
		},
		"european_cyber_cert_scheme_used": true,
		"procedure_selected": true,
		"procedure_used": "module_a",
		"product_class": "default",
		"product_placed_on_market": true,
		"reassessment_on_substantial_modification": true,
	},
	"cryptography": {
		"algorithms_in_use": [
			"AES-256-GCM",
		],
		"approved_algorithms": [
			"AES-256-GCM",
		],
		"at_rest": {
			"database_encryption_enabled": true,
			"disk_encryption_enabled": true,
		},
		"ciphers_in_use": [
			"AES-256-GCM",
		],
		"fips_validated": true,
		"policy": {
			"approved": true,
			"approved_algorithms": [
				"AES-256-GCM",
			],
			"communicated": true,
			"documented": true,
			"encryption_requirements": true,
			"key_management_addressed": true,
			"regularly_reviewed": true,
		},
		"protocols_in_use": [
			"TLS1.3",
		],
		"quantum_resistance": {
			"assessment_completed": true,
			"migration_plan": true,
			"timeline_defined": true,
		},
		"signing": {
			"anti_rollback_enforced": true,
			"hardware_backed_key_storage": true,
			"in_use": true,
		},
	},
	"database": {
		"connections": {
			"certificate_validation": true,
			"ssl_required": true,
		},
		"encryption": {
			"at_rest": true,
			"in_transit": true,
			"key_rotation": true,
			"transparent_encryption": true,
		},
	},
	"declaration_of_conformity": {
		"additional_info": {
			"support_period_stated": true,
		},
		"authorised_representative": {
			"name": true,
			"postal_address": true,
			"required": true,
		},
		"conformity_statement": {
			"references_cra": true,
		},
		"languages": {
			"translated_for_member_states": true,
		},
		"manufacturer": {
			"name": true,
			"postal_address": true,
		},
		"notified_body": {
			"certificate_reference": true,
			"id_number": true,
			"involved": true,
			"name": true,
		},
		"object_description": {
			"sufficient_for_traceability": true,
		},
		"product_identification": {
			"model_id": true,
			"serial_or_batch": true,
		},
		"signature": {
			"place_and_date": true,
			"signatory_function": true,
			"signatory_name": true,
			"signed_for_manufacturer": true,
		},
		"standards": {
			"harmonised_standards_referenced": true,
			"standard_dates_versions_included": true,
		},
		"statement_of_sole_responsibility": true,
	},
	"dependencies": {
		"packages": [
			{
				"name": "a",
				"version": "1.0.0",
				"vulnerabilities": [],
			},
		],
	},
	"digital_signatures": {
		"code_signing": true,
		"document_signing": true,
		"non_repudiation": true,
		"timestamp_verification": true,
	},
	"distributor": {
		"action": {
			"availability_suspended": true,
			"manufacturer_informed": true,
		},
		"assumed_manufacturer_obligations": true,
		"cooperation": {
			"cooperate_on_corrective_action": true,
			"provide_info_on_request": true,
		},
		"corrective_action": {
			"severity": "low",
			"taken": true,
			"withdrawal_or_recall": true,
		},
		"handling": {
			"storage_preserves_compliance": true,
		},
		"non_conformity_confirmed": true,
		"non_conformity_suspected": true,
		"product_is_imported": true,
		"product_modified_after_placement": true,
		"risk_awareness": {
			"market_surveillance_informed": true,
			"significant_risk_known": true,
		},
		"sold_under_own_brand": true,
		"verification": {
			"ce_marking_present": true,
			"declaration_of_conformity_provided": true,
			"importer_identification_clear": true,
			"manufacturer_identification_clear": true,
			"user_instructions_provided": true,
		},
	},
	"encryption": {
		"application_data": {
			"configuration_files": true,
			"sensitive_fields": true,
		},
		"data_at_rest": {
			"enabled": true,
			"key_management_integrated": true,
			"strong_algorithms": true,
		},
		"data_in_transit": {
			"certificate_validation": true,
			"minimum_tls_version": true,
			"perfect_forward_secrecy": true,
			"tls_enforced": true,
		},
		"filesystem": {
			"full_disk_encryption": true,
			"secure_boot": true,
		},
	},
	"entity_name": "Example Manufacturer",
	"essential_requirements": {
		"access_protection": {
			"authentication_state_of_the_art": true,
			"identity_access_management": true,
		},
		"attack_surface": {
			"external_interfaces_minimized": true,
		},
		"availability": {
			"dos_protection": true,
			"essential_functions_preserved": true,
		},
		"confidentiality": {
			"data_at_rest_encrypted": true,
			"data_in_transit_encrypted": true,
		},
		"data_deletion": {
			"secure_erase_available": true,
		},
		"data_minimization": {
			"only_necessary_data_processed": true,
		},
		"default_config": {
			"allows_reset_to_secure_defaults": true,
			"secure_out_of_box": true,
		},
		"exploitation_mitigation": {
			"techniques_implemented": true,
		},
		"integrity": {
			"code_signing_enforced": true,
			"tamper_detection": true,
		},
		"logging": {
			"security_events_recorded": true,
			"user_can_opt_out": true,
		},
		"security_by_design": {
			"documented_assessment": true,
			"threat_modeled": true,
		},
		"vulnerability_protection": {
			"automatic_updates_default": true,
			"security_updates_distinct": true,
		},
	},
	"foss": {
		"claimed_exemption": false,
	},
	"hsm": {
		"available": true,
		"cryptographic_operations": true,
		"fips_140_2_level": true,
		"key_generation": true,
		"key_storage": true,
		"tamper_protection": true,
	},
	"importer": {
		"assumed_manufacturer_obligations": true,
		"cooperation": {
			"cooperate_with_authorities": true,
			"documentation_available_10_years": true,
		},
		"corrective_action": {
			"severity": "low",
			"taken_immediately": true,
			"withdrawal_or_recall_initiated": true,
		},
		"handling": {
			"storage_transport_preserves_compliance": true,
		},
		"identification": {
			"name_on_product": true,
			"postal_address_on_product": true,
		},
		"non_conformity_known": true,
		"placed_under_own_brand": true,
		"risk_awareness": {
			"manufacturer_informed": true,
			"market_surveillance_informed": true,
			"product_presents_cyber_risk": true,
			"significant_risk": true,
		},
		"verification": {
			"ce_marking_present": true,
			"conformity_assessment_performed": true,
			"declaration_of_conformity_accompanies_product": true,
			"technical_documentation_exists": true,
		},
	},
	"incident_reporting": {
		"actively_exploited_vuln_known": true,
		"affected_users_notified": true,
		"corrective_measure_available": true,
		"csirt_coordinator_identified": true,
		"days_since_corrective_measure_available": 5,
		"days_since_incident_notification": 5,
		"early_warning_sent": true,
		"final_vuln_report_sent": true,
		"hours_since_aware_of_incident": 10,
		"hours_since_aware_of_vuln": 10,
		"incident_final_report_sent": true,
		"incident_notification_sent": true,
		"mitigation_guidance_provided": true,
		"notification_machine_readable_where_appropriate": true,
		"process_documented": true,
		"process_tested_annually": true,
		"severe_incident_occurred": true,
		"users_impacted": true,
		"vulnerability_notification_sent": true,
	},
	"iso27001": {
		"org_defined": {
			"max_key_lifetime_days": 365,
		},
	},
	"key_management": {
		"destruction": {
			"documented_process": true,
			"secure_deletion": true,
			"verification_required": true,
		},
		"distribution": {
			"authentication_required": true,
			"encrypted_channels": true,
			"integrity_protected": true,
		},
		"generation": {
			"approved_algorithms": true,
			"documented_process": true,
			"random_source_secure": true,
			"sufficient_entropy": true,
		},
		"key_specifications": {
			"aes": {
				"bits": 256,
			},
		},
		"rotation": {
			"automated_process": true,
			"emergency_procedures": true,
			"max_lifetime_days": 90,
			"regular_schedule": true,
		},
		"storage": {
			"access_controlled": true,
			"audit_logged": true,
			"backup_encrypted": true,
			"hardware_security_modules": true,
		},
		"usage": {
			"access_restricted": true,
			"audit_logged": true,
			"purpose_specific": true,
		},
	},
	"manufacturer": {
		"eol": {
			"end_of_support_notification_planned": true,
		},
		"essential_requirements": {
			"met": true,
		},
		"governance": {
			"product_security_role_assigned": true,
		},
		"market_surveillance": {
			"cooperation_committed": true,
		},
		"reporting": {
			"process_to_enisa_documented": true,
		},
		"risk_assessment": {
			"in_technical_documentation": true,
			"performed": true,
		},
		"support_period": {
			"declared": true,
			"years": 5,
		},
		"third_party_components": {
			"due_diligence_performed": true,
			"vulnerabilities_monitored": true,
		},
		"user_information": {
			"instructions_provided": true,
			"security_relevant_info_included": true,
		},
		"vulnerability_handling": {
			"lifetime_coverage": true,
		},
	},
	"network": {
		"https": {
			"enforced": true,
			"hsts_enabled": true,
			"secure_cookies": true,
		},
		"ssh": {
			"key_based_auth": true,
			"protocol_version": true,
			"strong_ciphers": true,
		},
		"vpn": {
			"certificate_based": true,
			"strong_encryption": true,
		},
	},
	"online_marketplace": {
		"affected_buyers_notified": true,
		"authority_takedown_order_actioned": true,
		"authority_takedown_order_hours_pending": true,
		"authority_takedown_order_received": false,
		"buyers_affected": true,
		"cooperation": {
			"with_authorities_documented": true,
		},
		"is_marketplace_provider": true,
		"listing_removed": true,
		"manufacturer_notified": true,
		"non_compliant_listing_identified": true,
		"process_documentation": {
			"cra_process_documented": true,
		},
		"products_offered": {
			"includes_products_with_digital_elements": true,
		},
		"random_checks": {
			"performed": true,
			"sample_size_pct": 10,
		},
		"reporting_channel": {
			"exists_for_consumers": true,
		},
		"severity": "low",
		"single_point_of_contact": {
			"designated_for_authorities": true,
			"designated_for_end_users": true,
		},
		"trader_due_diligence": {
			"cra_compliance_attested": true,
			"identity_verified": true,
		},
	},
	"oss_steward": {
		"ensures_product_viability": false,
		"involved_in_development": false,
		"is_legal_person": false,
		"not_manufacturer_of_product": false,
		"oss_product_intended_for_commercial_activities": false,
		"provides_development_infrastructure": false,
		"provides_systematic_sustained_support": false,
	},
	"pki": {
		"certificate_authority": {
			"audited": true,
			"trusted": true,
		},
		"certificate_policies": {
			"documented": true,
		},
		"certificate_revocation": {
			"crl_available": true,
			"ocsp_enabled": true,
		},
	},
	"policy": {
		"enforce_license_compliance": true,
		"expected_source_uri_prefix": "https://github.com/org/",
		"required_slsa_level": 3,
	},
	"product_name": "Example gateway",
	"provenance": {
		"build_definition": {
			"external_parameters": {
				"ref_type": "tag",
				"source_uri": "https://github.com/org/repo",
			},
		},
		"predicate_type": "https://slsa.dev/provenance/v1",
		"present": true,
		"run_details": {
			"builder": {
				"id": "https://github.com/org/repo/.github/workflows/release.yml@refs/tags/v1.0.0",
			},
		},
		"signed": true,
		"unforgeable": true,
	},
	"sbom": {
		"components": [
			{
				"license_concluded": "MIT",
				"license_declared": "MIT",
				"name": "a",
				"purl": "pkg:generic/a@1",
			},
		],
		"creation_timestamp": "2026-01-01T00:00:00Z",
		"document_namespace": "https://example.org/spdx/a",
		"format": "SPDX-2.3",
		"present": true,
	},
	"signing": {
		"artifacts_signed": true,
		"identity": {
			"issuer": "https://token.actions.githubusercontent.com",
		},
		"signature_verified": true,
	},
	"source": {
		"verified_history": true,
		"version_controlled": true,
	},
	"substantial_modification": {
		"assessment_process": {
			"criteria_published": true,
			"documented": true,
			"reviewed_annually": true,
		},
		"changes": {
			"added_network_connectivity": true,
			"cryptographic_primitive_changed": true,
			"cryptographic_review_performed": true,
			"risk_assessment_updated": true,
			"sbom_changed": true,
			"sbom_published_after_change": true,
			"security_relevant": true,
			"users_notified": true,
		},
		"conformity_reassessment": {
			"performed": true,
			"scope_appropriate": true,
		},
		"declaration_of_conformity_reissued": true,
		"documentation_updated": true,
		"modification_classified_substantial": true,
		"modifier_assumed_manufacturer_obligations": true,
		"modifier_is_not_original_manufacturer": true,
		"support_period_recommitted": true,
	},
	"technical_documentation": {
		"declaration_of_conformity": {
			"signed": true,
		},
		"design": {
			"architecture_diagram": true,
			"cybersecurity_controls_mapped": true,
		},
		"product": {
			"classification": "default",
		},
		"product_description": {
			"documented": true,
			"intended_purpose": true,
			"support_period_declared": true,
		},
		"retention": {
			"available_on_request": true,
			"maintained_10_years": true,
		},
		"risk_assessment": {
			"documented": true,
			"mitigations_documented": true,
			"threats_identified": true,
		},
		"sbom": {
			"included": true,
		},
		"testing": {
			"results_documented": true,
			"third_party_assessment": true,
		},
		"vuln_process": {
			"documented": true,
		},
	},
	"user_information": {
		"cybersecurity_properties": {
			"described": true,
		},
		"decommissioning": {
			"guidance_provided": true,
		},
		"intended_purpose": {
			"described": true,
			"security_environment_specified": true,
		},
		"languages": {
			"member_state_languages_covered": true,
		},
		"manufacturer": {
			"contact_for_vulnerability_reports": true,
			"electronic_contact_provided": true,
			"name_provided": true,
			"postal_address_provided": true,
		},
		"product_identifier": {
			"batch_or_serial_provided": true,
			"type_provided": true,
			"version_provided": true,
		},
		"readability": {
			"appropriate_for_users": true,
		},
		"risks_and_threats": {
			"documented": true,
		},
		"sbom_access": {
			"disclosed_to_user": true,
		},
		"single_point_of_contact": {
			"published": true,
		},
		"support_period": {
			"disclosed": true,
			"end_of_support_date_disclosed": true,
		},
		"updates": {
			"access_method_disclosed": true,
			"installation_instructions": true,
		},
	},
	"vulnerabilities": {
		"kev_hits": true,
		"unaddressed": true,
	},
	"vulnerability_handling": {
		"coordinated_disclosure": {
			"contact_point_provided": true,
			"policy_published": true,
		},
		"disclosure": {
			"cve_assigned": true,
			"public_disclosure_after_patch": true,
		},
		"expected_use_years": 5,
		"mitigation": {
			"compensating_controls_documented": true,
		},
		"remediation": {
			"process_documented": true,
			"security_updates_provided_free": true,
		},
		"reporting_channel": {
			"exists": true,
		},
		"sbom": {
			"components_documented": true,
			"machine_readable_format": true,
			"maintained": true,
		},
		"support_period_years": 5,
		"testing": {
			"regular_testing_performed": true,
			"test_results_reviewed": true,
		},
		"update_distribution": {
			"secure_channel": true,
			"timely_delivery": true,
		},
	},
}

test_cra_all_pass_fixture_is_compliant if {
	r := data.cra.main.compliance_report with input as fx
	r.compliant == true
	r.violation_count == 0
}

test_cra_all_pass_fixture_fails_when_the_sbom_is_a_string if {
	bad := json.patch(fx, [{"op": "replace", "path": "/sbom/present", "value": "false"}])
	r := data.cra.main.compliance_report with input as bad
	r.compliant == false
}

# A section sent as null used to read as "does not apply" in these three modules (`not f(object.get(null, ...))`
# is undefined, so the finding never fired).
test_cra_null_applicability_sections_do_not_pass if {
	every sec in ["authorised_representative", "foss", "oss_steward"] {
		bad := json.patch(fx, [{"op": "replace", "path": concat("/", ["", sec]), "value": null}])
		r := data.cra.main.compliance_report with input as bad
		r.compliant == false
	}
}
