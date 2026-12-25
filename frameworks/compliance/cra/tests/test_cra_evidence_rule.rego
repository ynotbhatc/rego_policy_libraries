package cra.evidence_rule_test

import rego.v1

# Evidence rule (weekly audit 2026-11-24): only the boolean true passes a yes/no fact. Missing, null and
# wrongly typed values ("true", "false", "no", 0, 1) fail the control and the finding names the problem.
# A fact that switches an obligation on or off must be stated; it is never inferred from a missing field.
# Data-driven: one all-pass fixture per module, every leaf mutated.
#
# cra.crypto_evidence re-frames data.iso27001.cryptography and cra.supply_chain_evidence re-frames
# data.supply_chain.slsa_governance; both upstream modules are replaced with a passing result so that only the facts the
# CRA modules read themselves are under test.

fixtures := {
	"authorised_representative": {"authorised_representative": {
		"appointed": true,
		"contact_in_user_info": true,
		"mandate_enables_required_tasks": true,
		"manufacturer_breaching_cra": true,
		"manufacturer_outside_eu": true,
		"tasks": {
			"conformity_assessment_delegated": false,
			"cooperate_on_cyber_risk_action": true,
			"essential_requirements_delegated": false,
			"keeps_declaration_of_conformity": true,
			"keeps_technical_documentation": true,
			"mandate_termination_considered": true,
			"notified_competent_authority": true,
			"provide_info_on_request": true,
			"retention_years": 10, "support_period_years": 5,
		},
		"written_mandate_in_place": true,
	}},
	"conformity_assessment": {"conformity_assessment": {
		"ce_marking": {
			"affixed": true,
			"notified_body_number_included": true,
			"visible_legible_indelible": true,
		},
		"declaration_of_conformity": {
			"includes_required_elements": true,
			"prepared": true,
		},
		"notified_body": {
			"engaged": true,
			"id_number": true,
		},
		"procedure_selected": true,
		"procedure_used": "module_h",
		"product_class": "important_class_2",
		"product_placed_on_market": true,
		"reassessment_on_substantial_modification": true,
	}},
	"crypto_evidence": {"cryptography": {
		"at_rest": {
			"database_encryption_enabled": true,
			"disk_encryption_enabled": true,
		},
		"ciphers_in_use": ["AES-256-GCM"],
		"protocols_in_use": ["TLS1.3"],
		"fips_validated": true,
		"signing": {
			"anti_rollback_enforced": true,
			"hardware_backed_key_storage": true,
			"in_use": true,
		},
	}},
	"declaration_of_conformity": {"declaration_of_conformity": {
		"additional_info": {"support_period_stated": true},
		"authorised_representative": {
			"name": true,
			"postal_address": true,
			"required": true,
		},
		"conformity_statement": {"references_cra": true},
		"languages": {"translated_for_member_states": true},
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
		"object_description": {"sufficient_for_traceability": true},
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
	}},
	"distributor_obligations": {"distributor": {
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
			"severity": "high",
			"taken": true,
			"withdrawal_or_recall": true,
		},
		"handling": {"storage_preserves_compliance": true},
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
	}},
	"essential_requirements": {"essential_requirements": {
		"access_protection": {
			"authentication_state_of_the_art": true,
			"identity_access_management": true,
		},
		"attack_surface": {"external_interfaces_minimized": true},
		"availability": {
			"dos_protection": true,
			"essential_functions_preserved": true,
		},
		"confidentiality": {
			"data_at_rest_encrypted": true,
			"data_in_transit_encrypted": true,
		},
		"data_deletion": {"secure_erase_available": true},
		"data_minimization": {"only_necessary_data_processed": true},
		"default_config": {
			"allows_reset_to_secure_defaults": true,
			"secure_out_of_box": true,
		},
		"exploitation_mitigation": {"techniques_implemented": true},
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
	}},
	"foss_exclusion": {"foss": {
		"claimed_exemption": true,
		"distribution": {
			"claimant_integrates_into_own_commercial_product": false,
			"distributed_in_eu_market": false,
		},
		"is_open_source_product": true,
		"not_made_available_in_course_of_commercial_activity": true,
		"process": {
			"exemption_basis_documented": true,
			"exemption_basis_reviewed_annually": true,
		},
		"revenue": {
			"commercial_saas_hosting": false,
			"license_fees_collected": false,
			"paid_support_offered": false,
			"use_conditioned_on_personal_data": false,
		},
	}},
	"importer_obligations": {"importer": {
		"assumed_manufacturer_obligations": true,
		"cooperation": {
			"cooperate_with_authorities": true,
			"declaration_retention_years": 10, "support_period_years": 5,
		},
		"corrective_action": {
			"severity": "high",
			"taken_immediately": true,
			"withdrawal_or_recall_initiated": true,
		},
		"handling": {"storage_transport_preserves_compliance": true},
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
	}},
	"incident_reporting": {"incident_reporting": {
		"actively_exploited_vuln_known": true,
		"affected_users_notified": true,
		"corrective_measure_available": true,
		"csirt_coordinator_identified": true,
		"days_since_corrective_measure_available": 20,
		"days_since_incident_notification": 40,
		"early_warning_sent": true,
		"final_vuln_report_sent": true,
		"hours_since_aware_of_incident": 80,
		"early_warning_hours_after_awareness": 20,
		"final_vuln_report_days_after_measure_available": 10,
		"incident_early_warning_hours_after_awareness": 20,
		"incident_final_report_days_after_notification": 25,
		"incident_notification_hours_after_awareness": 60,
		"vulnerability_notification_hours_after_awareness": 60,
		"hours_since_aware_of_vuln": 80,
		"incident_early_warning_sent": true,
		"incident_final_report_sent": true,
		"incident_notification_sent": true,
		"mitigation_guidance_provided": true,
		"notification_machine_readable_where_appropriate": true,
		"process_documented": true,
		"process_tested_annually": true,
		"severe_incident_occurred": true,
		"users_impacted": true,
		"vulnerability_notification_sent": true,
	}},
	"manufacturer_obligations": {"manufacturer": {
		"eol": {"end_of_support_notification_planned": true},
		"essential_requirements": {"met": true},
		"governance": {"product_security_role_assigned": true},
		"market_surveillance": {"cooperation_committed": true},
		"reporting": {"process_to_enisa_documented": true},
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
		"vulnerability_handling": {"lifetime_coverage": true},
	}},
	"online_marketplace": {"online_marketplace": {
		"affected_buyers_notified": true,
		"authority_takedown_order_actioned": true,
		"authority_takedown_order_hours_pending": 50,
		"authority_takedown_order_received": true,
		"buyers_affected": true,
		"cooperation": {"with_authorities_documented": true},
		"is_marketplace_provider": true,
		"listing_removed": true,
		"manufacturer_notified": true,
		"non_compliant_listing_identified": true,
		"process_documentation": {"cra_process_documented": true},
		"products_offered": {"includes_products_with_digital_elements": true},
		"random_checks": {
			"performed": true,
			"sample_size_pct": 5,
		},
		"reporting_channel": {"exists_for_consumers": true},
		"severity": "high",
		"single_point_of_contact": {
			"designated_for_authorities": true,
			"designated_for_end_users": true,
		},
		"trader_due_diligence": {
			"cra_compliance_attested": true,
			"identity_verified": true,
		},
	}},
	"oss_steward": {"oss_steward": {
		"actively_exploited_vuln_known": true,
		"affected_users_informed": true,
		"can_ensure_corrective_action": true,
		"cooperation": {
			"policy_providable_on_reasoned_request": true,
			"with_market_surveillance": true,
		},
		"csirt_coordinator_identified": true,
		"cvd_policy": {"in_place": true},
		"cybersecurity_policy": {
			"covers_secure_development_practices": true,
			"covers_vulnerability_handling": true,
			"documented_verifiably": true,
			"fosters_voluntary_reporting_and_sharing": true,
		},
		"ensures_product_viability": true,
		"incident_notified": true,
		"involved_in_development": true,
		"is_legal_person": true,
		"not_manufacturer_of_product": true,
		"oss_product_intended_for_commercial_activities": true,
		"provides_development_infrastructure": true,
		"provides_systematic_sustained_support": true,
		"severe_incident_affecting_provided_infrastructure": true,
		"vulnerability_notified": true,
		"vulnerability_reporting_channel": {"exists": true},
	}},
	"substantial_modification": {"substantial_modification": {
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
	}},
	"technical_documentation": {"technical_documentation": {
		"declaration_of_conformity": {"signed": true},
		"design": {
			"architecture_diagram": true,
			"cybersecurity_controls_mapped": true,
		},
		"product": {"classification": "critical"},
		"product_description": {
			"documented": true,
			"intended_purpose": true,
			"support_period_declared": true,
		},
		"retention": {
			"available_on_request": true,
			"years": 10, "support_period_years": 5,
		},
		"risk_assessment": {
			"documented": true,
			"mitigations_documented": true,
			"threats_identified": true,
		},
		"sbom": {"included": true},
		"testing": {
			"results_documented": true,
			"third_party_assessment": true,
		},
		"vuln_process": {"documented": true},
	}},
	"user_information": {"user_information": {
		"cybersecurity_properties": {"described": true},
		"decommissioning": {"guidance_provided": true},
		"intended_purpose": {
			"described": true,
			"security_environment_specified": true,
		},
		"languages": {"member_state_languages_covered": true},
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
		"readability": {"appropriate_for_users": true},
		"risks_and_threats": {"documented": true},
		"sbom_access": {"disclosed_to_user": true},
		"single_point_of_contact": {"published": true},
		"support_period": {
			"disclosed": true,
			"end_of_support_date_disclosed": true,
		},
		"updates": {
			"access_method_disclosed": true,
			"installation_instructions": true,
		},
	}},
	"vulnerability_handling": {"vulnerability_handling": {
		"coordinated_disclosure": {
			"contact_point_provided": true,
			"policy_published": true,
		},
		"disclosure": {
			"cve_assigned": true,
			"public_disclosure_after_patch": true,
		},
		"mitigation": {"compensating_controls_documented": true},
		"remediation": {
			"process_documented": true,
			"security_updates_provided_free": true,
		},
		"reporting_channel": {"exists": true},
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
	}},
}

# The three sections the SLSA gate reads (sbom, signing, dependencies) are here because the good-practice checks
# of cra.supply_chain_evidence are decided only when those facts were sent (review 2026-12-16, defect 12).
all_pass_input := {
	"authorised_representative": {
		"appointed": true,
		"contact_in_user_info": true,
		"mandate_enables_required_tasks": true,
		"manufacturer_breaching_cra": true,
		"manufacturer_outside_eu": true,
		"tasks": {
			"conformity_assessment_delegated": false,
			"cooperate_on_cyber_risk_action": true,
			"essential_requirements_delegated": false,
			"keeps_declaration_of_conformity": true,
			"keeps_technical_documentation": true,
			"mandate_termination_considered": true,
			"notified_competent_authority": true,
			"provide_info_on_request": true,
			"retention_years": 10, "support_period_years": 5,
		},
		"written_mandate_in_place": true,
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
		"notified_body": {
			"engaged": true,
			"id_number": true,
		},
		"procedure_selected": true,
		"procedure_used": "module_h",
		"product_class": "important_class_2",
		"product_placed_on_market": true,
		"reassessment_on_substantial_modification": true,
	},
	"cryptography": {
		"at_rest": {
			"database_encryption_enabled": true,
			"disk_encryption_enabled": true,
		},
		"ciphers_in_use": ["AES-256-GCM"],
		"protocols_in_use": ["TLS1.3"],
		"fips_validated": true,
		"signing": {
			"anti_rollback_enforced": true,
			"hardware_backed_key_storage": true,
			"in_use": true,
		},
	},
	"declaration_of_conformity": {
		"additional_info": {"support_period_stated": true},
		"authorised_representative": {
			"name": true,
			"postal_address": true,
			"required": true,
		},
		"conformity_statement": {"references_cra": true},
		"languages": {"translated_for_member_states": true},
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
		"object_description": {"sufficient_for_traceability": true},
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
	"dependencies": {"packages": [{"name": "a", "version": "1.0.0", "vulnerabilities": []}]},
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
			"severity": "high",
			"taken": true,
			"withdrawal_or_recall": true,
		},
		"handling": {"storage_preserves_compliance": true},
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
	"essential_requirements": {
		"access_protection": {
			"authentication_state_of_the_art": true,
			"identity_access_management": true,
		},
		"attack_surface": {"external_interfaces_minimized": true},
		"availability": {
			"dos_protection": true,
			"essential_functions_preserved": true,
		},
		"confidentiality": {
			"data_at_rest_encrypted": true,
			"data_in_transit_encrypted": true,
		},
		"data_deletion": {"secure_erase_available": true},
		"data_minimization": {"only_necessary_data_processed": true},
		"default_config": {
			"allows_reset_to_secure_defaults": true,
			"secure_out_of_box": true,
		},
		"exploitation_mitigation": {"techniques_implemented": true},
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
		"claimed_exemption": true,
		"distribution": {
			"claimant_integrates_into_own_commercial_product": false,
			"distributed_in_eu_market": false,
		},
		"is_open_source_product": true,
		"not_made_available_in_course_of_commercial_activity": true,
		"process": {
			"exemption_basis_documented": true,
			"exemption_basis_reviewed_annually": true,
		},
		"revenue": {
			"commercial_saas_hosting": false,
			"license_fees_collected": false,
			"paid_support_offered": false,
			"use_conditioned_on_personal_data": false,
		},
	},
	"importer": {
		"assumed_manufacturer_obligations": true,
		"cooperation": {
			"cooperate_with_authorities": true,
			"declaration_retention_years": 10, "support_period_years": 5,
		},
		"corrective_action": {
			"severity": "high",
			"taken_immediately": true,
			"withdrawal_or_recall_initiated": true,
		},
		"handling": {"storage_transport_preserves_compliance": true},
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
		"days_since_corrective_measure_available": 20,
		"days_since_incident_notification": 40,
		"early_warning_sent": true,
		"final_vuln_report_sent": true,
		"hours_since_aware_of_incident": 80,
		"early_warning_hours_after_awareness": 20,
		"final_vuln_report_days_after_measure_available": 10,
		"incident_early_warning_hours_after_awareness": 20,
		"incident_final_report_days_after_notification": 25,
		"incident_notification_hours_after_awareness": 60,
		"vulnerability_notification_hours_after_awareness": 60,
		"hours_since_aware_of_vuln": 80,
		"incident_early_warning_sent": true,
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
	"manufacturer": {
		"eol": {"end_of_support_notification_planned": true},
		"essential_requirements": {"met": true},
		"governance": {"product_security_role_assigned": true},
		"market_surveillance": {"cooperation_committed": true},
		"reporting": {"process_to_enisa_documented": true},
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
		"vulnerability_handling": {"lifetime_coverage": true},
	},
	"online_marketplace": {
		"affected_buyers_notified": true,
		"authority_takedown_order_actioned": true,
		"authority_takedown_order_hours_pending": 50,
		"authority_takedown_order_received": true,
		"buyers_affected": true,
		"cooperation": {"with_authorities_documented": true},
		"is_marketplace_provider": true,
		"listing_removed": true,
		"manufacturer_notified": true,
		"non_compliant_listing_identified": true,
		"process_documentation": {"cra_process_documented": true},
		"products_offered": {"includes_products_with_digital_elements": true},
		"random_checks": {
			"performed": true,
			"sample_size_pct": 5,
		},
		"reporting_channel": {"exists_for_consumers": true},
		"severity": "high",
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
		"actively_exploited_vuln_known": true,
		"affected_users_informed": true,
		"can_ensure_corrective_action": true,
		"cooperation": {
			"policy_providable_on_reasoned_request": true,
			"with_market_surveillance": true,
		},
		"csirt_coordinator_identified": true,
		"cvd_policy": {"in_place": true},
		"cybersecurity_policy": {
			"covers_secure_development_practices": true,
			"covers_vulnerability_handling": true,
			"documented_verifiably": true,
			"fosters_voluntary_reporting_and_sharing": true,
		},
		"ensures_product_viability": true,
		"incident_notified": true,
		"involved_in_development": true,
		"is_legal_person": true,
		"not_manufacturer_of_product": true,
		"oss_product_intended_for_commercial_activities": true,
		"provides_development_infrastructure": true,
		"provides_systematic_sustained_support": true,
		"severe_incident_affecting_provided_infrastructure": true,
		"vulnerability_notified": true,
		"vulnerability_reporting_channel": {"exists": true},
	},
	"sbom": {
		"components": [{"license_declared": "MIT", "name": "a", "purl": "pkg:generic/a@1"}],
		"present": true,
	},
	"signing": {
		"artifacts_signed": true,
		"signature_verified": true,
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
		"declaration_of_conformity": {"signed": true},
		"design": {
			"architecture_diagram": true,
			"cybersecurity_controls_mapped": true,
		},
		"product": {"classification": "critical"},
		"product_description": {
			"documented": true,
			"intended_purpose": true,
			"support_period_declared": true,
		},
		"retention": {
			"available_on_request": true,
			"years": 10, "support_period_years": 5,
		},
		"risk_assessment": {
			"documented": true,
			"mitigations_documented": true,
			"threats_identified": true,
		},
		"sbom": {"included": true},
		"testing": {
			"results_documented": true,
			"third_party_assessment": true,
		},
		"vuln_process": {"documented": true},
	},
	"user_information": {
		"cybersecurity_properties": {"described": true},
		"decommissioning": {"guidance_provided": true},
		"intended_purpose": {
			"described": true,
			"security_environment_specified": true,
		},
		"languages": {"member_state_languages_covered": true},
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
		"readability": {"appropriate_for_users": true},
		"risks_and_threats": {"documented": true},
		"sbom_access": {"disclosed_to_user": true},
		"single_point_of_contact": {"published": true},
		"support_period": {
			"disclosed": true,
			"end_of_support_date_disclosed": true,
		},
		"updates": {
			"access_method_disclosed": true,
			"installation_instructions": true,
		},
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
		"mitigation": {"compensating_controls_documented": true},
		"remediation": {
			"process_documented": true,
			"security_updates_provided_free": true,
		},
		"reporting_channel": {"exists": true},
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

_iso_ok := {"cryptographic_policy": true, "key_management": true, "key_generation_secure": true, "key_distribution_secure": true, "key_usage_controlled": true, "key_destruction_secure": true}

# ── Mutations ───────────────────────────────────────────────────────────────
# Every leaf of an all-pass fixture is evidence. A boolean is swapped for the strings "false", "true"
# and "no", for null, 0 and 1; a number for its string form and null; a text value for null and a
# number; and every leaf is removed once. None of the resulting inputs may pass.
_leaves(fx) := [[path, value] |
	walk(fx, [path, value])
	not is_object(value)
]

_swaps(value) := ["false", "true", "no", null, 0, 1] if is_boolean(value)

_swaps(value) := [sprintf("%v", [value]), null] if is_number(value)

_swaps(value) := [null, 7] if is_string(value)

_bad_inputs(fx) := array.concat(
	[{"case": sprintf("%s := %s", [concat(".", path), json.marshal(swap)]), "input": json.patch(fx, [{"op": "replace", "path": path, "value": swap}])} |
		some [path, value] in _leaves(fx)
		some swap in _swaps(value)
	],
	[{"case": sprintf("%s removed", [concat(".", path)]), "input": json.patch(fx, [{"op": "remove", "path": path}])} |
		some [path, _] in _leaves(fx)
	],
)

test_empty_input_fails_every_module if {
	every name, _ in fixtures {
		not _passes(name, {})
	}
}

# A module's own verdict. cra.online_marketplace holds good-practice checks only (review 2026-12-16, defect 10:
# its findings are in `good_practice`, `violation` is empty and `compliant` is not its verdict), so what must
# never pass there is `good_practice_met`. For every other module it is `compliant`.
_good_practice_only(name) if data.cra[name].compliance_report.basis == "good_practice"

_passes(name, inp) if {
	not _good_practice_only(name)
	data.cra[name].compliant with input as inp with data.iso27001.cryptography as _iso_ok
}

_passes(name, inp) if {
	_good_practice_only(name)
	data.cra[name].good_practice_met with input as inp with data.iso27001.cryptography as _iso_ok
}

# What a module gives as the reason for that verdict: its violations, or for the good-practice-only module its
# good-practice findings and the notes on checks that could not be decided.
_reported(name) := data.cra[name].violation if not _good_practice_only(name)

_reported(name) := data.cra[name].good_practice | data.cra[name].good_practice_applicability if _good_practice_only(name)

# No `with input`: the input document is undefined, as when the caller sends no input at all.
test_no_input_document_fails_like_empty_input if {
	every name, _ in fixtures {
		on_empty := _reported(name) with input as {} with data.iso27001.cryptography as _iso_ok
		on_nothing := _reported(name) with data.iso27001.cryptography as _iso_ok
		count(on_empty) > 0
		on_nothing == on_empty
	}
}

test_all_pass_fixture_passes_every_module if {
	every name, fx in fixtures {
		data.cra[name].compliant with input as fx with data.iso27001.cryptography as _iso_ok
		count(data.cra[name].violation) == 0 with input as fx with data.iso27001.cryptography as _iso_ok
		_good_practice_followed(name, fx)
	}
}

# The all-pass fixture also follows every good-practice check of the module.
_good_practice_followed(name, _) if not data.cra[name].compliance_report.good_practice_evaluated

_good_practice_followed(name, fx) if {
	data.cra[name].good_practice_met with input as fx with data.iso27001.cryptography as _iso_ok
		with data.supply_chain.slsa_governance.violations as set()
}

# Bad evidence never goes unreported. For a good-practice check (owner decision 2026-12-16; three of them were
# the advisory checks of 2026-12-07) it is reported in `good_practice` and the module stays compliant; for every
# other fact the module is not compliant.
_no_advisory(name, inp) if not data.cra[name].good_practice with input as inp with data.iso27001.cryptography as _iso_ok

_no_advisory(name, inp) if count(data.cra[name].good_practice) == 0 with input as inp with data.iso27001.cryptography as _iso_ok

# A fact that switches a good-practice check on is reported in `good_practice_applicability` when it is unreadable
# (review 2026-12-16: the note is not a check, so it left `good_practice`). It still counts as reported here.
_no_note(name, inp) if not data.cra[name].good_practice_applicability with input as inp with data.iso27001.cryptography as _iso_ok

_no_note(name, inp) if count(data.cra[name].good_practice_applicability) == 0 with input as inp with data.iso27001.cryptography as _iso_ok

_passing_mutations := [sprintf("%s: %s", [name, bad.case]) |
	some name, fx in fixtures
	some bad in _bad_inputs(fx)
	_passes(name, bad.input)
	_no_advisory(name, bad.input)
	_no_note(name, bad.input)
]

test_no_mutated_fixture_passes if {
	_passing_mutations == []
}

# The audit's case: every yes/no fact of the vulnerability-handling module sent as the string "false".
test_vulnerability_handling_string_false_fails_every_check if {
	inp := {"vulnerability_handling": object.union(
		{section: {field: "false" | some field, _ in facts} |
			some section, facts in fixtures.vulnerability_handling.vulnerability_handling
			is_object(facts)
		},
		{"support_period_years": 5},
	)}
	r := data.cra.vulnerability_handling.compliance_report with input as inp
	r.compliant == false

	# 14 checks of the regulation; the fifteenth yes/no fact (a public identifier for fixed vulnerabilities) is
	# good practice since 2026-12-16 and its bad value is reported there
	r.violation_count == 14
	r.good_practice_count == 1
	every g in r.good_practice {
		contains(g, "is not a boolean (got string)")
	}
	every v in r.violations {
		contains(v, "is not a boolean (got string)")
	}
}

test_finding_names_the_evidence_problem if {
	base := fixtures.essential_requirements
	some [path, value] in _leaves(base)
	value == true
	label := concat(".", path)
	missing := data.cra.essential_requirements.violation with input as json.patch(base, [{"op": "remove", "path": path}])
	some m in missing
	endswith(m, sprintf("evidence missing: %s not collected", [label]))
	wrong := data.cra.essential_requirements.violation with input as json.patch(base, [{"op": "replace", "path": path, "value": "false"}])
	some w in wrong
	endswith(w, sprintf("evidence invalid: %s is not a boolean (got string)", [label]))
	collected_false := data.cra.essential_requirements.violation with input as json.patch(base, [{"op": "replace", "path": path, "value": false}])
	count(collected_false) == 1
	every f in collected_false {
		not contains(f, "evidence")
	}
}

# A condition is stated, never inferred from a missing field; an explicit false is "does not apply".
test_conditions_must_be_stated if {
	undeclared := data.cra.incident_reporting.violation with input as {"incident_reporting": {}}
	"CRA Art.14(1): applicability not determined — evidence missing: incident_reporting.actively_exploited_vuln_known not collected" in undeclared
	stated := json.patch(fixtures.incident_reporting, [{"op": "replace", "path": ["incident_reporting", field], "value": false} |
		some field in ["actively_exploited_vuln_known", "severe_incident_occurred", "users_impacted"]
	])
	data.cra.incident_reporting.compliant with input as stated
	as_text := json.patch(stated, [{"op": "replace", "path": ["incident_reporting", "severe_incident_occurred"], "value": "false"}])
	not data.cra.incident_reporting.compliant with input as as_text
	some t in data.cra.incident_reporting.violation with input as as_text
	endswith(t, "evidence invalid: incident_reporting.severe_incident_occurred is not a boolean (got string)")
}

# A clock is evidence whenever its obligation is on, even when the report is said to have been sent.
test_incident_clock_as_text_is_not_a_pass if {
	inp := json.patch(fixtures.incident_reporting, [{"op": "replace", "path": ["incident_reporting", "hours_since_aware_of_vuln"], "value": "80"}])
	not data.cra.incident_reporting.compliant with input as inp
}

# ── Orchestrator ────────────────────────────────────────────────────────────
test_main_passes_the_all_pass_input if {
	r := data.cra.main.compliance_report with input as all_pass_input
		with data.iso27001.cryptography as _iso_ok
		with data.supply_chain.slsa_governance.violations as set()
	r.compliant == true
	r.violation_count == 0
	r.failed_controls == 0
	r.good_practice_count == 0
	r.good_practice_met == true
}

test_main_string_false_everywhere_fails_like_missing_evidence if {
	as_text := json.patch(all_pass_input, [{"op": "replace", "path": path, "value": "false"} |
		some [path, value] in _leaves(all_pass_input)
		is_boolean(value)
	])
	r := data.cra.main.compliance_report with input as as_text
		with data.iso27001.cryptography as _iso_ok
		with data.supply_chain.slsa_governance.violations as set()
	r.compliant == false

	# The exact counts (review 2026-12-16: the floors here were "> 120" and "> 15", 15 and 4 below the counts, so
	# a dozen lost findings would not have been seen). 135 violations; 16 good-practice findings; and the three
	# facts that switch a good-practice check on (cryptography.signing.in_use,
	# substantial_modification.changes.security_relevant, authorised_representative.manufacturer_breaching_cra
	# and tasks.conformity_assessment_delegated share one module, online_marketplace is off once
	# is_marketplace_provider is unreadable) are reported as notes, outside the count.
	# 2026-12-25: 133 — the three 10-year retention flags became numbers of years (Art.13(13), 18(3)(a), 19(6)), which
	# the string replacement leaves untouched.
	r.violation_count == 133

	# 135 findings; the checks a finding stands for are failed too. The 13 left are the 12 that the mocked upstream
	# modules (SLSA, ISO 27001 cryptography) judge as met, and one vulnerability-handling check
	r.failed_controls == 180
	r.good_practice_count == 16
	r.good_practice_count <= r.good_practice_total
	r.good_practice_met == false
	r.failed_controls <= r.total_controls
}

# The same exact counts on an empty document: 142 violations for 194 checks (the other checks are switched on by a fact
# that was not sent, and each such fact is itself reported), 22 good-practice findings for 49 checks, and three
# notes on good-practice checks that could not be decided.
test_main_empty_input_counts_are_exact if {
	r := data.cra.main.compliance_report with input as {}
	r.compliant == false
	r.total_controls == 194
	r.violation_count == 142

	# 142 findings stand for 194 checks (a fact that was not sent switches checks on, and is itself one finding):
	# every check is unassessed, none counts as passed
	r.failed_controls == 194
	r.passed_controls == 0
	r.good_practice_total == 49
	r.good_practice_count == 22
	count(r.good_practice_applicability) == 3
	r.good_practice_met == false
	per_module := {name: s.violations | some name, s in r.module_summary}
	per_module == {
		"essential_requirements": 20, "vulnerability_handling": 15, "incident_reporting": 3,
		"technical_documentation": 15, "conformity_assessment": 6, "manufacturer_obligations": 11,
		"authorised_representative": 1, "importer_obligations": 12, "distributor_obligations": 12,
		"oss_steward": 1, "user_information": 20, "declaration_of_conformity": 15,
		"substantial_modification": 4, "online_marketplace": 0, "foss_exclusion": 1,
		"supply_chain_evidence": 4, "crypto_evidence": 2,
	}
}
