package cra.main_test

import data.cra.main
import rego.v1

# ── Empty-input smoke tests ────────────────────────────────────────────────

test_compliance_report_defined_on_empty_input if {
	r := main.compliance_report with input as {}
	r.framework == "EU Cyber Resilience Act (CRA)"
	r.regulation == "Regulation (EU) 2024/2847"
	r.total_controls == 194
	r.good_practice_total == 49
	is_number(r.good_practice_count)
	r.good_practice_met == false
	is_number(r.violation_count)
}

test_non_compliant_on_empty_input if {
	not main.compliant with input as {}
}

test_violations_emitted_on_empty_input if {
	# All 6 modules should fire; expect close to total_controls.
	count(main.violations) > 50 with input as {}
}

test_module_summary_has_all_eleven_modules if {
	r := main.compliance_report with input as {}
	r.module_summary.essential_requirements
	r.module_summary.vulnerability_handling
	r.module_summary.incident_reporting
	r.module_summary.technical_documentation
	r.module_summary.conformity_assessment
	r.module_summary.manufacturer_obligations
	r.module_summary.authorised_representative
	r.module_summary.importer_obligations
	r.module_summary.distributor_obligations
	r.module_summary.oss_steward
	r.module_summary.user_information
}

test_defaults_for_metadata if {
	r := main.compliance_report with input as {}
	r.entity_name == "unknown"
	r.product_name == "unknown"
	r.product_class == "unknown"
	r.assessed_at == "unknown"
}

test_metadata_picked_up_from_input if {
	r := main.compliance_report with input as {
		"entity_name": "Widget Maker GmbH",
		"product_name": "ConnectedThermostat-7",
		"product_class": "important_class_2",
		"assessment_date": "2026-06-26",
	}
	r.entity_name == "Widget Maker GmbH"
	r.product_class == "important_class_2"
	r.assessed_at == "2026-06-26"
}

# ── Targeted timeline-rule tests ────────────────────────────────────────────

# A vendor that is aware of an exploited vulnerability for >24h but hasn't
# sent early warning is in violation of Art.14(2)(a).
test_24h_early_warning_violation_when_late if {
	inp := {"incident_reporting": {
		"actively_exploited_vuln_known": true,
		"hours_since_aware_of_vuln": 30,
		"early_warning_sent": false,
	}}
	some v in main.violations with input as inp
	contains(v, "Art.14(2)(a)")
}

# A vendor that DID send the early warning within the window should not
# trigger Art.14(2)(a) (other rules may still fire).
test_24h_early_warning_clears_when_sent if {
	inp := {"incident_reporting": {
		"actively_exploited_vuln_known": true,
		"hours_since_aware_of_vuln": 30,
		"early_warning_sent": true,
		"early_warning_hours_after_awareness": 20,
	}}
	hits := [v | some v in main.violations with input as inp; contains(v, "Art.14(2)(a)")]
	count(hits) == 0
}

# Important Class II product using Module A is non-conformant per Art.32(3).
test_module_a_insufficient_for_class_2 if {
	inp := {"conformity_assessment": {
		"product_class": "important_class_2",
		"procedure_used": "module_a",
	}}
	some v in main.violations with input as inp
	contains(v, "Art.32(3)")
}

# Support period below 5 years triggers the Art.13(8) floor rule — unless
# a shorter expected-use time applies (the Art.13(8) carve-out).
test_short_support_period_triggers_floor_rule if {
	inp := {
		"vulnerability_handling": {"support_period_years": 3},
		"manufacturer": {"support_period": {"declared": true, "years": 3}},
	}
	art13_hit := count([v | some v in main.violations with input as inp; contains(v, "Art.13(8)")])
	art13_hit > 0
}

# ── Module A vs B+C / Module H conformity assessment branches ──────────────

test_class_2_module_a_fails if {
	inp := {"conformity_assessment": {"product_class": "important_class_2", "procedure_used": "module_a"}}
	hits := [v | some v in main.violations with input as inp; contains(v, "Art.32(3)")]
	count(hits) > 0
}

test_class_2_module_h_clears_32_3 if {
	inp := {"conformity_assessment": {
		"product_class": "important_class_2", "procedure_used": "module_h",
		"notified_body": {"engaged": true, "id_number": "NB-9999"},
	}}
	hits := [v | some v in main.violations with input as inp; contains(v, "Art.32(3)")]
	count(hits) == 0
}

test_critical_product_requires_cyber_cert_scheme if {
	inp := {"conformity_assessment": {"product_class": "critical", "art8_1_certification_mandatory": true, "european_cyber_cert_scheme_used": false}}
	hits := [v | some v in main.violations with input as inp; contains(v, "Art.32(4)(a) / Art.8(1)")]
	count(hits) > 0
}

# Validation 2026-12-25: with no Article 8(1) certification in force, Art.32(4)(b) opens the Art.32(3) procedures.
_crit_hits(extra) := [v |
	inp := {"conformity_assessment": object.union({"product_class": "critical"}, extra)}
	some v in data.cra.conformity_assessment.violation with input as inp
	startswith(v, "CRA Art.32(4)")
]

test_critical_product_by_module_h_passes_without_an_art8_act if {
	count(_crit_hits({"art8_1_certification_mandatory": false, "procedure_used": "module_h"})) == 0
	count(_crit_hits({"art8_1_certification_mandatory": false, "procedure_used": "module_b_c"})) == 0
}

test_critical_product_by_module_a_fails_without_an_art8_act if {
	some v in _crit_hits({"art8_1_certification_mandatory": false, "procedure_used": "module_a"})
	startswith(v, "CRA Art.32(4)(b)")
}

test_critical_product_art8_state_must_be_stated if {
	some v in _crit_hits({"procedure_used": "module_h"})
	startswith(v, "CRA Art.32(4): applicability not determined")
}

test_third_party_assessment_requires_notified_body if {
	inp := {"conformity_assessment": {
		"procedure_used": "module_b_c",
		"notified_body": {"engaged": false},
	}}
	hits := [v | some v in main.violations with input as inp; contains(v, "Annex VIII Parts II and IV: Third-party")]
	count(hits) > 0
}

# ── 72h + 14d incident reporting cascades ──────────────────────────────────

test_72h_notification_violation if {
	inp := {"incident_reporting": {
		"actively_exploited_vuln_known": true,
		"hours_since_aware_of_vuln": 80,
		"vulnerability_notification_sent": false,
	}}
	hits := [v | some v in main.violations with input as inp; contains(v, "Art.14(2)(b)")]
	count(hits) > 0
}

test_14d_final_report_violation if {
	inp := {"incident_reporting": {
		"actively_exploited_vuln_known": true,
		"hours_since_aware_of_vuln": 350,
		"corrective_measure_available": true,
		"days_since_corrective_measure_available": 15,
		"final_vuln_report_sent": false,
	}}
	hits := [v | some v in main.violations with input as inp; contains(v, "Art.14(2)(c)")]
	count(hits) > 0
}

# Severe incident timeline (Art.14(4) — 24h/72h + 1 month after notification)
test_severe_incident_24h_violation if {
	inp := {"incident_reporting": {
		"severe_incident_occurred": true,
		"hours_since_aware_of_incident": 30,
		"incident_early_warning_sent": false,
	}}
	hits := [v | some v in main.violations with input as inp; contains(v, "Art.14(4)(a)")]
	count(hits) > 0
}

test_users_impacted_must_be_notified_with_mitigation if {
	inp := {"incident_reporting": {
		"users_impacted": true,
		"affected_users_notified": true,
		"mitigation_guidance_provided": false,
	}}
	hits := [v | some v in main.violations with input as inp; contains(v, "mitigations")]
	count(hits) > 0
}

# ── Importer / distributor / auth-rep / OSS-steward modules ───────────────

test_importer_under_own_brand_assumes_manufacturer_role if {
	inp := {"importer": {
		"placed_under_own_brand": true,
		"assumed_manufacturer_obligations": false,
	}}
	hits := [v | some v in main.violations with input as inp; contains(v, "Art.21:")]
	count(hits) > 0
}

test_distributor_modification_assumes_manufacturer_role if {
	inp := {"distributor": {
		"product_modified_after_placement": true,
		"assumed_manufacturer_obligations": false,
	}}
	hits := [v | some v in main.violations with input as inp; contains(v, "Art.21:")]
	count(hits) > 0
}

# Art.18(1) says a manufacturer "may" appoint a representative; the finding is library practice and says so.
test_non_eu_manufacturer_without_authorised_rep_is_a_practice_finding if {
	inp := {"authorised_representative": {
		"manufacturer_outside_eu": true,
		"appointed": false,
	}}

	# advisory since 2026-12-07: reported, and not among the violations
	hits := [v |
		some v in main.compliance_report.advisories with input as inp
		startswith(v, "Good practice (not a requirement of the regulation): Non-EU manufacturer has not appointed")
	]
	count(hits) > 0
	not_v := [v | some v in main.violations with input as inp; contains(v, "Non-EU manufacturer has not appointed")]
	count(not_v) == 0
	wrong := [v | some v in main.violations with input as inp; contains(v, "Art.18(1): Non-EU")]
	count(wrong) == 0
}

test_auth_rep_cannot_assume_conformity_assessment if {
	inp := {"authorised_representative": {
		"appointed": true,
		"tasks": {"conformity_assessment_delegated": true},
	}}

	# Library practice: Art.18(2) keeps Art.13(12) first subparagraph (the technical documentation) out of the
	# mandate, not the conformity assessment of the second subparagraph.
	hits := [v |
		some v in main.compliance_report.advisories with input as inp
		startswith(v, "Good practice (not a requirement of the regulation): The manufacturer's conformity assessment has been delegated")
	]
	count(hits) > 0
}

test_oss_steward_threshold_gate_holds if {
	# Entity that does NOT meet the "systematic and sustained / commercial" gate
	# should produce ZERO OSS-steward violations.
	inp := {"oss_steward": {
		"is_legal_person_other_than_natural": true,
		"provides_systematic_sustained_support": false,
		"oss_product_intended_for_commercial_activities": false,
	}}
	r := main.compliance_report with input as inp
	r.module_summary.oss_steward.violations == 0
}

test_oss_steward_must_publish_cybersecurity_policy if {
	inp := {"oss_steward": {
		"is_legal_person": true,
		"not_manufacturer_of_product": true,
		"provides_systematic_sustained_support": true,
		"ensures_product_viability": true,
		"oss_product_intended_for_commercial_activities": true,
		"cybersecurity_policy": {"documented_verifiably": false},
	}}
	hits := [v | some v in main.violations with input as inp; contains(v, "Art.24(1)")]
	count(hits) > 0
}

# ── User information (Annex II) ───────────────────────────────────────────

test_user_info_must_disclose_end_of_support if {
	inp := {"user_information": {"support_period": {"disclosed": true, "end_of_support_date_disclosed": false}}}
	hits := [v | some v in main.violations with input as inp; contains(v, "Annex II(7): End-of-support")]
	count(hits) > 0
}

test_user_info_must_disclose_sbom_location if {
	inp := {"user_information": {"sbom_access": {"disclosed_to_user": false}}}
	hits := [v | some v in main.violations with input as inp; contains(v, "Annex II(9)")]
	count(hits) > 0
}

# ── Declaration of Conformity content (Annex V) ──────────────────────────

test_declaration_of_conformity_module_appears_in_summary if {
	r := main.compliance_report with input as {}
	r.module_summary.declaration_of_conformity
}

test_declaration_missing_sole_responsibility_statement if {
	inp := {"declaration_of_conformity": {"statement_of_sole_responsibility": false}}
	hits := [v | some v in main.violations with input as inp; contains(v, "Annex V(3)")]
	count(hits) > 0
}

test_declaration_must_reference_cra_regulation if {
	inp := {"declaration_of_conformity": {"conformity_statement": {"references_cra": false}}}
	hits := [v | some v in main.violations with input as inp; contains(v, "Annex V(5)")]
	count(hits) > 0
}

test_declaration_standards_must_include_dates_versions if {
	inp := {"declaration_of_conformity": {"standards": {
		"harmonised_standards_referenced": true,
		"standard_dates_versions_included": false,
	}}}
	hits := [v |
		some v in main.violations with input as inp
		contains(v, "Annex V(6)")
		contains(v, "dates/versions")
	]
	count(hits) > 0
}

test_notified_body_block_only_fires_when_involved if {
	inp_not_involved := {"declaration_of_conformity": {"notified_body": {"involved": false}}}
	hits := [v |
		some v in main.violations with input as inp_not_involved
		contains(v, "Annex V(7): Notified body involvement is declared")
	]
	count(hits) == 0

	inp_involved_no_id := {"declaration_of_conformity": {"notified_body": {"involved": true, "name": "TÜV"}}}
	hits2 := [v |
		some v in main.violations with input as inp_involved_no_id
		contains(v, "Annex V(7)")
	]
	count(hits2) > 0
}

test_declaration_signature_must_include_signatory_function if {
	inp := {"declaration_of_conformity": {"signature": {
		"signed_for_manufacturer": true,
		"signatory_name": "J. Doe",
		"signatory_function": false,
	}}}
	hits := [v |
		some v in main.violations with input as inp
		contains(v, "Annex V(8)")
		contains(v, "function")
	]
	count(hits) > 0
}

# ── Substantial modification (Article 11) ────────────────────────────────

test_substantial_modification_module_appears if {
	r := main.compliance_report with input as {}
	r.module_summary.substantial_modification
}

test_substantial_modification_requires_reassessment if {
	inp := {"substantial_modification": {
		"modification_classified_substantial": true,
		"conformity_reassessment": {"performed": false},
	}}
	hits := [v |
		some v in main.violations with input as inp
		contains(v, "Art.22(2)")
		contains(v, "not been re-performed")
	]
	count(hits) > 0
}

test_substantial_modifier_assumes_manufacturer_role if {
	inp := {"substantial_modification": {
		"modification_classified_substantial": true,
		"modifier_is_not_original_manufacturer": true,
		"modifier_assumed_manufacturer_obligations": false,
	}}
	hits := [v | some v in main.violations with input as inp; contains(v, "Art.22(1)")]
	count(hits) > 0
}

test_added_connectivity_requires_updated_risk_assessment if {
	inp := {"substantial_modification": {"changes": {
		"added_network_connectivity": true,
		"risk_assessment_updated": false,
	}}}
	hits := [v |
		some v in main.violations with input as inp
		contains(v, "Annex I Part I (1) interaction")
	]
	count(hits) > 0
}

test_crypto_primitive_change_requires_review if {
	inp := {"substantial_modification": {"changes": {
		"cryptographic_primitive_changed": true,
		"cryptographic_review_performed": false,
	}}}
	hits := [v |
		some v in main.violations with input as inp
		contains(v, "Annex I Part I (2)(e)/(f) interaction")
	]
	count(hits) > 0
}

test_sbom_must_refresh_after_dependency_change if {
	inp := {"substantial_modification": {"changes": {
		"sbom_changed": true,
		"sbom_published_after_change": false,
	}}}
	hits := [v |
		some v in main.violations with input as inp
		contains(v, "Annex I Part II (1) interaction")
	]
	count(hits) > 0
}

# ── Online marketplace (Article 22) ──────────────────────────────────────

test_online_marketplace_module_appears if {
	r := main.compliance_report with input as {}
	r.module_summary.online_marketplace
}

test_non_marketplace_entity_has_zero_marketplace_violations if {
	# An entity that is NOT a marketplace provider should produce zero
	# marketplace-module violations (the threshold gate is correct).
	inp := {"online_marketplace": {"is_marketplace_provider": false}}
	r := main.compliance_report with input as inp
	r.module_summary.online_marketplace.violations == 0
}

test_marketplace_must_designate_single_point_of_contact if {
	inp := {"online_marketplace": {
		"is_marketplace_provider": true,
		"products_offered": {"includes_products_with_digital_elements": true},
	}}
	hits := [v |
		some v in main.good_practice with input as inp
		contains(v, "marketplace due diligence")
		contains(v, "single point of contact")
	]
	count(hits) > 0
}

test_marketplace_must_action_takedown_within_48h if {
	inp := {"online_marketplace": {
		"is_marketplace_provider": true,
		"products_offered": {"includes_products_with_digital_elements": true},
		"authority_takedown_order_received": true,
		"authority_takedown_order_hours_pending": 60,
		"authority_takedown_order_actioned": false,
	}}
	hits := [v |
		some v in main.good_practice with input as inp
		contains(v, "marketplace due diligence")
		contains(v, "48h")
	]
	count(hits) > 0
}

test_marketplace_random_check_sample_below_one_percent_violates if {
	inp := {"online_marketplace": {
		"is_marketplace_provider": true,
		"products_offered": {"includes_products_with_digital_elements": true},
		"random_checks": {"performed": true, "sample_size_pct": 0.5},
	}}
	hits := [v |
		some v in main.good_practice with input as inp
		contains(v, "marketplace due diligence")
		contains(v, "0.5")
	]
	count(hits) > 0
}

test_marketplace_high_severity_listing_must_be_removed if {
	inp := {"online_marketplace": {
		"is_marketplace_provider": true,
		"products_offered": {"includes_products_with_digital_elements": true},
		"non_compliant_listing_identified": true,
		"severity": "high",
		"listing_removed": false,
	}}
	hits := [v |
		some v in main.good_practice with input as inp
		contains(v, "high-severity non-compliant listing")
	]
	count(hits) > 0
}

# ── FOSS exclusion (Article 23) ──────────────────────────────────────────

test_foss_exclusion_module_appears if {
	r := main.compliance_report with input as {}
	r.module_summary.foss_exclusion
}

test_non_commercial_oss_is_exempt if {
	# decisions 2026-10-19: "no claim" must be declared explicitly
	inp := {"foss": {
		"is_open_source_product": true,
		"not_made_available_in_course_of_commercial_activity": true,
		"claimed_exemption": false,
	}}
	r := main.compliance_report with input as inp
	r.module_summary.foss_exclusion.exempt == true
	r.module_summary.foss_exclusion.violations == 0
}

test_default_state_is_not_exempt if {
	r := main.compliance_report with input as {}
	r.module_summary.foss_exclusion.exempt == false
}

test_misclaim_when_paid_support_offered if {
	inp := {"foss": {
		"claimed_exemption": true,
		"revenue": {"paid_support_offered": true, "paid_support_cost_recovery_only": false},
	}}
	hits := [v |
		some v in main.violations with input as inp
		contains(v, "recital 15 (mis-claim)")
		contains(v, "paid technical support")
	]
	count(hits) > 0
}

test_misclaim_when_license_fees_collected if {
	inp := {"foss": {
		"claimed_exemption": true,
		"revenue": {"license_fees_collected": true},
	}}
	hits := [v |
		some v in main.violations with input as inp
		contains(v, "license/usage fees")
	]
	count(hits) > 0
}

test_misclaim_when_commercial_saas_hosting if {
	inp := {"foss": {
		"claimed_exemption": true,
		"revenue": {"commercial_saas_hosting": true},
	}}
	hits := [v |
		some v in main.violations with input as inp
		contains(v, "hosted/platform offering")
	]
	count(hits) > 0
}

# Recital 18: how development is financed (donations included) is NOT a
# commercial-activity factor — a donation-funded project stays excluded.
test_donation_funded_development_stays_exempt if {
	inp := {"foss": {
		"is_open_source_product": true,
		"not_made_available_in_course_of_commercial_activity": true,
		"claimed_exemption": true,
		"revenue": {"donations_received": true, "paid_support_offered": false, "license_fees_collected": false, "commercial_saas_hosting": false, "use_conditioned_on_personal_data": false},
		"distribution": {"claimant_integrates_into_own_commercial_product": false, "distributed_in_eu_market": false},
		"process": {
			"exemption_basis_documented": true,
			"exemption_basis_reviewed_annually": true,
		},
		"development": {
			"employed_developers_paid_from_donations": true,
			"developers_full_time": true,
		},
	}}
	r := main.compliance_report with input as inp
	r.module_summary.foss_exclusion.exempt == true
	r.module_summary.foss_exclusion.violations == 0
}

test_recital_18_commercial_integration_violates if {
	inp := {"foss": {
		"claimed_exemption": true,
		"distribution": {
			"claimant_integrates_into_own_commercial_product": true,
			"distributed_in_eu_market": true,
		},
	}}
	hits := [v |
		some v in main.violations with input as inp
		contains(v, "recital 18")
	]
	count(hits) > 0
}

test_exemption_basis_must_be_documented if {
	inp := {"foss": {
		"claimed_exemption": true,
		"process": {"exemption_basis_documented": false},
	}}
	hits := [v |
		some v in main.good_practice with input as inp
		startswith(v, "Good practice (not a requirement of the regulation): ")
		contains(v, "audit trail")
	]
	count(hits) > 0
}

# ── Supply-chain evidence (SLSA bridge) ──────────────────────────────────

test_supply_chain_evidence_module_appears if {
	r := main.compliance_report with input as {}
	r.module_summary.supply_chain_evidence
	r.module_summary.supply_chain_evidence.upstream == "data.supply_chain.slsa_governance"
}

test_sbom_missing_maps_to_annex_i_part_ii_1 if {
	# An empty input → SLSA reports "No SBOM attached" → CRA bridge re-frames as Annex I Part II (1)
	inp := {}
	hits := [v |
		some v in main.violations with input as inp
		contains(v, "Annex I Part II (1) (via SLSA)")
		contains(v, "No SBOM attached")
	]
	count(hits) > 0
}

test_unsigned_artifact_maps_to_annex_i_part_i_2f if {
	# SLSA fires "Artifact is not signed" on empty input → CRA bridge re-frames as Annex I Part I (2)(f)
	inp := {}
	hits := [v |
		some v in main.violations with input as inp
		contains(v, "Annex I Part I (2)(f) (via SLSA)")
	]
	count(hits) > 0
}

test_sbom_change_without_refresh_violates_art_22_via_slsa if {
	inp := {"substantial_modification": {"changes": {"sbom_changed": true}}}
	hits := [v |
		some v in main.violations with input as inp
		contains(v, "Art.22 (via SLSA)")
	]
	count(hits) > 0
}

# ── Crypto evidence (ISO 27001 A.10 bridge) ──────────────────────────────

test_crypto_evidence_module_appears if {
	r := main.compliance_report with input as {}
	r.module_summary.crypto_evidence
	r.module_summary.crypto_evidence.upstream == "data.iso27001.cryptography"
}

test_missing_crypto_policy_maps_to_annex_i_part_i_2e if {
	inp := {}
	hits := [v |
		some v in main.good_practice with input as inp
		contains(v, "No documented cryptographic policy")
	]
	count(hits) > 0
}

test_weak_cipher_in_use_fires_annex_i_part_i_2e if {
	inp := {"cryptography": {"ciphers_in_use": ["AES-256-GCM", "DES"]}}
	hits := [v |
		some v in main.violations with input as inp
		contains(v, "Annex I Part I (2)(e)")
		contains(v, "DES")
	]
	count(hits) > 0
}

test_deprecated_protocol_fires_annex_i_part_i_2e if {
	inp := {"cryptography": {"protocols_in_use": ["TLS1.0", "TLS1.3"]}}
	hits := [v |
		some v in main.violations with input as inp
		contains(v, "Annex I Part I (2)(e)")
		contains(v, "TLS1.0")
	]
	count(hits) > 0
}

test_no_anti_rollback_fires_annex_i_part_i_2f if {
	inp := {"cryptography": {"signing": {"anti_rollback_enforced": false}}}
	hits := [v |
		some v in main.good_practice with input as inp
		startswith(v, "Good practice (not a requirement of the regulation): Anti-rollback")
		contains(v, "Anti-rollback")
	]
	count(hits) > 0
}

test_signing_without_hardware_backed_storage_fires_part_i_2f_2d if {
	inp := {"cryptography": {"signing": {
		"in_use": true,
		"hardware_backed_key_storage": false,
	}}}
	hits := [v |
		some v in main.good_practice with input as inp
		startswith(v, "Good practice (not a requirement of the regulation): Signing keys not held in hardware-backed storage")
	]
	count(hits) > 0
}

test_donations_alone_do_not_create_misclaim if {
	# Recital 15 — donations alone don't make the entity commercial.
	# If an entity claims exemption AND only receives donations (no full-time
	# paid devs), the donation-related boundary rule must NOT fire.
	inp := {"foss": {
		"claimed_exemption": true,
		"is_open_source_product": true,
		"outside_course_of_commercial_activity": true,
		"revenue": {"donations_received": true, "paid_support_offered": false, "license_fees_collected": false, "commercial_saas_hosting": false, "use_conditioned_on_personal_data": false},
		"distribution": {"claimant_integrates_into_own_commercial_product": false, "distributed_in_eu_market": false},
		"process": {
			"exemption_basis_documented": true,
			"exemption_basis_reviewed_annually": true,
		},
	}}
	hits := [v |
		some v in main.violations with input as inp
		contains(v, "Art.23 (boundary)")
	]
	count(hits) == 0
}

# Art.13(8) carve-out: expected use under 5 years caps the floor at the
# expected-use time — matching it is compliant, undercutting it is not.
test_support_period_expected_use_carveout if {
	ok := {"vulnerability_handling": {"support_period_years": 3, "expected_use_years": 3}}
	floor_hits := count([v | some v in main.violations with input as ok; contains(v, "no shorter expected-use time applies")])
	floor_hits == 0
	under_hits := count([v | some v in main.violations with input as ok; contains(v, "shorter than the product's expected use time")])
	under_hits == 0
}

test_support_period_below_expected_use_violates if {
	bad := {"vulnerability_handling": {"support_period_years": 2, "expected_use_years": 3}}
	hits := count([v |
		some v in main.violations with input as bad
		contains(v, "shorter than the product's expected use time")
	])
	hits > 0
}

# Art.24(3) conditionality: a steward with no development involvement and
# no provided infrastructure has NO reporting duties (ORC WG support-level
# table, foundation archetype) — but policy/cooperation duties remain.
test_steward_no_involvement_no_reporting_duty if {
	inp := {"oss_steward": {
		"is_legal_person": true,
		"not_manufacturer_of_product": true,
		"provides_systematic_sustained_support": true,
		"ensures_product_viability": true,
		"oss_product_intended_for_commercial_activities": true,
		"involved_in_development": false,
		"provides_development_infrastructure": false,
		"actively_exploited_vuln_known": true,
		"severe_incident_affecting_provided_infrastructure": true,
		"cybersecurity_policy": {
			"documented_verifiably": true,
			"covers_vulnerability_handling": true,
			"covers_secure_development_practices": true,
			"fosters_voluntary_reporting_and_sharing": true,
		},
		"cvd_policy": {"in_place": true},
		"vulnerability_reporting_channel": {"exists": true},
		"cooperation": {
			"with_market_surveillance": true,
			"policy_providable_on_reasoned_request": true,
		},
		"csirt_coordinator_identified": true,
		"can_ensure_corrective_action": true,
	}}
	reporting_hits := count([v |
		some v in main.violations with input as inp
		contains(v, "Art.24(3)")
	])
	reporting_hits == 0
}

# A steward involved in development that sits on a known exploited
# vulnerability IS in violation — reported to CSIRT coordinator + ENISA.
test_steward_involved_must_report if {
	inp := {"oss_steward": {
		"is_legal_person": true,
		"not_manufacturer_of_product": true,
		"provides_systematic_sustained_support": true,
		"ensures_product_viability": true,
		"oss_product_intended_for_commercial_activities": true,
		"involved_in_development": true,
		"actively_exploited_vuln_known": true,
		"vulnerability_notified": false,
	}}
	hits := count([v |
		some v in main.violations with input as inp
		contains(v, "Art.24(3)/Art.14(1)")
		contains(v, "CSIRT designated as coordinator and to ENISA")
	])
	hits > 0
}

# Cost-recovery paid support is NOT commercial (recital 15) — no mis-claim.
test_cost_recovery_support_not_misclaim if {
	inp := {"foss": {
		"is_open_source_product": true,
		"not_made_available_in_course_of_commercial_activity": true,
		"claimed_exemption": true,
		"revenue": {"paid_support_offered": true, "paid_support_cost_recovery_only": true, "license_fees_collected": false, "commercial_saas_hosting": false, "use_conditioned_on_personal_data": false},
		"distribution": {"claimant_integrates_into_own_commercial_product": false, "distributed_in_eu_market": false},
		"process": {
			"exemption_basis_documented": true,
			"exemption_basis_reviewed_annually": true,
		},
	}}
	r := main.compliance_report with input as inp
	r.module_summary.foss_exclusion.exempt == true
	r.module_summary.foss_exclusion.violations == 0
}

# Art.14(2)(c): the 14-day final-report clock runs from corrective-measure
# availability, not awareness — long-unfixed vulns are not (c)-violations.
test_final_report_clock_runs_from_fix_availability if {
	inp := {"incident_reporting": {
		"actively_exploited_vuln_known": true,
		"hours_since_aware_of_vuln": 2000,
		"early_warning_sent": true,
		"vulnerability_notification_sent": true,
		"corrective_measure_available": false,
	}}
	hits := count([v | some v in main.violations with input as inp; contains(v, "Art.14(2)(c)")])
	hits == 0
}

# ── Good practice (owner decision 2026-12-16) ────────────────────────────
# A check with no provision in Regulation (EU) 2024/2847 behind it is kept and reported in `good_practice`. It
# names no article or annex and takes no part in the verdict or in total_controls. Before, a marketplace gap, a
# missing PSIRT role or a module without FIPS validation each made the CRA verdict false.
test_good_practice_findings_carry_the_marker_and_no_citation if {
	r := main.compliance_report with input as {}
	r.good_practice_count > 0
	r.good_practice_count == count(r.good_practice)
	every g in r.good_practice {
		startswith(g, "Good practice (not a requirement of the regulation)")
		not regex.match(`Art\.\s?\d|Annex [IVX]+|CRA Art`, g)
	}
}

test_no_violation_is_labelled_practice if {
	r := main.compliance_report with input as {}
	every v in r.violations {
		not contains(lower(v), "good practice")
		not contains(v, "not a CRA")
		not contains(v, "non-CRA")
	}
}

test_good_practice_lists_do_not_overlap_violations if {
	r := main.compliance_report with input as {}
	count({g | some g in r.good_practice} & {v | some v in r.violations}) == 0
	r.advisories == r.good_practice
	r.advisory_count == r.good_practice_count
}

test_report_contract_stays_numeric if {
	r := main.compliance_report with input as {}
	is_number(r.total_controls)
	is_array(r.violations)
	is_number(r.violation_count)
	is_number(r.failed_controls)
	r.failed_controls <= r.total_controls
	is_number(r.good_practice_total)
	is_number(r.good_practice_count)
}

test_totals_are_the_sum_of_the_module_reports if {
	mods := [
		data.cra.essential_requirements, data.cra.vulnerability_handling, data.cra.incident_reporting,
		data.cra.technical_documentation, data.cra.conformity_assessment, data.cra.manufacturer_obligations,
		data.cra.authorised_representative, data.cra.importer_obligations, data.cra.distributor_obligations,
		data.cra.oss_steward, data.cra.user_information, data.cra.declaration_of_conformity,
		data.cra.substantial_modification, data.cra.foss_exclusion,
		data.cra.supply_chain_evidence, data.cra.crypto_evidence,
	]
	sum([m.compliance_report.controls_evaluated | some m in mods]) == main.total_controls
	main.total_controls == 194

	# cra.online_marketplace is good practice only: its 13 checks are in the second total, and it declares no
	# check of the regulation
	om := data.cra.online_marketplace.compliance_report
	om.basis == "good_practice"
	om.controls_evaluated == 0
	sum([object.get(m.compliance_report, "good_practice_evaluated", 0) | some m in mods]) + om.good_practice_evaluated == main.good_practice_total
	main.good_practice_total == 49
}

# Review 2026-12-16 (defect 11): the per-module numbers, so that a change to one of them is a decision and not
# drift. essential_requirements said 21 for 20 checks; vulnerability_handling counted the support period twice
# (16); online_marketplace declared its 13 good-practice checks as controls.
test_module_control_counts if {
	expected := {
		"essential_requirements": [20, 0], "vulnerability_handling": [15, 1], "incident_reporting": [9, 3],
		"technical_documentation": [15, 0], "conformity_assessment": [11, 0], "manufacturer_obligations": [12, 2],
		"authorised_representative": [8, 5], "importer_obligations": [13, 1], "distributor_obligations": [14, 1],
		"oss_steward": [12, 1], "user_information": [20, 0], "declaration_of_conformity": [19, 1],
		"substantial_modification": [9, 4], "online_marketplace": [0, 13], "foss_exclusion": [5, 2],
		"supply_chain_evidence": [10, 4], "crypto_evidence": [2, 11],
	}
	actual := {name: [r.controls_evaluated, object.get(r, "good_practice_evaluated", 0)] |
		some name, _ in expected
		r := data.cra[name].compliance_report
	}
	actual == expected
}

# Review 2026-12-16: "applicability not determined" on a good-practice check is a note, not a check. The notes
# were inside `good_practice`, so `good_practice_count` could exceed `good_practice_total`. They are reported in
# `good_practice_applicability`, and the count stays within the total on the inputs that raise the most findings.
test_good_practice_count_never_exceeds_its_total if {
	r := main.compliance_report with input as {}
	r.good_practice_count <= r.good_practice_total
	count(r.good_practice_applicability) == 3
	every g in r.good_practice {
		not contains(g, "applicability not determined")
	}
	every n in r.good_practice_applicability {
		startswith(n, "Good practice (not a requirement of the regulation)")
		contains(n, "applicability not determined")
	}

	# every good-practice check that can be open at once is open: 47 findings for 49 checks, and no note. Two
	# pairs exclude each other (a representative is not appointed, or the appointed one has four gaps; random
	# checks are not performed, or their sample is too small).
	worst := main.compliance_report with input as _every_good_practice_gap
		with data.supply_chain.slsa_governance.violations as _slsa_good_practice_findings
	worst.good_practice_count == 47
	worst.good_practice_count <= worst.good_practice_total
	worst.good_practice_applicability == []
	worst.good_practice_met == false
}

_slsa_good_practice_findings := {
	"SBOM: SBOM components are missing PURL (Package URL) identifiers",
	"SBOM: SBOM components missing license declarations",
	"Signing: Signing identity not from an approved OIDC provider",
	"Dependencies: Floating version constraint 'latest' found in a (pin to exact version)",
}

_every_good_practice_gap := {
	"authorised_representative": {
		"manufacturer_outside_eu": true, "appointed": true, "manufacturer_breaching_cra": true,
		"contact_in_user_info": false,
		"tasks": {"conformity_assessment_delegated": true, "notified_competent_authority": false, "mandate_termination_considered": false},
	},
	"cryptography": {"signing": {"in_use": true}},
	"foss": {"claimed_exemption": true},
	"online_marketplace": {
		"is_marketplace_provider": true,
		"products_offered": {"includes_products_with_digital_elements": true},
		"authority_takedown_order_received": true,
		"authority_takedown_order_hours_pending": 72,
		"authority_takedown_order_actioned": false,
		"random_checks": {"performed": false},
		"non_compliant_listing_identified": true,
		"severity": "high",
		"buyers_affected": true,
	},
	"oss_steward": {
		"is_legal_person": true, "not_manufacturer_of_product": true, "provides_systematic_sustained_support": true,
		"ensures_product_viability": true, "oss_product_intended_for_commercial_activities": true,
	},
	"substantial_modification": {"changes": {"security_relevant": true}},
}

# Review 2026-12-16 (defect 12): good practice is not "met" where nothing was assessed. On an empty document
# authorised_representative, supply_chain_evidence, foss_exclusion and oss_steward raised no good-practice
# finding (their checks are switched on by facts that were not sent) and said good_practice_met: true.
test_good_practice_is_not_met_on_an_empty_document if {
	every name in ["authorised_representative", "supply_chain_evidence", "foss_exclusion", "oss_steward"] {
		every doc in [{}, null, [], "x"] {
			r := data.cra[name].compliance_report with input as doc
			r.good_practice_count == 0
			r.good_practice_met == false
		}
		data.cra[name].compliance_report.good_practice_met == false
	}
	every name in _modules_with_good_practice {
		not _good_practice_met_on_empty(name)
	}
	main.compliance_report.good_practice_met == false with input as {}
}

_modules_with_good_practice := [
	"vulnerability_handling", "incident_reporting", "manufacturer_obligations", "authorised_representative",
	"importer_obligations", "distributor_obligations", "oss_steward", "declaration_of_conformity",
	"substantial_modification", "online_marketplace", "foss_exclusion", "supply_chain_evidence", "crypto_evidence",
]

_good_practice_met_on_empty(name) if data.cra[name].good_practice_met == true with input as {}

# The same four modules do report it met once their applicability facts are stated and nothing is open.
test_good_practice_is_met_when_applicability_is_stated if {
	data.cra.authorised_representative.good_practice_met with input as {"authorised_representative": {"manufacturer_outside_eu": false}}
	data.cra.foss_exclusion.good_practice_met with input as {"foss": {"claimed_exemption": false}}
	data.cra.oss_steward.good_practice_met with input as {"oss_steward": {"is_legal_person": false}}
	sce := data.cra.supply_chain_evidence.good_practice_met with input as {
		"sbom": {"present": true, "components": [{"name": "a", "purl": "pkg:generic/a@1", "license_declared": "MIT"}]},
		"signing": {"artifacts_signed": true, "signature_verified": true, "identity": {"issuer": "https://token.actions.githubusercontent.com"}},
		"dependencies": {"packages": [{"name": "a", "version": "1.0.0", "vulnerabilities": []}]},
	}
	sce == true
}

# cra.main on a document that is empty, null, not an object or absent: not compliant, and the report is defined.
test_main_report_is_defined_and_not_compliant_on_degenerate_input if {
	every doc in [{}, null, [], "x", 0] {
		r := main.compliance_report with input as doc
		r.compliant == false
		r.total_controls == 194
		r.violation_count == 142
		r.failed_controls == 194
		r.passed_controls == 0
		r.good_practice_count == 22
		r.good_practice_met == false
	}
	r0 := main.compliance_report
	r0.compliant == false
	r0.violation_count == 142
	r0.good_practice_count == 22
}

test_module_summary_counts_good_practice if {
	r := main.compliance_report with input as {"online_marketplace": {
		"is_marketplace_provider": true,
		"products_offered": {"includes_products_with_digital_elements": true},
	}}
	r.module_summary.online_marketplace.violations == 0
	r.module_summary.online_marketplace.compliant == true
	r.module_summary.online_marketplace.good_practice > 0
}
