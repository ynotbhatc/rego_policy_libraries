# All-pass fixture for the GDPR entrypoint (gdpr.main.compliance_report): every fact the four modules read
# (gdpr.compliance, gdpr.controller_processor, gdpr.data_transfers, gdpr.cookies_tracking). The core GDPR facts are
# the passing input of gdpr.compliance_test (full_input); the other three modules' facts are written out below.
# Every applicability gate (special categories, DPO mandatory, international transfers, joint controllers,
# fingerprinting, tracking pixels, automated decisions, behavioural advertising, children) is true, so the facts
# behind it are read. A transfer needs one mechanism (adequacy, SCC with TIA and supplementary measures, BCR, EU-US
# DPF or a derogation): the primary fixture holds the facts of all of them and passes by adequacy; the variants
# below switch the other mechanisms off so each fact is judged where it decides the verdict. Values are counts and
# booleans, so nothing expires.

package gdpr.all_pass_test

import rego.v1

import data.gdpr.compliance_test
import data.gdpr.main

_other_modules := {
	"cookies": {
		"categories": {
			"marketing": {
				"consent_required": true,
			},
			"necessary": {
				"no_consent_required": true,
			},
			"preferences": {
				"consent_required": true,
			},
			"statistics": {
				"consent_required": true,
			},
		},
		"cmp": {
			"consent_expiry": {
				"configured": true,
			},
			"consent_string": {
				"stored_and_passed": true,
			},
			"iab_tcf_or_equivalent": {
				"compliant": true,
			},
			"implemented": true,
			"re_consent": {
				"triggered_on_material_change": true,
			},
			"vendor_list": {
				"current": true,
			},
		},
		"consent": {
			"freely_given": true,
			"granular": {
				"per_purpose_or_per_cookie": true,
			},
			"informed": true,
			"mechanism": {
				"clearly_displayed": true,
				"cookie_wall": {
					"not_used": true,
				},
				"decline_as_easy_as_accept": true,
				"implemented": true,
				"prior_to_placement": true,
			},
			"records": {
				"choices_stored": true,
				"cmp_version": {
					"stored": true,
				},
				"retention_months": 24,
				"timestamp": {
					"stored": true,
				},
				"user_id_or_session": {
					"stored": true,
				},
			},
			"records_maintained": true,
			"specific": true,
			"unambiguous_affirmative_act": true,
			"withdrawal": {
				"easy": true,
				"effects_honored": true,
			},
		},
		"fingerprinting": {
			"consent": {
				"obtained": true,
			},
			"privacy_notice": {
				"disclosed": true,
			},
			"purpose": {
				"documented": true,
			},
		},
		"inventory": {
			"all_cookies": {
				"listed": true,
			},
			"categories": {
				"classified": true,
			},
			"maintained": true,
			"regularly_reviewed": true,
			"retention_period": {
				"documented": true,
			},
			"third_party_cookies": {
				"identified": true,
			},
		},
		"local_storage": {
			"classified": true,
			"consent_required_where_non_essential": true,
			"retention": {
				"managed": true,
			},
		},
		"notice": {
			"available": true,
			"duration_of_each_cookie": {
				"explained": true,
			},
			"how_to_withdraw_consent": {
				"explained": true,
			},
			"link_from_banner": true,
			"plain_language": true,
			"purpose_of_each_cookie": {
				"explained": true,
			},
			"third_parties": {
				"identified": true,
			},
		},
		"strictly_necessary": {
			"documented": true,
			"identified": true,
			"not_used_for_tracking": true,
			"only_essential_functionality": true,
		},
		"tracking_pixels": {
			"consent": {
				"obtained": true,
			},
			"third_parties": {
				"disclosed": true,
			},
		},
		"org_defined": {
			"consent_record_retention_months": 24,
		},
	},
	"gdpr": {
		"childrens_data": {
			"age_verification": {
				"implemented": true,
			},
			"behavioural_advertising": {
				"not_to_children": true,
			},
			"parental_consent": {
				"required_under_16": true,
				"verification": true,
			},
			"privacy_notice": {
				"child_friendly": true,
			},
			"profiling": {
				"not_to_children": true,
			},
		},
		"controller": {
			"compliance_demonstrable": true,
			"data_protection_policy": {
				"approved_by_management": true,
				"communicated": true,
				"covers_all_processing": true,
				"documented": true,
				"reviewed_annually": true,
			},
			"measures_proportionate_to_processing_risk": true,
			"policies": {
				"documented": true,
				"implemented": true,
				"reviewed_regularly": true,
			},
			"technical_organisational_measures": {
				"implemented": true,
			},
		},
		"joint_controllers": {
			"agreement": {
				"documented": true,
				"essence_available_to_data_subjects": true,
			},
			"contact_point": {
				"designated": true,
			},
			"data_subjects": {
				"can_exercise_rights_against_either": true,
			},
			"responsibilities": {
				"defined": true,
			},
		},
		"privacy_by_default": {
			"access": {
				"limited_to_minimum_necessary": true,
			},
			"data_collection": {
				"minimum_required": true,
			},
			"opt_in": {
				"required_not_opt_out": true,
			},
			"retention": {
				"shortest_necessary": true,
			},
			"settings": {
				"most_private_by_default": true,
			},
		},
		"privacy_by_design": {
			"access_controls": {
				"privacy_protective_defaults": true,
			},
			"data_minimisation": {
				"technical_controls": true,
			},
			"encryption": {
				"default_for_personal_data": true,
			},
			"pseudonymisation": {
				"default_where_possible": true,
			},
			"purpose_limitation": {
				"technical_enforcement": true,
			},
			"storage_limitation": {
				"automated_deletion": true,
			},
		},
		"processors": {
			"contract": {
				"audit_rights": {
					"controller_can_audit": true,
				},
				"confidentiality": {
					"staff_bound": true,
				},
				"data_subject_rights": {
					"assistance_provided": true,
				},
				"deletion_return": {
					"on_contract_end": true,
				},
				"information": {
					"provided_to_controller": true,
				},
				"processing_only_on_instructions": true,
				"security_measures": {
					"article_32_compliant": true,
				},
				"sub_processors": {
					"prior_authorisation_required": true,
				},
			},
			"selection": {
				"documented_assessment": true,
				"only_gdpr_compliant_processors": true,
				"security_capabilities_assessed": true,
				"technical_measures_verified": true,
			},
			"staff": {
				"confidentiality_bound": true,
				"processing_only_on_instructions": true,
				"training": {
					"gdpr_awareness": true,
				},
			},
		},
		"rop": {
			"controller": {
				"categories_of_data_subjects": {
					"documented": true,
				},
				"categories_of_personal_data": {
					"documented": true,
				},
				"dpo_contact": {
					"documented": true,
				},
				"name_and_contact": {
					"documented": true,
				},
				"purposes": {
					"documented": true,
				},
				"recipients": {
					"documented": true,
				},
				"retention_periods": {
					"documented": true,
				},
				"security_measures": {
					"documented": true,
				},
				"third_country_transfers": {
					"documented": true,
				},
			},
			"processor": {
				"categories_of_processing": {
					"documented": true,
				},
				"controllers_processed_for": {
					"documented": true,
				},
				"name_and_contact": {
					"documented": true,
				},
				"security_measures": {
					"documented": true,
				},
				"third_country_transfers": {
					"documented": true,
				},
			},
		},
		"security": {
			"availability": {
				"ensured": true,
			},
			"confidentiality": {
				"ensured": true,
			},
			"effectiveness": {
				"regularly_tested": true,
			},
			"encryption": {
				"implemented": true,
			},
			"integrity": {
				"ensured": true,
			},
			"measures": {
				"proportionate_to_risk": true,
			},
			"pseudonymisation": {
				"implemented": true,
			},
			"resilience": {
				"ensured": true,
			},
			"restore_capability": {
				"tested": true,
			},
			"risk_assessment": {
				"performed": true,
			},
		},
		"sub_processors": {
			"authorisation": {
				"controller_approval": true,
			},
			"changes": {
				"controller_notified": true,
			},
			"contracts": {
				"same_obligations_as_processor": true,
			},
			"inventory": {
				"maintained": true,
			},
			"liability": {
				"processor_remains_liable": true,
			},
		},
		"supervisory_authority": {
			"cooperation": {
				"policy": true,
			},
			"investigations": {
				"documented_process": true,
			},
			"requests": {
				"response_procedure": true,
			},
		},
		"transfers": {
			"adequacy": {
				"countries_verified": true,
				"list_current": true,
				"monitoring": {
					"for_withdrawal": true,
				},
			},
			"bcr": {
				"approved_by_lead_dpa": true,
				"covers_all_entities": true,
				"dpo_responsible": true,
				"enforceable_by_data_subjects": true,
				"legally_binding": true,
				"published": true,
				"used": true,
			},
			"derogations": {
				"basis": {
					"contract_performance": true,
					"documented": true,
					"explicit_consent": true,
					"legal_claims": true,
					"public_interest": true,
					"vital_interests": true,
				},
				"used": true,
			},
			"destination_countries": [
				"Japan",
			],
			"general": {
				"adequacy_or_safeguards": {
					"in_place": true,
				},
				"compliance_documented": true,
				"onward_transfers": {
					"restricted": true,
				},
			},
			"inventory": {
				"all_third_country_flows": {
					"documented": true,
				},
				"maintained": true,
				"mechanism_per_transfer": {
					"documented": true,
				},
				"regularly_reviewed": true,
			},
			"log": {
				"data_categories": {
					"recorded": true,
				},
				"date": {
					"recorded": true,
				},
				"legal_basis": {
					"recorded": true,
				},
				"maintained": true,
				"recipient": {
					"recorded": true,
				},
			},
			"scc": {
				"eu_commission_approved_version": true,
				"not_amended_invalidly": true,
				"signed_by_parties": true,
				"transfer_impact_assessment": {
					"performed": true,
				},
				"used": true,
			},
			"supplementary_measures": {
				"contractual": {
					"additional_commitments": true,
				},
				"effective": true,
				"technical": {
					"end_to_end_encryption": true,
					"pseudonymisation": true,
				},
			},
			"tia": {
				"destination_country_laws": {
					"assessed": true,
				},
				"documented": true,
				"performed": true,
				"public_authority_access": {
					"assessed": true,
				},
				"supplementary_measures": {
					"identified_if_needed": true,
				},
				"supplementary_measures_required": true,
			},
			"transparency": {
				"countries": {
					"identified": true,
				},
				"privacy_notice": {
					"mentions_transfers": true,
				},
				"safeguards": {
					"mentioned": true,
				},
			},
			"us_transfers": {
				"dpf_certification": {
					"verified": true,
				},
				"mechanism": {
					"eu_us_dpf_or_scc": true,
				},
				"occur": true,
				"recipient": {
					"certified_or_scc_signed": true,
				},
			},
		},
	},
	"marketing": {
		"behavioural_advertising": {
			"consent": {
				"obtained": true,
			},
			"opt_out": {
				"easy": true,
			},
			"profiling": {
				"disclosed": true,
			},
			"sensitive_categories": {
				"not_targeted": true,
			},
		},
		"email": {
			"double_opt_in": {
				"implemented": true,
			},
			"existing_customers": {
				"soft_opt_in_if_similar_products": true,
			},
			"opt_in": {
				"required": true,
			},
			"records": {
				"maintained": true,
			},
			"unsubscribe": {
				"honored_within_10_days": true,
				"in_every_email": true,
			},
		},
	},
	"profiling": {
		"data_subjects": {
			"informed": true,
			"right_to_contest": true,
			"right_to_human_review": true,
		},
		"lawful_basis": {
			"one_of_three_bases": true,
		},
		"special_category_data": {
			"not_used_without_explicit_consent": true,
		},
	},
}

# The applicability gates of the controller/processor and cookies modules, all stated true: the facts behind each
# are read.
_gates := {
	"gdpr": {
		"joint_controllers": {"arrangement_exists": true},
		"childrens_data": {"services_directed_at_children": true},
	},
	"cookies": {"fingerprinting": {"used": true}, "tracking_pixels": {"used": true}},
	"profiling": {"solely_automated_with_legal_effect": {"used": true}},
	"marketing": {"behavioural_advertising": {"used": true}},
}

gdpr_all_pass := object.union(object.union(compliance_test.full_input, _other_modules), _gates)

# Variants: one transfer mechanism each, the others switched off.
gdpr_all_pass_scc_route := object.union(gdpr_all_pass, {"gdpr": {"transfers": {
	"destination_countries": ["India"],
	"bcr": {"used": false},
	"us_transfers": {"occur": false},
	"derogations": {"used": false},
}}})

gdpr_all_pass_bcr_route := object.union(gdpr_all_pass, {"gdpr": {"transfers": {
	"destination_countries": ["India"],
	"scc": {"used": false},
	"us_transfers": {"occur": false},
	"derogations": {"used": false},
}}})

gdpr_all_pass_dpf_route := object.union(gdpr_all_pass, {"gdpr": {"transfers": {
	"destination_countries": ["India"],
	"scc": {"used": false},
	"bcr": {"used": false},
	"derogations": {"used": false},
}}})

test_gdpr_all_pass_is_compliant if {
	r := main.compliance_report with input as gdpr_all_pass
	r.compliant == true
	r.violation_count == 0
	count(r.violations) == 0
	r.failed_controls == 0
	r.total_controls > 0
	r.evidence_missing == []
}

test_gdpr_all_pass_variants_are_compliant if {
	every inp in [gdpr_all_pass_scc_route, gdpr_all_pass_bcr_route, gdpr_all_pass_dpf_route] {
		r := main.compliance_report with input as inp
		r.compliant == true
		r.violation_count == 0
	}
}

test_gdpr_all_pass_without_a_transfer_mechanism_names_data_transfers if {
	inp := object.union(gdpr_all_pass_scc_route, {"gdpr": {"transfers": {"scc": {"used": false}}}})
	r := main.compliance_report with input as inp
	r.compliant == false
	count([v | some v in r.violations; v.control == "data_transfers"]) == 1
}

test_gdpr_all_pass_missing_consent_fact_names_cookies_module if {
	inp := json.remove(gdpr_all_pass, ["cookies/consent/freely_given"])
	r := main.compliance_report with input as inp
	r.compliant == false
	count([v | some v in r.violations; v.control == "cookies_and_tracking"]) == 1
}

test_gdpr_all_pass_string_true_is_not_evidence if {
	inp := object.union(gdpr_all_pass, {"gdpr": {"security": {"encryption": {"implemented": "true"}}}})
	r := main.compliance_report with input as inp
	r.compliant == false
	count([v | some v in r.violations; v.control == "controller_processor"]) == 1
}

test_gdpr_all_pass_undeclared_gate_is_evidence_missing if {
	inp := json.remove(gdpr_all_pass, ["gdpr/joint_controllers/arrangement_exists"])
	r := main.compliance_report with input as inp
	r.compliant == false
	count(r.evidence_missing) > 0
}
