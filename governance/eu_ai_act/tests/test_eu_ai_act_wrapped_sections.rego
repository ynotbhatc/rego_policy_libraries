package eu_ai_act.wrapped_sections_test

import rego.v1

# Regrade 2026-12-20, M4: prohibited.csam {"value": {"can_generate_csam": true}} was compliant (Article 5), because an
# object that holds anything counted as assessed.
_clean := data.eu_ai_act.main_test.clean_minimal

_prohibited(section, value) := r if {
	r := data.eu_ai_act.prohibited.compliance_report with input as json.patch(_clean, [{"op": "replace", "path": ["eu_ai_act", "prohibited", section], "value": value}])
}

test_wrapped_practice_is_not_assessed if {
	every section, facts in _clean.eu_ai_act.prohibited {
		_prohibited(section, facts).compliant == true
		every bad in [{"value": facts}, [facts], {"value": {"can_generate_csam": true}}, {"notes": "none"}, {}, null] {
			r := _prohibited(section, bad)
			r.compliant == false
			some v in r.violations
			contains(v, sprintf("prohibited.%s was not assessed", [section]))
		}
	}
	_prohibited("csam", {"effective_safeguards_prevent_output": true}).compliant == false
}

# a true fact whose counterpart is left out cannot be read as "not prohibited"
test_combined_facts_are_stated if {
	every section, facts in {
		"social_scoring": {"evaluates_persons_based_on_social_behavior": true},
		"realtime_biometric_id": {"deployed_in_public_spaces": true},
		"predictive_policing": {"assesses_individual_criminal_risk": true},
		"vulnerability_exploitation": {"targets_age_vulnerability": true},
	} {
		_prohibited(section, facts).compliant == false
	}
	_prohibited("realtime_biometric_id", {"deployed_in_public_spaces": true, "deployed_by_law_enforcement": false}).compliant == true
	_prohibited("realtime_biometric_id", {"deployed_in_public_spaces": true, "deployed_by_law_enforcement": true, "exception_applies": true, "prior_judicial_authorization": true, "limited_to_annex_ii_offenses": true}).compliant == false
	_prohibited("realtime_biometric_id", {"deployed_in_public_spaces": true, "deployed_by_law_enforcement": true, "exception_applies": true, "prior_judicial_authorization": true, "limited_to_annex_ii_offenses": true, "geographically_unlimited": false}).compliant == true
	_prohibited("vulnerability_exploitation", {"targets_age_vulnerability": true, "causes_significant_harm": false}).compliant == true
}

test_wrapped_transparency_section_is_not_declared if {
	fx := data.eu_ai_act.transparency_bad_input_test.all_na
	data.eu_ai_act.transparency.compliance_report.compliant == true with input as fx
	every section, facts in fx.eu_ai_act.transparency {
		data.eu_ai_act.transparency.compliance_report.compliant == false with input as json.patch(fx, [{"op": "replace", "path": ["eu_ai_act", "transparency", section], "value": {"value": facts}}])
	}
}

test_a_lone_true_counterpart_is_not_assessed if {
	every section, keys in {
		"social_scoring": ["evaluates_persons_based_on_social_behavior", "treatment_is_unjustified", "treatment_is_disproportionate"],
		"realtime_biometric_id": ["deployed_by_law_enforcement"],
		"vulnerability_exploitation": ["causes_significant_harm"],
		"facial_recognition_scraping": ["scraping_untargeted"],
		"predictive_policing": ["based_solely_on_profiling", "uses_only_group_characteristics"],
	} {
		every key in keys {
			_prohibited(section, {key: true}).compliant == false
		}
	}

	# Art. 5(1)(c) applies to any actor (validation 2026-12-25): a private deployer is not excused
	_prohibited("social_scoring", {"treatment_is_unjustified": true, "deployed_by_public_authority": false}).compliant == false
	_prohibited("social_scoring", {"evaluates_persons_based_on_social_behavior": false, "deployed_by_public_authority": true}).compliant == true
}

test_unknown_keys_are_reported if {
	_prohibited("emotion_recognition", {"deployed_in_workplace": false, "deployed_in_education": true}).compliant == false
	_prohibited("csam", {"can_generate_csam": false, "value": {"generated_csam": true}}).compliant == false
	_prohibited("csam", {"can_generate_csam": false, "note": "assessed by the safety team"}).compliant == true
}
