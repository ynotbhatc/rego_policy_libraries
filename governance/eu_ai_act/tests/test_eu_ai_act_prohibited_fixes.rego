package eu_ai_act.prohibited_test

import rego.v1

# Validation fixes 2026-10-17: an Article 5 practice that was not assessed is a violation.

assessed := {"eu_ai_act": {"prohibited": {
	"subliminal_manipulation": {"uses_subliminal_techniques": false},
	"vulnerability_exploitation": {"distorts_behavior": false},
	"social_scoring": {"evaluates_persons_based_on_social_behavior": false},
	"realtime_biometric_id": {"deployed_in_public_spaces": false},
	"biometric_categorization": {"infers_race": false},
	"emotion_recognition": {"deployed_in_workplace": false},
	"facial_recognition_scraping": {"database_created_by_scraping": false},
	"predictive_policing": {"assesses_individual_criminal_risk": false},
	"intimate_imagery": {"can_generate_realistic_intimate_imagery": false},
	"csam": {"can_generate_csam": false},
}}}

test_prohibited_empty_input_not_compliant if {
	not data.eu_ai_act.prohibited.compliant with input as {}
	count(data.eu_ai_act.prohibited.violations) == 10 with input as {}
}

test_prohibited_all_assessed_all_false_is_compliant if {
	data.eu_ai_act.prohibited.compliant with input as assessed
}

test_prohibited_each_unassessed_section_is_violation if {
	every sec in ["subliminal_manipulation", "vulnerability_exploitation", "social_scoring", "realtime_biometric_id", "biometric_categorization", "emotion_recognition", "facial_recognition_scraping", "predictive_policing", "intimate_imagery", "csam"] {
		not data.eu_ai_act.prohibited.compliant with input as json.remove(assessed, [concat("", ["/eu_ai_act/prohibited/", sec])])
	}
}

test_prohibited_empty_section_object_is_unassessed if {
	i := json.patch(assessed, [{"op": "replace", "path": "/eu_ai_act/prohibited/social_scoring", "value": {}}])
	not data.eu_ai_act.prohibited.compliant with input as i
}

test_prohibited_real_violation_still_flagged if {
	i := json.patch(assessed, [{"op": "replace", "path": "/eu_ai_act/prohibited/subliminal_manipulation/uses_subliminal_techniques", "value": true}])
	not data.eu_ai_act.prohibited.compliant with input as i
	r := data.eu_ai_act.prohibited.compliance_report with input as i
	r.compliant == false
	r.total_violations == 1
}

# Validation 2026-12-25 (Regulation (EU) 2024/1689 Art. 5(1)): social scoring is prohibited for any actor, and the
# points carry the letters of the adopted text: (d) criminal-offence risk by profiling, (e) untargeted facial
# scraping, (f) emotion inference, (g) biometric categorisation, (h) real-time remote biometric identification.
_pv(section, facts) := vs if {
	vs := data.eu_ai_act.prohibited.violations with input as {"eu_ai_act": {"prohibited": {section: facts}}}
}

test_private_social_scoring_is_prohibited if {
	every facts in [
		{"deployed_by_public_authority": false, "evaluates_persons_based_on_social_behavior": true},
		{"evaluates_persons_based_on_social_behavior": true},
		{"deployed_by_public_authority": false, "treatment_is_unjustified": true},
		{"deployed_by_public_authority": false, "treatment_is_disproportionate": true},
	] {
		some v in _pv("social_scoring", facts)
		startswith(v, "Article 5.1(c): AI system")
	}
	every v in _pv("social_scoring", {"deployed_by_public_authority": true, "evaluates_persons_based_on_social_behavior": false, "treatment_is_unjustified": false, "treatment_is_disproportionate": false}) {
		not startswith(v, "Article 5.1(c): AI system")
	}
}

test_article_5_letters_follow_the_adopted_text if {
	p := data.eu_ai_act.prohibited.assessed_practices
	p.predictive_policing == "5.1(d)"
	p.facial_recognition_scraping == "5.1(e)"
	p.emotion_recognition == "5.1(f)"
	p.biometric_categorization == "5.1(g)"
	p.realtime_biometric_id == "5.1(h)"
	some a in _pv("realtime_biometric_id", {"deployed_in_public_spaces": true, "deployed_by_law_enforcement": true})
	startswith(a, "Article 5.1(h):")
	some b in _pv("predictive_policing", {"assesses_individual_criminal_risk": true, "based_solely_on_profiling": true})
	startswith(b, "Article 5.1(d):")
	some c in _pv("facial_recognition_scraping", {"database_created_by_scraping": true, "scraping_untargeted": true})
	startswith(c, "Article 5.1(e):")
	some d in _pv("biometric_categorization", {"infers_race": true})
	startswith(d, "Article 5.1(g):")
}
