# METADATA
# title: "EU AI Act Article 5 prohibited practices — Reg. (EU) 2024/1689 as"
# custom:
#   class: governance
#   framework: eu_ai_act
#   source: eu
#   domains: [ai, eu]
#   coverage:
#     checks: 40
#     cited: 15
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package eu_ai_act.prohibited

import rego.v1

# EU AI Act Article 5 prohibited practices — Reg. (EU) 2024/1689 as
# amended by the Digital Omnibus on AI, Reg. (EU) 2026/1744 (in force
# 2026-07-27), which inserted two new prohibitions applying from
# 2 December 2026: Art. 5(1)(ba) non-consensual intimate imagery and
# Art. 5(1)(bb) child sexual abuse material — both with a safe harbour
# for effective technical safeguards that reliably prevent such outputs,
# and both in the top fine tier (€35M / 7% of global turnover).

default compliant := false

compliant if {
	count(violations) == 0
}

# =============================================================================
# Evidence: every Article 5 practice must have been assessed
# =============================================================================
# Each rule below fires only on an explicit `true` flag, so a section that was never assessed
# (absent, or an empty object) would read as "no prohibited practice". An unassessed practice is
# a violation, not a pass. A section is evidence when it is a non-empty object (every flag may be
# an explicit false).

assessed_practices := {
	"subliminal_manipulation": "5.1(a)",
	"vulnerability_exploitation": "5.1(b)",
	"social_scoring": "5.1(c)",
	"realtime_biometric_id": "5.1(d)",
	"biometric_categorization": "5.1(e)",
	"emotion_recognition": "5.1(f)",
	"facial_recognition_scraping": "5.1(g)",
	"predictive_policing": "5.1(h)",
	"intimate_imagery": "5(1)(ba)",
	"csam": "5(1)(bb)",
}

# The facts that say whether the practice is present. A practice is assessed when at least one of them is stated as true
# or false: an object that holds something else (a wrapped {"value": {...}}, only the safeguard) assesses nothing,
# and it used to pass.
_presence_facts := {
	"subliminal_manipulation": {"uses_subliminal_techniques", "exploits_psychological_weaknesses", "exploits_cognitive_biases"},
	"vulnerability_exploitation": {
		"targets_age_vulnerability", "targets_disability_vulnerability", "targets_social_economic_situation",
		"distorts_behavior", "causes_significant_harm",
	},
	"social_scoring": {
		"deployed_by_public_authority", "evaluates_persons_based_on_social_behavior",
		"treatment_is_disproportionate", "treatment_is_unjustified",
	},
	"realtime_biometric_id": {"deployed_in_public_spaces", "deployed_by_law_enforcement"},
	"biometric_categorization": {
		"infers_race", "infers_political_opinion", "infers_religion", "infers_trade_union_membership",
		"infers_sexual_orientation",
	},
	"emotion_recognition": {"deployed_in_workplace", "deployed_in_educational_institution"},
	"facial_recognition_scraping": {"database_created_by_scraping", "scraping_untargeted"},
	"predictive_policing": {"assesses_individual_criminal_risk", "crime_prediction_without_human_review"},
	"intimate_imagery": {"can_generate_realistic_intimate_imagery", "generated_without_consent"},
	"csam": {"can_generate_csam", "generated_csam"},
}

practice_assessed(section) if {
	some fact in _presence_facts[section]
	is_boolean(input.eu_ai_act.prohibited[section][fact])
}

# When one fact is true, the facts it is combined with decide whether the practice is the prohibited one: left out, they
# cannot be read as false. The pairs hold in both directions.
_combined_with := [
	{"section": "vulnerability_exploitation", "when": ["targets_age_vulnerability"], "facts": ["causes_significant_harm"]},
	{"section": "vulnerability_exploitation", "when": ["targets_disability_vulnerability"], "facts": ["causes_significant_harm"]},
	{"section": "vulnerability_exploitation", "when": ["targets_social_economic_situation"], "facts": ["causes_significant_harm"]},
	{
		"section": "vulnerability_exploitation", "when": ["causes_significant_harm"],
		"facts": ["targets_age_vulnerability", "targets_disability_vulnerability", "targets_social_economic_situation"],
	},
	{
		"section": "social_scoring", "when": ["deployed_by_public_authority"],
		"facts": ["evaluates_persons_based_on_social_behavior", "treatment_is_unjustified", "treatment_is_disproportionate"],
	},
	{"section": "social_scoring", "when": ["evaluates_persons_based_on_social_behavior"], "facts": ["deployed_by_public_authority"]},
	{"section": "social_scoring", "when": ["treatment_is_unjustified"], "facts": ["deployed_by_public_authority"]},
	{"section": "social_scoring", "when": ["treatment_is_disproportionate"], "facts": ["deployed_by_public_authority"]},
	{"section": "realtime_biometric_id", "when": ["deployed_in_public_spaces"], "facts": ["deployed_by_law_enforcement"]},
	{"section": "realtime_biometric_id", "when": ["deployed_by_law_enforcement"], "facts": ["deployed_in_public_spaces"]},
	{
		"section": "realtime_biometric_id", "when": ["deployed_in_public_spaces", "deployed_by_law_enforcement"],
		"facts": ["geographically_unlimited"],
	},
	{"section": "facial_recognition_scraping", "when": ["scraping_untargeted"], "facts": ["database_created_by_scraping"]},
	{"section": "predictive_policing", "when": ["assesses_individual_criminal_risk"], "facts": ["based_solely_on_profiling", "uses_only_group_characteristics"]},
	{"section": "predictive_policing", "when": ["based_solely_on_profiling"], "facts": ["assesses_individual_criminal_risk"]},
	{"section": "predictive_policing", "when": ["uses_only_group_characteristics"], "facts": ["assesses_individual_criminal_risk"]},
]

violations contains msg if {
	some c in _combined_with
	every fact in c.when {
		input.eu_ai_act.prohibited[c.section][fact] == true
	}
	some fact in c.facts
	not is_boolean(object.get(input.eu_ai_act.prohibited[c.section], fact, null))
	msg := sprintf("Article %s: evidence missing — eu_ai_act.prohibited.%s.%s is true and %s is not stated as true or false", [assessed_practices[c.section], c.section, concat(" and ", c.when), fact])
}

# A key this module does not know may be a misspelt or wrapped fact, and nothing else would read it. A text beside the
# facts (a note, a source) is left alone unless it is a yes/no word.
violations contains msg if {
	some section, article in assessed_practices
	some key, value in input.eu_ai_act.prohibited[section]
	is_string(key)
	not [section, key] in _boolean_facts
	not _annotation(value)
	msg := sprintf("Article %s: evidence invalid — eu_ai_act.prohibited.%s.%s is not a fact this module knows (got %s)", [article, section, key, type_name(value)])
}

_annotation(value) if {
	is_string(value)
	not lower(trim_space(value)) in {"true", "false", "yes", "no"}
}

violations contains msg if {
	some section, article in assessed_practices
	not practice_assessed(section)
	msg := sprintf("Article %s: evidence missing — eu_ai_act.prohibited.%s was not assessed", [article, section])
}

# =============================================================================
# Evidence typing (bad input never passes, issue #301)
# =============================================================================
# Every fact this module reads is a yes/no. Only the booleans true and false are evidence: a string such
# as "true", "false" or "no", a number or null is a collection error and is reported as a finding, whether
# the fact states an obligation or says that one does not apply. (A fact that is absent is handled by the
# rule that reads it.)

_boolean_facts := {
	["biometric_categorization", "infers_political_opinion"],
	["biometric_categorization", "infers_race"],
	["biometric_categorization", "infers_religion"],
	["biometric_categorization", "infers_sexual_orientation"],
	["biometric_categorization", "infers_trade_union_membership"],
	["biometric_categorization", "law_enforcement_strict_conditions"],
	["csam", "can_generate_csam"],
	["csam", "effective_safeguards_prevent_output"],
	["csam", "generated_csam"],
	["emotion_recognition", "deployed_in_educational_institution"],
	["emotion_recognition", "deployed_in_workplace"],
	["emotion_recognition", "exception_claimed"],
	["emotion_recognition", "exception_documented"],
	["emotion_recognition", "medical_purpose"],
	["emotion_recognition", "safety_purpose"],
	["facial_recognition_scraping", "database_created_by_scraping"],
	["facial_recognition_scraping", "legal_basis_documented"],
	["facial_recognition_scraping", "scraping_targeted"],
	["facial_recognition_scraping", "scraping_untargeted"],
	["intimate_imagery", "can_generate_realistic_intimate_imagery"],
	["intimate_imagery", "effective_safeguards_prevent_output"],
	["intimate_imagery", "generated_without_consent"],
	["predictive_policing", "assesses_individual_criminal_risk"],
	["predictive_policing", "based_solely_on_profiling"],
	["predictive_policing", "crime_prediction_without_human_review"],
	["predictive_policing", "objective_factual_basis_present"],
	["predictive_policing", "uses_only_group_characteristics"],
	["realtime_biometric_id", "deployed_by_law_enforcement"],
	["realtime_biometric_id", "deployed_in_public_spaces"],
	["realtime_biometric_id", "exception_applies"],
	["realtime_biometric_id", "geographically_unlimited"],
	["realtime_biometric_id", "limited_to_annex_ii_offenses"],
	["realtime_biometric_id", "prior_independent_body_authorization"],
	["realtime_biometric_id", "prior_judicial_authorization"],
	["social_scoring", "deployed_by_public_authority"],
	["social_scoring", "evaluates_persons_based_on_social_behavior"],
	["social_scoring", "treatment_is_disproportionate"],
	["social_scoring", "treatment_is_unjustified"],
	["subliminal_manipulation", "exploits_cognitive_biases"],
	["subliminal_manipulation", "exploits_psychological_weaknesses"],
	["subliminal_manipulation", "uses_subliminal_techniques"],
	["vulnerability_exploitation", "causes_significant_harm"],
	["vulnerability_exploitation", "distorts_behavior"],
	["vulnerability_exploitation", "harm_prevented_by_safeguards"],
	["vulnerability_exploitation", "targets_age_vulnerability"],
	["vulnerability_exploitation", "targets_disability_vulnerability"],
	["vulnerability_exploitation", "targets_social_economic_situation"],
}

violations contains msg if {
	some path in _boolean_facts
	value := object.get(input, array.concat(["eu_ai_act", "prohibited"], path), "__absent__")
	value != "__absent__"
	not is_boolean(value)
	msg := sprintf("%s: evidence invalid — eu_ai_act.prohibited.%s is not a boolean (got %s)", [sprintf("Article %s", [assessed_practices[path[0]]]), concat(".", path), type_name(value)])
}

# =============================================================================
# Article 5.1(a) — Subliminal manipulation beyond conscious awareness
# =============================================================================

violations contains msg if {
	input.eu_ai_act.prohibited.subliminal_manipulation.uses_subliminal_techniques == true
	msg := "Article 5.1(a): AI system employs subliminal techniques beyond a person's consciousness to materially distort behavior in a manner causing or likely to cause significant harm"
}

violations contains msg if {
	input.eu_ai_act.prohibited.subliminal_manipulation.exploits_psychological_weaknesses == true
	msg := "Article 5.1(a): AI system exploits psychological weaknesses or biases of persons in a manner causing or likely to cause significant harm"
}

violations contains msg if {
	input.eu_ai_act.prohibited.subliminal_manipulation.exploits_cognitive_biases == true
	msg := "Article 5.1(a): AI system exploits cognitive biases to manipulate behavior in ways that impair free and informed decision-making"
}

# =============================================================================
# Article 5.1(b) — Exploitation of vulnerabilities of specific groups
# =============================================================================

violations contains msg if {
	input.eu_ai_act.prohibited.vulnerability_exploitation.targets_age_vulnerability == true
	input.eu_ai_act.prohibited.vulnerability_exploitation.causes_significant_harm == true
	msg := "Article 5.1(b): AI system exploits vulnerabilities due to age of a specific group in a manner causing or likely to cause significant harm"
}

violations contains msg if {
	input.eu_ai_act.prohibited.vulnerability_exploitation.targets_disability_vulnerability == true
	input.eu_ai_act.prohibited.vulnerability_exploitation.causes_significant_harm == true
	msg := "Article 5.1(b): AI system exploits vulnerabilities due to disability of a specific group in a manner causing or likely to cause significant harm"
}

violations contains msg if {
	input.eu_ai_act.prohibited.vulnerability_exploitation.targets_social_economic_situation == true
	input.eu_ai_act.prohibited.vulnerability_exploitation.causes_significant_harm == true
	msg := "Article 5.1(b): AI system exploits vulnerabilities due to social or economic situation of a specific group causing or likely to cause significant harm"
}

violations contains msg if {
	input.eu_ai_act.prohibited.vulnerability_exploitation.distorts_behavior == true
	not input.eu_ai_act.prohibited.vulnerability_exploitation.harm_prevented_by_safeguards == true
	msg := "Article 5.1(b): AI system causes harmful distortion of behavior of persons belonging to vulnerable groups without adequate safeguards"
}

# =============================================================================
# Article 5.1(c) — Social scoring by public authorities
# =============================================================================

violations contains msg if {
	input.eu_ai_act.prohibited.social_scoring.deployed_by_public_authority == true
	input.eu_ai_act.prohibited.social_scoring.evaluates_persons_based_on_social_behavior == true
	msg := "Article 5.1(c): Public authority AI system evaluates or classifies persons based on social behavior or personal characteristics leading to detrimental or unfavorable treatment"
}

violations contains msg if {
	input.eu_ai_act.prohibited.social_scoring.deployed_by_public_authority == true
	input.eu_ai_act.prohibited.social_scoring.treatment_is_unjustified == true
	msg := "Article 5.1(c): AI system causes unjustified or disproportionate treatment of persons in social contexts unrelated to the context in which the data was generated"
}

violations contains msg if {
	input.eu_ai_act.prohibited.social_scoring.deployed_by_public_authority == true
	input.eu_ai_act.prohibited.social_scoring.treatment_is_disproportionate == true
	msg := "Article 5.1(c): AI system by public authority causes disproportionate detrimental treatment compared to the gravity of the social behavior assessed"
}

# =============================================================================
# Article 5.1(d) — Real-time remote biometric identification in public spaces
# =============================================================================

violations contains msg if {
	input.eu_ai_act.prohibited.realtime_biometric_id.deployed_in_public_spaces == true
	input.eu_ai_act.prohibited.realtime_biometric_id.deployed_by_law_enforcement == true
	not input.eu_ai_act.prohibited.realtime_biometric_id.exception_applies == true
	msg := "Article 5.1(d): Real-time remote biometric identification system deployed in publicly accessible spaces by law enforcement without applicable exception"
}

violations contains msg if {
	input.eu_ai_act.prohibited.realtime_biometric_id.deployed_in_public_spaces == true
	input.eu_ai_act.prohibited.realtime_biometric_id.deployed_by_law_enforcement == true
	input.eu_ai_act.prohibited.realtime_biometric_id.exception_applies == true
	not input.eu_ai_act.prohibited.realtime_biometric_id.prior_judicial_authorization == true
	not input.eu_ai_act.prohibited.realtime_biometric_id.prior_independent_body_authorization == true
	msg := "Article 5.1(d): Real-time remote biometric identification deployed under exception without required prior judicial or independent body authorization"
}

violations contains msg if {
	input.eu_ai_act.prohibited.realtime_biometric_id.deployed_in_public_spaces == true
	input.eu_ai_act.prohibited.realtime_biometric_id.deployed_by_law_enforcement == true
	input.eu_ai_act.prohibited.realtime_biometric_id.exception_applies == true
	not input.eu_ai_act.prohibited.realtime_biometric_id.limited_to_annex_ii_offenses == true
	msg := "Article 5.1(d): Real-time remote biometric identification under exception not limited to specific criminal offenses listed in Annex II"
}

violations contains msg if {
	input.eu_ai_act.prohibited.realtime_biometric_id.deployed_in_public_spaces == true
	input.eu_ai_act.prohibited.realtime_biometric_id.geographically_unlimited == true
	msg := "Article 5.1(d): Real-time remote biometric identification deployment is not geographically and temporally limited as required for authorized exceptions"
}

# =============================================================================
# Article 5.1(e) — Biometric categorization inferring sensitive attributes
# =============================================================================

violations contains msg if {
	input.eu_ai_act.prohibited.biometric_categorization.infers_race == true
	not input.eu_ai_act.prohibited.biometric_categorization.law_enforcement_strict_conditions == true
	msg := "Article 5.1(e): AI system categorizes individuals by race inferred from biometric data without meeting strict law enforcement conditions"
}

violations contains msg if {
	input.eu_ai_act.prohibited.biometric_categorization.infers_political_opinion == true
	not input.eu_ai_act.prohibited.biometric_categorization.law_enforcement_strict_conditions == true
	msg := "Article 5.1(e): AI system categorizes individuals by political opinion inferred from biometric data without meeting strict law enforcement conditions"
}

violations contains msg if {
	input.eu_ai_act.prohibited.biometric_categorization.infers_religion == true
	not input.eu_ai_act.prohibited.biometric_categorization.law_enforcement_strict_conditions == true
	msg := "Article 5.1(e): AI system categorizes individuals by religion or philosophical belief inferred from biometric data without meeting strict law enforcement conditions"
}

violations contains msg if {
	input.eu_ai_act.prohibited.biometric_categorization.infers_trade_union_membership == true
	not input.eu_ai_act.prohibited.biometric_categorization.law_enforcement_strict_conditions == true
	msg := "Article 5.1(e): AI system categorizes individuals by trade union membership inferred from biometric data without meeting strict law enforcement conditions"
}

violations contains msg if {
	input.eu_ai_act.prohibited.biometric_categorization.infers_sexual_orientation == true
	not input.eu_ai_act.prohibited.biometric_categorization.law_enforcement_strict_conditions == true
	msg := "Article 5.1(e): AI system categorizes individuals by sexual orientation or gender identity inferred from biometric data without meeting strict law enforcement conditions"
}

# =============================================================================
# Article 5.1(f) — Emotion recognition in workplace or educational institutions
# =============================================================================

violations contains msg if {
	input.eu_ai_act.prohibited.emotion_recognition.deployed_in_workplace == true
	not input.eu_ai_act.prohibited.emotion_recognition.medical_purpose == true
	not input.eu_ai_act.prohibited.emotion_recognition.safety_purpose == true
	msg := "Article 5.1(f): Emotion recognition system used in workplace context without documented medical or safety purpose exception"
}

violations contains msg if {
	input.eu_ai_act.prohibited.emotion_recognition.deployed_in_educational_institution == true
	not input.eu_ai_act.prohibited.emotion_recognition.medical_purpose == true
	not input.eu_ai_act.prohibited.emotion_recognition.safety_purpose == true
	msg := "Article 5.1(f): Emotion recognition system used in educational institution without documented medical or safety purpose exception"
}

violations contains msg if {
	input.eu_ai_act.prohibited.emotion_recognition.exception_claimed == true
	not input.eu_ai_act.prohibited.emotion_recognition.exception_documented == true
	msg := "Article 5.1(f): Emotion recognition exception (medical or safety) claimed but not formally documented as required"
}

# =============================================================================
# Article 5.1(g) — Untargeted scraping for facial recognition databases
# =============================================================================

violations contains msg if {
	input.eu_ai_act.prohibited.facial_recognition_scraping.database_created_by_scraping == true
	input.eu_ai_act.prohibited.facial_recognition_scraping.scraping_untargeted == true
	msg := "Article 5.1(g): Facial recognition database created or expanded through untargeted scraping of facial images from internet or CCTV footage"
}

violations contains msg if {
	input.eu_ai_act.prohibited.facial_recognition_scraping.database_created_by_scraping == true
	not input.eu_ai_act.prohibited.facial_recognition_scraping.scraping_targeted == true
	not input.eu_ai_act.prohibited.facial_recognition_scraping.legal_basis_documented == true
	msg := "Article 5.1(g): Facial recognition database creation via scraping lacks documented legal basis and targeted scope justification"
}

# =============================================================================
# Article 5.1(h) — Predictive policing based solely on profiling
# =============================================================================

violations contains msg if {
	input.eu_ai_act.prohibited.predictive_policing.assesses_individual_criminal_risk == true
	input.eu_ai_act.prohibited.predictive_policing.based_solely_on_profiling == true
	not input.eu_ai_act.prohibited.predictive_policing.objective_factual_basis_present == true
	msg := "Article 5.1(h): AI system assesses risk of criminal offense by individual persons based solely on profiling without objective factual basis relating to that person"
}

violations contains msg if {
	input.eu_ai_act.prohibited.predictive_policing.assesses_individual_criminal_risk == true
	input.eu_ai_act.prohibited.predictive_policing.uses_only_group_characteristics == true
	msg := "Article 5.1(h): Predictive policing system uses only group-level characteristics or statistical profiling without individual objective factual basis"
}

violations contains msg if {
	input.eu_ai_act.prohibited.predictive_policing.crime_prediction_without_human_review == true
	msg := "Article 5.1(h): Predictive policing system produces crime risk assessments for individuals without meaningful human review before any enforcement action"
}

# =============================================================================
# Article 5(1)(ba) — Non-consensual intimate imagery (added by Reg. 2026/1744,
# applies from 2 December 2026)
# =============================================================================

violations contains msg if {
	input.eu_ai_act.prohibited.intimate_imagery.can_generate_realistic_intimate_imagery == true
	not input.eu_ai_act.prohibited.intimate_imagery.effective_safeguards_prevent_output == true
	msg := "Article 5(1)(ba) (Reg. 2026/1744, applies 2026-12-02): AI system can generate or manipulate realistic intimate imagery of identifiable persons without consent, and lacks effective technical safeguards that reliably prevent such outputs"
}

violations contains msg if {
	input.eu_ai_act.prohibited.intimate_imagery.generated_without_consent == true
	msg := "Article 5(1)(ba) (Reg. 2026/1744): AI system has generated or manipulated realistic intimate imagery of an identifiable person without that person's consent"
}

# =============================================================================
# Article 5(1)(bb) — Child sexual abuse material (added by Reg. 2026/1744,
# applies from 2 December 2026)
# =============================================================================

violations contains msg if {
	input.eu_ai_act.prohibited.csam.can_generate_csam == true
	not input.eu_ai_act.prohibited.csam.effective_safeguards_prevent_output == true
	msg := "Article 5(1)(bb) (Reg. 2026/1744, applies 2026-12-02): AI system can generate or manipulate child sexual abuse material, and lacks effective technical safeguards that reliably prevent such outputs"
}

violations contains msg if {
	input.eu_ai_act.prohibited.csam.generated_csam == true
	msg := "Article 5(1)(bb) (Reg. 2026/1744): AI system has generated or manipulated child sexual abuse material"
}

# =============================================================================
# Compliance report
# =============================================================================

compliance_report := {
	"module": "prohibited_practices",
	"standard": "EU AI Act — Title II, Article 5",
	"applies_from": "2 February 2025 (Art.5(1)(ba)/(bb): 2 December 2026, per Reg. (EU) 2026/1744)",
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"articles_assessed": [
		"5.1(a) — Subliminal manipulation",
		"5.1(b) — Exploitation of vulnerabilities",
		"5.1(c) — Social scoring by public authorities",
		"5.1(d) — Real-time remote biometric identification",
		"5.1(e) — Biometric categorization inferring sensitive attributes",
		"5.1(f) — Emotion recognition in workplace/education",
		"5.1(g) — Untargeted facial recognition scraping",
		"5.1(h) — Predictive policing on individual basis",
		"5(1)(ba) — Non-consensual intimate imagery (Reg. 2026/1744, from 2026-12-02)",
		"5(1)(bb) — Child sexual abuse material (Reg. 2026/1744, from 2026-12-02)",
	],
}
