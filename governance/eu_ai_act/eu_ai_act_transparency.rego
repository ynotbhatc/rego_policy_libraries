# METADATA
# title: "Eu Ai Act Transparency"
# custom:
#   class: governance
#   framework: eu_ai_act
#   source: eu
#   domains: [ai, eu]
#   coverage:
#     checks: 25
#     cited: 7
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package eu_ai_act.transparency

import rego.v1

default compliant := false

compliant if {
	count(violations) == 0
}

# =============================================================================
# Evidence gate
# =============================================================================

# Each Article 50 obligation below applies only when its condition holds (a chatbot
# exists, content is generated, ...). Decisions 2026-10-19: silence is NOT read as "not
# applicable". Every Article 50 section must be present, with explicit false flags
# (e.g. chatbot.interacts_with_natural_persons: false) where an obligation does not
# apply; a missing section is "applicability not determined". An assessment that is
# itself absent or empty is not evidence either: without it nothing was evaluated.
violations contains "Article 50: evidence missing — eu_ai_act.transparency assessment not provided" if {
	count(_transparency) == 0
}

# The assessment as an object, or {} when it is absent, is not an object, or there is no input document. The
# nested object.get(input, ...) this replaces was undefined in each of those cases (object.get on null or on a
# string is an error; `input` is undefined without a document), which removed the finding above and left the
# module compliant with nothing evaluated.
default _transparency := {}

_transparency := input.eu_ai_act.transparency if is_object(input.eu_ai_act.transparency)

violations contains msg if {
	some key, v in input
	key == "eu_ai_act"
	not is_object(v)
	msg := sprintf("Article 50: evidence invalid — eu_ai_act is not an object (got %s)", [type_name(v)])
}

violations contains msg if {
	some key, v in input.eu_ai_act
	key == "transparency"
	not is_object(v)
	msg := sprintf("Article 50: evidence invalid — eu_ai_act.transparency is not an object (got %s)", [type_name(v)])
}

required_sections := {
	"chatbot": "Article 50.1",
	"emotion_recognition": "Article 50.3",
	"biometric_categorization": "Article 50.3",
	"deep_fake": "Article 50.4",
	"public_interest_text": "Article 50.4",
	"deployment": "Article 50.5",
}

# A section is declared when it is an object that holds at least one flag (count("true") is 4: a string in place
# of the section used to count as declared, and none of its flags could then be read). The flag is one this module
# knows: {"value": {...}} declares nothing.
section_declared(name) if {
	some [section, fact] in _boolean_facts
	section == name
	fact in object.keys(_transparency[name])
}

violations contains msg if {
	some name, v in _transparency
	article := required_sections[name]
	not is_object(v)
	msg := sprintf("%s: evidence invalid — eu_ai_act.transparency.%s is not an object (got %s)", [article, name, type_name(v)])
}

violations contains msg if {
	count(_transparency) > 0
	some name, article in required_sections
	not section_declared(name)
	msg := sprintf("%s: applicability not determined — transparency.%s not declared (use explicit false flags where not applicable)", [article, name])
}

# =============================================================================
# Evidence typing (bad input never passes, issue #301)
# =============================================================================
# Every fact this module reads is a yes/no. Only the booleans true and false are evidence: a string such
# as "true", "false" or "no", a number or null is a collection error and is reported as a finding, whether
# the fact states an obligation or says that one does not apply. (A fact that is absent is handled by the
# rule that reads it.)

_boolean_facts := {
	["biometric_categorization", "persons_notified"],
	["biometric_categorization", "system_deployed"],
	["chatbot", "disclosure_at_interaction_start"],
	["chatbot", "impersonates_human"],
	["chatbot", "interacts_with_natural_persons"],
	["chatbot", "obvious_ai_context"],
	["chatbot", "obvious_ai_context_documented"],
	["chatbot", "users_informed_of_ai_nature"],
	["deep_fake", "generates_synthetic_audio"],
	["deep_fake", "generates_synthetic_image"],
	["deep_fake", "generates_synthetic_video"],
	["deep_fake", "labeled_as_ai_generated"],
	["deep_fake", "legitimate_purpose_evident"],
	["deep_fake", "machine_readable_disclosure_embedded"],
	["deep_fake", "purpose_documented"],
	["deployment", "affected_persons_informed"],
	["deployment", "deployer_of_emotion_recognition"],
	["deployment", "high_risk_system"],
	["deployment", "information_provided_before_exposure"],
	["deployment", "registered_in_eu_database"],
	["emotion_recognition", "consent_obtained"],
	["emotion_recognition", "gdpr_compliant"],
	["emotion_recognition", "persons_notified"],
	["emotion_recognition", "processes_personal_data"],
	["emotion_recognition", "requires_consent"],
	["emotion_recognition", "system_deployed"],
	["public_interest_text", "disclosure_format_compliant"],
	["public_interest_text", "editorial_review_process_documented"],
	["public_interest_text", "generates_text_on_public_interest"],
	["public_interest_text", "human_editorial_responsibility_taken"],
	["public_interest_text", "labeled_as_ai_generated"],
}

violations contains msg if {
	some path in _boolean_facts
	value := object.get(_transparency, path, "__absent__")
	value != "__absent__"
	not is_boolean(value)
	msg := sprintf("%s: evidence invalid — eu_ai_act.transparency.%s is not a boolean (got %s)", [required_sections[path[0]], concat(".", path), type_name(value)])
}

# =============================================================================
# Article 50.1 — Chatbots interacting with natural persons
# =============================================================================

violations contains msg if {
	input.eu_ai_act.transparency.chatbot.interacts_with_natural_persons == true
	not input.eu_ai_act.transparency.chatbot.users_informed_of_ai_nature == true
	not input.eu_ai_act.transparency.chatbot.disclosure_at_interaction_start == true
	not input.eu_ai_act.transparency.chatbot.obvious_ai_context == true
	msg := "Article 50.1: Chatbot or conversational AI system does not inform users they are interacting with an AI and not a human at the start of each interaction"
}

violations contains msg if {
	input.eu_ai_act.transparency.chatbot.interacts_with_natural_persons == true
	not input.eu_ai_act.transparency.chatbot.disclosure_at_interaction_start == true
	not input.eu_ai_act.transparency.chatbot.obvious_ai_context == true
	msg := "Article 50.1: AI interaction disclosure not provided at the start of the interaction; disclosure must occur before the user becomes engaged in the conversation"
}

violations contains msg if {
	input.eu_ai_act.transparency.chatbot.interacts_with_natural_persons == true
	input.eu_ai_act.transparency.chatbot.obvious_ai_context == true
	not input.eu_ai_act.transparency.chatbot.obvious_ai_context_documented == true
	msg := "Article 50.1: 'Obvious AI context' exception claimed for chatbot disclosure exemption but not formally documented with justification"
}

violations contains msg if {
	input.eu_ai_act.transparency.chatbot.impersonates_human == true
	msg := "Article 50.1: AI system actively impersonates a natural person in a way that could deceive users about the AI nature of the interaction"
}

# =============================================================================
# Article 50.3 — Emotion recognition and biometric categorization
# =============================================================================

violations contains msg if {
	input.eu_ai_act.transparency.emotion_recognition.system_deployed == true
	not input.eu_ai_act.transparency.emotion_recognition.persons_notified == true
	msg := "Article 50.3: Persons exposed to emotion recognition system not notified of the system's operation and the fact that they are subject to it"
}

violations contains msg if {
	input.eu_ai_act.transparency.emotion_recognition.processes_personal_data == true
	not input.eu_ai_act.transparency.emotion_recognition.gdpr_compliant == true
	msg := "Article 50.3: Emotion recognition system processes personal data without compliance with applicable data protection requirements including GDPR"
}

violations contains msg if {
	input.eu_ai_act.transparency.emotion_recognition.requires_consent == true
	not input.eu_ai_act.transparency.emotion_recognition.consent_obtained == true
	msg := "Article 50.3: consent is stated as the GDPR lawful basis for processing biometric or emotional state data but was not obtained (Art 50(3) requires processing in accordance with Regulation (EU) 2016/679; consent is one lawful basis, not the only one)"
}

violations contains msg if {
	input.eu_ai_act.transparency.biometric_categorization.system_deployed == true
	not input.eu_ai_act.transparency.biometric_categorization.persons_notified == true
	msg := "Article 50.3: Persons subject to biometric categorization system not notified of the categorization and its basis"
}

# =============================================================================
# Article 50.4 — Deep fakes (deployers), and Article 50.2 machine-readable marking (providers)
# Paragraph numbers corrected 2026-12-25 against Regulation (EU) 2024/1689: 50(2) providers mark synthetic output
# in a machine-readable format, 50(3) emotion recognition and biometric categorisation, 50(4) deep fakes and
# public-interest text, 50(5) when and how the information is given.
# =============================================================================

violations contains msg if {
	input.eu_ai_act.transparency.deep_fake.generates_synthetic_image == true
	not input.eu_ai_act.transparency.deep_fake.labeled_as_ai_generated == true
	not input.eu_ai_act.transparency.deep_fake.legitimate_purpose_evident == true
	msg := "Article 50.4: AI-generated or AI-manipulated image not labeled as artificially generated or manipulated; machine-readable disclosure is required"
}

violations contains msg if {
	input.eu_ai_act.transparency.deep_fake.generates_synthetic_audio == true
	not input.eu_ai_act.transparency.deep_fake.labeled_as_ai_generated == true
	not input.eu_ai_act.transparency.deep_fake.legitimate_purpose_evident == true
	msg := "Article 50.4: AI-generated or AI-manipulated audio content not labeled as artificially generated or manipulated"
}

violations contains msg if {
	input.eu_ai_act.transparency.deep_fake.generates_synthetic_video == true
	not input.eu_ai_act.transparency.deep_fake.labeled_as_ai_generated == true
	not input.eu_ai_act.transparency.deep_fake.legitimate_purpose_evident == true
	msg := "Article 50.4: AI-generated or AI-manipulated video content not labeled as artificially generated or manipulated"
}

violations contains msg if {
	input.eu_ai_act.transparency.deep_fake.labeled_as_ai_generated == true
	not input.eu_ai_act.transparency.deep_fake.machine_readable_disclosure_embedded == true
	msg := "Article 50.2: AI-generated content disclosure not embedded as machine-readable metadata (a provider duty: synthetic output marked in a machine-readable format and detectable as artificially generated)"
}

violations contains msg if {
	input.eu_ai_act.transparency.deep_fake.legitimate_purpose_evident == true
	not input.eu_ai_act.transparency.deep_fake.purpose_documented == true
	msg := "Article 50.4: Legitimate purpose exception (satire, art, clearly fictional) for deep fake disclosure claimed but not documented"
}

# =============================================================================
# Article 50.4 — AI-generated text on matters of public interest
# =============================================================================

violations contains msg if {
	input.eu_ai_act.transparency.public_interest_text.generates_text_on_public_interest == true
	not input.eu_ai_act.transparency.public_interest_text.labeled_as_ai_generated == true
	not input.eu_ai_act.transparency.public_interest_text.human_editorial_responsibility_taken == true
	msg := "Article 50.4: AI-generated text on matters of public interest not labeled as AI-generated; labeling is required unless human editorial responsibility has been assumed"
}

violations contains msg if {
	input.eu_ai_act.transparency.public_interest_text.human_editorial_responsibility_taken == true
	not input.eu_ai_act.transparency.public_interest_text.editorial_review_process_documented == true
	msg := "Article 50.4: Human editorial responsibility exception claimed for AI-generated public interest text but editorial review process is not documented"
}

violations contains msg if {
	input.eu_ai_act.transparency.public_interest_text.generates_text_on_public_interest == true
	not input.eu_ai_act.transparency.public_interest_text.disclosure_format_compliant == true
	msg := "Article 50.4: Format of AI-generated text disclosure does not meet requirements; disclosure must be clear, prominent, and distinguishable from the content"
}

# =============================================================================
# Article 50.5 — Deployment transparency and EU database registration
# =============================================================================

violations contains msg if {
	input.eu_ai_act.transparency.deployment.high_risk_system == true
	not input.eu_ai_act.transparency.deployment.registered_in_eu_database == true
	msg := "Article 49: High-risk AI system not registered in the EU database for AI systems as required before deployment"
}

violations contains msg if {
	input.eu_ai_act.transparency.deployment.deployer_of_emotion_recognition == true
	not input.eu_ai_act.transparency.deployment.affected_persons_informed == true
	msg := "Article 50.5: Deployer of emotion recognition system has not informed affected persons of the system's deployment and use"
}

violations contains msg if {
	input.eu_ai_act.transparency.deployment.deployer_of_emotion_recognition == true
	not input.eu_ai_act.transparency.deployment.information_provided_before_exposure == true
	msg := "Article 50.5: Information about emotion recognition system not provided to affected persons before their exposure to the system"
}

# =============================================================================
# Compliance report
# =============================================================================

compliance_report := {
	"module": "transparency_obligations",
	"standard": "EU AI Act — Title IV, Article 50",
	"applies_from": "2 August 2026 (Art. 50 — NOT deferred by Reg. (EU) 2026/1744)",
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"articles_assessed": [
		"Article 50.1 — Chatbots interacting with natural persons",
		"Article 50.3 — Emotion recognition and biometric categorization",
		"Article 50.4 — Deep fakes and AI-generated/manipulated content",
		"Article 50.4 — AI-generated text on matters of public interest",
		"Article 50.5 — Deployment transparency and EU database registration",
	],
}
