# METADATA
# title: "Eu Ai Act Gpai"
# custom:
#   class: governance
#   framework: eu_ai_act
#   source: eu
#   domains: [ai, eu]
#   coverage:
#     checks: 29
#     cited: 16
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package eu_ai_act.gpai

import rego.v1

default compliant := false

compliant if {
	count(violations) == 0
}

# =============================================================================
# Evidence typing (bad input never passes, issue #301)
# =============================================================================
# Every fact this module reads is a yes/no. Only the booleans true and false are evidence: a string such
# as "true", "false" or "no", a number or null is a collection error and is reported as a finding, whether
# the fact states an obligation or says that one does not apply. (A fact that is absent is handled by the
# rule that reads it.)

_boolean_facts := {
	["article_53", "copyright_compliance_policy_established"],
	["article_53", "copyright_compliance_policy_published"],
	["article_53", "downstream_documentation_adequate"],
	["article_53", "information_provided_to_downstream_providers"],
	["article_53", "model_cards_or_equivalent"],
	["article_53", "technical_documentation_drawn_up"],
	["article_53", "technical_documentation_kept_current"],
	["article_53", "training_data_summary_adequate"],
	["article_53", "training_data_summary_published"],
	["article_54", "authorized_representative_designated"],
	["article_54", "provider_established_outside_eu"],
	["article_54", "representative_has_full_mandate"],
	["article_54", "representative_registered_with_national_authority"],
	["article_55", "adversarial_testing_performed"],
	["article_55", "commission_designated"],
	["article_55", "cybersecurity_measures_proportionate"],
	["article_55", "energy_efficiency_reporting_provided"],
	["article_55", "model_evaluation_conducted"],
	["article_55", "notification_timely"],
	["article_55", "notified_to_ai_office"],
	["article_55", "physical_cybersecurity_protections"],
	["article_55", "serious_incident_reporting_established"],
	["article_55", "systemic_risk_mitigation_measures_documented"],
	["article_55", "systemic_risk_model"],
	["article_55", "training_flops_exceeds_threshold"],
	["article_56", "code_of_practice_adhered_to"],
	["article_56", "equivalent_compliance_demonstrated"],
	["article_56", "equivalent_compliance_documented"],
}

violations contains msg if {
	some path in _boolean_facts
	value := object.get(input, array.concat(["eu_ai_act", "gpai"], path), "__absent__")
	value != "__absent__"
	not is_boolean(value)
	msg := sprintf("%s: evidence invalid — eu_ai_act.gpai.%s is not a boolean (got %s)", ["Title VIII (Articles 51-56) input contract", concat(".", path), type_name(value)])
}

# =============================================================================
# Article 53 — Obligations for All GPAI Model Providers
# =============================================================================

violations contains msg if {
	not input.eu_ai_act.gpai.article_53.technical_documentation_drawn_up == true
	msg := "Article 53.1: Technical documentation for the GPAI model not drawn up and maintained in accordance with Annex XI requirements"
}

violations contains msg if {
	not input.eu_ai_act.gpai.article_53.technical_documentation_kept_current == true
	msg := "Article 53.1: GPAI model technical documentation not kept up to date following material changes to the model or its capabilities"
}

violations contains msg if {
	not input.eu_ai_act.gpai.article_53.information_provided_to_downstream_providers == true
	msg := "Article 53.1: Information and documentation not provided to downstream providers intending to integrate the GPAI model into their AI systems"
}

violations contains msg if {
	not input.eu_ai_act.gpai.article_53.downstream_documentation_adequate == true
	msg := "Article 53.1: Documentation provided to downstream providers does not adequately describe the model's capabilities, limitations, and conditions of use"
}

violations contains msg if {
	not input.eu_ai_act.gpai.article_53.copyright_compliance_policy_established == true
	msg := "Article 53.1(c): Copyright compliance policy not established; GPAI model providers must implement a policy to respect copyright law in training data"
}

violations contains msg if {
	not input.eu_ai_act.gpai.article_53.copyright_compliance_policy_published == true
	msg := "Article 53.1(c): Copyright compliance policy not made publicly available; transparency about training data copyright practices is required"
}

violations contains msg if {
	not input.eu_ai_act.gpai.article_53.training_data_summary_published == true
	msg := "Article 53.1(d): Summary of training data used to develop the GPAI model not published and made publicly available"
}

violations contains msg if {
	not input.eu_ai_act.gpai.article_53.training_data_summary_adequate == true
	msg := "Article 53.1(d): Published summary of training data is not sufficiently detailed to enable understanding of the model's capabilities and limitations"
}

violations contains msg if {
	not input.eu_ai_act.gpai.article_53.model_cards_or_equivalent == true
	msg := "Article 53: No model card or equivalent technical summary document available describing intended use cases, known limitations, and evaluation results"
}

has_key(obj, k) if {
	_ = obj[k]
}

# Art. 51(2): a model is presumed to have high-impact capabilities when cumulative training
# computation exceeds 10^25 FLOPs. A numeric figure (training_flops) is compared to the threshold;
# the self-declared flags can only add to the classification, never remove a figure-based one.
systemic_flops_threshold := 10000000000000000000000000

# Art. 51(2): "... when the cumulative amount of computation used for its training measured in floating point
# operations is greater than 10^25." (Regulation (EU) 2024/1689, http://data.europa.eu/eli/reg/2024/1689/oj).
# Greater than, so a figure of exactly 10^25 is not presumed (the comparison was >= until 2026-12-16).
#
# The figure is usable when it is a number, or a string that is a number ("2e25"), and is not negative. Until
# 2026-12-16 `to_number` read null as 0 and true as 1, and "unknown" made the comparison undefined; in each case
# the key was there, so the classification counted as evidenced and the model was not classified.
training_flops_figure := f if {
	f := input.eu_ai_act.gpai.article_55.training_flops
	is_number(f)
	f >= 0
}

training_flops_figure := n if {
	f := input.eu_ai_act.gpai.article_55.training_flops
	is_string(f)
	regex.match(`^[0-9]+(\.[0-9]+)?([eE][+]?[0-9]+)?$`, f)
	n := to_number(f)
}

flops_exceed_threshold if training_flops_figure > systemic_flops_threshold

exceeds_threshold if flops_exceed_threshold

exceeds_threshold if input.eu_ai_act.gpai.article_55.training_flops_exceeds_threshold == true

is_systemic if exceeds_threshold

is_systemic if input.eu_ai_act.gpai.article_55.systemic_risk_model == true

# Art. 51(1)(b): the Commission may designate a model as having high-impact capabilities
# ex officio or after a qualified alert, irrespective of the FLOPs presumption.
# (decisions 2026-10-19) A designation can only add to the classification.
commission_designated if input.eu_ai_act.gpai.article_55.commission_designated == true

is_systemic if commission_designated

# Classification evidence must exist: a FLOPs figure or an explicit self-declaration
_flops_usable if training_flops_figure >= 0

classification_evidenced if _flops_usable

# A figure that was sent and cannot be used is reported; it is not evidence.
violations contains msg if {
	has_key(object.get(object.get(object.get(input, "eu_ai_act", {}), "gpai", {}), "article_55", {}), "training_flops")
	not _flops_usable
	msg := sprintf("Article 51.2: evidence invalid — article_55.training_flops is not a number of floating point operations (got %s)", [json.marshal(input.eu_ai_act.gpai.article_55.training_flops)])
}

classification_evidenced if has_key(object.get(object.get(object.get(input, "eu_ai_act", {}), "gpai", {}), "article_55", {}), "training_flops_exceeds_threshold")

classification_evidenced if commission_designated

violations contains msg if {
	not classification_evidenced
	msg := "Article 51/55: evidence missing — article_55.training_flops (or training_flops_exceeds_threshold) not provided, so systemic-risk classification cannot be established"
}

violations contains msg if {
	flops_exceed_threshold
	input.eu_ai_act.gpai.article_55.systemic_risk_model == false
	msg := "Article 51: training computation exceeds 10^25 FLOPs but the model is declared not systemic-risk; classification is presumed under Art. 51(2)"
}

violations contains msg if {
	commission_designated
	input.eu_ai_act.gpai.article_55.systemic_risk_model == false
	msg := "Article 51(1)(b): the Commission has designated the model as systemic-risk but it is declared not systemic-risk; the designation takes precedence"
}

# =============================================================================
# Article 54 — Authorized Representatives for Non-EU Providers
# =============================================================================

violations contains msg if {
	not has_key(object.get(object.get(object.get(input, "eu_ai_act", {}), "gpai", {}), "article_54", {}), "provider_established_outside_eu")
	msg := "Article 54: evidence missing — article_54.provider_established_outside_eu not declared, so the authorised-representative obligation cannot be ruled out"
}

violations contains msg if {
	input.eu_ai_act.gpai.article_54.provider_established_outside_eu == true
	not input.eu_ai_act.gpai.article_54.authorized_representative_designated == true
	msg := "Article 54: GPAI model provider established outside the EU has not designated an authorized representative established in the EU"
}

violations contains msg if {
	input.eu_ai_act.gpai.article_54.provider_established_outside_eu == true
	not input.eu_ai_act.gpai.article_54.representative_has_full_mandate == true
	msg := "Article 54: Designated EU authorized representative does not hold a full mandate to act on behalf of the provider and be held responsible for obligations"
}

violations contains msg if {
	input.eu_ai_act.gpai.article_54.provider_established_outside_eu == true
	not input.eu_ai_act.gpai.article_54.representative_registered_with_national_authority == true
	msg := "Article 54: Authorized representative not registered with the relevant national competent authority in the EU member state of establishment"
}

# =============================================================================
# Article 55 — Systemic Risk Classification and Obligations (>10^25 FLOPs)
# =============================================================================

# Art. 52(1): "the relevant provider shall notify the Commission without delay and in any event within two weeks
# after that requirement is met or it becomes known that it will be met." The two findings below cited Article
# 55.1 until 2026-12-16; Article 55(1) is the list of obligations of providers of models with systemic risk.
# Letters corrected 2026-12-25: (a) evaluation and adversarial testing, (b) assess and mitigate systemic risks,
# (c) serious incidents, (d) cybersecurity. Energy consumption is technical documentation (Art 53, Annex XI).
violations contains msg if {
	exceeds_threshold
	not input.eu_ai_act.gpai.article_55.notified_to_ai_office == true
	msg := "Article 52.1: GPAI model with training computation exceeding 10^25 FLOPs not notified to the Commission (AI Office) within two weeks of meeting the threshold"
}

violations contains msg if {
	exceeds_threshold
	not input.eu_ai_act.gpai.article_55.notification_timely == true
	msg := "Article 52.1: Notification to the Commission (AI Office) for systemic-risk GPAI model not submitted within the two-week deadline after reaching the 10^25 FLOPs threshold"
}

violations contains msg if {
	is_systemic
	not input.eu_ai_act.gpai.article_55.model_evaluation_conducted == true
	msg := "Article 55.1(a): Model evaluation including adversarial testing not conducted for GPAI model with systemic risk; standardized protocols must be followed"
}

violations contains msg if {
	is_systemic
	not input.eu_ai_act.gpai.article_55.adversarial_testing_performed == true
	msg := "Article 55.1(a): Adversarial testing not performed on systemic-risk GPAI model to assess and mitigate systemic risks including critical infrastructure harms"
}

violations contains msg if {
	is_systemic
	not input.eu_ai_act.gpai.article_55.serious_incident_reporting_established == true
	msg := "Article 55.1(c): Serious incident reporting procedure not established for systemic-risk GPAI model; incidents must be reported to the AI Office without undue delay"
}

violations contains msg if {
	is_systemic
	not input.eu_ai_act.gpai.article_55.cybersecurity_measures_proportionate == true
	msg := "Article 55.1(d): Cybersecurity measures not implemented or not proportionate to the systemic risks posed by the GPAI model"
}

violations contains msg if {
	is_systemic
	not input.eu_ai_act.gpai.article_55.physical_cybersecurity_protections == true
	msg := "Article 55.1(d): Physical and logical access controls to protect model weights, parameters, and infrastructure not implemented for systemic-risk GPAI model"
}

violations contains msg if {
	is_systemic
	not input.eu_ai_act.gpai.article_55.energy_efficiency_reporting_provided == true
	msg := "Article 53.1(a) and Annex XI section 2: Known or estimated energy consumption of the model not documented in the technical documentation for the AI Office (not an Article 55 obligation)"
}

violations contains msg if {
	is_systemic
	not input.eu_ai_act.gpai.article_55.systemic_risk_mitigation_measures_documented == true
	msg := "Article 55.1(b): Systemic risk mitigation measures not documented; providers of systemic-risk GPAI models must maintain records of identified risks and mitigation actions"
}

# =============================================================================
# Article 56 — Codes of Practice
# =============================================================================

violations contains msg if {
	not input.eu_ai_act.gpai.article_56.code_of_practice_adhered_to == true
	not input.eu_ai_act.gpai.article_56.equivalent_compliance_demonstrated == true
	msg := "Article 56: GPAI model provider has not adhered to a relevant code of practice or demonstrated equivalent compliance through alternative means accepted by the AI Office"
}

violations contains msg if {
	input.eu_ai_act.gpai.article_56.equivalent_compliance_demonstrated == true
	not input.eu_ai_act.gpai.article_56.equivalent_compliance_documented == true
	msg := "Article 56: Equivalent compliance with GPAI code of practice claimed but technical and organizational measures demonstrating equivalence are not documented"
}

# =============================================================================
# Compliance report
# =============================================================================

compliance_report := {
	"module": "gpai_obligations",
	"standard": "EU AI Act — Title VIII, Articles 51-56",
	"applies_from": "August 2025",
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"articles_assessed": [
		"Article 53 — Obligations for all GPAI model providers",
		"Article 54 — Authorized representatives for non-EU providers",
		"Article 55 — Systemic risk classification and obligations (>10^25 FLOPs)",
		"Article 56 — Codes of practice",
	],
}
