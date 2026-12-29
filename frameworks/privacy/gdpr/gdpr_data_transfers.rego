# METADATA
# title: "Defaults so report/details never collapse to {} on empty input"
# custom:
#   class: compliance
#   framework: gdpr
#   source: eu
#   domains: [privacy, eu]
#   coverage:
#     checks: 10
#     cited: 2
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package gdpr.data_transfers

import rego.v1

# Defaults so report/details never collapse to {} on empty input
default transfer_principles := false

default adequacy_decision := false

default transfer_to_adequate_country := false

default standard_contractual_clauses := false

default transfer_impact_assessment := false

default supplementary_measures := false

default binding_corporate_rules := false

default eu_us_dpf := false

default derogation_if_used := false

default allowed_derogation_used := false

default transfer_inventory := false

default transfer_log := false

default data_subjects_informed_of_transfers := false

default transfer_mechanism_in_place := false

# GDPR Chapter V (Articles 44-49) — Transfers of Personal Data to Third Countries
# Ensures that personal data transferred outside the EEA maintains GDPR-equivalent protection

# =============================================================================
# GENERAL PRINCIPLES (Article 44)
# =============================================================================

transfer_principles if {
	input.gdpr.transfers.general.adequacy_or_safeguards.in_place == true
	input.gdpr.transfers.general.onward_transfers.restricted == true
	input.gdpr.transfers.general.compliance_documented == true
}

# =============================================================================
# ADEQUACY DECISIONS (Article 45)
# =============================================================================

adequacy_decision if {
	# Organisation transfers only to adequacy-listed countries
	input.gdpr.transfers.adequacy.countries_verified == true
	input.gdpr.transfers.adequacy.list_current == true
	input.gdpr.transfers.adequacy.monitoring.for_withdrawal == true

	# self-attested flags are not enough: every destination must actually hold an adequacy decision
	destinations := input.gdpr.transfers.destination_countries
	count(destinations) > 0
	every c in destinations {
		_adequate_destination(c)
	}
}

# Canada's decision covers commercial organisations (PIPEDA) only: a Canadian destination is adequate only when
# the collector states that the recipients there are commercial organisations.
_adequate_destination(c) if {
	c in adequacy_countries
	c != "Canada"
}

_adequate_destination("Canada") if input.gdpr.transfers.adequacy.canada_recipients_commercial == true

# Countries and organisations with current adequacy decisions (Commission list, checked 2026-12-25: Brazil,
# decision of 26 January 2026, and the European Patent Organisation added; Canada for commercial
# organisations only, see _adequate_destination).
adequacy_countries := {
	"Andorra",
	"Argentina",
	"Brazil",
	"Canada",
	"European Patent Organisation",
	"Faroe Islands",
	"Guernsey",
	"Isle of Man",
	"Israel",
	"Japan",
	"Jersey",
	"New Zealand",
	"Republic of Korea",
	"Switzerland",
	"United Kingdom",
	# "United States" is deliberately absent: the EU-US DPF adequacy decision covers only DPF-certified
	# recipients, so US transfers qualify through eu_us_dpf (certification verified), not by country name.
	"Uruguay",
}

transfer_to_adequate_country if {
	some country in input.gdpr.transfers.destination_countries
	country in adequacy_countries
}

# =============================================================================
# STANDARD CONTRACTUAL CLAUSES (Article 46(2)(c))
# =============================================================================

standard_contractual_clauses if {
	input.gdpr.transfers.scc.used == true
	input.gdpr.transfers.scc.eu_commission_approved_version == true
	input.gdpr.transfers.scc.signed_by_parties == true
	input.gdpr.transfers.scc.not_amended_invalidly == true
	input.gdpr.transfers.scc.transfer_impact_assessment.performed == true
}

# Transfer Impact Assessment (TIA) for SCCs
transfer_impact_assessment if {
	input.gdpr.transfers.tia.performed == true
	input.gdpr.transfers.tia.destination_country_laws.assessed == true
	input.gdpr.transfers.tia.public_authority_access.assessed == true
	input.gdpr.transfers.tia.documented == true
	input.gdpr.transfers.tia.supplementary_measures.identified_if_needed == true
}

# Supplementary measures when TIA identifies risks
supplementary_measures if {
	input.gdpr.transfers.tia.supplementary_measures_required == false
} else if {
	input.gdpr.transfers.tia.supplementary_measures_required == true
	input.gdpr.transfers.supplementary_measures.technical.end_to_end_encryption == true
	input.gdpr.transfers.supplementary_measures.technical.pseudonymisation == true
	input.gdpr.transfers.supplementary_measures.contractual.additional_commitments == true
	input.gdpr.transfers.supplementary_measures.effective == true
}

# =============================================================================
# BINDING CORPORATE RULES (Article 47)
# =============================================================================

binding_corporate_rules if {
	input.gdpr.transfers.bcr.used == false
} else if {
	input.gdpr.transfers.bcr.used == true
	input.gdpr.transfers.bcr.approved_by_lead_dpa == true
	input.gdpr.transfers.bcr.legally_binding == true
	input.gdpr.transfers.bcr.covers_all_entities == true
	input.gdpr.transfers.bcr.enforceable_by_data_subjects == true
	input.gdpr.transfers.bcr.published == true
	input.gdpr.transfers.bcr.dpo_responsible == true
}

# =============================================================================
# EU-US DATA PRIVACY FRAMEWORK (Successor to Privacy Shield)
# =============================================================================

eu_us_dpf if {
	input.gdpr.transfers.us_transfers.occur == false
} else if {
	input.gdpr.transfers.us_transfers.occur == true
	input.gdpr.transfers.us_transfers.mechanism.eu_us_dpf_or_scc == true
	input.gdpr.transfers.us_transfers.recipient.certified_or_scc_signed == true
	input.gdpr.transfers.us_transfers.dpf_certification.verified == true
}

# =============================================================================
# DEROGATIONS FOR SPECIFIC SITUATIONS (Article 49)
# =============================================================================

derogation_if_used if {
	input.gdpr.transfers.derogations.used == false
} else if {
	input.gdpr.transfers.derogations.used == true
	input.gdpr.transfers.derogations.basis.documented == true

	# Derogation must be one of the allowed bases
	allowed_derogation_used
}

allowed_derogation_used if {
	input.gdpr.transfers.derogations.basis.explicit_consent == true
} else if {
	input.gdpr.transfers.derogations.basis.contract_performance == true
} else if {
	input.gdpr.transfers.derogations.basis.public_interest == true
} else if {
	input.gdpr.transfers.derogations.basis.legal_claims == true
} else if {
	input.gdpr.transfers.derogations.basis.vital_interests == true
}

# =============================================================================
# TRANSFER GOVERNANCE
# =============================================================================

transfer_inventory if {
	input.gdpr.transfers.inventory.maintained == true
	input.gdpr.transfers.inventory.all_third_country_flows.documented == true
	input.gdpr.transfers.inventory.mechanism_per_transfer.documented == true
	input.gdpr.transfers.inventory.regularly_reviewed == true
}

transfer_log if {
	input.gdpr.transfers.log.maintained == true
	input.gdpr.transfers.log.date.recorded == true
	input.gdpr.transfers.log.recipient.recorded == true
	input.gdpr.transfers.log.data_categories.recorded == true
	input.gdpr.transfers.log.legal_basis.recorded == true
}

data_subjects_informed_of_transfers if {
	input.gdpr.transfers.transparency.privacy_notice.mentions_transfers == true
	input.gdpr.transfers.transparency.countries.identified == true
	input.gdpr.transfers.transparency.safeguards.mentioned == true
}

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

default compliant := false

# Chapter V applies only "where personal data are transferred" (Art. 44). The condition is the same fact the
# core module reads, input.gdpr.international_transfers.occur, stated as a boolean: false is not applicable
# and compliant; absent or not a boolean is evidence missing and not compliant (validation 2026-12-25).
default applicability := "evidence_missing"

applicability := "applicable" if input.gdpr.international_transfers.occur == true

applicability := "not_applicable" if input.gdpr.international_transfers.occur == false

compliant if applicability == "not_applicable"

compliant if {
	applicability == "applicable"
	transfer_principles
	transfer_inventory
	data_subjects_informed_of_transfers

	# Must use at least one valid transfer mechanism
	transfer_mechanism_in_place
}

# The "not used" branches of bcr / dpf / derogation mean "not applicable", which is not a mechanism:
# only a mechanism that is actually in use can satisfy Chapter V.
transfer_mechanism_in_place if {
	adequacy_decision
} else if {
	standard_contractual_clauses
	transfer_impact_assessment

	# decisions 2026-10-19: when the TIA says supplementary measures are required they must
	# be in place; the TIA must declare supplementary_measures_required (true/false).
	supplementary_measures
} else if {
	input.gdpr.transfers.bcr.used == true
	binding_corporate_rules
} else if {
	input.gdpr.transfers.us_transfers.occur == true
	eu_us_dpf
} else if {
	input.gdpr.transfers.derogations.used == true
	derogation_if_used
}

# =============================================================================
# VIOLATIONS
# =============================================================================
# One entry per check behind `compliant` that is not met. No check is added here: the names are the rules above.
# (A list built by comprehension, and one rule per check in _met: neither is a new control to the counter.)

_articles := {
	"transfer_principles": "Art. 44",
	"transfer_inventory": "Art. 44-49",
	"data_subjects_informed_of_transfers": "Art. 44-49",
	"transfer_mechanism_in_place": "Art. 45-49",
}

_met["transfer_principles"] := transfer_principles

_met["transfer_inventory"] := transfer_inventory

_met["data_subjects_informed_of_transfers"] := data_subjects_informed_of_transfers

_met["transfer_mechanism_in_place"] := transfer_mechanism_in_place

# No entry when Chapter V is declared not applicable; when the condition is not stated, that is an entry too.
_check_violations := [violation |
	applicability != "not_applicable"
	some name in sort(object.keys(_articles))
	not _met[name]
	violation := {
		"control": name,
		"article": _articles[name],
		"title": sprintf("GDPR %v (%v): requirement not met", [_articles[name], name]),
	}
]

_applicability_violations := [violation |
	applicability == "evidence_missing"
	violation := {
		"control": "international_transfers",
		"article": "Art. 44-49",
		"title": "GDPR Art. 44-49 (international_transfers): evidence missing — input.gdpr.international_transfers.occur must be true or false",
	}
]

violations := array.concat(_applicability_violations, _check_violations)

report := {
	"standard": "GDPR Chapter V — International Data Transfers",
	"compliant": compliant,
	"violations": violations,
	"applicability": applicability,
	"transfer_principles": transfer_principles,
	"mechanisms": {
		"adequacy_decision": adequacy_decision,
		"standard_contractual_clauses": standard_contractual_clauses,
		"transfer_impact_assessment": transfer_impact_assessment,
		"supplementary_measures": supplementary_measures,
		"binding_corporate_rules": binding_corporate_rules,
		"eu_us_data_privacy_framework": eu_us_dpf,
		"derogations": derogation_if_used,
	},
	"governance": {
		"transfer_inventory": transfer_inventory,
		"transfer_log": transfer_log,
		"transparency_to_data_subjects": data_subjects_informed_of_transfers,
	},
}

# Library entrypoint name; `report` stays for existing callers.
compliance_report := report
