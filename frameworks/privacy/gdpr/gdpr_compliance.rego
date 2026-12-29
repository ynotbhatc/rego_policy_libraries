# METADATA
# title: "Defaults so report/details never collapse to {} on empty input"
# custom:
#   class: compliance
#   framework: gdpr
#   source: eu
#   domains: [privacy, eu]
#   coverage:
#     checks: 28
#     cited: 10
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package gdpr.compliance

import rego.v1

# Defaults so report/details never collapse to {} on empty input
default lawful_basis_established := false

default consent_management := false

default special_category_data := false

default right_of_access := false

default right_to_rectification := false

default right_to_erasure := false

default right_to_portability := false

default right_to_object := false

default privacy_by_design := false

default dpia_process := false

default dpo_requirements := false

default records_of_processing := false

default breach_notification := false

default international_transfers := false

default encryption_pseudonymisation := false

default ongoing_confidentiality_integrity := false

default restore_and_test := false

default data_retention := false

default data_minimisation := false

default processor_agreements := false

# GDPR - General Data Protection Regulation (EU) 2016/679
# Technical and organizational measures for personal data protection
#
# OPA endpoint: POST http://<opa-host>:8182/v1/data/gdpr/compliance/report

# =============================================================================
# CONDITIONAL OBLIGATIONS — APPLICABILITY
# =============================================================================
# Four obligations in this module apply only on a condition: Art. 7 (consent is relied on as a lawful basis,
# Art. 6(1)(a) or 9(2)(a); added 2026-12-25), Art. 9 (special categories are processed), Art. 37(1) (a data
# protection officer must be designated) and Chapter V, Art. 44-49 (personal data is transferred to a third
# country or international organisation).
# Whether the condition holds is a fact the collector states as a boolean. Only the boolean false is an
# exemption and only the boolean true selects the evidence branch. A fact that is absent, null or not a
# boolean (the string "false", 0, an empty object) is missing evidence: the gate fails and the fact is
# listed under evidence_missing. Nothing is read as "not applicable" because it was not collected.

_conditional := {
	"consent_management": {
		"article": "Art. 7",
		"field": "input.gdpr.lawful_basis.consent_relied_on",
		"question": "state whether consent (Art. 6(1)(a) or 9(2)(a)) is relied on as a lawful basis for any processing",
	},
	"special_category_data": {
		"article": "Art. 9",
		"field": "input.gdpr.special_category_data.processed",
		"question": "state whether special categories of personal data (Art. 9(1)) are processed",
	},
	"dpo_requirements": {
		"article": "Art. 37",
		"field": "input.gdpr.dpo.mandatory",
		"question": "state whether a data protection officer must be designated under Art. 37(1)",
	},
	"international_transfers": {
		"article": "Art. 44-49",
		"field": "input.gdpr.international_transfers.occur",
		"question": "state whether personal data is transferred to a third country or international organisation",
	},
}

# The stated condition, read once per gate. One rule per gate, so a gate whose fact cannot be read (no
# input at all, a null or non-object section) is undefined on its own and falls to evidence_missing.
_stated["consent_management"] := object.get(input, ["gdpr", "lawful_basis", "consent_relied_on"], null)

_stated["special_category_data"] := object.get(input, ["gdpr", "special_category_data", "processed"], null)

_stated["dpo_requirements"] := object.get(input, ["gdpr", "dpo", "mandatory"], null)

_stated["international_transfers"] := object.get(input, ["gdpr", "international_transfers", "occur"], null)

# applicable | not_applicable | evidence_missing, per gate
applicability[name] := _applicability(name) if some name, _ in _conditional

_applicability(name) := "applicable" if {
	_stated[name] == true
} else := "not_applicable" if {
	_stated[name] == false
} else := "evidence_missing"

_fact_text(name) := sprintf("got %v", [json.marshal(_stated[name])]) if {
	_stated[name] != null
} else := "not collected"

evidence_missing := array.concat(_gate_evidence_missing, _renamed_fact_findings)

_gate_evidence_missing := [finding |
	some name in sort(object.keys(_conditional))
	applicability[name] == "evidence_missing"
	gate := _conditional[name]
	finding := {
		"control": name,
		"article": gate.article,
		"status": "evidence_missing",
		"path": gate.field,
		"title": sprintf(
			"GDPR %v (%v): evidence missing — %v must be true or false (%v); %v",
			[gate.article, name, gate.field, _fact_text(name), gate.question],
		),
	}
]

# =============================================================================
# LAWFUL BASIS FOR PROCESSING (Articles 6, 7, 9)
# =============================================================================

lawful_basis_established if {
	input.gdpr.lawful_basis.documented == true
	input.gdpr.lawful_basis.recorded_per_processing_activity == true
	input.gdpr.lawful_basis.reviewed_regularly == true
}

consent_management if {
	applicability.consent_management == "not_applicable"
} else if {
	applicability.consent_management == "applicable"
	input.gdpr.consent.freely_given == true
	input.gdpr.consent.specific == true
	input.gdpr.consent.informed == true
	input.gdpr.consent.unambiguous == true
	input.gdpr.consent.records_maintained == true
	input.gdpr.consent.withdrawal_as_easy_as_giving == true
	input.gdpr.consent.pre_ticked_boxes.not_used == true
}

special_category_data if {
	applicability.special_category_data == "not_applicable"
} else if {
	applicability.special_category_data == "applicable"
	_art9_2_condition
	input.gdpr.special_category_data.legal_basis.documented == true
	_special_category_dpia
	input.gdpr.special_category_data.additional_safeguards.implemented == true
}

# Art. 9(2): processing is lawful under any one of ten conditions, explicit consent (a) being one. A condition
# other than consent is stated by its letter, input.gdpr.special_category_data.art9_2_condition, "b" to "j".
_art9_2_condition if input.gdpr.special_category_data.explicit_consent == true

_art9_2_condition if input.gdpr.special_category_data.art9_2_condition in {"b", "c", "d", "e", "f", "g", "h", "i", "j"}

# Art. 35(3)(b): a DPIA is required for large-scale processing of special categories. Whether the processing is
# large-scale is stated as a boolean; unstated, the DPIA is required (fail closed).
_special_category_dpia if input.gdpr.special_category_data.dpia.conducted == true

_special_category_dpia if input.gdpr.special_category_data.large_scale == false

# =============================================================================
# DATA SUBJECT RIGHTS (Articles 12-23)
# =============================================================================

# Art. 12(3): "The controller shall provide information on action taken on a request under Articles 15 to 22
# to the data subject without undue delay and in any event within one month of receipt of the request. That
# period may be extended by two further months where necessary, taking into account the complexity and number
# of the requests." (Regulation (EU) 2016/679, http://publications.europa.eu/resource/celex/32016R0679)
# The period is one month, not 30 days (threshold review 2026-12-04): the fact is
# data_subject_rights.access.response_within_one_month. The earlier name response_within_30_days is no longer
# read (2026-12-16): a response within 30 days is not the same statement as a response within one month, so the
# earlier fact never satisfies the check. An input that still sends it without the new fact does not pass and
# gets a finding under evidence_missing that names the rename.
_access_response_fact := object.get(input, ["gdpr", "data_subject_rights", "access", "response_within_one_month"], null)

_access_facts := object.get(input, ["gdpr", "data_subject_rights", "access"], {})

_renamed_fact_findings := [finding |
	is_object(_access_facts)
	"response_within_30_days" in object.keys(_access_facts)
	_access_response_fact == null
	finding := {
		"control": "right_of_access",
		"article": "Art. 12(3)",
		"status": "evidence_missing",
		"path": "input.gdpr.data_subject_rights.access.response_within_one_month",
		"title": "GDPR Art. 12(3) (right_of_access): evidence missing — the fact response_within_30_days was renamed to response_within_one_month and is no longer read (one month under Art. 12(3) is not 30 days); send input.gdpr.data_subject_rights.access.response_within_one_month as true or false",
	}
]

right_of_access if {
	input.gdpr.data_subject_rights.access.process_defined == true
	_access_response_fact == true
	input.gdpr.data_subject_rights.access.identity_verification == true
	input.gdpr.data_subject_rights.access.free_of_charge == true
}

right_to_rectification if {
	input.gdpr.data_subject_rights.rectification.process_defined == true
	input.gdpr.data_subject_rights.rectification.third_parties_notified == true
}

right_to_erasure if {
	input.gdpr.data_subject_rights.erasure.process_defined == true
	input.gdpr.data_subject_rights.erasure.secure_deletion_implemented == true
	input.gdpr.data_subject_rights.erasure.third_parties_notified == true
	input.gdpr.data_subject_rights.erasure.backups_addressed == true
}

right_to_portability if {
	input.gdpr.data_subject_rights.portability.structured_format_available == true
	input.gdpr.data_subject_rights.portability.machine_readable == true
	input.gdpr.data_subject_rights.portability.common_format_used == true
}

right_to_object if {
	input.gdpr.data_subject_rights.objection.process_defined == true
	input.gdpr.data_subject_rights.objection.direct_marketing.always_honoured == true
}

# =============================================================================
# DATA PROTECTION BY DESIGN AND DEFAULT (Article 25)
# =============================================================================

privacy_by_design if {
	input.gdpr.privacy_by_design.principles.data_minimisation == true
	input.gdpr.privacy_by_design.principles.purpose_limitation == true
	input.gdpr.privacy_by_design.principles.storage_limitation == true
	input.gdpr.privacy_by_design.implemented_at_design_phase == true
	input.gdpr.privacy_by_design.default_settings.privacy_protective == true
	input.gdpr.privacy_by_design.sdlc_integrated == true
}

# =============================================================================
# DATA PROTECTION IMPACT ASSESSMENT (Article 35)
# =============================================================================

dpia_process if {
	input.gdpr.dpia.policy.documented == true
	input.gdpr.dpia.high_risk_processing.triggers_dpia == true
	input.gdpr.dpia.new_technologies.triggers_dpia == true
	input.gdpr.dpia.large_scale_monitoring.triggers_dpia == true
	input.gdpr.dpia.dpo.consulted == true
	input.gdpr.dpia.results.documented == true
}

# =============================================================================
# DATA PROTECTION OFFICER (Article 37-39)
# =============================================================================

dpo_requirements if {
	# Designation is mandatory only in the Art. 37(1) cases; the organisation states which side it is on.
	applicability.dpo_requirements == "not_applicable"
} else if {
	applicability.dpo_requirements == "applicable"
	input.gdpr.dpo.appointed == true
	input.gdpr.dpo.contact_details.published == true
	input.gdpr.dpo.contact_details.notified_to_supervisory_authority == true
	input.gdpr.dpo.independence.guaranteed == true
	input.gdpr.dpo.resources.adequate == true
}

# =============================================================================
# RECORDS OF PROCESSING ACTIVITIES (Article 30)
# =============================================================================

records_of_processing if {
	input.gdpr.records_of_processing.maintained == true
	input.gdpr.records_of_processing.controller_record.complete == true
	input.gdpr.records_of_processing.includes.purposes == true
	input.gdpr.records_of_processing.includes.data_categories == true
	input.gdpr.records_of_processing.includes.recipients == true
	input.gdpr.records_of_processing.includes.retention_periods == true
	input.gdpr.records_of_processing.includes.security_measures == true
	input.gdpr.records_of_processing.regularly_reviewed == true
}

# =============================================================================
# DATA BREACH NOTIFICATION (Articles 33-34)
# =============================================================================

breach_notification if {
	input.gdpr.breach_notification.policy.documented == true
	input.gdpr.breach_notification.detection.controls_in_place == true
	input.gdpr.breach_notification.supervisory_authority.within_72_hours == true
	input.gdpr.breach_notification.risk_assessment.performed == true
	input.gdpr.breach_notification.data_subjects.notified_when_high_risk == true
	input.gdpr.breach_notification.register.maintained == true
}

# =============================================================================
# INTERNATIONAL TRANSFERS (Articles 44-49)
# =============================================================================

international_transfers if {
	applicability.international_transfers == "not_applicable"
} else if {
	applicability.international_transfers == "applicable"
	input.gdpr.international_transfers.adequacy_decision_or_safeguards == true
	input.gdpr.international_transfers.mechanism.documented == true
	_transfer_mechanism
	input.gdpr.international_transfers.data_subjects.informed == true
}

# Art. 46 safeguards (SCCs, BCRs) are needed only "in the absence of" an Art. 45 adequacy decision: a transfer
# whose every destination has an adequacy decision needs no SCC or BCR (validation 2026-12-25).
_transfer_mechanism if input.gdpr.international_transfers.adequacy_decision.covers_all_destinations == true

_transfer_mechanism if input.gdpr.international_transfers.scc_or_bcr.implemented == true

# =============================================================================
# TECHNICAL SECURITY MEASURES (Article 32)
# =============================================================================

# Art. 32(1)(a) names pseudonymisation and encryption as measures "as appropriate" to the risk; anonymisation is
# not an Art. 32 measure and no longer gates this check (2026-12-25). Pseudonymisation passes when implemented
# or when the risk assessment documents it as not appropriate.
encryption_pseudonymisation if {
	input.gdpr.technical_measures.encryption.personal_data_at_rest == true
	input.gdpr.technical_measures.encryption.personal_data_in_transit == true
	_pseudonymisation_as_appropriate
}

_pseudonymisation_as_appropriate if input.gdpr.technical_measures.pseudonymisation.implemented == true

_pseudonymisation_as_appropriate if input.gdpr.technical_measures.pseudonymisation.assessed_not_appropriate == true

ongoing_confidentiality_integrity if {
	input.gdpr.technical_measures.confidentiality.access_controls == true
	input.gdpr.technical_measures.integrity.checksums_or_signatures == true
	input.gdpr.technical_measures.availability.backup_and_recovery == true
	input.gdpr.technical_measures.resilience.systems_resilient == true
}

restore_and_test if {
	input.gdpr.technical_measures.restore.timely_restoration_capability == true
	input.gdpr.technical_measures.testing.regular_security_testing == true
	input.gdpr.technical_measures.testing.effectiveness_evaluated == true
}

# =============================================================================
# DATA RETENTION AND MINIMISATION (Articles 5, 17)
# =============================================================================

data_retention if {
	input.gdpr.retention.policy.documented == true
	input.gdpr.retention.periods.defined_per_category == true
	input.gdpr.retention.review.regular == true
	input.gdpr.retention.legal_hold.process_defined == true
}

data_minimisation if {
	input.gdpr.data_minimisation.collection_limited_to_purpose == true
	input.gdpr.data_minimisation.fields_reviewed_regularly == true
	input.gdpr.data_minimisation.unnecessary_data.not_collected == true
}

# =============================================================================
# THIRD PARTY / PROCESSOR MANAGEMENT (Article 28)
# =============================================================================

processor_agreements if {
	input.gdpr.processors.contracts.required == true
	input.gdpr.processors.contracts.article_28_compliant == true
	input.gdpr.processors.contracts.processing_instructions_documented == true
	input.gdpr.processors.contracts.sub_processor_approval.required == true
	input.gdpr.processors.inventory.maintained == true
	input.gdpr.processors.due_diligence.performed == true
}

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

default compliant := false

compliant if {
	lawful_basis_established
	consent_management
	special_category_data
	right_of_access
	right_to_rectification
	right_to_erasure
	right_to_portability
	right_to_object
	privacy_by_design
	dpia_process
	dpo_requirements
	records_of_processing
	breach_notification
	international_transfers
	encryption_pseudonymisation
	ongoing_confidentiality_integrity
	restore_and_test
	data_retention
	data_minimisation
	processor_agreements
}

# =============================================================================
# VIOLATIONS
# =============================================================================
# One entry per check behind `compliant` that is not met. No check is added here: the names are the rules above.
# (A list built by comprehension, and one rule per check in _met: neither is a new control to the counter.)

_articles := {
	"lawful_basis_established": "Art. 6",
	"consent_management": "Art. 7",
	"special_category_data": "Art. 9",
	"right_of_access": "Art. 15",
	"right_to_rectification": "Art. 16",
	"right_to_erasure": "Art. 17",
	"right_to_portability": "Art. 20",
	"right_to_object": "Art. 21",
	"privacy_by_design": "Art. 25",
	"dpia_process": "Art. 35",
	"dpo_requirements": "Art. 37-39",
	"records_of_processing": "Art. 30",
	"breach_notification": "Art. 33-34",
	"international_transfers": "Art. 44-49",
	"encryption_pseudonymisation": "Art. 32",
	"ongoing_confidentiality_integrity": "Art. 32",
	"restore_and_test": "Art. 32",
	"data_retention": "Art. 5, 17",
	"data_minimisation": "Art. 5",
	"processor_agreements": "Art. 28",
}

_met["lawful_basis_established"] := lawful_basis_established

_met["consent_management"] := consent_management

_met["special_category_data"] := special_category_data

_met["right_of_access"] := right_of_access

_met["right_to_rectification"] := right_to_rectification

_met["right_to_erasure"] := right_to_erasure

_met["right_to_portability"] := right_to_portability

_met["right_to_object"] := right_to_object

_met["privacy_by_design"] := privacy_by_design

_met["dpia_process"] := dpia_process

_met["dpo_requirements"] := dpo_requirements

_met["records_of_processing"] := records_of_processing

_met["breach_notification"] := breach_notification

_met["international_transfers"] := international_transfers

_met["encryption_pseudonymisation"] := encryption_pseudonymisation

_met["ongoing_confidentiality_integrity"] := ongoing_confidentiality_integrity

_met["restore_and_test"] := restore_and_test

_met["data_retention"] := data_retention

_met["data_minimisation"] := data_minimisation

_met["processor_agreements"] := processor_agreements

# a check with a finding under evidence_missing takes that finding's article and title, so the two agree
_missing := {finding.control: finding | some finding in evidence_missing}

violations := [violation |
	some name in sort(object.keys(_articles))
	not _met[name]
	violation := {
		"control": name,
		"article": object.get(_missing, [name, "article"], _articles[name]),
		"title": object.get(_missing, [name, "title"], sprintf("GDPR %v (%v): requirement not met", [_articles[name], name])),
	}
]

report := {
	"standard": "GDPR (EU) 2016/679",
	"compliant": compliant,
	"violations": violations,
	"lawfulness_of_processing": {
		"lawful_basis": lawful_basis_established,
		"consent_management": consent_management,
		"special_category_data": special_category_data,
	},
	"data_subject_rights": {
		"right_of_access": right_of_access,
		"right_to_rectification": right_to_rectification,
		"right_to_erasure": right_to_erasure,
		"right_to_portability": right_to_portability,
		"right_to_object": right_to_object,
	},
	"accountability": {
		"privacy_by_design": privacy_by_design,
		"dpia_process": dpia_process,
		"dpo_requirements": dpo_requirements,
		"records_of_processing": records_of_processing,
	},
	"incident_management": {"breach_notification": breach_notification},
	"international_transfers": international_transfers,
	"technical_measures": {
		"encryption_pseudonymisation": encryption_pseudonymisation,
		"confidentiality_integrity": ongoing_confidentiality_integrity,
		"restore_and_test": restore_and_test,
	},
	"data_governance": {
		"retention": data_retention,
		"minimisation": data_minimisation,
		"processor_agreements": processor_agreements,
	},
	"applicability": applicability,
	"evidence_missing": evidence_missing,
}

# Library entrypoint name; `report` stays for existing callers.
compliance_report := report
