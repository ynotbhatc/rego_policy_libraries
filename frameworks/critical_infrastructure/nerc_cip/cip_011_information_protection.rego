# METADATA
# title: "CIP-011-3: Information Protection"
# custom:
#   class: ot
#   framework: nerc_cip
#   source: nerc
#   domains: [ot, energy, bulk-electric]
#   coverage:
#     checks: 34
#     cited: 6
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package nerc_cip.cip_011

import rego.v1

# fail-closed: these booleans are referenced by the report and must be false, not undefined, without facts
default bcsi_access_need_to_know := false

default bcsi_access_reviewed := false

default bcsi_categories_addressed := false

default bcsi_electronic_access_controlled := false

default bcsi_physical_access_controlled := false

default bcsi_storage_protected := false

default bcsi_transmission_protected := false

default bes_cyber_system_information_identified := false

default information_access_controls_enforced := false

default information_disposal_procedures_implemented := false

default information_protection_program := false

default media_sanitization_verified := false

# -----------------------------------------------------------------------------
# Dated evidence
# -----------------------------------------------------------------------------

# Date normaliser: RFC 3339 strings or epoch nanoseconds; anything else is
# undefined, so the caller fails closed.
date_ns(v) := n if {
	is_string(v)
	n := time.parse_rfc3339_ns(v)
}

date_ns(v) := v if is_number(v)

# Evaluation clock. Tests pin it with `with time.now_ns as <ns>`.
now_ns := time.now_ns()

ns_per_day := 86400000000000

# Age in days of a dated record. Undefined when the date is absent, not a date,
# or later than the evaluation time: an activity dated in the future has not
# happened yet and is not evidence that it was done.
age_days(v) := (now_ns - date_ns(v)) / ns_per_day if date_ns(v) <= now_ns

# Days from start to end. Undefined when either date is absent or not a date,
# or when the end date is later than the evaluation time.
days_between(start, end) := (date_ns(end) - date_ns(start)) / ns_per_day if date_ns(end) <= now_ns

# Why a dated record cannot be used: "future", or "missing" when it is absent,
# of the wrong type or not RFC 3339. Undefined for a usable date.
date_problem(v) := "future" if date_ns(v) > now_ns

date_problem(v) := "missing" if not date_ns(v)

# CIP-011-3: Information Protection
# Requirement: Prevent unauthorized access to BES Cyber System Information
# by specifying information protection requirements in support of protecting
# BES Cyber Systems against compromise.
#
# NERC Standards Reference: CIP-011-3
# (mandatory and enforceable in the United States from 2024-01-01; CIP-011-4.1 is
# approved with an effective date of 2028-07-01).
# Source: https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-011-3.pdf
#
# CIP-011-3 has two requirements:
#   R1  information protection program: 1.1 method(s) to identify BCSI, 1.2
#       method(s) to protect and securely handle BCSI
#   R2  BES Cyber Asset reuse and disposal: 2.1 reuse, 2.2 disposal
#
# Authorizing, verifying and revoking provisioned access to BCSI is CIP-004-7 R6
# (see cip_004_personnel_training.rego). The access checks below are kept as
# evidence for Part 1.2 and are labelled R1.2. There is no R3, R4 or R5.

# =============================================================================
# R1: Information Protection Program
# =============================================================================

# R1.1 - Identify BES Cyber System Information
bes_cyber_system_information_identified if {
	input.bes_cyber_system_information.inventory_maintained == true
	input.bes_cyber_system_information.classification_performed == true
	input.bes_cyber_system_information.handling_procedures_defined == true
}

# BES Cyber System Information includes: OCA, network diagrams, device configs,
# policy and procedure documents, system security plans, vulnerability assessments
bcsi_categories_addressed if {
	input.bes_cyber_system_information.categories.oca_addressed == true # Operational or Control Area
	input.bes_cyber_system_information.categories.network_diagrams == true
	input.bes_cyber_system_information.categories.device_configurations == true
	input.bes_cyber_system_information.categories.vulnerability_assessments == true
	input.bes_cyber_system_information.categories.security_plans == true
	input.bes_cyber_system_information.categories.incident_response_plans == true
}

# R1.2 - Method(s) to protect and securely handle BCSI
information_protection_program if {
	input.information_protection.program_documented == true
	input.information_protection.procedures_documented == true
	input.information_protection.storage_controls_implemented == true
	input.information_protection.transmission_controls_implemented == true
	input.information_protection.access_controls_enforced == true
}

# =============================================================================
# R1 Part 1.2: Information Access Controls
# =============================================================================

# R1.2 - Access controls for BCSI that allow only authorized access (the access
# management program itself is CIP-004-7 R6)
# Record lists are declared lists: [] states there are none; absent or not a list is
# evidence missing, not a vacuous pass (audit 2026-11-28 M5: information_access,
# bcsi_transmissions, media_disposals and system_redeployments passed on absent or
# wrong-typed lists).
information_access_controls_enforced if {
	is_array(input.information_access)
	violations := [access |
		access := input.information_access[_]
		not information_access_adequate(access)
	]
	count(violations) == 0
}

information_access_adequate(access) if {
	access.authorization_documented == true
	access.need_to_know_verified == true
	access.access_review_performed == true
	access.access_termination_timely == true
}

# Authorization based on job function / need to know
bcsi_access_need_to_know if {
	# No access list is no evidence.
	is_array(input.bcsi_access_list)
	count(input.bcsi_access_list) > 0
	violations := [person |
		person := input.bcsi_access_list[_]
		not person.need_to_know_documented == true
	]
	count(violations) == 0
}

# Access authorization reviewed at least every 15 calendar months
bcsi_review_current(person) if {
	age_days(person.last_review_date) <= 455
}

# Dated evidence the recency check reads.
dated_evidence contains {
	"requirement": "R1.2",
	"path": sprintf("bcsi_access_list[%v].last_review_date", [object.get(person, "person_id", i)]),
	"value": object.get(person, "last_review_date", null),
} if {
	some i, person in input.bcsi_access_list
}

bcsi_access_reviewed if {
	is_array(input.bcsi_access_list)
	count(input.bcsi_access_list) > 0
	violations := [person |
		person := input.bcsi_access_list[_]

		# A missing or unparseable last_review_date is not current.
		not bcsi_review_current(person)
	]
	count(violations) == 0
}

# =============================================================================
# R1 Part 1.2: Storage Protection
# =============================================================================

# BCSI in storage must be protected from unauthorized access
bcsi_storage_protected if {
	input.bcsi_storage.encryption_at_rest == true
	input.bcsi_storage.access_controls_implemented == true
	input.bcsi_storage.physical_protection_implemented == true
}

# Electronic access: authentication required
bcsi_electronic_access_controlled if {
	input.bcsi_storage.electronic.authentication_required == true
	input.bcsi_storage.electronic.authorization_enforced == true
	input.bcsi_storage.electronic.logging_enabled == true
}

# Physical access: access controlled and logged
bcsi_physical_access_controlled if {
	input.bcsi_storage.physical.access_controlled == true
	input.bcsi_storage.physical.access_logged == true
}

# =============================================================================
# R1 Part 1.2: Transmission Protection
# =============================================================================

# BCSI transmitted outside the ESP must be protected
bcsi_transmission_protected if {
	is_array(input.bcsi_transmissions)
	violations := [transmission |
		transmission := input.bcsi_transmissions[_]

		# A transmission with no outside_esp flag is treated as outside the ESP.
		not transmission.outside_esp == false
		not transmission_protected(transmission)
	]
	count(violations) == 0
}

# DATA_SOURCES.md documents `encrypted`; `encryption_used` is the older spelling.
transmission_encrypted(transmission) if transmission.encryption_used == true

transmission_encrypted(transmission) if transmission.encrypted == true

transmission_protected(transmission) if {
	transmission_encrypted(transmission)
	transmission.recipient_authorized == true
	transmission.transmission_logged == true
}

# =============================================================================
# R2: BES Cyber Asset Reuse and Disposal
# =============================================================================

# R2.2 - Prevent the unauthorized retrieval of BCSI from Cyber Assets being
# disposed of (Part 2.1 covers release for reuse)
information_disposal_procedures_implemented if {
	input.information_disposal.procedures_documented == true
	input.information_disposal.secure_deletion_methods == true
	input.information_disposal.disposal_documentation == true
	input.information_disposal.media_sanitization == true
}

# Verification that media is sanitized before disposal
media_sanitization_verified if {
	is_array(input.media_disposals)
	every disposal in input.media_disposals {
		disposal.sanitization_performed == true
		disposal.sanitization_method_documented == true
		disposal.verification_completed == true
	}
}

# Before redeployment, verify BCSI removed
# Declared lists only: `system_redeployments: false` means none occurred; an
# absent key fails closed (decisions 2026-10-19).
default redeployment_bcsi_cleared := false

redeployment_bcsi_cleared if {
	input.system_redeployments == false
}

redeployment_bcsi_cleared if {
	is_array(input.system_redeployments)
	every redeployment in input.system_redeployments {
		redeployment.bcsi_cleared == true
		redeployment.clearing_method_documented == true
	}
}

# =============================================================================
# R6: Third-Party Sharing
# =============================================================================

# BCSI shared with third parties must have appropriate agreements
default third_party_bcsi_agreements := false

third_party_bcsi_agreements if {
	input.bcsi_third_party_sharing == false
}

third_party_bcsi_agreements if {
	is_array(input.bcsi_third_party_sharing)
	violations := [sharing |
		sharing := input.bcsi_third_party_sharing[_]
		not third_party_agreement_in_place(sharing)
	]
	count(violations) == 0
}

third_party_agreement_in_place(sharing) if {
	sharing.nda_or_agreement_in_place == true
	sharing.agreement_includes_security_requirements == true
	sharing.recipient_access_need_documented == true
	sharing.sharing_logged == true
}

# =============================================================================
# VIOLATIONS
# =============================================================================

_findings contains v if {
	not bes_cyber_system_information_identified
	v := {
		"standard": "CIP-011",
		"requirement": "R1.1",
		"severity": "high",
		"description": "BES Cyber System Information not identified or classified",
		"remediation": "Identify and classify all BCSI with documented handling procedures",
	}
}

_findings contains v if {
	not information_protection_program
	v := {
		"standard": "CIP-011",
		"requirement": "R1.2",
		"severity": "high",
		"description": "Information protection program not documented or inadequate",
		"remediation": "Establish documented information protection program with storage, transmission, and access controls",
	}
}

_findings contains v if {
	not information_access_controls_enforced
	v := {
		"standard": "CIP-011",
		"requirement": "R1.2",
		"severity": "critical",
		"description": "Access controls for BCSI inadequate or unauthorized access possible",
		"remediation": "Implement and enforce access controls limiting BCSI to authorized personnel with need to know",
	}
}

_findings contains v if {
	not bcsi_access_reviewed
	v := {
		"standard": "CIP-011",
		"requirement": "R1.2",
		"severity": "high",
		"description": "BCSI access authorization not reviewed within 15 calendar months (R1.2 supporting check; the verification itself is CIP-004-7 R6.2)",
		"remediation": "Review and reauthorize BCSI access for all personnel within 15 calendar months",
	}
}

_findings contains v if {
	not bcsi_storage_protected
	v := {
		"standard": "CIP-011",
		"requirement": "R1.2",
		"severity": "critical",
		"description": "BCSI in storage not adequately protected (encryption, access controls, physical protection)",
		"remediation": "Implement encryption at rest, logical access controls, and physical protection for BCSI storage",
	}
}

_findings contains v if {
	not bcsi_transmission_protected
	v := {
		"standard": "CIP-011",
		"requirement": "R1.2",
		"severity": "critical",
		"description": "BCSI transmitted outside ESP is not encrypted or recipient not authorized",
		"remediation": "Encrypt all BCSI transmitted outside the ESP and verify recipient authorization",
	}
}

_findings contains v if {
	not information_disposal_procedures_implemented
	v := {
		"standard": "CIP-011",
		"requirement": "R2.2",
		"severity": "high",
		"description": "BCSI disposal procedures not documented or media sanitization not implemented",
		"remediation": "Implement documented media sanitization and disposal procedures per NIST SP 800-88",
	}
}

_findings contains v if {
	not redeployment_bcsi_cleared
	v := {
		"standard": "CIP-011",
		"requirement": "R2.1",
		"severity": "high",
		"description": "BCSI not verified as cleared before system redeployment or release for reuse (or system_redeployments not declared)",
		"remediation": "Clear BCSI and document the clearing method before redeployment; declare system_redeployments (false when none)",
	}
}

_findings contains v if {
	not third_party_bcsi_agreements
	v := {
		"standard": "CIP-011",
		"requirement": "R1.2",
		"severity": "high",
		"description": "BCSI shared with a third party without an agreement, security requirements, documented need and sharing log (or bcsi_third_party_sharing not declared)",
		"remediation": "Put an agreement with security requirements in place and log every BCSI sharing; declare bcsi_third_party_sharing (false when none)",
	}
}

# decisions 2026-10-19: every rule that gates compliant has a matching violation.
_findings contains v if {
	not bcsi_categories_addressed
	v := {
		"standard": "CIP-011",
		"requirement": "R1.1",
		"severity": "medium",
		"description": "CIP-011 R1.1: bcsi categories addressed requirement not met",
		"remediation": "Satisfy and evidence the bcsi categories addressed requirement (CIP-011 R1.1)",
	}
}

_findings contains v if {
	not bcsi_access_need_to_know
	v := {
		"standard": "CIP-011",
		"requirement": "R1.2",
		"severity": "medium",
		"description": "CIP-011 R1.2: bcsi access need to know requirement not met",
		"remediation": "Satisfy and evidence the bcsi access need to know requirement (CIP-011 R1.2)",
	}
}

_findings contains v if {
	not bcsi_electronic_access_controlled
	v := {
		"standard": "CIP-011",
		"requirement": "R1.2",
		"severity": "medium",
		"description": "CIP-011 R1.2: bcsi electronic access controlled requirement not met",
		"remediation": "Satisfy and evidence the bcsi electronic access controlled requirement (CIP-011 R1.2)",
	}
}

_findings contains v if {
	not bcsi_physical_access_controlled
	v := {
		"standard": "CIP-011",
		"requirement": "R1.2",
		"severity": "medium",
		"description": "CIP-011 R1.2: bcsi physical access controlled requirement not met",
		"remediation": "Satisfy and evidence the bcsi physical access controlled requirement (CIP-011 R1.2)",
	}
}

_findings contains v if {
	not media_sanitization_verified
	v := {
		"standard": "CIP-011",
		"requirement": "R2.2",
		"severity": "medium",
		"description": "CIP-011 R2.2: media sanitization verified requirement not met",
		"remediation": "Satisfy and evidence the media sanitization verified requirement (CIP-011 R2.2)",
	}
}

# A dated record that is absent, not a date, or later than the evaluation time
# gets its own finding, so missing evidence is not reported as "overdue" and a
# future date is never read as a completed activity.
_findings contains v if {
	some e in dated_evidence
	date_problem(e.value) == "missing"
	v := {
		"standard": "CIP-011",
		"requirement": e.requirement,
		"severity": "medium",
		"description": sprintf("evidence missing — input.%s not collected or not an RFC 3339 date", [e.path]),
		"remediation": sprintf("Collect input.%s as an RFC 3339 timestamp", [e.path]),
	}
}

_findings contains v if {
	some e in dated_evidence
	date_problem(e.value) == "future"
	v := {
		"standard": "CIP-011",
		"requirement": e.requirement,
		"severity": "high",
		"description": sprintf("input.%s (%v) is later than the evaluation time — a future date is not evidence of a completed activity", [e.path, e.value]),
		"remediation": sprintf("Record in input.%s the date the activity was actually completed", [e.path]),
	}
}

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

# CIP-011-3 section 4.2.3.5 exempts "Responsible Entities that identify that they have no BES Cyber Systems categorized as
# high impact or medium impact" (https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-011-3.pdf). With
# an inventory (input.bes_cyber_systems) in which every system is readable and rated low, and no system rated high or
# medium elsewhere in the input, no requirement of this standard applies. Without an inventory the standard is judged.
violations contains v if {
	some v in _findings
	not _every_system_rated_low
}

default compliant := false

compliant if _every_system_rated_low

compliant if {
	bes_cyber_system_information_identified
	bcsi_categories_addressed
	information_protection_program
	information_access_controls_enforced
	bcsi_access_need_to_know
	bcsi_access_reviewed
	bcsi_storage_protected
	bcsi_electronic_access_controlled
	bcsi_physical_access_controlled
	bcsi_transmission_protected
	information_disposal_procedures_implemented
	media_sanitization_verified
	redeployment_bcsi_cleared
	third_party_bcsi_agreements
}

report := {
	"standard": "CIP-011-3",
	"title": "Information Protection",
	"compliant": compliant,
	"applicable": _every_system_rated_low == false,
	"requirements": {
		"R1_1_bcsi_identified": bes_cyber_system_information_identified,
		"R1_1_categories_addressed": bcsi_categories_addressed,
		"R1_2_protection_program": information_protection_program,
		"R1_2_access_controls": information_access_controls_enforced,
		"R1_2_need_to_know": bcsi_access_need_to_know,
		"R1_2_access_reviewed": bcsi_access_reviewed,
		"R1_2_storage_protected": bcsi_storage_protected,
		"R1_2_electronic_access_controlled": bcsi_electronic_access_controlled,
		"R1_2_physical_access_controlled": bcsi_physical_access_controlled,
		"R1_2_transmission_protected": bcsi_transmission_protected,
		"R1_2_third_party_agreements": third_party_bcsi_agreements,
		"R2_1_redeployment_bcsi_cleared": redeployment_bcsi_cleared,
		"R2_2_disposal_procedures": information_disposal_procedures_implemented,
		"R2_2_media_sanitization": media_sanitization_verified,
	},
	"violations": violations,
	"violation_count": count(violations),
}

# The entrypoint every module exposes (CONTRIBUTING.md): `report` above, unchanged, plus the control counts the
# product reads. One control is one entry of report.requirements, the requirement checks this module makes; a
# control fails when its check is not true. An entry whose key says "advisory" is reported and not scored (it
# does not feed `compliant`), so it is not a control. violation_count stays the finding count: a per-item rule yields one
# finding per person, system or link, so findings are not controls. With no facts supplied every control fails
# (a per-item check over an empty list is true on its own), and a report that is not compliant never states zero
# failed controls.
default _facts_supplied := false

_facts_supplied if {
	is_object(input)
	count(object.keys(input)) > 0
}

_scored_requirements := {k: ok | some k, ok in report.requirements; not contains(k, "advisory")}

total_controls := count(_scored_requirements)

_not_applicable contains k if {
	some k, _ in _scored_requirements
	_every_system_rated_low
}

not_applicable_controls := count([k | some k, _ in _scored_requirements; k in _not_applicable])

_requirements_not_met := count([k | some k, ok in _scored_requirements; ok != true; not k in _not_applicable])

default failed_controls := 0

failed_controls := total_controls if not _facts_supplied

failed_controls := _requirements_not_met if {
	_facts_supplied
	compliant
}

failed_controls := max([_requirements_not_met, 1]) if {
	_facts_supplied
	not compliant
}

# Requirement parts this module does not evaluate (validation 2026-12-25, decision 1): listed in the report and in
# nerc_cip.main, which is not compliant while an applicable standard has a part here. Empty when every part is
# evaluated.
not_implemented := []

compliance_report := object.union(report, {
	"not_implemented": not_implemented,
	"total_controls": total_controls,
	"failed_controls": failed_controls,
	"not_applicable_controls": not_applicable_controls,
	"passed_controls": (total_controls - failed_controls) - not_applicable_controls,
	"control_results": control_results,
	"control_result_counts": control_result_counts,
})

default _every_system_rated_low := false

_every_system_rated_low if {
	is_array(input.bes_cyber_systems)
	count(input.bes_cyber_systems) > 0
	every system in input.bes_cyber_systems {
		_exemption_rating(system) == "low"
	}
	not _rated_higher_elsewhere
}

# The rating under impact_categorization or impact_level, letter case and blanks apart; two different ratings, or none
# that is a text, are no rating.
_exemption_rating(row) := r if {
	stated := {lower(trim_space(row[k])) | some k in ["impact_categorization", "impact_level"]; is_string(row[k])}
	count(stated) == 1
	some r in stated
	count([k | some k in ["impact_categorization", "impact_level"]; k in object.keys(row)]) == count([k | some k in ["impact_categorization", "impact_level"]; is_string(row[k])])
} else := null

# A record outside the inventory that rates a system high or medium (insm.systems, electronic_access_control_systems
# ...) contradicts an inventory that rates every system low: the exemption is not granted, and the standard is judged.
_rated_higher_elsewhere if {
	walk(input, [path, node])
	count(path) > 0
	path[0] != "bes_cyber_systems"

	# CIP-014 Transmission station records carry an impact_level of the station, not the rating of a BES Cyber System:
	# they never end the 4.2.3.5 / 4.2.3.6 exemptions (validation 2026-12-25)
	not path[0] in {"applicable_transmission_stations", "station_security_plans", "transmission_risk_assessment", "transmission_topology_changes"}
	is_object(node)
	some key in ["impact_categorization", "impact_level"]
	is_string(node[key])
	lower(trim_space(node[key])) in {"high", "medium"}
}

# =============================================================================
# PER-REQUIREMENT RESULTS: control_results / control_result_counts
# =============================================================================
#
# One row per scored entry of report.requirements (the set total_controls counts), passes included, in key order:
# {id, key, standard, requirement, status, basis, in_scope, profile, evidence, findings}. The status is read from
# report.requirements, the same booleans that gate the findings, never from a second copy of the logic:
#   not_applicable    the key is in this module's not-applicable set (as not_applicable_controls counts it)
#   pass              facts supplied and the requirement is true
#   fail              not met, and every input path the requirement reads was supplied
#   evidence_missing  not met and an input path it reads is absent (basis evidence: facts collected from systems)
#   not_attested      not met and an input path it reads is absent (basis attestation: a documented process, plan
#                     or record that a person supplies)
# With no facts at all no row passes and none is not applicable (failed_controls is total_controls there).
# CONTROL_INDEX is the static half: `requirement` lists the finding labels ("requirement" of a violation) that
# belong to the row, `evidence` the input paths the requirement reads, `profile` the BES Cyber System impact
# ratings the module judges the requirement for. Ids and statuses only: no standard text.
# The same block is in every nerc_cip section package; only CONTROL_INDEX and _cr_not_applicable differ. It is kept
# local because a package here calls no function of another package (every file loads on its own).

CONTROL_STATUSES := ["pass", "fail", "evidence_missing", "not_attested", "not_applicable"]

CONTROL_INDEX := {
	"R1_1_bcsi_identified": {"requirement": ["R1.1"], "basis": "evidence", "evidence": [["bes_cyber_system_information"]], "profile": ["high", "medium"]},
	"R1_1_categories_addressed": {"requirement": ["R1.1"], "basis": "evidence", "evidence": [["bes_cyber_system_information"]], "profile": ["high", "medium"]},
	"R1_2_protection_program": {"requirement": ["R1.2"], "basis": "attestation", "evidence": [["information_protection"]], "profile": ["high", "medium"]},
	"R1_2_access_controls": {"requirement": ["R1.2"], "basis": "evidence", "evidence": [["information_access"]], "profile": ["high", "medium"]},
	"R1_2_need_to_know": {"requirement": ["R1.2"], "basis": "evidence", "evidence": [["bcsi_access_list"]], "profile": ["high", "medium"]},
	"R1_2_access_reviewed": {"requirement": ["R1.2"], "basis": "evidence", "evidence": [["bcsi_access_list"]], "profile": ["high", "medium"]},
	"R1_2_storage_protected": {"requirement": ["R1.2"], "basis": "evidence", "evidence": [["bcsi_storage"]], "profile": ["high", "medium"]},
	"R1_2_electronic_access_controlled": {"requirement": ["R1.2"], "basis": "evidence", "evidence": [["bcsi_storage"]], "profile": ["high", "medium"]},
	"R1_2_physical_access_controlled": {"requirement": ["R1.2"], "basis": "evidence", "evidence": [["bcsi_storage"]], "profile": ["high", "medium"]},
	"R1_2_transmission_protected": {"requirement": ["R1.2"], "basis": "evidence", "evidence": [["bcsi_transmissions"]], "profile": ["high", "medium"]},
	"R1_2_third_party_agreements": {"requirement": ["R1.2"], "basis": "evidence", "evidence": [["bcsi_third_party_sharing"]], "profile": ["high", "medium"]},
	"R2_1_redeployment_bcsi_cleared": {"requirement": ["R2.1"], "basis": "evidence", "evidence": [["system_redeployments"]], "profile": ["high", "medium"]},
	"R2_2_disposal_procedures": {"requirement": ["R2.2"], "basis": "attestation", "evidence": [["information_disposal"]], "profile": ["high", "medium"]},
	"R2_2_media_sanitization": {"requirement": ["R2.2"], "basis": "evidence", "evidence": [["media_disposals"]], "profile": ["high", "medium"]},
}

# The keys not_applicable_controls counts.
_cr_not_applicable := {k | some k, _ in _scored_requirements; k in _not_applicable}

# ---- shared block (identical in every nerc_cip section package) ----

# Rows with an input path that was not supplied. Iterating the literal table here (not a path passed to a helper)
# lets scripts/input_refs.py see exactly which paths are read.
_cr_evidence_missing contains k if {
	some k, e in CONTROL_INDEX
	some path in e.evidence
	object.get(input, path, null) == null
}

_cr_unmet(k) := "fail" if {
	_facts_supplied
	not k in _cr_evidence_missing
} else := "not_attested" if {
	CONTROL_INDEX[k].basis == "attestation"
} else := "evidence_missing"

_cr_status(k) := "not_applicable" if {
	_facts_supplied
	k in _cr_not_applicable
} else := "pass" if {
	_facts_supplied
	_scored_requirements[k] == true
} else := _cr_unmet(k)

# Findings grouped by label once. A row that did not pass lists the findings filed under its labels (two rows that
# share a label both list them); a row that passed or does not apply lists none.
_cr_findings_by_label[label] contains v if {
	some v in report.violations
	label := v.requirement
}

_cr_row_findings(k, s) := [] if {
	s in {"pass", "not_applicable"}
} else := sort([v | some label in CONTROL_INDEX[k].requirement; some v in object.get(_cr_findings_by_label, label, set())])

control_results := [r |
	some k in sort(object.keys(_scored_requirements))
	e := CONTROL_INDEX[k]
	s := _cr_status(k)
	r := {
		"id": sprintf("%s %s", [report.standard, k]),
		"key": k,
		"standard": report.standard,
		"requirement": e.requirement,
		"status": s,
		"basis": e.basis,
		"in_scope": s != "not_applicable",
		"profile": e.profile,
		"evidence": [concat(".", path) | some path in e.evidence],
		"findings": _cr_row_findings(k, s),
	}
]

control_result_counts := {s: n |
	some s in CONTROL_STATUSES
	n := count([r | some r in control_results; r.status == s])
}
