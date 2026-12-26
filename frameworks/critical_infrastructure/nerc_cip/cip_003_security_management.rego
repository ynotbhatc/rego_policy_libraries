# METADATA
# title: "CIP-003-9: Security Management Controls"
# custom:
#   class: ot
#   framework: nerc_cip
#   source: nerc
#   domains: [ot, energy, bulk-electric]
#   coverage:
#     checks: 33
#     cited: 10
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package nerc_cip.cip_003

import rego.v1

# fail-closed: these booleans are referenced by the report and must be false, not undefined, without facts
default cip_senior_manager_designated := false

default cybersecurity_policies_established := false

default delegation_documented := false

default information_sharing_plan_exists := false

default low_impact_plan_implemented := false

default low_impact_plan_reviewed := false

default low_impact_policy_areas_covered := false

default low_impact_vendor_remote_access_controlled := false

default policy_review_current := false

default removable_media_controls := false

default required_policy_areas_covered := false

default transient_asset_security_controls := false

default transient_cyber_asset_policy := false

# CIP-003-9: Security Management Controls
# Requirement: Specify consistent and sustainable security management controls
# that establish responsibility and accountability for the protection of
# BES Cyber Systems.
#
# NERC Standards Reference: CIP-003-9 (FERC Docket No. RD23-3-000; mandatory and
# enforceable in the United States from 2026-04-01, replacing CIP-003-8).
# Source: https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-003-9.pdf
#
# The standard has four requirements:
#   R1  cyber security policies, reviewed and approved by the CIP Senior Manager
#       at least once every 15 calendar months (Part 1.1 high/medium impact
#       topics 1.1.1-1.1.9, Part 1.2 low impact topics 1.2.1-1.2.7)
#   R2  cyber security plan(s) for low impact BES Cyber Systems that include the
#       sections of Attachment 1 (Sections 1-6)
#   R3  identify a CIP Senior Manager by name
#   R4  documented delegation of authority, unless no delegations are used
#
# New in version 9 (vendor electronic remote access for low impact):
#   R1 Part 1.2.6           policy topic "Vendor electronic remote access security controls"
#   Attachment 1 Section 6  methods to determine (6.1) and disable (6.2) vendor
#                           electronic remote access, and to detect known or
#                           suspected malicious communications over it (6.3)
#
# Not implemented: R3 "document any change [of CIP Senior Manager] within 30
# calendar days"; Attachment 1 Section 3.2 (Dial-up Connectivity authentication)
# and Sections 4.1-4.6 as separate checks (Section 4 is one boolean).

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

# Why a dated record cannot be used: "future", or "missing" when it is absent,
# of the wrong type or not RFC 3339. Undefined for a usable date.
date_problem(v) := "future" if date_ns(v) > now_ns

date_problem(v) := "missing" if not date_ns(v)

# -----------------------------------------------------------------------------
# Applicability
# -----------------------------------------------------------------------------

# R1 Part 1.1 applies to high and medium impact BES Cyber Systems "if any", R1
# Part 1.2 and R2 to assets containing low impact BES Cyber Systems "if any".
# Only a collected inventory can show that a class is absent: without one, every
# part applies.
# An inventory row whose impact_categorization is absent or not one of high / medium / low shows neither class
# absent (CIP-002 reports the row); with such a row every part applies, as with no inventory.
# The impact rating of a row, under the key impact_categorization or impact_level: the CIP modules read the first and
# nerc_cip.main the second, so an inventory written for one was read as unrated by the other. Two different ratings
# in one row (letter case and blanks apart), or one that is null, are no rating (null): the row is judged as in scope and reported by CIP-002.
_rating(row) := r if {
	stated := {_rating_word(row[k]) | some k in ["impact_categorization", "impact_level"]}
	count(stated) == 1
	some r in stated
} else := null

_rating_word(v) := lower(trim_space(v)) if {
	is_string(v)
} else := null

inventory_present if {
	is_array(input.bes_cyber_systems)
	count(input.bes_cyber_systems) > 0
	every s in input.bes_cyber_systems {
		_rating(s) in {"high", "medium", "low"}
	}
}

low_impact_systems_absent if {
	inventory_present
	count([s | some s in input.bes_cyber_systems; _rating(s) == "low"]) == 0
}

high_medium_systems_absent if {
	inventory_present
	count([s | some s in input.bes_cyber_systems; _rating(s) in {"high", "medium"}]) == 0
}

# =============================================================================
# R1: Cyber Security Policies
# =============================================================================

# R1 - Review and obtain CIP Senior Manager approval at least once every 15
# calendar months for one or more documented cyber security policies

cybersecurity_policies_established if {
	input.cybersecurity_policies.documented == true
	input.cybersecurity_policies.approved == true
	input.cybersecurity_policies.cip_senior_manager_approved == true
}

# R1.1 - Topics for high impact and medium impact BES Cyber Systems, if any
high_medium_policy_areas := {
	"personnel_and_training": "1.1.1",
	"electronic_security_perimeters": "1.1.2",
	"physical_security": "1.1.3",
	"systems_security_management": "1.1.4",
	"incident_response": "1.1.5",
	"recovery_plans": "1.1.6",
	"configuration_management": "1.1.7",
	"information_protection": "1.1.8",
	"cip_exceptional_circumstances": "1.1.9",
}

missing_high_medium_policy_areas contains area if {
	not high_medium_systems_absent
	some area, _ in high_medium_policy_areas
	not input.cybersecurity_policies.areas[area] == true
}

required_policy_areas_covered if count(missing_high_medium_policy_areas) == 0

# R1.2 - Topics for assets containing low impact BES Cyber Systems, if any.
# 1.2.6 (vendor electronic remote access security controls) is new in CIP-003-9.
low_impact_policy_areas := {
	"cyber_security_awareness": "1.2.1",
	"physical_security_controls": "1.2.2",
	"electronic_access_controls": "1.2.3",
	"cyber_security_incident_response": "1.2.4",
	"transient_cyber_assets_and_removable_media": "1.2.5",
	"vendor_electronic_remote_access": "1.2.6",
	"cip_exceptional_circumstances": "1.2.7",
}

missing_low_impact_policy_areas contains area if {
	not low_impact_systems_absent
	some area, _ in low_impact_policy_areas
	not input.cybersecurity_policies.low_impact_areas[area] == true
}

low_impact_policy_areas_covered if count(missing_low_impact_policy_areas) == 0

# R1 - Policies reviewed (and approved) within 15 calendar months
policy_review_current if {
	age_days(input.cybersecurity_policies.last_review_date) <= 455
}

# =============================================================================
# R2: Cyber Security Plan(s) for Low Impact BES Cyber Systems (Attachment 1)
# =============================================================================

# R2 - Implement one or more documented cyber security plan(s) that include the
# sections in Attachment 1. Required only when at least one asset contains a low
# impact BES Cyber System; no inventory is not "no low impact systems".

low_impact_plan_implemented if {
	low_impact_systems_absent
} else if {
	input.low_impact_plan.documented == true
	input.low_impact_plan.approved == true
	input.low_impact_plan.cyber_security_awareness == true # Attachment 1 Section 1
	input.low_impact_plan.physical_security_controls == true # Section 2
	input.low_impact_plan.electronic_access_controls == true # Section 3
	input.low_impact_plan.cyber_security_incident_response == true # Section 4
	input.low_impact_plan.transient_cyber_asset_controls == true # Section 5
}

# CIP-003-9 sets no review interval for the R2 plan itself (the 15 calendar month
# cycle is R1, for the policies). This is kept as a supporting check under R2: a
# plan that nobody has looked at for 15 months is weak evidence of implementation.
low_impact_plan_reviewed if {
	low_impact_systems_absent
} else if {
	age_days(input.low_impact_plan.last_review_date) <= 455
}

# Attachment 1 Section 5 - Transient Cyber Asset and Removable Media malicious
# code risk mitigation for low impact BES Cyber Systems. (Transient Cyber Assets
# used with high and medium impact systems are CIP-010 R4, not CIP-003.)

transient_cyber_asset_policy if {
	low_impact_systems_absent
} else if {
	input.transient_cyber_assets.policy_documented == true
	input.transient_cyber_assets.asset_management.inventory_maintained == true
	input.transient_cyber_assets.asset_management.authorization_required == true
}

# Section 5.1 / 5.2 - methods to mitigate the introduction of malicious code
transient_asset_security_controls if {
	low_impact_systems_absent
} else if {
	input.transient_cyber_assets.controls.malicious_code_prevention == true
	input.transient_cyber_assets.controls.security_patches.applied == true
	input.transient_cyber_assets.controls.security_patches.documented == true
}

# Section 5.3 - Removable Media: detect malicious code and mitigate before use
removable_media_controls if {
	low_impact_systems_absent
} else if {
	input.removable_media.policy_documented == true
	input.removable_media.authorization_required == true
	input.removable_media.scanning_before_use == true
	input.removable_media.encryption_when_applicable == true
}

# Attachment 1 Section 6 - Vendor Electronic Remote Access Security Controls
# (new in CIP-003-9). Applies to assets containing low impact BES Cyber Systems
# that allow vendor electronic remote access. Not allowing it must be stated:
# `allowed: false`. An absent statement is evidence missing, not an exemption.
vendor_remote_access_methods := {
	"determine_method": "6.1",
	"disable_method": "6.2",
	"malicious_communications_detection": "6.3",
}

low_impact_vendor_remote_access_controlled if {
	low_impact_systems_absent
} else if {
	input.low_impact_plan.vendor_electronic_remote_access.allowed == false
} else if {
	input.low_impact_plan.vendor_electronic_remote_access.allowed == true
	count(missing_vendor_remote_access_methods) == 0
}

missing_vendor_remote_access_methods contains method if {
	some method, _ in vendor_remote_access_methods
	not input.low_impact_plan.vendor_electronic_remote_access[method] == true
}

vendor_remote_access_undeclared if {
	not low_impact_systems_absent
	not is_boolean(object.get(input, ["low_impact_plan", "vendor_electronic_remote_access", "allowed"], null))
}

# =============================================================================
# R3: CIP Senior Manager
# =============================================================================

# R3 - Identify a CIP Senior Manager by name

cip_senior_manager_designated if {
	input.cybersecurity_organization.senior_manager.designated == true
	_named(input.cybersecurity_organization.senior_manager.name)
	_named(input.cybersecurity_organization.senior_manager.title)
	input.cybersecurity_organization.senior_manager.authority_documented == true
	input.cybersecurity_organization.senior_manager.responsibilities_defined == true
	input.cybersecurity_organization.senior_manager.accountability_documented == true
}

# A name is a text that is not blank: a bare reference is true for null and for "".
_named(v) if {
	is_string(v)
	not lower(trim_space(v)) in {"", "true", "false", "null"}
}

# =============================================================================
# R4: Delegation of Authority
# =============================================================================

# R4 - Implement a documented process to delegate authority, unless no
# delegations are used. "No delegations" must be stated: delegated_authority
# false, or delegated_authority.exists false. An absent key is evidence missing.

delegation_documented if {
	input.cybersecurity_organization.delegated_authority == false
}

delegation_documented if {
	input.cybersecurity_organization.delegated_authority.exists == false
}

delegation_documented if {
	input.cybersecurity_organization.delegated_authority.exists == true
	input.cybersecurity_organization.delegated_authority.documented == true
	input.cybersecurity_organization.delegated_authority.current == true
	input.cybersecurity_organization.delegated_authority.delegate_name
	input.cybersecurity_organization.delegated_authority.scope_defined == true
}

delegation_undeclared if {
	object.get(input, ["cybersecurity_organization", "delegated_authority"], null) == null
}

# =============================================================================
# Advisory (not a CIP-003-9 requirement)
# =============================================================================

# Information sharing plan with NERC and Regional Entity contacts. CIP-003-9 has
# no such requirement (earlier releases of this module labelled it "R5", which
# does not exist). It is reported under `advisory` and does not gate `compliant`
# or produce a violation.
information_sharing_plan_exists if {
	input.information_sharing_plan.documented == true
	input.information_sharing_plan.nerc_contact_included == true
	input.information_sharing_plan.regional_entity_contact_included == true
	input.information_sharing_plan.contacts_current == true
	age_days(input.information_sharing_plan.last_review_date) <= 455
}

# =============================================================================
# VIOLATIONS
# =============================================================================

violations contains v if {
	not cybersecurity_policies_established
	v := {
		"standard": "CIP-003",
		"requirement": "R1",
		"severity": "high",
		"description": "Cybersecurity policies not established or not approved by CIP Senior Manager",
		"remediation": "Document cybersecurity policies and obtain CIP Senior Manager approval",
	}
}

violations contains v if {
	some area in missing_high_medium_policy_areas
	part := high_medium_policy_areas[area]
	v := {
		"standard": "CIP-003",
		"requirement": sprintf("R%s", [part]),
		"severity": "high",
		"description": sprintf("Cyber security policies for high and medium impact BES Cyber Systems do not address %s (Part %s)", [area, part]),
		"remediation": sprintf("Address the topic in a documented policy and set cybersecurity_policies.areas.%s", [area]),
	}
}

violations contains v if {
	some area in missing_low_impact_policy_areas
	part := low_impact_policy_areas[area]
	v := {
		"standard": "CIP-003",
		"requirement": sprintf("R%s", [part]),
		"severity": "high",
		"description": sprintf("Cyber security policies for assets containing low impact BES Cyber Systems do not address %s (Part %s)", [area, part]),
		"remediation": sprintf("Address the topic in a documented policy and set cybersecurity_policies.low_impact_areas.%s", [area]),
	}
}

violations contains v if {
	not policy_review_current
	v := {
		"standard": "CIP-003",
		"requirement": "R1",
		"severity": "medium",
		"description": "Cybersecurity policies not reviewed within 15 calendar months",
		"remediation": "Review and obtain CIP Senior Manager re-approval within 15 calendar months",
	}
}

violations contains v if {
	not low_impact_plan_implemented
	v := {
		"standard": "CIP-003",
		"requirement": "R2",
		"severity": "high",
		"description": "Low impact cyber security plan not documented, approved and implemented with the Attachment 1 sections (R2)",
		"remediation": "Document and implement a low impact plan covering Attachment 1 Sections 1-5: awareness, physical security, electronic access, incident response, transient cyber assets",
	}
}

violations contains v if {
	not low_impact_plan_reviewed
	v := {
		"standard": "CIP-003",
		"requirement": "R2",
		"severity": "medium",
		"description": "Low impact cybersecurity plan not reviewed within 15 calendar months (R2 supporting check)",
		"remediation": "Review the low impact plan within 15 calendar months",
	}
}

violations contains v if {
	not transient_cyber_asset_policy
	v := {
		"standard": "CIP-003",
		"requirement": "R2",
		"severity": "high",
		"description": "Transient Cyber Asset policy or asset management not in place (R2, Attachment 1 Section 5)",
		"remediation": "Document the TCA policy, keep an inventory and require authorization",
	}
}

violations contains v if {
	not transient_asset_security_controls
	v := {
		"standard": "CIP-003",
		"requirement": "R2",
		"severity": "high",
		"description": "Transient Cyber Asset security controls (malicious code prevention, patching) not in place (R2, Attachment 1 Sections 5.1-5.2)",
		"remediation": "Apply and document malicious code prevention and security patching for TCAs",
	}
}

violations contains v if {
	not removable_media_controls
	v := {
		"standard": "CIP-003",
		"requirement": "R2",
		"severity": "high",
		"description": "Removable media controls (authorization, scanning before use, encryption) not in place (R2, Attachment 1 Section 5.3)",
		"remediation": "Document and enforce removable media authorization, scanning before use and encryption",
	}
}

violations contains v if {
	vendor_remote_access_undeclared
	v := {
		"standard": "CIP-003",
		"requirement": "R2",
		"severity": "high",
		"description": "evidence missing — input.low_impact_plan.vendor_electronic_remote_access.allowed not declared (R2, Attachment 1 Section 6)",
		"remediation": "Declare whether assets containing low impact BES Cyber Systems allow vendor electronic remote access (true or false)",
	}
}

violations contains v if {
	not low_impact_systems_absent
	input.low_impact_plan.vendor_electronic_remote_access.allowed == true
	some method in missing_vendor_remote_access_methods
	section := vendor_remote_access_methods[method]
	v := {
		"standard": "CIP-003",
		"requirement": "R2",
		"severity": "high",
		"description": sprintf("Vendor electronic remote access to low impact BES Cyber Systems is allowed but %s is not in place (R2, Attachment 1 Section %s)", [method, section]),
		"remediation": "Implement methods to determine and to disable vendor electronic remote access, and to detect known or suspected inbound and outbound malicious communications over it",
	}
}

violations contains v if {
	not cip_senior_manager_designated
	v := {
		"standard": "CIP-003",
		"requirement": "R3",
		"severity": "critical",
		"description": "CIP Senior Manager not identified by name with documented authority",
		"remediation": "Identify the CIP Senior Manager by name with documented authority and defined responsibilities",
	}
}

violations contains v if {
	delegation_undeclared
	v := {
		"standard": "CIP-003",
		"requirement": "R4",
		"severity": "medium",
		"description": "evidence missing — input.cybersecurity_organization.delegated_authority not declared (R4)",
		"remediation": "Describe the delegation of authority, or set delegated_authority to false when no delegations are used",
	}
}

violations contains v if {
	not delegation_undeclared
	not delegation_documented
	v := {
		"standard": "CIP-003",
		"requirement": "R4",
		"severity": "medium",
		"description": "Delegation of CIP Senior Manager authority not documented, not current or without a named delegate and scope (R4)",
		"remediation": "Document each delegation with the name or title of the delegate, the actions delegated and the date, approved by the CIP Senior Manager",
	}
}

# Dated evidence the recency checks read.
dated_evidence contains {
	"requirement": "R1",
	"path": "cybersecurity_policies.last_review_date",
	"value": object.get(input, ["cybersecurity_policies", "last_review_date"], null),
}

dated_evidence contains {
	"requirement": "R2",
	"path": "low_impact_plan.last_review_date",
	"value": object.get(input, ["low_impact_plan", "last_review_date"], null),
} if {
	not low_impact_systems_absent
}

# A dated record that is absent, not a date, or later than the evaluation time
# gets its own finding, so missing evidence is not reported as "overdue" and a
# future date is never read as a completed activity.
violations contains v if {
	some e in dated_evidence
	date_problem(e.value) == "missing"
	v := {
		"standard": "CIP-003",
		"requirement": e.requirement,
		"severity": "medium",
		"description": sprintf("evidence missing — input.%s not collected or not an RFC 3339 date", [e.path]),
		"remediation": sprintf("Collect input.%s as an RFC 3339 timestamp", [e.path]),
	}
}

violations contains v if {
	some e in dated_evidence
	date_problem(e.value) == "future"
	v := {
		"standard": "CIP-003",
		"requirement": e.requirement,
		"severity": "high",
		"description": sprintf("input.%s (%v) is later than the evaluation time — a future date is not evidence of a completed activity", [e.path, e.value]),
		"remediation": sprintf("Record in input.%s the date the activity was actually completed", [e.path]),
	}
}

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

default compliant := false

compliant if {
	cybersecurity_policies_established
	required_policy_areas_covered
	low_impact_policy_areas_covered
	policy_review_current
	low_impact_plan_implemented
	low_impact_plan_reviewed
	transient_cyber_asset_policy
	transient_asset_security_controls
	removable_media_controls
	low_impact_vendor_remote_access_controlled
	cip_senior_manager_designated
	delegation_documented
}

report := {
	"standard": "CIP-003-9",
	"title": "Security Management Controls",
	"compliant": compliant,
	"requirements": {
		"R1_policies_established": cybersecurity_policies_established,
		"R1_1_high_medium_policy_areas_covered": required_policy_areas_covered,
		"R1_2_low_impact_policy_areas_covered": low_impact_policy_areas_covered,
		"R1_policy_review_current": policy_review_current,
		"R2_low_impact_plan": low_impact_plan_implemented,
		"R2_low_impact_plan_reviewed": low_impact_plan_reviewed,
		"R2_s5_transient_asset_policy": transient_cyber_asset_policy,
		"R2_s5_transient_asset_controls": transient_asset_security_controls,
		"R2_s5_removable_media_controls": removable_media_controls,
		"R2_s6_vendor_remote_access": low_impact_vendor_remote_access_controlled,
		"R3_cip_senior_manager": cip_senior_manager_designated,
		"R4_delegation_documented": delegation_documented,
	},
	"advisory": {"information_sharing_plan": information_sharing_plan_exists},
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

# R1 Part 1.1 is for high and medium impact, R1 Part 1.2 and R2 for low impact BES Cyber Systems "if any". When the
# collected inventory shows the class is absent the requirement was not assessed: it is not applicable, not passed.
_not_applicable contains "R1_1_high_medium_policy_areas_covered" if high_medium_systems_absent

_not_applicable contains k if {
	low_impact_systems_absent
	some k in [
		"R1_2_low_impact_policy_areas_covered", "R2_low_impact_plan", "R2_low_impact_plan_reviewed",
		"R2_s5_transient_asset_policy", "R2_s5_transient_asset_controls", "R2_s5_removable_media_controls",
		"R2_s6_vendor_remote_access",
	]
}

not_applicable_controls := count([k | some k, ok in _scored_requirements; ok == true; k in _not_applicable])

_requirements_not_met := count([k | some k, ok in _scored_requirements; ok != true])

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
not_implemented := [
	"R3 (document a change of the CIP Senior Manager within 30 calendar days)",
	"R2 Attachment 1 Section 3.2 (Dial-up Connectivity authentication)",
]

compliance_report := object.union(report, {
	"not_implemented": not_implemented,
	"total_controls": total_controls,
	"failed_controls": failed_controls,
	"not_applicable_controls": not_applicable_controls,
	"passed_controls": (total_controls - failed_controls) - not_applicable_controls,
	"control_results": control_results,
	"control_result_counts": control_result_counts,
})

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
	"R1_policies_established": {"requirement": ["R1"], "basis": "attestation", "evidence": [["cybersecurity_policies"]], "profile": ["high", "medium", "low"]},
	"R1_1_high_medium_policy_areas_covered": {"requirement": ["R1.1.1", "R1.1.2", "R1.1.3", "R1.1.4", "R1.1.5", "R1.1.6", "R1.1.7", "R1.1.8", "R1.1.9"], "basis": "attestation", "evidence": [["cybersecurity_policies", "areas"]], "profile": ["high", "medium"]},
	"R1_2_low_impact_policy_areas_covered": {"requirement": ["R1.2.1", "R1.2.2", "R1.2.3", "R1.2.4", "R1.2.5", "R1.2.6", "R1.2.7"], "basis": "attestation", "evidence": [["cybersecurity_policies", "low_impact_areas"]], "profile": ["low"]},
	"R1_policy_review_current": {"requirement": ["R1"], "basis": "evidence", "evidence": [["cybersecurity_policies", "last_review_date"]], "profile": ["high", "medium", "low"]},
	"R2_low_impact_plan": {"requirement": ["R2"], "basis": "attestation", "evidence": [["low_impact_plan"]], "profile": ["low"]},
	"R2_low_impact_plan_reviewed": {"requirement": ["R2"], "basis": "evidence", "evidence": [["low_impact_plan", "last_review_date"]], "profile": ["low"]},
	"R2_s5_transient_asset_policy": {"requirement": ["R2"], "basis": "attestation", "evidence": [["transient_cyber_assets"]], "profile": ["low"]},
	"R2_s5_transient_asset_controls": {"requirement": ["R2"], "basis": "evidence", "evidence": [["transient_cyber_assets"]], "profile": ["low"]},
	"R2_s5_removable_media_controls": {"requirement": ["R2"], "basis": "evidence", "evidence": [["removable_media"]], "profile": ["low"]},
	"R2_s6_vendor_remote_access": {"requirement": ["R2"], "basis": "evidence", "evidence": [["low_impact_plan", "vendor_electronic_remote_access"]], "profile": ["low"]},
	"R3_cip_senior_manager": {"requirement": ["R3"], "basis": "attestation", "evidence": [["cybersecurity_organization"]], "profile": ["high", "medium", "low"]},
	"R4_delegation_documented": {"requirement": ["R4"], "basis": "attestation", "evidence": [["cybersecurity_organization", "delegated_authority"]], "profile": ["high", "medium", "low"]},
}

# The keys not_applicable_controls counts: in CIP-003 a key is not applicable only when its check is also true
# (failed_controls counts every unmet key, so an unmet key is a failed one here).
_cr_not_applicable := {k | some k, ok in _scored_requirements; ok == true; k in _not_applicable}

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
