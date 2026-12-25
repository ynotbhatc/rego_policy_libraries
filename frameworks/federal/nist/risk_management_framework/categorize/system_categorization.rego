# METADATA
# title: "NIST Risk Management Framework (RMF) - CATEGORIZE Step"
# custom:
#   class: compliance
#   framework: nist_risk_management_framework
#   source: nist
#   domains: [us-federal, security-controls]
#   coverage:
#     checks: 0
#     cited: 0
#     density: unrecognised
#     basis: role
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.4.2
package nist.rmf.categorize

import rego.v1

# NIST Risk Management Framework (RMF) - CATEGORIZE Step
# System Categorization based on FIPS 199 and SP 800-60

# FIPS 199 Security Categories: Confidentiality, Integrity, Availability
# Impact Levels: Low, Moderate, High

# Confidentiality Impact Assessment
confidentiality_impact_low if {
	input.system_categorization.confidentiality.impact_level == "low"
	_stated(input.system_categorization.confidentiality.rationale)
	input.system_categorization.confidentiality.loss_scenario_documented == true
}

confidentiality_impact_moderate if {
	input.system_categorization.confidentiality.impact_level == "moderate"
	_stated(input.system_categorization.confidentiality.rationale)
	input.system_categorization.confidentiality.loss_scenario_documented == true
}

confidentiality_impact_high if {
	input.system_categorization.confidentiality.impact_level == "high"
	_stated(input.system_categorization.confidentiality.rationale)
	input.system_categorization.confidentiality.loss_scenario_documented == true
}

default confidentiality_properly_categorized := false

confidentiality_properly_categorized if {
	confidentiality_impact_low
}

confidentiality_properly_categorized if {
	confidentiality_impact_moderate
}

confidentiality_properly_categorized if {
	confidentiality_impact_high
}

# Integrity Impact Assessment
integrity_impact_low if {
	input.system_categorization.integrity.impact_level == "low"
	_stated(input.system_categorization.integrity.rationale)
	input.system_categorization.integrity.loss_scenario_documented == true
}

integrity_impact_moderate if {
	input.system_categorization.integrity.impact_level == "moderate"
	_stated(input.system_categorization.integrity.rationale)
	input.system_categorization.integrity.loss_scenario_documented == true
}

integrity_impact_high if {
	input.system_categorization.integrity.impact_level == "high"
	_stated(input.system_categorization.integrity.rationale)
	input.system_categorization.integrity.loss_scenario_documented == true
}

default integrity_properly_categorized := false

integrity_properly_categorized if {
	integrity_impact_low
}

integrity_properly_categorized if {
	integrity_impact_moderate
}

integrity_properly_categorized if {
	integrity_impact_high
}

# Availability Impact Assessment
availability_impact_low if {
	input.system_categorization.availability.impact_level == "low"
	_stated(input.system_categorization.availability.rationale)
	input.system_categorization.availability.loss_scenario_documented == true
}

availability_impact_moderate if {
	input.system_categorization.availability.impact_level == "moderate"
	_stated(input.system_categorization.availability.rationale)
	input.system_categorization.availability.loss_scenario_documented == true
}

availability_impact_high if {
	input.system_categorization.availability.impact_level == "high"
	_stated(input.system_categorization.availability.rationale)
	input.system_categorization.availability.loss_scenario_documented == true
}

default availability_properly_categorized := false

availability_properly_categorized if {
	availability_impact_low
}

availability_properly_categorized if {
	availability_impact_moderate
}

availability_properly_categorized if {
	availability_impact_high
}

# Overall System Security Categorization
default overall_system_categorization_valid := false

overall_system_categorization_valid if {
	input.system_categorization.overall_impact_level in ["low", "moderate", "high"]
	input.system_categorization.high_water_mark_applied == true
	input.system_categorization.rationale_documented == true
}

# High-water mark rule: System categorization = highest impact level
default high_water_mark_properly_applied := false

high_water_mark_properly_applied if {
	input.system_categorization.confidentiality.impact_level == "high"
	input.system_categorization.overall_impact_level == "high"
}

high_water_mark_properly_applied if {
	input.system_categorization.integrity.impact_level == "high"
	input.system_categorization.overall_impact_level == "high"
}

high_water_mark_properly_applied if {
	input.system_categorization.availability.impact_level == "high"
	input.system_categorization.overall_impact_level == "high"
}

high_water_mark_properly_applied if {
	input.system_categorization.confidentiality.impact_level != "high"
	input.system_categorization.integrity.impact_level != "high"
	input.system_categorization.availability.impact_level != "high"

	# If no high impacts, check for moderate
	moderate_impacts = [level |
		level := [
			input.system_categorization.confidentiality.impact_level,
			input.system_categorization.integrity.impact_level,
			input.system_categorization.availability.impact_level,
		][_]
		level == "moderate"
	]
	count(moderate_impacts) > 0
	input.system_categorization.overall_impact_level == "moderate"
}

high_water_mark_properly_applied if {
	input.system_categorization.confidentiality.impact_level == "low"
	input.system_categorization.integrity.impact_level == "low"
	input.system_categorization.availability.impact_level == "low"
	input.system_categorization.overall_impact_level == "low"
}

# Information Types and Impact Assessment
default information_types_identified := false

information_types_identified if {
	_listed(input.system_categorization.information_types)
	every info_type in input.system_categorization.information_types {
		_impact(info_type.confidentiality_impact, {"low", "moderate", "high", "not_applicable", "n/a"})
		_impact(info_type.integrity_impact, {"low", "moderate", "high"})
		_impact(info_type.availability_impact, {"low", "moderate", "high"})
	}
}

# FIPS 199: the impact values are LOW, MODERATE and HIGH; NOT APPLICABLE is allowed only for the confidentiality of an
# information type.
_impact(value, allowed) if {
	is_string(value)
	replace(lower(trim_space(value)), " ", "_") in allowed
}

# System Boundary Definition
default system_boundary_defined := false

system_boundary_defined if {
	input.system_categorization.system_boundary.clearly_defined == true
	input.system_categorization.system_boundary.documented == true
	input.system_categorization.system_boundary.components_identified == true
}

# Categorization Documentation Requirements
default categorization_documentation_complete := false

categorization_documentation_complete if {
	input.system_categorization.documentation.categorization_results_documented == true
	input.system_categorization.documentation.rationale_provided == true
	input.system_categorization.documentation.stakeholder_approval == true
	_stated(input.system_categorization.documentation.review_date)
}

# Information System Owner Responsibilities
default system_owner_responsibilities_met := false

system_owner_responsibilities_met if {
	input.system_categorization.system_owner.identified == true
	input.system_categorization.system_owner.categorization_approved == true
	input.system_categorization.system_owner.responsibilities_documented == true
}

# Senior Agency Information Security Officer (SAISO) Review
default saiso_review_completed := false

saiso_review_completed if {
	input.system_categorization.saiso_review.completed == true
	input.system_categorization.saiso_review.approval_documented == true
	_stated(input.system_categorization.saiso_review.date)
}

# Provisional Authorization Consideration
default provisional_authorization_considered := false

provisional_authorization_considered if {
	input.system_categorization.provisional_authorization.evaluated == true
	input.system_categorization.provisional_authorization.rationale_documented == true
}

provisional_authorization_considered if {
	# Not all systems require provisional authorization
	input.system_categorization.provisional_authorization.not_applicable == true
}

# External Service Dependencies
default external_dependencies_identified := false

# NIST SP 800-53 Rev 5 PL-2a: the plan must "describe the operational environment for the system and any dependencies
# on or connections to other systems or system components". A system may have none, so an empty external_dependencies
# passes only when input.system_categorization.has_external_dependencies is the boolean false.
external_dependencies_identified if {
	_external_dependencies_evidence
	every dependency in input.system_categorization.external_dependencies {
		_text(dependency.service_provider)
		_text(dependency.categorization_level)
		dependency.risk_assessment_completed == true
	}
}

# system_categorization.external_dependencies is evidence only as an array (missing, null or another type is missing
# evidence). Empty passes only when system_categorization.has_external_dependencies is the boolean false; a non-empty
# list with that fact false is a contradiction.
_external_dependencies_evidence if {
	_listed(input.system_categorization.external_dependencies)
	object.get(input.system_categorization, "has_external_dependencies", true) == true
}

_external_dependencies_evidence if {
	input.system_categorization.external_dependencies == []
	_no_external_dependencies_declared
}

_no_external_dependencies_declared if input.system_categorization.has_external_dependencies == false

_text(value) if {
	is_string(value)
	trim_space(value) != ""
}

# Aggregate RMF Categorization compliance
default rmf_categorization_compliant := false

rmf_categorization_compliant if {
	confidentiality_properly_categorized
	integrity_properly_categorized
	availability_properly_categorized
	overall_system_categorization_valid
	high_water_mark_properly_applied
	information_types_identified
	system_boundary_defined
	categorization_documentation_complete
	system_owner_responsibilities_met
	saiso_review_completed
	provisional_authorization_considered
	external_dependencies_identified
}

# Detailed RMF Categorization compliance report. The values are written as qualified refs: these checks are
# folded into RMF tasks C-1..C-3 of nist.rmf.main (see its `legacy` table) and are counted there, once.
rmf_categorization_compliance := {
	"confidentiality_properly_categorized": data.nist.rmf.categorize.confidentiality_properly_categorized,
	"integrity_properly_categorized": data.nist.rmf.categorize.integrity_properly_categorized,
	"availability_properly_categorized": data.nist.rmf.categorize.availability_properly_categorized,
	"overall_system_categorization_valid": data.nist.rmf.categorize.overall_system_categorization_valid,
	"high_water_mark_properly_applied": data.nist.rmf.categorize.high_water_mark_properly_applied,
	"information_types_identified": data.nist.rmf.categorize.information_types_identified,
	"system_boundary_defined": data.nist.rmf.categorize.system_boundary_defined,
	"categorization_documentation_complete": data.nist.rmf.categorize.categorization_documentation_complete,
	"system_owner_responsibilities_met": data.nist.rmf.categorize.system_owner_responsibilities_met,
	"saiso_review_completed": data.nist.rmf.categorize.saiso_review_completed,
	"provisional_authorization_considered": data.nist.rmf.categorize.provisional_authorization_considered,
	"external_dependencies_identified": data.nist.rmf.categorize.external_dependencies_identified,
	"overall_compliant": data.nist.rmf.categorize.rmf_categorization_compliant,
	"system_impact_level": object.get(input, ["system_categorization", "overall_impact_level"], null),
}

# A fact that states something: a text that is not blank, a number, or a list or object that holds at least one such
# value. `x != ""` was true for null, true and [null].
_stated(value) if {
	is_string(value)
	trim_space(value) != ""
}

_stated(value) if is_number(value)

_stated(value) if {
	some entry in value
	not entry in {null, ""}
	not entry in [[], {}]
}

# An evidence list: an array with at least one entry, each entry a text, a number or an object that states something.
# count() alone also accepts a text, an object and [null].
_listed(value) if {
	is_array(value)
	count(value) > 0
	every entry in value {
		_stated(entry)
	}
}
