# METADATA
# title: "NERC CIP (Critical Infrastructure Protection) Standards Implementation"
# custom:
#   class: ot
#   framework: nerc_cip
#   source: nerc
#   domains: [ot, energy, bulk-electric]
#   coverage:
#     checks: 0
#     cited: 0
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.4.2
package nerc.cip.simplified

import rego.v1

# NERC CIP (Critical Infrastructure Protection) Standards Implementation
# Simplified version for demonstration and testing
# Covers CIP-002 to CIP-006 only (five checks; nerc_cip_compliant says nothing about CIP-007 to CIP-015). A
# demonstration module, not wired to an entry point: the product evaluates NERC CIP through nerc_cip_main.

# Evidence shapes (audit 2026-11-28 M5): a record list must be a list; count() of a string
# is its length and iterating a string checks nothing, so "false" passed as evidence.
_list(path) := v if {
	v := object.get(input, path, null)
	is_array(v)
}

else := []

_nonempty_list(path) if count(_list(path)) > 0

# Absent (or null) is "not supplied"; false, a string or a number is not absence.
_absent(key) if object.get(input, key, null) == null

_nonempty_string(v) if {
	is_string(v)
	v != ""
}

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

# A verdict is false, not undefined, when it is not met.
default bes_cyber_system_categorization_compliant := false

default cyber_security_organization_compliant := false

default electronic_security_perimeter_compliant := false

default nerc_cip_compliant := false

default personnel_risk_assessment_compliant := false

default physical_security_compliant := false

# Main NERC CIP compliance evaluation
nerc_cip_compliant if {
	bes_cyber_system_categorization_compliant # CIP-002
	cyber_security_organization_compliant # CIP-003
	personnel_risk_assessment_compliant # CIP-004
	electronic_security_perimeter_compliant # CIP-005
	physical_security_compliant # CIP-006
}

# CIP-002: BES Cyber System Categorization
bes_cyber_system_categorization_compliant if {
	all_bes_cyber_systems_identified
	all_bes_cyber_systems_categorized
	categorization_criteria_documented
}

all_bes_cyber_systems_identified if {
	_nonempty_list(["bes_cyber_systems"])
	every system in input.bes_cyber_systems {
		_nonempty_string(system.system_id)
		_nonempty_string(system.system_name)
	}
}

all_bes_cyber_systems_categorized if {
	_nonempty_list(["bes_cyber_systems"])
	every system in input.bes_cyber_systems {
		_rating(system) in ["high", "medium", "low"]
	}
}

categorization_criteria_documented if {
	input.categorization_documentation.criteria_defined == true
	input.categorization_documentation.methodology_documented == true
	input.categorization_documentation.rationale_provided == true
}

# CIP-003: Cyber Security Organization
cyber_security_organization_compliant if {
	cybersecurity_leadership_designated
	cybersecurity_policies_established
}

cybersecurity_leadership_designated if {
	input.cybersecurity_organization.senior_manager.designated == true
	input.cybersecurity_organization.senior_manager.authority_documented == true
	input.cybersecurity_organization.senior_manager.responsibilities_defined == true
}

cybersecurity_policies_established if {
	input.cybersecurity_organization.policies.documented == true
	input.cybersecurity_organization.policies.approved == true
}

# CIP-004: Personnel & Training
personnel_risk_assessment_compliant if {
	personnel_records_present
	personnel_with_access_have_assessments
	cybersecurity_training_completed
}

# Evidence: a high/medium-impact BES system requires personnel records.
personnel_records_present if _nonempty_list(["personnel"])

personnel_records_present if {
	not has_high_medium_systems
	_absent("personnel")
}

personnel_records_present if {
	not has_high_medium_systems
	is_array(input.personnel)
}

# Whom the two checks below judge is decided by access_level: a record that cannot be read, or states none, may be a
# person with access.
_access_levels_stated if {
	every person in _list(["personnel"]) {
		_access_level_stated(person)
	}
}

_access_level_stated(person) if _key(person.access_level) in (_access_levels | _no_access_levels)

# The words are compared without letter case, blanks and hyphens; another word is no statement (as in CIP-004).
_key(v) := replace(replace(lower(trim_space(v)), " ", "_"), "-", "_") if is_string(v)

_access_levels := {"authorized_electronic_access", "authorized_unescorted_physical_access", "authorized_cyber_asset_access"}

_no_access_levels := {"none", "no_access", "escorted", "escorted_physical_access", "visitor"}

# a person who has left holds no access to judge (as in CIP-004)
_access_level_stated(person) if {
	not "access_level" in object.keys(person)
	_key(person.employment_status) in {"terminated", "resigned", "retired", "separated", "departed"}
}

personnel_with_access_have_assessments if {
	personnel_records_present
	_access_levels_stated
	violations := [person |
		person := input.personnel[_]
		_key(person.access_level) in _access_levels
		not person.risk_assessment.completed == true
	]
	count(violations) == 0
}

cybersecurity_training_completed if {
	personnel_records_present
	_access_levels_stated
	violations := [person |
		person := input.personnel[_]
		_key(person.access_level) in {"authorized_electronic_access", "authorized_cyber_asset_access"}
		not person.cybersecurity_training.completed == true
	]
	count(violations) == 0
}

# CIP-005: Electronic Security Perimeters
electronic_security_perimeter_compliant if {
	electronic_security_perimeters_documented
	electronic_access_points_controlled
}

# High/medium-impact systems drive the perimeter, access-point, physical-control
# and personnel evidence requirements. Absence of those records is a finding.
high_medium_systems := [system |
	some system in _list(["bes_cyber_systems"])
	_rating(system) in ["high", "medium"]
]

# An inventory that is not a usable list cannot rule high/medium systems out.
has_high_medium_systems if count(high_medium_systems) > 0

# nor can a system without a readable rating
has_high_medium_systems if {
	some system in _list(["bes_cyber_systems"])
	not _rating(system) in {"high", "medium", "low"}
}

has_high_medium_systems if not _nonempty_list(["bes_cyber_systems"])

esp_documented(system_id) if {
	input.electronic_security_perimeters[system_id].documented == true
}

psp_defined(system_id) if {
	input.physical_security_perimeters[system_id].boundary_defined == true
}

electronic_security_perimeters_documented if {
	violations := [system |
		some system in high_medium_systems
		not esp_documented(object.get(system, "system_id", ""))
	]
	count(violations) == 0
}

electronic_access_points_controlled if {
	_nonempty_list(["electronic_access_points"]) # evidence missing otherwise
	violations := [eap |
		eap := input.electronic_access_points[_]
		not eap.access_control.enabled == true
	]
	count(violations) == 0
	violations2 := [eap |
		eap := input.electronic_access_points[_]
		not eap.monitoring.enabled == true
	]
	count(violations2) == 0
}

electronic_access_points_controlled if {
	not has_high_medium_systems
	_absent("electronic_access_points")
}

# CIP-006: Physical Security
physical_security_compliant if {
	physical_security_perimeters_defined
	physical_access_controls_implemented
}

physical_security_perimeters_defined if {
	violations := [system |
		some system in high_medium_systems
		not psp_defined(object.get(system, "system_id", ""))
	]
	count(violations) == 0
}

physical_access_controls_implemented if {
	_nonempty_list(["physical_access_controls"]) # evidence missing otherwise
	violations := [control |
		control := input.physical_access_controls[_]
		not control.authentication_required == true
	]
	count(violations) == 0
	violations2 := [control |
		control := input.physical_access_controls[_]
		not control.monitoring_enabled == true
	]
	count(violations2) == 0
}

physical_access_controls_implemented if {
	not has_high_medium_systems
	_absent("physical_access_controls")
}

# NERC CIP Compliance Scoring
nerc_cip_compliance_score := score if {
	total_checks := 5
	passed_checks := count([check |
		checks := [
			bes_cyber_system_categorization_compliant,
			cyber_security_organization_compliant,
			personnel_risk_assessment_compliant,
			electronic_security_perimeter_compliant,
			physical_security_compliant,
		]
		check := checks[_]
		check == true
	])
	score := (passed_checks * 100) / total_checks
}

# NERC CIP Violations
nerc_cip_violations := violations if {
	categorization_violations := [violation |
		not bes_cyber_system_categorization_compliant
		violation := {
			"standard": "CIP-002",
			"requirement": "BES Cyber System Categorization",
			"severity": "high",
			"description": "BES Cyber Systems not properly categorized",
			"remediation": "Complete categorization of all BES Cyber Systems",
		}
	]

	organization_violations := [violation |
		not cyber_security_organization_compliant
		violation := {
			"standard": "CIP-003",
			"requirement": "Cyber Security Organization",
			"severity": "high",
			"description": "Cybersecurity organization not properly established",
			"remediation": "Establish cybersecurity leadership and policies",
		}
	]

	personnel_violations := [violation |
		not personnel_risk_assessment_compliant
		violation := {
			"standard": "CIP-004",
			"requirement": "Personnel Risk Assessment",
			"severity": "high",
			"description": "Personnel risk assessments not current",
			"remediation": "Complete risk assessments and training for all personnel",
		}
	]

	esp_violations := [violation |
		not electronic_security_perimeter_compliant
		violation := {
			"standard": "CIP-005",
			"requirement": "Electronic Security Perimeters",
			"severity": "critical",
			"description": "Electronic Security Perimeters not properly implemented",
			"remediation": "Document and implement Electronic Security Perimeters",
		}
	]

	physical_violations := [violation |
		not physical_security_compliant
		violation := {
			"standard": "CIP-006",
			"requirement": "Physical Security",
			"severity": "high",
			"description": "Physical security controls not properly implemented",
			"remediation": "Implement physical security perimeters and controls",
		}
	]

	violations := array.concat(categorization_violations, array.concat(organization_violations, array.concat(personnel_violations, array.concat(esp_violations, physical_violations))))
}

# Compliance Level Determination
nerc_cip_compliance_level := "COMPLIANT" if {
	is_number(nerc_cip_compliance_score)
	nerc_cip_compliance_score >= 95
}

nerc_cip_compliance_level := "SUBSTANTIALLY_COMPLIANT" if {
	is_number(nerc_cip_compliance_score)
	nerc_cip_compliance_score >= 85
	nerc_cip_compliance_score < 95
}

nerc_cip_compliance_level := "PARTIALLY_COMPLIANT" if {
	is_number(nerc_cip_compliance_score)
	nerc_cip_compliance_score >= 70
	nerc_cip_compliance_score < 85
}

nerc_cip_compliance_level := "NON_COMPLIANT" if {
	is_number(nerc_cip_compliance_score)
	nerc_cip_compliance_score < 70
}

# Simple Assessment Test
nerc_cip_simple_test := {
	"score": nerc_cip_compliance_score,
	"level": nerc_cip_compliance_level,
}

# Detailed Assessment Report
nerc_cip_assessment := {
	"compliance_score": nerc_cip_compliance_score,
	"compliance_level": nerc_cip_compliance_level,
}

# Policy Metadata
nerc_cip_metadata := {
	"policy_name": "NERC CIP Critical Infrastructure Protection Standards",
	"version": "1.0",
	"effective_date": "2024-01-01",
	"last_updated": "2025-01-06",
	"policy_owner": "Chief Information Security Officer",
	"regulatory_authority": "North American Electric Reliability Corporation (NERC)",
	"applicable_standards": ["CIP-002", "CIP-003", "CIP-004", "CIP-005", "CIP-006"],
	"enforcement_level": "mandatory",
	"penalties": "Financial penalties up to $1M per day per violation",
	"scope": "Bulk Electric System (BES) cyber assets and systems",
}
