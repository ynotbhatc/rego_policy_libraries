package nerc_cip.cip_008_test

import rego.v1

import data.nerc_cip.cip_008 as c

# Every rule that gates `compliant` has a matching violation (decisions 2026-10-19). Each scenario below is tied to
# the stable parts of that violation, not to its wording: the fact rule is false on the crafted input, and making
# that one fact true removes exactly one violation, which carries the expected standard, requirement and severity
# and a non-empty description and remediation. A missing violation, a violation filed under another requirement or
# severity, or one that does not answer to the fact fails the test; a change of wording does not.

_stable(v, requirement, severity) if {
	v.standard == "CIP-008"
	v.requirement == requirement
	v.severity == severity
	is_string(v.description)
	count(v.description) > 0
	is_string(v.remediation)
	count(v.remediation) > 0
}

test_incident_classification_process_has_violation if {
	inp := {}
	not c.incident_classification_process with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.incident_classification_process as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.2", "medium")
}

test_plan_communicated_to_personnel_has_violation if {
	inp := {}
	not c.plan_communicated_to_personnel with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.plan_communicated_to_personnel as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R3.1", "medium")
}

test_incident_response_test_documented_has_violation if {
	inp := {}
	not c.incident_response_test_documented with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.incident_response_test_documented as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R2.1", "medium")
}

test_lessons_learned_incorporated_has_violation if {
	inp := {}
	not c.lessons_learned_incorporated with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.lessons_learned_incorporated as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R3.1", "medium")
}

test_reportable_incident_identification_has_violation if {
	inp := {}
	not c.reportable_incident_identification with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.reportable_incident_identification as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.2", "medium")
}
