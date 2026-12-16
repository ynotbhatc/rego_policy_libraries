package nerc_cip.cip_011_test

import rego.v1

import data.nerc_cip.cip_011 as c

# Every rule that gates `compliant` has a matching violation (decisions 2026-10-19). Each scenario below is tied to
# the stable parts of that violation, not to its wording: the fact rule is false on the crafted input, and making
# that one fact true removes exactly one violation, which carries the expected standard, requirement and severity
# and a non-empty description and remediation. A missing violation, a violation filed under another requirement or
# severity, or one that does not answer to the fact fails the test; a change of wording does not.

_stable(v, requirement, severity) if {
	v.standard == "CIP-011"
	v.requirement == requirement
	v.severity == severity
	is_string(v.description)
	count(v.description) > 0
	is_string(v.remediation)
	count(v.remediation) > 0
}

test_bcsi_categories_addressed_has_violation if {
	inp := {}
	not c.bcsi_categories_addressed with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.bcsi_categories_addressed as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.1", "medium")
}

test_bcsi_access_need_to_know_has_violation if {
	inp := {}
	not c.bcsi_access_need_to_know with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.bcsi_access_need_to_know as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.2", "medium")
}

test_bcsi_electronic_access_controlled_has_violation if {
	inp := {}
	not c.bcsi_electronic_access_controlled with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.bcsi_electronic_access_controlled as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.2", "medium")
}

test_bcsi_physical_access_controlled_has_violation if {
	inp := {}
	not c.bcsi_physical_access_controlled with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.bcsi_physical_access_controlled as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.2", "medium")
}

test_media_sanitization_verified_has_violation if {
	inp := {}
	not c.media_sanitization_verified with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.media_sanitization_verified as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R2.2", "medium")
}
