package nerc_cip.cip_004_test

import rego.v1

import data.nerc_cip.cip_004 as c

# Every rule that gates `compliant` has a matching violation (decisions 2026-10-19). Each scenario below is tied to
# the stable parts of that violation, not to its wording: the fact rule is false on the crafted input, and making
# that one fact true removes exactly one violation, which carries the expected standard, requirement and severity
# and a non-empty description and remediation. A missing violation, a violation filed under another requirement or
# severity, or one that does not answer to the fact fails the test; a change of wording does not.

_stable(v, requirement, severity) if {
	v.standard == "CIP-004"
	v.requirement == requirement
	v.severity == severity
	is_string(v.description)
	count(v.description) > 0
	is_string(v.remediation)
	count(v.remediation) > 0
}

test_training_records_maintained_has_violation if {
	inp := {}
	not c.training_records_maintained with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.training_records_maintained as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R2", "medium")
}

test_access_authorization_documented_has_violation if {
	inp := {}
	not c.access_authorization_documented with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.access_authorization_documented as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R4.1", "medium")
}

test_access_based_on_need_to_know_has_violation if {
	inp := {}
	not c.access_based_on_need_to_know with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.access_based_on_need_to_know as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R4.1", "medium")
}

test_shared_accounts_managed_has_violation if {
	inp := {}
	not c.shared_accounts_managed with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.shared_accounts_managed as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R5.4", "medium")
}
