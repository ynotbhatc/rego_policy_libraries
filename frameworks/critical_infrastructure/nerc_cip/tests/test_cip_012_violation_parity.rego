package nerc_cip.cip_012_test

import rego.v1

import data.nerc_cip.cip_012 as c

# Every rule that gates `compliant` has a matching violation (decisions 2026-10-19). Each scenario below is tied to
# the stable parts of that violation, not to its wording: the fact rule is false on the crafted input, and making
# that one fact true removes exactly one violation, which carries the expected standard, requirement and severity
# and a non-empty description and remediation. A missing violation, a violation filed under another requirement or
# severity, or one that does not answer to the fact fails the test; a change of wording does not.

_stable(v, requirement, severity) if {
	v.standard == "CIP-012"
	v.requirement == requirement
	v.severity == severity
	is_string(v.description)
	count(v.description) > 0
	is_string(v.remediation)
	count(v.remediation) > 0
}

test_communication_encryption_has_violation if {
	inp := {}
	not c.communication_encryption with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.communication_encryption as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.1", "medium")
}

test_communication_authentication_has_violation if {
	inp := {}
	not c.communication_authentication with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.communication_authentication as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.1", "medium")
}

test_backup_communication_protected_has_violation if {
	inp := {}
	not c.backup_communication_protected with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.backup_communication_protected as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.1", "medium")
}

test_communication_protection_tested_has_violation if {
	inp := {}
	not c.communication_protection_tested with input as inp
	base := c.supporting_findings with input as inp
	fixed := c.supporting_findings with input as inp with c.communication_protection_tested as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1", "medium")
}
