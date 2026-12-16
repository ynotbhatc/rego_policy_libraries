package nerc_cip.cip_009_test

import rego.v1

import data.nerc_cip.cip_009 as c

# Every rule that gates `compliant` has a matching violation (decisions 2026-10-19). Each scenario below is tied to
# the stable parts of that violation, not to its wording: the fact rule is false on the crafted input, and making
# that one fact true removes exactly one violation, which carries the expected standard, requirement and severity
# and a non-empty description and remediation. A missing violation, a violation filed under another requirement or
# severity, or one that does not answer to the fact fails the test; a change of wording does not.

_stable(v, requirement, severity) if {
	v.standard == "CIP-009"
	v.requirement == requirement
	v.severity == severity
	is_string(v.description)
	count(v.description) > 0
	is_string(v.remediation)
	count(v.remediation) > 0
}

test_recovery_plan_roles_defined_has_violation if {
	inp := {}
	not c.recovery_plan_roles_defined with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.recovery_plan_roles_defined as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.2", "medium")
}

test_log_preservation_process_has_violation if {
	inp := {}
	not c.log_preservation_process with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.log_preservation_process as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.5", "medium")
}

test_network_reconnection_process_has_violation if {
	inp := {}
	not c.network_reconnection_process with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.network_reconnection_process as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1", "medium")
}

test_plans_communicated_has_violation if {
	inp := {}
	not c.plans_communicated with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.plans_communicated as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R3.1", "medium")
}

test_activation_criteria_tested_has_violation if {
	inp := {}
	not c.activation_criteria_tested with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.activation_criteria_tested as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R2", "medium")
}
