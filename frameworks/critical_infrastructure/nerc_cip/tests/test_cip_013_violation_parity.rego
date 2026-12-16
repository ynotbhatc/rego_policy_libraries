package nerc_cip.cip_013_test

import rego.v1

import data.nerc_cip.cip_013 as c

# Every rule that gates `compliant` has a matching violation (decisions 2026-10-19). Each scenario below is tied to
# the stable parts of that violation, not to its wording: the fact rule is false on the crafted input, and making
# that one fact true removes exactly one violation, which carries the expected standard, requirement and severity
# and a non-empty description and remediation. A missing violation, a violation filed under another requirement or
# severity, or one that does not answer to the fact fails the test; a change of wording does not.

_stable(v, requirement, severity) if {
	v.standard == "CIP-013"
	v.requirement == requirement
	v.severity == severity
	is_string(v.description)
	count(v.description) > 0
	is_string(v.remediation)
	count(v.remediation) > 0
}

test_vendor_incident_notification_process_has_violation if {
	inp := {}
	not c.vendor_incident_notification_process with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.vendor_incident_notification_process as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.2.1", "medium")
}

test_incident_coordination_process_has_violation if {
	inp := {}
	not c.incident_coordination_process with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.incident_coordination_process as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.2.2", "medium")
}

test_supply_chain_monitoring_implemented_has_violation if {
	inp := {}
	not c.supply_chain_monitoring_implemented with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.supply_chain_monitoring_implemented as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R2", "medium")
}

test_vendor_notification_monitoring_has_violation if {
	inp := {}
	not c.vendor_notification_monitoring with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.vendor_notification_monitoring as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R2", "medium")
}

test_cip_senior_manager_approved_has_violation if {
	inp := {}
	not c.cip_senior_manager_approved with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.cip_senior_manager_approved as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R3", "medium")
}

test_incident_response_coordination_established_has_violation if {
	inp := {}
	not c.incident_response_coordination_established with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.incident_response_coordination_established as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.2.2", "medium")
}
