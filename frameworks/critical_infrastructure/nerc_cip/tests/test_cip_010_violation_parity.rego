package nerc_cip.cip_010_test

import rego.v1

import data.nerc_cip.cip_010 as c

# Every rule that gates `compliant` has a matching violation (decisions 2026-10-19). Each scenario below is tied to
# the stable parts of that violation, not to its wording: the fact rule is false on the crafted input, and making
# that one fact true removes exactly one violation, which carries the expected standard, requirement and severity
# and a non-empty description and remediation. A missing violation, a violation filed under another requirement or
# severity, or one that does not answer to the fact fails the test; a change of wording does not.

_stable(v, requirement, severity) if {
	v.standard == "CIP-010"
	v.requirement == requirement
	v.severity == severity
	is_string(v.description)
	count(v.description) > 0
	is_string(v.remediation)
	count(v.remediation) > 0
}

test_active_vulnerability_monitoring_has_violation if {
	inp := {}
	not c.active_vulnerability_monitoring with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.active_vulnerability_monitoring as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R3", "medium")
}

test_software_integrity_verification_has_violation if {
	inp := {}
	not c.software_integrity_verification with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.software_integrity_verification as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.6", "medium")
}

test_post_change_assessment_has_violation if {
	inp := {"configuration_changes": [{"is_major_change": true}]}
	not c.post_change_assessment with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.post_change_assessment as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.4", "medium")
}

test_transient_asset_config_managed_has_violation if {
	inp := {}
	not c.transient_asset_config_managed with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.transient_asset_config_managed as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R4", "medium")
}
