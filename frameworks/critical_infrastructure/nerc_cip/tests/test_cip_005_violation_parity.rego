package nerc_cip.cip_005_test

import rego.v1

import data.nerc_cip.cip_005 as c

# Every rule that gates `compliant` has a matching violation (decisions 2026-10-19). Each scenario below is tied to
# the stable parts of that violation, not to its wording: the fact rule is false on the crafted input, and making
# that one fact true removes exactly one violation, which carries the expected standard, requirement and severity
# and a non-empty description and remediation. A missing violation, a violation filed under another requirement or
# severity, or one that does not answer to the fact fails the test; a change of wording does not.

_stable(v, requirement, severity) if {
	v.standard == "CIP-005"
	v.requirement == requirement
	v.severity == severity
	is_string(v.description)
	count(v.description) > 0
	is_string(v.remediation)
	count(v.remediation) > 0
}

test_unused_ports_disabled_has_violation if {
	inp := {}
	not c.unused_ports_disabled with input as inp

	# advisory since 2026-12-25 (not a CIP-005-7 part): its finding is in advisory_findings
	base := c.advisory_findings with input as inp
	fixed := c.advisory_findings with input as inp with c.unused_ports_disabled as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1", "medium")
}

test_remote_access_required_parts_has_violation if {
	inp := {}
	not c.remote_access_required_parts with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.remote_access_required_parts as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R2", "medium")
}

test_access_attempt_logging_has_violation if {
	inp := {}
	not c.access_attempt_logging with input as inp

	# advisory since 2026-12-25 (not a CIP-005-7 part): its finding is in advisory_findings
	base := c.advisory_findings with input as inp
	fixed := c.advisory_findings with input as inp with c.access_attempt_logging as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1", "medium")
}
