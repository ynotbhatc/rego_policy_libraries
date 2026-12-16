package nerc_cip.cip_007_test

import rego.v1

import data.nerc_cip.cip_007 as c

# Every rule that gates `compliant` has a matching violation (decisions 2026-10-19). Each scenario below is tied to
# the stable parts of that violation, not to its wording: the fact rule is false on the crafted input, and making
# that one fact true removes exactly one violation, which carries the expected standard, requirement and severity
# and a non-empty description and remediation. A missing violation, a violation filed under another requirement or
# severity, or one that does not answer to the fact fails the test; a change of wording does not.

_stable(v, requirement, severity) if {
	v.standard == "CIP-007"
	v.requirement == requirement
	v.severity == severity
	is_string(v.description)
	count(v.description) > 0
	is_string(v.remediation)
	count(v.remediation) > 0
}

test_ports_and_services_policy_has_violation if {
	inp := {}
	not c.ports_and_services_policy with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.ports_and_services_policy as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1", "medium")
}

test_physical_io_ports_protected_has_violation if {
	inp := {}
	not c.physical_io_ports_protected with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.physical_io_ports_protected as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R1.2", "medium")
}

test_malicious_code_response_documented_has_violation if {
	inp := {}
	not c.malicious_code_response_documented with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.malicious_code_response_documented as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R3.2", "medium")
}

test_security_event_alerting_has_violation if {
	inp := {}
	not c.security_event_alerting with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.security_event_alerting as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R4.2", "medium")
}

test_default_passwords_changed_has_violation if {
	inp := {}
	not c.default_passwords_changed with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.default_passwords_changed as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R5.4", "medium")
}

test_shared_accounts_minimized_has_violation if {
	inp := {"user_accounts": [{"shared": true}]}
	not c.shared_accounts_minimized with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.shared_accounts_minimized as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R5.3", "medium")
}

test_login_attempt_limiting_has_violation if {
	inp := {}
	not c.login_attempt_limiting with input as inp
	base := c.violations with input as inp
	fixed := c.violations with input as inp with c.login_attempt_limiting as true
	fixed - base == set()
	gone := base - fixed
	count(gone) == 1
	some v in gone
	_stable(v, "R5.7", "medium")
}
