package nist.sp800_171.identification_authentication_org_defined_test

import rego.v1

# 03.05.07.f: "[Assignment: organization-defined composition and complexity rules]". No length is stated;
# 12 is the library default, replaced by the organization's value.

_pw(n) := {"nist_800_171": {"identification_authentication": {"password_complexity": {"minimum_length": n, "complexity_enforced": true, "change_requirements_defined": true}}}}

_with_odp(inp, v) := object.union(inp, {"nist_800_171": {"org_defined": {"password_minimum_length": v}}})

test_default_minimum_length_is_12 if {
	data.nist.sp800_171.identification_authentication.password_complexity with input as _pw(12)
	not data.nist.sp800_171.identification_authentication.password_complexity with input as _pw(11)
}

test_length_follows_the_organization_value if {
	not data.nist.sp800_171.identification_authentication.password_complexity with input as _with_odp(_pw(12), 16)
	data.nist.sp800_171.identification_authentication.password_complexity with input as _with_odp(_pw(16), 16)
}

test_bad_organization_value_fails_closed if {
	every bad in [0, -1, "12", true] {
		not data.nist.sp800_171.identification_authentication.password_complexity with input as _with_odp(_pw(64), bad)
	}
}

test_finding_does_not_attribute_12_to_the_standard if {
	v := data.nist.sp800_171.identification_authentication.violations with input as _pw(8)
	some m in v
	startswith(m, "NIST SP 800-171 03.05.07:")
	contains(m, "organization-defined")
	contains(m, "library default, not a figure from SP 800-171")
}

# Lineage rule (decides no Rev 3 requirement): an inactivity period of zero is "never disable".
test_lineage_inactivity_period_of_zero_fails if {
	f := {"nist_800_171": {"identification_authentication": {"identifier_mgmt": {"inactivity_period_days": 0, "disable_on_inactivity": true, "unique_identifiers": true}}}}
	not data.nist.sp800_171.identification_authentication.identifier_management with input as f
	ok := json.patch(f, [{"op": "replace", "path": "/nist_800_171/identification_authentication/identifier_mgmt/inactivity_period_days", "value": 35}])
	data.nist.sp800_171.identification_authentication.identifier_management with input as ok
}
