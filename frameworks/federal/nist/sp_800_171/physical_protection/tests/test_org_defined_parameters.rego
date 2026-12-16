package nist.sp800_171.physical_protection_org_defined_test

import rego.v1

# 03.10.07.b: "Maintain physical access audit logs for entry or exit points." No retention period is stated;
# 90 days is the library default, replaced by the organization's value.

_pe(days) := {"nist_800_171": {"physical_protection": {"access_logs": {"logs_maintained": true, "covers_all_entry_points": true, "retention_period_days": days, "reviewed_periodically": true}}}}

_with_odp(inp, v) := object.union(inp, {"nist_800_171": {"org_defined": {"physical_access_log_retention_days": v}}})

test_default_retention_is_90 if {
	data.nist.sp800_171.physical_protection.physical_access_logs with input as _pe(90)
	not data.nist.sp800_171.physical_protection.physical_access_logs with input as _pe(89)
}

test_retention_follows_the_organization_value if {
	not data.nist.sp800_171.physical_protection.physical_access_logs with input as _with_odp(_pe(90), 180)
	data.nist.sp800_171.physical_protection.physical_access_logs with input as _with_odp(_pe(180), 180)
}

test_bad_organization_value_fails_closed if {
	every bad in [0, -1, "90", false] {
		not data.nist.sp800_171.physical_protection.physical_access_logs with input as _with_odp(_pe(3650), bad)
	}
}

test_finding_says_the_value_is_not_the_standards if {
	v := data.nist.sp800_171.physical_protection.violations with input as _pe(10)
	some m in v
	contains(m, "03.10.07.b names no retention period")
	contains(m, "library default, not a figure from SP 800-171")
}
