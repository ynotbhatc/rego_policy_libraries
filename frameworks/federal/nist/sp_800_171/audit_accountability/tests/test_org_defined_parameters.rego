package nist.sp800_171.audit_accountability_org_defined_test

import rego.v1

# 03.03.03.b: "Retain audit records for a time period consistent with the records retention policy." The
# standard names no number; 90 days is the library default, replaced by the organization's value.

_au(days) := {"nist_800_171": {"audit_accountability": {"audit_logs": {"logging_enabled": true, "retention_period_days": days, "covers_all_systems": true}}}}

_with_odp(inp, v) := object.union(inp, {"nist_800_171": {"org_defined": {"audit_record_retention_days": v}}})

test_default_retention_is_90 if {
	data.nist.sp800_171.audit_accountability.audit_logs_created_retained with input as _au(90)
	not data.nist.sp800_171.audit_accountability.audit_logs_created_retained with input as _au(89)
}

test_retention_follows_the_organization_value if {
	not data.nist.sp800_171.audit_accountability.audit_logs_created_retained with input as _with_odp(_au(90), 365)
	data.nist.sp800_171.audit_accountability.audit_logs_created_retained with input as _with_odp(_au(365), 365)
}

test_bad_organization_value_fails_closed if {
	every bad in [0, -1, "90", false] {
		not data.nist.sp800_171.audit_accountability.audit_logs_created_retained with input as _with_odp(_au(3650), bad)
	}
}

test_finding_says_the_value_is_not_the_standards if {
	v := data.nist.sp800_171.audit_accountability.violations with input as _au(10)
	some m in v
	startswith(m, "NIST SP 800-171 03.03.03: fact check failed")
	contains(m, "library default, not a figure from SP 800-171")
}
