package nist.sp800_171.risk_assessment_org_defined_test

import rego.v1

# 03.11.02.b: "Remediate system vulnerabilities within [Assignment: organization-defined response times]."
# 15 and 30 days are library defaults, replaced by the organization's values.

_ra(critical, high) := {"nist_800_171": {"risk_assessment": {"remediation": {"risk_based_prioritization": true, "critical_days": critical, "high_days": high, "tracking_system": true}}}}

_with_odp(inp, odp) := object.union(inp, {"nist_800_171": {"org_defined": odp}})

test_defaults_are_15_and_30 if {
	data.nist.sp800_171.risk_assessment.vulnerability_remediation with input as _ra(15, 30)
	not data.nist.sp800_171.risk_assessment.vulnerability_remediation with input as _ra(16, 30)
	not data.nist.sp800_171.risk_assessment.vulnerability_remediation with input as _ra(15, 31)
}

test_negative_days_fail if {
	not data.nist.sp800_171.risk_assessment.vulnerability_remediation with input as _ra(-1, 30)
	not data.nist.sp800_171.risk_assessment.vulnerability_remediation with input as _ra(15, -1)
}

test_response_times_follow_the_organization_values if {
	not data.nist.sp800_171.risk_assessment.vulnerability_remediation with input as _with_odp(_ra(15, 30), {"critical_vulnerability_remediation_days": 7})
	data.nist.sp800_171.risk_assessment.vulnerability_remediation with input as _with_odp(_ra(7, 30), {"critical_vulnerability_remediation_days": 7})
	data.nist.sp800_171.risk_assessment.vulnerability_remediation with input as _with_odp(_ra(15, 60), {"high_vulnerability_remediation_days": 60})
}

test_bad_organization_value_fails_closed if {
	every bad in [0, -1, "15", true] {
		not data.nist.sp800_171.risk_assessment.vulnerability_remediation with input as _with_odp(_ra(1, 1), {"critical_vulnerability_remediation_days": bad})
		not data.nist.sp800_171.risk_assessment.vulnerability_remediation with input as _with_odp(_ra(1, 1), {"high_vulnerability_remediation_days": bad})
	}
}

test_findings_do_not_attribute_numbers_to_the_standard if {
	v := data.nist.sp800_171.risk_assessment.violations with input as _ra(99, 99)
	every m in v {
		not contains(m, "at least annually")
		not contains(m, "critical within 15 days, high within 30 days")
	}
	some m in v
	contains(m, "organization-defined response times")
	contains(m, "library default, not a figure from SP 800-171")
}
