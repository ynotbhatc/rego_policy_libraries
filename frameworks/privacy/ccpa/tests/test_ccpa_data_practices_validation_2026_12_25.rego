package ccpa.data_practices_validation_2026_12_25_test

import rego.v1

# Validation 2026-12-25: no invented 72-hour CPPA report, three-year risk-assessment review (11 CCR 7155(a)(2)),
# automated deletion advisory only, breach notice cited to Civ. Code 1798.82.
test_ccpa_data_practices_no_72_hour_cppa_duty if {
	v := data.ccpa.data_practices.violations with input as {}
	every m in v {
		not contains(m, "72 hours")
		not contains(m, "1798.150")
	}
	some m in v
	startswith(m, "11 CCR §7155(a)(2):")
	some n in v
	startswith(n, "Cal. Civ. Code §1798.82(a):")
}

test_ccpa_data_practices_automated_deletion_is_advisory if {
	r := data.ccpa.data_practices.compliance_report with input as {}
	count(r.advisories) == 1
	every m in r.violations {
		not contains(m, "automated deletion")
	}
	ok := data.ccpa.data_practices.advisories with input as {"ccpa": {"data_practices": {"retention_limitation": {"automated_deletion_enforced": true}}}}
	count(ok) == 0
}
