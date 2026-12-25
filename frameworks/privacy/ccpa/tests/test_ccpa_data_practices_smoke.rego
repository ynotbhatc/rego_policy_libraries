package ccpa.data_practices_test

import rego.v1

# Generated smoke test for frameworks/privacy/ccpa/ccpa_data_practices.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_ccpa_data_practices_loads_on_empty_input if {
	m := data.ccpa.data_practices with input as {}
	is_object(m)
}

test_ccpa_data_practices_report_wellformed_on_empty_input if {
	report := data.ccpa.data_practices.compliance_report with input as {}
	is_object(report)
	count(report) > 0
}

test_ccpa_data_practices_fail_closed_on_empty_input if {
	report := data.ccpa.data_practices.compliance_report with input as {}
	not object.get(report, "compliant", false) == true
}

test_ccpa_data_practices_violations_on_empty_input if {
	v := data.ccpa.data_practices.violations with input as {}
	count(v) > 0
}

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
