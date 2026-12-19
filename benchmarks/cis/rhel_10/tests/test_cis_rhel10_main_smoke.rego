package cis.rhel_10.main_test

import rego.v1

# Generated smoke test for benchmarks/cis/rhel_10/cis_rhel10_main.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_cis_rhel10_main_loads_on_empty_input if {
	m := data.cis.rhel_10.main with input as {}
	is_object(m)
}

test_cis_rhel10_main_report_wellformed_on_empty_input if {
	report := data.cis.rhel_10.main.compliance_report with input as {}
	is_object(report)
	count(report) > 0
}

test_cis_rhel10_main_fail_closed_on_empty_input if {
	report := data.cis.rhel_10.main.compliance_report with input as {}
	not object.get(report, "compliant", false) == true
}

# Semantic review 2026-11-13: failed_controls counts distinct control ids, not violation messages.
test_failed_controls_counts_distinct_control_ids if {
	report := data.cis.rhel_10.main.compliance_report with input as {"x": 1}
		with data.cis.rhel_10.violations as ["CIS 5.2.1: first finding", "CIS 5.2.1: second finding", "CIS 5.2.2: other control"]
	report.failed_controls == 2
}

# The totals are what the module evaluates. 312 is the size of the benchmark, and counting it made every
# recommendation nobody assessed a pass.
test_totals_count_only_what_is_evaluated if {
	r := data.cis.rhel_10.main.compliance_report with input as {"hostname": "x"}
	r.total_controls == data.cis.rhel_10.total_controls
	r.total_controls < 50
	r.benchmark_recommendations == 312
	r.passed_controls + r.failed_controls == r.total_controls
}
