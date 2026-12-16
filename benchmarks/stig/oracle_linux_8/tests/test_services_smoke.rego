package stig.oracle_linux_8.services_test

import rego.v1

# Generated smoke test for benchmarks/stig/oracle_linux_8/services.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_services_loads_on_empty_input if {
	m := data.stig.oracle_linux_8.services with input as {}
	is_object(m)
}

test_services_report_wellformed_on_empty_input if {
	report := data.stig.oracle_linux_8.services.compliance_report with input as {}
	is_object(report)
	count(report) > 0
}

test_services_fail_closed_on_empty_input if {
	data.stig.oracle_linux_8.services.cat_i_compliant == false with input as {}
	data.stig.oracle_linux_8.services.compliance_report.cat_i_compliant == false with input as {}
	data.stig.oracle_linux_8.services.compliance_report.compliant == false with input as {}
	data.stig.oracle_linux_8.services.compliant == false with input as {}
}

test_services_violations_on_empty_input if {
	count(data.stig.oracle_linux_8.services.cat_i_findings) > 0 with input as {}
	count(data.stig.oracle_linux_8.services.cat_ii_findings) > 0 with input as {}
	count(data.stig.oracle_linux_8.services.findings) > 0 with input as {}
	count(data.stig.oracle_linux_8.services.open_all_findings) > 0 with input as {}
	count(data.stig.oracle_linux_8.services.violations) > 0 with input as {}
}
