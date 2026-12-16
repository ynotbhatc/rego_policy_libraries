package cis_nginx_1_20_test

import rego.v1

# Generated smoke test for benchmarks/cis/nginx/cis_nginx_1_20.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_cis_nginx_1_20_loads_on_empty_input if {
	m := data.cis_nginx_1_20 with input as {}
	is_object(m)
}

test_cis_nginx_1_20_fail_closed_on_empty_input if {
	data.cis_nginx_1_20.compliance_report.compliant == false with input as {}
	data.cis_nginx_1_20.compliant == false with input as {}
}

test_cis_nginx_1_20_violations_on_empty_input if {
	count(data.cis_nginx_1_20.access_control_violations) > 0 with input as {}
	count(data.cis_nginx_1_20.configuration_violations) > 0 with input as {}
	count(data.cis_nginx_1_20.findings) > 0 with input as {}
	count(data.cis_nginx_1_20.installation_violations) > 0 with input as {}
	count(data.cis_nginx_1_20.logging_violations) > 0 with input as {}
	count(data.cis_nginx_1_20.modules_violations) > 0 with input as {}
	count(data.cis_nginx_1_20.performance_violations) > 0 with input as {}
	count(data.cis_nginx_1_20.ssl_tls_violations) > 0 with input as {}
	count(data.cis_nginx_1_20.violations) > 0 with input as {}
}
