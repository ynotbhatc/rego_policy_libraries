package cis_gcp_foundations_test

import rego.v1

# Generated smoke test for benchmarks/cis/gcp/cis_gcp_foundations.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_cis_gcp_foundations_loads_on_empty_input if {
	m := data.cis_gcp_foundations with input as {}
	is_object(m)
}

test_cis_gcp_foundations_fail_closed_on_empty_input if {
	data.cis_gcp_foundations.compliant == false with input as {}
}

test_cis_gcp_foundations_violations_on_empty_input if {
	count(data.cis_gcp_foundations.bigquery_violations) > 0 with input as {}
	count(data.cis_gcp_foundations.dataproc_violations) > 0 with input as {}
	count(data.cis_gcp_foundations.detailed_findings) > 0 with input as {}
	count(data.cis_gcp_foundations.evidence_violations) > 0 with input as {}
	count(data.cis_gcp_foundations.findings) > 0 with input as {}
	count(data.cis_gcp_foundations.identity_access_violations) > 0 with input as {}
	count(data.cis_gcp_foundations.logging_violations) > 0 with input as {}
	count(data.cis_gcp_foundations.networking_violations) > 0 with input as {}
	count(data.cis_gcp_foundations.sql_violations) > 0 with input as {}
	count(data.cis_gcp_foundations.storage_violations) > 0 with input as {}
	count(data.cis_gcp_foundations.violations) > 0 with input as {}
	count(data.cis_gcp_foundations.virtual_machines_violations) > 0 with input as {}
}
