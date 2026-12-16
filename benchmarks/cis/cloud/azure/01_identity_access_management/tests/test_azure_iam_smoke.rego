package cis.azure.iam_test

import rego.v1

# Generated smoke test for benchmarks/cis/cloud/azure/01_identity_access_management/azure_iam.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_azure_iam_loads_on_empty_input if {
	m := data.cis.azure.iam with input as {}
	is_object(m)
}

test_azure_iam_fail_closed_on_empty_input if {
	data.cis.azure.iam.azure_iam_compliance.overall_compliant == false with input as {}
	data.cis.azure.iam.azure_iam_compliant == false with input as {}
}
