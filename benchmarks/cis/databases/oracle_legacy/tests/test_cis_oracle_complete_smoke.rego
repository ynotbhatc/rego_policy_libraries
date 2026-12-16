package cis_oracle_test

import rego.v1

# Generated smoke test for benchmarks/cis/databases/oracle_legacy/cis_oracle_complete.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_cis_oracle_complete_loads_on_empty_input if {
	m := data.cis_oracle with input as {}
	is_object(m)
}

test_cis_oracle_complete_fail_closed_on_empty_input if {
	data.cis_oracle.compliant == false with input as {}
	data.cis_oracle.database_parameters.compliant == false with input as {}
	data.cis_oracle.installation_patches.compliant == false with input as {}
	data.cis_oracle.listener_configuration.compliant == false with input as {}
	data.cis_oracle.user_account_management.compliant == false with input as {}
}

test_cis_oracle_complete_violations_on_empty_input if {
	count(data.cis_oracle.all_violations) > 0 with input as {}
}
