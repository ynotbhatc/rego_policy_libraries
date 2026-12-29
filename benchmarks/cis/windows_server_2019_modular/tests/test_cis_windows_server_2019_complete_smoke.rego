package cis_windows_server_2019_test

import rego.v1

# Generated smoke test for benchmarks/cis/windows_server_2019_modular/cis_windows_server_2019_complete.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

# Evaluating the whole data.cis_windows_server_2019 document took ~5 s on CI and hit OPA's
# default test timeout; the report itself is covered by test_main / test_compliance_assessment.
test_cis_windows_server_2019_complete_loads_on_empty_input if {
	ids := data.cis_windows_server_2019.evaluated_control_ids with input as {}
	count(ids) > 0
}

test_cis_windows_server_2019_complete_is_not_compliant_on_empty_input if {
	data.cis_windows_server_2019.compliant == false with input as {}
	violations := data.cis_windows_server_2019.all_violations with input as {}
	some v in violations
	startswith(v, "CIS 1.1.1: ")
}

test_cis_windows_server_2019_complete_names_the_value_that_fails if {
	facts := {"cis_profile": {"role": "member_server", "level": 1}, "secedit": {"system_access": {"PasswordHistorySize": 5}}}
	data.cis_windows_server_2019.compliant == false with input as facts
	violations := data.cis_windows_server_2019.all_violations with input as facts
	some v in violations
	startswith(v, "CIS 1.1.1: ")
	endswith(v, "-- found: 5")
}
