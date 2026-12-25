package cis_windows_server_2022_legacy.summary_counts_test

import rego.v1

# Validation 2026-12-25: the summary counts the 25 checks the module evaluates; a host failing all of them is 0 %.
test_empty_input_fails_every_check if {
	s := data.cis_windows_server_2022_legacy.compliance_summary with input as {}
	s.total_controls == 25
	s.failing_controls == 25
	s.passing_controls == 0
	s.compliance_percentage == 0
	every sec in s.sections {
		sec.total == sec.violations
	}
}
