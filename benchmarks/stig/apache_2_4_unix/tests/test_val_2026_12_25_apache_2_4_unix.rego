package stig.apache_2_4_unix_test

import rego.v1

# 2026-12-25 validation fixes, each tested both ways against the green fixture

_val_status(id, inp) := s if {
	some f in data.stig.apache_2_4_unix.core.findings with input as inp
	f.stig_id == id
	s := f.status
}

test_val_subset_pass_is_not_compliant if {
	r := data.stig.apache_2_4_unix.main.compliance_report with input as green_fixture
	r.failed_controls == 0
	r.assessed_controls < r.standard_total
	r.compliant == false
}
