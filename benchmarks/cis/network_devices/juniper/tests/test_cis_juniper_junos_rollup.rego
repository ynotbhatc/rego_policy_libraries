package cis_juniper_junos_rollup_test

import rego.v1

# Validation 2026-12-25: the roll-up counts the ten checks the module runs (it said 78), and a check that raises a
# finding per interface counts once.

_three_unfiltered := {"external_interfaces": [{"name": "ge-0/0/0"}, {"name": "ge-0/0/1"}, {"name": "ge-0/0/2"}]}

test_rollup_total_is_the_checks_the_module_runs if {
	s := data.cis_juniper_junos.compliance_summary with input as {}
	s.total_controls == 10
	s.total_controls == sum([x.total | some x in s.sections])
}

test_rollup_device_failing_every_check_is_zero_percent if {
	s := data.cis_juniper_junos.compliance_summary with input as _three_unfiltered
	s.failing_controls == 10
	s.passing_controls == 0
	s.compliance_percentage == 0
}

test_rollup_counts_a_per_interface_finding_once if {
	s := data.cis_juniper_junos.compliance_summary with input as _three_unfiltered
	s.sections.data_plane.violations == 5
	s.sections.data_plane.failing_controls == 3
}

test_rollup_without_findings_passes_every_check if {
	s := data.cis_juniper_junos.compliance_summary with input as {"x": 1}
		with data.cis_juniper_junos.management_plane_violations as []
		with data.cis_juniper_junos.control_plane_violations as []
		with data.cis_juniper_junos.data_plane_violations as []
	s.failing_controls == 0
	s.passing_controls == 10
	s.compliance_percentage == 100
}

test_rollup_one_failing_check_of_ten if {
	s := data.cis_juniper_junos.compliance_summary with input as {"x": 1}
		with data.cis_juniper_junos.management_plane_violations as []
		with data.cis_juniper_junos.control_plane_violations as []
		with data.cis_juniper_junos.data_plane_violations as ["3.1.1: a", "3.1.1: b"]
	s.failing_controls == 1
	s.passing_controls == 9
}
