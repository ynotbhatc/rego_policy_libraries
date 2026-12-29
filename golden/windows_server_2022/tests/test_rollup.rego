package golden_windows_server_2022.main_test

import data.golden.windows_server_2022 as bench
import data.golden.windows_server_2022.fixtures_test as fixtures
import data.golden_windows_server_2022.main as entry
import rego.v1

# the two whole hosts, under names of this package: make check-bad-input damages them one fact at a time
host_member := fixtures.host_member

host_dc := fixtures.host_dc

test_both_hosts_pass_through_the_entry_point if {
	every host in [host_member, host_dc] {
		r := entry.compliance_report with input as host
		r.compliant
		r.baseline == "golden"
		r.compliance_percentage == 100
		r.violations == []
		r.total_controls == sum([count(c) | some ctl in bench.CONTROLS; c := bench[replace(lower(ctl), "-", "_")].CHECKS])
		{s.status | some s in r.control_summary} == {"satisfied"}
	}
}

test_one_failed_check_is_a_gap_of_its_control if {
	r := entry.compliance_report with input as object.union(host_member, {"secedit": {"system_access": {"LockoutBadCount": 6}}})
	not r.compliant
	r.compliance_percentage < 100
	r.failed_controls == 1
	{ctl | some ctl, s in r.control_summary; s.status == "gap"} == {"AC-7"}
}

test_no_facts_is_a_finding if {
	r := entry.compliance_report with input as {}
	not r.compliant
	r.compliance_percentage == 0
	contains(concat(" ", r.violations), "no facts supplied")
}

test_no_parameters_is_a_finding if {
	r := entry.compliance_report with input as host_member with data.golden.parameters.windows_server_2022 as {}
	not r.compliant
	contains(concat(" ", r.violations), "golden parameters are not loaded")
}

test_a_looser_override_makes_the_baseline_tailored if {
	r := entry.compliance_report with input as object.union(host_member, {"parameters": {"lockout_threshold": 10}})
	r.compliant
	r.baseline == "tailored"
}

test_a_misspelt_override_is_reported if {
	r := entry.compliance_report with input as object.union(host_member, {"parameters": {"lockout_treshold": 3}})
	[[e.parameter, e.relation] | some e in r.parameter_exceptions] == [["lockout_treshold", "unknown"]]
}
