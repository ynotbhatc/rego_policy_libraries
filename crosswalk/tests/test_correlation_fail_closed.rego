package crosswalk.correlation_test

import rego.v1

import data.crosswalk.correlation

# What the reader does with results it cannot read: a row with no status, a report with no readable row, a row
# with no rule id. Each used to drop out without a trace.

_fc_map := {"R-1": ["AC-2"], "R-2": ["AC-2"], "R-3": ["AU-3"]}

_fc_eds := {"some_baseline": {"benchmark": "Some Baseline v1"}}

_fc(inp) := {"status": st, "reasons": why, "reports": reps, "rows": rows, "rules": sm.rules_supplied} if {
	st := correlation.control_status with input as inp
		with data.crosswalk.stig_800_53.map as _fc_map
	why := correlation.fail_closed with input as inp
		with data.crosswalk.stig_800_53.map as _fc_map
		with data.crosswalk.editorial_800_53.maps as _fc_eds
	reps := correlation.unreadable_reports with input as inp
		with data.crosswalk.stig_800_53.map as _fc_map
		with data.crosswalk.editorial_800_53.maps as _fc_eds
	rows := correlation.unreadable_rows with input as inp
		with data.crosswalk.stig_800_53.map as _fc_map
	sm := correlation.summary with input as inp
		with data.crosswalk.stig_800_53.map as _fc_map
}

_has(reasons, text) if {
	some r in reasons
	contains(r, text)
}

test_a_report_row_with_no_status_counts_as_open if {
	r := _fc({"reports": [{"rule_results": [{"rule": "R-1"}, {"rule": "R-2", "status": "Not_a_Finding"}]}]})
	r.status == {"AC-2": "gap"}
	r.rules == 2
	r.reasons == set()
}

test_a_finding_with_no_status_counts_as_open if {
	r := _fc({"findings": [{"stig_id": "R-1"}, {"stig_id": "R-2", "status": "Not_a_Finding"}]})
	r.status == {"AC-2": "gap"}
	r.rules == 2
}

test_a_null_status_still_counts_as_open if {
	r := _fc({"reports": [{"rule_results": [{"rule": "R-3", "status": null}]}]})
	r.status == {"AU-3": "gap"}
}

test_a_readable_report_alone_raises_nothing if {
	r := _fc({"reports": [{"rule_results": [{"rule": "R-1", "status": "Not_a_Finding"}]}]})
	r.status == {"AC-2": "satisfied"}
	r.reasons == set()
	r.reports == 0
	r.rows == 0
}

test_no_results_raises_nothing if {
	r := _fc({})
	r.reasons == set()
	r.reports == 0
	r.rows == 0
}

# The Open rule in the wrapped report cannot be read. The control must not read as a clean "satisfied" result.
test_a_wrapped_report_beside_a_readable_one_is_counted_and_fails_closed if {
	r := _fc({"reports": [
		{"rule_results": [{"rule": "R-1", "status": "Not_a_Finding"}]},
		{"compliance_report": {"rule_results": [{"rule": "R-1", "status": "Open"}]}},
	]})
	r.reports == 1
	_has(r.reasons, "1 of the 2 benchmark report(s) supplied gave no readable rule row")
	_has(r.reasons, "not a passing result")
}

test_every_shape_with_no_readable_row_is_an_unreadable_report if {
	shapes := [
		{},
		{"rule_results": []},
		{"rule_results": "none"},
		{"rule_results": {"R-1": "Open"}},
		{"rule_results": [{"status": "Open"}]},
		{"rule_results": [{"rule": 7, "status": "Open"}]},
		"a string",
		null,
		["a", "list"],
	]
	every shape in shapes {
		r := _fc({"reports": [{"rule_results": [{"rule": "R-1", "status": "Not_a_Finding"}]}, shape]})
		r.reports == 1
		_has(r.reasons, "gave no readable rule row")
	}
}

# With nothing readable at all, the older reason covers it and the per-report one is not added to it.
test_only_unreadable_reports_gives_the_no_rule_row_reason if {
	r := _fc({"reports": [{}, {"compliance_report": {}}]})
	r.reports == 2
	r.reasons == {"benchmark results were supplied (input.reports / input.findings) but no rule row could be read from them; this is not a passing result"}
}

# A report an editorial map names is the editorial lane's (crosswalk/editorial.rego): not this reader's to count.
test_a_report_of_the_editorial_lane_is_not_an_unreadable_report if {
	r := _fc({"reports": [
		{"rule_results": [{"rule": "R-1", "status": "Not_a_Finding"}]},
		{"benchmark": "Some Baseline v1", "results": {"CHK-1": "violation"}},
	]})
	r.reports == 0
	r.reasons == set()
}

test_a_report_naming_any_other_benchmark_is_still_counted if {
	r := _fc({"reports": [
		{"rule_results": [{"rule": "R-1", "status": "Not_a_Finding"}]},
		{"benchmark": "Another Baseline", "results": {"CHK-1": "violation"}},
	]})
	r.reports == 1
}

test_rows_with_no_rule_id_are_counted_and_fail_closed if {
	r := _fc({
		"reports": [{"rule_results": [
			{"rule": "R-1", "status": "Not_a_Finding"},
			{"status": "Open"},
			{"rule": null, "status": "Open"},
			"R-2",
		]}],
		"findings": [{"status": "Open"}, {"stig_id": 5, "status": "Open"}],
	})
	r.rows == 5
	r.reports == 0
	_has(r.reasons, "5 benchmark result row(s) carried no rule id and were not counted")
}

test_no_reason_is_given_while_the_map_is_not_loaded if {
	reasons := correlation.fail_closed with input as {"reports": [{}]}
		with data.crosswalk.stig_800_53.map as {}
	reasons == set()
	loaded := correlation.spine_loaded with data.crosswalk.stig_800_53.map as {}
	loaded == false
}
