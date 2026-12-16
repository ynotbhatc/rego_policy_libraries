# The combination rule of cms_mars_e.main for benchmark results, tested on its own: the crosswalk's output is
# supplied with `with`, so these run whether or not crosswalk/ is loaded next to the module. The crosswalk is
# tested in crosswalk/tests, and the pieces together (shipped map, real STIG rule ids) in tests/crosswalk_mars_e.
package cms_mars_e.benchmark_test

import rego.v1

import data.cms_mars_e.main

_green := {"cms_mars_e": {"controls": {r.id: true | some r in main.control_rows}}}

_ev(st, rules, open) := {"status": st, "rules": rules, "open_rules": open, "not_reviewed_rules": []}

_bench_input := object.union(_green, {"findings": [{"stig_id": "R-1", "status": "Open"}]})

_summary := {"rules_supplied": 1, "rules_unmapped": 0}

# AC-7 -> [AC-7] (carried); IA-5 (11) -> [IA-2(1), IA-2(2)] (withdrawn, enhancements never evaluated);
# MA-4 (2) -> [MA-1, MA-4] (withdrawn, incorporated into two base controls).
_overlay(ac7, ma4) := {"cms_mars_e_2_0_via_r4_r5": {
	"AC-7": {"status": ac7.status, "spine": {"AC-7": ac7}, "not_evaluated": []},
	"IA-5 (11)": {"status": "not_covered", "spine": {}, "not_evaluated": ["IA-2(1)", "IA-2(2)"]},
	"MA-4 (2)": {"status": _partial(ma4.status), "spine": {"MA-4": ma4}, "not_evaluated": ["MA-1"]},
	"NOT-A-ROW": {"status": "gap", "spine": {"AC-7": _gap}, "not_evaluated": []},
}}

_partial(st) := "gap" if {
	st == "gap"
} else := "not_covered"

_info := {"cms_mars_e_2_0_via_r4_r5": {
	"chain": {"MA-4 (2)": {"r4": "MA-4(2)", "r5": ["MA-1", "MA-4"], "relationship": "Withdrawn in Rev 5: Incorporated into MA-1 and MA-4"}},
	"not_joined": {"SC-19": {"r4": "SC-19", "r5": [], "relationship": "Withdrawn in Rev 5", "reason": "no Rev 5 control named"}},
}}

_report(ac7, ma4) := r if {
	r := main.compliance_report with input as _bench_input
		with data.crosswalk.framework_overlay.control_evidence as _overlay(ac7, ma4)
		with data.crosswalk.framework_overlay.inherited_by as {"cms_mars_e_2_0_via_r4_r5": {"AC-7": ["AC-7"], "MA-4": ["MA-4", "MA-4 (2)"]}}
		with data.crosswalk.framework_overlay.map_info as _info
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as {"AC-7": ac7, "MA-4": ma4, "SC-11": _ev("gap", ["R-9"], ["R-9"])}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
		with data.crosswalk.correlation.fail_closed as set()
}

_sat := _ev("satisfied", ["R-1"], [])

_gap := _ev("gap", ["R-1", "R-2"], ["R-2"])

test_without_benchmark_results_the_report_has_no_benchmark_keys if {
	r := main.compliance_report with input as _green
	r.compliant
	not "benchmark_evidence" in object.keys(r)
	not "control_results" in object.keys(r)
}

test_empty_input_is_what_it_was if {
	r := main.compliance_report with input as {}
	r.compliant == false
	r.violation_count == 353
	not "benchmark_evidence" in object.keys(r)
}

test_a_gap_fails_the_row_despite_its_attestation if {
	r := _report(_gap, _sat)
	not r.compliant
	r.violation_count == 1
	r.control_results["AC-7"].attested
	r.control_results["AC-7"].satisfied == false
	r.control_results["AC-7"].benchmark.status == "gap"
	r.control_results["AC-7"].benchmark.open_rules == ["R-2"]
	r.benchmark_evidence.gap == ["AC-7"]
	some v in r.violations
	startswith(v, "CMS MARS-E AC-7 (Unsuccessful Logon Attempts): benchmark results show a gap on SP 800-53 Rev 5 AC-7")
}

test_a_gap_on_a_control_nist_incorporated_a_withdrawn_one_into_fails_the_row_and_prints_nists_statement if {
	r := _report(_sat, _gap)
	r.control_results["MA-4 (2)"].satisfied == false
	r.control_results["MA-4 (2)"].benchmark.controls_not_evaluated == ["MA-1"]
	r.benchmark_evidence.gap == ["MA-4 (2)"]
	some v in r.violations
	contains(v, "CMS MARS-E MA-4 (2)")
	contains(v, "(NIST SP 800-53 Rev 4 MA-4(2): Withdrawn in Rev 5: Incorporated into MA-1 and MA-4)")
}

test_satisfied_is_recorded_and_changes_nothing if {
	r := _report(_sat, _sat)
	r.compliant
	r.violation_count == 0
	r.control_results["AC-7"].benchmark.status == "satisfied"
	r.control_results["MA-4 (2)"].benchmark.status == "not_covered"
	r.benchmark_evidence.satisfied == ["AC-7"]
	r.benchmark_evidence.not_covered == ["MA-4 (2)"]
	r.controls_attested == 352
}

test_satisfied_never_turns_an_unattested_row_into_a_pass if {
	bad := json.remove(_bench_input, ["/cms_mars_e/controls/AC-7"])
	r := main.compliance_report with input as bad
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_sat, _sat)
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as {"AC-7": _sat}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
		with data.crosswalk.correlation.fail_closed as set()
	r.control_results["AC-7"].benchmark.status == "satisfied"
	r.control_results["AC-7"].satisfied == false
	not r.compliant
}

test_a_row_no_rule_reaches_and_an_enhancement_row_are_not_evaluated if {
	r := _report(_sat, _sat)
	r.control_results["PL-1"].benchmark.status == "not_evaluated"
	r.control_results["IA-5 (11)"].benchmark.status == "not_evaluated"
	r.control_results["PL-1"].satisfied
}

test_a_row_nist_names_no_rev_5_control_for_is_not_joined_and_says_why if {
	r := _report(_gap, _gap)
	r.control_results["SC-19"].benchmark.status == "not_joined"
	r.control_results["SC-19"].benchmark.reason == "no Rev 5 control named"
	r.control_results["SC-19"].satisfied
	r.benchmark_evidence.not_joined == ["SC-19"]
}

test_a_map_key_that_is_no_row_of_the_module_takes_no_verdict if {
	r := _report(_sat, _sat)
	not "NOT-A-ROW" in object.keys(r.control_results)
	count(r.control_results) == 352
	r.compliant
}

test_a_verdict_on_a_control_no_row_maps_to_is_listed_not_failed if {
	r := _report(_sat, _sat)
	r.compliant
	r.benchmark_evidence.controls_not_mapped == ["SC-11"]
	r.benchmark_evidence.gap_not_mapped == ["SC-11"]
}

test_results_without_the_crosswalk_fail_closed if {
	r := main.compliance_report with input as _bench_input
		with data.crosswalk.correlation.spine_loaded as false
	not r.compliant
	r.benchmark_evidence.spine_loaded == false
	some v in r.violations
	contains(v, "FAIL-CLOSED - benchmark results were supplied")
	contains(v, "is not loaded")
}

test_results_without_the_map_fail_closed if {
	r := main.compliance_report with input as _bench_input
		with data.crosswalk.framework_overlay.control_evidence as {"nist_800_171_r3": {}}
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
	not r.compliant
	some v in r.violations
	contains(v, "the cms_mars_e_2_0_via_r4_r5 map")
}

test_every_reason_the_crosswalk_gives_is_a_fail_closed_finding if {
	reasons := {
		"benchmark results were supplied (input.reports / input.findings) but no rule row could be read from them; this is not a passing result",
		"1 benchmark result row(s) carried no rule id and were not counted; this is not a passing result",
	}
	r := main.compliance_report with input as object.union(_green, {"reports": "none"})
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_sat, _sat)
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as {"AC-7": _sat}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
		with data.crosswalk.correlation.fail_closed as reasons
	not r.compliant
	r.violation_count == 2
	every reason in reasons {
		concat("", ["CMS MARS-E 2.0: FAIL-CLOSED - ", reason]) in r.violations
	}
}
