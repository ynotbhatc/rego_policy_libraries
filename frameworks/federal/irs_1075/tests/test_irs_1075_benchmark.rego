# The combination rule of irs_1075.main for benchmark results, tested on its own: the crosswalk's output is
# supplied with `with`, so these run whether or not crosswalk/ is loaded next to the module. The crosswalk is
# tested in crosswalk/tests, and the pieces together (shipped map, real STIG rule ids) in tests/crosswalk_irs_1075.
package irs_1075.benchmark_test

import rego.v1

import data.irs_1075.main
import data.irs_1075.main_test.all_true

_ev(st, rules, open) := {"status": st, "rules": rules, "open_rules": open, "not_reviewed_rules": []}

_bench_input := object.union(all_true, {"findings": [{"stig_id": "R-1", "status": "Open"}]})

_summary := {"rules_supplied": 1, "rules_unmapped": 0}

# Section 4.0 prints AC-7 and the enhancement AC-17(1); the spine never evaluates an enhancement.
_overlay(ac7) := {"irs_1075_2021": {
	"AC-7": {"status": ac7.status, "spine": {"AC-7": ac7}, "not_evaluated": []},
	"AC-17(1)": {"status": "not_covered", "spine": {}, "not_evaluated": ["AC-17(1)"]},
	"PL-1": {"status": "not_covered", "spine": {}, "not_evaluated": ["PL-1"]},
}}

_report(ac7) := r if {
	r := main.compliance_report with input as _bench_input
		with data.crosswalk.framework_overlay.control_evidence as _overlay(ac7)
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as {"AC-7": ac7, "SC-11": _ev("gap", ["R-9"], ["R-9"])}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
		with data.crosswalk.correlation.fail_closed as set()
}

_closed(inp, reasons) := r if {
	r := main.compliance_report with input as inp
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_sat)
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as {"AC-7": _sat}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
		with data.crosswalk.correlation.fail_closed as reasons
}

_sat := _ev("satisfied", ["R-1"], [])

_gap := _ev("gap", ["R-1", "R-2"], ["R-2"])

test_without_benchmark_results_the_report_has_no_benchmark_keys if {
	r := main.compliance_report with input as all_true
	r.compliant
	not "benchmark_evidence" in object.keys(r)
	not "control_results" in object.keys(r)
	not "control_result_counts" in object.keys(r)
}

test_empty_input_is_what_it_was if {
	r := main.compliance_report with input as {}
	r.compliant == false
	r.violation_count == r.total_requirements
	not "benchmark_evidence" in object.keys(r)
}

test_a_gap_fails_the_section_4_control_despite_full_attestation if {
	r := _report(_gap)
	not r.compliant
	r.violation_count == 1
	r.violations == ["IRS 1075 Section 4.0 AC-7: benchmark results show a gap: 1 mapped STIG rule(s) Open (R-2); the control fails regardless of what is attested"]
	r.benchmark_evidence.gap == ["AC-7"]
	some row in r.control_results
	row.id == "AC-7"
	row.status == "fail"
	row.benchmark.open_rules == ["R-2"]
	r.control_result_counts == {"fail": 1, "not_evaluated": 2}
}

test_the_modules_own_totals_do_not_change if {
	r := _report(_gap)
	plain := main.compliance_report with input as all_true
	r.total_requirements == plain.total_requirements
	r.total_controls == plain.total_controls
	r.requirements_met == plain.requirements_met
	r.safeguard_areas == plain.safeguard_areas
}

test_satisfied_is_recorded_and_changes_nothing if {
	r := _report(_sat)
	r.compliant
	r.violation_count == 0
	r.benchmark_evidence.satisfied == ["AC-7"]
	some row in r.control_results
	row.id == "AC-7"
	row.status == "not_evaluated"
	row.benchmark.status == "satisfied"
}

test_satisfied_never_turns_an_unattested_requirement_into_a_pass if {
	bad := json.remove(_bench_input, ["/irs_1075/computer_security/requirements/CS-1"])
	r := main.compliance_report with input as bad
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_sat)
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as {"AC-7": _sat}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
		with data.crosswalk.correlation.fail_closed as set()
	not r.compliant
	r.violation_count == 1
	r.control_result_counts == {"fail": 0, "not_evaluated": 3}
}

test_a_control_no_rule_reaches_and_an_enhancement_are_not_evaluated if {
	r := _report(_sat)
	rows := {row.id: row | some row in r.control_results}
	rows["PL-1"].status == "not_evaluated"
	rows["PL-1"].benchmark.status == "not_evaluated"
	rows["AC-17(1)"].benchmark.status == "not_evaluated"
	[row.id | some row in r.control_results] == ["AC-7", "AC-17(1)", "PL-1"]
}

test_a_verdict_on_a_control_section_4_does_not_print_is_listed_not_failed if {
	r := _report(_sat)
	r.compliant
	r.benchmark_evidence.controls_not_in_section_4 == ["SC-11"]
	r.benchmark_evidence.gap_not_in_section_4 == ["SC-11"]
}

# A module requirement id that looks like an 800-53 id (IR-1 is a data-incident requirement here) takes no verdict.
test_the_modules_own_ir_1_is_not_nist_ir_1 if {
	ir1 := _ev("gap", ["R-5"], ["R-5"])
	r := main.compliance_report with input as _bench_input
		with data.crosswalk.framework_overlay.control_evidence as {"irs_1075_2021": {"IR-1": {"status": "gap", "spine": {"IR-1": ir1}, "not_evaluated": []}}}
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as {"IR-1": ir1}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
		with data.crosswalk.correlation.fail_closed as set()
	r.violations == ["IRS 1075 Section 4.0 IR-1: benchmark results show a gap: 1 mapped STIG rule(s) Open (R-5); the control fails regardless of what is attested"]
	r.safeguard_areas["Incident Response"].compliant
	r.requirements_met == r.total_requirements
}

test_results_without_the_crosswalk_fail_closed if {
	r := main.compliance_report with input as _bench_input
		with data.crosswalk.correlation.spine_loaded as false
	not r.compliant
	r.benchmark_evidence.spine_loaded == false
	r.control_results == []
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
	contains(v, "the irs_1075_2021 map")
	contains(v, "is not loaded")
}

test_every_reason_the_crosswalk_gives_is_a_fail_closed_finding if {
	reasons := {
		"benchmark results were supplied (input.reports / input.findings) but no rule row could be read from them; this is not a passing result",
		"2 benchmark report(s) had no facts supplied (facts_supplied is false); every rule in them counts as Open",
	}
	r := _closed(object.union(all_true, {"reports": "none"}), reasons)
	not r.compliant
	r.violation_count == 2
	every reason in reasons {
		concat("", ["IRS 1075: FAIL-CLOSED - ", reason]) in r.violations
	}
}

test_benchmark_results_of_the_wrong_type_still_count_as_supplied if {
	r := main.compliance_report with input as object.union(all_true, {"findings": null})
		with data.crosswalk.correlation.spine_loaded as false
	not r.compliant
	r.benchmark_evidence.supplied
}
