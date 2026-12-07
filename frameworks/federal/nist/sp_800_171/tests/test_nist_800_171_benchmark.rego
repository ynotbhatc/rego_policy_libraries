# The combination rule of nist_800_171.main for benchmark results, tested on its own: the crosswalk's output is
# supplied with `with`, so these run whether or not crosswalk/ is loaded next to the module. The crosswalk is
# tested in crosswalk/tests, and the pieces together (shipped maps, real STIG rule ids) in tests/crosswalk_800_171.
package nist_800_171.benchmark_test

import rego.v1

import data.nist_800_171.main
import data.nist_800_171.main_test._green

_ev(st, rules, open) := {"status": st, "rules": rules, "open_rules": open, "not_reviewed_rules": []}

_bench_input := object.union(_green, {"findings": [{"stig_id": "R-1", "status": "Open"}]})

_summary := {"rules_supplied": 1, "rules_unmapped": 0}

# 03.01.08 -> [AC-7] (every source control on the spine); 03.01.01 -> [AC-2, AC-2(3), ...] (enhancements never evaluated).
_overlay(ac7, ac2) := {"nist_800_171_r3": {
	"03.01.08": {"status": ac7.status, "spine": {"AC-7": ac7}, "not_evaluated": []},
	"03.01.01": {"status": _partial(ac2.status), "spine": {"AC-2": ac2}, "not_evaluated": ["AC-2(13)", "AC-2(3)", "AC-2(5)"]},
	"03.15.01": {"status": "not_covered", "spine": {}, "not_evaluated": ["PL-1"]},
}}

_partial(st) := "gap" if {
	st == "gap"
} else := "not_covered"

_report(ac7, ac2) := r if {
	r := main.compliance_report with input as _bench_input
		with data.crosswalk.framework_overlay.control_evidence as _overlay(ac7, ac2)
		with data.crosswalk.framework_overlay.inherited_by as {"nist_800_171_r3": {"AC-7": ["03.01.08"], "AC-2": ["03.01.01"]}}
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as {"AC-7": ac7, "AC-2": ac2, "CM-6": _ev("gap", ["R-9"], ["R-9"])}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
}

_sat := _ev("satisfied", ["R-1"], [])

_gap := _ev("gap", ["R-1", "R-2"], ["R-2"])

test_without_benchmark_results_the_report_has_no_benchmark_keys if {
	r := main.compliance_report with input as _green
	r.compliant
	not "benchmark_evidence" in object.keys(r)
	not "benchmark" in object.keys(r.requirements["03.01.08"])
}

test_a_gap_fails_the_requirement_despite_green_facts if {
	r := _report(_gap, _sat)
	not r.compliant
	r.failed_controls == 1
	r.requirements["03.01.08"].satisfied == false
	r.requirements["03.01.08"].benchmark.status == "gap"
	r.requirements["03.01.08"].benchmark.open_rules == ["R-2"]
	"03.01.08" in r.families["03.01"].gaps
	some v in r.violations
	contains(v, "03.01.08")
	contains(v, "benchmark results show a gap on source control(s) AC-7")
	r.benchmark_evidence.gap == ["03.01.08"]
}

test_a_gap_on_one_source_control_fails_a_requirement_with_unevaluated_enhancements if {
	r := _report(_sat, _gap)
	r.requirements["03.01.01"].satisfied == false
	r.requirements["03.01.01"].benchmark.controls_not_evaluated == ["AC-2(13)", "AC-2(3)", "AC-2(5)"]
	r.benchmark_evidence.gap == ["03.01.01"]
}

test_satisfied_is_recorded_and_changes_nothing if {
	r := _report(_sat, _sat)
	r.compliant
	r.failed_controls == 0
	r.requirements["03.01.08"].benchmark.status == "satisfied"
	r.benchmark_evidence.satisfied == ["03.01.08"]

	# AC-2 satisfied, its enhancements never evaluated: not a pass, not a gap
	r.requirements["03.01.01"].benchmark.status == "not_covered"
	r.benchmark_evidence.not_covered == ["03.01.01"]
}

test_satisfied_never_turns_a_failing_requirement_into_a_pass if {
	bad := json.remove(_bench_input, ["/nist_sp_800_171/requirements/03.15.01"])
	r := main.compliance_report with input as bad
		with data.crosswalk.framework_overlay.control_evidence as {"nist_800_171_r3": {"03.15.01": {"status": "satisfied", "spine": {"PL-1": _sat}, "not_evaluated": []}}}
		with data.crosswalk.framework_overlay.inherited_by as {"nist_800_171_r3": {"PL-1": ["03.15.01"]}}
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as {"PL-1": _sat}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
	r.requirements["03.15.01"].benchmark.status == "satisfied"
	r.requirements["03.15.01"].satisfied == false
	not r.compliant
}

test_a_requirement_no_rule_reaches_is_not_evaluated if {
	r := _report(_sat, _sat)
	r.requirements["03.15.01"].benchmark.status == "not_evaluated"
	r.requirements["03.15.01"].satisfied
}

test_a_verdict_on_a_control_that_is_no_requirements_source_is_listed_not_failed if {
	r := _report(_sat, _sat)
	r.compliant
	r.benchmark_evidence.controls_not_a_source == ["CM-6"]
	r.benchmark_evidence.gap_not_a_source == ["CM-6"]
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

test_results_with_no_readable_rule_fail_closed if {
	r := main.compliance_report with input as object.union(_green, {"findings": "none"})
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_sat, _sat)
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as {"rules_supplied": 0, "rules_unmapped": 0}
		with data.crosswalk.correlation.control_evidence as {}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
	not r.compliant
	some v in r.violations
	contains(v, "no rule row could be read")
}

test_rule_ids_the_crosswalk_does_not_know_fail_closed if {
	r := main.compliance_report with input as _bench_input
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_sat, _sat)
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as {"rules_supplied": 3, "rules_unmapped": 3}
		with data.crosswalk.correlation.control_evidence as {}
		with data.crosswalk.correlation.unmapped_rules as {"X-1", "X-2", "X-3"}
		with data.crosswalk.correlation.reports_without_facts as 0
	not r.compliant
	some v in r.violations
	contains(v, "none of the 3 benchmark rule id(s) supplied is in the crosswalk")
}

test_a_report_without_facts_is_named if {
	r := main.compliance_report with input as _bench_input
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_sat, _sat)
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as {"AC-7": _sat}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 2
	not r.compliant
	some v in r.violations
	contains(v, "2 benchmark report(s) had no facts supplied")
}
