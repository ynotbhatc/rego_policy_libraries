# The combination rule of nist.csf.main for benchmark results, tested on its own: the crosswalk's output is
# supplied with `with`, so these run whether or not crosswalk/ is loaded next to the module. The crosswalk is
# tested in crosswalk/tests, and the pieces together (shipped maps, real STIG rule ids) in tests/crosswalk_csf.
package nist.csf.benchmark_test

import rego.v1

import data.nist.csf.main
import data.nist.csf.main_test._green
import data.nist_csf.main as key

_ev(st, rules, open) := {"status": st, "rules": rules, "open_rules": open, "not_reviewed_rules": []}

_bench_input := object.union(_green, {"findings": [{"stig_id": "R-1", "status": "Open"}]})

_summary := {"rules_supplied": 1, "rules_unmapped": 0}

# PR.AA-03 (fact checks) -> AC-7 only here; PR.PS-01 (attestation) -> CM-6 plus an enhancement never evaluated.
_overlay(ac7, cm6) := {"nist_csf_2_0": {
	"PR.AA-03": {"status": ac7.status, "spine": {"AC-7": ac7}, "not_evaluated": []},
	"PR.PS-01": {"status": _partial(cm6.status), "spine": {"CM-6": cm6}, "not_evaluated": ["CM-2(2)"]},
	"GV.OC-01": {"status": "not_covered", "spine": {}, "not_evaluated": ["PM-11"]},
}}

_inherited := {"nist_csf_2_0": {"AC-7": ["PR.AA-03"], "CM-6": ["PR.PS-01"], "PM-11": ["GV.OC-01"]}}

_partial(st) := "gap" if {
	st == "gap"
} else := "not_covered"

_correlation(ac7, cm6) := {"AC-7": ac7, "CM-6": cm6, "SC-11": _ev("gap", ["R-9"], ["R-9"])}

_report(ac7, cm6) := r if {
	r := main.compliance_report with input as _bench_input
		with data.crosswalk.framework_overlay.control_evidence as _overlay(ac7, cm6)
		with data.crosswalk.framework_overlay.inherited_by as _inherited
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as _correlation(ac7, cm6)
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
}

_sat := _ev("satisfied", ["R-1"], [])

_gap := _ev("gap", ["R-1", "R-2"], ["R-2"])

# The keys of the report before benchmark results existed; with none supplied it must have exactly these.
_report_keys := {
	"framework", "version", "source", "assessed_at", "compliant", "total_controls", "failed_controls", "passed_controls", "standard_total",
	"subcategories_satisfied", "basis_counts", "functions_total", "categories_total", "withdrawn_subcategories",
	"withdrawn_categories", "functions", "categories", "subcategories", "function_summary", "legacy_fact_checks",
	"violation_count", "violations",
}

test_without_benchmark_results_the_report_is_unchanged_with_the_crosswalk_loaded if {
	plain := main.compliance_report with input as _green
	loaded := main.compliance_report with input as _green
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_gap, _gap)
		with data.crosswalk.framework_overlay.inherited_by as _inherited
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as _correlation(_gap, _gap)
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
	plain == loaded
	plain.compliant
	{k | some k, _ in plain} == _report_keys
	not "benchmark" in object.keys(plain.subcategories["PR.AA-03"])
}

test_a_gap_fails_a_facts_subcategory_despite_green_facts if {
	r := _report(_gap, _sat)
	not r.compliant
	r.subcategories["PR.AA-03"].basis == "facts"
	r.subcategories["PR.AA-03"].satisfied == false
	r.subcategories["PR.AA-03"].benchmark.status == "gap"
	r.subcategories["PR.AA-03"].benchmark.open_rules == ["R-2"]
	"PR.AA-03" in r.categories["PR.AA"].not_satisfied
	r.functions.PR.compliant == false
	some v in r.violations
	contains(v, "PR.AA-03")
	contains(v, "benchmark results show a gap on referenced NIST SP 800-53 control(s) AC-7")
	r.benchmark_evidence.gap == ["PR.AA-03"]
}

test_a_gap_overrides_a_passing_attestation if {
	r := _report(_sat, _gap)
	r.subcategories["PR.PS-01"].basis == "attestation"
	r.subcategories["PR.PS-01"].satisfied == false
	r.subcategories["PR.PS-01"].benchmark.controls_not_evaluated == ["CM-2(2)"]
	not r.compliant
	r.benchmark_evidence.gap == ["PR.PS-01"]
}

test_satisfied_is_recorded_and_changes_nothing if {
	r := _report(_sat, _sat)
	r.compliant
	r.subcategories_satisfied == 106
	r.subcategories["PR.AA-03"].benchmark.status == "satisfied"
	r.benchmark_evidence.satisfied == ["PR.AA-03"]

	# CM-6 satisfied, an enhancement never evaluated: not a pass, not a gap
	r.subcategories["PR.PS-01"].benchmark.status == "not_covered"
	r.benchmark_evidence.not_covered == ["PR.PS-01"]
	contains(r.benchmark_evidence.mapping_caution, "does not claim that the controls together achieve the outcome")
}

test_satisfied_never_turns_a_failing_subcategory_into_a_pass if {
	bad := json.remove(_bench_input, ["/nist_csf/subcategories/PR.PS-01"])
	r := main.compliance_report with input as bad
		with data.crosswalk.framework_overlay.control_evidence as {"nist_csf_2_0": {"PR.PS-01": {"status": "satisfied", "spine": {"CM-6": _sat}, "not_evaluated": []}}}
		with data.crosswalk.framework_overlay.inherited_by as {"nist_csf_2_0": {"CM-6": ["PR.PS-01"]}}
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as {"CM-6": _sat}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
	r.subcategories["PR.PS-01"].benchmark.status == "satisfied"
	r.subcategories["PR.PS-01"].satisfied == false
	not r.compliant
}

test_a_subcategory_no_rule_reaches_is_not_evaluated if {
	r := _report(_sat, _sat)
	r.subcategories["GV.OC-01"].benchmark.status == "not_evaluated"
	r.subcategories["GV.OC-01"].satisfied
}

test_a_verdict_on_a_control_no_subcategory_references_is_listed_not_failed if {
	r := _report(_sat, _sat)
	r.compliant
	r.benchmark_evidence.controls_not_referenced == ["SC-11"]
	r.benchmark_evidence.gap_not_referenced == ["SC-11"]
}

test_the_key_entrypoint_carries_the_gap if {
	r := key.compliance_report with input as _bench_input
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_gap, _sat)
		with data.crosswalk.framework_overlay.inherited_by as _inherited
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as _correlation(_gap, _sat)
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
	r.compliant == false
	r.benchmark_evidence.gap == ["PR.AA-03"]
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
