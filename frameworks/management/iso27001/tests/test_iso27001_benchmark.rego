# The combination rule of iso27001 for benchmark results, tested on its own: the crosswalk's output is supplied
# with `with`, so these run whether or not crosswalk/ is loaded next to the module. The crosswalk is tested in
# crosswalk/tests, and the pieces together (shipped maps, real STIG rule ids) in tests/crosswalk_iso27001.
package iso27001.benchmark_test

import rego.v1

import data.iso27001
import data.iso27001.main as key
import data.iso27001_annex_a_test._green

_ev(st, rules, open) := {"status": st, "rules": rules, "open_rules": open, "not_reviewed_rules": []}

_bench_input := object.union(_green, {"findings": [{"stig_id": "R-1", "status": "Open"}]})

_summary := {"rules_supplied": 1, "rules_unmapped": 0}

# A.8.5 (fact checks) -> AC-7 only here; A.8.9 (attestation) -> CM-6 plus an enhancement never evaluated;
# clause 5.1 (not a control of this module, and not the iso27002 view's 5.1 = A.5.1) -> CM-6.
_overlay(ac7, cm6) := {"iso_27001_2022": {
	"A.8.5": {"status": ac7.status, "spine": {"AC-7": ac7}, "not_evaluated": []},
	"A.8.9": {"status": _partial(cm6.status), "spine": {"CM-6": cm6}, "not_evaluated": ["CM-2(3)"]},
	"A.5.1": {"status": "not_covered", "spine": {}, "not_evaluated": ["PL-1"]},
	"5.1": {"status": cm6.status, "spine": {"CM-6": cm6}, "not_evaluated": []},
}}

_inherited := {"iso_27001_2022": {"AC-7": ["A.8.5"], "CM-6": ["5.1", "A.8.9"], "PL-1": ["A.5.1"]}}

_partial(st) := "gap" if {
	st == "gap"
} else := "not_covered"

_correlation(ac7, cm6) := {"AC-7": ac7, "CM-6": cm6, "SC-11": _ev("gap", ["R-9"], ["R-9"])}

_report(ac7, cm6) := r if {
	r := iso27001.compliance_report with input as _bench_input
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
	"framework", "standard", "source", "compliant", "overall_compliant", "total_controls", "standard_total",
	"controls_satisfied", "controls_fact_evaluated", "controls_attested", "themes_total", "themes_passing",
	"themes", "annex_a", "iso27002", "isms_domains", "unmapped_fact_rules", "advisory_checks",
	"advisory_checks_not_met", "advisory_evidence_findings", "advisory_evidence_finding_count",
	"violation_count", "violations", "annex_a_compliant", "compliant_for_assessed_controls", "scope_note",
	"clauses_not_evaluated", "assessed_controls", "annex_a_total", "failed_controls", "passed_controls", "not_applicable_controls", "not_applicable",
}

test_without_benchmark_results_the_report_is_unchanged_with_the_crosswalk_loaded if {
	plain := iso27001.compliance_report with input as _green
	loaded := iso27001.compliance_report with input as _green
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_gap, _gap)
		with data.crosswalk.framework_overlay.inherited_by as _inherited
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as _correlation(_gap, _gap)
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
	plain == loaded
	plain.annex_a_compliant
	{k | some k, _ in plain} == _report_keys
	not "benchmark" in object.keys(plain.annex_a["A.8.5"])
	a := iso27001.iso27001_assessment with input as _green
	not "benchmark_evidence" in object.keys(a)
}

test_a_gap_fails_a_fact_evaluated_control_despite_green_facts if {
	r := _report(_gap, _sat)
	not r.annex_a_compliant
	r.annex_a["A.8.5"].basis == "facts"
	r.annex_a["A.8.5"].satisfied == false
	r.annex_a["A.8.5"].benchmark.status == "gap"
	r.annex_a["A.8.5"].benchmark.open_rules == ["R-2"]
	r.iso27002["8.5"].benchmark.status == "gap"
	"A.8.5" in r.themes.Technological.gaps
	some v in r.violations
	contains(v, "A.8.5")
	contains(v, "benchmark results show a gap on mapped NIST SP 800-53 control(s) AC-7")
	contains(v, "relationship, not an equivalence")
	r.benchmark_evidence.gap == ["A.8.5"]
}

test_a_gap_overrides_a_passing_attestation if {
	r := _report(_sat, _gap)
	r.annex_a["A.8.9"].basis == "attestation"
	r.annex_a["A.8.9"].attested == true
	r.annex_a["A.8.9"].satisfied == false
	r.annex_a["A.8.9"].benchmark.controls_not_evaluated == ["CM-2(3)"]
	not r.annex_a_compliant
	r.benchmark_evidence.gap == ["A.8.9"]
}

test_a_gap_makes_the_assessment_endpoint_non_compliant if {
	a := iso27001.iso27001_assessment with input as _bench_input
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_gap, _sat)
		with data.crosswalk.framework_overlay.inherited_by as _inherited
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as _correlation(_gap, _sat)
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
	iso27001.allow with input as _bench_input
	a.technical_domains_compliant == false
	a.benchmark_evidence.gap == ["A.8.5"]
}

test_satisfied_is_recorded_and_changes_nothing if {
	r := _report(_sat, _sat)
	r.annex_a_compliant
	r.controls_satisfied == 93
	r.annex_a["A.8.5"].benchmark.status == "satisfied"
	r.benchmark_evidence.satisfied == ["A.8.5"]

	# CM-6 satisfied, an enhancement never evaluated: not a pass, not a gap
	r.annex_a["A.8.9"].benchmark.status == "not_covered"
	r.benchmark_evidence.not_covered == ["A.8.9"]
	contains(r.benchmark_evidence.mapping_caution, "control equivalency must not be assumed")
}

test_satisfied_never_turns_a_failing_control_into_a_pass if {
	bad := json.remove(_bench_input, ["/iso27001/annex_a/A.8.9"])
	r := iso27001.compliance_report with input as bad
		with data.crosswalk.framework_overlay.control_evidence as {"iso_27001_2022": {"A.8.9": {"status": "satisfied", "spine": {"CM-6": _sat}, "not_evaluated": []}}}
		with data.crosswalk.framework_overlay.inherited_by as {"iso_27001_2022": {"CM-6": ["A.8.9"]}}
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as {"CM-6": _sat}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
	r.annex_a["A.8.9"].benchmark.status == "satisfied"
	r.annex_a["A.8.9"].satisfied == false
	not r.annex_a_compliant
}

test_a_control_no_rule_reaches_is_not_evaluated if {
	r := _report(_sat, _sat)
	r.annex_a["A.5.1"].benchmark.status == "not_evaluated"
	r.annex_a["A.5.1"].satisfied
}

test_a_clause_verdict_is_listed_never_a_finding_and_never_lands_on_the_27002_view if {
	r := _report(_sat, _gap)
	r.benchmark_evidence.clauses_not_evaluated_by_module == {"5.1": "gap"}
	r.iso27002["5.1"].annex_a == "A.5.1"
	r.iso27002["5.1"].benchmark.status == "not_evaluated"
	r.iso27002["5.1"].satisfied
	every v in r.violations {
		not startswith(v, "ISO/IEC 27001:2022 5.1 ")
	}
}

test_a_verdict_on_a_control_mapped_to_no_annex_a_control_is_listed_not_failed if {
	r := _report(_sat, _sat)
	r.annex_a_compliant
	r.benchmark_evidence.controls_not_mapped_to_annex_a == ["SC-11"]
	r.benchmark_evidence.gap_not_mapped_to_annex_a == ["SC-11"]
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
	r.annex_a_compliant == false
	r.benchmark_evidence.gap == ["A.8.5"]
}

test_results_without_the_crosswalk_fail_closed if {
	r := iso27001.compliance_report with input as _bench_input
		with data.crosswalk.correlation.spine_loaded as false
	not r.annex_a_compliant
	r.benchmark_evidence.spine_loaded == false
	contains(r.benchmark_evidence.mapping_caution, "relationship, not an equivalence")
	some v in r.violations
	contains(v, "FAIL-CLOSED - benchmark results were supplied")
	contains(v, "is not loaded")
}

test_results_with_no_readable_rule_fail_closed if {
	r := iso27001.compliance_report with input as object.union(_green, {"findings": "none"})
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_sat, _sat)
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as {"rules_supplied": 0, "rules_unmapped": 0}
		with data.crosswalk.correlation.control_evidence as {}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
	not r.annex_a_compliant
	some v in r.violations
	contains(v, "no rule row could be read")
}

test_rule_ids_the_crosswalk_does_not_know_fail_closed if {
	r := iso27001.compliance_report with input as _bench_input
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_sat, _sat)
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as {"rules_supplied": 3, "rules_unmapped": 3}
		with data.crosswalk.correlation.control_evidence as {}
		with data.crosswalk.correlation.unmapped_rules as {"X-1", "X-2", "X-3"}
		with data.crosswalk.correlation.reports_without_facts as 0
	not r.annex_a_compliant
	some v in r.violations
	contains(v, "none of the 3 benchmark rule id(s) supplied is in the crosswalk")
}

test_a_report_without_facts_is_named if {
	r := iso27001.compliance_report with input as _bench_input
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_sat, _sat)
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as {"AC-7": _sat}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 2
	not r.annex_a_compliant
	some v in r.violations
	contains(v, "2 benchmark report(s) had no facts supplied")
}

test_fail_closed_results_make_the_assessment_endpoint_non_compliant if {
	unloaded := iso27001.iso27001_assessment with input as _bench_input
		with data.crosswalk.correlation.spine_loaded as false
	unloaded.technical_domains_compliant == false
	unknown := iso27001.iso27001_assessment with input as _bench_input
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_sat, _sat)
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as {"rules_supplied": 3, "rules_unmapped": 3}
		with data.crosswalk.correlation.control_evidence as {}
		with data.crosswalk.correlation.unmapped_rules as {"X-1", "X-2", "X-3"}
		with data.crosswalk.correlation.reports_without_facts as 0
	unknown.technical_domains_compliant == false
	satisfied := iso27001.iso27001_assessment with input as _bench_input
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_sat, _sat)
		with data.crosswalk.framework_overlay.inherited_by as _inherited
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as _correlation(_sat, _sat)
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
	satisfied.technical_domains_compliant == true
}
