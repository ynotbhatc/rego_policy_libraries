# The combination rule of data.cmmc for benchmark results, tested on its own: the crosswalk's output is supplied
# with `with`, so these run whether or not crosswalk/ is loaded next to the module. The pieces together (shipped
# maps, real STIG rule ids) are tested in tests/crosswalk_cmmc.
package cmmc.benchmark_test

import rego.v1

import data.cmmc
import data.cmmc.main as key
import data.cmmc_level_2_pass_test.level_2_facts

_ev(st, rules, open) := {"status": st, "rules": rules, "open_rules": open, "not_reviewed_rules": []}

_sat := _ev("satisfied", ["R-1"], [])

_gap := _ev("gap", ["R-1", "R-2"], ["R-2"])

_summary := {"rules_supplied": 1, "rules_unmapped": 0}

_with_results(facts) := object.union(facts, {"findings": [{"stig_id": "R-1", "status": "Open"}]})

# AC.L2-3.1.8 -> [AC-7]; PE.L2-3.10.4 -> [PE-3] (a Level 1 safeguard, b.1.ix); AC.L2-3.1.1 -> AC-2 + enhancements.
_overlay(ac7, pe3) := {"cmmc_l2_via_800_171_r3": {
	"AC.L2-3.1.8": {"status": ac7.status, "spine": {"AC-7": ac7}, "not_evaluated": []},
	"PE.L2-3.10.4": {"status": pe3.status, "spine": {"PE-3": pe3}, "not_evaluated": []},
	"AC.L2-3.1.1": {"status": "not_covered", "spine": {}, "not_evaluated": ["AC-2", "AC-2(3)"]},
}}

_chain := {
	"AC.L2-3.1.8": {"r2": "3.1.8", "r3": ["03.01.08"], "relationship": "Significant Change"},
	"PE.L2-3.10.4": {"r2": "3.10.4", "r3": ["03.10.07"], "relationship": "Withdrawn in Rev 3 (03.10.04): Incorporated into 03.10.07."},
}

_not_joined := {"IA.L2-3.5.6": {"r2": "3.5.6", "r3": [], "relationship": "Withdrawn in Rev 3 (03.05.06): Consistency with SP 800-53.", "reason": "no successor"}}

_info := {"cmmc_l2_via_800_171_r3": {"chain": _chain, "not_joined": _not_joined, "meta": {"composition": "two hops"}}}

_inherited := {"cmmc_l2_via_800_171_r3": {"AC-7": ["AC.L2-3.1.8"], "PE-3": ["PE.L2-3.10.4"], "AC-2": ["AC.L2-3.1.1"]}}

_corr(ac7, pe3) := {"AC-7": ac7, "PE-3": pe3, "CM-6": _ev("gap", ["R-9"], ["R-9"])}

_report(inp, ac7, pe3) := r if {
	r := cmmc.cmmc_compliance_report with input as inp
		with data.crosswalk.framework_overlay.control_evidence as _overlay(ac7, pe3)
		with data.crosswalk.framework_overlay.map_info as _info
		with data.crosswalk.framework_overlay.inherited_by as _inherited
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as _corr(ac7, pe3)
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
}

_key_report(inp, ac7, pe3) := r if {
	r := key.compliance_report with input as inp
		with data.crosswalk.framework_overlay.control_evidence as _overlay(ac7, pe3)
		with data.crosswalk.framework_overlay.map_info as _info
		with data.crosswalk.framework_overlay.inherited_by as _inherited
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as _corr(ac7, pe3)
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
}

_at(level) := json.patch(level_2_facts, [{"op": "replace", "path": "/cmmc_level", "value": level}])

# The keys of the report before benchmark results existed; with none supplied it must have exactly these.
_report_keys := {
	"standard", "regulation", "level_1_source", "nist_sp", "assessed_level", "level_valid", "compliant",
	"level_1_compliant", "level_2_compliant", "level_3_evaluated", "standard_sizes", "compliance_score",
	"total_domains", "domains_passing", "domains_failing", "total_practices", "practices_passing",
	"practices_failing", "failed_practices", "practices", "total_violations", "violations", "domains",
}

test_without_benchmark_results_the_report_is_unchanged_with_the_crosswalk_loaded if {
	some level in [1, 2]
	plain := cmmc.cmmc_compliance_report with input as _at(level)
	loaded := _report(_at(level), _gap, _gap)
	plain == loaded
	plain.compliant
	{k | some k, _ in plain} == _report_keys
	every _, p in plain.practices {
		object.keys(p) == {"nist_sp_800_171_r2", "satisfied"}
	}
	key.compliance_report with input as _at(level) == _key_report(_at(level), _gap, _gap)
}

test_a_gap_fails_the_practice_despite_green_domain_facts if {
	r := _report(_with_results(level_2_facts), _gap, _sat)
	not r.compliant
	r.failed_practices == ["AC.L2-3.1.8"]
	r.practices["AC.L2-3.1.8"].satisfied == false
	r.practices["AC.L2-3.1.8"].benchmark["AC.L2-3.1.8"].status == "gap"
	r.practices["AC.L2-3.1.8"].benchmark["AC.L2-3.1.8"].open_rules == ["R-2"]
	r.benchmark_evidence.gap == ["AC.L2-3.1.8"]
	some v in r.violations
	startswith(v, "CMMC AC.L2-3.1.8: benchmark results show a gap on SP 800-53 AC-7, joined by a composed map")
	contains(v, "NIST SP 800-171 Rev 2 3.1.8 -> Rev 3 03.01.08 (Significant Change)")
	contains(v, "NIST's Rev 2 -> Rev 3 analysis, then NIST's Rev 3 source controls")

	# the gap is the reason, not missing evidence
	not _any_contains(r.violations, "CMMC AC.L2-3.1.8: evidence missing")
}

_any_contains(xs, s) if {
	some x in xs
	contains(x, s)
}

test_a_gap_is_one_failed_practice_in_the_key_bridge if {
	r := _key_report(_with_results(level_2_facts), _gap, _sat)
	not r.compliant
	r.failed_controls == 1
	r.failed_practices == ["AC.L2-3.1.8"]
	r.violation_count == r.failed_controls + r.input_contract_violations
	r.total_controls == 110

	# the endpoint carries the evidence block: verdicts, not-joined practices and the Level 3 scope
	r.benchmark_evidence.gap == ["AC.L2-3.1.8"]
	r.benchmark_evidence.not_joined == {"IA.L2-3.5.6": "no successor"}
	contains(r.benchmark_evidence.scope, "Not covered: the 24 Level 3")
	r.benchmark_evidence.composition == "two hops"
}

test_the_key_bridge_has_no_benchmark_block_without_results if {
	r := _key_report(level_2_facts, _gap, _gap)
	not "benchmark_evidence" in object.keys(r)
	r.compliant
}

test_a_gap_on_a_level_2_requirement_fails_the_level_1_practice_that_carries_it if {
	r := _report(_with_results(_at(1)), _sat, _gap)
	not r.compliant
	r.failed_practices == ["PE.L1-b.1.ix"]
	r.level_1_compliant == false
	r.practices["PE.L1-b.1.ix"].benchmark["PE.L2-3.10.4"].status == "gap"
	r.practices["PE.L1-b.1.ix"].benchmark["PE.L2-3.10.3"].status == "not_evaluated"
	some v in r.violations
	startswith(v, "CMMC PE.L1-b.1.ix: benchmark results show a gap on SP 800-53 PE-3")
	contains(v, "Rev 2 3.10.4 -> Rev 3 03.10.07")
}

test_a_gap_on_a_level_2_only_practice_is_not_a_level_1_finding if {
	r := _report(_with_results(_at(1)), _gap, _sat)
	r.compliant
	r.benchmark_evidence.gap == ["AC.L2-3.1.8"]
	r.level_1_compliant
	r.level_2_compliant == false
}

test_satisfied_is_recorded_and_changes_nothing if {
	r := _report(_with_results(level_2_facts), _sat, _sat)
	r.compliant
	r.practices_failing == 0
	r.benchmark_evidence.satisfied == ["AC.L2-3.1.8", "PE.L2-3.10.4"]
	r.practices["AC.L2-3.1.8"].benchmark["AC.L2-3.1.8"].status == "satisfied"
	r.practices["AC.L2-3.1.8"].benchmark["AC.L2-3.1.8"].chain.r3 == ["03.01.08"]

	# AC-2 and an enhancement never evaluated: not a pass, not a gap
	r.practices["AC.L2-3.1.1"].benchmark["AC.L2-3.1.1"].status == "not_evaluated"
	r.benchmark_evidence.gap_not_mapped == ["CM-6"]
}

test_satisfied_never_turns_a_failing_practice_into_a_pass if {
	bad := json.remove(_with_results(level_2_facts), ["/access_controls/unsuccessful_logon_attempts_limited"])
	r := _report(bad, _sat, _sat)
	r.practices["AC.L2-3.1.8"].benchmark["AC.L2-3.1.8"].status == "satisfied"
	r.practices["AC.L2-3.1.8"].satisfied == false
	"AC.L2-3.1.8" in r.failed_practices
	not r.compliant
}

test_a_practice_no_rule_reaches_is_not_evaluated_and_still_decided_by_its_facts if {
	r := _report(_with_results(level_2_facts), _sat, _sat)
	r.practices["SI.L2-3.14.6"].benchmark["SI.L2-3.14.6"].status == "not_evaluated"
	r.practices["SI.L2-3.14.6"].satisfied
}

test_a_practice_nist_withdrew_without_successor_is_not_joined_and_never_a_finding if {
	r := _report(_with_results(level_2_facts), _gap, _sat)
	r.practices["IA.L2-3.5.6"].benchmark["IA.L2-3.5.6"].status == "not_joined"
	r.practices["IA.L2-3.5.6"].benchmark["IA.L2-3.5.6"].reason == "no successor"
	r.practices["IA.L2-3.5.6"].satisfied
	r.benchmark_evidence.not_joined == {"IA.L2-3.5.6": "no successor"}
	not _any_contains(r.violations, "IA.L2-3.5.6")
}

test_level_3_is_named_as_not_covered if {
	r := _report(_with_results(_at(3)), _sat, _sat)
	contains(r.benchmark_evidence.scope, "Not covered: the 24 Level 3 (SP 800-172) practices")
	not r.compliant
}

# ---- fail closed

test_results_without_the_crosswalk_fail_closed if {
	r := cmmc.cmmc_compliance_report with input as _with_results(level_2_facts)
		with data.crosswalk.correlation.spine_loaded as false
	not r.compliant
	r.benchmark_evidence.spine_loaded == false
	some v in r.violations
	startswith(v, "CMMC benchmark results: FAIL-CLOSED - benchmark results were supplied")
	contains(v, "is not loaded")
	k := key.compliance_report with input as _with_results(level_2_facts)
		with data.crosswalk.correlation.spine_loaded as false
	not k.compliant
	k.input_contract_violations == 1
	k.violation_count == k.failed_controls + k.input_contract_violations
}

test_results_with_the_spine_but_without_the_cmmc_map_fail_closed if {
	r := cmmc.cmmc_compliance_report with input as _with_results(level_2_facts)
		with data.crosswalk.framework_overlay.control_evidence as {"nist_800_171_r3": {}}
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
	not r.compliant
	some v in r.violations
	contains(v, "the cmmc_l2_via_800_171_r3 map in crosswalk/framework_maps/data.json) is not loaded")
}

test_results_with_no_readable_rule_fail_closed if {
	r := cmmc.cmmc_compliance_report with input as object.union(level_2_facts, {"findings": "none"})
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_sat, _sat)
		with data.crosswalk.framework_overlay.map_info as _info
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as {"rules_supplied": 0, "rules_unmapped": 0}
		with data.crosswalk.correlation.control_evidence as {}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
	not r.compliant
	some v in r.violations
	contains(v, "FAIL-CLOSED - benchmark results were supplied (input.reports / input.findings) but no rule row could be read")
}

test_rule_ids_the_crosswalk_does_not_know_fail_closed if {
	r := cmmc.cmmc_compliance_report with input as _with_results(level_2_facts)
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_sat, _sat)
		with data.crosswalk.framework_overlay.map_info as _info
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as {"rules_supplied": 3, "rules_unmapped": 3}
		with data.crosswalk.correlation.control_evidence as {}
		with data.crosswalk.correlation.unmapped_rules as {"X-1", "X-2", "X-3"}
		with data.crosswalk.correlation.reports_without_facts as 0
	not r.compliant
	r.benchmark_evidence.unmapped_rules == ["X-1", "X-2", "X-3"]
	some v in r.violations
	contains(v, "none of the 3 benchmark rule id(s) supplied is in the crosswalk")
}

test_a_report_without_facts_fails_closed if {
	r := cmmc.cmmc_compliance_report with input as _with_results(level_2_facts)
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_sat, _sat)
		with data.crosswalk.framework_overlay.map_info as _info
		with data.crosswalk.framework_overlay.inherited_by as _inherited
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as _summary
		with data.crosswalk.correlation.control_evidence as _corr(_sat, _sat)
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 2
	not r.compliant
	r.practices_failing == 0
	some v in r.violations
	contains(v, "FAIL-CLOSED - 2 benchmark report(s) had no facts supplied")
}

# The Level 1 and Level 2 verdicts follow `compliant`: neither is true beside a FAIL-CLOSED finding. The domain
# facts are a Level 2 pass, so without the finding both are true (first half) and with it both are false.
test_the_level_verdicts_are_not_true_beside_a_fail_closed_finding if {
	ok := _report(_with_results(level_2_facts), _sat, _sat)
	ok.level_1_compliant == true
	ok.level_2_compliant == true
	r := cmmc.cmmc_compliance_report with input as _with_results(level_2_facts)
		with data.crosswalk.correlation.spine_loaded as false
	r.compliant == false
	r.level_1_compliant == false
	r.level_2_compliant == false
	k := key.compliance_report with input as _with_results(level_2_facts)
		with data.crosswalk.correlation.spine_loaded as false
	k.compliant == false
}

test_the_level_verdicts_are_not_true_when_no_rule_row_could_be_read if {
	r := cmmc.cmmc_compliance_report with input as object.union(level_2_facts, {"findings": "none"})
		with data.crosswalk.framework_overlay.control_evidence as _overlay(_sat, _sat)
		with data.crosswalk.framework_overlay.map_info as _info
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as {"rules_supplied": 0, "rules_unmapped": 0}
		with data.crosswalk.correlation.control_evidence as {}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
	r.level_1_compliant == false
	r.level_2_compliant == false
}
