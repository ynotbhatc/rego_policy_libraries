# One-fact mutations on the NIST family and OWASP Top 10 control counts: whatever one fact is changed, the counts
# stay consistent (passed + failed + not applicable = total, compliant false <=> failed >= 1 with a violation).
# Regression: an RMF task whose gate is not declared true/false is counted as failed (the gate finding names it), not passed.
package report_counts_mut_3_test

import data.nist.rmf.main as rmf
import data.nist.sp800_171a.main as s171a
import data.nist.sp800_171a.main_test as s171a_fx
import data.nist.sp800_172.main as s172
import data.nist.sp800_172.main_test as s172_fx
import data.nist.sp800_39.main as s39
import data.nist.sp800_39.main_test as s39_fx
import data.nist.sp800_53.main as s53
import data.nist.sp800_53.main_test as s53_fx
import data.nist_privacy_framework.main as pf
import data.nist_privacy_framework.main_test as pf_fx
import data.owasp_top10.main as owasp
import data.owasp_top10.main_test as owasp_fx
import rego.v1

_na(r) := object.get(r, "not_applicable_controls", object.get(r, "tasks_not_applicable", 0))

_holds(r) if {
	r.passed_controls >= 0
	r.failed_controls >= 0
	(r.passed_controls + r.failed_controls) + _na(r) == r.total_controls
	r.compliant == false
	r.failed_controls >= 1
	count(r.violations) >= 1
}

_rmf_tasks := {id: true | some id, _ in rmf.tasks}

_rmf_gates := {"uses_tailored_baselines_or_profiles": true, "prioritizes_systems_within_impact_level": true}

_rmf_green := {"nist_rmf": object.union(_rmf_gates, {"tasks": _rmf_tasks})}

test_rmf_green_all_pass if {
	r := rmf.compliance_report with input as _rmf_green
	r.compliant == true
	r.failed_controls == 0
	r.passed_controls == r.total_controls
}

# Regression: before, an undeclared gate left P-4 counted as passed (failed 1 = the floor, passed 46) although the
# gate finding names P-4. With one more failed task the finding was lost from the count altogether.
test_rmf_gate_null_fails_its_task if {
	inp := {"nist_rmf": object.union(_rmf_green.nist_rmf, {"uses_tailored_baselines_or_profiles": null})}
	r := rmf.compliance_report with input as inp
	_holds(r)
	r.failed_controls == 1
	r.passed_controls == r.total_controls - 1
}

test_rmf_gate_string_and_failed_task_both_counted if {
	inp := {"nist_rmf": object.union(_rmf_green.nist_rmf, {
		"uses_tailored_baselines_or_profiles": "x",
		"tasks": object.union(_rmf_tasks, {"P-18": false}),
	})}
	r := rmf.compliance_report with input as inp
	_holds(r)
	r.failed_controls == 2
}

test_rmf_gate_deleted_and_gate_false_still_not_applicable if {
	inp := {"nist_rmf": {"uses_tailored_baselines_or_profiles": false, "prioritizes_systems_within_impact_level": true, "tasks": _rmf_tasks}}
	r := rmf.compliance_report with input as inp
	r.compliant == true
	r.failed_controls == 0
	r.tasks_not_applicable == 1
	r.passed_controls + r.tasks_not_applicable == r.total_controls
}

test_171a_determination_null if {
	d := object.union(s171a_fx._green.nist_sp_800_171a.determinations, {"03.01.01[a]": null})
	r := s171a.compliance_report with input as {"nist_sp_800_171a": {"determinations": d}}
	_holds(r)
}

test_171a_determination_string_true if {
	ids := sort([id | some id, _ in s171a_fx._green.nist_sp_800_171a.determinations])
	d := object.union(s171a_fx._green.nist_sp_800_171a.determinations, {ids[0]: "true"})
	r := s171a.compliance_report with input as {"nist_sp_800_171a": {"determinations": d}}
	_holds(r)
	r.failed_controls == 1
}

test_172_requirement_zero if {
	ids := sort([id | some id, _ in s172_fx._full.nist_sp_800_172.requirements])
	req := object.union(s172_fx._full.nist_sp_800_172.requirements, {ids[0]: 0})
	r := s172.compliance_report with input as {"nist_sp_800_172": object.union(s172_fx._full.nist_sp_800_172, {"requirements": req})}
	_holds(r)
}

test_39_task_removed if {
	t := object.remove(s39_fx.all_pass_input.nist_sp_800_39.tasks, ["1-1"])
	r := s39.compliance_report with input as {"nist_sp_800_39": {"tasks": t}}
	_holds(r)
	r.failed_controls == 1
	r.passed_controls == 11
}

test_53_section_removed_counts_every_control_that_reads_it if {
	inp := json.remove(s53_fx.fully_compliant_input, ["/ac_controls/access_enforcement"])
	r := s53.compliance_report with input as inp
	_holds(r)
	r.failed_controls == 2
	r.passed_controls == r.total_controls - 2
}

test_privacy_framework_subcategory_empty_list if {
	ids := sort([id | some id, _ in pf_fx._green.nist_privacy_framework.subcategories])
	s := object.union(pf_fx._green.nist_privacy_framework.subcategories, {ids[0]: []})
	r := pf.compliance_report with input as {"nist_privacy_framework": {"subcategories": s}}
	_holds(r)
	r.failed_controls == 1
}

test_owasp_category_number_minus_one if {
	c := object.union(owasp_fx.all_true.owasp_top10.categories, {"A01:2025": -1})
	r := owasp.compliance_report with input as {"owasp_top10": {"categories": c}}
	_holds(r)
	r.failed_controls == 1
	r.passed_controls == 9
}
