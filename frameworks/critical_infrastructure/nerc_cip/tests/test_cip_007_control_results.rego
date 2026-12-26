package nerc_cip.cip_007_control_results_test

import rego.v1

import data.nerc_cip.cip_007 as c
import data.nerc_cip.cip_007_parts_test as parts
import data.nerc_cip.control_results_lib_test as lib

# control_results invariants for CIP-007-6 (tests/test_control_results_lib.rego): ids are the scored requirement
# keys with no duplicate, the rows match total_controls, failed_controls, passed_controls and the findings, and an
# empty input passes nothing. Inputs: empty, unrelated, the all-pass fixture of the parts test, each boolean fact of
# that fixture broken (false and absent), an inventory of low impact systems only, and one without a high system.

_scored := {k | some k, _ in c._scored_requirements}

_cr(doc) := r if {
	r := c.compliance_report with input as doc
}

_problems(doc) := p if {
	cr := _cr(doc)
	p := lib.problems(cr, _scored, c.CONTROL_INDEX)
}

_all_low(extra) := object.union({"bes_cyber_systems": [{"system_id": "L1", "impact_categorization": "low"}]}, extra)

_no_high(extra) := object.union(json.patch(parts.all_pass, [{"op": "replace", "path": "/bes_cyber_systems/0/impact_categorization", "value": "medium"}]), extra)

test_invariants_on_fixed_inputs if {
	every doc in [{}, {"unrelated": true}, parts.all_pass, _all_low({}), _no_high({})] {
		count(_problems(doc)) == 0
	}
}

test_invariants_on_each_broken_fact if {
	bad := {[path, value, p] |
		some _, paths in parts.bool_facts
		some path in paths
		some value in [false, "<absent>"]
		some p in _problems(lib.set_leaf(parts.all_pass, path, value))
	}
	bad == set()
}

test_empty_input_passes_nothing if {
	lib.fail_closed(c.compliance_report) with input as {}
	lib.fail_closed(c.compliance_report) with input as {"unrelated": true}
}

test_all_pass_every_row_passes if {
	cr := _cr(parts.all_pass)
	cr.control_result_counts.pass == 16
}

test_all_low_every_row_not_applicable if {
	cr := _cr(_all_low({}))
	cr.control_result_counts.not_applicable == 16
	every r in cr.control_results {
		r.in_scope == false
	}
}

test_r4_4_not_applicable_without_high_system if {
	cr := _cr(_no_high({}))
	some r in cr.control_results
	r.key == "R4_4_log_review_current"
	r.status == "not_applicable"
}

test_missing_record_is_evidence_missing_and_policy_not_attested if {
	cr := _cr(object.remove(parts.all_pass, ["security_monitoring", "ports_and_services"]))
	st := {r.key: r.status | some r in cr.control_results}
	st.R4_1_security_event_logging == "evidence_missing"
	st.R1_ports_policy == "not_attested"
	st.R1_1_ports_minimized == "pass"
}

test_supplied_but_failing_fact_is_fail if {
	cr := _cr(lib.set_leaf(parts.all_pass, "/password_policy/minimum_length", 6))
	some r in cr.control_results
	r.key == "R5_5_password_policy"
	r.status == "fail"
	count(r.findings) > 0
}

test_r5_6_finding_is_listed_on_r5_5_row if {
	cr := _cr(lib.set_leaf(parts.all_pass, "/password_policy/maximum_age_days", 900))
	some r in cr.control_results
	r.key == "R5_5_password_policy"
	"R5.6" in {f.requirement | some f in r.findings}
}

test_index_labels_match_the_parts_test if {
	every k, l in parts.label {
		l in c.CONTROL_INDEX[k].requirement
	}
}

test_existing_report_fields_unchanged if {
	_unchanged(parts.all_pass)
}

# compliance_report without the two new fields is exactly what the module built before them
_unchanged(doc) if {
	cr := _cr(doc)
	object.remove(cr, ["control_results", "control_result_counts"]) == object.union(c.report, {
		"not_implemented": c.not_implemented,
		"total_controls": c.total_controls,
		"failed_controls": c.failed_controls,
		"not_applicable_controls": c.not_applicable_controls,
		"passed_controls": (c.total_controls - c.failed_controls) - c.not_applicable_controls,
	}) with input as doc
}
