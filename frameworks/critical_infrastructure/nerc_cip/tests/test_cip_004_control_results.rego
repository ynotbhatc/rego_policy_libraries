package nerc_cip.cip_004_control_results_test

import rego.v1

import data.nerc_cip.cip_004 as c
import data.nerc_cip.cip_004_parts_test as parts
import data.nerc_cip.control_results_lib_test as lib

# control_results invariants for CIP-004-7 (tests/test_control_results_lib.rego): ids are the scored requirement
# keys with no duplicate, the rows match total_controls, failed_controls, passed_controls and the findings, and an
# empty input passes nothing. Inputs: empty, unrelated, the all-pass fixture of the parts test, each boolean and
# date fact of that fixture broken (false and absent), and an inventory of low impact systems only (every row not applicable).

_scored := {k | some k, _ in c._scored_requirements}

_cr(doc) := r if {
	r := c.compliance_report with input as doc
}

_problems(doc) := p if {
	cr := _cr(doc)
	p := lib.problems(cr, _scored, c.CONTROL_INDEX)
}

_fixture(extra) := object.union(parts.all_pass_dated_from_today, extra)

_extra(extra) := object.union({"bes_cyber_systems": [{"system_id": "L1", "impact_categorization": "low"}]}, extra)

test_invariants_on_fixed_inputs if {
	every doc in [{}, {"unrelated": true}, _fixture({}), _extra({})] {
		count(_problems(doc)) == 0
	}
}

test_invariants_on_each_broken_fact if {
	paths := {path | some _, ps in parts.bool_facts; some path in ps} | {path | some _, fs in parts.date_facts; some path, _ in fs}
	bad := {[path, value, p] |
		some path in paths
		some value in [false, "<absent>"]
		some p in _problems(lib.set_leaf(_fixture({}), path, value))
	}
	bad == set()
}

test_empty_input_passes_nothing if {
	lib.fail_closed(c.compliance_report) with input as {}
	lib.fail_closed(c.compliance_report) with input as {"unrelated": true}
}

test_all_pass_every_row_passes if {
	cr := _cr(_fixture({}))
	cr.control_result_counts.pass == cr.total_controls
}

test_extra_input_statuses if {
	cr := _cr(_extra({}))
	cr.control_result_counts.not_applicable == cr.total_controls
}

test_index_labels_match_the_parts_test if {
	every k in _scored {
		parts.label[k] in c.CONTROL_INDEX[k].requirement
	}
}

test_existing_report_fields_unchanged if {
	_unchanged(_fixture({}))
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

test_bcsi_list_missing_is_evidence_missing if {
	doc := lib.set_leaf(_fixture({}), "/bcsi_access/provisioned", "<absent>")
	count(_problems(doc)) == 0
	cr := _cr(doc)
	{r.key | some r in cr.control_results; r.status == "evidence_missing"} == {"R6_1_bcsi_access_authorized", "R6_2_bcsi_access_verified", "R6_3_bcsi_access_removed_on_termination"}
}

test_roster_missing_is_evidence_missing_and_programme_not_attested if {
	doc := object.remove(_fixture({}), ["personnel", "cyber_security_training"])
	count(_problems(doc)) == 0
	cr := _cr(doc)
	st := {r.key: r.status | some r in cr.control_results}
	st.R2_3_training_completed == "evidence_missing"
	st.R2_1_training_program == "not_attested"
}
