package nerc_cip.cip_002_control_results_test

import rego.v1

import data.nerc_cip.cip_002 as c
import data.nerc_cip.cip_002_test as parts
import data.nerc_cip.control_results_lib_test as lib

# control_results invariants for CIP-002-5.1a (tests/test_control_results_lib.rego): ids are the scored requirement
# keys with no duplicate, the rows match total_controls, failed_controls, passed_controls and the findings, and an
# empty input passes nothing. Inputs: empty, unrelated, the complete fixture of the logic test, each boolean leaf
# and each top-level key of that fixture broken (false and absent), and an inventory of one low impact system and nothing else.

_scored := {k | some k, _ in c._scored_requirements}

_cr(doc) := r if {
	r := c.compliance_report with input as doc
}

_problems(doc) := p if {
	cr := _cr(doc)
	p := lib.problems(cr, _scored, c.CONTROL_INDEX)
}

_fixture(extra) := object.union(parts.base, extra)

_extra(extra) := object.union({"bes_cyber_systems": [{"system_id": "L1", "impact_categorization": "low"}]}, extra)

test_invariants_on_fixed_inputs if {
	every doc in [{}, {"unrelated": true}, _fixture({}), _extra({})] {
		count(_problems(doc)) == 0
	}
}

test_invariants_on_each_broken_fact if {
	paths := lib.boolean_leaves(_fixture({})) | lib.top_level_keys(_fixture({}))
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
	cr.control_result_counts.not_applicable == 0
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
		"passed_controls": c.total_controls - c.failed_controls,
	}) with input as doc
}

test_system_rated_higher_elsewhere_fails_ratings_row if {
	doc := object.union(_fixture({}), {"insm": {"systems": [{"system_id": "X9", "impact_level": "high"}]}})
	count(_problems(doc)) == 0
	cr := _cr(doc)
	some r in cr.control_results
	r.key == "R1_ratings_consistent"
	r.status == "fail"
}

test_undeclared_eacms_is_evidence_missing if {
	doc := object.remove(_fixture({}), ["electronic_access_control_systems"])
	count(_problems(doc)) == 0
	cr := _cr(doc)
	some r in cr.control_results
	r.key == "R1_eacms_classified"
	r.status == "evidence_missing"
}
