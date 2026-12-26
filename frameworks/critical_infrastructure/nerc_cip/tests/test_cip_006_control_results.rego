package nerc_cip.cip_006_control_results_test

import rego.v1

import data.nerc_cip.cip_006 as c
import data.nerc_cip.control_results_lib_test as lib
import data.nerc_cip_main_parts_test as parts

# control_results invariants for CIP-006-6 (tests/test_control_results_lib.rego): ids are the scored requirement
# keys with no duplicate, the rows match total_controls, failed_controls, passed_controls and the findings, and an
# empty input passes nothing. Inputs: empty, unrelated, the all-standards fixture of the nerc_cip_main parts test, each boolean leaf
# and each top-level key of that fixture that the module reads broken (false and absent), and the all-pass fixture with no EACMS and no PACS declared (R1.2 EACMS and R1.6 not applicable).

_scored := {k | some k, _ in c._scored_requirements}

_cr(doc) := r if {
	r := c.compliance_report with input as doc
}

_problems(doc) := p if {
	cr := _cr(doc)
	p := lib.problems(cr, _scored, c.CONTROL_INDEX)
}

_fixture(extra) := object.union(parts.all_pass, extra)

_extra(extra) := object.union(object.union(data.nerc_cip_main_parts_test.all_pass, {"electronic_access_control_systems": false, "physical_access_control_systems": false}), extra)

test_invariants_on_fixed_inputs if {
	every doc in [{}, {"unrelated": true}, _fixture({}), _extra({})] {
		count(_problems(doc)) == 0
	}
}

test_invariants_on_each_broken_fact if {
	roots := {e[0] | some _, row in c.CONTROL_INDEX; some e in row.evidence}
	paths := {p | some p in (lib.boolean_leaves(_fixture({})) | lib.top_level_keys(_fixture({}))); split(p, "/")[1] in roots}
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
	{r.key | some r in cr.control_results; r.status == "not_applicable"} == {"R1_2_eacms_protected", "R1_6_pacs_protected"}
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

test_all_low_every_row_not_applicable if {
	doc := {"bes_cyber_systems": [{"system_id": "L1", "impact_categorization": "low"}]}
	cr := _cr(doc)
	count(_problems(doc)) == 0
	cr.control_result_counts.not_applicable == cr.total_controls
}
