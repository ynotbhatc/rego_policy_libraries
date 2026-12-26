package nerc_cip.cip_003_control_results_test

import rego.v1

import data.nerc_cip.cip_003 as c
import data.nerc_cip.cip_003_test as parts
import data.nerc_cip.control_results_lib_test as lib

# control_results invariants for CIP-003-9 (tests/test_control_results_lib.rego): ids are the scored requirement
# keys with no duplicate, the rows match total_controls, failed_controls, passed_controls and the findings, and an
# empty input passes nothing. Inputs: empty, unrelated, the complete fixture of the logic test, each boolean leaf
# and each top-level key of that fixture broken (false and absent), and an entity with high impact systems only (the low impact parts not applicable when met).

_scored := {k | some k, _ in c._scored_requirements}

_cr(doc) := r if {
	r := c.compliance_report with input as doc
}

_problems(doc) := p if {
	cr := _cr(doc)
	p := lib.problems(cr, _scored, c.CONTROL_INDEX)
}

_fixture(extra) := object.union(parts.good_dated_from_today, extra)

_extra(extra) := object.union({"bes_cyber_systems": [{"system_id": "H1", "impact_categorization": "high"}], "cybersecurity_policies": {"documented": true}}, extra)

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
	count(cr.control_results) == cr.total_controls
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

_low_parts := {
	"R1_2_low_impact_policy_areas_covered", "R2_low_impact_plan", "R2_low_impact_plan_reviewed",
	"R2_s5_transient_asset_policy", "R2_s5_transient_asset_controls", "R2_s5_removable_media_controls",
	"R2_s6_vendor_remote_access",
}

test_low_impact_parts_not_applicable_without_low_systems if {
	doc := json.patch(_fixture({}), [{"op": "replace", "path": "/bes_cyber_systems", "value": [{"system_id": "H1", "impact_categorization": "high"}]}])
	count(_problems(doc)) == 0
	cr := _cr(doc)
	{r.key | some r in cr.control_results; r.status == "not_applicable"} == _low_parts
}

test_high_medium_part_not_applicable_with_low_systems_only if {
	doc := json.patch(_fixture({}), [{"op": "replace", "path": "/bes_cyber_systems", "value": [{"system_id": "L1", "impact_categorization": "low"}]}])
	count(_problems(doc)) == 0
	cr := _cr(doc)
	{r.key | some r in cr.control_results; r.status == "not_applicable"} == {"R1_1_high_medium_policy_areas_covered"}
}

test_policy_area_finding_listed_on_its_row if {
	cr := _cr(lib.set_leaf(_fixture({}), "/cybersecurity_policies/areas/recovery_plans", false))
	some r in cr.control_results
	r.key == "R1_1_high_medium_policy_areas_covered"
	r.status == "fail"
	{f.requirement | some f in r.findings} == {"R1.1.6"}
}
