package nerc_cip_cip015_control_results_test

import rego.v1

import data.nerc_cip.control_results_lib_test as lib
import data.nerc_cip_cip015 as c
import data.nerc_cip_cip015_test as fixtures

# control_results invariants for CIP-015-1 (tests/test_control_results_lib.rego), on the report the product queries
# (nerc_cip_cip015/cip_015_compliance_report). The rows are the five R1 parts plus R2 and R3; findings are matched by
# sub_requirement. Inputs: empty, unrelated, the compliant fixture of the logic test, each boolean leaf and top-level
# key of that fixture broken (false and absent), and an inventory that the section 4.2.3.6 exemption covers.

_scored := {k | some k, _ in c._scored_requirements}

# The report plus the package's control counts (kept out of the report itself; see cip_015_insm.rego).
_cr(doc) := r if {
	rep := c.cip_015_compliance_report with input as doc
	t := c.total_controls with input as doc
	f := c.failed_controls with input as doc
	na := c.not_applicable_controls with input as doc
	p := c.passed_controls with input as doc
	r := object.union(rep, {"total_controls": t, "failed_controls": f, "not_applicable_controls": na, "passed_controls": p})
}

_problems(doc) := p if {
	cr := _cr(doc)
	p := lib.problems_by(cr, _scored, c.CONTROL_INDEX, "sub_requirement")
}

_fixture(extra) := object.union(fixtures.base, extra)

_exempt(extra) := object.union(
	{"bes_cyber_systems": [
		{"system_id": "L1", "impact_categorization": "low"},
		{"system_id": "M1", "impact_categorization": "medium", "has_external_routable_connectivity": false},
	]},
	extra,
)

test_seven_parts if {
	_scored == {
		"R1_applicable_systems_identified", "R1_documented_process", "R1_1_network_data_feeds",
		"R1_2_anomaly_detection", "R1_3_response_process", "R2_retention_of_insm_data", "R3_protection_of_insm_data",
	}
}

test_invariants_on_fixed_inputs if {
	every doc in [{}, {"unrelated": true}, _fixture({}), _exempt({})] {
		count(_problems(doc)) == 0
	}
}

test_invariants_on_each_broken_fact if {
	paths := lib.boolean_leaves(_fixture({})) | {"/insm/systems", "/insm/documentation_review", "/insm/data_retention", "/insm/data_protection", "/insm"}
	bad := {[path, value, p] |
		some path in paths
		some value in [false, "<absent>"]
		some p in _problems(lib.set_leaf(_fixture({}), path, value))
	}
	bad == set()
}

test_empty_input_passes_nothing if {
	lib.fail_closed(_cr({}))
	lib.fail_closed(_cr({"unrelated": true}))
}

test_compliant_fixture_every_row_passes if {
	cr := _cr(_fixture({}))
	cr.compliant == true
	cr.control_result_counts.pass == 7
	cr.failed_controls == 0
}

test_exempt_inventory_every_row_not_applicable if {
	cr := _cr(_exempt({}))
	cr.control_result_counts.not_applicable == 7
	cr.not_applicable_controls == 7
	cr.passed_controls == 0
}

test_no_systems_listed_fails_parts_on_the_scope_finding if {
	doc := lib.set_leaf(_fixture({}), "/insm/systems", "<absent>")
	cr := _cr(doc)
	st := {r.key: r.status | some r in cr.control_results}
	st.R1_1_network_data_feeds == "evidence_missing"
	st.R1_applicable_systems_identified == "evidence_missing"
	st.R2_retention_of_insm_data == "pass"
}

test_counts_agree_with_the_verdict if {
	every doc in [{}, _fixture({}), _exempt({}), lib.set_leaf(_fixture({}), "/insm/data_retention/process_documented", false)] {
		cr := _cr(doc)
		(cr.passed_controls + cr.failed_controls) + cr.not_applicable_controls == cr.total_controls
		_verdict_matches(cr)
	}
}

test_existing_report_fields_unchanged if {
	cr := _cr(_fixture({}))
	cr.requirements == {"R1_documented_insm_process": true, "R2_retention_of_insm_data": true, "R3_protection_of_insm_data": true}
	count(cr.sub_requirements) == 5
	rep := c.cip_015_compliance_report with input as _fixture({})
	every k in ["total_controls", "failed_controls", "not_applicable_controls", "passed_controls"] {
		not k in object.keys(rep)
	}
}

_verdict_matches(cr) if {
	cr.compliant == true
	cr.failed_controls == 0
}

_verdict_matches(cr) if {
	cr.compliant == false
	cr.failed_controls > 0
}

test_scored_parts_are_the_report_entries if {
	every doc in [{}, _fixture({}), lib.set_leaf(_fixture({}), "/insm/data_protection/process_documented", false)] {
		cr := _cr(doc)
		scored := c._scored_requirements with input as doc
		scored == object.union(object.remove(cr.requirements, ["R1_documented_insm_process"]), cr.sub_requirements)
	}
}
