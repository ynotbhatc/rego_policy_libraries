package nerc_cip.cip_005_control_results_test

import rego.v1

import data.nerc_cip.cip_005 as c
import data.nerc_cip.cip_005_parts_test as parts
import data.nerc_cip.control_results_lib_test as lib

# control_results invariants for CIP-005-7 (tests/test_control_results_lib.rego): ids are the scored requirement
# keys with no duplicate, the rows match total_controls, failed_controls, passed_controls and the findings, and an
# empty input passes nothing. Inputs: empty, unrelated, the all-pass fixture of the parts test, each fact of
# that fixture broken (false and absent), and an inventory of low impact systems only (every row not applicable).

_scored := {k | some k, _ in c._scored_requirements}

_cr(doc) := r if {
	r := c.compliance_report with input as doc
}

_problems(doc) := p if {
	cr := _cr(doc)
	p := lib.problems(cr, _scored, c.CONTROL_INDEX)
}

_fixture(extra) := object.union(parts.all_pass, extra)

_extra(extra) := object.union({"bes_cyber_systems": [{"system_id": "L1", "impact_categorization": "low"}]}, extra)

test_invariants_on_fixed_inputs if {
	every doc in [{}, {"unrelated": true}, _fixture({}), _extra({})] {
		count(_problems(doc)) == 0
	}
}

test_invariants_on_each_broken_fact if {
	paths := {path | some _, ps in parts.part_facts; some path in ps}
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

test_index_labels_match_the_part_numbers if {
	labels := {"R1_1_systems_in_esp": "R1.1", "R1_2_esps_documented": "R1.2", "R1_3_eap_controls": "R1.3", "R1_3_deny_by_default": "R1.3", "R1_5_esp_monitoring": "R1.5", "R2_1_intermediate_system": "R2.1", "R2_2_remote_access_encrypted": "R2.2", "R2_3_remote_access_mfa": "R2.3"}
	every k in _scored {
		labels[k] in c.CONTROL_INDEX[k].requirement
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

test_r2_finding_listed_on_the_failing_r2_part if {
	cr := _cr(lib.set_leaf(_fixture({}), "/remote_access/authentication/multi_factor", false))
	some r in cr.control_results
	r.key == "R2_3_remote_access_mfa"
	r.status == "fail"
	{f.requirement | some f in r.findings} == {"R2.3", "R2"}
}
