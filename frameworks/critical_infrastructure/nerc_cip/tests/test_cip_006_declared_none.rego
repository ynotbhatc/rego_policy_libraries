package nerc_cip.cip_006_declared_none_test

import rego.v1

import data.nerc_cip.cip_006 as c

# Validation 2026-12-25: CIP-006 reads electronic_access_control_systems / physical_access_control_systems as CIP-002
# does. false is "the entity has none": the EACMS (R1.2) or PACS (R1.6) part is then not applicable. An absent value,
# null or any other non-list is still a finding.

test_declared_none_makes_the_part_not_applicable if {
	every key, part in {"electronic_access_control_systems": "R1_2_eacms_protected", "physical_access_control_systems": "R1_6_pacs_protected"} {
		r := c.compliance_report with input as object.union(data.nerc_cip_main_parts_test.all_pass, {key: false})
		r.compliant == true
		r.not_applicable_controls == 1
		r.failed_controls == 0
		(r.passed_controls + r.failed_controls) + r.not_applicable_controls == r.total_controls
		r.requirements[part] == true
		data.nerc_cip.cip_002.compliance_report.compliant == true with input as object.union(data.nerc_cip_main_parts_test.all_pass, {key: false})
	}
}

test_missing_or_unreadable_list_is_a_finding if {
	every key, label in {"electronic_access_control_systems": "R1.2", "physical_access_control_systems": "R1.6"} {
		every bad in [null, "false", "none", 0, true, {"a": 1}, "<absent>"] {
			doc := _with(key, bad)
			r := c.compliance_report with input as doc
			r.compliant == false
			r.not_applicable_controls == 0
			some v in r.violations
			v.requirement == label
		}
	}
}

_with(key, "<absent>") := object.remove(data.nerc_cip_main_parts_test.all_pass, [key])

_with(key, v) := object.union(data.nerc_cip_main_parts_test.all_pass, {key: v}) if v != "<absent>"
