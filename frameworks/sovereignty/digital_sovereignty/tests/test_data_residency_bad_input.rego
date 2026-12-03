package digital_sovereignty.data_residency_fixes_test

# Bad evidence in data residency (issue #301, section scan of 2026-11-28). Each case changes one fact of the
# all-pass input (good, test_data_residency_fixes.rego).

import rego.v1

_dr_set(path, value) := json.patch(good, [{"op": "add", "path": path, "value": value}])

_dr_descriptions(vs) := {v.description | some v in vs}

# stores_regulated_data decides whether a resource is in scope: only a boolean answers it.
test_regulated_flag_not_boolean_is_invalid if {
	every bad in ["true", "false", "no", 1, null] {
		inp := _dr_set("/cloud_resources/0/stores_regulated_data", bad)
		r := dr.report with input as inp
		r.compliant == false
		r.controls["DR-001_regulated_data_in_approved_regions"] == false
		r.controls["DR-011_regulated_data_in_approved_jurisdictions"] == false
		_dr_descriptions(r.violations) == {sprintf("DR-001: evidence invalid — stores_regulated_data is not a boolean (got %s) for resource r1; whether it stores regulated data is not known", [type_name(bad)])}
	}
}

test_regulated_flag_absent_is_missing if {
	r := dr.report with input as json.remove(good, ["/cloud_resources/0/stores_regulated_data"])
	r.compliant == false
	_dr_descriptions(r.violations) == {"DR-001: evidence missing — stores_regulated_data not collected for resource r1; whether it stores regulated data is not known"}
}

# false is an answer: the resource is out of scope and nothing is reported for it.
test_regulated_flag_false_is_out_of_scope if {
	inp := object.union(good, {"cloud_resources": [{"resource_id": "r1", "stores_regulated_data": false, "region": "us-east-1", "country": "US"}]})
	r := dr.report with input as inp
	r.controls["DR-001_regulated_data_in_approved_regions"] == true
	r.controls["DR-011_regulated_data_in_approved_jurisdictions"] == true
	r.resource_summary.regulated_resources == 0
}

# data_flows is an evidence section like the other three: absent or null is not "no flows".
test_data_flows_absent_is_evidence_missing if {
	r := dr.report with input as json.remove(good, ["/data_flows"])
	r.compliant == false
	r.controls["DR-008_cross_border_transfers_controlled"] == false
	r.controls["DR-009_no_regulated_data_to_unapproved"] == false
	_dr_descriptions(r.violations) == {"DR-008: evidence missing — data_flows not declared"}
}

test_data_flows_null_is_evidence_missing if {
	r := dr.report with input as _dr_set("/data_flows", null)
	r.compliant == false
	_dr_descriptions(r.violations) == {"DR-008: evidence missing — data_flows not declared"}
}

test_data_flows_empty_list_declares_none if {
	dr.compliant with input as good
	good.data_flows == []
}

# The report is defined whatever stands where a list belongs, and with no input document.
test_cloud_resources_null_report_defined if {
	r := dr.report with input as _dr_set("/cloud_resources", null)
	r.compliant == false
	r.resource_summary == {"total_resources": 0, "regulated_resources": 0, "in_approved_regions": 0}
	"DR-001: evidence missing — cloud_resources not declared" in _dr_descriptions(r.violations)
}

test_every_section_null_report_defined if {
	r := dr.report with input as {k: null | some k, _ in good}
	r.compliant == false
	empty := dr.report with input as {}
	r.violation_count == empty.violation_count
}

test_no_input_document_report_defined if {
	r := dr.report
	r.compliant == false
	empty := dr.report with input as {}
	r.violations == empty.violations
}

# A recorded value that is not text does not make its finding vanish.
test_non_text_location_keeps_the_finding if {
	r := dr.report with input as _dr_set("/metadata_storage/location_country", 7)
	_dr_descriptions(r.violations) == {"Metadata stored outside approved jurisdiction (or location not recorded): 7"}
}
