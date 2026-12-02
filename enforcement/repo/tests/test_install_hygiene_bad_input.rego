package aac.repo.install_hygiene_bad_input_test

import rego.v1

import data.aac.repo.install_hygiene as ih

# A malformed request is refused (issue #301): the gate names the field it could not scan instead of reporting a
# clean scan of nothing.

scan_pass := {
	"path": "install/README.md",
	"lines": [{"n": 1, "text": "host: <aac-host>"}, {"n": 2, "text": "password: <from vault>"}],
	"lab_addresses": ["192.0.2.10"],
	"banned_credentials": ["Sup3rSecret"],
	"allowlist": ["config/profiles/"],
}

tracking_pass := {"tracked_files": ["README.md", "config.yml.example"], "must_be_untracked": ["config.yml"]}

test_scan_pass_fixture if {
	r := ih.compliance_report with input as scan_pass
	r.compliant == true
	r.violation_count == 0
	r.lines_scanned == 2
}

test_valid_scan_without_optional_lists_still_passes if {
	r := ih.compliance_report with input as {"path": "x", "lines": []}
	r.compliant == true
	r.violation_count == 0
}

# no `with input`: no input document at all
test_reports_defined_without_input_document if {
	ih.compliance_report.compliant == false
	ih.compliance_report.lines_scanned == 0
	ih.compliance_report.violations["AAC-CFG-000: <file>: evidence missing — input.lines is missing or not an array, so nothing was scanned"]
	ih.tracking_report.compliant == false
	ih.tracking_report.tracked_count == 0
}

test_lines_missing_or_not_an_array_is_refused if {
	msg := "AAC-CFG-000: install/README.md: evidence missing — input.lines is missing or not an array, so nothing was scanned"
	every bad in [null, "host: 192.0.2.10", 3, {"n": 1, "text": "x"}] {
		r := ih.compliance_report with input as json.patch(scan_pass, [{"op": "replace", "path": "/lines", "value": bad}])
		r.compliant == false
		r.lines_scanned == 0
		r.violations[msg]
	}
	r := ih.compliance_report with input as json.remove(scan_pass, ["/lines"])
	r.compliant == false
	r.violations[msg]
}

test_line_without_string_text_is_refused if {
	every bad in [null, false, true, 7, ["host: 192.0.2.10"]] {
		r := ih.compliance_report with input as json.patch(scan_pass, [{"op": "replace", "path": "/lines/1/text", "value": bad}])
		r.compliant == false
		r.violations["AAC-CFG-000: install/README.md: evidence invalid — input.lines[1].text is not a string, so the line was not scanned"]
	}
	absent := ih.compliance_report with input as json.remove(scan_pass, ["/lines/1/text"])
	absent.compliant == false
	not_object := ih.compliance_report with input as json.patch(scan_pass, [{"op": "replace", "path": "/lines/0", "value": "host: 192.0.2.10"}])
	not_object.compliant == false
	not_object.violations["AAC-CFG-000: install/README.md: evidence invalid — input.lines[0] is not an object {n, text} (got string)"]
}

test_line_number_must_be_a_number if {
	every bad in ["1", null, true] {
		r := ih.compliance_report with input as json.patch(scan_pass, [{"op": "replace", "path": "/lines/0/n", "value": bad}])
		r.compliant == false
		r.violations["AAC-CFG-000: install/README.md: evidence invalid — input.lines[0].n is not a number, so a finding on the line could not be located"]
	}
	absent := ih.compliance_report with input as json.remove(scan_pass, ["/lines/0/n"])
	absent.compliant == false
}

test_lists_must_be_arrays_of_non_empty_strings if {
	every name in ["lab_addresses", "banned_credentials", "allowlist"] {
		every bad in ["192.0.2.10", true, 7, {"a": "b"}] {
			r := ih.compliance_report with input as json.patch(scan_pass, [{"op": "replace", "path": sprintf("/%s", [name]), "value": bad}])
			r.compliant == false
			r.violations[sprintf("AAC-CFG-000: install/README.md: evidence invalid — input.%s is not an array (got %s)", [name, type_name(bad)])]
		}
		every bad in [null, false, 7, ["x"]] {
			r := ih.compliance_report with input as json.patch(scan_pass, [{"op": "replace", "path": sprintf("/%s", [name]), "value": [bad]}])
			r.compliant == false
			r.violations[sprintf("AAC-CFG-000: install/README.md: evidence invalid — input.%s[0] is not a non-empty string (got %s)", [name, type_name(bad)])]
		}
		empty := ih.compliance_report with input as json.patch(scan_pass, [{"op": "replace", "path": sprintf("/%s", [name]), "value": [""]}])
		empty.compliant == false
		empty.violations[sprintf("AAC-CFG-000: install/README.md: evidence invalid — input.%s[0] is not a non-empty string (got an empty string)", [name])]
	}
}

test_empty_allowlist_prefix_exempts_nothing if {
	inp := {"path": "install/README.md", "lines": [{"n": 1, "text": "host: 192.0.2.10"}], "lab_addresses": ["192.0.2.10"], "allowlist": [""]}
	v := ih.violation with input as inp
	some msg in v
	startswith(msg, "AAC-CFG-001: install/README.md:1: address 192.0.2.10")
}

test_valid_entries_are_still_checked_beside_an_invalid_one if {
	inp := {"path": "install/README.md", "lines": [{"n": 1, "text": "host: 192.0.2.10"}], "lab_addresses": [7, "192.0.2.10"]}
	v := ih.violation with input as inp
	count({m | some m in v; startswith(m, "AAC-CFG-001:")}) == 1
	count({m | some m in v; startswith(m, "AAC-CFG-000:")}) == 1
}

test_path_that_is_not_a_string_gets_the_default_label if {
	r := ih.compliance_report with input as {"path": null, "lines": []}
	r.path == "<file>"
}

test_tracking_pass_fixture if {
	r := ih.tracking_report with input as tracking_pass
	r.compliant == true
	r.tracked_count == 2
}

test_tracking_request_must_be_well_formed if {
	every bad in [null, "config.yml", 3] {
		r := ih.tracking_report with input as json.patch(tracking_pass, [{"op": "replace", "path": "/tracked_files", "value": bad}])
		r.compliant == false
		r.tracked_count == 0
		r.violations["AAC-CFG-003: evidence missing — input.tracked_files is missing or not an array, so tracked files were not checked"]
	}
	entry := ih.tracking_report with input as json.patch(tracking_pass, [{"op": "replace", "path": "/tracked_files/0", "value": 7}])
	entry.compliant == false
	entry.violations["AAC-CFG-003: evidence invalid — input.tracked_files[0] is not a string (got number)"]
	must := ih.tracking_report with input as json.patch(tracking_pass, [{"op": "replace", "path": "/must_be_untracked", "value": "config.yml"}])
	must.compliant == false
	must.violations["AAC-CFG-003: evidence invalid — input.must_be_untracked is not an array (got string)"]
	must_entry := ih.tracking_report with input as json.patch(tracking_pass, [{"op": "replace", "path": "/must_be_untracked/0", "value": null}])
	must_entry.compliant == false
	must_entry.violations["AAC-CFG-003: evidence invalid — input.must_be_untracked[0] is not a non-empty string (got null)"]
}
