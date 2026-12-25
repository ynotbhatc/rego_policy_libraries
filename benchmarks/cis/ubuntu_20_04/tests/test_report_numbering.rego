package cis_ubuntu_20_04.report_numbering_test

import rego.v1

# Validation 2026-12-25: the report itself says its ids are the module's numbering, not v3.0.0 numbers.
test_report_states_module_numbering if {
	r := data.cis_ubuntu_20_04.main.compliance_report with input as {}
	r.numbering == "module"
	endswith(r.benchmark, "(module numbering)")
	r.standard_total == 304
	contains(r.numbering_note, "not v3.0.0 numbers")
}
