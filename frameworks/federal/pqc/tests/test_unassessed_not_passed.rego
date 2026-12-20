package pqc.unassessed_test

import rego.v1

# A control nobody could assess is not a passed control (scripts/check_bad_input_fails.py, unassessed-pass).
test_no_input_document_fails_every_control if {
	r := data.pqc.main.compliance_report
	r.failed_controls == r.total_controls
	r.compliant == false
}

test_empty_document_fails_every_control if {
	r := data.pqc.main.compliance_report with input as {}
	r.failed_controls == r.total_controls
}
