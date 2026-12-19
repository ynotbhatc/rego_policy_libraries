package fedramp.unassessed_test

import rego.v1

# A control nobody could assess is not a passed control (scripts/check_bad_input_fails.py, unassessed-pass).
# With no input document at all the rules that read `input` are undefined, so only an explicit gate can fail them.
test_no_input_document_fails_every_control if {
	r := data.fedramp.main.compliance_report
	r.failed_controls == r.total_controls
	r.compliant == false
	count(r.violations) > 0
}

test_empty_document_fails_every_control if {
	r := data.fedramp.main.compliance_report with input as {}
	r.failed_controls == r.total_controls
}
