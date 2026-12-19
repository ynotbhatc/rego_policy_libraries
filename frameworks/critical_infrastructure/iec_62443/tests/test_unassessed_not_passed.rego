package iec_62443.unassessed_test

import rego.v1

# A control nobody could assess is not a passed control (scripts/check_bad_input_fails.py, unassessed-pass).
test_empty_and_null_documents_pass_nothing if {
	every inp in [{}, {"ics_systems": null, "zones": null, "authentication": null, "target_sl": null}, {"authentication": {"mfa": null}, "target_sl": null, "ics_systems": [{"name": null}]}] {
		r := data.iec_62443.main.compliance_report with input as inp
		r.passed_controls == 0
		r.failed_controls == r.total_controls
		r.compliant == false
	}
}

test_no_input_document_passes_nothing if {
	r := data.iec_62443.main.compliance_report
	r.passed_controls == 0
}
