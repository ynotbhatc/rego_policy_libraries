package sentinel_kubernetes.unassessed_test

import rego.v1

# A control nobody could assess is not a passed control (scripts/check_bad_input_fails.py, unassessed-pass).
test_unreadable_or_empty_document_passes_nothing if {
	every inp in [{}, null, {"unrelated": null}] {
		r := data.sentinel_kubernetes.main.compliance_report with input as inp
		r.passed_controls == 0
		r.failed_controls == r.total_controls
		r.compliant == false
	}
}
