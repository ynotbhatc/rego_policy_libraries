package sentinel_ansible.unassessed_test

import rego.v1

# A control nobody could assess is not a passed control (scripts/check_bad_input_fails.py, unassessed-pass).
test_unreadable_or_empty_document_passes_nothing if {
	every inp in [{}, null, {"unrelated": null}] {
		r := data.sentinel_ansible.main.compliance_report with input as inp
		r.passed_controls == 0
		r.failed_controls == r.total_controls
		r.compliant == false
	}
}

test_play_list_of_nulls_passes_nothing if {
	r := data.sentinel_ansible.main.compliance_report with input as {"plays": [null]}
	r.passed_controls == 0
	r.failed_controls == r.total_controls
}
