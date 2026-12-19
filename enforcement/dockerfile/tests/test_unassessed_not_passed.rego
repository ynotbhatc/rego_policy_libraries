package sentinel_dockerfile.unassessed_test

import rego.v1

# A control nobody could assess is not a passed control (scripts/check_bad_input_fails.py, unassessed-pass).
test_unreadable_or_empty_document_passes_nothing if {
	every inp in [{}, null, {"unrelated": null}] {
		r := data.sentinel_dockerfile.main.compliance_report with input as inp
		r.passed_controls == 0
		r.failed_controls == r.total_controls
		r.compliant == false
	}
}

test_instruction_list_of_nulls_passes_nothing if {
	r := data.sentinel_dockerfile.main.compliance_report with input as {"instructions": [{"cmd": null, "value": null}]}
	r.passed_controls == 0
	r.failed_controls == r.total_controls
}

test_instruction_named_false_is_not_a_dockerfile if {
	r := data.sentinel_dockerfile.main.compliance_report with input as {"instructions": [{"cmd": "false", "value": "false"}]}
	r.passed_controls == 0
}
