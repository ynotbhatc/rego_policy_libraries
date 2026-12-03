package ncsc_caf.no_input_sections_test

import rego.v1

# OPA queried with no input document at all (not {}): every section report is defined and not compliant, exactly
# as on {} (issue #301). A test without `with input` evaluates with no input document.

_sections := [
	"a3_asset_management", "b2_identity_access", "b3_data_security", "b4_system_security", "b5_resilience",
	"c1_security_monitoring", "d1_response_recovery",
]

test_section_reports_defined_without_an_input_document if {
	every s in _sections {
		r := data.ncsc_caf[s].compliance_report
		is_object(r)
		not object.get(r, "compliant", false) == true
	}
}

test_section_reports_without_input_equal_the_empty_object_reports if {
	every s in _sections {
		r := data.ncsc_caf[s].compliance_report
		e := data.ncsc_caf[s].compliance_report with input as {}
		r == e
	}
}
