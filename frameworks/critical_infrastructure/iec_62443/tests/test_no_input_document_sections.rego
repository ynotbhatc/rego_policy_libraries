package iec_62443.no_input_sections_test

import rego.v1

# OPA queried with no input document at all (not {}): every section report is defined and not compliant, exactly
# as on {} (issue #301). A test without `with input` evaluates with no input document.

_sections := ["fr1", "fr2", "fr3", "fr4", "fr5", "fr6", "fr7", "part2_4", "part3_2"]

test_section_reports_defined_without_an_input_document if {
	every s in _sections {
		r := data.iec_62443[s].compliance_report
		is_object(r)
		not object.get(r, "compliant", false) == true
	}
}

test_section_reports_without_input_equal_the_empty_object_reports if {
	every s in _sections {
		r := data.iec_62443[s].compliance_report
		e := data.iec_62443[s].compliance_report with input as {}
		r == e
	}
}
