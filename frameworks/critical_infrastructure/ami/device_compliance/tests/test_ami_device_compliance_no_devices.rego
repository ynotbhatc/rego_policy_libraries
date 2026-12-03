package ami.device.compliance_no_devices_test

import rego.v1

import data.ami.device.compliance

# The report is defined and not compliant when there is no device list to judge (issue #301): no input document,
# an empty document, or a device list that is null or not a list.

# no `with input`: no input document at all
test_report_defined_without_input_document if {
	compliance.compliance_report.compliant == false
	compliance.compliance_report.total_devices == 0
	compliance.compliance_report.compliant_devices == 0
}

test_report_defined_when_devices_is_not_a_list if {
	every bad in [null, "meter-1", 3, true, {"device_id": "meter-1"}] {
		r := compliance.compliance_report with input as {"devices": bad, "device_standards": null}
		r.compliant == false
		r.total_devices == 0
		r.non_compliant_devices == 0
	}
}

test_report_on_empty_document_matches_no_document if {
	e := compliance.compliance_report with input as {}
	compliance.compliance_report == e
}
