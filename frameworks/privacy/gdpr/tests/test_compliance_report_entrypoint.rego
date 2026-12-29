package gdpr_entrypoint_test

# Every section package of this directory answers at compliance_report with the value of report,
# and is not compliant when no evidence is supplied.

import rego.v1

_input := {"collection_timestamp": "2026-01-01T00:00:00Z", "attest": {}}

test_gdpr_compliance_compliance_report_entrypoint if {
	r := data.gdpr.compliance.compliance_report with input as _input
	r == data.gdpr.compliance.report with input as _input
	empty := data.gdpr.compliance.compliance_report with input as {}
	empty.compliant == false
}

test_gdpr_controller_processor_compliance_report_entrypoint if {
	r := data.gdpr.controller_processor.compliance_report with input as _input
	r == data.gdpr.controller_processor.report with input as _input
	empty := data.gdpr.controller_processor.compliance_report with input as {}
	empty.compliant == false
}

test_gdpr_cookies_tracking_compliance_report_entrypoint if {
	r := data.gdpr.cookies_tracking.compliance_report with input as _input
	r == data.gdpr.cookies_tracking.report with input as _input
	empty := data.gdpr.cookies_tracking.compliance_report with input as {}
	empty.compliant == false
}

test_gdpr_data_transfers_compliance_report_entrypoint if {
	r := data.gdpr.data_transfers.compliance_report with input as _input
	r == data.gdpr.data_transfers.report with input as _input
	empty := data.gdpr.data_transfers.compliance_report with input as {}
	empty.compliant == false
}
